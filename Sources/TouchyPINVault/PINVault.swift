import Foundation
import TouchyCore
import os

public struct PINCacheKey: Hashable, Sendable {
    public let deviceID: String
    public let promptKey: String

    public init(deviceID: String, promptKey: String) {
        self.deviceID = deviceID
        self.promptKey = promptKey
    }
}

public struct PINCacheAccessPolicy: Equatable, Sendable {
    private let askpass: AskPassConfig
    private let devicePreferences: [String: String]

    public init(config: AppConfig = .default) {
        askpass = config.askpass
        devicePreferences = config.devices.preferences
    }
}

public final class VaultOperation: Sendable {
    fileprivate let vaultID: UUID
    fileprivate let generation: UInt64
    private let cancelled = OSAllocatedUnfairLock(initialState: false)

    fileprivate init(vaultID: UUID, generation: UInt64) {
        self.vaultID = vaultID
        self.generation = generation
    }

    public var isCancelled: Bool { cancelled.withLock { $0 } }

    public func cancel() {
        cancelled.withLock { $0 = true }
    }
}

public struct VaultStatus: Equatable, Sendable {
    public enum State: Equatable, Sendable {
        case unavailable
        case disabled
        case empty
        case active
    }

    public let state: State
    public let cachedCount: Int
    public let soonestExpiry: ContinuousClock.Instant?

    public init(
        state: State,
        cachedCount: Int,
        soonestExpiry: ContinuousClock.Instant?
    ) {
        self.state = state
        self.cachedCount = cachedCount
        self.soonestExpiry = soonestExpiry
    }
}

public final class PINVault: Sendable {
    private struct SealedEntry {
        let ciphertext: Data
        let expiresAt: ContinuousClock.Instant
        let operation: VaultOperation
    }

    private struct State: @unchecked Sendable {
        var config: CacheConfig
        var accessPolicy: PINCacheAccessPolicy
        var sealer: (any SecretSealer)?
        var entries: [PINCacheKey: SealedEntry] = [:]
        var generation: UInt64 = 0
    }

    public let isCachingSupported: Bool
    private let vaultID = UUID()
    private let sealerFactory: @Sendable (Bool) throws -> any SecretSealer
    private let state: OSAllocatedUnfairLock<State>

    public convenience init(
        config: CacheConfig,
        accessPolicy: PINCacheAccessPolicy = PINCacheAccessPolicy()
    ) {
        self.init(
            config: config,
            accessPolicy: accessPolicy,
            isCachingSupported: SecureEnclaveSealer.isSupported,
            sealerFactory: nil
        )
    }

    init(
        config: CacheConfig,
        accessPolicy: PINCacheAccessPolicy = PINCacheAccessPolicy(),
        isCachingSupported: Bool = SecureEnclaveSealer.isSupported,
        sealerFactory: (@Sendable (Bool) throws -> any SecretSealer)? = nil
    ) {
        self.isCachingSupported = isCachingSupported
        self.sealerFactory = sealerFactory ?? { try SecureEnclaveSealer(requireUserPresence: $0) }
        self.state = OSAllocatedUnfairLock(
            initialState: State(config: config, accessPolicy: accessPolicy)
        )
    }

    public func beginOperation() -> VaultOperation {
        VaultOperation(vaultID: vaultID, generation: state.withLock { $0.generation })
    }

    public func isCurrent(_ operation: VaultOperation) -> Bool {
        operation.vaultID == vaultID && !operation.isCancelled
            && state.withLock { $0.generation == operation.generation }
    }

    public func updateConfig(_ newConfig: CacheConfig, accessPolicy newAccessPolicy: PINCacheAccessPolicy? = nil) {
        let destroyedSealer: (any SecretSealer)? = state.withLock { state in
            let previous = state.config
            let accessChanged = newAccessPolicy.map { $0 != state.accessPolicy } ?? false
            if previous == newConfig && !accessChanged {
                return pruneExpiredLocked(&state, now: .now)
            }

            state.config = newConfig
            if let newAccessPolicy {
                state.accessPolicy = newAccessPolicy
            }
            state.generation &+= 1

            let becameDisabled = !newConfig.enabled || newConfig.ttlSeconds <= 0
            let authPolicyChanged = previous.requireTouchID != newConfig.requireTouchID
            if becameDisabled || authPolicyChanged || accessChanged {
                state.entries.removeAll()
                let active = state.sealer
                state.sealer = nil
                return active
            }

            let now = ContinuousClock.now
            let maxExpiry = now.advanced(by: .seconds(newConfig.ttlSeconds))
            var updated: [PINCacheKey: SealedEntry] = [:]
            updated.reserveCapacity(state.entries.count)
            for (key, entry) in state.entries where entry.expiresAt > now && !entry.operation.isCancelled {
                let clampedExpiry = min(entry.expiresAt, maxExpiry)
                updated[key] = SealedEntry(
                    ciphertext: entry.ciphertext,
                    expiresAt: clampedExpiry,
                    operation: entry.operation
                )
            }
            state.entries = updated
            if state.entries.isEmpty {
                let active = state.sealer
                state.sealer = nil
                return active
            }
            return nil
        }
        destroyedSealer?.destroyKey()
    }

    public func store(
        _ pin: borrowing SecretBytes,
        for key: PINCacheKey,
        operation: VaultOperation
    ) throws {
        let now = ContinuousClock.now
        enum StorePreparation {
            case invalidated
            case inactive((any SecretSealer)?)
            case ready(sealer: any SecretSealer, destroyed: (any SecretSealer)?)
            case needsSealer(requirePresence: Bool, destroyed: (any SecretSealer)?)
        }

        let preparation: StorePreparation = state.withLock { state in
            guard isCurrentLocked(operation, in: state) else {
                return .invalidated
            }
            let destroyed = pruneExpiredLocked(&state, now: now)
            guard isCachingActiveLocked(state) else {
                return .inactive(destroyed)
            }
            if let existing = state.sealer {
                return .ready(sealer: existing, destroyed: destroyed)
            }
            return .needsSealer(requirePresence: state.config.requireTouchID, destroyed: destroyed)
        }

        let activeSealer: any SecretSealer
        switch preparation {
        case .invalidated:
            throw VaultError.operationInvalidated
        case .inactive(let destroyed):
            destroyed?.destroyKey()
            return
        case .ready(let existing, let destroyed):
            destroyed?.destroyKey()
            activeSealer = existing
        case .needsSealer(let requirePresence, let destroyed):
            destroyed?.destroyKey()
            let created = try sealerFactory(requirePresence)
            let registered: (any SecretSealer)? = state.withLock { state in
                guard isCurrentLocked(operation, in: state), isCachingActiveLocked(state) else {
                    return nil
                }
                if let existing = state.sealer {
                    return existing
                }
                state.sealer = created
                return created
            }
            guard let registered else {
                created.destroyKey()
                throw VaultError.operationInvalidated
            }
            if (registered as AnyObject) !== (created as AnyObject) {
                created.destroyKey()
            }
            activeSealer = registered
        }

        let ciphertext = try activeSealer.seal(pin)

        let stored = state.withLock { state -> Bool in
            guard isCurrentLocked(operation, in: state), isCachingActiveLocked(state) else {
                return false
            }
            let expiresAt = now.advanced(by: .seconds(state.config.ttlSeconds))
            state.entries[key] = SealedEntry(ciphertext: ciphertext, expiresAt: expiresAt, operation: operation)
            return true
        }
        guard stored else {
            throw VaultError.operationInvalidated
        }
    }

    public func retrieve(
        for key: PINCacheKey,
        reason: String,
        operation: VaultOperation? = nil
    ) async throws -> SecretBytes? {
        let operation = operation ?? beginOperation()
        let now = ContinuousClock.now

        struct RetrievalSnapshot: @unchecked Sendable {
            let ciphertext: Data
            let entryOperation: VaultOperation
            let sealer: any SecretSealer
            let generation: UInt64
        }

        let (snapshot, destroyed): (RetrievalSnapshot?, (any SecretSealer)?) = state.withLock { state in
            let expiredSealer = pruneExpiredLocked(&state, now: now)
            guard isCurrentLocked(operation, in: state), isCachingActiveLocked(state) else {
                return (nil, expiredSealer)
            }
            guard let entry = state.entries[key] else {
                return (nil, expiredSealer)
            }
            guard let activeSealer = state.sealer else {
                state.entries.removeValue(forKey: key)
                return (nil, expiredSealer)
            }
            return (
                RetrievalSnapshot(
                    ciphertext: entry.ciphertext,
                    entryOperation: entry.operation,
                    sealer: activeSealer,
                    generation: state.generation
                ),
                expiredSealer
            )
        }
        destroyed?.destroyKey()

        guard let snapshot else { return nil }

        let secret: SecretBytes
        do {
            secret = try await snapshot.sealer.unseal(snapshot.ciphertext, reason: reason)
        } catch VaultError.sealerUnavailable {
            let invalidated = state.withLock { state in
                state.generation != snapshot.generation || !isCurrentLocked(operation, in: state)
            }
            if invalidated {
                return nil
            }
            throw VaultError.sealerUnavailable("PIN vault sealer is unavailable.")
        }

        let valid = state.withLock { state -> Bool in
            guard
                state.generation == snapshot.generation,
                isCurrentLocked(operation, in: state),
                !snapshot.entryOperation.isCancelled,
                isCachingActiveLocked(state),
                let currentEntry = state.entries[key],
                currentEntry.operation === snapshot.entryOperation,
                currentEntry.expiresAt > ContinuousClock.now
            else {
                return false
            }
            return true
        }
        guard valid else { return nil }
        return secret
    }

    public func evict(deviceID: String) {
        let destroyed: (any SecretSealer)? = state.withLock { state in
            state.generation &+= 1
            state.entries = state.entries.filter { $0.key.deviceID != deviceID }
            if state.entries.isEmpty {
                let active = state.sealer
                state.sealer = nil
                return active
            }
            return nil
        }
        destroyed?.destroyKey()
    }

    public func wipeAll() {
        let destroyed: (any SecretSealer)? = state.withLock { state in
            state.generation &+= 1
            state.entries.removeAll()
            let active = state.sealer
            state.sealer = nil
            return active
        }
        destroyed?.destroyKey()
    }

    public func status() -> VaultStatus {
        let (status, destroyed): (VaultStatus, (any SecretSealer)?) = state.withLock { state in
            let expiredSealer = pruneExpiredLocked(&state, now: .now)
            let soonest = state.entries.values.map(\.expiresAt).min()
            let vaultState: VaultStatus.State
            if !state.entries.isEmpty {
                vaultState = .active
            } else if !isCachingSupported {
                vaultState = .unavailable
            } else if !state.config.enabled || state.config.ttlSeconds <= 0 {
                vaultState = .disabled
            } else {
                vaultState = .empty
            }
            return (
                VaultStatus(state: vaultState, cachedCount: state.entries.count, soonestExpiry: soonest),
                expiredSealer
            )
        }
        destroyed?.destroyKey()
        return status
    }

    private func isCachingActiveLocked(_ state: State) -> Bool {
        isCachingSupported && state.config.enabled && state.config.ttlSeconds > 0
    }

    private func isCurrentLocked(_ operation: VaultOperation, in state: State) -> Bool {
        operation.vaultID == vaultID && !operation.isCancelled && state.generation == operation.generation
    }

    private func pruneExpiredLocked(_ state: inout State, now: ContinuousClock.Instant) -> (any SecretSealer)? {
        state.entries = state.entries.filter { $0.value.expiresAt > now && !$0.value.operation.isCancelled }
        if state.entries.isEmpty, let active = state.sealer {
            state.sealer = nil
            return active
        }
        return nil
    }
}
