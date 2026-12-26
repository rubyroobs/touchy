import CryptoKit
import Foundation
import Testing
import TouchyCore
import os

@testable import TouchyPINVault

@Suite("TouchyPINVault")
struct PINVaultTests {
    private final class SealerTracker: Sendable {
        private let counts = OSAllocatedUnfairLock(initialState: (created: 0, destroyed: 0))

        func recordCreate() {
            counts.withLock { $0.created += 1 }
        }

        func recordDestroy() {
            counts.withLock { $0.destroyed += 1 }
        }

        func snapshot() -> (created: Int, destroyed: Int) {
            counts.withLock { $0 }
        }
    }

    private actor AsyncGate {
        private var enteredContinuation: CheckedContinuation<Void, Never>?
        private var hasEntered = false
        private var releaseContinuation: CheckedContinuation<Void, Never>?
        private var isReleased = false

        func waitUntilEntered() async {
            if hasEntered { return }
            await withCheckedContinuation { continuation in
                enteredContinuation = continuation
            }
        }

        func enterAndWaitForRelease() async {
            hasEntered = true
            enteredContinuation?.resume()
            enteredContinuation = nil
            if isReleased { return }
            await withCheckedContinuation { continuation in
                releaseContinuation = continuation
            }
        }

        func release() {
            isReleased = true
            releaseContinuation?.resume()
            releaseContinuation = nil
        }
    }

    private final class TestAESSealer: SecretSealer, @unchecked Sendable {
        typealias Authenticator = @Sendable (String) async throws -> Void

        private let keyLock: OSAllocatedUnfairLock<SymmetricKey?>
        private let requireUserPresence: Bool
        private let authenticator: Authenticator?
        private let tracker: SealerTracker?
        private let gate: AsyncGate?

        init(
            requireUserPresence: Bool,
            tracker: SealerTracker? = nil,
            gate: AsyncGate? = nil,
            authenticator: Authenticator? = nil
        ) {
            self.keyLock = OSAllocatedUnfairLock(initialState: SymmetricKey(size: .bits256))
            self.requireUserPresence = requireUserPresence
            self.tracker = tracker
            self.gate = gate
            self.authenticator = authenticator
            tracker?.recordCreate()
        }

        func seal(_ secret: borrowing SecretBytes) throws -> Data {
            let activeKey: SymmetricKey = try keyLock.withLock { key in
                guard let key else {
                    throw VaultError.sealerUnavailable("Test sealer key has been destroyed.")
                }
                return key
            }
            do {
                let box = try secret.withUnsafeBytes { raw in
                    try AES.GCM.seal(raw, using: activeKey)
                }
                guard let combined = box.combined else {
                    throw VaultError.encryptionFailed("AES-GCM failed to produce combined ciphertext.")
                }
                return combined
            } catch let error as VaultError {
                throw error
            } catch {
                throw VaultError.encryptionFailed(error.localizedDescription)
            }
        }

        func unseal(_ ciphertext: Data, reason: String) async throws -> SecretBytes {
            if let gate {
                await gate.enterAndWaitForRelease()
            }
            if requireUserPresence, let authenticator {
                try await authenticator(reason)
            }
            let activeKey: SymmetricKey = try keyLock.withLock { key in
                guard let key else {
                    throw VaultError.sealerUnavailable("Test sealer key has been destroyed.")
                }
                return key
            }
            do {
                let box = try AES.GCM.SealedBox(combined: ciphertext)
                var plaintext = try AES.GCM.open(box, using: activeKey)
                defer { SecretBytes.zeroize(&plaintext) }
                return SecretBytes(copying: plaintext)
            } catch let error as VaultError {
                throw error
            } catch {
                throw VaultError.decryptionFailed(error.localizedDescription)
            }
        }

        func destroyKey() {
            let hadKey = keyLock.withLock { key -> Bool in
                let active = key != nil
                key = nil
                return active
            }
            if hadKey {
                tracker?.recordDestroy()
            }
        }
    }

    private static func testSealerFactory() -> @Sendable (Bool) throws -> any SecretSealer {
        { requiresPresence in TestAESSealer(requireUserPresence: requiresPresence, authenticator: { _ in }) }
    }

    private final class UncheckedHolder<T>: @unchecked Sendable {
        var value: T?
    }

    @Test("PINVault disables caching and never creates a sealer when Secure Enclave is unavailable")
    func pinVaultUnavailableWithoutSecureEnclave() async throws {
        let factoryCalls = OSAllocatedUnfairLock(initialState: 0)
        let vault = PINVault(
            config: CacheConfig(enabled: true, ttlSeconds: 60),
            isCachingSupported: false
        ) { requiresPresence in
            factoryCalls.withLock { $0 += 1 }
            return TestAESSealer(requireUserPresence: requiresPresence)
        }

        let key = PINCacheKey(deviceID: "1050:0407:1111", promptKey: "fido:default")
        try vault.store(SecretBytes(utf8: "654321"), for: key, operation: vault.beginOperation())

        #expect(factoryCalls.withLock { $0 } == 0)
        let status = vault.status()
        #expect(status.cachedCount == 0)
        #expect(status.soonestExpiry == nil)
        #expect(status.state == .unavailable)

        let retrieved = try await vault.retrieve(for: key, reason: "SSH authentication")
        let isNil = retrieved == nil
        #expect(isNil)
    }

    @Test("PINVault propagates sealerUnavailable without falling back when Secure Enclave key creation fails")
    func pinVaultDoesNotFallbackWhenSealerCreationFails() throws {
        let vault = PINVault(
            config: CacheConfig(enabled: true, ttlSeconds: 60),
            isCachingSupported: true
        ) { _ in
            throw VaultError.sealerUnavailable("Secure Enclave is not available on this Mac.")
        }

        let key = PINCacheKey(deviceID: "1050:0407:1111", promptKey: "fido:default")
        #expect {
            try vault.store(SecretBytes(utf8: "654321"), for: key, operation: vault.beginOperation())
        } throws: { error in
            if case VaultError.sealerUnavailable = error { return true }
            return false
        }
        #expect(vault.status().cachedCount == 0)
    }

    @Test("PINVault stores and retrieves secrets and reports status")
    func pinVaultStoreAndRetrieve() async throws {
        let config = CacheConfig(enabled: true, ttlSeconds: 60)
        let vault = PINVault(config: config, isCachingSupported: true, sealerFactory: Self.testSealerFactory())

        let key = PINCacheKey(deviceID: "1050:0407:1111", promptKey: "fido:default")
        let secret = SecretBytes(utf8: "654321")

        try vault.store(secret, for: key, operation: vault.beginOperation())

        let status = vault.status()
        #expect(status.cachedCount == 1)
        #expect(status.soonestExpiry != nil)
        #expect(status.state == .active)

        let retrieved = try await vault.retrieve(for: key, reason: "SSH authentication")
        let retrievedMatches: Bool
        if let retrieved {
            retrievedMatches = retrieved.constantTimeEquals(secret)
        } else {
            retrievedMatches = false
        }
        #expect(retrievedMatches)

        let missingKey = PINCacheKey(deviceID: "1050:0407:9999", promptKey: "fido:default")
        let missing = try await vault.retrieve(for: missingKey, reason: "SSH authentication")
        let isMissing = (missing == nil)
        #expect(isMissing)
    }

    @Test("Cached PINs require fresh authentication on every retrieval when requireTouchID is true")
    func pinVaultAlwaysAuthenticatesWhenRequired() async throws {
        let authCalls = OSAllocatedUnfairLock(initialState: 0)
        let vault = PINVault(config: CacheConfig(requireTouchID: true), isCachingSupported: true) { requiresPresence in
            #expect(requiresPresence)
            return TestAESSealer(requireUserPresence: requiresPresence) { reason in
                authCalls.withLock { $0 += 1 }
                if reason == "cancel" { throw VaultError.authenticationCancelled }
            }
        }
        let key = PINCacheKey(deviceID: "device", promptKey: "fido:key")
        let pin = SecretBytes(utf8: "778899")
        try vault.store(pin, for: key, operation: vault.beginOperation())
        #expect(authCalls.withLock { $0 } == 0)

        for attempt in 1...3 {
            let hit = try await vault.retrieve(for: key, reason: "SSH request")
            let matches = hit?.constantTimeEquals(pin) ?? false
            #expect(matches)
            #expect(authCalls.withLock { $0 } == attempt)
        }
        await #expect(throws: VaultError.authenticationCancelled) {
            _ = try await vault.retrieve(for: key, reason: "cancel")
        }
        #expect(authCalls.withLock { $0 } == 4)
        let hit = try await vault.retrieve(for: key, reason: "background request")
        let matches = hit?.constantTimeEquals(pin) ?? false
        #expect(matches)
        #expect(authCalls.withLock { $0 } == 5)
    }

    @Test("Cached PINs release without Touch ID when requireTouchID is false and wipe when toggled")
    func pinVaultSilentByDefaultAndWipesOnAuthToggle() async throws {
        let tracker = SealerTracker()
        let vault = PINVault(config: CacheConfig(requireTouchID: false), isCachingSupported: true) { requiresPresence in
            TestAESSealer(requireUserPresence: requiresPresence, tracker: tracker, authenticator: { _ in })
        }
        let key = PINCacheKey(deviceID: "device", promptKey: "fido:key")
        let pin = SecretBytes(utf8: "112233")
        try vault.store(pin, for: key, operation: vault.beginOperation())

        let hit = try await vault.retrieve(for: key, reason: "SSH request")
        let matches = hit?.constantTimeEquals(pin) ?? false
        #expect(matches)
        #expect(tracker.snapshot().created == 1)
        #expect(tracker.snapshot().destroyed == 0)

        vault.updateConfig(CacheConfig(requireTouchID: true))
        #expect(tracker.snapshot().destroyed == 1)
        #expect(vault.status().cachedCount == 0)
    }

    @Test(
        "Late verification cannot store after cancellation, wiping, unplug or a policy change",
        arguments: ["cancel", "wipe", "unplug", "policy", "disable"])
    func rejectsStaleVerification(event: String) async throws {
        let vault = PINVault(config: .init(), isCachingSupported: true, sealerFactory: Self.testSealerFactory())
        let operation = vault.beginOperation()
        let key = PINCacheKey(deviceID: "device", promptKey: "fido:key")
        let verification = AsyncGate()
        let pending = Task {
            await verification.enterAndWaitForRelease()
            do {
                try vault.store(SecretBytes(utf8: "verified-pin"), for: key, operation: operation)
                return false
            } catch VaultError.operationInvalidated {
                return true
            }
        }
        await verification.waitUntilEntered()
        switch event {
        case "cancel": operation.cancel()
        case "wipe": vault.wipeAll()
        case "unplug": vault.evict(deviceID: key.deviceID)
        case "policy":
            var config = AppConfig.default
            config.askpass.confirmUnknownCallers = false
            vault.updateConfig(config.cache, accessPolicy: PINCacheAccessPolicy(config: config))
        default: vault.updateConfig(CacheConfig(enabled: false))
        }
        await verification.release()
        #expect(try await pending.value)
        #expect(vault.status().cachedCount == 0)

        vault.updateConfig(.init(), accessPolicy: PINCacheAccessPolicy())
        try vault.store(SecretBytes(utf8: "new-pin"), for: key, operation: vault.beginOperation())
        let hit = try await vault.retrieve(for: key, reason: "fresh request")
        let matches = hit?.constantTimeEquals(SecretBytes(utf8: "new-pin")) ?? false
        #expect(matches)
    }

    @Test("Cancellation revokes a completed store without removing another request's entry")
    func cancellationRacingStore() async throws {
        let vault = PINVault(config: .init(), isCachingSupported: true, sealerFactory: Self.testSealerFactory())
        let first = PINCacheKey(deviceID: "one", promptKey: "key")
        let second = PINCacheKey(deviceID: "two", promptKey: "key")
        let operation = vault.beginOperation()
        try vault.store(SecretBytes(utf8: "cancelled-pin"), for: first, operation: operation)
        try vault.store(SecretBytes(utf8: "retained-pin"), for: second, operation: vault.beginOperation())
        operation.cancel()
        let cancelled = try await vault.retrieve(for: first, reason: "must not release")
        let wasCancelled = cancelled == nil
        #expect(wasCancelled)
        let retained = try await vault.retrieve(for: second, reason: "legitimate request")
        let matches = retained?.constantTimeEquals(SecretBytes(utf8: "retained-pin")) ?? false
        #expect(matches)
        #expect(vault.status().cachedCount == 1)
    }

    @Test(
        "Caller and device policy edits revoke existing entries and pending writes",
        arguments: [
            "[askpass]\ntrusted_callers = [\"/bin/sleep\"]",
            "[askpass]\nconfirm_unknown_callers = false",
            "[devices.preferences]\nkey = \"different-device\"",
        ])
    func authorizationPolicyReload(toml: String) async throws {
        let vault = PINVault(
            config: AppConfig.default.cache,
            isCachingSupported: true,
            sealerFactory: Self.testSealerFactory()
        )
        let key = PINCacheKey(deviceID: "device", promptKey: "key")
        let operation = vault.beginOperation()
        try vault.store(SecretBytes(utf8: "old-pin"), for: key, operation: operation)
        let changed = try AppConfig.parse(toml: toml)
        #expect(changed.cache == AppConfig.default.cache)
        vault.updateConfig(changed.cache, accessPolicy: PINCacheAccessPolicy(config: changed))
        #expect(!vault.isCurrent(operation))
        #expect(vault.status().cachedCount == 0)
        let old = try await vault.retrieve(for: key, reason: "newly trusted caller")
        let wasWiped = old == nil
        #expect(wasWiped)
        #expect(throws: VaultError.operationInvalidated) {
            try vault.store(SecretBytes(utf8: "old-pin"), for: key, operation: operation)
        }
    }

    @Test("Cosmetic device alias edits preserve cached PINs and active operations")
    func cosmeticAliasEditPreservesCache() async throws {
        let vault = PINVault(
            config: AppConfig.default.cache,
            isCachingSupported: true,
            sealerFactory: Self.testSealerFactory()
        )
        let key = PINCacheKey(deviceID: "device", promptKey: "key")
        let operation = vault.beginOperation()
        try vault.store(SecretBytes(utf8: "kept-pin"), for: key, operation: operation)

        var renamed = AppConfig.default
        renamed.devices.aliases["device"] = "Work YubiKey"
        vault.updateConfig(renamed.cache, accessPolicy: PINCacheAccessPolicy(config: renamed))

        #expect(vault.isCurrent(operation))
        #expect(vault.status().cachedCount == 1)
        let hit = try await vault.retrieve(for: key, reason: "still cached")
        let matches = hit?.constantTimeEquals(SecretBytes(utf8: "kept-pin")) ?? false
        #expect(matches)
    }

    @Test("Unchanged enabled and disabled configurations preserve current requests")
    func unchangedPolicyKeepsRequest() throws {
        for config in [CacheConfig(), CacheConfig(enabled: false), CacheConfig(ttlSeconds: 0)] {
            let vault = PINVault(config: config, isCachingSupported: true, sealerFactory: Self.testSealerFactory())
            let operation = vault.beginOperation()
            vault.updateConfig(config, accessPolicy: PINCacheAccessPolicy())
            #expect(vault.isCurrent(operation))
        }
        let vault = PINVault(config: .init(), isCachingSupported: true, sealerFactory: Self.testSealerFactory())
        let key = PINCacheKey(deviceID: "device", promptKey: "key")
        let operation = vault.beginOperation()
        try vault.store(SecretBytes(utf8: "pin"), for: key, operation: operation)
        vault.updateConfig(.init(), accessPolicy: PINCacheAccessPolicy())
        #expect(vault.isCurrent(operation))
        #expect(vault.status().cachedCount == 1)
    }

    @Test("A store permit cannot be reused in another vault")
    func rejectsForeignOperation() {
        let first = PINVault(config: .init(), isCachingSupported: true, sealerFactory: Self.testSealerFactory())
        let second = PINVault(config: .init(), isCachingSupported: true, sealerFactory: Self.testSealerFactory())
        let key = PINCacheKey(deviceID: "device", promptKey: "key")
        #expect(throws: VaultError.operationInvalidated) {
            try second.store(SecretBytes(utf8: "pin"), for: key, operation: first.beginOperation())
        }
    }

    @Test("Sealer creation cannot re-register a key after synchronous wipeAll")
    func wipeDuringSealerCreation() {
        let holder = UncheckedHolder<PINVault>()
        let tracker = SealerTracker()
        let vault = PINVault(config: .init(), isCachingSupported: true) { requirePresence in
            let sealer = TestAESSealer(requireUserPresence: requirePresence, tracker: tracker, authenticator: { _ in })
            holder.value?.wipeAll()
            return sealer
        }
        holder.value = vault
        let key = PINCacheKey(deviceID: "device", promptKey: "key")
        #expect(throws: VaultError.operationInvalidated) {
            try vault.store(SecretBytes(utf8: "pin"), for: key, operation: vault.beginOperation())
        }
        #expect(tracker.snapshot().destroyed == 1)
        #expect(vault.status().cachedCount == 0)
    }

    @Test("PINVault expires entries after TTL and destroys sealer when empty")
    func pinVaultTTLExpiry() async throws {
        let tracker = SealerTracker()
        let config = CacheConfig(enabled: true, ttlSeconds: 1)
        let vault = PINVault(config: config, isCachingSupported: true) { requirePresence in
            TestAESSealer(requireUserPresence: requirePresence, tracker: tracker, authenticator: { _ in })
        }

        let key = PINCacheKey(deviceID: "1050:0407:1111", promptKey: "fido:default")
        let secret = SecretBytes(utf8: "112233")
        try vault.store(secret, for: key, operation: vault.beginOperation())

        #expect(vault.status().cachedCount == 1)

        try await Task.sleep(for: .milliseconds(1_150))

        let expired = try await vault.retrieve(for: key, reason: "SSH authentication")
        let wasExpired = (expired == nil)
        #expect(wasExpired)
        #expect(vault.status().cachedCount == 0)
        #expect(tracker.snapshot().destroyed == 1)
    }

    @Test("PINVault evicts per-device entries and destroys sealer when empty")
    func pinVaultPerDeviceEviction() async throws {
        let tracker = SealerTracker()
        let config = CacheConfig(enabled: true, ttlSeconds: 60)
        let vault = PINVault(config: config, isCachingSupported: true) { requirePresence in
            TestAESSealer(requireUserPresence: requirePresence, tracker: tracker, authenticator: { _ in })
        }

        let dev1KeyA = PINCacheKey(deviceID: "dev-1", promptKey: "fido:keyA")
        let dev1KeyB = PINCacheKey(deviceID: "dev-1", promptKey: "fido:keyB")
        let dev2KeyA = PINCacheKey(deviceID: "dev-2", promptKey: "fido:keyA")

        let pin1 = SecretBytes(utf8: "111111")
        let pin2 = SecretBytes(utf8: "222222")
        let pin3 = SecretBytes(utf8: "333333")

        try vault.store(pin1, for: dev1KeyA, operation: vault.beginOperation())
        try vault.store(pin2, for: dev1KeyB, operation: vault.beginOperation())
        try vault.store(pin3, for: dev2KeyA, operation: vault.beginOperation())
        #expect(vault.status().cachedCount == 3)

        vault.evict(deviceID: "dev-1")
        #expect(vault.status().cachedCount == 1)
        #expect(tracker.snapshot().destroyed == 0)

        let evictedA = try await vault.retrieve(for: dev1KeyA, reason: "test")
        let evictedB = try await vault.retrieve(for: dev1KeyB, reason: "test")
        let remaining = try await vault.retrieve(for: dev2KeyA, reason: "test")

        let isEvictedA = (evictedA == nil)
        let isEvictedB = (evictedB == nil)
        #expect(isEvictedA)
        #expect(isEvictedB)
        let remainingMatches = remaining?.constantTimeEquals(pin3) ?? false
        #expect(remainingMatches)

        vault.evict(deviceID: "dev-2")
        #expect(vault.status().cachedCount == 0)
        #expect(tracker.snapshot().destroyed == 1)
    }

    @Test("PINVault wipeAll clears entries, destroys sealer key synchronously, and recreates sealer on next store")
    func pinVaultWipeAllDestroysSealer() async throws {
        let tracker = SealerTracker()
        let config = CacheConfig(enabled: true, ttlSeconds: 60)
        let vault = PINVault(config: config, isCachingSupported: true) { requirePresence in
            TestAESSealer(requireUserPresence: requirePresence, tracker: tracker, authenticator: { _ in })
        }

        let key = PINCacheKey(deviceID: "dev-1", promptKey: "fido:default")
        let pin = SecretBytes(utf8: "998877")

        try vault.store(pin, for: key, operation: vault.beginOperation())
        #expect(tracker.snapshot().created == 1)
        #expect(tracker.snapshot().destroyed == 0)

        vault.wipeAll()
        #expect(tracker.snapshot().destroyed == 1)
        #expect(vault.status().cachedCount == 0)
        #expect(vault.status().state == .empty)

        let afterWipe = try await vault.retrieve(for: key, reason: "test")
        let isAfterWipeNil = (afterWipe == nil)
        #expect(isAfterWipeNil)

        try vault.store(pin, for: key, operation: vault.beginOperation())
        #expect(tracker.snapshot().created == 2)
        let afterReStore = try await vault.retrieve(for: key, reason: "test")
        let matchesAfterReStore = afterReStore?.constantTimeEquals(pin) ?? false
        #expect(matchesAfterReStore)
    }

    @Test("PINVault does not block wipeAll during async unseal and discards secret if generation changed (V9)")
    func pinVaultWipeGenerationRaceDuringAsyncUnseal() async throws {
        let gate = AsyncGate()
        let config = CacheConfig(enabled: true, ttlSeconds: 60)
        let vault = PINVault(config: config, isCachingSupported: true) { _ in
            TestAESSealer(requireUserPresence: false, gate: gate)
        }

        let key = PINCacheKey(deviceID: "dev-1", promptKey: "fido:keyA")
        try vault.store(SecretBytes(utf8: "424242"), for: key, operation: vault.beginOperation())

        let retrieveTask = Task {
            let result = try await vault.retrieve(for: key, reason: "Touch ID")
            return result != nil
        }

        await gate.waitUntilEntered()

        vault.wipeAll()
        #expect(vault.status().cachedCount == 0)

        await gate.release()
        let gotSecret = try await retrieveTask.value
        #expect(!gotSecret)
    }

    @Test("PINVault is a no-op when caching is disabled or TTL is zero")
    func pinVaultDisabledConfig() async throws {
        let disabledVault = PINVault(
            config: CacheConfig(enabled: false, ttlSeconds: 60),
            isCachingSupported: true,
            sealerFactory: Self.testSealerFactory()
        )
        let zeroTTLVault = PINVault(
            config: CacheConfig(enabled: true, ttlSeconds: 0),
            isCachingSupported: true,
            sealerFactory: Self.testSealerFactory()
        )

        let key = PINCacheKey(deviceID: "dev-1", promptKey: "fido:default")
        let pin = SecretBytes(utf8: "123456")

        try disabledVault.store(pin, for: key, operation: disabledVault.beginOperation())
        try zeroTTLVault.store(pin, for: key, operation: zeroTTLVault.beginOperation())

        #expect(disabledVault.status().cachedCount == 0)
        #expect(disabledVault.status().state == .disabled)
        #expect(zeroTTLVault.status().cachedCount == 0)
        #expect(zeroTTLVault.status().state == .disabled)

        let r1 = try await disabledVault.retrieve(for: key, reason: "test")
        let r2 = try await zeroTTLVault.retrieve(for: key, reason: "test")
        let allNil = (r1 == nil) && (r2 == nil)
        #expect(allNil)
    }

    @Test("PINVault wipes entries when updateConfig disables cache")
    func pinVaultDisableWipe() async throws {
        let vault = PINVault(config: CacheConfig(enabled: true, ttlSeconds: 60), isCachingSupported: true) { _ in
            TestAESSealer(requireUserPresence: true, authenticator: { _ in })
        }

        let key = PINCacheKey(deviceID: "dev-1", promptKey: "fido:default")
        let pin = SecretBytes(utf8: "445566")

        try vault.store(pin, for: key, operation: vault.beginOperation())
        #expect(vault.status().cachedCount == 1)

        vault.updateConfig(CacheConfig(enabled: false, ttlSeconds: 60))
        #expect(vault.status().cachedCount == 0)

        let afterDisable = try await vault.retrieve(for: key, reason: "test")
        let wasWiped = (afterDisable == nil)
        #expect(wasWiped)
    }

    @Test("SecureEnclaveSealer seals, unseals, rejects tampering, and destroys key on supported Macs")
    func secureEnclaveSealerLifecycle() async throws {
        guard SecureEnclaveSealer.isSupported else { return }
        let sealer: SecureEnclaveSealer
        do {
            sealer = try SecureEnclaveSealer(requireUserPresence: false)
        } catch VaultError.sealerUnavailable(let detail)
            where detail.contains("-25308") || detail.localizedCaseInsensitiveContains("interaction is not allowed")
        {
            return
        }

        let original = SecretBytes(utf8: "246810")
        let ciphertext = try sealer.seal(original)
        #expect(!ciphertext.isEmpty)

        let unsealed = try await sealer.unseal(ciphertext, reason: "test")
        let matches = unsealed.constantTimeEquals(original)
        #expect(matches)

        var tampered = ciphertext
        tampered[tampered.count - 1] ^= 0xFF
        await #expect {
            _ = try await sealer.unseal(tampered, reason: "test")
        } throws: { error in
            if case VaultError.decryptionFailed = error { return true }
            return false
        }

        sealer.destroyKey()
        await #expect {
            _ = try await sealer.unseal(ciphertext, reason: "test")
        } throws: { error in
            if case VaultError.sealerUnavailable = error { return true }
            return false
        }
    }
}
