import CryptoKit
import Foundation
import LocalAuthentication
import Security
import TouchyCore
import os

final class SecureEnclaveSealer: SecretSealer {
    private static let ephemeralPublicKeyByteCount = 65
    private static let hkdfSharedInfo = Data("touchy.TouchyPINVault.SecureEnclave.ECIES.v1".utf8)

    private struct UncheckedBox<Value>: @unchecked Sendable {
        let value: Value
    }

    private struct KeyState: @unchecked Sendable {
        let directPrivateKey: CryptoKit.SecureEnclave.P256.KeyAgreement.PrivateKey?
        let keyDataRepresentation: Data
        let publicKey: P256.KeyAgreement.PublicKey
        let accessControl: SecAccessControl
    }

    private let keyState: OSAllocatedUnfairLock<KeyState?>
    private let requireUserPresence: Bool

    static var isSupported: Bool { CryptoKit.SecureEnclave.isAvailable }

    init(requireUserPresence: Bool) throws {
        guard Self.isSupported else {
            throw VaultError.sealerUnavailable("Secure Enclave is not available on this Mac.")
        }

        let flags: SecAccessControlCreateFlags =
            requireUserPresence ? [.privateKeyUsage, .userPresence] : [.privateKeyUsage]
        var accessError: Unmanaged<CFError>?
        guard
            let accessControl = SecAccessControlCreateWithFlags(
                kCFAllocatorDefault,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                flags,
                &accessError
            )
        else {
            let detail = accessError?.takeRetainedValue().localizedDescription ?? "failed to create access control"
            throw VaultError.sealerUnavailable(detail)
        }

        let privateKey: CryptoKit.SecureEnclave.P256.KeyAgreement.PrivateKey
        do {
            privateKey = try CryptoKit.SecureEnclave.P256.KeyAgreement.PrivateKey(
                accessControl: accessControl
            )
        } catch {
            throw VaultError.sealerUnavailable(error.localizedDescription)
        }

        self.requireUserPresence = requireUserPresence
        self.keyState = OSAllocatedUnfairLock(
            initialState: KeyState(
                directPrivateKey: requireUserPresence ? nil : privateKey,
                keyDataRepresentation: requireUserPresence ? privateKey.dataRepresentation : Data(),
                publicKey: privateKey.publicKey,
                accessControl: accessControl
            )
        )
    }

    deinit {
        destroyKey()
    }

    func seal(_ secret: borrowing SecretBytes) throws -> Data {
        let sePublicKey = try keyState.withLock { state -> P256.KeyAgreement.PublicKey in
            guard let state else {
                throw VaultError.sealerUnavailable("Secure Enclave key has been destroyed.")
            }
            return state.publicKey
        }

        do {
            let ephemeral = P256.KeyAgreement.PrivateKey()
            let ephemeralPubX963 = ephemeral.publicKey.x963Representation
            guard ephemeralPubX963.count == Self.ephemeralPublicKeyByteCount else {
                throw VaultError.encryptionFailed("Unexpected ephemeral public key size.")
            }

            let sharedSecret = try ephemeral.sharedSecretFromKeyAgreement(with: sePublicKey)
            let symmetricKey = sharedSecret.hkdfDerivedSymmetricKey(
                using: SHA256.self,
                salt: ephemeralPubX963,
                sharedInfo: Self.hkdfSharedInfo,
                outputByteCount: 32
            )

            let sealedBox = try secret.withUnsafeBytes { raw in
                try AES.GCM.seal(raw, using: symmetricKey)
            }
            guard let combined = sealedBox.combined else {
                throw VaultError.encryptionFailed("AES-GCM failed to produce combined ciphertext.")
            }

            var output = Data(capacity: ephemeralPubX963.count + combined.count)
            output.append(ephemeralPubX963)
            output.append(combined)
            return output
        } catch let error as VaultError {
            throw error
        } catch {
            throw VaultError.encryptionFailed(error.localizedDescription)
        }
    }

    func unseal(_ ciphertext: Data, reason: String) async throws -> SecretBytes {
        guard ciphertext.count > Self.ephemeralPublicKeyByteCount else {
            throw VaultError.decryptionFailed("Ciphertext is truncated.")
        }

        let snapshot = try snapshotKeyStateForUnseal()
        let ephemeralPubData = ciphertext.prefix(Self.ephemeralPublicKeyByteCount)
        let sealedBoxData = ciphertext.dropFirst(Self.ephemeralPublicKeyByteCount)

        if !requireUserPresence {
            guard let directPrivateKey = snapshot.directPrivateKey else {
                throw VaultError.sealerUnavailable("Secure Enclave key has been destroyed.")
            }
            return try Self.decrypt(
                privateKey: directPrivateKey,
                ephemeralPubData: ephemeralPubData,
                sealedBoxData: sealedBoxData
            )
        }

        let effectiveReason = reason.isEmpty ? L10n.Auth.cachedPinReason : reason
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedReason = effectiveReason
        defer { context.invalidate() }

        try await Self.evaluateUserPresence(
            context: context,
            accessControl: snapshot.accessControl,
            reason: effectiveReason
        )

        guard isKeyActive() else {
            throw VaultError.sealerUnavailable("Secure Enclave key was destroyed during authentication.")
        }

        do {
            let privateKey = try CryptoKit.SecureEnclave.P256.KeyAgreement.PrivateKey(
                dataRepresentation: snapshot.keyDataRepresentation,
                authenticationContext: context
            )
            return try Self.decrypt(
                privateKey: privateKey,
                ephemeralPubData: ephemeralPubData,
                sealedBoxData: sealedBoxData
            )
        } catch let error as VaultError {
            throw error
        } catch {
            throw Self.mapDecryptionError(error)
        }
    }

    func destroyKey() {
        keyState.withLock { $0 = nil }
    }

    private static func decrypt(
        privateKey: CryptoKit.SecureEnclave.P256.KeyAgreement.PrivateKey,
        ephemeralPubData: Data.SubSequence,
        sealedBoxData: Data.SubSequence
    ) throws -> SecretBytes {
        do {
            let ephemeralPublicKey = try P256.KeyAgreement.PublicKey(x963Representation: ephemeralPubData)
            let sharedSecret = try privateKey.sharedSecretFromKeyAgreement(with: ephemeralPublicKey)
            let symmetricKey = sharedSecret.hkdfDerivedSymmetricKey(
                using: SHA256.self,
                salt: ephemeralPubData,
                sharedInfo: Self.hkdfSharedInfo,
                outputByteCount: 32
            )

            let sealedBox = try AES.GCM.SealedBox(combined: sealedBoxData)
            var plaintext = try AES.GCM.open(sealedBox, using: symmetricKey)
            defer { SecretBytes.zeroize(&plaintext) }
            return SecretBytes(copying: plaintext)
        } catch let error as VaultError {
            throw error
        } catch {
            throw mapDecryptionError(error)
        }
    }

    private func snapshotKeyStateForUnseal() throws -> KeyState {
        try keyState.withLock { state in
            guard let state else {
                throw VaultError.sealerUnavailable("Secure Enclave key has been destroyed.")
            }
            return state
        }
    }

    private func isKeyActive() -> Bool {
        keyState.withLock { $0 != nil }
    }

    private static func evaluateUserPresence(
        context: LAContext,
        accessControl: SecAccessControl,
        reason: String
    ) async throws {
        let contextBox = UncheckedBox(value: context)
        let accessControlBox = UncheckedBox(value: accessControl)

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            contextBox.value.evaluateAccessControl(
                accessControlBox.value,
                operation: .useKeyKeyExchange,
                localizedReason: reason
            ) { success, error in
                if success {
                    continuation.resume()
                } else {
                    let mapped = mapAuthenticationError(
                        error ?? VaultError.authenticationFailed("User presence evaluation failed.")
                    )
                    continuation.resume(throwing: mapped)
                }
            }
        }
    }

    private static func mapAuthenticationError(_ error: any Error) -> VaultError {
        if let vaultError = error as? VaultError {
            return vaultError
        }
        let nsError = error as NSError
        if isCancellationNSError(nsError) {
            return .authenticationCancelled
        }
        return .authenticationFailed(nsError.localizedDescription)
    }

    private static func mapDecryptionError(_ error: any Error) -> VaultError {
        if let vaultError = error as? VaultError {
            return vaultError
        }
        let nsError = error as NSError
        if isCancellationNSError(nsError) {
            return .authenticationCancelled
        }
        if nsError.domain == LAErrorDomain {
            return .authenticationFailed(nsError.localizedDescription)
        }
        return .decryptionFailed(nsError.localizedDescription)
    }

    private static func isCancellationNSError(_ nsError: NSError) -> Bool {
        if nsError.domain == LAErrorDomain {
            switch LAError.Code(rawValue: nsError.code) {
            case .userCancel, .appCancel, .systemCancel:
                return true
            default:
                break
            }
        }
        if nsError.domain == NSOSStatusErrorDomain && nsError.code == Int(errSecUserCanceled) {
            return true
        }
        if let underlying = nsError.userInfo[NSUnderlyingErrorKey] as? NSError {
            return isCancellationNSError(underlying)
        }
        return false
    }
}
