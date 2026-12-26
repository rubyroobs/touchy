import Foundation
import TouchyCore

protocol SecretSealer: Sendable {
    func seal(_ secret: borrowing SecretBytes) throws -> Data
    func unseal(_ ciphertext: Data, reason: String) async throws -> SecretBytes
    func destroyKey()
}

public enum VaultError: Error, Equatable, LocalizedError, Sendable {
    case sealerUnavailable(String)
    case encryptionFailed(String)
    case decryptionFailed(String)
    case authenticationCancelled
    case authenticationFailed(String)
    case operationInvalidated

    public var errorDescription: String? {
        switch self {
        case .sealerUnavailable(let detail):
            return "PIN vault sealer is unavailable: \(detail)"
        case .encryptionFailed(let detail):
            return "Failed to seal secret: \(detail)"
        case .decryptionFailed(let detail):
            return "Failed to unseal secret: \(detail)"
        case .authenticationCancelled:
            return "Authentication was cancelled."
        case .authenticationFailed(let detail):
            return "Authentication failed: \(detail)"
        case .operationInvalidated:
            return "The PIN request was cancelled or its authorization changed."
        }
    }
}
