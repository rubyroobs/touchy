import CommonCrypto
import CryptoKit
import Darwin
import Foundation
import TouchyCore

public enum CTAP2Status: UInt8, Equatable, Sendable {
    case ok = 0x00
    case invalidCommand = 0x01
    case invalidParameter = 0x02
    case missingParameter = 0x14
    case invalidSubcommand = 0x27
    case unsupportedOption = 0x2B
    case invalidOption = 0x2C
    case pinInvalid = 0x31
    case pinAuthBlocked = 0x32
    case pinAuthInvalid = 0x33
    case pinBlocked = 0x34
    case pinNotSet = 0x35
    case pinRequired = 0x36
    case pinPolicyViolation = 0x37
    case unauthorizedPermission = 0x40
}

public enum CTAP2Error: Error, Equatable, LocalizedError, Sendable {
    case statusError(UInt8)
    case malformedResponse(String)
    case unsupportedProtocol([UInt8])
    case cryptoError(String)

    public var errorDescription: String? {
        switch self {
        case .statusError(let status):
            return String(format: "CTAP2 authenticator returned status 0x%02x.", status)
        case .malformedResponse(let detail):
            return "Malformed CTAP2 response: \(detail)"
        case .unsupportedProtocol(let protocols):
            return "No supported PIN/UV auth protocol in \(protocols)."
        case .cryptoError(let detail):
            return "CTAP2 cryptographic failure: \(detail)"
        }
    }
}

public struct CTAP2AuthenticatorInfo: Equatable, Sendable {
    public let aaguidHex: String?
    public let clientPinSet: Bool?
    public let pinUvAuthProtocols: [UInt8]
    public let minPinLength: Int

    public init(
        aaguidHex: String?,
        clientPinSet: Bool?,
        pinUvAuthProtocols: [UInt8],
        minPinLength: Int = 4
    ) {
        self.aaguidHex = aaguidHex
        self.clientPinSet = clientPinSet
        self.pinUvAuthProtocols = pinUvAuthProtocols
        self.minPinLength = minPinLength
    }
}

public enum PINVerificationResult: Equatable, Sendable {
    case verified
    case invalidPin(retriesRemaining: Int?)
    case invalidPinLength(min: Int, max: Int)
    case pinAuthBlocked
    case pinBlocked
    case pinNotSet
    case transportError(String)
}

public protocol CTAPTransport: Sendable {
    func sendCTAP2Command(_ command: UInt8, cborPayload: Data) throws -> (status: UInt8, payload: Data)
    func lockChannel(seconds: UInt8) throws
    func unlockChannel()
}

extension CTAPTransport {
    public func lockChannel(seconds: UInt8) throws {}
    public func unlockChannel() {}
}

public struct CTAP2Client: Sendable {
    private enum Command: UInt8 {
        case getInfo = 0x04
        case clientPIN = 0x06
    }

    private enum ClientPINSubCommand: UInt64 {
        case getPINRetries = 0x01
        case getKeyAgreement = 0x02
        case getPinToken = 0x05
        case getPinUvAuthTokenUsingPinWithPermissions = 0x09
    }

    private static let maxPinLength = 63
    private static let permissionGetAssertion: UInt64 = 0x02
    private static let defaultRPID = "ssh:"
    private static let aesKeyInfo = Data("CTAP2 AES key".utf8)
    private static let hexDigits: [UInt8] = Array("0123456789abcdef".utf8)

    private let transport: any CTAPTransport

    public init(transport: any CTAPTransport) {
        self.transport = transport
    }

    public func getInfo() throws -> CTAP2AuthenticatorInfo {
        let response = try transport.sendCTAP2Command(Command.getInfo.rawValue, cborPayload: Data())
        guard response.status == CTAP2Status.ok.rawValue else {
            throw CTAP2Error.statusError(response.status)
        }
        let decoded = try CBORCodec.decode(response.payload)
        guard case .map = decoded else {
            throw CTAP2Error.malformedResponse("authenticatorGetInfo payload is not a CBOR map.")
        }

        let aaguidHex: String?
        if let aaguid = decoded.mapLookup(.unsignedInt(0x03))?.byteStringValue, !aaguid.isEmpty {
            aaguidHex = Self.hexEncode(aaguid)
        } else {
            aaguidHex = nil
        }

        let clientPinSet: Bool? =
            decoded.mapLookup(.unsignedInt(0x04))?.mapLookup(.textString("clientPin"))?.boolValue

        let pinUvAuthProtocols: [UInt8] =
            decoded.mapLookup(.unsignedInt(0x06))?.arrayValue?.compactMap { entry in
                guard let value = entry.uintValue, value <= UInt64(UInt8.max) else { return nil }
                return UInt8(value)
            } ?? []

        let minPinLength: Int
        if let rawMin = decoded.mapLookup(.unsignedInt(0x0D))?.uintValue, rawMin <= UInt64(Int.max) {
            minPinLength = Int(rawMin)
        } else {
            minPinLength = 4
        }

        return CTAP2AuthenticatorInfo(
            aaguidHex: aaguidHex,
            clientPinSet: clientPinSet,
            pinUvAuthProtocols: pinUvAuthProtocols,
            minPinLength: minPinLength
        )
    }

    public func getPinRetries(pinProtocol: UInt8) throws -> Int {
        let request = CBORCodec.encode(
            .map([
                (.unsignedInt(0x01), .unsignedInt(UInt64(pinProtocol))),
                (.unsignedInt(0x02), .unsignedInt(ClientPINSubCommand.getPINRetries.rawValue)),
            ])
        )
        let response = try transport.sendCTAP2Command(Command.clientPIN.rawValue, cborPayload: request)
        guard response.status == CTAP2Status.ok.rawValue else {
            throw CTAP2Error.statusError(response.status)
        }
        let decoded = try CBORCodec.decode(response.payload)
        guard let rawRetries = decoded.mapLookup(.unsignedInt(0x03))?.uintValue,
            rawRetries <= UInt64(Int.max)
        else {
            throw CTAP2Error.malformedResponse("Missing pinRetries (0x03) field.")
        }
        return Int(rawRetries)
    }

    public func verifyPin(_ pin: borrowing SecretBytes) -> PINVerificationResult {
        do {
            let info = try getInfo()
            guard info.clientPinSet == true else {
                return .pinNotSet
            }

            guard let codePointCount = Self.unicodeCodePointCount(pin),
                codePointCount >= info.minPinLength,
                pin.count <= Self.maxPinLength
            else {
                return .invalidPinLength(min: info.minPinLength, max: Self.maxPinLength)
            }

            let pinProtocol: UInt8
            if info.pinUvAuthProtocols.contains(2) {
                pinProtocol = 2
            } else if info.pinUvAuthProtocols.contains(1) || info.pinUvAuthProtocols.isEmpty {
                pinProtocol = 1
            } else {
                return .transportError(CTAP2Error.unsupportedProtocol(info.pinUvAuthProtocols).localizedDescription)
            }

            try? transport.lockChannel(seconds: 3)
            defer { transport.unlockChannel() }

            let retries: Int
            do {
                retries = try getPinRetries(pinProtocol: pinProtocol)
            } catch CTAP2Error.statusError(let status) {
                if let mapped = mapStatusError(status) {
                    return mapped
                }
                return .transportError(CTAP2Error.statusError(status).localizedDescription)
            }

            if retries == 0 {
                return .pinBlocked
            }

            var pinHash = computeSHA256(pin)
            defer { SecretBytes.zeroize(&pinHash) }
            var pinHashPrefix = Array(pinHash.prefix(16))
            defer { SecretBytes.zeroize(&pinHashPrefix) }

            let status: UInt8
            if pinProtocol == 2 {
                status = try submitPinProtocol2(pinHashPrefix: pinHashPrefix)
            } else {
                let authenticatorKey = try getKeyAgreement(pinProtocol: 1)
                let ephemeralKey = P256.KeyAgreement.PrivateKey()
                let platformCOSEKey = encodeCOSEPublicKey(ephemeralKey.publicKey)
                let sharedSecret = try ephemeralKey.sharedSecretFromKeyAgreement(with: authenticatorKey)
                status = try submitPinProtocol1(
                    sharedSecret: sharedSecret,
                    platformCOSEKey: platformCOSEKey,
                    pinHashPrefix: pinHashPrefix
                )
            }

            switch status {
            case CTAP2Status.ok.rawValue:
                return .verified
            case CTAP2Status.pinInvalid.rawValue:
                let remaining = try? getPinRetries(pinProtocol: pinProtocol)
                return .invalidPin(retriesRemaining: remaining)
            case CTAP2Status.pinAuthBlocked.rawValue:
                return .pinAuthBlocked
            case CTAP2Status.pinBlocked.rawValue:
                return .pinBlocked
            case CTAP2Status.pinNotSet.rawValue:
                return .pinNotSet
            default:
                return .transportError(CTAP2Error.statusError(status).localizedDescription)
            }
        } catch {
            return .transportError(error.localizedDescription)
        }
    }

    private func getKeyAgreement(pinProtocol: UInt8) throws -> P256.KeyAgreement.PublicKey {
        let request = CBORCodec.encode(
            .map([
                (.unsignedInt(0x01), .unsignedInt(UInt64(pinProtocol))),
                (.unsignedInt(0x02), .unsignedInt(ClientPINSubCommand.getKeyAgreement.rawValue)),
            ])
        )
        let response = try transport.sendCTAP2Command(Command.clientPIN.rawValue, cborPayload: request)
        guard response.status == CTAP2Status.ok.rawValue else {
            throw CTAP2Error.statusError(response.status)
        }
        let decoded = try CBORCodec.decode(response.payload)
        guard let keyMap = decoded.mapLookup(.unsignedInt(0x01)) else {
            throw CTAP2Error.malformedResponse("Missing keyAgreement (0x01) COSE_Key.")
        }
        return try decodeCOSEPublicKey(keyMap)
    }

    private func submitPinProtocol2(pinHashPrefix: [UInt8]) throws -> UInt8 {
        let status = try sendProtocol2Attempt(
            subCommand: .getPinUvAuthTokenUsingPinWithPermissions,
            pinHashPrefix: pinHashPrefix,
            extraEntries: [
                (.unsignedInt(0x09), .unsignedInt(Self.permissionGetAssertion)),
                (.unsignedInt(0x0A), .textString(Self.defaultRPID)),
            ]
        )
        if isUnsupportedSubcommandStatus(status) {
            return try sendProtocol2Attempt(subCommand: .getPinToken, pinHashPrefix: pinHashPrefix)
        }
        return status
    }

    private func sendProtocol2Attempt(
        subCommand: ClientPINSubCommand,
        pinHashPrefix: [UInt8],
        extraEntries: [(CBORValue, CBORValue)] = []
    ) throws -> UInt8 {
        let authenticatorKey = try getKeyAgreement(pinProtocol: 2)
        let ephemeralKey = P256.KeyAgreement.PrivateKey()
        let platformCOSEKey = encodeCOSEPublicKey(ephemeralKey.publicKey)
        let sharedSecret = try ephemeralKey.sharedSecretFromKeyAgreement(with: authenticatorKey)

        let aesSymmetricKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: Data(repeating: 0, count: 32),
            sharedInfo: Self.aesKeyInfo,
            outputByteCount: 32
        )
        var aesKeyBytes = aesSymmetricKey.withUnsafeBytes { Array($0) }
        defer { SecretBytes.zeroize(&aesKeyBytes) }

        var pinHashEnc = try encryptProtocol2(aesKey: aesKeyBytes, plaintext: pinHashPrefix)
        defer { SecretBytes.zeroize(&pinHashEnc) }

        var entries: [(CBORValue, CBORValue)] = [
            (.unsignedInt(0x01), .unsignedInt(2)),
            (.unsignedInt(0x02), .unsignedInt(subCommand.rawValue)),
            (.unsignedInt(0x03), platformCOSEKey),
            (.unsignedInt(0x06), .byteString(pinHashEnc)),
        ]
        entries.append(contentsOf: extraEntries)

        var request = CBORCodec.encode(.map(entries))
        defer { SecretBytes.zeroize(&request) }

        var response = try transport.sendCTAP2Command(Command.clientPIN.rawValue, cborPayload: request)
        defer { SecretBytes.zeroize(&response.payload) }
        return response.status
    }

    private func submitPinProtocol1(
        sharedSecret: SharedSecret,
        platformCOSEKey: CBORValue,
        pinHashPrefix: [UInt8]
    ) throws -> UInt8 {
        var hasher = SHA256()
        sharedSecret.withUnsafeBytes { hasher.update(bufferPointer: $0) }
        var aesKeyBytes = Array(hasher.finalize())
        defer { SecretBytes.zeroize(&aesKeyBytes) }

        let zeroIV = [UInt8](repeating: 0, count: kCCBlockSizeAES128)
        var pinHashEnc = try aes256CBCEncrypt(key: aesKeyBytes, iv: zeroIV, plaintext: pinHashPrefix)
        defer { SecretBytes.zeroize(&pinHashEnc) }

        var request = CBORCodec.encode(
            .map([
                (.unsignedInt(0x01), .unsignedInt(1)),
                (.unsignedInt(0x02), .unsignedInt(ClientPINSubCommand.getPinToken.rawValue)),
                (.unsignedInt(0x03), platformCOSEKey),
                (.unsignedInt(0x06), .byteString(pinHashEnc)),
            ])
        )
        defer { SecretBytes.zeroize(&request) }

        var response = try transport.sendCTAP2Command(Command.clientPIN.rawValue, cborPayload: request)
        defer { SecretBytes.zeroize(&response.payload) }
        return response.status
    }

    private func encryptProtocol2(aesKey: [UInt8], plaintext: [UInt8]) throws -> Data {
        var iv = [UInt8](repeating: 0, count: kCCBlockSizeAES128)
        defer { SecretBytes.zeroize(&iv) }
        iv.withUnsafeMutableBytes { raw in
            if let base = raw.baseAddress {
                arc4random_buf(base, raw.count)
            }
        }
        var ciphertext = try aes256CBCEncrypt(key: aesKey, iv: iv, plaintext: plaintext)
        defer { SecretBytes.zeroize(&ciphertext) }

        var combined = Data(capacity: iv.count + ciphertext.count)
        combined.append(contentsOf: iv)
        combined.append(ciphertext)
        return combined
    }

    private func aes256CBCEncrypt(key: [UInt8], iv: [UInt8], plaintext: [UInt8]) throws -> Data {
        guard key.count == kCCKeySizeAES256 else {
            throw CTAP2Error.cryptoError("AES-256 key must be 32 bytes.")
        }
        guard iv.count == kCCBlockSizeAES128 else {
            throw CTAP2Error.cryptoError("AES-CBC IV must be 16 bytes.")
        }
        guard !plaintext.isEmpty && plaintext.count % kCCBlockSizeAES128 == 0 else {
            throw CTAP2Error.cryptoError("AES-CBC plaintext must be a non-empty multiple of 16 bytes.")
        }

        var output = [UInt8](repeating: 0, count: plaintext.count)
        var outLength = 0
        let status: CCCryptorStatus = key.withUnsafeBytes { keyRaw in
            iv.withUnsafeBytes { ivRaw in
                plaintext.withUnsafeBytes { plainRaw in
                    output.withUnsafeMutableBytes { outRaw in
                        CCCrypt(
                            CCOperation(kCCEncrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(0),
                            keyRaw.baseAddress,
                            keyRaw.count,
                            ivRaw.baseAddress,
                            plainRaw.baseAddress,
                            plainRaw.count,
                            outRaw.baseAddress,
                            outRaw.count,
                            &outLength
                        )
                    }
                }
            }
        }
        guard status == kCCSuccess, outLength == plaintext.count else {
            SecretBytes.zeroize(&output)
            throw CTAP2Error.cryptoError("CCCrypt AES-256-CBC failed with status \(status).")
        }
        let result = Data(output)
        SecretBytes.zeroize(&output)
        return result
    }

    private static func hexEncode(_ data: Data) -> String {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(data.count * 2)
        for byte in data {
            bytes.append(hexDigits[Int(byte >> 4)])
            bytes.append(hexDigits[Int(byte & 0x0F)])
        }
        return String(decoding: bytes, as: UTF8.self)
    }

    private static func unicodeCodePointCount(_ pin: borrowing SecretBytes) -> Int? {
        pin.withUnsafeBytes { raw in
            var iterator = raw.makeIterator()
            var utf8 = UTF8()
            var count = 0
            while true {
                switch utf8.decode(&iterator) {
                case .scalarValue:
                    count += 1
                case .emptyInput:
                    return count
                case .error:
                    return nil
                }
            }
        }
    }

    private func computeSHA256(_ secret: borrowing SecretBytes) -> [UInt8] {
        var hasher = SHA256()
        secret.withUnsafeBytes { hasher.update(bufferPointer: $0) }
        return Array(hasher.finalize())
    }

    private func encodeCOSEPublicKey(_ publicKey: P256.KeyAgreement.PublicKey) -> CBORValue {
        let raw = publicKey.rawRepresentation
        let x = Data(raw.prefix(32))
        let y = Data(raw.suffix(32))
        return .map([
            (.unsignedInt(1), .unsignedInt(2)),
            (.unsignedInt(3), .negativeInt(-25)),
            (.negativeInt(-1), .unsignedInt(1)),
            (.negativeInt(-2), .byteString(x)),
            (.negativeInt(-3), .byteString(y)),
        ])
    }

    private func decodeCOSEPublicKey(_ coseKey: CBORValue) throws -> P256.KeyAgreement.PublicKey {
        guard coseKey.mapLookup(.unsignedInt(1))?.intValue == 2 else {
            throw CTAP2Error.malformedResponse("COSE_Key kty is not EC2 (2).")
        }
        guard coseKey.mapLookup(.negativeInt(-1))?.intValue == 1 else {
            throw CTAP2Error.malformedResponse("COSE_Key crv is not P-256 (1).")
        }
        guard let x = coseKey.mapLookup(.negativeInt(-2))?.byteStringValue, x.count == 32,
            let y = coseKey.mapLookup(.negativeInt(-3))?.byteStringValue, y.count == 32
        else {
            throw CTAP2Error.malformedResponse("COSE_Key missing valid 32-byte x/y coordinates.")
        }
        var raw = Data(capacity: 64)
        raw.append(x)
        raw.append(y)
        return try P256.KeyAgreement.PublicKey(rawRepresentation: raw)
    }

    private func isUnsupportedSubcommandStatus(_ status: UInt8) -> Bool {
        status == CTAP2Status.invalidCommand.rawValue
            || status == CTAP2Status.invalidParameter.rawValue
            || status == CTAP2Status.missingParameter.rawValue
            || status == CTAP2Status.invalidSubcommand.rawValue
            || status == CTAP2Status.unsupportedOption.rawValue
            || status == CTAP2Status.invalidOption.rawValue
            || status == CTAP2Status.unauthorizedPermission.rawValue
    }

    private func mapStatusError(_ status: UInt8) -> PINVerificationResult? {
        switch status {
        case CTAP2Status.pinAuthBlocked.rawValue:
            return .pinAuthBlocked
        case CTAP2Status.pinBlocked.rawValue:
            return .pinBlocked
        case CTAP2Status.pinNotSet.rawValue:
            return .pinNotSet
        default:
            return nil
        }
    }
}
