import Foundation

public enum PromptOrigin: String, Codable, Equatable, Sendable {
    case ssh
    case gpg
}

public struct PromptButtonLabels: Codable, Equatable, Sendable {
    public var ok: String?
    public var cancel: String?
    public var notOk: String?

    public init(ok: String? = nil, cancel: String? = nil, notOk: String? = nil) {
        self.ok = ok
        self.cancel = cancel
        self.notOk = notOk
    }
}

public struct SecretRepeatSpec: Codable, Equatable, Sendable {
    public var prompt: String
    public var mismatchError: String?

    public init(prompt: String, mismatchError: String? = nil) {
        self.prompt = prompt
        self.mismatchError = mismatchError
    }
}

public struct SSHFidoKeyTarget: Codable, Equatable, Sendable {
    public let keyType: String?
    public let keyPath: String?

    public init(keyType: String?, keyPath: String?) {
        self.keyType = keyType
        self.keyPath = keyPath
    }

    public var cacheKey: String {
        if let keyPath, !keyPath.isEmpty {
            return "fido:\(keyPath)"
        }
        return "fido:authenticator"
    }
}

public enum PromptPayload: Codable, Equatable, Sendable {
    case secret(
        sshFidoKey: SSHFidoKeyTarget? = nil,
        keyLabel: String? = nil,
        fieldPrompt: String? = nil,
        errorText: String? = nil,
        repeatSpec: SecretRepeatSpec? = nil,
        allowsEmptySecret: Bool = false
    )
    case confirm
    case message
    case touchPresence
}

public struct PromptRequest: Codable, Equatable, Sendable {
    public static let maxTimeoutSeconds = 86_400

    public var origin: PromptOrigin
    public var title: String?
    public var body: String
    public var payload: PromptPayload
    public var buttons: PromptButtonLabels
    public var timeoutSeconds: Int?

    public init(
        origin: PromptOrigin,
        title: String? = nil,
        body: String,
        payload: PromptPayload,
        buttons: PromptButtonLabels = PromptButtonLabels(),
        timeoutSeconds: Int? = nil
    ) {
        self.origin = origin
        self.title = title
        self.body = body
        self.payload = payload
        self.buttons = buttons
        self.timeoutSeconds = timeoutSeconds
    }

    public static func sshAskPass(
        arguments: [String],
        promptHint: String? = nil
    ) -> PromptRequest {
        let message = arguments.joined(separator: " ").trimmingCharacters(in: .whitespacesAndNewlines)

        switch promptHint?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "none":
            return PromptRequest(origin: .ssh, body: message, payload: .touchPresence)
        case "confirm":
            return PromptRequest(origin: .ssh, body: message, payload: .confirm)
        default:
            break
        }

        if let fidoTarget = parseFidoPINPrompt(message) {
            return PromptRequest(
                origin: .ssh,
                body: message,
                payload: .secret(
                    sshFidoKey: fidoTarget,
                    keyLabel: fidoTarget.keyPath ?? fidoTarget.keyType,
                    allowsEmptySecret: false
                )
            )
        }

        let keyPath = parsePassphraseKeyPath(message)
        return PromptRequest(
            origin: .ssh,
            body: message,
            payload: .secret(
                sshFidoKey: nil,
                keyLabel: keyPath,
                allowsEmptySecret: false
            )
        )
    }

    private static func parseFidoPINPrompt(_ message: String) -> SSHFidoKeyTarget? {
        let stripped = message.hasSuffix(":") ? String(message.dropLast()) : message
        let prefixes = [
            "Enter PIN for ",
            "Enter PIN and confirm user presence for ",
        ]
        guard let prefix = prefixes.first(where: { stripped.hasPrefix($0) }) else {
            return nil
        }

        let remainder = String(stripped.dropFirst(prefix.count))

        if remainder == "authenticator" {
            return SSHFidoKeyTarget(keyType: nil, keyPath: nil)
        }

        if let range = remainder.range(of: " key ") {
            let keyType = String(remainder[..<range.lowerBound]).trimmingCharacters(in: .whitespaces)
            let keyPath = stripQuotes(String(remainder[range.upperBound...]).trimmingCharacters(in: .whitespaces))
            if isValidFidoKeyType(keyType), !keyPath.isEmpty {
                return SSHFidoKeyTarget(keyType: keyType, keyPath: keyPath)
            }
            return nil
        }

        if remainder.hasSuffix(" key") {
            let keyType = String(remainder.dropLast(4)).trimmingCharacters(in: .whitespaces)
            if isValidFidoKeyType(keyType) {
                return SSHFidoKeyTarget(keyType: keyType, keyPath: nil)
            }
        }

        return nil
    }

    private static func isValidFidoKeyType(_ keyType: String) -> Bool {
        let prefix: Substring
        if keyType.hasSuffix("-SK-CERT") {
            prefix = keyType.dropLast(8)
        } else if keyType.hasSuffix("-SK") {
            prefix = keyType.dropLast(3)
        } else {
            return false
        }
        guard !prefix.isEmpty else {
            return false
        }
        return prefix.allSatisfy { char in
            char.isASCII && (char.isLetter || char.isNumber || char == "-")
        }
    }

    private static func parsePassphraseKeyPath(_ message: String) -> String? {
        guard message.hasPrefix("Enter passphrase for key ") else {
            return nil
        }
        let stripped = message.hasSuffix(":") ? String(message.dropLast()) : message
        let candidate = stripQuotes(
            String(stripped.dropFirst("Enter passphrase for key ".count))
                .trimmingCharacters(in: .whitespaces)
        )
        return candidate.isEmpty ? nil : candidate
    }

    private static func stripQuotes(_ text: String) -> String {
        guard text.count >= 2 else { return text }
        if (text.hasPrefix("'") && text.hasSuffix("'")) || (text.hasPrefix("\"") && text.hasSuffix("\"")) {
            return String(text.dropFirst().dropLast())
        }
        return text
    }
}
