import Foundation

/// OpenSSH reads these answers as text. Its separate "confirm" hint uses the helper's exit status.
enum AskPassQuestion: Equatable {
    struct Host: Equatable {
        let name: String
        let address: String?
        let algorithm: String
        let fingerprint: String
        let notes: String
    }

    case host(Host)
    case plain(String)

    @MainActor private static let choicesPattern = #/\s\(yes/no(?:/\[fingerprint\])?\)[?:]?\z/#.ignoresCase()
    @MainActor private static let hostPattern =
        #/The authenticity of host '([^'()]+)(?: \(([^']+)\))?' can't be established\./#
    @MainActor private static let keyPattern =
        #/([A-Za-z0-9_-]+) key fingerprint is:? ([A-Za-z0-9]+:[A-Za-z0-9+/=:]+)\.?/#

    @MainActor
    init?(_ message: String) {
        guard let suffix = message.firstMatch(of: Self.choicesPattern) else { return nil }
        let body = message[..<suffix.range.lowerBound].trimmingCharacters(in: .whitespacesAndNewlines)
        guard !body.isEmpty else { return nil }

        let lines = body.components(separatedBy: "\n")
        guard lines.count >= 3, lines.last == "Are you sure you want to continue connecting",
            let host = lines[0].wholeMatch(of: Self.hostPattern),
            let key = lines[1].wholeMatch(of: Self.keyPattern)
        else {
            self = .plain(message)
            return
        }

        self = .host(
            Host(
                name: String(host.1), address: host.2.map(String.init),
                algorithm: String(key.1), fingerprint: String(key.2),
                notes: lines.dropFirst(2).dropLast().joined(separator: "\n")
            ))
    }
}
