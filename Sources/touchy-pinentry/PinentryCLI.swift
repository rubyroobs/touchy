import Foundation
import TouchyCore

struct PinentryCLIOptions: Equatable, Sendable {
    var display: String?
    var ttyName: String?
    var ttyType: String?
    var timeoutSeconds: Int?
}

enum PinentryCLIAction: Equatable, Sendable {
    case run(PinentryCLIOptions)
    case showVersion
    case showHelp
}

enum PinentryCLIError: Error, Equatable, LocalizedError, Sendable {
    case missingValue(String)
    case invalidTimeout(String)
    case unknownOption(String)

    var errorDescription: String? {
        switch self {
        case .missingValue(let flag):
            return "Option '\(flag)' requires a value."
        case .invalidTimeout(let raw):
            return "Invalid timeout value '\(raw)'."
        case .unknownOption(let flag):
            return "Unknown option '\(flag)'."
        }
    }
}

enum PinentryCLI {
    static let usageText = """
        Usage: \(AppIdentity.pinentryExecutableName) [options]
        GnuPG Pinentry Assuan bridge for touchy.app.
        Options:
         -d, --debug                Accepted for pinentry compatibility
         -D, --display DISPLAY      Set the display name
         -T, --ttyname FILE         Set the tty terminal node name
         -N, --ttytype NAME         Set the tty terminal type
         -C, --lc-ctype STRING      Accepted for pinentry compatibility
         -M, --lc-messages STRING   Accepted for pinentry compatibility
         -o, --timeout SECS         Timeout waiting for input after SECS seconds
         -g, --no-global-grab       Accepted for pinentry compatibility
         -W, --parent-wid ID        Accepted for pinentry compatibility
         -c, --colors STRING        Accepted for pinentry compatibility
         -a, --ttyalert STRING      Accepted for pinentry compatibility
         -v, --version              Print version information
         -h, --help                 Print this help text
        """

    private enum ValueOption {
        case display
        case ttyName
        case ttyType
        case timeout
        case ignored
    }

    private static let valueOptions: [String: ValueOption] = [
        "-D": .display, "--display": .display,
        "-T": .ttyName, "--ttyname": .ttyName,
        "-N": .ttyType, "--ttytype": .ttyType,
        "-o": .timeout, "--timeout": .timeout,
        "-C": .ignored, "--lc-ctype": .ignored,
        "-M": .ignored, "--lc-messages": .ignored,
        "-W": .ignored, "--parent-wid": .ignored,
        "-c": .ignored, "--colors": .ignored,
        "-a": .ignored, "--ttyalert": .ignored,
    ]

    private static let ignoredFlagOptions: Set<String> = [
        "-d", "--debug",
        "-g", "--no-global-grab",
    ]

    static func parseTimeoutSeconds<S: StringProtocol>(_ raw: S) -> Int?? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.allSatisfy({ $0.isASCII && $0.isNumber }), let value = UInt(trimmed) else {
            return nil
        }
        if value == 0 {
            return .some(nil)
        }
        return .some(Int(min(value, UInt(PromptRequest.maxTimeoutSeconds))))
    }

    static func parse(arguments: [String]) throws -> PinentryCLIAction {
        var options = PinentryCLIOptions()
        var index = 0

        func apply(_ kind: ValueOption, value: String) throws {
            switch kind {
            case .display:
                options.display = value
            case .ttyName:
                options.ttyName = value
            case .ttyType:
                options.ttyType = value
            case .timeout:
                guard let parsed = parseTimeoutSeconds(value) else {
                    throw PinentryCLIError.invalidTimeout(value)
                }
                options.timeoutSeconds = parsed
            case .ignored:
                break
            }
        }

        while index < arguments.count {
            let arg = arguments[index]
            if arg == "--" {
                break
            }
            if arg == "-h" || arg == "--help" {
                return .showHelp
            }
            if arg == "-v" || arg == "--version" {
                return .showVersion
            }
            if ignoredFlagOptions.contains(arg) {
                index += 1
                continue
            }

            if arg.hasPrefix("--"), let eqIndex = arg.firstIndex(of: "=") {
                let flag = String(arg[..<eqIndex])
                let value = String(arg[arg.index(after: eqIndex)...])
                guard let kind = valueOptions[flag] else {
                    throw PinentryCLIError.unknownOption(flag)
                }
                try apply(kind, value: value)
                index += 1
                continue
            }

            if let kind = valueOptions[arg] {
                index += 1
                guard index < arguments.count else {
                    throw PinentryCLIError.missingValue(arg)
                }
                try apply(kind, value: arguments[index])
                index += 1
                continue
            }

            if arg.count > 2, arg.hasPrefix("-"), !arg.hasPrefix("--") {
                let shortFlag = String(arg.prefix(2))
                guard let kind = valueOptions[shortFlag] else {
                    throw PinentryCLIError.unknownOption(arg)
                }
                try apply(kind, value: String(arg.dropFirst(2)))
                index += 1
                continue
            }

            throw PinentryCLIError.unknownOption(arg)
        }

        return .run(options)
    }
}
