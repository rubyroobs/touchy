import Darwin
import Foundation

public enum ConfirmationAction: String, Equatable, Sendable {
    case prompt
    case deny
}

public struct CacheConfig: Equatable, Sendable {
    public var enabled: Bool
    public var ttlSeconds: Int
    public var requireTouchID: Bool

    public init(
        enabled: Bool = true,
        ttlSeconds: Int = 900,
        requireTouchID: Bool = false
    ) {
        self.enabled = enabled
        self.ttlSeconds = ttlSeconds
        self.requireTouchID = requireTouchID
    }
}

public struct AskPassConfig: Equatable, Sendable {
    public static let defaultTrustedCallers = [
        "ssh",
        "ssh-add",
        "ssh-agent",
        "ssh-keygen",
        "ssh-sk-helper",
        "/opt/homebrew/opt/openssh/bin/ssh",
        "/opt/homebrew/opt/openssh/bin/ssh-add",
        "/opt/homebrew/opt/openssh/bin/ssh-agent",
        "/opt/homebrew/opt/openssh/bin/ssh-keygen",
        "/opt/homebrew/opt/openssh/libexec/ssh-sk-helper",
    ]

    public var confirmUnknownCallers: Bool
    public var trustedCallers: [String]

    public init(
        confirmUnknownCallers: Bool = true,
        trustedCallers: [String] = AskPassConfig.defaultTrustedCallers
    ) {
        self.confirmUnknownCallers = confirmUnknownCallers
        self.trustedCallers = trustedCallers
    }
}

public struct PinentryConfig: Equatable, Sendable {
    public static let defaultTrustedCallers = [
        "/opt/homebrew/opt/gnupg/bin/gpg-agent",
        "/opt/homebrew/bin/gpg-agent",
        "/opt/local/bin/gpg-agent",
    ]

    public var trustedCallers: [String]

    public init(
        trustedCallers: [String] = PinentryConfig.defaultTrustedCallers
    ) {
        self.trustedCallers = trustedCallers
    }
}

public struct ConfirmationConfig: Equatable, Sendable {
    public var defaultAction: ConfirmationAction
    public var requireTouchID: Bool
    public var timeoutSeconds: Int

    public init(
        defaultAction: ConfirmationAction = .prompt,
        requireTouchID: Bool = false,
        timeoutSeconds: Int = 60
    ) {
        self.defaultAction = defaultAction
        self.requireTouchID = requireTouchID
        self.timeoutSeconds = timeoutSeconds
    }
}

public struct DevicesConfig: Equatable, Sendable {
    public var aliases: [String: String]
    public var preferences: [String: String]

    public init(aliases: [String: String] = [:], preferences: [String: String] = [:]) {
        self.aliases = aliases
        self.preferences = preferences
    }
}

public struct LogStreamConfig: Equatable, Sendable {
    public var predicate: String?
    public var noFilter: Bool

    public init(predicate: String? = nil, noFilter: Bool = false) {
        self.predicate = predicate
        self.noFilter = noFilter
    }

    public func resolvedPredicate(cliArguments: [String] = []) -> String? {
        var resolved: String? = noFilter ? nil : (predicate ?? TouchDetector.defaultPredicate)
        var index = 0

        while index < cliArguments.count {
            let argument = cliArguments[index]
            switch argument {
            case "-no-filter", "--no-filter":
                resolved = nil
            case "-predicate", "--predicate":
                if index + 1 < cliArguments.count {
                    let candidate = cliArguments[index + 1]
                    if !candidate.isEmpty {
                        resolved = candidate
                    }
                    index += 1
                }
            default:
                if let value = Self.flagValue(prefix: "-predicate=", in: argument)
                    ?? Self.flagValue(prefix: "--predicate=", in: argument),
                    !value.isEmpty
                {
                    resolved = value
                }
            }
            index += 1
        }

        return resolved
    }

    public func logStreamArguments(cliArguments: [String] = []) -> [String] {
        var args = ["stream", "--type", "log", "--level", "debug", "--style", "ndjson"]
        if let resolved = resolvedPredicate(cliArguments: cliArguments) {
            args.append(contentsOf: ["--predicate", resolved])
        }
        return args
    }

    private static func flagValue(prefix: String, in argument: String) -> String? {
        guard argument.hasPrefix(prefix) else { return nil }
        return String(argument.dropFirst(prefix.count))
    }
}

public struct ConfigFileSignature: Equatable, Sendable {
    private struct Entry: Equatable, Sendable {
        let dev: dev_t
        let ino: ino_t
        let mtimeSec: Int
        let mtimeNsec: Int
        let size: off_t
        let mode: mode_t
        let uid: uid_t
    }

    private let file: Entry?
    private let parent: Entry?

    fileprivate init(url: URL) {
        let standardized = url.standardizedFileURL
        self.file = Self.statEntry(at: standardized.path)
        self.parent = Self.statEntry(at: standardized.deletingLastPathComponent().path)
    }

    private static func statEntry(at path: String) -> Entry? {
        var st = stat()
        guard Darwin.lstat(path, &st) == 0 else { return nil }
        return Entry(
            dev: st.st_dev,
            ino: st.st_ino,
            mtimeSec: st.st_mtimespec.tv_sec,
            mtimeNsec: st.st_mtimespec.tv_nsec,
            size: st.st_size,
            mode: st.st_mode,
            uid: st.st_uid
        )
    }
}

public enum ConfigWarning: Equatable, Sendable {
    case insecurePermissions(path: String, mode: UInt16)
    case untrustedOwner(path: String, ownerUID: UInt32)

    public var localizedMessage: String {
        switch self {
        case .insecurePermissions(let path, let mode):
            return L10n.Config.warningInsecurePermissions(path: path, mode: String(format: "%04o", mode))
        case .untrustedOwner(let path, let ownerUID):
            return L10n.Config.warningUntrustedOwner(path: path, ownerUID: ownerUID)
        }
    }
}

public struct ConfigLoadResult: Equatable, Sendable {
    public let config: AppConfig
    public let warnings: [ConfigWarning]

    public init(config: AppConfig, warnings: [ConfigWarning] = []) {
        self.config = config
        self.warnings = warnings
    }
}

public enum AppConfigError: Error, Equatable, LocalizedError, Sendable {
    case notARegularFile(path: String)
    case fileTooLarge(path: String, size: Int, limit: Int)
    case unknownKey(key: String)
    case invalidValue(key: String, detail: String)
    case parseFailed(TOMLParseError)
    case readFailed(path: String, reason: String)

    public var errorDescription: String? {
        switch self {
        case .notARegularFile(let path):
            return "Config path '\(path)' is not a regular file."
        case .fileTooLarge(let path, let size, let limit):
            return "Config file '\(path)' is too large (\(size) bytes; maximum is \(limit) bytes)."
        case .unknownKey(let key):
            return "Unknown config key '\(key)'."
        case .invalidValue(let key, let detail):
            return "Invalid config value for '\(key)': \(detail)"
        case .parseFailed(let error):
            return error.errorDescription
        case .readFailed(let path, let reason):
            return "Failed to read config at '\(path)': \(reason)"
        }
    }
}

public struct AppConfig: Equatable, Sendable {
    public static let maxConfigBytes = 262_144
    public static let defaultResourceName = "default-config"
    public static let defaultResourceExtension = "toml"
    static let maxDurationSeconds = PromptRequest.maxTimeoutSeconds

    public var cache: CacheConfig
    public var askpass: AskPassConfig
    public var pinentry: PinentryConfig
    public var confirmation: ConfirmationConfig
    public var devices: DevicesConfig
    public var logStream: LogStreamConfig

    public static let `default`: AppConfig = {
        guard let toml = try? loadDefaultTOML(),
            let parsed = try? parse(toml: toml, base: AppConfig())
        else {
            return AppConfig()
        }
        return parsed
    }()
    public static let failClosed = AppConfig(
        cache: CacheConfig(enabled: false, ttlSeconds: 0, requireTouchID: true),
        askpass: AskPassConfig(confirmUnknownCallers: true),
        confirmation: ConfirmationConfig(defaultAction: .deny, requireTouchID: true, timeoutSeconds: 30)
    )

    public init(
        cache: CacheConfig = CacheConfig(),
        askpass: AskPassConfig = AskPassConfig(),
        pinentry: PinentryConfig = PinentryConfig(),
        confirmation: ConfirmationConfig = ConfirmationConfig(),
        devices: DevicesConfig = DevicesConfig(),
        logStream: LogStreamConfig = LogStreamConfig()
    ) {
        self.cache = cache
        self.askpass = askpass
        self.pinentry = pinentry
        self.confirmation = confirmation
        self.devices = devices
        self.logStream = logStream
    }

    public static func defaultConfigURL(
        environment: [String: String] = ProcessInfo.processInfo.environment,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> URL {
        let baseDir: URL
        if let xdg = environment["XDG_CONFIG_HOME"], xdg.hasPrefix("/") {
            baseDir = URL(fileURLWithPath: xdg, isDirectory: true)
        } else {
            baseDir = homeDirectory.appendingPathComponent(".config", isDirectory: true)
        }
        return
            baseDir
            .appendingPathComponent(AppIdentity.configDirectoryName, isDirectory: true)
            .appendingPathComponent("config.toml", isDirectory: false)
    }

    public static func fileSignature(at url: URL = AppConfig.defaultConfigURL()) -> ConfigFileSignature {
        ConfigFileSignature(url: url)
    }

    public static func load(from url: URL = AppConfig.defaultConfigURL()) throws -> ConfigLoadResult {
        let path = url.path
        let standardized = url.standardizedFileURL

        let fileFD = Darwin.open(standardized.path, O_RDONLY | O_NONBLOCK)
        if fileFD < 0 {
            let err = errno
            if err == ENOENT {
                return ConfigLoadResult(config: .default, warnings: [])
            }
            throw AppConfigError.readFailed(path: path, reason: String(cString: strerror(err)))
        }
        defer { Darwin.close(fileFD) }

        var statBuf = stat()
        guard Darwin.fstat(fileFD, &statBuf) == 0 else {
            throw AppConfigError.readFailed(path: path, reason: String(cString: strerror(errno)))
        }

        guard (statBuf.st_mode & S_IFMT) == S_IFREG else {
            throw AppConfigError.notARegularFile(path: path)
        }

        if statBuf.st_size > Int64(maxConfigBytes) {
            throw AppConfigError.fileTooLarge(
                path: path,
                size: Int(clamping: statBuf.st_size),
                limit: maxConfigBytes
            )
        }

        var warnings: [ConfigWarning] = []
        let currentUID = getuid()
        if statBuf.st_uid != currentUID {
            warnings.append(.untrustedOwner(path: path, ownerUID: statBuf.st_uid))
        }
        let fileMode = UInt16(statBuf.st_mode & 0o777)
        if fileMode & 0o022 != 0 {
            warnings.append(.insecurePermissions(path: path, mode: fileMode))
        }

        let parentPath = standardized.deletingLastPathComponent().path
        let parentFD = Darwin.open(parentPath, O_RDONLY | O_DIRECTORY)
        if parentFD >= 0 {
            defer { Darwin.close(parentFD) }
            var parentStat = stat()
            if Darwin.fstat(parentFD, &parentStat) == 0 {
                if parentStat.st_uid != currentUID {
                    warnings.append(.untrustedOwner(path: parentPath, ownerUID: parentStat.st_uid))
                }
                let dirMode = UInt16(parentStat.st_mode & 0o777)
                if dirMode & 0o022 != 0 {
                    warnings.append(.insecurePermissions(path: parentPath, mode: dirMode))
                }
            }
        }

        let contents = try readBoundedUTF8(from: fileFD, path: path, expectedSize: Int(max(0, statBuf.st_size)))
        let parsed = try parse(toml: contents)
        return ConfigLoadResult(config: parsed, warnings: warnings)
    }

    public static func parse(toml source: String) throws -> AppConfig {
        try parse(toml: source, base: .default)
    }

    private static func parse(toml source: String, base: AppConfig) throws -> AppConfig {
        let root: [String: TOMLValue]
        do {
            root = try TOMLParser.parse(source)
        } catch let error as TOMLParseError {
            throw AppConfigError.parseFailed(error)
        }

        let allowedTopLevelKeys: Set<String> = [
            "cache",
            "askpass",
            "pinentry",
            "confirmation",
            "devices",
            "log_stream",
        ]
        try validateKnownKeys(in: root, allowed: allowedTopLevelKeys, prefix: nil)

        var config = base

        if let cacheValue = root["cache"] {
            let cacheTable = try requireTable(cacheValue, key: "cache")
            try validateKnownKeys(
                in: cacheTable,
                allowed: [
                    "enabled",
                    "ttl",
                    "require_touch_id",
                ],
                prefix: "cache"
            )
            if let enabled = cacheTable["enabled"] {
                config.cache.enabled = try requireBool(enabled, key: "cache.enabled")
            }
            if let ttl = cacheTable["ttl"] {
                config.cache.ttlSeconds = try parseDurationSeconds(ttl, key: "cache.ttl")
            }
            if let requireTouchID = cacheTable["require_touch_id"] {
                config.cache.requireTouchID = try requireBool(requireTouchID, key: "cache.require_touch_id")
            }
        }

        if let askpassValue = root["askpass"] {
            let askpassTable = try requireTable(askpassValue, key: "askpass")
            try validateKnownKeys(
                in: askpassTable,
                allowed: [
                    "confirm_unknown_callers",
                    "trusted_callers",
                ],
                prefix: "askpass"
            )
            if let val = askpassTable["confirm_unknown_callers"] {
                config.askpass.confirmUnknownCallers = try requireBool(val, key: "askpass.confirm_unknown_callers")
            }
            if let val = askpassTable["trusted_callers"] {
                config.askpass.trustedCallers = try requireStringArray(val, key: "askpass.trusted_callers")
            }
        }

        if let pinentryValue = root["pinentry"] {
            let pinentryTable = try requireTable(pinentryValue, key: "pinentry")
            try validateKnownKeys(
                in: pinentryTable,
                allowed: [
                    "trusted_callers"
                ],
                prefix: "pinentry"
            )
            if let val = pinentryTable["trusted_callers"] {
                config.pinentry.trustedCallers = try requireStringArray(val, key: "pinentry.trusted_callers")
            }
        }

        if let confirmValue = root["confirmation"] {
            let confirmTable = try requireTable(confirmValue, key: "confirmation")
            try validateKnownKeys(
                in: confirmTable,
                allowed: [
                    "default_action",
                    "require_touch_id",
                    "timeout",
                ],
                prefix: "confirmation"
            )
            if let actionVal = confirmTable["default_action"] {
                let raw = try requireString(actionVal, key: "confirmation.default_action")
                guard let action = ConfirmationAction(rawValue: raw) else {
                    throw AppConfigError.invalidValue(
                        key: "confirmation.default_action",
                        detail: "expected 'prompt' or 'deny'"
                    )
                }
                config.confirmation.defaultAction = action
            }
            if let val = confirmTable["require_touch_id"] {
                config.confirmation.requireTouchID = try requireBool(val, key: "confirmation.require_touch_id")
            }
            if let val = confirmTable["timeout"] {
                config.confirmation.timeoutSeconds = try parseDurationSeconds(val, key: "confirmation.timeout")
            }
        }

        if let devicesValue = root["devices"] {
            let devicesTable = try requireTable(devicesValue, key: "devices")
            try validateKnownKeys(
                in: devicesTable,
                allowed: [
                    "aliases",
                    "preferences",
                ],
                prefix: "devices"
            )
            if let aliasesValue = devicesTable["aliases"] {
                let aliasesTable = try requireTable(aliasesValue, key: "devices.aliases")
                var aliases: [String: String] = [:]
                for (key, value) in aliasesTable {
                    aliases[key] = try requireString(value, key: "devices.aliases.\(key)")
                }
                config.devices.aliases = aliases
            }
            if let prefsValue = devicesTable["preferences"] {
                let prefsTable = try requireTable(prefsValue, key: "devices.preferences")
                var prefs: [String: String] = [:]
                for (key, value) in prefsTable {
                    prefs[key] = try requireString(value, key: "devices.preferences.\(key)")
                }
                config.devices.preferences = prefs
            }
        }

        if let logValue = root["log_stream"] {
            let logTable = try requireTable(logValue, key: "log_stream")
            try validateKnownKeys(
                in: logTable,
                allowed: [
                    "predicate",
                    "no_filter",
                ],
                prefix: "log_stream"
            )
            if let val = logTable["predicate"] {
                let pred = try requireString(val, key: "log_stream.predicate")
                config.logStream.predicate = pred.isEmpty ? nil : pred
            }
            if let val = logTable["no_filter"] {
                config.logStream.noFilter = try requireBool(val, key: "log_stream.no_filter")
            }
        }

        return config
    }

    private static func parseDurationSeconds(_ value: TOMLValue, key: String) throws -> Int {
        switch value {
        case .integer(let seconds):
            guard seconds >= 0 else {
                throw AppConfigError.invalidValue(key: key, detail: "duration must be non-negative")
            }
            guard seconds <= maxDurationSeconds else {
                throw AppConfigError.invalidValue(
                    key: key,
                    detail: "duration exceeds maximum of \(maxDurationSeconds) seconds"
                )
            }
            return seconds
        case .string(let text):
            let trimmed = text.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty else {
                throw AppConfigError.invalidValue(key: key, detail: "empty duration")
            }
            if trimmed.allSatisfy({ $0.isASCII && $0.isNumber }) {
                guard let rawSeconds = Int(trimmed) else {
                    throw AppConfigError.invalidValue(
                        key: key,
                        detail: "duration '\(text)' overflows integer range"
                    )
                }
                guard rawSeconds <= maxDurationSeconds else {
                    throw AppConfigError.invalidValue(
                        key: key,
                        detail: "duration '\(text)' exceeds maximum of \(maxDurationSeconds) seconds"
                    )
                }
                return rawSeconds
            }
            var total = 0
            var numberBuffer = ""
            for char in trimmed {
                if char.isASCII && char.isNumber {
                    numberBuffer.append(char)
                } else {
                    guard !numberBuffer.isEmpty else {
                        throw AppConfigError.invalidValue(key: key, detail: "invalid duration '\(text)'")
                    }
                    guard let amount = Int(numberBuffer) else {
                        throw AppConfigError.invalidValue(
                            key: key,
                            detail: "duration '\(text)' overflows integer range"
                        )
                    }
                    numberBuffer = ""
                    let multiplier: Int
                    switch char {
                    case "s":
                        multiplier = 1
                    case "m":
                        multiplier = 60
                    case "h":
                        multiplier = 3_600
                    default:
                        throw AppConfigError.invalidValue(key: key, detail: "unsupported duration unit '\(char)'")
                    }
                    let (componentSeconds, mulOverflow) = amount.multipliedReportingOverflow(by: multiplier)
                    guard !mulOverflow else {
                        throw AppConfigError.invalidValue(
                            key: key,
                            detail: "duration '\(text)' overflows integer range"
                        )
                    }
                    let (nextTotal, addOverflow) = total.addingReportingOverflow(componentSeconds)
                    guard !addOverflow else {
                        throw AppConfigError.invalidValue(
                            key: key,
                            detail: "duration '\(text)' overflows integer range"
                        )
                    }
                    guard nextTotal <= maxDurationSeconds else {
                        throw AppConfigError.invalidValue(
                            key: key,
                            detail: "duration '\(text)' exceeds maximum of \(maxDurationSeconds) seconds"
                        )
                    }
                    total = nextTotal
                }
            }
            guard numberBuffer.isEmpty else {
                throw AppConfigError.invalidValue(key: key, detail: "missing unit in duration '\(text)'")
            }
            return total
        default:
            throw AppConfigError.invalidValue(key: key, detail: "expected duration string or integer seconds")
        }
    }

    public static func defaultTOMLURL() -> URL? {
        AppIdentity.coreResourceURL(
            forResource: defaultResourceName,
            withExtension: defaultResourceExtension
        )
    }

    public static func loadDefaultTOML() throws -> String {
        let filename = "\(defaultResourceName).\(defaultResourceExtension)"
        guard let url = defaultTOMLURL() else {
            throw AppConfigError.readFailed(
                path: filename,
                reason: "Bundled resource '\(filename)' was not found."
            )
        }
        let path = url.path
        let standardized = url.standardizedFileURL
        let fileFD = Darwin.open(standardized.path, O_RDONLY | O_NONBLOCK)
        if fileFD < 0 {
            throw AppConfigError.readFailed(path: path, reason: String(cString: strerror(errno)))
        }
        defer { Darwin.close(fileFD) }

        var statBuf = stat()
        guard Darwin.fstat(fileFD, &statBuf) == 0 else {
            throw AppConfigError.readFailed(path: path, reason: String(cString: strerror(errno)))
        }
        guard (statBuf.st_mode & S_IFMT) == S_IFREG else {
            throw AppConfigError.notARegularFile(path: path)
        }
        if statBuf.st_size > Int64(maxConfigBytes) {
            throw AppConfigError.fileTooLarge(
                path: path,
                size: Int(clamping: statBuf.st_size),
                limit: maxConfigBytes
            )
        }
        return try readBoundedUTF8(from: fileFD, path: path, expectedSize: Int(max(0, statBuf.st_size)))
    }

    private static func readBoundedUTF8(from fileFD: Int32, path: String, expectedSize: Int) throws -> String {
        var data = Data()
        data.reserveCapacity(min(expectedSize, maxConfigBytes))
        var chunk = [UInt8](repeating: 0, count: 8_192)

        while true {
            let bytesRead = chunk.withUnsafeMutableBytes { raw -> Int in
                guard let baseAddress = raw.baseAddress else { return 0 }
                return Darwin.read(fileFD, baseAddress, raw.count)
            }
            if bytesRead == 0 {
                break
            }
            if bytesRead < 0 {
                if errno == EINTR {
                    continue
                }
                throw AppConfigError.readFailed(path: path, reason: String(cString: strerror(errno)))
            }
            let nextSize = data.count + bytesRead
            if nextSize > maxConfigBytes {
                throw AppConfigError.fileTooLarge(path: path, size: nextSize, limit: maxConfigBytes)
            }
            data.append(chunk, count: bytesRead)
        }

        guard let text = String(data: data, encoding: .utf8) else {
            throw AppConfigError.readFailed(path: path, reason: "File is not valid UTF-8.")
        }
        return text
    }

    private static func validateKnownKeys(
        in table: [String: TOMLValue],
        allowed: Set<String>,
        prefix: String?
    ) throws {
        if table.keys.contains(where: { !allowed.contains($0) }),
            let key = table.keys.filter({ !allowed.contains($0) }).min()
        {
            let fullKey = prefix.map { "\($0).\(key)" } ?? key
            throw AppConfigError.unknownKey(key: fullKey)
        }
    }

    private static func requireTable(_ value: TOMLValue, key: String) throws -> [String: TOMLValue] {
        guard case .table(let table) = value else {
            throw AppConfigError.invalidValue(key: key, detail: "expected table")
        }
        return table
    }

    private static func requireBool(_ value: TOMLValue, key: String) throws -> Bool {
        guard case .bool(let flag) = value else {
            throw AppConfigError.invalidValue(key: key, detail: "expected boolean")
        }
        return flag
    }

    private static func requireString(_ value: TOMLValue, key: String) throws -> String {
        guard case .string(let text) = value else {
            throw AppConfigError.invalidValue(key: key, detail: "expected string")
        }
        return text
    }

    private static func requireStringArray(_ value: TOMLValue, key: String) throws -> [String] {
        guard case .array(let items) = value else {
            throw AppConfigError.invalidValue(key: key, detail: "expected array of strings")
        }
        return try items.enumerated().map { idx, item in
            guard case .string(let text) = item else {
                throw AppConfigError.invalidValue(key: "\(key)[\(idx)]", detail: "expected string")
            }
            return text
        }
    }
}
