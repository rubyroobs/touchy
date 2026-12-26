import Darwin
import Foundation
import Testing

@testable import TouchyCore

@Suite("CoreFoundations")
struct CoreFoundationsTests {
    @Test("SecretBytes copies, compares in constant time, duplicates, and wipes")
    func secretBytesLifecycle() {
        var pin = SecretBytes(utf8: "123456")
        let same = SecretBytes(utf8: "123456")
        let different = SecretBytes(utf8: "123457")

        let countBefore = pin.count
        let emptyBefore = pin.isEmpty
        let matchesSame = pin.constantTimeEquals(same)
        let matchesDifferent = pin.constantTimeEquals(different)
        let copiedData = pin.withUnsafeBytes { Data($0) }

        #expect(countBefore == 6)
        #expect(!emptyBefore)
        #expect(matchesSame)
        #expect(!matchesDifferent)
        #expect(copiedData == Data("123456".utf8))

        let duplicated = pin.duplicate()
        let duplicatedMatches = duplicated.constantTimeEquals(same)
        #expect(duplicatedMatches)

        pin.wipe()
        let emptyAfter = pin.isEmpty
        let countAfter = pin.count
        #expect(emptyAfter)
        #expect(countAfter == 0)

        var scratch = Data("secret".utf8)
        SecretBytes.zeroize(&scratch)
        #expect(scratch.isEmpty)
    }

    @Test("LineBuffer handles split chunks, CRLF, and drops oversized lines safely")
    func lineBufferChunkingAndBounds() {
        var buffer = LineBuffer(maxLineBytes: 16)

        #expect(buffer.append(Data("hel".utf8)).isEmpty)
        #expect(buffer.append(Data("lo\r\nwor".utf8)) == [Data("hello".utf8)])
        #expect(buffer.append(Data("ld\n".utf8)) == [Data("world".utf8)])

        let oversized = Data(repeating: 0x41, count: 32) + Data("\nok\n".utf8)
        #expect(buffer.append(oversized) == [Data("ok".utf8)])

        #expect(buffer.append(Data("incomplete".utf8)).isEmpty)
        buffer.clear()
        #expect(buffer.append(Data("fresh\n".utf8)) == [Data("fresh".utf8)])
    }

    private func sshFidoTarget(_ request: PromptRequest) -> SSHFidoKeyTarget? {
        guard case .secret(let sshFidoKey, _, _, _, _, _) = request.payload else {
            return nil
        }
        return sshFidoKey
    }

    @Test("PromptRequest.sshAskPass classifies OpenSSH FIDO2 PIN, passphrase, confirm, and presence prompts")
    func askPassPromptClassification() {
        let fidoKey = PromptRequest.sshAskPass(
            arguments: ["Enter PIN for ED25519-SK key /Users/alice/.ssh/id_ed25519_sk: "],
            promptHint: nil
        )
        #expect(
            sshFidoTarget(fidoKey)
                == SSHFidoKeyTarget(keyType: "ED25519-SK", keyPath: "/Users/alice/.ssh/id_ed25519_sk"))
        #expect(sshFidoTarget(fidoKey)?.cacheKey == "fido:/Users/alice/.ssh/id_ed25519_sk")

        let fidoQuoted = PromptRequest.sshAskPass(
            arguments: ["Enter PIN for ECDSA-SK key '/Users/alice/.ssh/id_ecdsa_sk':"],
            promptHint: nil
        )
        #expect(
            sshFidoTarget(fidoQuoted) == SSHFidoKeyTarget(keyType: "ECDSA-SK", keyPath: "/Users/alice/.ssh/id_ecdsa_sk")
        )
        #expect(sshFidoTarget(fidoQuoted)?.cacheKey == "fido:/Users/alice/.ssh/id_ecdsa_sk")

        let fidoAuth = PromptRequest.sshAskPass(
            arguments: ["Enter PIN for authenticator: "],
            promptHint: ""
        )
        #expect(sshFidoTarget(fidoAuth) == SSHFidoKeyTarget(keyType: nil, keyPath: nil))
        #expect(sshFidoTarget(fidoAuth)?.cacheKey == "fido:authenticator")

        let fidoSignKey = PromptRequest.sshAskPass(
            arguments: ["Enter PIN for ED25519-SK key: "],
            promptHint: nil
        )
        #expect(sshFidoTarget(fidoSignKey) == SSHFidoKeyTarget(keyType: "ED25519-SK", keyPath: nil))
        #expect(sshFidoTarget(fidoSignKey)?.cacheKey == "fido:authenticator")

        let fidoAgentPresence = PromptRequest.sshAskPass(
            arguments: ["Enter PIN and confirm user presence for ED25519-SK key SHA256:abc123: "],
            promptHint: nil
        )
        #expect(sshFidoTarget(fidoAgentPresence) == SSHFidoKeyTarget(keyType: "ED25519-SK", keyPath: "SHA256:abc123"))
        #expect(sshFidoTarget(fidoAgentPresence)?.cacheKey == "fido:SHA256:abc123")

        let fidoCertKey = PromptRequest.sshAskPass(
            arguments: ["Enter PIN for ED25519-SK-CERT key /Users/alice/.ssh/id_ed25519_sk: "],
            promptHint: nil
        )
        #expect(
            sshFidoTarget(fidoCertKey)
                == SSHFidoKeyTarget(keyType: "ED25519-SK-CERT", keyPath: "/Users/alice/.ssh/id_ed25519_sk"))
        #expect(sshFidoTarget(fidoCertKey)?.cacheKey == "fido:/Users/alice/.ssh/id_ed25519_sk")

        let fidoCertPresence = PromptRequest.sshAskPass(
            arguments: ["Enter PIN and confirm user presence for ECDSA-SK-CERT key SHA256:cert123: "],
            promptHint: nil
        )
        #expect(
            sshFidoTarget(fidoCertPresence) == SSHFidoKeyTarget(keyType: "ECDSA-SK-CERT", keyPath: "SHA256:cert123"))

        let fidoCertUnnamed = PromptRequest.sshAskPass(
            arguments: ["Enter PIN for ED25519-SK-CERT key: "],
            promptHint: nil
        )
        #expect(sshFidoTarget(fidoCertUnnamed) == SSHFidoKeyTarget(keyType: "ED25519-SK-CERT", keyPath: nil))

        let passphrase = PromptRequest.sshAskPass(
            arguments: ["Enter passphrase for key '/Users/alice/.ssh/id_ed25519': "],
            promptHint: nil
        )
        #expect(
            passphrase.payload
                == .secret(sshFidoKey: nil, keyLabel: "/Users/alice/.ssh/id_ed25519", allowsEmptySecret: false)
        )

        let confirm = PromptRequest.sshAskPass(
            arguments: ["Allow use of key id_ed25519_sk?"],
            promptHint: "confirm"
        )
        #expect(confirm.payload == .confirm)

        let presence = PromptRequest.sshAskPass(
            arguments: ["Confirm user presence for key ED25519-SK SHA256:abc"],
            promptHint: "none"
        )
        #expect(presence.payload == .touchPresence)
    }

    @Test("PromptRequest.sshAskPass rejects crafted non-OpenSSH PIN prompts as generic passphrase")
    func askPassPromptRejectsCraftedPrompts() {
        let craftedSamples = [
            "Enter PIN for my-sk-server:",
            "Enter PIN for my fido vault:",
            "Enter PIN for security key backup:",
            "Enter PIN for authenticator evil-host:",
            "Enter PIN for -SK key /tmp/key:",
            "Enter PIN for -SK-CERT key /tmp/key:",
            "Enter PIN for ED25519-CERT key /tmp/key:",
            "Enter PIN for FIDO key /tmp/key:",
            "Enter PIN for ED25519-SK key :",
            "Enter PIN for ED25519-SK key '':",
            "enter pin for authenticator:",
        ]

        for sample in craftedSamples {
            let prompt = PromptRequest.sshAskPass(arguments: [sample], promptHint: nil)
            #expect(
                prompt.payload == .secret(sshFidoKey: nil, keyLabel: nil, allowsEmptySecret: false),
                "Expected generic secret prompt for '\(sample)'"
            )
        }
    }

    @Test("TOMLParser and AppConfig parse full config, failClosed, and bundled default-config.toml cleanly")
    func tomlAndAppConfigParsing() throws {
        #expect(AppConfig.default.cache.requireTouchID == false)
        #expect(AppConfig.failClosed.cache.enabled == false)
        #expect(AppConfig.failClosed.cache.ttlSeconds == 0)
        #expect(AppConfig.failClosed.cache.requireTouchID == true)
        #expect(AppConfig.failClosed.confirmation.defaultAction == .deny)
        #expect(AppConfig.failClosed.confirmation.requireTouchID == true)
        #expect(AppConfig.failClosed.confirmation.timeoutSeconds == 30)

        let defaultURL = try #require(AppConfig.defaultTOMLURL())
        #expect(FileManager.default.fileExists(atPath: defaultURL.path))
        let defaultTOML = try AppConfig.loadDefaultTOML()
        let defaultParsed = try AppConfig.parse(toml: defaultTOML)
        #expect(defaultParsed == AppConfig.default)
        #expect(defaultParsed == AppConfig())

        let customTOML = """
            [cache]
            enabled = true
            ttl = "1h30m"
            require_touch_id = true

            [askpass]
            confirm_unknown_callers = true
            trusted_callers = [
                "ssh",
                "ssh-add",
            ]

            [confirmation]
            default_action = "deny"
            require_touch_id = true
            timeout = "45s"

            [devices.aliases]
            "1050:0407:1111" = "Work Key"

            [devices.preferences]
            "~/.ssh/id_ed25519_sk" = "1050:0407:1111"

            [log_stream]
            predicate = 'subsystem == "com.apple.CryptoTokenKit"'
            no_filter = false
            """

        let config = try AppConfig.parse(toml: customTOML)
        #expect(config.cache.ttlSeconds == 5_400)
        #expect(config.cache.requireTouchID)
        #expect(config.askpass.trustedCallers == ["ssh", "ssh-add"])
        #expect(config.confirmation.defaultAction == .deny)
        #expect(config.confirmation.requireTouchID)
        #expect(config.confirmation.timeoutSeconds == 45)
        #expect(config.devices.aliases["1050:0407:1111"] == "Work Key")
        #expect(config.devices.preferences["~/.ssh/id_ed25519_sk"] == "1050:0407:1111")
        #expect(config.logStream.predicate == "subsystem == \"com.apple.CryptoTokenKit\"")
    }

    @Test("AppConfig.defaultConfigURL follows XDG_CONFIG_HOME when absolute and falls back to ~/.config")
    func defaultConfigURLFollowsXDGSpec() {
        let home = URL(fileURLWithPath: "/Users/example", isDirectory: true)
        #expect(
            AppConfig.defaultConfigURL(environment: ["XDG_CONFIG_HOME": "/custom/xdg"], homeDirectory: home).path
                == "/custom/xdg/touchy/config.toml"
        )
        #expect(
            AppConfig.defaultConfigURL(environment: [:], homeDirectory: home).path
                == "/Users/example/.config/touchy/config.toml"
        )
        #expect(
            AppConfig.defaultConfigURL(environment: ["XDG_CONFIG_HOME": ""], homeDirectory: home).path
                == "/Users/example/.config/touchy/config.toml"
        )
        #expect(
            AppConfig.defaultConfigURL(environment: ["XDG_CONFIG_HOME": "relative/config"], homeDirectory: home).path
                == "/Users/example/.config/touchy/config.toml"
        )
    }

    @Test("AppConfig rejects unknown keys, non-table sections, and duration overflows")
    func appConfigRejectsInvalidSchemaAndDurations() throws {
        #expect(throws: AppConfigError.unknownKey(key: "mystery")) {
            _ = try AppConfig.parse(toml: "[mystery]\nfoo = true\n")
        }
        #expect(throws: AppConfigError.unknownKey(key: "cache.wipe_on_sleep")) {
            _ = try AppConfig.parse(toml: "[cache]\nwipe_on_sleep = true\n")
        }
        #expect(throws: AppConfigError.unknownKey(key: "askpass.extra")) {
            _ = try AppConfig.parse(toml: "[askpass]\nextra = true\n")
        }
        #expect(throws: AppConfigError.unknownKey(key: "pinentry.extra")) {
            _ = try AppConfig.parse(toml: "[pinentry]\nextra = true\n")
        }
        #expect(throws: AppConfigError.unknownKey(key: "confirmation.extra")) {
            _ = try AppConfig.parse(toml: "[confirmation]\nextra = true\n")
        }
        #expect(throws: AppConfigError.unknownKey(key: "devices.extra")) {
            _ = try AppConfig.parse(toml: "[devices]\nextra = \"x\"\n")
        }
        #expect(throws: AppConfigError.unknownKey(key: "log_stream.extra")) {
            _ = try AppConfig.parse(toml: "[log_stream]\nextra = true\n")
        }

        #expect(throws: AppConfigError.invalidValue(key: "cache", detail: "expected table")) {
            _ = try AppConfig.parse(toml: "cache = true\n")
        }
        #expect(throws: AppConfigError.invalidValue(key: "devices.aliases", detail: "expected table")) {
            _ = try AppConfig.parse(toml: "[devices]\naliases = \"not-a-table\"\n")
        }

        let maxAllowed = try AppConfig.parse(toml: "[cache]\nttl = \"24h\"\n")
        #expect(maxAllowed.cache.ttlSeconds == 86_400)

        let invalidDurations = [
            "[cache]\nttl = \"999999999999999999999h\"\n",
            "[cache]\nttl = \"2562047788015216h\"\n",
            "[cache]\nttl = \"24h1s\"\n",
            "[cache]\nttl = 86401\n",
            "[cache]\nttl = -1\n",
            "[cache]\nttl = \"9223372036854775807\"\n",
        ]
        for toml in invalidDurations {
            #expect(throws: AppConfigError.self) {
                _ = try AppConfig.parse(toml: toml)
            }
        }
    }

    @Test("TOMLParser enforces nesting depth, array element count, and line limits")
    func tomlParserBounds() throws {
        let deepArray = "a = " + String(repeating: "[", count: 17) + "1" + String(repeating: "]", count: 17)
        #expect(throws: TOMLParseError.self) {
            _ = try TOMLParser.parse(deepArray)
        }

        let deepKeyPath = (1...17).map { "k\($0)" }.joined(separator: ".") + " = 1"
        #expect(throws: TOMLParseError.self) {
            _ = try TOMLParser.parse(deepKeyPath)
        }

        let deepCombinedPath =
            "[" + (1...10).map { "t\($0)" }.joined(separator: ".") + "]\n"
            + (1...7).map { "k\($0)" }.joined(separator: ".") + " = 1\n"
        #expect(throws: TOMLParseError.self) {
            _ = try TOMLParser.parse(deepCombinedPath)
        }

        let tooManyElements = "items = [" + (0..<1_025).map { "\"\($0)\"" }.joined(separator: ", ") + "]"
        #expect(throws: TOMLParseError.self) {
            _ = try TOMLParser.parse(tooManyElements)
        }

        let tooManyLines = String(repeating: "\n", count: 4_097)
        #expect(throws: TOMLParseError.self) {
            _ = try TOMLParser.parse(tooManyLines)
        }

        let multilineItems = (0..<500).map { "    \"item-\($0)\"," }.joined(separator: "\n")
        let multilineTOML = "items = [\n\(multilineItems)\n]\n"
        let parsed = try TOMLParser.parse(multilineTOML)
        if case .array(let items) = parsed["items"] {
            #expect(items.count == 500)
        } else {
            Issue.record("Expected items array in parsed TOML")
        }
    }

    @Test("AppConfig.load warns on loose permissions without failing, and rejects FIFOs and oversized files")
    func appConfigLoadWarningsAndBounds() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("touchy-config-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: tempDir.path)
        let configURL = tempDir.appendingPathComponent("config.toml")

        let missing = try AppConfig.load(from: configURL)
        #expect(missing.config == AppConfig.default)
        #expect(missing.warnings.isEmpty)

        try AppConfig.loadDefaultTOML().write(to: configURL, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: configURL.path)
        let ok = try AppConfig.load(from: configURL)
        #expect(ok.config == AppConfig.default)
        #expect(ok.warnings.isEmpty)

        try FileManager.default.setAttributes([.posixPermissions: 0o664], ofItemAtPath: configURL.path)
        let loose = try AppConfig.load(from: configURL)
        #expect(loose.config == AppConfig.default)
        #expect(loose.warnings == [.insecurePermissions(path: configURL.path, mode: 0o664)])
        #expect(!loose.warnings[0].localizedMessage.isEmpty)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: configURL.path)

        try FileManager.default.setAttributes([.posixPermissions: 0o775], ofItemAtPath: tempDir.path)
        let looseDir = try AppConfig.load(from: configURL)
        #expect(looseDir.config == AppConfig.default)
        #expect(looseDir.warnings == [.insecurePermissions(path: tempDir.path, mode: 0o775)])
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: tempDir.path)

        let fifoURL = tempDir.appendingPathComponent("fifo.toml")
        #expect(mkfifo(fifoURL.path, 0o600) == 0)
        #expect(throws: AppConfigError.notARegularFile(path: fifoURL.path)) {
            _ = try AppConfig.load(from: fifoURL)
        }

        let largeURL = tempDir.appendingPathComponent("large.toml")
        let oversizedContent = String(repeating: "#", count: AppConfig.maxConfigBytes + 1)
        try oversizedContent.write(to: largeURL, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: largeURL.path)
        #expect(
            throws: AppConfigError.fileTooLarge(
                path: largeURL.path,
                size: AppConfig.maxConfigBytes + 1,
                limit: AppConfig.maxConfigBytes
            )
        ) {
            _ = try AppConfig.load(from: largeURL)
        }
    }

    @Test("L10n loads compiled String Catalog and resolves plural variations and formatters")
    func localizationCatalogLoads() {
        #expect(L10n.resourceBundle.path(forResource: "Localizable", ofType: "strings") != nil)
        #expect(L10n.resourceBundle.path(forResource: "Localizable", ofType: "stringsdict") != nil)
        #expect(L10n.Menu.actionQuit == "Quit touchy")
        #expect(L10n.Prompt.retriesLeft(1) == "1 attempt left")
        #expect(L10n.Prompt.retriesLeft(3) == "3 attempts left")
        #expect(L10n.Menu.cacheEmpty == "No PIN cached")
        #expect(L10n.Menu.cacheDisabled == "PIN cache disabled")
        #expect(L10n.Menu.cacheUnavailable == "PIN cache unavailable")
        #expect(L10n.Menu.cacheSummary(count: 1, remaining: "5m") == "PIN cached for 5m")
        #expect(L10n.Menu.cacheSummary(count: 2, remaining: "5m") == "2 PINs cached for 5m")
        #expect(L10n.Menu.cacheSummary(count: 1, remaining: nil) == "PIN cached")
        #expect(L10n.Menu.cacheSummary(count: 3, remaining: nil) == "3 PINs cached")
        #expect(L10n.Verify.invalidPin(remaining: 1) == "Incorrect PIN. 1 attempt remaining before lockout.")
        #expect(L10n.Verify.invalidPin(remaining: 4) == "Incorrect PIN. 4 attempts remaining.")
        #expect(L10n.Verify.invalidPin(remaining: nil) == "Incorrect PIN. Try again.")
        #expect(L10n.Verify.invalidLength(min: 4, max: 63) == "PIN must be between 4 and 63 characters.")
        #expect(L10n.Menu.remainingHoursMinutes(hours: 1, minutes: 30) == "1h 30m")
        #expect(L10n.Menu.remainingHours(2) == "2h")
        #expect(L10n.Menu.remainingMinutes(15) == "15m")
        #expect(L10n.Menu.remainingSeconds(45) == "45s")
        #expect(L10n.Notification.touchBody("FIDO2") == "FIDO2 authentication is waiting for touch")
        #expect(L10n.CLI.daemonTimeout(detail: "timeout") == "Timed out waiting for touchy.app: timeout")
        #expect(L10n.Prompt.cacheRemember("15m", requireTouchID: false) == "Remember for 15m or until unplugged")
        #expect(L10n.Prompt.cacheRemember("15m", requireTouchID: true) == "Remember for 15m and verify each use")
        #expect(L10n.Prompt.titleGPGPassphrase == "Unlock OpenPGP Key")
        #expect(L10n.Prompt.titleGPGNewPassphrase == "Create Passphrase")
        #expect(L10n.Prompt.titleGPGPIN == "Enter OpenPGP PIN")
        #expect(L10n.Prompt.titleGPGConfirm == "GnuPG Confirmation")
        #expect(L10n.Prompt.titleGPGMessage == "GnuPG Notice")
        #expect(L10n.Prompt.placeholderRepeat == "Repeat passphrase")
        #expect(L10n.Prompt.repeatMismatch == "Passphrases do not match.")
        #expect(L10n.Prompt.buttonOK == "OK")
        #expect(L10n.Prompt.gpgRequest == "GnuPG prompt")
        #expect(L10n.Prompt.gpgConfirmDefaultMessage == "Allow this GnuPG operation?")
    }

    @Test("PromptRequest roundtrips structured SSH and GPG prompts and isolates FIDO2 targets")
    func promptRequestRoundtripAndSSHMapping() throws {
        let fido = PromptRequest.sshAskPass(
            arguments: ["Enter PIN for ED25519-SK key '/Users/alice/.ssh/id_ed25519_sk':"]
        )
        #expect(fido.origin == .ssh)
        #expect(
            fido.payload
                == .secret(
                    sshFidoKey: SSHFidoKeyTarget(keyType: "ED25519-SK", keyPath: "/Users/alice/.ssh/id_ed25519_sk"),
                    keyLabel: "/Users/alice/.ssh/id_ed25519_sk",
                    allowsEmptySecret: false
                )
        )

        let gpgRepeat = PromptRequest(
            origin: .gpg,
            title: "Create Key",
            body: "Enter a new passphrase",
            payload: .secret(
                sshFidoKey: nil,
                keyLabel: nil,
                fieldPrompt: "Passphrase:",
                errorText: "Too short",
                repeatSpec: SecretRepeatSpec(prompt: "Repeat:", mismatchError: "Mismatch"),
                allowsEmptySecret: true
            ),
            buttons: PromptButtonLabels(ok: "Save", cancel: "Abort", notOk: nil),
            timeoutSeconds: 45
        )
        let encoded = try JSONEncoder().encode(gpgRepeat)
        let decoded = try JSONDecoder().decode(PromptRequest.self, from: encoded)
        #expect(decoded == gpgRepeat)

        let customPinentryTOML = """
            [pinentry]
            trusted_callers = ["/custom/bin/gpg-agent"]
            """
        let parsed = try AppConfig.parse(toml: customPinentryTOML)
        #expect(parsed.pinentry.trustedCallers == ["/custom/bin/gpg-agent"])
    }
}
