import AppKit
import Testing
import TouchyAskPassIPC
import TouchyCore
import TouchyFIDOCTAP

@testable import touchy

@MainActor
@Suite("Compact askpass panel", .serialized)
struct PromptTests {
    private func device(
        _ id: String = "1050:0407:1234",
        name: String = "Yubico YubiKey 5C NFC OTP+FIDO+CCID",
        retries: Int? = 8,
        probed: Bool = true
    ) -> FIDODeviceInfo {
        FIDODeviceInfo(
            id: id, productName: name, vendorID: 0x1050, productID: 0x0407,
            supportsClientPin: probed, ctap2Probed: probed, retriesRemaining: retries)
    }

    private func model(
        _ text: String = "Enter PIN for ED25519-SK key '/Users/me/.ssh/id_ed25519_sk':",
        hint: String? = nil, devices: [FIDODeviceInfo] = [], preferred: String? = nil,
        path: String = "/usr/bin/ssh", trusted: Bool = true, config: AppConfig = .default,
        isCachingSupported: Bool = true
    ) -> AskPassPromptViewModel {
        let name = path.isEmpty ? "unknown" : (path as NSString).lastPathComponent
        let caller = CallerProcessInfo(
            executableName: name, executablePath: path,
            chain: path.isEmpty ? [] : ["Terminal", "zsh", "git", name])
        return AskPassPromptViewModel(
            request: PromptRequest.sshAskPass(arguments: [text], promptHint: hint), caller: caller,
            isCallerTrusted: trusted, devices: devices, preferredDeviceID: preferred, config: config,
            isCachingSupported: isCachingSupported)
    }

    @Test func singleKeyAndFallbackNames() {
        let key = device()
        let long = model(devices: [key], path: "/opt/workbench/libexec/workbench-remote-development-ssh")
        #expect(long.title == "Unlock Yubico YubiKey 5C NFC OTP+FIDO+CCID")
        #expect(long.keyName == "id_ed25519_sk")
        #expect(long.callerDisplayChain == "Terminal → zsh → git → workbench-remote-development-ssh")
        #expect(long.canCacheForSelectedDevice && long.rememberPIN)
        var config = AppConfig.default
        config.devices.aliases[key.id] = "Work YubiKey"
        #expect(model(devices: [key], config: config).title == "Unlock Work YubiKey")
        let unnamed = model(devices: [device(name: "")])
        #expect(unnamed.title == "Unlock FIDO2 Key")
        #expect(unnamed.selectedDeviceName == nil)
        #expect(unnamed.selectedDevice?.id == key.id)
    }

    @Test func callerAndDeviceNamesArePlainText() {
        let named = model(
            "Enter PIN for ED25519-SK key '/me/.ssh/id_\u{2066}sk':",
            devices: [device(name: "Test\n\u{202E}Key")],
            path: "/opt/local/extra\u{202E}name", trusted: false)
        #expect(named.callerName == "extraname")
        #expect(named.callerPath == "/opt/local/extraname")
        #expect(named.keyName == "id_sk")
        #expect(named.selectedDeviceName == "Test Key")
        #expect(!named.rememberPIN && !named.canCacheForSelectedDevice)

        let unknown = model(devices: [device()], path: "", trusted: false)
        #expect(unknown.callerPath.isEmpty)
        #expect(unknown.callerDisplayChain == L10n.Prompt.unavailable)
        #expect(!unknown.canCacheForSelectedDevice)
    }

    @Test func alternatePrompts() {
        let passphrase = model("Enter passphrase for key '/Users/me/.ssh/id_ed25519':")
        #expect(!passphrase.isChallenge)
        #expect(passphrase.keyName == "id_ed25519")
        #expect(passphrase.primaryButtonTitle == "Continue")
        #expect(!passphrase.canCacheForSelectedDevice)

        let challenge = model("Enter\tverification code\nfor key foo:")
        #expect(challenge.isChallenge)
        #expect(challenge.sanitizedPromptMessage == "Enter verification code\nfor key foo:")
        #expect(challenge.keyName == nil)
        #expect(challenge.placeholder == "Response")

        let confirm = model("Allow use of key?\nOne request", hint: "confirm")
        #expect(confirm.mode == .confirm)
        #expect(confirm.sanitizedPromptMessage.contains("\n"))
        #expect(confirm.primaryButtonTitle == "Allow Once")
        #expect(confirm.confirmationDeadline != nil)
        var approved = false
        confirm.onApproveConfirm = { approved = true }
        confirm.triggerSubmit()
        #expect(approved)

        let unlimited = model("", hint: "confirm", config: AppConfig(confirmation: .init(timeoutSeconds: 0)))
        #expect(unlimited.confirmationDeadline == nil)
    }

    private let fingerprint = "SHA256:0123456789abcdefghijklmnopqrstuvwxyzABC+/DE"

    private func firstConnection(notes: String, legacy: Bool = false) -> String {
        """
        The authenticity of host '[git.example.org]:2222 ([2001:db8::42]:2222)' can't be established.
        ED25519 key fingerprint is\(legacy ? " " : ": ")\(fingerprint)\(legacy ? "." : "")
        \(notes)
        Are you sure you want to continue connecting (yes/no/[fingerprint])?
        """
    }

    @Test func firstConnectionKeepsTheCompleteIdentityAndAllAliases() throws {
        let notes =
            "This host key is known by the following other names/addresses:\n"
            + (1...25).map { "    ~/.ssh/known_hosts:\($0): git-\($0).example.org" }.joined(separator: "\n")
        for legacy in [false, true] {
            let raw = firstConnection(notes: notes, legacy: legacy)
            let prompt = model(raw + " ")
            #expect(prompt.sanitizedPromptMessage == raw)
            #expect(prompt.title == "Trust this host?")
            guard case .host(let host) = prompt.question else {
                Issue.record("Expected the host identity and key fingerprint.")
                continue
            }
            #expect(host.name == "[git.example.org]:2222")
            #expect(host.address == "[2001:db8::42]:2222")
            #expect(host.algorithm == "ED25519")
            #expect(host.fingerprint == fingerprint)
            #expect(host.notes == notes)
        }
    }

    @Test func onlyExplicitChoicesUseTextAnswers() {
        let warning = "Warning: conflicting keys\nOffending key in /tmp/hosts:2\nContinue connecting (yes/no)?"
        for text in [warning, "Accept updated hostkeys? (yes/no):", "Proceed (YES/NO)"] {
            let prompt = model(text)
            #expect(prompt.question == .plain(text))
            #expect(prompt.primaryButtonTitle == "Yes")
            #expect(prompt.confirmationDeadline == nil)
            #expect(!prompt.canCacheForSelectedDevice)
            var responses: [String] = []
            prompt.onSubmitSecret = { reply, device, remember in
                #expect(device == nil && !remember)
                responses.append(reply.withUnsafeBytes { String(decoding: $0, as: UTF8.self) })
            }
            prompt.triggerSubmit()
            #expect(responses.isEmpty)
            prompt.inputState = .active
            prompt.handleSubmittedSecret(SecretBytes(utf8: "fixture"))
            prompt.triggerSubmit()
            prompt.answerQuestion(yes: false)
            #expect(responses == ["yes", "no"])
        }
    }

    @Test func ambiguousTextAndExplicitHintsKeepTheirOriginalFlow() {
        for text in [
            "Enter verification code (yes/no previously requested):", "Are you sure?",
            "Respond (yes/no)?\nOne-time password:", "Enter passphrase for key (yes/no):",
            "Enter PIN for ED25519-SK key (yes/no):", "Enter response (y/n)", "(yes/no)?",
            "Proceed (ye\u{202E}s/no)?",
        ] {
            #expect(model(text).question == nil)
        }
        let permission = model("Allow use of key? (yes/no)", hint: "confirm")
        #expect(permission.question == nil && permission.mode == .confirm)
        #expect(permission.primaryButtonTitle == "Allow Once")
        let banner = String(repeating: "long banner\r\n", count: 80)
        let challenge = model(banner + "Enter co\u{202e}de:\u{7}")
        #expect(challenge.sanitizedPromptMessage == String(repeating: "long banner\n", count: 80) + "Enter code:")
        #expect(challenge.question == nil)
    }

    @Test func keyChangeClearsTheOldPINAndPreservesPerKeyRetries() {
        let keys = [device("unavailable", retries: nil, probed: false), device("work"), device("locked", retries: 0)]
        let prompt = model(devices: keys, preferred: "work")
        prompt.inputState = .active
        #expect(prompt.selectedDeviceID == "work")
        #expect(prompt.canCacheForSelectedDevice)
        #expect(prompt.selectedDeviceRetries == 8)
        prompt.presentVerificationFailure(message: "Incorrect PIN", updatedRetries: 1, deviceID: "work")
        #expect(prompt.selectedDeviceRetries == 1)
        #expect(prompt.errorMessage == L10n.Prompt.incorrectLastAttempt)
        var wiped = false
        prompt.registerSecretFieldScrubber { wiped = true }
        prompt.hasEnteredSecret = true
        prompt.selectedDeviceID = "unavailable"
        #expect(wiped && !prompt.hasEnteredSecret && prompt.errorMessage == nil)
        #expect(prompt.selectedDeviceRetries == nil)
        #expect(!prompt.canCacheForSelectedDevice && !prompt.rememberPIN)
        #expect(prompt.primaryButtonTitle == "Continue")
        prompt.selectedDeviceID = "locked"
        #expect(prompt.isLocked && !prompt.entryEnabled)
        prompt.selectedDeviceID = "work"
        #expect(prompt.selectedDeviceRetries == 1 && prompt.entryEnabled)
    }

    @Test func hidesCachingWhenSecureEnclaveIsUnavailable() {
        let prompt = model(devices: [device()], isCachingSupported: false)
        #expect(prompt.cacheDescription == nil)
        #expect(!prompt.rememberPIN)
        #expect(!prompt.canCacheForSelectedDevice)

        prompt.inputState = .active
        prompt.hasEnteredSecret = true
        prompt.rememberPIN = true
        var submittedRemember: Bool?
        prompt.onSubmitSecret = { _, _, remember in
            submittedRemember = remember
        }
        prompt.handleSubmittedSecret(SecretBytes(utf8: "123456"))
        #expect(submittedRemember == false)
    }

    @Test func submissionRequiresActiveInputAndNeverCachesUnknownRequests() {
        let prompt = model(devices: [device()], path: "/tmp/key-helper", trusted: false)
        prompt.hasEnteredSecret = true
        prompt.rememberPIN = true
        prompt.registerPrimarySecretExtractor { SecretBytes(utf8: "fixture") }
        var submissions = 0
        prompt.onSubmitSecret = { _, _, remember in
            #expect(!remember)
            submissions += 1
        }
        for state in [AskPassPromptViewModel.InputState.inactive, .unavailable] {
            prompt.inputState = state
            prompt.triggerSubmit()
            prompt.handleSubmittedSecret(SecretBytes(utf8: "fixture"))
        }
        #expect(submissions == 0)
        prompt.inputState = .active
        prompt.triggerSubmit()
        #expect(prompt.isVerifying && !prompt.entryEnabled)
        #expect(submissions == 1)
        prompt.triggerSubmit()
        prompt.handleSubmittedSecret(SecretBytes(utf8: "fixture"))
        #expect(submissions == 1)
    }

    private func drainMainRunLoop() {
        RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.005))
    }

    private func layout(_ view: NSView, until ready: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(2))
        repeat {
            view.layoutSubtreeIfNeeded()
            drainMainRunLoop()
            if ready() { return }
            try await Task.sleep(for: .milliseconds(10))
        } while ContinuousClock.now < deadline
        Issue.record("The panel did not reach the expected layout.")
    }

    private func secureField(in view: NSView) -> NSSecureTextField? {
        if let field = view as? NSSecureTextField { return field }
        for child in view.subviews {
            if let found = secureField(in: child) { return found }
        }
        return nil
    }

    @Test func longHostPromptsHaveBoundedHeightAndNoSecretField() async throws {
        _ = NSApplication.shared
        let prompt = model(firstConnection(notes: String(repeating: "    alias.example.org\n", count: 120)))
        prompt.inputState = .active
        let controller = AskPassPanelController(viewModel: prompt) {}
        defer { controller.dismiss(restoreFocus: false) }
        let panel = controller.panel
        panel.center()
        let view = try #require(panel.contentView)
        try await layout(view) { panel.frame.height > 415 }
        #expect(panel.frame.width == 476)
        #expect(panel.frame.height < 580)
        #expect(secureField(in: view) == nil)
        let height = panel.frame.height
        prompt.detailsExpanded = true
        try await layout(view) { panel.frame.height > height }
        #expect(panel.frame.height <= (panel.screen?.visibleFrame.height ?? .infinity))
        prompt.detailsExpanded = false
        try await layout(view) { panel.frame.height == height }

        var replies: [String] = []
        prompt.onSubmitSecret = { reply, _, _ in
            replies.append(reply.withUnsafeBytes { String(decoding: $0, as: UTF8.self) })
        }
        func key(_ code: UInt16, _ character: String, modifiers: NSEvent.ModifierFlags = []) throws {
            let event = try #require(
                NSEvent.keyEvent(
                    with: .keyDown, location: .zero, modifierFlags: modifiers, timestamp: 0,
                    windowNumber: panel.windowNumber, context: nil, characters: character,
                    charactersIgnoringModifiers: character, isARepeat: false, keyCode: code))
            _ = panel.performKeyEquivalent(with: event)
        }
        try key(36, "\r", modifiers: .command)
        #expect(replies.isEmpty)
        try key(36, "\r")
        #expect(replies == ["yes"])
        try key(53, "\u{1B}")
        #expect(replies == ["yes", "no"])
    }

    @Test func expandedDetailsResizeAnOffscreenPanel() async throws {
        _ = NSApplication.shared
        let prompt = model(devices: [device(name: "Work YubiKey")])
        prompt.inputState = .active
        let controller = AskPassPanelController(viewModel: prompt) {}
        defer { controller.dismiss(restoreFocus: false) }
        let panel = controller.panel
        panel.center()
        let view = try #require(panel.contentView)
        try await layout(view) { secureField(in: view) != nil }
        let field = try #require(secureField(in: view))
        let compact = panel.frame
        #expect(compact.width == 400)
        #expect(compact.height < 280)
        #expect(panel.sharingType == .none)
        field.stringValue = "fixture"
        let fieldTop = field.convert(field.bounds, to: nil).maxY - compact.height

        prompt.detailsExpanded = true
        try await layout(view) { panel.frame.height > compact.height + 80 }
        #expect(panel.frame.maxY == compact.maxY)
        #expect(secureField(in: view) === field)
        #expect(field.stringValue == "fixture")
        let expandedTop = field.convert(field.bounds, to: nil).maxY - panel.frame.height
        #expect(abs(expandedTop - fieldTop) <= 1)

        prompt.detailsExpanded = false
        try await layout(view) { panel.frame == compact }
        prompt.presentVerificationFailure(
            message: "Incorrect PIN", updatedRetries: 1, deviceID: prompt.selectedDeviceID)
        try await layout(view) { panel.frame.height > compact.height && field.stringValue.isEmpty }
    }

    private func allSecureFields(in view: NSView) -> [NSSecureTextField] {
        var found: [NSSecureTextField] = []
        if let field = view as? NSSecureTextField { found.append(field) }
        for child in view.subviews {
            found.append(contentsOf: allSecureFields(in: child))
        }
        return found
    }

    @Test func gpgGetPinIsolatesFidoAndAllowsEmptySecret() {
        let caller = CallerProcessInfo(
            executableName: "gpg-agent",
            executablePath: "/opt/homebrew/opt/gnupg/bin/gpg-agent",
            chain: ["gpg-agent"]
        )
        let request = PromptRequest(
            origin: .gpg,
            title: nil,
            body: "Please enter the PIN for OpenPGP card\nContinue (yes/no)?",
            payload: .secret(
                sshFidoKey: nil,
                keyLabel: nil,
                fieldPrompt: "PIN:",
                errorText: "Bad PIN (try 2 of 3)",
                repeatSpec: nil,
                allowsEmptySecret: true
            ),
            buttons: PromptButtonLabels(ok: "Unlock Card", cancel: "Abort", notOk: nil),
            timeoutSeconds: 30
        )
        let vm = AskPassPromptViewModel(
            request: request,
            caller: caller,
            isCallerTrusted: true,
            devices: [device()],
            preferredDeviceID: device().id,
            config: .default
        )
        #expect(vm.origin == .gpg)
        #expect(vm.mode == .passphrase)
        #expect(vm.title == L10n.Prompt.titleGPGPIN)
        #expect(vm.placeholder == "PIN")
        #expect(vm.primaryButtonTitle == "Unlock Card")
        #expect(vm.negativeButtonTitle == "Abort")
        #expect(vm.errorMessage == "Bad PIN (try 2 of 3)")
        #expect(vm.devices.isEmpty)
        #expect(!vm.canCacheForSelectedDevice && !vm.rememberPIN && vm.cacheDescription == nil)
        #expect(vm.question == nil)
        #expect(vm.allowsEmptySecret)
        #expect(vm.confirmationDeadline != nil)

        var submittedCount: Int?
        vm.inputState = .active
        vm.onSubmitSecret = { secret, deviceID, remember in
            #expect(deviceID == nil && !remember)
            submittedCount = secret.count
        }
        vm.handleSubmittedSecret(SecretBytes())
        #expect(submittedCount == 0)
    }

    @Test func gpgRepeatPassphraseChecksMatchAndScrubsBothFields() async throws {
        _ = NSApplication.shared
        let caller = CallerProcessInfo(
            executableName: "gpg-agent",
            executablePath: "/opt/homebrew/opt/gnupg/bin/gpg-agent",
            chain: ["gpg-agent"]
        )
        let request = PromptRequest(
            origin: .gpg,
            title: nil,
            body: "Enter a passphrase to protect your new key",
            payload: .secret(
                fieldPrompt: "Passphrase:",
                repeatSpec: SecretRepeatSpec(prompt: "Repeat:", mismatchError: "Does not match"),
                allowsEmptySecret: true
            ),
            buttons: PromptButtonLabels(ok: "OK", cancel: "Cancel")
        )
        let vm = AskPassPromptViewModel(
            request: request,
            caller: caller,
            isCallerTrusted: true,
            devices: [],
            preferredDeviceID: nil,
            config: .default
        )
        vm.inputState = .active
        #expect(vm.title == L10n.Prompt.titleGPGNewPassphrase)
        #expect(vm.hasRepeatField)
        #expect(vm.repeatPlaceholder == "Repeat")

        let controller = AskPassPanelController(viewModel: vm) {}
        defer { controller.dismiss(restoreFocus: false) }
        let view = try #require(controller.panel.contentView)
        try await layout(view) { allSecureFields(in: view).count == 2 }
        let fields = allSecureFields(in: view)

        var submitted: [String] = []
        vm.onSubmitSecret = { secret, deviceID, remember in
            #expect(deviceID == nil && !remember)
            submitted.append(secret.withUnsafeBytes { String(decoding: $0, as: UTF8.self) })
        }

        fields[0].stringValue = "first-secret"
        fields[1].stringValue = "other-secret"
        vm.triggerSubmit()
        #expect(submitted.isEmpty)
        #expect(vm.errorMessage == "Does not match")
        #expect(vm.shakeTrigger == 1)
        #expect(fields[0].stringValue.isEmpty && fields[1].stringValue.isEmpty)

        fields[0].stringValue = "matching-secret"
        fields[1].stringValue = "matching-secret"
        vm.triggerSubmit()
        #expect(submitted == ["matching-secret"])
        #expect(vm.errorMessage == nil)
        #expect(fields[0].stringValue.isEmpty && fields[1].stringValue.isEmpty)
    }

    @Test func gpgConfirmThreeButtonAndOneButtonMessage() {
        let caller = CallerProcessInfo(
            executableName: "gpg-agent",
            executablePath: "/opt/homebrew/opt/gnupg/bin/gpg-agent",
            chain: ["gpg-agent"]
        )
        let confirmReq = PromptRequest(
            origin: .gpg,
            title: "Delete Key?",
            body: "Delete secret key?",
            payload: .confirm,
            buttons: PromptButtonLabels(ok: "Delete", cancel: "Cancel", notOk: "Keep Key"),
            timeoutSeconds: 20
        )
        let confirmVM = AskPassPromptViewModel(
            request: confirmReq,
            caller: caller,
            isCallerTrusted: true,
            devices: [],
            preferredDeviceID: nil,
            config: .default
        )
        #expect(confirmVM.mode == .confirm)
        #expect(confirmVM.title == "Delete Key?")
        #expect(confirmVM.primaryButtonTitle == "Delete")
        #expect(confirmVM.negativeButtonTitle == "Cancel")
        #expect(confirmVM.notOkButtonTitle == "Keep Key")
        var didDecline = false
        confirmVM.onNotConfirm = { didDecline = true }
        confirmVM.declineConfirm()
        #expect(didDecline)

        let messageReq = PromptRequest(
            origin: .gpg,
            title: nil,
            body: "Smartcard reset complete.",
            payload: .message,
            buttons: PromptButtonLabels(ok: "Understood")
        )
        let messageVM = AskPassPromptViewModel(
            request: messageReq,
            caller: caller,
            isCallerTrusted: true,
            devices: [],
            preferredDeviceID: nil,
            config: .default
        )
        #expect(messageVM.mode == .message)
        #expect(messageVM.title == L10n.Prompt.titleGPGMessage)
        #expect(messageVM.primaryButtonTitle == "Understood")
        var approved = false
        messageVM.onApproveConfirm = { approved = true }
        messageVM.triggerSubmit()
        #expect(approved)
    }

    @Test func editMenuEnablesPasteAndSelectAllWhileBlockingSecretCopy() async throws {
        _ = NSApplication.shared
        let previousMenu = NSApplication.shared.mainMenu
        defer { NSApplication.shared.mainMenu = previousMenu }
        AppEditMenu.install()

        let mainMenu = try #require(NSApplication.shared.mainMenu)
        let editMenu = try #require(mainMenu.items.first?.submenu)
        #expect(editMenu.title == "Edit")

        let undoItem = try #require(editMenu.items.first { $0.action == Selector(("undo:")) })
        #expect(undoItem.keyEquivalent == "z")
        #expect(undoItem.target == nil)

        let redoItem = try #require(editMenu.items.first { $0.action == Selector(("redo:")) })
        #expect(redoItem.keyEquivalent == "z")
        #expect(redoItem.keyEquivalentModifierMask == [.command, .shift])
        #expect(redoItem.target == nil)

        let cutItem = try #require(editMenu.items.first { $0.action == #selector(NSText.cut(_:)) })
        #expect(cutItem.keyEquivalent == "x")
        #expect(cutItem.target == nil)

        let copyItem = try #require(editMenu.items.first { $0.action == #selector(NSText.copy(_:)) })
        #expect(copyItem.keyEquivalent == "c")
        #expect(copyItem.target == nil)

        let pasteItem = try #require(editMenu.items.first { $0.action == #selector(NSText.paste(_:)) })
        #expect(pasteItem.keyEquivalent == "v")
        #expect(pasteItem.target == nil)

        let selectAllItem = try #require(editMenu.items.first { $0.action == #selector(NSText.selectAll(_:)) })
        #expect(selectAllItem.keyEquivalent == "a")
        #expect(selectAllItem.target == nil)

        let prompt = model(devices: [device(name: "Work YubiKey")])
        prompt.inputState = .active
        let controller = AskPassPanelController(viewModel: prompt) {}
        defer { controller.dismiss(restoreFocus: false) }
        let view = try #require(controller.panel.contentView)
        try await layout(view) { secureField(in: view) != nil }
        let field = try #require(secureField(in: view))

        #expect(controller.panel.makeFirstResponder(field))
        field.stringValue = "secret"
        let editor = try #require(field.currentEditor() as? NSTextView)
        #expect(editor.responds(to: #selector(NSText.paste(_:))))
        #expect(editor.responds(to: #selector(NSText.selectAll(_:))))

        editor.selectAll(nil)
        #expect(editor.selectedRange() == NSRange(location: 0, length: 6))

        #expect(!editor.validateUserInterfaceItem(copyItem))
        #expect(!editor.validateUserInterfaceItem(cutItem))
    }
}
