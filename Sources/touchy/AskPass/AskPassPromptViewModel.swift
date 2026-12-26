import Foundation
import Observation
import TouchyAskPassIPC
import TouchyCore
import TouchyFIDOCTAP

enum AskPassSheetMode: Equatable {
    case fidoPIN
    case passphrase
    case confirm
    case message
}

@MainActor
@Observable
final class AskPassPromptViewModel {
    enum InputState {
        case waiting
        case active
        case inactive
        case unavailable
    }

    struct RepeatField: Equatable {
        let placeholder: String
        let mismatchMessage: String
    }

    enum Presentation: Equatable {
        case fidoPIN(keyName: String?)
        case passphrase(
            keyName: String?,
            isChallenge: Bool,
            allowsEmpty: Bool,
            repeatField: RepeatField?
        )
        case question(AskPassQuestion)
        case confirm(notOkTitle: String?)
        case message
    }

    let origin: PromptOrigin
    let presentation: Presentation
    let customTitle: String?
    let customFieldPrompt: String?
    let customOkTitle: String?
    let customCancelTitle: String?
    let sanitizedPromptMessage: String
    let callerName: String
    let callerPath: String
    let callerDisplayChain: String
    let isCallerTrusted: Bool
    let devices: [FIDODeviceInfo]
    let confirmationDeadline: ContinuousClock.Instant?
    let cacheDescription: String?
    private let deviceAliases: [String: String]

    var selectedDeviceID: String? {
        didSet {
            guard selectedDeviceID != oldValue else { return }
            scrubSecretField()
            errorMessage = nil
            if !canCacheForSelectedDevice { rememberPIN = false }
            focusTrigger += 1
        }
    }
    var detailsExpanded = false
    var rememberPIN: Bool
    var hasEnteredSecret = false
    private(set) var isVerifying = false
    var inputState: InputState = .waiting
    private(set) var errorMessage: String?
    var focusTrigger = 0
    var repeatFocusTrigger = 0
    private(set) var shakeTrigger = 0
    private var retriesByDeviceID: [String: Int] = [:]

    @ObservationIgnored private var secretFieldScrubber: (@MainActor () -> Void)?
    @ObservationIgnored private var repeatFieldScrubber: (@MainActor () -> Void)?
    @ObservationIgnored private var primarySecretExtractor: (@MainActor () -> SecretBytes)?
    @ObservationIgnored private var repeatSecretExtractor: (@MainActor () -> SecretBytes)?
    @ObservationIgnored var onSubmitSecret:
        ((consuming SecretBytes, _ selectedDeviceID: String?, _ remember: Bool) -> Void)?
    @ObservationIgnored var onApproveConfirm: (() -> Void)?
    @ObservationIgnored var onNotConfirm: (() -> Void)?
    @ObservationIgnored var onCancel: (() -> Void)?

    init(
        request: PromptRequest,
        caller: CallerProcessInfo,
        isCallerTrusted: Bool,
        devices: [FIDODeviceInfo],
        preferredDeviceID: String?,
        config: AppConfig,
        isCachingSupported: Bool = true
    ) {
        self.origin = request.origin
        self.isCallerTrusted = isCallerTrusted
        callerName = Self.sanitizePromptText(caller.executableName)
        callerPath = Self.sanitizePromptText(caller.executablePath, maxLength: 4096)
        callerDisplayChain =
            caller.chain.isEmpty
            ? (caller.executableName == "unknown" ? L10n.Prompt.unavailable : callerName)
            : caller.chain.map { Self.sanitizePromptText($0) }.joined(separator: " → ")

        let activeDevices = request.origin == .ssh ? devices : []
        self.devices = activeDevices
        deviceAliases = config.devices.aliases
        let selected = activeDevices.first { $0.id == preferredDeviceID } ?? activeDevices.first
        selectedDeviceID = selected?.id

        customTitle = request.title.flatMap { Self.nonEmptySanitized($0) }
        customOkTitle = request.buttons.ok.flatMap { Self.nonEmptySanitized($0) }
        customCancelTitle = request.buttons.cancel.flatMap { Self.nonEmptySanitized($0) }

        let message = request.body.replacingOccurrences(of: "\r\n", with: "\n")
        sanitizedPromptMessage = Self.sanitizePromptText(message, preserveLayout: true, maxLength: nil)

        switch request.payload {
        case .secret(
            let sshFidoKey,
            let keyLabel,
            let fieldPrompt,
            let initialError,
            let repeatSpec,
            let allowsEmpty
        ):
            if request.origin == .ssh, let sshFidoKey {
                let key =
                    Self.keyFilename(sshFidoKey.keyPath)
                    ?? sshFidoKey.keyType.flatMap { Self.nonEmptySanitized($0) }
                presentation = .fidoPIN(keyName: key)
                customFieldPrompt = nil
                errorMessage = nil
            } else {
                let filename = request.origin == .ssh ? Self.keyFilename(keyLabel) : nil
                let isChallenge = request.origin == .ssh && filename == nil
                customFieldPrompt = fieldPrompt.flatMap { Self.stripTrailingColon(Self.sanitizePromptText($0)) }
                errorMessage = initialError.flatMap {
                    Self.nonEmptySanitized($0, preserveLayout: true, maxLength: nil)
                }

                if request.origin == .ssh, isChallenge, message == sanitizedPromptMessage,
                    let parsedQuestion = AskPassQuestion(message)
                {
                    presentation = .question(parsedQuestion)
                } else {
                    let repeatField: RepeatField? =
                        if let repeatSpec, request.origin == .gpg {
                            RepeatField(
                                placeholder:
                                    Self.stripTrailingColon(Self.sanitizePromptText(repeatSpec.prompt))
                                    ?? L10n.Prompt.placeholderRepeat,
                                mismatchMessage:
                                    repeatSpec.mismatchError.flatMap {
                                        Self.nonEmptySanitized($0, preserveLayout: true, maxLength: nil)
                                    }
                                    ?? L10n.Prompt.repeatMismatch
                            )
                        } else {
                            nil
                        }
                    presentation = .passphrase(
                        keyName: isChallenge ? nil : filename,
                        isChallenge: isChallenge,
                        allowsEmpty: request.origin == .gpg ? allowsEmpty : false,
                        repeatField: repeatField
                    )
                }
            }

        case .confirm, .touchPresence:
            presentation = .confirm(notOkTitle: request.buttons.notOk.flatMap { Self.nonEmptySanitized($0) })
            customFieldPrompt = nil
            errorMessage = nil

        case .message:
            presentation = .message
            customFieldPrompt = nil
            errorMessage = nil
        }

        if request.origin == .gpg {
            if let timeout = request.timeoutSeconds, timeout > 0 {
                confirmationDeadline = .now.advanced(by: .seconds(timeout))
            } else {
                confirmationDeadline = nil
            }
        } else {
            let timeout = config.confirmation.timeoutSeconds
            confirmationDeadline =
                if case .confirm = presentation, timeout > 0 {
                    .now.advanced(by: .seconds(timeout))
                } else {
                    nil
                }
        }

        let isFidoPIN: Bool =
            if case .fidoPIN = presentation { true } else { false }
        let cache = config.cache
        let cachingAllowed =
            isCachingSupported && request.origin == .ssh && isFidoPIN && isCallerTrusted && cache.enabled
            && cache.ttlSeconds > 0
        cacheDescription =
            cachingAllowed
            ? L10n.Prompt.cacheRemember(Self.formatDuration(cache.ttlSeconds), requireTouchID: cache.requireTouchID)
            : nil
        rememberPIN = cachingAllowed && selected?.ctap2Probed == true && selected?.supportsClientPin == true
        for device in activeDevices {
            retriesByDeviceID[device.id] = device.retriesRemaining
        }
    }

    var mode: AskPassSheetMode {
        switch presentation {
        case .fidoPIN: .fidoPIN
        case .passphrase, .question: .passphrase
        case .confirm: .confirm
        case .message: .message
        }
    }

    var question: AskPassQuestion? {
        if case .question(let question) = presentation { return question }
        return nil
    }

    var keyName: String? {
        switch presentation {
        case .fidoPIN(let keyName): keyName
        case .passphrase(let keyName, _, _, _): keyName
        case .question, .confirm, .message: nil
        }
    }

    var isChallenge: Bool {
        switch presentation {
        case .passphrase(_, let isChallenge, _, _): isChallenge
        case .question: true
        case .fidoPIN, .confirm, .message: false
        }
    }

    var allowsEmptySecret: Bool {
        if case .passphrase(_, _, let allowsEmpty, _) = presentation { return allowsEmpty }
        return false
    }

    private var repeatField: RepeatField? {
        if case .passphrase(_, _, _, let repeatField) = presentation { return repeatField }
        return nil
    }

    var hasRepeatField: Bool { repeatField != nil }

    var repeatPlaceholder: String { repeatField?.placeholder ?? L10n.Prompt.placeholderRepeat }

    var repeatMismatchMessage: String { repeatField?.mismatchMessage ?? L10n.Prompt.repeatMismatch }

    var notOkButtonTitle: String? {
        if case .confirm(let title) = presentation { return title }
        return nil
    }

    var selectedDevice: FIDODeviceInfo? {
        devices.first { $0.id == selectedDeviceID }
    }

    var selectedDeviceName: String? {
        guard let name = selectedDevice?.resolvedName(aliases: deviceAliases) else { return nil }
        let clean = Self.sanitizePromptText(name)
        return clean.isEmpty ? nil : clean
    }

    func deviceIdentifier(_ device: FIDODeviceInfo) -> String {
        Self.sanitizePromptText(device.id)
    }

    func pickerName(for device: FIDODeviceInfo) -> String {
        Self.sanitizePromptText(device.displayName(aliases: deviceAliases))
    }

    var selectedDeviceRetries: Int? {
        selectedDeviceID.flatMap { retriesByDeviceID[$0] }
    }

    var isLocked: Bool { origin == .ssh && mode == .fidoPIN && selectedDeviceRetries == 0 }

    var canVerifyPIN: Bool {
        origin == .ssh && mode == .fidoPIN && selectedDevice?.ctap2Probed == true
            && selectedDevice?.supportsClientPin == true
    }

    var canCacheForSelectedDevice: Bool {
        origin == .ssh && cacheDescription != nil && canVerifyPIN && !isLocked
    }

    var entryEnabled: Bool {
        inputState == .active && !isVerifying && !isLocked
    }

    var title: String {
        if let customTitle {
            return customTitle
        }
        if origin == .gpg {
            switch mode {
            case .message:
                return L10n.Prompt.titleGPGMessage
            case .confirm:
                return L10n.Prompt.titleGPGConfirm
            case .passphrase, .fidoPIN:
                if hasRepeatField {
                    return L10n.Prompt.titleGPGNewPassphrase
                }
                if customFieldPrompt?.localizedCaseInsensitiveContains("pin") == true {
                    return L10n.Prompt.titleGPGPIN
                }
                return L10n.Prompt.titleGPGPassphrase
            }
        }
        switch mode {
        case .confirm:
            return L10n.Prompt.titleConfirm
        case .message:
            return L10n.Prompt.titleGPGMessage
        case .passphrase:
            if case .host = question { return L10n.Prompt.titleTrustHost }
            if question != nil { return L10n.Prompt.titleQuestion }
            return isChallenge ? L10n.Prompt.titleChallenge : L10n.Prompt.titlePassphrase
        case .fidoPIN:
            guard devices.count == 1 else { return L10n.Prompt.titleFidoPIN }
            let name = selectedDeviceName ?? L10n.Prompt.unnamedDevice
            if isLocked { return name }
            return canVerifyPIN ? L10n.Prompt.unlockDevice(name) : L10n.Prompt.enterDevicePIN(name)
        }
    }

    var placeholder: String {
        if let customFieldPrompt {
            return customFieldPrompt
        }
        if mode == .fidoPIN { return L10n.Prompt.placeholderFidoPIN }
        return isChallenge ? L10n.Prompt.placeholderResponse : L10n.Prompt.placeholderPassphrase
    }

    var primaryButtonTitle: String {
        if question != nil { return L10n.Prompt.buttonYes }
        if let customOkTitle { return customOkTitle }
        if mode == .message { return L10n.Prompt.buttonOK }
        if mode == .confirm {
            return origin == .gpg ? L10n.Prompt.buttonOK : L10n.Prompt.buttonAllow
        }
        if isVerifying { return L10n.Prompt.buttonVerifying }
        return canVerifyPIN ? L10n.Prompt.buttonUnlock : L10n.Prompt.buttonContinue
    }

    var negativeButtonTitle: String {
        if question != nil { return L10n.Prompt.buttonNo }
        if isLocked { return L10n.Prompt.buttonClose }
        if let customCancelTitle { return customCancelTitle }
        return L10n.Prompt.buttonCancel
    }

    var defaultConfirmMessage: String {
        origin == .gpg ? L10n.Prompt.gpgConfirmDefaultMessage : L10n.Prompt.confirmDefaultMessage
    }

    var showsDescriptionQuoteInEntry: Bool {
        !sanitizedPromptMessage.isEmpty && (isChallenge || origin == .gpg)
    }

    func registerSecretFieldScrubber(_ scrubber: @escaping @MainActor () -> Void) {
        secretFieldScrubber = scrubber
    }

    func registerRepeatFieldScrubber(_ scrubber: @escaping @MainActor () -> Void) {
        repeatFieldScrubber = scrubber
    }

    func registerPrimarySecretExtractor(_ extractor: @escaping @MainActor () -> SecretBytes) {
        primarySecretExtractor = extractor
    }

    func registerRepeatSecretExtractor(_ extractor: @escaping @MainActor () -> SecretBytes) {
        repeatSecretExtractor = extractor
    }

    func scrubSecretField() {
        secretFieldScrubber?()
        repeatFieldScrubber?()
        hasEnteredSecret = false
    }

    func cancel() {
        scrubSecretField()
        onCancel?()
    }

    func declineConfirm() {
        guard mode == .confirm else { return }
        onNotConfirm?()
    }

    func focusRepeatField() {
        guard hasRepeatField else { return }
        repeatFocusTrigger += 1
    }

    func presentVerificationFailure(message: String, updatedRetries: Int?, deviceID: String?) {
        isVerifying = false
        errorMessage = updatedRetries == 1 ? L10n.Prompt.incorrectLastAttempt : message
        if let deviceID, let updatedRetries {
            retriesByDeviceID[deviceID] = updatedRetries
        }
        scrubSecretField()
        shakeTrigger += 1
        focusTrigger += 1
    }

    func triggerSubmit() {
        if mode == .confirm || mode == .message {
            onApproveConfirm?()
        } else if question != nil {
            answerQuestion(yes: true)
        } else if hasRepeatField {
            submitRepeatEntry()
        } else if entryEnabled && (allowsEmptySecret || hasEnteredSecret) {
            guard let secret = primarySecretExtractor?() else { return }
            handleSubmittedSecret(secret)
        }
    }

    func submitRepeatEntry() {
        guard hasRepeatField, entryEnabled else { return }
        var first = primarySecretExtractor?() ?? SecretBytes()
        var second = repeatSecretExtractor?() ?? SecretBytes()
        let matches = first.constantTimeEquals(second)
        second.wipe()
        scrubSecretField()

        guard matches else {
            first.wipe()
            errorMessage = repeatMismatchMessage
            shakeTrigger += 1
            focusTrigger += 1
            return
        }

        guard allowsEmptySecret || !first.isEmpty else {
            first.wipe()
            return
        }

        errorMessage = nil
        onSubmitSecret?(first, nil, false)
    }

    func answerQuestion(yes: Bool) {
        guard question != nil, !yes || entryEnabled else { return }
        onSubmitSecret?(SecretBytes(utf8: yes ? "yes" : "no"), nil, false)
    }

    func handleSubmittedSecret(_ secret: consuming SecretBytes) {
        guard question == nil, !hasRepeatField, entryEnabled else { return }
        guard allowsEmptySecret || !secret.isEmpty else { return }
        errorMessage = nil
        isVerifying = canVerifyPIN
        onSubmitSecret?(secret, selectedDevice?.id, rememberPIN && canCacheForSelectedDevice)
    }

    private static func keyFilename(_ path: String?) -> String? {
        guard let path, !path.isEmpty else { return nil }
        let basename = path.hasPrefix("SHA256:") ? path : (path as NSString).lastPathComponent
        let clean = sanitizePromptText(basename)
        return clean.isEmpty ? nil : clean
    }

    private static func stripTrailingColon(_ text: String) -> String? {
        var trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        while trimmed.hasSuffix(":") {
            trimmed.removeLast()
            trimmed = trimmed.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return trimmed.isEmpty ? nil : trimmed
    }

    private static func nonEmptySanitized(
        _ raw: String,
        preserveLayout: Bool = false,
        maxLength: Int? = 240
    ) -> String? {
        let clean = sanitizePromptText(raw, preserveLayout: preserveLayout, maxLength: maxLength)
        return clean.isEmpty ? nil : clean
    }

    private static func formatDuration(_ seconds: Int) -> String {
        let duration = Duration.seconds(seconds)
        if seconds.isMultiple(of: 3600) { return duration.formatted(.units(allowed: [.hours], width: .abbreviated)) }
        if seconds.isMultiple(of: 60) { return duration.formatted(.units(allowed: [.minutes], width: .abbreviated)) }
        return duration.formatted(.units(allowed: [.seconds], width: .abbreviated))
    }

    private static func sanitizePromptText(_ raw: String, preserveLayout: Bool = false, maxLength: Int? = 240)
        -> String
    {
        var scalars: [UnicodeScalar] = []
        scalars.reserveCapacity(raw.utf8.count)

        var previousWasSpace = false
        for scalar in raw.unicodeScalars {
            if isDisallowedBidiOrFormatScalar(scalar) {
                continue
            }
            if scalar == "\n" || scalar == "\r" || scalar.value == 0x2028 || scalar.value == 0x2029 {
                if preserveLayout {
                    scalars.append("\n")
                    previousWasSpace = false
                } else if !previousWasSpace {
                    scalars.append(" ")
                    previousWasSpace = true
                }
                continue
            }
            if scalar == "\t" {
                if preserveLayout || !previousWasSpace {
                    scalars.append(" ")
                    previousWasSpace = true
                }
                continue
            }
            if scalar.value < 0x20 || scalar.value == 0x7F || (scalar.value >= 0x80 && scalar.value <= 0x9F) {
                continue
            }
            if scalar == " " && !preserveLayout {
                if !previousWasSpace {
                    scalars.append(" ")
                    previousWasSpace = true
                }
                continue
            }
            scalars.append(scalar)
            previousWasSpace = false
        }

        let trimmed = String(String.UnicodeScalarView(scalars)).trimmingCharacters(in: .whitespacesAndNewlines)
        if let maxLength, trimmed.count > maxLength {
            return String(trimmed.prefix(maxLength - 1)) + "…"
        }
        return trimmed
    }

    private static func isDisallowedBidiOrFormatScalar(_ scalar: UnicodeScalar) -> Bool {
        let v = scalar.value
        return v == 0x061C
            || v == 0x200E || v == 0x200F
            || (v >= 0x202A && v <= 0x202E)
            || (v >= 0x2066 && v <= 0x2069)
            || v == 0xFEFF
    }
}
