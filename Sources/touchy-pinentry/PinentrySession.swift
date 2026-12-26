import Darwin
import Foundation
import TouchyAskPassIPC
import TouchyCore

final class PinentrySession {
    private static let supportedHelpCommands = [
        "NOP",
        "CANCEL",
        "OPTION",
        "BYE",
        "AUTH",
        "RESET",
        "END",
        "HELP",
        "SETDESC",
        "SETPROMPT",
        "SETKEYINFO",
        "SETREPEAT",
        "SETREPEATERROR",
        "SETREPEATOK",
        "SETERROR",
        "SETOK",
        "SETNOTOK",
        "SETCANCEL",
        "GETPIN",
        "CONFIRM",
        "MESSAGE",
        "SETQUALITYBAR",
        "SETQUALITYBAR_TT",
        "SETGENPIN",
        "SETGENPIN_TT",
        "GETINFO",
        "SETTITLE",
        "SETTIMEOUT",
        "CLEARPASSPHRASE",
    ]

    private static let acceptedNoOpOptions: Set<String> = [
        "grab",
        "no-grab",
        "no-global-grab",
        "ttyalert",
        "lc-ctype",
        "lc-messages",
        "default-no",
        "default-pwmngr",
        "default-cf-visi",
        "default-tt-visi",
        "default-tt-hide",
        "default-capshint",
        "allow-external-password-cache",
        "allow-emacs-prompt",
        "touch-file",
        "owner",
        "pinentry-user-data",
        "event-signal",
        "invisible-char",
        "debug-wait",
        "constraints-enforce",
        "constraints-hint-short",
        "constraints-hint-long",
        "constraints-error-title",
        "formatted-passphrase",
        "formatted-passphrase-hint",
    ]

    private let initialOptions: PinentryCLIOptions
    private let versionStringOverride: String?
    private let promptExecutor: (PromptRequest) throws -> AskPassIPCResponse

    private var description: String?
    private var prompt: String?
    private var title: String?
    private var errorText: String?
    private var okLabel: String?
    private var notOkLabel: String?
    private var cancelLabel: String?
    private var defaultOk: String?
    private var defaultCancel: String?
    private var defaultPrompt: String?
    private var defaultYes: String?
    private var repeatEnabled = false
    private var repeatPrompt = ""
    private var repeatErrorText: String?
    private var timeoutSeconds: Int?
    private var ttyName: String?
    private var ttyType: String?
    private var display: String?

    init(
        options: PinentryCLIOptions = PinentryCLIOptions(),
        versionString: String? = nil,
        promptExecutor: @escaping (PromptRequest) throws -> AskPassIPCResponse
    ) {
        self.initialOptions = options
        self.versionStringOverride = versionString
        self.promptExecutor = promptExecutor
        resetState()
    }

    static func resolvedVersionString() -> String {
        let bundle = AppIdentity.enclosingAppBundle() ?? .main
        if let short = bundle.infoDictionary?["CFBundleShortVersionString"] as? String, !short.isEmpty {
            return short
        }
        return "0.0.0"
    }

    @discardableResult
    func run(inputFD: Int32, outputFD: Int32) -> Int32 {
        let greeting = "OK Pleased to meet you, process \(getpid())\n"
        if case .failure(let err) = writeString(greeting, to: outputFD) {
            return err.code == EPIPE ? 0 : 1
        }

        var lineReader = AssuanLineReader()
        var chunk = [UInt8](repeating: 0, count: 4_096)

        while true {
            let bytesRead = chunk.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return 0 }
                return Darwin.read(inputFD, base, raw.count)
            }

            if bytesRead < 0 {
                if errno == EINTR {
                    continue
                }
                return 1
            }

            if bytesRead == 0 {
                if let trailing = lineReader.finishEOF() {
                    if case .exit(let status) = handleEvent(trailing, outputFD: outputFD) {
                        return status
                    }
                }
                return 0
            }

            let events = lineReader.append(Data(chunk.prefix(bytesRead)))
            for event in events {
                if case .exit(let status) = handleEvent(event, outputFD: outputFD) {
                    return status
                }
            }
        }
    }

    private enum LoopAction {
        case keepRunning
        case exit(Int32)
    }

    private func handleEvent(_ event: AssuanLineEvent, outputFD: Int32) -> LoopAction {
        switch event {
        case .lineTooLong:
            let reply = AssuanGPGError.assuan(AssuanGPGError.assuanLineTooLong, "Line too long")
            if case .failure(let err) = writeString(reply, to: outputFD) {
                return .exit(err.code == EPIPE ? 0 : 1)
            }
            return .keepRunning
        case .line(let data):
            return handleCommandLine(data, outputFD: outputFD)
        }
    }

    private func handleCommandLine(_ data: Data, outputFD: Int32) -> LoopAction {
        guard let line = String(bytes: data, encoding: .utf8) else {
            let reply = AssuanGPGError.assuan(AssuanGPGError.assuanInvalidValue, "Invalid UTF-8")
            if case .failure(let err) = writeString(reply, to: outputFD) {
                return .exit(err.code == EPIPE ? 0 : 1)
            }
            return .keepRunning
        }

        let trimmedLeading = line.drop(while: { $0 == " " || $0 == "\t" })
        if trimmedLeading.isEmpty || trimmedLeading.hasPrefix("#") {
            return .keepRunning
        }

        let verb: String
        let rawArg: Substring
        if let spaceIndex = trimmedLeading.firstIndex(of: " ") {
            verb = String(trimmedLeading[..<spaceIndex]).uppercased()
            rawArg = trimmedLeading[trimmedLeading.index(after: spaceIndex)...]
        } else {
            verb = String(trimmedLeading).uppercased()
            rawArg = ""
        }

        if verb == "BYE" {
            _ = writeString("OK closing connection\n", to: outputFD)
            return .exit(0)
        }

        let writeResult = dispatch(verb: verb, rawArg: rawArg, outputFD: outputFD)
        if case .failure(let err) = writeResult {
            return .exit(err.code == EPIPE ? 0 : 1)
        }
        return .keepRunning
    }

    private func dispatch(verb: String, rawArg: Substring, outputFD: Int32) -> Result<Void, AssuanWriteError> {
        switch verb {
        case "NOP":
            return writeString("OK\n", to: outputFD)

        case "HELP":
            var response = Self.supportedHelpCommands.map { "# \($0)\n" }.joined()
            response.append("OK\n")
            return writeString(response, to: outputFD)

        case "RESET":
            resetState()
            return writeString("OK\n", to: outputFD)

        case "CANCEL", "AUTH", "END":
            return writeString(
                AssuanGPGError.pinentry(AssuanGPGError.notSupported, "Not supported"),
                to: outputFD
            )

        case "SETDESC":
            return decodeArg(rawArg, outputFD: outputFD) { value in
                description = value.isEmpty ? nil : value
            }

        case "SETTITLE":
            return decodeArg(rawArg, outputFD: outputFD) { value in
                title = value.isEmpty ? nil : value
            }

        case "SETERROR":
            return decodeArg(rawArg, outputFD: outputFD) { value in
                errorText = value.isEmpty ? nil : value
            }

        case "SETREPEATERROR":
            return decodeArg(rawArg, outputFD: outputFD) { value in
                repeatErrorText = value.isEmpty ? nil : value
            }

        case "SETREPEATOK", "SETKEYINFO", "CLEARPASSPHRASE", "SETQUALITYBAR", "SETQUALITYBAR_TT", "SETGENPIN",
            "SETGENPIN_TT":
            return decodeArg(rawArg, outputFD: outputFD) { _ in }

        case "SETPROMPT":
            return decodeArg(rawArg, outputFD: outputFD) { value in
                let stripped = AssuanCodec.stripAccelerators(value)
                prompt = stripped.isEmpty ? nil : stripped
            }

        case "SETOK":
            return decodeArg(rawArg, outputFD: outputFD) { value in
                let stripped = AssuanCodec.stripAccelerators(value)
                okLabel = stripped.isEmpty ? nil : stripped
            }

        case "SETNOTOK":
            return decodeArg(rawArg, outputFD: outputFD) { value in
                let stripped = AssuanCodec.stripAccelerators(value)
                notOkLabel = stripped.isEmpty ? nil : stripped
            }

        case "SETCANCEL":
            return decodeArg(rawArg, outputFD: outputFD) { value in
                let stripped = AssuanCodec.stripAccelerators(value)
                cancelLabel = stripped.isEmpty ? nil : stripped
            }

        case "SETREPEAT":
            return decodeArg(rawArg, outputFD: outputFD) { value in
                repeatEnabled = true
                repeatPrompt = AssuanCodec.stripAccelerators(value)
            }

        case "SETTIMEOUT":
            guard let parsed = PinentryCLI.parseTimeoutSeconds(rawArg) else {
                return writeString(
                    AssuanGPGError.pinentry(AssuanGPGError.invalidValue, "Invalid value"),
                    to: outputFD
                )
            }
            timeoutSeconds = parsed
            return writeString("OK\n", to: outputFD)

        case "GETINFO":
            return handleGetInfo(rawArg, outputFD: outputFD)

        case "OPTION":
            return handleOption(rawArg, outputFD: outputFD)

        case "GETPIN":
            return handleGetPin(outputFD: outputFD)

        case "CONFIRM":
            return handleConfirm(rawArg, outputFD: outputFD)

        case "MESSAGE":
            return handleMessage(outputFD: outputFD)

        default:
            return writeString(
                AssuanGPGError.assuan(AssuanGPGError.assuanUnknownCommand, "Unknown IPC command"),
                to: outputFD
            )
        }
    }

    private func decodeArg(
        _ rawArg: Substring,
        outputFD: Int32,
        apply: (String) -> Void
    ) -> Result<Void, AssuanWriteError> {
        do {
            let value = try AssuanCodec.percentUnescape(rawArg)
            apply(value)
            return writeString("OK\n", to: outputFD)
        } catch AssuanCodecError.syntaxError {
            return writeString(
                AssuanGPGError.assuan(AssuanGPGError.assuanSyntax, "Assuan syntax error"),
                to: outputFD
            )
        } catch {
            return writeString(
                AssuanGPGError.assuan(AssuanGPGError.assuanInvalidValue, "Invalid value"),
                to: outputFD
            )
        }
    }

    private func handleGetInfo(_ rawArg: Substring, outputFD: Int32) -> Result<Void, AssuanWriteError> {
        let what = rawArg.trimmingCharacters(in: .whitespaces)
        switch what {
        case "flavor":
            return writeString("D touchy\nOK\n", to: outputFD)
        case "version":
            let version = versionStringOverride ?? Self.resolvedVersionString()
            return writeString("D \(AssuanCodec.sanitizeStatusLine(version))\nOK\n", to: outputFD)
        case "pid":
            return writeString("D \(getpid())\nOK\n", to: outputFD)
        case "ttyinfo":
            let tty = AssuanCodec.sanitizeStatusLine(ttyName ?? "-")
            let term = AssuanCodec.sanitizeStatusLine(ttyType ?? "-")
            let disp = AssuanCodec.sanitizeStatusLine(display ?? "-")
            return writeString("D \(tty) \(term) \(disp) - \(getuid())/\(getgid()) 0\nOK\n", to: outputFD)
        default:
            return writeString(
                AssuanGPGError.assuan(AssuanGPGError.assuanParameter, "Invalid parameter"),
                to: outputFD
            )
        }
    }

    private func handleOption(_ rawArg: Substring, outputFD: Int32) -> Result<Void, AssuanWriteError> {
        let trimmed = rawArg.drop(while: { $0 == " " || $0 == "\t" })
        guard !trimmed.isEmpty else {
            return writeString(
                AssuanGPGError.assuan(AssuanGPGError.assuanSyntax, "Assuan syntax error"),
                to: outputFD
            )
        }

        let name: String
        let rawValue: Substring?
        if let eqIndex = trimmed.firstIndex(of: "=") {
            name = String(trimmed[..<eqIndex]).trimmingCharacters(in: .whitespaces)
            rawValue = trimmed[trimmed.index(after: eqIndex)...]
        } else if let spaceIndex = trimmed.firstIndex(of: " ") {
            name = String(trimmed[..<spaceIndex]).trimmingCharacters(in: .whitespaces)
            rawValue = trimmed[trimmed.index(after: spaceIndex)...]
        } else {
            name = String(trimmed)
            rawValue = nil
        }

        let decodedValue: String?
        if let rawValue {
            do {
                decodedValue = try AssuanCodec.percentUnescape(rawValue)
            } catch AssuanCodecError.syntaxError {
                return writeString(
                    AssuanGPGError.assuan(AssuanGPGError.assuanSyntax, "Assuan syntax error"),
                    to: outputFD
                )
            } catch {
                return writeString(
                    AssuanGPGError.assuan(AssuanGPGError.assuanInvalidValue, "Invalid value"),
                    to: outputFD
                )
            }
        } else {
            decodedValue = nil
        }

        switch name {
        case "ttyname":
            ttyName = decodedValue.flatMap { $0.isEmpty ? nil : $0 }
        case "ttytype":
            ttyType = decodedValue.flatMap { $0.isEmpty ? nil : $0 }
        case "display":
            display = decodedValue.flatMap { $0.isEmpty ? nil : $0 }
        case "default-ok":
            let stripped = decodedValue.map(AssuanCodec.stripAccelerators)
            defaultOk = stripped.flatMap { $0.isEmpty ? nil : $0 }
        case "default-cancel":
            let stripped = decodedValue.map(AssuanCodec.stripAccelerators)
            defaultCancel = stripped.flatMap { $0.isEmpty ? nil : $0 }
        case "default-prompt":
            let stripped = decodedValue.map(AssuanCodec.stripAccelerators)
            defaultPrompt = stripped.flatMap { $0.isEmpty ? nil : $0 }
        case "default-yes":
            let stripped = decodedValue.map(AssuanCodec.stripAccelerators)
            defaultYes = stripped.flatMap { $0.isEmpty ? nil : $0 }
        default:
            guard Self.acceptedNoOpOptions.contains(name) else {
                return writeString(
                    AssuanGPGError.pinentry(AssuanGPGError.unknownOption, "Unknown option"),
                    to: outputFD
                )
            }
        }

        return writeString("OK\n", to: outputFD)
    }

    private func handleGetPin(outputFD: Int32) -> Result<Void, AssuanWriteError> {
        let hadRepeat = repeatEnabled
        let repeatSpec =
            hadRepeat ? SecretRepeatSpec(prompt: repeatPrompt, mismatchError: repeatErrorText) : nil
        let request = PromptRequest(
            origin: .gpg,
            title: title,
            body: description ?? "",
            payload: .secret(
                sshFidoKey: nil,
                keyLabel: nil,
                fieldPrompt: prompt ?? defaultPrompt,
                errorText: errorText,
                repeatSpec: repeatSpec,
                allowsEmptySecret: true
            ),
            buttons: PromptButtonLabels(
                ok: okLabel ?? defaultOk,
                cancel: cancelLabel ?? defaultCancel,
                notOk: nil
            ),
            timeoutSeconds: timeoutSeconds
        )

        errorText = nil
        repeatEnabled = false
        repeatPrompt = ""

        do {
            let response = try promptExecutor(request)
            switch response {
            case .secret(let secret):
                if hadRepeat {
                    if case .failure(let err) = writeString("S PIN_REPEATED\n", to: outputFD) {
                        return .failure(err)
                    }
                }
                if case .failure(let err) = AssuanCodec.writeSecretData(
                    secret, writeLine: { writeAll($0, to: outputFD) })
                {
                    return .failure(err)
                }
                return writeString("OK\n", to: outputFD)
            default:
                return writeCommonFailure(response, allowNotConfirmed: false, outputFD: outputFD)
            }
        } catch {
            return writeString(
                AssuanGPGError.pinentry(AssuanGPGError.general, error.localizedDescription),
                to: outputFD
            )
        }
    }

    private func handleConfirm(_ rawArg: Substring, outputFD: Int32) -> Result<Void, AssuanWriteError> {
        let trimmed = rawArg.trimmingCharacters(in: .whitespaces)
        let oneButton: Bool
        if trimmed.isEmpty {
            oneButton = false
        } else if trimmed == "--one-button" || trimmed == "-one-button" {
            oneButton = true
        } else {
            return writeString(
                AssuanGPGError.assuan(AssuanGPGError.assuanParameter, "Invalid parameter"),
                to: outputFD
            )
        }

        if oneButton {
            return handleMessage(outputFD: outputFD)
        }

        let request = PromptRequest(
            origin: .gpg,
            title: title,
            body: description ?? "",
            payload: .confirm,
            buttons: PromptButtonLabels(
                ok: okLabel ?? defaultOk ?? defaultYes,
                cancel: cancelLabel ?? defaultCancel,
                notOk: notOkLabel
            ),
            timeoutSeconds: timeoutSeconds
        )
        errorText = nil

        return executeConfirmationOrMessage(request, outputFD: outputFD)
    }

    private func handleMessage(outputFD: Int32) -> Result<Void, AssuanWriteError> {
        let request = PromptRequest(
            origin: .gpg,
            title: title,
            body: description ?? "",
            payload: .message,
            buttons: PromptButtonLabels(
                ok: okLabel ?? defaultOk,
                cancel: nil,
                notOk: nil
            ),
            timeoutSeconds: timeoutSeconds
        )
        errorText = nil

        return executeConfirmationOrMessage(request, outputFD: outputFD)
    }

    private func executeConfirmationOrMessage(_ request: PromptRequest, outputFD: Int32) -> Result<
        Void, AssuanWriteError
    > {
        do {
            let response = try promptExecutor(request)
            switch response {
            case .approved:
                return writeString("OK\n", to: outputFD)
            default:
                return writeCommonFailure(response, allowNotConfirmed: true, outputFD: outputFD)
            }
        } catch {
            return writeString(
                AssuanGPGError.pinentry(AssuanGPGError.general, error.localizedDescription),
                to: outputFD
            )
        }
    }

    private func writeCommonFailure(
        _ response: borrowing AskPassIPCResponse,
        allowNotConfirmed: Bool,
        outputFD: Int32
    ) -> Result<Void, AssuanWriteError> {
        switch response {
        case .notConfirmed where allowNotConfirmed:
            return writeString(
                AssuanGPGError.pinentry(AssuanGPGError.notConfirmed, "Not confirmed"),
                to: outputFD
            )
        case .cancelled:
            return writeString(
                AssuanGPGError.pinentry(AssuanGPGError.canceled, "Operation cancelled"),
                to: outputFD
            )
        case .notConfirmed:
            return writeString(
                AssuanGPGError.pinentry(AssuanGPGError.canceled, "Operation cancelled"),
                to: outputFD
            )
        case .timedOut:
            return writeString(
                AssuanGPGError.pinentry(AssuanGPGError.timeout, "Timeout"),
                to: outputFD
            )
        case .denied(let detail):
            return writeString(
                AssuanGPGError.pinentry(AssuanGPGError.general, detail),
                to: outputFD
            )
        case .error(let detail):
            return writeString(
                AssuanGPGError.pinentry(AssuanGPGError.general, detail),
                to: outputFD
            )
        case .approved:
            return writeString(
                AssuanGPGError.pinentry(AssuanGPGError.general, "Unexpected approved response"),
                to: outputFD
            )
        case .secret:
            return writeString(
                AssuanGPGError.pinentry(AssuanGPGError.general, "Unexpected secret response"),
                to: outputFD
            )
        case .presenceAcknowledged:
            return writeString(
                AssuanGPGError.pinentry(AssuanGPGError.general, "Unexpected presence response"),
                to: outputFD
            )
        }
    }

    private func resetState() {
        description = nil
        prompt = nil
        title = nil
        errorText = nil
        okLabel = nil
        notOkLabel = nil
        cancelLabel = nil
        defaultOk = nil
        defaultCancel = nil
        defaultPrompt = nil
        defaultYes = nil
        repeatEnabled = false
        repeatPrompt = ""
        repeatErrorText = nil
        timeoutSeconds = initialOptions.timeoutSeconds
        ttyName = initialOptions.ttyName
        ttyType = initialOptions.ttyType
        display = initialOptions.display
    }

    private func writeString(_ text: String, to fd: Int32) -> Result<Void, AssuanWriteError> {
        if let code = ProcessSupport.writeString(text, to: fd) {
            return .failure(AssuanWriteError(code: code))
        }
        return .success(())
    }

    private func writeAll(_ buffer: UnsafeRawBufferPointer, to fd: Int32) -> Result<Void, AssuanWriteError> {
        if let code = ProcessSupport.writeAll(buffer, to: fd) {
            return .failure(AssuanWriteError(code: code))
        }
        return .success(())
    }
}
