import Darwin
import Foundation
import Testing
import TouchyAskPassIPC
import TouchyCore

@testable import touchy
@testable import touchy_pinentry

private final class StubPromptExecutor: @unchecked Sendable {
    var recordedRequests: [PromptRequest] = []
    private var handler: (PromptRequest) throws -> AskPassIPCResponse

    init(handler: @escaping (PromptRequest) throws -> AskPassIPCResponse) {
        self.handler = handler
    }

    func execute(_ request: PromptRequest) throws -> AskPassIPCResponse {
        recordedRequests.append(request)
        return try handler(request)
    }
}

private func runAssuanTranscript(
    _ input: String,
    options: PinentryCLIOptions = PinentryCLIOptions(),
    promptExecutor: @escaping (PromptRequest) throws -> AskPassIPCResponse
) throws -> (exitCode: Int32, output: String) {
    var inPipe: [Int32] = [-1, -1]
    var outPipe: [Int32] = [-1, -1]
    #expect(Darwin.pipe(&inPipe) == 0)
    #expect(Darwin.pipe(&outPipe) == 0)

    defer {
        for fd in [inPipe[0], inPipe[1], outPipe[0], outPipe[1]] where fd >= 0 {
            Darwin.close(fd)
        }
    }

    let inputData = Data(input.utf8)
    let writeDone = DispatchSemaphore(value: 0)
    let writerFD = inPipe[1]
    inPipe[1] = -1
    DispatchQueue.global(qos: .userInitiated).async {
        inputData.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var written = 0
            while written < raw.count {
                let n = Darwin.write(writerFD, base.advanced(by: written), raw.count - written)
                if n > 0 {
                    written += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    break
                }
            }
        }
        Darwin.close(writerFD)
        writeDone.signal()
    }

    let readBox = OutputCollector()
    let readerFD = outPipe[0]
    outPipe[0] = -1
    let readDone = DispatchSemaphore(value: 0)
    DispatchQueue.global(qos: .userInitiated).async {
        var buffer = [UInt8](repeating: 0, count: 4_096)
        while true {
            let n = buffer.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return 0 }
                return Darwin.read(readerFD, base, raw.count)
            }
            if n > 0 {
                readBox.append(Data(buffer.prefix(n)))
            } else if n < 0 && errno == EINTR {
                continue
            } else {
                break
            }
        }
        Darwin.close(readerFD)
        readDone.signal()
    }

    let session = PinentrySession(options: options, versionString: "1.2.3", promptExecutor: promptExecutor)
    let exitCode = session.run(inputFD: inPipe[0], outputFD: outPipe[1])
    Darwin.close(inPipe[0])
    inPipe[0] = -1
    Darwin.close(outPipe[1])
    outPipe[1] = -1

    #expect(writeDone.wait(timeout: .now() + .seconds(5)) == .success)
    #expect(readDone.wait(timeout: .now() + .seconds(5)) == .success)

    return (exitCode, String(decoding: readBox.data(), as: UTF8.self))
}

private final class OutputCollector: @unchecked Sendable {
    private let lock = NSLock()
    private var storage = Data()

    func append(_ chunk: Data) {
        lock.lock()
        storage.append(chunk)
        lock.unlock()
    }

    func data() -> Data {
        lock.lock()
        defer { lock.unlock() }
        return storage
    }
}

@Suite("TouchyPinentry", .serialized)
struct PinentryTests {
    @Test("AssuanCodec handles escaping, accelerators, line limits, and chunked SecretBytes output")
    func assuanCodecRules() throws {
        #expect(try AssuanCodec.percentUnescape("Line1%0ALine2%0D%25done"[...]) == "Line1\nLine2\r%done")
        #expect(throws: AssuanCodecError.syntaxError) {
            _ = try AssuanCodec.percentUnescape("bad%ZZ"[...])
        }
        #expect(throws: AssuanCodecError.syntaxError) {
            _ = try AssuanCodec.percentUnescape("trailing%"[...])
        }
        #expect(throws: AssuanCodecError.invalidValue) {
            _ = try AssuanCodec.percentUnescape("nul%00byte"[...])
        }
        #expect(throws: AssuanCodecError.invalidValue) {
            _ = try AssuanCodec.percentUnescape("%FF%FE"[...])
        }

        #expect(AssuanCodec.stripAccelerators("_OK") == "OK")
        #expect(AssuanCodec.stripAccelerators("foo__bar") == "foo_bar")
        #expect(AssuanCodec.stripAccelerators("_Save in password__manager_") == "Save in password_manager")

        var reader = AssuanLineReader()
        let exactMax = String(repeating: "A", count: 1_000)
        let tooLong = String(repeating: "B", count: 1_001)
        let events = reader.append(Data("\(exactMax)\r\n\(tooLong)\nNOP\n".utf8))
        #expect(events == [.line(Data(exactMax.utf8)), .lineTooLong, .line(Data("NOP".utf8))])

        let emptySecret = SecretBytes()
        var emptyLines: [String] = []
        let emptyResult = AssuanCodec.writeSecretData(emptySecret) { raw in
            emptyLines.append(String(decoding: raw, as: UTF8.self))
            return .success(())
        }
        try emptyResult.get()
        #expect(emptyLines.isEmpty)

        let longSecretText = String(repeating: "a%", count: 600) + "\r\nend"
        let longSecret = SecretBytes(utf8: longSecretText)
        var emittedLines: [String] = []
        let writeResult = AssuanCodec.writeSecretData(longSecret) { raw in
            emittedLines.append(String(decoding: raw, as: UTF8.self))
            return .success(())
        }
        try writeResult.get()
        #expect(emittedLines.count >= 2)
        var reassembled = ""
        for line in emittedLines {
            #expect(line.utf8.count <= 1_000)
            #expect(line.hasPrefix("D "))
            #expect(line.hasSuffix("\n"))
            let payload = line.dropFirst(2).dropLast(1)
            reassembled += try AssuanCodec.percentUnescape(payload)
        }
        #expect(reassembled == longSecretText)
    }

    @Test("PinentryCLI parses standard pinentry flags, version, help, and rejects unknown flags")
    func pinentryCLIParsing() throws {
        #expect(try PinentryCLI.parse(arguments: ["--version"]) == .showVersion)
        #expect(try PinentryCLI.parse(arguments: ["-v"]) == .showVersion)
        #expect(try PinentryCLI.parse(arguments: ["--help"]) == .showHelp)
        #expect(try PinentryCLI.parse(arguments: ["-h"]) == .showHelp)

        let parsed = try PinentryCLI.parse(
            arguments: [
                "-d", "-g",
                "--display=:0",
                "-T", "/dev/ttys001",
                "--ttytype", "xterm-256color",
                "-C", "en_US.UTF-8",
                "-M", "en_US.UTF-8",
                "-o", "45",
                "-W", "1234",
                "--colors=auto",
                "-a", "none",
            ]
        )
        #expect(
            parsed
                == .run(
                    PinentryCLIOptions(
                        display: ":0",
                        ttyName: "/dev/ttys001",
                        ttyType: "xterm-256color",
                        timeoutSeconds: 45
                    )
                )
        )

        #expect(try PinentryCLI.parse(arguments: ["-o0"]) == .run(PinentryCLIOptions(timeoutSeconds: nil)))
        #expect(throws: PinentryCLIError.unknownOption("--bogus-flag")) {
            _ = try PinentryCLI.parse(arguments: ["--bogus-flag"])
        }
        #expect(throws: PinentryCLIError.invalidTimeout("abc")) {
            _ = try PinentryCLI.parse(arguments: ["--timeout", "abc"])
        }
    }

    @Test("PinentrySession handles GETPIN, SETREPEAT, SETERROR auto-reset, options, GETINFO, and escaping")
    func pinentrySessionGetPinAndOptions() throws {
        var callIndex = 0
        let executor = StubPromptExecutor { _ in
            defer { callIndex += 1 }
            switch callIndex {
            case 0:
                return .secret(SecretBytes(utf8: "p@ss%word\nline2"))
            case 1:
                return .secret(SecretBytes())
            default:
                return .cancelled
            }
        }

        let transcript = """
            # comment line ignored

            NOP
            HELP
            OPTION no-grab
            OPTION ttyname=/dev/ttys002
            OPTION ttytype=xterm
            OPTION allow-external-password-cache
            OPTION default-ok=_Accept
            OPTION default-cancel=_Abort
            OPTION default-prompt=_PIN:
            OPTION unknown-option-xyz=1
            GETINFO flavor
            GETINFO version
            GETINFO pid
            GETINFO ttyinfo
            GETINFO unknown
            SETKEYINFO u/KEYGRIP123
            CLEARPASSPHRASE u/KEYGRIP123
            SETTITLE Unlock GPG Key
            SETDESC Line 1%0ALine 2 with_underscore
            SETPROMPT _Passphrase:
            SETERROR Bad passphrase (try 1 of 3)
            SETREPEAT _Repeat:
            SETREPEATERROR Passphrases do not match!
            SETTIMEOUT 30
            GETPIN
            GETPIN
            GETPIN
            BYE
            """

        let (code, output) = try runAssuanTranscript(transcript, promptExecutor: executor.execute)
        #expect(code == 0)

        let lines = output.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        #expect(lines.first?.hasPrefix("OK Pleased to meet you, process ") == true)
        #expect(lines.contains("ERR 83886254 Unknown option <Pinentry>"))
        #expect(lines.contains("D touchy"))
        #expect(lines.contains("D 1.2.3"))
        #expect(lines.contains("D \(getpid())"))
        #expect(lines.contains("ERR 251658520 Invalid parameter <Assuan>"))
        #expect(lines.contains("S PIN_REPEATED"))
        #expect(!lines.contains("S PASSWORD_FROM_CACHE"))
        #expect(lines.contains("D p@ss%25word%0Aline2"))
        #expect(lines.contains("ERR 83886179 Operation cancelled <Pinentry>"))
        #expect(lines.contains("OK closing connection"))

        #expect(executor.recordedRequests.count == 3)

        let first = executor.recordedRequests[0]
        #expect(first.origin == .gpg)
        #expect(first.title == "Unlock GPG Key")
        #expect(first.body == "Line 1\nLine 2 with_underscore")
        #expect(first.buttons == PromptButtonLabels(ok: "Accept", cancel: "Abort", notOk: nil))
        #expect(first.timeoutSeconds == 30)
        #expect(
            first.payload
                == .secret(
                    sshFidoKey: nil,
                    keyLabel: nil,
                    fieldPrompt: "Passphrase:",
                    errorText: "Bad passphrase (try 1 of 3)",
                    repeatSpec: SecretRepeatSpec(prompt: "Repeat:", mismatchError: "Passphrases do not match!"),
                    allowsEmptySecret: true
                )
        )

        let second = executor.recordedRequests[1]
        #expect(
            second.payload
                == .secret(
                    sshFidoKey: nil,
                    keyLabel: nil,
                    fieldPrompt: "Passphrase:",
                    errorText: nil,
                    repeatSpec: nil,
                    allowsEmptySecret: true
                )
        )
    }

    @Test("PinentrySession handles CONFIRM, SETNOTOK, CONFIRM --one-button, MESSAGE, RESET, and error codes")
    func pinentrySessionConfirmMessageAndErrors() throws {
        var callIndex = 0
        let executor = StubPromptExecutor { _ in
            defer { callIndex += 1 }
            switch callIndex {
            case 0:
                return .approved
            case 1:
                return .notConfirmed
            case 2:
                return .timedOut
            case 3:
                return .approved
            default:
                return .cancelled
            }
        }

        let transcript = """
            SETTIMEOUT notanumber
            SETTIMEOUT 15
            SETDESC Delete key?
            SETOK _Yes
            SETNOTOK _No
            SETCANCEL _Cancel
            CONFIRM
            CONFIRM
            CONFIRM
            CONFIRM --one-button
            CONFIRM --invalid-flag
            RESET
            SETDESC Notice text
            MESSAGE
            CANCEL
            UNKNOWNCMD
            BYE
            """

        let (code, output) = try runAssuanTranscript(transcript, promptExecutor: executor.execute)
        #expect(code == 0)

        let lines = output.split(separator: "\n").map(String.init)
        #expect(lines.contains("ERR 83886135 Invalid value <Pinentry>"))
        #expect(lines.contains("ERR 83886194 Not confirmed <Pinentry>"))
        #expect(lines.contains("ERR 83886142 Timeout <Pinentry>"))
        #expect(lines.contains("ERR 251658520 Invalid parameter <Assuan>"))
        #expect(lines.contains("ERR 83886140 Not supported <Pinentry>"))
        #expect(lines.contains("ERR 251658515 Unknown IPC command <Assuan>"))
        #expect(lines.contains("ERR 83886179 Operation cancelled <Pinentry>"))

        #expect(executor.recordedRequests.count == 5)
        #expect(executor.recordedRequests[0].payload == .confirm)
        #expect(executor.recordedRequests[0].buttons == PromptButtonLabels(ok: "Yes", cancel: "Cancel", notOk: "No"))
        #expect(executor.recordedRequests[3].payload == .message)
        #expect(executor.recordedRequests[3].buttons == PromptButtonLabels(ok: "Yes", cancel: nil, notOk: nil))
        #expect(executor.recordedRequests[4].payload == .message)
        #expect(executor.recordedRequests[4].buttons == PromptButtonLabels(ok: nil, cancel: nil, notOk: nil))
        #expect(executor.recordedRequests[4].timeoutSeconds == nil)
    }

    @Test("PinentrySession exits 0 gracefully when output pipe closes on BYE (EPIPE)")
    func pinentrySessionHandlesBrokenPipeOnBye() {
        var inPipe: [Int32] = [-1, -1]
        var outPipe: [Int32] = [-1, -1]
        #expect(Darwin.pipe(&inPipe) == 0)
        #expect(Darwin.pipe(&outPipe) == 0)
        let prevSigPipe = Darwin.signal(SIGPIPE, SIG_IGN)
        defer {
            _ = Darwin.signal(SIGPIPE, prevSigPipe)
            for fd in [inPipe[0], inPipe[1], outPipe[0], outPipe[1]] where fd >= 0 {
                Darwin.close(fd)
            }
        }

        let input = Data("BYE\n".utf8)
        _ = input.withUnsafeBytes { Darwin.write(inPipe[1], $0.baseAddress!, $0.count) }
        Darwin.close(inPipe[1])
        inPipe[1] = -1

        Darwin.close(outPipe[0])
        outPipe[0] = -1

        let session = PinentrySession(promptExecutor: { _ in .cancelled })
        let code = session.run(inputFD: inPipe[0], outputFD: outPipe[1])
        #expect(code == 0)
    }

    private static func runBlockingIO<T: Sendable>(
        _ work: @escaping @Sendable () throws -> T
    ) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(with: Result { try work() })
            }
        }
    }

    @MainActor
    private static func withTempSocketDirectory<T: Sendable>(
        _ body: @MainActor (_ socketURL: URL, _ configURL: URL) async throws -> T
    ) async throws -> T {
        let dir = URL(fileURLWithPath: "/tmp", isDirectory: true)
            .appendingPathComponent("tpe-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        defer { try? FileManager.default.removeItem(at: dir) }
        return try await body(
            dir.appendingPathComponent("a.sock", isDirectory: false),
            dir.appendingPathComponent("config.toml", isDirectory: false)
        )
    }

    @Test("AskPassCoordinator enforces peer-origin isolation, FIFO queue, and keeps PINVault empty for GPG")
    @MainActor
    func coordinatorIsolatesGPGFromPINVaultAndSerializesFIFO() async throws {
        let pinentryPeer = PeerIdentity(
            pid: 100,
            uid: getuid(),
            executablePath: "/Applications/touchy.app/Contents/MacOS/\(AppIdentity.pinentryExecutableName)"
        )
        let askPassPeer = PeerIdentity(
            pid: 101,
            uid: getuid(),
            executablePath: "/Applications/touchy.app/Contents/MacOS/\(AppIdentity.askPassExecutableName)"
        )
        let unknownPeer = PeerIdentity(pid: 102, uid: getuid(), executablePath: nil)
        let sshFidoReq = PromptRequest.sshAskPass(arguments: ["Enter PIN for authenticator:"])
        let gpgReq = PromptRequest(
            origin: .gpg,
            body: "Enter OpenPGP PIN",
            payload: .secret(fieldPrompt: "PIN:", allowsEmptySecret: true)
        )
        let forgedGpgFidoReq = PromptRequest(
            origin: .gpg,
            body: "Spoofed FIDO",
            payload: .secret(sshFidoKey: SSHFidoKeyTarget(keyType: "ED25519-SK", keyPath: nil))
        )

        #expect(AskPassCoordinator.validatePeerRequest(sshFidoReq, peer: pinentryPeer) != nil)
        #expect(AskPassCoordinator.validatePeerRequest(forgedGpgFidoReq, peer: pinentryPeer) != nil)
        #expect(AskPassCoordinator.validatePeerRequest(forgedGpgFidoReq, peer: unknownPeer) != nil)
        #expect(AskPassCoordinator.validatePeerRequest(gpgReq, peer: pinentryPeer) == nil)
        #expect(AskPassCoordinator.validatePeerRequest(gpgReq, peer: askPassPeer) != nil)
        #expect(AskPassCoordinator.validatePeerRequest(sshFidoReq, peer: askPassPeer) == nil)

        try await Self.withTempSocketDirectory { socketURL, configURL in
            @MainActor
            final class PresentationGate {
                var origins: [PromptOrigin] = []
                var firstPresented: CheckedContinuation<Void, Never>?
                var releaseFirst: CheckedContinuation<Void, Never>?

                func resumeFirstPresented() {
                    firstPresented?.resume()
                    firstPresented = nil
                }
            }

            let auth = CodeSigningPeerAuthenticator(trustPolicy: .sameProcessForTesting)
            let gate = PresentationGate()

            let coordinator = AskPassCoordinator(
                config: .default,
                configURL: configURL,
                socketURL: socketURL,
                authenticator: auth,
                presentPromptUI: { vm, _ in
                    vm.inputState = .active
                    gate.origins.append(vm.origin)
                    if gate.origins.count == 1 {
                        gate.resumeFirstPresented()
                        Task { @MainActor in
                            await withCheckedContinuation { continuation in
                                gate.releaseFirst = continuation
                            }
                            vm.handleSubmittedSecret(SecretBytes(utf8: "ssh-pass"))
                        }
                    } else {
                        vm.handleSubmittedSecret(SecretBytes(utf8: "gpg-secret"))
                    }
                    return { _ in }
                }
            )

            try coordinator.startOrThrow()
            defer { coordinator.stop() }

            let client = AskPassSocketClient(authenticator: auth)

            let sshPassRequest = PromptRequest.sshAskPass(
                arguments: ["Enter passphrase for key '/Users/me/.ssh/id_ed25519':"]
            )
            let gpgPinRequest = gpgReq

            let sshTask = Task { () throws -> String in
                defer {
                    Task { @MainActor in
                        gate.resumeFirstPresented()
                    }
                }
                return try await Self.runBlockingIO {
                    let response = try client.send(sshPassRequest, socketURL: socketURL, timeoutSeconds: 10)
                    switch response {
                    case .secret(let bytes):
                        return bytes.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
                    default:
                        return "unexpected"
                    }
                }
            }

            await withCheckedContinuation { continuation in
                if gate.origins.count >= 1 {
                    continuation.resume()
                } else {
                    gate.firstPresented = continuation
                }
            }

            let gpgTask = Task { () throws -> String in
                try await Self.runBlockingIO {
                    let response = try client.send(gpgPinRequest, socketURL: socketURL, timeoutSeconds: 10)
                    switch response {
                    case .secret(let bytes):
                        return bytes.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
                    default:
                        return "unexpected"
                    }
                }
            }

            try await Task.sleep(for: .milliseconds(30))
            #expect(gate.origins == [.ssh])
            gate.releaseFirst?.resume()
            gate.releaseFirst = nil

            let sshReply = try await sshTask.value
            let gpgReply = try await gpgTask.value

            #expect(sshReply == "ssh-pass")
            #expect(gpgReply == "gpg-secret")
            #expect(gate.origins == [.ssh, .gpg])

            let vaultStatus = coordinator.currentVaultStatus()
            #expect(vaultStatus.cachedCount == 0)
        }
    }

    @Test("Unplugging a FIDO2 device cancels queued SSH FIDO2 prompts without aborting an active GPG prompt")
    @MainActor
    func unplugCancelsFidoWithoutAbortingActiveGPGPrompt() async throws {
        try await Self.withTempSocketDirectory { socketURL, configURL in
            @MainActor
            final class UnplugGate {
                var gpgPresented = false
                var onPresented: CheckedContinuation<Void, Never>?
                var releaseGPG: CheckedContinuation<Void, Never>?

                func resumePresented() {
                    onPresented?.resume()
                    onPresented = nil
                }
            }

            let auth = CodeSigningPeerAuthenticator(trustPolicy: .sameProcessForTesting)
            let gate = UnplugGate()
            let coordinator = AskPassCoordinator(
                config: .default,
                configURL: configURL,
                socketURL: socketURL,
                authenticator: auth,
                presentPromptUI: { vm, _ in
                    vm.inputState = .active
                    if vm.origin == .gpg {
                        gate.gpgPresented = true
                        gate.resumePresented()
                        Task { @MainActor in
                            await withCheckedContinuation { continuation in
                                gate.releaseGPG = continuation
                            }
                            vm.handleSubmittedSecret(SecretBytes(utf8: "gpg-survives"))
                        }
                    } else {
                        vm.cancel()
                    }
                    return { _ in }
                }
            )

            try coordinator.startOrThrow()
            defer { coordinator.stop() }

            let client = AskPassSocketClient(authenticator: auth)
            let gpgReq = PromptRequest(
                origin: .gpg,
                body: "Enter OpenPGP passphrase",
                payload: .secret(fieldPrompt: "Passphrase:", allowsEmptySecret: true)
            )
            let fidoReq = PromptRequest.sshAskPass(arguments: ["Enter PIN for authenticator:"])

            let gpgTask = Task { () throws -> String in
                defer {
                    Task { @MainActor in
                        gate.resumePresented()
                    }
                }
                return try await Self.runBlockingIO {
                    let response = try client.send(gpgReq, socketURL: socketURL, timeoutSeconds: 10)
                    switch response {
                    case .secret(let bytes):
                        return bytes.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
                    default:
                        return "unexpected"
                    }
                }
            }

            await withCheckedContinuation { continuation in
                if gate.gpgPresented {
                    continuation.resume()
                } else {
                    gate.onPresented = continuation
                }
            }

            let fidoTask = Task { () throws -> Bool in
                try await Self.runBlockingIO {
                    let response = try client.send(fidoReq, socketURL: socketURL, timeoutSeconds: 10)
                    if case .cancelled = response {
                        return true
                    }
                    return false
                }
            }

            try await Task.sleep(for: .milliseconds(30))
            coordinator.handleRemovedDevices(["1050:0407:1234"])

            let fidoWasCancelled = try await fidoTask.value
            #expect(fidoWasCancelled)

            gate.releaseGPG?.resume()
            gate.releaseGPG = nil
            let gpgReply = try await gpgTask.value
            #expect(gpgReply == "gpg-survives")
        }
    }

    @Test(
        "Unplugging a FIDO2 device while an SSH FIDO2 prompt is active promotes a queued GPG prompt with activeRequest intact"
    )
    @MainActor
    func unplugDuringActiveFidoPromotesQueuedGPGWithActiveRequestIntact() async throws {
        try await Self.withTempSocketDirectory { socketURL, configURL in
            @MainActor
            final class PromotionGate {
                var fidoPresented = false
                var gpgPresented = false
                var shouldReleaseGPG = false
                var onFidoPresented: CheckedContinuation<Void, Never>?
                var onGPGPresented: CheckedContinuation<Void, Never>?
                var releaseGPG: CheckedContinuation<Void, Never>?

                func resumeFidoPresented() {
                    onFidoPresented?.resume()
                    onFidoPresented = nil
                }

                func resumeGPGPresented() {
                    onGPGPresented?.resume()
                    onGPGPresented = nil
                }

                func releaseGPGPrompt() {
                    shouldReleaseGPG = true
                    releaseGPG?.resume()
                    releaseGPG = nil
                }

                func waitForGPGRelease() async {
                    if shouldReleaseGPG { return }
                    await withCheckedContinuation { continuation in
                        releaseGPG = continuation
                    }
                }
            }

            let auth = CodeSigningPeerAuthenticator(trustPolicy: .sameProcessForTesting)
            let gate = PromotionGate()
            let coordinator = AskPassCoordinator(
                config: .default,
                configURL: configURL,
                socketURL: socketURL,
                authenticator: auth,
                presentPromptUI: { vm, _ in
                    vm.inputState = .active
                    if vm.origin == .ssh {
                        gate.fidoPresented = true
                        gate.resumeFidoPresented()
                    } else if vm.origin == .gpg {
                        gate.gpgPresented = true
                        gate.resumeGPGPresented()
                        Task { @MainActor in
                            await gate.waitForGPGRelease()
                            vm.handleSubmittedSecret(SecretBytes(utf8: "gpg-promoted"))
                        }
                    }
                    return { _ in }
                }
            )

            try coordinator.startOrThrow()
            defer { coordinator.stop() }

            let client = AskPassSocketClient(authenticator: auth)
            let fidoReq = PromptRequest.sshAskPass(arguments: ["Enter PIN for authenticator:"])
            let gpgReq = PromptRequest(
                origin: .gpg,
                body: "Enter OpenPGP passphrase",
                payload: .secret(fieldPrompt: "Passphrase:", allowsEmptySecret: true)
            )

            let fidoTask = Task { () throws -> Bool in
                defer {
                    Task { @MainActor in
                        gate.resumeFidoPresented()
                    }
                }
                return try await Self.runBlockingIO {
                    let response = try client.send(fidoReq, socketURL: socketURL, timeoutSeconds: 10)
                    if case .cancelled = response {
                        return true
                    }
                    return false
                }
            }

            await withCheckedContinuation { continuation in
                if gate.fidoPresented {
                    continuation.resume()
                } else {
                    gate.onFidoPresented = continuation
                }
            }
            #expect(coordinator.activeRequest?.origin == .ssh)

            let gpgTask = Task { () throws -> String in
                defer {
                    Task { @MainActor in
                        gate.resumeGPGPresented()
                    }
                }
                return try await Self.runBlockingIO {
                    let response = try client.send(gpgReq, socketURL: socketURL, timeoutSeconds: 10)
                    switch response {
                    case .secret(let bytes):
                        return bytes.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
                    default:
                        return "unexpected"
                    }
                }
            }

            try await Task.sleep(for: .milliseconds(30))
            coordinator.handleRemovedDevices(["1050:0407:1234"])

            let fidoWasCancelled = try await fidoTask.value
            #expect(fidoWasCancelled)

            await withCheckedContinuation { continuation in
                if gate.gpgPresented {
                    continuation.resume()
                } else {
                    gate.onGPGPresented = continuation
                }
            }
            #expect(coordinator.activeRequest?.origin == .gpg)

            gate.releaseGPGPrompt()
            let gpgReply = try await gpgTask.value
            #expect(gpgReply == "gpg-promoted")
        }
    }

    @Test("Editing config.toml between prompts reloads settings without self-cancelling the next prompt")
    @MainActor
    func editingConfigBetweenPromptsDoesNotSelfCancelNextPrompt() async throws {
        try await Self.withTempSocketDirectory { socketURL, configURL in
            let initialConfig = """
                [cache]
                enabled = true
                ttl = "10m"
                require_touch_id = false
                """
            try initialConfig.write(to: configURL, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: configURL.path)

            let auth = CodeSigningPeerAuthenticator(trustPolicy: .sameProcessForTesting)
            let loadedInitial = try AppConfig.load(from: configURL)
            let coordinator = AskPassCoordinator(
                config: loadedInitial.config,
                configURL: configURL,
                socketURL: socketURL,
                authenticator: auth,
                presentPromptUI: { vm, _ in
                    vm.inputState = .active
                    vm.handleSubmittedSecret(SecretBytes(utf8: "ok-after-edit"))
                    return { _ in }
                }
            )

            try coordinator.startOrThrow()
            defer { coordinator.stop() }

            let updatedConfig = """
                [cache]
                enabled = true
                ttl = "5m"
                require_touch_id = true

                [confirmation]
                default_action = "deny"
                """
            try updatedConfig.write(to: configURL, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: configURL.path)

            let client = AskPassSocketClient(authenticator: auth)
            let passphraseReq = PromptRequest.sshAskPass(
                arguments: ["Enter passphrase for key '/Users/me/.ssh/id_ed25519':"]
            )
            let reply = try await Self.runBlockingIO { () throws -> String in
                let response = try client.send(passphraseReq, socketURL: socketURL, timeoutSeconds: 10)
                switch response {
                case .secret(let bytes):
                    return bytes.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
                case .cancelled:
                    return "cancelled"
                default:
                    return "unexpected"
                }
            }

            #expect(reply == "ok-after-edit")

            let confirmReq = PromptRequest.sshAskPass(
                arguments: ["Allow use of key?"],
                promptHint: "confirm"
            )
            let confirmWasDenied = try await Self.runBlockingIO { () throws -> Bool in
                let response = try client.send(confirmReq, socketURL: socketURL, timeoutSeconds: 10)
                if case .denied = response {
                    return true
                }
                return false
            }

            #expect(confirmWasDenied)
        }
    }

    @Test("PinentrySession communicates over Unix socket with AskPassCoordinator for GETPIN repeat and CONFIRM not-ok")
    @MainActor
    func pinentrySessionOverSocketToCoordinatorEndToEnd() async throws {
        try await Self.withTempSocketDirectory { socketURL, configURL in
            let auth = CodeSigningPeerAuthenticator(trustPolicy: .sameProcessForTesting)
            let coordinator = AskPassCoordinator(
                config: .default,
                configURL: configURL,
                socketURL: socketURL,
                authenticator: auth,
                presentPromptUI: { vm, _ in
                    vm.inputState = .active
                    switch vm.mode {
                    case .passphrase:
                        vm.registerPrimarySecretExtractor { SecretBytes(utf8: "s3cr3t%pin") }
                        vm.registerRepeatSecretExtractor { SecretBytes(utf8: "s3cr3t%pin") }
                        vm.triggerSubmit()
                    case .confirm:
                        vm.declineConfirm()
                    case .message, .fidoPIN:
                        vm.cancel()
                    }
                    return { _ in }
                }
            )

            try coordinator.startOrThrow()
            defer { coordinator.stop() }

            let client = AskPassSocketClient(authenticator: auth)
            let transcript = """
                SETDESC New key passphrase
                SETPROMPT _Passphrase:
                SETREPEAT _Repeat:
                GETPIN
                SETDESC Delete secret key?
                SETOK _Delete
                SETNOTOK _Keep
                SETCANCEL _Cancel
                CONFIRM
                BYE
                """

            let result = try await Self.runBlockingIO {
                try runAssuanTranscript(transcript) { request in
                    try client.send(request, socketURL: socketURL, timeoutSeconds: 10)
                }
            }

            #expect(result.exitCode == 0)
            let lines = result.output.split(separator: "\n").map(String.init)
            #expect(lines.contains("S PIN_REPEATED"))
            #expect(lines.contains("D s3cr3t%25pin"))
            #expect(lines.contains("ERR 83886194 Not confirmed <Pinentry>"))
            let vaultStatus = coordinator.currentVaultStatus()
            #expect(vaultStatus.cachedCount == 0)
        }
    }

    private static func builtHelperExecutableURL(named executableName: String) -> URL? {
        let bundleDir = Bundle(for: OutputCollector.self).bundleURL.deletingLastPathComponent()
        let testBinaryDir = URL(fileURLWithPath: CommandLine.arguments[0]).deletingLastPathComponent()
        let candidates = [
            bundleDir.appendingPathComponent(executableName),
            bundleDir.deletingLastPathComponent().appendingPathComponent(executableName),
            testBinaryDir.appendingPathComponent(executableName),
            testBinaryDir.deletingLastPathComponent().appendingPathComponent(executableName),
        ]
        return candidates.first { FileManager.default.isExecutableFile(atPath: $0.path) }
    }

    @Test("Symlinked helpers outside build directory resolve enclosing app version and L10n without crashing")
    func symlinkedHelpersResolveAppBundleAndL10nWithoutCrashing() throws {
        let pinentrySource = try #require(Self.builtHelperExecutableURL(named: AppIdentity.pinentryExecutableName))
        let askpassSource = try #require(Self.builtHelperExecutableURL(named: AppIdentity.askPassExecutableName))

        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("ts-\(UUID().uuidString.prefix(4))", isDirectory: true)
        let appBundle = root.appendingPathComponent("app/\(AppIdentity.appName).app", isDirectory: true)
        let contentsDir = appBundle.appendingPathComponent("Contents", isDirectory: true)
        let macOSDir = contentsDir.appendingPathComponent("MacOS", isDirectory: true)
        let resourcesDir = contentsDir.appendingPathComponent("Resources", isDirectory: true)
        let binDir = root.appendingPathComponent("bin", isDirectory: true)
        let runtimeTmpDir = root.appendingPathComponent("t", isDirectory: true)

        try FileManager.default.createDirectory(at: macOSDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: resourcesDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: binDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: runtimeTmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        for dir in [appBundle, contentsDir, macOSDir, resourcesDir, binDir] {
            try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dir.path)
        }
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: runtimeTmpDir.path)

        let infoPlist = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0">
            <dict>
                <key>CFBundleExecutable</key>
                <string>\(AppIdentity.appName)</string>
                <key>CFBundleIdentifier</key>
                <string>\(AppIdentity.bundleIdentifier)</string>
                <key>CFBundlePackageType</key>
                <string>APPL</string>
                <key>CFBundleShortVersionString</key>
                <string>9.8.7</string>
            </dict>
            </plist>
            """
        let infoPlistURL = contentsDir.appendingPathComponent("Info.plist")
        try infoPlist.write(to: infoPlistURL, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: infoPlistURL.path)

        if let stringsPath = L10n.resourceBundle.path(forResource: "Localizable", ofType: "strings") {
            let lprojDir = URL(fileURLWithPath: stringsPath).deletingLastPathComponent()
            if lprojDir.pathExtension == "lproj" {
                try FileManager.default.copyItem(
                    at: lprojDir,
                    to: resourcesDir.appendingPathComponent(lprojDir.lastPathComponent)
                )
            }
        }

        let installedPinentry = macOSDir.appendingPathComponent(AppIdentity.pinentryExecutableName)
        let installedAskpass = macOSDir.appendingPathComponent(AppIdentity.askPassExecutableName)
        try FileManager.default.copyItem(at: pinentrySource, to: installedPinentry)
        try FileManager.default.copyItem(at: askpassSource, to: installedAskpass)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: installedPinentry.path)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: installedAskpass.path)

        let symlinkedPinentry = binDir.appendingPathComponent(AppIdentity.pinentryExecutableName)
        let symlinkedAskpass = binDir.appendingPathComponent(AppIdentity.askPassExecutableName)
        try FileManager.default.createSymbolicLink(
            atPath: symlinkedPinentry.path,
            withDestinationPath:
                "../app/\(AppIdentity.appName).app/Contents/MacOS/\(AppIdentity.pinentryExecutableName)"
        )
        try FileManager.default.createSymbolicLink(
            atPath: symlinkedAskpass.path,
            withDestinationPath: "../app/\(AppIdentity.appName).app/Contents/MacOS/\(AppIdentity.askPassExecutableName)"
        )

        let versionProc = Process()
        versionProc.executableURL = symlinkedPinentry
        versionProc.arguments = ["--version"]
        let versionOutPipe = Pipe()
        versionProc.standardOutput = versionOutPipe
        versionProc.standardError = FileHandle.nullDevice
        try versionProc.run()
        versionProc.waitUntilExit()
        #expect(versionProc.terminationReason == .exit)
        #expect(versionProc.terminationStatus == 0)
        let versionOut = String(decoding: versionOutPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        #expect(versionOut.contains("\(AppIdentity.pinentryExecutableName) (\(AppIdentity.appName)) 9.8.7"))

        let askpassProc = Process()
        askpassProc.executableURL = symlinkedAskpass
        askpassProc.arguments = ["Enter PIN for authenticator:"]
        var env = ProcessInfo.processInfo.environment
        env["TMPDIR"] = runtimeTmpDir.path
        env["HOME"] = root.path
        env.removeValue(forKey: "PACKAGE_RESOURCE_BUNDLE_PATH")
        askpassProc.environment = env
        let askpassErrPipe = Pipe()
        askpassProc.standardOutput = FileHandle.nullDevice
        askpassProc.standardError = askpassErrPipe
        try askpassProc.run()
        askpassProc.waitUntilExit()
        #expect(askpassProc.terminationReason == .exit)
        #expect(askpassProc.terminationStatus == 1)
        let askpassErr = String(decoding: askpassErrPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        #expect(
            askpassErr.contains(L10n.CLI.daemonLaunchFailed)
                || askpassErr.contains("Failed to authenticate AskPass daemon server")
        )
    }

    @Test("Real gpg-agent --server negotiates Assuan cleanly with touchy-pinentry in an isolated temporary GNUPGHOME")
    func realGpgAgentCompatibilityInIsolatedHome() throws {
        let candidatePaths = [
            "/opt/homebrew/bin/gpg-agent",
            "/opt/local/bin/gpg-agent",
        ]
        guard let gpgAgentPath = candidatePaths.first(where: { FileManager.default.isExecutableFile(atPath: $0) })
        else {
            return
        }

        let tempHome = URL(fileURLWithPath: "/tmp", isDirectory: true)
            .appendingPathComponent("tgpg-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: tempHome, withIntermediateDirectories: true)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: tempHome.path)
        defer { try? FileManager.default.removeItem(at: tempHome) }

        guard let pinentryURL = Self.builtHelperExecutableURL(named: AppIdentity.pinentryExecutableName) else {
            return
        }

        let agent = Process()
        agent.executableURL = URL(fileURLWithPath: gpgAgentPath)
        agent.arguments = [
            "--homedir", tempHome.path,
            "--pinentry-program", pinentryURL.path,
            "--server",
        ]
        var env = ProcessInfo.processInfo.environment
        env["GNUPGHOME"] = tempHome.path
        agent.environment = env

        let stdinPipe = Pipe()
        let stdoutPipe = Pipe()
        agent.standardInput = stdinPipe
        agent.standardOutput = stdoutPipe
        agent.standardError = FileHandle.nullDevice
        try agent.run()
        stdinPipe.fileHandleForWriting.write(Data("CLEAR_PASSPHRASE cache-test-id\nBYE\n".utf8))
        try stdinPipe.fileHandleForWriting.close()
        agent.waitUntilExit()
        #expect(agent.terminationStatus == 0)
        let output = String(decoding: stdoutPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        #expect(output.contains("OK\n"))
        #expect(output.contains("OK closing connection\n"))
    }
}
