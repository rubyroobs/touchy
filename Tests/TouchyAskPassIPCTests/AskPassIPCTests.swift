import Darwin
import Foundation
import Security
import Testing
import TouchyCore
import os

@testable import TouchyAskPassIPC

private final class HandlerCounter: Sendable {
    private let count = OSAllocatedUnfairLock(initialState: 0)
    func increment() { count.withLock { $0 += 1 } }
    func value() -> Int { count.withLock { $0 } }
}

@Suite("TouchyAskPassIPC", .serialized)
struct AskPassIPCTests {
    private static func makeTempSocketURL() -> (directory: URL, socketURL: URL) {
        let dir = URL(fileURLWithPath: "/tmp", isDirectory: true)
            .appendingPathComponent("tchy-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        let socketURL = dir.appendingPathComponent("a.sock", isDirectory: false)
        return (dir, socketURL)
    }

    private static var sameProcessAuthenticator: CodeSigningPeerAuthenticator {
        CodeSigningPeerAuthenticator(trustPolicy: .sameProcessForTesting)
    }

    private static func sshRequest(_ message: String, promptHint: String? = nil) -> PromptRequest {
        PromptRequest.sshAskPass(arguments: [message], promptHint: promptHint)
    }

    private static func makeSocketPair() throws -> (Int32, Int32) {
        var fds: [Int32] = [-1, -1]
        #expect(Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0)
        return (fds[0], fds[1])
    }

    @Test("IPCProtocol roundtrips requests, all response variants, and rejects oversized frames over file descriptors")
    func ipcProtocolFrameRoundtrips() throws {
        let (readFD, writeFD) = try Self.makeSocketPair()
        defer {
            Darwin.close(readFD)
            Darwin.close(writeFD)
        }

        let request = Self.sshRequest("Enter PIN for ED25519-SK key ~/.ssh/id_ed25519_sk:")
        try IPCProtocol.writeRequest(request, to: writeFD)
        let decodedReq = try IPCProtocol.readRequest(from: readFD)
        #expect(decodedReq == request)

        try IPCProtocol.writeResponse(.secret(SecretBytes(utf8: "123456")), to: writeFD)
        let decodedSecret = try IPCProtocol.readResponse(from: readFD)
        let expectedSecret = SecretBytes(utf8: "123456")
        let secretMatched: Bool
        switch decodedSecret {
        case .secret(let value):
            secretMatched = value.constantTimeEquals(expectedSecret)
        default:
            secretMatched = false
        }
        #expect(secretMatched)

        try IPCProtocol.writeResponse(.approved, to: writeFD)
        let decodedApproved = try IPCProtocol.readResponse(from: readFD)
        let isApproved: Bool
        if case .approved = decodedApproved { isApproved = true } else { isApproved = false }
        #expect(isApproved)

        try IPCProtocol.writeResponse(.cancelled, to: writeFD)
        let decodedCancelled = try IPCProtocol.readResponse(from: readFD)
        let isCancelled: Bool
        if case .cancelled = decodedCancelled { isCancelled = true } else { isCancelled = false }
        #expect(isCancelled)

        try IPCProtocol.writeResponse(.denied("Untrusted caller"), to: writeFD)
        let decodedDenied = try IPCProtocol.readResponse(from: readFD)
        let deniedReason: String?
        if case .denied(let reason) = decodedDenied { deniedReason = reason } else { deniedReason = nil }
        #expect(deniedReason == "Untrusted caller")

        try IPCProtocol.writeResponse(.presenceAcknowledged, to: writeFD)
        let decodedPresence = try IPCProtocol.readResponse(from: readFD)
        let isPresence: Bool
        if case .presenceAcknowledged = decodedPresence { isPresence = true } else { isPresence = false }
        #expect(isPresence)

        try IPCProtocol.writeResponse(.error("Internal error"), to: writeFD)
        let decodedError = try IPCProtocol.readResponse(from: readFD)
        let errorMessage: String?
        if case .error(let msg) = decodedError { errorMessage = msg } else { errorMessage = nil }
        #expect(errorMessage == "Internal error")

        try IPCProtocol.writeResponse(.notConfirmed, to: writeFD)
        let decodedNotConfirmed = try IPCProtocol.readResponse(from: readFD)
        let isNotConfirmed: Bool
        if case .notConfirmed = decodedNotConfirmed { isNotConfirmed = true } else { isNotConfirmed = false }
        #expect(isNotConfirmed)

        try IPCProtocol.writeResponse(.timedOut, to: writeFD)
        let decodedTimedOut = try IPCProtocol.readResponse(from: readFD)
        let isTimedOut: Bool
        if case .timedOut = decodedTimedOut { isTimedOut = true } else { isTimedOut = false }
        #expect(isTimedOut)

        let structuredPrompt = PromptRequest(
            origin: .gpg,
            title: "Unlock Key",
            body: "Enter passphrase",
            payload: .secret(
                sshFidoKey: nil,
                fieldPrompt: "Passphrase:",
                errorText: "Bad passphrase",
                repeatSpec: SecretRepeatSpec(prompt: "Repeat:", mismatchError: "No match"),
                allowsEmptySecret: true
            ),
            buttons: PromptButtonLabels(ok: "OK", cancel: "Cancel", notOk: nil),
            timeoutSeconds: 30
        )
        try IPCProtocol.writeRequest(structuredPrompt, to: writeFD)
        let decodedStructured = try IPCProtocol.readRequest(from: readFD)
        #expect(decodedStructured == structuredPrompt)

        let oversizedSecret = SecretBytes(copying: [UInt8](repeating: 0x41, count: IPCProtocol.maxFrameBytes))
        let oversizedResponse = AskPassIPCResponse.secret(oversizedSecret)
        #expect(throws: IPCProtocolError.frameTooLarge(IPCProtocol.maxFrameBytes + 1)) {
            try IPCProtocol.writeResponse(oversizedResponse, to: writeFD)
        }

        let bogusHeader: [UInt8] = [0x00, 0x02, 0x00, 0x00]
        _ = bogusHeader.withUnsafeBytes { Darwin.write(writeFD, $0.baseAddress!, $0.count) }
        #expect(throws: IPCProtocolError.frameTooLarge(131_072)) {
            _ = try IPCProtocol.readResponse(from: readFD)
        }
        _ = bogusHeader.withUnsafeBytes { Darwin.write(writeFD, $0.baseAddress!, $0.count) }
        #expect(throws: IPCProtocolError.frameTooLarge(131_072)) {
            _ = try IPCProtocol.readRequest(from: readFD)
        }
    }

    @Test("CallerInspector inspects current process ancestry, parent of peer, and blocks basename spoofing (V2)")
    func callerInspectorCurrentProcessAndTrust() {
        let currentPID = getpid()
        let info = CallerInspector.inspectAncestry(startingAt: currentPID, maxDepth: 6)

        #expect(!info.executableName.isEmpty)
        #expect(!info.executablePath.isEmpty)
        #expect(!info.chain.isEmpty)
        #expect(info.chain.last == info.executableName)

        #expect(info.isTrusted(trustedCallers: [info.executablePath]))
        #expect(!info.isTrusted(trustedCallers: [info.executableName]))
        #expect(!info.isTrusted(trustedCallers: ["definitely-not-this-process"]))

        let parentInfo = CallerInspector.inspectParentOfPeer(peerPID: currentPID, maxDepth: 6)
        #expect(!parentInfo.executableName.isEmpty)

        let spoofedTmpSSH = CallerProcessInfo(
            executableName: "ssh",
            executablePath: "/tmp/ssh",
            chain: ["sh", "ssh"],
            isCodeSignedTrustedSSH: false
        )
        #expect(!spoofedTmpSSH.isTrusted(trustedCallers: ["ssh"]))

        let spoofedRelativeSSH = CallerProcessInfo(
            executableName: "ssh",
            executablePath: "./ssh",
            chain: ["sh", "ssh"],
            isCodeSignedTrustedSSH: false
        )
        #expect(!spoofedRelativeSSH.isTrusted(trustedCallers: ["ssh"]))

        let spoofedTraversalSSH = CallerProcessInfo(
            executableName: "ssh",
            executablePath: "/usr/bin/../tmp/ssh",
            chain: ["sh", "ssh"],
            isCodeSignedTrustedSSH: false
        )
        #expect(!spoofedTraversalSSH.isTrusted(trustedCallers: ["ssh"]))

        let appleSSH = CallerProcessInfo(
            executableName: "ssh",
            executablePath: "/usr/bin/ssh",
            chain: ["zsh", "ssh"],
            isCodeSignedTrustedSSH: true
        )
        #expect(appleSSH.isTrusted(trustedCallers: ["ssh"]))
        #expect(appleSSH.isTrusted(trustedCallers: ["/usr/bin/ssh"]))
        #expect(!appleSSH.isTrusted(trustedCallers: ["/usr/bin/ssh-add"]))
    }

    @Test("Default trusted callers allow Apple Silicon Homebrew OpenSSH paths and reject Intel or arbitrary paths")
    func homebrewCallerTrustBounds() {
        for relative in [
            "opt/openssh/bin/ssh",
            "opt/openssh/bin/ssh-keygen",
            "opt/openssh/libexec/ssh-sk-helper",
        ] {
            let armPath = "/opt/homebrew/\(relative)"
            let armName = URL(fileURLWithPath: armPath).lastPathComponent
            let armCaller = CallerProcessInfo(
                executableName: armName, executablePath: armPath,
                chain: [armName], isCodeSignedTrustedSSH: false)
            #expect(armCaller.isTrusted(trustedCallers: AskPassConfig.defaultTrustedCallers))

            let intelPath = "/usr/local/\(relative)"
            let intelCaller = CallerProcessInfo(
                executableName: armName, executablePath: intelPath,
                chain: [armName], isCodeSignedTrustedSSH: false)
            #expect(!intelCaller.isTrusted(trustedCallers: AskPassConfig.defaultTrustedCallers))
            #expect(intelCaller.isTrusted(trustedCallers: [intelPath]))
        }

        for untrustedRelative in [
            "bin/python3",
            "Cellar/openssh/arbitrary/bin/ssh",
            "Cellar/openssh/arbitrary/libexec/ssh-sk-helper",
        ] {
            let path = "/opt/homebrew/\(untrustedRelative)"
            let name = URL(fileURLWithPath: path).lastPathComponent
            let caller = CallerProcessInfo(
                executableName: name, executablePath: path,
                chain: [name], isCodeSignedTrustedSSH: true)
            #expect(!caller.isTrusted(trustedCallers: AskPassConfig.defaultTrustedCallers))
            #expect(caller.isTrusted(trustedCallers: [path]))
        }
    }

    @Test("AskPassSocketPath creates 0700 directory, enforces security checks, and avoids shared /tmp fallback (V20)")
    func socketPathCreationAndValidation() throws {
        let defaultURL = try AskPassSocketPath.defaultSocketURL()
        #expect(!defaultURL.path.hasPrefix("/tmp/"))
        #expect(!defaultURL.path.hasPrefix("/private/tmp/"))
        #expect(defaultURL.path.utf8.count < AskPassSocketPath.maxUnixSocketPathBytes)

        let tempRoot = URL(fileURLWithPath: "/tmp", isDirectory: true)
            .appendingPathComponent("skp-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let socketURL = try AskPassSocketPath.defaultSocketURL(runtimeRoot: tempRoot)
        #expect(socketURL.lastPathComponent == AppIdentity.socketFileName)
        #expect(socketURL.path.utf8.count < AskPassSocketPath.maxUnixSocketPathBytes)

        let dirURL = socketURL.deletingLastPathComponent()
        var statBuf = stat()
        #expect(lstat(dirURL.path, &statBuf) == 0)
        #expect(statBuf.st_uid == getuid())
        #expect((statBuf.st_mode & 0o077) == 0)

        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dirURL.path)
        #expect {
            _ = try AskPassSocketPath.defaultSocketURL(runtimeRoot: tempRoot)
        } throws: { error in
            if case AskPassSocketPathError.insecureDirectoryPermissions = error {
                return true
            }
            return false
        }

        let longSegment = String(repeating: "a", count: 100)
        let longRoot = tempRoot.appendingPathComponent(longSegment, isDirectory: true)
        #expect {
            _ = try AskPassSocketPath.defaultSocketURL(runtimeRoot: longRoot)
        } throws: { error in
            if case AskPassSocketPathError.pathTooLong = error {
                return true
            }
            return false
        }
    }

    @Test("CodeSigningPeerAuthenticator defaults to allowSameProcess = false and rejects same-process peers (V19)")
    func peerAuthenticatorDefaultsFailClosed() throws {
        let defaultAuth = CodeSigningPeerAuthenticator()
        #expect(!defaultAuth.allowSameProcess)
        if case .trustedPeers(let helpers) = defaultAuth.trustPolicy {
            #expect(
                Set(helpers.map(\.executableName))
                    == [AppIdentity.askPassExecutableName, AppIdentity.pinentryExecutableName]
            )
        } else {
            Issue.record("Expected default trustPolicy to be .trustedPeers")
        }

        let client = AskPassSocketClient()
        #expect(!client.authenticator.allowSameProcess)
        if case .trustedPeers(let daemonPeers) = client.authenticator.trustPolicy {
            #expect(daemonPeers.map(\.executableName) == [AppIdentity.appName])
        } else {
            Issue.record("Expected default client authenticator trustPolicy to be .trustedPeers")
        }

        var fds: [Int32] = [-1, -1]
        #expect(Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0)
        defer {
            if fds[0] >= 0 { Darwin.close(fds[0]) }
            if fds[1] >= 0 { Darwin.close(fds[1]) }
        }

        let identity = try Self.sameProcessAuthenticator.authenticate(clientFD: fds[0])
        #expect(identity.pid == getpid())
        #expect(identity.uid == getuid())

        #expect {
            _ = try defaultAuth.authenticate(clientFD: fds[0])
        } throws: { error in
            if case PeerAuthenticationError.codeSigningRejected = error {
                return true
            }
            return false
        }

        let adHocMissingCompanion = CodeSigningPeerAuthenticator(
            trustPolicy: .trustedPeers([
                TrustedPeer(
                    executableName: AppIdentity.askPassExecutableName,
                    expectedIdentifier: "sh.ruby.touchy.touchy-askpass",
                    executableURL: nil
                )
            ]),
            allowSameProcess: true
        )
        #expect {
            _ = try adHocMissingCompanion.authenticate(clientFD: fds[0])
        } throws: { error in
            if case PeerAuthenticationError.codeSigningRejected = error {
                return true
            }
            return false
        }

        let wrongUIDAuth = CodeSigningPeerAuthenticator(
            expectedUID: getuid() &+ 1,
            trustPolicy: .sameProcessForTesting
        )
        #expect {
            _ = try wrongUIDAuth.authenticate(clientFD: fds[0])
        } throws: { error in
            if case PeerAuthenticationError.uidMismatch = error {
                return true
            }
            return false
        }
    }

    @Test("CodeSigningPeerAuthenticator.executablePath resolves .app bundles via kSecCodeInfoMainExecutable (V7)")
    func executablePathResolvesBundleMainExecutable() throws {
        let finderBundleURL = URL(fileURLWithPath: "/System/Library/CoreServices/Finder.app", isDirectory: true)
        var finderStaticCode: SecStaticCode?
        #expect(SecStaticCodeCreateWithPath(finderBundleURL as CFURL, SecCSFlags(), &finderStaticCode) == errSecSuccess)
        let resolvedFinderPath = try #require(
            finderStaticCode.flatMap { CodeSigningPeerAuthenticator.executablePath(for: $0) }
        )
        #expect(URL(fileURLWithPath: resolvedFinderPath).lastPathComponent == "Finder")
        #expect(!resolvedFinderPath.hasSuffix(".app"))

        let sshURL = URL(fileURLWithPath: "/usr/bin/ssh", isDirectory: false)
        var sshStaticCode: SecStaticCode?
        #expect(SecStaticCodeCreateWithPath(sshURL as CFURL, SecCSFlags(), &sshStaticCode) == errSecSuccess)
        let resolvedSSHPath = try #require(
            sshStaticCode.flatMap { CodeSigningPeerAuthenticator.executablePath(for: $0) }
        )
        #expect(URL(fileURLWithPath: resolvedSSHPath).lastPathComponent == "ssh")

        let packageRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let builtAppBinary = packageRoot.appendingPathComponent(
            "build/touchy.app/Contents/MacOS/\(AppIdentity.appName)",
            isDirectory: false
        )
        if FileManager.default.fileExists(atPath: builtAppBinary.path) {
            var appStaticCode: SecStaticCode?
            #expect(
                SecStaticCodeCreateWithPath(builtAppBinary as CFURL, SecCSFlags(), &appStaticCode) == errSecSuccess
            )
            let resolvedAppPath = try #require(
                appStaticCode.flatMap { CodeSigningPeerAuthenticator.executablePath(for: $0) }
            )
            #expect(URL(fileURLWithPath: resolvedAppPath).lastPathComponent == AppIdentity.appName)
        }

        let builtHelperBinary = packageRoot.appendingPathComponent(
            "build/touchy.app/Contents/MacOS/\(AppIdentity.askPassExecutableName)",
            isDirectory: false
        )
        if FileManager.default.fileExists(atPath: builtHelperBinary.path) {
            var helperStaticCode: SecStaticCode?
            #expect(
                SecStaticCodeCreateWithPath(builtHelperBinary as CFURL, SecCSFlags(), &helperStaticCode)
                    == errSecSuccess
            )
            let resolvedHelperPath = try #require(
                helperStaticCode.flatMap { CodeSigningPeerAuthenticator.executablePath(for: $0) }
            )
            #expect(URL(fileURLWithPath: resolvedHelperPath).lastPathComponent == AppIdentity.askPassExecutableName)
        }

        let builtPinentryBinary = packageRoot.appendingPathComponent(
            "build/touchy.app/Contents/MacOS/\(AppIdentity.pinentryExecutableName)",
            isDirectory: false
        )
        if FileManager.default.fileExists(atPath: builtPinentryBinary.path) {
            var pinentryStaticCode: SecStaticCode?
            #expect(
                SecStaticCodeCreateWithPath(builtPinentryBinary as CFURL, SecCSFlags(), &pinentryStaticCode)
                    == errSecSuccess
            )
            let resolvedPinentryPath = try #require(
                pinentryStaticCode.flatMap { CodeSigningPeerAuthenticator.executablePath(for: $0) }
            )
            #expect(URL(fileURLWithPath: resolvedPinentryPath).lastPathComponent == AppIdentity.pinentryExecutableName)
        }
    }

    @Test("AskPassSocketServer and AskPassSocketClient roundtrip secret, approved, cancelled, and denied responses")
    func socketServerClientRoundtrip() throws {
        let (dir, socketURL) = Self.makeTempSocketURL()
        defer { try? FileManager.default.removeItem(at: dir) }

        let server = AskPassSocketServer(
            socketURL: socketURL,
            authenticator: Self.sameProcessAuthenticator
        ) { request, peer, responder in
            guard peer.uid == getuid(), peer.pid == getpid() else {
                responder.send(.denied("Unexpected peer identity"))
                return
            }

            switch request.body {
            case "give-secret":
                responder.send(.secret(SecretBytes(utf8: "s3cr3t-pin")))
            case "give-approved":
                responder.send(.approved)
            case "give-cancelled":
                responder.send(.cancelled)
            case "give-denied":
                responder.send(.denied("Policy denied"))
            default:
                responder.send(.error("Unknown request"))
            }
        }

        try server.start()
        defer { server.stop() }

        let duplicateServer = AskPassSocketServer(
            socketURL: socketURL,
            authenticator: Self.sameProcessAuthenticator
        ) { _, _, responder in
            responder.send(.cancelled)
        }
        #expect(throws: AskPassSocketServerError.alreadyRunning) {
            try duplicateServer.start()
        }

        let client = AskPassSocketClient(authenticator: Self.sameProcessAuthenticator)

        let secretReply = try client.send(
            Self.sshRequest("give-secret"),
            socketURL: socketURL,
            timeoutSeconds: 10
        )
        let expectedPIN = SecretBytes(utf8: "s3cr3t-pin")
        let gotSecret: Bool
        switch secretReply {
        case .secret(let received):
            gotSecret = received.constantTimeEquals(expectedPIN)
        default:
            gotSecret = false
        }
        #expect(gotSecret)

        let approvedReply = try client.send(
            Self.sshRequest("give-approved", promptHint: "confirm"),
            socketURL: socketURL,
            timeoutSeconds: 10
        )
        let gotApproved: Bool
        if case .approved = approvedReply { gotApproved = true } else { gotApproved = false }
        #expect(gotApproved)

        let cancelledReply = try client.send(
            Self.sshRequest("give-cancelled"),
            socketURL: socketURL,
            timeoutSeconds: 10
        )
        let gotCancelled: Bool
        if case .cancelled = cancelledReply { gotCancelled = true } else { gotCancelled = false }
        #expect(gotCancelled)

        let deniedReply = try client.send(
            Self.sshRequest("give-denied"),
            socketURL: socketURL,
            timeoutSeconds: 10
        )
        let deniedMessage: String?
        if case .denied(let reason) = deniedReply { deniedMessage = reason } else { deniedMessage = nil }
        #expect(deniedMessage == "Policy denied")
    }

    @Test("AskPassSocketClient performs mutual server authentication before writing request (V7)")
    func clientMutualServerAuthenticationRejectsUnauthenticatedServer() throws {
        let (dir, socketURL) = Self.makeTempSocketURL()
        defer { try? FileManager.default.removeItem(at: dir) }

        let counter = HandlerCounter()

        let server = AskPassSocketServer(
            socketURL: socketURL,
            authenticator: Self.sameProcessAuthenticator
        ) { _, _, responder in
            counter.increment()
            responder.send(.approved)
        }

        try server.start()
        defer { server.stop() }

        let strictClient = AskPassSocketClient()

        #expect {
            _ = try strictClient.send(
                Self.sshRequest("must-not-be-sent"),
                socketURL: socketURL,
                timeoutSeconds: 5
            )
        } throws: { error in
            if case AskPassSocketClientError.serverAuthenticationFailed = error {
                return true
            }
            return false
        }

        Thread.sleep(forTimeInterval: 0.05)
        #expect(counter.value() == 0)
    }

    @Test("AskPassSocketServer and AskPassSocketClient coordinate presence acknowledgement and disconnect")
    func presenceAckAndDisconnect() throws {
        let (dir, socketURL) = Self.makeTempSocketURL()
        defer { try? FileManager.default.removeItem(at: dir) }

        let disconnected = DispatchSemaphore(value: 0)
        let server = AskPassSocketServer(
            socketURL: socketURL,
            authenticator: Self.sameProcessAuthenticator
        ) { _, _, responder in
            responder.sendPresenceAcknowledgedAndWaitForDisconnect {
                disconnected.signal()
            }
        }

        try server.start()
        defer { server.stop() }

        let clientDone = DispatchSemaphore(value: 0)
        final class ErrorBox: @unchecked Sendable {
            var error: (any Error)?
        }
        let errorBox = ErrorBox()

        DispatchQueue.global(qos: .userInitiated).async {
            do {
                try AskPassSocketClient(authenticator: Self.sameProcessAuthenticator).sendPresenceAndWait(
                    Self.sshRequest(
                        "Confirm user presence for key ED25519-SK",
                        promptHint: "none"
                    ),
                    socketURL: socketURL
                )
            } catch {
                errorBox.error = error
            }
            clientDone.signal()
        }

        Thread.sleep(forTimeInterval: 0.1)
        server.stop()

        let clientExited = clientDone.wait(timeout: .now() + .seconds(5)) == .success
        let serverDisconnected = disconnected.wait(timeout: .now() + .seconds(5)) == .success
        #expect(clientExited)
        #expect(serverDisconnected)
        #expect(errorBox.error == nil)
    }

    @Test("AskPassSocketServer rejects peers when CodeSigningPeerAuthenticator fails")
    func peerAuthenticatorRejection() throws {
        let (dir, socketURL) = Self.makeTempSocketURL()
        defer { try? FileManager.default.removeItem(at: dir) }

        let rejectingAuthenticator = CodeSigningPeerAuthenticator(
            expectedUID: getuid(),
            trustPolicy: .trustedPeers([
                TrustedPeer(
                    executableName: "nonexistent-touchy-askpass-binary",
                    expectedIdentifier: "sh.ruby.touchy.touchy-askpass",
                    executableURL: nil
                )
            ])
        )

        let counter = HandlerCounter()

        let server = AskPassSocketServer(
            socketURL: socketURL,
            authenticator: rejectingAuthenticator
        ) { _, _, responder in
            counter.increment()
            responder.send(.approved)
        }

        try server.start()
        defer { server.stop() }

        let client = AskPassSocketClient(authenticator: Self.sameProcessAuthenticator)

        #expect {
            _ = try client.send(
                Self.sshRequest("should-be-rejected"),
                socketURL: socketURL,
                timeoutSeconds: 5
            )
        } throws: { _ in
            true
        }

        #expect(counter.value() == 0)
    }

    @Test("AskPassSocketServer enforces maxConcurrentConnections cap (V21)")
    func serverEnforcesMaxConcurrentConnectionsCap() throws {
        let (dir, socketURL) = Self.makeTempSocketURL()
        defer { try? FileManager.default.removeItem(at: dir) }

        let entered = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        final class ResponderBox: @unchecked Sendable {
            private let lock = NSLock()
            private var responders: [AskPassResponder] = []
            func append(_ r: AskPassResponder) {
                lock.lock()
                responders.append(r)
                lock.unlock()
            }
            func replyAll() {
                lock.lock()
                let items = responders
                responders.removeAll()
                lock.unlock()
                for responder in items {
                    responder.send(.approved)
                }
            }
        }
        let box = ResponderBox()

        let server = AskPassSocketServer(
            socketURL: socketURL,
            authenticator: Self.sameProcessAuthenticator,
            maxConcurrentConnections: 2
        ) { _, _, responder in
            box.append(responder)
            entered.signal()
            _ = release.wait(timeout: .now() + .seconds(5))
        }

        try server.start()
        defer {
            release.signal()
            release.signal()
            box.replyAll()
            server.stop()
        }

        let client = AskPassSocketClient(authenticator: Self.sameProcessAuthenticator)

        let group = DispatchGroup()
        for index in 0..<2 {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                _ = try? client.send(
                    Self.sshRequest("hold-\(index)"),
                    socketURL: socketURL,
                    timeoutSeconds: 5
                )
                group.leave()
            }
        }

        #expect(entered.wait(timeout: .now() + .seconds(3)) == .success)
        #expect(entered.wait(timeout: .now() + .seconds(3)) == .success)

        #expect {
            _ = try client.send(
                Self.sshRequest("overflow"),
                socketURL: socketURL,
                timeoutSeconds: 2
            )
        } throws: { _ in
            true
        }

        release.signal()
        release.signal()
        box.replyAll()
        #expect(group.wait(timeout: .now() + .seconds(5)) == .success)
    }

    @Test("Multi-helper trust policy authorizes both touchy-askpass and touchy-pinentry while isolating caller lists")
    func multiHelperTrustPolicyAndCallerIsolation() {
        let multiAuth = CodeSigningPeerAuthenticator(trustPolicy: .defaultCompanionHelpers())
        #expect(!multiAuth.allowSameProcess)
        if case .trustedPeers(let peers) = multiAuth.trustPolicy {
            #expect(
                Set(peers.map(\.executableName))
                    == [AppIdentity.askPassExecutableName, AppIdentity.pinentryExecutableName]
            )
        } else {
            Issue.record("Expected .trustedPeers policy")
        }

        let gpgAgent = CallerProcessInfo(
            executableName: "gpg-agent",
            executablePath: "/opt/homebrew/opt/gnupg/bin/gpg-agent",
            chain: ["gpg-agent"],
            isCodeSignedTrustedSSH: false
        )
        #expect(gpgAgent.isTrusted(trustedCallers: PinentryConfig.defaultTrustedCallers))
        #expect(!gpgAgent.isTrusted(trustedCallers: AskPassConfig.defaultTrustedCallers))
    }

    @Test("AskPassResponder.observeClientDisconnect fires when a waiting client closes its socket")
    func responderObservesClientDisconnect() throws {
        let (dir, socketURL) = Self.makeTempSocketURL()
        defer { try? FileManager.default.removeItem(at: dir) }

        let received = DispatchSemaphore(value: 0)
        let disconnected = DispatchSemaphore(value: 0)

        let server = AskPassSocketServer(
            socketURL: socketURL,
            authenticator: Self.sameProcessAuthenticator
        ) { _, _, responder in
            responder.observeClientDisconnect {
                disconnected.signal()
            }
            received.signal()
        }

        try server.start()
        defer { server.stop() }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        #expect(fd >= 0)
        var address = try #require(UnixSocketSupport.makeAddress(path: socketURL.path))
        let connected = withUnsafePointer(to: &address) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        #expect(connected == 0)

        try IPCProtocol.writeRequest(Self.sshRequest("wait-for-cancel"), to: fd)
        #expect(received.wait(timeout: .now() + .seconds(3)) == .success)

        Darwin.close(fd)
        #expect(disconnected.wait(timeout: .now() + .seconds(3)) == .success)
    }
}
