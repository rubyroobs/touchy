import Darwin
import Foundation
import TouchyCore
import os

public enum AskPassSocketServerError: Error, Equatable, LocalizedError, Sendable {
    case pathTooLong(String)
    case socketFailed(Int32)
    case bindFailed(Int32)
    case chmodFailed(Int32)
    case listenFailed(Int32)
    case lockFailed(Int32)
    case alreadyRunning

    public var errorDescription: String? {
        switch self {
        case .pathTooLong(let path):
            return "Unix socket path '\(path)' exceeds maximum length."
        case .socketFailed(let code):
            return "Failed to create Unix socket: \(String(cString: strerror(code)))"
        case .bindFailed(let code):
            return "Failed to bind Unix socket: \(String(cString: strerror(code)))"
        case .chmodFailed(let code):
            return "Failed to set Unix socket permissions: \(String(cString: strerror(code)))"
        case .listenFailed(let code):
            return "Failed to listen on Unix socket: \(String(cString: strerror(code)))"
        case .lockFailed(let code):
            return "Failed to lock Unix socket directory: \(String(cString: strerror(code)))"
        case .alreadyRunning:
            return "AskPass socket server is already running."
        }
    }
}

public final class AskPassResponder: Sendable {
    private static let logger = Logger(subsystem: AppIdentity.resolvedBundleIdentifier(), category: "AskPassResponder")

    private enum Phase {
        case open(fd: Int32)
        case monitored(fd: Int32, source: DispatchSourceRead, acceptsResponse: Bool)
        case closed
    }

    private struct LockedState: @unchecked Sendable {
        var phase: Phase
        var disconnectHandler: (@Sendable () -> Void)?
    }

    private let lockedState: OSAllocatedUnfairLock<LockedState>
    private let onComplete: @Sendable (ObjectIdentifier) -> Void

    init(clientFD: Int32, onComplete: @escaping @Sendable (ObjectIdentifier) -> Void) {
        self.lockedState = OSAllocatedUnfairLock(initialState: LockedState(phase: .open(fd: clientFD)))
        self.onComplete = onComplete
    }

    deinit {
        closeIfNeeded(notifyComplete: false)
    }

    public func observeClientDisconnect(_ onDisconnect: @escaping @Sendable () -> Void) {
        let alreadyClosed = lockedState.withLock { state -> Bool in
            switch state.phase {
            case .open(let fd):
                state.disconnectHandler = onDisconnect
                let source = makeDisconnectMonitor(fd: fd, peekOnly: true)
                state.phase = .monitored(fd: fd, source: source, acceptsResponse: true)
                source.resume()
                return false
            case .monitored(_, _, acceptsResponse: true):
                state.disconnectHandler = onDisconnect
                return false
            case .monitored(_, _, acceptsResponse: false):
                return false
            case .closed:
                return true
            }
        }
        if alreadyClosed {
            onDisconnect()
        }
    }

    public func send(_ response: consuming AskPassIPCResponse) {
        let claimed: (fd: Int32, sourceToCancel: DispatchSourceRead?)? =
            lockedState.withLock { state in
                switch state.phase {
                case .open(let currentFD):
                    state.phase = .closed
                    state.disconnectHandler = nil
                    return (currentFD, nil)
                case .monitored(let currentFD, let source, acceptsResponse: true):
                    state.phase = .closed
                    state.disconnectHandler = nil
                    return (currentFD, source)
                case .monitored(_, _, acceptsResponse: false), .closed:
                    return nil
                }
            }
        guard let claimed else { return }

        defer {
            if let source = claimed.sourceToCancel {
                source.cancel()
            } else {
                Darwin.close(claimed.fd)
            }
            onComplete(ObjectIdentifier(self))
        }

        do {
            try IPCProtocol.writeResponse(response, to: claimed.fd)
        } catch {
            Self.logger.error("Failed to write IPC response: \(error.localizedDescription, privacy: .public)")
        }
    }

    public func sendPresenceAcknowledgedAndWaitForDisconnect(
        onDisconnect: @escaping @Sendable () -> Void
    ) {
        let claimed: (fd: Int32, source: DispatchSourceRead)? = lockedState.withLock { state in
            guard case .open(let fd) = state.phase else {
                return nil
            }
            state.disconnectHandler = onDisconnect
            let source = makeDisconnectMonitor(fd: fd, peekOnly: false)
            state.phase = .monitored(fd: fd, source: source, acceptsResponse: false)
            return (fd, source)
        }
        guard let claimed else {
            onDisconnect()
            return
        }

        do {
            try IPCProtocol.writeResponse(.presenceAcknowledged, to: claimed.fd)
        } catch {
            Self.logger.error(
                "Failed to send presence acknowledgement: \(error.localizedDescription, privacy: .public)")
            claimed.source.resume()
            finishDisconnect()
            return
        }

        UnixSocketSupport.setTimeouts(on: claimed.fd, seconds: 0)
        claimed.source.resume()
    }

    func cancel() {
        finishDisconnect()
    }

    private func makeDisconnectMonitor(fd: Int32, peekOnly: Bool) -> DispatchSourceRead {
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: DispatchQueue.global(qos: .utility))
        source.setEventHandler { [weak self] in
            guard let self else { return }
            var byte: UInt8 = 0
            if peekOnly {
                let count = Darwin.recv(fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT)
                if count == 0 || (count < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    self.finishDisconnect()
                }
            } else if Darwin.read(fd, &byte, 1) <= 0 {
                self.finishDisconnect()
            }
        }
        source.setCancelHandler {
            Darwin.close(fd)
        }
        return source
    }

    private func finishDisconnect() {
        closeIfNeeded(notifyComplete: true)
    }

    private enum CloseAction: @unchecked Sendable {
        case none
        case closeFD(Int32, callback: (@Sendable () -> Void)?)
        case cancelSource(DispatchSourceRead, callback: (@Sendable () -> Void)?)
    }

    private func closeIfNeeded(notifyComplete: Bool) {
        let action: CloseAction = lockedState.withLock { state in
            switch state.phase {
            case .open(let fd):
                state.phase = .closed
                let callback = state.disconnectHandler
                state.disconnectHandler = nil
                return .closeFD(fd, callback: callback)
            case .monitored(_, let source, _):
                state.phase = .closed
                let callback = state.disconnectHandler
                state.disconnectHandler = nil
                return .cancelSource(source, callback: callback)
            case .closed:
                return .none
            }
        }

        switch action {
        case .none:
            break
        case .closeFD(let fd, let callback):
            Darwin.close(fd)
            if notifyComplete {
                onComplete(ObjectIdentifier(self))
            }
            callback?()
        case .cancelSource(let source, let callback):
            source.cancel()
            if notifyComplete {
                onComplete(ObjectIdentifier(self))
            }
            callback?()
        }
    }
}

public final class AskPassSocketServer: Sendable {
    public typealias RequestHandler = @Sendable (PromptRequest, PeerIdentity, AskPassResponder) -> Void
    public static let defaultMaxConcurrentConnections = 16

    private static let logger = Logger(
        subsystem: AppIdentity.resolvedBundleIdentifier(),
        category: "AskPassSocketServer"
    )

    private struct LockedState: @unchecked Sendable {
        var serverFD: Int32 = -1
        var lockFD: Int32 = -1
        var acceptSource: DispatchSourceRead?
        var activeResponders: [ObjectIdentifier: AskPassResponder] = [:]
        var activeConnectionCount = 0
    }

    public let socketURL: URL
    public let maxConcurrentConnections: Int

    private let authenticator: CodeSigningPeerAuthenticator
    private let handler: RequestHandler
    private let acceptQueue = DispatchQueue(
        label: "\(AppIdentity.resolvedBundleIdentifier()).askpass.accept",
        qos: .userInitiated
    )
    private let connectionQueue = DispatchQueue(
        label: "\(AppIdentity.resolvedBundleIdentifier()).askpass.connections",
        qos: .userInitiated,
        attributes: .concurrent
    )
    private let lockedState = OSAllocatedUnfairLock(initialState: LockedState())

    public init(
        socketURL: URL,
        authenticator: CodeSigningPeerAuthenticator = CodeSigningPeerAuthenticator(),
        maxConcurrentConnections: Int = AskPassSocketServer.defaultMaxConcurrentConnections,
        handler: @escaping RequestHandler
    ) {
        self.socketURL = socketURL
        self.authenticator = authenticator
        self.maxConcurrentConnections = max(1, maxConcurrentConnections)
        self.handler = handler
    }

    deinit {
        stop()
    }

    public func start() throws {
        try lockedState.withLock { state in
            if state.serverFD >= 0 {
                throw AskPassSocketServerError.alreadyRunning
            }

            let path = socketURL.path
            guard var address = UnixSocketSupport.makeAddress(path: path) else {
                throw AskPassSocketServerError.pathTooLong(path)
            }

            let acquiredLockFD = try acquireExclusiveSocketLock()

            let parentDirURL = socketURL.deletingLastPathComponent()
            let parentDirFD = Darwin.open(parentDirURL.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
            guard parentDirFD >= 0 else {
                let code = errno
                Self.releaseLockFD(acquiredLockFD)
                throw AskPassSocketServerError.bindFailed(code)
            }
            defer { Darwin.close(parentDirFD) }

            let socketFileName = socketURL.lastPathComponent
            _ = Darwin.unlinkat(parentDirFD, socketFileName, 0)

            let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
            guard fd >= 0 else {
                let code = errno
                Self.releaseLockFD(acquiredLockFD)
                throw AskPassSocketServerError.socketFailed(code)
            }

            UnixSocketSupport.disableSigPipe(on: fd)

            let bindStatus = withUnsafePointer(to: &address) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPtr in
                    Darwin.bind(fd, sockaddrPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            guard bindStatus == 0 else {
                let code = errno
                Darwin.close(fd)
                Self.releaseLockFD(acquiredLockFD)
                throw AskPassSocketServerError.bindFailed(code)
            }

            guard Darwin.fchmodat(parentDirFD, socketFileName, 0o600, AT_SYMLINK_NOFOLLOW) == 0 else {
                let code = errno
                Darwin.close(fd)
                _ = Darwin.unlinkat(parentDirFD, socketFileName, 0)
                Self.releaseLockFD(acquiredLockFD)
                throw AskPassSocketServerError.chmodFailed(code)
            }

            guard Darwin.listen(fd, Int32(min(maxConcurrentConnections, 128))) == 0 else {
                let code = errno
                Darwin.close(fd)
                _ = Darwin.unlinkat(parentDirFD, socketFileName, 0)
                Self.releaseLockFD(acquiredLockFD)
                throw AskPassSocketServerError.listenFailed(code)
            }

            let currentFlags = fcntl(fd, F_GETFL, 0)
            if currentFlags >= 0 {
                _ = fcntl(fd, F_SETFL, currentFlags | O_NONBLOCK)
            }

            let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: acceptQueue)
            source.setEventHandler { [weak self] in
                self?.acceptPendingConnections()
            }
            source.setCancelHandler {
                Darwin.close(fd)
            }

            state.serverFD = fd
            state.lockFD = acquiredLockFD
            state.acceptSource = source
            source.resume()
        }
    }

    public func stop() {
        let snapshot = lockedState.withLock { state -> LockedState in
            let current = state
            state = LockedState()
            return current
        }

        if let source = snapshot.acceptSource {
            source.cancel()
        } else if snapshot.serverFD >= 0 {
            Darwin.close(snapshot.serverFD)
        }

        for responder in snapshot.activeResponders.values {
            responder.cancel()
        }

        if snapshot.lockFD >= 0 {
            _ = Darwin.unlink(socketURL.path)
            Self.releaseLockFD(snapshot.lockFD)
        }
    }

    private func acquireExclusiveSocketLock() throws -> Int32 {
        let lockPath = socketURL.path + ".lock"
        let fd = Darwin.open(
            lockPath,
            O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_EXLOCK | O_NONBLOCK,
            0o600
        )
        guard fd >= 0 else {
            let code = errno
            if code == EWOULDBLOCK || code == EAGAIN {
                throw AskPassSocketServerError.alreadyRunning
            }
            throw AskPassSocketServerError.lockFailed(code)
        }
        return fd
    }

    private static func releaseLockFD(_ fd: Int32) {
        guard fd >= 0 else { return }
        Darwin.close(fd)
    }

    private func acceptPendingConnections() {
        let listeningFD = lockedState.withLock(\.serverFD)
        guard listeningFD >= 0 else { return }

        while true {
            let clientFD = Darwin.accept(listeningFD, nil, nil)
            if clientFD < 0 {
                let code = errno
                if code == EINTR {
                    continue
                }
                if code == EAGAIN || code == EWOULDBLOCK {
                    break
                }
                if code != EBADF && code != EINVAL {
                    Self.logger.error("accept failed: \(String(cString: strerror(code)), privacy: .public)")
                }
                break
            }

            guard reserveConnectionSlot() else {
                Self.logger.warning(
                    "Rejecting IPC connection: active connection limit (\(self.maxConcurrentConnections)) reached."
                )
                Darwin.close(clientFD)
                continue
            }

            Self.configureClientSocket(clientFD)
            connectionQueue.async { [weak self] in
                guard let self else {
                    Darwin.close(clientFD)
                    return
                }
                self.handleClient(fd: clientFD)
            }
        }
    }

    private func handleClient(fd: Int32) {
        let peerIdentity: PeerIdentity
        do {
            peerIdentity = try authenticator.authenticate(clientFD: fd)
        } catch {
            Self.logger.warning("Rejected IPC peer: \(error.localizedDescription, privacy: .public)")
            Darwin.close(fd)
            releaseConnectionSlot()
            return
        }

        let request: PromptRequest
        do {
            request = try IPCProtocol.readRequest(from: fd)
        } catch {
            Self.logger.error("Failed to read IPC request: \(error.localizedDescription, privacy: .public)")
            try? IPCProtocol.writeResponse(.error(error.localizedDescription), to: fd)
            Darwin.close(fd)
            releaseConnectionSlot()
            return
        }

        let responder = AskPassResponder(clientFD: fd) { [weak self] identifier in
            self?.finishResponder(identifier)
        }
        registerResponder(responder)
        handler(request, peerIdentity, responder)
    }

    private func reserveConnectionSlot() -> Bool {
        lockedState.withLock { state in
            guard state.activeConnectionCount < maxConcurrentConnections else {
                return false
            }
            state.activeConnectionCount += 1
            return true
        }
    }

    private func releaseConnectionSlot() {
        lockedState.withLock { state in
            state.activeConnectionCount = max(0, state.activeConnectionCount - 1)
        }
    }

    private func registerResponder(_ responder: AskPassResponder) {
        lockedState.withLock { state in
            state.activeResponders[ObjectIdentifier(responder)] = responder
        }
    }

    private func finishResponder(_ identifier: ObjectIdentifier) {
        lockedState.withLock { state in
            state.activeResponders.removeValue(forKey: identifier)
            state.activeConnectionCount = max(0, state.activeConnectionCount - 1)
        }
    }

    private static func configureClientSocket(_ fd: Int32) {
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags & ~O_NONBLOCK)
        }
        UnixSocketSupport.disableSigPipe(on: fd)
        UnixSocketSupport.setTimeouts(on: fd, seconds: 10)
    }
}
