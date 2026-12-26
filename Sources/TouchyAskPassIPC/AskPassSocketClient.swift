import Darwin
import Foundation
import TouchyCore
import os

enum UnixSocketSupport {
    static func makeAddress(path: String) -> sockaddr_un? {
        let utf8 = path.utf8
        guard utf8.count < AskPassSocketPath.maxUnixSocketPathBytes else {
            return nil
        }
        var address = sockaddr_un()
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &address.sun_path) { rawBuffer in
            rawBuffer.initializeMemory(as: UInt8.self, repeating: 0)
            for (index, byte) in utf8.enumerated() {
                rawBuffer[index] = byte
            }
        }
        return address
    }

    static func disableSigPipe(on fd: Int32) {
        var one: Int32 = 1
        _ = withUnsafePointer(to: &one) { ptr in
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, ptr, socklen_t(MemoryLayout<Int32>.size))
        }
    }

    static func setTimeouts(on fd: Int32, seconds: Int) {
        var timeout = timeval(tv_sec: seconds, tv_usec: 0)
        _ = withUnsafePointer(to: &timeout) { ptr in
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, ptr, socklen_t(MemoryLayout<timeval>.size))
        }
        _ = withUnsafePointer(to: &timeout) { ptr in
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, ptr, socklen_t(MemoryLayout<timeval>.size))
        }
    }
}

public enum AskPassSocketClientError: Error, Equatable, LocalizedError, Sendable {
    case pathTooLong(String)
    case socketFailed(Int32)
    case connectFailed(Int32)
    case serverAuthenticationFailed(String)
    case unexpectedResponse(String)
    case denied(String)
    case remoteError(String)
    case cancelled

    public var errorDescription: String? {
        switch self {
        case .pathTooLong(let path):
            return "Unix socket path '\(path)' exceeds maximum length."
        case .socketFailed(let code):
            return "Failed to create client socket: \(String(cString: strerror(code)))"
        case .connectFailed(let code):
            return "Failed to connect to AskPass daemon socket: \(String(cString: strerror(code)))"
        case .serverAuthenticationFailed(let detail):
            return "Failed to authenticate AskPass daemon server: \(detail)"
        case .unexpectedResponse(let detail):
            return "Unexpected IPC response: \(detail)"
        case .denied(let reason):
            return "Request denied: \(reason)"
        case .remoteError(let detail):
            return "Daemon error: \(detail)"
        case .cancelled:
            return "Request cancelled."
        }
    }
}

public struct AskPassSocketClient: Sendable {
    public let authenticator: CodeSigningPeerAuthenticator

    public init(
        authenticator: CodeSigningPeerAuthenticator = CodeSigningPeerAuthenticator(
            trustPolicy: .defaultDaemonHost()
        )
    ) {
        self.authenticator = authenticator
    }

    public func send(
        _ request: PromptRequest,
        socketURL: URL,
        timeoutSeconds: Int = 120
    ) throws -> AskPassIPCResponse {
        let fd = try connectSocket(to: socketURL, timeoutSeconds: timeoutSeconds)
        defer { Darwin.close(fd) }

        try IPCProtocol.writeRequest(request, to: fd)
        return try IPCProtocol.readResponse(from: fd)
    }

    public func sendPresenceAndWait(
        _ request: PromptRequest,
        socketURL: URL
    ) throws {
        let fd = try connectSocket(to: socketURL, timeoutSeconds: 15)
        defer { Darwin.close(fd) }

        try IPCProtocol.writeRequest(request, to: fd)
        let response = try IPCProtocol.readResponse(from: fd)

        switch response {
        case .presenceAcknowledged:
            break
        case .denied(let reason):
            throw AskPassSocketClientError.denied(reason)
        case .error(let detail):
            throw AskPassSocketClientError.remoteError(detail)
        case .cancelled:
            throw AskPassSocketClientError.cancelled
        case .approved:
            throw AskPassSocketClientError.unexpectedResponse("approved")
        case .secret:
            throw AskPassSocketClientError.unexpectedResponse("secret")
        case .notConfirmed:
            throw AskPassSocketClientError.unexpectedResponse("notConfirmed")
        case .timedOut:
            throw AskPassSocketClientError.unexpectedResponse("timedOut")
        }

        UnixSocketSupport.setTimeouts(on: fd, seconds: 0)
        Self.waitForSignalOrDisconnect(fd: fd)
    }

    private func connectSocket(to socketURL: URL, timeoutSeconds: Int) throws -> Int32 {
        let path = socketURL.path
        guard var address = UnixSocketSupport.makeAddress(path: path) else {
            throw AskPassSocketClientError.pathTooLong(path)
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw AskPassSocketClientError.socketFailed(errno)
        }

        UnixSocketSupport.disableSigPipe(on: fd)
        if timeoutSeconds > 0 {
            UnixSocketSupport.setTimeouts(on: fd, seconds: timeoutSeconds)
        }

        let connectStatus = withUnsafePointer(to: &address) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPtr in
                Darwin.connect(fd, sockaddrPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connectStatus == 0 else {
            let code = errno
            Darwin.close(fd)
            throw AskPassSocketClientError.connectFailed(code)
        }

        do {
            _ = try authenticator.authenticate(clientFD: fd)
        } catch {
            Darwin.close(fd)
            throw AskPassSocketClientError.serverAuthenticationFailed(error.localizedDescription)
        }

        return fd
    }

    private static func waitForSignalOrDisconnect(fd: Int32) {
        let semaphore = DispatchSemaphore(value: 0)
        let queue = DispatchQueue(label: "\(AppIdentity.resolvedBundleIdentifier()).askpass.presence", qos: .utility)

        let prevTerm = Darwin.signal(SIGTERM, SIG_IGN)
        let prevInt = Darwin.signal(SIGINT, SIG_IGN)
        defer {
            _ = Darwin.signal(SIGTERM, prevTerm)
            _ = Darwin.signal(SIGINT, prevInt)
        }

        let readSource = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        let termSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: queue)
        let intSource = DispatchSource.makeSignalSource(signal: SIGINT, queue: queue)
        let readCancelled = DispatchSemaphore(value: 0)

        let fired = OSAllocatedUnfairLock(initialState: false)
        let stopWaiting: @Sendable () -> Void = {
            let shouldSignal = fired.withLock { alreadyFired -> Bool in
                guard !alreadyFired else { return false }
                alreadyFired = true
                return true
            }
            if shouldSignal {
                semaphore.signal()
            }
        }

        readSource.setEventHandler {
            var byte: UInt8 = 0
            let result = Darwin.read(fd, &byte, 1)
            if result <= 0 {
                stopWaiting()
            }
        }
        readSource.setCancelHandler {
            readCancelled.signal()
        }
        termSource.setEventHandler(handler: stopWaiting)
        intSource.setEventHandler(handler: stopWaiting)

        readSource.resume()
        termSource.resume()
        intSource.resume()

        semaphore.wait()

        readSource.cancel()
        termSource.cancel()
        intSource.cancel()
        readCancelled.wait()
    }
}
