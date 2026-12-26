import Darwin
import Foundation
import TouchyCore

public enum AskPassIPCResponse: ~Copyable, Sendable {
    case secret(SecretBytes)
    case approved
    case cancelled
    case denied(String)
    case presenceAcknowledged
    case error(String)
    case notConfirmed
    case timedOut
}

public enum IPCProtocolError: Error, Equatable, LocalizedError, Sendable {
    case frameTooLarge(Int)
    case emptyFrame
    case unexpectedEOF
    case invalidResponseTag(UInt8)
    case invalidPayload(String)
    case ioError(Int32)
    case timeout

    public var errorDescription: String? {
        switch self {
        case .frameTooLarge(let size):
            return "IPC frame size \(size) exceeds maximum allowed \(IPCProtocol.maxFrameBytes) bytes."
        case .emptyFrame:
            return "IPC frame payload is empty."
        case .unexpectedEOF:
            return "IPC connection closed unexpectedly."
        case .invalidResponseTag(let tag):
            return "Unknown IPC response tag: 0x\(String(format: "%02x", tag))."
        case .invalidPayload(let detail):
            return "Invalid IPC payload: \(detail)"
        case .ioError(let code):
            return "IPC I/O error: \(String(cString: strerror(code)))"
        case .timeout:
            return "IPC operation timed out."
        }
    }
}

public enum IPCProtocol {
    public static let maxFrameBytes = 65_536
    private static let lengthPrefixBytes = 4

    private enum ResponseTag: UInt8 {
        case secret = 0x01
        case approved = 0x02
        case cancelled = 0x03
        case denied = 0x04
        case presenceAcknowledged = 0x05
        case error = 0x06
        case notConfirmed = 0x07
        case timedOut = 0x08
    }

    public static func writeRequest(_ request: PromptRequest, to fd: Int32) throws {
        let payload: Data
        do {
            payload = try JSONEncoder().encode(request)
        } catch {
            throw IPCProtocolError.invalidPayload(error.localizedDescription)
        }
        try validatePayloadLength(payload.count)

        var frame = Data(capacity: lengthPrefixBytes + payload.count)
        appendLengthPrefix(UInt32(payload.count), to: &frame)
        frame.append(payload)
        try frame.withUnsafeBytes { raw in
            try writeAll(raw, to: fd)
        }
    }

    public static func readRequest(from fd: Int32) throws -> PromptRequest {
        let payloadLength = try readLengthPrefix(from: fd)
        var payload = Data(count: payloadLength)
        try payload.withUnsafeMutableBytes { raw in
            try readExact(into: raw, from: fd)
        }
        do {
            return try JSONDecoder().decode(PromptRequest.self, from: payload)
        } catch {
            throw IPCProtocolError.invalidPayload(error.localizedDescription)
        }
    }

    public static func writeResponse(_ response: borrowing AskPassIPCResponse, to fd: Int32) throws {
        switch response {
        case .secret(let secret):
            let payloadLength = 1 + secret.count
            try validatePayloadLength(payloadLength)
            let frame = SecretBytes(count: lengthPrefixBytes + payloadLength) { buffer in
                writeLengthPrefix(UInt32(payloadLength), into: buffer)
                buffer[lengthPrefixBytes] = ResponseTag.secret.rawValue
                secret.withUnsafeBytes { rawSecret in
                    if !rawSecret.isEmpty, let dest = buffer.baseAddress, let src = rawSecret.baseAddress {
                        memcpy(dest.advanced(by: lengthPrefixBytes + 1), src, rawSecret.count)
                    }
                }
            }
            try frame.withUnsafeBytes { raw in
                try writeAll(raw, to: fd)
            }
        case .approved:
            try writeTagOnlyResponse(.approved, to: fd)
        case .cancelled:
            try writeTagOnlyResponse(.cancelled, to: fd)
        case .presenceAcknowledged:
            try writeTagOnlyResponse(.presenceAcknowledged, to: fd)
        case .denied(let message):
            try writeTextResponse(.denied, message: message, to: fd)
        case .error(let message):
            try writeTextResponse(.error, message: message, to: fd)
        case .notConfirmed:
            try writeTagOnlyResponse(.notConfirmed, to: fd)
        case .timedOut:
            try writeTagOnlyResponse(.timedOut, to: fd)
        }
    }

    public static func readResponse(from fd: Int32) throws -> AskPassIPCResponse {
        let payloadLength = try readLengthPrefix(from: fd)
        let payloadBuffer = try SecretBytes(count: payloadLength) { buffer in
            try readExact(into: buffer, from: fd)
        }
        var decoded: AskPassIPCResponse?
        try payloadBuffer.withUnsafeBytes { raw in
            decoded = try decodeResponsePayload(raw)
        }
        guard let response = decoded.take() else {
            throw IPCProtocolError.invalidPayload("Missing decoded response.")
        }
        return response
    }

    private static func writeTagOnlyResponse(_ tag: ResponseTag, to fd: Int32) throws {
        var bytes: (UInt8, UInt8, UInt8, UInt8, UInt8) = (0, 0, 0, 1, tag.rawValue)
        try withUnsafeBytes(of: &bytes) { raw in
            try writeAll(raw, to: fd)
        }
    }

    private static func writeTextResponse(_ tag: ResponseTag, message: String, to fd: Int32) throws {
        let utf8 = message.utf8
        let payloadLength = 1 + utf8.count
        try validatePayloadLength(payloadLength)
        var frame = Data(capacity: lengthPrefixBytes + payloadLength)
        appendLengthPrefix(UInt32(payloadLength), to: &frame)
        frame.append(tag.rawValue)
        frame.append(contentsOf: utf8)
        try frame.withUnsafeBytes { raw in
            try writeAll(raw, to: fd)
        }
    }

    private static func decodeResponsePayload(_ payload: UnsafeRawBufferPointer) throws -> AskPassIPCResponse {
        guard !payload.isEmpty else {
            throw IPCProtocolError.emptyFrame
        }
        let tagByte = payload[0]
        guard let tag = ResponseTag(rawValue: tagByte) else {
            throw IPCProtocolError.invalidResponseTag(tagByte)
        }
        let body = UnsafeRawBufferPointer(rebasing: payload[1...])

        switch tag {
        case .secret:
            return .secret(SecretBytes(copying: body))
        case .approved:
            guard body.isEmpty else {
                throw IPCProtocolError.invalidPayload("Approved response must not carry payload bytes.")
            }
            return .approved
        case .cancelled:
            guard body.isEmpty else {
                throw IPCProtocolError.invalidPayload("Cancelled response must not carry payload bytes.")
            }
            return .cancelled
        case .presenceAcknowledged:
            guard body.isEmpty else {
                throw IPCProtocolError.invalidPayload("Presence acknowledgement must not carry payload bytes.")
            }
            return .presenceAcknowledged
        case .denied:
            return .denied(String(decoding: body, as: UTF8.self))
        case .error:
            return .error(String(decoding: body, as: UTF8.self))
        case .notConfirmed:
            guard body.isEmpty else {
                throw IPCProtocolError.invalidPayload("Not-confirmed response must not carry payload bytes.")
            }
            return .notConfirmed
        case .timedOut:
            guard body.isEmpty else {
                throw IPCProtocolError.invalidPayload("Timed-out response must not carry payload bytes.")
            }
            return .timedOut
        }
    }

    private static func validatePayloadLength(_ length: Int) throws {
        guard length > 0 else {
            throw IPCProtocolError.emptyFrame
        }
        guard length <= maxFrameBytes else {
            throw IPCProtocolError.frameTooLarge(length)
        }
    }

    private static func appendLengthPrefix(_ length: UInt32, to data: inout Data) {
        var bigEndian = length.bigEndian
        withUnsafeBytes(of: &bigEndian) { data.append(contentsOf: $0) }
    }

    private static func writeLengthPrefix(_ length: UInt32, into buffer: UnsafeMutableRawBufferPointer) {
        var bigEndian = length.bigEndian
        withUnsafeBytes(of: &bigEndian) { raw in
            if let dest = buffer.baseAddress, let src = raw.baseAddress {
                memcpy(dest, src, lengthPrefixBytes)
            }
        }
    }

    private static func parseLengthPrefix(_ buffer: UnsafeRawBufferPointer) -> Int {
        let b0 = UInt32(buffer[0]) << 24
        let b1 = UInt32(buffer[1]) << 16
        let b2 = UInt32(buffer[2]) << 8
        let b3 = UInt32(buffer[3])
        return Int(b0 | b1 | b2 | b3)
    }

    private static func readLengthPrefix(from fd: Int32) throws -> Int {
        var header: (UInt8, UInt8, UInt8, UInt8) = (0, 0, 0, 0)
        try withUnsafeMutableBytes(of: &header) { raw in
            try readExact(into: raw, from: fd)
        }
        let length = withUnsafeBytes(of: &header) { parseLengthPrefix($0) }
        try validatePayloadLength(length)
        return length
    }

    private static func writeAll(_ buffer: UnsafeRawBufferPointer, to fd: Int32) throws {
        guard let baseAddress = buffer.baseAddress, !buffer.isEmpty else { return }
        var writtenTotal = 0
        while writtenTotal < buffer.count {
            let result = Darwin.write(fd, baseAddress.advanced(by: writtenTotal), buffer.count - writtenTotal)
            if result > 0 {
                writtenTotal += result
            } else if result < 0 {
                let code = errno
                if code == EINTR {
                    continue
                }
                if code == EAGAIN || code == EWOULDBLOCK {
                    throw IPCProtocolError.timeout
                }
                throw IPCProtocolError.ioError(code)
            } else {
                throw IPCProtocolError.unexpectedEOF
            }
        }
    }

    private static func readExact(into buffer: UnsafeMutableRawBufferPointer, from fd: Int32) throws {
        guard let baseAddress = buffer.baseAddress, !buffer.isEmpty else { return }
        var readTotal = 0
        while readTotal < buffer.count {
            let result = Darwin.read(fd, baseAddress.advanced(by: readTotal), buffer.count - readTotal)
            if result > 0 {
                readTotal += result
            } else if result == 0 {
                throw IPCProtocolError.unexpectedEOF
            } else {
                let code = errno
                if code == EINTR {
                    continue
                }
                if code == EAGAIN || code == EWOULDBLOCK {
                    throw IPCProtocolError.timeout
                }
                throw IPCProtocolError.ioError(code)
            }
        }
    }
}
