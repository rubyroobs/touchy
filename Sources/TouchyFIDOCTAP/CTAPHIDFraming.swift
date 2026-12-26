import Foundation

public enum CTAPHIDCommand: UInt8, Equatable, Sendable {
    case lock = 0x04
    case `init` = 0x06
    case cbor = 0x10
    case cancel = 0x11
    case keepalive = 0x3B
    case error = 0x3F
}

public enum CTAPHIDErrorCode: UInt8, Equatable, Sendable {
    case invalidCommand = 0x01
    case invalidParameter = 0x02
    case invalidLength = 0x03
    case invalidSequence = 0x04
    case messageTimeout = 0x05
    case channelBusy = 0x06
    case lockRequired = 0x0A
    case invalidChannel = 0x0B
    case other = 0x7F
}

public enum CTAPHIDFramingError: Error, Equatable, LocalizedError, Sendable {
    case payloadTooLarge(Int)
    case invalidPacketSize(Int)
    case unexpectedChannelID(expected: UInt32, actual: UInt32)
    case unknownCommand(UInt8)
    case unexpectedInitPacket
    case unexpectedContinuationPacket(sequence: UInt8)
    case outOfOrderSequence(expected: UInt8, actual: UInt8)
    case invalidInitResponse(String)

    public var errorDescription: String? {
        switch self {
        case .payloadTooLarge(let length):
            return "CTAPHID payload size \(length) exceeds maximum \(CTAPHIDFraming.maxMessageLength)."
        case .invalidPacketSize(let size):
            return "Expected 64-byte CTAPHID packet, got \(size) byte(s)."
        case .unexpectedChannelID(let expected, let actual):
            return String(format: "Unexpected CTAPHID channel ID 0x%08x (expected 0x%08x).", actual, expected)
        case .unknownCommand(let raw):
            return String(format: "Unknown CTAPHID command 0x%02x.", raw)
        case .unexpectedInitPacket:
            return "Received CTAPHID initialization packet while reassembling an incomplete message."
        case .unexpectedContinuationPacket(let sequence):
            return "Received unexpected CTAPHID continuation packet (seq=\(sequence))."
        case .outOfOrderSequence(let expected, let actual):
            return "Out-of-order CTAPHID sequence number \(actual) (expected \(expected))."
        case .invalidInitResponse(let reason):
            return "Invalid CTAPHID_INIT response: \(reason)"
        }
    }
}

public struct CTAPHIDMessage: Equatable, Sendable {
    public let channelID: UInt32
    public let command: CTAPHIDCommand
    public let payload: Data

    public init(channelID: UInt32, command: CTAPHIDCommand, payload: Data) {
        self.channelID = channelID
        self.command = command
        self.payload = payload
    }
}

public struct CTAPHIDInitResponse: Equatable, Sendable {
    public let channelID: UInt32

    public static func parse(_ payload: Data, expectedNonce: Data) throws -> CTAPHIDInitResponse {
        guard expectedNonce.count == 8 else {
            throw CTAPHIDFramingError.invalidInitResponse("Expected 8-byte nonce.")
        }
        guard payload.count >= 17 else {
            throw CTAPHIDFramingError.invalidInitResponse("Payload too short (\(payload.count) bytes).")
        }
        let start = payload.startIndex
        guard payload[start..<(start + 8)] == expectedNonce else {
            throw CTAPHIDFramingError.invalidInitResponse("Nonce mismatch.")
        }
        let cid =
            (UInt32(payload[start + 8]) << 24)
            | (UInt32(payload[start + 9]) << 16)
            | (UInt32(payload[start + 10]) << 8)
            | UInt32(payload[start + 11])
        guard cid != 0 && cid != CTAPHIDFraming.broadcastChannelID else {
            throw CTAPHIDFramingError.invalidInitResponse(String(format: "Invalid allocated channel ID 0x%08x.", cid))
        }
        return CTAPHIDInitResponse(channelID: cid)
    }
}

public enum CTAPHIDPacketEvent: Equatable, Sendable {
    case incomplete
    case keepalive(status: UInt8)
    case complete(CTAPHIDMessage)
}

public enum CTAPHIDFraming: Sendable {
    public static let packetSize = 64
    public static let broadcastChannelID: UInt32 = 0xFFFF_FFFF
    public static let initHeaderSize = 7
    public static let initPayloadCapacity = 57
    public static let continuationHeaderSize = 5
    public static let continuationPayloadCapacity = 59
    public static let maxMessageLength = 7_609

    public static func packetize(
        channelID: UInt32,
        command: CTAPHIDCommand,
        payload: Data
    ) throws -> [Data] {
        guard payload.count <= maxMessageLength else {
            throw CTAPHIDFramingError.payloadTooLarge(payload.count)
        }

        let start = payload.startIndex
        var packets: [Data] = []

        var initPacket = [UInt8](repeating: 0, count: packetSize)
        writeBigEndian(channelID, into: &initPacket, at: 0)
        initPacket[4] = command.rawValue | 0x80
        writeBigEndian(UInt16(payload.count), into: &initPacket, at: 5)

        let firstChunkCount = min(payload.count, initPayloadCapacity)
        if firstChunkCount > 0 {
            initPacket.replaceSubrange(
                initHeaderSize..<(initHeaderSize + firstChunkCount),
                with: payload[start..<(start + firstChunkCount)]
            )
        }
        packets.append(Data(initPacket))

        var offset = firstChunkCount
        var sequence: UInt8 = 0
        while offset < payload.count {
            var contPacket = [UInt8](repeating: 0, count: packetSize)
            writeBigEndian(channelID, into: &contPacket, at: 0)
            contPacket[4] = sequence
            let chunkCount = min(payload.count - offset, continuationPayloadCapacity)
            contPacket.replaceSubrange(
                continuationHeaderSize..<(continuationHeaderSize + chunkCount),
                with: payload[(start + offset)..<(start + offset + chunkCount)]
            )
            packets.append(Data(contPacket))
            offset += chunkCount
            sequence &+= 1
        }

        return packets
    }

    public static func channelID(ofPacket packet: Data) -> UInt32? {
        guard packet.count >= 4 else { return nil }
        let start = packet.startIndex
        return (UInt32(packet[start]) << 24)
            | (UInt32(packet[start + 1]) << 16)
            | (UInt32(packet[start + 2]) << 8)
            | UInt32(packet[start + 3])
    }

    private static func writeBigEndian(_ value: UInt32, into buffer: inout [UInt8], at offset: Int) {
        buffer[offset] = UInt8((value >> 24) & 0xFF)
        buffer[offset + 1] = UInt8((value >> 16) & 0xFF)
        buffer[offset + 2] = UInt8((value >> 8) & 0xFF)
        buffer[offset + 3] = UInt8(value & 0xFF)
    }

    private static func writeBigEndian(_ value: UInt16, into buffer: inout [UInt8], at offset: Int) {
        buffer[offset] = UInt8((value >> 8) & 0xFF)
        buffer[offset + 1] = UInt8(value & 0xFF)
    }
}

public struct CTAPHIDReassembler: Sendable {
    public let expectedChannelID: UInt32

    private var activeCommand: CTAPHIDCommand?
    private var expectedLength = 0
    private var nextSequence: UInt8 = 0
    private var buffer = Data()

    public init(expectedChannelID: UInt32) {
        self.expectedChannelID = expectedChannelID
    }

    public mutating func reset() {
        activeCommand = nil
        expectedLength = 0
        nextSequence = 0
        buffer.removeAll(keepingCapacity: false)
    }

    public mutating func ingest(_ packet: Data) throws -> CTAPHIDPacketEvent {
        guard packet.count == CTAPHIDFraming.packetSize else {
            throw CTAPHIDFramingError.invalidPacketSize(packet.count)
        }

        let start = packet.startIndex
        let cid =
            (UInt32(packet[start]) << 24)
            | (UInt32(packet[start + 1]) << 16)
            | (UInt32(packet[start + 2]) << 8)
            | UInt32(packet[start + 3])
        guard cid == expectedChannelID else {
            throw CTAPHIDFramingError.unexpectedChannelID(expected: expectedChannelID, actual: cid)
        }

        let cmdOrSeq = packet[start + 4]
        if (cmdOrSeq & 0x80) != 0 {
            let rawCommand = cmdOrSeq & 0x7F
            let length = Int((UInt16(packet[start + 5]) << 8) | UInt16(packet[start + 6]))

            if rawCommand == CTAPHIDCommand.keepalive.rawValue {
                let status: UInt8 = length >= 1 ? packet[start + 7] : 0
                return .keepalive(status: status)
            }

            guard let command = CTAPHIDCommand(rawValue: rawCommand) else {
                throw CTAPHIDFramingError.unknownCommand(rawCommand)
            }

            if activeCommand != nil && command != .error {
                throw CTAPHIDFramingError.unexpectedInitPacket
            }

            guard length <= CTAPHIDFraming.maxMessageLength else {
                throw CTAPHIDFramingError.payloadTooLarge(length)
            }

            let chunkCount = min(length, CTAPHIDFraming.initPayloadCapacity)
            let chunkStart = start + CTAPHIDFraming.initHeaderSize
            let chunk = Data(packet[chunkStart..<(chunkStart + chunkCount)])

            if chunkCount == length {
                reset()
                return .complete(CTAPHIDMessage(channelID: cid, command: command, payload: chunk))
            }

            activeCommand = command
            expectedLength = length
            nextSequence = 0
            buffer = Data(capacity: length)
            buffer.append(chunk)
            return .incomplete
        }

        let sequence = cmdOrSeq
        guard let command = activeCommand else {
            throw CTAPHIDFramingError.unexpectedContinuationPacket(sequence: sequence)
        }
        guard sequence == nextSequence else {
            throw CTAPHIDFramingError.outOfOrderSequence(expected: nextSequence, actual: sequence)
        }

        let remaining = expectedLength - buffer.count
        let chunkCount = min(remaining, CTAPHIDFraming.continuationPayloadCapacity)
        let chunkStart = start + CTAPHIDFraming.continuationHeaderSize
        buffer.append(packet[chunkStart..<(chunkStart + chunkCount)])
        nextSequence &+= 1

        if buffer.count == expectedLength {
            let payload = buffer
            reset()
            return .complete(CTAPHIDMessage(channelID: cid, command: command, payload: payload))
        }

        return .incomplete
    }
}
