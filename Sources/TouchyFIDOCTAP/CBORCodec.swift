import Foundation

public enum CBORError: Error, Equatable, LocalizedError, Sendable {
    case emptyInput
    case truncatedInput
    case trailingBytes(Int)
    case invalidAdditionalInfo(UInt8)
    case unsupportedType(majorType: UInt8, additionalInfo: UInt8)
    case invalidUTF8
    case integerOverflow
    case nestingDepthExceeded
    case nodeLimitExceeded

    public var errorDescription: String? {
        switch self {
        case .emptyInput:
            return "CBOR input is empty."
        case .truncatedInput:
            return "CBOR input is truncated."
        case .trailingBytes(let count):
            return "CBOR input has \(count) trailing byte(s)."
        case .invalidAdditionalInfo(let info):
            return "Invalid CBOR additional info value \(info)."
        case .unsupportedType(let majorType, let additionalInfo):
            return "Unsupported CBOR type (major=\(majorType), info=\(additionalInfo))."
        case .invalidUTF8:
            return "CBOR text string contains invalid UTF-8."
        case .integerOverflow:
            return "CBOR integer overflows representable range."
        case .nestingDepthExceeded:
            return "CBOR nesting depth limit exceeded."
        case .nodeLimitExceeded:
            return "CBOR decoded node limit exceeded."
        }
    }
}

public enum CBORValue: Equatable, Sendable {
    case unsignedInt(UInt64)
    case negativeInt(Int64)
    case byteString(Data)
    case textString(String)
    case array([CBORValue])
    case map([(CBORValue, CBORValue)])
    case bool(Bool)
    case null

    public static func == (lhs: CBORValue, rhs: CBORValue) -> Bool {
        switch (lhs, rhs) {
        case (.unsignedInt(let a), .unsignedInt(let b)):
            return a == b
        case (.negativeInt(let a), .negativeInt(let b)):
            return a == b
        case (.byteString(let a), .byteString(let b)):
            return a == b
        case (.textString(let a), .textString(let b)):
            return a == b
        case (.array(let a), .array(let b)):
            return a == b
        case (.map(let a), .map(let b)):
            guard a.count == b.count else { return false }
            for index in 0..<a.count {
                if a[index].0 != b[index].0 || a[index].1 != b[index].1 {
                    return false
                }
            }
            return true
        case (.bool(let a), .bool(let b)):
            return a == b
        case (.null, .null):
            return true
        default:
            return false
        }
    }

    public var uintValue: UInt64? {
        if case .unsignedInt(let value) = self {
            return value
        }
        return nil
    }

    public var intValue: Int64? {
        switch self {
        case .unsignedInt(let value):
            return value <= UInt64(Int64.max) ? Int64(value) : nil
        case .negativeInt(let value):
            return value
        default:
            return nil
        }
    }

    public var byteStringValue: Data? {
        if case .byteString(let data) = self {
            return data
        }
        return nil
    }

    public var textStringValue: String? {
        if case .textString(let text) = self {
            return text
        }
        return nil
    }

    public var arrayValue: [CBORValue]? {
        if case .array(let elements) = self {
            return elements
        }
        return nil
    }

    public var boolValue: Bool? {
        if case .bool(let value) = self {
            return value
        }
        return nil
    }

    public func mapLookup(_ key: CBORValue) -> CBORValue? {
        guard case .map(let entries) = self else { return nil }
        for (entryKey, entryValue) in entries where entryKey == key {
            return entryValue
        }
        return nil
    }
}

public enum CBORCodec: Sendable {
    private static let maxNestingDepth = 32
    private static let maxTotalNodes = 4_096
    private static let maxReserveCapacity = 256

    public static func encode(_ value: CBORValue) -> Data {
        var output = Data()
        encodeValue(value, into: &output)
        return output
    }

    public static func decode(_ data: Data) throws -> CBORValue {
        guard !data.isEmpty else {
            throw CBORError.emptyInput
        }
        return try data.withUnsafeBytes { raw in
            var offset = 0
            var decodedNodes = 0
            let value = try decodeValue(from: raw, offset: &offset, depth: 0, decodedNodes: &decodedNodes)
            if offset != raw.count {
                throw CBORError.trailingBytes(raw.count - offset)
            }
            return value
        }
    }

    private static func encodeValue(_ value: CBORValue, into output: inout Data) {
        switch value {
        case .unsignedInt(let integer):
            encodeHeader(majorType: 0, argument: integer, into: &output)

        case .negativeInt(let integer):
            if integer < 0 {
                encodeHeader(majorType: 1, argument: UInt64(bitPattern: ~integer), into: &output)
            } else {
                encodeHeader(majorType: 0, argument: UInt64(integer), into: &output)
            }

        case .byteString(let data):
            encodeHeader(majorType: 2, argument: UInt64(data.count), into: &output)
            output.append(data)

        case .textString(let string):
            let utf8 = Data(string.utf8)
            encodeHeader(majorType: 3, argument: UInt64(utf8.count), into: &output)
            output.append(utf8)

        case .array(let elements):
            encodeHeader(majorType: 4, argument: UInt64(elements.count), into: &output)
            for element in elements {
                encodeValue(element, into: &output)
            }

        case .map(let entries):
            encodeHeader(majorType: 5, argument: UInt64(entries.count), into: &output)
            let keyedEntries: [(encodedKey: Data, value: CBORValue)] = entries.map { key, val in
                (encode(key), val)
            }
            let sortedEntries = keyedEntries.sorted { lhs, rhs in
                compareCanonicalKeys(lhs.encodedKey, rhs.encodedKey)
            }
            for entry in sortedEntries {
                output.append(entry.encodedKey)
                encodeValue(entry.value, into: &output)
            }

        case .bool(let flag):
            output.append(flag ? 0xF5 : 0xF4)

        case .null:
            output.append(0xF6)
        }
    }

    private static func compareCanonicalKeys(_ lhs: Data, _ rhs: Data) -> Bool {
        let lhsMajor = (lhs.first ?? 0) >> 5
        let rhsMajor = (rhs.first ?? 0) >> 5
        if lhsMajor != rhsMajor {
            return lhsMajor < rhsMajor
        }
        if lhs.count != rhs.count {
            return lhs.count < rhs.count
        }
        return lhs.lexicographicallyPrecedes(rhs)
    }

    private static func encodeHeader(majorType: UInt8, argument: UInt64, into output: inout Data) {
        let majorBits = majorType << 5
        switch argument {
        case 0...23:
            output.append(majorBits | UInt8(argument))
        case 24...0xFF:
            output.append(majorBits | 24)
            output.append(UInt8(argument))
        case 0x100...0xFFFF:
            output.append(majorBits | 25)
            appendBigEndian(UInt16(argument), into: &output)
        case 0x1_0000...0xFFFF_FFFF:
            output.append(majorBits | 26)
            appendBigEndian(UInt32(argument), into: &output)
        default:
            output.append(majorBits | 27)
            appendBigEndian(argument, into: &output)
        }
    }

    private static func appendBigEndian<T: FixedWidthInteger>(_ value: T, into output: inout Data) {
        var bigEndian = value.bigEndian
        withUnsafeBytes(of: &bigEndian) { output.append(contentsOf: $0) }
    }

    private static func decodeValue(
        from bytes: UnsafeRawBufferPointer,
        offset: inout Int,
        depth: Int,
        decodedNodes: inout Int
    ) throws -> CBORValue {
        guard depth <= maxNestingDepth else {
            throw CBORError.nestingDepthExceeded
        }
        decodedNodes += 1
        guard decodedNodes <= maxTotalNodes else {
            throw CBORError.nodeLimitExceeded
        }
        guard offset < bytes.count else {
            throw CBORError.truncatedInput
        }

        let initialByte = bytes[offset]
        offset += 1
        let majorType = initialByte >> 5
        let additionalInfo = initialByte & 0x1F

        switch majorType {
        case 0:
            let argument = try decodeArgument(additionalInfo: additionalInfo, from: bytes, offset: &offset)
            return .unsignedInt(argument)

        case 1:
            let argument = try decodeArgument(additionalInfo: additionalInfo, from: bytes, offset: &offset)
            guard argument <= UInt64(Int64.max) else {
                throw CBORError.integerOverflow
            }
            return .negativeInt(~Int64(bitPattern: argument))

        case 2:
            let length = try decodeLength(additionalInfo: additionalInfo, from: bytes, offset: &offset)
            guard length <= bytes.count - offset else {
                throw CBORError.truncatedInput
            }
            let slice = Data(UnsafeRawBufferPointer(rebasing: bytes[offset..<(offset + length)]))
            offset += length
            return .byteString(slice)

        case 3:
            let length = try decodeLength(additionalInfo: additionalInfo, from: bytes, offset: &offset)
            guard length <= bytes.count - offset else {
                throw CBORError.truncatedInput
            }
            let slice = UnsafeRawBufferPointer(rebasing: bytes[offset..<(offset + length)])
            offset += length
            guard let string = String(bytes: slice, encoding: .utf8) else {
                throw CBORError.invalidUTF8
            }
            return .textString(string)

        case 4:
            let count = try decodeLength(additionalInfo: additionalInfo, from: bytes, offset: &offset)
            guard count <= bytes.count - offset else {
                throw CBORError.truncatedInput
            }
            guard count <= maxTotalNodes - decodedNodes else {
                throw CBORError.nodeLimitExceeded
            }
            var elements: [CBORValue] = []
            elements.reserveCapacity(min(count, maxReserveCapacity))
            for _ in 0..<count {
                elements.append(
                    try decodeValue(from: bytes, offset: &offset, depth: depth + 1, decodedNodes: &decodedNodes)
                )
            }
            return .array(elements)

        case 5:
            let count = try decodeLength(additionalInfo: additionalInfo, from: bytes, offset: &offset)
            guard count <= (bytes.count - offset) / 2 else {
                throw CBORError.truncatedInput
            }
            guard count <= (maxTotalNodes - decodedNodes) / 2 else {
                throw CBORError.nodeLimitExceeded
            }
            var entries: [(CBORValue, CBORValue)] = []
            entries.reserveCapacity(min(count, maxReserveCapacity))
            for _ in 0..<count {
                let key = try decodeValue(
                    from: bytes,
                    offset: &offset,
                    depth: depth + 1,
                    decodedNodes: &decodedNodes
                )
                let value = try decodeValue(
                    from: bytes,
                    offset: &offset,
                    depth: depth + 1,
                    decodedNodes: &decodedNodes
                )
                entries.append((key, value))
            }
            return .map(entries)

        case 6:
            _ = try decodeArgument(additionalInfo: additionalInfo, from: bytes, offset: &offset)
            return try decodeValue(from: bytes, offset: &offset, depth: depth + 1, decodedNodes: &decodedNodes)

        case 7:
            switch additionalInfo {
            case 20:
                return .bool(false)
            case 21:
                return .bool(true)
            case 22:
                return .null
            default:
                throw CBORError.unsupportedType(majorType: majorType, additionalInfo: additionalInfo)
            }

        default:
            throw CBORError.unsupportedType(majorType: majorType, additionalInfo: additionalInfo)
        }
    }

    private static func decodeLength(
        additionalInfo: UInt8,
        from bytes: UnsafeRawBufferPointer,
        offset: inout Int
    ) throws -> Int {
        let argument = try decodeArgument(additionalInfo: additionalInfo, from: bytes, offset: &offset)
        guard argument <= UInt64(Int.max) else {
            throw CBORError.integerOverflow
        }
        return Int(argument)
    }

    private static func decodeArgument(
        additionalInfo: UInt8,
        from bytes: UnsafeRawBufferPointer,
        offset: inout Int
    ) throws -> UInt64 {
        switch additionalInfo {
        case 0...23:
            return UInt64(additionalInfo)

        case 24:
            guard offset + 1 <= bytes.count else { throw CBORError.truncatedInput }
            let value = UInt64(bytes[offset])
            offset += 1
            return value

        case 25:
            guard offset + 2 <= bytes.count else { throw CBORError.truncatedInput }
            let value = (UInt64(bytes[offset]) << 8) | UInt64(bytes[offset + 1])
            offset += 2
            return value

        case 26:
            guard offset + 4 <= bytes.count else { throw CBORError.truncatedInput }
            let value =
                (UInt64(bytes[offset]) << 24)
                | (UInt64(bytes[offset + 1]) << 16)
                | (UInt64(bytes[offset + 2]) << 8)
                | UInt64(bytes[offset + 3])
            offset += 4
            return value

        case 27:
            guard offset + 8 <= bytes.count else { throw CBORError.truncatedInput }
            var value: UInt64 = 0
            for index in 0..<8 {
                value = (value << 8) | UInt64(bytes[offset + index])
            }
            offset += 8
            return value

        default:
            throw CBORError.invalidAdditionalInfo(additionalInfo)
        }
    }
}
