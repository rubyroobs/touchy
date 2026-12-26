import Darwin
import Foundation
import TouchyCore

enum AssuanCodecError: Error, Equatable, Sendable {
    case syntaxError
    case invalidValue
}

struct AssuanWriteError: Error, Equatable, Sendable {
    let code: Int32
}

enum AssuanGPGError {
    static let sourcePinentry: UInt32 = 5
    static let sourceAssuan: UInt32 = 15

    static let general: UInt32 = 1
    static let invalidValue: UInt32 = 55
    static let notSupported: UInt32 = 60
    static let timeout: UInt32 = 62
    static let canceled: UInt32 = 99
    static let notConfirmed: UInt32 = 114
    static let unknownOption: UInt32 = 174
    static let assuanInvalidValue: UInt32 = 261
    static let assuanLineTooLong: UInt32 = 263
    static let assuanUnknownCommand: UInt32 = 275
    static let assuanSyntax: UInt32 = 276
    static let assuanParameter: UInt32 = 280

    static func pinentry(_ code: UInt32, _ message: String) -> String {
        let value = (sourcePinentry << 24) | code
        return "ERR \(value) \(AssuanCodec.sanitizeStatusLine(message)) <Pinentry>\n"
    }

    static func assuan(_ code: UInt32, _ message: String) -> String {
        let value = (sourceAssuan << 24) | code
        return "ERR \(value) \(AssuanCodec.sanitizeStatusLine(message)) <Assuan>\n"
    }
}

enum AssuanLineEvent: Equatable, Sendable {
    case line(Data)
    case lineTooLong
}

struct AssuanLineReader: Sendable {
    static let maxLineContentBytes = 1_000

    private var buffer = Data()
    private var discardingOversizedLine = false

    mutating func append(_ chunk: Data) -> [AssuanLineEvent] {
        guard !chunk.isEmpty else { return [] }
        var events: [AssuanLineEvent] = []
        var cursor = chunk.startIndex

        while cursor < chunk.endIndex {
            if discardingOversizedLine {
                if let newline = chunk[cursor...].firstIndex(of: 0x0A) {
                    discardingOversizedLine = false
                    events.append(.lineTooLong)
                    cursor = chunk.index(after: newline)
                } else {
                    return events
                }
                continue
            }

            if let newline = chunk[cursor...].firstIndex(of: 0x0A) {
                let segment = chunk[cursor..<newline]
                let combinedCount = buffer.count + segment.count
                let endsWithCR: Bool
                if let last = segment.last {
                    endsWithCR = last == 0x0D
                } else {
                    endsWithCR = buffer.last == 0x0D
                }
                let contentCount = endsWithCR ? combinedCount - 1 : combinedCount
                if contentCount <= Self.maxLineContentBytes {
                    var line = Data()
                    line.reserveCapacity(contentCount)
                    line.append(buffer)
                    line.append(segment)
                    if line.last == 0x0D {
                        line.removeLast()
                    }
                    events.append(.line(line))
                } else {
                    events.append(.lineTooLong)
                }
                buffer.removeAll(keepingCapacity: true)
                cursor = chunk.index(after: newline)
            } else {
                let remainder = chunk[cursor..<chunk.endIndex]
                let candidateCount = buffer.count + remainder.count
                if candidateCount > Self.maxLineContentBytes + 1 {
                    buffer.removeAll(keepingCapacity: false)
                    discardingOversizedLine = true
                } else {
                    buffer.append(remainder)
                }
                break
            }
        }

        return events
    }

    mutating func finishEOF() -> AssuanLineEvent? {
        if discardingOversizedLine {
            discardingOversizedLine = false
            buffer.removeAll(keepingCapacity: false)
            return .lineTooLong
        }
        guard !buffer.isEmpty else { return nil }
        if buffer.last == 0x0D {
            buffer.removeLast()
        }
        let trailing = buffer
        buffer.removeAll(keepingCapacity: false)
        if trailing.count > Self.maxLineContentBytes {
            return .lineTooLong
        }
        return .line(trailing)
    }
}

enum AssuanCodec {
    private static let hexDigits: [UInt8] = Array("0123456789ABCDEF".utf8)
    private static let maxDataLinePayloadBytes = 997

    static func percentUnescape(_ raw: Substring) throws -> String {
        let bytes = Array(raw.utf8)
        var output: [UInt8] = []
        output.reserveCapacity(bytes.count)

        var index = 0
        while index < bytes.count {
            let byte = bytes[index]
            if byte == 0x25 {
                guard index + 2 < bytes.count,
                    let high = hexNibble(bytes[index + 1]),
                    let low = hexNibble(bytes[index + 2])
                else {
                    throw AssuanCodecError.syntaxError
                }
                let decoded = (high << 4) | low
                guard decoded != 0x00 else {
                    throw AssuanCodecError.invalidValue
                }
                output.append(decoded)
                index += 3
            } else {
                guard byte != 0x00 else {
                    throw AssuanCodecError.invalidValue
                }
                output.append(byte)
                index += 1
            }
        }

        guard let text = String(bytes: output, encoding: .utf8) else {
            throw AssuanCodecError.invalidValue
        }
        return text
    }

    static func stripAccelerators(_ text: String) -> String {
        var result = ""
        result.reserveCapacity(text.count)
        var index = text.startIndex
        while index < text.endIndex {
            let char = text[index]
            if char == "_" {
                let next = text.index(after: index)
                if next < text.endIndex {
                    result.append(text[next])
                    index = text.index(after: next)
                } else {
                    index = next
                }
            } else {
                result.append(char)
                index = text.index(after: index)
            }
        }
        return result
    }

    static func sanitizeStatusLine(_ text: String) -> String {
        var scalars: [UnicodeScalar] = []
        scalars.reserveCapacity(text.unicodeScalars.count)
        for scalar in text.unicodeScalars {
            if scalar == "\r" || scalar == "\n" || scalar == "\t" {
                scalars.append(" ")
            } else if scalar.value >= 0x20 && scalar.value != 0x7F {
                scalars.append(scalar)
            }
        }
        let cleaned = String(String.UnicodeScalarView(scalars)).trimmingCharacters(in: .whitespaces)
        return cleaned.isEmpty ? "Error" : cleaned
    }

    static func writeSecretData(
        _ secret: borrowing SecretBytes,
        writeLine: (UnsafeRawBufferPointer) -> Result<Void, AssuanWriteError>
    ) -> Result<Void, AssuanWriteError> {
        guard !secret.isEmpty else {
            return .success(())
        }

        var lineBuffer: [UInt8] = []
        lineBuffer.reserveCapacity(AssuanLineReader.maxLineContentBytes + 1)
        defer { SecretBytes.zeroize(&lineBuffer) }

        func flushLine() -> Result<Void, AssuanWriteError> {
            guard lineBuffer.count > 2 else { return .success(()) }
            lineBuffer.append(0x0A)
            let result = lineBuffer.withUnsafeBytes { writeLine($0) }
            SecretBytes.zeroize(&lineBuffer)
            return result
        }

        func startLine() {
            lineBuffer.append(0x44)
            lineBuffer.append(0x20)
        }

        startLine()
        return secret.withUnsafeBytes { raw in
            for byte in raw {
                let needsEscape = byte == 0x25 || byte == 0x0A || byte == 0x0D || byte == 0x00
                let encodedWidth = needsEscape ? 3 : 1
                if (lineBuffer.count - 2) + encodedWidth > maxDataLinePayloadBytes {
                    if case .failure(let err) = flushLine() {
                        return .failure(err)
                    }
                    startLine()
                }
                if needsEscape {
                    lineBuffer.append(0x25)
                    lineBuffer.append(hexDigits[Int(byte >> 4)])
                    lineBuffer.append(hexDigits[Int(byte & 0x0F)])
                } else {
                    lineBuffer.append(byte)
                }
            }
            return flushLine()
        }
    }

    private static func hexNibble(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 0x30...0x39:
            return byte - 0x30
        case 0x41...0x46:
            return byte - 0x41 + 10
        case 0x61...0x66:
            return byte - 0x61 + 10
        default:
            return nil
        }
    }
}
