import Foundation

public struct LineBuffer: Sendable {
    public let maxLineBytes: Int
    private var buffer = Data()
    private var discardingOversizedLine = false

    public init(maxLineBytes: Int = 1_048_576) {
        precondition(maxLineBytes > 0, "maxLineBytes must be positive")
        self.maxLineBytes = maxLineBytes
    }

    public mutating func append(_ chunk: Data) -> [Data] {
        guard !chunk.isEmpty else { return [] }

        var lines: [Data] = []
        var cursor = chunk.startIndex

        while cursor < chunk.endIndex {
            if discardingOversizedLine {
                if let newline = chunk[cursor...].firstIndex(of: 0x0A) {
                    discardingOversizedLine = false
                    cursor = chunk.index(after: newline)
                } else {
                    return lines
                }
                continue
            }

            if let newline = chunk[cursor...].firstIndex(of: 0x0A) {
                let segment = chunk[cursor..<newline]
                if buffer.isEmpty {
                    if segment.count <= maxLineBytes {
                        var line = Data(segment)
                        if line.last == 0x0D {
                            line.removeLast()
                        }
                        lines.append(line)
                    }
                } else {
                    if buffer.count + segment.count <= maxLineBytes {
                        var line = Data()
                        line.reserveCapacity(buffer.count + segment.count)
                        line.append(buffer)
                        line.append(segment)
                        if line.last == 0x0D {
                            line.removeLast()
                        }
                        lines.append(line)
                    }
                    buffer.removeAll(keepingCapacity: true)
                }
                cursor = chunk.index(after: newline)
            } else {
                let remainder = chunk[cursor..<chunk.endIndex]
                if buffer.count + remainder.count > maxLineBytes {
                    buffer.removeAll(keepingCapacity: false)
                    discardingOversizedLine = true
                } else {
                    buffer.append(remainder)
                }
                break
            }
        }

        return lines
    }

    public mutating func clear(keepingCapacity: Bool = false) {
        buffer.removeAll(keepingCapacity: keepingCapacity)
        discardingOversizedLine = false
    }
}
