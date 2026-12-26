import Foundation

enum TOMLValue: Equatable, Sendable {
    case string(String)
    case integer(Int)
    case bool(Bool)
    case array([TOMLValue])
    case table([String: TOMLValue])
}

public struct TOMLParseError: Error, Equatable, LocalizedError, Sendable {
    public let line: Int
    public let message: String

    public init(line: Int, message: String) {
        self.line = line
        self.message = message
    }

    public var errorDescription: String? {
        "TOML parse error on line \(line): \(message)"
    }
}

enum TOMLParser {
    static let maxDepth = 16
    static let maxArrayElements = 1_024
    static let maxLines = 4_096

    static func parse(_ source: String) throws -> [String: TOMLValue] {
        let rawLines = source.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)
        guard rawLines.count <= maxLines else {
            throw TOMLParseError(line: maxLines + 1, message: "Maximum line count (\(maxLines)) exceeded")
        }
        var root: [String: TOMLValue] = [:]
        var currentTablePath: [String] = []

        var lineIndex = 0
        while lineIndex < rawLines.count {
            let lineNumber = lineIndex + 1
            let cleanedSlice = stripComment(rawLines[lineIndex])
            lineIndex += 1

            let cleaned = cleanedSlice.trimmingCharacters(in: .whitespaces)
            if cleaned.isEmpty {
                continue
            }

            if cleaned.hasPrefix("[") {
                guard cleaned.hasSuffix("]"), !cleaned.hasPrefix("[[") else {
                    throw TOMLParseError(line: lineNumber, message: "Malformed table header")
                }
                let inner = String(cleaned.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces)
                let path = try parseKeyPath(inner, line: lineNumber)
                try ensureTable(at: path, in: &root, line: lineNumber)
                currentTablePath = path
                continue
            }

            guard let eqIndex = findTopLevelEquals(in: cleaned) else {
                throw TOMLParseError(line: lineNumber, message: "Expected key = value")
            }

            let rawKey = String(cleaned[..<eqIndex]).trimmingCharacters(in: .whitespaces)
            var rawValue = String(cleaned[cleaned.index(after: eqIndex)...]).trimmingCharacters(in: .whitespaces)

            if rawValue.hasPrefix("[") {
                var scanState = ArrayScanState()
                try scanState.consume(rawValue, line: lineNumber)
                while !scanState.isBalanced && lineIndex < rawLines.count {
                    let nextLineNumber = lineIndex + 1
                    let nextChunk = stripComment(rawLines[lineIndex]).trimmingCharacters(in: .whitespaces)
                    lineIndex += 1
                    if !nextChunk.isEmpty {
                        rawValue.append(" ")
                        rawValue.append(nextChunk)
                        try scanState.consume(nextChunk, line: nextLineNumber)
                    }
                }
            }

            let keyPath = try parseKeyPath(rawKey, line: lineNumber)
            let value = try parseValue(rawValue, line: lineNumber, depth: 0)
            try insertValue(value, at: currentTablePath + keyPath, in: &root, line: lineNumber)
        }

        return root
    }

    private struct ArrayScanState {
        var depth = 0
        var inDoubleQuotes = false
        var inSingleQuotes = false
        var escaped = false

        var isBalanced: Bool {
            depth == 0 && !inDoubleQuotes && !inSingleQuotes
        }

        mutating func consume(_ chunk: String, line: Int) throws {
            for char in chunk {
                if escaped {
                    escaped = false
                    continue
                }
                if inDoubleQuotes {
                    if char == "\\" {
                        escaped = true
                    } else if char == "\"" {
                        inDoubleQuotes = false
                    }
                    continue
                }
                if inSingleQuotes {
                    if char == "'" {
                        inSingleQuotes = false
                    }
                    continue
                }
                switch char {
                case "\"":
                    inDoubleQuotes = true
                case "'":
                    inSingleQuotes = true
                case "[":
                    depth += 1
                    if depth > TOMLParser.maxDepth {
                        throw TOMLParseError(
                            line: line,
                            message: "Maximum nesting depth (\(TOMLParser.maxDepth)) exceeded"
                        )
                    }
                case "]":
                    depth -= 1
                    if depth < 0 {
                        throw TOMLParseError(line: line, message: "Unbalanced ']' in array")
                    }
                default:
                    break
                }
            }
        }
    }

    private static func stripComment(_ line: Substring) -> Substring {
        var inDoubleQuotes = false
        var inSingleQuotes = false
        var escaped = false
        var index = line.startIndex

        while index < line.endIndex {
            let char = line[index]
            if escaped {
                escaped = false
            } else if inDoubleQuotes {
                if char == "\\" {
                    escaped = true
                } else if char == "\"" {
                    inDoubleQuotes = false
                }
            } else if inSingleQuotes {
                if char == "'" {
                    inSingleQuotes = false
                }
            } else {
                if char == "\"" {
                    inDoubleQuotes = true
                } else if char == "'" {
                    inSingleQuotes = true
                } else if char == "#" {
                    return line[..<index]
                }
            }
            index = line.index(after: index)
        }

        return line
    }

    private static func findTopLevelEquals(in line: String) -> String.Index? {
        var inDoubleQuotes = false
        var inSingleQuotes = false
        var escaped = false
        var index = line.startIndex

        while index < line.endIndex {
            let char = line[index]
            if escaped {
                escaped = false
            } else if inDoubleQuotes {
                if char == "\\" {
                    escaped = true
                } else if char == "\"" {
                    inDoubleQuotes = false
                }
            } else if inSingleQuotes {
                if char == "'" {
                    inSingleQuotes = false
                }
            } else {
                if char == "\"" {
                    inDoubleQuotes = true
                } else if char == "'" {
                    inSingleQuotes = true
                } else if char == "=" {
                    return index
                }
            }
            index = line.index(after: index)
        }

        return nil
    }

    private static func parseKeyPath(_ text: String, line: Int) throws -> [String] {
        guard !text.isEmpty else {
            throw TOMLParseError(line: line, message: "Empty key")
        }

        var parts: [String] = []
        var cursor = text.startIndex

        while cursor < text.endIndex {
            while cursor < text.endIndex, text[cursor].isWhitespace {
                cursor = text.index(after: cursor)
            }
            guard cursor < text.endIndex else { break }

            let key: String
            if text[cursor] == "\"" {
                let (parsed, next) = try parseBasicString(in: text, from: cursor, line: line)
                key = parsed
                cursor = next
            } else if text[cursor] == "'" {
                let (parsed, next) = try parseLiteralString(in: text, from: cursor, line: line)
                key = parsed
                cursor = next
            } else {
                let start = cursor
                while cursor < text.endIndex, isBareKeyCharacter(text[cursor]) {
                    cursor = text.index(after: cursor)
                }
                key = String(text[start..<cursor])
                guard !key.isEmpty else {
                    throw TOMLParseError(line: line, message: "Invalid key character")
                }
            }
            parts.append(key)
            guard parts.count <= maxDepth else {
                throw TOMLParseError(line: line, message: "Maximum nesting depth (\(maxDepth)) exceeded")
            }

            while cursor < text.endIndex, text[cursor].isWhitespace {
                cursor = text.index(after: cursor)
            }
            if cursor < text.endIndex {
                guard text[cursor] == "." else {
                    throw TOMLParseError(line: line, message: "Expected '.' between key segments")
                }
                cursor = text.index(after: cursor)
                if cursor == text.endIndex {
                    throw TOMLParseError(line: line, message: "Trailing '.' in key")
                }
            }
        }

        guard !parts.isEmpty else {
            throw TOMLParseError(line: line, message: "Empty key path")
        }
        return parts
    }

    private static func isBareKeyCharacter(_ char: Character) -> Bool {
        char.isASCII && (char.isLetter || char.isNumber || char == "_" || char == "-")
    }

    private static func parseValue(_ raw: String, line: Int, depth: Int) throws -> TOMLValue {
        guard depth <= maxDepth else {
            throw TOMLParseError(line: line, message: "Maximum nesting depth (\(maxDepth)) exceeded")
        }

        let trimmed = raw.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else {
            throw TOMLParseError(line: line, message: "Missing value")
        }

        if trimmed.hasPrefix("\"") {
            let (value, end) = try parseBasicString(in: trimmed, from: trimmed.startIndex, line: line)
            guard trimmed[end...].trimmingCharacters(in: .whitespaces).isEmpty else {
                throw TOMLParseError(line: line, message: "Unexpected trailing characters after string")
            }
            return .string(value)
        }

        if trimmed.hasPrefix("'") {
            let (value, end) = try parseLiteralString(in: trimmed, from: trimmed.startIndex, line: line)
            guard trimmed[end...].trimmingCharacters(in: .whitespaces).isEmpty else {
                throw TOMLParseError(line: line, message: "Unexpected trailing characters after literal string")
            }
            return .string(value)
        }

        if trimmed == "true" {
            return .bool(true)
        }
        if trimmed == "false" {
            return .bool(false)
        }

        if trimmed.hasPrefix("[") {
            let nextDepth = depth + 1
            guard nextDepth <= maxDepth else {
                throw TOMLParseError(line: line, message: "Maximum nesting depth (\(maxDepth)) exceeded")
            }
            guard trimmed.hasSuffix("]") else {
                throw TOMLParseError(line: line, message: "Unterminated array")
            }
            let inner = String(trimmed.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces)
            if inner.isEmpty {
                return .array([])
            }
            let items = try splitArrayElements(inner, line: line, baseDepth: nextDepth)
            let parsed = try items.map { try parseValue($0, line: line, depth: nextDepth) }
            return .array(parsed)
        }

        let normalizedInt = trimmed.contains("_") ? trimmed.replacingOccurrences(of: "_", with: "") : trimmed
        if let intVal = Int(normalizedInt) {
            return .integer(intVal)
        }

        throw TOMLParseError(line: line, message: "Unsupported value '\(trimmed)'")
    }

    private static func splitArrayElements(_ inner: String, line: Int, baseDepth: Int) throws -> [String] {
        var elements: [String] = []
        var current = ""
        var depth = 0
        var inDoubleQuotes = false
        var inSingleQuotes = false
        var escaped = false

        for char in inner {
            if escaped {
                current.append(char)
                escaped = false
                continue
            }
            if inDoubleQuotes {
                current.append(char)
                if char == "\\" {
                    escaped = true
                } else if char == "\"" {
                    inDoubleQuotes = false
                }
                continue
            }
            if inSingleQuotes {
                current.append(char)
                if char == "'" {
                    inSingleQuotes = false
                }
                continue
            }

            switch char {
            case "\"":
                inDoubleQuotes = true
                current.append(char)
            case "'":
                inSingleQuotes = true
                current.append(char)
            case "[":
                depth += 1
                if baseDepth + depth > maxDepth {
                    throw TOMLParseError(line: line, message: "Maximum nesting depth (\(maxDepth)) exceeded")
                }
                current.append(char)
            case "]":
                depth -= 1
                if depth < 0 {
                    throw TOMLParseError(line: line, message: "Unbalanced ']' in array")
                }
                current.append(char)
            case "," where depth == 0:
                let item = current.trimmingCharacters(in: .whitespaces)
                if !item.isEmpty {
                    guard elements.count < maxArrayElements else {
                        throw TOMLParseError(
                            line: line,
                            message: "Maximum array element count (\(maxArrayElements)) exceeded"
                        )
                    }
                    elements.append(item)
                }
                current = ""
            default:
                current.append(char)
            }
        }

        if inDoubleQuotes || inSingleQuotes || depth != 0 {
            throw TOMLParseError(line: line, message: "Unterminated element inside array")
        }

        let tail = current.trimmingCharacters(in: .whitespaces)
        if !tail.isEmpty {
            guard elements.count < maxArrayElements else {
                throw TOMLParseError(
                    line: line,
                    message: "Maximum array element count (\(maxArrayElements)) exceeded"
                )
            }
            elements.append(tail)
        }
        return elements
    }

    private static func parseBasicString(
        in text: String,
        from start: String.Index,
        line: Int
    ) throws -> (String, String.Index) {
        var cursor = text.index(after: start)
        var result = ""
        var escaped = false

        while cursor < text.endIndex {
            let char = text[cursor]
            cursor = text.index(after: cursor)

            if escaped {
                switch char {
                case "\"": result.append("\"")
                case "\\": result.append("\\")
                case "n": result.append("\n")
                case "r": result.append("\r")
                case "t": result.append("\t")
                default:
                    throw TOMLParseError(line: line, message: "Unsupported escape sequence '\\\(char)'")
                }
                escaped = false
            } else if char == "\\" {
                escaped = true
            } else if char == "\"" {
                return (result, cursor)
            } else {
                result.append(char)
            }
        }

        throw TOMLParseError(line: line, message: "Unterminated double-quoted string")
    }

    private static func parseLiteralString(
        in text: String,
        from start: String.Index,
        line: Int
    ) throws -> (String, String.Index) {
        var cursor = text.index(after: start)
        var result = ""

        while cursor < text.endIndex {
            let char = text[cursor]
            cursor = text.index(after: cursor)
            if char == "'" {
                return (result, cursor)
            }
            result.append(char)
        }

        throw TOMLParseError(line: line, message: "Unterminated single-quoted string")
    }

    private static func ensureTable(
        at path: [String],
        in table: inout [String: TOMLValue],
        line: Int
    ) throws {
        guard path.count <= maxDepth else {
            throw TOMLParseError(line: line, message: "Maximum nesting depth (\(maxDepth)) exceeded")
        }
        try ensureTable(at: path[...], in: &table, line: line, depth: 1)
    }

    private static func ensureTable(
        at path: ArraySlice<String>,
        in table: inout [String: TOMLValue],
        line: Int,
        depth: Int
    ) throws {
        guard depth <= maxDepth else {
            throw TOMLParseError(line: line, message: "Maximum nesting depth (\(maxDepth)) exceeded")
        }
        guard let first = path.first else { return }
        if path.count == 1 {
            if let existing = table[first] {
                guard case .table = existing else {
                    throw TOMLParseError(line: line, message: "Key '\(first)' is not a table")
                }
            } else {
                table[first] = .table([:])
            }
            return
        }

        var nested: [String: TOMLValue]
        if let existing = table[first] {
            guard case .table(let dict) = existing else {
                throw TOMLParseError(line: line, message: "Key '\(first)' is not a table")
            }
            nested = dict
        } else {
            nested = [:]
        }
        try ensureTable(at: path.dropFirst(), in: &nested, line: line, depth: depth + 1)
        table[first] = .table(nested)
    }

    private static func insertValue(
        _ value: TOMLValue,
        at path: [String],
        in table: inout [String: TOMLValue],
        line: Int
    ) throws {
        guard path.count <= maxDepth else {
            throw TOMLParseError(line: line, message: "Maximum nesting depth (\(maxDepth)) exceeded")
        }
        try insertValue(value, at: path[...], in: &table, line: line, depth: 1)
    }

    private static func insertValue(
        _ value: TOMLValue,
        at path: ArraySlice<String>,
        in table: inout [String: TOMLValue],
        line: Int,
        depth: Int
    ) throws {
        guard depth <= maxDepth else {
            throw TOMLParseError(line: line, message: "Maximum nesting depth (\(maxDepth)) exceeded")
        }
        guard let first = path.first else { return }
        if path.count == 1 {
            if table[first] != nil {
                throw TOMLParseError(line: line, message: "Duplicate key '\(first)'")
            }
            table[first] = value
            return
        }

        var nested: [String: TOMLValue]
        if let existing = table[first] {
            guard case .table(let dict) = existing else {
                throw TOMLParseError(line: line, message: "Key '\(first)' is not a table")
            }
            nested = dict
        } else {
            nested = [:]
        }
        try insertValue(value, at: path.dropFirst(), in: &nested, line: line, depth: depth + 1)
        table[first] = .table(nested)
    }
}
