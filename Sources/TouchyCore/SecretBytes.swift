import Darwin
import Foundation

public struct SecretBytes: ~Copyable, @unchecked Sendable {
    private var storage: UnsafeMutableRawBufferPointer

    public var count: Int { storage.count }
    public var isEmpty: Bool { storage.isEmpty }

    public init() {
        self.storage = UnsafeMutableRawBufferPointer(start: nil, count: 0)
    }

    public init(count: Int, initializingWith initializer: (UnsafeMutableRawBufferPointer) throws -> Void) rethrows {
        precondition(count >= 0, "SecretBytes count must be non-negative")
        if count == 0 {
            self.storage = UnsafeMutableRawBufferPointer(start: nil, count: 0)
            return
        }
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: count, alignment: 1)
        buffer.initializeMemory(as: UInt8.self, repeating: 0)
        do {
            try initializer(buffer)
        } catch {
            Self.zeroMemory(buffer)
            buffer.deallocate()
            throw error
        }
        self.storage = buffer
    }

    public init(copying bytes: some ContiguousBytes) {
        self.storage = bytes.withUnsafeBytes { raw in
            guard !raw.isEmpty else {
                return UnsafeMutableRawBufferPointer(start: nil, count: 0)
            }
            let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: raw.count, alignment: 1)
            buffer.copyMemory(from: raw)
            return buffer
        }
    }

    public init(utf8 string: String) {
        var copy = string
        self.storage = copy.withUTF8 { utf8 in
            guard !utf8.isEmpty else {
                return UnsafeMutableRawBufferPointer(start: nil, count: 0)
            }
            let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: utf8.count, alignment: 1)
            buffer.copyMemory(from: UnsafeRawBufferPointer(utf8))
            return buffer
        }
    }

    public borrowing func withUnsafeBytes<Result>(
        _ body: (UnsafeRawBufferPointer) throws -> Result
    ) rethrows -> Result {
        try body(UnsafeRawBufferPointer(storage))
    }

    public borrowing func duplicate() -> SecretBytes {
        SecretBytes(copying: UnsafeRawBufferPointer(storage))
    }

    public borrowing func constantTimeEquals(_ other: borrowing SecretBytes) -> Bool {
        guard count == other.count else { return false }
        var diff: UInt8 = 0
        for index in 0..<count {
            diff |= storage[index] ^ other.storage[index]
        }
        return diff == 0
    }

    public mutating func wipe() {
        Self.zeroMemory(storage)
        if storage.baseAddress != nil {
            storage.deallocate()
        }
        storage = UnsafeMutableRawBufferPointer(start: nil, count: 0)
    }

    deinit {
        Self.zeroMemory(storage)
        if storage.baseAddress != nil {
            storage.deallocate()
        }
    }

    public static func zeroize(_ data: inout Data) {
        guard !data.isEmpty else { return }
        data.withUnsafeMutableBytes { raw in
            zeroMemory(raw)
        }
        data.removeAll(keepingCapacity: false)
    }

    public static func zeroize(_ bytes: inout [UInt8]) {
        guard !bytes.isEmpty else { return }
        bytes.withUnsafeMutableBytes { raw in
            zeroMemory(raw)
        }
        bytes.removeAll(keepingCapacity: false)
    }

    private static func zeroMemory(_ buffer: UnsafeMutableRawBufferPointer) {
        guard let baseAddress = buffer.baseAddress, !buffer.isEmpty else { return }
        _ = memset_s(baseAddress, buffer.count, 0, buffer.count)
    }
}
