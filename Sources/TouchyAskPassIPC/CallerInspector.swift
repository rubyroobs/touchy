import Darwin
import Foundation
import Security

public struct CallerProcessInfo: Equatable, Sendable {
    public let executableName: String
    public let executablePath: String
    public let chain: [String]
    public let isCodeSignedTrustedSSH: Bool

    public init(
        executableName: String,
        executablePath: String,
        chain: [String],
        isCodeSignedTrustedSSH: Bool = false
    ) {
        self.executableName = executableName
        self.executablePath = executablePath
        self.chain = chain
        self.isCodeSignedTrustedSSH = isCodeSignedTrustedSSH
    }

    public func isTrusted(trustedCallers: [String]) -> Bool {
        guard !executablePath.isEmpty, executablePath.hasPrefix("/") else {
            return false
        }
        guard
            let resolvedPath =
                CallerInspector.canonicalPath(for: executablePath)
                ?? CallerInspector.normalizedAbsolutePath(executablePath)
        else {
            return false
        }

        for entry in trustedCallers {
            guard !entry.isEmpty else { continue }

            if entry.hasPrefix("/") {
                guard
                    let expectedPath =
                        CallerInspector.canonicalPath(for: entry)
                        ?? CallerInspector.normalizedAbsolutePath(entry)
                else {
                    continue
                }
                if resolvedPath == expectedPath {
                    return true
                }
                continue
            }

            guard !entry.contains("/"), entry != ".", entry != ".." else {
                continue
            }

            if resolvedPath == "/usr/bin/\(entry)" || resolvedPath == "/usr/libexec/\(entry)" {
                if isCodeSignedTrustedSSH || CallerInspector.isAppleSignedBinary(at: resolvedPath) {
                    return true
                }
            }
        }

        return false
    }
}

public enum CallerInspector {
    private struct RequirementBox: @unchecked Sendable {
        let requirement: SecRequirement
    }

    private static let maxPathBufferSize = Int(MAXPATHLEN) * 4
    private static let appleAnchorRequirement: RequirementBox? = {
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString("anchor apple" as CFString, SecCSFlags(), &requirement) == errSecSuccess,
            let requirement
        else {
            return nil
        }
        return RequirementBox(requirement: requirement)
    }()

    public static func executablePath(for pid: Int32) -> String? {
        guard pid > 0 else { return nil }
        return withUnsafeTemporaryAllocation(of: UInt8.self, capacity: maxPathBufferSize) { buffer in
            let length = proc_pidpath(pid, buffer.baseAddress, UInt32(maxPathBufferSize))
            guard length > 0 else { return nil }
            return String(decoding: buffer.prefix(Int(length)), as: UTF8.self)
        }
    }

    public static func canonicalPath(for path: String) -> String? {
        guard !path.isEmpty else { return nil }
        guard let resolved = Darwin.realpath(path, nil) else { return nil }
        defer { Darwin.free(resolved) }
        return String(cString: resolved)
    }

    public static func inspectParentOfPeer(peerPID: Int32, maxDepth: Int = 6) -> CallerProcessInfo {
        guard peerPID > 0, let peerInfo = processBSDInfo(for: peerPID) else {
            return CallerProcessInfo(
                executableName: "unknown",
                executablePath: "",
                chain: [],
                isCodeSignedTrustedSSH: false
            )
        }
        let parentPID = Int32(peerInfo.pbi_ppid)
        guard parentPID > 0 else {
            return CallerProcessInfo(
                executableName: "unknown",
                executablePath: "",
                chain: [],
                isCodeSignedTrustedSSH: false
            )
        }
        return inspectAncestry(startingAt: parentPID, maxDepth: maxDepth)
    }

    public static func inspectAncestry(startingAt pid: Int32, maxDepth: Int = 6) -> CallerProcessInfo {
        let depthLimit = max(1, maxDepth)
        var visited: Set<Int32> = []
        var leafToRoot: [String] = []
        var currentPID = pid
        var leafName = "pid:\(pid)"
        var leafPath = ""
        var leafTrustedAppleSSH = false

        for step in 0..<depthLimit {
            guard currentPID > 0, !visited.contains(currentPID) else { break }
            visited.insert(currentPID)

            let rawPath = executablePath(for: currentPID)
            let pathForStep = step == 0 ? (rawPath.flatMap { canonicalPath(for: $0) } ?? rawPath) : rawPath
            let bsdInfo = processBSDInfo(for: currentPID)
            let resolvedName = processName(pid: currentPID, path: pathForStep, bsdInfo: bsdInfo)

            if step == 0 {
                leafName = resolvedName
                leafPath = pathForStep ?? ""
                if !leafPath.isEmpty {
                    leafTrustedAppleSSH =
                        isAppleSystemSSHPath(leafPath) && isAppleSignedBinary(at: leafPath)
                }
            }
            leafToRoot.append(resolvedName)

            guard let info = bsdInfo else { break }
            let parentPID = Int32(info.pbi_ppid)
            guard parentPID > 1, parentPID != currentPID else { break }
            currentPID = parentPID
        }

        return CallerProcessInfo(
            executableName: leafName,
            executablePath: leafPath,
            chain: Array(leafToRoot.reversed()),
            isCodeSignedTrustedSSH: leafTrustedAppleSSH
        )
    }

    public static func isAppleSignedBinary(at path: String) -> Bool {
        guard !path.isEmpty, let requirement = appleAnchorRequirement?.requirement else { return false }
        let url = URL(fileURLWithPath: path)
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, SecCSFlags(), &staticCode) == errSecSuccess,
            let staticCode
        else {
            return false
        }

        return SecStaticCodeCheckValidity(staticCode, SecCSFlags(), requirement) == errSecSuccess
    }

    static func normalizedAbsolutePath(_ path: String) -> String? {
        guard path.hasPrefix("/") else { return nil }
        let rawComponents = path.split(separator: "/")
        if rawComponents.contains("..") || rawComponents.contains(".") {
            return nil
        }
        return URL(fileURLWithPath: path).standardizedFileURL.path
    }

    private static func isAppleSystemSSHPath(_ canonicalPath: String) -> Bool {
        let dir = URL(fileURLWithPath: canonicalPath).deletingLastPathComponent().path
        let name = URL(fileURLWithPath: canonicalPath).lastPathComponent
        guard dir == "/usr/bin" || dir == "/usr/libexec" else {
            return false
        }
        return name == "ssh" || name.hasPrefix("ssh-")
    }

    private static func processBSDInfo(for pid: Int32) -> proc_bsdinfo? {
        var info = proc_bsdinfo()
        let expectedSize = Int32(MemoryLayout<proc_bsdinfo>.size)
        let actualSize = withUnsafeMutablePointer(to: &info) { ptr in
            proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, ptr, expectedSize)
        }
        guard actualSize == expectedSize else { return nil }
        return info
    }

    private static func processName(pid: Int32, path: String?, bsdInfo: proc_bsdinfo?) -> String {
        if let path, !path.isEmpty {
            let component = URL(fileURLWithPath: path).lastPathComponent
            if !component.isEmpty {
                return component
            }
        }
        if var info = bsdInfo {
            let pbiName = cStringFromTuple(&info.pbi_name)
            if !pbiName.isEmpty {
                return pbiName
            }
            let pbiComm = cStringFromTuple(&info.pbi_comm)
            if !pbiComm.isEmpty {
                return pbiComm
            }
        }
        return "pid:\(pid)"
    }

    private static func cStringFromTuple<T>(_ tuple: inout T) -> String {
        withUnsafeBytes(of: &tuple) { raw in
            let bytes = raw.prefix { $0 != 0 }
            return String(decoding: bytes, as: UTF8.self)
        }
    }
}
