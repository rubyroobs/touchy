import Darwin
import Foundation
import Security
import TouchyCore
import os

public struct PeerIdentity: Equatable, Sendable {
    public let pid: Int32
    public let uid: uid_t
    public let executablePath: String?

    public init(pid: Int32, uid: uid_t, executablePath: String? = nil) {
        self.pid = pid
        self.uid = uid
        self.executablePath = executablePath
    }

    public var executableName: String? {
        guard let executablePath, !executablePath.isEmpty else {
            return nil
        }
        return URL(fileURLWithPath: executablePath).lastPathComponent
    }
}

public struct TrustedPeer: Equatable, Sendable {
    public let executableName: String
    public let expectedIdentifier: String
    public let executableURL: URL?

    public init(executableName: String, expectedIdentifier: String, executableURL: URL?) {
        self.executableName = executableName
        self.expectedIdentifier = expectedIdentifier
        self.executableURL = executableURL
    }
}

public enum PeerTrustPolicy: Equatable, Sendable {
    case trustedPeers([TrustedPeer])
    case sameProcessForTesting

    public static func defaultCompanionHelpers() -> PeerTrustPolicy {
        let bundleID = AppIdentity.resolvedBundleIdentifier()
        let names = [AppIdentity.askPassExecutableName, AppIdentity.pinentryExecutableName]
        return .trustedPeers(
            names.map { name in
                TrustedPeer(
                    executableName: name,
                    expectedIdentifier: "\(bundleID).\(name)",
                    executableURL: resolveSiblingExecutableURL(named: name)
                )
            }
        )
    }

    public static func defaultDaemonHost() -> PeerTrustPolicy {
        let expectedID = AppIdentity.resolvedBundleIdentifier()
        let daemonURL = resolveSiblingExecutableURL(named: AppIdentity.appName)
        return .trustedPeers([
            TrustedPeer(
                executableName: AppIdentity.appName,
                expectedIdentifier: expectedID,
                executableURL: daemonURL
            )
        ])
    }

    public static func resolveSiblingExecutableURL(named executableName: String) -> URL? {
        guard let currentExecutableURL = AppIdentity.currentCanonicalExecutableURL else {
            return nil
        }
        let siblingURL =
            currentExecutableURL
            .deletingLastPathComponent()
            .appendingPathComponent(executableName, isDirectory: false)
        if let canonicalSibling = CallerInspector.canonicalPath(for: siblingURL.path) {
            return URL(fileURLWithPath: canonicalSibling)
        }
        return FileManager.default.fileExists(atPath: siblingURL.path) ? siblingURL : nil
    }
}

public enum PeerAuthenticationError: Error, Equatable, LocalizedError, Sendable {
    case socketOptionFailed(option: String, errno: Int32)
    case uidMismatch(expected: uid_t, actual: uid_t)
    case invalidPeerPID
    case codeSigningRejected(String)
    case unexpectedPeerExecutable(String?)

    public var errorDescription: String? {
        switch self {
        case .socketOptionFailed(let option, let code):
            return "Failed to read peer socket option \(option): \(String(cString: strerror(code)))"
        case .uidMismatch(let expected, let actual):
            return "Peer UID \(actual) does not match expected UID \(expected)."
        case .invalidPeerPID:
            return "Peer process ID is invalid."
        case .codeSigningRejected(let detail):
            return "Peer code signature verification failed: \(detail)"
        case .unexpectedPeerExecutable(let path):
            return "Peer executable '\(path ?? "<unknown>")' is not an allowed helper."
        }
    }
}

enum CodeSigningSupport {
    static let hardenedRuntimeFlag: UInt32 = SecCodeSignatureFlags.runtime.rawValue

    private struct FileFingerprint: Equatable, Sendable {
        let dev: dev_t
        let ino: ino_t
        let mtimeSec: Int
        let mtimeNsec: Int
        let size: off_t
    }

    private struct CachedCDHash: Sendable {
        let fingerprint: FileFingerprint
        let cdHash: Data
    }

    private static let adHocCDHashCache = OSAllocatedUnfairLock<[String: CachedCDHash]>(initialState: [:])

    static let selfTeamIdentifier: String? = {
        var selfCode: SecCode?
        guard SecCodeCopySelf(SecCSFlags(), &selfCode) == errSecSuccess, let selfCode else {
            return nil
        }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(selfCode, SecCSFlags(), &staticCode) == errSecSuccess, let staticCode else {
            return nil
        }
        guard let info = copySigningInformation(from: staticCode),
            let teamID = info[kSecCodeInfoTeamIdentifier as String] as? String,
            !teamID.isEmpty
        else {
            return nil
        }
        return teamID
    }()

    static func isSafeRequirementLiteral(_ value: String) -> Bool {
        guard !value.isEmpty else { return false }
        return value.unicodeScalars.allSatisfy { scalar in
            let code = scalar.value
            let isAlnum =
                (code >= 0x30 && code <= 0x39) || (code >= 0x41 && code <= 0x5A)
                || (code >= 0x61 && code <= 0x7A)
            return isAlnum || scalar == "." || scalar == "-" || scalar == "_"
        }
    }

    static func makeStrictRequirement(identifier: String, teamID: String) -> SecRequirement? {
        guard isSafeRequirementLiteral(identifier), isSafeRequirementLiteral(teamID) else {
            return nil
        }
        let requirementString =
            "identifier \"\(identifier)\" and anchor apple generic and certificate leaf[subject.OU] = \"\(teamID)\""
            as CFString
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(requirementString, SecCSFlags(), &requirement) == errSecSuccess else {
            return nil
        }
        return requirement
    }

    static func copySigningInformation(from staticCode: SecStaticCode) -> [String: Any]? {
        var infoDict: CFDictionary?
        let infoFlags = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(staticCode, infoFlags, &infoDict) == errSecSuccess,
            let info = infoDict as? [String: Any]
        else {
            return nil
        }
        return info
    }

    static func hasHardenedRuntime(in signingInfo: [String: Any]) -> Bool {
        let flags = (signingInfo[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        return (flags & hardenedRuntimeFlag) != 0
    }

    static func extractCDHash(from signingInfo: [String: Any]) throws -> Data {
        guard let cdHash = signingInfo[kSecCodeInfoUnique as String] as? Data, !cdHash.isEmpty else {
            throw PeerAuthenticationError.codeSigningRejected(
                "Missing code directory hash (kSecCodeInfoUnique) in signing information."
            )
        }
        return cdHash
    }

    static func cachedAdHocCDHash(for executableURL: URL) throws -> Data {
        let canonical = CallerInspector.canonicalPath(for: executableURL.path) ?? executableURL.path
        let fingerprint = fileFingerprint(at: canonical)
        if let fingerprint,
            let cached = adHocCDHashCache.withLock({ $0[canonical] }),
            cached.fingerprint == fingerprint
        {
            return cached.cdHash
        }

        var expectedStaticCode: SecStaticCode?
        let createStatus = SecStaticCodeCreateWithPath(
            URL(fileURLWithPath: canonical) as CFURL,
            SecCSFlags(),
            &expectedStaticCode
        )
        guard createStatus == errSecSuccess, let expectedStaticCode else {
            throw PeerAuthenticationError.codeSigningRejected(
                "Failed to load companion static code at '\(executableURL.path)' (OSStatus \(createStatus))."
            )
        }

        let staticValidity = SecStaticCodeCheckValidity(expectedStaticCode, SecCSFlags(), nil)
        guard staticValidity == errSecSuccess else {
            throw PeerAuthenticationError.codeSigningRejected(
                "Companion binary static signature is invalid (OSStatus \(staticValidity))."
            )
        }

        guard let signingInfo = copySigningInformation(from: expectedStaticCode) else {
            throw PeerAuthenticationError.codeSigningRejected("Failed to read companion signing information.")
        }
        let cdHash = try extractCDHash(from: signingInfo)
        if let fingerprint {
            adHocCDHashCache.withLock { $0[canonical] = CachedCDHash(fingerprint: fingerprint, cdHash: cdHash) }
        }
        return cdHash
    }

    private static func fileFingerprint(at path: String) -> FileFingerprint? {
        var st = stat()
        guard Darwin.lstat(path, &st) == 0 else { return nil }
        return FileFingerprint(
            dev: st.st_dev,
            ino: st.st_ino,
            mtimeSec: st.st_mtimespec.tv_sec,
            mtimeNsec: st.st_mtimespec.tv_nsec,
            size: st.st_size
        )
    }
}

public struct CodeSigningPeerAuthenticator: Sendable {
    private struct CompiledRequirementBox: @unchecked Sendable {
        let requirement: SecRequirement
    }

    public let expectedUID: uid_t
    public let trustPolicy: PeerTrustPolicy
    let allowSameProcess: Bool
    private let compiledRequirements: [String: CompiledRequirementBox]

    public init(
        expectedUID: uid_t = getuid(),
        trustPolicy: PeerTrustPolicy = .defaultCompanionHelpers()
    ) {
        self.init(expectedUID: expectedUID, trustPolicy: trustPolicy, allowSameProcess: false)
    }

    init(
        expectedUID: uid_t = getuid(),
        trustPolicy: PeerTrustPolicy = .defaultCompanionHelpers(),
        allowSameProcess: Bool
    ) {
        self.expectedUID = expectedUID
        self.trustPolicy = trustPolicy
        self.allowSameProcess = allowSameProcess

        var compiled: [String: CompiledRequirementBox] = [:]
        if let teamID = CodeSigningSupport.selfTeamIdentifier,
            case .trustedPeers(let peers) = trustPolicy
        {
            for peer in peers {
                if let requirement = CodeSigningSupport.makeStrictRequirement(
                    identifier: peer.expectedIdentifier,
                    teamID: teamID
                ) {
                    compiled[peer.expectedIdentifier] = CompiledRequirementBox(requirement: requirement)
                }
            }
        }
        self.compiledRequirements = compiled
    }

    public func authenticate(clientFD: Int32) throws -> PeerIdentity {
        let peerUID = try readPeerUID(from: clientFD)
        guard peerUID == expectedUID else {
            throw PeerAuthenticationError.uidMismatch(expected: expectedUID, actual: peerUID)
        }

        var auditToken = try readPeerAuditToken(from: clientFD)
        let tokenUID = Self.auditTokenEUID(auditToken)
        guard tokenUID == expectedUID else {
            throw PeerAuthenticationError.uidMismatch(expected: expectedUID, actual: tokenUID)
        }

        let peerPID = Self.auditTokenPID(auditToken)
        guard peerPID > 0 else {
            throw PeerAuthenticationError.invalidPeerPID
        }

        switch trustPolicy {
        case .sameProcessForTesting:
            guard peerPID == getpid() else {
                throw PeerAuthenticationError.codeSigningRejected(
                    "Policy .sameProcessForTesting only permits connections from the current process."
                )
            }
            let executablePath = CallerInspector.executablePath(for: peerPID)
            return PeerIdentity(pid: peerPID, uid: peerUID, executablePath: executablePath)

        case .trustedPeers(let peers):
            if !allowSameProcess && peerPID == getpid() {
                throw PeerAuthenticationError.codeSigningRejected(
                    "Same-process IPC connections are not allowed."
                )
            }

            let guestCode = try copyGuestCode(auditToken: &auditToken)
            let guestStaticCode = try copyStaticCode(from: guestCode)
            let guestSigningInfo = CodeSigningSupport.copySigningInformation(from: guestStaticCode)
            let verifiedPath =
                Self.executablePath(for: guestStaticCode, signingInfo: guestSigningInfo)
                ?? CallerInspector.executablePath(for: peerPID)

            let matchedPeer: TrustedPeer
            if allowSameProcess && peerPID == getpid() {
                guard let fallback = peers.first else {
                    throw PeerAuthenticationError.codeSigningRejected("No trusted peers configured.")
                }
                matchedPeer = fallback
            } else {
                guard let verifiedPath, !verifiedPath.isEmpty else {
                    throw PeerAuthenticationError.unexpectedPeerExecutable(verifiedPath)
                }
                let binaryName = URL(fileURLWithPath: verifiedPath).lastPathComponent
                guard let peer = peers.first(where: { $0.executableName == binaryName }) else {
                    throw PeerAuthenticationError.unexpectedPeerExecutable(verifiedPath)
                }
                matchedPeer = peer
            }

            guard let guestSigningInfo else {
                throw PeerAuthenticationError.codeSigningRejected("SecCodeCopySigningInformation failed.")
            }

            if let hostTeamID = CodeSigningSupport.selfTeamIdentifier {
                try verifyTeamSignedPeer(
                    guestCode: guestCode,
                    guestSigningInfo: guestSigningInfo,
                    expectedIdentifier: matchedPeer.expectedIdentifier,
                    hostTeamIdentifier: hostTeamID
                )
            } else {
                try verifyAdHocCompanionPeer(
                    guestCode: guestCode,
                    guestSigningInfo: guestSigningInfo,
                    expectedExecutableURL: matchedPeer.executableURL
                )
            }

            return PeerIdentity(pid: peerPID, uid: peerUID, executablePath: verifiedPath)
        }
    }

    private func readPeerUID(from clientFD: Int32) throws -> uid_t {
        var cred = xucred()
        var length = socklen_t(MemoryLayout<xucred>.size)
        let status = withUnsafeMutablePointer(to: &cred) { ptr in
            getsockopt(clientFD, SOL_LOCAL, LOCAL_PEERCRED, ptr, &length)
        }
        guard status == 0 else {
            throw PeerAuthenticationError.socketOptionFailed(option: "LOCAL_PEERCRED", errno: errno)
        }
        guard length == socklen_t(MemoryLayout<xucred>.size), cred.cr_version == UInt32(XUCRED_VERSION) else {
            throw PeerAuthenticationError.codeSigningRejected("Invalid LOCAL_PEERCRED structure version.")
        }
        return cred.cr_uid
    }

    private func readPeerAuditToken(from clientFD: Int32) throws -> audit_token_t {
        var token = audit_token_t()
        var length = socklen_t(MemoryLayout<audit_token_t>.size)
        let status = withUnsafeMutablePointer(to: &token) { ptr in
            getsockopt(clientFD, SOL_LOCAL, LOCAL_PEERTOKEN, ptr, &length)
        }
        guard status == 0 else {
            throw PeerAuthenticationError.socketOptionFailed(option: "LOCAL_PEERTOKEN", errno: errno)
        }
        guard length == socklen_t(MemoryLayout<audit_token_t>.size) else {
            throw PeerAuthenticationError.codeSigningRejected("Truncated LOCAL_PEERTOKEN response.")
        }
        return token
    }

    private func copyGuestCode(auditToken: inout audit_token_t) throws -> SecCode {
        let tokenData = withUnsafeBytes(of: &auditToken) { Data($0) }
        let attributes: [String: Any] = [
            kSecGuestAttributeAudit as String: tokenData
        ]

        var guestCode: SecCode?
        let copyStatus = SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, SecCSFlags(), &guestCode)
        guard copyStatus == errSecSuccess, let guestCode else {
            throw PeerAuthenticationError.codeSigningRejected(
                "SecCodeCopyGuestWithAttributes failed with OSStatus \(copyStatus)."
            )
        }
        return guestCode
    }

    private func copyStaticCode(from code: SecCode) throws -> SecStaticCode {
        var staticCode: SecStaticCode?
        let status = SecCodeCopyStaticCode(code, SecCSFlags(), &staticCode)
        guard status == errSecSuccess, let staticCode else {
            throw PeerAuthenticationError.codeSigningRejected(
                "SecCodeCopyStaticCode failed with OSStatus \(status)."
            )
        }
        return staticCode
    }

    private func verifyTeamSignedPeer(
        guestCode: SecCode,
        guestSigningInfo: [String: Any],
        expectedIdentifier: String,
        hostTeamIdentifier: String
    ) throws {
        guard
            let requirement = compiledRequirements[expectedIdentifier]?.requirement
                ?? CodeSigningSupport.makeStrictRequirement(identifier: expectedIdentifier, teamID: hostTeamIdentifier)
        else {
            throw PeerAuthenticationError.codeSigningRejected("Invalid signing identifier or Team ID.")
        }

        let validityStatus = SecCodeCheckValidity(guestCode, SecCSFlags(), requirement)
        guard validityStatus == errSecSuccess else {
            throw PeerAuthenticationError.codeSigningRejected(
                "Peer signature failed strict identifier/team verification (OSStatus \(validityStatus))."
            )
        }

        guard CodeSigningSupport.hasHardenedRuntime(in: guestSigningInfo) else {
            throw PeerAuthenticationError.codeSigningRejected(
                "Peer binary is missing Hardened Runtime (CS_RUNTIME) flag."
            )
        }
    }

    private func verifyAdHocCompanionPeer(
        guestCode: SecCode,
        guestSigningInfo: [String: Any],
        expectedExecutableURL: URL?
    ) throws {
        guard let expectedExecutableURL else {
            throw PeerAuthenticationError.codeSigningRejected(
                "Ad-hoc build requires a verified companion executable path; refusing unauthenticated peer."
            )
        }

        let expectedCDHash = try CodeSigningSupport.cachedAdHocCDHash(for: expectedExecutableURL)

        let peerValidity = SecCodeCheckValidity(guestCode, SecCSFlags(), nil)
        guard peerValidity == errSecSuccess else {
            throw PeerAuthenticationError.codeSigningRejected(
                "Peer live code signature is invalid (OSStatus \(peerValidity))."
            )
        }

        let peerCDHash = try CodeSigningSupport.extractCDHash(from: guestSigningInfo)
        guard Self.constantTimeEqual(peerCDHash, expectedCDHash) else {
            throw PeerAuthenticationError.codeSigningRejected(
                "Peer CDHash does not match expected companion binary."
            )
        }
    }

    static func executablePath(
        for staticCode: SecStaticCode,
        signingInfo: [String: Any]? = nil
    ) -> String? {
        let info = signingInfo ?? CodeSigningSupport.copySigningInformation(from: staticCode)
        if let mainExecutablePath = (info?[kSecCodeInfoMainExecutable as String] as? URL)?.path,
            !mainExecutablePath.isEmpty
        {
            return CallerInspector.canonicalPath(for: mainExecutablePath) ?? mainExecutablePath
        }
        var url: CFURL?
        guard SecCodeCopyPath(staticCode, SecCSFlags(), &url) == errSecSuccess, let url else {
            return nil
        }
        let path = (url as URL).path
        return CallerInspector.canonicalPath(for: path) ?? path
    }

    private static func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count, !lhs.isEmpty else { return false }
        var diff: UInt8 = 0
        for index in 0..<lhs.count {
            diff |= lhs[index] ^ rhs[index]
        }
        return diff == 0
    }

    // XNU audit_token_t layout: val = (auid, euid, egid, ruid, rgid, pid, asid, pidversion)
    private static func auditTokenEUID(_ token: audit_token_t) -> uid_t {
        uid_t(token.val.1)
    }

    private static func auditTokenPID(_ token: audit_token_t) -> Int32 {
        Int32(bitPattern: token.val.5)
    }
}
