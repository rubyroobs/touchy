import Darwin
import Foundation
import Security
import TouchyCore

public enum DaemonLaunchError: Error, LocalizedError, Sendable {
    case launchFailed
    case timedOut(String)

    public var errorDescription: String? {
        switch self {
        case .launchFailed:
            return L10n.CLI.daemonLaunchFailed
        case .timedOut(let detail):
            return L10n.CLI.daemonTimeout(detail: detail)
        }
    }
}

public enum DaemonLauncher {
    private static let allowedHelperNames: Set<String> = [
        AppIdentity.askPassExecutableName,
        AppIdentity.pinentryExecutableName,
    ]
    private static let retryDelays: [TimeInterval] = [0.01, 0.025, 0.05]

    public static func sendRequestWithAutoLaunch(
        _ request: PromptRequest,
        client: AskPassSocketClient,
        socketURL: URL,
        timeoutSeconds: Int
    ) throws -> AskPassIPCResponse {
        try withAutoLaunch {
            try client.send(request, socketURL: socketURL, timeoutSeconds: timeoutSeconds)
        }
    }

    public static func sendPresenceWithAutoLaunch(
        _ request: PromptRequest,
        client: AskPassSocketClient,
        socketURL: URL
    ) throws {
        try withAutoLaunch {
            try client.sendPresenceAndWait(request, socketURL: socketURL)
        }
    }

    private static func withAutoLaunch<T: ~Copyable>(
        operation: () throws -> T
    ) throws -> T {
        do {
            return try operation()
        } catch {
            guard isConnectRetryable(error) else {
                throw error
            }
            guard launchDaemonAppIfPresent() else {
                throw DaemonLaunchError.launchFailed
            }

            let deadline = ContinuousClock.now + .milliseconds(2_500)
            var lastError: any Error = error
            var attempt = 0
            while true {
                do {
                    return try operation()
                } catch let retryError {
                    lastError = retryError
                    guard isConnectRetryable(retryError) else {
                        throw retryError
                    }
                    guard ContinuousClock.now < deadline else {
                        throw DaemonLaunchError.timedOut(lastError.localizedDescription)
                    }
                    let delay = retryDelays[min(attempt, retryDelays.count - 1)]
                    attempt += 1
                    Thread.sleep(forTimeInterval: delay)
                }
            }
        }
    }

    private static func isConnectRetryable(_ error: any Error) -> Bool {
        guard case AskPassSocketClientError.connectFailed(let code) = error else {
            return false
        }
        return code == ENOENT || code == ECONNREFUSED
    }

    private static func launchDaemonAppIfPresent() -> Bool {
        let candidateURL: URL
        let isOwnEnclosing: Bool
        if let enclosing = enclosingAppBundleURL() {
            candidateURL = enclosing
            isOwnEnclosing = true
        } else {
            candidateURL = URL(fileURLWithPath: "/Applications/\(AppIdentity.appName).app")
            isOwnEnclosing = false
        }

        guard verifyDaemonAppBundle(at: candidateURL, isVerifiedEnclosingBundle: isOwnEnclosing) else {
            return false
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        process.arguments = ["-g", "-a", candidateURL.path]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            process.waitUntilExit()
            return process.terminationStatus == 0
        } catch {
            return false
        }
    }

    private static func enclosingAppBundleURL() -> URL? {
        guard let executableURL = AppIdentity.currentCanonicalExecutableURL,
            allowedHelperNames.contains(executableURL.lastPathComponent)
        else {
            return nil
        }
        let macOSDir = executableURL.deletingLastPathComponent()
        guard macOSDir.lastPathComponent == "MacOS" else { return nil }
        let contentsDir = macOSDir.deletingLastPathComponent()
        guard contentsDir.lastPathComponent == "Contents" else { return nil }
        let bundleURL = contentsDir.deletingLastPathComponent()
        guard bundleURL.pathExtension == "app", !bundleURL.lastPathComponent.isEmpty else {
            return nil
        }
        return bundleURL
    }

    private static func verifySafePath(_ path: String, expectedType: mode_t) -> Bool {
        var st = stat()
        guard Darwin.lstat(path, &st) == 0 else { return false }
        guard (st.st_mode & S_IFMT) == expectedType else { return false }
        let currentUID = getuid()
        guard st.st_uid == 0 || st.st_uid == currentUID else { return false }
        guard (st.st_mode & 0o022) == 0 else { return false }
        return true
    }

    private static func verifyDaemonAppBundle(at bundleURL: URL, isVerifiedEnclosingBundle: Bool) -> Bool {
        let contentsURL = bundleURL.appendingPathComponent("Contents", isDirectory: true)
        let macOSURL = contentsURL.appendingPathComponent("MacOS", isDirectory: true)
        let infoPlistURL = contentsURL.appendingPathComponent("Info.plist", isDirectory: false)

        guard verifySafePath(bundleURL.path, expectedType: S_IFDIR),
            verifySafePath(contentsURL.path, expectedType: S_IFDIR),
            verifySafePath(macOSURL.path, expectedType: S_IFDIR),
            verifySafePath(infoPlistURL.path, expectedType: S_IFREG)
        else {
            return false
        }

        guard let plistData = try? Data(contentsOf: infoPlistURL),
            let plistObject = try? PropertyListSerialization.propertyList(from: plistData, options: [], format: nil),
            let plist = plistObject as? [String: Any],
            let bundleIdentifier = plist["CFBundleIdentifier"] as? String,
            bundleIdentifier == AppIdentity.bundleIdentifier
        else {
            return false
        }

        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(bundleURL as CFURL, SecCSFlags(), &staticCode) == errSecSuccess,
            let staticCode
        else {
            return false
        }

        if let selfTeamID = CodeSigningSupport.selfTeamIdentifier {
            guard
                let requirement = CodeSigningSupport.makeStrictRequirement(
                    identifier: AppIdentity.bundleIdentifier,
                    teamID: selfTeamID
                )
            else {
                return false
            }
            guard SecStaticCodeCheckValidity(staticCode, SecCSFlags(), requirement) == errSecSuccess else {
                return false
            }

            guard let signingInfo = CodeSigningSupport.copySigningInformation(from: staticCode),
                CodeSigningSupport.hasHardenedRuntime(in: signingInfo)
            else {
                return false
            }
            return true
        }

        guard SecStaticCodeCheckValidity(staticCode, SecCSFlags(), nil) == errSecSuccess else {
            return false
        }
        guard let signingInfo = CodeSigningSupport.copySigningInformation(from: staticCode),
            let signedIdentifier = signingInfo[kSecCodeInfoIdentifier as String] as? String,
            signedIdentifier == AppIdentity.bundleIdentifier
        else {
            return false
        }

        if isVerifiedEnclosingBundle {
            return true
        }

        let expectedApplicationsPath = "/Applications/\(AppIdentity.appName).app"
        guard let resolvedBundlePath = CallerInspector.canonicalPath(for: bundleURL.path) else {
            return false
        }
        return resolvedBundlePath == expectedApplicationsPath
    }
}
