import Darwin
import Foundation
import TouchyCore

public enum AskPassSocketPathError: Error, Equatable, LocalizedError, Sendable {
    case insecureDirectoryPermissions(path: String, mode: UInt16)
    case untrustedDirectoryOwner(path: String, ownerUID: UInt32)
    case notADirectory(path: String)
    case pathTooLong(path: String, byteCount: Int, limit: Int)
    case ioFailure(path: String, reason: String)

    public var errorDescription: String? {
        switch self {
        case .insecureDirectoryPermissions(let path, let mode):
            return
                "Socket directory '\(path)' has insecure permissions (\(String(format: "%04o", mode))); expected 0700."
        case .untrustedDirectoryOwner(let path, let ownerUID):
            return "Socket directory '\(path)' is owned by UID \(ownerUID) instead of the current user."
        case .notADirectory(let path):
            return "Socket directory path '\(path)' is not a directory."
        case .pathTooLong(let path, let byteCount, let limit):
            return "Unix socket path '\(path)' is \(byteCount) bytes; must be strictly less than \(limit) bytes."
        case .ioFailure(let path, let reason):
            return "Failed to prepare socket directory '\(path)': \(reason)"
        }
    }
}

public enum AskPassSocketPath {
    public static let maxUnixSocketPathBytes = 104

    public static func defaultSocketURL(runtimeRoot: URL? = nil) throws -> URL {
        let uid = getuid()
        let directoryName = "\(AppIdentity.configDirectoryName)-\(uid)"
        let chosenDirURL: URL
        let chosenParentURL: URL

        if let runtimeRoot {
            chosenParentURL = runtimeRoot
            chosenDirURL = runtimeRoot.appendingPathComponent(directoryName, isDirectory: true)
        } else {
            let perUserTempRoot = FileManager.default.temporaryDirectory
            let tempDirURL = perUserTempRoot.appendingPathComponent(directoryName, isDirectory: true)
            let tempSocketURL = tempDirURL.appendingPathComponent(AppIdentity.socketFileName, isDirectory: false)
            let isSharedTmp =
                tempSocketURL.path.hasPrefix("/tmp/") || tempSocketURL.path.hasPrefix("/private/tmp/")

            if !isSharedTmp && tempSocketURL.path.utf8.count < maxUnixSocketPathBytes {
                chosenParentURL = perUserTempRoot
                chosenDirURL = tempDirURL
            } else {
                let cachesRoot = FileManager.default.homeDirectoryForCurrentUser
                    .appendingPathComponent("Library", isDirectory: true)
                    .appendingPathComponent("Caches", isDirectory: true)
                chosenParentURL = cachesRoot
                chosenDirURL = cachesRoot.appendingPathComponent(AppIdentity.configDirectoryName, isDirectory: true)
            }
        }

        let socketURL = chosenDirURL.appendingPathComponent(AppIdentity.socketFileName, isDirectory: false)
        let byteCount = socketURL.path.utf8.count
        guard byteCount < maxUnixSocketPathBytes else {
            throw AskPassSocketPathError.pathTooLong(
                path: socketURL.path,
                byteCount: byteCount,
                limit: maxUnixSocketPathBytes
            )
        }

        try createDirectoryIfNeeded(at: chosenDirURL, parent: chosenParentURL)
        try verifySecureDirectory(at: chosenDirURL.path, expectedUID: uid)

        return socketURL
    }

    private static func createDirectoryIfNeeded(at dirURL: URL, parent: URL) throws {
        let dirPath = dirURL.path
        if mkdir(dirPath, 0o700) == 0 {
            return
        }
        let firstError = errno
        if firstError == EEXIST {
            return
        }
        if firstError == ENOENT {
            do {
                try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
            } catch {
                throw AskPassSocketPathError.ioFailure(path: parent.path, reason: error.localizedDescription)
            }
            if mkdir(dirPath, 0o700) == 0 || errno == EEXIST {
                return
            }
            throw AskPassSocketPathError.ioFailure(path: dirPath, reason: String(cString: strerror(errno)))
        }
        throw AskPassSocketPathError.ioFailure(path: dirPath, reason: String(cString: strerror(firstError)))
    }

    private static func verifySecureDirectory(at path: String, expectedUID: uid_t) throws {
        var statBuf = stat()
        guard lstat(path, &statBuf) == 0 else {
            throw AskPassSocketPathError.ioFailure(path: path, reason: String(cString: strerror(errno)))
        }
        guard (statBuf.st_mode & S_IFMT) == S_IFDIR else {
            throw AskPassSocketPathError.notADirectory(path: path)
        }
        guard statBuf.st_uid == expectedUID else {
            throw AskPassSocketPathError.untrustedDirectoryOwner(path: path, ownerUID: statBuf.st_uid)
        }
        let permissions = statBuf.st_mode & 0o777
        guard (permissions & 0o077) == 0 else {
            throw AskPassSocketPathError.insecureDirectoryPermissions(path: path, mode: permissions)
        }
    }
}
