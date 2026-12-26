import Darwin
import Foundation
import MachO

private final class TouchyCoreBundleFinder {}

public enum ProcessSupport: Sendable {
    public static func disableCoreDumps() {
        var limit = rlimit(rlim_cur: 0, rlim_max: 0)
        _ = setrlimit(RLIMIT_CORE, &limit)
    }

    public static func writeAll(_ buffer: UnsafeRawBufferPointer, to fd: Int32) -> Int32? {
        guard let base = buffer.baseAddress, !buffer.isEmpty else {
            return nil
        }
        var written = 0
        while written < buffer.count {
            let count = Darwin.write(fd, base.advanced(by: written), buffer.count - written)
            if count > 0 {
                written += count
            } else if count < 0 {
                let code = errno
                if code == EINTR {
                    continue
                }
                return code
            } else {
                return EPIPE
            }
        }
        return nil
    }

    @discardableResult
    public static func writeString(_ text: String, to fd: Int32) -> Int32? {
        var copy = text
        return copy.withUTF8 { utf8 in
            writeAll(UnsafeRawBufferPointer(utf8), to: fd)
        }
    }
}

public enum AppIdentity: Sendable {
    public static let appName = "touchy"
    public static let askPassExecutableName = "touchy-askpass"
    public static let pinentryExecutableName = "touchy-pinentry"
    public static let bundleIdentifier = "sh.ruby.touchy"
    public static let configDirectoryName = "touchy"
    public static let socketFileName = "askpass.sock"

    public static let currentCanonicalExecutableURL: URL? = {
        var bufferSize: UInt32 = 0
        _ = _NSGetExecutablePath(nil, &bufferSize)
        guard bufferSize > 0 else { return nil }
        var buffer = [CChar](repeating: 0, count: Int(bufferSize))
        guard _NSGetExecutablePath(&buffer, &bufferSize) == 0 else { return nil }
        let rawPath = buffer.withUnsafeBufferPointer { ptr -> String in
            guard let base = ptr.baseAddress else { return "" }
            return String(cString: base)
        }
        guard !rawPath.isEmpty, let resolved = Darwin.realpath(rawPath, nil) else {
            return nil
        }
        defer { Darwin.free(resolved) }
        return URL(fileURLWithPath: String(cString: resolved))
    }()

    private static let cachedMainEnclosingAppBundle: Bundle? = resolveEnclosingAppBundle(fallback: .main)

    public static func resolvedBundleIdentifier(bundle: Bundle = .main) -> String {
        if let id = bundle.bundleIdentifier, !id.isEmpty {
            return id
        }
        if bundle == .main,
            let appID = enclosingAppBundle()?.bundleIdentifier,
            !appID.isEmpty
        {
            return appID
        }
        return bundleIdentifier
    }

    public static func isAppBundle(_ bundle: Bundle = .main) -> Bool {
        bundle.bundleURL.pathExtension == "app" && bundle.bundleIdentifier != nil
    }

    public static func enclosingAppBundle(fallback: Bundle = .main) -> Bundle? {
        if fallback == .main {
            return cachedMainEnclosingAppBundle
        }
        return resolveEnclosingAppBundle(fallback: fallback)
    }

    public static func coreResourceURL(forResource name: String, withExtension ext: String) -> URL? {
        if let url = Bundle.main.url(forResource: name, withExtension: ext) {
            return url
        }
        if let appBundle = enclosingAppBundle(), appBundle != .main,
            let url = appBundle.url(forResource: name, withExtension: ext)
        {
            return url
        }
        if let moduleBundle = safeResourceBundle(
            named: "touchy_TouchyCore",
            finderClass: TouchyCoreBundleFinder.self
        ) {
            return moduleBundle.url(forResource: name, withExtension: ext)
        }
        return nil
    }

    public static func safeResourceBundle(named bundleName: String, finderClass: AnyClass) -> Bundle? {
        let filename = "\(bundleName).bundle"
        #if DEBUG
            if let override = ProcessInfo.processInfo.environment["PACKAGE_RESOURCE_BUNDLE_PATH"] {
                let overrideURL = URL(fileURLWithPath: override)
                if overrideURL.pathExtension == "bundle", let direct = Bundle(url: overrideURL) {
                    return direct
                }
                if let bundle = Bundle(url: overrideURL.appendingPathComponent(filename)) {
                    return bundle
                }
            }
        #endif

        let finderBundle = Bundle(for: finderClass)
        let rootProviders: [() -> URL?] = [
            { Bundle.main.resourceURL },
            { enclosingAppBundle()?.resourceURL },
            { finderBundle.resourceURL },
            { finderBundle.bundleURL },
            { finderBundle.bundleURL.deletingLastPathComponent() },
            { Bundle.main.bundleURL },
            { currentCanonicalExecutableURL?.deletingLastPathComponent() },
        ]
        for provider in rootProviders {
            if let root = provider(),
                let bundle = Bundle(url: root.appendingPathComponent(filename))
            {
                return bundle
            }
        }
        return nil
    }

    private static func resolveEnclosingAppBundle(fallback: Bundle) -> Bundle? {
        if isAppBundle(fallback) {
            return fallback
        }
        guard let executableURL = currentCanonicalExecutableURL else {
            return nil
        }
        let macOSDir = executableURL.deletingLastPathComponent()
        guard macOSDir.lastPathComponent == "MacOS" else { return nil }
        let contentsDir = macOSDir.deletingLastPathComponent()
        guard contentsDir.lastPathComponent == "Contents" else { return nil }
        let bundleURL = contentsDir.deletingLastPathComponent()
        guard bundleURL.pathExtension == "app",
            let appBundle = Bundle(url: bundleURL),
            appBundle.bundleIdentifier != nil
        else {
            return nil
        }
        return appBundle
    }
}
