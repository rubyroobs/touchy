import Foundation

private final class TouchyCoreBundleFinder {}

public enum L10n: Sendable {
    public static let resourceBundle: Bundle = {
        if Bundle.main.path(forResource: "Localizable", ofType: "strings") != nil {
            return .main
        }
        if let appBundle = AppIdentity.enclosingAppBundle(),
            appBundle.path(forResource: "Localizable", ofType: "strings") != nil
        {
            return appBundle
        }
        if let moduleBundle = AppIdentity.safeResourceBundle(
            named: "touchy_TouchyCore",
            finderClass: TouchyCoreBundleFinder.self
        ) {
            if moduleBundle.path(forResource: "Localizable", ofType: "strings") != nil {
                return moduleBundle
            }
            if let catalogURL = moduleBundle.url(forResource: "Localizable", withExtension: "xcstrings"),
                let compiled = compileStringsCatalog(at: catalogURL)
            {
                return compiled
            }
            return moduleBundle
        }
        return AppIdentity.enclosingAppBundle() ?? .main
    }()

    private static func compileStringsCatalog(at catalogURL: URL) -> Bundle? {
        let outputDir = FileManager.default.temporaryDirectory
            .appendingPathComponent(
                "touchy-xcstrings-\(ProcessInfo.processInfo.processIdentifier)-\(UUID().uuidString.prefix(8))",
                isDirectory: true
            )
        do {
            try FileManager.default.createDirectory(at: outputDir, withIntermediateDirectories: true)
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
            process.arguments = [
                "xcstringstool", "compile", catalogURL.path, "--output-directory", outputDir.path,
            ]
            process.standardOutput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice
            try process.run()
            process.waitUntilExit()
            guard process.terminationStatus == 0 else { return nil }
            return Bundle(url: outputDir)
        } catch {
            return nil
        }
    }

    private static func string(_ key: String, default defaultValue: String) -> String {
        NSLocalizedString(key, tableName: "Localizable", bundle: resourceBundle, value: defaultValue, comment: "")
    }

    private static func format(_ key: String, default defaultValue: String, _ args: CVarArg...) -> String {
        let formatString = string(key, default: defaultValue)
        return String(format: formatString, locale: Locale.current, arguments: args)
    }

    public enum Menu: Sendable {
        public static var accessibilityIdle: String {
            L10n.string("menu.accessibility.idle", default: "touchy idle")
        }
        public static var accessibilityWaiting: String {
            L10n.string("menu.accessibility.waiting", default: "touchy waiting for touch")
        }
        public static var cacheEmpty: String {
            L10n.string("menu.cache.empty", default: "No PIN cached")
        }
        public static var cacheDisabled: String {
            L10n.string("menu.cache.disabled", default: "PIN cache disabled")
        }
        public static var cacheUnavailable: String {
            L10n.string("menu.cache.unavailable", default: "PIN cache unavailable")
        }
        public static func cacheSummary(count: Int, remaining: String?) -> String {
            if let remaining {
                return L10n.format(
                    "menu.cache.summary.with_expiry",
                    default: count == 1 ? "PIN cached for %2$@" : "%1$lld PINs cached for %2$@",
                    Int64(count), remaining
                )
            }
            return L10n.format(
                "menu.cache.summary",
                default: count == 1 ? "PIN cached" : "%1$lld PINs cached",
                Int64(count)
            )
        }
        public static func remainingHoursMinutes(hours: Int, minutes: Int) -> String {
            L10n.format("menu.remaining.hours_minutes", default: "%1$lldh %2$lldm", Int64(hours), Int64(minutes))
        }
        public static func remainingHours(_ hours: Int) -> String {
            L10n.format("menu.remaining.hours", default: "%lldh", Int64(hours))
        }
        public static func remainingMinutes(_ minutes: Int) -> String {
            L10n.format("menu.remaining.minutes", default: "%lldm", Int64(minutes))
        }
        public static func remainingSeconds(_ seconds: Int) -> String {
            L10n.format("menu.remaining.seconds", default: "%llds", Int64(seconds))
        }
        public static var actionConfigWarning: String {
            L10n.string("menu.action.config_warning", default: "Config Permissions Warning…")
        }
        public static var actionOpenConfig: String {
            L10n.string("menu.action.open_config", default: "Open config.toml…")
        }
        public static var actionReloadConfig: String {
            L10n.string("menu.action.reload_config", default: "Reload Configuration")
        }
        public static var actionLaunchAtLogin: String {
            L10n.string("menu.action.launch_at_login", default: "Launch at Login")
        }
        public static var actionApproveLaunchAtLogin: String {
            L10n.string("menu.action.approve_launch_at_login", default: "Approve Launch at Login in Settings…")
        }
        public static var actionQuit: String {
            L10n.string("menu.action.quit", default: "Quit touchy")
        }
    }

    public enum Notification: Sendable {
        public static var touchTitle: String {
            L10n.string("notification.touch.title", default: "Touch Security Key")
        }
        public static func touchBody(_ kind: String) -> String {
            L10n.format("notification.touch.body", default: "%@ authentication is waiting for touch", kind)
        }
        public static var configWarningTitle: String {
            L10n.string("notification.config_warning.title", default: "touchy Configuration Warning")
        }
    }

    public enum Config: Sendable {
        public static func warningInsecurePermissions(path: String, mode: String) -> String {
            L10n.format(
                "config.warning.insecure_permissions",
                default:
                    "Config path '%1$@' has loose permissions (%2$@). Run chmod 600 on config.toml (and chmod 700 on its folder) to keep it user-writable only.",
                path, mode
            )
        }
        public static func warningUntrustedOwner(path: String, ownerUID: UInt32) -> String {
            L10n.format(
                "config.warning.untrusted_owner",
                default: "Config path '%1$@' is owned by UID %2$u instead of the current user.",
                path, ownerUID
            )
        }
        public static var alertTitle: String {
            L10n.string("config.warning.alert.title", default: "Configuration Permissions Warning")
        }
        public static var alertFixButton: String {
            L10n.string("config.warning.alert.fix_button", default: "Fix Permissions")
        }
        public static var alertOpenButton: String {
            L10n.string("config.warning.alert.open_button", default: "Open config.toml…")
        }
        public static var alertIgnoreButton: String {
            L10n.string("config.warning.alert.ignore_button", default: "Ignore")
        }
    }

    public enum Prompt: Sendable {
        public static var titleFidoPIN: String {
            L10n.string("prompt.title.fido_pin", default: "Enter Security Key PIN")
        }
        public static func unlockDevice(_ value: String) -> String {
            L10n.format("prompt.title.unlock_device", default: "Unlock %@", value)
        }
        public static func enterDevicePIN(_ value: String) -> String {
            L10n.format("prompt.title.enter_device_pin", default: "Enter PIN for %@", value)
        }
        public static var unnamedDevice: String {
            L10n.string("prompt.device.unnamed", default: "FIDO2 Key")
        }
        public static var titlePassphrase: String {
            L10n.string("prompt.title.passphrase", default: "Enter Passphrase")
        }
        public static var titleChallenge: String {
            L10n.string("prompt.title.challenge", default: "SSH Authentication")
        }
        public static var titleQuestion: String {
            L10n.string("prompt.title.question", default: "SSH Confirmation")
        }
        public static var titleTrustHost: String {
            L10n.string("prompt.title.trust_host", default: "Trust this host?")
        }
        public static var checkFingerprint: String {
            L10n.string(
                "prompt.host.check",
                default: "SSH can’t verify this host’s identity. Check the fingerprint before connecting.")
        }
        public static func fingerprint(_ algorithm: String) -> String {
            L10n.format("prompt.host.fingerprint", default: "%@ fingerprint", algorithm)
        }
        public static var titleConfirm: String {
            L10n.string("prompt.title.confirm", default: "Allow SSH Key Use?")
        }
        public static var titleGPGPassphrase: String {
            L10n.string("prompt.title.gpg_passphrase", default: "Unlock OpenPGP Key")
        }
        public static var titleGPGNewPassphrase: String {
            L10n.string("prompt.title.gpg_new_passphrase", default: "Create Passphrase")
        }
        public static var titleGPGPIN: String {
            L10n.string("prompt.title.gpg_pin", default: "Enter OpenPGP PIN")
        }
        public static var titleGPGConfirm: String {
            L10n.string("prompt.title.gpg_confirm", default: "GnuPG Confirmation")
        }
        public static var titleGPGMessage: String {
            L10n.string("prompt.title.gpg_message", default: "GnuPG Notice")
        }
        public static var unknownCaller: String {
            L10n.string("prompt.caller.unknown", default: "Unknown caller")
        }
        public static var unknownCallerAdvice: String {
            L10n.string("prompt.caller.unknown_advice", default: "Cancel if you didn’t start this request.")
        }
        public static var unrecognizedCaller: String {
            L10n.string("prompt.caller.unrecognized", default: "Unrecognized caller")
        }
        public static var deviceLabel: String {
            L10n.string("prompt.device.label", default: "Verify PIN with")
        }
        public static var probeUnavailable: String {
            L10n.string("prompt.device.probe_unavailable", default: "Can’t check this PIN")
        }
        public static func probeExplanation(_ value: String) -> String {
            L10n.format(
                "prompt.device.probe_explanation",
                default: "touchy will send the PIN to %@ without verifying or remembering it.", value)
        }
        public static var lastRetryWarning: String {
            L10n.string("prompt.warning.last_retry", default: "One more incorrect entry will lock the FIDO2 PIN.")
        }
        public static var lastAttempt: String {
            L10n.string("prompt.warning.last_attempt", default: "One attempt left.")
        }
        public static var incorrectLastAttempt: String {
            L10n.string("prompt.warning.incorrect_last_attempt", default: "Incorrect PIN. One attempt left.")
        }
        public static var locked: String {
            L10n.string("prompt.warning.locked", default: "PIN locked")
        }
        public static var entryUnavailable: String {
            L10n.string("prompt.warning.entry_unavailable", default: "Entry unavailable")
        }
        public static var retryRequest: String {
            L10n.string("prompt.warning.retry_request", default: "Cancel this request and try again.")
        }
        public static var inactive: String {
            L10n.string("prompt.warning.inactive", default: "Select this window to resume.")
        }
        public static var confirmDefaultMessage: String {
            L10n.string("prompt.confirm.default_message", default: "Allow this SSH operation?")
        }
        public static var gpgConfirmDefaultMessage: String {
            L10n.string("prompt.confirm.gpg_default_message", default: "Allow this GnuPG operation?")
        }
        public static func expires(_ value: String) -> String {
            L10n.format("prompt.confirm.expires", default: "Expires in %@", value)
        }
        public static var details: String {
            L10n.string("prompt.details.label", default: "Details")
        }
        public static var device: String {
            L10n.string("prompt.details.device", default: "Device")
        }
        public static var deviceID: String {
            L10n.string("prompt.details.device_id", default: "Device ID")
        }
        public static var attempts: String {
            L10n.string("prompt.details.attempts", default: "Attempts left")
        }
        public static var chain: String {
            L10n.string("prompt.details.chain", default: "Process chain")
        }
        public static var executable: String {
            L10n.string("prompt.details.executable", default: "Executable")
        }
        public static var request: String {
            L10n.string("prompt.details.request", default: "SSH prompt")
        }
        public static var gpgRequest: String {
            L10n.string("prompt.details.gpg_request", default: "GnuPG prompt")
        }
        public static var unavailable: String {
            L10n.string("prompt.details.unavailable", default: "Unavailable")
        }
        public static var placeholderFidoPIN: String {
            L10n.string("prompt.placeholder.fido_pin", default: "PIN")
        }
        public static var placeholderPassphrase: String {
            L10n.string("prompt.placeholder.passphrase", default: "Passphrase")
        }
        public static var placeholderResponse: String {
            L10n.string("prompt.placeholder.response", default: "Response")
        }
        public static var placeholderRepeat: String {
            L10n.string("prompt.placeholder.repeat", default: "Repeat passphrase")
        }
        public static var repeatMismatch: String {
            L10n.string("prompt.error.repeat_mismatch", default: "Passphrases do not match.")
        }
        public static var buttonCancel: String {
            L10n.string("prompt.button.cancel", default: "Cancel")
        }
        public static var buttonClose: String {
            L10n.string("prompt.button.close", default: "Close")
        }
        public static var buttonVerifying: String {
            L10n.string("prompt.button.verifying", default: "Verifying…")
        }
        public static var buttonUnlock: String {
            L10n.string("prompt.button.unlock", default: "Unlock")
        }
        public static var buttonContinue: String {
            L10n.string("prompt.button.continue", default: "Continue")
        }
        public static var buttonAllow: String {
            L10n.string("prompt.button.allow", default: "Allow Once")
        }
        public static var buttonYes: String {
            L10n.string("prompt.button.yes", default: "Yes")
        }
        public static var buttonNo: String {
            L10n.string("prompt.button.no", default: "No")
        }
        public static var buttonOK: String {
            L10n.string("prompt.button.ok", default: "OK")
        }
        public static func retriesLeft(_ retries: Int) -> String {
            L10n.format("prompt.retries", default: "%lld attempts left", Int64(retries))
        }
        public static func cacheRemember(_ duration: String, requireTouchID: Bool = false) -> String {
            if requireTouchID {
                return L10n.format(
                    "prompt.cache.remember_format", default: "Remember for %@ and verify each use", duration)
            }
            return L10n.format(
                "prompt.cache.remember_no_auth_format", default: "Remember for %@ or until unplugged", duration)
        }
    }

    public enum Auth: Sendable {
        public static var cachedPinReason: String {
            L10n.string("auth.reason.cached_pin", default: "Allow this request to receive your cached security key PIN")
        }
        public static var confirmDefaultReason: String {
            L10n.string("auth.reason.confirm_default", default: "Confirm SSH key usage")
        }
    }

    public enum Verify: Sendable {
        public static func invalidLength(min: Int, max: Int) -> String {
            L10n.format(
                "verify.error.invalid_length",
                default: "PIN must be between %1$lld and %2$lld characters.",
                Int64(min), Int64(max)
            )
        }
        public static func invalidPin(remaining: Int?) -> String {
            if let remaining {
                return L10n.format(
                    "verify.error.invalid_pin.remaining",
                    default: "Incorrect PIN. %lld attempts remaining.",
                    Int64(remaining)
                )
            }
            return L10n.string("verify.error.invalid_pin.generic", default: "Incorrect PIN. Try again.")
        }
        public static var pinAuthBlocked: String {
            L10n.string(
                "verify.error.pin_auth_blocked",
                default: "Too many wrong attempts. Unplug and replug your security key, then try again."
            )
        }
        public static var pinBlocked: String {
            L10n.string(
                "verify.error.pin_blocked",
                default: "Security key FIDO2 PIN is locked and must be reset."
            )
        }
    }

    public enum Confirm: Sendable {
        public static var deniedByConfig: String {
            L10n.string(
                "confirm.denied.by_config",
                default: "Denied by confirmation.default_action = \"deny\" in config.toml."
            )
        }
        public static var deniedTimeout: String {
            L10n.string("confirm.denied.timeout", default: "Confirmation prompt timed out.")
        }
    }

    public enum IPC: Sendable {
        public static var shuttingDown: String {
            L10n.string("ipc.error.shutting_down", default: "Daemon shutting down.")
        }
    }

    public enum CLI: Sendable {
        public static var stdoutWriteFailed: String {
            L10n.string("cli.error.stdout_write_failed", default: "Failed to write response to stdout.")
        }
        public static var daemonLaunchFailed: String {
            L10n.string(
                "cli.error.daemon_launch_failed",
                default: "touchy.app is not running and could not be launched automatically."
            )
        }
        public static func daemonTimeout(detail: String) -> String {
            L10n.format("cli.error.daemon_timeout", default: "Timed out waiting for touchy.app: %@", detail)
        }
    }
}
