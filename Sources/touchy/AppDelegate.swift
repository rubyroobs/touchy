import AppKit
import TouchyCore
import os

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private let logger: Logger
    private let cliArguments: [String]
    private var logStreamConfig: LogStreamConfig
    private let statusBar = StatusBarController()
    private let notifier = TouchNotifier()
    private let askPassCoordinator: AskPassCoordinator
    private var runner: LogStreamRunner?
    private var wakeObserver: NSObjectProtocol?

    private var configWarnings: [ConfigWarning]
    private var lastPresentedWarnings: [ConfigWarning] = []
    private var isShowingConfigWarningAlert = false
    private var touchActivity: TouchActivityCoordinator?

    override init() {
        let logger = Logger(
            subsystem: AppIdentity.resolvedBundleIdentifier(),
            category: "AppDelegate"
        )
        self.logger = logger

        let appConfig: AppConfig
        let initialWarnings: [ConfigWarning]
        do {
            let loaded = try AppConfig.load()
            appConfig = loaded.config
            initialWarnings = loaded.warnings
        } catch {
            logger.fault(
                "Failed to load config.toml on startup; starting in fail-closed mode: \(error.localizedDescription, privacy: .public)"
            )
            appConfig = .failClosed
            initialWarnings = []
        }
        self.configWarnings = initialWarnings
        self.cliArguments = Array(CommandLine.arguments.dropFirst())
        self.logStreamConfig = appConfig.logStream
        self.askPassCoordinator = AskPassCoordinator(config: appConfig)
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        AppEditMenu.install()
        notifier.requestAuthorization()

        statusBar.onConfigWarningClick = { [weak self] in
            self?.presentConfigWarningsAlert()
        }
        statusBar.onReloadConfig = { [weak self] in
            guard let self else { return }
            if case .failure(let error) = self.askPassCoordinator.reloadConfig() {
                self.logger.error("Config reload failed: \(error.localizedDescription, privacy: .public)")
                NSSound.beep()
            }
        }
        statusBar.onOpenConfig = { [weak self] in
            self?.openOrCreateConfigFile()
        }
        statusBar.onMenuWillOpen = { [weak self] in
            self?.askPassCoordinator.refreshVaultStatus()
        }

        statusBar.install()
        updateConfigWarnings(configWarnings, presentAlert: !configWarnings.isEmpty)

        let touchActivity = TouchActivityCoordinator { [weak self] state, transitions in
            guard let self else { return }
            self.statusBar.update(state: state)
            if !transitions.isEmpty {
                self.notifier.handle(transitions)
            }
        }
        self.touchActivity = touchActivity

        askPassCoordinator.onPresenceChange = { [weak self] active in
            self?.touchActivity?.updateAskPassPresence(active)
        }
        askPassCoordinator.onVaultStatusChange = { [weak self] status in
            self?.statusBar.updateVaultStatus(status)
        }
        askPassCoordinator.onConfigWarningsChange = { [weak self] warnings in
            self?.updateConfigWarnings(warnings, presentAlert: !warnings.isEmpty)
        }
        askPassCoordinator.onLogStreamConfigChange = { [weak self] newConfig in
            guard let self else { return }
            self.logStreamConfig = newConfig
            self.runner?.updateArguments(newConfig.logStreamArguments(cliArguments: self.cliArguments))
        }
        askPassCoordinator.start()

        let runner = LogStreamRunner(
            arguments: logStreamConfig.logStreamArguments(cliArguments: cliArguments),
            onStateChange: { [weak self] state in
                DispatchQueue.main.async {
                    MainActor.assumeIsolated {
                        self?.touchActivity?.updateLogState(state)
                    }
                }
            }
        )
        self.runner = runner

        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.logger.info("System woke from sleep; restarting log stream")
                self?.runner?.restart()
            }
        }

        runner.start()
    }

    func applicationWillTerminate(_ notification: Notification) {
        if let wakeObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(wakeObserver)
            self.wakeObserver = nil
        }
        askPassCoordinator.stop()
        runner?.stop()
        touchActivity?.invalidate()
        statusBar.invalidate()
        notifier.clearAll()
    }

    private func updateConfigWarnings(_ warnings: [ConfigWarning], presentAlert: Bool) {
        configWarnings = warnings
        statusBar.updateConfigWarnings(warnings)
        if warnings.isEmpty {
            lastPresentedWarnings = []
            notifier.postConfigWarnings([])
            return
        }
        for warning in warnings {
            logger.warning("\(warning.localizedMessage, privacy: .public)")
        }
        if presentAlert && warnings != lastPresentedWarnings {
            lastPresentedWarnings = warnings
            notifier.postConfigWarnings(warnings)
            DispatchQueue.main.async { [weak self] in
                self?.presentConfigWarningsAlert()
            }
        }
    }

    private func presentConfigWarningsAlert() {
        guard !configWarnings.isEmpty, !isShowingConfigWarningAlert else { return }
        isShowingConfigWarningAlert = true
        defer { isShowingConfigWarningAlert = false }

        NSApplication.shared.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = L10n.Config.alertTitle
        alert.informativeText = configWarnings.map(\.localizedMessage).joined(separator: "\n\n")
        alert.addButton(withTitle: L10n.Config.alertFixButton)
        alert.addButton(withTitle: L10n.Config.alertOpenButton)
        alert.addButton(withTitle: L10n.Config.alertIgnoreButton)

        switch alert.runModal() {
        case .alertFirstButtonReturn:
            fixConfigPermissionsAndReload()
        case .alertSecondButtonReturn:
            openOrCreateConfigFile()
        default:
            break
        }
    }

    private func fixConfigPermissionsAndReload() {
        let configURL = AppConfig.defaultConfigURL()
        let dirURL = configURL.deletingLastPathComponent()
        do {
            if FileManager.default.fileExists(atPath: dirURL.path) {
                try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dirURL.path)
            }
            if FileManager.default.fileExists(atPath: configURL.path) {
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: configURL.path)
            }
            _ = askPassCoordinator.reloadConfig()
        } catch {
            logger.error("Failed to fix config permissions: \(error.localizedDescription, privacy: .public)")
            NSSound.beep()
        }
    }

    private func openOrCreateConfigFile() {
        let configURL = AppConfig.defaultConfigURL()
        let dirURL = configURL.deletingLastPathComponent()
        do {
            try FileManager.default.createDirectory(at: dirURL, withIntermediateDirectories: true)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dirURL.path)
            if !FileManager.default.fileExists(atPath: configURL.path) {
                try AppConfig.loadDefaultTOML().write(to: configURL, atomically: true, encoding: .utf8)
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: configURL.path)
            }
            if NSWorkspace.shared.urlForApplication(toOpen: configURL) != nil {
                NSWorkspace.shared.open(configURL)
            } else {
                let process = Process()
                process.executableURL = URL(fileURLWithPath: "/usr/bin/open")
                process.arguments = ["-t", configURL.path]
                try process.run()
            }
        } catch {
            logger.error("Failed to open config file: \(error.localizedDescription, privacy: .public)")
            NSSound.beep()
        }
    }
}
