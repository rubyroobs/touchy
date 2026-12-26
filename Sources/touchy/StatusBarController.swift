import AppKit
import ServiceManagement
import TouchyCore
import TouchyPINVault
import os

@MainActor
final class StatusBarController: NSObject, NSMenuDelegate {
    private let logger = Logger(
        subsystem: AppIdentity.resolvedBundleIdentifier(),
        category: "StatusBarController"
    )
    private let idleImage = TwinIcon.idle
    private let cacheStatusMenuItem: NSMenuItem
    private let configWarningItem: NSMenuItem
    private let openConfigItem: NSMenuItem
    private let reloadConfigItem: NSMenuItem
    private let launchAtLoginItem: NSMenuItem
    private let menu: NSMenu
    private let isBundled: Bool

    private var statusItem: NSStatusItem?
    private var twinkleTimer: Timer?
    private var isWaiting = false
    private var lastVaultStatus: VaultStatus?

    var onConfigWarningClick: (() -> Void)?
    var onOpenConfig: (() -> Void)?
    var onReloadConfig: (() -> Void)?
    var onMenuWillOpen: (() -> Void)?

    override init() {
        self.isBundled = AppIdentity.isAppBundle()

        self.cacheStatusMenuItem = NSMenuItem(title: L10n.Menu.cacheEmpty, action: nil, keyEquivalent: "")
        self.cacheStatusMenuItem.isEnabled = false

        self.configWarningItem = NSMenuItem(title: L10n.Menu.actionConfigWarning, action: nil, keyEquivalent: "")
        self.configWarningItem.image = NSImage(
            systemSymbolName: "exclamationmark.triangle.fill",
            accessibilityDescription: nil
        )
        self.configWarningItem.isHidden = true

        self.openConfigItem = NSMenuItem(title: L10n.Menu.actionOpenConfig, action: nil, keyEquivalent: ",")
        self.reloadConfigItem = NSMenuItem(title: L10n.Menu.actionReloadConfig, action: nil, keyEquivalent: "r")
        self.launchAtLoginItem = NSMenuItem(title: L10n.Menu.actionLaunchAtLogin, action: nil, keyEquivalent: "")

        self.menu = NSMenu()
        self.menu.autoenablesItems = false

        super.init()

        configWarningItem.target = self
        configWarningItem.action = #selector(configWarningClicked(_:))

        openConfigItem.target = self
        openConfigItem.action = #selector(openConfigClicked(_:))

        reloadConfigItem.target = self
        reloadConfigItem.action = #selector(reloadConfigClicked(_:))

        launchAtLoginItem.target = self
        launchAtLoginItem.action = #selector(toggleLaunchAtLogin(_:))

        let quitItem = NSMenuItem(
            title: L10n.Menu.actionQuit,
            action: #selector(NSApplication.terminate(_:)),
            keyEquivalent: "q"
        )
        quitItem.target = NSApplication.shared

        menu.delegate = self
        menu.addItem(cacheStatusMenuItem)
        menu.addItem(.separator())
        menu.addItem(configWarningItem)
        menu.addItem(openConfigItem)
        menu.addItem(reloadConfigItem)
        menu.addItem(launchAtLoginItem)
        menu.addItem(.separator())
        menu.addItem(quitItem)
    }

    func install() {
        guard statusItem == nil else { return }
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        item.button?.image = idleImage
        item.button?.setAccessibilityLabel(L10n.Menu.accessibilityIdle)
        item.button?.contentTintColor = nil
        item.button?.toolTip = AppIdentity.appName
        item.menu = menu
        statusItem = item
        NSWorkspace.shared.notificationCenter.addObserver(
            self, selector: #selector(motionPreferenceChanged(_:)),
            name: NSWorkspace.accessibilityDisplayOptionsDidChangeNotification, object: nil)
    }

    func update(state: TouchState) {
        if state.isWaiting {
            startWaitingIndicator()
        } else {
            stopWaitingIndicator()
        }
    }

    func updateConfigWarnings(_ warnings: [ConfigWarning]) {
        configWarningItem.isHidden = warnings.isEmpty
        configWarningItem.toolTip = warnings.map(\.localizedMessage).joined(separator: "\n")
    }

    func updateVaultStatus(_ status: VaultStatus) {
        lastVaultStatus = status
        renderVaultStatus(status)
    }

    private func renderVaultStatus(_ status: VaultStatus) {
        switch status.state {
        case .unavailable:
            cacheStatusMenuItem.title = L10n.Menu.cacheUnavailable
        case .disabled:
            cacheStatusMenuItem.title = L10n.Menu.cacheDisabled
        case .empty:
            cacheStatusMenuItem.title = L10n.Menu.cacheEmpty
        case .active:
            let formattedRemaining: String?
            if let expiry = status.soonestExpiry {
                let remaining = ContinuousClock.now.duration(to: expiry)
                let seconds = max(0, Int(remaining.components.seconds))
                formattedRemaining = Self.formatRemaining(seconds: seconds)
            } else {
                formattedRemaining = nil
            }

            cacheStatusMenuItem.title = L10n.Menu.cacheSummary(
                count: status.cachedCount,
                remaining: formattedRemaining
            )
        }
    }

    func invalidate() {
        NSWorkspace.shared.notificationCenter.removeObserver(self)
        stopWaitingIndicator()
    }

    func menuWillOpen(_ menu: NSMenu) {
        refreshLaunchAtLoginItem()
        if let lastVaultStatus {
            renderVaultStatus(lastVaultStatus)
        }
        onMenuWillOpen?()
    }

    @objc private func configWarningClicked(_ sender: NSMenuItem) {
        onConfigWarningClick?()
    }

    @objc private func openConfigClicked(_ sender: NSMenuItem) {
        onOpenConfig?()
    }

    @objc private func reloadConfigClicked(_ sender: NSMenuItem) {
        onReloadConfig?()
    }

    @objc private func toggleLaunchAtLogin(_ sender: NSMenuItem) {
        guard isBundled else { return }
        do {
            switch SMAppService.mainApp.status {
            case .enabled:
                try SMAppService.mainApp.unregister()
            case .requiresApproval:
                SMAppService.openSystemSettingsLoginItems()
            default:
                try SMAppService.mainApp.register()
            }
        } catch {
            logger.error("SMAppService toggle failed: \(error.localizedDescription, privacy: .public)")
            NSSound.beep()
        }
        refreshLaunchAtLoginItem()
    }

    private func refreshLaunchAtLoginItem() {
        guard isBundled else {
            launchAtLoginItem.title = L10n.Menu.actionLaunchAtLogin
            launchAtLoginItem.state = .off
            launchAtLoginItem.isEnabled = false
            return
        }
        launchAtLoginItem.isEnabled = true
        switch SMAppService.mainApp.status {
        case .enabled:
            launchAtLoginItem.title = L10n.Menu.actionLaunchAtLogin
            launchAtLoginItem.state = .on
        case .requiresApproval:
            launchAtLoginItem.title = L10n.Menu.actionApproveLaunchAtLogin
            launchAtLoginItem.state = .mixed
        default:
            launchAtLoginItem.title = L10n.Menu.actionLaunchAtLogin
            launchAtLoginItem.state = .off
        }
    }

    @objc private func motionPreferenceChanged(_ notification: Notification) {
        if isWaiting { startWaitingIndicator() }
    }

    private func startWaitingIndicator() {
        isWaiting = true
        statusItem?.button?.setAccessibilityLabel(L10n.Menu.accessibilityWaiting)
        if NSWorkspace.shared.accessibilityDisplayShouldReduceMotion || TwinIcon.frames.isEmpty {
            twinkleTimer?.invalidate()
            twinkleTimer = nil
            statusItem?.button?.image = idleImage
            statusItem?.button?.contentTintColor = .systemGreen
            return
        }

        guard twinkleTimer == nil else { return }
        statusItem?.button?.contentTintColor = nil
        let start = ProcessInfo.processInfo.systemUptime
        let timer = Timer(timeInterval: TwinIcon.frameInterval, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated {
                let frames = TwinIcon.frames
                guard !frames.isEmpty else { return }
                let elapsed = ProcessInfo.processInfo.systemUptime - start
                let index = Int((elapsed / TwinIcon.frameInterval).rounded()) % frames.count
                let next = frames[index]
                if let button = self?.statusItem?.button, button.image !== next {
                    button.image = next
                }
            }
        }
        timer.tolerance = 0.004
        RunLoop.main.add(timer, forMode: .common)
        twinkleTimer = timer
    }

    private func stopWaitingIndicator() {
        isWaiting = false
        twinkleTimer?.invalidate()
        twinkleTimer = nil
        statusItem?.button?.image = idleImage
        statusItem?.button?.contentTintColor = nil
        statusItem?.button?.setAccessibilityLabel(L10n.Menu.accessibilityIdle)
    }

    private static func formatRemaining(seconds: Int) -> String {
        if seconds >= 3_600 {
            let hours = seconds / 3_600
            let mins = (seconds % 3_600) / 60
            return mins > 0
                ? L10n.Menu.remainingHoursMinutes(hours: hours, minutes: mins) : L10n.Menu.remainingHours(hours)
        }
        if seconds >= 60 {
            let mins = (seconds + 59) / 60
            if mins >= 60 {
                return L10n.Menu.remainingHours(mins / 60)
            }
            return L10n.Menu.remainingMinutes(mins)
        }
        return L10n.Menu.remainingSeconds(max(1, seconds))
    }
}
