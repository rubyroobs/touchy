import Foundation
import TouchyCore
import UserNotifications
import os

@MainActor
struct NotificationSink {
    let requestAuthorization: (UNAuthorizationOptions, @escaping @Sendable (Bool, (any Error)?) -> Void) -> Void
    let add: (UNNotificationRequest, (@Sendable ((any Error)?) -> Void)?) -> Void
    let removePending: ([String]) -> Void
    let removeDelivered: ([String]) -> Void
    let removeAllPending: () -> Void
    let removeAllDelivered: () -> Void

    static func system(_ center: UNUserNotificationCenter) -> NotificationSink {
        NotificationSink(
            requestAuthorization: { options, completion in
                center.requestAuthorization(options: options, completionHandler: completion)
            },
            add: { request, completion in
                center.add(request, withCompletionHandler: completion)
            },
            removePending: { ids in
                center.removePendingNotificationRequests(withIdentifiers: ids)
            },
            removeDelivered: { ids in
                center.removeDeliveredNotifications(withIdentifiers: ids)
            },
            removeAllPending: {
                center.removeAllPendingNotificationRequests()
            },
            removeAllDelivered: {
                center.removeAllDeliveredNotifications()
            }
        )
    }
}

@MainActor
final class TouchNotifier: NSObject, UNUserNotificationCenterDelegate {
    private let logger = Logger(
        subsystem: AppIdentity.resolvedBundleIdentifier(),
        category: "TouchNotifier"
    )
    private let sink: NotificationSink?
    private let bundleID: String?
    private var activeNotificationIDs: [TouchKind: String] = [:]

    init(bundle: Bundle = .main) {
        if AppIdentity.isAppBundle(bundle), let identifier = bundle.bundleIdentifier {
            let liveCenter = UNUserNotificationCenter.current()
            self.sink = .system(liveCenter)
            self.bundleID = identifier
            super.init()
            liveCenter.delegate = self
        } else {
            self.sink = nil
            self.bundleID = nil
            super.init()
        }
    }

    init(sink: NotificationSink, bundleID: String) {
        self.sink = sink
        self.bundleID = bundleID
        super.init()
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        [.banner, .sound]
    }

    func requestAuthorization() {
        let logger = self.logger
        sink?.requestAuthorization([.alert, .sound]) { granted, error in
            if let error {
                logger.error("Notification authorization failed: \(error.localizedDescription, privacy: .public)")
            } else if !granted {
                logger.info("User declined notification authorization")
            }
        }
    }

    func handle(_ transitions: [TouchTransition]) {
        guard let sink, let bundleID else { return }

        for transition in transitions {
            switch transition {
            case .began(let kind):
                if let staleID = activeNotificationIDs[kind] {
                    sink.removePending([staleID])
                    sink.removeDelivered([staleID])
                }
                let id = "\(bundleID).touch.\(kind.rawValue).\(UUID().uuidString)"
                activeNotificationIDs[kind] = id

                let content = UNMutableNotificationContent()
                content.title = L10n.Notification.touchTitle
                content.body = L10n.Notification.touchBody(kind.rawValue)
                content.sound = .default
                let request = UNNotificationRequest(
                    identifier: id,
                    content: content,
                    trigger: nil
                )
                let logger = self.logger
                sink.add(request) { error in
                    if let error {
                        logger.error("Failed to deliver notification: \(error.localizedDescription, privacy: .public)")
                    }
                }
            case .ended(let kind):
                guard let id = activeNotificationIDs.removeValue(forKey: kind) else { continue }
                sink.removePending([id])
                sink.removeDelivered([id])
            }
        }
    }

    func postConfigWarnings(_ warnings: [ConfigWarning]) {
        guard let sink, let bundleID else { return }
        let warningID = configWarningNotificationID(bundleID: bundleID)
        guard !warnings.isEmpty else {
            sink.removePending([warningID])
            sink.removeDelivered([warningID])
            return
        }
        let content = UNMutableNotificationContent()
        content.title = L10n.Notification.configWarningTitle
        content.body = warnings.map(\.localizedMessage).joined(separator: " ")
        let request = UNNotificationRequest(
            identifier: warningID,
            content: content,
            trigger: nil
        )
        let logger = self.logger
        sink.add(request) { error in
            if let error {
                logger.error(
                    "Failed to deliver config warning notification: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    func clearAll() {
        guard let sink, let bundleID else { return }
        var ids = Array(activeNotificationIDs.values)
        activeNotificationIDs.removeAll()
        ids.append(configWarningNotificationID(bundleID: bundleID))
        sink.removePending(ids)
        sink.removeDelivered(ids)
        sink.removeAllPending()
        sink.removeAllDelivered()
    }

    private func configWarningNotificationID(bundleID: String) -> String {
        "\(bundleID).config.warning"
    }
}

@MainActor
final class TouchActivityCoordinator {
    static let defaultFidoLogOnsetDelay: Duration = .milliseconds(200)

    private let fidoLogOnsetDelay: Duration
    private let onChange: @MainActor (TouchState, [TouchTransition]) -> Void

    private var logTouchKinds: Set<TouchKind> = []
    private var askPassPresenceActive = false
    private var debouncedLogFidoActive = false
    private var pendingFidoOnsetTask: Task<Void, Never>?
    private(set) var presentedKinds: Set<TouchKind> = []
    var hasPendingFidoOnset: Bool { pendingFidoOnsetTask != nil }

    init(
        fidoLogOnsetDelay: Duration = TouchActivityCoordinator.defaultFidoLogOnsetDelay,
        onChange: @escaping @MainActor (TouchState, [TouchTransition]) -> Void
    ) {
        self.fidoLogOnsetDelay = fidoLogOnsetDelay
        self.onChange = onChange
    }

    func updateLogState(_ state: TouchState) {
        logTouchKinds = state.active

        if state.active.contains(.fido2) {
            if !debouncedLogFidoActive && pendingFidoOnsetTask == nil {
                let delay = fidoLogOnsetDelay
                pendingFidoOnsetTask = Task { @MainActor [weak self] in
                    try? await Task.sleep(for: delay, clock: .continuous)
                    guard !Task.isCancelled, let self, self.logTouchKinds.contains(.fido2) else { return }
                    self.pendingFidoOnsetTask = nil
                    self.debouncedLogFidoActive = true
                    self.recomputePresented()
                }
            }
        } else {
            pendingFidoOnsetTask?.cancel()
            pendingFidoOnsetTask = nil
            debouncedLogFidoActive = false
        }

        recomputePresented()
    }

    func updateAskPassPresence(_ active: Bool) {
        askPassPresenceActive = active
        recomputePresented()
    }

    func invalidate() {
        pendingFidoOnsetTask?.cancel()
        pendingFidoOnsetTask = nil
    }

    private func recomputePresented() {
        var combined: Set<TouchKind> = []
        if logTouchKinds.contains(.openPGP) {
            combined.insert(.openPGP)
        }
        if askPassPresenceActive || debouncedLogFidoActive {
            combined.insert(.fido2)
        }

        let previous = presentedKinds
        guard combined != previous else { return }
        presentedKinds = combined

        var effectiveTransitions: [TouchTransition] = []
        for kind in TouchKind.allCases {
            let wasActive = previous.contains(kind)
            let isActive = combined.contains(kind)
            if !wasActive && isActive {
                effectiveTransitions.append(.began(kind))
            } else if wasActive && !isActive {
                effectiveTransitions.append(.ended(kind))
            }
        }

        onChange(TouchState(active: combined), effectiveTransitions)
    }
}
