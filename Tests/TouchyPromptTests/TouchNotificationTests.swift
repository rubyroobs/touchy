import Foundation
import Testing
import TouchyCore
import UserNotifications

@testable import touchy

@MainActor
@Suite("Touch notifications and debounce")
struct TouchNotificationTests {
    @MainActor
    private final class RecordedNotificationSink {
        var addedIDs: [String] = []
        var removedPendingIDs: [[String]] = []
        var removedDeliveredIDs: [[String]] = []
        var clearedAllCount = 0

        var sink: NotificationSink {
            NotificationSink(
                requestAuthorization: { _, completion in
                    completion(true, nil)
                },
                add: { [weak self] request, completion in
                    self?.addedIDs.append(request.identifier)
                    completion?(nil)
                },
                removePending: { [weak self] ids in
                    self?.removedPendingIDs.append(ids)
                },
                removeDelivered: { [weak self] ids in
                    self?.removedDeliveredIDs.append(ids)
                },
                removeAllPending: { [weak self] in
                    self?.clearedAllCount += 1
                },
                removeAllDelivered: { [weak self] in
                    self?.clearedAllCount += 1
                }
            )
        }
    }

    @Test("Consecutive touch episodes use distinct notification IDs so removals never cancel the next alert")
    func consecutiveEpisodesUseUniqueIdentifiers() {
        let recorder = RecordedNotificationSink()
        let notifier = TouchNotifier(sink: recorder.sink, bundleID: "sh.ruby.touchy")

        notifier.handle([.began(.fido2)])
        notifier.handle([.ended(.fido2)])
        notifier.handle([.began(.fido2)])
        notifier.handle([.ended(.fido2)])

        #expect(recorder.addedIDs.count == 2)
        let firstID = recorder.addedIDs[0]
        let secondID = recorder.addedIDs[1]
        #expect(firstID != secondID)
        #expect(firstID.hasPrefix("sh.ruby.touchy.touch.FIDO2."))
        #expect(secondID.hasPrefix("sh.ruby.touchy.touch.FIDO2."))
        #expect(recorder.removedPendingIDs == [[firstID], [secondID]])
        #expect(recorder.removedDeliveredIDs == [[firstID], [secondID]])
    }

    @Test("Simultaneous FIDO2 and OpenPGP notifications track independent IDs and clearAll removes active IDs")
    func simultaneousKindsAndClearAll() {
        let recorder = RecordedNotificationSink()
        let notifier = TouchNotifier(sink: recorder.sink, bundleID: "sh.ruby.touchy")

        notifier.handle([.began(.fido2), .began(.openPGP)])
        #expect(recorder.addedIDs.count == 2)
        let fidoID = recorder.addedIDs[0]
        let gpgID = recorder.addedIDs[1]
        #expect(fidoID != gpgID)

        notifier.handle([.ended(.fido2)])
        #expect(recorder.removedDeliveredIDs == [[fidoID]])

        notifier.clearAll()
        #expect(recorder.removedDeliveredIDs.count == 2)
        #expect(Set(recorder.removedDeliveredIDs[1]) == Set([gpgID, "sh.ruby.touchy.config.warning"]))
        #expect(recorder.clearedAllCount == 2)
    }

    private func waitUntil(timeout: Duration = .seconds(5), condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now + timeout
        while !condition() && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(5))
        }
        #expect(condition())
    }

    @Test("Transient FIDO2 log probes are ignored while repeated sustained touches emit clean begin and end pairs")
    func multiStepDeploySuppressesTransientProbesAndDeliversRepeatedTouches() async throws {
        var events: [[TouchTransition]] = []
        let coordinator = TouchActivityCoordinator(fidoLogOnsetDelay: .milliseconds(30)) { _, transitions in
            events.append(transitions)
        }
        defer { coordinator.invalidate() }

        // Connection 1: transient 5ms PIN pre-probe should emit nothing.
        coordinator.updateLogState(TouchState(active: [.fido2]))
        try await Task.sleep(for: .milliseconds(5))
        coordinator.updateLogState(TouchState(active: []))
        try await Task.sleep(for: .milliseconds(45))
        #expect(events.isEmpty)

        // Connection 1: sustained physical touch wait.
        coordinator.updateLogState(TouchState(active: [.fido2]))
        try await waitUntil { !coordinator.hasPendingFidoOnset }
        #expect(events == [[.began(.fido2)]])

        // User touches key; end fires immediately.
        coordinator.updateLogState(TouchState(active: []))
        #expect(events == [[.began(.fido2)], [.ended(.fido2)]])

        // Connection 2: transient 5ms PIN pre-probe should emit nothing.
        coordinator.updateLogState(TouchState(active: [.fido2]))
        try await Task.sleep(for: .milliseconds(5))
        coordinator.updateLogState(TouchState(active: []))
        try await Task.sleep(for: .milliseconds(45))
        #expect(events == [[.began(.fido2)], [.ended(.fido2)]])

        // Connection 2: sustained physical touch wait emits a fresh began/ended pair.
        coordinator.updateLogState(TouchState(active: [.fido2]))
        try await waitUntil { !coordinator.hasPendingFidoOnset }
        #expect(events == [[.began(.fido2)], [.ended(.fido2)], [.began(.fido2)]])

        coordinator.updateLogState(TouchState(active: []))
        #expect(events == [[.began(.fido2)], [.ended(.fido2)], [.began(.fido2)], [.ended(.fido2)]])
    }

    @Test("Explicit askpass presence and OpenPGP activate immediately without duplicate FIDO2 onset")
    func explicitPresenceAndOpenPGPActivateImmediately() async throws {
        var events: [[TouchTransition]] = []
        let coordinator = TouchActivityCoordinator(fidoLogOnsetDelay: .milliseconds(30)) { _, transitions in
            events.append(transitions)
        }
        defer { coordinator.invalidate() }

        coordinator.updateAskPassPresence(true)
        #expect(events == [[.began(.fido2)]])

        // Log stream catching up should not emit a duplicate .began(.fido2).
        coordinator.updateLogState(TouchState(active: [.fido2, .openPGP]))
        #expect(events == [[.began(.fido2)], [.began(.openPGP)]])
        try await waitUntil { !coordinator.hasPendingFidoOnset }
        #expect(events == [[.began(.fido2)], [.began(.openPGP)]])

        coordinator.updateAskPassPresence(false)
        #expect(events == [[.began(.fido2)], [.began(.openPGP)]])

        coordinator.updateLogState(TouchState(active: []))
        #expect(
            events == [
                [.began(.fido2)],
                [.began(.openPGP)],
                [.ended(.fido2), .ended(.openPGP)],
            ]
        )
    }
}
