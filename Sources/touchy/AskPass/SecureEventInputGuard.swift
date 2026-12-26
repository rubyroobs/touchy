import Carbon.HIToolbox
import Foundation
import os

@MainActor
final class SecureEventInputGuard {
    private let enabledState = OSAllocatedUnfairLock(initialState: false)

    var isActive: Bool {
        enabledState.withLock { $0 }
    }

    func enable() {
        let shouldEnable = enabledState.withLock { isEnabled -> Bool in
            guard !isEnabled else { return false }
            return true
        }
        guard shouldEnable else { return }
        if EnableSecureEventInput() == noErr {
            enabledState.withLock { $0 = true }
        }
    }

    func disable() {
        let shouldDisable = enabledState.withLock { isEnabled -> Bool in
            guard isEnabled else { return false }
            isEnabled = false
            return true
        }
        if shouldDisable {
            _ = DisableSecureEventInput()
        }
    }

    deinit {
        let shouldDisable = enabledState.withLock { isEnabled -> Bool in
            guard isEnabled else { return false }
            isEnabled = false
            return true
        }
        if shouldDisable {
            _ = DisableSecureEventInput()
        }
    }
}
