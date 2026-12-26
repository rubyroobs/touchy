import AppKit
import SwiftUI

final class AskPassPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { true }

    func resizePinningTopEdge(height: CGFloat) {
        let visible = screen?.visibleFrame ?? NSScreen.main?.visibleFrame
        var next = frame
        next.size.height = ceil(height)
        if let visible {
            next.size.height = min(next.height, visible.height)
            next.origin.y = max(min(frame.maxY, visible.maxY) - next.height, visible.minY)
        } else {
            next.origin.y = frame.maxY - next.height
        }
        if next != frame { setFrame(next, display: true) }
    }
}

@MainActor
final class AskPassPanelController: NSObject, NSWindowDelegate {
    private let secureInputGuard = SecureEventInputGuard()
    private let viewModel: AskPassPromptViewModel
    let panel: AskPassPanel
    private var previousFrontmostApp: NSRunningApplication?
    private var didClose = false
    private let onDismissWithoutAction: () -> Void

    init(viewModel: AskPassPromptViewModel, onDismissWithoutAction: @escaping () -> Void) {
        self.viewModel = viewModel
        self.onDismissWithoutAction = onDismissWithoutAction

        let panel = AskPassPanel(
            contentRect: NSRect(x: 0, y: 0, width: AskPassPromptView.width(for: viewModel), height: 222),
            styleMask: [.titled, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        panel.isFloatingPanel = true
        panel.hidesOnDeactivate = false
        panel.level = .floating
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.titleVisibility = .hidden
        panel.titlebarAppearsTransparent = true
        panel.isMovableByWindowBackground = true
        panel.backgroundColor = .clear
        panel.isOpaque = false
        panel.hasShadow = true
        panel.sharingType = .none
        panel.standardWindowButton(.closeButton)?.isHidden = true
        panel.standardWindowButton(.miniaturizeButton)?.isHidden = true
        panel.standardWindowButton(.zoomButton)?.isHidden = true
        let view = AskPassPromptView(viewModel: viewModel) { [weak panel] height in
            panel?.resizePinningTopEdge(height: height)
        }
        let hostingController = NSHostingController(rootView: view)
        hostingController.sizingOptions = []
        hostingController.safeAreaRegions = []
        hostingController.view.setFrameSize(panel.frame.size)
        panel.contentViewController = hostingController

        self.panel = panel
        super.init()
        panel.delegate = self
    }

    func show() {
        previousFrontmostApp = NSWorkspace.shared.frontmostApplication
        panel.layoutIfNeeded()
        positionOnActiveScreen()
        // Cooperative activate() on macOS 14+ can fail to steal key focus from Terminal for an .accessory daemon.
        NSApplication.shared.activate(ignoringOtherApps: true)
        panel.orderFrontRegardless()
        panel.makeKeyAndOrderFront(nil)
        syncSecureInputState()
    }

    func dismiss(restoreFocus: Bool = true) {
        guard !didClose else { return }
        didClose = true
        viewModel.scrubSecretField()
        secureInputGuard.disable()
        viewModel.inputState = .inactive
        panel.orderOut(nil)
        panel.close()
        if restoreFocus, let previousFrontmostApp, previousFrontmostApp != NSRunningApplication.current {
            previousFrontmostApp.activate(options: [])
        }
    }

    func windowDidBecomeKey(_ notification: Notification) {
        syncSecureInputState()
    }

    func windowDidResignKey(_ notification: Notification) {
        secureInputGuard.disable()
        viewModel.inputState = .inactive
    }

    func windowWillClose(_ notification: Notification) {
        viewModel.scrubSecretField()
        secureInputGuard.disable()
        viewModel.inputState = .inactive
        if !didClose {
            didClose = true
            onDismissWithoutAction()
        }
    }

    private func syncSecureInputState() {
        if panel.isKeyWindow && !didClose {
            if viewModel.mode == .message || viewModel.isLocked {
                secureInputGuard.disable()
                viewModel.inputState = .active
                return
            }
            secureInputGuard.enable()
            if secureInputGuard.isActive && viewModel.inputState != .active {
                viewModel.focusTrigger += 1
            }
            viewModel.inputState = secureInputGuard.isActive ? .active : .unavailable
        } else {
            secureInputGuard.disable()
            viewModel.inputState = .inactive
        }
    }

    private func positionOnActiveScreen() {
        let mouseLocation = NSEvent.mouseLocation
        let targetScreen =
            NSScreen.screens.first(where: { NSMouseInRect(mouseLocation, $0.frame, false) })
            ?? NSScreen.main
            ?? NSScreen.screens.first

        guard let screen = targetScreen else {
            panel.center()
            return
        }

        let visible = screen.visibleFrame
        let size = panel.frame.size
        let x = visible.midX - (size.width / 2.0)
        let y = min(visible.maxY - size.height, visible.midY - (size.height / 2.0) + (visible.height * 0.08))
        panel.setFrameOrigin(NSPoint(x: round(x), y: round(y)))
    }
}
