import AppKit
import SwiftUI
import TouchyCore

struct SecurePINField: NSViewRepresentable {
    let placeholder: String
    let isDisabled: Bool
    let allowsEmptySecret: Bool
    let focusTrigger: Int
    let onTextChange: ((Bool) -> Void)?
    let onSubmit: ((consuming SecretBytes) -> Void)?
    let onCancel: () -> Void
    let onReturnIntercept: (() -> Bool)?
    let onRegisterScrubber: ((@escaping @MainActor () -> Void) -> Void)?
    let onRegisterExtractor: ((@escaping @MainActor () -> SecretBytes) -> Void)?

    init(
        placeholder: String,
        isDisabled: Bool,
        allowsEmptySecret: Bool = false,
        focusTrigger: Int,
        onTextChange: ((Bool) -> Void)? = nil,
        onSubmit: ((consuming SecretBytes) -> Void)? = nil,
        onCancel: @escaping () -> Void,
        onReturnIntercept: (() -> Bool)? = nil,
        onRegisterScrubber: ((@escaping @MainActor () -> Void) -> Void)? = nil,
        onRegisterExtractor: ((@escaping @MainActor () -> SecretBytes) -> Void)? = nil
    ) {
        self.placeholder = placeholder
        self.isDisabled = isDisabled
        self.allowsEmptySecret = allowsEmptySecret
        self.focusTrigger = focusTrigger
        self.onTextChange = onTextChange
        self.onSubmit = onSubmit
        self.onCancel = onCancel
        self.onReturnIntercept = onReturnIntercept
        self.onRegisterScrubber = onRegisterScrubber
        self.onRegisterExtractor = onRegisterExtractor
    }

    func makeCoordinator() -> Coordinator {
        Coordinator(
            allowsEmptySecret: allowsEmptySecret,
            onTextChange: onTextChange,
            onSubmit: onSubmit,
            onCancel: onCancel,
            onReturnIntercept: onReturnIntercept
        )
    }

    func makeNSView(context: Context) -> NSSecureTextField {
        let field = NSSecureTextField()
        field.placeholderString = placeholder
        field.isBezeled = false
        field.drawsBackground = false
        field.focusRingType = .none
        field.font = .systemFont(ofSize: 15, weight: .regular)
        field.delegate = context.coordinator
        field.allowsEditingTextAttributes = false
        field.isAutomaticTextCompletionEnabled = false
        field.lineBreakMode = .byTruncatingHead
        if let cell = field.cell as? NSSecureTextFieldCell {
            cell.echosBullets = true
        }
        context.coordinator.field = field
        onRegisterScrubber? { [weak coordinator = context.coordinator] in
            coordinator?.clearField()
        }
        onRegisterExtractor? { [weak coordinator = context.coordinator] in
            coordinator?.extractAndClear() ?? SecretBytes()
        }
        return field
    }

    func updateNSView(_ nsView: NSSecureTextField, context: Context) {
        nsView.placeholderString = placeholder
        nsView.isEnabled = !isDisabled
        context.coordinator.allowsEmptySecret = allowsEmptySecret
        context.coordinator.onTextChange = onTextChange
        context.coordinator.onSubmit = onSubmit
        context.coordinator.onCancel = onCancel
        context.coordinator.onReturnIntercept = onReturnIntercept

        if context.coordinator.lastFocusTrigger != focusTrigger && !isDisabled {
            context.coordinator.lastFocusTrigger = focusTrigger
            DispatchQueue.main.async {
                nsView.window?.makeFirstResponder(nsView)
            }
        }
    }

    static func dismantleNSView(_ nsView: NSSecureTextField, coordinator: Coordinator) {
        coordinator.clearField()
    }

    @MainActor
    final class Coordinator: NSObject, NSTextFieldDelegate {
        weak var field: NSSecureTextField?
        var lastFocusTrigger = -1
        private var lastHasText = false
        var allowsEmptySecret: Bool
        var onTextChange: ((Bool) -> Void)?
        var onSubmit: ((consuming SecretBytes) -> Void)?
        var onCancel: () -> Void
        var onReturnIntercept: (() -> Bool)?

        init(
            allowsEmptySecret: Bool,
            onTextChange: ((Bool) -> Void)?,
            onSubmit: ((consuming SecretBytes) -> Void)?,
            onCancel: @escaping () -> Void,
            onReturnIntercept: (() -> Bool)?
        ) {
            self.allowsEmptySecret = allowsEmptySecret
            self.onTextChange = onTextChange
            self.onSubmit = onSubmit
            self.onCancel = onCancel
            self.onReturnIntercept = onReturnIntercept
        }

        func controlTextDidChange(_ obj: Notification) {
            guard let textField = obj.object as? NSTextField else { return }
            let hasText: Bool
            if let textView = textField.currentEditor() as? NSTextView, let storage = textView.textStorage {
                hasText = storage.length > 0
            } else {
                hasText = !textField.stringValue.isEmpty
            }
            if hasText != lastHasText {
                lastHasText = hasText
                onTextChange?(hasText)
            }
        }

        func control(_ control: NSControl, textView: NSTextView, doCommandBy commandSelector: Selector) -> Bool {
            if commandSelector == #selector(NSResponder.insertNewline(_:)) {
                if let onReturnIntercept, onReturnIntercept() {
                    return true
                }
                submitCurrentText()
                return true
            }
            if commandSelector == #selector(NSResponder.cancelOperation(_:)) {
                clearField()
                onCancel()
                return true
            }
            return false
        }

        func extractAndClear() -> SecretBytes {
            guard let field else { return SecretBytes() }
            let raw = field.stringValue
            let secret = SecretBytes(utf8: raw)
            clearField()
            return secret
        }

        func submitCurrentText() {
            guard let field else { return }
            let raw = field.stringValue
            guard allowsEmptySecret || !raw.isEmpty else { return }
            let secret = SecretBytes(utf8: raw)
            clearField()
            onSubmit?(secret)
        }

        func clearField() {
            if let field {
                if let textView = field.currentEditor() as? NSTextView {
                    if let storage = textView.textStorage, storage.length > 0 {
                        storage.replaceCharacters(in: NSRange(location: 0, length: storage.length), with: "")
                    }
                    textView.string = ""
                } else if let editor = field.currentEditor() {
                    editor.string = ""
                }
                field.stringValue = ""
            }
            if lastHasText {
                lastHasText = false
                onTextChange?(false)
            }
        }
    }
}
