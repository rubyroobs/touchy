import AppKit
import SwiftUI
import TouchyCore

private struct ShakeEffect: GeometryEffect {
    var shakes: CGFloat
    var amplitude: CGFloat = 7

    var animatableData: CGFloat {
        get { shakes }
        set { shakes = newValue }
    }

    func effectValue(size: CGSize) -> ProjectionTransform {
        let offset = amplitude * sin(shakes * .pi * 4)
        return ProjectionTransform(CGAffineTransform(translationX: offset, y: 0))
    }
}

struct AskPassPromptView: View {
    private static let defaultPanelWidth: CGFloat = 400
    private static let fingerprintPanelWidth: CGFloat = 476

    static func width(for viewModel: AskPassPromptViewModel) -> CGFloat {
        viewModel.question != nil ? fingerprintPanelWidth : defaultPanelWidth
    }
    @Bindable var viewModel: AskPassPromptViewModel
    var onHeightChange: (CGFloat) -> Void
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var countdownAnchor = Date.now

    private var dark: Bool { scheme == .dark }
    private var ink: Color { Color.primary.opacity(dark ? 0.76 : 0.68) }

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 23, style: .continuous)
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                header.padding(.bottom, 20)
                if !viewModel.isCallerTrusted { callerWarning }
                if viewModel.devices.count > 1 { devicePicker }
                if let question = viewModel.question {
                    switch question {
                    case .host(let host):
                        hostIdentity(host)
                    case .plain(let message):
                        quoted(message)
                    }
                    if viewModel.inputState == .unavailable {
                        warning(L10n.Prompt.entryUnavailable, L10n.Prompt.retryRequest)
                    }
                } else if viewModel.mode == .confirm || viewModel.mode == .message {
                    quoted(
                        viewModel.sanitizedPromptMessage.isEmpty
                            ? viewModel.defaultConfirmMessage : viewModel.sanitizedPromptMessage)
                } else if viewModel.isLocked {
                    warning(L10n.Prompt.locked, L10n.Verify.pinBlocked, critical: true)
                } else {
                    entry
                }
                actions
                if viewModel.detailsExpanded {
                    Divider().padding(.vertical, 16)
                    details.padding(.bottom, 3)
                }
            }
            .padding(.horizontal, 21).padding(.top, 21).padding(.bottom, 18)
            .frame(width: Self.width(for: viewModel), alignment: .leading)
            .onGeometryChange(for: CGFloat.self) {
                $0.size.height
            } action: { height in
                onHeightChange(height)
            }
        }
        .frame(width: Self.width(for: viewModel))
        .font(.system(size: 13))
        .background {
            shape.fill(
                LinearGradient(
                    colors: dark
                        ? [Color(red: 0.21, green: 0.23, blue: 0.25), Color(red: 0.15, green: 0.16, blue: 0.17)]
                        : [Color(red: 0.98, green: 0.98, blue: 0.99), Color(red: 0.92, green: 0.93, blue: 0.95)],
                    startPoint: .topLeading, endPoint: .bottomTrailing))
        }
        .clipShape(shape)
        .overlay(shape.strokeBorder(.white.opacity(dark ? 0.21 : 0.75), lineWidth: 1))
    }

    private var header: some View {
        HStack(spacing: 13) {
            Image(nsImage: TwinIcon.prompt)
                .renderingMode(.template)
                .resizable().interpolation(.high)
                .foregroundStyle(
                    dark
                        ? Color(red: 248 / 255, green: 248 / 255, blue: 250 / 255)
                        : Color(red: 37 / 255, green: 38 / 255, blue: 43 / 255)
                )
                .frame(width: 46, height: 46)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: viewModel.title).font(.system(size: 18, weight: .semibold))
                    .lineLimit(2).fixedSize(horizontal: false, vertical: true)
                source.font(.system(size: 12.5, design: .monospaced)).foregroundStyle(ink)
            }
            Spacer(minLength: 0)
        }
    }

    @ViewBuilder private var source: some View {
        if let key = viewModel.keyName {
            if viewModel.isCallerTrusted {
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 7) {
                        sourceLine("terminal", viewModel.callerName)
                        Text("·")
                        Text(verbatim: key)
                    }.fixedSize()
                    VStack(alignment: .leading, spacing: 3) {
                        sourceLine("terminal", viewModel.callerName)
                        sourceLine("doc.text", key)
                    }
                }
            } else {
                sourceLine("doc.text", key)
            }
        } else if viewModel.isCallerTrusted {
            sourceLine("terminal", viewModel.callerName)
        }
    }

    private func sourceLine(_ symbol: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 7) {
            Image(systemName: symbol).font(.system(size: 12, weight: .medium)).frame(width: 15)
            Text(verbatim: value).fontWeight(symbol == "terminal" ? .medium : .regular)
                .lineLimit(2).truncationMode(.middle).fixedSize(horizontal: false, vertical: true)
        }
    }

    @ViewBuilder private var callerWarning: some View {
        if viewModel.callerPath.isEmpty {
            warning(L10n.Prompt.unknownCaller, L10n.Prompt.unknownCallerAdvice)
        } else {
            warning(L10n.Prompt.unrecognizedCaller, viewModel.callerPath, mono: true)
        }
    }

    private var devicePicker: some View {
        HStack(spacing: 7) {
            Picker(L10n.Prompt.deviceLabel, selection: $viewModel.selectedDeviceID) {
                ForEach(viewModel.devices, id: \.id) { device in
                    Text(verbatim: viewModel.pickerName(for: device)).tag(Optional(device.id))
                }
            }
            .pickerStyle(.menu)
            .lineLimit(1)
            .truncationMode(.middle)
            .disabled(viewModel.isVerifying)
            if let retries = viewModel.selectedDeviceRetries, retries > 3, viewModel.errorMessage == nil {
                Text(L10n.Prompt.retriesLeft(retries))
                    .font(.system(size: 12)).foregroundStyle(ink).fixedSize()
            }
        }.padding(.bottom, 15)
    }

    @ViewBuilder private var entry: some View {
        if viewModel.showsDescriptionQuoteInEntry {
            quoted(viewModel.sanitizedPromptMessage)
        }
        if viewModel.mode == .fidoPIN && !viewModel.canVerifyPIN {
            warning(L10n.Prompt.probeUnavailable, L10n.Prompt.probeExplanation(viewModel.callerName))
        }
        if viewModel.inputState == .unavailable {
            warning(L10n.Prompt.entryUnavailable, L10n.Prompt.retryRequest)
        }
        secretField
        if viewModel.hasRepeatField {
            repeatSecretField.padding(.top, 10)
        }
        if viewModel.selectedDeviceRetries == 1 {
            warning(
                viewModel.errorMessage ?? L10n.Prompt.lastAttempt, L10n.Prompt.lastRetryWarning, critical: true,
                bottom: 0
            )
            .padding(.top, 13)
        } else if let error = viewModel.errorMessage {
            Label(error, systemImage: "exclamationmark.circle.fill")
                .foregroundStyle(.red).fontWeight(.medium)
                .fixedSize(horizontal: false, vertical: true).padding(.top, 13)
        } else if let remaining = viewModel.selectedDeviceRetries, remaining <= 3 {
            Label(L10n.Prompt.retriesLeft(remaining), systemImage: "exclamationmark.triangle.fill")
                .fontWeight(.medium).padding(.top, 13)
        } else if viewModel.inputState == .inactive {
            Text(L10n.Prompt.inactive).foregroundStyle(ink).padding(.top, 12)
        }
        if let deadline = viewModel.confirmationDeadline {
            expiryLabel(deadline: deadline).padding(.top, 12)
        }
        if let cacheDescription = viewModel.cacheDescription, viewModel.canCacheForSelectedDevice,
            viewModel.inputState != .unavailable
        {
            Toggle(cacheDescription, isOn: $viewModel.rememberPIN)
                .toggleStyle(.checkbox).disabled(viewModel.isVerifying).padding(.top, 13)
        }
    }

    private var secretField: some View {
        let shape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        return HStack {
            SecurePINField(
                placeholder: viewModel.placeholder,
                isDisabled: !viewModel.entryEnabled,
                allowsEmptySecret: viewModel.allowsEmptySecret,
                focusTrigger: viewModel.focusTrigger,
                onTextChange: { viewModel.hasEnteredSecret = $0 },
                onSubmit: { secret in viewModel.handleSubmittedSecret(secret) },
                onCancel: { viewModel.cancel() },
                onReturnIntercept: viewModel.hasRepeatField
                    ? {
                        viewModel.focusRepeatField()
                        return true
                    } : nil,
                onRegisterScrubber: { viewModel.registerSecretFieldScrubber($0) },
                onRegisterExtractor: { viewModel.registerPrimarySecretExtractor($0) }
            ).frame(height: 22)
            if viewModel.isVerifying {
                ProgressView().controlSize(.small)
            }
        }
        .padding(.horizontal, 12)
        .frame(height: 38)
        .background(shape.fill(dark ? Color.black.opacity(0.25) : Color.white.opacity(0.9)))
        .overlay(shape.strokeBorder(.primary.opacity(0.14), lineWidth: 1))
        .overlay {
            if viewModel.entryEnabled {
                shape.inset(by: -2.5).strokeBorder(Color.accentColor.opacity(dark ? 0.88 : 0.52), lineWidth: 3)
            }
        }
        .modifier(ShakeEffect(shakes: CGFloat(viewModel.shakeTrigger)))
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.35), value: viewModel.shakeTrigger)
    }

    private var repeatSecretField: some View {
        let shape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        return HStack {
            SecurePINField(
                placeholder: viewModel.repeatPlaceholder,
                isDisabled: !viewModel.entryEnabled,
                allowsEmptySecret: viewModel.allowsEmptySecret,
                focusTrigger: viewModel.repeatFocusTrigger,
                onCancel: { viewModel.cancel() },
                onReturnIntercept: {
                    viewModel.submitRepeatEntry()
                    return true
                },
                onRegisterScrubber: { viewModel.registerRepeatFieldScrubber($0) },
                onRegisterExtractor: { viewModel.registerRepeatSecretExtractor($0) }
            ).frame(height: 22)
        }
        .padding(.horizontal, 12)
        .frame(height: 38)
        .background(shape.fill(dark ? Color.black.opacity(0.25) : Color.white.opacity(0.9)))
        .overlay(shape.strokeBorder(.primary.opacity(0.14), lineWidth: 1))
        .modifier(ShakeEffect(shakes: CGFloat(viewModel.shakeTrigger)))
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.35), value: viewModel.shakeTrigger)
    }

    private func expiryLabel(deadline: ContinuousClock.Instant) -> some View {
        TimelineView(.periodic(from: countdownAnchor, by: 1)) { _ in
            let remaining = max(.zero, ContinuousClock.now.duration(to: deadline))
            let time = remaining.formatted(
                .units(allowed: [.seconds], width: .narrow, fractionalPart: .hide(rounded: .up)))
            Label(L10n.Prompt.expires(time), systemImage: "clock")
                .font(.system(size: 12).monospacedDigit()).foregroundStyle(ink)
        }
    }

    private var actions: some View {
        actionRow.buttonBorderShape(.capsule)
    }

    private var actionRow: some View {
        HStack(spacing: 8) {
            if viewModel.mode != .confirm && viewModel.mode != .message {
                Button {
                    viewModel.detailsExpanded.toggle()
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: viewModel.detailsExpanded ? "chevron.down" : "chevron.right")
                            .font(.system(size: 10, weight: .bold)).frame(width: 11)
                        Text(L10n.Prompt.details).font(.system(size: 13, weight: .medium))
                    }.foregroundStyle(ink).contentShape(Rectangle())
                }.buttonStyle(.plain)
            } else if let deadline = viewModel.confirmationDeadline {
                expiryLabel(deadline: deadline)
            }
            Spacer(minLength: 0)
            if viewModel.mode != .message {
                Button {
                    if viewModel.question != nil {
                        viewModel.answerQuestion(yes: false)
                    } else {
                        viewModel.cancel()
                    }
                } label: {
                    Text(viewModel.negativeButtonTitle)
                        .padding(.horizontal, 8).frame(minWidth: 62)
                }
                .keyboardShortcut(.cancelAction)
                .buttonStyle(.bordered)
            }

            if viewModel.mode == .confirm, let notOkTitle = viewModel.notOkButtonTitle {
                Button {
                    viewModel.declineConfirm()
                } label: {
                    Text(notOkTitle)
                        .padding(.horizontal, 8).frame(minWidth: 62)
                }
                .buttonStyle(.bordered)
            }

            if !viewModel.isLocked {
                Button {
                    viewModel.triggerSubmit()
                } label: {
                    HStack(spacing: 6) {
                        Text(viewModel.primaryButtonTitle)
                        if viewModel.question != nil
                            || (viewModel.mode == .fidoPIN && viewModel.canVerifyPIN && !viewModel.isVerifying)
                        {
                            Image(systemName: "return").font(.system(size: 11, weight: .semibold))
                                .opacity(0.9).accessibilityHidden(true)
                        }
                    }.padding(.horizontal, 8).frame(minWidth: 62)
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(!canSubmit)
            }
        }
        .controlSize(.large)
        .padding(
            .top,
            viewModel.mode == .confirm || viewModel.mode == .message || viewModel.isLocked
                || viewModel.question != nil ? 7 : 21
        )
    }

    private var canSubmit: Bool {
        if viewModel.mode == .confirm || viewModel.mode == .message { return true }
        return viewModel.entryEnabled
            && (viewModel.question != nil || viewModel.allowsEmptySecret || viewModel.hasEnteredSecret)
    }

    private var details: some View {
        Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 13, verticalSpacing: 9) {
            if let device = viewModel.selectedDevice {
                if let name = viewModel.selectedDeviceName {
                    detail(L10n.Prompt.device, name, mono: false)
                } else {
                    detail(L10n.Prompt.deviceID, viewModel.deviceIdentifier(device))
                }
                detail(
                    L10n.Prompt.attempts, viewModel.selectedDeviceRetries.map(String.init) ?? L10n.Prompt.unavailable,
                    mono: false)
            }
            detail(L10n.Prompt.chain, viewModel.callerDisplayChain)
            detail(
                L10n.Prompt.executable, viewModel.callerPath.isEmpty ? L10n.Prompt.unavailable : viewModel.callerPath)
            if !viewModel.sanitizedPromptMessage.isEmpty {
                detail(
                    viewModel.origin == .gpg ? L10n.Prompt.gpgRequest : L10n.Prompt.request,
                    viewModel.sanitizedPromptMessage
                )
            }
        }.font(.system(size: 12)).frame(maxWidth: .infinity, alignment: .leading)
    }

    private func detail(_ label: String, _ value: String, mono: Bool = true) -> some View {
        GridRow {
            Text(label).foregroundStyle(.secondary).fixedSize().gridColumnAlignment(.trailing)
            Text(verbatim: value)
                .font(.system(size: mono ? 11.5 : 12.5, design: mono ? .monospaced : .default))
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func quoted(_ value: String) -> some View {
        BoundedPromptText(value: value).font(.system(size: 14))
            .padding(.leading, 11).padding(.vertical, 3)
            .overlay(alignment: .leading) { Capsule().fill(.secondary.opacity(0.4)).frame(width: 2.5) }
            .padding(.bottom, 15)
    }

    private func hostIdentity(_ host: AskPassQuestion.Host) -> some View {
        VStack(alignment: .leading, spacing: 13) {
            Text(L10n.Prompt.checkFingerprint)
                .font(.system(size: 14)).fixedSize(horizontal: false, vertical: true)
            VStack(alignment: .leading, spacing: 10) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: host.name).font(.system(size: 15, weight: .semibold))
                    if let address = host.address {
                        Text(verbatim: address).foregroundStyle(ink)
                    }
                }
                Divider()
                VStack(alignment: .leading, spacing: 4) {
                    Text(L10n.Prompt.fingerprint(host.algorithm))
                        .font(.system(size: 12, weight: .medium)).foregroundStyle(ink)
                    Text(verbatim: host.fingerprint)
                }
            }
            .font(.system(size: 13, design: .monospaced))
            .fixedSize(horizontal: false, vertical: true)
            .textSelection(.enabled)
            .padding(.horizontal, 14).padding(.vertical, 12)
            .background(
                dark ? Color.black.opacity(0.2) : Color.white.opacity(0.72),
                in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            if !host.notes.isEmpty {
                BoundedPromptText(value: host.notes, maxHeight: 176)
                    .font(.system(size: 12.5, design: .monospaced)).foregroundStyle(ink)
            }
        }
        .padding(.bottom, 14)
    }

    private func warning(
        _ title: String, _ text: String, critical: Bool = false, mono: Bool = false, bottom: CGFloat = 16
    ) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 7) {
            Image(systemName: "exclamationmark.triangle.fill")
                .symbolRenderingMode(.palette)
                .foregroundStyle(critical ? Color.white : Color.black, critical ? Color.red : Color.orange)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).fontWeight(.semibold)
                Text(verbatim: text)
                    .font(.system(size: mono ? 12 : 13, design: mono ? .monospaced : .default))
                    .foregroundStyle(ink).fixedSize(horizontal: false, vertical: true)
            }
        }.padding(.bottom, bottom)
    }
}

private struct BoundedPromptText: View {
    let value: String
    var maxHeight: CGFloat = 260
    @State private var height: CGFloat = 20

    var body: some View {
        ScrollView {
            Text(verbatim: value)
                .lineSpacing(3).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
                .onGeometryChange(for: CGFloat.self) {
                    $0.size.height
                } action: {
                    height = ceil($0)
                }
        }
        .frame(height: min(height, maxHeight))
    }
}
