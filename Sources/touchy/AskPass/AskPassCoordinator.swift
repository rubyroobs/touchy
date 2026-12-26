import AppKit
import Foundation
import LocalAuthentication
import TouchyAskPassIPC
import TouchyCore
import TouchyFIDOCTAP
import TouchyPINVault
import os

@MainActor
final class AskPassCoordinator {
    typealias PromptPresenter =
        @MainActor (
            _ viewModel: AskPassPromptViewModel,
            _ onDismissWithoutAction: @escaping @MainActor () -> Void
        ) -> (@MainActor (_ restoreFocus: Bool) -> Void)

    @MainActor
    private final class RequestToken {
        var isCancelled = false
    }

    private struct PendingRequest {
        let token: RequestToken
        let request: PromptRequest
        let caller: CallerProcessInfo
        let responder: AskPassResponder
    }

    private final class ActivePrompt {
        let token: RequestToken
        let request: PromptRequest
        var operation: VaultOperation?
        var dismissUI: (@MainActor (_ restoreFocus: Bool) -> Void)?
        var cancel: (@MainActor (_ restoreFocus: Bool) -> Void)?

        init(token: RequestToken, request: PromptRequest) {
            self.token = token
            self.request = request
        }
    }

    private let logger = Logger(
        subsystem: AppIdentity.resolvedBundleIdentifier(),
        category: "AskPassCoordinator"
    )

    private var config: AppConfig
    private let configURL: URL
    private var lastConfigSignature: ConfigFileSignature
    private let vault: PINVault
    private let fidoManager: FIDODeviceManager
    private let socketURLOverride: URL?
    private let authenticator: CodeSigningPeerAuthenticator
    private let presentPromptUI: PromptPresenter
    private var server: AskPassSocketServer?
    private var pendingRequests: [PendingRequest] = []
    private var activePrompt: ActivePrompt?
    private var isStopped = false
    private var activePresenceCount = 0

    var activeRequest: PromptRequest? { activePrompt?.request }

    var onPresenceChange: ((Bool) -> Void)?
    var onVaultStatusChange: ((VaultStatus) -> Void)?
    var onConfigWarningsChange: (([ConfigWarning]) -> Void)?
    var onLogStreamConfigChange: ((LogStreamConfig) -> Void)?

    init(
        config: AppConfig,
        configURL: URL = AppConfig.defaultConfigURL(),
        fidoManager: FIDODeviceManager = FIDODeviceManager(),
        socketURL: URL? = nil,
        authenticator: CodeSigningPeerAuthenticator = CodeSigningPeerAuthenticator(
            trustPolicy: .defaultCompanionHelpers()
        ),
        presentPromptUI: @escaping PromptPresenter = { viewModel, onDismissWithoutAction in
            let panel = AskPassPanelController(
                viewModel: viewModel,
                onDismissWithoutAction: onDismissWithoutAction
            )
            panel.show()
            return { restoreFocus in
                panel.dismiss(restoreFocus: restoreFocus)
            }
        }
    ) {
        self.config = config
        self.configURL = configURL
        self.lastConfigSignature = AppConfig.fileSignature(at: configURL)
        self.vault = PINVault(config: config.cache, accessPolicy: PINCacheAccessPolicy(config: config))
        self.fidoManager = fidoManager
        self.socketURLOverride = socketURL
        self.authenticator = authenticator
        self.presentPromptUI = presentPromptUI
    }

    func start() {
        do {
            try startOrThrow()
        } catch {
            logger.error("Failed to start AskPass socket server: \(error.localizedDescription, privacy: .public)")
        }
    }

    func startOrThrow() throws {
        isStopped = false
        try startSocketServer()
        startDeviceMonitoring()
        refreshVaultStatus()
    }

    func stop() {
        isStopped = true
        vault.wipeAll()
        cancelPendingRequests()

        server?.stop()
        server = nil
        fidoManager.stopMonitoring()
    }

    func currentVaultStatus() -> VaultStatus {
        vault.status()
    }

    @discardableResult
    func reloadConfig() -> Result<ConfigLoadResult, any Error> {
        lastConfigSignature = AppConfig.fileSignature(at: configURL)
        return loadAndApplyConfig(cancelActive: true)
    }

    private func reloadConfigIfChanged() {
        let signature = AppConfig.fileSignature(at: configURL)
        guard signature != lastConfigSignature else { return }
        lastConfigSignature = signature
        _ = loadAndApplyConfig(cancelActive: false)
    }

    private func loadAndApplyConfig(cancelActive: Bool) -> Result<ConfigLoadResult, any Error> {
        do {
            let result = try AppConfig.load(from: configURL)
            applyConfig(result.config, cancelActive: cancelActive)
            onConfigWarningsChange?(result.warnings)
            onVaultStatusChange?(vault.status())
            logger.info("Reloaded config from \(self.configURL.path, privacy: .public)")
            return .success(result)
        } catch {
            applyConfig(.failClosed, cancelActive: cancelActive)
            onVaultStatusChange?(vault.status())
            logger.error(
                "Failed to reload config; switching to fail-closed mode: \(error.localizedDescription, privacy: .public)"
            )
            return .failure(error)
        }
    }

    private func applyConfig(_ reloaded: AppConfig, cancelActive: Bool) {
        let previousLogStream = config.logStream
        let accessPolicy = PINCacheAccessPolicy(config: reloaded)
        let securityPolicyChanged =
            PINCacheAccessPolicy(config: config) != accessPolicy
            || (!reloaded.cache.enabled && config.cache.enabled)
            || config.cache.requireTouchID != reloaded.cache.requireTouchID
            || config.confirmation != reloaded.confirmation
            || config.pinentry != reloaded.pinentry

        config = reloaded
        vault.updateConfig(reloaded.cache, accessPolicy: accessPolicy)
        if cancelActive && securityPolicyChanged {
            cancelPendingRequests()
        }
        if previousLogStream != reloaded.logStream {
            onLogStreamConfigChange?(reloaded.logStream)
        }
    }

    func refreshVaultStatus() {
        onVaultStatusChange?(vault.status())
    }

    private func startSocketServer() throws {
        let socketURL = try socketURLOverride ?? AskPassSocketPath.defaultSocketURL()
        let server = AskPassSocketServer(
            socketURL: socketURL,
            authenticator: authenticator
        ) { [weak self] request, peer, responder in
            let caller: CallerProcessInfo? =
                request.payload == .touchPresence
                ? nil
                : CallerInspector.inspectParentOfPeer(peerPID: peer.pid)
            Task { @MainActor [weak self] in
                guard let self else {
                    responder.send(.error(L10n.IPC.shuttingDown))
                    return
                }
                self.handleRequest(request, peer: peer, caller: caller, responder: responder)
            }
        }
        try server.start()
        self.server = server
        logger.info("AskPass socket listening at \(socketURL.path, privacy: .public)")
    }

    private func startDeviceMonitoring() {
        fidoManager.startMonitoringRemovals { [weak self] removedIDs in
            guard !removedIDs.isEmpty else { return }
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.handleRemovedDevices(removedIDs)
            }
        }
    }

    func handleRemovedDevices(_ removedIDs: [String]) {
        guard !removedIDs.isEmpty else { return }
        cancelFidoPINRequests()
        for removedID in removedIDs {
            vault.evict(deviceID: removedID)
        }
        refreshVaultStatus()
    }

    private func handleRequest(
        _ promptRequest: PromptRequest,
        peer: PeerIdentity,
        caller: CallerProcessInfo?,
        responder: AskPassResponder
    ) {
        guard !isStopped else {
            responder.send(.error(L10n.IPC.shuttingDown))
            return
        }

        if let validationError = Self.validatePeerRequest(promptRequest, peer: peer) {
            responder.send(.error(validationError))
            return
        }

        if promptRequest.payload == .touchPresence {
            activePresenceCount += 1
            onPresenceChange?(true)
            responder.sendPresenceAcknowledgedAndWaitForDisconnect { [weak self] in
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    self.activePresenceCount = max(0, self.activePresenceCount - 1)
                    if self.activePresenceCount == 0 {
                        self.onPresenceChange?(false)
                    }
                }
            }
            return
        }

        let serverCaller = caller ?? CallerInspector.inspectParentOfPeer(peerPID: peer.pid)
        let token = RequestToken()
        responder.observeClientDisconnect { [weak self] in
            Task { @MainActor [weak self] in
                self?.handleClientDisconnect(token: token)
            }
        }

        pendingRequests.append(
            PendingRequest(
                token: token,
                request: promptRequest,
                caller: serverCaller,
                responder: responder
            )
        )
        drainPendingRequestsIfNeeded()
    }

    static func validatePeerRequest(_ request: PromptRequest, peer: PeerIdentity) -> String? {
        if request.origin == .gpg {
            if case .secret(let sshFidoKey, _, _, _, _, _) = request.payload, sshFidoKey != nil {
                return "GPG requests cannot invoke SSH FIDO2 CTAP2 verification."
            }
            if request.payload == .touchPresence {
                return "GPG requests cannot submit touch-presence requests."
            }
        }

        guard let binaryName = peer.executableName else {
            return nil
        }

        if binaryName == AppIdentity.pinentryExecutableName {
            guard request.origin == .gpg else {
                return "touchy-pinentry may only submit GPG prompt requests."
            }
        } else if binaryName == AppIdentity.askPassExecutableName {
            guard request.origin == .ssh else {
                return "touchy-askpass may only submit SSH prompt requests."
            }
        }

        return nil
    }

    private func handleClientDisconnect(token: RequestToken) {
        if let index = pendingRequests.firstIndex(where: { $0.token === token }) {
            pendingRequests[index].token.isCancelled = true
            pendingRequests.remove(at: index)
            return
        }

        guard let active = activePrompt, active.token === token else { return }
        active.token.isCancelled = true
        active.operation?.cancel()
        let cancel = active.cancel
        active.cancel = nil
        cancel?(false)
    }

    private func drainPendingRequestsIfNeeded() {
        guard !isStopped, activePrompt == nil, !pendingRequests.isEmpty else { return }
        let next = pendingRequests.removeFirst()
        let active = ActivePrompt(token: next.token, request: next.request)
        active.cancel = { [weak self] _ in
            next.token.isCancelled = true
            active.operation?.cancel()
            next.responder.send(.cancelled)
            self?.finishCurrentPrompt(active)
        }
        activePrompt = active

        Task { @MainActor [weak self] in
            guard let self else {
                next.responder.send(.error(L10n.IPC.shuttingDown))
                return
            }
            await self.processQueuedRequest(next, active: active)
        }
    }

    private func finishCurrentPrompt(_ active: ActivePrompt) {
        guard activePrompt === active else { return }
        activePrompt = nil
        refreshVaultStatus()
        drainPendingRequestsIfNeeded()
    }

    private static func isSSHFidoPINRequest(_ request: PromptRequest) -> Bool {
        guard request.origin == .ssh,
            case .secret(let sshFidoKey, _, _, _, _, _) = request.payload
        else {
            return false
        }
        return sshFidoKey != nil
    }

    private func isCurrentRequest(_ active: ActivePrompt) -> Bool {
        guard !isStopped, activePrompt === active, !active.token.isCancelled else { return false }
        if let operation = active.operation {
            if Self.isSSHFidoPINRequest(active.request) {
                return vault.isCurrent(operation)
            }
            return !operation.isCancelled
        }
        return true
    }

    private func cancelFidoPINRequests() {
        var retained: [PendingRequest] = []
        retained.reserveCapacity(pendingRequests.count)
        for item in pendingRequests {
            if Self.isSSHFidoPINRequest(item.request) {
                item.token.isCancelled = true
                item.responder.send(.cancelled)
            } else {
                retained.append(item)
            }
        }
        pendingRequests = retained

        if let active = activePrompt, Self.isSSHFidoPINRequest(active.request) {
            cancelActive(active)
        }
    }

    private func cancelPendingRequests() {
        let queued = pendingRequests
        pendingRequests.removeAll()
        for item in queued {
            item.token.isCancelled = true
            item.responder.send(.cancelled)
        }
        if let active = activePrompt {
            cancelActive(active)
        }
    }

    private func cancelActive(_ active: ActivePrompt) {
        active.token.isCancelled = true
        active.operation?.cancel()
        let cancel = active.cancel
        active.cancel = nil
        cancel?(false)
        let dismissUI = active.dismissUI
        active.dismissUI = nil
        dismissUI?(false)
        if activePrompt === active {
            activePrompt = nil
        }
    }

    private func isCallerTrusted(_ caller: CallerProcessInfo, origin: PromptOrigin) -> Bool {
        let trustedCallers =
            origin == .gpg ? config.pinentry.trustedCallers : config.askpass.trustedCallers
        return caller.isTrusted(trustedCallers: trustedCallers)
    }

    private func processQueuedRequest(_ item: PendingRequest, active: ActivePrompt) async {
        reloadConfigIfChanged()
        let operation = vault.beginOperation()
        active.operation = operation

        guard isCurrentRequest(active) else {
            item.responder.send(.cancelled)
            finishCurrentPrompt(active)
            return
        }

        switch item.request.payload {
        case .touchPresence:
            item.responder.send(.error("Unexpected touchPresence request in prompt queue."))
            finishCurrentPrompt(active)

        case .confirm, .message:
            presentConfirmOrMessage(
                request: item.request,
                caller: item.caller,
                responder: item.responder,
                active: active
            )

        case .secret(let sshFidoKey, _, _, _, _, _):
            if item.request.origin == .ssh, let sshFidoKey {
                await handleFidoPINRequest(
                    request: item.request,
                    fidoKey: sshFidoKey,
                    caller: item.caller,
                    responder: item.responder,
                    active: active,
                    operation: operation
                )
            } else {
                presentSecretPrompt(
                    request: item.request,
                    fidoKey: nil,
                    caller: item.caller,
                    devices: [],
                    preferredDeviceID: nil,
                    responder: item.responder,
                    active: active,
                    operation: operation
                )
            }
        }
    }

    private func presentPrompt(
        viewModel: AskPassPromptViewModel,
        responder: AskPassResponder,
        active: ActivePrompt,
        configure: (
            _ finish: @escaping @MainActor (consuming AskPassIPCResponse, Bool) -> Void,
            _ isFinished: @escaping @MainActor () -> Bool
        ) -> Void
    ) {
        var timeoutTask: Task<Void, Never>?
        var didFinish = false

        let finish: @MainActor (consuming AskPassIPCResponse, Bool) -> Void = {
            [weak self] response, restoreFocus in
            guard !didFinish else { return }
            didFinish = true
            timeoutTask?.cancel()
            timeoutTask = nil
            let dismissUI = active.dismissUI
            active.dismissUI = nil
            active.cancel = nil
            dismissUI?(restoreFocus)
            if self?.isCurrentRequest(active) == true {
                responder.send(response)
            } else {
                active.token.isCancelled = true
                active.operation?.cancel()
                responder.send(.cancelled)
            }
            self?.finishCurrentPrompt(active)
        }

        viewModel.onCancel = {
            guard !didFinish else { return }
            active.token.isCancelled = true
            active.operation?.cancel()
            finish(.cancelled, true)
        }

        configure(finish, { didFinish })

        active.cancel = { restoreFocus in
            guard !didFinish else { return }
            active.token.isCancelled = true
            active.operation?.cancel()
            finish(.cancelled, restoreFocus)
        }

        let dismiss = presentPromptUI(viewModel) {
            guard !didFinish else { return }
            active.token.isCancelled = true
            active.operation?.cancel()
            finish(.cancelled, true)
        }
        if didFinish {
            dismiss(false)
        } else {
            active.dismissUI = dismiss
        }

        if let deadline = viewModel.confirmationDeadline, !didFinish {
            timeoutTask = Task { @MainActor in
                try? await Task.sleep(until: deadline, clock: .continuous)
                if !Task.isCancelled {
                    finish(.timedOut, true)
                }
            }
        }
    }

    private func presentConfirmOrMessage(
        request: PromptRequest,
        caller: CallerProcessInfo,
        responder: AskPassResponder,
        active: ActivePrompt
    ) {
        if request.origin == .ssh && request.payload == .confirm && config.confirmation.defaultAction == .deny {
            responder.send(.denied(L10n.Confirm.deniedByConfig))
            finishCurrentPrompt(active)
            return
        }

        let trusted = isCallerTrusted(caller, origin: request.origin)
        let viewModel = AskPassPromptViewModel(
            request: request,
            caller: caller,
            isCallerTrusted: trusted,
            devices: [],
            preferredDeviceID: nil,
            config: config
        )

        let requireTouchID = request.origin == .ssh && request.payload == .confirm && config.confirmation.requireTouchID
        var isAuthenticating = false

        presentPrompt(viewModel: viewModel, responder: responder, active: active) { finish, isFinished in
            viewModel.onApproveConfirm = {
                guard !isFinished() else { return }
                if requireTouchID {
                    guard !isAuthenticating else { return }
                    isAuthenticating = true
                    Task { @MainActor in
                        let ok = await Self.evaluateTouchID(
                            reason: request.body.isEmpty ? L10n.Auth.confirmDefaultReason : request.body
                        )
                        isAuthenticating = false
                        guard !isFinished() else { return }
                        if ok {
                            finish(.approved, true)
                        } else {
                            finish(.cancelled, true)
                        }
                    }
                } else {
                    finish(.approved, true)
                }
            }
            viewModel.onNotConfirm = {
                guard !isFinished() else { return }
                finish(.notConfirmed, true)
            }
        }
    }

    private func handleFidoPINRequest(
        request: PromptRequest,
        fidoKey: SSHFidoKeyTarget,
        caller: CallerProcessInfo,
        responder: AskPassResponder,
        active: ActivePrompt,
        operation: VaultOperation
    ) async {
        let isTrusted = isCallerTrusted(caller, origin: .ssh)
        let canAttemptCache =
            vault.isCachingSupported
            && config.cache.enabled
            && config.cache.ttlSeconds > 0
            && (isTrusted || !config.askpass.confirmUnknownCallers)

        if canAttemptCache {
            let quickDevices = await fetchDevices(probeCTAP2: false)
            guard isCurrentRequest(active) else {
                responder.send(.cancelled)
                finishCurrentPrompt(active)
                return
            }

            let quickPreferredID = resolvePreferredDeviceID(keyPath: fidoKey.keyPath, devices: quickDevices)
            let cacheLookupDeviceID = quickPreferredID ?? (quickDevices.count == 1 ? quickDevices.first?.id : nil)

            if let targetDeviceID = cacheLookupDeviceID {
                let cacheKey = PINCacheKey(deviceID: targetDeviceID, promptKey: fidoKey.cacheKey)
                do {
                    if let cached = try await vault.retrieve(
                        for: cacheKey,
                        reason: L10n.Auth.cachedPinReason,
                        operation: operation
                    ) {
                        guard isCurrentRequest(active) else {
                            responder.send(.cancelled)
                            finishCurrentPrompt(active)
                            return
                        }
                        responder.send(.secret(cached))
                        finishCurrentPrompt(active)
                        return
                    }
                } catch VaultError.authenticationCancelled {
                    responder.send(.cancelled)
                    finishCurrentPrompt(active)
                    return
                } catch {
                    logger.warning("Cache lookup failed: \(error.localizedDescription, privacy: .public)")
                }
            }
        }

        let devices = await fetchDevices(probeCTAP2: true)
        guard isCurrentRequest(active) else {
            responder.send(.cancelled)
            finishCurrentPrompt(active)
            return
        }

        let preferredDeviceID = resolvePreferredDeviceID(keyPath: fidoKey.keyPath, devices: devices)
        presentSecretPrompt(
            request: request,
            fidoKey: fidoKey,
            caller: caller,
            devices: devices,
            preferredDeviceID: preferredDeviceID,
            responder: responder,
            active: active,
            operation: operation
        )
    }

    private func presentSecretPrompt(
        request: PromptRequest,
        fidoKey: SSHFidoKeyTarget?,
        caller: CallerProcessInfo,
        devices: [FIDODeviceInfo],
        preferredDeviceID: String?,
        responder: AskPassResponder,
        active: ActivePrompt,
        operation: VaultOperation
    ) {
        let isTrusted = isCallerTrusted(caller, origin: request.origin)
        let viewModel = AskPassPromptViewModel(
            request: request,
            caller: caller,
            isCallerTrusted: isTrusted,
            devices: request.origin == .ssh ? devices : [],
            preferredDeviceID: request.origin == .ssh ? preferredDeviceID : nil,
            config: config,
            isCachingSupported: vault.isCachingSupported
        )

        presentPrompt(viewModel: viewModel, responder: responder, active: active) { finish, isFinished in
            viewModel.onSubmitSecret = { [weak self] secret, selectedDeviceID, remember in
                guard let self else {
                    responder.send(.cancelled)
                    return
                }

                guard !isFinished(), self.isCurrentRequest(active) else {
                    active.token.isCancelled = true
                    operation.cancel()
                    finish(.cancelled, true)
                    return
                }

                guard request.origin == .ssh, let fidoKey else {
                    finish(.secret(secret), true)
                    return
                }

                let device = selectedDeviceID.flatMap { id in devices.first(where: { $0.id == id }) }
                let shouldVerify =
                    device != nil
                    && device?.ctap2Probed == true
                    && device?.supportsClientPin == true

                guard shouldVerify, let targetID = device?.id else {
                    finish(.secret(secret), true)
                    return
                }

                let secretCopy = secret

                Task { @MainActor [weak self] in
                    guard let self else {
                        responder.send(.cancelled)
                        return
                    }

                    guard !isFinished(), self.isCurrentRequest(active) else { return }
                    var didVerifyWithCTAP2 = false

                    let manager = self.fidoManager
                    let verificationCopy = secretCopy.duplicate()
                    let verificationResult: PINVerificationResult = await Task.detached(priority: .userInitiated) {
                        manager.verifyPin(verificationCopy, deviceID: targetID)
                    }.value

                    guard !isFinished(), self.isCurrentRequest(active) else {
                        active.token.isCancelled = true
                        operation.cancel()
                        finish(.cancelled, true)
                        return
                    }

                    switch verificationResult {
                    case .verified:
                        didVerifyWithCTAP2 = true
                    case .pinNotSet:
                        break
                    case .invalidPinLength(let minLength, let maxLength):
                        viewModel.presentVerificationFailure(
                            message: L10n.Verify.invalidLength(min: minLength, max: maxLength),
                            updatedRetries: nil,
                            deviceID: targetID
                        )
                        return
                    case .invalidPin(let remaining):
                        viewModel.presentVerificationFailure(
                            message: L10n.Verify.invalidPin(remaining: remaining),
                            updatedRetries: remaining,
                            deviceID: targetID
                        )
                        return
                    case .pinAuthBlocked:
                        viewModel.presentVerificationFailure(
                            message: L10n.Verify.pinAuthBlocked,
                            updatedRetries: nil,
                            deviceID: targetID
                        )
                        return
                    case .pinBlocked:
                        viewModel.presentVerificationFailure(
                            message: L10n.Verify.pinBlocked,
                            updatedRetries: 0,
                            deviceID: targetID
                        )
                        return
                    case .transportError(let detail):
                        self.logger.warning(
                            "CTAP2 verification unavailable (\(detail, privacy: .public)); soft-failing without caching."
                        )
                    }

                    if remember && didVerifyWithCTAP2 {
                        let cacheKey = PINCacheKey(deviceID: targetID, promptKey: fidoKey.cacheKey)
                        do {
                            try self.vault.store(
                                secretCopy,
                                for: cacheKey,
                                operation: operation
                            )
                        } catch VaultError.operationInvalidated {
                            active.token.isCancelled = true
                            operation.cancel()
                            finish(.cancelled, true)
                            return
                        } catch {
                            self.logger.error(
                                "Failed to cache PIN in vault: \(error.localizedDescription, privacy: .public)")
                        }
                    }

                    guard !isFinished(), self.isCurrentRequest(active) else {
                        active.token.isCancelled = true
                        operation.cancel()
                        finish(.cancelled, true)
                        return
                    }
                    finish(.secret(secretCopy.duplicate()), true)
                }
            }
        }
    }

    private func fetchDevices(probeCTAP2: Bool = true) async -> [FIDODeviceInfo] {
        let manager = fidoManager
        return await Task.detached(priority: .userInitiated) {
            manager.listDevices(probeCTAP2: probeCTAP2)
        }.value
    }

    private func resolvePreferredDeviceID(keyPath: String?, devices: [FIDODeviceInfo]) -> String? {
        guard let keyPath, !keyPath.isEmpty else { return nil }
        let preferences = config.devices.preferences
        guard !preferences.isEmpty else { return nil }

        let homePath = FileManager.default.homeDirectoryForCurrentUser.path
        let homePrefix = homePath.hasSuffix("/") ? homePath : homePath + "/"
        let tildePath =
            keyPath == homePath
            ? "~"
            : (keyPath.hasPrefix(homePrefix) ? "~/" + keyPath.dropFirst(homePrefix.count) : keyPath)
        let basename = URL(fileURLWithPath: keyPath).lastPathComponent

        let candidates = [keyPath, tildePath, basename]
        for candidate in candidates {
            if let preferred = preferences[candidate],
                devices.contains(where: { $0.id == preferred })
            {
                return preferred
            }
        }
        return nil
    }

    private struct UncheckedContextBox: @unchecked Sendable {
        let context: LAContext
    }

    private static func evaluateTouchID(reason: String) async -> Bool {
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedReason = reason
        defer { context.invalidate() }

        let box = UncheckedContextBox(context: context)
        return await withCheckedContinuation { continuation in
            box.context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, _ in
                continuation.resume(returning: success)
            }
        }
    }
}
