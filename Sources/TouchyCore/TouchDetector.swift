import Foundation

public enum TouchKind: String, CaseIterable, Hashable, Sendable {
    case fido2 = "FIDO2"
    case openPGP = "OpenPGP"
}

private struct ClientID: Hashable, Sendable {
    let rawValue: String
}

public struct LogEntry: Decodable, Sendable {
    public let processImagePath: String?
    public let senderImagePath: String?
    public let subsystem: String?
    public let eventMessage: String?

    public init(
        processImagePath: String? = nil,
        senderImagePath: String? = nil,
        subsystem: String? = nil,
        eventMessage: String? = nil
    ) {
        self.processImagePath = processImagePath
        self.senderImagePath = senderImagePath
        self.subsystem = subsystem
        self.eventMessage = eventMessage
    }
}

public struct TouchState: Equatable, Sendable {
    public let active: Set<TouchKind>

    public var isWaiting: Bool {
        !active.isEmpty
    }

    public init(active: Set<TouchKind> = []) {
        self.active = active
    }
}

public enum TouchTransition: Equatable, Sendable {
    case began(TouchKind)
    case ended(TouchKind)
}

public struct TouchDetector: Sendable {
    public static let defaultPredicate =
        "(processImagePath == \"/kernel\" AND senderImagePath ENDSWITH \"IOHIDFamily\") OR (subsystem CONTAINS \"CryptoTokenKit\" AND processImagePath ENDSWITH \"/usbsmartcardreaderd\")"
    private static let maxTrackedClients = 512
    private static let smartCardReaderPaths: Set<String> = [
        "/System/Library/Frameworks/CryptoTokenKit.framework/usbsmartcardreaderd.slotd/Contents/MacOS/usbsmartcardreaderd",
        "/usr/libexec/usbsmartcardreaderd",
    ]

    public private(set) var state: TouchState = TouchState(active: [])
    private var securityKeyClients: Set<ClientID> = []
    private var clientOrder: [ClientID] = []
    private var activeFidoClients: Set<ClientID> = []

    public init() {}

    public mutating func ingest(_ entry: LogEntry) -> [TouchTransition] {
        if entry.processImagePath == "/kernel",
            entry.senderImagePath?.hasSuffix("IOHIDFamily") == true,
            let message = entry.eventMessage
        {
            if message.hasSuffix("startQueue") {
                if !securityKeyClients.isEmpty, let token = firstToken(in: message) {
                    let client = ClientID(rawValue: String(token))
                    if securityKeyClients.contains(client) {
                        activeFidoClients.insert(client)
                        return setActive(.fido2, true)
                    }
                }
            } else if message.hasSuffix("stopQueue") {
                if !securityKeyClients.isEmpty, let token = firstToken(in: message) {
                    let client = ClientID(rawValue: String(token))
                    if securityKeyClients.contains(client) {
                        activeFidoClients.remove(client)
                        evictInactiveTrackedClients()
                        if activeFidoClients.isEmpty {
                            return setActive(.fido2, false)
                        }
                    }
                }
            } else if message.contains("AppleUserUSBHostHIDDevice:"),
                message.contains("open by IOHIDLibUserClient:"),
                let separatorRange = message.range(of: " open by "),
                let token = firstToken(in: message[separatorRange.upperBound...])
            {
                trackSecurityKeyClient(ClientID(rawValue: String(token)))
            }
            return []
        }

        if let processImagePath = entry.processImagePath,
            Self.smartCardReaderPaths.contains(processImagePath),
            entry.subsystem?.contains("CryptoTokenKit") == true,
            let message = entry.eventMessage
        {
            return setActive(.openPGP, message == "Time extension received")
        }

        return []
    }

    public mutating func reset() -> [TouchTransition] {
        let previous = state.active
        state = TouchState(active: [])
        activeFidoClients.removeAll(keepingCapacity: false)
        evictInactiveTrackedClients()
        return TouchKind.allCases.compactMap { kind in
            previous.contains(kind) ? .ended(kind) : nil
        }
    }

    private mutating func trackSecurityKeyClient(_ client: ClientID) {
        if securityKeyClients.insert(client).inserted {
            clientOrder.append(client)
            evictInactiveTrackedClients()
        }
    }

    private mutating func evictInactiveTrackedClients() {
        var excess = clientOrder.count - Self.maxTrackedClients
        guard excess > 0 else { return }

        var retained: [ClientID] = []
        retained.reserveCapacity(clientOrder.count)

        for candidate in clientOrder {
            if excess > 0, !activeFidoClients.contains(candidate) {
                securityKeyClients.remove(candidate)
                excess -= 1
            } else {
                retained.append(candidate)
            }
        }

        clientOrder = retained
    }

    private func firstToken<S: StringProtocol>(in text: S) -> S.SubSequence? {
        let trimmed = text.drop(while: \.isWhitespace)
        let token = trimmed.prefix(while: { !$0.isWhitespace })
        return token.isEmpty ? nil : token
    }

    private mutating func setActive(_ kind: TouchKind, _ isActive: Bool) -> [TouchTransition] {
        var next = state.active
        if isActive {
            if next.insert(kind).inserted {
                state = TouchState(active: next)
                return [.began(kind)]
            }
        } else if next.remove(kind) != nil {
            state = TouchState(active: next)
            return [.ended(kind)]
        }
        return []
    }
}
