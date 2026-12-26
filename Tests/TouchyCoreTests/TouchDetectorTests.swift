import Foundation
import Testing
import TouchyCore

@Suite("TouchDetector")
struct TouchDetectorTests {
    private static let kernelPath = "/kernel"
    private static let iohidSender = "/System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily"
    private static let smartCardPath =
        "/System/Library/Frameworks/CryptoTokenKit.framework/usbsmartcardreaderd.slotd/Contents/MacOS/usbsmartcardreaderd"
    private static let cryptoTokenKitSubsystem = "com.apple.CryptoTokenKit"

    @Test("Tracked FIDO2 security key lifecycle emits began once and ended once")
    func trackedFIDO2Lifecycle() {
        var detector = TouchDetector()

        let openTransitions = detector.ingest(
            LogEntry(
                processImagePath: Self.kernelPath,
                senderImagePath: Self.iohidSender,
                eventMessage: "AppleUserUSBHostHIDDevice:0x100001111 open by IOHIDLibUserClient:0x100002222 (0x0)"
            )
        )
        #expect(openTransitions.isEmpty)
        #expect(!detector.state.isWaiting)

        let startTransitions = detector.ingest(
            LogEntry(
                processImagePath: Self.kernelPath,
                senderImagePath: Self.iohidSender,
                eventMessage: "IOHIDLibUserClient:0x100002222 startQueue"
            )
        )
        #expect(startTransitions == [.began(.fido2)])
        #expect(detector.state == TouchState(active: [.fido2]))
        #expect(detector.state.isWaiting)

        let duplicateStart = detector.ingest(
            LogEntry(
                processImagePath: Self.kernelPath,
                senderImagePath: Self.iohidSender,
                eventMessage: "IOHIDLibUserClient:0x100002222 startQueue"
            )
        )
        #expect(duplicateStart.isEmpty)
        #expect(detector.state == TouchState(active: [.fido2]))

        let stopTransitions = detector.ingest(
            LogEntry(
                processImagePath: Self.kernelPath,
                senderImagePath: Self.iohidSender,
                eventMessage: "IOHIDLibUserClient:0x100002222 stopQueue"
            )
        )
        #expect(stopTransitions == [.ended(.fido2)])
        #expect(detector.state == TouchState(active: []))
        #expect(!detector.state.isWaiting)

        let duplicateStop = detector.ingest(
            LogEntry(
                processImagePath: Self.kernelPath,
                senderImagePath: Self.iohidSender,
                eventMessage: "IOHIDLibUserClient:0x100002222 stopQueue"
            )
        )
        #expect(duplicateStop.isEmpty)
    }

    @Test("Overlapping FIDO2 clients stay active until the last client stops")
    func overlappingFIDO2Clients() {
        var detector = TouchDetector()

        _ = detector.ingest(
            LogEntry(
                processImagePath: Self.kernelPath,
                senderImagePath: Self.iohidSender,
                eventMessage: "AppleUserUSBHostHIDDevice:0x1 open by IOHIDLibUserClient:0xA (0x0)"
            )
        )
        _ = detector.ingest(
            LogEntry(
                processImagePath: Self.kernelPath,
                senderImagePath: Self.iohidSender,
                eventMessage: "AppleUserUSBHostHIDDevice:0x2 open by IOHIDLibUserClient:0xB (0x0)"
            )
        )

        #expect(
            detector.ingest(
                LogEntry(
                    processImagePath: Self.kernelPath,
                    senderImagePath: Self.iohidSender,
                    eventMessage: "IOHIDLibUserClient:0xA startQueue"
                )
            ) == [.began(.fido2)]
        )
        #expect(
            detector.ingest(
                LogEntry(
                    processImagePath: Self.kernelPath,
                    senderImagePath: Self.iohidSender,
                    eventMessage: "IOHIDLibUserClient:0xB startQueue"
                )
            ).isEmpty
        )
        #expect(
            detector.ingest(
                LogEntry(
                    processImagePath: Self.kernelPath,
                    senderImagePath: Self.iohidSender,
                    eventMessage: "IOHIDLibUserClient:0xA stopQueue"
                )
            ).isEmpty
        )
        #expect(detector.state == TouchState(active: [.fido2]))

        #expect(
            detector.ingest(
                LogEntry(
                    processImagePath: Self.kernelPath,
                    senderImagePath: Self.iohidSender,
                    eventMessage: "IOHIDLibUserClient:0xB stopQueue"
                )
            ) == [.ended(.fido2)]
        )
        #expect(!detector.state.isWaiting)
    }

    @Test("Untracked HID device open and queue events do not trigger or clear FIDO2 state")
    func untrackedHIDDoesNotInterfereWithFIDO2() {
        var detector = TouchDetector()

        _ = detector.ingest(
            LogEntry(
                processImagePath: Self.kernelPath,
                senderImagePath: Self.iohidSender,
                eventMessage: "AppleUSBTopCaseHIDDriver:0x100009999 open by IOHIDLibUserClient:0x10000aaaa (0x0)"
            )
        )
        let untrackedBeforeFIDO2 = detector.ingest(
            LogEntry(
                processImagePath: Self.kernelPath,
                senderImagePath: Self.iohidSender,
                eventMessage: "IOHIDLibUserClient:0x10000aaaa startQueue"
            )
        )
        #expect(untrackedBeforeFIDO2.isEmpty)
        #expect(!detector.state.isWaiting)

        _ = detector.ingest(
            LogEntry(
                processImagePath: Self.kernelPath,
                senderImagePath: Self.iohidSender,
                eventMessage: "AppleUserUSBHostHIDDevice:0x100001111 open by IOHIDLibUserClient:0x100002222 (0x0)"
            )
        )
        let began = detector.ingest(
            LogEntry(
                processImagePath: Self.kernelPath,
                senderImagePath: Self.iohidSender,
                eventMessage: "IOHIDLibUserClient:0x100002222 startQueue"
            )
        )
        #expect(began == [.began(.fido2)])

        #expect(
            detector.ingest(
                LogEntry(
                    processImagePath: Self.kernelPath,
                    senderImagePath: Self.iohidSender,
                    eventMessage: "IOHIDLibUserClient:0x10000aaaa stopQueue"
                )
            ).isEmpty
        )
        #expect(detector.state == TouchState(active: [.fido2]))
    }

    @Test("OpenPGP handles sub-subsystems and ignores nil eventMessage")
    func openPGPLifecycleAndEdgeCases() {
        var detector = TouchDetector()

        let first = detector.ingest(
            LogEntry(
                processImagePath: Self.smartCardPath,
                subsystem: "com.apple.CryptoTokenKit.usbsmartcardreaderd",
                eventMessage: "Time extension received"
            )
        )
        #expect(first == [.began(.openPGP)])

        let nilMessage = detector.ingest(
            LogEntry(
                processImagePath: Self.smartCardPath,
                subsystem: Self.cryptoTokenKitSubsystem,
                eventMessage: nil
            )
        )
        #expect(nilMessage.isEmpty)
        #expect(detector.state == TouchState(active: [.openPGP]))

        let cleared = detector.ingest(
            LogEntry(
                processImagePath: Self.smartCardPath,
                subsystem: Self.cryptoTokenKitSubsystem,
                eventMessage: "Received APDU response"
            )
        )
        #expect(cleared == [.ended(.openPGP)])
        #expect(!detector.state.isWaiting)
    }

    @Test("Simultaneous FIDO2 and OpenPGP states stay waiting until both end")
    func simultaneousFIDO2AndOpenPGP() {
        var detector = TouchDetector()

        _ = detector.ingest(
            LogEntry(
                processImagePath: Self.kernelPath,
                senderImagePath: Self.iohidSender,
                eventMessage: "AppleUserUSBHostHIDDevice:0x1 open by IOHIDLibUserClient:0x2"
            )
        )
        #expect(
            detector.ingest(
                LogEntry(
                    processImagePath: Self.kernelPath,
                    senderImagePath: Self.iohidSender,
                    eventMessage: "IOHIDLibUserClient:0x2 startQueue"
                )
            ) == [.began(.fido2)]
        )
        #expect(
            detector.ingest(
                LogEntry(
                    processImagePath: Self.smartCardPath,
                    subsystem: Self.cryptoTokenKitSubsystem,
                    eventMessage: "Time extension received"
                )
            ) == [.began(.openPGP)]
        )
        #expect(detector.state == TouchState(active: [.fido2, .openPGP]))

        #expect(
            detector.ingest(
                LogEntry(
                    processImagePath: Self.kernelPath,
                    senderImagePath: Self.iohidSender,
                    eventMessage: "IOHIDLibUserClient:0x2 stopQueue"
                )
            ) == [.ended(.fido2)]
        )
        #expect(detector.state == TouchState(active: [.openPGP]))

        #expect(
            detector.ingest(
                LogEntry(
                    processImagePath: Self.smartCardPath,
                    subsystem: Self.cryptoTokenKitSubsystem,
                    eventMessage: "Card response received"
                )
            ) == [.ended(.openPGP)]
        )
        #expect(!detector.state.isWaiting)
    }

    @Test("reset emits ended in deterministic TouchKind order and clears waiting state")
    func resetClearsActiveKindsDeterministically() {
        var detector = TouchDetector()

        _ = detector.ingest(
            LogEntry(
                processImagePath: Self.smartCardPath,
                subsystem: Self.cryptoTokenKitSubsystem,
                eventMessage: "Time extension received"
            )
        )
        _ = detector.ingest(
            LogEntry(
                processImagePath: Self.kernelPath,
                senderImagePath: Self.iohidSender,
                eventMessage: "AppleUserUSBHostHIDDevice:0x1 open by IOHIDLibUserClient:0x2"
            )
        )
        _ = detector.ingest(
            LogEntry(
                processImagePath: Self.kernelPath,
                senderImagePath: Self.iohidSender,
                eventMessage: "IOHIDLibUserClient:0x2 startQueue"
            )
        )

        #expect(detector.reset() == [.ended(.fido2), .ended(.openPGP)])
        #expect(!detector.state.isWaiting)
        #expect(detector.reset().isEmpty)
    }

    @Test("JSONDecoder and TouchDetector decode NDJSON log lines accurately")
    func decodesNDJSONLogLines() throws {
        let sampleLines: [Data] = [
            Data(
                #"{"timestamp":"2026-12-02 08:00:00.123456+0000","processImagePath":"/kernel","senderImagePath":"/System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily","subsystem":"","eventMessage":"AppleUserUSBHostHIDDevice:0x100001234 open by IOHIDLibUserClient:0x100005678 (0x0)"}"#
                    .utf8
            ),
            Data(
                #"{"timestamp":"2026-12-02 08:00:00.223456+0000","processImagePath":"/kernel","senderImagePath":"/System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily","subsystem":"","eventMessage":"IOHIDLibUserClient:0x100005678 startQueue"}"#
                    .utf8
            ),
            Data(
                #"{"timestamp":"2026-12-02 08:00:00.323456+0000","processImagePath":"/kernel","senderImagePath":"/System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily","subsystem":"","eventMessage":"IOHIDLibUserClient:0x100005678 stopQueue"}"#
                    .utf8
            ),
            Data(
                #"{"timestamp":"2026-12-02 08:00:00.423456+0000","processImagePath":"/System/Library/Frameworks/CryptoTokenKit.framework/usbsmartcardreaderd.slotd/Contents/MacOS/usbsmartcardreaderd","senderImagePath":"/System/Library/Frameworks/CryptoTokenKit.framework/usbsmartcardreaderd.slotd/Contents/MacOS/usbsmartcardreaderd","subsystem":"com.apple.CryptoTokenKit","eventMessage":"Time extension received"}"#
                    .utf8
            ),
            Data(
                #"{"timestamp":"2026-12-02 08:00:00.523456+0000","processImagePath":"/System/Library/Frameworks/CryptoTokenKit.framework/usbsmartcardreaderd.slotd/Contents/MacOS/usbsmartcardreaderd","senderImagePath":"/System/Library/Frameworks/CryptoTokenKit.framework/usbsmartcardreaderd.slotd/Contents/MacOS/usbsmartcardreaderd","subsystem":"com.apple.CryptoTokenKit","eventMessage":"Received APDU response"}"#
                    .utf8
            ),
        ]

        let decoder = JSONDecoder()
        var detector = TouchDetector()
        var transitions: [TouchTransition] = []

        for line in sampleLines {
            let entry = try decoder.decode(LogEntry.self, from: line)
            transitions.append(contentsOf: detector.ingest(entry))
        }

        #expect(transitions == [.began(.fido2), .ended(.fido2), .began(.openPGP), .ended(.openPGP)])
        #expect(!detector.state.isWaiting)
    }

    @Test("LogStreamConfig respects flag precedence, includes --type log, and ignores empty predicates")
    func logStreamConfigResolution() {
        let defaultConfig = LogStreamConfig()
        #expect(defaultConfig.resolvedPredicate() == TouchDetector.defaultPredicate)
        #expect(
            defaultConfig.logStreamArguments()
                == [
                    "stream", "--type", "log", "--level", "debug", "--style", "ndjson", "--predicate",
                    TouchDetector.defaultPredicate,
                ]
        )

        #expect(defaultConfig.resolvedPredicate(cliArguments: ["--predicate=custom", "--no-filter"]) == nil)
        #expect(defaultConfig.resolvedPredicate(cliArguments: ["--no-filter", "--predicate=custom"]) == "custom")
        #expect(defaultConfig.resolvedPredicate(cliArguments: ["--predicate="]) == TouchDetector.defaultPredicate)
        #expect(defaultConfig.resolvedPredicate(cliArguments: ["-predicate"]) == TouchDetector.defaultPredicate)
        #expect(
            LogStreamConfig(predicate: "subsystem == \"x\"", noFilter: false).resolvedPredicate()
                == "subsystem == \"x\""
        )
        #expect(LogStreamConfig(predicate: "ignored", noFilter: true).resolvedPredicate() == nil)
    }

    @Test("TouchDetector rejects spoofed usbsmartcardreaderd paths and accepts SIP system paths")
    func rejectsSpoofedSmartCardReaderPaths() {
        var detector = TouchDetector()

        let spoofedBegin = detector.ingest(
            LogEntry(
                processImagePath: "/tmp/usbsmartcardreaderd",
                subsystem: Self.cryptoTokenKitSubsystem,
                eventMessage: "Time extension received"
            )
        )
        #expect(spoofedBegin.isEmpty)
        #expect(!detector.state.isWaiting)

        let libexecBegin = detector.ingest(
            LogEntry(
                processImagePath: "/usr/libexec/usbsmartcardreaderd",
                subsystem: Self.cryptoTokenKitSubsystem,
                eventMessage: "Time extension received"
            )
        )
        #expect(libexecBegin == [.began(.openPGP)])
        #expect(detector.state == TouchState(active: [.openPGP]))

        let spoofedClear = detector.ingest(
            LogEntry(
                processImagePath: "/tmp/usbsmartcardreaderd",
                subsystem: Self.cryptoTokenKitSubsystem,
                eventMessage: "Received APDU response"
            )
        )
        #expect(spoofedClear.isEmpty)
        #expect(detector.state == TouchState(active: [.openPGP]))

        let realClear = detector.ingest(
            LogEntry(
                processImagePath: "/usr/libexec/usbsmartcardreaderd",
                subsystem: Self.cryptoTokenKitSubsystem,
                eventMessage: "Received APDU response"
            )
        )
        #expect(realClear == [.ended(.openPGP)])
        #expect(!detector.state.isWaiting)
    }

    @Test("TouchDetector retains active FIDO2 clients across eviction and evicts them once stopped")
    func activeClientSurvivesEvictionThenEvictsCleanly() {
        var detector = TouchDetector()

        _ = detector.ingest(
            LogEntry(
                processImagePath: Self.kernelPath,
                senderImagePath: Self.iohidSender,
                eventMessage: "AppleUserUSBHostHIDDevice:0x0 open by IOHIDLibUserClient:0xactive (0x0)"
            )
        )
        #expect(
            detector.ingest(
                LogEntry(
                    processImagePath: Self.kernelPath,
                    senderImagePath: Self.iohidSender,
                    eventMessage: "IOHIDLibUserClient:0xactive startQueue"
                )
            ) == [.began(.fido2)]
        )

        for index in 1...520 {
            _ = detector.ingest(
                LogEntry(
                    processImagePath: Self.kernelPath,
                    senderImagePath: Self.iohidSender,
                    eventMessage: "AppleUserUSBHostHIDDevice:0x\(index) open by IOHIDLibUserClient:0xidle\(index) (0x0)"
                )
            )
        }

        #expect(
            detector.ingest(
                LogEntry(
                    processImagePath: Self.kernelPath,
                    senderImagePath: Self.iohidSender,
                    eventMessage: "IOHIDLibUserClient:0xactive stopQueue"
                )
            ) == [.ended(.fido2)]
        )
        #expect(!detector.state.isWaiting)

        _ = detector.ingest(
            LogEntry(
                processImagePath: Self.kernelPath,
                senderImagePath: Self.iohidSender,
                eventMessage: "AppleUserUSBHostHIDDevice:0x9999 open by IOHIDLibUserClient:0xnew (0x0)"
            )
        )
        #expect(
            detector.ingest(
                LogEntry(
                    processImagePath: Self.kernelPath,
                    senderImagePath: Self.iohidSender,
                    eventMessage: "IOHIDLibUserClient:0xactive startQueue"
                )
            ).isEmpty
        )
        #expect(!detector.state.isWaiting)
    }
}
