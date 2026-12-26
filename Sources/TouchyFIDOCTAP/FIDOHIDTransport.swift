import Darwin
import Foundation
import IOKit.hid
import TouchyCore
import os

public enum FIDOHIDTransportError: Error, Equatable, LocalizedError, Sendable {
    case deviceNotConforming
    case permissionDenied
    case openFailed(IOReturn)
    case deviceClosed
    case writeFailed(IOReturn)
    case timeout
    case hidError(UInt8)
    case unexpectedCommand(CTAPHIDCommand)
    case emptyCTAP2Response

    public var errorDescription: String? {
        switch self {
        case .deviceNotConforming:
            return "HID device does not conform to FIDO CTAPHID (UsagePage 0xF1D0, Usage 0x01)."
        case .permissionDenied:
            return "Permission denied opening FIDO HID device."
        case .openFailed(let code):
            return String(format: "Failed to open FIDO HID device (IOReturn 0x%08x).", UInt32(bitPattern: code))
        case .deviceClosed:
            return "FIDO HID transport has already been closed."
        case .writeFailed(let code):
            return String(format: "Failed to write FIDO HID report (IOReturn 0x%08x).", UInt32(bitPattern: code))
        case .timeout:
            return "Timed out waiting for FIDO HID response."
        case .hidError(let code):
            return String(format: "Authenticator returned CTAPHID error 0x%02x.", code)
        case .unexpectedCommand(let command):
            return String(format: "Unexpected CTAPHID response command 0x%02x.", command.rawValue)
        case .emptyCTAP2Response:
            return "Authenticator returned an empty CTAP2 CBOR response."
        }
    }
}

private final class InputReportCollector {
    var reports: [Data] = []
}

private func fidoHIDInputReportCallback(
    context: UnsafeMutableRawPointer?,
    result: IOReturn,
    sender: UnsafeMutableRawPointer?,
    type: IOHIDReportType,
    reportID: UInt32,
    report: UnsafeMutablePointer<UInt8>,
    reportLength: CFIndex
) {
    guard result == kIOReturnSuccess, let context else { return }
    let collector = Unmanaged<InputReportCollector>.fromOpaque(context).takeUnretainedValue()
    let packetSize = CTAPHIDFraming.packetSize
    let packet: Data
    if reportLength == packetSize {
        packet = Data(bytes: report, count: packetSize)
    } else if reportLength == packetSize + 1 && report[0] == 0 {
        packet = Data(bytes: report.advanced(by: 1), count: packetSize)
    } else if reportLength > packetSize {
        packet = Data(bytes: report, count: packetSize)
    } else {
        return
    }
    collector.reports.append(packet)
}

public final class FIDOHIDTransport: CTAPTransport, @unchecked Sendable {
    public static let fidoUsagePage = 0xF1D0
    public static let fidoUsage = 0x01

    public static func matchingDictionary() -> [String: Any] {
        [
            kIOHIDDeviceUsagePageKey: fidoUsagePage,
            kIOHIDDeviceUsageKey: fidoUsage,
        ]
    }

    private static let logger = Logger(
        subsystem: AppIdentity.resolvedBundleIdentifier(),
        category: "FIDOHIDTransport"
    )

    private static let busyRetryDelays: [TimeInterval] = [0.05, 0.1, 0.2]

    private struct TransportState {
        var isClosed = false
        var channelLocked = false
    }

    private let device: IOHIDDevice
    private let timeout: TimeInterval
    private let reportBuffer: UnsafeMutablePointer<UInt8>
    private let reportBufferSize: Int
    private let collector: InputReportCollector
    private let state = OSAllocatedUnfairLock(initialState: TransportState())

    public let channelID: UInt32

    public init(device: IOHIDDevice, timeout: TimeInterval = 5.0) throws {
        guard IOHIDDeviceConformsTo(device, UInt32(Self.fidoUsagePage), UInt32(Self.fidoUsage)) else {
            throw FIDOHIDTransportError.deviceNotConforming
        }

        let openResult = IOHIDDeviceOpen(device, IOOptionBits(kIOHIDOptionsTypeNone))
        if openResult == kIOReturnNotPermitted {
            throw FIDOHIDTransportError.permissionDenied
        }
        guard openResult == kIOReturnSuccess else {
            throw FIDOHIDTransportError.openFailed(openResult)
        }

        let bufferSize = CTAPHIDFraming.packetSize + 1
        let reportBuffer = UnsafeMutablePointer<UInt8>.allocate(capacity: bufferSize)
        reportBuffer.initialize(repeating: 0, count: bufferSize)
        let collector = InputReportCollector()
        let context = Unmanaged.passUnretained(collector).toOpaque()
        IOHIDDeviceRegisterInputReportCallback(
            device,
            reportBuffer,
            bufferSize,
            fidoHIDInputReportCallback,
            context
        )

        self.device = device
        self.timeout = timeout
        self.reportBuffer = reportBuffer
        self.reportBufferSize = bufferSize
        self.collector = collector

        do {
            var nonce = [UInt8](repeating: 0, count: 8)
            nonce.withUnsafeMutableBytes { raw in
                if let base = raw.baseAddress {
                    arc4random_buf(base, raw.count)
                }
            }
            let nonceData = Data(nonce)
            let response = try withExtendedLifetime(collector) {
                try Self.performTransactionWithRetry(
                    device: device,
                    collector: collector,
                    channelID: CTAPHIDFraming.broadcastChannelID,
                    command: .`init`,
                    payload: nonceData,
                    timeout: timeout,
                    expectedInitNonce: nonceData
                )
            }
            let parsed = try CTAPHIDInitResponse.parse(response.payload, expectedNonce: nonceData)
            self.channelID = parsed.channelID
        } catch {
            IOHIDDeviceRegisterInputReportCallback(device, reportBuffer, bufferSize, nil, context)
            IOHIDDeviceClose(device, IOOptionBits(kIOHIDOptionsTypeNone))
            reportBuffer.deinitialize(count: bufferSize)
            reportBuffer.deallocate()
            throw error
        }
    }

    deinit {
        close()
        reportBuffer.deinitialize(count: reportBufferSize)
        reportBuffer.deallocate()
    }

    public func close() {
        state.withLock { current in
            guard !current.isClosed else { return }
            current.isClosed = true
            current.channelLocked = false
            let context = Unmanaged.passUnretained(collector).toOpaque()
            IOHIDDeviceRegisterInputReportCallback(
                device,
                reportBuffer,
                reportBufferSize,
                nil,
                context
            )
            let status = IOHIDDeviceClose(device, IOOptionBits(kIOHIDOptionsTypeNone))
            if status != kIOReturnSuccess && status != kIOReturnNotOpen {
                Self.logger.debug("IOHIDDeviceClose returned 0x\(String(format: "%08x", UInt32(bitPattern: status)))")
            }
        }
    }

    public func lockChannel(seconds: UInt8) throws {
        try state.withLock { current in
            guard !current.isClosed else {
                throw FIDOHIDTransportError.deviceClosed
            }

            let clampedSeconds = min(seconds, 10)
            let response = try Self.performTransactionWithRetry(
                device: device,
                collector: collector,
                channelID: channelID,
                command: .lock,
                payload: Data([clampedSeconds]),
                timeout: timeout,
                expectedInitNonce: nil
            )
            guard response.command == .lock else {
                throw FIDOHIDTransportError.unexpectedCommand(response.command)
            }
            current.channelLocked = clampedSeconds > 0
        }
    }

    public func unlockChannel() {
        state.withLock { current in
            guard !current.isClosed, current.channelLocked else { return }
            current.channelLocked = false
            _ = try? Self.performTransaction(
                device: device,
                collector: collector,
                channelID: channelID,
                command: .lock,
                payload: Data([0]),
                timeout: min(timeout, 1.0),
                expectedInitNonce: nil
            )
        }
    }

    public func sendCTAP2Command(_ command: UInt8, cborPayload: Data) throws -> (status: UInt8, payload: Data) {
        try state.withLock { current in
            guard !current.isClosed else {
                throw FIDOHIDTransportError.deviceClosed
            }

            var requestPayload = Data(capacity: 1 + cborPayload.count)
            requestPayload.append(command)
            requestPayload.append(cborPayload)

            let response = try Self.performTransactionWithRetry(
                device: device,
                collector: collector,
                channelID: channelID,
                command: .cbor,
                payload: requestPayload,
                timeout: timeout,
                expectedInitNonce: nil
            )
            guard response.command == .cbor else {
                throw FIDOHIDTransportError.unexpectedCommand(response.command)
            }
            guard let statusByte = response.payload.first else {
                throw FIDOHIDTransportError.emptyCTAP2Response
            }
            return (status: statusByte, payload: Data(response.payload.dropFirst()))
        }
    }

    private static func isRetryableHIDError(_ code: UInt8) -> Bool {
        code == CTAPHIDErrorCode.channelBusy.rawValue
            || code == CTAPHIDErrorCode.lockRequired.rawValue
    }

    private static func performTransactionWithRetry(
        device: IOHIDDevice,
        collector: InputReportCollector,
        channelID: UInt32,
        command: CTAPHIDCommand,
        payload: Data,
        timeout: TimeInterval,
        expectedInitNonce: Data?
    ) throws -> CTAPHIDMessage {
        var attempt = 0
        while true {
            do {
                return try performTransaction(
                    device: device,
                    collector: collector,
                    channelID: channelID,
                    command: command,
                    payload: payload,
                    timeout: timeout,
                    expectedInitNonce: expectedInitNonce
                )
            } catch FIDOHIDTransportError.hidError(let code)
                where isRetryableHIDError(code) && attempt < busyRetryDelays.count
            {
                Thread.sleep(forTimeInterval: busyRetryDelays[attempt])
                attempt += 1
            }
        }
    }

    private static let transactionRunLoopMode = CFRunLoopMode("sh.ruby.touchy.fido-hid" as CFString)

    private static func performTransaction(
        device: IOHIDDevice,
        collector: InputReportCollector,
        channelID: UInt32,
        command: CTAPHIDCommand,
        payload: Data,
        timeout: TimeInterval,
        expectedInitNonce: Data?
    ) throws -> CTAPHIDMessage {
        let packets = try CTAPHIDFraming.packetize(channelID: channelID, command: command, payload: payload)
        collector.reports.removeAll(keepingCapacity: true)

        let runLoop = RunLoop.current.getCFRunLoop()
        let mode = Self.transactionRunLoopMode

        IOHIDDeviceScheduleWithRunLoop(device, runLoop, mode.rawValue)
        defer {
            IOHIDDeviceUnscheduleFromRunLoop(device, runLoop, mode.rawValue)
        }

        for packet in packets {
            let writeStatus = writeReport(packet, to: device)
            guard writeStatus == kIOReturnSuccess else {
                throw FIDOHIDTransportError.writeFailed(writeStatus)
            }
        }

        var reassembler = CTAPHIDReassembler(expectedChannelID: channelID)
        let deadline = Date().addingTimeInterval(timeout)

        while true {
            if !collector.reports.isEmpty {
                let pending = collector.reports
                collector.reports.removeAll(keepingCapacity: true)

                for report in pending {
                    guard CTAPHIDFraming.channelID(ofPacket: report) == channelID else {
                        continue
                    }

                    let event = try reassembler.ingest(report)
                    switch event {
                    case .incomplete:
                        continue
                    case .keepalive:
                        continue
                    case .complete(let message):
                        if message.command == .error {
                            if expectedInitNonce != nil {
                                // Ignore CTAPHID_ERROR packets on the broadcast channel during INIT;
                                // they may belong to unrelated concurrent clients.
                                continue
                            }
                            let code = message.payload.first ?? CTAPHIDErrorCode.other.rawValue
                            throw FIDOHIDTransportError.hidError(code)
                        }
                        if let expectedInitNonce {
                            if message.command == .`init` && message.payload.prefix(8) == expectedInitNonce {
                                return message
                            }
                            continue
                        }
                        return message
                    }
                }
            }

            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 {
                if channelID != CTAPHIDFraming.broadcastChannelID {
                    if let cancelPackets = try? CTAPHIDFraming.packetize(
                        channelID: channelID,
                        command: .cancel,
                        payload: Data()
                    ), let cancelPacket = cancelPackets.first {
                        _ = writeReport(cancelPacket, to: device)
                    }
                }
                throw FIDOHIDTransportError.timeout
            }

            CFRunLoopRunInMode(mode, min(remaining, 0.25), true)
        }
    }

    private static func writeReport(_ packet: Data, to device: IOHIDDevice) -> IOReturn {
        packet.withUnsafeBytes { raw in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return kIOReturnBadArgument
            }
            return IOHIDDeviceSetReport(device, kIOHIDReportTypeOutput, 0, base, packet.count)
        }
    }
}
