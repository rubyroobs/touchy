import Foundation
import IOKit
import IOKit.hid
import TouchyCore
import os

public struct FIDODeviceInfo: Equatable, Hashable, Sendable {
    public let id: String
    public let productName: String
    public let manufacturer: String?
    public let vendorID: Int
    public let productID: Int
    public let locationID: Int
    public let aaguidHex: String?
    public let supportsClientPin: Bool
    public let ctap2Probed: Bool
    public let retriesRemaining: Int?

    public init(
        id: String,
        productName: String,
        manufacturer: String? = nil,
        vendorID: Int,
        productID: Int,
        locationID: Int = 0,
        aaguidHex: String? = nil,
        supportsClientPin: Bool = false,
        ctap2Probed: Bool = false,
        retriesRemaining: Int? = nil
    ) {
        self.id = id
        self.productName = productName
        self.manufacturer = manufacturer
        self.vendorID = vendorID
        self.productID = productID
        self.locationID = locationID
        self.aaguidHex = aaguidHex
        self.supportsClientPin = supportsClientPin
        self.ctap2Probed = ctap2Probed
        self.retriesRemaining = retriesRemaining
    }

    public func displayName(aliases: [String: String]) -> String {
        resolvedName(aliases: aliases) ?? "FIDO2 Key (\(id))"
    }

    public func resolvedName(aliases: [String: String]) -> String? {
        if let alias = nonEmptyTrimmed(aliases[id]) {
            return alias
        }
        let lowerID = id.lowercased()
        if lowerID != id, let alias = nonEmptyTrimmed(aliases[lowerID]) {
            return alias
        }
        if let aaguidHex {
            if let alias = nonEmptyTrimmed(aliases[aaguidHex]) {
                return alias
            }
            let lowerAAGUID = aaguidHex.lowercased()
            if lowerAAGUID != aaguidHex, let alias = nonEmptyTrimmed(aliases[lowerAAGUID]) {
                return alias
            }
        }
        let vidPidKey = String(format: "%04x:%04x", vendorID, productID)
        if let alias = nonEmptyTrimmed(aliases[vidPidKey]) {
            return alias
        }
        if let trimmedProduct = nonEmptyTrimmed(productName) {
            return trimmedProduct
        }
        if let trimmedManufacturer = nonEmptyTrimmed(manufacturer) {
            return trimmedManufacturer
        }
        return nil
    }

    public static func makeDeviceID(
        vendorID: Int,
        productID: Int,
        serialNumber: String?,
        locationID: Int
    ) -> String {
        let vidPid = String(format: "%04x:%04x", vendorID, productID)
        if let serial = serialNumber?.trimmingCharacters(in: .whitespacesAndNewlines), !serial.isEmpty {
            return "\(vidPid):\(serial)"
        }
        if locationID != 0 {
            return String(format: "%@:loc-%08x", vidPid, UInt32(bitPattern: Int32(truncatingIfNeeded: locationID)))
        }
        return vidPid
    }

    private func nonEmptyTrimmed(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }
}

private final class UnmanagedMonitorBox: @unchecked Sendable {
    let value: Unmanaged<MonitorSession>

    init(_ value: Unmanaged<MonitorSession>) {
        self.value = value
    }
}

private final class MonitorSession: @unchecked Sendable {
    let manager: IOHIDManager
    let queue: DispatchQueue
    let onRemove: @Sendable ([String]) -> Void

    private let cancelled = OSAllocatedUnfairLock(initialState: false)
    var deviceIDsByRef: [UnsafeMutableRawPointer: String] = [:]

    init(
        manager: IOHIDManager,
        queue: DispatchQueue,
        onRemove: @escaping @Sendable ([String]) -> Void
    ) {
        self.manager = manager
        self.queue = queue
        self.onRemove = onRemove
    }

    var isCancelled: Bool {
        cancelled.withLock { $0 }
    }

    func markCancelled() {
        cancelled.withLock { $0 = true }
    }
}

private func fidoDeviceMatchedCallback(
    context: UnsafeMutableRawPointer?,
    result: IOReturn,
    sender: UnsafeMutableRawPointer?,
    device: IOHIDDevice
) {
    guard result == kIOReturnSuccess, let context else { return }
    let session = Unmanaged<MonitorSession>.fromOpaque(context).takeUnretainedValue()
    guard !session.isCancelled else { return }

    let refKey = Unmanaged.passUnretained(device).toOpaque()
    session.deviceIDsByRef[refKey] = FIDODeviceManager.extractDeviceID(from: device)
}

private func fidoDeviceRemovedCallback(
    context: UnsafeMutableRawPointer?,
    result: IOReturn,
    sender: UnsafeMutableRawPointer?,
    device: IOHIDDevice
) {
    guard result == kIOReturnSuccess, let context else { return }
    let session = Unmanaged<MonitorSession>.fromOpaque(context).takeUnretainedValue()
    guard !session.isCancelled else { return }

    let refKey = Unmanaged.passUnretained(device).toOpaque()
    let removedID =
        session.deviceIDsByRef.removeValue(forKey: refKey)
        ?? FIDODeviceManager.extractDeviceID(from: device)

    session.onRemove([removedID])
}

public final class FIDODeviceManager: Sendable {
    private static let logger = Logger(
        subsystem: AppIdentity.resolvedBundleIdentifier(),
        category: "FIDODeviceManager"
    )

    private let transportTimeout: TimeInterval
    private let activeSession = OSAllocatedUnfairLock<MonitorSession?>(initialState: nil)

    public init(transportTimeout: TimeInterval = 5.0) {
        self.transportTimeout = transportTimeout
    }

    deinit {
        stopMonitoring()
    }

    public func listDevices(probeCTAP2: Bool = true) -> [FIDODeviceInfo] {
        let manager = IOHIDManagerCreate(kCFAllocatorDefault, IOOptionBits(kIOHIDOptionsTypeNone))
        IOHIDManagerSetDeviceMatching(manager, FIDOHIDTransport.matchingDictionary() as CFDictionary)

        let openResult = IOHIDManagerOpen(manager, IOOptionBits(kIOHIDOptionsTypeNone))
        guard openResult == kIOReturnSuccess else {
            Self.logger.debug(
                "IOHIDManagerOpen failed with 0x\(String(format: "%08x", UInt32(bitPattern: openResult)))"
            )
            return []
        }
        defer {
            IOHIDManagerClose(manager, IOOptionBits(kIOHIDOptionsTypeNone))
        }

        guard let deviceSet = IOHIDManagerCopyDevices(manager) as? Set<IOHIDDevice> else {
            return []
        }

        let devices = deviceSet.map { device in
            Self.buildDeviceInfo(from: device, timeout: transportTimeout, probeCTAP2: probeCTAP2)
        }
        return devices.sorted { lhs, rhs in
            if lhs.id != rhs.id {
                return lhs.id < rhs.id
            }
            return lhs.locationID < rhs.locationID
        }
    }

    public func verifyPin(
        _ pin: borrowing SecretBytes,
        deviceID: String
    ) -> PINVerificationResult {
        let manager = IOHIDManagerCreate(kCFAllocatorDefault, IOOptionBits(kIOHIDOptionsTypeNone))
        IOHIDManagerSetDeviceMatching(manager, FIDOHIDTransport.matchingDictionary() as CFDictionary)

        let openResult = IOHIDManagerOpen(manager, IOOptionBits(kIOHIDOptionsTypeNone))
        if openResult == kIOReturnNotPermitted {
            return .transportError(FIDOHIDTransportError.permissionDenied.localizedDescription)
        }
        guard openResult == kIOReturnSuccess else {
            return .transportError(FIDOHIDTransportError.openFailed(openResult).localizedDescription)
        }
        defer {
            IOHIDManagerClose(manager, IOOptionBits(kIOHIDOptionsTypeNone))
        }

        guard let deviceSet = IOHIDManagerCopyDevices(manager) as? Set<IOHIDDevice> else {
            return .transportError("FIDO2 device '\(deviceID)' not found.")
        }

        guard let matchedDevice = deviceSet.first(where: { Self.extractDeviceID(from: $0) == deviceID }) else {
            return .transportError("FIDO2 device '\(deviceID)' not found.")
        }

        guard let targetDevice = Self.detachedDevice(from: matchedDevice) else {
            return .transportError("Unable to open independent HID handle for FIDO2 device '\(deviceID)'.")
        }
        do {
            let transport = try FIDOHIDTransport(device: targetDevice, timeout: transportTimeout)
            defer { transport.close() }
            let client = CTAP2Client(transport: transport)
            return client.verifyPin(pin)
        } catch {
            return .transportError(error.localizedDescription)
        }
    }

    public func startMonitoringRemovals(onRemove: @escaping @Sendable ([String]) -> Void) {
        stopMonitoring()

        let hidManager = IOHIDManagerCreate(kCFAllocatorDefault, IOOptionBits(kIOHIDOptionsTypeNone))
        IOHIDManagerSetDeviceMatching(hidManager, FIDOHIDTransport.matchingDictionary() as CFDictionary)

        let queue = DispatchQueue(label: "\(AppIdentity.resolvedBundleIdentifier()).fido-monitor")
        let session = MonitorSession(
            manager: hidManager,
            queue: queue,
            onRemove: onRemove
        )
        let retained = Unmanaged.passRetained(session)
        let releaseBox = UnmanagedMonitorBox(retained)

        IOHIDManagerRegisterDeviceMatchingCallback(hidManager, fidoDeviceMatchedCallback, retained.toOpaque())
        IOHIDManagerRegisterDeviceRemovalCallback(hidManager, fidoDeviceRemovedCallback, retained.toOpaque())
        IOHIDManagerSetDispatchQueue(hidManager, queue)
        IOHIDManagerSetCancelHandler(hidManager) {
            releaseBox.value.release()
        }

        activeSession.withLock { $0 = session }

        IOHIDManagerActivate(hidManager)
    }

    public func stopMonitoring() {
        let session = activeSession.withLock { current -> MonitorSession? in
            let existing = current
            current = nil
            return existing
        }

        guard let session else { return }
        session.markCancelled()
        IOHIDManagerCancel(session.manager)
    }

    static func extractDeviceID(from device: IOHIDDevice) -> String {
        let vendorID = intProperty(device, key: kIOHIDVendorIDKey) ?? 0
        let productID = intProperty(device, key: kIOHIDProductIDKey) ?? 0
        let locationID = intProperty(device, key: kIOHIDLocationIDKey) ?? 0
        let serialNumber = stringProperty(device, key: kIOHIDSerialNumberKey)
        return FIDODeviceInfo.makeDeviceID(
            vendorID: vendorID,
            productID: productID,
            serialNumber: serialNumber,
            locationID: locationID
        )
    }

    static func buildDeviceInfo(
        from device: IOHIDDevice,
        timeout: TimeInterval,
        probeCTAP2: Bool = true
    ) -> FIDODeviceInfo {
        let vendorID = intProperty(device, key: kIOHIDVendorIDKey) ?? 0
        let productID = intProperty(device, key: kIOHIDProductIDKey) ?? 0
        let locationID = intProperty(device, key: kIOHIDLocationIDKey) ?? 0
        let productName = stringProperty(device, key: kIOHIDProductKey) ?? "FIDO2 Device"
        let manufacturer = stringProperty(device, key: kIOHIDManufacturerKey)
        let serialNumber = stringProperty(device, key: kIOHIDSerialNumberKey)
        let id = FIDODeviceInfo.makeDeviceID(
            vendorID: vendorID,
            productID: productID,
            serialNumber: serialNumber,
            locationID: locationID
        )

        var aaguidHex: String?
        var supportsClientPin = false
        var ctap2Probed = false
        var retriesRemaining: Int?

        if probeCTAP2 {
            if let targetDevice = detachedDevice(from: device) {
                do {
                    let transport = try FIDOHIDTransport(device: targetDevice, timeout: timeout)
                    defer { transport.close() }
                    let client = CTAP2Client(transport: transport)
                    let info = try client.getInfo()
                    ctap2Probed = true
                    aaguidHex = info.aaguidHex
                    supportsClientPin = info.clientPinSet == true
                    if info.clientPinSet == true {
                        let pinProtocol: UInt8 = info.pinUvAuthProtocols.contains(2) ? 2 : 1
                        retriesRemaining = try? client.getPinRetries(pinProtocol: pinProtocol)
                    }
                } catch {
                    Self.logger.debug("CTAP2 probe skipped for \(id): \(error.localizedDescription)")
                }
            } else {
                Self.logger.debug("CTAP2 probe skipped for \(id): unable to open detached HID device handle.")
            }
        }

        return FIDODeviceInfo(
            id: id,
            productName: productName,
            manufacturer: manufacturer,
            vendorID: vendorID,
            productID: productID,
            locationID: locationID,
            aaguidHex: aaguidHex,
            supportsClientPin: supportsClientPin,
            ctap2Probed: ctap2Probed,
            retriesRemaining: retriesRemaining
        )
    }

    private static func detachedDevice(from device: IOHIDDevice) -> IOHIDDevice? {
        let service = IOHIDDeviceGetService(device)
        guard service != MACH_PORT_NULL else {
            return nil
        }
        return IOHIDDeviceCreate(kCFAllocatorDefault, service)
    }

    private static func stringProperty(_ device: IOHIDDevice, key: String) -> String? {
        guard let raw = IOHIDDeviceGetProperty(device, key as CFString) as? String else {
            return nil
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private static func intProperty(_ device: IOHIDDevice, key: String) -> Int? {
        guard let number = IOHIDDeviceGetProperty(device, key as CFString) as? NSNumber else {
            return nil
        }
        return number.intValue
    }
}
