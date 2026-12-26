import Foundation
import TouchyCore
import os

final class LogStreamRunner: @unchecked Sendable {
    private static let logExecutableURL = URL(fileURLWithPath: "/usr/bin/log")
    private static let backoffSeconds: [TimeInterval] = [1.0, 2.0, 5.0]
    private static let stableRunDuration: Duration = .seconds(10)
    private static let relevantLineMarkers: [Data] = [
        Data("startQueue".utf8),
        Data("stopQueue".utf8),
        Data("open by IOHIDLibUserClient:".utf8),
        Data("usbsmartcardreaderd".utf8),
    ]

    private struct RunSession {
        let generation: UInt64
        let process: Process
        let pipe: Pipe
        let startedAt: ContinuousClock.Instant
    }

    private enum Lifecycle {
        case idle
        case running(RunSession)
        case waitingRestart(backoffIndex: Int, workItem: DispatchWorkItem)
        case stopped
    }

    private var arguments: [String]
    private let onStateChange: @Sendable (TouchState) -> Void
    private let queue: DispatchQueue
    private let logger: Logger

    private var lifecycle: Lifecycle = .idle
    private var generation: UInt64 = 0
    private var backoffIndex = 0
    private var lineBuffer = LineBuffer()
    private let decoder = JSONDecoder()
    private var detector = TouchDetector()

    init(
        arguments: [String],
        onStateChange: @escaping @Sendable (TouchState) -> Void
    ) {
        self.arguments = arguments
        self.onStateChange = onStateChange
        let bundleID = AppIdentity.resolvedBundleIdentifier()
        self.queue = DispatchQueue(label: "\(bundleID).logStream", qos: .utility)
        self.logger = Logger(subsystem: bundleID, category: "LogStream")
    }

    func start() {
        queue.async { [weak self] in
            guard let self else { return }
            guard case .idle = self.lifecycle else { return }
            self.launchLocked()
        }
    }

    func restart() {
        queue.async { [weak self] in
            guard let self else { return }
            guard !self.isStoppedLocked else { return }
            self.teardownActiveLocked(waitForExit: false)
            self.backoffIndex = 0
            self.emitResetLocked()
            self.launchLocked()
        }
    }

    func updateArguments(_ newArguments: [String]) {
        queue.async { [weak self] in
            guard let self else { return }
            guard !self.isStoppedLocked, self.arguments != newArguments else { return }
            self.arguments = newArguments
            if case .idle = self.lifecycle {
                return
            }
            self.teardownActiveLocked(waitForExit: false)
            self.backoffIndex = 0
            self.emitResetLocked()
            self.launchLocked()
        }
    }

    func stop() {
        queue.sync {
            guard !isStoppedLocked else { return }
            teardownActiveLocked(waitForExit: true)
            lifecycle = .stopped
            emitResetLocked()
        }
    }

    private var isStoppedLocked: Bool {
        if case .stopped = lifecycle {
            return true
        }
        return false
    }

    private func launchLocked() {
        guard !isStoppedLocked else { return }
        if case .running = lifecycle {
            return
        }

        let process = Process()
        let stdoutPipe = Pipe()
        process.executableURL = Self.logExecutableURL
        process.arguments = arguments
        process.standardOutput = stdoutPipe
        process.standardError = FileHandle.nullDevice
        process.standardInput = FileHandle.nullDevice

        generation &+= 1
        let activeGeneration = generation
        lineBuffer.clear(keepingCapacity: true)

        let session = RunSession(
            generation: activeGeneration,
            process: process,
            pipe: stdoutPipe,
            startedAt: .now
        )
        lifecycle = .running(session)

        stdoutPipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let chunk = handle.availableData
            if chunk.isEmpty {
                handle.readabilityHandler = nil
            }
            guard let self else {
                handle.readabilityHandler = nil
                return
            }
            self.queue.async {
                self.handleChunkLocked(chunk, from: handle, generation: activeGeneration)
            }
        }

        process.terminationHandler = { [weak self] terminatedProcess in
            guard let self else { return }
            let status = terminatedProcess.terminationStatus
            let reason = terminatedProcess.terminationReason
            self.queue.async {
                self.handleTerminationLocked(
                    generation: activeGeneration,
                    status: status,
                    reason: reason
                )
            }
        }

        do {
            try process.run()
            try? stdoutPipe.fileHandleForWriting.close()
            logger.debug("Started unified log stream generation=\(activeGeneration)")
        } catch {
            logger.error("Failed to launch /usr/bin/log: \(error.localizedDescription, privacy: .public)")
            stdoutPipe.fileHandleForReading.readabilityHandler = nil
            try? stdoutPipe.fileHandleForWriting.close()
            try? stdoutPipe.fileHandleForReading.close()
            lifecycle = .idle
            emitResetLocked()
            scheduleBackoffRestartLocked()
        }
    }

    private func handleChunkLocked(_ chunk: Data, from handle: FileHandle, generation expectedGeneration: UInt64) {
        guard case .running(let session) = lifecycle, session.generation == expectedGeneration else {
            handle.readabilityHandler = nil
            return
        }
        if chunk.isEmpty {
            handle.readabilityHandler = nil
            flushTrailingBufferLocked()
            return
        }

        let lines = lineBuffer.append(chunk)
        processDecodedLinesLocked(lines)
    }

    private func handleTerminationLocked(
        generation terminatedGeneration: UInt64,
        status: Int32,
        reason: Process.TerminationReason
    ) {
        guard case .running(let session) = lifecycle, session.generation == terminatedGeneration else {
            return
        }

        session.pipe.fileHandleForReading.readabilityHandler = nil
        flushTrailingBufferLocked()
        try? session.pipe.fileHandleForReading.close()
        lineBuffer.clear(keepingCapacity: false)
        lifecycle = .idle

        logger.warning(
            "Unified log stream exited generation=\(terminatedGeneration) status=\(status) reason=\(reason.rawValue)"
        )

        if session.startedAt.duration(to: .now) > Self.stableRunDuration {
            backoffIndex = 0
        }

        emitResetLocked()
        scheduleBackoffRestartLocked()
    }

    private func flushTrailingBufferLocked() {
        let trailingLines = lineBuffer.append(Data([0x0A]))
        processDecodedLinesLocked(trailingLines)
    }

    private func processDecodedLinesLocked(_ lines: [Data]) {
        for line in lines {
            guard Self.mightContainTouchEvent(line) else { continue }
            guard let entry = try? decoder.decode(LogEntry.self, from: line) else { continue }
            let transitions = detector.ingest(entry)
            if !transitions.isEmpty {
                onStateChange(detector.state)
            }
        }
    }

    private static func mightContainTouchEvent(_ line: Data) -> Bool {
        relevantLineMarkers.contains { line.range(of: $0) != nil }
    }

    private func scheduleBackoffRestartLocked() {
        guard !isStoppedLocked else { return }

        let delay = Self.backoffSeconds[min(backoffIndex, Self.backoffSeconds.count - 1)]
        backoffIndex = min(backoffIndex + 1, Self.backoffSeconds.count - 1)
        let scheduledGeneration = generation

        let item = DispatchWorkItem { [weak self] in
            guard let self else { return }
            guard case .waitingRestart = self.lifecycle, self.generation == scheduledGeneration else {
                return
            }
            self.lifecycle = .idle
            self.launchLocked()
        }
        lifecycle = .waitingRestart(backoffIndex: backoffIndex, workItem: item)
        queue.asyncAfter(deadline: .now() + delay, execute: item)
    }

    private func teardownActiveLocked(waitForExit: Bool) {
        generation &+= 1
        lineBuffer.clear(keepingCapacity: false)

        switch lifecycle {
        case .idle, .stopped:
            break
        case .waitingRestart(_, let workItem):
            workItem.cancel()
            lifecycle = .idle
        case .running(let session):
            session.pipe.fileHandleForReading.readabilityHandler = nil
            try? session.pipe.fileHandleForReading.close()
            lifecycle = .idle
            Self.terminateProcess(session.process, wait: waitForExit)
        }
    }

    private func emitResetLocked() {
        let transitions = detector.reset()
        if !transitions.isEmpty {
            onStateChange(detector.state)
        }
    }

    private static func terminateProcess(_ process: Process, wait: Bool) {
        guard process.isRunning else { return }
        process.terminate()
        guard wait else { return }

        let deadline = ContinuousClock.now + .milliseconds(400)
        while process.isRunning && ContinuousClock.now < deadline {
            Thread.sleep(forTimeInterval: 0.01)
        }
        if process.isRunning {
            kill(process.processIdentifier, SIGKILL)
        }
        process.waitUntilExit()
    }
}
