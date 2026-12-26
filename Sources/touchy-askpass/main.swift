import Darwin
import Foundation
import TouchyAskPassIPC
import TouchyCore

private func writeStderr(_ message: String) {
    ProcessSupport.writeString("\(AppIdentity.askPassExecutableName): \(message)\n", to: STDERR_FILENO)
}

private func writeSecretToStdout(_ secret: borrowing SecretBytes) -> Bool {
    let wroteSecret = secret.withUnsafeBytes { raw in
        ProcessSupport.writeAll(raw, to: STDOUT_FILENO) == nil
    }
    guard wroteSecret else { return false }
    var newline: UInt8 = 0x0A
    return withUnsafeBytes(of: &newline) { raw in
        ProcessSupport.writeAll(raw, to: STDOUT_FILENO) == nil
    }
}

private func runMain() -> Int32 {
    ProcessSupport.disableCoreDumps()
    _ = Darwin.signal(SIGPIPE, SIG_IGN)

    let args = Array(CommandLine.arguments.dropFirst())
    let promptHint = ProcessInfo.processInfo.environment["SSH_ASKPASS_PROMPT"]
    let request = PromptRequest.sshAskPass(arguments: args, promptHint: promptHint)

    let socketURL: URL
    do {
        socketURL = try AskPassSocketPath.defaultSocketURL()
    } catch {
        writeStderr(error.localizedDescription)
        return 1
    }

    let client = AskPassSocketClient()

    do {
        if request.payload == .touchPresence {
            try DaemonLauncher.sendPresenceWithAutoLaunch(
                request,
                client: client,
                socketURL: socketURL
            )
            return 0
        }

        let response = try DaemonLauncher.sendRequestWithAutoLaunch(
            request,
            client: client,
            socketURL: socketURL,
            timeoutSeconds: 180
        )
        switch response {
        case .secret(let secret):
            guard writeSecretToStdout(secret) else {
                writeStderr(L10n.CLI.stdoutWriteFailed)
                return 1
            }
            return 0
        case .approved:
            return 0
        case .presenceAcknowledged:
            return 0
        case .cancelled:
            return 1
        case .notConfirmed:
            return 1
        case .timedOut:
            writeStderr(L10n.Confirm.deniedTimeout)
            return 1
        case .denied(let reason):
            if !reason.isEmpty {
                writeStderr(reason)
            }
            return 1
        case .error(let detail):
            writeStderr(detail)
            return 1
        }
    } catch {
        writeStderr(error.localizedDescription)
        return 1
    }
}

exit(runMain())
