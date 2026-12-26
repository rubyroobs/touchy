import Darwin
import Foundation
import TouchyAskPassIPC
import TouchyCore

@main
enum TouchyPinentryMain {
    static func main() {
        ProcessSupport.disableCoreDumps()
        _ = Darwin.signal(SIGPIPE, SIG_IGN)

        let action: PinentryCLIAction
        do {
            action = try PinentryCLI.parse(arguments: Array(CommandLine.arguments.dropFirst()))
        } catch {
            ProcessSupport.writeString(
                "\(AppIdentity.pinentryExecutableName): \(error.localizedDescription)\n",
                to: STDERR_FILENO
            )
            exit(1)
        }

        switch action {
        case .showVersion:
            ProcessSupport.writeString(
                "\(AppIdentity.pinentryExecutableName) (\(AppIdentity.appName)) \(PinentrySession.resolvedVersionString())\n",
                to: STDOUT_FILENO
            )
            exit(0)
        case .showHelp:
            ProcessSupport.writeString("\(PinentryCLI.usageText)\n", to: STDOUT_FILENO)
            exit(0)
        case .run(let options):
            var cachedClient: AskPassSocketClient?
            let session = PinentrySession(options: options) { request in
                let client = cachedClient ?? AskPassSocketClient()
                cachedClient = client
                let socketURL = try AskPassSocketPath.defaultSocketURL()
                let timeoutSeconds = max(180, (request.timeoutSeconds ?? 0) + 30)
                return try DaemonLauncher.sendRequestWithAutoLaunch(
                    request,
                    client: client,
                    socketURL: socketURL,
                    timeoutSeconds: timeoutSeconds
                )
            }
            exit(session.run(inputFD: STDIN_FILENO, outputFD: STDOUT_FILENO))
        }
    }
}
