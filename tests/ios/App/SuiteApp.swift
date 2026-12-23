import NetworkExtension
import SwiftUI

/// The tag before every record on the app's standard output, which the
/// runner reads.
private let tag = "nethertun-suite"

/// The library calls these in the extension, which has the suite's records;
/// the app, which is an engine alone, has none.
@_cdecl("suite_record")
func suiteRecord(_ line: UnsafePointer<CChar>) {}
@_cdecl("suite_ask")
func suiteAsk(_ what: UnsafePointer<CChar>) {}
@_cdecl("suite_silent")
func suiteSilent() -> Double { 0 }

/// Starts the packet tunnel, prints the records of its suite, and ends the
/// app with the run. The runner gives the run's name as the app's argument,
/// then `network` for the checks that need the user, and `keep` to leave the
/// VPN's configuration, which the user allowed, for the next run.
@main
struct SuiteApp: App {
    @State private var last = "Starting"
    @State private var asking = false

    var body: some Scene {
        WindowGroup {
            Text(last)
                .font(asking ? .title : .footnote.monospaced())
                .padding()
                #if os(iOS)
                    .task {
                        // A locked phone would put the app to sleep mid-run.
                        UIApplication.shared.isIdleTimerDisabled = true
                        await suite()
                    }
                #endif
        }
    }

    #if os(macOS)
        /// Starts at once: macOS may launch the app without a window.
        init() {
            let app = self
            Task { @MainActor in
                // At a login macOS opens again what ran before it, and would
                // run the suite once more.
                NSApplication.shared.disableRelaunchOnLogin()
                await app.suite()
            }
        }
    #endif

    private func say(_ record: String) {
        print("\(tag): \(record)")
        fflush(stdout)
        last = record
        asking = false
    }

    @MainActor
    private func suite() async {
        let arguments = CommandLine.arguments
        let run = arguments.count > 1 ? arguments[1] : "-"
        // The runner's connection ends when the device's networks change, so
        // it fetches what those checks print from a file.
        if arguments.contains("network") {
            freopen(NSHomeDirectory() + "/Documents/records.txt", "w", stdout)
        }
        var manager: NETunnelProviderManager?
        var code: Int32 = 1
        do {
            let made = try await configured()
            manager = made
            let network = arguments.contains("network") ? "1" : "0"
            try made.connection.startVPNTunnel(options: [
                "run": run as NSString, "network": network as NSString,
            ])
            code = try await follow(made.connection, run: run) ? 0 : 1
        } catch {
            say("\(run) ABORT the packet tunnel could not run: \(error)")
        }
        manager?.connection.stopVPNTunnel()
        if !arguments.contains("keep") { try? await manager?.removeFromPreferences() }
        exit(code)
    }

    /// Returns the app's tunnel, saved in the phone's settings: the user
    /// allows it there the first time.
    private func configured() async throws -> NETunnelProviderManager {
        let kept = try await NETunnelProviderManager.loadAllFromPreferences().first
        let manager = kept ?? NETunnelProviderManager()
        let provider = NETunnelProviderProtocol()
        provider.providerBundleIdentifier = "\(Bundle.main.bundleIdentifier ?? "").tunnel"
        provider.serverAddress = "127.0.0.1"
        manager.protocolConfiguration = provider
        manager.localizedDescription = "Nethertun suite"
        manager.isEnabled = true
        try await manager.saveToPreferences()
        // A configuration can be started only once it is read back.
        try await manager.loadFromPreferences()
        return manager
    }

    /// Prints the suite's records as they come, and returns whether the
    /// suite came to its end.
    private func follow(_ connection: NEVPNConnection, run: String) async throws -> Bool {
        guard let session = connection as? NETunnelProviderSession else { return false }
        var have = 0
        var least = Int.max
        var connected = false
        let start = ContinuousClock.now
        while true {
            try await Task.sleep(for: .milliseconds(100))
            switch session.status {
            case .connected, .reasserting:
                connected = true
            case .disconnected, .invalid:
                if connected || ContinuousClock.now - start > .seconds(30) {
                    let why = await reason(session)
                    say("\(run) ABORT the extension ended before the suite did: \(why)")
                    return false
                }
                continue
            default:
                continue
            }
            guard let answer = await ask(session, have: have) else { continue }
            var lines = answer.split(separator: "\n").map(String.init)
            if !lines.isEmpty, let left = Int(lines.removeFirst()) {
                least = min(least, left)
            }
            have += lines.count
            for tagged in lines {
                if tagged.hasPrefix("ask TELL ") {
                    last = String(tagged.dropFirst("ask TELL ".count))
                    asking = true
                    print("on the phone: \(last)")
                    fflush(stdout)
                    continue
                }
                if tagged.hasPrefix("ask ") {
                    act(String(tagged.dropFirst(4)))
                    continue
                }
                let line = String(tagged.dropFirst("record ".count))
                say(line)
                if line.hasPrefix("\(run) DONE ") {
                    if least != Int.max {
                        print("the least memory left to the extension: \(least >> 20) MiB")
                    }
                    fflush(stdout)
                    return true
                }
                if line.contains(" ABORT ") { return false }
            }
        }
    }

    /// Does what a scenario asks from outside the extension, whose own
    /// traffic leaves outside its tunnel: `SEND <address> <port> <payload>`
    /// sends a datagram, with a hop limit of one so that no router passes it
    /// on, and with `<address>@<interface>` from a socket bound to that
    /// interface; `LOOKUP <name>` looks a name up; and `ENGINE <name>` takes
    /// the tunnel's device from the extension by the handover `name`.
    private func act(_ ask: String) {
        let words = ask.split(separator: " ", maxSplits: 3).map(String.init)
        DispatchQueue.global().async {
            if words.count == 2, words[0] == "ENGINE" {
                print("the app as the engine: \(suite_engine(groupFolder(), words[1]))")
                fflush(stdout)
                return
            }
            var found: UnsafeMutablePointer<addrinfo>?
            if words.count == 2, words[0] == "LOOKUP" {
                if getaddrinfo(words[1], "80", nil, &found) == 0 { freeaddrinfo(found) }
            } else if words.count == 4, words[0] == "SEND" {
                let parts = words[1].split(separator: "@").map(String.init)
                var hints = addrinfo()
                hints.ai_flags = AI_NUMERICHOST
                hints.ai_socktype = SOCK_DGRAM
                guard getaddrinfo(parts[0], words[2], &hints, &found) == 0, let to = found
                else { return }
                defer { freeaddrinfo(found) }
                let socket = socket(to.pointee.ai_family, SOCK_DGRAM, 0)
                guard socket >= 0 else { return }
                defer { close(socket) }
                if parts.count == 2 {
                    var index = if_nametoindex(parts[1])
                    let six = to.pointee.ai_family == AF_INET6
                    guard index != 0, setsockopt(
                        socket, six ? IPPROTO_IPV6 : IPPROTO_IP,
                        six ? IPV6_BOUND_IF : IP_BOUND_IF, &index, 4) == 0
                    else { return }
                }
                var hops: Int32 = 1
                setsockopt(socket, IPPROTO_IP, IP_TTL, &hops, 4)
                setsockopt(socket, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &hops, 4)
                let payload = Array(words[3].utf8)
                sendto(socket, payload, payload.count, 0, to.pointee.ai_addr, to.pointee.ai_addrlen)
            }
        }
    }

    /// Returns the extension's answer, or nil where it gives none within
    /// two seconds: it may be ending.
    private func ask(_ session: NETunnelProviderSession, have: Int) async -> String? {
        await withCheckedContinuation { continuation in
            let once = Once(continuation)
            do {
                try session.sendProviderMessage(Data(String(have).utf8)) { data in
                    once.resume(data.flatMap { String(data: $0, encoding: .utf8) })
                }
            } catch {
                once.resume(nil)
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + 2) { once.resume(nil) }
        }
    }

    /// Returns what the system says ended the extension.
    private func reason(_ session: NEVPNConnection) async -> String {
        await withCheckedContinuation { continuation in
            session.fetchLastDisconnectError { error in
                continuation.resume(returning: error.map { "\($0)" } ?? "no error given")
            }
        }
    }
}

/// A continuation resumed by whichever comes first, the answer or the
/// deadline.
private final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<String?, Never>?

    init(_ continuation: CheckedContinuation<String?, Never>) {
        self.continuation = continuation
    }

    func resume(_ value: String?) {
        let taken = lock.withLock {
            defer { continuation = nil }
            return continuation
        }
        taken?.resume(returning: value)
    }
}
