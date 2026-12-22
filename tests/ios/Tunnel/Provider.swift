import NetworkExtension
import os

/// What the suite has for the app, which asks for it in turn: `record` and
/// a record to print, or `ask` and what the app is to send.
private final class Records: @unchecked Sendable {
    static let shared = Records()
    private let lock = NSLock()
    private var lines: [String] = []
    private var asked = ContinuousClock.now

    func add(_ line: String) {
        lock.withLock { lines.append(line) }
    }

    /// Returns the records after the first `count`.
    func after(_ count: Int) -> [String] {
        lock.withLock {
            asked = ContinuousClock.now
            return Array(lines.dropFirst(count))
        }
    }

    /// How long ago the app last asked, in seconds.
    var silent: Double {
        let gone = (ContinuousClock.now - lock.withLock { asked }).components
        return Double(gone.seconds) + Double(gone.attoseconds) / 1e18
    }
}

/// Takes one record from the suite's library.
@_cdecl("suite_record")
func suiteRecord(_ line: UnsafePointer<CChar>) {
    Records.shared.add("record \(String(cString: line))")
}

/// Takes what the app is to do outside the extension.
@_cdecl("suite_ask")
func suiteAsk(_ what: UnsafePointer<CChar>) {
    Records.shared.add("ask \(String(cString: what))")
}

/// Tells the suite how long ago the app last asked.
@_cdecl("suite_silent")
func suiteSilent() -> Double {
    Records.shared.silent
}

/// The packet tunnel whose settings the suite's scenarios make their
/// interfaces from. It carries no traffic of its own.
final class Provider: NEPacketTunnelProvider {
    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let run = options?["run"] as? String ?? "-"
        let network = options?["network"] as? String == "1"
        // The tunnel is up before the scenarios start, since each sets and
        // takes back the settings itself.
        completionHandler(nil)
        // A thread of the suite's own: the crate waits on it for handlers
        // that the system delivers elsewhere.
        let thread = Thread {
            let app = (Bundle.main.bundleIdentifier ?? "").dropLast(".tunnel".count)
            let folder = FileManager.default.containerURL(
                forSecurityApplicationGroupIdentifier: "group.\(app)")
            suite_run(Unmanaged.passUnretained(self).toOpaque(), run, folder?.path ?? "", network)
        }
        thread.stackSize = 4 << 20
        thread.start()
    }

    /// Answers the app, which sends the number of lines it has, with the
    /// memory the system still leaves this process, in bytes, and the
    /// lines after those.
    override func handleAppMessage(_ message: Data, completionHandler: ((Data?) -> Void)?) {
        let have = String(data: message, encoding: .utf8).flatMap { Int($0) } ?? 0
        let answer = [String(os_proc_available_memory())] + Records.shared.after(max(have, 0))
        completionHandler?(answer.joined(separator: "\n").data(using: .utf8))
    }
}
