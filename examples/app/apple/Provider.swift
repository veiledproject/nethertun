import NetworkExtension

/// The extension: the system starts it when the VPN is turned on.
final class Provider: NEPacketTunnelProvider {
    /// Starts and stops the engine, one after the other. A queue of its own,
    /// since the engine waits for answers the system delivers on others.
    private let queue = DispatchQueue(label: "engine")
    /// The engine's session, which `queue` alone uses.
    private var session: Int64 = 0

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        queue.async {
            var text = [CChar](repeating: 0, count: 512)
            let provider = Unmanaged.passUnretained(self).toOpaque()
            let session = engine_start(provider, &text, text.count)
            guard session != 0 else {
                completionHandler(Self.failure(String(cString: text)))
                return
            }
            self.session = session
            completionHandler(nil)
            // Carries packets until the end, beside the queue.
            Thread.detachNewThread {
                if !engine_run(session) {
                    self.cancelTunnelWithError(Self.failure("The tunnel failed."))
                }
            }
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        queue.async {
            engine_stop(self.session)
            completionHandler()
        }
    }

    private static func failure(_ text: String) -> Error {
        NSError(domain: "tunnel", code: 1, userInfo: [NSLocalizedDescriptionKey: text])
    }
}
