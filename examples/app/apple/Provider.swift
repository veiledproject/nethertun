import NetworkExtension

/// The extension: the system starts it when the VPN is turned on.
final class Provider: NEPacketTunnelProvider {
    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        // A thread of its own: the engine waits for answers that the system
        // delivers on its queues, and then carries packets until the end.
        Thread.detachNewThread {
            var text = [CChar](repeating: 0, count: 512)
            let provider = Unmanaged.passUnretained(self).toOpaque()
            guard engine_start(provider, &text, text.count) else {
                completionHandler(Self.failure(String(cString: text)))
                return
            }
            completionHandler(nil)
            if !engine_run() {
                self.cancelTunnelWithError(Self.failure("The tunnel failed."))
            }
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        Thread.detachNewThread {
            engine_stop()
            completionHandler()
        }
    }

    private static func failure(_ text: String) -> Error {
        NSError(domain: "tunnel", code: 1, userInfo: [NSLocalizedDescriptionKey: text])
    }
}
