import NetworkExtension
import SwiftUI

/// The app: it saves the VPN in the system's settings, which asks the user the
/// first time, and turns it on and off.
@main
struct TunnelApp: App {
    @State private var status = "Off"
    /// What the user last asked for.
    @State private var wanted = false

    var body: some Scene {
        WindowGroup {
            VStack(spacing: 20) {
                Text(status)
                Button("Turn on") { Task { await turnOn() } }
                Button("Turn off") { Task { await turnOff() } }
            }
            .padding()
            .task {
                // The tunnel may be on from before the app opened.
                if let connection = await existing()?.connection { await show(connection) }
            }
            .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) {
                if let connection = $0.object as? NEVPNConnection {
                    Task { await show(connection) }
                }
            }
        }
    }

    @MainActor
    private func show(_ connection: NEVPNConnection) async {
        switch connection.status {
        case .connecting, .reasserting: status = "Starting"
        case .connected: status = "On"
        case .disconnecting: status = "Stopping"
        default:
            status = "Off"
            do {
                try await connection.fetchLastDisconnectError()
            } catch where connection.status == .disconnected {
                // Often what the extension gave its completion handler.
                status = "Off: \(error.localizedDescription)"
            } catch {
                // It started again meanwhile.
            }
        }
    }

    @MainActor
    private func turnOn() async {
        wanted = true
        do {
            let manager = try await saved()
            // The user may have turned it off while the system asked.
            if wanted { try manager.connection.startVPNTunnel() }
        } catch {
            status = "Failed: \(error.localizedDescription)"
        }
    }

    @MainActor
    private func turnOff() async {
        wanted = false
        await existing()?.connection.stopVPNTunnel()
    }

    /// Returns the app's VPN, where it saved one.
    private func existing() async -> NETunnelProviderManager? {
        try? await NETunnelProviderManager.loadAllFromPreferences().first
    }

    /// Returns the app's VPN, saved in the system's settings.
    private func saved() async throws -> NETunnelProviderManager {
        let all = try await NETunnelProviderManager.loadAllFromPreferences()
        let manager = all.first ?? NETunnelProviderManager()
        let settings = NETunnelProviderProtocol()
        // The extension's bundle identifier, which starts with the app's.
        settings.providerBundleIdentifier = "\(Bundle.main.bundleIdentifier ?? "").tunnel"
        // The server's name, which the system shows to the user.
        settings.serverAddress = "Example"
        manager.protocolConfiguration = settings
        manager.localizedDescription = "Example tunnel"
        manager.isEnabled = true
        try await manager.saveToPreferences()
        // The system starts a VPN only once it is read back.
        try await manager.loadFromPreferences()
        return manager
    }
}
