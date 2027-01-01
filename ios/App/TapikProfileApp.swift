import SwiftUI
import NetworkExtension
import UniformTypeIdentifiers

@main
struct TapikProfileApp: App {
    var body: some Scene { WindowGroup { ImportScreen() } }
}

private struct ImportScreen: View {
    @State private var manager: NETunnelProviderManager?
    @State private var state: NEVPNStatus = .invalid
    @State private var pending: BridgeProfile?
    @State private var endpoint = ""
    @State private var dns = ""
    @State private var stored = false
    @State private var chooser = false
    @State private var busy = true
    @State private var message = ""
    private var providerID: String { (Bundle.main.bundleIdentifier ?? "") + ".Tunnel" }
    private var idle: Bool { state == .invalid || state == .disconnected }

    var body: some View {
        NavigationStack {
            Form {
                Section("Bridge profile") {
                    Text("Choose the WireGuard .conf supplied by your own Tapik administrator.")
                    Button("Choose profile") { chooser = true }.disabled(!idle)
                    if pending != nil {
                        Text("Endpoint: " + endpoint)
                        Text("DNS: " + dns)
                        Text("This profile requests all IPv4 and IPv6 traffic. Saving does not start the VPN.")
                        Button("Save on this device") {
                            guard let value = pending else { return }
                            do {
                                try ProfileVault.save(value); stored = true
                                pending = nil; message = "Saved. Connect when ready."
                            } catch { message = "Could not save this profile." }
                        }
                        Button("Discard", role: .cancel) { pending = nil }
                    }
                }
                Section("VPN") {
                    Text(state == .connected ? "Connected" : idle ? "Disconnected" : "Changing state")
                    Button("Connect") { busy = true; Task { await connect() } }
                        .disabled(!idle || !stored || pending != nil)
                    Button("Disconnect") { manager?.connection.stopVPNTunnel() }
                        .disabled(idle)
                    Button("Forget saved profile", role: .destructive) {
                        do { try ProfileVault.forget(); stored = false; pending = nil; message = "Forgotten." }
                        catch { message = "Could not remove this profile." }
                    }.disabled(!idle || !stored)
                }
                if !message.isEmpty { Text(message) }
            }
            .navigationTitle("TapikVPN")
            .disabled(busy)
            .task { await load() }
            .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { _ in
                state = manager?.connection.status ?? .invalid
            }
            .fileImporter(isPresented: $chooser, allowedContentTypes: [.data]) { result in
                pending = nil; message = ""
                do {
                    let url = try result.get()
                    let scoped = url.startAccessingSecurityScopedResource()
                    defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                    let f = try FileHandle(forReadingFrom: url); defer { try? f.close() }
                    var bytes = Data()
                    while bytes.count <= 16_384 {
                        guard let chunk = try f.read(upToCount: 16_385 - bytes.count), !chunk.isEmpty else { break }
                        bytes.append(chunk)
                    }
                    let profile = try BridgeProfile(bytes)
                    endpoint = try profile.field(Int32(TAP_ENDPOINT))
                    dns = try profile.field(Int32(TAP_DNS))
                    pending = profile
                } catch { message = "No valid Tapik bridge profile selected." }
            }
        }
    }

    @MainActor private func load() async {
        defer { busy = false }
        do {
            let all = try await NETunnelProviderManager.loadAllFromPreferences()
            manager = all.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerID }
            state = manager?.connection.status ?? .invalid
            stored = (try? ProfileVault.read()) != nil
        } catch { message = "Could not load VPN settings." }
    }

    @MainActor private func connect() async {
        defer { busy = false }
        do {
            let saved = try ProfileVault.read()
            let vpn = manager ?? NETunnelProviderManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = providerID
            proto.serverAddress = try saved.field(Int32(TAP_ENDPOINT))
            vpn.protocolConfiguration = proto
            vpn.localizedDescription = "TapikVPN"
            vpn.isOnDemandEnabled = false
            vpn.isEnabled = true
            try await vpn.saveToPreferences()
            try await vpn.loadFromPreferences()
            manager = vpn
            // No private configuration in preferences, start options, logs or clipboard.
            try vpn.connection.startVPNTunnel()
            state = vpn.connection.status
            message = ""
        } catch { message = "Connection not started. Check the profile and system VPN permission." }
    }
}
