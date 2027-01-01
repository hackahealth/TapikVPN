import Foundation
import NetworkExtension
import WireGuardKit

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private lazy var adapter = WireGuardAdapter(with: self) { _, _ in }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        do {
            let profile = try ProfileVault.read()
            func f(_ key: Int) throws -> String { try profile.field(Int32(key)) }
            guard let privateKey = try PrivateKey(base64Key: f(Int(TAP_PRIVATE))),
                  let address = try IPAddressRange(from: f(Int(TAP_ADDRESS))),
                  let dns = try DNSServer(from: f(Int(TAP_DNS))),
                  let mtu = try UInt16(f(Int(TAP_MTU))),
                  let publicKey = try PublicKey(base64Key: f(Int(TAP_PUBLIC))),
                  let endpoint = try Endpoint(from: f(Int(TAP_ENDPOINT))),
                  let v4 = IPAddressRange(from: "0.0.0.0/0"),
                  let v6 = IPAddressRange(from: "::/0") else { throw ProfileError.invalid }
            var local = InterfaceConfiguration(privateKey: privateKey)
            local.addresses = [address]; local.dns = [dns]; local.mtu = mtu
            var peer = PeerConfiguration(publicKey: publicKey)
            peer.endpoint = endpoint; peer.allowedIPs = [v4, v6]
            let keepalive = try f(Int(TAP_KEEPALIVE))
            peer.persistentKeepAlive = keepalive.isEmpty ? nil : UInt16(keepalive)
            adapter.start(tunnelConfiguration: TunnelConfiguration(name: "TapikVPN", interface: local, peers: [peer])) {
                completionHandler($0)
            }
        } catch {
            completionHandler(NSError(domain: "TapikVPN.Profile", code: 1,
                 userInfo: [NSLocalizedDescriptionKey: "Unlock this device and verify the imported profile."]))
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        adapter.stop { _ in completionHandler() }
    }
}
