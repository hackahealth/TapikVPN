package com.tapik.vpn

import android.net.Network
import android.net.VpnService
import java.net.DatagramSocket
import java.net.Socket

/**
 * Candidate adapter. Not instantiated by TapikVpnService or any runtime code.
 * The future owning service must prove this is the physical network and that
 * the epoch callback invalidates on network loss/replacement, revoke, stop,
 * protection or Private DNS/Always-on/lockdown changes.
 */
internal class AndroidDirectDnsBinding(
    private val vpn: VpnService,
    private val network: Network,
    private val networkEpoch: Long,
    private val verifiedCurrentEpoch: () -> Long?,
) : DirectDnsTransport.Binding {
    override fun currentEpoch(): Long? = verifiedCurrentEpoch()?.takeIf { it == networkEpoch }
    override fun protect(socket: DatagramSocket): Boolean =
        !socket.isConnected && currentEpoch() != null && vpn.protect(socket)
    override fun protect(socket: Socket): Boolean =
        !socket.isConnected && currentEpoch() != null && vpn.protect(socket)

    override fun bindPhysicalNetwork(socket: DatagramSocket, epoch: Long): Boolean {
        if (epoch != currentEpoch() || socket.isConnected) return false
        network.bindSocket(socket)
        return epoch == currentEpoch()
    }
    override fun bindPhysicalNetwork(socket: Socket, epoch: Long): Boolean {
        if (epoch != currentEpoch() || socket.isConnected) return false
        network.bindSocket(socket)
        return epoch == currentEpoch()
    }
}
