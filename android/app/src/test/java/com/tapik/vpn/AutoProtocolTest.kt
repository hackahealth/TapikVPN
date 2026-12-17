package com.tapik.vpn

import org.junit.Assert.*
import org.junit.Test

class AutoProtocolTest {
    private fun check(id: String, group: String, status: String, data: Map<String, Any?> = emptyMap()) =
        DiagCheck(id, group, status, "", data = data)

    private val profiles = listOf(
        Profile(id = "o", name = "ovpn", transport = "openvpn-link", port = 1194),
        Profile(id = "w", name = "wg", transport = "wireguard-link", port = 51820),
        Profile(id = "b", name = "bridge", transport = "tapik", port = 443),
        Profile(id = "t", name = "tor", transport = "tor-link"),
    )

    @Test fun dpiPutsTheBridgeFirstAndOpenVpnLast() {
        val report = DiagVerdict.build(listOf(
            check("sni_trap", "dpi", Diagnose.FAIL), check("sni_modes", "dpi", Diagnose.WARN, mapOf("working" to listOf("split_2b"))),
            check("tcp_1194", "ports", Diagnose.FAIL)))
        val order = AutoProtocol.rank(profiles, report).map { it.profile.id }
        assertEquals("b", order.first())
        assertEquals("o", order.last())
    }

    @Test fun blockedBridgeTlsKeepsBridgeWithSplitMode() {
        val report = DiagVerdict.build(listOf(
            check("bridge_tls", "bridge", Diagnose.FAIL, mapOf("tcp_ok" to true)),
            check("bridge_modes", "bridge", Diagnose.WARN, mapOf("working" to listOf("rec_split_2")))))
        val best = AutoProtocol.rank(profiles, report).first { it.profile.id == "b" }
        assertEquals("rec_split_2", best.fragment)
    }

    @Test fun unreachableBridgeMovesDown() {
        val report = DiagVerdict.build(listOf(check("bridge_tls", "bridge", Diagnose.FAIL, mapOf("tcp_ok" to false))))
        assertEquals("b", AutoProtocol.rank(profiles, report).last().profile.id)
    }
}
