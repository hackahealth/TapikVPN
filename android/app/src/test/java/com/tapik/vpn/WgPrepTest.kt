package com.tapik.vpn

import org.junit.Assert.*
import org.junit.Test

/** Same cases as tests/test_wgprep.py, so the Python and Kotlin versions stay equal. */
class WgPrepTest {
    private val conf = """
        [Interface]
        PrivateKey = cHJpdmF0ZQ==
        Address = 10.0.0.2/32
        DNS = 1.1.1.1, 1.1.1.1, dns.example
        MTU = 1500

        [Peer]
        PublicKey = cHVibGlj
        AllowedIPs = 0.0.0.0/0
        Endpoint = vpn.example.com:51820
    """.trimIndent()

    @Test fun fixesMtuKeepaliveDnsAndEndpoint() {
        val r = WgPrep.prepare(conf, resolve = { listOf("203.0.113.7") })
        assertEquals(WG_EXPECTED, r.text)
        assertTrue(r.notes.contains("MTU 1500 -> 1280"))
        assertTrue(r.notes.contains("Endpoint vpn.example.com -> 203.0.113.7 (DoH)"))
    }

    @Test fun goodConfigIsUnchanged() {
        val good = "[Interface]\nPrivateKey = a\nAddress = 10.0.0.2/32\nMTU = 1380\n\n[Peer]\nPublicKey = b\nEndpoint = 198.51.100.1:51820\nPersistentKeepalive = 25\n"
        val r = WgPrep.prepare(good, resolve = { error("not called") })
        assertEquals(good, r.text)
        assertTrue(r.notes.isEmpty())
    }

    @Test fun missingValuesAreAddedAndForcedMtuWins() {
        val r = WgPrep.prepare("[Interface]\nPrivateKey = a\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = b\nEndpoint = 198.51.100.1:51820", mtu = 1300)
        assertEquals("[Interface]\nPrivateKey = a\nAddress = 10.0.0.2/32\nMTU = 1300\n[Peer]\nPublicKey = b\nEndpoint = 198.51.100.1:51820\nPersistentKeepalive = 25", r.text)
    }

    @Test fun resolverFailureKeepsName() {
        val r = WgPrep.prepare(conf, resolve = { throw java.io.IOException("blocked") })
        assertTrue(r.text.contains("Endpoint = vpn.example.com:51820"))
        assertTrue(r.notes.any { it.startsWith("Endpoint vpn.example.com: not resolved") })
    }

    companion object {
        const val WG_EXPECTED = "[Interface]\nPrivateKey = cHJpdmF0ZQ==\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\nMTU = 1280\n\n" +
            "[Peer]\nPublicKey = cHVibGlj\nAllowedIPs = 0.0.0.0/0\n# Endpoint = vpn.example.com:51820\nEndpoint = 203.0.113.7:51820\nPersistentKeepalive = 25"
    }
}
