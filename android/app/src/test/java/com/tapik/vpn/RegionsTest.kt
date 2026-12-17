package com.tapik.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** Iran-direct list checks (same cases as tests/test_region_routes.py) and the inverted router. */
class RegionsTest {
    private fun host(name: String): ByteArray {
        val b = name.toByteArray()
        return byteArrayOf(3, b.size.toByte()) + b + byteArrayOf(1, -69)
    }

    private fun ip(vararg octets: Int) = byteArrayOf(1) + octets.map { it.toByte() }.toByteArray() + byteArrayOf(1, -69)

    @Test fun goodListPasses() {
        val list = Regions.validate(20261217, "2026-12-17", listOf("ir", "Digikala.com"),
            listOf("2.144.0.0/14", "5.22.0.0/15", "2a01:5ec0::/29"))
        assertEquals(listOf("digikala.com", "ir"), list.domains)
        assertTrue(Regions.summary(list).contains("2 IPv4 / 1 IPv6"))
    }

    @Test fun unsafeEntriesRejected() {
        for (c in listOf("10.0.0.0/8", "127.0.0.0/8", "0.0.0.0/0", "1.0.0.0/4", "5.22.0.1/15", "fd00::/8",
                "192.168.1.0/24", "100.64.0.0/10", "fe80::/10", "nope", "example.com/24", "2.144.0.0")) {
            try {
                Regions.validate(1, "", listOf("ir"), listOf(c))
                fail("accepted $c")
            } catch (e: Regions.RegionException) { }
        }
        try {
            Regions.validate(1, "", listOf("bad domain"), emptyList())
            fail("accepted bad domain")
        } catch (e: Regions.RegionException) { }
    }

    @Test fun invertedRouterSendsOnlyDomesticDirect() {
        val list = Regions.validate(1, "", listOf("ir", "digikala.com"), listOf("2.144.0.0/14"))
        val router = Services.Router(list.domains, list.cidrs, direct = true)
        assertFalse(router.matches(host("shaparak.ir")))          // direct
        assertFalse(router.matches(host("www.digikala.com")))
        assertFalse(router.matches(ip(2, 145, 1, 1)))
        assertTrue(router.matches(host("google.com")))           // tunnel
        assertTrue(router.matches(host("ir.example.com")))
        assertTrue(router.matches(ip(8, 8, 8, 8)))
        val selected = Services.Router(listOf("claude.ai"), emptyList())
        assertTrue(selected.matches(host("claude.ai")))
        assertFalse(selected.matches(host("google.com")))
    }
}
