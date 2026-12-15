package com.tapik.vpn

import org.junit.Assert.*
import org.junit.Test
import java.net.InetAddress

class ServicesRouterTest {
    @Test fun invalidPrefixesAreIgnoredWithoutCrashing() {
        val router = Services.Router(emptyList(), listOf("192.0.2.0/33", "::/129", "192.0.2.0/-1"))
        assertFalse(router.matchesIp(InetAddress.getByName("192.0.2.1").address))
        assertFalse(router.matchesIp(InetAddress.getByName("::1").address))
    }

    @Test fun validPrefixesAndDomainsStillMatch() {
        val router = Services.Router(listOf("example.com"), listOf("192.0.2.0/24", "2001:db8::/32"))
        assertTrue(router.matchesIp(InetAddress.getByName("192.0.2.1").address))
        assertFalse(router.matchesIp(InetAddress.getByName("192.0.3.1").address))
        assertTrue(router.matchesIp(InetAddress.getByName("2001:db8::1").address))
        assertTrue(router.matchesHost("api.example.com"))
        assertFalse(router.matchesHost("notexample.com"))
    }
}
