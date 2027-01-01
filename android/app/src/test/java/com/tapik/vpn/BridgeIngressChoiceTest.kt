package com.tapik.vpn

import java.net.InetAddress
import org.junit.Assert.*
import org.junit.Test

class BridgeIngressChoiceTest {
    private val alternate = BridgeIngressChoice.Spec(BridgeIngressChoice.WORKER, "10.1.2.3", 8443,
        "logical.example.org", "/legacy", "tapik", true, "", "owned-worker.example.org", "/operator/bridge", true)

    @Test fun oldProfilesPreserveLegacyWithoutReinterpretingSettings() {
        assertEquals(BridgeIngressChoice.LEGACY, BridgeIngressChoice.storedMode(false, null))
        assertEquals("", BridgeIngressChoice.storedMode(true, null))
        assertEquals("", BridgeIngressChoice.storedMode(true, 1))
        assertFalse(BridgeIngressChoice.storedAuthorized("true"))
        assertFalse(BridgeIngressChoice.storedAuthorized(1))
        assertTrue(BridgeIngressChoice.storedAuthorized(true))
        assertNull(BridgeIngressChoice.endpoint(alternate.copy(mode=BridgeIngressChoice.LEGACY, authorized=false)))
        assertNotNull(BridgeIngressChoice.validationError(alternate.copy(mode="unknown")))
    }

    @Test fun alternateIngressDialPeerAndLogicalBridgeAreSeparate() {
        val worker = BridgeIngressChoice.endpoint(alternate)!!
        assertEquals("10.1.2.3", worker.logicalBridge)
        assertEquals("owned-worker.example.org", worker.dialHost)
        assertEquals("owned-worker.example.org", worker.tlsHost)
        assertEquals("owned-worker.example.org", worker.hostHeader)
        assertEquals(443, worker.port)
        assertEquals("/operator/bridge", worker.path)
        val cdn = BridgeIngressChoice.endpoint(alternate.copy(mode=BridgeIngressChoice.CDN,
            ingressHost="owned-cdn.example.org", ingressPath="/other"))!!
        assertEquals("owned-cdn.example.org", cdn.dialHost)
        assertEquals(cdn.dialHost, cdn.tlsHost)
        assertEquals("/other", cdn.path)
        assertEquals(worker.logicalBridge, cdn.logicalBridge)
        assertNotEquals(worker, cdn)
    }

    @Test fun verifiedDirectUsesExplicitCaNameAndSavedPort() {
        val direct = BridgeIngressChoice.endpoint(alternate.copy(mode=BridgeIngressChoice.DIRECT,
            logicalServer="8.8.8.8", logicalDomain="bridge.example.org", logicalPath="/tapik",
            ingressHost="", ingressPath=""))!!
        assertEquals("8.8.8.8", direct.dialHost)
        assertEquals("bridge.example.org", direct.tlsHost)
        assertEquals("bridge.example.org:8443", direct.hostHeader)
        assertEquals(8443, direct.port)
        assertNotNull(BridgeIngressChoice.validationError(alternate.copy(mode=BridgeIngressChoice.DIRECT,
            ingressHost="", ingressPath="", logicalServer="127.0.0.1")))
        assertNotNull(BridgeIngressChoice.validationError(alternate.copy(mode=BridgeIngressChoice.DIRECT,
            ingressHost="", ingressPath="", logicalServer="8.8.8.8", logicalDomain="")))
    }

    @Test fun explicitAuthorizationTlsAndNativeTransportAreRequired() {
        for (bad in listOf(alternate.copy(authorized=false), alternate.copy(tls=false),
            alternate.copy(transport="tor-link"), alternate.copy(transport="vless"),
            alternate.copy(fragment="split-5b"), alternate.copy(mode="pt-obfs4"),
            alternate.copy(mode=BridgeIngressChoice.DIRECT)))
            assertNotNull(BridgeIngressChoice.validationError(bad))
    }

    @Test fun invalidHostsAndPathsAreRejectedWithoutNetwork() {
        for (host in listOf("", "https://user:pass@example.org", "www.example.org:443", "127.0.0.1",
            "[::1]", "localhost", "a.local", "a.onion", "a.example", "*.example.org",
            "example.org/foo", "example.org?token", "example.org#frag", "a..example.org",
            "x.example.org\r\nInjected", "name with space.org", "example.org."))
            assertNotNull(BridgeIngressChoice.validationError(alternate.copy(ingressHost=host)))
        for (path in listOf("", "route", "//evil.org", "/a/../b", "/a/./b", "/a%2fb",
            "/a?secret", "/a#fragment", "/a\\b", "/a\r\nheader", "/"+"a".repeat(512)))
            assertNotNull(BridgeIngressChoice.validationError(alternate.copy(ingressPath=path)))
    }

    @Test fun onlyOnePublicPinnedAddressAndMixedAnswersFailClosed() {
        val first = InetAddress.getByAddress(byteArrayOf(8,8,8,8))
        val second = InetAddress.getByAddress(byteArrayOf(1,1,1,1))
        val private = InetAddress.getByAddress(byteArrayOf(127,0,0,1))
        assertEquals(first, BridgeIngressChoice.vettedAddress(listOf(first,second)))
        for (bad in listOf(emptyList(), listOf(first,private), List(17){first}))
            assertThrows(IllegalArgumentException::class.java) { BridgeIngressChoice.vettedAddress(bad) }
    }

    @Test fun wsUpgradeRejectsRedirectAndMismatchedHeaders() {
        val headers = mapOf("upgrade" to "WebSocket", "connection" to "keep-alive, Upgrade",
                            "sec-websocket-accept" to "fixture-accept")
        assertTrue(BridgeIngressChoice.acceptedUpgrade("HTTP/1.1 101 Switching Protocols", headers, "fixture-accept"))
        for (status in listOf("HTTP/1.1 302 Found", "HTTP/1.1 200 OK", "HTTP/1.0 101 Switching Protocols", "101"))
            assertFalse(BridgeIngressChoice.acceptedUpgrade(status, headers, "fixture-accept"))
        for (bad in listOf(headers + ("location" to "https://other.example.org"), headers - "upgrade",
            headers + ("connection" to "close"), headers + ("sec-websocket-accept" to "wrong")))
            assertFalse(BridgeIngressChoice.acceptedUpgrade("HTTP/1.1 101 Switching Protocols", bad, "fixture-accept"))
    }

    @Test fun savedIngressChangeInvalidatesExistingSmartDnsConsentRevision() {
        val a = SavedRouteChoice.selection("saved-profile", "selected worker:one.example.org /old")
        val b = SavedRouteChoice.selection("saved-profile", "selected worker:two.example.org /new")
        val marker = BridgeRouteChoice.Stored.Selected(BridgeRouteChoice.marker(a, "on")!!)
        assertEquals("on", BridgeRouteChoice.effectiveMode(a, "tapik", true, "inherit", marker))
        assertNull(BridgeRouteChoice.effectiveMode(b, "tapik", true, "inherit", marker))
        val auth = SavedRouteChoice.Attempt(BridgeRouteChoice.consent(a,"on"))
        assertEquals(SavedRouteChoice.Claim.SELECTION_CHANGED,
            auth.claim(BridgeRouteChoice.consent(b,"on"), true, true))
    }
}
