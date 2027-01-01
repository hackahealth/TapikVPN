package com.tapik.vpn
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class BridgeServiceUdpTest {
    private fun offer() = JSONObject("""{"service_routing_capabilities":{"version":1,"udp":{"mode":"named-direct-only","enabled":true,"requires_hostname":true},"routes":{"direct":{"tcp":true,"udp":true,"quic":true},"tor":{"tcp":true,"udp":true}}},"service_udp_ack":{"version":1,"accepted":true}}""")
    private val target = BridgeProtocol.encodeAddress("video.example",443)
    @Test fun explicitAllowAndStrictAck() {
        val cap=BridgeServiceUdp.capability(offer())
        assertNotNull(cap); assertTrue(cap!!.directQuic)
        assertTrue(BridgeServiceUdp.permitted(BridgeServicePolicy.Choice(mapOf("video" to "direct"),"block"),cap))
        assertFalse(BridgeServiceUdp.permitted(BridgeServicePolicy.Choice(mapOf("video" to "tor"),"block"),cap))
        assertFalse(BridgeServiceUdp.acknowledged(offer().apply{getJSONObject("service_udp_ack").put("accepted","true")}))
        assertTrue(BridgeServiceUdp.acknowledged(offer()))
        assertNull(BridgeServiceUdp.capability(JSONObject()))
        assertNull(BridgeServiceUdp.capability(offer().apply { getJSONObject("service_routing_capabilities").getJSONObject("udp").put("requires_hostname",false) }))
    }
    @Test fun refusesDnsNumericQuicUnlessExplicitlyNegotiated() {
        assertTrue(BridgeServiceUdp.destination(target,true))
        assertFalse(BridgeServiceUdp.destination(target,false))
        for (port in listOf(53,853)) assertFalse(BridgeServiceUdp.destination(BridgeProtocol.encodeAddress("dns.example",port),true))
        assertFalse(BridgeServiceUdp.destination(BridgeProtocol.encodeAddress("192.0.2.1",443),true))
        assertFalse(BridgeServiceUdp.destination(BridgeProtocol.encodeAddress("2001:db8::1",443),true))
        assertFalse(BridgeServiceUdp.destination(target+byteArrayOf(0),true))
    }
    @Test fun boundedFrameAndMatchingPeer() {
        val bytes=byteArrayOf(99)
        assertEquals(1,BridgeServiceUdp.parseFrame(target+bytes,target.size,true)?.payloadSize)
        assertNull(BridgeServiceUdp.parseFrame(target,target.size,true))
        assertNull(BridgeServiceUdp.parseFrame(target+ByteArray(65520),target.size,true))
        val peer=BridgeProtocol.encodeAddress("192.0.2.1",443)
        assertArrayEquals(peer,BridgeServiceUdp.numericPeer(target,peer+bytes))
        assertNull(BridgeServiceUdp.numericPeer(target,BridgeProtocol.encodeAddress("192.0.2.1",444)+bytes))
        assertNull(BridgeServiceUdp.numericPeer(target,target+bytes))
    }
    @Test fun namedUdpConsentAndMarkerCannotFallBack() {
        val id=SavedRouteChoice.selection("profile","rev")
        val policy=BridgeServicePolicy.Choice(mapOf("video" to "direct"),"block").encode()
        val marker=BridgeRouteChoice.marker(id,"inherit",policy=policy,namedUdp=true)!!
        val encoded=BridgeRouteChoice.encode(marker)
        assertEquals(BridgeRouteChoice.Stored.Selected(marker),BridgeRouteChoice.decode(encoded))
        assertNull(BridgeRouteChoice.marker(id,"inherit",namedUdp=true))
        assertNotEquals(BridgeRouteChoice.consent(id,"inherit",policy=policy),BridgeRouteChoice.consent(id,"inherit",policy=policy,namedUdp=true))
    }
}
