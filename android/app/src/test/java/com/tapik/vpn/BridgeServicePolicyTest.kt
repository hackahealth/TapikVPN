package com.tapik.vpn

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class BridgeServicePolicyTest {
    private fun wire() = JSONObject("""{"service_routing":{"version":1,"enabled":true,"groups":[{"id":"ai","label":"AI","routes":["tor","block","smartdns"]},{"id":"custom","label":"Office","routes":["office","block"]}],"default_routes":["direct","block"]}}""")
    private val choice = BridgeServicePolicy.Choice(mapOf("ai" to "tor", "custom" to "office"), "block")
    @Test fun onlyAdvertisedValuesAndExactGroupSet() {
        val cat = BridgeServicePolicy.catalog(wire())!!
        assertTrue(BridgeServicePolicy.allowed(choice,cat))
        assertFalse(BridgeServicePolicy.allowed(choice.copy(default="smartdns"),cat))
        assertFalse(BridgeServicePolicy.allowed(choice.copy(groups=mapOf("ai" to "tor")),cat))
        assertFalse(BridgeServicePolicy.allowed(choice.copy(groups=choice.groups + ("custom" to "tor")),cat))
        assertFalse(BridgeServicePolicy.allowed(choice.copy(groups=choice.groups + ("extra" to "direct")),cat))
    }
    @Test fun catalogMalformedDisabledAndLegacy() {
        assertNull(BridgeServicePolicy.catalog(JSONObject()))
        for (v in listOf(0, 2, "1")) assertNull(BridgeServicePolicy.catalog(wire().apply { getJSONObject("service_routing").put("version",v) }))
        assertNull(BridgeServicePolicy.catalog(wire().apply { getJSONObject("service_routing").put("enabled",false) }))
        assertNull(BridgeServicePolicy.catalog(wire().apply {
            val a=getJSONObject("service_routing").getJSONArray("groups");a.put(a.getJSONObject(0))
        }))
    }
    @Test fun exactAckAndConsent() {
        val ack=JSONObject(choice.encode()).put("accepted",true)
        val info=JSONObject().put("service_routing_ack",ack)
        assertTrue(BridgeServicePolicy.acknowledged(choice,info))
        assertFalse(BridgeServicePolicy.acknowledged(choice.copy(default="direct"),info))
        assertFalse(BridgeServicePolicy.acknowledged(choice,JSONObject()))
        ack.put("accepted","true");assertFalse(BridgeServicePolicy.acknowledged(choice,info))
        val identity=SavedRouteChoice.selection("a","synthetic")
        val encoded=choice.encode()
        val marker=BridgeRouteChoice.marker(identity,"inherit",policy=encoded)!!
        assertEquals(BridgeRouteChoice.Stored.Selected(marker),BridgeRouteChoice.decode(BridgeRouteChoice.encode(marker)))
        assertNull(BridgeRouteChoice.marker(identity,"on",policy=encoded))
        assertNull(BridgeRouteChoice.marker(identity,"inherit",egress="tor",policy=encoded))
        assertNotEquals(BridgeRouteChoice.consent(identity,"inherit"),BridgeRouteChoice.consent(identity,"inherit",policy=encoded))
    }
}
