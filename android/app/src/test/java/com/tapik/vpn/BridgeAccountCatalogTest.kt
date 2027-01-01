package com.tapik.vpn

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class BridgeAccountCatalogTest {
    private fun obj() = JSONObject().put("version",1).put("bridge_default_allowed",false).put("smart_dns_choice",false)
    private fun row(name:String) = JSONObject().put("id",name).put("kind","socks5").put("transport","tcp-ip-only").put("available",true)
    private fun read(vararg rows:JSONObject) = BridgeAccountCatalog.read(JSONObject().put("route_catalog",obj().put("routes",JSONArray(rows.toList()))))
    @Test fun fieldsAreStrictAndOnlyVisibleForThisReply() {
        val one = read(row("office").put("provider","openvpn-sidecar").put("credentials","not for display"),row("other").put("health","unavailable"))
        assertNotNull(one.catalog); assertFalse(one.catalog!!.bridgeDefault)
        assertEquals("unknown",one.catalog.routes[0].health); assertTrue(one.catalog.routes[0].sidecar)
        assertFalse(one.catalog.routes[1].available); assertFalse(one.toString().contains("not for display"))
        assertNull(read(row("duplicate"),row("duplicate")).catalog)
        assertNull(read(row("bad\nname")).catalog)
        assertNull(read(row("x").put("available","true")).catalog)
        assertNull(read(row("block")).catalog)
    }
    @Test fun missingVersionIsNotDefaultPermission() {
        assertTrue(BridgeAccountCatalog.read(JSONObject()).legacy)
        val invalid = BridgeAccountCatalog.read(JSONObject().put("route_catalog",JSONObject.NULL))
        assertFalse(invalid.legacy); assertNull(invalid.catalog)
    }
    @Test fun zeroIsNotUnlimitedAndMissingIsNotUnlimited() {
        val a = BridgeAccountCatalog.read(JSONObject().put("remaining_bytes",0).put("days_remaining",JSONObject.NULL))
        assertEquals(BridgeAccountCatalog.Amount(BridgeAccountCatalog.Limit.VALUE,0),a.remaining)
        assertEquals(BridgeAccountCatalog.Limit.UNLIMITED,a.days.state)
        assertEquals(BridgeAccountCatalog.Limit.UNKNOWN,BridgeAccountCatalog.read(JSONObject().put("remaining_bytes","123")).remaining.state)
    }
    @Test fun ackMustMatchNamedRoute() {
        val o=JSONObject().put("version",1).put("accepted",true).put("route","office").put("transport","tcp-ip-only")
        assertTrue(BridgeAccountCatalog.acknowledged("office",o))
        assertFalse(BridgeAccountCatalog.acknowledged("other",o))
        assertFalse(BridgeAccountCatalog.acknowledged("office",o.put("accepted","true")))
    }
    @Test fun persistedConsentBindsExactRouteAndForbidsDnsOverride() {
        val id=SavedRouteChoice.selection("profile","rev")
        val m=BridgeRouteChoice.marker(id,"inherit","office")!!
        assertEquals(BridgeRouteChoice.Stored.Selected(m),BridgeRouteChoice.decode(BridgeRouteChoice.encode(m)))
        assertNotEquals(BridgeRouteChoice.consent(id,"inherit"),BridgeRouteChoice.consent(id,"inherit","office"))
        assertNull(BridgeRouteChoice.marker(id,"on","office"))
    }
}
