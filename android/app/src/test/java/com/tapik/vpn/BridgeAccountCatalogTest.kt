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
    @Test fun exactAndLegacyAccountLimitsAreDistinct() {
        val exact = BridgeAccountCatalog.read(JSONObject("""{"used_bytes":200,"quota_bytes":500,"remaining_bytes":280,"days_remaining":3,"expires":"2027-01-03"}"""))
        assertEquals(200L,exact.used.value)
        assertEquals(500L,exact.quota.value)
        assertEquals(280L,exact.remaining.value)
        assertEquals(3L,exact.days.value)
        assertEquals(BridgeAccountCatalog.Expiry(BridgeAccountCatalog.ExpiryState.DATE,"2027-01-03"),exact.expiry)
        assertTrue(exact.capturedAt>0L)
        val legacy = BridgeAccountCatalog.read(JSONObject("""{"used_bytes":200,"quota_bytes":150,"expires":null}"""))
        assertEquals(BridgeAccountCatalog.Amount(BridgeAccountCatalog.Limit.VALUE,0),legacy.remaining)
        assertEquals(BridgeAccountCatalog.ExpiryState.NONE,legacy.expiry.state)
        assertEquals(BridgeAccountCatalog.Limit.UNLIMITED,legacy.days.state)
        val unlimited = BridgeAccountCatalog.read(JSONObject("""{"used_bytes":5,"quota_bytes":null}"""))
        assertEquals(BridgeAccountCatalog.Limit.UNLIMITED,unlimited.remaining.state)
        assertEquals(BridgeAccountCatalog.Limit.UNKNOWN,unlimited.days.state)
    }
    @Test fun malformedOrUnreportedValuesNeverInventQuotaOrExpiry() {
        val bad=BridgeAccountCatalog.read(JSONObject("""{"used_bytes":5,"quota_bytes":20,"remaining_bytes":"15","days_remaining":-1,"expires":"2027-02-30","password":"not visible"}"""))
        assertEquals(BridgeAccountCatalog.Limit.UNKNOWN,bad.remaining.state)
        assertEquals(BridgeAccountCatalog.Limit.UNKNOWN,bad.days.state)
        assertEquals(BridgeAccountCatalog.ExpiryState.UNKNOWN,bad.expiry.state)
        assertFalse(bad.toString().contains("not visible"))
        assertEquals(BridgeAccountCatalog.Limit.UNKNOWN,BridgeAccountCatalog.read(JSONObject("""{"used_bytes":null,"quota_bytes":20}""")).remaining.state)
    }
    @Test fun explicitDeniedCodesAndUnavailableRouteLabels() {
        assertEquals(BridgeAccountCatalog.Failure.DISABLED,BridgeAccountCatalog.failure(5))
        assertEquals(BridgeAccountCatalog.Failure.EXPIRED,BridgeAccountCatalog.failure(6))
        assertEquals(BridgeAccountCatalog.Failure.QUOTA,BridgeAccountCatalog.failure(7))
        assertEquals(BridgeAccountCatalog.Failure.DEVICE_LIMIT,BridgeAccountCatalog.failure(8))
        assertEquals(BridgeAccountCatalog.Failure.UNAVAILABLE,BridgeAccountCatalog.failure(null))
        val s=read(row("office").put("available",false),row("backup"))
        assertTrue(BridgeAccountCatalog.routeUnavailable(s,"office"))
        assertFalse(BridgeAccountCatalog.routeUnavailable(s,"backup"))
        assertFalse(BridgeAccountCatalog.routeUnavailable(s,"block"))
        assertTrue(BridgeAccountCatalog.routeUnavailable(s,"absent"))
        assertTrue(BridgeAccountCatalog.routeUnavailable(s,"smartdns"))
    }

    @Test fun absentAccountReplyDoesNotAuthorizeLegacyRouteOrInventTimestamp() {
        val absent = BridgeAccountCatalog.read(null)
        assertFalse(absent.legacy)
        assertNull(absent.catalog)
        assertNull(absent.policy)
        assertEquals(BridgeAccountCatalog.Limit.UNKNOWN, absent.remaining.state)
        assertEquals(BridgeAccountCatalog.Limit.UNKNOWN, absent.days.state)
        assertEquals(0L, absent.capturedAt)
        assertTrue(BridgeAccountCatalog.routeUnavailable(absent, "office"))
        assertTrue(BridgeAccountCatalog.routeUnavailable(absent, "smartdns"))
        assertFalse(BridgeAccountCatalog.routeUnavailable(absent, "block"))
        // A parsed older server reply may still identify itself as legacy.
        assertTrue(BridgeAccountCatalog.read(JSONObject().put("used_bytes", 42)).legacy)
    }

    @Test fun serviceSmartDnsRequiresAvailableDirectRowEvenForStrictAccount() {
        val direct = row("direct").put("kind","direct")
        val ready = read(direct)
        assertFalse(ready.catalog!!.bridgeDefault)
        assertFalse(ready.catalog.smartDns)
        assertFalse(BridgeAccountCatalog.routeUnavailable(ready, "smartdns"))
        val denied = read(direct.put("health","unavailable"))
        assertTrue(BridgeAccountCatalog.routeUnavailable(denied, "smartdns"))
        // Malformed or unsupported route catalogs must not appear selectable.
        assertTrue(BridgeAccountCatalog.routeUnavailable(read(row("new").put("kind","unsupported")), "new"))
        assertTrue(BridgeAccountCatalog.routeUnavailable(read(row("dup"),row("dup")), "dup"))
    }

    @Test fun shecanLabelOnlyForExactDeclaredProviderAndAuthorizedParsedCatalog() {
        val info = JSONObject().put("route_catalog", obj().put("bridge_default_allowed", true)
            .put("smart_dns_choice", true).put("routes", JSONArray()))
        val dns = JSONObject().put("provider", "shecan").put("address", "not for display")
        info.put("smart_dns", dns)
        assertTrue(BridgeAccountCatalog.read(info).configuredShecan)
        assertFalse(BridgeAccountCatalog.read(info).toString().contains("not for display"))
        assertFalse(BridgeAccountCatalog.read(info.put("smart_dns", dns.put("provider", "other"))).configuredShecan)
        dns.put("provider", "shecan")
        assertFalse(BridgeAccountCatalog.read(info.put("route_catalog", obj().put("routes", JSONArray()))).configuredShecan)
        assertFalse(BridgeAccountCatalog.read(info.put("route_catalog", JSONObject.NULL)).configuredShecan)
        info.remove("route_catalog")
        assertFalse(BridgeAccountCatalog.read(info).configuredShecan)
        assertFalse(BridgeAccountCatalog.read(null).configuredShecan)
    }
}
