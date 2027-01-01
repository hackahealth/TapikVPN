package com.tapik.vpn

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** Android Gradle JVM integration: actual saved-profile JSON fields and revision binding. */
class BridgeIngressProfileTest {
    @Test fun legacyProfileAndStrictIngressRoundTrip() {
        val legacy = Profile.fromJson(JSONObject().put("server", "bridge.example.org"))
        assertEquals(BridgeIngressChoice.LEGACY, legacy.ingressMode)
        assertNull(BridgeIngressChoice.endpoint(legacy.ingressSpec()))
        val selected = legacy.copy(transport="tapik", tls=true, ingressMode=BridgeIngressChoice.WORKER,
            ingressHost="owned-worker.example.org", ingressPath="/private-bridge", ingressAuthorized=true)
        assertEquals(selected, Profile.fromJson(JSONObject(selected.toJson().toString())))
        assertEquals("owned-worker.example.org", BridgeIngressChoice.endpoint(selected.ingressSpec())!!.tlsHost)
        assertNotEquals(ProfileStore.revision(legacy), ProfileStore.revision(selected))
        assertNotEquals(ProfileStore.revision(selected), ProfileStore.revision(selected.copy(ingressPath="/other")))
    }

    @Test fun malformedSavedAuthorizationOrModeFailsClosed() {
        val config = Profile(server="bridge.example.org", ingressMode=BridgeIngressChoice.CDN,
            ingressHost="cdn.example.org", ingressPath="/tapik", ingressAuthorized=true)
        val bad = Profile.fromJson(config.toJson().put("ingressAuthorized","true"))
        assertFalse(bad.ingressAuthorized)
        assertNotNull(BridgeIngressChoice.validationError(bad.ingressSpec()))
        val invalid = Profile.fromJson(config.toJson().put("ingressMode", 1))
        assertNotNull(BridgeIngressChoice.validationError(invalid.ingressSpec()))
    }
}
