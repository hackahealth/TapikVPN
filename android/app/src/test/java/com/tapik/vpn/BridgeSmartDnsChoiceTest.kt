package com.tapik.vpn

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class BridgeSmartDnsChoiceTest {
    @Test fun legacyProfileAndHelloKeepDefault() {
        val old = Profile.fromJson(JSONObject().put("transport", "tapik"))
        assertEquals("inherit", old.smartDnsMode)
        assertNull(BridgeSmartDnsChoice.helloMode(old.smartDnsMode))
        assertTrue(BridgeSmartDnsChoice.acknowledged(old.smartDnsMode, null, null, null, null))
        assertTrue(BridgeSmartDnsChoice.permitsLegacyFallback(old.smartDnsMode))
    }

    @Test fun explicitModeSurvivesActualProfileJsonRoundTrip() {
        for (choice in listOf("on", "off")) {
            val profile = Profile(transport = "tapik", tls = true, smartDnsMode = choice)
            val json = JSONObject(profile.toJson().toString())
            assertEquals(choice, json.getString("smartDnsMode"))
            assertEquals(profile, Profile.fromJson(json))
            assertEquals(choice, BridgeSmartDnsChoice.helloMode(choice))
            assertFalse(BridgeSmartDnsChoice.permitsLegacyFallback(choice))
        }
    }

    @Test fun invalidSavedValuesAreNotSilentlyDowngraded() {
        for (invalid in listOf(JSONObject.NULL, 1, true, "", "unknown", "ON")) {
            val loaded = Profile.fromJson(JSONObject().put("smartDnsMode", invalid))
            assertNotEquals("inherit", loaded.smartDnsMode)
            assertNotNull(BridgeSmartDnsChoice.validationError(loaded.smartDnsMode, "tapik", true))
        }
    }

    @Test fun explicitChoiceRequiresTapikTlsOnly() {
        for (mode in listOf("on", "off")) {
            assertNull(BridgeSmartDnsChoice.validationError(mode, "tapik", true))
            assertNotNull(BridgeSmartDnsChoice.validationError(mode, "tapik", false))
            for (transport in listOf("tor-link", "vless", "trojan", "wireguard", "wireguard-link")) {
                assertNotNull(BridgeSmartDnsChoice.validationError(mode, transport, true))
            }
        }
        assertNull(BridgeSmartDnsChoice.validationError("inherit", "tor-link", false))
    }

    @Test fun oldServerMissingOrWrongAcknowledgementFailsClosed() {
        for (mode in listOf("on", "off")) {
            assertFalse(BridgeSmartDnsChoice.acknowledged(mode, null, null, null, null))
            assertFalse(BridgeSmartDnsChoice.acknowledged(mode, 2, mode, true, true))
            assertFalse(BridgeSmartDnsChoice.acknowledged(mode, "1", mode, true, true))
            assertFalse(BridgeSmartDnsChoice.acknowledged(mode, 1, "inherit", true, true))
            assertFalse(BridgeSmartDnsChoice.acknowledged(mode, 1, mode, false, true))
            assertFalse(BridgeSmartDnsChoice.acknowledged(mode, 1, mode, "true", true))
            assertTrue(BridgeSmartDnsChoice.acknowledged(mode, 1, mode, true, true))
            assertFalse(BridgeSmartDnsChoice.permitsLegacyFallback(mode))
        }
        assertFalse(BridgeSmartDnsChoice.acknowledged("on", 1, "on", true, false))
        assertFalse(BridgeSmartDnsChoice.acknowledged("on", 1, "on", true, "true"))
        assertTrue(BridgeSmartDnsChoice.acknowledged("off", 1, "off", true, false))
    }
}
