package com.tapik.vpn

import org.junit.Assert.*
import org.junit.Test

class BridgeRouteChoiceTest {
    private val selected = SavedRouteChoice.selection("profile-A", "synthetic saved profile revision")
    private fun saved(mode: String) = BridgeRouteChoice.Stored.Selected(BridgeRouteChoice.marker(selected, mode)!!)

    @Test fun onlyEligibleTlsNativeBridgeGetsThreeDistinctChoices() {
        assertEquals(listOf("inherit", "off", "on"), BridgeRouteChoice.modes("tapik", true, "inherit"))
        assertEquals(listOf("inherit", "off", "on"), BridgeRouteChoice.modes("tapik", true, "on"))
        assertTrue(BridgeRouteChoice.modes("tapik", false, "inherit").isEmpty())
        for (transport in listOf("tor-link", "wireguard", "vless", "trojan", "vless-link", "unknown"))
            assertTrue(BridgeRouteChoice.modes(transport, true, "inherit").isEmpty())
        assertTrue(BridgeRouteChoice.modes("tapik", true, "malformed").isEmpty())
    }

    @Test fun chosenOverrideDoesNotMutateEditorPreference() {
        val editor = "on"
        assertEquals("off", BridgeRouteChoice.effectiveMode(selected, "tapik", true, editor, saved("off")))
        assertEquals("inherit", BridgeRouteChoice.effectiveMode(selected, "tapik", true, editor, saved("inherit")))
        assertEquals("on", BridgeRouteChoice.effectiveMode(selected, "tapik", true, editor, BridgeRouteChoice.Stored.None))
        assertEquals("on", editor)
    }

    @Test fun staleRevisionOrDifferentProfileNeverFallsBack() {
        for (current in listOf(SavedRouteChoice.selection("profile-A", "edited profile"),
            SavedRouteChoice.selection("profile-B", "synthetic saved profile revision"))) {
            assertNull(BridgeRouteChoice.effectiveMode(current, "tapik", true, "inherit", saved("on")))
        }
        assertNull(BridgeRouteChoice.effectiveMode(selected, "tapik", true, "inherit", BridgeRouteChoice.Stored.Invalid))
        assertNull(BridgeRouteChoice.effectiveMode(selected, "tapik", false, "inherit", saved("off")))
        assertNull(BridgeRouteChoice.effectiveMode(selected, "wireguard", true, "inherit", saved("on")))
        assertNull(BridgeRouteChoice.effectiveMode(selected, "tapik", true, "malformed", saved("on")))
    }

    @Test fun markerValidationRejectsMalformedFields() {
        for (bad in listOf("", "ON", "automatic", "shekan", "direct")) assertNull(BridgeRouteChoice.marker(selected, bad))
        assertNull(BridgeRouteChoice.marker(selected.copy(revision = "not-hash"), "on"))
        assertNull(BridgeRouteChoice.marker(selected.copy(id = ""), "on"))
        val bad = BridgeRouteChoice.Stored.Selected(BridgeRouteChoice.Marker(selected, "unsupported"))
        assertNull(BridgeRouteChoice.effectiveMode(selected, "tapik", true, "inherit", bad))
    }

    @Test fun persistedMarkerRoundTripsAndMalformedStorageFailsClosed() {
        val value = BridgeRouteChoice.marker(selected, "on")!!
        val encoded = BridgeRouteChoice.encode(value)!!
        assertEquals(BridgeRouteChoice.Stored.Selected(value), BridgeRouteChoice.decode(encoded))
        for (bad in listOf(null, "", "2\nprofile-A\n${selected.revision}\non",
            encoded + "\nextra", encoded.replace("on", "direct"), encoded.replace("profile-A", "")))
            assertEquals(BridgeRouteChoice.Stored.Invalid, BridgeRouteChoice.decode(bad))
        assertNull(BridgeRouteChoice.marker(selected.copy(id="line\nbreak"), "on"))
        assertNull(BridgeRouteChoice.effectiveMode(selected, "tapik", true, "inherit", BridgeRouteChoice.decode("bad")))
    }

    @Test fun permissionConsentBindsModeAndRevision() {
        val approved = BridgeRouteChoice.consent(selected, "on")
        assertNotEquals(approved, BridgeRouteChoice.consent(selected, "off"))
        assertNotEquals(approved, BridgeRouteChoice.consent(selected, "inherit"))
        assertNotEquals(approved, BridgeRouteChoice.consent(SavedRouteChoice.selection("profile-A", "edited"), "on"))
        val attempt = SavedRouteChoice.Attempt(approved)
        assertEquals(SavedRouteChoice.Claim.SELECTION_CHANGED, attempt.claim(BridgeRouteChoice.consent(selected, "off"), true, true))
        assertEquals(SavedRouteChoice.Claim.ALREADY_USED, attempt.claim(approved, true, true))
        assertEquals(SavedRouteChoice.Claim.APPROVED, SavedRouteChoice.Attempt(approved).claim(approved, true, true))
    }

    @Test fun explicitModeStillRequiresExistingServerAckAndNoFallback() {
        for (mode in listOf("off", "on")) {
            assertFalse(BridgeSmartDnsChoice.permitsLegacyFallback(mode))
            assertFalse(BridgeSmartDnsChoice.acknowledged(mode, null, null, null, null))
            assertFalse(BridgeSmartDnsChoice.acknowledged(mode, 1, mode, false, true))
            assertTrue(BridgeSmartDnsChoice.acknowledged(mode, 1, mode, true, true))
        }
        assertFalse(BridgeSmartDnsChoice.acknowledged("on", 1, "on", true, false))
        assertTrue(BridgeSmartDnsChoice.permitsLegacyFallback("inherit"))
    }
}
