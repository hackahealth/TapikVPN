package com.tapik.vpn

import org.junit.Assert.*
import org.junit.Test

class SavedRouteChoiceTest {
    private val selected = SavedRouteChoice.selection("saved-1", "synthetic saved profile")

    @Test fun onlyActualBridgeAndIndependentTorInChooser() {
        for (transport in listOf("tapik", "vless", "trojan", "wireguard")) {
            val route = SavedRouteChoice.Route("bridge", "Bridge", transport)
            assertEquals(SavedRouteChoice.Kind.BRIDGE, route.kind)
            assertTrue(route.available(false, true))
            assertFalse(route.available(true, false))
        }
        val tor = SavedRouteChoice.Route("tor", "My Tor", "tor-link")
        assertEquals(SavedRouteChoice.Kind.TOR, tor.kind)
        assertTrue(tor.available(true, false))
        assertFalse(tor.available(false, true))
        for (transport in listOf("wireguard-link", "vless-link", "pptp-link", "openvpn-link", "tor", "unknown")) {
            val route = SavedRouteChoice.Route("other", "Other", transport)
            assertEquals(SavedRouteChoice.Kind.OTHER, route.kind)
            assertFalse(route.available(true, true))
        }
    }

    @Test fun exactConsentOnce() {
        val attempt = SavedRouteChoice.Attempt(selected)
        assertEquals(SavedRouteChoice.Claim.APPROVED, attempt.claim(selected, true, true))
        assertEquals(SavedRouteChoice.Claim.ALREADY_USED, attempt.claim(selected, true, true))
    }

    @Test fun deniedPermissionCannotResumeLater() {
        val attempt = SavedRouteChoice.Attempt(selected)
        assertEquals(SavedRouteChoice.Claim.DENIED, attempt.claim(selected, false, true))
        assertEquals(SavedRouteChoice.Claim.ALREADY_USED, attempt.claim(selected, true, true))
    }

    @Test fun changedOrDeletedProfileDenies() {
        for (changed in listOf(null, selected.copy(id = "saved-2"),
            SavedRouteChoice.selection("saved-1", "modified profile"))) {
            val attempt = SavedRouteChoice.Attempt(selected)
            assertEquals(SavedRouteChoice.Claim.SELECTION_CHANGED, attempt.claim(changed, true, true))
            assertEquals(SavedRouteChoice.Claim.ALREADY_USED, attempt.claim(selected, true, true))
        }
    }

    @Test fun permissionResultDoesNotDisruptExistingSession() {
        assertEquals(SavedRouteChoice.Claim.BUSY, SavedRouteChoice.Attempt(selected).claim(selected, true, false))
    }

    @Test fun activeRouteRetainsActualIdentityRatherThanCurrentSelection() {
        val actual = SavedRouteChoice.Route("bridge", "Actual bridge", "tapik")
        val selectedNow = SavedRouteChoice.Route("tor", "Selected Tor", "tor-link")
        assertEquals(SavedRouteChoice.Kind.BRIDGE, actual.kind)
        assertNotEquals(selectedNow.id, actual.id)
        assertEquals("Actual bridge", actual.title)
    }

    @Test fun identityChangesOnAnySavedProfileChange() {
        assertEquals(selected, SavedRouteChoice.selection("saved-1", "synthetic saved profile"))
        assertNotEquals(selected, SavedRouteChoice.selection("saved-1", "synthetic saved profile "))
        assertEquals(64, selected.revision.length)
    }
}
