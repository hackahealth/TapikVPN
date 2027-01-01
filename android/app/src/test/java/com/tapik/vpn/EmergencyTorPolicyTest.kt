package com.tapik.vpn

import org.junit.Assert.*
import org.junit.Test

class EmergencyTorPolicyTest {
    private val tor = EmergencyTorPolicy.Selection("saved-a", "My Tor", "tor-link", EmergencyTorPolicy.revision("synthetic-config-a"))
    private val state = EmergencyTorPolicy.State(true, 29, true, true, true, true, true, true, false, false)
    private fun authorize(selection: EmergencyTorPolicy.Selection? = tor,
                          current: EmergencyTorPolicy.State = state,
                          consent: EmergencyTorPolicy.Consent? = EmergencyTorPolicy.consent(tor, true),
                          guardCommitted: Boolean = true) =
        EmergencyTorPolicy.authorize(selection, current, consent, guardCommitted)

    @Test fun explicitTorOnly() {
        assertNull(authorize())
        for (transport in listOf("tapik", "wireguard-link", "vless-link", "tor", "openvpn-link")) {
            assertEquals(EmergencyTorPolicy.Refusal.NO_SAVED_TOR_PROFILE, authorize(tor.copy(transport = transport)))
        }
        assertEquals(EmergencyTorPolicy.Refusal.NO_SAVED_TOR_PROFILE, authorize(null))
        assertEquals(EmergencyTorPolicy.Refusal.NO_SAVED_TOR_PROFILE, authorize(tor.copy(id = "")))
    }

    @Test fun noConsentOrDeclineStops() {
        assertNull(EmergencyTorPolicy.consent(tor, false))
        assertEquals(EmergencyTorPolicy.Refusal.CONSENT_REQUIRED, authorize(consent = null))
    }

    @Test fun consentCannotBeReplayedAfterSuccessOrDenial() {
        val approved = EmergencyTorPolicy.consent(tor, true)
        assertNull(authorize(consent = approved))
        assertEquals(EmergencyTorPolicy.Refusal.CONSENT_ALREADY_USED, authorize(consent = approved))
        val denied = EmergencyTorPolicy.consent(tor, true)
        assertEquals(EmergencyTorPolicy.Refusal.LOCKDOWN_REQUIRED,
            authorize(current = state.copy(alwaysOn = false), consent = denied))
        assertEquals(EmergencyTorPolicy.Refusal.CONSENT_ALREADY_USED, authorize(consent = denied))
    }

    @Test fun consentBindsExactSelectedProfileAndRevision() {
        assertEquals(EmergencyTorPolicy.Refusal.PROFILE_CHANGED, authorize(tor.copy(id = "saved-b")))
        val changed = tor.copy(revision = EmergencyTorPolicy.revision("synthetic-config-b"))
        assertEquals(EmergencyTorPolicy.Refusal.PROFILE_CHANGED, authorize(changed))
        assertEquals(64, tor.revision.length)
        assertEquals(tor.revision, EmergencyTorPolicy.revision("synthetic-config-a"))
    }

    @Test fun apkApiAndTorSupportRequired() {
        assertEquals(EmergencyTorPolicy.Refusal.PLATFORM_UNSUPPORTED, authorize(current = state.copy(api = 28)))
        assertEquals(EmergencyTorPolicy.Refusal.TOR_UNSUPPORTED, authorize(current = state.copy(torSupported = false)))
        assertEquals(EmergencyTorPolicy.Refusal.VPN_PERMISSION_MISSING, authorize(current = state.copy(vpnPermission = false)))
        assertEquals(EmergencyTorPolicy.Refusal.BUSY, authorize(current = state.copy(idle = false)))
    }

    @Test fun unknownOrDisabledLockdownDoesNotPermitConnect() {
        for (always in listOf(false, null, true)) {
            for (lockdown in listOf(false, null, true)) {
                if (always == true && lockdown == true) continue
                assertEquals(EmergencyTorPolicy.Refusal.LOCKDOWN_REQUIRED,
                    authorize(current = state.copy(alwaysOn = always, blockWithoutVpn = lockdown)))
            }
        }
    }

    @Test fun fullSystemNoDirectBypassOrSharing() {
        for (unsafe in listOf(state.copy(allApps = false), state.copy(allTraffic = false), state.copy(domesticBypass = true))) {
            assertEquals(EmergencyTorPolicy.Refusal.FULL_SYSTEM_REQUIRED, authorize(current = unsafe))
        }
        assertEquals(EmergencyTorPolicy.Refusal.SHARING_DISABLED_REQUIRED, authorize(current = state.copy(sharing = true)))
    }

    @Test fun durableRestartGuardMandatory() {
        assertEquals(EmergencyTorPolicy.Refusal.RESTART_GUARD_NOT_COMMITTED, authorize(guardCommitted = false))
        assertEquals(EmergencyTorPolicy.SystemRestart.KEEP_EXISTING_BEHAVIOR,
            EmergencyTorPolicy.systemRestart(EmergencyTorPolicy.RestartMarker.NONE))
        for (marker in listOf(EmergencyTorPolicy.RestartMarker.HOLD, EmergencyTorPolicy.RestartMarker.UNREADABLE)) {
            assertEquals(EmergencyTorPolicy.SystemRestart.HOLD_NO_ROUTE, EmergencyTorPolicy.systemRestart(marker))
        }
    }

    @Test fun previewCanNeverBeInterpretedAsServiceAuthorization() {
        val unknownProtection = state.copy(alwaysOn = null, blockWithoutVpn = null)
        assertNull(EmergencyTorPolicy.preview(tor, unknownProtection))
        assertEquals(EmergencyTorPolicy.Refusal.LOCKDOWN_REQUIRED, authorize(current = unknownProtection))
    }
}
