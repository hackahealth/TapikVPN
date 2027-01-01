package com.tapik.vpn

import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Offline, Android-independent policy for a future one-shot Emergency Tor action.
 *
 * This does not start a VPN, change system settings, discover providers, or create routes.
 * A service must independently obtain live OS protection state; an Activity must not
 * infer it from a preference or user assertion.
 */
object EmergencyTorPolicy {
    enum class Refusal {
        NO_SAVED_TOR_PROFILE,
        BUSY,
        CONSENT_REQUIRED,
        CONSENT_ALREADY_USED,
        PROFILE_CHANGED,
        PLATFORM_UNSUPPORTED,
        TOR_UNSUPPORTED,
        VPN_PERMISSION_MISSING,
        LOCKDOWN_REQUIRED,
        FULL_SYSTEM_REQUIRED,
        SHARING_DISABLED_REQUIRED,
        RESTART_GUARD_NOT_COMMITTED,
    }

    data class Selection(
        val id: String,
        val title: String,
        val transport: String,
        /** Exact saved local profile serialization, hashed only in memory. */
        val revision: String,
    )

    data class State(
        val idle: Boolean,
        val api: Int,
        val torSupported: Boolean,
        val vpnPermission: Boolean,
        /** null means not independently verified by the owning VPN service. */
        val alwaysOn: Boolean?,
        val blockWithoutVpn: Boolean?,
        val allApps: Boolean,
        val allTraffic: Boolean,
        val domesticBypass: Boolean,
        val sharing: Boolean,
    )

    class Consent internal constructor(val profileId: String, val revision: String) {
        private val used = AtomicBoolean(false)
        internal fun consume(): Boolean = used.compareAndSet(false, true)
    }
    enum class RestartMarker { NONE, HOLD, UNREADABLE }
    enum class SystemRestart { KEEP_EXISTING_BEHAVIOR, HOLD_NO_ROUTE }

    fun revision(serializedSavedProfile: String): String =
        MessageDigest.getInstance("SHA-256")
            .digest(serializedSavedProfile.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it.toInt() and 255) }

    private fun isSavedTor(selection: Selection?): Boolean =
        selection != null && selection.id.isNotBlank() && selection.title.isNotBlank() &&
            selection.transport == "tor-link" && selection.revision.matches(Regex("[0-9a-f]{64}"))

    /**
     * Activity preflight: do not treat this as a verified route permission.
     * Protection flags, if known, must still be read again inside the service.
     */
    fun preview(selection: Selection?, state: State): Refusal? = when {
        !isSavedTor(selection) -> Refusal.NO_SAVED_TOR_PROFILE
        !state.idle -> Refusal.BUSY
        state.api < 29 -> Refusal.PLATFORM_UNSUPPORTED
        !state.torSupported -> Refusal.TOR_UNSUPPORTED
        !state.allApps || !state.allTraffic || state.domesticBypass -> Refusal.FULL_SYSTEM_REQUIRED
        state.sharing -> Refusal.SHARING_DISABLED_REQUIRED
        else -> null
    }

    /** Must be obtained only from a fresh, affirmative user confirmation. */
    fun consent(selection: Selection?, confirmed: Boolean): Consent? =
        if (confirmed && selection != null && isSavedTor(selection))
            Consent(selection.id, selection.revision)
        else null

    /**
     * Service-side authorization gate. The caller must consume the in-memory,
     * single-attempt consent and durably commit a restart hold marker before
     * bootstrapping Tor. No fallback route is returned by this API.
     */
    fun authorize(
        selection: Selection?,
        state: State,
        consent: Consent?,
        restartGuardCommitted: Boolean,
    ): Refusal? {
        if (consent != null && !consent.consume()) return Refusal.CONSENT_ALREADY_USED
        preview(selection, state)?.let { return it }
        if (consent == null) return Refusal.CONSENT_REQUIRED
        if (selection == null || consent.profileId != selection.id || consent.revision != selection.revision)
            return Refusal.PROFILE_CHANGED
        if (!state.vpnPermission) return Refusal.VPN_PERMISSION_MISSING
        if (state.alwaysOn != true || state.blockWithoutVpn != true) return Refusal.LOCKDOWN_REQUIRED
        if (!restartGuardCommitted) return Refusal.RESTART_GUARD_NOT_COMMITTED
        return null
    }

    /** System-initiated restart has no fresh explicit consent. Unknown state is fail-closed. */
    fun systemRestart(marker: RestartMarker): SystemRestart =
        if (marker == RestartMarker.NONE) SystemRestart.KEEP_EXISTING_BEHAVIOR else SystemRestart.HOLD_NO_ROUTE
}
