package com.tapik.vpn

import java.util.UUID

/**
 * Process-local, one-generation disconnect authorization.
 * A tile/notification can stop only the exact service generation present at the tap.
 * No profile data, credentials, automatic start, or persistent authority.
 */
class QuickControlGate {
    enum class Action { OPEN_APP, DISCONNECT, IGNORE }
    @Volatile private var active: String? = null

    @Synchronized fun begin(): String? {
        if (active != null) return null
        return UUID.randomUUID().toString().also { active = it }
    }
    fun current(): String? = active
    @Synchronized fun claim(token: String?): Boolean {
        if (token == null || token != active) return false
        active = null
        return true
    }
    @Synchronized fun retire(token: String?) {
        if (token != null && token == active) active = null
    }

    companion object {
        /** Re-check after a lock-screen dismissal. Never treat a stale stop tap as a start tap. */
        fun afterUnlock(requested: String?, current: String?): Action =
            if (requested == null) Action.OPEN_APP
            else if (requested == current) Action.DISCONNECT else Action.IGNORE
    }
}
