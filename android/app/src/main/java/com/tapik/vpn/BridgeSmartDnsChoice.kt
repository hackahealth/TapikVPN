package com.tapik.vpn

/** Wire contract for an administrator-approved Bridge-only Smart DNS session. */
object BridgeSmartDnsChoice {
    const val INHERIT = "inherit"
    val modes = listOf(INHERIT, "on", "off")

    /** Missing is legacy default. A present malformed value must fail when connecting. */
    fun storedMode(present: Boolean, value: Any?): String =
        if (!present) INHERIT else value as? String ?: ""

    fun validationError(mode: String, transport: String, tls: Boolean): String? = when {
        mode !in modes -> "Invalid Bridge Smart DNS choice."
        mode != INHERIT && (transport != "tapik" || !tls) ->
            "Smart DNS selection requires Tapik transport with TLS."
        else -> null
    }

    /** Null omits the wire field entirely, preserving old-server protocol compatibility. */
    fun helloMode(mode: String): String? = mode.takeUnless { it == INHERIT }

    /** Strict JSON value checks: coercible strings and unknown versions are not acknowledgements. */
    fun acknowledged(mode: String, version: Any?, selected: Any?, allowed: Any?, configured: Any?): Boolean {
        if (mode == INHERIT) return true
        if (mode !in modes) return false
        return version is Number && version.toDouble() == 1.0 && selected == mode &&
            allowed == true && (mode != "on" || configured == true)
    }

    fun permitsLegacyFallback(mode: String): Boolean = mode == INHERIT
}
