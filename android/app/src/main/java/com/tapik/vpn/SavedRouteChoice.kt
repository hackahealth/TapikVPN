package com.tapik.vpn

import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean

/** Presentation and one-attempt identity checking; does not connect or change VPN policy. */
object SavedRouteChoice {
    enum class Kind { BRIDGE, TOR, OTHER }
    enum class Claim { APPROVED, ALREADY_USED, DENIED, BUSY, SELECTION_CHANGED }

    data class Route(val id: String, val title: String, val transport: String,
                     val smartDnsMode: String = BridgeSmartDnsChoice.INHERIT,
                     val ingressMode: String = BridgeIngressChoice.LEGACY,
                     val servicePolicyActive: Boolean = false, val namedRoute: String? = null) {
        val kind: Kind get() = when (transport) {
            "tapik", "vless", "trojan", "wireguard" -> Kind.BRIDGE
            "tor-link" -> Kind.TOR
            else -> Kind.OTHER
        }

        /** A chooser may display only routes supported by the existing service. */
        fun available(torSupported: Boolean, bridgeConfigured: Boolean): Boolean = when (kind) {
            Kind.BRIDGE -> bridgeConfigured
            Kind.TOR -> torSupported
            Kind.OTHER -> false
        }
    }

    data class Selection(val id: String, val revision: String)

    fun selection(id: String, serializedSavedProfile: String): Selection =
        Selection(id, MessageDigest.getInstance("SHA-256")
            .digest(serializedSavedProfile.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it.toInt() and 255) })

    /** Fresh Connect/Auto choice only. No persistence or fallback on a missing callback. */
    class Attempt(private val approved: Selection) {
        private val consumed = AtomicBoolean(false)

        fun claim(current: Selection?, granted: Boolean, idle: Boolean): Claim {
            if (!consumed.compareAndSet(false, true)) return Claim.ALREADY_USED
            if (!granted) return Claim.DENIED
            if (!idle) return Claim.BUSY
            if (current != approved) return Claim.SELECTION_CHANGED
            return Claim.APPROVED
        }
    }
}
