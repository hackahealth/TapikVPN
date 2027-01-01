package com.tapik.vpn

/** A selected Bridge route is separate from the saved profile editor.
 * Only an explicitly confirmed, revision-bound mode may override one saved profile.
 */
object BridgeRouteChoice {
    data class Marker(val selection: SavedRouteChoice.Selection, val mode: String, val egress: String? = null, val policy: String? = null, val namedUdp: Boolean = false)
    sealed class Stored {
        object None : Stored()
        object Invalid : Stored()
        data class Selected(val marker: Marker) : Stored()
    }

    fun modes(transport: String, tls: Boolean, savedMode: String): List<String> =
        if (transport == "tapik" && tls && BridgeSmartDnsChoice.validationError(savedMode, transport, tls) == null)
            listOf(BridgeSmartDnsChoice.INHERIT, "off", "on") else emptyList()

    fun marker(selection: SavedRouteChoice.Selection, mode: String, egress: String? = null, policy: String? = null, namedUdp: Boolean = false): Marker? =
        if (selection.id.isNotBlank() && selection.id.length <= 128 && selection.id.none { it.isISOControl() } &&
            Regex("[0-9a-f]{64}").matches(selection.revision) && mode in BridgeSmartDnsChoice.modes &&
            (egress == null || (mode == "inherit" && BridgeAccountCatalog.valid(egress))) &&
            (policy == null || (mode == "inherit" && egress == null && BridgeServicePolicy.decode(policy)?.encode() == policy)) && (!namedUdp || policy != null))
            Marker(selection, mode, egress, policy, namedUdp) else null

    /** Strict fixed-field private metadata. No JSON duplicate-key ambiguity or credentials. */
    fun encode(value: Marker): String? = marker(value.selection, value.mode, value.egress, value.policy, value.namedUdp)?.let {
        (if (it.namedUdp) listOf("4", it.selection.id, it.selection.revision, it.mode, it.policy!!, "udp-v1")
         else if (it.policy != null) listOf("3", it.selection.id, it.selection.revision, it.mode, it.policy)
         else if (it.egress == null) listOf("1", it.selection.id, it.selection.revision, it.mode)
         else listOf("2", it.selection.id, it.selection.revision, it.mode, it.egress)).joinToString("\n")
    }

    fun decode(raw: String?): Stored {
        if (raw == null || raw.length > 12_512) return Stored.Invalid
        val fields = raw.split('\n')
        if (!(fields.size == 4 && fields[0] == "1" || fields.size == 5 && fields[0] in setOf("2", "3") || fields.size == 6 && fields[0] == "4" && fields[5] == "udp-v1")) return Stored.Invalid
        val value = marker(SavedRouteChoice.Selection(fields[1], fields[2]), fields[3], fields.getOrNull(4).takeIf { fields[0] == "2" },
            fields.getOrNull(4).takeIf { fields[0] in setOf("3", "4") }, fields[0] == "4")
            ?: return Stored.Invalid
        return Stored.Selected(value)
    }

    /** Null means stale, corrupt or ineligible; never implicitly replace a selected mode. */
    fun effectiveMode(selection: SavedRouteChoice.Selection, transport: String, tls: Boolean,
                      savedMode: String, stored: Stored): String? {
        if (BridgeSmartDnsChoice.validationError(savedMode, transport, tls) != null) return null
        return when (stored) {
            Stored.None -> savedMode
            Stored.Invalid -> null
            is Stored.Selected -> stored.marker.takeIf {
                it.selection == selection && marker(it.selection, it.mode, it.egress, it.policy, it.namedUdp) != null &&
                    it.mode in modes(transport, tls, savedMode)
            }?.mode
        }
    }

    /** Consent identity includes the original immutable saved revision AND effective runtime mode. */
    fun consent(selection: SavedRouteChoice.Selection, effectiveMode: String, egress: String? = null, policy: String? = null, namedUdp: Boolean = false): SavedRouteChoice.Selection =
        SavedRouteChoice.selection(selection.id, selection.revision + "\u0000smart-dns-mode:" + effectiveMode + (egress?.let { "\u0000egress:" + it } ?: "") + (policy?.let { "\u0000policy:" + it } ?: "") + if (namedUdp) "\u0000udp-v1" else "")
}
