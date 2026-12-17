package com.tapik.vpn

/**
 * Orders the user's own profiles by what the doctor saw (same rules as tapik_bridge/autoprotocol.py).
 * Never invents a profile, never changes a saved one, never adds a direct route.
 */
object AutoProtocol {
    private val UDP = setOf("wireguard", "l2tp")
    private val SIGNATURE = setOf("openvpn", "sstp", "l2tp", "pptp")

    data class Choice(val profile: Profile, val score: Int, val why: List<String>, val fragment: String?)

    /** Doctor's kind for a profile: tapik/vless/trojan bridges are "tapik bridge" unless they carry WireGuard. */
    fun kind(p: Profile): String = when {
        p.transport == "wireguard" || p.kind == "wireguard" -> "wireguard"
        !p.external && p.kind in setOf("tapik", "vless", "trojan") -> "tapik bridge"
        else -> p.kind
    }

    @Suppress("UNCHECKED_CAST")
    fun rank(profiles: List<Profile>, report: DiagReport): List<Choice> {
        val ids = report.checks.associateBy { it.id }
        val dpi = ids["sni_trap"]?.status == Diagnose.FAIL || (ids["sni_modes"]?.let { it.status != Diagnose.OK } ?: false)
        val portsFiltered = report.advice["use_port_443"] == true
        val bridge = report.advice["bridge"] as String? ?: "unknown"
        val split = (report.advice["split_modes"] as List<String>?) ?: emptyList()
        return profiles.mapIndexed { index, p ->
            val k = kind(p)
            var score = 0
            val why = mutableListOf<String>()
            if (dpi && k in SIGNATURE) { score -= 40; why += "its handshake is easy for DPI to recognise" }
            if (dpi && k == "tapik bridge") { score += 20; why += "looks like ordinary HTTPS to DPI" }
            if (dpi && k == "tor") { score += 10; why += "Tor bridges are built for DPI" }
            if (portsFiltered && p.port != 443 && k != "tor" && k !in UDP) { score -= 30; why += "port ${p.port} is filtered here; 443 works" }
            if (k == "tapik bridge" && bridge in setOf("unreachable", "blocked_tls")) {
                if (bridge == "blocked_tls" && split.isNotEmpty()) why += "Bridge TLS is cut unless the ClientHello is split: ${split[0]}"
                else { score -= 60; why += "the Bridge did not answer the doctor" }
            }
            Triple(index, Choice(p, score, why, if (k == "tapik bridge" && split.isNotEmpty()) split[0] else null), score)
        }.sortedWith(compareBy({ -it.third }, { it.first })).map { it.second }
    }
}
