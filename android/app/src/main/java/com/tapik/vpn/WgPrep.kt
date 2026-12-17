package com.tapik.vpn

/**
 * Prepares an imported WireGuard .conf for a filtered network (same rules as tapik_bridge/wgprep.py,
 * idea from FilterNet's wg-prepare, MIT): MTU 1280 when missing or above 1420, PersistentKeepalive 25
 * when missing or 0, duplicate/non-address DNS entries dropped, and a name Endpoint resolved through
 * [resolve] (bare-IP DoH) so a poisoned resolver cannot redirect the tunnel. Other lines are kept.
 */
object WgPrep {
    const val SAFE_MTU = 1280
    const val MAX_MTU = 1420
    const val DEFAULT_KEEPALIVE = 25

    private fun isIp(s: String): Boolean {
        val t = s.trim('[', ']')
        if (Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(t)) return t.split('.').all { it.toInt() <= 255 }
        return t.contains(':') && Regex("^[0-9a-fA-F:.]+$").matches(t)
    }

    data class Result(val text: String, val notes: List<String>)

    fun prepare(text: String, mtu: Int? = null, keepalive: Int = DEFAULT_KEEPALIVE, resolve: ((String) -> List<String>)? = null): Result {
        val out = mutableListOf<String>()
        val notes = mutableListOf<String>()
        var section: String? = null
        val seenIface = mutableSetOf<String>()
        var seenPeer = mutableSetOf<String>()
        var ifaceEnd: Int? = null
        val peerEnds = mutableListOf<Int>()
        for (raw in text.replace("\r\n", "\n").split("\n")) {
            val line = raw.trim()
            if (line.startsWith("[") && line.endsWith("]")) {
                if (section == "peer") peerEnds += out.size
                section = line.substring(1, line.length - 1).trim().lowercase()
                if (section == "peer") seenPeer = mutableSetOf()
                out += raw
                if (section == "interface") ifaceEnd = out.size
                continue
            }
            val hasValue = line.contains('=') && !line.startsWith("#") && !line.startsWith(";")
            val key = line.substringBefore('=').trim().lowercase()
            val value = line.substringAfter('=', "").trim()
            if (section == "interface" && hasValue) {
                seenIface += key
                if (key == "mtu") {
                    val current = value.toIntOrNull() ?: 0
                    val target = mtu ?: if (current == 0 || current > MAX_MTU) SAFE_MTU else current
                    if (target != current) notes += "MTU ${if (current == 0) "-" else current} -> $target"
                    out += "MTU = $target"; ifaceEnd = out.size
                    continue
                }
                if (key == "dns") {
                    val entries = value.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                    val kept = mutableListOf<String>()
                    for (d in entries) if (d !in kept && isIp(d)) kept += d
                    val dropped = entries.filter { it !in kept }
                    if (dropped.isNotEmpty()) notes += "DNS dropped: ${dropped.joinToString(", ")}"
                    if (kept.isNotEmpty()) { out += "DNS = ${kept.joinToString(", ")}"; ifaceEnd = out.size }
                    continue
                }
            }
            if (section == "peer" && hasValue) {
                seenPeer += key
                if (key == "persistentkeepalive" && keepalive > 0 && (value.isEmpty() || value == "0")) {
                    out += "PersistentKeepalive = $keepalive"; notes += "PersistentKeepalive 0 -> $keepalive"
                    continue
                }
                if (key == "endpoint" && resolve != null) {
                    val host = value.substringBeforeLast(':').trim('[', ']')
                    val port = value.substringAfterLast(':', "")
                    if (host.isNotEmpty() && port.toIntOrNull() != null && !isIp(host)) {
                        val ip = try { resolve(host).firstOrNull { isIp(it) } } catch (e: Exception) {
                            notes += "Endpoint $host: not resolved (${e.javaClass.simpleName})"; null
                        }
                        if (ip != null) {
                            out += "# Endpoint = $value"
                            out += "Endpoint = ${if (ip.contains(':')) "[$ip]" else ip}:$port"
                            notes += "Endpoint $host -> $ip (DoH)"
                            continue
                        }
                    }
                }
            }
            out += raw
            if (section == "interface" && line.isNotEmpty()) ifaceEnd = out.size
        }
        if (section == "peer") peerEnds += out.size
        val inserts = mutableListOf<Pair<Int, String>>()
        if (ifaceEnd != null && "mtu" !in seenIface) {
            val target = mtu ?: SAFE_MTU
            inserts += ifaceEnd!! to "MTU = $target"; notes += "MTU - -> $target"
        }
        if (peerEnds.isNotEmpty() && keepalive > 0 && "persistentkeepalive" !in seenPeer) {
            var end = peerEnds.last()
            while (end > 0 && out[end - 1].isBlank()) end--
            inserts += end to "PersistentKeepalive = $keepalive"; notes += "PersistentKeepalive - -> $keepalive"
        }
        for ((index, line) in inserts.sortedByDescending { it.first }) out.add(index, line)
        return Result(out.joinToString("\n"), notes)
    }
}
