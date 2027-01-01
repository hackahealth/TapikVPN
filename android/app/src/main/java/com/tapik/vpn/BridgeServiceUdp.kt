package com.tapik.vpn

import org.json.JSONObject

/** Additive, explicitly negotiated named-direct UDP. No numeric or DNS fallback. */
object BridgeServiceUdp {
    data class Capability(val directUdp: Boolean, val directQuic: Boolean)
    data class Datagram(val address: ByteArray, val payloadSize: Int)

    fun capability(info: JSONObject?): Capability? {
        val c = info?.optJSONObject("service_routing_capabilities") ?: return null
        val udp = c.optJSONObject("udp") ?: return null
        if (c.opt("version") != 1 || udp.opt("mode") != "named-direct-only" ||
            udp.opt("enabled") != true || udp.opt("requires_hostname") != true) return null
        val direct = c.optJSONObject("routes")?.optJSONObject("direct") ?: return null
        // Other providers are not trusted for UDP, even if advertised by mistake.
        if (direct.opt("tcp") != true || direct.opt("udp") != true) return null
        return Capability(true, direct.opt("quic") == true)
    }
    fun permitted(choice: BridgeServicePolicy.Choice?, capability: Capability?): Boolean =
        choice != null && capability?.directUdp == true &&
            (choice.default == "direct" || "direct" in choice.groups.values)

    fun acknowledged(info: JSONObject?): Boolean {
        val ack = info?.optJSONObject("service_udp_ack") ?: return false
        return ack.length() == 2 && ack.opt("version") == 1 && ack.opt("accepted") == true
    }

    /** A SOCKS domain is the only destination material admitted in the UDP extension.
     * Validate exact address length, ASCII DNS labels, nonnumeric names and port.
     */
    fun destination(address: ByteArray, allowQuic: Boolean): Boolean {
        if (address.size < 6 || address[0].toInt() != 3 ||
            BridgeProtocol.addressLength(address, 0) != address.size) return false
        val len = address[1].toInt() and 255
        val name = String(address, 2, len, Charsets.US_ASCII)
        if (name.length !in 1..253 || name.none { it in 'a'..'z' || it in 'A'..'Z' } ||
            !name.split('.').all { Regex("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?").matches(it) }) return false
        val port = (address[address.size - 2].toInt() and 255) * 256 + (address.last().toInt() and 255)
        return port in 1..65535 && port !in setOf(53, 853) && (allowQuic || port != 443)
    }
    fun parseFrame(message: ByteArray, encodedLength: Int, allowQuic: Boolean): Datagram? {
        if (encodedLength !in 6..252 || message.size > 65535 || encodedLength >= message.size ||
            BridgeProtocol.addressLength(message, 0) != encodedLength) return null
        val address = message.copyOfRange(0, encodedLength)
        val size = message.size - encodedLength
        if (size > 65507 || !destination(address, allowQuic)) return null
        return Datagram(address, size)
    }
    /** The authenticated server reports its pinned numeric peer, not an inferred domain. Preserve
     * the local mapped address only inside this association. Reject any changed reported peer. */
    fun numericPeer(expected: ByteArray, message: ByteArray): ByteArray? {
        val n = BridgeProtocol.addressLength(message, 0)
        if (n !in listOf(7, 19) || message.size <= n || message.size > 65535 || message.size - n > 65507 ||
            message[n - 2] != expected[expected.size - 2] || message[n - 1] != expected.last()) return null
        return message.copyOfRange(0, n)
    }
    fun sameTarget(expected: ByteArray, message: ByteArray): Boolean =
        BridgeProtocol.addressLength(message, 0) == expected.size &&
            message.size > expected.size && expected.indices.all { expected[it] == message[it] }
}
