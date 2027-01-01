package com.tapik.vpn

import java.net.InetAddress
import java.util.Locale

/** Explicit single ingress choice. No discovery, redirect, provider lookup or alternate dial. */
object BridgeIngressChoice {
    const val LEGACY = "legacy"
    const val DIRECT = "verified-direct-wss"
    const val CDN = "owned-cdn-wss"
    const val WORKER = "owned-worker-wss"
    val modes = listOf(LEGACY, DIRECT, CDN, WORKER)

    data class Spec(val mode: String, val logicalServer: String, val logicalPort: Int,
                    val logicalDomain: String, val logicalPath: String, val transport: String,
                    val tls: Boolean, val fragment: String, val ingressHost: String,
                    val ingressPath: String, val authorized: Boolean)
    data class Endpoint(val mode: String, val logicalBridge: String, val dialHost: String,
                        val port: Int, val tlsHost: String, val hostHeader: String, val path: String)

    fun storedMode(present: Boolean, value: Any?): String =
        if (!present) LEGACY else value as? String ?: ""
    fun storedAuthorized(value: Any?): Boolean = value == true

    private val dnsLabel = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
    private val v4 = Regex("(?:0|[1-9][0-9]{0,2})(?:\\.(?:0|[1-9][0-9]{0,2})){3}")
    private val safePath = Regex("/[A-Za-z0-9/._~-]*")

    private fun dnsName(value: String, public: Boolean = true): String {
        require(value.length in 1..253 && value.all { it.code in 33..126 }) { "Invalid WSS hostname" }
        val host = value.lowercase(Locale.ROOT)
        val labels = host.split('.')
        require(labels.all { dnsLabel.matches(it) } && labels.last().first().isLetter()) { "Invalid WSS hostname" }
        if (public) require(labels.size >= 2 &&
            labels.last() !in setOf("local", "localhost", "internal", "onion", "test", "invalid", "example") &&
            !host.endsWith(".home.arpa")) { "Explicit public TLS hostname required" }
        return host
    }

    private fun addressOrName(value: String, public: Boolean): String {
        if (v4.matches(value)) {
            val values = value.split('.').map { it.toInt() }
            require(values.all { it in 0..255 }) { "Invalid IPv4 address" }
            if (public) require(TargetDiagnostics.publicAddress(
                InetAddress.getByAddress(values.map { it.toByte() }.toByteArray()))) { "Public ingress address required" }
            return value
        }
        return dnsName(value, public)
    }

    private fun path(value: String): String {
        require(value.length in 1..512 && safePath.matches(value) && !value.contains("//") &&
            value.split('/').none { it == "." || it == ".." }) { "An exact WSS path is required" }
        return value
    }

    /** Legacy remains unchanged. New modes require an explicit verified certificate identity.
     * The logical Bridge is not contacted in the alternate ingress modes. */
    fun endpoint(spec: Spec): Endpoint? {
        require(spec.mode in modes) { "Invalid saved ingress mode" }
        if (spec.mode == LEGACY) return null
        require(spec.transport == "tapik" && spec.tls && spec.fragment.isEmpty()) {
            "Explicit ingress requires native Tapik TLS without automatic fragmentation"
        }
        require(spec.authorized) { "Operator ingress authorization must be confirmed" }
        require(spec.logicalPort in 1..65535) { "Invalid logical Bridge port" }
        val logical = addressOrName(spec.logicalServer, public = false)
        if (spec.mode == DIRECT) {
            require(spec.ingressHost.isEmpty() && spec.ingressPath.isEmpty()) {
                "Direct WSS must not contain a separate ingress address"
            }
            val dial = addressOrName(spec.logicalServer, public = true)
            val tls = dnsName(spec.logicalDomain)
            val wsPath = path(spec.logicalPath.ifEmpty { "/" })
            return Endpoint(DIRECT, logical, dial, spec.logicalPort, tls,
                if (spec.logicalPort == 443) tls else "$tls:${spec.logicalPort}", wsPath)
        }
        val peer = dnsName(spec.ingressHost)
        val wsPath = path(spec.ingressPath)
        return Endpoint(spec.mode, logical, peer, 443, peer, peer, wsPath)
    }

    fun validationError(spec: Spec): String? =
        try { endpoint(spec); null } catch (e: IllegalArgumentException) { e.message ?: "Invalid ingress profile" }

    /** A single public answer, pinned for this client instance. Never connect a mixed/special answer. */
    fun vettedAddress(addresses: List<InetAddress>): InetAddress {
        require(addresses.isNotEmpty() && addresses.size <= 16 &&
            addresses.all { TargetDiagnostics.publicAddress(it) }) { "Ingress DNS did not return only public addresses" }
        return addresses.first()
    }

    /** Strict verified WSS upgrade; no redirect, raw status text or alternate request. */
    fun acceptedUpgrade(statusLine: String, headers: Map<String, String>, expectedAccept: String): Boolean =
        statusLine.split(' ').let { it.size >= 2 && it[0] == "HTTP/1.1" && it[1] == "101" } &&
            headers["upgrade"]?.equals("websocket", ignoreCase = true) == true &&
            headers["connection"]?.split(',')?.any { it.trim().equals("Upgrade", ignoreCase = true) } == true &&
            headers["sec-websocket-accept"] == expectedAccept && !headers.containsKey("location")
}
