package com.tapik.vpn

import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.Collections
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Local SOCKS5 server (127.0.0.1, random credentials) whose connections are carried
 * to the bridge server over WebSocket/TLS. Supports CONNECT and hev's UDP-in-TCP (CMD 5).
 */
class BridgeClient(
    private val profile: Profile,
    private val pins: PinStore,
    private val protect: (Socket) -> Boolean,
    private val log: (String) -> Unit,
    private val clientVersion: String = "",
    private val deviceId: String = "",
    private val deviceName: String = "",
    /** Drop QUIC (UDP 443): apps fall back to TCP, which costs much less traffic through the tunnel. */
    private val blockQuic: Boolean = true,
    private val protectUdp: (java.net.DatagramSocket) -> Boolean = { true },
    /** Selected-services mode: only matching destinations use the tunnel; null = everything. */
    private val router: Services.Router? = null,
) {
    data class UpdateOffer(val version: String, val mandatory: Boolean, val notes: String)

    val bytesUp = AtomicLong()
    val bytesDown = AtomicLong()
    var accountInfo: JSONObject? = null
        private set
    // Sanitized UI data from the last successful authenticated TLS PING/MUX response.
    @Volatile var accountCatalog: BridgeAccountCatalog.Snapshot? = null
        private set

    private fun publishAccountCatalog(info: JSONObject?) {
        if (profile.transport == "tapik" && profile.tls && info != null)
            accountCatalog = BridgeAccountCatalog.read(info)
    }

    val socksUser: String = Base64.getUrlEncoder().withoutPadding().encodeToString(BridgeProtocol.randomBytes(9))
    val socksPassword: String = Base64.getUrlEncoder().withoutPadding().encodeToString(BridgeProtocol.randomBytes(18))

    private val pool = Executors.newCachedThreadPool()
    private val openSockets: MutableSet<Socket> = Collections.newSetFromMap(java.util.concurrent.ConcurrentHashMap())
    @Volatile private var running = false
    private var serverSocket: ServerSocket? = null
    private var serverAddress: InetAddress? = null
    @Volatile private var lastError = 0L
    private val muxLock = Any()
    @Volatile private var mux: MuxSession? = null
    @Volatile private var useMux = true
    @Volatile private var muxFailedAt = 0L
    @Volatile private var muxFailures = 0

    /** Waits longer after each failed attempt (2, 4, 8, 16, 30 s) so an offline phone does not keep the radio busy. */
    private fun muxBackoffMs(): Long = minOf(30_000L, 2_000L shl minOf(muxFailures - 1, 4).coerceAtLeast(0))
    private var muxCount = 0

    /** Latency to the bridge (keepalive round trip), ms; -1 when unknown. */
    val rttMs: Long get() = mux?.takeIf { !it.closed }?.rttMs ?: -1L

    /** True while the shared connection to the bridge is up. */
    val connected: Boolean get() = mux?.closed == false

    private val smartDnsMode = profile.smartDnsMode
    private val serviceChoice = profile.servicePolicy?.let(BridgeServicePolicy::decode)
    private val serviceSelected = profile.servicePolicy != null
    private val namedUdp = profile.serviceUdp
    @Volatile private var serviceUdpNegotiated: BridgeServiceUdp.Capability? = null
    private val ingress: BridgeIngressChoice.Endpoint? by lazy {
        try { BridgeIngressChoice.endpoint(profile.ingressSpec()) }
        catch (_: IllegalArgumentException) { throw BridgeException("Invalid or unauthorized saved WSS ingress") }
    }
    private val dialHost get() = ingress?.dialHost ?: profile.server
    private val dialPort get() = ingress?.port ?: profile.port
    private val verifiedIngress get() = ingress != null

    private fun validateSmartDnsMode() {
        if (namedUdp && !serviceSelected) throw BridgeException("UDP requires a service policy")
        if (serviceSelected && (serviceChoice == null || profile.egressRoute != null ||
                profile.transport != "tapik" || !profile.tls || smartDnsMode != "inherit")) {
            throw BridgeException("Invalid TLS Bridge service policy")
        }
        profile.egressRoute?.let {
            if (!BridgeAccountCatalog.valid(it) || profile.transport != "tapik" || !profile.tls || smartDnsMode != "inherit")
                throw BridgeException("Invalid TLS Bridge route selection")
        }
        BridgeSmartDnsChoice.validationError(smartDnsMode, profile.transport, profile.tls)?.let {
            throw BridgeException(it)
        }
    }

    private fun validateSmartDnsAck(info: JSONObject?) {
        if (namedUdp) {
            val cap = BridgeServiceUdp.capability(info)
            if (!BridgeServiceUdp.permitted(serviceChoice, cap) || !BridgeServiceUdp.acknowledged(info)) {
                serviceUdpNegotiated = null
                throw BridgeException("Bridge named UDP not acknowledged; no fallback")
            }
            serviceUdpNegotiated = cap
        }
        if (serviceSelected && (serviceChoice == null || !BridgeServicePolicy.acknowledged(serviceChoice, info))) {
            throw BridgeException("Bridge service routing policy not acknowledged; no fallback")
        }
        profile.egressRoute?.let {
            if (!BridgeAccountCatalog.acknowledged(it, info?.optJSONObject("egress")))
                throw BridgeException("Selected Bridge route was not acknowledged; no fallback")
        }
        val dns = info?.optJSONObject("smart_dns")
        if (!BridgeSmartDnsChoice.acknowledged(smartDnsMode, dns?.opt("version"), dns?.opt("mode"),
                dns?.opt("client_choice"), dns?.opt("configured"))) {
            throw BridgeException("Bridge Smart DNS selection unavailable, not permitted or unsupported")
        }
    }

    /** Confirm the authenticated multiplexed session before starting a VPN with explicit selection. */
    fun prepareSmartDnsSession() {
        validateSmartDnsMode()
        if ((serviceSelected || profile.egressRoute != null || verifiedIngress || !BridgeSmartDnsChoice.permitsLegacyFallback(smartDnsMode)) && session() == null) {
            throw BridgeException("Explicit ingress or Smart DNS selection requires a negotiated Tapik session")
        }
    }

    private fun hello(): ByteArray {
        val json = JSONObject().put("client", PLATFORM).put("version", clientVersion)
        profile.egressRoute?.let { json.put("egress_route", it) }
        serviceChoice?.let { json.put("service_routing", JSONObject(it.encode())) }
        if (namedUdp) json.put("service_udp_version", 1)
        if (deviceId.isNotEmpty()) json.put("device", deviceId)
        if (deviceName.isNotEmpty()) json.put("name", deviceName)
        BridgeSmartDnsChoice.helloMode(smartDnsMode)?.let { json.put("smart_dns_mode", it) }
        return json.toString().toByteArray(Charsets.UTF_8)
    }

    /** False when the bridge reported that it has no IPv6 (older servers: assume it has). */
    val serverHasIpv6: Boolean get() = profile.external || (accountInfo?.optBoolean("ipv6", true) ?: true)

    /** VLESS / Trojan in place of the Tapik protocol (see [prepareTransport]). */
    private var standard: StandardTransport? = null
    private var standardPath = ""
    private var share: ShareProxy? = null

    /** Chooses the protocol to the server; call after [ping] (Tapik accounts) or directly for plain links. */
    fun prepareTransport() {
        validateSmartDnsMode()
        val kind = profile.kind
        if (kind != "vless" && kind != "trojan") return
        val secret: String
        if (profile.external) {
            secret = profile.password
            standardPath = profile.path.trim().let { if (it.isEmpty() || it.startsWith("/")) it else "/$it" }
        } else {
            val info = accountInfo?.optJSONObject("transports")
            if (info == null) { log("This bridge server is older and has no VLESS/Trojan; using the Tapik protocol."); return }
            if (!info.optBoolean(kind)) { log("${kind.uppercase()} is turned off on this bridge; using the Tapik protocol."); return }
            secret = if (kind == "vless") info.optString("uuid").ifEmpty { StandardTransport.defaultUuid(profile.username, profile.password) }
                else "${profile.username}:${profile.password}"
            standardPath = info.optString("ws_path", "/tapik").ifEmpty { "/tapik" }
        }
        standard = StandardTransport(kind, secret, { carrier() }, pool)
        log("Protocol: ${kind.uppercase()}" + (if (standardPath.isNotEmpty()) " over WebSocket ($standardPath)" else " over TCP") +
            (if (profile.tls) " + TLS" else ""))
    }

    private fun carrier(): BridgeStream =
        if (standardPath.isNotEmpty()) openWebSocket(standardPath, auth = false) else SocketStream(openSocket().also { it.soTimeout = 0 })

    private val pinKey get() = "${profile.server}:${profile.port}"
    private val path get() = ingress?.path ?: profile.path.trim().ifEmpty { "/" }.let { if (it.startsWith("/")) it else "/$it" }

    /** Resolve the bridge once, outside the tunnel. */
    fun resolve(): InetAddress {
        serverAddress?.let { return it }
        val address = try {
            val answers = InetAddress.getAllByName(dialHost).toList()
            if (verifiedIngress) BridgeIngressChoice.vettedAddress(answers) else answers.first()
        } catch (e: Exception) {
            if (verifiedIngress) throw BridgeException("Selected WSS ingress DNS failed or returned an unauthorized address; no fallback")
            throw BridgeException("cannot resolve ${profile.server}: ${e.message}")
        }
        serverAddress = address
        return address
    }

    // ------------------------------------------------------------ bridge connection
    private fun openSocket(): Socket {
        val raw = Socket()
        val protected = try { protect(raw) } catch (_: Exception) {
            raw.close()
            throw BridgeException("Cannot protect the bridge socket")
        }
        if (!protected && (verifiedIngress || serviceSelected || profile.egressRoute != null)) {
            raw.close()
            throw BridgeException("Cannot protect the selected Bridge socket")
        }
        try {
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress(resolve(), dialPort), 15_000)
            raw.soTimeout = 20_000
        } catch (e: IOException) {
            raw.close()
            if (verifiedIngress) throw BridgeException("Selected WSS ingress unavailable; no alternate route tried")
            val hint = if (profile.tls) "; server unreachable, port blocked, or the server runs without TLS" else ""
            throw BridgeException("cannot connect to bridge ${profile.server}:${profile.port}: ${e.message}$hint")
        }
        val socket: Socket = try {
            if (!verifiedIngress && profile.tls && profile.fragment in FragmentRelay.MODES) {
                val sni = profile.domain.ifBlank { profile.sni.ifBlank { if (BridgeProtocol.isIpLiteral(profile.server)) "" else profile.server } }
                startTls(FragmentRelay.wrap(raw, profile.fragment, sni))
            } else if (profile.tls) startTls(raw) else raw
        } catch (e: Exception) {
            raw.close()
            if (e is BridgeException) throw e
            if (verifiedIngress) throw BridgeException("Selected WSS ingress TLS verification failed; no fallback")
            throw BridgeException("TLS handshake failed (${e.message}); does the server use TLS on this port?")
        }
        return socket
    }

    private fun openWebSocket(wsPath: String = path, auth: Boolean = true, responseTimeoutMs: Int = 0): WebSocketConnection {
        if (verifiedIngress && (wsPath != path || !auth)) throw BridgeException("Selected ingress requires the authorized Tapik WSS path")
        val socket = openSocket()
        try {
            val input = BufferedInputStream(socket.getInputStream(), 65536)
            val output = socket.getOutputStream()
            val key = Base64.getEncoder().encodeToString(BridgeProtocol.randomBytes(16))
            var host = ingress?.hostHeader ?: profile.domain.ifBlank { profile.sni.ifBlank { profile.server } }
            if (!verifiedIngress && ((profile.tls && profile.port != 443) || (!profile.tls && profile.port != 80))) {
                host = if (host.contains(':')) "[$host]:${profile.port}" else "$host:${profile.port}"
            }
            val cookie = if (auth) "Cookie: ${BridgeProtocol.AUTH_COOKIE}=${BridgeProtocol.makeToken(profile.username, profile.password)}\r\n" else ""
            val request = "GET $wsPath HTTP/1.1\r\nHost: $host\r\nUser-Agent: ${BridgeProtocol.USER_AGENT}\r\n" +
                "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: $key\r\nSec-WebSocket-Version: 13\r\n" +
                cookie + "\r\n"
            output.write(request.toByteArray(Charsets.US_ASCII))
            output.flush()
            val (statusLine, headers) = readHttpHead(input)
            val parts = statusLine.split(" ")
            if (verifiedIngress && !BridgeIngressChoice.acceptedUpgrade(statusLine, headers, BridgeProtocol.wsAccept(key))) {
                throw BridgeException("Selected WSS ingress refused or returned an invalid upgrade; no redirect or fallback")
            }
            if (parts.size < 2 || parts[1] != "101") {
                if (!auth) throw BridgeException("server refused the WebSocket (${statusLine.substringAfter(' ')}): wrong path or protocol turned off")
                throw BridgeException(rejectionText(statusLine, headers))
            }
            if (headers["sec-websocket-accept"] != BridgeProtocol.wsAccept(key)) {
                throw BridgeException("invalid WebSocket answer (a proxy or CDN may be interfering)")
            }
            socket.soTimeout = responseTimeoutMs
            return WebSocketConnection(socket, input, output)
        } catch (e: Exception) {
            socket.close()
            if (e is BridgeException) throw e
            if (verifiedIngress) throw BridgeException("Selected WSS ingress connection lost; no alternate route tried")
            throw BridgeException("connection to bridge lost: ${e.message} (TLS on/off may not match the server)")
        }
    }

    private fun startTls(raw: Socket): Socket {
        val verifiedPeer = ingress?.tlsHost ?: profile.domain.takeIf { it.isNotBlank() }
        val sni = ingress?.tlsHost ?: profile.domain.ifBlank {
            profile.sni.ifBlank { if (BridgeProtocol.isIpLiteral(profile.server)) "" else profile.server }
        }
        val context = SSLContext.getInstance("TLS")
        if (verifiedPeer != null) {
            context.init(null, null, null)
        } else {
            context.init(null, arrayOf<TrustManager>(PinnedTrustManager), SecureRandom())
        }
        val ssl = context.socketFactory.createSocket(raw, sni.ifEmpty { dialHost }, dialPort, true) as SSLSocket
        val params = ssl.sslParameters
        params.serverNames = if (sni.isNotEmpty()) listOf(SNIHostName(sni)) else emptyList()
        params.protocols = ssl.supportedProtocols.filter { it == "TLSv1.3" || it == "TLSv1.2" }.toTypedArray()
        params.applicationProtocols = arrayOf("http/1.1")
        if (verifiedIngress) params.endpointIdentificationAlgorithm = "HTTPS"
        ssl.sslParameters = params
        if (verifiedIngress && ssl.sslParameters.endpointIdentificationAlgorithm != "HTTPS") {
            ssl.close()
            throw BridgeException("Selected ingress requires verified TLS hostname support")
        }
        ssl.startHandshake()
        if (verifiedPeer != null) {
            if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(verifiedPeer, ssl.session)) {
                ssl.close()
                if (verifiedIngress) throw BridgeException("Certificate does not match selected ingress hostname; no fallback")
                throw BridgeException("certificate is not valid for ${profile.domain}; leave Domain empty for a self-signed server")
            }
        } else {
            checkPin(ssl.session.peerCertificates[0].encoded)
        }
        return ssl
    }

    private fun checkPin(der: ByteArray) {
        val fp = BridgeProtocol.fingerprint(der)
        synchronized(pins) {
            val saved = pins.get(pinKey)
            if (saved == null) {
                pins.put(pinKey, fp)
                log("First connection to $pinKey; pinned certificate:\n$fp\nCompare it with the fingerprint printed by the bridge server.")
            } else if (saved != fp) {
                throw BridgeException(
                    "certificate of $pinKey has changed (possible interception).\npinned:   $saved\nreceived: $fp\n" +
                        "If you replaced the server certificate yourself, use \"Forget certificate\" in the profile menu."
                )
            }
        }
    }

    private fun readHttpHead(input: InputStream): Pair<String, Map<String, String>> {
        val buffer = ByteArrayOutputStream()
        var matched = 0
        val end = byteArrayOf(13, 10, 13, 10)
        while (matched < 4) {
            val b = input.read()
            if (b < 0) throw BridgeException("bridge closed the connection (TLS on/off may not match the server)")
            buffer.write(b)
            matched = if (b == end[matched].toInt()) matched + 1 else if (b == 13) 1 else 0
            if (buffer.size() > 16384) throw BridgeException("invalid answer from bridge")
        }
        val lines = buffer.toString("ISO-8859-1").split("\r\n")
        val headers = HashMap<String, String>()
        for (line in lines.drop(1)) {
            val idx = line.indexOf(':')
            if (verifiedIngress && line.isNotEmpty() && (idx <= 0 ||
                !Regex("[A-Za-z0-9-]+").matches(line.substring(0, idx)))) {
                throw BridgeException("Invalid ingress WebSocket header")
            }
            if (idx > 0) {
                val name = line.substring(0, idx).trim().lowercase()
                if (verifiedIngress && name in setOf("sec-websocket-accept", "upgrade", "connection", "location") &&
                    headers.containsKey(name)) throw BridgeException("Ambiguous ingress WebSocket response")
                headers[name] = line.substring(idx + 1).trim()
            }
        }
        return lines[0] to headers
    }

    private fun rejectionText(statusLine: String, headers: Map<String, String>): String {
        var text = "server refused the login (${statusLine.substringAfter(' ')}): wrong username/password, " +
            "port not allowed for this user, or wrong path"
        headers["date"]?.let { date ->
            try {
                val server = java.text.SimpleDateFormat("EEE, dd MMM yyyy HH:mm:ss zzz", java.util.Locale.US).parse(date)
                val skew = (System.currentTimeMillis() - (server?.time ?: return@let)) / 1000
                if (kotlin.math.abs(skew) > 120) text += ". Your clock differs from the server by $skew s; fix the phone's time"
            } catch (_: Exception) {
            }
        }
        return text
    }

    /** Opens a bridge WebSocket and sends [cmd]; returns the connection after an OK status. */
    var updateHeader: JSONObject? = null
        private set

    private fun request(cmd: Int, payload: ByteArray? = null): WebSocketConnection {
        validateSmartDnsMode()
        val ws = openWebSocket(responseTimeoutMs = if (cmd == BridgeProtocol.CMD_PING) 15_000 else 0)
        try {
            ws.writeMessage(byteArrayOf(cmd.toByte()) + (payload ?: ByteArray(0)))
            val reply = ws.readMessage()?.takeIf { it.isNotEmpty() } ?: throw BridgeException("bridge closed the connection")
            val status = reply[0].toInt() and 0xFF
            if (status != BridgeProtocol.ST_OK) throw BridgeException(BridgeProtocol.STATUS_TEXT[status] ?: "error $status", status)
            if ((cmd == BridgeProtocol.CMD_PING || cmd == BridgeProtocol.CMD_UPDATE) && reply.size > 1) {
                val info = try { JSONObject(String(reply, 1, reply.size - 1, Charsets.UTF_8)) } catch (_: Exception) { null }
                if (cmd == BridgeProtocol.CMD_PING) {
                    if (info == null) throw BridgeException("Invalid Bridge account reply")
                    accountInfo = info
                } else updateHeader = info
            }
            if (cmd == BridgeProtocol.CMD_PING) {
                validateSmartDnsAck(accountInfo)
                publishAccountCatalog(accountInfo)
            }
            return ws
        } catch (e: IOException) {
            ws.close()
            if (e is BridgeException) throw e
            throw BridgeException("connection to bridge lost: ${e.message}")
        }
    }

    // ------------------------------------------------------------ shared (multiplexed) connection
    /** The one connection that carries every stream; null when the bridge server is too old for it. */
    private fun session(): MuxSession? {
        validateSmartDnsMode()
        synchronized(muxLock) {
            mux?.let { if (!it.closed) return it }
            if (!useMux) return null
            if (muxFailures > 0 && System.currentTimeMillis() - muxFailedAt < muxBackoffMs()) throw BridgeException("bridge unreachable (retrying)")
            val ws = try {
                openWebSocket()
            } catch (e: BridgeException) {
                muxFailedAt = System.currentTimeMillis(); muxFailures++
                throw e
            }
            try {
                ws.writeMessage(byteArrayOf(BridgeProtocol.CMD_MUX.toByte()) + hello())
                val reply = ws.readMessage()?.takeIf { it.isNotEmpty() } ?: throw BridgeException("bridge closed the connection")
                val status = reply[0].toInt() and 0xFF
                if (status == BridgeProtocol.ST_BAD_REQUEST && reply.size == 1) {
                    ws.close()
                    if (serviceSelected || profile.egressRoute != null || verifiedIngress || !BridgeSmartDnsChoice.permitsLegacyFallback(smartDnsMode)) {
                        throw BridgeException("Explicit ingress or Smart DNS selection requires a compatible multiplexed server")
                    }
                    useMux = false
                    log("Bridge server is older than 0.3.0: one connection per stream (update the server).")
                    return null
                }
                val info = if (reply.size > 1) {
                    try { JSONObject(String(reply, 1, reply.size - 1, Charsets.UTF_8)) } catch (_: Exception) { null }
                } else null
                if (status != BridgeProtocol.ST_OK) throw BridgeException(BridgeProtocol.STATUS_TEXT[status] ?: "error $status", status)
                validateSmartDnsAck(info)
                accountInfo = info
                publishAccountCatalog(info)
            } catch (e: IOException) {
                ws.close()
                muxFailedAt = System.currentTimeMillis(); muxFailures++
                if (e is BridgeException) throw e
                throw BridgeException("connection to bridge lost: ${e.message}")
            }
            val session = MuxSession(ws, log)
            pool.execute { session.readLoop() }
            pool.execute { session.keepaliveLoop() }
            mux = session
            muxFailures = 0
            muxCount++
            if (muxCount > 1) log("Reconnected to the bridge.")
            return session
        }
    }

    /** A proxied TCP connection (or UDP association): a stream of the shared connection when possible. */
    private fun openStream(udp: Boolean, address: ByteArray): BridgeStream {
        for (attempt in 0..1) {
            val session = session()
            if (session == null) {
                if (serviceSelected || profile.egressRoute != null || verifiedIngress || !BridgeSmartDnsChoice.permitsLegacyFallback(smartDnsMode)) {
                    throw BridgeException("Explicit ingress or Smart DNS selection requires a negotiated Tapik session")
                }
                return request(if (udp) BridgeProtocol.CMD_UDP else BridgeProtocol.CMD_CONNECT, if (udp) null else address)
            }
            try {
                return session.open(udp, address, 20_000)
            } catch (e: BridgeException) {
                throw e
            } catch (e: IOException) {
                if (attempt == 1) throw BridgeException("connection to bridge lost: ${e.message}")
            }
        }
        throw BridgeException("connection to bridge lost")
    }

    /** Through the tunnel, with whichever protocol was chosen. */
    private fun upstream(udp: Boolean, address: ByteArray): BridgeStream {
        val std = standard ?: return openStream(udp, address)
        return try {
            if (udp) std.openUdp() else std.openTcp(address)
        } catch (e: BridgeException) {
            throw e
        } catch (e: IOException) {
            throw BridgeException("connection to server lost: ${e.message}")
        }
    }

    /** True when [address] goes through the tunnel (always, unless selected-services mode). */
    private fun viaTunnel(address: ByteArray) = router?.matches(address) ?: true

    /** A TCP connection or UDP association, through the tunnel or (selected-services mode) directly. */
    fun route(udp: Boolean, address: ByteArray): BridgeStream {
        if (serviceSelected || profile.egressRoute != null) {
            if (udp) {
                if (!namedUdp || serviceUdpNegotiated == null ||
                    !BridgeServiceUdp.destination(address, serviceUdpNegotiated?.directQuic == true && !blockQuic))
                    throw BridgeException("Named UDP requires negotiated policy, mapped hostname and approved port")
                // The server classifies the hostname and pins the peer, never the Android client.
                return upstream(true, address)
            }
            if (serviceSelected && address.firstOrNull()?.toInt() != 3)
                throw BridgeException("Service routing requires the original hostname")
            return upstream(false, address) // never fall back to a local bypass
        }
        val r = router ?: return upstream(udp, address)
        if (udp) return SplitUdp(r, { upstream(true, MuxSession.EMPTY) }, protectUdp, blockQuic, pool)
        if (r.matches(address)) return upstream(false, address)
        return DirectStream(Direct.tcp(address, protect))
    }

    /** Starts the hotspot / Wi-Fi sharing proxy (SOCKS5 + HTTP on one port). */
    fun startShare(port: Int, user: String, password: String): Boolean = try {
        share = ShareProxy(port, user, password, { route(false, it) }, { c, i, o, s -> relayTcp(c, i, o, s) }, pool, log)
            .also { it.start() }
        true
    } catch (e: IOException) {
        log("Sharing on port $port failed: ${e.message}")
        false
    }

    /** Checks reachability, credentials and account state. */
    fun ping(): JSONObject? {
        accountInfo = null
        accountCatalog = null
        request(BridgeProtocol.CMD_PING, hello()).close()
        return accountInfo
    }

    /** Newer Android client published on the bridge, if any. */
    fun availableUpdate(): UpdateOffer? {
        val entry = accountInfo?.optJSONObject("updates")?.optJSONObject(PLATFORM) ?: return null
        val latest = entry.optString("version")
        val current = BridgeProtocol.parseVersion(clientVersion)
        if (latest.isEmpty() || BridgeProtocol.compareVersions(BridgeProtocol.parseVersion(latest), current) <= 0) return null
        val minimum = BridgeProtocol.parseVersion(entry.optString("min_version"))
        val mandatory = minimum.isNotEmpty() && BridgeProtocol.compareVersions(current, minimum) < 0
        return UpdateOffer(latest, mandatory, entry.optString("notes"))
    }

    /** Downloads the published APK from the bridge into [dir]; verifies size and SHA-256. */
    fun downloadUpdate(dir: java.io.File, progress: (Long, Long) -> Unit): java.io.File {
        val ws = request(BridgeProtocol.CMD_UPDATE, PLATFORM.toByteArray(Charsets.UTF_8))
        val header = updateHeader ?: JSONObject()
        val size = header.optLong("size")
        val expected = header.optString("sha256").lowercase()
        dir.mkdirs()
        val target = java.io.File(dir, "tapikvpn-update.apk")
        val partial = java.io.File(dir, "tapikvpn-update.apk.part")
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        var received = 0L
        try {
            partial.outputStream().use { out ->
                while (true) {
                    val chunk = ws.readMessage() ?: break
                    out.write(chunk)
                    digest.update(chunk)
                    received += chunk.size
                    progress(received, size)
                }
            }
        } finally {
            ws.close()
        }
        val actual = digest.digest().joinToString("") { "%02x".format(it) }
        if (received != size || actual != expected) {
            partial.delete()
            throw BridgeException("update download incomplete or corrupted ($received/$size bytes)")
        }
        if (!partial.renameTo(target)) throw BridgeException("cannot save the update")
        return target
    }

    /** Public IP and geolocation as seen from the internet through the bridge (ip-api.com). */
    fun exitLocation(): JSONObject {
        val host = "ip-api.com"
        val ws = upstream(false, BridgeProtocol.encodeAddress(host, 80))
        try {
            val http = "GET /json/?fields=status,message,country,regionName,city,isp,query HTTP/1.1\r\n" +
                "Host: $host\r\nUser-Agent: ${BridgeProtocol.USER_AGENT}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
            ws.writeMessage(http.toByteArray(Charsets.US_ASCII))
            val response = ByteArrayOutputStream()
            while (response.size() < 65536) {
                val chunk = ws.readChunk() ?: break
                response.write(chunk)
            }
            val text = response.toString("UTF-8")
            val body = text.substringAfter("\r\n\r\n", "")
            val json = JSONObject(body.substring(body.indexOf('{').coerceAtLeast(0), body.lastIndexOf('}') + 1))
            if (json.optString("status") != "success") throw BridgeException(json.optString("message", "lookup failed"))
            return json
        } finally {
            ws.close()
        }
    }

    fun describeAccount(): String {
        val info = accountInfo ?: return ""
        val parts = mutableListOf<String>()
        var used = "used ${human(info.optLong("used_bytes"))}"
        if (!info.isNull("quota_bytes")) used += " / ${human(info.optLong("quota_bytes"))}"
        parts += used
        if (!info.isNull("expires")) parts += "expires ${info.optString("expires")}"
        val up = if (info.isNull("upload_mbps")) null else info.optDouble("upload_mbps")
        val down = if (info.isNull("download_mbps")) null else info.optDouble("download_mbps")
        if (up != null || down != null) parts += "speed ↑${up ?: "∞"} ↓${down ?: "∞"} Mbps"
        if (!BridgeSmartDnsChoice.permitsLegacyFallback(smartDnsMode)) {
            parts += "Bridge Smart DNS: $smartDnsMode (direct named TCP only)"
        }
        return parts.joinToString(", ")
    }

    // ------------------------------------------------------------ local SOCKS5
    /** Starts the local SOCKS5 server; returns its port. */
    fun start(preferredPort: Int): Int {
        prepareSmartDnsSession()
        val loopback = InetAddress.getByName("127.0.0.1")
        val server = try {
            ServerSocket(preferredPort, 512, loopback)
        } catch (_: IOException) {
            ServerSocket(0, 512, loopback)
        }
        serverSocket = server
        running = true
        pool.execute {
            while (running) {
                val client = try { server.accept() } catch (_: IOException) { break }
                pool.execute { handleSocks(client) }
            }
        }
        return server.localPort
    }

    fun stop() {
        running = false
        share?.stop()
        try { serverSocket?.close() } catch (_: IOException) {}
        for (s in openSockets.toList()) try { s.close() } catch (_: IOException) {}
        openSockets.clear()
        mux?.shutdown()
        pool.shutdownNow()
    }

    private fun reportError(target: String, e: BridgeException) {
        // Account problems (status >= 5) and transport errors are shown, rate-limited.
        val now = System.currentTimeMillis()
        if ((e.status == null || e.status >= 5) && now - lastError > 5000) {
            lastError = now
            log("$target: ${e.message}")
        }
    }

    private fun handleSocks(client: Socket) {
        openSockets.add(client)
        var ws: BridgeStream? = null
        try {
            client.tcpNoDelay = true
            val input = BufferedInputStream(client.getInputStream(), 65536)
            val output = client.getOutputStream()
            // greeting: require username/password (RFC 1929) so other apps cannot use this port
            if (BridgeProtocol.readByte(input) != 5) return
            val methods = BridgeProtocol.readFully(input, BridgeProtocol.readByte(input))
            if (!methods.contains(2.toByte())) { output.write(byteArrayOf(5, 0xFF.toByte())); return }
            output.write(byteArrayOf(5, 2)); output.flush()
            if (BridgeProtocol.readByte(input) != 1) return
            val user = String(BridgeProtocol.readFully(input, BridgeProtocol.readByte(input)), Charsets.UTF_8)
            val pass = String(BridgeProtocol.readFully(input, BridgeProtocol.readByte(input)), Charsets.UTF_8)
            if (user != socksUser || pass != socksPassword) { output.write(byteArrayOf(1, 1)); return }
            output.write(byteArrayOf(1, 0)); output.flush()

            val header = BridgeProtocol.readFully(input, 3)
            val address = BridgeProtocol.readSocksAddress(input)
            when (header[1].toInt()) {
                1 -> {
                    if (address[0].toInt() == 4 && !serverHasIpv6 && viaTunnel(address)) {
                        // The bridge has no IPv6: refuse at once so the app falls back to IPv4.
                        output.write(byteArrayOf(5, 4, 0, 1, 0, 0, 0, 0, 0, 0))
                        return
                    }
                    ws = try {
                        route(false, address)
                    } catch (e: BridgeException) {
                        reportError(BridgeProtocol.describeAddress(address), e)
                        val code = when (e.status) { 2 -> 2; 3 -> 4; else -> 1 }
                        output.write(byteArrayOf(5, code.toByte(), 0, 1, 0, 0, 0, 0, 0, 0))
                        return
                    }
                    output.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0)); output.flush()
                    relayTcp(client, input, output, ws)
                }
                5 -> {
                    if (namedUdp) {
                        // HEV may use a generic association header; bind to the actual first
                        // datagram destination before any remote stream can be opened.
                        if (serviceUdpNegotiated == null) return
                        output.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0)); output.flush()
                        relayNamedUdpInTcp(client, input, output)
                        return
                    }
                    ws = try {
                        route(true, MuxSession.EMPTY)
                    } catch (e: BridgeException) {
                        reportError("UDP", e)
                        output.write(byteArrayOf(5, 1, 0, 1, 0, 0, 0, 0, 0, 0))
                        return
                    }
                    output.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0)); output.flush()
                    relayUdpInTcp(client, input, output, ws)
                }
                else -> output.write(byteArrayOf(5, 7, 0, 1, 0, 0, 0, 0, 0, 0))
            }
        } catch (_: IOException) {
        } catch (_: IllegalArgumentException) {
        } finally {
            ws?.close()
            try { client.close() } catch (_: IOException) {}
            openSockets.remove(client)
        }
    }

    private fun relayTcp(client: Socket, input: InputStream, output: OutputStream, ws: BridgeStream) {
        val counted = ws !is DirectStream
        val down = pool.submit(Runnable {
            try {
                while (true) {
                    val chunk = ws.readChunk() ?: break
                    output.write(chunk)
                    output.flush()
                    if (counted) bytesDown.addAndGet(chunk.size.toLong())
                }
            } catch (_: IOException) {
            } finally {
                try { client.close() } catch (_: IOException) {}
            }
        })
        val buffer = ByteArray(32 * 1024)
        try {
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                ws.writeMessage(buffer, 0, n)
                if (counted) bytesUp.addAndGet(n.toLong())
            }
        } catch (_: IOException) {
        } finally {
            ws.close()
            down.cancel(true)
        }
    }

    /** Bounded single-target UDP-in-TCP relay. Socket failure or revoked capability closes
     * the entire association. It can never continue through a different route. */
    private fun relayNamedUdpInTcp(client: Socket, input: InputStream, output: OutputStream) {
        fun next(): Pair<BridgeServiceUdp.Datagram, ByteArray>? {
            val head = try { BridgeProtocol.readFully(input, 3) } catch (_: IOException) { return null }
            val size = (head[0].toInt() and 255) * 256 + (head[1].toInt() and 255)
            val addrLen = (head[2].toInt() and 255) - 3
            if (size !in 1..65507 || addrLen !in 6..252 || addrLen + size > 65535) return null
            val message = BridgeProtocol.readFully(input, addrLen + size)
            val frame = BridgeServiceUdp.parseFrame(message, addrLen,
                serviceUdpNegotiated?.directQuic == true && !blockQuic) ?: return null
            return frame to message
        }
        val first = next() ?: return
        val target = first.first.address
        val ws = try { route(true, target) } catch (e: BridgeException) { reportError("Named UDP", e); return }
        val down = pool.submit(Runnable {
            var peer: ByteArray? = null
            try {
                while (true) {
                    val message = ws.readMessage() ?: break
                    val addr = BridgeServiceUdp.numericPeer(target, message) ?: break
                    if (peer != null && !peer.contentEquals(addr)) break
                    peer = addr
                    val size = message.size - addr.size
                    val frame = ByteArray(3 + target.size + size)
                    frame[0] = (size shr 8).toByte(); frame[1] = size.toByte()
                    frame[2] = (3 + target.size).toByte()
                    System.arraycopy(target, 0, frame, 3, target.size)
                    System.arraycopy(message, addr.size, frame, 3 + target.size, size)
                    output.write(frame); output.flush()
                    bytesDown.addAndGet(size.toLong())
                }
            } catch (_: IOException) {
            } finally { try { client.close() } catch (_: IOException) {} }
        })
        try {
            var datagram: Pair<BridgeServiceUdp.Datagram, ByteArray>? = first
            while (datagram != null) {
                val (frame, message) = datagram
                if (!target.contentEquals(frame.address)) break
                ws.writeMessage(message); bytesUp.addAndGet(frame.payloadSize.toLong())
                datagram = next()
            }
        } finally { ws.close(); down.cancel(true) }
    }

    /** hev UDP-in-TCP: [DATLEN(2) HDRLEN(1) ADDRESS DATA]* <-> one WS message per datagram (ADDRESS DATA). */
    private fun relayUdpInTcp(client: Socket, input: InputStream, output: OutputStream, ws: BridgeStream) {
        val down = pool.submit(Runnable {
            try {
                while (true) {
                    val message = ws.readMessage() ?: break
                    val addrLen = BridgeProtocol.addressLength(message, 0)
                    if (addrLen < 0) continue
                    val dataLen = message.size - addrLen
                    val frame = ByteArray(3 + message.size)
                    frame[0] = (dataLen shr 8).toByte()
                    frame[1] = dataLen.toByte()
                    frame[2] = (3 + addrLen).toByte()
                    System.arraycopy(message, 0, frame, 3, message.size)
                    output.write(frame)
                    output.flush()
                    bytesDown.addAndGet(dataLen.toLong())
                }
            } catch (_: IOException) {
            } finally {
                try { client.close() } catch (_: IOException) {}
            }
        })
        try {
            while (true) {
                val head = try { BridgeProtocol.readFully(input, 3) } catch (_: IOException) { break }
                val dataLen = ((head[0].toInt() and 0xFF) shl 8) or (head[1].toInt() and 0xFF)
                val addrLen = (head[2].toInt() and 0xFF) - 3
                if (addrLen < 7) break
                val message = BridgeProtocol.readFully(input, addrLen + dataLen)
                if (BridgeProtocol.addressLength(message, 0) != addrLen) break
                val port = ((message[addrLen - 2].toInt() and 0xFF) shl 8) or (message[addrLen - 1].toInt() and 0xFF)
                if (blockQuic && port == 443 && router == null) continue // SplitUdp drops it for the tunnel only
                ws.writeMessage(message)
                bytesUp.addAndGet(dataLen.toLong())
            }
        } catch (_: IOException) {
        } finally {
            ws.close()
            down.cancel(true)
        }
    }

    companion object {
        const val PLATFORM = "android"

        fun human(bytes: Long): String {
            var value = bytes.toDouble()
            for (unit in listOf("B", "KB", "MB", "GB")) {
                if (value < 1024) return "%.1f %s".format(value, unit)
                value /= 1024
            }
            return "%.2f TB".format(value)
        }
    }
}

/** A direct (not tunnelled) connection: not counted as VPN traffic. */
class DirectStream(private val inner: BridgeStream) : BridgeStream by inner

/** Accepts any server certificate; the caller pins its SHA-256 fingerprint after the handshake. */
private object PinnedTrustManager : X509TrustManager {
    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        if (chain.isNullOrEmpty()) throw java.security.cert.CertificateException("no server certificate")
    }
    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
}
