package com.tapik.vpn

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Network doctor for Android (roadmap phase 4.1): the quick checks of tapik_bridge/diagnose in Kotlin.
 * Finds DNS poisoning, SNI-based DPI, blocked ports, and whether the Bridge answers and which
 * ClientHello split passes. No Android APIs here, so it runs in JVM unit tests; the caller passes
 * [protect] (VpnService.protect) so probes use the physical network while the VPN is up.
 *
 * Wire formats and approach ported with changes from FilterNet
 * (https://github.com/v7lthronyx1/filternet, MIT, Aiden Azad); see THIRD_PARTY.md.
 */
object DiagWire {
    const val QTYPE_A = 1
    const val QTYPE_AAAA = 28
    const val QTYPE_HTTPS = 65
    val SEND_MODES = listOf("normal", "tls12", "pad1800", "ech_grease", "split_5b", "split_midsni", "split_2b",
        "rec_split_2", "rec_split_5")
    private val CIPHERS = hex("130113021303c02fc02bc030c02ccca9cca8")
    private val SIG_ALGS = hex("040308040401050308050501")
    private val GROUPS = hex("001d00170018")

    fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    private fun u16(v: Int) = byteArrayOf((v shr 8).toByte(), v.toByte())

    fun encodeDnsName(name: String): ByteArray {
        val out = ByteArrayOutputStream()
        for (label in name.trim('.').split('.').filter { it.isNotEmpty() }) {
            val b = java.net.IDN.toASCII(label).toByteArray(Charsets.US_ASCII)
            require(b.size <= 63) { "DNS label too long in $name" }
            out.write(b.size); out.write(b)
        }
        out.write(0)
        return out.toByteArray()
    }

    fun buildDnsQuery(name: String, qtype: Int = QTYPE_A, txid: Int): ByteArray =
        u16(txid) + u16(0x0100) + u16(1) + u16(0) + u16(0) + u16(0) + encodeDnsName(name) + u16(qtype) + u16(1)

    data class DnsReply(val ok: Boolean, val rcode: Int?, val ips: List<String>, val httpsRr: Int)

    private fun skipName(w: ByteArray, start: Int): Int {
        var off = start
        while (off < w.size) {
            val len = w[off].toInt() and 0xFF
            if (len == 0) return off + 1
            if (len and 0xC0 == 0xC0) return off + 2
            off += 1 + len
        }
        throw IllegalArgumentException("truncated DNS name")
    }

    private fun rd16(w: ByteArray, o: Int) = ((w[o].toInt() and 0xFF) shl 8) or (w[o + 1].toInt() and 0xFF)

    fun parseDnsReply(w: ByteArray, txid: Int? = null): DnsReply {
        val bad = DnsReply(false, null, emptyList(), 0)
        if (w.size < 12) return bad
        if (txid != null && rd16(w, 0) != txid) return bad
        val rcode = rd16(w, 2) and 0x0F
        val qd = rd16(w, 4)
        val an = rd16(w, 6)
        val ips = mutableListOf<String>()
        var https = 0
        try {
            var off = 12
            repeat(qd) { off = skipName(w, off) + 4 }
            for (i in 0 until an) {
                off = skipName(w, off)
                if (off + 10 > w.size) break
                val type = rd16(w, off)
                val len = rd16(w, off + 8)
                off += 10
                if (off + len > w.size) break
                val rdata = w.copyOfRange(off, off + len)
                off += len
                when {
                    type == QTYPE_A && len == 4 -> ips += InetAddress.getByAddress(rdata).hostAddress!!
                    type == QTYPE_AAAA && len == 16 -> ips += InetAddress.getByAddress(rdata).hostAddress!!
                    type == QTYPE_HTTPS -> https++
                }
            }
        } catch (e: IllegalArgumentException) {
            return bad
        }
        return DnsReply(true, rcode, ips, https)
    }

    /** SINKHOLE / FORCED_SAFESEARCH / PRIVATE_HIJACK / EMPTY / OK for the addresses of one answer. */
    fun classifyDns(ips: List<String>, sinkholes: List<String>, safesearch: List<String>): String {
        if (ips.isEmpty()) return "EMPTY"
        if (ips.any { ip -> sinkholes.any { ip.startsWith(it) } }) return "SINKHOLE"
        if (ips.any { it in safesearch }) return "FORCED_SAFESEARCH"
        for (ip in ips) {
            val a = try { InetAddress.getByName(ip) } catch (e: Exception) { continue }
            val b = a.address
            val reserved = b.size == 4 && ((b[0].toInt() and 0xFF) >= 240 || (b[0].toInt() == 100 && (b[1].toInt() and 0xC0) == 64))
            if (a.isSiteLocalAddress || a.isLoopbackAddress || a.isAnyLocalAddress || a.isLinkLocalAddress || reserved ||
                (b.size == 16 && (b[0].toInt() and 0xFE) == 0xFC)) return "PRIVATE_HIJACK"
        }
        return "OK"
    }

    private fun ext(type: Int, payload: ByteArray) = u16(type) + u16(payload.size) + payload

    /** A TLS handshake message (type 1) without the record header. */
    fun buildClientHello(sni: String, tls12: Boolean = false, padTo: Int = 0, greaseEch: Boolean = false,
                         rnd: (Int) -> ByteArray): ByteArray {
        val random = rnd(32)
        val session = rnd(32)
        val host = java.net.IDN.toASCII(sni).toByteArray(Charsets.US_ASCII)
        val serverName = byteArrayOf(0) + u16(host.size) + host
        var exts = ext(0x0000, u16(serverName.size) + serverName)
        val alpn = byteArrayOf(2) + "h2".toByteArray() + byteArrayOf(8) + "http/1.1".toByteArray()
        exts += ext(0x0010, u16(alpn.size) + alpn)
        exts += ext(0x000D, u16(SIG_ALGS.size) + SIG_ALGS)
        exts += ext(0x000A, u16(GROUPS.size) + GROUPS)
        if (!tls12) {
            exts += ext(0x002B, byteArrayOf(4, 3, 4, 3, 3))
            val share = u16(0x001D) + u16(32) + rnd(32)
            exts += ext(0x0033, u16(share.size) + share)
        }
        if (greaseEch) exts += ext(0xFE0D, rnd(168))
        if (padTo > 0) {
            val current = 2 + 32 + 1 + session.size + 2 + CIPHERS.size + 2 + 2 + exts.size + 4
            if (current + 4 <= padTo) exts += ext(0x0015, ByteArray(padTo - current - 4))
        }
        val body = byteArrayOf(3, 3) + random + byteArrayOf(session.size.toByte()) + session +
            u16(CIPHERS.size) + CIPHERS + byteArrayOf(1, 0) + u16(exts.size) + exts
        return byteArrayOf(1, (body.size shr 16).toByte(), (body.size shr 8).toByte(), body.size.toByte()) + body
    }

    fun tlsRecord(payload: ByteArray, type: Int = 0x16) = byteArrayOf(type.toByte(), 3, 1) + u16(payload.size) + payload

    fun helloForMode(sni: String, mode: String, rnd: (Int) -> ByteArray) = when (mode) {
        "tls12" -> buildClientHello(sni, tls12 = true, rnd = rnd)
        "pad1800" -> buildClientHello(sni, padTo = 1800, rnd = rnd)
        "ech_grease" -> buildClientHello(sni, greaseEch = true, rnd = rnd)
        else -> buildClientHello(sni, rnd = rnd)
    }

    private fun indexOf(data: ByteArray, part: ByteArray): Int {
        outer@ for (i in 0..data.size - part.size) {
            for (j in part.indices) if (data[i + j] != part[j]) continue@outer
            return i
        }
        return -1
    }

    private fun sniCut(data: ByteArray, sni: String): Int {
        val idx = indexOf(data, sni.toByteArray(Charsets.US_ASCII))
        return if (idx > 0) idx + maxOf(1, sni.length / 2) else data.size / 2
    }

    /** Pieces to write for [mode] with the pause (ms) after each; same as wire.segments_for_mode. */
    fun segmentsForMode(hello: ByteArray, sni: String, mode: String): List<Pair<ByteArray, Long>> {
        require(mode in SEND_MODES) { "unknown TLS send mode $mode" }
        val record = tlsRecord(hello)
        return when (mode) {
            "split_5b" -> listOf(record.copyOfRange(0, 5) to 15L, record.copyOfRange(5, record.size) to 0L)
            "split_midsni" -> sniCut(record, sni).let { listOf(record.copyOfRange(0, it) to 15L, record.copyOfRange(it, record.size) to 0L) }
            "split_2b" -> {
                val head = (0 until minOf(80, record.size) step 2).map { record.copyOfRange(it, minOf(it + 2, record.size)) to 2L }
                if (record.size > 80) head + (record.copyOfRange(80, record.size) to 0L) else head
            }
            "rec_split_2" -> sniCut(hello, sni).let {
                listOf(tlsRecord(hello.copyOfRange(0, it)) + tlsRecord(hello.copyOfRange(it, hello.size)) to 0L)
            }
            "rec_split_5" -> {
                val size = maxOf(1, hello.size / 5)
                val out = ByteArrayOutputStream()
                var i = 0
                while (i < hello.size) { out.write(tlsRecord(hello.copyOfRange(i, minOf(i + size, hello.size)))); i += size }
                listOf(out.toByteArray() to 0L)
            }
            else -> listOf(record to 0L)
        }
    }

    fun classifyTlsReply(data: ByteArray?): String {
        if (data == null || data.isEmpty()) return "EOF_CLOSE"
        if (data[0].toInt() == 0x16 && data.size > 5 && data[5].toInt() == 0x02) return "TLS_SERVER_HELLO"
        if (data[0].toInt() == 0x15 && data.size >= 7) return "TLS_ALERT_${data[5]}_${data[6]}"
        val text = String(data, Charsets.ISO_8859_1)
        if (text.startsWith("HTTP/")) return "RAW_HTTP_" + text.substringBefore("\r\n")
        return "DATA_0x" + "%x".format(data[0].toInt() and 0xFF)
    }
}

data class DiagEndpoint(val ip: String, val sni: String = "", val port: Int = 443, val label: String = "")
data class DiagDnsSpec(val id: String, val server: String, val name: String, val port: Int = 53, val domestic: Boolean = false)

/** The subset of tapik_bridge/diagnose/targets.json the phone uses (assets/diagnose_targets.json). */
data class DiagTargets(
    val dns: List<DiagDnsSpec>,
    val sinkholes: List<String>,
    val safesearch: List<String>,
    val dohBare: List<DiagEndpoint>,
    val dohName: String,
    val portsIp: String,
    val ports: List<Int>,
    val sniTrap: DiagEndpoint,
    val sniControl: DiagEndpoint,
    val blockedName: DiagEndpoint,
    val modes: List<String>,
    val domestic: DiagEndpoint,
    val foreign: DiagEndpoint,
)

data class DiagCheck(val id: String, val group: String, val status: String, val summary: String,
                     val hintEn: String = "", val hintFa: String = "", val data: Map<String, Any?> = emptyMap())

data class DiagReport(val checks: List<DiagCheck>, val rootCause: String, val headlineEn: String, val headlineFa: String,
                      val findingsEn: List<String>, val findingsFa: List<String>, val advice: Map<String, Any?>) {
    fun count(status: String) = checks.count { it.status == status }

    fun text(persian: Boolean): String = buildString {
        var group = ""
        for (c in checks) {
            if (c.group != group) { group = c.group; append("== ").append(group).append('\n') }
            append("  [").append(c.status.uppercase()).append("] ").append(c.summary).append('\n')
            val hint = if (persian) c.hintFa else c.hintEn
            if (hint.isNotEmpty() && c.status != Diagnose.OK) append("     -> ").append(hint).append('\n')
        }
        append(if (persian) headlineFa else headlineEn).append('\n')
        for (f in if (persian) findingsFa else findingsEn) append(" - ").append(f).append('\n')
    }
}

/** A Bridge to test: host (name or IP), TLS port and the TLS name it serves. */
data class DiagBridge(val host: String, val port: Int, val sni: String?)

class Diagnose(
    private val targets: DiagTargets,
    private val protect: (Socket) -> Unit = {},
    private val protectUdp: (DatagramSocket) -> Unit = {},
    private val timeoutMs: Int = 3000,
    private val resolve: (String) -> List<String> = { host -> InetAddress.getAllByName(host).mapNotNull { it.hostAddress } },
    private val doh: ((DiagEndpoint, String) -> List<String>?)? = null,
) {
    companion object {
        const val OK = "ok"
        const val WARN = "warn"
        const val FAIL = "fail"
        const val SKIP = "skip"
        private val rng = SecureRandom()
        val random: (Int) -> ByteArray = { n -> ByteArray(n).also { rng.nextBytes(it) } }
    }

    private fun tcp(ip: String, port: Int, timeout: Int = timeoutMs): Socket {
        val s = Socket()
        try {
            protect(s)
            s.soTimeout = timeout
            s.connect(InetSocketAddress(InetAddress.getByName(ip), port), timeout)
            return s
        } catch (e: Exception) {
            s.close(); throw e
        }
    }

    private fun err(e: Throwable) = "${e.javaClass.simpleName}: ${e.message ?: ""}".trimEnd(' ', ':')

    // ------------------------------------------------------------------ probes

    fun dnsUdp(server: String, name: String, port: Int = 53, qtype: Int = DiagWire.QTYPE_A): Map<String, Any?> {
        val txid = rng.nextInt(0x10000)
        return try {
            DatagramSocket().use { s ->
                protectUdp(s)
                s.soTimeout = timeoutMs
                val q = DiagWire.buildDnsQuery(name, qtype, txid)
                s.send(DatagramPacket(q, q.size, InetAddress.getByName(server), port))
                val buf = ByteArray(1500)
                val deadline = System.currentTimeMillis() + timeoutMs
                var reply: DiagWire.DnsReply
                do {
                    if (System.currentTimeMillis() > deadline) throw SocketTimeoutException("no matching reply")
                    val p = DatagramPacket(buf, buf.size)
                    s.receive(p)
                    reply = DiagWire.parseDnsReply(buf.copyOf(p.length), txid)
                } while (!reply.ok)
                mapOf("ok" to true, "ips" to reply.ips, "rcode" to reply.rcode)
            }
        } catch (e: Exception) {
            mapOf("ok" to false, "ips" to emptyList<String>(), "error" to err(e))
        }
    }

    fun tcpPort(ip: String, port: Int): Map<String, Any?> {
        val start = System.nanoTime()
        return try {
            tcp(ip, port).close()
            mapOf("ok" to true, "ms" to (System.nanoTime() - start) / 1_000_000)
        } catch (e: Exception) {
            mapOf("ok" to false, "error" to err(e))
        }
    }

    /** Hand-made ClientHello (optionally split); ok = a ServerHello came back. */
    fun tlsProbe(ip: String, sni: String, mode: String = "normal", port: Int = 443): Map<String, Any?> {
        var tcpOk = false
        var sock: Socket? = null
        return try {
            sock = tcp(ip, port)
            tcpOk = true
            if (mode == "split_2b") sock.tcpNoDelay = true
            val out = sock.getOutputStream()
            for ((data, pause) in DiagWire.segmentsForMode(DiagWire.helloForMode(sni, mode, random), sni, mode)) {
                out.write(data); out.flush()
                if (pause > 0) Thread.sleep(pause)
            }
            val buf = ByteArray(4096)
            val n = sock.getInputStream().read(buf)
            val outcome = DiagWire.classifyTlsReply(if (n > 0) buf.copyOf(n) else null)
            mapOf("ok" to (outcome == "TLS_SERVER_HELLO"), "outcome" to outcome, "mode" to mode)
        } catch (e: java.net.SocketException) {
            val reset = (e.message ?: "").contains("reset", ignoreCase = true)
            val outcome = when {
                !tcpOk -> "TCP_FAIL"
                reset -> "TCP_RST_INJECTED"
                else -> "TCP_ERROR"
            }
            mapOf("ok" to false, "outcome" to outcome, "error" to err(e), "mode" to mode)
        } catch (e: SocketTimeoutException) {
            mapOf("ok" to false, "outcome" to if (tcpOk) "TLS_TIMEOUT" else "TCP_TIMEOUT", "error" to err(e), "mode" to mode)
        } catch (e: Exception) {
            mapOf("ok" to false, "outcome" to if (tcpOk) "TLS_ERROR" else "TCP_FAIL", "error" to err(e), "mode" to mode)
        } finally {
            sock?.close()
        }
    }

    /** RFC 8484 GET with a bare-IP DoH server, certificate checked against the IP. */
    fun dohBare(server: DiagEndpoint, name: String): List<String>? {
        doh?.let { return it(server, name) }
        val txid = 0
        val q = DiagWire.buildDnsQuery(name, DiagWire.QTYPE_A, txid)
        val raw = tcp(server.ip, server.port)
        try {
            val tls = (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(raw, server.ip, server.port, true) as SSLSocket
            tls.sslParameters = tls.sslParameters.also { it.endpointIdentificationAlgorithm = "HTTPS" }
            tls.use { s ->
                val path = "/dns-query?dns=" + Base64.getUrlEncoder().withoutPadding().encodeToString(q)
                s.outputStream.write(("GET $path HTTP/1.1\r\nHost: ${server.ip}\r\nAccept: application/dns-message\r\n" +
                    "Connection: close\r\n\r\n").toByteArray())
                s.outputStream.flush()
                val body = httpBody(s.inputStream) ?: return null
                val r = DiagWire.parseDnsReply(body, txid)
                return if (r.ok) r.ips else null
            }
        } finally {
            raw.close()
        }
    }

    private fun httpBody(input: InputStream): ByteArray? {
        val all = input.readBytes()
        val text = String(all, Charsets.ISO_8859_1)
        val split = text.indexOf("\r\n\r\n")
        if (split < 0 || !text.startsWith("HTTP/1.1 200") && !text.startsWith("HTTP/1.0 200")) return null
        val head = text.substring(0, split).lowercase()
        var body = all.copyOfRange(split + 4, all.size)
        if ("transfer-encoding: chunked" in head) {
            val out = ByteArrayOutputStream()
            var i = 0
            while (i < body.size) {
                val eol = String(body, i, body.size - i, Charsets.ISO_8859_1).indexOf("\r\n")
                if (eol < 0) break
                val size = String(body, i, eol, Charsets.ISO_8859_1).substringBefore(';').trim().toInt(16)
                if (size == 0) break
                out.write(body, i + eol + 2, size)
                i += eol + 2 + size + 2
            }
            body = out.toByteArray()
        }
        return body
    }

    fun tcpBurst(ip: String, port: Int, count: Int = 5): Map<String, Any?> {
        val samples = mutableListOf<Double>()
        var last: String? = null
        repeat(count) {
            val start = System.nanoTime()
            try { tcp(ip, port, 2500).close(); samples += (System.nanoTime() - start) / 1e6 } catch (e: Exception) { last = err(e) }
            Thread.sleep(60)
        }
        val loss = if (count > 0) 100.0 * (count - samples.size) / count else 100.0
        val sorted = samples.sorted()
        val p50 = if (sorted.isEmpty()) null else if (sorted.size % 2 == 1) sorted[sorted.size / 2]
            else (sorted[sorted.size / 2 - 1] + sorted[sorted.size / 2]) / 2
        return mapOf("ok" to samples.isNotEmpty(), "loss_pct" to loss, "p50_ms" to p50?.let { Math.round(it * 10) / 10.0 },
            "error" to if (samples.isEmpty()) last else null)
    }

    // ------------------------------------------------------------------ groups

    private fun tiers(): List<DiagCheck> = listOf(targets.domestic to "tier_domestic", targets.foreign to "tier_foreign").map { (t, id) ->
        val r = tcpBurst(t.ip, t.port)
        val loss = r["loss_pct"] as Double
        val limit = if (id == "tier_domestic") 40.0 else 25.0
        val status = if (loss < limit) OK else if (r["ok"] == true) WARN else FAIL
        val text = if (r["ok"] == true) "${t.label}: p50 ${r["p50_ms"]} ms, loss ${loss}%" else "${t.label}: unreachable (${r["error"]})"
        DiagCheck(id, "tiers", status, text,
            if (status == OK) "" else if (id == "tier_domestic") "Domestic servers are hard to reach too: the ISP network itself is congested." else "The international path loses packets.",
            if (status == OK) "" else if (id == "tier_domestic") "سرورهای داخلی هم مشکل دارند: خود شبکهٔ اپراتور مختل است." else "مسیر بین‌الملل بسته گم می‌کند.",
            r)
    }

    private fun dns(): List<DiagCheck> = targets.dns.map { spec ->
        val r = dnsUdp(spec.server, spec.name, spec.port)
        val label = "UDP/${spec.port} ${spec.server} ${spec.name}"
        @Suppress("UNCHECKED_CAST") val ips = r["ips"] as List<String>
        if (r["ok"] != true) return@map DiagCheck(spec.id, "dns", WARN, "$label: no answer (${r["error"]})", data = r)
        val verdict = DiagWire.classifyDns(ips, targets.sinkholes, targets.safesearch)
        when {
            verdict == "OK" || verdict == "EMPTY" && spec.domestic -> DiagCheck(spec.id, "dns", OK, "$label: ${ips.joinToString(", ")}", data = r + ("verdict" to verdict))
            verdict == "EMPTY" -> DiagCheck(spec.id, "dns", WARN, "$label: empty answer", data = r + ("verdict" to verdict))
            else -> DiagCheck(spec.id, "dns", FAIL, "$label: $verdict ${ips.joinToString(", ")}",
                "Plain DNS is poisoned: use bare-IP DoH or the Bridge's DNS.", "DNS عادی مسموم است: از DoH با IP خالی یا DNS بریج استفاده کنید.",
                r + ("verdict" to verdict))
        }
    }

    private fun dohGroup(): List<DiagCheck> = targets.dohBare.mapIndexed { i, ep ->
        val ips = try { dohBare(ep, targets.dohName) } catch (e: Exception) { null }
        val ok = !ips.isNullOrEmpty() && DiagWire.classifyDns(ips, targets.sinkholes, targets.safesearch) == "OK"
        DiagCheck("doh_bare_$i", "doh", if (ok) OK else WARN,
            "DoH https://${ep.ip}/dns-query ${targets.dohName}: " + (if (ok) ips!!.joinToString(", ") else "failed"),
            data = mapOf("ok" to ok, "ips" to ips))
    }

    private fun ports(): List<DiagCheck> {
        val results = targets.ports.associateWith { tcpPort(targets.portsIp, it) }
        return results.map { (port, r) ->
            DiagCheck("tcp_$port", "ports", if (r["ok"] == true) OK else FAIL,
                "TCP $port: " + if (r["ok"] == true) "open (${r["ms"]} ms)" else "blocked (${r["error"]})", data = r)
        }
    }

    private fun dpi(): List<DiagCheck> {
        val out = mutableListOf<DiagCheck>()
        val trap = tlsProbe(targets.sniTrap.ip, targets.sniTrap.sni, "normal", targets.sniTrap.port)
        val control = tlsProbe(targets.sniControl.ip, targets.sniControl.sni, "normal", targets.sniControl.port)
        val dpi = control["ok"] == true && trap["ok"] != true
        out += DiagCheck("sni_trap", "dpi", if (dpi) FAIL else if (control["ok"] == true) OK else WARN,
            "Same server, test name ${trap["outcome"]} / control name ${control["outcome"]}",
            if (dpi) "TLS is cut by SNI (DPI): the server works with another name." else "",
            if (dpi) "TLS بر اساس SNI قطع می‌شود (DPI): همین سرور با نام دیگر جواب می‌دهد." else "",
            mapOf("trap" to trap, "control" to control))
        val b = targets.blockedName
        val modes = targets.modes.associateWith { tlsProbe(b.ip, b.sni, it, b.port) }
        val working = modes.filterValues { it["ok"] == true }.keys.toList()
        val normalOk = modes["normal"]?.get("ok") == true
        out += DiagCheck("sni_modes", "dpi", if (normalOk) OK else if (working.isNotEmpty()) WARN else FAIL,
            "${b.sni}: passes with " + working.ifEmpty { listOf("none") }.joinToString(", "),
            if (!normalOk && working.isNotEmpty()) "A split ClientHello passes the filter." else "",
            if (!normalOk && working.isNotEmpty()) "ClientHello تقسیم‌شده از فیلتر عبور می‌کند." else "",
            mapOf("modes" to modes, "working" to working))
        return out
    }

    private fun bridgeGroup(bridge: DiagBridge?): List<DiagCheck> {
        if (bridge == null) return listOf(DiagCheck("bridge", "bridge", SKIP, "no Bridge profile selected"))
        val out = mutableListOf<DiagCheck>()
        val isIp = bridge.host.matches(Regex("^[0-9.]+$")) || bridge.host.contains(':')
        var ips = if (isIp) listOf(bridge.host) else emptyList()
        if (!isIp) {
            val plain = try { resolve(bridge.host) } catch (e: Exception) { emptyList() }
            val viaDoh = targets.dohBare.firstNotNullOfOrNull { try { dohBare(it, bridge.host) } catch (e: Exception) { null } } ?: emptyList()
            val poisoned = plain.isNotEmpty() && viaDoh.isNotEmpty() && plain.none { it in viaDoh } &&
                DiagWire.classifyDns(plain, targets.sinkholes, targets.safesearch) != "OK"
            ips = viaDoh.ifEmpty { plain }
            out += DiagCheck("bridge_dns", "bridge", if (poisoned || ips.isEmpty()) FAIL else OK,
                "${bridge.host}: system ${plain.joinToString(", ").ifEmpty { "-" }} / DoH ${viaDoh.joinToString(", ").ifEmpty { "-" }}",
                if (poisoned) "The system resolver returns another address for the Bridge: use its IP." else "",
                if (poisoned) "DNS سیستم آدرس دیگری برای بریج می‌دهد: از IP بریج استفاده کنید." else "",
                mapOf("system" to plain, "doh" to viaDoh, "poisoned" to poisoned))
            if (ips.isEmpty()) return out
        }
        val ip = ips.first()
        val sni = bridge.sni?.ifEmpty { null } ?: bridge.host
        val r = tlsProbe(ip, sni, "normal", bridge.port)
        val tcpOk = r["outcome"] !in listOf("TCP_FAIL", "TCP_TIMEOUT")
        out += DiagCheck("bridge_tls", "bridge", if (r["ok"] == true) OK else FAIL,
            "Bridge $ip:${bridge.port} " + if (r["ok"] == true) "TLS ok" else if (tcpOk) "TCP open, TLS cut (${r["outcome"]})" else "unreachable (${r["error"]})",
            if (r["ok"] == true) "" else "The Bridge port is blocked or the server is down: check the port and firewall.",
            if (r["ok"] == true) "" else "پورت بریج بسته است یا سرور خاموش است: پورت و فایروال را بررسی کنید.",
            r + ("ip" to ip) + ("tcp_ok" to tcpOk))
        if (r["ok"] != true && tcpOk) {
            val modes = targets.modes.associateWith { tlsProbe(ip, sni, it, bridge.port) }
            val working = modes.filterValues { it["ok"] == true }.keys.toList()
            out += DiagCheck("bridge_modes", "bridge", if (working.isEmpty()) FAIL else WARN,
                "ClientHello to the Bridge passes with: " + working.ifEmpty { listOf("none") }.joinToString(", "),
                data = mapOf("modes" to modes, "working" to working))
        }
        return out
    }

    /** Runs the groups in parallel (each check has its own timeout) and builds the verdict. */
    fun run(bridge: DiagBridge?, progress: (String) -> Unit = {}): DiagReport {
        val groups = linkedMapOf<String, () -> List<DiagCheck>>(
            "tiers" to ::tiers, "bridge" to { bridgeGroup(bridge) }, "dns" to ::dns, "doh" to ::dohGroup,
            "ports" to ::ports, "dpi" to ::dpi)
        val pool = Executors.newFixedThreadPool(groups.size)
        try {
            val futures = groups.mapValues { (_, f) -> pool.submit(Callable { f() }) }
            val checks = mutableListOf<DiagCheck>()
            for ((name, fut) in futures) {
                checks += try { fut.get(60, TimeUnit.SECONDS) } catch (e: Exception) {
                    listOf(DiagCheck(name, name, SKIP, "check failed to run: ${e.javaClass.simpleName}"))
                }
                progress(name)
            }
            return DiagVerdict.build(checks)
        } finally {
            pool.shutdownNow()
        }
    }
}

/** Same rules as tapik_bridge/diagnose/verdict.py, without the checks the phone does not run. */
object DiagVerdict {
    val HEADLINES = mapOf(
        "DOMESTIC_NETWORK_DEGRADED" to ("The ISP network itself is congested: domestic servers fail too" to "خود شبکهٔ اپراتور مختل است: سرورهای داخلی هم در دسترس نیستند"),
        "ISP_FILTERING_CONFIRMED" to ("Active ISP filtering confirmed (not your modem or antenna)" to "فیلترینگ فعال اپراتور تأیید شد (مشکل از مودم یا آنتن شما نیست)"),
        "INTERNATIONAL_PATH_DEGRADED" to ("Domestic network is fine but the international path loses packets" to "شبکهٔ داخلی سالم است اما مسیر بین‌الملل بسته گم می‌کند"),
        "CLEAN_CONNECTION" to ("No heavy filtering or DNS forgery seen on this path" to "فیلترینگ سنگین یا جعل DNS در این مسیر دیده نشد"),
        "NOT_ENOUGH_DATA" to ("Not enough checks ran for a verdict" to "بررسی کافی برای نتیجه‌گیری انجام نشد"),
    )

    @Suppress("UNCHECKED_CAST")
    fun build(checks: List<DiagCheck>): DiagReport {
        val ids = checks.associateBy { it.id }
        val dnsSpoofed = checks.any { it.group == "dns" && it.status == Diagnose.FAIL }
        val bareDoh = checks.any { it.group == "doh" && it.status == Diagnose.OK }
        val sniDpi = ids["sni_trap"]?.status == Diagnose.FAIL
        val modes = ids["sni_modes"]
        val nameBlocked = modes != null && modes.status != Diagnose.OK
        val altPortsBlocked = checks.any { it.group == "ports" && it.status == Diagnose.FAIL }
        val domLoss = ids["tier_domestic"]?.data?.get("loss_pct") as Double?
        val extLoss = ids["tier_foreign"]?.data?.get("loss_pct") as Double?
        val filtering = dnsSpoofed || sniDpi || nameBlocked
        val cause = when {
            domLoss != null && domLoss >= 40.0 -> "DOMESTIC_NETWORK_DEGRADED"
            filtering -> "ISP_FILTERING_CONFIRMED"
            extLoss != null && extLoss >= 25.0 && domLoss != null -> "INTERNATIONAL_PATH_DEGRADED"
            ids.keys.any { it == "sni_trap" || it.startsWith("udp53") || it == "tier_domestic" } -> "CLEAN_CONNECTION"
            else -> "NOT_ENOUGH_DATA"
        }
        val bridgeTls = ids["bridge_tls"]
        val bridgeModes = (ids["bridge_modes"]?.data?.get("working") as List<String>?) ?: emptyList()
        val bridgeStatus = when {
            ids["bridge_dns"]?.data?.get("poisoned") == true -> "dns_poisoned"
            bridgeTls == null -> "unknown"
            bridgeTls.status == Diagnose.OK -> "ok"
            bridgeTls.data["tcp_ok"] == true -> "blocked_tls"
            else -> "unreachable"
        }
        val split = if (bridgeStatus == "blocked_tls") bridgeModes
            else if (nameBlocked) (modes!!.data["working"] as List<String>) else emptyList()
        val en = mutableListOf<String>()
        val fa = mutableListOf<String>()
        fun add(e: String, f: String) { en += e; fa += f }
        if (dnsSpoofed) add("Plain DNS returns forged addresses; use the Bridge DNS or bare-IP DoH.", "DNS عادی آدرس جعلی می‌دهد؛ از DNS بریج یا DoH با IP خالی استفاده کنید.")
        if (dnsSpoofed && bareDoh) add("Bare-IP DoH (https://1.1.1.1/dns-query) works.", "DoH با IP خالی (https://1.1.1.1/dns-query) کار می‌کند.")
        if (sniDpi) add("SNI-based DPI resets TLS for blocked names.", "DPI روی SNI اتصال TLS نام‌های مسدود را قطع می‌کند.")
        if (split.isNotEmpty()) add("Splitting the ClientHello passes: ${split.joinToString(", ")}.", "تقسیم ClientHello عبور می‌کند: ${split.joinToString("، ")}.")
        if (altPortsBlocked) add("Ports other than 443 are filtered; run the Bridge on 443.", "پورت‌های غیر از ۴۴۳ فیلتر هستند؛ بریج را روی ۴۴۳ اجرا کنید.")
        when (bridgeStatus) {
            "dns_poisoned" -> add("The Bridge name resolves to a wrong address: connect by IP.", "نام بریج به آدرس اشتباه resolve می‌شود: با IP وصل شوید.")
            "blocked_tls" -> add("The Bridge port is open but TLS is cut (DPI).", "پورت بریج باز است اما TLS قطع می‌شود (DPI).")
            "unreachable" -> add("The Bridge is unreachable: port blocked or server down.", "بریج در دسترس نیست: پورت بسته است یا سرور خاموش.")
        }
        val (hEn, hFa) = HEADLINES.getValue(cause)
        return DiagReport(checks, cause, hEn, hFa, en, fa, mapOf(
            "dns" to if (dnsSpoofed) "bridge" else "system", "use_port_443" to altPortsBlocked,
            "split_modes" to split, "bridge" to bridgeStatus))
    }
}
