package com.tapik.vpn

import org.junit.Assert.*
import org.junit.Test
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.security.MessageDigest
import kotlin.concurrent.thread

/** Byte vectors come from tapik_bridge/diagnose/wire.py with zero randomness, so both ports agree. */
class DiagnoseTest {
    private val zero: (Int) -> ByteArray = { ByteArray(it) }
    private fun sha(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    @Test fun dnsQueryMatchesPython() {
        assertEquals("123401000001000000000000017803636f6d0000010001", hex(DiagWire.buildDnsQuery("x.com", 1, 0x1234)))
    }

    @Test fun clientHelloMatchesPython() {
        val h = DiagWire.buildClientHello("example.com", rnd = zero)
        assertEquals(214, h.size)
        assertEquals("40363e3ee85957f5800d43a662de1afa36964aff4d8d0ecf503c854012894763", sha(h))
        val expected = mapOf(
            "normal" to Triple(214, 1, "a09577a2d9755250"), "tls12" to Triple(163, 1, "7899e97bfa9d54f0"),
            "pad1800" to Triple(1800, 1, "ec80cdfba6544d37"), "ech_grease" to Triple(386, 1, "acca560439bbe28e"),
            "split_5b" to Triple(214, 2, "a09577a2d9755250"), "split_midsni" to Triple(214, 2, "a09577a2d9755250"),
            "split_2b" to Triple(214, 41, "a09577a2d9755250"), "rec_split_2" to Triple(214, 1, "3cecffe919dca7ae"),
            "rec_split_5" to Triple(214, 1, "9f478bedfa749cab"))
        for ((mode, e) in expected) {
            val hello = DiagWire.helloForMode("example.com", mode, zero)
            val segs = DiagWire.segmentsForMode(hello, "example.com", mode)
            assertEquals(mode, e.first, hello.size)
            assertEquals(mode, e.second, segs.size)
            assertEquals(mode, e.third, sha(segs.fold(ByteArray(0)) { a, s -> a + s.first }).substring(0, 16))
        }
    }

    @Test fun dnsParseAndClassify() {
        val q = DiagWire.buildDnsQuery("x.com", 1, 7)
        val answer = q.copyOf().also { it[2] = 0x81.toByte(); it[3] = 0x80.toByte(); it[7] = 1 } +
            byteArrayOf(0xC0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 10, 34, 36)
        val r = DiagWire.parseDnsReply(answer, 7)
        assertTrue(r.ok)
        assertEquals(listOf("10.10.34.36"), r.ips)
        assertFalse(DiagWire.parseDnsReply(answer, 8).ok)
        assertEquals("SINKHOLE", DiagWire.classifyDns(r.ips, listOf("10.10.34."), emptyList()))
        assertEquals("PRIVATE_HIJACK", DiagWire.classifyDns(listOf("192.168.1.1"), emptyList(), emptyList()))
        assertEquals("FORCED_SAFESEARCH", DiagWire.classifyDns(listOf("216.239.38.120"), emptyList(), listOf("216.239.38.120")))
        assertEquals("OK", DiagWire.classifyDns(listOf("104.16.132.229"), emptyList(), emptyList()))
        assertEquals("EMPTY", DiagWire.classifyDns(emptyList(), emptyList(), emptyList()))
    }

    @Test fun tlsReplyClassification() {
        assertEquals("TLS_SERVER_HELLO", DiagWire.classifyTlsReply(byteArrayOf(0x16, 3, 3, 0, 40, 2)))
        assertEquals("TLS_ALERT_2_40", DiagWire.classifyTlsReply(byteArrayOf(0x15, 3, 3, 0, 2, 2, 40)))
        assertEquals("RAW_HTTP_HTTP/1.1 403 Forbidden", DiagWire.classifyTlsReply("HTTP/1.1 403 Forbidden\r\n\r\n".toByteArray()))
        assertEquals("EOF_CLOSE", DiagWire.classifyTlsReply(null))
    }

    private fun targets(dnsPort: Int = 53, tlsPort: Int = 443) = DiagTargets(
        dns = listOf(DiagDnsSpec("udp53_x", "127.0.0.1", "x.com", dnsPort)),
        sinkholes = listOf("10.10.34."), safesearch = emptyList(),
        dohBare = listOf(DiagEndpoint("127.0.0.1")), dohName = "x.com",
        portsIp = "127.0.0.1", ports = listOf(tlsPort),
        sniTrap = DiagEndpoint("127.0.0.1", "blocked.test", tlsPort), sniControl = DiagEndpoint("127.0.0.1", "ok.test", tlsPort),
        blockedName = DiagEndpoint("127.0.0.1", "blocked.test", tlsPort), modes = listOf("normal", "split_2b"),
        domestic = DiagEndpoint("127.0.0.1", port = tlsPort, label = "Domestic"),
        foreign = DiagEndpoint("127.0.0.1", port = tlsPort, label = "Foreign"))

    /** Answers every DNS query with a sinkhole address. */
    private fun poisonedDns(): DatagramSocket {
        val s = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        thread(isDaemon = true) {
            val buf = ByteArray(512)
            while (!s.isClosed) {
                val p = DatagramPacket(buf, buf.size)
                try { s.receive(p) } catch (e: Exception) { return@thread }
                val q = buf.copyOf(p.length)
                val a = q.copyOf().also { it[2] = 0x81.toByte(); it[3] = 0x80.toByte(); it[7] = 1 } +
                    byteArrayOf(0xC0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 10, 34, 36)
                s.send(DatagramPacket(a, a.size, p.address, p.port))
            }
        }
        return s
    }

    /** TLS-ish server: a ClientHello naming "blocked.test" in one piece gets a reset (DPI); anything else a ServerHello. */
    private fun dpiServer(): ServerSocket {
        val ss = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        thread(isDaemon = true) {
            while (!ss.isClosed) {
                val c = try { ss.accept() } catch (e: Exception) { return@thread }
                thread(isDaemon = true) {
                    c.use {
                        it.soTimeout = 2000
                        val first = ByteArray(4096)
                        val n = it.getInputStream().read(first)
                        if (n <= 0) return@use
                        val text = String(first, 0, n, Charsets.ISO_8859_1)
                        if ("blocked.test" in text) {
                            it.setSoLinger(true, 0)                // RST
                            return@use
                        }
                        val buf = java.io.ByteArrayOutputStream().apply { write(first, 0, n) }
                        val rest = ByteArray(4096)
                        fun need(): Int { val b = buf.toByteArray(); return if (b.size >= 5) 5 + ((b[3].toInt() and 0xFF) shl 8 or (b[4].toInt() and 0xFF)) else Int.MAX_VALUE }
                        while (buf.size() < need()) { val m = it.getInputStream().read(rest); if (m <= 0) break; buf.write(rest, 0, m) }
                        it.getOutputStream().write(byteArrayOf(0x16, 3, 3, 0, 4, 2, 0, 0, 0))
                        it.getOutputStream().flush()
                    }
                }
            }
        }
        return ss
    }

    @Test fun runFindsPoisonedDnsSniDpiAndWorkingSplit() {
        val dns = poisonedDns()
        val tls = dpiServer()
        try {
            val d = Diagnose(targets(dns.localPort, tls.localPort), timeoutMs = 1500,
                resolve = { listOf("10.10.34.36") }, doh = { _, _ -> listOf("127.0.0.1") })
            val report = d.run(DiagBridge("bridge.test", tls.localPort, "blocked.test"))
            val ids = report.checks.associateBy { it.id }
            assertEquals(Diagnose.FAIL, ids.getValue("udp53_x").status)
            assertEquals(Diagnose.FAIL, ids.getValue("sni_trap").status)
            assertEquals(Diagnose.WARN, ids.getValue("sni_modes").status)
            assertEquals(listOf("split_2b"), ids.getValue("sni_modes").data["working"])
            assertEquals(true, ids.getValue("bridge_dns").data["poisoned"])
            assertEquals("ISP_FILTERING_CONFIRMED", report.rootCause)
            assertEquals("bridge", report.advice["dns"])
            assertEquals("dns_poisoned", report.advice["bridge"])
            assertTrue(report.findingsFa.any { "DNS" in it })
            assertTrue(report.text(true).contains("== dpi"))
        } finally {
            dns.close(); tls.close()
        }
    }

    @Test fun bridgeBlockedTlsSuggestsSplitModes() {
        val tls = dpiServer()
        try {
            val d = Diagnose(targets(tlsPort = tls.localPort), timeoutMs = 1500)
            val report = DiagVerdict.build(d.run(DiagBridge("127.0.0.1", tls.localPort, "blocked.test")).checks)
            assertEquals("blocked_tls", report.advice["bridge"])
            assertEquals(listOf("split_2b"), report.advice["split_modes"])
        } finally {
            tls.close()
        }
    }

    @Test fun closedPortIsUnreachable() {
        val port = ServerSocket(0).use { it.localPort }
        val d = Diagnose(targets(tlsPort = port), timeoutMs = 800)
        assertEquals(false, d.tcpPort("127.0.0.1", port)["ok"])
        assertEquals("TCP_FAIL", d.tlsProbe("127.0.0.1", "x.test", port = port)["outcome"])
    }
}
