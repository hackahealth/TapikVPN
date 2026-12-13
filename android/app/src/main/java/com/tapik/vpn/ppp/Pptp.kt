package com.tapik.vpn.ppp

import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.security.SecureRandom

/** A TCP-like byte stream (e.g. a stream through a Tapik bridge). */
interface ByteStream {
    /** Next chunk, or null at the end. */
    fun read(): ByteArray?
    fun write(data: ByteArray)
    fun close()
}

fun interface Dialer {
    fun open(host: String, port: Int): ByteStream
}

/**
 * PPTP client (RFC 2637) with MPPE. Android apps cannot send GRE (IP protocol 47), so both the control
 * connection and the GRE packets go through a Tapik bridge: TCP 1723 as a normal stream, GRE through the
 * bridge's GRE relay (the special destination "gre.tapik").
 */
class PptpTunnel(
    private val server: String,
    private val port: Int,
    username: String,
    password: String,
    private val dialer: Dialer,
    log: (String) -> Unit,
) : PppTunnel(username, password, log, Mppe.Mode.STATELESS) {
    override val name = "PPTP"
    companion object {
        const val GRE_HOST = "gre.tapik"
        private const val MAGIC = 0x1A2B3C4D
    }

    private val random = SecureRandom()
    private val ourCall = 1 + random.nextInt(0xfffe)
    private var peerCall = 0
    private lateinit var serverIp: InetAddress
    private var control: ByteStream? = null
    private var gre: ByteStream? = null
    private var seq = 0L
    @Volatile private var lastRecvSeq = -1L
    @Volatile private var ackedSeq = -1L
    private val sendLock = Any()

    private fun u16(v: Int) = byteArrayOf((v ushr 8).toByte(), v.toByte())
    private fun u32(v: Int) = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
    private fun be16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xff) shl 8) or (b[o + 1].toInt() and 0xff)
    private fun be32(b: ByteArray, o: Int) = (be16(b, o).toLong() shl 16) or be16(b, o + 2).toLong()

    private fun controlMessage(type: Int, body: ByteArray): ByteArray {
        val len = 12 + body.size
        return u16(len) + u16(1) + u32(MAGIC) + u16(type) + u16(0) + body
    }

    private fun fixed(s: String, n: Int) = s.toByteArray().copyOf(n)

    override fun open() {
        serverIp = InetAddress.getAllByName(server).firstOrNull { it.address.size == 4 }
            ?: throw PppException("PPTP needs an IPv4 server address")
        val c = try { dialer.open(serverIp.hostAddress!!, port) } catch (e: Exception) {
            throw PppException("cannot reach the PPTP server through the bridge: ${e.message}")
        }
        control = c
        // Start-Control-Connection-Request
        c.write(controlMessage(1, u16(0x0100) + u16(0) + u32(3) + u32(3) + u16(0) + u16(1) + fixed("tapikvpn", 64) + fixed("TapikVPN", 64)))
        val reader = ControlReader(c)
        val sccrp = reader.next() ?: throw PppException("the PPTP server closed the connection")
        if (be16(sccrp, 8) != 2) throw PppException("unexpected PPTP answer")
        if ((sccrp[14].toInt() and 0xff) != 1) throw PppException("the PPTP server refused the control connection (result ${sccrp[14]})")
        // GRE relay through the bridge
        val g = try { dialer.open(GRE_HOST, 47) } catch (e: Exception) {
            throw PppException("the bridge does not relay PPTP (GRE): ${e.message}")
        }
        gre = g
        g.write(serverIp.address + u16(ourCall))
        Thread.sleep(300)   // let the bridge register the call before the server's first GRE packet
        // Outgoing-Call-Request
        c.write(controlMessage(7, u16(ourCall) + u16(random.nextInt(0xffff)) + u32(300) + u32(100_000_000) + u32(3) + u32(3) +
            u16(64) + u16(0) + u16(0) + u16(0) + ByteArray(64) + ByteArray(64)))
        while (true) {
            val m = reader.next() ?: throw PppException("the PPTP server closed the connection")
            when (be16(m, 8)) {
                8 -> {
                    if (be16(m, 14) != ourCall) continue
                    val result = m[16].toInt() and 0xff
                    if (result != 1) throw PppException("the PPTP server refused the call (result $result)")
                    peerCall = be16(m, 12)
                    break
                }
                5 -> c.write(controlMessage(6, m.copyOfRange(12, 16) + byteArrayOf(1, 0, 0, 0)))
            }
        }
        log("PPTP: call $ourCall/$peerCall via the bridge")
        Thread({ controlLoop(reader) }, "pptp-control").apply { isDaemon = true; start() }
        Thread({ greLoop(g) }, "pptp-gre").apply { isDaemon = true; start() }
        Thread({ ackLoop() }, "pptp-ack").apply { isDaemon = true; start() }
        startPpp()
    }

    /** Splits the control stream into messages. */
    private class ControlReader(private val s: ByteStream) {
        private var buf = ByteArray(0)
        fun next(): ByteArray? {
            while (true) {
                if (buf.size >= 2) {
                    val l = ((buf[0].toInt() and 0xff) shl 8) or (buf[1].toInt() and 0xff)
                    if (l < 12) throw PppException("bad PPTP message")
                    if (buf.size >= l) { val m = buf.copyOf(l); buf = buf.copyOfRange(l, buf.size); return m }
                }
                val chunk = s.read() ?: return null
                buf += chunk
            }
        }
    }

    private fun controlLoop(reader: ControlReader) {
        try {
            while (!closed) {
                val m = reader.next() ?: break
                when (be16(m, 8)) {
                    5 -> control?.write(controlMessage(6, m.copyOfRange(12, 16) + byteArrayOf(1, 0, 0, 0)))   // echo
                    12, 13 -> { fail("the PPTP server ended the call"); return }
                    3 -> { control?.write(controlMessage(4, byteArrayOf(1, 0, 0, 0))); fail("the PPTP server closed the connection"); return }
                }
            }
            if (!closed) fail("the PPTP control connection was closed")
        } catch (e: Exception) {
            if (!closed) fail(e.message ?: "PPTP control error")
        }
    }

    /** GRE packets arrive from the bridge as [length:2][GRE packet]. */
    private fun greLoop(g: ByteStream) {
        var buf = ByteArray(0)
        try {
            while (!closed) {
                val chunk = g.read() ?: break
                buf = if (buf.isEmpty()) chunk else buf + chunk
                var p = 0
                while (buf.size - p >= 2) {
                    val l = be16(buf, p)
                    if (buf.size - p - 2 < l) break
                    gre(buf, p + 2, l)
                    p += 2 + l
                }
                buf = if (p == buf.size) ByteArray(0) else buf.copyOfRange(p, buf.size)
            }
            if (!closed) fail("the bridge closed the GRE relay")
        } catch (e: Exception) {
            if (!closed) fail(e.message ?: "GRE relay error")
        }
    }

    private fun gre(b: ByteArray, off: Int, len: Int) {
        if (len < 8) return
        val f = b[off].toInt() and 0xff
        val v = b[off + 1].toInt() and 0xff
        if (v and 0x07 != 1 || be16(b, off + 2) != 0x880B) return
        if (be16(b, off + 6) != ourCall) return
        val payloadLen = be16(b, off + 4)
        var p = off + 8
        if (f and 0x10 != 0) { lastRecvSeq = be32(b, p); p += 4 }
        if (v and 0x80 != 0) p += 4
        if (payloadLen > 0 && p + payloadLen <= off + len) pppInput(b, p, payloadLen)
    }

    private fun greFrame(payload: ByteArray?): ByteArray {
        val ack = lastRecvSeq
        val withAck = ack >= 0 && ack != ackedSeq
        val o = ByteArrayOutputStream()
        o.write(if (payload != null) 0x30 else 0x20)
        o.write(if (withAck) 0x81 else 0x01)
        o.write(u16(0x880B)); o.write(u16(payload?.size ?: 0)); o.write(u16(peerCall))
        if (payload != null) { o.write(u32(seq.toInt())); seq++ }
        if (withAck) { o.write(u32(ack.toInt())); ackedSeq = ack }
        if (payload != null) o.write(payload)
        val gre = o.toByteArray()
        return u16(gre.size) + gre
    }

    override fun sendFrame(frame: ByteArray) {
        val g = gre ?: return
        synchronized(sendLock) { g.write(greFrame(frame)) }
    }

    private fun ackLoop() {
        while (!closed) {
            try { Thread.sleep(200) } catch (_: InterruptedException) { return }
            if (lastRecvSeq >= 0 && lastRecvSeq != ackedSeq) {
                try { synchronized(sendLock) { gre?.write(greFrame(null)) } } catch (_: Exception) {}
            }
        }
    }

    override fun closeCarrier() {
        try {
            if (peerCall != 0) control?.write(controlMessage(12, u16(ourCall) + u16(0)))
            control?.write(controlMessage(3, byteArrayOf(1, 0, 0, 0)))
        } catch (_: Exception) {}
        try { gre?.close() } catch (_: Exception) {}
        try { control?.close() } catch (_: Exception) {}
    }
}
