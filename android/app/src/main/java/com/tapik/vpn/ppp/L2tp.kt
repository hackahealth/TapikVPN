package com.tapik.vpn.ppp

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.SecureRandom

/** Carries L2TP datagrams: plain UDP or IPsec ESP. */
interface DatagramLink {
    var onReceive: ((ByteArray, Int, Int) -> Unit)?
    fun open()
    fun send(data: ByteArray)
    fun close()
    fun tick() {}
}

/** Plain UDP to the server's L2TP port. */
class UdpLink(private val host: InetAddress, private val port: Int, private val protector: Protector,
              private val onError: (String) -> Unit) : DatagramLink {
    override var onReceive: ((ByteArray, Int, Int) -> Unit)? = null
    private var socket: DatagramSocket? = null

    override fun open() {
        val s = DatagramSocket()
        protector.protect(s)
        s.connect(InetSocketAddress(host, port))
        socket = s
        Thread({
            val buf = ByteArray(65536)
            val pkt = DatagramPacket(buf, buf.size)
            try {
                while (!s.isClosed) {
                    pkt.length = buf.size
                    s.receive(pkt)
                    onReceive?.invoke(buf, 0, pkt.length)
                }
            } catch (e: Exception) { if (!s.isClosed) onError(e.message ?: "receive failed") }
        }, "l2tp-udp").apply { isDaemon = true; start() }
    }

    override fun send(data: ByteArray) { socket?.send(DatagramPacket(data, data.size)) }
    override fun close() { socket?.close() }
}

/** L2TPv2 (RFC 2661) LAC client: one tunnel, one session, PPP inside. */
class L2tpTunnel(
    private val server: String,
    private val port: Int,
    username: String,
    password: String,
    /** IPsec pre-shared key; empty = plain L2TP without IPsec. */
    private val psk: String,
    private val protector: Protector,
    log: (String) -> Unit,
) : PppTunnel(username, password, log) {
    override val name = "L2TP"
    private lateinit var link: DatagramLink
    private val random = SecureRandom()
    private val ourTunnel = 1 + random.nextInt(0xfffe)
    private val ourSession = 1 + random.nextInt(0xfffe)
    private var peerTunnel = 0
    private var peerSession = 0
    private var ns = 0
    private var nr = 0
    private val unacked = ArrayList<Triple<Int, ByteArray, IntArray>>()   // (ns, packet, [sendTime/1000, tries])
    @Volatile private var state = 0                                          // 1 SCCRQ sent, 2 ICRQ sent, 3 established
    private var lastHello = System.currentTimeMillis()

    companion object {
        const val SCCRQ = 1; const val SCCRP = 2; const val SCCCN = 3; const val STOPCCN = 4; const val HELLO = 6
        const val ICRQ = 10; const val ICRP = 11; const val ICCN = 12; const val CDN = 14; const val WEN = 15; const val SLI = 16
    }

    override fun open() {
        val addr = InetAddress.getByName(server)
        link = if (psk.isEmpty()) UdpLink(addr, port, protector) { fail(it) }
               else IpsecLink(addr, psk, protector, log) { fail(it) }
        link.onReceive = { b, o, l -> receive(b, o, l) }
        link.open()
        sendControl(SCCRQ, listOf(
            avp(2, u16(0x0100)),                       // protocol version 1.0
            avp(3, u32(3)),                            // framing: sync + async
            avp(7, "tapikvpn".toByteArray()),          // host name
            avp(9, u16(ourTunnel)),                    // assigned tunnel id
            avp(10, u16(8), mandatory = false),        // receive window
        ))
        state = 1
    }

    private fun u16(v: Int) = byteArrayOf((v ushr 8).toByte(), v.toByte())
    private fun u32(v: Int) = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
    private fun be16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xff) shl 8) or (b[o + 1].toInt() and 0xff)

    private fun avp(type: Int, value: ByteArray, mandatory: Boolean = true): ByteArray {
        val l = 6 + value.size
        return byteArrayOf(((if (mandatory) 0x80 else 0) or ((l ushr 8) and 0x03)).toByte(), l.toByte(), 0, 0) + u16(type) + value
    }

    @Synchronized private fun sendControl(type: Int, avps: List<ByteArray>, session: Int = 0) {
        val body = avp(0, u16(type)) + avps.fold(ByteArray(0)) { a, b -> a + b }
        val pkt = controlHeader(12 + body.size, session, ns) + body
        unacked.add(Triple(ns, pkt, intArrayOf((System.currentTimeMillis() / 1000).toInt(), 1)))
        ns = (ns + 1) and 0xffff
        link.send(pkt)
    }

    private fun controlHeader(len: Int, session: Int, ns: Int): ByteArray =
        u16(0xC802) + u16(len) + u16(peerTunnel) + u16(session) + u16(ns) + u16(nr)

    @Synchronized private fun sendZlb() = link.send(controlHeader(12, 0, ns))

    override fun sendFrame(frame: ByteArray) {
        val pkt = ByteArray(6 + frame.size)
        pkt[0] = 0x00; pkt[1] = 0x02
        pkt[2] = (peerTunnel ushr 8).toByte(); pkt[3] = peerTunnel.toByte()
        pkt[4] = (peerSession ushr 8).toByte(); pkt[5] = peerSession.toByte()
        System.arraycopy(frame, 0, pkt, 6, frame.size)
        link.send(pkt)
    }

    override fun tick() {
        val now = (System.currentTimeMillis() / 1000).toInt()
        synchronized(this) {
            for (u in unacked) {
                if (now - u.third[0] >= u.third[1]) {
                    if (u.third[1] > 8) { fail("the L2TP server stopped answering"); return }
                    u.third[0] = now; u.third[1]++
                    // refresh Nr before resending
                    u.second[10] = (nr ushr 8).toByte(); u.second[11] = nr.toByte()
                    link.send(u.second)
                }
            }
        }
        if (state == 3 && System.currentTimeMillis() - lastHello > 60_000) {
            lastHello = System.currentTimeMillis()
            sendControl(HELLO, emptyList())
        }
        link.tick()
    }

    private fun receive(b: ByteArray, off: Int, len: Int) {
        if (len < 6) return
        val flags = be16(b, off)
        if (flags and 0x000f != 2) return
        var p = off + 2
        if (flags and 0x4000 != 0) p += 2                // length
        val tunnel = be16(b, p); p += 2
        p += 2                                           // session id
        if (flags and 0x8000 == 0) {                     // data
            if (tunnel != ourTunnel) return
            if (flags and 0x0800 != 0) p += 4            // Ns, Nr
            if (flags and 0x0200 != 0) { val o = be16(b, p); p += 2 + o }   // offset
            if (p < off + len) pppInput(b, p, off + len - p)
            return
        }
        val pns = be16(b, p); val pnr = be16(b, p + 2); p += 4
        synchronized(this) {
            unacked.removeAll { ((pnr - it.first - 1) and 0xffff) < 0x8000 }   // acknowledged
        }
        if (p >= off + len) return                       // ZLB
        if (pns != nr) { sendZlb(); return }             // duplicate or out of order
        nr = (nr + 1) and 0xffff
        var type = -1
        val avps = HashMap<Int, ByteArray>()
        while (p + 6 <= off + len) {
            val l = be16(b, p) and 0x3ff
            if (l < 6 || p + l > off + len) break
            val vendor = be16(b, p + 2); val t = be16(b, p + 4)
            val v = b.copyOfRange(p + 6, p + l)
            if (be16(b, p) and 0x4000 != 0) { fail("the L2TP server wants a tunnel secret (hidden AVPs), which is not supported"); return }
            if (vendor == 0) { if (t == 0 && v.size >= 2) type = be16(v, 0) else avps[t] = v }
            p += l
        }
        when (type) {
            SCCRP -> {
                if (avps.containsKey(11)) { fail("the L2TP server requires a tunnel secret, which is not supported"); return }
                peerTunnel = avps[9]?.let { be16(it, 0) } ?: run { fail("bad SCCRP"); return }
                sendControl(SCCCN, emptyList())
                sendControl(ICRQ, listOf(avp(14, u16(ourSession)), avp(15, u32(random.nextInt()))))
                state = 2
            }
            ICRP -> {
                peerSession = avps[14]?.let { be16(it, 0) } ?: run { fail("bad ICRP"); return }
                sendControl(ICCN, listOf(avp(24, u32(100_000_000)), avp(19, u32(1))), peerSession)
                state = 3
                log("L2TP: tunnel $ourTunnel/$peerTunnel, session $ourSession/$peerSession")
                startPpp()
            }
            STOPCCN, CDN -> {
                sendZlb()
                val code = avps[1]?.let { if (it.size >= 2) be16(it, 0) else null }
                fail("the L2TP server closed the ${if (type == CDN) "call" else "tunnel"}" + (code?.let { " (code $it)" } ?: ""))
            }
            else -> sendZlb()                            // HELLO, WEN, SLI ...
        }
    }

    override fun closeCarrier() {
        try {
            if (peerTunnel != 0) sendControl(STOPCCN, listOf(avp(9, u16(ourTunnel)), avp(1, u16(1))))
        } catch (_: Exception) {}
        try { link.close() } catch (_: Exception) {}
    }
}
