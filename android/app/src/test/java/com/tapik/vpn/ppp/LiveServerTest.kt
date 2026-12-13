package com.tapik.vpn.ppp

import org.junit.Assume.assumeTrue
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Talks to real servers; runs only when TAPIK_PPP_TEST names one, e.g.
 * TAPIK_PPP_TEST="sstp:127.0.0.1:443:test:secret123:*" or "l2tp:127.0.0.1:1701:test:secret123:psk".
 * The server must answer pings at TAPIK_PPP_PING (default: the gateway 192.168.30.1).
 */
class LiveServerTest {
    private val protector = object : Protector {
        override fun protect(socket: Socket) = true
        override fun protect(socket: DatagramSocket) = true
    }

    companion object {
        fun checksum(b: ByteArray, off: Int, len: Int): Int {
            var sum = 0
            var i = 0
            while (i + 1 < len) { sum += ((b[off + i].toInt() and 0xff) shl 8) or (b[off + i + 1].toInt() and 0xff); i += 2 }
            if (i < len) sum += (b[off + i].toInt() and 0xff) shl 8
            while (sum ushr 16 != 0) sum = (sum and 0xffff) + (sum ushr 16)
            return sum.inv() and 0xffff
        }

        fun icmpEcho(src: InetAddress, dst: InetAddress, seq: Int): ByteArray {
            val p = ByteArray(20 + 8 + 32)
            p[0] = 0x45; p[2] = (p.size ushr 8).toByte(); p[3] = p.size.toByte()
            p[8] = 64; p[9] = 1
            src.address.copyInto(p, 12); dst.address.copyInto(p, 16)
            val c = checksum(p, 0, 20); p[10] = (c ushr 8).toByte(); p[11] = c.toByte()
            p[20] = 8; p[26] = (seq ushr 8).toByte(); p[27] = seq.toByte()
            for (i in 28 until p.size) p[i] = i.toByte()
            val ic = checksum(p, 20, p.size - 20); p[22] = (ic ushr 8).toByte(); p[23] = ic.toByte()
            return p
        }
    }

    private fun socketStream(s: Socket) = object : ByteStream {
        private val buf = ByteArray(16384)
        override fun read(): ByteArray? { val n = s.getInputStream().read(buf); return if (n < 0) null else buf.copyOf(n) }
        override fun write(data: ByteArray) { s.getOutputStream().write(data); s.getOutputStream().flush() }
        override fun close() = s.close()
    }

    @Test fun live() {
        val spec = System.getenv("TAPIK_PPP_TEST")
        assumeTrue(!spec.isNullOrEmpty())
        for (one in spec!!.split(",")) {
            val parts = one.split(":")
            val (kind, host, port, user, pass) = parts
            val extra = parts.getOrElse(5) { "" }
            val logs = mutableListOf<String>()
            val log: (String) -> Unit = { println("[$kind] $it"); logs.add(it) }
            val t: PppTunnel = when (kind) {
                "sstp" -> SstpTunnel(host, port.toInt(), user, pass, extra, protector, log)
                "pptp" -> PptpTunnel(host, port.toInt(), user, pass, Dialer { h, p ->
                    // extra = the GRE relay test harness port (tapik_bridge.gre over plain TCP)
                    socketStream(if (h == PptpTunnel.GRE_HOST) Socket("127.0.0.1", extra.toInt()) else Socket(h, p))
                }, log)
                else -> TunnelFactory.create(kind, host, port.toInt(), user, pass, extra, protector, log)
            }
            val replies = LinkedBlockingQueue<ByteArray>()
            t.onPacket = { b, o, l -> replies.add(b.copyOfRange(o, o + l)) }
            val up = t.connect(30_000)
            println("[$kind] up: ${up.address.hostAddress} dns=${up.dns} mtu=${up.mtu}")
            val target = InetAddress.getByName(System.getenv("TAPIK_PPP_PING") ?: "192.168.30.1")
            var got = 0
            for (seq in 1..5) {
                val p = icmpEcho(up.address, target, seq)
                t.send(p, 0, p.size)
                val r = replies.poll(3, TimeUnit.SECONDS) ?: continue
                if (r.size >= 28 && r[9].toInt() == 1 && r[20].toInt() == 0) got++
            }
            println("[$kind] ping replies: $got/5, in=${t.bytesIn} out=${t.bytesOut}")
            t.close()
            assertTrue("$kind: no ping reply", got >= 3)
        }
    }
}
