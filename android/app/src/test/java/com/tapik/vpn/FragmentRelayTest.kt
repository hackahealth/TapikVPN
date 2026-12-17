package com.tapik.vpn

import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import kotlin.concurrent.thread

class FragmentRelayTest {
    /** The far end records how the first bytes arrive (one read per segment with TCP_NODELAY) and echoes. */
    private fun run(mode: String): Pair<Int, ByteArray> {
        val server = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
        var firstRead = 0
        val got = ByteArrayOutputStream()
        val done = thread(isDaemon = true) {
            server.accept().use { c ->
                val buf = ByteArray(65536)
                firstRead = c.getInputStream().read(buf)
                got.write(buf, 0, firstRead)
                c.soTimeout = 1000
                try {
                    while (true) { val n = c.getInputStream().read(buf); if (n < 0) break; got.write(buf, 0, n) }
                } catch (_: Exception) {}
                c.getOutputStream().write("pong".toByteArray())
            }
        }
        val remote = Socket(InetAddress.getLoopbackAddress(), server.localPort)
        val local = FragmentRelay.wrap(remote, mode, "example.com")
        val hello = DiagWire.buildClientHello("example.com") { ByteArray(it) }
        local.getOutputStream().write(DiagWire.tlsRecord(hello) + "after".toByteArray())
        val reply = ByteArray(4)
        var n = 0
        local.soTimeout = 5000
        while (n < 4) { val r = local.getInputStream().read(reply, n, 4 - n); if (r < 0) break; n += r }
        assertEquals("pong", String(reply))
        done.join(5000)
        local.close(); server.close()
        return firstRead to got.toByteArray()
    }

    @Test fun split2bSendsTwoBytesFirstAndKeepsTheStream() {
        val (first, all) = run("split_2b")
        assertEquals(2, first)
        val hello = DiagWire.buildClientHello("example.com") { ByteArray(it) }
        assertArrayEquals(DiagWire.tlsRecord(hello) + "after".toByteArray(), all)
    }

    @Test fun recordSplitRewritesTheRecordsOnly() {
        val (_, all) = run("rec_split_2")
        val hello = DiagWire.buildClientHello("example.com") { ByteArray(it) }
        val expected = DiagWire.segmentsForMode(hello, "example.com", "rec_split_2").fold(ByteArray(0)) { a, s -> a + s.first }
        assertArrayEquals(expected + "after".toByteArray(), all)
    }
}
