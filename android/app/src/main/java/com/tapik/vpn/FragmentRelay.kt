package com.tapik.vpn

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket

/**
 * Experimental (roadmap 7.3): sends the TLS ClientHello to the Bridge split as the doctor suggests.
 * The platform TLS socket writes to a loopback socket; this relay cuts the first TLS record with
 * [DiagWire.segmentsForMode] before passing it to the real (protected) connection, then copies both
 * ways unchanged. Returns the loopback end to wrap in TLS.
 */
object FragmentRelay {
    val MODES = listOf("split_2b", "split_5b", "split_midsni", "rec_split_2", "rec_split_5")

    fun wrap(remote: Socket, mode: String, sni: String): Socket {
        require(mode in MODES) { "unknown TLS fragment mode $mode" }
        val server = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
        val local = Socket()
        try {
            local.connect(server.localSocketAddress, 5000)
            server.soTimeout = 5000
            val inner = server.accept()
            remote.tcpNoDelay = true
            Thread({ firstThenCopy(inner, remote, mode, sni) }, "tapik-fragment-up").apply { isDaemon = true }.start()
            Thread({ copy(remote.getInputStream(), inner) }, "tapik-fragment-down").apply { isDaemon = true }.start()
            return local
        } catch (e: Exception) {
            local.close(); remote.close(); throw e
        } finally {
            server.close()
        }
    }

    private fun readRecord(input: InputStream): ByteArray? {
        val head = ByteArray(5)
        var n = 0
        while (n < 5) { val r = input.read(head, n, 5 - n); if (r < 0) return null; n += r }
        val len = ((head[3].toInt() and 0xFF) shl 8) or (head[4].toInt() and 0xFF)
        val body = ByteArray(len)
        n = 0
        while (n < len) { val r = input.read(body, n, len - n); if (r < 0) return null; n += r }
        return head + body
    }

    private fun firstThenCopy(inner: Socket, remote: Socket, mode: String, sni: String) {
        try {
            val input = inner.getInputStream()
            val out = remote.getOutputStream()
            val record = readRecord(input) ?: return
            if (record[0].toInt() == 0x16) {
                val hello = record.copyOfRange(5, record.size)
                for ((piece, pause) in DiagWire.segmentsForMode(hello, sni, mode)) {
                    out.write(piece); out.flush()
                    if (pause > 0) Thread.sleep(pause)
                }
            } else {
                out.write(record); out.flush()
            }
            copy(input, remote)
        } catch (_: Exception) {
            close(inner, remote)
        }
    }

    private fun copy(input: InputStream, to: Socket) {
        val buf = ByteArray(16384)
        try {
            val out = to.getOutputStream()
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                out.write(buf, 0, n); out.flush()
            }
        } catch (_: Exception) {
        } finally {
            try { to.shutdownOutput() } catch (_: Exception) {}
        }
    }

    private fun close(vararg sockets: Socket) = sockets.forEach { try { it.close() } catch (_: Exception) {} }
}
