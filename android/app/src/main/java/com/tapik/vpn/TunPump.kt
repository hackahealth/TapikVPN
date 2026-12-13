package com.tapik.vpn

import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import java.io.FileDescriptor

/**
 * Moves IP packets between the tun device and a layer-3 tunnel (SSTP, L2TP, PPTP). Only IPv4 is carried:
 * IPv6 packets are dropped so they cannot leak around the VPN. Waits in poll() without waking up while idle.
 */
class TunPump(
    private val tun: ParcelFileDescriptor,
    private val send: (ByteArray, Int, Int) -> Unit,
    private val onError: (String) -> Unit,
) {
    private val wake = Os.pipe()
    @Volatile private var running = true
    private val out: FileDescriptor = tun.fileDescriptor
    private val writeLock = Any()

    fun start() {
        Thread({ loop() }, "tun-pump").apply { isDaemon = true; start() }
    }

    /** A packet from the tunnel to the apps. */
    fun deliver(data: ByteArray, off: Int, len: Int) {
        if (!running || len < 20) return
        try { synchronized(writeLock) { Os.write(out, data, off, len) } } catch (_: Exception) {}
    }

    private fun loop() {
        val buf = ByteArray(65536)
        val fds = arrayOf(
            StructPollfd().apply { fd = tun.fileDescriptor; events = OsConstants.POLLIN.toShort() },
            StructPollfd().apply { fd = wake[0]; events = OsConstants.POLLIN.toShort() },
        )
        try {
            while (running) {
                fds[0].revents = 0; fds[1].revents = 0
                Os.poll(fds, -1)
                if (!running || fds[1].revents.toInt() != 0) break
                if (fds[0].revents.toInt() and OsConstants.POLLIN == 0) {
                    if (fds[0].revents.toInt() != 0) break
                    continue
                }
                while (running) {
                    val n = try { Os.read(tun.fileDescriptor, buf, 0, buf.size) } catch (e: android.system.ErrnoException) {
                        if (e.errno == OsConstants.EAGAIN) 0 else throw e
                    }
                    if (n <= 0) break
                    if ((buf[0].toInt() ushr 4) == 4) send(buf, 0, n)
                }
            }
        } catch (e: Exception) {
            if (running) onError("tun: ${e.message}")
        }
    }

    fun stop() {
        running = false
        try { Os.write(wake[1], byteArrayOf(1), 0, 1) } catch (_: Exception) {}
        try { Os.close(wake[0]) } catch (_: Exception) {}
        try { Os.close(wake[1]) } catch (_: Exception) {}
    }
}
