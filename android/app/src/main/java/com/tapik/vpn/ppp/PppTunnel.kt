package com.tapik.vpn.ppp

import java.net.DatagramSocket
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Puts sockets outside the VPN (VpnService.protect). */
interface Protector {
    fun protect(socket: Socket): Boolean
    fun protect(socket: DatagramSocket): Boolean
}

/**
 * A PPP session over some carrier (SSTP, L2TP, PPTP). Subclasses open the carrier in [open], deliver received PPP
 * frames to [pppInput] and send frames given to [sendFrame].
 */
abstract class PppTunnel(
    protected val username: String,
    protected val password: String,
    protected val log: (String) -> Unit,
    mppe: Mppe.Mode = Mppe.Mode.OFF,
) {
    @Volatile var bytesIn = 0L; private set
    @Volatile var bytesOut = 0L; private set
    @Volatile var error: String? = null; private set
    @Volatile var closed = false; private set
    /** IPv4 packets for the tun device. */
    var onPacket: ((ByteArray, Int, Int) -> Unit)? = null
    /** The tunnel went down after it was up. */
    var onClosed: ((String) -> Unit)? = null

    protected val ppp = Ppp(username, password, { log(it) }, { sendFrameSafe(it) }, mppe)
    private val upLatch = CountDownLatch(1)
    private var upInfo: Ppp.Up? = null
    private var timer: Thread? = null
    @Volatile private var lastInput = System.currentTimeMillis()

    init {
        ppp.trace = System.getenv("TAPIK_PPP_TRACE") != null
        ppp.onPacket = { b, o, l -> bytesIn += l; onPacket?.invoke(b, o, l) }
        ppp.onUp = { upInfo = it; upLatch.countDown() }
        ppp.onDown = { fail(it) }
    }

    /** Opens the carrier; PPP starts once it calls [startPpp]. */
    protected abstract fun open()
    protected abstract fun sendFrame(frame: ByteArray)
    protected abstract fun closeCarrier()

    protected fun startPpp() = ppp.start()

    protected fun pppInput(data: ByteArray, off: Int, len: Int) {
        lastInput = System.currentTimeMillis()
        ppp.input(data, off, len)
    }

    private fun sendFrameSafe(frame: ByteArray) {
        if (closed) return
        try { sendFrame(frame) } catch (e: Exception) { fail("send failed: ${e.message ?: e.javaClass.simpleName}") }
    }

    /** Connects and negotiates; returns the address and DNS servers, or throws with a readable reason. */
    fun connect(timeoutMs: Long = 30_000): Ppp.Up {
        timer = Thread({
            var n = 0
            while (!closed) {
                try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                ppp.tick()
                n++
                if (ppp.up && n % 20 == 0) ppp.echo()
                if (ppp.up && System.currentTimeMillis() - lastInput > 75_000) fail("the server stopped answering")
                tick()
            }
        }, "ppp-timer").apply { isDaemon = true; start() }
        try {
            open()
        } catch (e: Exception) {
            fail(e.message ?: e.javaClass.simpleName)
        }
        if (!upLatch.await(timeoutMs, TimeUnit.MILLISECONDS) && error == null) fail("timed out while negotiating PPP")
        error?.let { close(); throw PppException(it) }
        return upInfo!!
    }

    /** Called every second from the timer thread. */
    protected open fun tick() {}

    fun send(packet: ByteArray, off: Int, len: Int) {
        if (closed) return
        bytesOut += len
        ppp.sendPacket(packet, off, len)
    }

    protected fun fail(reason: String) {
        if (closed) return
        if (error == null) error = reason
        val wasUp = ppp.up
        log("$name: $reason")
        close()
        upLatch.countDown()
        if (wasUp) onClosed?.invoke(reason)
    }

    abstract val name: String

    fun close() {
        if (closed) return
        ppp.onDown = null
        try { if (ppp.up) ppp.close("user request") } catch (_: Exception) {}
        closed = true
        timer?.interrupt()
        try { closeCarrier() } catch (_: Exception) {}
    }
}
