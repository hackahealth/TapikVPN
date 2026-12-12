package com.tapik.vpn

import java.io.IOException
import java.io.InterruptedIOException
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * One long-lived bridge WebSocket carrying every connection (same wire format as
 * tapik_bridge/mux.py): frames TYPE(1) STREAM_ID(4) PAYLOAD, credit-based flow control.
 */
class MuxSession(private val ws: WebSocketConnection, private val log: (String) -> Unit) {
    @Volatile var closed = false
        private set
    @Volatile private var lastRx = System.currentTimeMillis()
    @Volatile private var lastTx = System.currentTimeMillis()
    @Volatile private var keepaliveSentAt = 0L
    /** Round trip of the last keepalive, ms; -1 before the first answer. */
    @Volatile var rttMs = -1L
        private set
    private val streams = ConcurrentHashMap<Int, MuxStream>()
    private val nextSid = AtomicInteger(1)

    fun send(kind: Int, sid: Int, payload: ByteArray = EMPTY, offset: Int = 0, length: Int = payload.size) {
        if (closed) throw IOException("bridge connection closed")
        val frame = ByteArray(5 + length)
        frame[0] = kind.toByte()
        frame[1] = (sid ushr 24).toByte(); frame[2] = (sid ushr 16).toByte()
        frame[3] = (sid ushr 8).toByte(); frame[4] = sid.toByte()
        System.arraycopy(payload, offset, frame, 5, length)
        try {
            ws.writeMessage(frame)
            lastTx = System.currentTimeMillis()
        } catch (e: IOException) {
            shutdown()
            throw IOException("bridge connection lost: ${e.message}")
        }
    }

    /** Reader loop; run on its own thread. */
    fun readLoop() {
        try {
            while (true) {
                val message = ws.readMessage() ?: break
                lastRx = System.currentTimeMillis()
                if (message.size < 5) continue
                val kind = message[0].toInt() and 0xFF
                val sid = ByteBuffer.wrap(message, 1, 4).int
                val payload = message.copyOfRange(5, message.size)
                val stream = streams[sid]
                when (kind) {
                    DATA -> stream?.feed(payload)
                    WINDOW -> if (stream != null && payload.size == 4) stream.grant(ByteBuffer.wrap(payload).int)
                    CLOSE -> streams.remove(sid)?.remoteClosed()
                    REPLY -> stream?.setReply(if (payload.isNotEmpty()) payload[0].toInt() and 0xFF else BridgeProtocol.ST_BAD_REQUEST)
                    KEEPALIVE -> if (keepaliveSentAt != 0L) {
                        rttMs = System.currentTimeMillis() - keepaliveSentAt
                        keepaliveSentAt = 0L
                    }
                }
            }
        } catch (_: IOException) {
        } finally {
            shutdown()
        }
    }

    /**
     * Keepalive loop; run on its own thread. Closes the session when the bridge stops answering.
     * Every keepalive wakes the phone's mobile radio (it then stays on high power for ~10 s), so one is
     * sent only when the connection has been quiet in both directions: every 30 s with the screen on,
     * every 100 s with the screen off (below the server's 120 s idle limit, and the usual NAT timeouts).
     */
    fun keepaliveLoop() {
        keepaliveSentAt = System.currentTimeMillis()
        try { send(KEEPALIVE, 0) } catch (_: IOException) { return }   // first latency measurement right away
        while (!closed) {
            val interval = if (VpnState.screenOn) KEEPALIVE_MS else KEEPALIVE_SCREEN_OFF_MS
            val now = System.currentTimeMillis()
            val sent = keepaliveSentAt
            val wait = if (sent != 0L) (sent + ANSWER_TIMEOUT_MS + 500 - now).coerceIn(1_000L, ANSWER_TIMEOUT_MS + 500)
                else (minOf(lastRx, lastTx) + interval - now).coerceIn(1_000L, interval)
            try { Thread.sleep(wait) } catch (_: InterruptedException) { return }
            if (closed) return
            val t = System.currentTimeMillis()
            val pending = keepaliveSentAt != 0L
            if (pending && t - keepaliveSentAt > ANSWER_TIMEOUT_MS && t - lastRx > ANSWER_TIMEOUT_MS) {
                log("No answer from the bridge for ${(t - lastRx) / 1000} s; reconnecting...")
                shutdown()
                return
            }
            if (t - lastRx < interval && t - lastTx < interval) continue   // traffic flows: no keepalive needed
            if (!pending) keepaliveSentAt = t
            try { send(KEEPALIVE, 0) } catch (_: IOException) { return }
        }
    }

    fun shutdown() {
        if (closed) return
        closed = true
        for (stream in streams.values) stream.remoteClosed()
        streams.clear()
        ws.close()
    }

    internal fun forget(sid: Int) {
        streams.remove(sid)
    }

    /** Opens a TCP stream (address = SOCKS ADDRESS) or a UDP association. */
    fun open(udp: Boolean, address: ByteArray, timeoutMs: Long): MuxStream {
        if (closed) throw IOException("bridge connection closed")
        val sid = nextSid.getAndAdd(2)
        val stream = MuxStream(this, sid, udp)
        streams[sid] = stream
        try {
            send(if (udp) SYN_UDP else SYN, sid, address)
        } catch (e: IOException) {
            stream.close()
            throw e
        }
        val status = stream.awaitReply(timeoutMs)
        when {
            status == null && (closed || stream.isClosed) -> { stream.close(); throw IOException("bridge connection lost") }
            status == null -> { stream.close(); throw BridgeException("bridge did not answer the request") }
            status != BridgeProtocol.ST_OK -> {
                stream.markCloseSent()
                stream.close()
                throw BridgeException(BridgeProtocol.STATUS_TEXT[status] ?: "error $status", status)
            }
        }
        return stream
    }

    companion object {
        const val SYN = 1
        const val SYN_UDP = 2
        const val REPLY = 3
        const val DATA = 4
        const val CLOSE = 5
        const val WINDOW = 6
        const val KEEPALIVE = 7
        const val WINDOW_SIZE = 512 * 1024
        const val WINDOW_STEP = 64 * 1024
        const val CHUNK = 16 * 1024
        const val KEEPALIVE_MS = 30_000L
        const val KEEPALIVE_SCREEN_OFF_MS = 100_000L
        /** A keepalive not answered (and nothing else received) within this time = connection dead. */
        const val ANSWER_TIMEOUT_MS = 20_000L
        private const val UDP_QUEUE = 512
        val EMPTY = ByteArray(0)
        internal val EOF = ByteArray(0)
        internal fun udpQueueFull(size: Int) = size >= UDP_QUEUE
    }
}

class MuxStream internal constructor(
    private val session: MuxSession,
    private val sid: Int,
    private val udp: Boolean,
) : BridgeStream {
    private val inbox = LinkedBlockingQueue<ByteArray>()
    private val lock = Object()
    private var credit = MuxSession.WINDOW_SIZE
    private var unacked = 0
    @Volatile private var closed = false
    @Volatile private var closeSent = false
    @Volatile private var replyStatus: Int? = null
    private val replyLatch = CountDownLatch(1)

    val isClosed get() = closed

    internal fun feed(data: ByteArray) {
        if (closed) return
        if (udp && MuxSession.udpQueueFull(inbox.size)) return
        inbox.offer(data)
    }

    internal fun grant(n: Int) = synchronized(lock) {
        credit += n
        lock.notifyAll()
    }

    internal fun setReply(status: Int) {
        replyStatus = status
        replyLatch.countDown()
    }

    internal fun remoteClosed() {
        closeSent = true
        if (!closed) {
            closed = true
            inbox.offer(MuxSession.EOF)
        }
        synchronized(lock) { lock.notifyAll() }
        replyLatch.countDown()
    }

    internal fun markCloseSent() {
        closeSent = true
    }

    internal fun awaitReply(timeoutMs: Long): Int? {
        try {
            replyLatch.await(timeoutMs, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            throw InterruptedIOException()
        }
        return replyStatus
    }

    override fun readChunk(): ByteArray? {
        if (closed && inbox.isEmpty()) return null
        val data = try { inbox.take() } catch (_: InterruptedException) { throw InterruptedIOException() }
        if (data === MuxSession.EOF) {
            inbox.offer(MuxSession.EOF)
            return null
        }
        if (!udp) {
            unacked += data.size
            if (unacked >= MuxSession.WINDOW_STEP) {
                val n = unacked
                unacked = 0
                try {
                    session.send(MuxSession.WINDOW, sid, ByteBuffer.allocate(4).putInt(n).array())
                } catch (_: IOException) {
                }
            }
        }
        return data
    }

    override fun readMessage(): ByteArray? = readChunk()

    override fun writeMessage(data: ByteArray, offset: Int, length: Int) {
        if (udp) {
            if (closed || session.closed) throw IOException("bridge stream closed")
            session.send(MuxSession.DATA, sid, data, offset, length)
            return
        }
        var off = offset
        var remaining = length
        while (remaining > 0) {
            val n = synchronized(lock) {
                while (credit <= 0 && !closed && !session.closed) {
                    try { lock.wait(1000) } catch (_: InterruptedException) { throw InterruptedIOException() }
                }
                if (closed || session.closed) throw IOException("bridge stream closed")
                val k = minOf(remaining, MuxSession.CHUNK, credit)
                credit -= k
                k
            }
            session.send(MuxSession.DATA, sid, data, off, n)
            off += n
            remaining -= n
        }
    }

    override fun close() {
        if (!closeSent) {
            closeSent = true
            try { session.send(MuxSession.CLOSE, sid) } catch (_: IOException) {}
        }
        if (!closed) {
            closed = true
            inbox.offer(MuxSession.EOF)
        }
        synchronized(lock) { lock.notifyAll() }
        session.forget(sid)
    }
}
