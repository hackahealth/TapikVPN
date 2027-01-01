package com.tapik.vpn

import java.io.EOFException
import java.io.IOException
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectableChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Bounded classic DNS upstream transport. No VpnService/UI calls this class.
 * It opens fresh channels only after a validated packet transaction; the
 * production entry point accepts no alternate endpoint or port override.
 */
internal class DirectDnsTransport(private val binding: Binding) {
    interface Binding {
        /** Physical network identity from the owning service, not a user preference. */
        fun currentEpoch(): Long?
        /** These trusted platform calls must be prompt and never connect the socket. */
        fun protect(socket: DatagramSocket): Boolean
        fun protect(socket: Socket): Boolean
        fun bindPhysicalNetwork(socket: DatagramSocket, epoch: Long): Boolean
        fun bindPhysicalNetwork(socket: Socket, epoch: Long): Boolean
    }
    class Cancellation {
        private val cancelled = AtomicBoolean(false)
        fun cancel() { cancelled.set(true) }
        internal fun isCancelled() = cancelled.get()
    }
    data class Received(val dns: ByteArray, val source: InetSocketAddress, val viaTcp: Boolean)
    private class Cancelled : IOException()
    private class Changed : IOException()
    private class Expired : IOException()
    private class Guard(private val binding: Binding, private val epoch: Long, private val cancel: Cancellation,
                        timeoutMs: Int) {
        private val start = System.nanoTime()
        private val duration = timeoutMs * 1_000_000L
        fun remainingMs(): Long {
            if (cancel.isCancelled() || Thread.currentThread().isInterrupted) throw Cancelled()
            if (binding.currentEpoch() != epoch) throw Changed()
            val remaining = duration - (System.nanoTime() - start)
            if (remaining <= 0) throw Expired()
            return (remaining + 999_999L) / 1_000_000L
        }
    }

    /** Single-use production transaction; no caller-defined destination resolution or retry target. */
    fun run(engine: DirectDnsPacketEngine, tx: DirectDnsPacketEngine.Transaction,
            cancellation: Cancellation): DirectDnsPacketEngine.Output {
        if (tx.owner !== engine || !tx.claimTransport())
            return DirectDnsPacketEngine.Output.Failed(DirectDnsPacketEngine.Reason.TRANSACTION_CONSUMED, null)
        return try {
            val endpoint = InetSocketAddress(InetAddress.getByAddress(tx.contract.endpoint()), tx.contract.port)
            val result = exchange(endpoint, tx.upstreamDns(), tx.contract.epoch, tx.contract.deadlineMs, cancellation) {
                engine.inspectResponse(tx, it.dns, it.source.address.address, it.source.port) ==
                    DirectDnsPacketEngine.Reason.RESPONSE_TRUNCATED_TCP_REQUIRED
            }
            if (cancellation.isCancelled() || Thread.currentThread().isInterrupted) engine.cancelTransport(tx)
            else engine.response(tx, result.dns, result.source.address.address, result.source.port,
                tx.contract.epoch, safeEpoch())
        } catch (_: Cancelled) {
            engine.cancelTransport(tx)
        } catch (_: Changed) {
            engine.failedTransport(tx, -1)
        } catch (_: IOException) {
            if (cancellation.isCancelled() || Thread.currentThread().isInterrupted) engine.cancelTransport(tx)
            else engine.failedTransport(tx, safeEpoch())
        } catch (_: RuntimeException) {
            // SecurityException and platform binding failure never cause a fallback.
            if (cancellation.isCancelled() || Thread.currentThread().isInterrupted) engine.cancelTransport(tx)
            else engine.failedTransport(tx, safeEpoch())
        }
    }

    private fun safeEpoch(): Long = try { binding.currentEpoch() ?: -1 } catch (_: RuntimeException) { -1 }

    /**
     * Internal exchange core used by run() and synthetic local fixtures. The
     * fixture can use an ephemeral loopback port; run() ALWAYS constructs its
     * numeric endpoint from the immutable policy contract and uses port 53.
     * A single monotonic budget includes UDP, any validated TC TCP retry,
     * connect/write/read and preparation. Polling wakes at <=50 ms for
     * cancellation/epoch changes. No DNS lookup, pooling, proxy or fallback.
     */
    internal fun exchange(endpoint: InetSocketAddress, request: ByteArray, epoch: Long,
                          timeoutMs: Int, cancellation: Cancellation,
                          validTruncatedUdp: (Received) -> Boolean): Received {
        require(endpoint.address is Inet4Address && endpoint.port in 1..65535 && !endpoint.isUnresolved)
        require(timeoutMs in 1..3_000 && epoch > 0 && request.size in 12..512)
        val query = request.copyOf()
        val guard = Guard(binding, epoch, cancellation, timeoutMs)
        guard.remainingMs()
        val udp = udp(endpoint, query, epoch, guard)
        guard.remainingMs()
        // Additional independent TC check: never TCP-retry a non-TC or oversized packet,
        // even if a fixture/validator callback incorrectly authorizes it.
        val retry = udp.dns.size in 12..512 &&
            (udp.dns[2].toInt() and 2) != 0 && validTruncatedUdp(udp)
        guard.remainingMs()
        return if (retry) tcp(endpoint, query, epoch, guard) else udp
    }

    private fun await(channel: SelectableChannel, selector: Selector, operation: Int, guard: Guard) {
        val key = channel.keyFor(selector)
        if (key == null) channel.register(selector, operation) else key.interestOps(operation)
        val wait = minOf(50L, guard.remainingMs())
        selector.select(wait)
        selector.selectedKeys().clear()
        guard.remainingMs()
    }

    private fun udp(endpoint: InetSocketAddress, query: ByteArray, epoch: Long, guard: Guard): Received =
        DatagramChannel.open().use { channel ->
            channel.configureBlocking(false)
            val socket = channel.socket()
            guard.remainingMs()
            if (!binding.protect(socket) || channel.isConnected) throw IOException("DNS socket protection refused")
            guard.remainingMs()
            if (!binding.bindPhysicalNetwork(socket, epoch) || channel.isConnected) throw IOException("DNS network binding refused")
            guard.remainingMs()
            channel.connect(endpoint)
            if (channel.remoteAddress != endpoint) throw IOException("DNS endpoint mismatch")
            Selector.open().use { selector ->
                val out = ByteBuffer.wrap(query)
                while (out.hasRemaining()) {
                    guard.remainingMs()
                    val n = channel.write(out)
                    if (n != 0 && out.hasRemaining()) throw IOException("incomplete DNS datagram")
                    if (n == 0) await(channel, selector, SelectionKey.OP_WRITE, guard)
                }
                val input = ByteBuffer.allocate(513)
                var source = channel.receive(input)
                while (source == null) {
                    await(channel, selector, SelectionKey.OP_READ, guard)
                    source = channel.receive(input)
                }
                guard.remainingMs()
                if (source != endpoint) throw IOException("DNS response source mismatch")
                val bytes = input.array().copyOf(input.position())
                Received(bytes, source as InetSocketAddress, false)
            }
        }

    private fun tcp(endpoint: InetSocketAddress, query: ByteArray, epoch: Long, guard: Guard): Received =
        SocketChannel.open().use { channel ->
            channel.configureBlocking(false)
            val socket = channel.socket()
            guard.remainingMs()
            if (!binding.protect(socket) || channel.isConnected || channel.isConnectionPending)
                throw IOException("DNS socket protection refused")
            guard.remainingMs()
            if (!binding.bindPhysicalNetwork(socket, epoch) || channel.isConnected || channel.isConnectionPending)
                throw IOException("DNS network binding refused")
            guard.remainingMs()
            Selector.open().use { selector ->
                if (!channel.connect(endpoint)) {
                    while (!channel.finishConnect()) await(channel, selector, SelectionKey.OP_CONNECT, guard)
                }
                guard.remainingMs()
                val source = channel.remoteAddress
                if (source != endpoint) throw IOException("DNS endpoint mismatch")
                val frame = ByteBuffer.allocate(query.size + 2).putShort(query.size.toShort()).put(query)
                frame.flip()
                while (frame.hasRemaining()) {
                    guard.remainingMs()
                    if (channel.write(frame) == 0) await(channel, selector, SelectionKey.OP_WRITE, guard)
                }
                val header = ByteBuffer.allocate(2)
                readFull(channel, header, selector, guard)
                val length = header.getShort(0).toInt() and 65535
                // Downstream remains classic UDP: no unsafe truncation or oversized allocation.
                if (length !in 12..512) throw IOException("unsupported DNS TCP response length")
                val data = ByteBuffer.allocate(length)
                readFull(channel, data, selector, guard)
                guard.remainingMs()
                Received(data.array(), source as InetSocketAddress, true)
            }
        }

    private fun readFull(channel: SocketChannel, buffer: ByteBuffer, selector: Selector, guard: Guard) {
        while (buffer.hasRemaining()) {
            guard.remainingMs()
            val n = channel.read(buffer)
            if (n < 0) throw EOFException("incomplete DNS TCP frame")
            if (n == 0) await(channel, selector, SelectionKey.OP_READ, guard)
        }
    }
}
