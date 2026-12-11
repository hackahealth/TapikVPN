package com.tapik.vpn

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.LinkedBlockingQueue

/** A plain socket as a [BridgeStream] (raw TLS carrier, direct connections). */
class SocketStream(private val socket: Socket) : BridgeStream {
    private val input: InputStream = socket.getInputStream()
    private val output: OutputStream = socket.getOutputStream()
    private val buffer = ByteArray(32 * 1024)

    override fun readChunk(): ByteArray? {
        val n = try { input.read(buffer) } catch (_: IOException) { -1 }
        return if (n < 0) null else buffer.copyOf(n)
    }

    override fun readMessage(): ByteArray? = readChunk()

    override fun writeMessage(data: ByteArray, offset: Int, length: Int) {
        output.write(data, offset, length)
        output.flush()
    }

    override fun close() {
        try { socket.close() } catch (_: IOException) {}
    }
}

/** Reads exact byte counts from a chunked [BridgeStream]. */
class ChunkReader(private val stream: BridgeStream) {
    private var pending = ByteArray(0)
    private var pos = 0

    private fun fill(): Boolean {
        if (pos < pending.size) return true
        pending = stream.readChunk() ?: return false
        pos = 0
        return true
    }

    fun readFully(n: Int): ByteArray? {
        val out = ByteArray(n)
        var got = 0
        while (got < n) {
            if (!fill()) return null
            val take = minOf(n - got, pending.size - pos)
            System.arraycopy(pending, pos, out, got, take)
            pos += take
            got += take
        }
        return out
    }

    /** Whatever is buffered, else the next chunk. */
    fun readSome(): ByteArray? {
        if (!fill()) return null
        val out = pending.copyOfRange(pos, pending.size)
        pos = pending.size
        return out
    }
}

/**
 * Standard VLESS / Trojan client streams over a carrier (WebSocket or raw TLS), so the app can use a
 * Tapik bridge (or any compatible server) through these protocols. One carrier per TCP connection.
 */
class StandardTransport(
    val kind: String,
    secret: String,
    private val openCarrier: () -> BridgeStream,
    private val pool: ExecutorService,
) {
    private val uuid: ByteArray? = if (kind == "vless") uuidBytes(secret) else null
    private val trojanKey: ByteArray? = if (kind == "trojan") hex(sha224(secret.toByteArray(Charsets.UTF_8)))
        .toByteArray(Charsets.US_ASCII) else null

    fun openTcp(address: ByteArray): BridgeStream {
        val carrier = openCarrier()
        try {
            return if (kind == "vless") {
                carrier.writeMessage(vlessHeader(1, address))
                VlessStream(carrier)
            } else {
                carrier.writeMessage(trojanKey!! + CRLF + byteArrayOf(1) + address + CRLF)
                carrier
            }
        } catch (e: IOException) {
            carrier.close()
            throw e
        }
    }

    /** UDP association: messages are ADDRESS + DATA (SOCKS address form), like the Tapik protocol. */
    fun openUdp(): BridgeStream = if (kind == "vless") VlessUdp() else TrojanUdp(openCarrier())

    private fun vlessHeader(cmd: Int, address: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(0)
        out.write(uuid!!)
        out.write(0)
        out.write(cmd)
        out.write(vlessAddress(address))
        return out.toByteArray()
    }

    /** VLESS response header [version][addons length][addons] comes before the first data. */
    private class VlessStream(private val carrier: BridgeStream) : BridgeStream {
        private val reader = ChunkReader(carrier)
        @Volatile private var headerRead = false

        private fun skipHeader(): Boolean {
            if (headerRead) return true
            val head = reader.readFully(2) ?: return false
            val addons = head[1].toInt() and 0xFF
            if (addons > 0 && reader.readFully(addons) == null) return false
            headerRead = true
            return true
        }

        override fun readChunk(): ByteArray? {
            if (!skipHeader()) return null
            return reader.readSome()
        }

        override fun readMessage(): ByteArray? = readChunk()
        override fun writeMessage(data: ByteArray, offset: Int, length: Int) = carrier.writeMessage(data, offset, length)
        override fun close() = carrier.close()
    }

    /** VLESS UDP has one destination per stream: one stream per destination, merged into one association. */
    private inner class VlessUdp : BridgeStream {
        private val queue = LinkedBlockingQueue<ByteArray>()
        private val streams = ConcurrentHashMap<String, BridgeStream>()
        @Volatile private var closed = false

        override fun writeMessage(data: ByteArray, offset: Int, length: Int) {
            if (closed) throw IOException("closed")
            val message = data.copyOfRange(offset, offset + length)
            val addrLen = BridgeProtocol.addressLength(message, 0)
            if (addrLen <= 0) return
            val address = message.copyOfRange(0, addrLen)
            val key = address.joinToString(",")
            val stream = streams[key] ?: synchronized(streams) {
                streams[key] ?: openDestination(address).also { streams[key] = it }
            }
            val size = length - addrLen
            val frame = ByteArray(2 + size)
            frame[0] = (size shr 8).toByte()
            frame[1] = size.toByte()
            System.arraycopy(message, addrLen, frame, 2, size)
            try {
                stream.writeMessage(frame)
            } catch (e: IOException) {
                streams.remove(key)
                stream.close()
            }
        }

        private fun openDestination(address: ByteArray): BridgeStream {
            if (streams.size >= 64) streams.keys.firstOrNull()?.let { streams.remove(it)?.close() }
            val carrier = openCarrier()
            carrier.writeMessage(vlessHeader(2, address))
            pool.execute {
                val reader = ChunkReader(carrier)
                try {
                    val head = reader.readFully(2) ?: return@execute
                    val addons = head[1].toInt() and 0xFF
                    if (addons > 0) reader.readFully(addons) ?: return@execute
                    while (!closed) {
                        val len = reader.readFully(2) ?: break
                        val size = ((len[0].toInt() and 0xFF) shl 8) or (len[1].toInt() and 0xFF)
                        val data = reader.readFully(size) ?: break
                        queue.put(address + data)
                    }
                } catch (_: Exception) {
                } finally {
                    carrier.close()
                }
            }
            return carrier
        }

        override fun readMessage(): ByteArray? {
            if (closed) return null
            val message = try { queue.take() } catch (_: InterruptedException) { return null }
            return if (message.isEmpty()) null else message
        }

        override fun readChunk(): ByteArray? = readMessage()

        override fun close() {
            if (closed) return
            closed = true
            streams.values.forEach { it.close() }
            streams.clear()
            queue.offer(ByteArray(0))
        }
    }

    /** Trojan UDP: [ADDRESS][LENGTH u16][CRLF][DATA] per packet, any destination. */
    private inner class TrojanUdp(private val carrier: BridgeStream) : BridgeStream {
        private val reader = ChunkReader(carrier)

        init {
            carrier.writeMessage(trojanKey!! + CRLF + byteArrayOf(3, 1, 0, 0, 0, 0, 0, 0) + CRLF)
        }

        override fun writeMessage(data: ByteArray, offset: Int, length: Int) {
            val message = data.copyOfRange(offset, offset + length)
            val addrLen = BridgeProtocol.addressLength(message, 0)
            if (addrLen <= 0) return
            val size = length - addrLen
            val out = ByteArray(addrLen + 4 + size)
            System.arraycopy(message, 0, out, 0, addrLen)
            out[addrLen] = (size shr 8).toByte()
            out[addrLen + 1] = size.toByte()
            out[addrLen + 2] = 13
            out[addrLen + 3] = 10
            System.arraycopy(message, addrLen, out, addrLen + 4, size)
            carrier.writeMessage(out)
        }

        override fun readMessage(): ByteArray? {
            val atyp = reader.readFully(1) ?: return null
            val rest = when (atyp[0].toInt()) {
                1 -> reader.readFully(6)
                4 -> reader.readFully(18)
                3 -> {
                    val len = reader.readFully(1) ?: return null
                    val tail = reader.readFully((len[0].toInt() and 0xFF) + 2) ?: return null
                    len + tail
                }
                else -> return null
            } ?: return null
            val head = reader.readFully(4) ?: return null
            val size = ((head[0].toInt() and 0xFF) shl 8) or (head[1].toInt() and 0xFF)
            val data = reader.readFully(size) ?: return null
            return atyp + rest + data
        }

        override fun readChunk(): ByteArray? = readMessage()
        override fun close() = carrier.close()
    }

    companion object {
        private val CRLF = byteArrayOf(13, 10)
        private val NAMESPACE: UUID = UUID.fromString("6f0c1e4a-7d2b-4c39-9a51-2b8e3f6d9a10")

        /** Same default VLESS UUID as the bridge server: uuid5(NAMESPACE, "name:password"). */
        fun defaultUuid(username: String, password: String): String {
            val ns = java.nio.ByteBuffer.allocate(16)
                .putLong(NAMESPACE.mostSignificantBits).putLong(NAMESPACE.leastSignificantBits).array()
            val hash = MessageDigest.getInstance("SHA-1").digest(ns + "$username:$password".toByteArray(Charsets.UTF_8))
            hash[6] = ((hash[6].toInt() and 0x0F) or 0x50).toByte()
            hash[8] = ((hash[8].toInt() and 0x3F) or 0x80).toByte()
            val b = java.nio.ByteBuffer.wrap(hash, 0, 16)
            return UUID(b.long, b.long).toString()
        }

        fun uuidBytes(text: String): ByteArray {
            val uuid = try {
                UUID.fromString(text.trim())
            } catch (_: IllegalArgumentException) {
                throw BridgeException("invalid VLESS UUID")
            }
            return java.nio.ByteBuffer.allocate(16).putLong(uuid.mostSignificantBits).putLong(uuid.leastSignificantBits).array()
        }

        /** SOCKS address (ATYP ADDR PORT) to VLESS form (PORT ATYP ADDR; 1 IPv4, 2 domain, 3 IPv6). */
        fun vlessAddress(address: ByteArray): ByteArray {
            val n = address.size
            val out = ByteArray(n)
            out[0] = address[n - 2]
            out[1] = address[n - 1]
            out[2] = when (address[0].toInt()) { 1 -> 1; 3 -> 2; else -> 3 }.toByte()
            System.arraycopy(address, 1, out, 3, n - 3)
            return out
        }

        fun hex(data: ByteArray) = data.joinToString("") { "%02x".format(it) }

        fun sha224(data: ByteArray): ByteArray = try {
            MessageDigest.getInstance("SHA-224").digest(data)
        } catch (_: Exception) {
            Sha224.digest(data) // Android 5.0/5.1 have no SHA-224
        }
    }
}

/** SHA-224 (SHA-256 with other initial values, truncated), for devices without it. */
private object Sha224 {
    private val K = longArrayOf(
        0x428a2f98L, 0x71374491L, 0xb5c0fbcfL, 0xe9b5dba5L, 0x3956c25bL, 0x59f111f1L,
        0x923f82a4L, 0xab1c5ed5L, 0xd807aa98L, 0x12835b01L, 0x243185beL, 0x550c7dc3L,
        0x72be5d74L, 0x80deb1feL, 0x9bdc06a7L, 0xc19bf174L, 0xe49b69c1L, 0xefbe4786L,
        0x0fc19dc6L, 0x240ca1ccL, 0x2de92c6fL, 0x4a7484aaL, 0x5cb0a9dcL, 0x76f988daL,
        0x983e5152L, 0xa831c66dL, 0xb00327c8L, 0xbf597fc7L, 0xc6e00bf3L, 0xd5a79147L,
        0x06ca6351L, 0x14292967L, 0x27b70a85L, 0x2e1b2138L, 0x4d2c6dfcL, 0x53380d13L,
        0x650a7354L, 0x766a0abbL, 0x81c2c92eL, 0x92722c85L, 0xa2bfe8a1L, 0xa81a664bL,
        0xc24b8b70L, 0xc76c51a3L, 0xd192e819L, 0xd6990624L, 0xf40e3585L, 0x106aa070L,
        0x19a4c116L, 0x1e376c08L, 0x2748774cL, 0x34b0bcb5L, 0x391c0cb3L, 0x4ed8aa4aL,
        0x5b9cca4fL, 0x682e6ff3L, 0x748f82eeL, 0x78a5636fL, 0x84c87814L, 0x8cc70208L,
        0x90befffaL, 0xa4506cebL, 0xbef9a3f7L, 0xc67178f2L,
    ).map { it.toInt() }.toIntArray()

    fun digest(message: ByteArray): ByteArray {
        val h = longArrayOf(
            0xc1059ed8L, 0x367cd507L, 0x3070dd17L, 0xf70e5939L, 0xffc00b31L, 0x68581511L,
            0x64f98fa7L, 0xbefa4fa4L,
        ).map { it.toInt() }.toIntArray()
        val bitLen = message.size.toLong() * 8
        val padded = ByteArray(((message.size + 9 + 63) / 64) * 64)
        System.arraycopy(message, 0, padded, 0, message.size)
        padded[message.size] = 0x80.toByte()
        for (i in 0 until 8) padded[padded.size - 1 - i] = (bitLen ushr (8 * i)).toByte()
        val w = IntArray(64)
        for (block in padded.indices step 64) {
            for (i in 0 until 16) {
                val j = block + i * 4
                w[i] = ((padded[j].toInt() and 0xFF) shl 24) or ((padded[j + 1].toInt() and 0xFF) shl 16) or
                    ((padded[j + 2].toInt() and 0xFF) shl 8) or (padded[j + 3].toInt() and 0xFF)
            }
            for (i in 16 until 64) {
                val s0 = Integer.rotateRight(w[i - 15], 7) xor Integer.rotateRight(w[i - 15], 18) xor (w[i - 15] ushr 3)
                val s1 = Integer.rotateRight(w[i - 2], 17) xor Integer.rotateRight(w[i - 2], 19) xor (w[i - 2] ushr 10)
                w[i] = w[i - 16] + s0 + w[i - 7] + s1
            }
            var a = h[0]; var b = h[1]; var c = h[2]; var d = h[3]
            var e = h[4]; var f = h[5]; var g = h[6]; var hh = h[7]
            for (i in 0 until 64) {
                val s1 = Integer.rotateRight(e, 6) xor Integer.rotateRight(e, 11) xor Integer.rotateRight(e, 25)
                val ch = (e and f) xor (e.inv() and g)
                val t1 = hh + s1 + ch + K[i] + w[i]
                val s0 = Integer.rotateRight(a, 2) xor Integer.rotateRight(a, 13) xor Integer.rotateRight(a, 22)
                val maj = (a and b) xor (a and c) xor (b and c)
                val t2 = s0 + maj
                hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2
            }
            h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh
        }
        val out = ByteArray(28)
        for (i in 0 until 7) for (j in 0 until 4) out[i * 4 + j] = (h[i] ushr (24 - 8 * j)).toByte()
        return out
    }
}

/** Direct (outside the tunnel) TCP connection for the selected-services mode. */
object Direct {
    fun resolve(address: ByteArray): Pair<List<InetAddress>, Int> {
        val n = address.size
        val port = ((address[n - 2].toInt() and 0xFF) shl 8) or (address[n - 1].toInt() and 0xFF)
        val hosts = when (address[0].toInt()) {
            1 -> listOf(InetAddress.getByAddress(address.copyOfRange(1, 5)))
            4 -> listOf(InetAddress.getByAddress(address.copyOfRange(1, 17)))
            else -> InetAddress.getAllByName(String(address, 2, address[1].toInt() and 0xFF, Charsets.US_ASCII)).toList()
        }
        return hosts to port
    }

    fun tcp(address: ByteArray, protect: (Socket) -> Boolean): BridgeStream {
        val (hosts, port) = try { resolve(address) } catch (e: IOException) { throw BridgeException("cannot resolve: ${e.message}", 4) }
        var last: IOException? = null
        for (host in hosts.take(4)) {
            val socket = Socket()
            protect(socket)
            try {
                socket.tcpNoDelay = true
                socket.connect(InetSocketAddress(host, port), 10_000)
                return SocketStream(socket)
            } catch (e: IOException) {
                socket.close()
                last = e
            }
        }
        throw BridgeException("direct connection failed: ${last?.message}", 3)
    }

    fun socksAddress(address: InetAddress, port: Int): ByteArray {
        val ip = address.address
        return byteArrayOf(if (ip.size == 4) 1 else 4) + ip + byteArrayOf((port shr 8).toByte(), port.toByte())
    }
}

/**
 * UDP association for the selected-services mode: each datagram goes through the tunnel
 * (when its destination is a selected service) or directly; answers from both are merged.
 */
class SplitUdp(
    private val router: Services.Router,
    private val tunnel: () -> BridgeStream,
    private val protectUdp: (DatagramSocket) -> Boolean,
    private val blockQuic: Boolean,
    private val pool: ExecutorService,
) : BridgeStream {
    private val queue = LinkedBlockingQueue<ByteArray>()
    @Volatile private var closed = false
    private var tunnelStream: BridgeStream? = null
    private var direct: DatagramSocket? = null
    private val resolved = ConcurrentHashMap<String, InetAddress>()

    private fun tunnelStream(): BridgeStream = synchronized(this) {
        tunnelStream ?: tunnel().also { stream ->
            tunnelStream = stream
            pool.execute {
                try {
                    while (!closed) queue.put(stream.readMessage() ?: break)
                } catch (_: Exception) {
                }
            }
        }
    }

    private fun direct(): DatagramSocket = synchronized(this) {
        direct ?: DatagramSocket().also { socket ->
            protectUdp(socket)
            direct = socket
            pool.execute {
                val buffer = ByteArray(65535)
                try {
                    while (!closed) {
                        val packet = DatagramPacket(buffer, buffer.size)
                        socket.receive(packet)
                        queue.put(Direct.socksAddress(packet.address, packet.port) + buffer.copyOfRange(0, packet.length))
                    }
                } catch (_: Exception) {
                }
            }
        }
    }

    override fun writeMessage(data: ByteArray, offset: Int, length: Int) {
        if (closed) throw IOException("closed")
        val message = data.copyOfRange(offset, offset + length)
        val addrLen = BridgeProtocol.addressLength(message, 0)
        if (addrLen <= 0) return
        val address = message.copyOfRange(0, addrLen)
        if (router.matches(address)) {
            val port = ((address[addrLen - 2].toInt() and 0xFF) shl 8) or (address[addrLen - 1].toInt() and 0xFF)
            if (blockQuic && port == 443) return
            tunnelStream().writeMessage(message)
            return
        }
        val n = address.size
        val port = ((address[n - 2].toInt() and 0xFF) shl 8) or (address[n - 1].toInt() and 0xFF)
        val host = when (address[0].toInt()) {
            1 -> InetAddress.getByAddress(address.copyOfRange(1, 5))
            4 -> InetAddress.getByAddress(address.copyOfRange(1, 17))
            else -> {
                val name = String(address, 2, address[1].toInt() and 0xFF, Charsets.US_ASCII)
                resolved.getOrPut(name) { InetAddress.getByName(name) }
            }
        }
        direct().send(DatagramPacket(message, addrLen, length - addrLen, host, port))
    }

    override fun readMessage(): ByteArray? {
        if (closed) return null
        val message = try { queue.take() } catch (_: InterruptedException) { return null }
        return if (message.isEmpty()) null else message
    }

    override fun readChunk(): ByteArray? = readMessage()

    override fun close() {
        if (closed) return
        closed = true
        synchronized(this) {
            tunnelStream?.close()
            direct?.close()
        }
        queue.offer(ByteArray(0))
    }
}
