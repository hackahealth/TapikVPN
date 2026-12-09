package com.tapik.vpn

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Same wire format as tapik_bridge/protocol.py (see that file for the full description). */
object BridgeProtocol {
    const val AUTH_VERSION = 2
    val AUTH_LABEL = "TPKB2".toByteArray()
    const val AUTH_COOKIE = "sid"
    const val USER_AGENT =
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
    private const val WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    const val CMD_CONNECT = 1
    const val CMD_PING = 2
    const val CMD_UDP = 3
    const val CMD_UPDATE = 4
    const val CMD_MUX = 5
    const val ST_BAD_REQUEST = 4

    const val ST_OK = 0
    val STATUS_TEXT = mapOf(
        2 to "destination not allowed by the bridge server",
        3 to "bridge server could not reach the destination",
        4 to "bad request",
        5 to "account is disabled",
        6 to "account has expired",
        7 to "traffic quota is used up",
        8 to "too many simultaneous connections for this account",
    )

    /** "1.2.3" -> [1, 2, 3]; stops at the first non-numeric part. */
    fun parseVersion(text: String?): List<Int> {
        val parts = mutableListOf<Int>()
        for (piece in (text ?: "").trim().trimStart('v', 'V').split('.')) {
            val digits = piece.takeWhile { it.isDigit() }
            if (digits.isEmpty()) break
            parts += digits.toInt()
        }
        return parts
    }

    fun compareVersions(a: List<Int>, b: List<Int>): Int {
        for (i in 0 until maxOf(a.size, b.size)) {
            val d = (a.getOrNull(i) ?: 0) - (b.getOrNull(i) ?: 0)
            if (d != 0) return d
        }
        return 0
    }

    private val random = SecureRandom()

    fun randomBytes(n: Int) = ByteArray(n).also { random.nextBytes(it) }

    fun makeToken(username: String, password: String): String {
        val user = username.toByteArray(Charsets.UTF_8)
        require(user.isNotEmpty() && user.size < 256) { "username must be 1-255 bytes" }
        val body = ByteBuffer.allocate(1 + 8 + 16 + 1 + user.size)
            .put(AUTH_VERSION.toByte())
            .putLong(System.currentTimeMillis() / 1000)
            .put(randomBytes(16))
            .put(user.size.toByte())
            .put(user)
            .array()
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(password.toByteArray(Charsets.UTF_8), "HmacSHA256"))
        mac.update(AUTH_LABEL)
        val digest = mac.doFinal(body)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(body + digest)
    }

    fun wsAccept(key: String): String {
        val sha1 = MessageDigest.getInstance("SHA-1").digest((key + WS_GUID).toByteArray(Charsets.US_ASCII))
        return Base64.getEncoder().encodeToString(sha1)
    }

    fun fingerprint(der: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(der).joinToString(":") { "%02X".format(it) }

    private val ipv4 = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")

    fun isIpLiteral(host: String) = ipv4.matches(host) || host.contains(':')

    /** SOCKS5-style ATYP + ADDR + PORT. */
    fun encodeAddress(host: String, port: Int): ByteArray {
        val out = ByteArrayOutputStream()
        if (isIpLiteral(host)) {
            val raw = InetAddress.getByName(host).address // literal: no DNS lookup
            out.write(if (raw.size == 4) 1 else 4)
            out.write(raw)
        } else {
            val name = host.toByteArray(Charsets.US_ASCII)
            require(name.isNotEmpty() && name.size < 256) { "invalid host name" }
            out.write(3)
            out.write(name.size)
            out.write(name)
        }
        out.write(port shr 8 and 0xFF)
        out.write(port and 0xFF)
        return out.toByteArray()
    }

    /** Length of the ADDRESS that starts at [offset], or -1 if malformed. */
    fun addressLength(data: ByteArray, offset: Int, length: Int = data.size): Int {
        if (offset >= length) return -1
        val total = when (data[offset].toInt()) {
            1 -> 1 + 4 + 2
            4 -> 1 + 16 + 2
            3 -> if (offset + 1 < length) 1 + 1 + (data[offset + 1].toInt() and 0xFF) + 2 else return -1
            else -> return -1
        }
        return if (offset + total <= length) total else -1
    }

    /** Reads a SOCKS5 address (after the ATYP byte has not yet been read). */
    fun readSocksAddress(input: InputStream): ByteArray {
        val atyp = readByte(input)
        val rest = when (atyp) {
            1 -> readFully(input, 6)
            4 -> readFully(input, 18)
            3 -> {
                val len = readByte(input)
                byteArrayOf(len.toByte()) + readFully(input, len + 2)
            }
            else -> throw IOException("unsupported address type $atyp")
        }
        return byteArrayOf(atyp.toByte()) + rest
    }

    fun describeAddress(address: ByteArray): String {
        val port = ((address[address.size - 2].toInt() and 0xFF) shl 8) or (address[address.size - 1].toInt() and 0xFF)
        val host = when (address[0].toInt()) {
            3 -> String(address, 2, address[1].toInt() and 0xFF, Charsets.US_ASCII)
            else -> InetAddress.getByAddress(address.copyOfRange(1, address.size - 2)).hostAddress
        }
        return "$host:$port"
    }

    fun readByte(input: InputStream): Int {
        val b = input.read()
        if (b < 0) throw EOFException()
        return b
    }

    fun readFully(input: InputStream, n: Int): ByteArray {
        val buf = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = input.read(buf, off, n - off)
            if (r < 0) throw EOFException()
            off += r
        }
        return buf
    }
}

class BridgeException(message: String, val status: Int? = null) : IOException(message)

/** A proxied connection: a WebSocket of its own (old servers) or a stream inside the shared mux session. */
interface BridgeStream {
    /** Stream mode: next chunk, or null at the end. */
    fun readChunk(): ByteArray?
    /** Message mode (UDP): one datagram, or null at the end. */
    fun readMessage(): ByteArray?
    fun writeMessage(data: ByteArray, offset: Int = 0, length: Int = data.size)
    fun close()
}

/** Minimal RFC 6455 client: masked binary frames, answers pings. */
class WebSocketConnection(
    private val socket: Socket,
    private val input: BufferedInputStream,
    private val output: OutputStream,
) : BridgeStream {
    @Volatile private var closed = false

    private class Frame(val fin: Boolean, val payload: ByteArray)

    private fun nextDataFrame(): Frame? {
        while (true) {
            val b0 = input.read()
            if (b0 < 0) return null
            val b1 = BridgeProtocol.readByte(input)
            val opcode = b0 and 0x0F
            var length = (b1 and 0x7F).toLong()
            if (length == 126L) {
                val ext = BridgeProtocol.readFully(input, 2)
                length = (((ext[0].toInt() and 0xFF) shl 8) or (ext[1].toInt() and 0xFF)).toLong()
            } else if (length == 127L) {
                length = ByteBuffer.wrap(BridgeProtocol.readFully(input, 8)).long
            }
            if (length > MAX_FRAME) throw BridgeException("WebSocket frame too large")
            val key = if (b1 and 0x80 != 0) BridgeProtocol.readFully(input, 4) else null
            val payload = BridgeProtocol.readFully(input, length.toInt())
            if (key != null) for (i in payload.indices) payload[i] = (payload[i].toInt() xor key[i and 3].toInt()).toByte()
            when (opcode) {
                0x8 -> { close(); return null }
                0x9 -> { send(0xA, payload, 0, minOf(payload.size, 125)); continue }
                0xA -> continue
                0x0, 0x1, 0x2 -> return Frame(b0 and 0x80 != 0, payload)
                else -> throw BridgeException("unexpected WebSocket opcode $opcode")
            }
        }
    }

    /** Stream mode: next non-empty chunk, or null when closed. */
    override fun readChunk(): ByteArray? {
        while (true) {
            val frame = nextDataFrame() ?: return null
            if (frame.payload.isNotEmpty()) return frame.payload
        }
    }

    /** Message mode: one complete message, or null when closed. */
    override fun readMessage(): ByteArray? {
        val first = nextDataFrame() ?: return null
        if (first.fin) return first.payload
        val out = ByteArrayOutputStream()
        out.write(first.payload)
        while (true) {
            val frame = nextDataFrame() ?: return null
            out.write(frame.payload)
            if (out.size() > MAX_FRAME) throw BridgeException("WebSocket message too large")
            if (frame.fin) return out.toByteArray()
        }
    }

    override fun writeMessage(data: ByteArray, offset: Int, length: Int) = send(0x2, data, offset, length)

    @Synchronized
    private fun send(opcode: Int, data: ByteArray, offset: Int, length: Int) {
        val header = ByteArrayOutputStream(14)
        header.write(0x80 or opcode)
        when {
            length < 126 -> header.write(0x80 or length)
            length < 65536 -> { header.write(0x80 or 126); header.write(length shr 8); header.write(length and 0xFF) }
            else -> { header.write(0x80 or 127); header.write(ByteBuffer.allocate(8).putLong(length.toLong()).array()) }
        }
        val key = BridgeProtocol.randomBytes(4)
        header.write(key)
        val frame = ByteArray(header.size() + length)
        val head = header.toByteArray()
        System.arraycopy(head, 0, frame, 0, head.size)
        for (i in 0 until length) frame[head.size + i] = (data[offset + i].toInt() xor key[i and 3].toInt()).toByte()
        output.write(frame)
        output.flush()
    }

    override fun close() {
        if (closed) return
        closed = true
        try { send(0x8, byteArrayOf(0x03, 0xE8.toByte()), 0, 2) } catch (_: Exception) {}
        try { socket.close() } catch (_: Exception) {}
    }

    companion object {
        const val MAX_FRAME = 1 shl 20
    }
}
