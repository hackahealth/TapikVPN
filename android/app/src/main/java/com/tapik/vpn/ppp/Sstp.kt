package com.tapik.vpn.ppp

import java.io.DataInputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.UUID
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * SSTP client (MS-SSTP): PPP inside an HTTPS connection, with crypto binding.
 * [certPin] is an SHA-256 fingerprint (hex, colons allowed); "*" accepts any certificate; empty = normal verification.
 */
class SstpTunnel(
    private val host: String,
    private val port: Int,
    username: String,
    password: String,
    private val certPin: String,
    private val protector: Protector,
    log: (String) -> Unit,
) : PppTunnel(username, password, log) {
    override val name = "SSTP"
    @Volatile private var socket: SSLSocket? = null
    @Volatile private var rawSocket: Socket? = null
    private var out: OutputStream? = null
    private var certDer = ByteArray(0)
    private var nonce = ByteArray(32)
    private var hashMask = 0
    @Volatile private var connectedSent = false

    companion object {
        private const val CALL_CONNECT_REQUEST = 1
        private const val CALL_CONNECT_ACK = 2
        private const val CALL_CONNECT_NAK = 3
        private const val CALL_CONNECTED = 4
        private const val CALL_ABORT = 5
        private const val CALL_DISCONNECT = 6
        private const val CALL_DISCONNECT_ACK = 7
        private const val ECHO_REQUEST = 8
        private const val ECHO_RESPONSE = 9

        fun fingerprint(der: ByteArray) = MessageDigest.getInstance("SHA-256").digest(der).joinToString(":") { "%02X".format(it) }
    }

    override fun open() {
        val raw = Socket()
        rawSocket = raw
        protector.protect(raw)
        raw.tcpNoDelay = true
        raw.connect(InetSocketAddress(host, port), 15_000)
        val pin = certPin.replace(":", "").replace(" ", "").uppercase()
        val ctx = SSLContext.getInstance("TLS")
        if (pin.isNotEmpty()) {
            val trustAll = object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String?) {
                    if (pin == "*") return
                    val got = fingerprint(chain[0].encoded).replace(":", "")
                    if (got != pin) throw java.security.cert.CertificateException("certificate fingerprint mismatch (server has ${fingerprint(chain[0].encoded)})")
                }
                override fun getAcceptedIssuers() = arrayOf<X509Certificate>()
            }
            ctx.init(null, arrayOf<TrustManager>(trustAll), SecureRandom())
        } else ctx.init(null, null, null)
        val s = ctx.socketFactory.createSocket(raw, host, port, true) as SSLSocket
        val params = s.sslParameters
        if (pin.isEmpty()) params.endpointIdentificationAlgorithm = "HTTPS"
        if (!host.matches(Regex("[0-9.]+|.*:.*"))) params.serverNames = listOf(SNIHostName(host))
        s.sslParameters = params
        socket = s
        s.soTimeout = 20_000
        try {
            s.startHandshake()
        } catch (e: Exception) {
            try { s.close() } catch (_: Exception) {}
            throw PppException("TLS failed: ${e.message}" + if (pin.isEmpty()) " (for a self-signed server, set its certificate fingerprint or *)" else "")
        }
        certDer = s.session.peerCertificates[0].encoded
        log("SSTP: TLS ${s.session.protocol}, certificate ${fingerprint(certDer)}")
        val o = s.outputStream
        out = o
        val req = "SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n" +
            "Host: $host\r\nContent-Length: 18446744073709551615\r\n" +
            "SSTPCORRELATIONID: {${UUID.randomUUID().toString().uppercase()}}\r\n\r\n"
        o.write(req.toByteArray()); o.flush()
        val input = DataInputStream(s.inputStream.buffered(16384))
        val status = readLine(input)
        if (!status.startsWith("HTTP/1.1 200") && !status.startsWith("HTTP/1.0 200")) throw PppException("this server does not offer SSTP ($status)")
        while (readLine(input).isNotEmpty()) {}
        ppp.onAuthenticated = { sendConnected() }
        // Encapsulated protocol: PPP
        sendControl(CALL_CONNECT_REQUEST, listOf(attr(1, byteArrayOf(0, 1))))
        Thread({ reader(input) }, "sstp-reader").apply { isDaemon = true; start() }
    }

    private fun readLine(input: DataInputStream): String {
        val sb = StringBuilder()
        while (true) {
            val c = input.read()
            if (c < 0) throw PppException("the server closed the connection")
            if (c == '\n'.code) break
            if (c != '\r'.code) sb.append(c.toChar())
            if (sb.length > 8192) throw PppException("bad HTTP answer")
        }
        return sb.toString()
    }

    private fun attr(id: Int, value: ByteArray): ByteArray {
        val l = 4 + value.size
        return byteArrayOf(0, id.toByte(), (l ushr 8).toByte(), l.toByte()) + value
    }

    private fun controlPacket(type: Int, attrs: List<ByteArray>): ByteArray {
        val body = attrs.fold(ByteArray(0)) { a, b -> a + b }
        val l = 8 + body.size
        return byteArrayOf(0x10, 0x01, ((l ushr 8) and 0x0f).toByte(), l.toByte(),
            (type ushr 8).toByte(), type.toByte(), (attrs.size ushr 8).toByte(), attrs.size.toByte()) + body
    }

    private fun sendControl(type: Int, attrs: List<ByteArray>) = write(controlPacket(type, attrs))

    @Synchronized private fun write(b: ByteArray) {
        val o = out ?: return
        o.write(b); o.flush()
    }

    override fun sendFrame(frame: ByteArray) {
        val l = 4 + frame.size
        val pkt = ByteArray(l)
        pkt[0] = 0x10; pkt[1] = 0; pkt[2] = ((l ushr 8) and 0x0f).toByte(); pkt[3] = l.toByte()
        System.arraycopy(frame, 0, pkt, 4, frame.size)
        write(pkt)
    }

    /** Crypto binding (MS-SSTP 3.2.5.2). */
    private fun sendConnected() {
        if (connectedSent) return
        connectedSent = true
        val sha256 = hashMask and 2 != 0
        val alg = if (sha256) "HmacSHA256" else "HmacSHA1"
        val hashLen = if (sha256) 32 else 20
        val send = ppp.masterSendKey
        val recv = ppp.masterReceiveKey
        val hlak = if (send != null && recv != null) recv + send else ByteArray(32)
        val certHash = MessageDigest.getInstance(if (sha256) "SHA-256" else "SHA-1").digest(certDer).copyOf(32)
        val value = ByteArray(100)
        value[3] = (if (sha256) 2 else 1).toByte()
        nonce.copyInto(value, 4)
        certHash.copyInto(value, 36)
        val pkt = controlPacket(CALL_CONNECTED, listOf(attr(3, value)))
        val seed = "SSTP inner key".toByteArray() + byteArrayOf(hashLen.toByte(), 0, 1)
        val cmk = PppCrypto.hmac(alg, hlak, seed)
        val mac = PppCrypto.hmac(alg, cmk, pkt).copyOf(32)
        mac.copyInto(pkt, pkt.size - 32)
        write(pkt)
        log("SSTP: crypto binding sent (${if (sha256) "SHA-256" else "SHA-1"})")
    }

    private fun reader(input: DataInputStream) {
        val hdr = ByteArray(4)
        val buf = ByteArray(4096)
        try {
            while (!closed) {
                input.readFully(hdr)
                val len = ((hdr[2].toInt() and 0x0f) shl 8) or (hdr[3].toInt() and 0xff)
                if (len < 4) throw PppException("bad SSTP packet")
                input.readFully(buf, 0, len - 4)
                if (hdr[1].toInt() and 1 == 0) pppInput(buf, 0, len - 4) else control(buf, len - 4)
            }
        } catch (e: Exception) {
            if (!closed) fail(if (e is java.io.EOFException) "the server closed the connection" else (e.message ?: e.javaClass.simpleName))
        }
    }

    private fun control(b: ByteArray, len: Int) {
        if (len < 4) return
        val type = ((b[0].toInt() and 0xff) shl 8) or (b[1].toInt() and 0xff)
        when (type) {
            CALL_CONNECT_ACK -> {
                // attribute 4 (crypto binding request): reserved(3) hash mask(1) nonce(32)
                var i = 4
                while (i + 4 <= len) {
                    val id = b[i + 1].toInt() and 0xff
                    val l = ((b[i + 2].toInt() and 0x0f) shl 8) or (b[i + 3].toInt() and 0xff)
                    if (l < 4) break
                    if (id == 4 && l >= 40) { hashMask = b[i + 7].toInt() and 0xff; nonce = b.copyOfRange(i + 8, i + 40) }
                    i += l
                }
                socket?.soTimeout = 0
                log("SSTP: call accepted")
                startPpp()
            }
            CALL_CONNECT_NAK -> fail("the server refused the SSTP call")
            CALL_ABORT -> fail("the server aborted the SSTP call")
            CALL_DISCONNECT -> { try { sendControl(CALL_DISCONNECT_ACK, emptyList()) } catch (_: Exception) {}; fail("the server disconnected") }
            ECHO_REQUEST -> sendControl(ECHO_RESPONSE, emptyList())
        }
    }

    override fun closeCarrier() {
        try { if (connectedSent) sendControl(CALL_DISCONNECT, emptyList()) } catch (_: Exception) {}
        try { socket?.close() } catch (_: Exception) {}
        try { rawSocket?.close() } catch (_: Exception) {}
        socket = null
        rawSocket = null
    }
}
