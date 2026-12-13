package com.tapik.vpn.ppp

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetAddress
import java.security.SecureRandom

/**
 * A PPP client (RFC 1661) for SSTP, L2TP and PPTP: LCP, authentication (PAP, CHAP-MD5, MS-CHAPv2), IPCP with DNS,
 * optional MPPE encryption (CCP, RFC 3078) and IPv4 data. IPv6CP and other protocols are rejected.
 *
 * Frames handed to [send] and to [input] are full PPP frames with the FF 03 address/control prefix.
 */
class Ppp(
    private val username: String,
    private val password: String,
    private val log: (String) -> Unit,
    private val send: (ByteArray) -> Unit,
    /** PPTP: MPPE is needed; SSTP/L2TP: no PPP encryption (the transport encrypts). */
    private val mppe: Mppe.Mode = Mppe.Mode.OFF,
    private val mru: Int = 1400,
) {
    class Up(val address: InetAddress, val dns: List<InetAddress>, val mtu: Int)

    /** IPv4 packets from the server. */
    var onPacket: ((ByteArray, Int, Int) -> Unit)? = null
    var onUp: ((Up) -> Unit)? = null
    var onDown: ((String) -> Unit)? = null
    /** Called once authentication succeeded, before IPCP starts (SSTP sends its crypto binding here). */
    var onAuthenticated: (() -> Unit)? = null

    /** Set once MS-CHAPv2 succeeded: client-side send and receive master keys (SSTP crypto binding, MPPE). */
    var masterSendKey: ByteArray? = null; private set
    var masterReceiveKey: ByteArray? = null; private set

    private val random = SecureRandom()
    private val magic = random.nextInt()
    private var id = 1
    private var lcpOpenedLocal = false   // our Configure-Request was acked
    private var lcpOpenedPeer = false    // we acked the peer's
    private var authProto = 0
    private var authAlgo = 0
    private var authDone = false
    private var ipcpLocal = false
    private var ipcpPeer = false
    private var ccpLocal = false
    private var ccpPeer = false
    private var peerMru = 1500
    private var ourMru = mru
    private var address = byteArrayOf(0, 0, 0, 0)
    private var dns1 = byteArrayOf(0, 0, 0, 0)
    private var dns2 = byteArrayOf(0, 0, 0, 0)
    private var askDns2 = true
    private var mppeBits = 0
    private var mppeCtx: Mppe? = null
    @Volatile var up = false; private set
    @Volatile private var closed = false
    private var chapState: ChapState? = null
    private var lastRequest = 0L
    private var retries = 0

    private class ChapState(val id: Int, val authChallenge: ByteArray, val peerChallenge: ByteArray, val ntResponse: ByteArray)

    companion object {
        const val LCP = 0xC021; const val PAP = 0xC023; const val CHAP = 0xC223; const val IPCP = 0x8021
        const val CCP = 0x80FD; const val IPV4 = 0x0021; const val COMP = 0x00FD; const val IPV6CP = 0x8057; const val EAP = 0xC227
        const val CONF_REQ = 1; const val CONF_ACK = 2; const val CONF_NAK = 3; const val CONF_REJ = 4
        const val TERM_REQ = 5; const val TERM_ACK = 6; const val CODE_REJ = 7; const val PROTO_REJ = 8
        const val ECHO_REQ = 9; const val ECHO_REP = 10; const val DISCARD = 11
    }

    /** Log every control frame (for troubleshooting). */
    var trace = false

    private fun hexOf(b: ByteArray, off: Int, len: Int) = (off until off + minOf(len, 48)).joinToString("") { "%02x".format(b[it]) }

    @Volatile private var started = false

    fun start() {
        started = true
        sendLcpRequest()
    }

    // ------------------------------------------------------------------ output helpers
    private fun frame(proto: Int, body: ByteArray, off: Int = 0, len: Int = body.size): ByteArray {
        val out = ByteArray(4 + len)
        out[0] = 0xFF.toByte(); out[1] = 0x03
        out[2] = (proto ushr 8).toByte(); out[3] = proto.toByte()
        System.arraycopy(body, off, out, 4, len)
        if (trace && proto != IPV4 && proto != COMP) log("PPP > %04x %s".format(proto, hexOf(body, off, len)))
        return out
    }

    private fun control(proto: Int, code: Int, ident: Int, data: ByteArray) {
        val body = ByteArray(4 + data.size)
        body[0] = code.toByte(); body[1] = ident.toByte()
        body[2] = ((4 + data.size) ushr 8).toByte(); body[3] = (4 + data.size).toByte()
        data.copyInto(body, 4)
        send(frame(proto, body))
    }

    private fun option(type: Int, value: ByteArray) = byteArrayOf(type.toByte(), (2 + value.size).toByte()) + value
    private fun u16(v: Int) = byteArrayOf((v ushr 8).toByte(), v.toByte())
    private fun u32(v: Int) = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())

    private var lcpReqId = 0
    private var lcpSendMru = true
    private var lcpSendMagic = true
    private fun sendLcpRequest() {
        lcpReqId = id++ and 0xff
        lastRequest = System.currentTimeMillis()
        var opts = ByteArray(0)
        if (lcpSendMru) opts += option(1, u16(ourMru))
        if (lcpSendMagic) opts += option(5, u32(magic))
        control(LCP, CONF_REQ, lcpReqId, opts)
    }

    private var ipcpReqId = 0
    private fun sendIpcpRequest() {
        ipcpReqId = id++ and 0xff
        lastRequest = System.currentTimeMillis()
        var opts = option(3, address) + option(129, dns1)
        if (askDns2) opts += option(131, dns2)
        control(IPCP, CONF_REQ, ipcpReqId, opts)
    }

    private var ccpReqId = 0
    private fun sendCcpRequest() {
        ccpReqId = id++ and 0xff
        lastRequest = System.currentTimeMillis()
        val bits = if (mppeBits != 0) mppeBits else (Mppe.BIT_128 or (if (mppe == Mppe.Mode.STATELESS) Mppe.BIT_STATELESS else 0))
        control(CCP, CONF_REQ, ccpReqId, option(18, u32(bits)))
    }

    /** Resend an unanswered request (call every second or so). */
    fun tick() {
        if (closed || up || !started) return
        if (System.currentTimeMillis() - lastRequest < 3000) return
        if (++retries > 10) { close("no answer during PPP negotiation"); return }
        when {
            !lcpOpenedLocal -> sendLcpRequest()
            !authDone -> {}
            mppe != Mppe.Mode.OFF && !ccpLocal -> sendCcpRequest()
            !ipcpLocal -> sendIpcpRequest()
        }
    }

    fun echo() {
        if (!closed && lcpOpenedLocal && lcpOpenedPeer) control(LCP, ECHO_REQ, id++ and 0xff, u32(if (lcpSendMagic) magic else 0))
    }

    fun close(reason: String) {
        if (closed) return
        closed = true
        up = false
        try { control(LCP, TERM_REQ, id++ and 0xff, reason.toByteArray()) } catch (_: Exception) {}
        onDown?.invoke(reason)
    }

    // ------------------------------------------------------------------ data
    fun sendPacket(packet: ByteArray, off: Int, len: Int) {
        if (!up) return
        val ctx = mppeCtx
        if (ctx != null) {
            val plain = ByteArray(2 + len)
            plain[0] = 0x00; plain[1] = 0x21
            System.arraycopy(packet, off, plain, 2, len)
            send(frame(COMP, ctx.encrypt(plain)))
        } else {
            send(frame(IPV4, packet, off, len))
        }
    }

    // ------------------------------------------------------------------ input
    fun input(data: ByteArray, off0: Int = 0, len0: Int = data.size) {
        var off = off0
        var len = len0
        if (len >= 2 && data[off] == 0xFF.toByte() && data[off + 1] == 0x03.toByte()) { off += 2; len -= 2 }
        if (len < 1) return
        val proto: Int
        if (data[off].toInt() and 1 == 1) { proto = data[off].toInt() and 0xff; off += 1; len -= 1 }   // compressed protocol field
        else { if (len < 2) return; proto = ((data[off].toInt() and 0xff) shl 8) or (data[off + 1].toInt() and 0xff); off += 2; len -= 2 }
        if (trace && proto != IPV4 && proto != COMP) log("PPP < %04x %s".format(proto, hexOf(data, off, len)))
        when (proto) {
            IPV4 -> if (up) onPacket?.invoke(data, off, len)
            COMP -> {
                val ctx = mppeCtx ?: return
                val plain = ctx.decrypt(data, off, len) ?: return
                if (plain.size > 2 && plain[0] == 0x00.toByte() && plain[1] == 0x21.toByte() && up) onPacket?.invoke(plain, 2, plain.size - 2)
                else if (plain.isNotEmpty() && plain[0] == 0x21.toByte() && up) onPacket?.invoke(plain, 1, plain.size - 1)
            }
            LCP -> lcp(data, off, len)
            PAP -> pap(data, off, len)
            CHAP -> chap(data, off, len)
            IPCP -> ipcp(data, off, len)
            CCP -> ccp(data, off, len)
            else -> {
                // Protocol-Reject (IPv6CP, IPv6, CDP, BAP...): the rejected protocol and its data
                if (lcpOpenedLocal && lcpOpenedPeer) {
                    val rej = u16(proto) + data.copyOfRange(off, off + minOf(len, ourMru - 10))
                    control(LCP, PROTO_REJ, id++ and 0xff, rej)
                }
            }
        }
    }

    private class Packet(val code: Int, val id: Int, val data: ByteArray)
    private fun parse(data: ByteArray, off: Int, len: Int): Packet? {
        if (len < 4) return null
        val l = ((data[off + 2].toInt() and 0xff) shl 8) or (data[off + 3].toInt() and 0xff)
        if (l < 4 || l > len) return null
        return Packet(data[off].toInt() and 0xff, data[off + 1].toInt() and 0xff, data.copyOfRange(off + 4, off + l))
    }

    private class Opt(val type: Int, val value: ByteArray) {
        val raw: ByteArray get() = byteArrayOf(type.toByte(), (2 + value.size).toByte()) + value
    }
    private fun options(data: ByteArray): List<Opt> {
        val list = mutableListOf<Opt>()
        var i = 0
        while (i + 2 <= data.size) {
            val t = data[i].toInt() and 0xff
            val l = data[i + 1].toInt() and 0xff
            if (l < 2 || i + l > data.size) break
            list.add(Opt(t, data.copyOfRange(i + 2, i + l)))
            i += l
        }
        return list
    }
    private fun join(opts: List<Opt>): ByteArray {
        val out = ByteArrayOutputStream()
        opts.forEach { out.write(it.raw) }
        return out.toByteArray()
    }
    private fun be16(b: ByteArray, o: Int = 0) = ((b[o].toInt() and 0xff) shl 8) or (b[o + 1].toInt() and 0xff)
    private fun be32(b: ByteArray, o: Int = 0) = (be16(b, o) shl 16) or be16(b, o + 2)

    private fun lcp(data: ByteArray, off: Int, len: Int) {
        val p = parse(data, off, len) ?: return
        when (p.code) {
            CONF_REQ -> {
                val reject = mutableListOf<Opt>()
                val nak = mutableListOf<Opt>()
                var proto = 0; var algo = 0
                for (o in options(p.data)) {
                    when (o.type) {
                        1 -> peerMru = be16(o.value)                             // MRU
                        2 -> {}                                                  // ACCM (async only)
                        5 -> if (o.value.size == 4 && be32(o.value) == magic) nak.add(Opt(5, u32(random.nextInt())))
                        3 -> {                                                   // authentication protocol
                            val ap = if (o.value.size >= 2) be16(o.value) else 0
                            val a = if (o.value.size >= 3) o.value[2].toInt() and 0xff else 0
                            when {
                                ap == PAP -> { proto = PAP }
                                ap == CHAP && (a == 0x81 || a == 5) -> { proto = CHAP; algo = a }
                                else -> nak.add(Opt(3, u16(CHAP) + byteArrayOf(0x81.toByte())))
                            }
                        }
                        7, 8 -> reject.add(o)                                    // PFC, ACFC: keep full headers
                        else -> reject.add(o)
                    }
                }
                when {
                    reject.isNotEmpty() -> control(LCP, CONF_REJ, p.id, join(reject))
                    nak.isNotEmpty() -> control(LCP, CONF_NAK, p.id, join(nak))
                    else -> {
                        control(LCP, CONF_ACK, p.id, p.data)
                        authProto = proto; authAlgo = algo
                        lcpOpenedPeer = true
                        if (!lcpOpenedLocal) sendLcpRequest()
                        maybeAuth()
                    }
                }
            }
            CONF_ACK -> if (p.id == lcpReqId) { lcpOpenedLocal = true; retries = 0; maybeAuth() }
            CONF_NAK -> {
                for (o in options(p.data)) if (o.type == 1 && o.value.size == 2) ourMru = minOf(be16(o.value), mru)
                sendLcpRequest()
            }
            CONF_REJ -> {
                for (o in options(p.data)) when (o.type) {
                    1 -> { lcpSendMru = false; ourMru = 1500 }
                    5 -> lcpSendMagic = false
                }
                sendLcpRequest()
            }
            ECHO_REQ -> if (p.data.size >= 4) control(LCP, ECHO_REP, p.id, u32(if (lcpSendMagic) magic else 0) + p.data.copyOfRange(4, p.data.size))
            ECHO_REP, DISCARD -> {}
            TERM_REQ -> {
                control(LCP, TERM_ACK, p.id, ByteArray(0))
                closed = true; up = false
                onDown?.invoke("the server closed the PPP link" + if (p.data.isNotEmpty()) ": " + String(p.data) else "")
            }
            TERM_ACK -> {}
            PROTO_REJ -> {
                val rejected = if (p.data.size >= 2) be16(p.data) else 0
                if (rejected == CCP && mppe != Mppe.Mode.OFF) close("the server refused MPPE encryption")
            }
            CODE_REJ -> {}
        }
    }

    private fun maybeAuth() {
        if (!lcpOpenedLocal || !lcpOpenedPeer || authDone) return
        when (authProto) {
            0 -> authenticated()
            PAP -> {
                val u = username.toByteArray(); val pw = password.toByteArray()
                control(PAP, 1, id++ and 0xff, byteArrayOf(u.size.toByte()) + u + byteArrayOf(pw.size.toByte()) + pw)
                lastRequest = System.currentTimeMillis()
            }
            CHAP -> {} // wait for the challenge
        }
    }

    private fun pap(data: ByteArray, off: Int, len: Int) {
        val p = parse(data, off, len) ?: return
        when (p.code) {
            2 -> authenticated()
            3 -> close("authentication failed (PAP): wrong username or password")
        }
    }

    private fun chap(data: ByteArray, off: Int, len: Int) {
        val p = parse(data, off, len) ?: return
        when (p.code) {
            1 -> {   // Challenge: value-size, value, name
                val size = p.data[0].toInt() and 0xff
                val challenge = p.data.copyOfRange(1, 1 + size)
                val user = username.toByteArray()
                if (authAlgo == 5) {
                    val md = java.security.MessageDigest.getInstance("MD5")
                    md.update(p.id.toByte()); md.update(password.toByteArray()); md.update(challenge)
                    val r = md.digest()
                    control(CHAP, 2, p.id, byteArrayOf(r.size.toByte()) + r + user)
                } else {
                    val peer = ByteArray(16).also { random.nextBytes(it) }
                    val nt = PppCrypto.ntResponse(challenge, peer, username, password)
                    chapState = ChapState(p.id, challenge, peer, nt)
                    val value = peer + ByteArray(8) + nt + byteArrayOf(0)   // 49 bytes
                    control(CHAP, 2, p.id, byteArrayOf(49) + value + user)
                }
            }
            3 -> {   // Success
                val st = chapState
                if (authAlgo == 0x81 && st != null) {
                    val msg = String(p.data)
                    val expected = PppCrypto.authenticatorResponse(password, st.ntResponse, st.peerChallenge, st.authChallenge, username)
                    if (!msg.uppercase().contains(expected)) { close("the server did not prove it knows the password (MS-CHAPv2)"); return }
                    val (s, r) = PppCrypto.asymmetricStartKeys(PppCrypto.masterKey(password, st.ntResponse))
                    masterSendKey = s; masterReceiveKey = r
                }
                authenticated()
            }
            4 -> {
                val msg = String(p.data)
                close("authentication failed: wrong username or password" + (Regex("E=(\\d+)").find(msg)?.let { " (error ${it.groupValues[1]})" } ?: ""))
            }
        }
    }

    private fun authenticated() {
        if (authDone) return
        authDone = true
        retries = 0
        onAuthenticated?.invoke()
        log("PPP: authenticated" + when (authProto) { PAP -> " (PAP)"; CHAP -> if (authAlgo == 5) " (CHAP)" else " (MS-CHAPv2)"; else -> "" })
        if (mppe != Mppe.Mode.OFF) {
            if (masterSendKey == null) { close("MPPE needs MS-CHAPv2 authentication"); return }
            sendCcpRequest()
        }
        sendIpcpRequest()
    }

    private fun ccp(data: ByteArray, off: Int, len: Int) {
        val p = parse(data, off, len) ?: return
        when (p.code) {
            CONF_REQ -> {
                val opts = options(p.data)
                val mppeOpt = opts.firstOrNull { it.type == 18 && it.value.size == 4 }
                val other = opts.filter { it.type != 18 }
                if (other.isNotEmpty()) { control(CCP, CONF_REJ, p.id, join(other)); return }
                if (mppeOpt == null) { control(CCP, CONF_ACK, p.id, p.data); ccpPeer = true; maybeIpUp(); return }
                val bits = be32(mppeOpt.value)
                val want = Mppe.BIT_128 or (bits and Mppe.BIT_STATELESS)
                if (bits and Mppe.BIT_128 == 0 || bits != want) {
                    control(CCP, CONF_NAK, p.id, option(18, u32(want)))
                } else {
                    control(CCP, CONF_ACK, p.id, p.data)
                    mppeBits = bits
                    ccpPeer = true
                    if (!ccpLocal) sendCcpRequest()
                    maybeIpUp()
                }
            }
            CONF_ACK -> if (p.id == ccpReqId) {
                ccpLocal = true
                if (mppeBits == 0) mppeBits = be32(options(p.data).first { it.type == 18 }.value)
                maybeIpUp()
            }
            CONF_NAK -> {
                options(p.data).firstOrNull { it.type == 18 }?.let { mppeBits = Mppe.BIT_128 or (be32(it.value) and Mppe.BIT_STATELESS) }
                sendCcpRequest()
            }
            CONF_REJ -> close("the server refused MPPE encryption")
            TERM_REQ -> control(CCP, TERM_ACK, p.id, ByteArray(0))
            14 -> { mppeCtx?.resetRequested(); control(CCP, 15, p.id, ByteArray(0)) }   // Reset-Request
            15 -> {}                           // Reset-Ack
        }
    }

    private fun ipcp(data: ByteArray, off: Int, len: Int) {
        val p = parse(data, off, len) ?: return
        when (p.code) {
            CONF_REQ -> {
                val reject = options(p.data).filter { it.type != 3 }
                if (reject.isNotEmpty()) control(IPCP, CONF_REJ, p.id, join(reject))
                else { control(IPCP, CONF_ACK, p.id, p.data); ipcpPeer = true; maybeIpUp() }
            }
            CONF_NAK -> {
                for (o in options(p.data)) when (o.type) {
                    3 -> address = o.value; 129 -> dns1 = o.value; 131 -> dns2 = o.value
                }
                sendIpcpRequest()
            }
            CONF_REJ -> {
                for (o in options(p.data)) when (o.type) {
                    129 -> dns1 = ByteArray(0); 131 -> askDns2 = false
                }
                if (dns1.isEmpty()) { askDns2 = false; ipcpReqId = id++ and 0xff; control(IPCP, CONF_REQ, ipcpReqId, option(3, address)) }
                else sendIpcpRequest()
            }
            CONF_ACK -> if (p.id == ipcpReqId) { ipcpLocal = true; maybeIpUp() }
            TERM_REQ -> { control(IPCP, TERM_ACK, p.id, ByteArray(0)); close("the server closed IP") }
        }
    }

    private fun maybeIpUp() {
        if (up || !ipcpLocal || !ipcpPeer) return
        if (mppe != Mppe.Mode.OFF) {
            if (!ccpLocal || !ccpPeer) return
            if (mppeCtx == null) mppeCtx = Mppe(masterSendKey!!, masterReceiveKey!!, mppeBits and Mppe.BIT_STATELESS != 0) { reset ->
                control(CCP, 14, id++ and 0xff, ByteArray(0)); if (reset) log("MPPE: resynchronising")
            }
        }
        if (address.all { it == 0.toByte() }) { close("the server gave no IP address"); return }
        up = true
        val dns = listOf(dns1, dns2).filter { it.size == 4 && !it.all { b -> b == 0.toByte() } }.map { InetAddress.getByAddress(it) }
        val mtu = minOf(peerMru, 1500) - if (mppeCtx != null) 4 else 0
        log("PPP: IP ${InetAddress.getByAddress(address).hostAddress}" +
            (if (dns.isNotEmpty()) ", DNS ${dns.joinToString { it.hostAddress ?: "" }}" else "") +
            (if (mppeCtx != null) ", MPPE 128-bit ${if (mppeBits and Mppe.BIT_STATELESS != 0) "stateless" else "stateful"}" else ""))
        onUp?.invoke(Up(InetAddress.getByAddress(address), dns, mtu))
    }
}

/**
 * Microsoft Point-to-Point Encryption (RFC 3078/3079), 128-bit keys, stateless or stateful;
 * coherency-count handling follows the Linux ppp_mppe driver.
 */
class Mppe(sendStart: ByteArray, recvStart: ByteArray, private val stateless: Boolean, private val requestReset: (Boolean) -> Unit) {
    enum class Mode { OFF, STATEFUL, STATELESS }
    companion object {
        const val BIT_STATELESS = 0x01000000
        const val BIT_128 = 0x00000040
        private const val SPACE = 0x1000
        private const val FLUSHED = 0x8000
        private const val ENCRYPTED = 0x1000
    }

    private class Dir(start: ByteArray) {
        val master = start.copyOf()
        var session = PppCrypto.newKeyFromSha(master, master)
        var rc4 = PppCrypto.Rc4(session)
        var count = SPACE - 1
        fun rekey() {
            val temp = PppCrypto.newKeyFromSha(master, session)
            PppCrypto.Rc4(temp).process(temp)
            session = temp
            rc4 = PppCrypto.Rc4(session)
        }
    }

    private val tx = Dir(sendStart)
    private val rx = Dir(recvStart)
    private var flushNext = false
    private var discard = false

    @Synchronized fun encrypt(plain: ByteArray): ByteArray {
        tx.count = (tx.count + 1) % SPACE
        var h = tx.count or ENCRYPTED
        if (stateless || (tx.count and 0xff) == 0xff || flushNext) {
            flushNext = false
            tx.rekey()
            h = h or FLUSHED
        }
        val body = plain.copyOf()
        tx.rc4.process(body)
        return byteArrayOf((h ushr 8).toByte(), h.toByte()) + body
    }

    @Synchronized fun decrypt(data: ByteArray, off: Int, len: Int): ByteArray? {
        if (len < 3) return null
        val h = ((data[off].toInt() and 0xff) shl 8) or (data[off + 1].toInt() and 0xff)
        val count = h and 0xfff
        val flushed = h and FLUSHED != 0
        if (h and ENCRYPTED == 0) return null
        if (stateless) {
            if ((count - rx.count + SPACE) % SPACE > SPACE / 2) return null       // late packet
            while (rx.count != count) {
                rx.rekey()
                rx.count = (rx.count + 1) % SPACE
            }
        } else {
            if (!discard) {
                rx.count = (rx.count + 1) % SPACE
                if (count != rx.count) { discard = true; requestReset(true); return null }
            } else {
                if (!flushed) return null
                while ((count and 0xf00) != (rx.count and 0xf00)) {
                    rx.rekey()
                    rx.count = (rx.count + 256) % SPACE
                }
                discard = false
                rx.count = count
                rx.rc4 = PppCrypto.Rc4(rx.session)
            }
            if ((count and 0xff) == 0xff) rx.rekey()
        }
        val body = data.copyOfRange(off + 2, off + len)
        rx.rc4.process(body)
        return body
    }

    /** The peer sent a CCP Reset-Request: flush (re-key) our next packet. */
    @Synchronized fun resetRequested() { flushNext = true }
}

class PppException(message: String) : IOException(message)
