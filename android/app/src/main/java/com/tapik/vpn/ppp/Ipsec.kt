package com.tapik.vpn.ppp

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * IPsec for L2TP: IKEv1 Main Mode with a pre-shared key, then a Quick Mode ESP transport SA for UDP 1701,
 * always UDP-encapsulated on port 4500 (NAT traversal is forced, so no raw sockets are needed).
 */
class IpsecLink(
    private val server: InetAddress,
    private val psk: String,
    private val protector: Protector,
    private val log: (String) -> Unit,
    private val onError: (String) -> Unit,
) : DatagramLink {
    override var onReceive: ((ByteArray, Int, Int) -> Unit)? = null

    private val random = SecureRandom()
    private lateinit var socket: DatagramSocket
    private val icookie = ByteArray(8).also { random.nextBytes(it) }
    private var rcookie = ByteArray(8)
    private var rfc3947 = false
    private var natT = 500

    // phase 1
    private var encAlg = 0; private var keyLen = 0; private var hashAlg = 0; private var group = 0
    private lateinit var dhPrivate: BigInteger
    private lateinit var gxi: ByteArray
    private lateinit var gxr: ByteArray
    private lateinit var ni: ByteArray
    private lateinit var nr: ByteArray
    private lateinit var skeyid: ByteArray
    private lateinit var skeyidD: ByteArray
    private lateinit var skeyidA: ByteArray
    private lateinit var encKey: ByteArray
    private var phase1Iv = ByteArray(0)

    // ESP
    private var espEnc = 0; private var espKeyLen = 0; private var espAuth = 0
    private val inSpi = ByteArray(4).also { random.nextBytes(it); it[0] = (it[0].toInt() or 0x10).toByte() }
    private var outSpi = ByteArray(4)
    private lateinit var inEncKey: ByteArray
    private lateinit var inAuthKey: ByteArray
    private lateinit var outEncKey: ByteArray
    private lateinit var outAuthKey: ByteArray
    private var outSeq = 0L
    @Volatile private var closed = false
    private var lastSend = System.currentTimeMillis()

    companion object {
        private const val SA = 1; private const val PROPOSAL = 2; private const val TRANSFORM = 3; private const val KE = 4
        private const val ID = 5; private const val HASH = 8; private const val NONCE = 10; private const val NOTIFY = 11
        private const val DELETE = 12; private const val VID = 13

        private val MODP1024 = BigInteger(
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF", 16)
        private val MODP2048 = BigInteger(
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
            "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
            "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)

        private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
        private val VID_RFC3947 = hex("4a131c81070358455c5728f20e95452f")
        private val VID_DRAFT02N = hex("90cb80913ebb696e086381b5ec427b1f")
        private val VID_DRAFT02 = hex("cd60464335df21f87cfdb2fc68b6a448")
        private val VID_DPD = hex("afcad71368a1f1c96b8696fc77570100")

        /** Phase 1 offers: encryption (7 AES, 5 3DES), key bits, hash (2 SHA1, 4 SHA256), DH group. */
        private val PHASE1 = listOf(
            intArrayOf(7, 256, 2, 14), intArrayOf(7, 128, 2, 14), intArrayOf(7, 256, 4, 14), intArrayOf(7, 128, 4, 14),
            intArrayOf(7, 256, 2, 2), intArrayOf(7, 128, 2, 2), intArrayOf(5, 0, 2, 14), intArrayOf(5, 0, 2, 2),
        )
        /** ESP offers: transform (12 AES, 3 3DES), key bits, auth (2 HMAC-SHA1, 5 HMAC-SHA256). */
        private val PHASE2 = listOf(
            intArrayOf(12, 256, 2), intArrayOf(12, 128, 2), intArrayOf(12, 256, 5), intArrayOf(12, 128, 5), intArrayOf(3, 0, 2),
        )
    }

    // ------------------------------------------------------------------ helpers
    private fun u16(v: Int) = byteArrayOf((v ushr 8).toByte(), v.toByte())
    private fun u32(v: Int) = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
    private fun be16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xff) shl 8) or (b[o + 1].toInt() and 0xff)
    private fun be32(b: ByteArray, o: Int) = (be16(b, o) shl 16) or be16(b, o + 2)
    private fun cat(vararg parts: ByteArray): ByteArray { val o = ByteArrayOutputStream(); parts.forEach { o.write(it) }; return o.toByteArray() }

    private val macName get() = if (hashAlg == 4) "HmacSHA256" else "HmacSHA1"
    private fun prf(key: ByteArray, vararg data: ByteArray) = PppCrypto.hmac(macName, key, cat(*data))
    private fun hash(vararg data: ByteArray): ByteArray =
        MessageDigest.getInstance(if (hashAlg == 4) "SHA-256" else "SHA-1").digest(cat(*data))

    private val blockSize get() = if (encAlg == 5) 8 else 16

    private fun attrTV(type: Int, value: Int) = u16(0x8000 or type) + u16(value)

    /** Payload list → bytes with chained "next payload" fields; returns (first type, bytes). */
    private class Payload(val type: Int, val body: ByteArray)
    private fun chain(list: List<Payload>): ByteArray {
        val o = ByteArrayOutputStream()
        list.forEachIndexed { i, p ->
            val next = if (i + 1 < list.size) list[i + 1].type else 0
            o.write(next); o.write(0); o.write(u16(4 + p.body.size)); o.write(p.body)
        }
        return o.toByteArray()
    }

    private fun header(firstType: Int, exchange: Int, flags: Int, msgId: ByteArray, length: Int) =
        cat(icookie, rcookie, byteArrayOf(firstType.toByte(), 0x10, exchange.toByte(), flags.toByte()), msgId, u32(length))

    private fun parsePayloads(b: ByteArray, first: Int, start: Int, end: Int): List<Payload> {
        val list = ArrayList<Payload>()
        var type = first
        var p = start
        while (type != 0 && p + 4 <= end) {
            val l = be16(b, p + 2)
            if (l < 4 || p + l > end) break
            list.add(Payload(type, b.copyOfRange(p + 4, p + l)))
            type = b[p].toInt() and 0xff
            p += l
        }
        return list
    }

    private fun cipher(mode: Int, key: ByteArray, iv: ByteArray, alg: Int = encAlg): Cipher {
        val c = if (alg == 5 || alg == 3) Cipher.getInstance("DESede/CBC/NoPadding") else Cipher.getInstance("AES/CBC/NoPadding")
        c.init(mode, SecretKeySpec(key, if (alg == 5 || alg == 3) "DESede" else "AES"), IvParameterSpec(iv))
        return c
    }

    // ------------------------------------------------------------------ transport
    private fun sendIke(msg: ByteArray) {
        val data = if (natT == 4500) ByteArray(4) + msg else msg
        socket.send(DatagramPacket(data, data.size, InetSocketAddress(server, natT)))
        lastSend = System.currentTimeMillis()
    }

    /** Sends [msg] and waits for an IKE answer with [exchange] (retransmitting). */
    private fun exchangeIke(msg: ByteArray, silent: String = "the IPsec server does not answer (UDP 500/4500)",
                            accept: (ByteArray) -> Boolean): ByteArray {
        val buf = ByteArray(65536)
        val pkt = DatagramPacket(buf, buf.size)
        for (attempt in 0 until 6) {
            sendIke(msg)
            val deadline = System.currentTimeMillis() + 2500
            while (System.currentTimeMillis() < deadline) {
                socket.soTimeout = maxOf(1, (deadline - System.currentTimeMillis()).toInt())
                try { socket.receive(pkt) } catch (_: SocketTimeoutException) { break }
                var off = 0
                if (pkt.port == 4500) { if (pkt.length < 4 || be32(buf, 0) != 0) continue; off = 4 }
                if (pkt.length - off < 28) continue
                val m = buf.copyOfRange(off, pkt.length)
                if (!m.copyOfRange(0, 8).contentEquals(icookie)) continue
                if (accept(m)) return m
            }
        }
        throw PppException(silent)
    }

    // ------------------------------------------------------------------ IKE phase 1
    private lateinit var saBody: ByteArray

    private fun phase1Sa(): ByteArray {
        val transforms = PHASE1.mapIndexed { i, t ->
            var attrs = attrTV(1, t[0]) + attrTV(2, t[2]) + attrTV(3, 1) + attrTV(4, t[3]) + attrTV(11, 1) + attrTV(12, 28800)
            if (t[1] != 0) attrs += attrTV(14, t[1])
            Payload(TRANSFORM, byteArrayOf((i + 1).toByte(), 1, 0, 0) + attrs)
        }
        val proposal = byteArrayOf(1, 1, 0, transforms.size.toByte()) + chain(transforms)
        return u32(1) + u32(1) + chain(listOf(Payload(PROPOSAL, proposal)))
    }

    private fun readAttrs(b: ByteArray, start: Int): Map<Int, Int> {
        val m = HashMap<Int, Int>()
        var p = start
        while (p + 4 <= b.size) {
            val t = be16(b, p)
            if (t and 0x8000 != 0) { m[t and 0x7fff] = be16(b, p + 2); p += 4 }
            else { val l = be16(b, p + 2); var v = 0; for (i in 0 until minOf(l, 4)) v = (v shl 8) or (b[p + 4 + i].toInt() and 0xff); m[t] = v; p += 4 + l }
        }
        return m
    }

    /** The responder's chosen transform from an SA payload body: (transform id, attributes). */
    private fun chosen(sa: ByteArray): Pair<Int, Map<Int, Int>> {
        val proposal = parsePayloads(sa, PROPOSAL, 8, sa.size).first().body
        val spiSize = proposal[2].toInt() and 0xff
        val spi = proposal.copyOfRange(4, 4 + spiSize)
        if (spiSize == 4) outSpi = spi
        val t = parsePayloads(proposal, TRANSFORM, 4 + spiSize, proposal.size).first().body
        return (t[1].toInt() and 0xff) to readAttrs(t, 4)
    }

    private fun natd(ip: ByteArray, port: Int) = hash(icookie, rcookie, ip, u16(port))

    private fun localIp(): ByteArray {
        val a = socket.localAddress
        return if (a is Inet4Address && !a.isAnyLocalAddress) a.address else {
            DatagramSocket().use { s -> protector.protect(s); s.connect(server, 500); (s.localAddress as? Inet4Address)?.address ?: ByteArray(4) }
        }
    }

    private fun mainMode() {
        saBody = phase1Sa()
        val m1Payloads = listOf(Payload(SA, saBody), Payload(VID, VID_RFC3947), Payload(VID, VID_DRAFT02N), Payload(VID, VID_DRAFT02), Payload(VID, VID_DPD))
        val m1Body = chain(m1Payloads)
        val m1 = header(SA, 2, 0, ByteArray(4), 28 + m1Body.size) + m1Body
        val r2 = exchangeIke(m1) { it[18].toInt() == 2 }
        rcookie = r2.copyOfRange(8, 16)
        val p2 = parsePayloads(r2, r2[16].toInt() and 0xff, 28, r2.size)
        notifyError(p2)
        val sa = p2.firstOrNull { it.type == SA } ?: throw PppException("IPsec: the server accepted none of our phase 1 proposals")
        val attrs = chosen(sa.body).second
        encAlg = attrs[1] ?: 0; hashAlg = attrs[2] ?: 0; group = attrs[4] ?: 0; keyLen = attrs[14] ?: if (encAlg == 5) 192 else 128
        rfc3947 = p2.any { it.type == VID && it.body.contentEquals(VID_RFC3947) }
        val natTSupported = rfc3947 || p2.any { it.type == VID && (it.body.contentEquals(VID_DRAFT02N) || it.body.contentEquals(VID_DRAFT02)) }
        if (!natTSupported) throw PppException("IPsec: the server does not support NAT traversal (UDP 4500)")
        log("IPsec: phase 1 ${if (encAlg == 5) "3DES" else "AES-$keyLen"}/${if (hashAlg == 4) "SHA256" else "SHA1"}/MODP${if (group == 14) 2048 else 1024}")

        // message 3: KE, Ni, NAT-D (server), NAT-D (us: random, forcing NAT-T)
        val p = if (group == 14) MODP2048 else MODP1024
        val plen = if (group == 14) 256 else 128
        dhPrivate = BigInteger(1, ByteArray(32).also { random.nextBytes(it) })
        gxi = fixed(BigInteger.valueOf(2).modPow(dhPrivate, p), plen)
        ni = ByteArray(32).also { random.nextBytes(it) }
        val natdType = if (rfc3947) 20 else 130
        val m3Body = chain(listOf(Payload(KE, gxi), Payload(NONCE, ni),
            Payload(natdType, natd(server.address, 500)), Payload(natdType, ByteArray(hash().size).also { random.nextBytes(it) })))
        val m3 = header(KE, 2, 0, ByteArray(4), 28 + m3Body.size) + m3Body
        val r4 = exchangeIke(m3) { it[18].toInt() == 2 && (it[16].toInt() and 0xff) == KE }
        val p4 = parsePayloads(r4, KE, 28, r4.size)
        gxr = p4.first { it.type == KE }.body
        nr = p4.first { it.type == NONCE }.body
        val gxy = fixed(BigInteger(1, gxr).modPow(dhPrivate, p), plen)
        skeyid = prf(psk.toByteArray(), ni, nr)
        skeyidD = prf(skeyid, gxy, icookie, rcookie, byteArrayOf(0))
        skeyidA = prf(skeyid, skeyidD, gxy, icookie, rcookie, byteArrayOf(1))
        val skeyidE = prf(skeyid, skeyidA, gxy, icookie, rcookie, byteArrayOf(2))
        val need = keyLen / 8
        var k = skeyidE
        if (skeyidE.size < need) {
            var last = prf(skeyidE, byteArrayOf(0)); k = last
            while (k.size < need) { last = prf(skeyidE, last); k += last }
        }
        encKey = k.copyOf(need)
        phase1Iv = hash(gxi, gxr).copyOf(blockSize)

        // switch to UDP 4500 and authenticate
        natT = 4500
        val idBody = byteArrayOf(1, 17, 0x01, 0xF4.toByte()) + localIp()
        val hashI = prf(skeyid, gxi, gxr, icookie, rcookie, saBody, idBody)
        val r6 = exchangeIke(encrypted(ID, 2, ByteArray(4), chain(listOf(Payload(ID, idBody), Payload(HASH, hashI))), true),
            "IPsec: no answer to authentication (wrong pre-shared key?)") {
            it[18].toInt() == 2 && (it[19].toInt() and 1) == 1
        }
        val p6 = decrypt(r6, true)
        notifyError(p6)
        val idr = p6.firstOrNull { it.type == ID } ?: throw PppException("IPsec: authentication failed (check the pre-shared key)")
        val hashR = prf(skeyid, gxr, gxi, rcookie, icookie, saBody, idr.body)
        if (!hashR.contentEquals(p6.first { it.type == HASH }.body)) throw PppException("IPsec: the server failed authentication (wrong pre-shared key?)")
        log("IPsec: phase 1 established")
    }

    private fun fixed(v: BigInteger, len: Int): ByteArray {
        val b = v.toByteArray()
        return if (b.size == len) b else if (b.size > len) b.copyOfRange(b.size - len, b.size) else ByteArray(len - b.size) + b
    }

    // phase-1 IV chaining state for each exchange: message id → current IV
    private val ivs = HashMap<Int, ByteArray>()

    private fun ivFor(msgId: ByteArray, phase1: Boolean): ByteArray {
        if (phase1) return phase1Iv
        val key = be32(msgId, 0)
        return ivs.getOrPut(key) { hash(phase1Iv, msgId).copyOf(blockSize) }
    }

    private fun setIv(msgId: ByteArray, phase1: Boolean, iv: ByteArray) {
        if (phase1) phase1Iv = iv else ivs[be32(msgId, 0)] = iv
    }

    private fun encrypted(first: Int, exchange: Int, msgId: ByteArray, body: ByteArray, phase1: Boolean): ByteArray {
        val padded = body.copyOf((body.size + blockSize - 1) / blockSize * blockSize)
        val enc = cipher(Cipher.ENCRYPT_MODE, encKey, ivFor(msgId, phase1)).doFinal(padded)
        setIv(msgId, phase1, enc.copyOfRange(enc.size - blockSize, enc.size))
        return header(first, exchange, 1, msgId, 28 + enc.size) + enc
    }

    private fun decrypt(m: ByteArray, phase1: Boolean): List<Payload> {
        val msgId = m.copyOfRange(20, 24)
        val enc = m.copyOfRange(28, minOf(m.size, be32(m, 24)))
        if (enc.isEmpty() || enc.size % blockSize != 0) throw PppException("IPsec: bad encrypted message")
        val plain = cipher(Cipher.DECRYPT_MODE, encKey, ivFor(msgId, phase1)).doFinal(enc)
        setIv(msgId, phase1, enc.copyOfRange(enc.size - blockSize, enc.size))
        return parsePayloads(plain, m[16].toInt() and 0xff, 0, plain.size)
    }

    private fun notifyError(list: List<Payload>) {
        val n = list.firstOrNull { it.type == NOTIFY } ?: return
        val type = be16(n.body, 6)
        if (type < 16384) throw PppException("IPsec: the server refused (" + when (type) {
            14 -> "no proposal chosen"; 24 -> "authentication failed: check the pre-shared key"; 18 -> "invalid ID"
            else -> "notify $type" } + ")")
    }

    // ------------------------------------------------------------------ quick mode
    private fun quickMode() {
        val msgId = ByteArray(4).also { random.nextBytes(it); it[0] = (it[0].toInt() or 1).toByte() }
        val encap = if (rfc3947) 4 else 61444
        val transforms = PHASE2.mapIndexed { i, t ->
            var attrs = attrTV(1, 1) + attrTV(2, 3600) + attrTV(4, encap) + attrTV(5, t[2])
            if (t[1] != 0) attrs += attrTV(6, t[1])
            Payload(TRANSFORM, byteArrayOf((i + 1).toByte(), t[0].toByte(), 0, 0) + attrs)
        }
        val proposal = byteArrayOf(1, 3, 4, transforms.size.toByte()) + inSpi + chain(transforms)
        val sa = u32(1) + u32(1) + chain(listOf(Payload(PROPOSAL, proposal)))
        val nonce = ByteArray(32).also { random.nextBytes(it) }
        val local = localIp()
        val natoa = if (rfc3947) 21 else 131
        val rest = listOf(
            Payload(SA, sa), Payload(NONCE, nonce),
            Payload(ID, byteArrayOf(1, 17, 0x06, 0xA5.toByte()) + local),
            Payload(ID, byteArrayOf(1, 17, 0x06, 0xA5.toByte()) + server.address),
            Payload(natoa, byteArrayOf(1, 0, 0, 0) + local),
            Payload(natoa, byteArrayOf(1, 0, 0, 0) + server.address),
        )
        val restBytes = chain(rest)
        val hash1 = prf(skeyidA, msgId, restBytes)
        // HASH payload first; its "next" is SA
        val body = byteArrayOf(SA.toByte(), 0) + u16(4 + hash1.size) + hash1 + restBytes
        val r2 = exchangeIke(encrypted(HASH, 32, msgId, body, false)) {
            (it[18].toInt() and 0xff) == 32 && it.copyOfRange(20, 24).contentEquals(msgId) || (it[18].toInt() and 0xff) == 5
        }
        if ((r2[18].toInt() and 0xff) == 5) {
            val info = decrypt(r2, false)
            notifyError(info)
            throw PppException("IPsec: the server rejected the L2TP security association")
        }
        val p2 = decrypt(r2, false)
        notifyError(p2)
        val nr2 = p2.first { it.type == NONCE }.body
        val (tid, attrs) = chosen(p2.first { it.type == SA }.body)
        espEnc = tid; espAuth = attrs[5] ?: 2; espKeyLen = attrs[6] ?: if (tid == 3) 192 else 128
        val hash3 = prf(skeyidA, byteArrayOf(0), msgId, nonce, nr2)
        sendIke(encrypted(HASH, 32, msgId, byteArrayOf(0, 0) + u16(4 + hash3.size) + hash3, false))
        val encLen = espKeyLen / 8
        val authLen = if (espAuth == 5) 32 else 20
        fun keymat(spi: ByteArray): ByteArray {
            var k = prf(skeyidD, byteArrayOf(3), spi, nonce, nr2); var all = k
            while (all.size < encLen + authLen) { k = prf(skeyidD, k, byteArrayOf(3), spi, nonce, nr2); all += k }
            return all
        }
        val kin = keymat(inSpi); val kout = keymat(outSpi)
        inEncKey = kin.copyOf(encLen); inAuthKey = kin.copyOfRange(encLen, encLen + authLen)
        outEncKey = kout.copyOf(encLen); outAuthKey = kout.copyOfRange(encLen, encLen + authLen)
        log("IPsec: ESP ${if (espEnc == 3) "3DES" else "AES-$espKeyLen"}/${if (espAuth == 5) "SHA256" else "SHA1"} in UDP 4500")
    }

    // ------------------------------------------------------------------ ESP
    private val espBlock get() = if (espEnc == 3) 8 else 16
    private val icvLen get() = if (espAuth == 5) 16 else 12
    private val espMac get() = if (espAuth == 5) "HmacSHA256" else "HmacSHA1"

    @Synchronized override fun send(data: ByteArray) {
        if (closed) return
        val udpLen = 8 + data.size
        val payload = u16(1701) + u16(1701) + u16(udpLen) + u16(0) + data
        val bs = espBlock
        var padLen = (bs - (payload.size + 2) % bs) % bs
        val plain = ByteArray(payload.size + padLen + 2)
        payload.copyInto(plain)
        for (i in 0 until padLen) plain[payload.size + i] = (i + 1).toByte()
        plain[plain.size - 2] = padLen.toByte(); plain[plain.size - 1] = 17
        val iv = ByteArray(bs).also { random.nextBytes(it) }
        val enc = cipher(Cipher.ENCRYPT_MODE, outEncKey, iv, espEnc).doFinal(plain)
        outSeq++
        val head = outSpi + u32(outSeq.toInt()) + iv + enc
        val icv = PppCrypto.hmac(espMac, outAuthKey, head).copyOf(icvLen)
        val pkt = head + icv
        socket.send(DatagramPacket(pkt, pkt.size, InetSocketAddress(server, 4500)))
        lastSend = System.currentTimeMillis()
    }

    private fun receiveEsp(b: ByteArray, len: Int) {
        if (len < 8 + espBlock + icvLen) return
        if (!b.copyOfRange(0, 4).contentEquals(inSpi)) return
        val icv = PppCrypto.hmac(espMac, inAuthKey, b.copyOfRange(0, len - icvLen)).copyOf(icvLen)
        if (!MessageDigest.isEqual(icv, b.copyOfRange(len - icvLen, len))) return
        val bs = espBlock
        val iv = b.copyOfRange(8, 8 + bs)
        val enc = b.copyOfRange(8 + bs, len - icvLen)
        if (enc.isEmpty() || enc.size % bs != 0) return
        val plain = cipher(Cipher.DECRYPT_MODE, inEncKey, iv, espEnc).doFinal(enc)
        val next = plain[plain.size - 1].toInt() and 0xff
        val padLen = plain[plain.size - 2].toInt() and 0xff
        val end = plain.size - 2 - padLen
        if (next != 17 || end < 8) return
        onReceive?.invoke(plain, 8, end - 8)
    }

    private fun receiveIke(m: ByteArray) {
        if (m.size < 28 || (m[18].toInt() and 0xff) != 5 || (m[19].toInt() and 1) == 0) return
        val msgId = m.copyOfRange(20, 24)
        val list = try { decrypt(m, false) } catch (_: Exception) { return }
        for (p in list) {
            if (p.type == NOTIFY && p.body.size >= 8) {
                val type = be16(p.body, 6)
                val spiSize = p.body[5].toInt() and 0xff
                if (type == 36136 && p.body.size >= 8 + spiSize + 4) {   // DPD R-U-THERE → ACK
                    val seq = p.body.copyOfRange(8 + spiSize, 8 + spiSize + 4)
                    informational(Payload(NOTIFY, u32(1) + byteArrayOf(1, 16) + u16(36137) + icookie + rcookie + seq))
                }
            } else if (p.type == DELETE && p.body.size >= 8) {
                val proto = p.body[4].toInt() and 0xff
                val spis = p.body.copyOfRange(8, p.body.size)
                if (proto == 1 || (proto == 3 && spis.size >= 4 && spis.copyOfRange(0, 4).contentEquals(outSpi))) {
                    onError("the IPsec server ended the connection")
                }
            }
        }
        ivs.remove(be32(msgId, 0))
    }

    private fun informational(p: Payload) {
        val msgId = ByteArray(4).also { random.nextBytes(it) }
        val body = chain(listOf(p))
        val h = prf(skeyidA, msgId, body)
        sendIke(encrypted(HASH, 5, msgId, byteArrayOf(p.type.toByte(), 0) + u16(4 + h.size) + h + body, false))
        ivs.remove(be32(msgId, 0))
    }

    override fun open() {
        socket = DatagramSocket()
        protector.protect(socket)
        mainMode()
        quickMode()
        socket.soTimeout = 0
        Thread({
            val buf = ByteArray(65536)
            val pkt = DatagramPacket(buf, buf.size)
            try {
                while (!closed) {
                    pkt.length = buf.size
                    socket.receive(pkt)
                    if (pkt.port != 4500 || pkt.length < 4) continue
                    if (be32(buf, 0) == 0) receiveIke(buf.copyOfRange(4, pkt.length))
                    else if (pkt.length > 1) receiveEsp(buf, pkt.length)
                }
            } catch (e: Exception) { if (!closed) onError(e.message ?: "IPsec receive failed") }
        }, "ipsec").apply { isDaemon = true; start() }
    }

    override fun tick() {
        if (closed) return
        if (System.currentTimeMillis() - lastSend > 20_000) {      // NAT keepalive
            try { socket.send(DatagramPacket(byteArrayOf(0xFF.toByte()), 1, InetSocketAddress(server, 4500))) } catch (_: Exception) {}
            lastSend = System.currentTimeMillis()
        }
    }

    override fun close() {
        if (closed) return
        try {
            if (::outEncKey.isInitialized) informational(Payload(DELETE, u32(1) + byteArrayOf(3, 4) + u16(1) + inSpi))
            informational(Payload(DELETE, u32(1) + byteArrayOf(1, 16) + u16(1) + icookie + rcookie))
        } catch (_: Exception) {}
        closed = true
        try { socket.close() } catch (_: Exception) {}
    }
}
