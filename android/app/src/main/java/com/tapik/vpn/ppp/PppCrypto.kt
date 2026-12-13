package com.tapik.vpn.ppp

import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** MD4, DES (single block), RC4, MS-CHAPv2 (RFC 2759) and MPPE keys (RFC 3079): small, dependency-free. */
object PppCrypto {
    // ------------------------------------------------------------------ MD4 (RFC 1320)
    fun md4(input: ByteArray): ByteArray {
        val msgLen = input.size.toLong() * 8
        val padLen = ((56 - (input.size + 1) % 64) + 64) % 64
        val msg = ByteArray(input.size + 1 + padLen + 8)
        input.copyInto(msg)
        msg[input.size] = 0x80.toByte()
        for (i in 0 until 8) msg[msg.size - 8 + i] = (msgLen ushr (8 * i)).toByte()
        var a = 0x67452301; var b = 0xefcdab89.toInt(); var c = 0x98badcfe.toInt(); var d = 0x10325476
        val x = IntArray(16)
        for (block in 0 until msg.size / 64) {
            for (i in 0 until 16) {
                val o = block * 64 + i * 4
                x[i] = (msg[o].toInt() and 0xff) or ((msg[o + 1].toInt() and 0xff) shl 8) or
                    ((msg[o + 2].toInt() and 0xff) shl 16) or ((msg[o + 3].toInt() and 0xff) shl 24)
            }
            val aa = a; val bb = b; val cc = c; val dd = d
            fun f(x: Int, y: Int, z: Int) = (x and y) or (x.inv() and z)
            fun g(x: Int, y: Int, z: Int) = (x and y) or (x and z) or (y and z)
            fun h(x: Int, y: Int, z: Int) = x xor y xor z
            val r1 = intArrayOf(3, 7, 11, 19)
            for (i in 0 until 16) {
                val t = a + f(b, c, d) + x[i]
                a = d; d = c; c = b; b = Integer.rotateLeft(t, r1[i % 4])
            }
            val r2 = intArrayOf(3, 5, 9, 13)
            val o2 = intArrayOf(0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)
            for (i in 0 until 16) {
                val t = a + g(b, c, d) + x[o2[i]] + 0x5a827999
                a = d; d = c; c = b; b = Integer.rotateLeft(t, r2[i % 4])
            }
            val r3 = intArrayOf(3, 9, 11, 15)
            val o3 = intArrayOf(0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
            for (i in 0 until 16) {
                val t = a + h(b, c, d) + x[o3[i]] + 0x6ed9eba1
                a = d; d = c; c = b; b = Integer.rotateLeft(t, r3[i % 4])
            }
            a += aa; b += bb; c += cc; d += dd
        }
        val out = ByteArray(16)
        for ((i, v) in intArrayOf(a, b, c, d).withIndex()) for (j in 0 until 4) out[i * 4 + j] = (v ushr (8 * j)).toByte()
        return out
    }

    // ------------------------------------------------------------------ DES (FIPS 46-3), encryption of one block
    private val IP = intArrayOf(58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
        64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5,
        63, 55, 47, 39, 31, 23, 15, 7)
    private val FP = intArrayOf(40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
        37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26,
        33, 1, 41, 9, 49, 17, 57, 25)
    private val E = intArrayOf(32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19,
        20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1)
    private val P = intArrayOf(16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13,
        30, 6, 22, 11, 4, 25)
    private val PC1 = intArrayOf(57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
        52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4)
    private val PC2 = intArrayOf(14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
        31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32)
    private val SHIFTS = intArrayOf(1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)
    private val S = arrayOf(
        intArrayOf(14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
            4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13),
        intArrayOf(15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
            0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9),
        intArrayOf(10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
            13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12),
        intArrayOf(7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
            10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14),
        intArrayOf(2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
            4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3),
        intArrayOf(12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
            9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13),
        intArrayOf(4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
            1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12),
        intArrayOf(13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
            7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11),
    )

    private fun permute(input: Long, table: IntArray, inBits: Int): Long {
        var out = 0L
        for (pos in table) out = (out shl 1) or ((input ushr (inBits - pos)) and 1L)
        return out
    }

    fun desEncrypt(key8: ByteArray, block: ByteArray): ByteArray {
        var k = 0L; for (b in key8) k = (k shl 8) or (b.toLong() and 0xff)
        var data = 0L; for (b in block) data = (data shl 8) or (b.toLong() and 0xff)
        val cd = permute(k, PC1, 64)
        var c = (cd ushr 28) and 0xFFFFFFF
        var d = cd and 0xFFFFFFF
        val subkeys = LongArray(16)
        for (i in 0 until 16) {
            repeat(SHIFTS[i]) {
                c = ((c shl 1) or (c ushr 27)) and 0xFFFFFFF
                d = ((d shl 1) or (d ushr 27)) and 0xFFFFFFF
            }
            subkeys[i] = permute((c shl 28) or d, PC2, 56)
        }
        val ip = permute(data, IP, 64)
        var l = (ip ushr 32) and 0xFFFFFFFFL
        var r = ip and 0xFFFFFFFFL
        for (i in 0 until 16) {
            val e = permute(r, E, 32) xor subkeys[i]
            var s = 0L
            for (j in 0 until 8) {
                val six = ((e ushr (42 - 6 * j)) and 0x3F).toInt()
                val row = ((six and 0x20) ushr 4) or (six and 1)
                val col = (six ushr 1) and 0xF
                s = (s shl 4) or S[j][row * 16 + col].toLong()
            }
            val f = permute(s, P, 32)
            val nl = r
            r = l xor f
            l = nl
        }
        val out = permute((r shl 32) or l, FP, 64)
        return ByteArray(8) { (out ushr (56 - 8 * it)).toByte() }
    }

    /** 7-byte key to 8-byte DES key (parity bits ignored by DES). */
    private fun desKey(k7: ByteArray, off: Int): ByteArray {
        val k = ByteArray(7) { k7[off + it] }
        val out = ByteArray(8)
        out[0] = (k[0].toInt() and 0xfe).toByte()
        for (i in 1 until 7) out[i] = (((k[i - 1].toInt() and 0xff) shl (8 - i)) or ((k[i].toInt() and 0xff) ushr i)).toByte()
        out[7] = ((k[6].toInt() and 0xff) shl 1).toByte()
        return out
    }

    // ------------------------------------------------------------------ RC4
    class Rc4(key: ByteArray) {
        private val s = IntArray(256) { it }
        private var i = 0
        private var j = 0
        init {
            var jj = 0
            for (ii in 0 until 256) {
                jj = (jj + s[ii] + (key[ii % key.size].toInt() and 0xff)) and 0xff
                val t = s[ii]; s[ii] = s[jj]; s[jj] = t
            }
        }
        fun process(data: ByteArray, off: Int = 0, len: Int = data.size - off) {
            for (k in off until off + len) {
                i = (i + 1) and 0xff
                j = (j + s[i]) and 0xff
                val t = s[i]; s[i] = s[j]; s[j] = t
                data[k] = (data[k].toInt() xor s[(s[i] + s[j]) and 0xff]).toByte()
            }
        }
    }

    // ------------------------------------------------------------------ MS-CHAP v2 (RFC 2759)
    private fun sha1(vararg parts: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-1")
        parts.forEach { md.update(it) }
        return md.digest()
    }

    fun ntPasswordHash(password: String): ByteArray = md4(password.toByteArray(Charsets.UTF_16LE))

    fun challengeHash(peerChallenge: ByteArray, authChallenge: ByteArray, username: String): ByteArray =
        sha1(peerChallenge, authChallenge, username.toByteArray(Charsets.UTF_8)).copyOf(8)

    fun challengeResponse(challenge: ByteArray, passwordHash: ByteArray): ByteArray {
        val z = passwordHash.copyOf(21)
        return desEncrypt(desKey(z, 0), challenge) + desEncrypt(desKey(z, 7), challenge) + desEncrypt(desKey(z, 14), challenge)
    }

    fun ntResponse(authChallenge: ByteArray, peerChallenge: ByteArray, username: String, password: String): ByteArray =
        challengeResponse(challengeHash(peerChallenge, authChallenge, username), ntPasswordHash(password))

    private val MAGIC1 = "Magic server to client signing constant".toByteArray()
    private val MAGIC2 = "Pad to make it do more than one iteration".toByteArray()

    /** The "S=..." the server must send back (proves it knows the password). */
    fun authenticatorResponse(password: String, ntResponse: ByteArray, peerChallenge: ByteArray,
                              authChallenge: ByteArray, username: String): String {
        val hashHash = md4(ntPasswordHash(password))
        val digest = sha1(hashHash, ntResponse, MAGIC1)
        val ch = challengeHash(peerChallenge, authChallenge, username)
        return "S=" + sha1(digest, ch, MAGIC2).joinToString("") { "%02X".format(it) }
    }

    // ------------------------------------------------------------------ MPPE keys (RFC 3079)
    private val KEY_MAGIC1 = "This is the MPPE Master Key".toByteArray()
    private val KEY_MAGIC2 = "On the client side, this is the send key; on the server side, it is the receive key.".toByteArray()
    private val KEY_MAGIC3 = "On the client side, this is the receive key; on the server side, it is the send key.".toByteArray()
    private val SHS_PAD1 = ByteArray(40)
    private val SHS_PAD2 = ByteArray(40) { 0xf2.toByte() }

    fun masterKey(password: String, ntResponse: ByteArray): ByteArray =
        sha1(md4(ntPasswordHash(password)), ntResponse, KEY_MAGIC1).copyOf(16)

    /** Client-side start keys: (send, receive), 16 bytes each. */
    fun asymmetricStartKeys(masterKey: ByteArray): Pair<ByteArray, ByteArray> {
        val send = sha1(masterKey, SHS_PAD1, KEY_MAGIC2, SHS_PAD2).copyOf(16)
        val recv = sha1(masterKey, SHS_PAD1, KEY_MAGIC3, SHS_PAD2).copyOf(16)
        return send to recv
    }

    fun newKeyFromSha(startKey: ByteArray, sessionKey: ByteArray): ByteArray =
        sha1(startKey, SHS_PAD1, sessionKey, SHS_PAD2).copyOf(startKey.size)

    fun hmac(algorithm: String, key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance(algorithm)
        mac.init(SecretKeySpec(key, algorithm))
        return mac.doFinal(data)
    }
}
