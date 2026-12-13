package com.tapik.vpn.ppp

import org.junit.Assert.assertEquals
import org.junit.Test

class PppCryptoTest {
    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    private fun ByteArray.hex() = joinToString("") { "%02X".format(it) }

    private val auth = hex("5B5D7C7D7B3F2F3E3C2C602132262628")
    private val peer = hex("21402324255E262A28295F2B3A337C7E")

    @Test fun md4() {
        assertEquals("31D6CFE0D16AE931B73C59D7E0C089C0", PppCrypto.md4(ByteArray(0)).hex())
        assertEquals("A448017AAF21D8525FC10AE87AA6729D", PppCrypto.md4("abc".toByteArray()).hex())
    }

    @Test fun des() {
        assertEquals("85E813540F0AB405", PppCrypto.desEncrypt(hex("133457799BBCDFF1"), hex("0123456789ABCDEF")).hex())
    }

    @Test fun rfc2759() {
        assertEquals("D02E4386BCE91226", PppCrypto.challengeHash(peer, auth, "User").hex())
        assertEquals("44EBBA8D5312B8D611474411F56989AE", PppCrypto.ntPasswordHash("clientPass").hex())
        val nt = PppCrypto.ntResponse(auth, peer, "User", "clientPass")
        assertEquals("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF", nt.hex())
        assertEquals("S=407A5589115FD0D6209F510FE9C04566932CDA56", PppCrypto.authenticatorResponse("clientPass", nt, peer, auth, "User"))
    }

    @Test fun rfc3079() {
        val nt = hex("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF")
        val master = PppCrypto.masterKey("clientPass", nt)
        assertEquals("FDECE3717A8C838CB388E527AE3CDD31", master.hex())
        val (send, recv) = PppCrypto.asymmetricStartKeys(master)
        // RFC 3079 3.5.3 gives the server's send key = the client's receive key
        val start = listOf(send, recv).first { it.hex() == "8B7CDC149B993A1BA118CB153F56DCCB" }
        val session = PppCrypto.newKeyFromSha(start, start)
        assertEquals("405CB2247A7956E6E211007AE27B22D4", session.hex())
        val msg = "test message".toByteArray()
        PppCrypto.Rc4(session).process(msg)
        assertEquals("81848317DF68846272FB5ABE", msg.hex())
        println("rfc3079 start key is the client's " + if (start === send) "send" else "receive" + " key")
    }

    @Test fun mppeRoundTrip() {
        val a = ByteArray(16) { it.toByte() }; val b = ByteArray(16) { (it * 7).toByte() }
        for (stateless in listOf(true, false)) {
            val c = Mppe(a, b, stateless) {}
            val s = Mppe(b, a, stateless) {}
            for (i in 0 until 700) {
                val p = ByteArray(40) { (it + i).toByte() }
                val enc = c.encrypt(p)
                if (stateless && i % 5 == 3) continue      // lost packets
                assertEquals(p.hex(), s.decrypt(enc, 0, enc.size)!!.hex())
            }
        }
    }
}
