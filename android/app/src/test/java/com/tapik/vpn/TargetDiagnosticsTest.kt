package com.tapik.vpn

import java.net.InetAddress
import java.net.SocketTimeoutException
import javax.net.ssl.SSLHandshakeException
import org.junit.Assert.*
import org.junit.Test

class TargetDiagnosticsTest {
    private val host = "private-test.example"
    private val public = InetAddress.getByAddress(byteArrayOf(8,8,8,8))
    private val local = InetAddress.getByAddress(byteArrayOf(127,0,0,1))

    private class FakeConnection(private val status: Int? = 200, private val tlsError: Exception? = null,
                                 private val readError: Exception? = null) : TargetDiagnostics.Connection {
        var closed = false
        var tls = 0
        var heads = 0
        override fun verifiedTls(host: String, budget: TargetDiagnostics.Budget) {
            tls++
            tlsError?.let { throw it }
        }
        override fun head(host: String, budget: TargetDiagnostics.Budget): Int? {
            heads++
            readError?.let { throw it }
            return status
        }
        override fun close() { closed = true }
    }
    private class FakeIo(private val answers: List<InetAddress>, val connection: FakeConnection = FakeConnection(),
                         private val connectError: Exception? = null, private val dnsError: Exception? = null) : TargetDiagnostics.Io {
        var resolutions = 0
        var connections = 0
        var chosen: InetAddress? = null
        override fun resolve(host: String, budget: TargetDiagnostics.Budget): List<InetAddress> {
            resolutions++
            dnsError?.let { throw it }
            return answers
        }
        override fun connect(address: InetAddress, port: Int, budget: TargetDiagnostics.Budget): TargetDiagnostics.Connection {
            connections++
            chosen = address
            connectError?.let { throw it }
            return connection
        }
    }

    @Test fun previewNeverProbesAndRedacts() {
        val io = FakeIo(listOf(public))
        val request = TargetDiagnostics.site("https://$host")
        val report = TargetDiagnostics.run(request, io = io)
        assertEquals(TargetDiagnostics.Result.PREVIEW_ONLY, report.result)
        assertEquals(0, io.resolutions)
        assertEquals(0, io.connections)
        assertEquals(TargetDiagnostics.Status.NOT_RUN, report.dns.status)
        assertFalse(report.toString().contains(host))
        assertFalse(request.toString().contains(host))
    }

    @Test fun originAndConfigRejectUnsafeInput() {
        for (value in listOf("", "user:pw@abc.example", "https://abc.example/path", "abc.example?secret",
            "abc.example#secret", "ftp://abc.example", "abc.example:80", "localhost", "127.0.0.1",
            "abc.local", "abc.onion", "abc..example", "https://abc.example//", "abc.example\\a", "x%2eexample"))
            assertThrows(IllegalArgumentException::class.java) { TargetDiagnostics.site(value) }
        for (value in listOf("https://abc.example", "10.1.2.3", "169.254.1.2", "100.64.1.2",
            "192.0.2.1", "203.0.113.1", "127.0.0.1", "224.0.0.1", "256.1.1.1", "::1",
            "user@abc.example", "8.8.8.8/"))
            assertThrows(IllegalArgumentException::class.java) { TargetDiagnostics.config(value, 443, true) }
        assertThrows(IllegalArgumentException::class.java) { TargetDiagnostics.config(host, 0, true) }
        assertThrows(IllegalArgumentException::class.java) { TargetDiagnostics.config(host, 65536, true) }
        assertThrows(IllegalArgumentException::class.java) { TargetDiagnostics.run(TargetDiagnostics.site(host), seconds=21) }
    }

    @Test fun rejectsNonPublicOrExcessiveDnsAndDoesNotConnect() {
        for (answers in listOf(listOf(public, local), List(17) { public }, emptyList())) {
            val io = FakeIo(answers)
            val report = TargetDiagnostics.run(TargetDiagnostics.site(host), true, io=io)
            assertEquals(TargetDiagnostics.Status.FAILED, report.dns.status)
            assertEquals(0, io.connections)
            assertEquals(TargetDiagnostics.Status.NOT_RUN, report.tcp.status)
        }
    }

    @Test fun publicAddressPolicyIncludesIpv6AndRejectsSpecialRanges() {
        val v6 = InetAddress.getByAddress(byteArrayOf(0x26, 0x06, 0x47, 0x00, 0,0,0,0,0,0,0,0,0,0,0,1))
        val docs = InetAddress.getByAddress(byteArrayOf(0x20,0x01,0x0d,0xb8.toByte(),0,0,0,0,0,0,0,0,0,0,0,1))
        assertTrue(TargetDiagnostics.publicAddress(v6))
        assertFalse(TargetDiagnostics.publicAddress(docs))
        assertFalse(TargetDiagnostics.publicAddress(local))
    }

    @Test fun httpsSiteUsesOnePinnedEndpointAndVerifiedTls() {
        val io = FakeIo(listOf(public, InetAddress.getByAddress(byteArrayOf(1,1,1,1))))
        val report = TargetDiagnostics.run(TargetDiagnostics.site(host), true, io=io)
        assertEquals(1, io.resolutions)
        assertEquals(1, io.connections)
        assertEquals(public, io.chosen)
        assertEquals(1, io.connection.tls)
        assertEquals(1, io.connection.heads)
        assertTrue(io.connection.closed)
        assertEquals(TargetDiagnostics.Result.OBSERVED_HTTP, report.result)
        assertEquals(200, report.httpStatus)
        assertEquals("not_determined", report.cause)
        assertFalse(report.toString().contains(host))
        assertFalse(report.toString().contains("8.8.8.8"))
    }

    @Test fun httpErrorsAndRedirectsAreOnlyObservedResponses() {
        for (code in listOf(302,403,451,503)) {
            val io = FakeIo(listOf(public), FakeConnection(code))
            val report = TargetDiagnostics.run(TargetDiagnostics.site("http://$host"), true, io=io)
            assertEquals(TargetDiagnostics.Result.OBSERVED_HTTP, report.result)
            assertEquals(code, report.httpStatus)
            assertEquals(TargetDiagnostics.Status.NOT_APPLICABLE, report.tls.status)
            assertEquals(0, io.connection.tls)
            assertEquals(1, io.connection.heads)
        }
    }

    @Test fun configLiteralDoesNotResolveOrSendApplicationRequest() {
        val io = FakeIo(listOf(public))
        val report = TargetDiagnostics.run(TargetDiagnostics.config("8.8.8.8", 443, true), true, io=io)
        assertEquals(0, io.resolutions)
        assertEquals(1, io.connections)
        assertEquals(1, io.connection.tls)
        assertEquals(0, io.connection.heads)
        assertEquals(TargetDiagnostics.Result.OBSERVED_ENDPOINT, report.result)
        assertEquals(TargetDiagnostics.Status.NOT_APPLICABLE, report.dns.status)
        assertEquals(TargetDiagnostics.Status.NOT_APPLICABLE, report.http.status)
        assertEquals("not_measured", report.authenticatedTunnel)
        assertEquals("not_measured", report.packetLoss)
        assertEquals("not_measured", report.applicationQuality)
    }

    @Test fun tlsFailureDoesNotBecomeTcpFailureOrRetry() {
        val io = FakeIo(listOf(public), FakeConnection(tlsError=SSLHandshakeException("secret-value")))
        val report = TargetDiagnostics.run(TargetDiagnostics.site(host), true, io=io)
        assertEquals(TargetDiagnostics.Status.PASSED, report.tcp.status)
        assertEquals(TargetDiagnostics.Evidence.TLS_HANDSHAKE_FAILED, report.tls.evidence)
        assertEquals(TargetDiagnostics.Status.NOT_RUN, report.http.status)
        assertEquals(1, io.connections)
        assertEquals(0, io.connection.heads)
        assertTrue(io.connection.closed)
        assertFalse(report.toString().contains("secret-value"))
    }

    @Test fun tcpAndHttpFailuresAreInconclusive() {
        val failed = TargetDiagnostics.run(TargetDiagnostics.site(host), true,
            io=FakeIo(listOf(public), connectError=SocketTimeoutException("secret")))
        assertEquals(TargetDiagnostics.Evidence.TIME_LIMIT, failed.tcp.evidence)
        assertEquals(TargetDiagnostics.Status.NOT_RUN, failed.tls.status)
        val io = FakeIo(listOf(public), FakeConnection(status=null))
        val partial = TargetDiagnostics.run(TargetDiagnostics.site(host), true, io=io)
        assertEquals(TargetDiagnostics.Evidence.INVALID_RESPONSE, partial.http.evidence)
        assertEquals(TargetDiagnostics.Result.INCONCLUSIVE, partial.result)
        assertTrue(io.connection.closed)
    }

    @Test fun cancellationBeforeAndDuringConnectionIsDistinctAndCloses() {
        val none = FakeIo(listOf(public))
        val first = TargetDiagnostics.run(TargetDiagnostics.site(host), true, io=none, cancelled={true})
        assertEquals(TargetDiagnostics.Result.CANCELLED, first.result)
        assertEquals(0, none.resolutions)
        val io = FakeIo(listOf(public))
        val second = TargetDiagnostics.run(TargetDiagnostics.site(host), true, io=io, cancelled={io.connections > 0})
        assertEquals(TargetDiagnostics.Result.CANCELLED, second.result)
        assertEquals(TargetDiagnostics.Status.CANCELLED, second.tcp.status)
        assertEquals(TargetDiagnostics.Status.NOT_RUN, second.tls.status)
        assertTrue(io.connection.closed)
    }

    @Test fun singleProbeLease() {
        TargetProbeLease.release()
        assertTrue(TargetProbeLease.acquire())
        assertFalse(TargetProbeLease.acquire())
        assertTrue(TargetProbeLease.active())
        TargetProbeLease.release()
        assertFalse(TargetProbeLease.active())
    }
}
