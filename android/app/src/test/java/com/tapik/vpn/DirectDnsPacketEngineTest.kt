package com.tapik.vpn

import org.junit.Assert.*
import org.junit.Test
import kotlin.random.Random
import com.tapik.vpn.DirectSmartDnsPolicy as P
import com.tapik.vpn.DirectDnsPacketEngine as E

class DirectDnsPacketEngineTest {
    // All packets remain in memory. These numeric values are never contacted.
    private val client = byteArrayOf(192.toByte(),0,2,10)
    private val synthetic = byteArrayOf(192.toByte(),0,2,11)
    private val original = byteArrayOf(10,1,2,3)
    private val provider = byteArrayOf(8,8,8,8)
    private val draft = P.Draft("123e4567-e89b-42d3-a456-426614174000", P.Provider.SHECAN,
        P.Transport.PLAIN_UDP_TCP_53, "8.8.8.8",
        domains = listOf(P.ScopeDraft("smart.example.com", true)), selectedPackages = setOf("com.example.browser"),
        explicitlyEnabled = true, providerAuthorized = true, directIpExposureAcknowledged = true,
        originalResolverForUnmatchedAcknowledged = true, plaintextDnsAcknowledged = true)
    private fun engine(resolver: ByteArray? = original, d: P.Draft = draft) =
        E(P.Profile.validate(d), client, synthetic, resolver, 9)
    private fun u16(b: ByteArray,i:Int) = ((b[i].toInt() and 255) shl 8) or (b[i+1].toInt() and 255)
    private fun put(b: ByteArray, i:Int, v:Int) { b[i]=(v shr 8).toByte(); b[i+1]=v.toByte() }
    // Independent reference checksum, build pseudo-header explicitly.
    private fun sum(b:ByteArray):Int {
        val a = if (b.size % 2 != 0) b + 0.toByte() else b
        var s=(a.indices step 2).sumOf {u16(a,it).toLong()}
        while (s > 65535) s=(s and 65535)+(s shr 16)
        return s.toInt().inv() and 65535
    }
    private fun udpChecksum(p: ByteArray) = sum(p.copyOfRange(12,20) + byteArrayOf(0,17,p[24],p[25]) + p.copyOfRange(20,p.size))
    private fun seal(p:ByteArray):ByteArray {
        put(p,10,0); put(p,10,sum(p.copyOfRange(0,20)))
        put(p,26,0); val u=udpChecksum(p); put(p,26,if(u==0) 65535 else u)
        return p
    }
    private fun query(name: String = "smart.example.com", type: Int = 1): ByteArray {
        val q= byteArrayOf(0x12,0x34,1,0,0,1,0,0,0,0,0,0) +
            name.split('.').flatMap { listOf(it.length.toByte()) + it.toByteArray().toList() }.toByteArray() +
            byteArrayOf(0,(type shr 8).toByte(), type.toByte(),0,1)
        return q
    }
    private fun packet(dns:ByteArray=query()):ByteArray {
        val p=ByteArray(28)+dns
        p[0]=0x45; put(p,2,p.size); put(p,6,0x4000); p[8]=64; p[9]=17
        client.copyInto(p,12); synthetic.copyInto(p,16); put(p,20,49123); put(p,22,53); put(p,24,p.size-20)
        return seal(p)
    }
    private fun tx(e:E,dns:ByteArray=query()) = (e.inspect(packet(dns),9) as E.Input.Forward).transaction
    private fun answer(t:E.Transaction, type:Int=1):ByteArray {
        val data = if(type==1) byteArrayOf(1,2,3,4) else ByteArray(16){it.toByte()}
        val dns=t.upstreamDns()+byteArrayOf(0xc0.toByte(),12,0,type.toByte(),0,1,0,0,0,60,0,data.size.toByte())+data
        put(dns,2,0x8180); put(dns,6,1)
        return dns
    }
    private fun assertPacket(p:ByteArray, id:Int, rcode:Int) {
        assertEquals(0x45,p[0].toInt()); assertEquals(p.size,u16(p,2))
        assertArrayEquals(synthetic,p.copyOfRange(12,16)); assertArrayEquals(client,p.copyOfRange(16,20))
        assertEquals(53,u16(p,20)); assertEquals(49123,u16(p,22))
        assertEquals(0,sum(p.copyOfRange(0,20))); assertEquals(0,udpChecksum(p))
        assertEquals(id,u16(p,28)); assertEquals(rcode,u16(p,30) and 15)
    }

    @Test fun matchedAAndAAAAUseOnlyApprovedResolverAndReturnValidPackets() {
        for(type in listOf(1,28)) {
            val e=engine(); val t=tx(e,query("Sub.SMART.example.com", type))
            assertEquals(E.Route.AUTHORIZED_PROVIDER,t.contract.route); assertArrayEquals(provider,t.contract.endpoint())
            assertTrue(t.contract.noFallback); assertTrue(t.contract.protectBeforeConnect); assertTrue(t.contract.bindPhysicalNetworkBeforeConnect)
            val dns=answer(t,type)
            val reply=e.response(t,dns,provider,53,9,9) as E.Output.Reply
            assertPacket(reply.packet,0x1234,0)
            assertArrayEquals(dns.copyOfRange(2,dns.size),reply.packet.copyOfRange(30,reply.packet.size))
            assertEquals(E.Reason.TRANSACTION_CONSUMED,(e.response(t,dns,provider,53,9,9) as E.Output.Failed).reason)
        }
    }

    @Test fun unmatchedOnlyOriginalAndMissingResolverExplicitFailure() {
        val e=engine(); val t=tx(e,query("evilsmart.example.com"))
        assertEquals(E.Route.ORIGINAL_NETWORK,t.contract.route); assertArrayEquals(original,t.contract.endpoint())
        val wrong=e.response(t,answer(t),provider,53,9,9) as E.Output.Failed
        assertEquals(E.Reason.RESPONSE_MISMATCH,wrong.reason); assertPacket(wrong.packet!!,0x1234,2)
        val denied=engine(null).inspect(packet(query("other.example.com")),9) as E.Input.Denied
        assertEquals(E.Reason.ORIGINAL_RESOLVER_UNAVAILABLE,denied.reason); assertPacket(denied.packet,0x1234,2)
    }

    @Test fun matchingUnsupportedTypesAndDotCannotLeak() {
        val e=engine()
        for(type in listOf(5,16,65,255)) {
            val denied=e.inspect(packet(query(type=type)),9) as E.Input.Denied
            assertEquals(E.Reason.POLICY_REFUSED,denied.reason); assertPacket(denied.packet,0x1234,5)
        }
        val dot=engine(d=draft.copy(transport=P.Transport.AUTHENTICATED_DOT_853, dotHostname="dns.example.com",
            plaintextDnsAcknowledged=false, authenticatedDotCapabilityConfirmed=true))
        val denied=dot.inspect(packet(),9) as E.Input.Denied
        assertEquals(E.Reason.DOT_NOT_IMPLEMENTED,denied.reason); assertPacket(denied.packet,0x1234,2)
    }

    @Test fun strictIpUdpAndDnsMalformedCases() {
        val e=engine()
        fun drop(p:ByteArray,r:E.Reason)=assertEquals(r,(e.inspect(p,9) as E.Input.Dropped).reason)
        drop(packet().apply{this[8]=63}, E.Reason.MALFORMED_IPV4)
        drop(packet()+byteArrayOf(0),E.Reason.MALFORMED_IPV4)
        drop(seal(packet().apply{this[0]=0x46}),E.Reason.MALFORMED_IPV4)
        drop(seal(packet().apply{put(this,6,0x2000)}),E.Reason.UNSUPPORTED_FRAGMENT)
        drop(seal(packet().apply{put(this,6,0x4001)}),E.Reason.UNSUPPORTED_FRAGMENT)
        drop(seal(packet().apply{this[9]=6}),E.Reason.TCP_NOT_IMPLEMENTED)
        drop(seal(packet().apply{this[9]=1}),E.Reason.UNSUPPORTED_PROTOCOL)
        drop(seal(packet().apply{this[19]=22}),E.Reason.WRONG_ENDPOINT)
        drop(seal(packet().apply{this[15]=22}),E.Reason.WRONG_ENDPOINT)
        drop(seal(packet().apply{put(this,24,8)}),E.Reason.MALFORMED_UDP)
        drop(packet().apply{put(this,26,0)},E.Reason.MALFORMED_UDP)
        drop(packet().apply{this[lastIndex]=2},E.Reason.MALFORMED_UDP)
        drop(seal(packet().apply{put(this,22,5353)}),E.Reason.MALFORMED_UDP)
        drop(packet(query().apply{put(this,4,2)}),E.Reason.MALFORMED_DNS)
        drop(packet(query().apply{put(this,10,1)}),E.Reason.MALFORMED_DNS)
        drop(packet(query()+byteArrayOf(0)),E.Reason.MALFORMED_DNS)
        drop(packet(query().apply{this[12]=0xc0.toByte()}),E.Reason.MALFORMED_DNS)
        drop(packet(query().apply{this[13]=0x20}),E.Reason.MALFORMED_DNS)
    }

    @Test fun upstreamMismatchTruncationAndMalformedRecordsFailExplicitly() {
        val e=engine()
        fun fails(reason:E.Reason, alter:(ByteArray)->ByteArray) {
            val t=tx(e); val result=e.response(t,alter(answer(t)),provider,53,9,9) as E.Output.Failed
            assertEquals(reason,result.reason); assertPacket(result.packet!!,0x1234,2)
        }
        fails(E.Reason.RESPONSE_MISMATCH){it.apply{this[0]=(this[0].toInt() xor 1).toByte()}}
        fails(E.Reason.RESPONSE_MISMATCH){it.apply{this[13]='X'.code.toByte()}}
        fails(E.Reason.RESPONSE_MISMATCH){it.apply{put(this,2,0x9180)}}
        fails(E.Reason.RESPONSE_TRUNCATED_TCP_REQUIRED){it.apply{put(this,2,0x8380)}}
        fails(E.Reason.UNSUPPORTED_RESPONSE){it.copyOf(it.size-1)}
        fails(E.Reason.UNSUPPORTED_RESPONSE){it+byteArrayOf(0)}
        fails(E.Reason.UNSUPPORTED_RESPONSE){it.apply{put(this,6,65)}}
        fails(E.Reason.UNSUPPORTED_RESPONSE){it.apply{this[query().size+1]=(query().size).toByte()}}
        fails(E.Reason.UNSUPPORTED_RESPONSE){it.apply{this[query().size+3]=16}}
        val t=tx(e); val wrong=e.response(t,answer(t),provider,5353,9,9) as E.Output.Failed
        assertEquals(E.Reason.RESPONSE_MISMATCH,wrong.reason)
    }

    @Test fun classicCompressedCnameAndNegativeAnswerSubset() {
        val e=engine()
        val t=tx(e)
        // Valid CNAME using a complete inline alias and pointer to QNAME's first label.
        val cname=t.upstreamDns()+byteArrayOf(0xc0.toByte(),12,0,5,0,1,0,0,0,60,0,8,
            5,'a'.code.toByte(),'l'.code.toByte(),'i'.code.toByte(),'a'.code.toByte(),'s'.code.toByte(),
            0xc0.toByte(),12)
        put(cname,2,0x8180); put(cname,6,1)
        assertPacket((e.response(t,cname,provider,53,9,9) as E.Output.Reply).packet,0x1234,0)
        val negative=tx(e)
        val nx=negative.upstreamDns().apply{put(this,2,0x8183)}
        assertPacket((e.response(negative,nx,provider,53,9,9) as E.Output.Reply).packet,0x1234,3)
    }

    @Test fun concurrentResponseAndFailureHaveExactlyOneTerminalPacket() {
        val e=engine(); val t=tx(e)
        val start=java.util.concurrent.CountDownLatch(1)
        val pool=java.util.concurrent.Executors.newFixedThreadPool(2)
        try {
            val a=pool.submit<E.Output>{start.await();e.response(t,answer(t),provider,53,9,9)}
            val b=pool.submit<E.Output>{start.await();e.failedTransport(t,9)}
            start.countDown()
            val outputs=listOf(a.get(2,java.util.concurrent.TimeUnit.SECONDS),b.get(2,java.util.concurrent.TimeUnit.SECONDS))
            assertEquals(1,outputs.count{it is E.Output.Reply || (it is E.Output.Failed && it.packet!=null)})
            assertEquals(1,outputs.count{it is E.Output.Failed && it.reason==E.Reason.TRANSACTION_CONSUMED})
        } finally { pool.shutdownNow() }
    }

    @Test fun lifecycleAndOneShotRefusal() {
        val e=engine(); val t=tx(e)
        val bad=e.response(t,answer(t),provider,53,9,10) as E.Output.Failed
        assertEquals(E.Reason.NETWORK_CHANGED,bad.reason); assertNull(bad.packet)
        assertEquals(E.Reason.NETWORK_CHANGED,(e.inspect(packet(),10) as E.Input.Dropped).reason)
        val t2=tx(e)
        assertEquals(E.Reason.TRANSACTION_CONSUMED,(engine().failedTransport(t2,9) as E.Output.Failed).reason)
        val f=e.failedTransport(t2,9) as E.Output.Failed
        assertEquals(E.Reason.TRANSPORT_FAILURE,f.reason); assertPacket(f.packet!!,0x1234,2)
        assertNull((e.response(t2,answer(t2),provider,53,9,9) as E.Output.Failed).packet)
        assertEquals(P.Refusal.RUNTIME_NOT_VERIFIED,P.runtimeRefusal())
    }

    @Test fun tcpRetryAuthorizationRequiresExactValidatedSourceIdAndQuestion() {
        val e=engine();val t=tx(e)
        val tc=answer(t).apply {put(this,2,0x8380)}
        assertEquals(E.Reason.RESPONSE_TRUNCATED_TCP_REQUIRED,e.inspectResponse(t,tc,provider,53))
        assertEquals(E.Reason.RESPONSE_MISMATCH,e.inspectResponse(t,tc,original,53))
        assertEquals(E.Reason.RESPONSE_MISMATCH,e.inspectResponse(t,tc,provider,54))
        val badId=tc.copyOf().apply {this[0]=(this[0].toInt() xor 1).toByte()}
        assertEquals(E.Reason.RESPONSE_MISMATCH,e.inspectResponse(t,badId,provider,53))
        val badQuestion=tc.copyOf().apply {this[13]='x'.code.toByte()}
        assertEquals(E.Reason.RESPONSE_MISMATCH,e.inspectResponse(t,badQuestion,provider,53))
        // Inspecting valid TC does not consume the transaction or authorize another resolver.
        assertTrue(e.response(t,answer(t),provider,53,9,9) is E.Output.Reply)
    }

    @Test fun productionTransportEntryRefusesBeforeConnectAndNeverRepeats() {
        val e=engine(); val t=tx(e)
        var protectCalls=0
        val binding=object : DirectDnsTransport.Binding {
            override fun currentEpoch()=9L
            override fun protect(socket: java.net.DatagramSocket):Boolean {
                assertFalse(socket.isConnected)
                protectCalls++
                return false // Never connect to the configured policy fixture's public IP.
            }
            override fun protect(socket: java.net.Socket):Boolean = error("must not open TCP")
            override fun bindPhysicalNetwork(socket: java.net.DatagramSocket, epoch:Long):Boolean = error("must not bind")
            override fun bindPhysicalNetwork(socket: java.net.Socket, epoch:Long):Boolean = error("must not bind")
        }
        val transport=DirectDnsTransport(binding)
        val denied=transport.run(e,t,DirectDnsTransport.Cancellation()) as E.Output.Failed
        assertEquals(E.Reason.TRANSPORT_FAILURE,denied.reason);assertPacket(denied.packet!!,0x1234,2)
        assertEquals(E.Reason.TRANSACTION_CONSUMED,(transport.run(e,t,DirectDnsTransport.Cancellation()) as E.Output.Failed).reason)
        assertEquals(1,protectCalls)
        val c=DirectDnsTransport.Cancellation().apply{cancel()}
        assertEquals(E.Reason.TRANSPORT_CANCELLED,(transport.run(e,tx(e),c) as E.Output.Failed).reason)
        assertEquals(1,protectCalls)
    }

    @Test fun deterministicMalformedFuzzNeverThrowsOrForwards() {
        val e=engine(); val r=Random(20270101)
        repeat(1500) {
            val b=r.nextBytes(r.nextInt(600))
            assertTrue(e.inspect(b,9) is E.Input.Dropped)
        }
        repeat(500) {
            val b=packet(r.nextBytes(r.nextInt(12,513)))
            assertTrue(e.inspect(b,9) is E.Input.Dropped)
        }
    }
}
