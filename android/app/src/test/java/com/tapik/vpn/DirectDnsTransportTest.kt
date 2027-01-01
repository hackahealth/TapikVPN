package com.tapik.vpn

import org.junit.Assert.*
import org.junit.Test
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.*
import java.util.Collections
import java.util.concurrent.*
import java.util.concurrent.atomic.AtomicLong
import com.tapik.vpn.DirectDnsTransport as T

class DirectDnsTransportTest {
    private val loop = InetAddress.getByAddress(byteArrayOf(127,0,0,1))
    private val query = byteArrayOf(0x12,0x34,1,0,0,1,0,0,0,0,0,0,1,97,0,0,1,0,1)
    private class Binding : T.Binding {
        val epoch = AtomicLong(7)
        val calls = Collections.synchronizedList(mutableListOf<String>())
        var protectAllowed = true
        var bindAllowed = true
        var tcpBindAllowed = true
        override fun currentEpoch() = epoch.get()
        override fun protect(socket: DatagramSocket): Boolean {
            assertFalse(socket.isConnected); calls.add("UDP protect"); return protectAllowed
        }
        override fun protect(socket: Socket): Boolean {
            assertFalse(socket.isConnected); calls.add("TCP protect"); return protectAllowed
        }
        override fun bindPhysicalNetwork(socket: DatagramSocket, epoch: Long): Boolean {
            assertFalse(socket.isConnected); assertEquals(this.epoch.get(),epoch)
            calls.add("UDP bind"); return bindAllowed
        }
        override fun bindPhysicalNetwork(socket: Socket, epoch: Long): Boolean {
            assertFalse(socket.isConnected); assertEquals(this.epoch.get(),epoch)
            calls.add("TCP bind"); return bindAllowed && tcpBindAllowed
        }
    }
    private fun response(request: ByteArray, truncated: Boolean) = request.copyOf().apply {
        this[2] = if(truncated) 0x83.toByte() else 0x81.toByte(); this[3]=0x80.toByte()
    }
    private fun validTc(reply:T.Received):Boolean = reply.dns.contentEquals(response(query,true))
    private fun expectIo(block:()->Unit) { try {block();fail("expected safe transport error")} catch (_:IOException){} }

    private inner class Fixture : AutoCloseable {
        val udp=DatagramSocket(InetSocketAddress(loop,0))
        val endpoint=InetSocketAddress(loop,udp.localPort)
        val tcp=ServerSocket().apply { bind(endpoint); soTimeout=700 }
        private val worker=Executors.newCachedThreadPool { r -> Thread(r,"dns-fixture").apply{isDaemon=true} }
        init {udp.soTimeout=1500}
        fun udpAnswer(answer:(ByteArray)->ByteArray?, delay:Long=0):Future<ByteArray> = worker.submit<ByteArray> {
            val p=DatagramPacket(ByteArray(513),513); udp.receive(p)
            val q=p.data.copyOf(p.length)
            if(delay>0) Thread.sleep(delay)
            answer(q)?.let{udp.send(DatagramPacket(it,it.size,p.socketAddress))}
            q
        }
        fun tcpAnswer(answer:(ByteArray)->ByteArray?, delay:Long=0, declaredLength:Int?=null):Future<ByteArray> =
            worker.submit<ByteArray>{
                tcp.accept().use{s ->
                    s.soTimeout=1000
                    val input=DataInputStream(s.getInputStream())
                    val n=input.readUnsignedShort()
                    assertTrue(n in 12..512)
                    val q=ByteArray(n);input.readFully(q)
                    if(delay>0) Thread.sleep(delay)
                    answer(q)?.let{
                        // Deliberately split frame delivery; real transport must reassemble.
                        val output=DataOutputStream(s.getOutputStream())
                        output.writeShort(declaredLength?:it.size);output.flush()
                        if ((declaredLength ?: it.size) in 12..512) for(b in it) output.writeByte(b.toInt())
                        output.flush()
                    }
                    q
                }
            }
        fun noTcpConnection() {
            tcp.soTimeout=100
            try {tcp.accept().close();fail("unexpected TCP retry")} catch (_:SocketTimeoutException){}
        }
        override fun close() { udp.close();tcp.close();worker.shutdownNow() }
    }

    @Test fun classicUdpLoopbackAndProtectThenBind() = Fixture().use{f ->
        val b=Binding();val u=f.udpAnswer({response(it,false)})
        val r=T(b).exchange(f.endpoint,query,7,1500,T.Cancellation(),::validTc)
        assertArrayEquals(query,u.get(1,TimeUnit.SECONDS))
        assertEquals(f.endpoint,r.source);assertFalse(r.viaTcp);assertArrayEquals(response(query,false),r.dns)
        assertEquals(listOf("UDP protect","UDP bind"),b.calls)
        f.noTcpConnection()
    }

    @Test fun validatedTcRetriesTcpSameExactEndpointOnly() = Fixture().use{f ->
        val b=Binding();val u=f.udpAnswer({response(it,true)});val t=f.tcpAnswer({response(it,false)})
        val r=T(b).exchange(f.endpoint,query,7,1500,T.Cancellation(),::validTc)
        assertArrayEquals(query,u.get(1,TimeUnit.SECONDS));assertArrayEquals(query,t.get(1,TimeUnit.SECONDS))
        assertEquals(f.endpoint,r.source);assertTrue(r.viaTcp);assertArrayEquals(response(query,false),r.dns)
        assertEquals(listOf("UDP protect","UDP bind","TCP protect","TCP bind"),b.calls)
        f.noTcpConnection()
    }

    @Test fun forgedTcAndOversizedUdpNeverRetryTcp() {
        for(answer in listOf<(ByteArray)->ByteArray>(
            {response(it,true).apply{this[0]=0}},
            {ByteArray(513).apply{this[2]=0x83.toByte()}},
            {response(it,false)})) Fixture().use{f ->
            val b=Binding();val u=f.udpAnswer(answer)
            val r=T(b).exchange(f.endpoint,query,7,1000,T.Cancellation(),::validTc)
            u.get(1,TimeUnit.SECONDS);assertFalse(r.viaTcp)
            assertEquals(listOf("UDP protect","UDP bind"),b.calls);f.noTcpConnection()
        }
    }

    @Test fun protectAndBindRefusalNeverSend() {
        for(protect in listOf(false,true)) Fixture().use{f ->
            val b=Binding().apply {protectAllowed=protect;bindAllowed=false}
            expectIo{T(b).exchange(f.endpoint,query,7,500,T.Cancellation(),::validTc)}
            assertEquals(if(protect)listOf("UDP protect","UDP bind")else listOf("UDP protect"),b.calls)
            f.udp.soTimeout=100
            try {f.udp.receive(DatagramPacket(ByteArray(32),32));fail("DNS sent without verified binding")}catch(_:SocketTimeoutException){}
            f.noTcpConnection()
        }
    }

    @Test fun tcpBindingRefusalAfterValidTcStillNeverConnects() = Fixture().use{f ->
        val b=Binding().apply{tcpBindAllowed=false}
        val u=f.udpAnswer({response(it,true)})
        expectIo{T(b).exchange(f.endpoint,query,7,1000,T.Cancellation(),::validTc)}
        assertArrayEquals(query,u.get(1,TimeUnit.SECONDS))
        assertEquals(listOf("UDP protect","UDP bind","TCP protect","TCP bind"),b.calls)
        f.noTcpConnection()
    }

    @Test fun oneDeadlineIncludesUdpAndTcpRead() = Fixture().use{f ->
        val b=Binding();val u=f.udpAnswer({response(it,true)},200);val t=f.tcpAnswer({response(it,false)},550)
        val start=System.nanoTime()
        expectIo{T(b).exchange(f.endpoint,query,7,500,T.Cancellation(),::validTc)}
        val ms=(System.nanoTime()-start)/1_000_000
        assertTrue("deadline elapsed: $ms", ms in 400..850)
        assertArrayEquals(query,u.get(1,TimeUnit.SECONDS))
        assertEquals(listOf("UDP protect","UDP bind","TCP protect","TCP bind"),b.calls)
        // The fixture may later encounter a broken pipe after the bounded client closes.
        t.cancel(true)
        Unit
    }

    @Test fun udpTimeoutNeverRetries() = Fixture().use{f ->
        val b=Binding();val u=f.udpAnswer({null});val start=System.nanoTime()
        expectIo{T(b).exchange(f.endpoint,query,7,250,T.Cancellation(),::validTc)}
        assertTrue((System.nanoTime()-start)/1_000_000 in 200..700)
        assertArrayEquals(query,u.get(1,TimeUnit.SECONDS));assertEquals(listOf("UDP protect","UDP bind"),b.calls)
        f.noTcpConnection()
    }

    @Test fun tcpOversizeAndIncompleteFramesFailBoundedly() {
        for(length in listOf(11,513,65535,100)) Fixture().use{f ->
            val b=Binding();val u=f.udpAnswer({response(it,true)});val t=f.tcpAnswer({response(it,false)},declaredLength=length)
            expectIo{T(b).exchange(f.endpoint,query,7,1200,T.Cancellation(),::validTc)}
            assertArrayEquals(query,u.get(1,TimeUnit.SECONDS));assertArrayEquals(query,t.get(1,TimeUnit.SECONDS))
            assertEquals(listOf("UDP protect","UDP bind","TCP protect","TCP bind"),b.calls)
            f.noTcpConnection()
        }
    }

    @Test fun cancellationAndEpochChangeStopWaiting() {
        for(cancel in listOf(true,false)) Fixture().use{f ->
            val b=Binding();val c=T.Cancellation();val u=f.udpAnswer({null})
            val pool=Executors.newSingleThreadExecutor()
            try {
                val result=pool.submit<Boolean>{
                    try{T(b).exchange(f.endpoint,query,7,2500,c,::validTc);false}catch(_:IOException){true}
                }
                assertArrayEquals(query,u.get(1,TimeUnit.SECONDS))
                val start=System.nanoTime()
                if(cancel)c.cancel() else b.epoch.set(8)
                assertTrue(result.get(700,TimeUnit.MILLISECONDS))
                assertTrue((System.nanoTime()-start)/1_000_000<700)
                assertEquals(listOf("UDP protect","UDP bind"),b.calls);f.noTcpConnection()
            }finally{pool.shutdownNow()}
        }
    }
}
