package com.tapik.vpn

import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Isolated IPv4/UDP DNS packet proof, NOT an Android network service. No sockets or
 * route installation. Only classic single-question (<=512 byte) DNS is supported.
 * The owner must keep DirectSmartDnsPolicy.runtimeRefusal() enforced.
 */
internal class DirectDnsPacketEngine(
    private val profile: DirectSmartDnsPolicy.Profile,
    clientIpv4: ByteArray,
    syntheticDnsIpv4: ByteArray,
    originalNetworkResolver: ByteArray?,
    private val networkEpoch: Long,
) {
    enum class Reason {
        MALFORMED_IPV4, WRONG_ENDPOINT, UNSUPPORTED_FRAGMENT, TCP_NOT_IMPLEMENTED,
        UNSUPPORTED_PROTOCOL, MALFORMED_UDP, MALFORMED_DNS, POLICY_REFUSED,
        DOT_NOT_IMPLEMENTED, ORIGINAL_RESOLVER_UNAVAILABLE, TRANSPORT_FAILURE,
        RESPONSE_MISMATCH, RESPONSE_TRUNCATED_TCP_REQUIRED, UNSUPPORTED_RESPONSE,
        NETWORK_CHANGED, TRANSACTION_CONSUMED, TRANSPORT_CANCELLED
    }

    sealed interface Input {
        data class Dropped(val reason: Reason) : Input
        data class Denied(val reason: Reason, val packet: ByteArray) : Input
        data class Forward(val transaction: Transaction) : Input
    }
    sealed interface Output {
        data class Reply(val packet: ByteArray) : Output
        data class Failed(val reason: Reason, val packet: ByteArray?) : Output
    }
    enum class Route { AUTHORIZED_PROVIDER, ORIGINAL_NETWORK }

    /**
     * A future transport MUST create a fresh, ephemeral UDP socket, protect it from
     * the VPN, bind it to the exact verified underlying physical Network BEFORE
     * connect, connect the exact endpoint to port 53, verify actual source and
     * deadline, and read <=513 bytes. Return only one response to this transaction.
     * The engine neither implements nor proves this socket/Android contract.
     * A route error must not invoke any alternative endpoint, resolver, or transport.
     */
    class SocketContract internal constructor(val route: Route, endpoint: ByteArray, val epoch: Long) {
        private val address = endpoint.copyOf()
        fun endpoint(): ByteArray = address.copyOf()
        val port = 53
        val protectBeforeConnect = true
        val bindPhysicalNetworkBeforeConnect = true
        val noFallback = true
        val deadlineMs = 3_000
    }

    class Transaction internal constructor(
        internal val owner: DirectDnsPacketEngine, val contract: SocketContract,
        internal val sourcePort: Int, request: ByteArray, upstream: ByteArray,
        internal val questionEnd: Int
    ) {
        private val original = request.copyOf()
        private val outbound = upstream.copyOf()
        private val claimed = AtomicBoolean(false)
        private val transportClaimed = AtomicBoolean(false)
        internal fun claimTransport(): Boolean = transportClaimed.compareAndSet(false, true)
        fun upstreamDns(): ByteArray = outbound.copyOf()
        internal fun originalDns(): ByteArray = original.copyOf()
        internal fun claim(): Boolean = claimed.compareAndSet(false, true)
    }

    private val client = ipv4(clientIpv4)
    private val synthetic = ipv4(syntheticDnsIpv4)
    private val original = originalNetworkResolver?.let(::ipv4)
    private val provider = profile.resolverIpv4.split('.').map { it.toInt().toByte() }.toByteArray()
    private val random = SecureRandom()

    init {
        require(networkEpoch > 0 && !client.contentEquals(synthetic))
        require(usableUnicast(client) && usableUnicast(synthetic))
        require(original == null || (usableUnicast(original) && !original.contentEquals(synthetic) &&
            !original.contentEquals(client)))
    }

    fun inspect(packet: ByteArray, currentNetworkEpoch: Long): Input {
        if (currentNetworkEpoch != networkEpoch) return Input.Dropped(Reason.NETWORK_CHANGED)
        // A fixed 20-byte IPv4 header: reject all options and any trailing bytes.
        if (packet.size !in 20..540 || octet(packet, 0) != 0x45 ||
            u16(packet, 2) != packet.size || octet(packet, 8) == 0 ||
            checksum(packet, 0, 20) != 0xffff) return Input.Dropped(Reason.MALFORMED_IPV4)
        if (!packet.copyOfRange(12, 16).contentEquals(client) ||
            !packet.copyOfRange(16, 20).contentEquals(synthetic)) return Input.Dropped(Reason.WRONG_ENDPOINT)
        if ((u16(packet, 6) and 0xbfff) != 0) return Input.Dropped(Reason.UNSUPPORTED_FRAGMENT)
        if (octet(packet, 9) == 6) return Input.Dropped(Reason.TCP_NOT_IMPLEMENTED)
        if (octet(packet, 9) != 17) return Input.Dropped(Reason.UNSUPPORTED_PROTOCOL)
        if (packet.size < 40 || u16(packet, 20) == 0 || u16(packet, 22) != 53 ||
            u16(packet, 24) != packet.size - 20 || u16(packet, 26) == 0 ||
            udpSum(packet) != 0xffff) return Input.Dropped(Reason.MALFORMED_UDP)
        val dns = packet.copyOfRange(28, packet.size)
        // Standard query; no EDNS, multiple questions, compression in QNAME, or extra data.
        if (u16(dns, 2) and 0xfeff != 0 || u16(dns, 4) != 1 ||
            (6..10 step 2).any { u16(dns, it) != 0 }) return Input.Dropped(Reason.MALFORMED_DNS)
        val labels = mutableSetOf<Int>()
        val q = parseName(dns, 12, labels, false) ?: return Input.Dropped(Reason.MALFORMED_DNS)
        if (q.end + 4 != dns.size) return Input.Dropped(Reason.MALFORMED_DNS)
        val source = u16(packet, 20)
        val plan = DirectSmartDnsPolicy.planQuestion(profile, q.text, u16(dns, q.end), u16(dns, q.end + 2))
        val route: Route
        val endpoint: ByteArray
        when (plan) {
            DirectSmartDnsPolicy.QueryPlan.AUTHORIZED_PROVIDER_UDP_TCP_53 -> {
                route = Route.AUTHORIZED_PROVIDER
                endpoint = provider
            }
            DirectSmartDnsPolicy.QueryPlan.ORIGINAL_NETWORK_DNS_ONLY -> {
                // Do not allow configured provider as a silent substitute when physical resolver is missing.
                route = Route.ORIGINAL_NETWORK
                endpoint = original ?: return Input.Denied(Reason.ORIGINAL_RESOLVER_UNAVAILABLE, errorPacket(source, dns, 2))
            }
            DirectSmartDnsPolicy.QueryPlan.AUTHORIZED_PROVIDER_DOT_853 ->
                return Input.Denied(Reason.DOT_NOT_IMPLEMENTED, errorPacket(source, dns, 2))
            DirectSmartDnsPolicy.QueryPlan.REFUSE ->
                return Input.Denied(Reason.POLICY_REFUSED, errorPacket(source, dns, 5))
        }
        // Separate unpredictable upstream ID; downstream ID restored on valid response.
        val outbound = dns.copyOf()
        put16(outbound, 0, random.nextInt(65536))
        return Input.Forward(Transaction(this, SocketContract(route, endpoint, networkEpoch), source, dns, outbound, dns.size))
    }

    /**
     * Actual observed source and bound epoch are transport facts, never selections
     * supplied by an untrusted responder. This is one-shot even on failure.
     */
    internal fun inspectResponse(tx: Transaction, dns: ByteArray, observedSource: ByteArray, observedPort: Int): Reason? {
        if (tx.owner !== this || observedPort != 53 || !observedSource.contentEquals(tx.contract.endpoint()) ||
            dns.size !in tx.questionEnd..512) return Reason.RESPONSE_MISMATCH
        val upstream = tx.upstreamDns()
        val flags = u16(dns, 2)
        if (u16(dns, 0) != u16(upstream, 0) || flags and 0xf840 != 0x8000 ||
            (flags and 0x100) != (u16(upstream, 2) and 0x100) ||
            u16(dns, 4) != 1 ||
            !dns.copyOfRange(12, tx.questionEnd).contentEquals(upstream.copyOfRange(12, tx.questionEnd)))
            return Reason.RESPONSE_MISMATCH
        // TC may legitimately omit/partially contain declared records. Only the
        // validated source, header and full exact question can authorize TCP retry.
        if (flags and 0x200 != 0) return Reason.RESPONSE_TRUNCATED_TCP_REQUIRED
        return if (validRecords(dns, tx.questionEnd)) null else Reason.UNSUPPORTED_RESPONSE
    }

    fun response(tx: Transaction, dns: ByteArray, observedSource: ByteArray, observedPort: Int,
                 boundEpoch: Long, currentNetworkEpoch: Long): Output {
        if (tx.owner !== this || !tx.claim()) return Output.Failed(Reason.TRANSACTION_CONSUMED, null)
        if (boundEpoch != networkEpoch || currentNetworkEpoch != networkEpoch)
            return Output.Failed(Reason.NETWORK_CHANGED, null)
        inspectResponse(tx, dns, observedSource, observedPort)?.let {
            return Output.Failed(it, errorPacket(tx.sourcePort, tx.originalDns(), 2))
        }
        val downstream = dns.copyOf()
        put16(downstream, 0, u16(tx.originalDns(), 0))
        return Output.Reply(replyPacket(tx.sourcePort, downstream))
    }

    internal fun cancelTransport(tx: Transaction): Output {
        if (tx.owner !== this || !tx.claim()) return Output.Failed(Reason.TRANSACTION_CONSUMED, null)
        return Output.Failed(Reason.TRANSPORT_CANCELLED, null)
    }

    fun failedTransport(tx: Transaction, currentNetworkEpoch: Long): Output {
        if (tx.owner !== this || !tx.claim()) return Output.Failed(Reason.TRANSACTION_CONSUMED, null)
        if (currentNetworkEpoch != networkEpoch) return Output.Failed(Reason.NETWORK_CHANGED, null)
        return Output.Failed(Reason.TRANSPORT_FAILURE, errorPacket(tx.sourcePort, tx.originalDns(), 2))
    }

    private fun errorPacket(port: Int, query: ByteArray, rcode: Int): ByteArray {
        val dns = query.copyOf()
        put16(dns, 2, 0x8000 or (u16(query, 2) and 0x100) or rcode)
        return replyPacket(port, dns)
    }

    private fun replyPacket(port: Int, dns: ByteArray): ByteArray {
        val p = ByteArray(28 + dns.size)
        p[0] = 0x45
        put16(p, 2, p.size)
        put16(p, 6, 0x4000)
        p[8] = 64
        p[9] = 17
        synthetic.copyInto(p, 12)
        client.copyInto(p, 16)
        put16(p, 20, 53)
        put16(p, 22, port)
        put16(p, 24, dns.size + 8)
        dns.copyInto(p, 28)
        put16(p, 10, checksum(p, 0, 20).inv() and 0xffff)
        val check = udpSum(p).inv() and 0xffff
        put16(p, 26, if (check == 0) 0xffff else check)
        return p
    }

    private data class Name(val text: String, val end: Int)

    /**
     * Compression only to an earlier already-known label boundary, never arbitrary
     * bytes, forward pointers or loops. Expanded classic DNS name <=255 bytes.
     */
    private fun parseName(dns: ByteArray, start: Int, known: MutableSet<Int>, compressed: Boolean): Name? {
        var pos = start
        var end = -1
        var expanded = 1
        val labels = mutableListOf<String>()
        val visited = mutableSetOf<Int>()
        while (pos in dns.indices && visited.add(pos)) {
            val n = octet(dns, pos)
            if (n == 0) {
                known.add(pos)
                return Name(labels.joinToString("."), if (end < 0) pos + 1 else end)
            }
            if (n and 0xc0 == 0xc0) {
                if (!compressed || pos + 1 >= dns.size) return null
                val target = ((n and 0x3f) shl 8) or octet(dns, pos + 1)
                if (target >= pos || target !in known) return null
                known.add(pos)
                if (end < 0) end = pos + 2
                pos = target
                continue
            }
            if (n !in 1..63 || pos + n >= dns.size || expanded + n + 1 > 255) return null
            val label = dns.copyOfRange(pos + 1, pos + 1 + n)
            if (label.any { val c = it.toInt() and 255; c !in 45..122 || !(c in 48..57 || c in 65..90 || c in 97..122 || c == 45 || c == 95) }) return null
            known.add(pos)
            labels.add(label.toString(Charsets.US_ASCII))
            expanded += n + 1
            pos += n + 1
        }
        return null
    }

    /** Small proof subset: A, AAAA, NS, CNAME, PTR and SOA IN records only. */
    private fun validRecords(dns: ByteArray, questionEnd: Int): Boolean {
        val known = mutableSetOf<Int>()
        if (parseName(dns, 12, known, false)?.end != questionEnd - 4) return false
        val count = u16(dns, 6) + u16(dns, 8) + u16(dns, 10)
        if (count > 64) return false
        var pos = questionEnd
        repeat(count) {
            val name = parseName(dns, pos, known, true) ?: return false
            pos = name.end
            if (pos + 10 > dns.size || u16(dns, pos + 2) != 1) return false
            val type = u16(dns, pos)
            val length = u16(dns, pos + 8)
            val data = pos + 10
            val end = data + length
            if (end > dns.size) return false
            val valid = when (type) {
                1 -> length == 4
                28 -> length == 16
                2, 5, 12 -> parseName(dns, data, known, true)?.end == end
                6 -> {
                    val m = parseName(dns, data, known, true)?.end ?: return false
                    val r = parseName(dns, m, known, true)?.end ?: return false
                    r + 20 == end
                }
                else -> false
            }
            if (!valid) return false
            pos = end
        }
        return pos == dns.size
    }

    companion object {
        private fun ipv4(bytes: ByteArray): ByteArray { require(bytes.size == 4); return bytes.copyOf() }
        private fun usableUnicast(bytes: ByteArray): Boolean = octet(bytes, 0) in 1..223 &&
            octet(bytes, 0) != 127 && !bytes.all { it == (-1).toByte() }
        private fun octet(b: ByteArray, i: Int) = b[i].toInt() and 255
        private fun u16(b: ByteArray, i: Int) = (octet(b, i) shl 8) or octet(b, i + 1)
        private fun put16(b: ByteArray, i: Int, v: Int) { b[i] = (v shr 8).toByte(); b[i + 1] = v.toByte() }
        private fun checksum(b: ByteArray, start: Int, length: Int, initial: Int = 0): Int {
            var sum = initial
            var pos = start
            while (pos + 1 < start + length) { sum += u16(b, pos); pos += 2 }
            if (pos < start + length) sum += octet(b, pos) shl 8
            while (sum ushr 16 != 0) sum = (sum and 0xffff) + (sum ushr 16)
            return sum
        }
        private fun udpSum(b: ByteArray): Int =
            checksum(b, 20, b.size - 20, checksum(b, 12, 8) + 17 + b.size - 20)
    }
}
