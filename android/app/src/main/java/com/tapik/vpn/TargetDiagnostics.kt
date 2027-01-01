package com.tapik.vpn

import java.io.Closeable
import java.net.IDN
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.ExecutionException
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** One explicitly authorized endpoint observation, not the aggregate Android Doctor.
 * No route/VPN/DNS setting changes, credentials, profile import, or telemetry upload.
 */
object TargetDiagnostics {
    enum class Kind { SITE, CONFIG }
    enum class Status { PASSED, FAILED, NOT_RUN, NOT_APPLICABLE, CANCELLED }
    enum class Evidence {
        PUBLIC_ADDRESS, LITERAL_ADDRESS, TCP_CONNECTED, TLS_VERIFIED, HTTP_STATUS,
        NO_ADDRESS, NON_PUBLIC_ADDRESS, RESOLVER_ERROR, TIME_LIMIT, TLS_HANDSHAKE_FAILED,
        TLS_ERROR, CONNECTION_ERROR, INVALID_RESPONSE, LOCAL_ERROR, CANCELLED
    }
    enum class Result { PREVIEW_ONLY, INCONCLUSIVE, OBSERVED_HTTP, OBSERVED_ENDPOINT, CANCELLED }
    data class Stage(val status: Status = Status.NOT_RUN, val evidence: Evidence? = null, val ms: Long? = null)
    data class Report(val kind: Kind, val result: Result, val dns: Stage, val tcp: Stage,
                      val tls: Stage, val http: Stage, val httpStatus: Int? = null) {
        val cause: String get() = "not_determined"
        val authenticatedTunnel: String get() = "not_measured"
        val packetLoss: String get() = "not_measured"
        val applicationQuality: String get() = "not_measured"
    }

    /** No host, port, key or name in toString(); the endpoint stays in memory only. */
    class Request internal constructor(internal val kind: Kind, internal val host: String,
        internal val port: Int, internal val tls: Boolean, internal val literal: InetAddress? = null) {
        override fun toString() = "TargetDiagnostics.Request(redacted)"
        override fun equals(other: Any?) = other is Request && kind == other.kind &&
                host == other.host && port == other.port && tls == other.tls && literal == other.literal
        override fun hashCode() = listOf(kind, host, port, tls, literal).hashCode()
    }

    private val label = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
    private val v4 = Regex("(?:0|[1-9][0-9]{0,2})(?:\\.(?:0|[1-9][0-9]{0,2})){3}")
    private fun validInput(value: String) = value.isNotEmpty() && value.length <= 512 &&
            value.none { it.isWhitespace() || it.isISOControl() }

    private fun hostname(value: String): String {
        require(validInput(value) && value.none { it in ":/@?#%\\\\" }) { "Invalid public hostname" }
        val host = try { IDN.toASCII(value.removeSuffix("."), IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT) }
            catch (_: Exception) { throw IllegalArgumentException("Invalid public hostname") }
        require(host.length <= 253 && '.' in host && host.split('.').all { label.matches(it) } &&
                host.substringAfterLast('.').any { !it.isDigit() } &&
                listOf(".local", ".localhost", ".internal", ".home.arpa", ".onion").none { host.endsWith(it) }) {
            "Invalid public hostname"
        }
        return host
    }

    fun site(value: String): Request {
        require(validInput(value)) { "Invalid public origin" }
        val lower = value.lowercase(Locale.ROOT)
        val scheme = if (lower.startsWith("http://")) "http" else "https"
        val raw = when {
            lower.startsWith("http://") -> value.substring(7)
            lower.startsWith("https://") -> value.substring(8)
            else -> value
        }.removeSuffix("/")
        return Request(Kind.SITE, hostname(raw), if (scheme == "https") 443 else 80, scheme == "https")
    }

    fun config(value: String, port: Int, tls: Boolean): Request {
        require(port in 1..65535 && validInput(value)) { "Invalid endpoint" }
        if (v4.matches(value)) {
            val parts = value.split('.').map { it.toInt() }
            require(parts.all { it in 0..255 }) { "Invalid public address" }
            val address = InetAddress.getByAddress(parts.map { it.toByte() }.toByteArray())
            require(publicAddress(address)) { "Non-public address refused" }
            return Request(Kind.CONFIG, value, port, tls, address)
        }
        return Request(Kind.CONFIG, hostname(value), port, tls)
    }

    // Conservative public unicast policy; mixed DNS answers fail closed.
    internal fun publicAddress(address: InetAddress): Boolean {
        if (address.isAnyLocalAddress || address.isLoopbackAddress || address.isLinkLocalAddress ||
            address.isSiteLocalAddress || address.isMulticastAddress) return false
        val b = address.address.map { it.toInt() and 255 }
        if (b.size == 4) {
            val (a, c, d) = b
            return !(a == 0 || a == 10 || a == 127 || a >= 224 || a == 100 && c in 64..127 ||
                    a == 169 && c == 254 || a == 172 && c in 16..31 ||
                    a == 192 && (c == 168 || c == 0 || c == 88 && d == 99) ||
                    a == 198 && (c in 18..19 || c == 51 && d == 100) ||
                    a == 203 && c == 0 && d == 113)
        }
        if (b.size != 16 || b[0] and 0xe0 != 0x20) return false
        // Avoid special assignments, document ranges and transition addresses.
        return !(b[0] == 0x20 && (b[1] == 0x02 || b[1] == 0x01 &&
                (b[2] <= 1 || b[2] == 0x0d && b[3] == 0xb8)) ||
                b[0] == 0x3f && b[1] == 0xff && b[2] and 0xf0 == 0)
    }

    class Cancelled : Exception()
    class Budget(private val cancelled: () -> Boolean, seconds: Int) {
        private val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds.toLong())
        fun check() {
            if (cancelled()) throw Cancelled()
            if (System.nanoTime() >= deadline) throw SocketTimeoutException()
        }
        fun millis(max: Int = 5000): Int {
            check()
            return minOf(max.toLong(), maxOf(1, TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime()))).toInt()
        }
        fun stopped(): Boolean = try { check(); false } catch (_: Exception) { true }
    }

    interface Connection : Closeable {
        fun verifiedTls(host: String, budget: Budget)
        fun head(host: String, budget: Budget): Int?
    }
    interface Io {
        fun resolve(host: String, budget: Budget): List<InetAddress>
        fun connect(address: InetAddress, port: Int, budget: Budget): Connection
    }

    private val resolverPool = ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS,
        SynchronousQueue<Runnable>(), { task -> Thread(task, "Target-dns").apply { isDaemon = true } })
    private val watchdog = ScheduledThreadPoolExecutor(1) { task ->
        Thread(task, "Target-socket-budget").apply { isDaemon = true }
    }.apply { removeOnCancelPolicy = true }

    /** Actual platform IO. The bounded resolver never queues another request behind a stuck
     * native OS lookup. The socket watchdog closes on budget expiry/cancel, including writes. */
    object PlatformIo : Io {
        override fun resolve(host: String, budget: Budget): List<InetAddress> {
            val task = try { resolverPool.submit(Callable { InetAddress.getAllByName(host).toList() }) }
                catch (_: RejectedExecutionException) { throw UnknownHostException() }
            val until = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            try {
                while (true) {
                    budget.check()
                    if (System.nanoTime() >= until) throw SocketTimeoutException()
                    try { return task.get(budget.millis(100).toLong(), TimeUnit.MILLISECONDS) }
                    catch (_: TimeoutException) {}
                    catch (e: ExecutionException) { throw (e.cause as? Exception ?: UnknownHostException()) }
                }
            } finally { task.cancel(true) }
        }

        override fun connect(address: InetAddress, port: Int, budget: Budget): Connection {
            val connection = PlatformConnection(budget)
            try { connection.connect(address, port); return connection }
            catch (e: Exception) { connection.close(); throw e }
        }
    }

    private class PlatformConnection(private val budget: Budget) : Connection {
        private val socket = AtomicReference(Socket())
        private val closed = AtomicBoolean(false)
        private val closer = watchdog.scheduleAtFixedRate({
            if (budget.stopped()) try { socket.get().close() } catch (_: Exception) {}
        }, 0, 50, TimeUnit.MILLISECONDS)

        fun connect(address: InetAddress, port: Int) {
            socket.get().connect(InetSocketAddress(address, port), budget.millis())
            budget.check()
        }

        override fun verifiedTls(host: String, budget: Budget) {
            val original = socket.get()
            val tls = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(original, host, original.port, true) as SSLSocket
            socket.set(tls)
            budget.check()
            tls.sslParameters = tls.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
            if (tls.sslParameters.endpointIdentificationAlgorithm != "HTTPS") throw SSLHandshakeException("Hostname verification unavailable")
            tls.soTimeout = budget.millis()
            tls.startHandshake()
            budget.check()
        }

        override fun head(host: String, budget: Budget): Int? {
            val current = socket.get()
            current.soTimeout = budget.millis()
            current.getOutputStream().apply {
                write(("HEAD / HTTP/1.1\r\nHost: " + host +
                        "\r\nUser-Agent: TapikVPN-sitecheck\r\nConnection: close\r\n\r\n").toByteArray(Charsets.US_ASCII))
                flush()
            }
            val line = StringBuilder()
            val input = current.getInputStream()
            repeat(512) {
                current.soTimeout = budget.millis()
                val b = input.read()
                if (b < 0) return null
                line.append(b.toChar())
                if (b == 10) {
                    val match = Regex("HTTP/1\\.[01] ([1-5][0-9]{2})(?: [^\\r\\n]*)?\\r\\n").matchEntire(line)
                    return match?.groupValues?.get(1)?.toIntOrNull()?.takeIf { it in 200..599 }
                }
            }
            return null
        }
        override fun close() {
            if (closed.compareAndSet(false, true)) {
                closer.cancel(false)
                try { socket.get().close() } catch (_: Exception) {}
            }
        }
    }

    fun preview(request: Request): Report = Report(request.kind, Result.PREVIEW_ONLY, Stage(), Stage(),
        if (request.tls) Stage() else Stage(Status.NOT_APPLICABLE),
        if (request.kind == Kind.SITE) Stage() else Stage(Status.NOT_APPLICABLE))

    fun run(request: Request, consent: Boolean = false, seconds: Int = 15,
            io: Io = PlatformIo, cancelled: () -> Boolean = { false }): Report {
        require(seconds in 1..20) { "Invalid time budget" }
        val checked = if (request.kind == Kind.SITE)
            site((if (request.tls) "https://" else "http://") + request.host)
        else config(request.host, request.port, request.tls)
        require(checked == request) { "Invalid endpoint request" }
        if (!consent) return preview(request)
        val initial = preview(request)
        var dns = initial.dns
        var tcp = initial.tcp
        var tls = initial.tls
        var http = initial.http
        var stage = "dns"
        var began = System.nanoTime()
        val budget = Budget(cancelled, seconds)
        var result = Result.INCONCLUSIVE
        var status: Int? = null
        var connection: Connection? = null

        fun mark(state: Status, evidence: Evidence) {
            val value = Stage(state, evidence, TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - began))
            when (stage) { "dns" -> dns = value; "tcp" -> tcp = value; "tls" -> tls = value; "http" -> http = value }
        }
        fun next(name: String) { stage = name; began = System.nanoTime(); budget.check() }
        try {
            budget.check()
            val addresses = request.literal?.let { listOf(it) } ?: io.resolve(request.host, budget)
            budget.check()
            if (addresses.isEmpty()) mark(Status.FAILED, Evidence.NO_ADDRESS)
            else if (addresses.size > 16 || addresses.any { !publicAddress(it) }) mark(Status.FAILED, Evidence.NON_PUBLIC_ADDRESS)
            else {
                if (request.literal != null) dns = Stage(Status.NOT_APPLICABLE, Evidence.LITERAL_ADDRESS)
                else mark(Status.PASSED, Evidence.PUBLIC_ADDRESS)
                next("tcp")
                connection = io.connect(addresses.first(), request.port, budget)
                budget.check()
                mark(Status.PASSED, Evidence.TCP_CONNECTED)
                if (request.tls) {
                    next("tls")
                    connection.verifiedTls(request.host, budget)
                    budget.check()
                    mark(Status.PASSED, Evidence.TLS_VERIFIED)
                }
                if (request.kind == Kind.SITE) {
                    next("http")
                    val code = connection.head(request.host, budget)
                    budget.check()
                    if (code != null && code in 200..599) {
                        status = code
                        mark(Status.PASSED, Evidence.HTTP_STATUS)
                        result = Result.OBSERVED_HTTP
                    } else mark(Status.FAILED, Evidence.INVALID_RESPONSE)
                } else result = Result.OBSERVED_ENDPOINT
            }
        } catch (e: Exception) {
            // Socket closure by the budget watchdog may surface as SocketException.
            val reason = try { budget.check(); e } catch (stopped: Exception) { stopped }
            if (reason is Cancelled) {
                mark(Status.CANCELLED, Evidence.CANCELLED)
                result = Result.CANCELLED
            } else {
                mark(Status.FAILED, when (reason) {
                    is SocketTimeoutException -> Evidence.TIME_LIMIT
                    is UnknownHostException -> Evidence.RESOLVER_ERROR
                    is SSLHandshakeException -> Evidence.TLS_HANDSHAKE_FAILED
                    is SSLException -> Evidence.TLS_ERROR
                    is java.io.IOException -> Evidence.CONNECTION_ERROR
                    else -> Evidence.LOCAL_ERROR
                })
            }
        } finally {
            try { connection?.close() } catch (_: Exception) {}
        }
        return Report(request.kind, result, dns, tcp, tls, http, status)
    }
}

/** Process-local single diagnostic lease. It does not configure or start a VPN. */
object TargetProbeLease {
    private val held = AtomicBoolean(false)
    fun acquire(): Boolean = held.compareAndSet(false, true)
    fun release() { held.set(false) }
    fun active(): Boolean = held.get()
}
