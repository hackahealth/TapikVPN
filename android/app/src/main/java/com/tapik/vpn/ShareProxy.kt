package com.tapik.vpn

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.util.Base64
import java.util.Collections
import java.util.concurrent.ExecutorService

/**
 * Shares the connection with devices on this phone's hotspot (or the same Wi-Fi):
 * one port that speaks SOCKS5 (CONNECT) and HTTP proxy (CONNECT and plain GET/POST).
 * Optional username/password. Traffic follows the same route as the phone's own (tunnel or direct).
 */
class ShareProxy(
    private val port: Int,
    private val user: String,
    private val password: String,
    private val open: (ByteArray) -> BridgeStream,
    private val relay: (Socket, InputStream, OutputStream, BridgeStream) -> Unit,
    private val pool: ExecutorService,
    private val log: (String) -> Unit,
) {
    private var server: ServerSocket? = null
    private val clients: MutableSet<Socket> = Collections.newSetFromMap(java.util.concurrent.ConcurrentHashMap())
    @Volatile private var running = false

    fun start() {
        val socket = ServerSocket(port, 256, InetAddress.getByName("0.0.0.0"))
        server = socket
        running = true
        pool.execute {
            while (running) {
                val client = try { socket.accept() } catch (_: IOException) { break }
                pool.execute { handle(client) }
            }
        }
    }

    fun stop() {
        running = false
        try { server?.close() } catch (_: IOException) {}
        for (c in clients.toList()) try { c.close() } catch (_: IOException) {}
        clients.clear()
    }

    private fun handle(client: Socket) {
        clients.add(client)
        try {
            client.tcpNoDelay = true
            client.soTimeout = 30_000
            val input = BufferedInputStream(client.getInputStream(), 65536)
            val output = client.getOutputStream()
            input.mark(1)
            val first = input.read()
            if (first < 0) return
            input.reset()
            if (first == 5) socks(client, input, output) else http(client, input, output)
        } catch (_: Exception) {
        } finally {
            try { client.close() } catch (_: IOException) {}
            clients.remove(client)
        }
    }

    private fun socks(client: Socket, input: InputStream, output: OutputStream) {
        BridgeProtocol.readByte(input)
        val methods = BridgeProtocol.readFully(input, BridgeProtocol.readByte(input))
        if (password.isNotEmpty()) {
            if (!methods.contains(2.toByte())) { output.write(byteArrayOf(5, 0xFF.toByte())); return }
            output.write(byteArrayOf(5, 2)); output.flush()
            if (BridgeProtocol.readByte(input) != 1) return
            val u = String(BridgeProtocol.readFully(input, BridgeProtocol.readByte(input)), Charsets.UTF_8)
            val p = String(BridgeProtocol.readFully(input, BridgeProtocol.readByte(input)), Charsets.UTF_8)
            if (u != user || p != password) { output.write(byteArrayOf(1, 1)); return }
            output.write(byteArrayOf(1, 0)); output.flush()
        } else {
            output.write(byteArrayOf(5, 0)); output.flush()
        }
        val header = BridgeProtocol.readFully(input, 3)
        val address = BridgeProtocol.readSocksAddress(input)
        if (header[1].toInt() != 1) { output.write(byteArrayOf(5, 7, 0, 1, 0, 0, 0, 0, 0, 0)); return }
        val stream = try {
            open(address)
        } catch (e: BridgeException) {
            val code = when (e.status) { 2 -> 2; 3 -> 4; 4 -> 4; else -> 1 }
            output.write(byteArrayOf(5, code.toByte(), 0, 1, 0, 0, 0, 0, 0, 0))
            return
        }
        output.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0)); output.flush()
        client.soTimeout = 0
        relay(client, input, output, stream)
    }

    private fun http(client: Socket, input: InputStream, output: OutputStream) {
        val head = readHead(input) ?: return
        val lines = head.split("\r\n")
        val parts = lines[0].split(" ")
        if (parts.size < 3) return
        val headers = lines.drop(1).filter { it.isNotEmpty() }
        if (password.isNotEmpty()) {
            val auth = headers.firstOrNull { it.lowercase().startsWith("proxy-authorization:") }
                ?.substringAfter(':')?.trim() ?: ""
            val expected = "Basic " + Base64.getEncoder().encodeToString("$user:$password".toByteArray(Charsets.UTF_8))
            if (auth != expected) {
                output.write(("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"TapikVPN\"\r\n" +
                    "Content-Length: 0\r\nConnection: close\r\n\r\n").toByteArray(Charsets.US_ASCII))
                return
            }
        }
        val method = parts[0].uppercase()
        val target = parts[1]
        val (host, port, path) = if (method == "CONNECT") {
            val (h, p) = splitHostPort(target, 443)
            Triple(h, p, "")
        } else {
            if (!target.startsWith("http://", ignoreCase = true)) {
                output.write("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
                return
            }
            val rest = target.substring(7)
            val slash = rest.indexOf('/').let { if (it < 0) rest.length else it }
            val (h, p) = splitHostPort(rest.substring(0, slash), 80)
            Triple(h, p, rest.substring(slash).ifEmpty { "/" })
        }
        val stream = try {
            open(BridgeProtocol.encodeAddress(host, port))
        } catch (e: BridgeException) {
            output.write("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
            return
        }
        if (method == "CONNECT") {
            output.write("HTTP/1.1 200 Connection established\r\n\r\n".toByteArray(Charsets.US_ASCII))
            output.flush()
        } else {
            val forward = StringBuilder("${parts[0]} $path ${parts[2]}\r\n")
            for (h in headers) {
                val name = h.substringBefore(':').trim().lowercase()
                if (name.startsWith("proxy-") || name == "connection" || name == "keep-alive") continue
                forward.append(h).append("\r\n")
            }
            // One request per connection: the next one may be for another site.
            forward.append("Connection: close\r\n\r\n")
            stream.writeMessage(forward.toString().toByteArray(Charsets.ISO_8859_1))
        }
        client.soTimeout = 0
        relay(client, input, output, stream)
    }

    private fun splitHostPort(text: String, default: Int): Pair<String, Int> {
        if (text.startsWith("[")) {
            val end = text.indexOf(']')
            val host = text.substring(1, end)
            val port = text.substring(end + 1).removePrefix(":").toIntOrNull() ?: default
            return host to port
        }
        val idx = text.lastIndexOf(':')
        return if (idx > 0 && text.indexOf(':') == idx) text.substring(0, idx) to (text.substring(idx + 1).toIntOrNull() ?: default)
        else text to default
    }

    private fun readHead(input: InputStream): String? {
        val buffer = ByteArrayOutputStream()
        var matched = 0
        val end = byteArrayOf(13, 10, 13, 10)
        while (matched < 4) {
            val b = input.read()
            if (b < 0) return null
            buffer.write(b)
            matched = if (b == end[matched].toInt()) matched + 1 else if (b == 13) 1 else 0
            if (buffer.size() > 32768) return null
        }
        return buffer.toString("ISO-8859-1").removeSuffix("\r\n\r\n")
    }

    companion object {
        /** IPv4 addresses other devices can use to reach this phone (hotspot, Wi-Fi, USB/Bluetooth tethering). */
        fun localAddresses(): List<Pair<String, String>> {
            val out = ArrayList<Pair<String, String>>()
            try {
                for (nif in NetworkInterface.getNetworkInterfaces()) {
                    if (!nif.isUp || nif.isLoopback) continue
                    val name = nif.name
                    if (name.startsWith("tun") || name.startsWith("rmnet") || name.startsWith("ccmni") ||
                        name.startsWith("dummy") || name.startsWith("p2p")) continue
                    for (address in nif.inetAddresses) {
                        if (address is Inet4Address && address.isSiteLocalAddress) out += name to address.hostAddress!!
                    }
                }
            } catch (_: Exception) {
            }
            return out.sortedBy { (name, _) -> if (name.startsWith("ap") || name.startsWith("swlan") || name.contains("softap")) 0 else 1 }
        }
    }
}
