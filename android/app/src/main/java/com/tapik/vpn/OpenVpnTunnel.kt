package com.tapik.vpn

import android.content.Context
import android.net.LocalServerSocket
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.os.ParcelFileDescriptor
import java.io.File
import java.io.FileDescriptor
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress

/**
 * OpenVPN through the OpenVPN 2 program (libopenvpn.so, built by scripts/build-openvpn.sh with TARGET_ANDROID).
 * OpenVPN asks this class, over its management socket, to protect its sockets from the VPN, to configure the
 * interface and to open it; the VpnService.Builder is filled from those requests and the tun fd is passed back.
 */
class OpenVpnTunnel(
    private val context: Context,
    private val config: String,
    private val username: String,
    private val password: String,
    /** Called with the OpenVPN socket fd: VpnService.protect(fd). */
    private val protect: (Int) -> Boolean,
    /** Builds and establishes the VPN with what OpenVPN asked for. */
    private val establish: (Settings) -> ParcelFileDescriptor?,
    private val log: (String) -> Unit,
) {
    class Settings {
        var address = ""
        var prefix = 32
        var mtu = 1500
        var address6 = ""
        var prefix6 = 128
        val dns = mutableListOf<String>()
        var domain = ""
        val routes = mutableListOf<Pair<String, Int>>()
        val routes6 = mutableListOf<Pair<String, Int>>()
    }

    @Volatile var bytesIn = 0L; private set
    @Volatile var bytesOut = 0L; private set
    @Volatile var connected = false; private set
    @Volatile var lastError = ""; private set

    private var process: Process? = null
    private var server: LocalServerSocket? = null
    private var serverSocket: LocalSocket? = null
    private var client: LocalSocket? = null
    private var out: OutputStream? = null
    private var tun: ParcelFileDescriptor? = null
    private var settings = Settings()
    @Volatile private var stopped = false
    private val connectedLock = Object()

    fun start(timeoutMs: Long = 60_000) {
        val dir = File(context.filesDir, "openvpn").apply { mkdirs() }
        dir.listFiles()?.forEach { it.delete() }
        val conf = File(dir, "client.ovpn")
        conf.writeText(cleanConfig(config))
        val sock = File(dir, "mgmt")
        val local = LocalSocket()
        local.bind(LocalSocketAddress(sock.absolutePath, LocalSocketAddress.Namespace.FILESYSTEM))
        serverSocket = local
        server = LocalServerSocket(local.fileDescriptor)
        val exe = File(context.applicationInfo.nativeLibraryDir, "libopenvpn.so")
        if (!exe.exists()) throw IOException("OpenVPN is not included in this build")
        val cmd = listOf(exe.absolutePath, "--config", conf.absolutePath, "--cd", dir.absolutePath,
            "--management", sock.absolutePath, "unix", "--management-client", "--management-query-passwords",
            "--management-hold", "--script-security", "1", "--ifconfig-nowarn",
            "--machine-readable-output", "--verb", "3", "--setenv", "IV_GUI_VER", "\"TapikVPN ${BuildConfig.VERSION_NAME}\"",
            "--setenv", "IV_PLAT_VER", "android")
        val pb = ProcessBuilder(cmd).directory(dir).redirectErrorStream(true)
        pb.environment()["LD_LIBRARY_PATH"] = context.applicationInfo.nativeLibraryDir
        process = pb.start()
        Thread({ pump(process!!.inputStream) }, "openvpn-log").apply { isDaemon = true }.start()
        Thread({ manage() }, "openvpn-mgmt").apply { isDaemon = true }.start()
        val deadline = System.currentTimeMillis() + timeoutMs
        synchronized(connectedLock) {
            while (!connected && !stopped) {
                val left = deadline - System.currentTimeMillis()
                if (left <= 0) break
                if (process?.isAlive == false) break
                connectedLock.wait(minOf(left, 500))
            }
        }
        if (!connected) {
            val why = lastError.ifEmpty { if (process?.isAlive == false) "OpenVPN stopped" else "no answer from the server" }
            stop()
            throw IOException(why)
        }
    }

    /** Lines OpenVPN must not run on Android (files and scripts the app cannot provide). */
    private fun cleanConfig(text: String): String {
        val drop = setOf("up", "down", "route-up", "route-pre-down", "ipchange", "client-connect", "client-disconnect",
            "learn-address", "tls-verify", "auth-user-pass-verify", "management", "management-hold", "daemon", "log",
            "log-append", "status", "user", "group", "chroot", "dev-node", "plugin", "script-security", "service",
            "register-dns", "block-outside-dns", "win-sys", "route-method", "ip-win32", "tap-sleep", "dhcp-release",
            "dhcp-renew", "dhcp-pre-release", "allow-pull-fqdn", "persist-tun", "mute-replay-warnings")
        val lines = mutableListOf<String>()
        var inBlock = false
        var legacyCipher = ""
        var hasDataCiphers = false
        for (raw in text.replace("\r", "").lines()) {
            val line = raw.trim()
            if (line.startsWith("<") && !line.startsWith("</")) inBlock = true
            if (inBlock) { lines.add(raw); if (line.startsWith("</")) inBlock = false; continue }
            val word = line.removePrefix("--").substringBefore(' ').substringBefore('\t').lowercase()
            when {
                word in drop -> lines.add("# (removed by TapikVPN) $line")
                word == "auth-user-pass" -> lines.add("auth-user-pass")      // credentials come from the profile
                word == "dev" -> lines.add("dev tun")
                else -> {
                    if (word == "cipher") legacyCipher = line.split(Regex("\\s+")).getOrElse(1) { "" }
                    if (word == "data-ciphers" || word == "ncp-ciphers") hasDataCiphers = true
                    lines.add(raw)
                }
            }
        }
        // Older servers (and SoftEther) only know the config's "cipher": OpenVPN 2.6 needs it in data-ciphers.
        if (legacyCipher.isNotEmpty() && !hasDataCiphers && !legacyCipher.equals("none", true))
            lines.add("data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:$legacyCipher")
        // Windows-only options some servers push
        lines.add("pull-filter ignore \"block-outside-dns\"")
        lines.add("pull-filter ignore \"register-dns\"")
        return lines.joinToString("\n") + "\n"
    }

    private fun pump(input: InputStream) {
        try {
            input.bufferedReader().forEachLine { raw ->
                val line = raw.substringAfter(',').substringAfter(',').ifEmpty { raw }   // machine-readable: time,flags,msg
                if (line.isBlank()) return@forEachLine
                if (line.contains("AUTH_FAILED") || line.contains("Options error") || line.contains("Cannot load") ||
                    line.contains("TLS Error") || line.contains("VERIFY ERROR") || line.contains("Exiting due to fatal error")) {
                    lastError = line.trim()
                }
                if (!line.contains("MANAGEMENT:") && !line.contains("PROTECTFD")) log("[OpenVPN] ${line.trim()}")
            }
        } catch (_: IOException) {
        }
        synchronized(connectedLock) { connectedLock.notifyAll() }
    }

    private fun send(text: String) {
        synchronized(this) {
            try { out?.write((text + "\n").toByteArray()); out?.flush() } catch (_: IOException) {}
        }
    }

    private fun manage() {
        try {
            val socket = server!!.accept()
            client = socket
            out = socket.outputStream
            val input = socket.inputStream
            send("bytecount 2")
            send("state on")
            send("hold release")
            val buf = ByteArray(4096)
            val pending = StringBuilder()
            while (!stopped) {
                val n = input.read(buf)
                if (n <= 0) break
                val fds = socket.ancillaryFileDescriptors
                pending.append(String(buf, 0, n))
                while (true) {
                    val i = pending.indexOf("\n")
                    if (i < 0) break
                    val line = pending.substring(0, i).trimEnd('\r')
                    pending.delete(0, i + 1)
                    handle(line, fds)
                }
            }
        } catch (e: IOException) {
            if (!stopped) lastError = lastError.ifEmpty { "management: ${e.message}" }
        }
        synchronized(connectedLock) { connectedLock.notifyAll() }
    }

    private fun handle(line: String, fds: Array<FileDescriptor>?) {
        when {
            line.startsWith(">BYTECOUNT:") -> {
                val parts = line.removePrefix(">BYTECOUNT:").split(',')
                bytesIn = parts.getOrNull(0)?.toLongOrNull() ?: bytesIn
                bytesOut = parts.getOrNull(1)?.toLongOrNull() ?: bytesOut
            }
            line.startsWith(">STATE:") -> {
                val state = line.split(',').getOrNull(1) ?: ""
                if (state == "CONNECTED") synchronized(connectedLock) { connected = true; connectedLock.notifyAll() }
                if (state == "RECONNECTING" && connected) log("OpenVPN: reconnecting (${line.split(',').getOrNull(2) ?: ""})")
                if (state == "EXITING") synchronized(connectedLock) { connected = false; connectedLock.notifyAll() }
            }
            line.startsWith(">HOLD:") -> send("hold release")
            line.startsWith(">PASSWORD:") -> password(line)
            line.startsWith(">NEED-OK:") -> needOk(line, fds)
            line.startsWith(">FATAL:") -> { lastError = line.removePrefix(">FATAL:"); log("OpenVPN: $lastError") }
            line.startsWith(">INFO:") || line.startsWith("SUCCESS:") || line.startsWith(">LOG:") -> {}
            line.startsWith("ERROR:") -> log("OpenVPN management: $line")
        }
    }

    private fun quote(s: String) = "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\""

    private fun password(line: String) {
        // >PASSWORD:Need 'Auth' username/password   |  >PASSWORD:Need 'Private Key' password  |  >PASSWORD:Verification Failed: 'Auth'
        if (line.contains("Verification Failed")) {
            lastError = "wrong username or password (AUTH_FAILED)"
            return
        }
        val type = line.substringAfter("'").substringBefore("'")
        if (line.contains("username/password")) {
            if (username.isEmpty()) log("OpenVPN: the server asks for a username and password; set them in the profile.")
            send("username ${quote(type)} ${quote(username)}")
            send("password ${quote(type)} ${quote(password)}")
        } else {
            send("password ${quote(type)} ${quote(password)}")
        }
    }

    private fun needOk(line: String, fds: Array<FileDescriptor>?) {
        // >NEED-OK:Need 'IFCONFIG' confirmation MSG:10.8.0.2 255.255.255.0 1500 subnet
        val type = line.substringAfter("'").substringBefore("'")
        val msg = line.substringAfter("MSG:", "")
        var answer = "ok"
        when (type) {
            "PROTECTFD" -> {
                val fd = fds?.firstOrNull()
                if (fd != null) {
                    val pfd = ParcelFileDescriptor.dup(fd)
                    if (!protect(pfd.fd)) log("OpenVPN: could not protect its socket")
                    pfd.close()
                    try { android.system.Os.close(fd) } catch (_: Exception) {}
                }
            }
            "IFCONFIG" -> {
                val p = msg.split(' ')
                settings.address = p.getOrElse(0) { "" }
                settings.mtu = p.getOrNull(2)?.toIntOrNull() ?: 1500
                val topology = p.getOrElse(3) { "subnet" }
                settings.prefix = if (topology == "subnet") prefixOf(p.getOrElse(1) { "255.255.255.255" }) else 32
                if (topology != "subnet") p.getOrNull(1)?.let { settings.routes.add(it to 32) }
            }
            "IFCONFIG6" -> {
                val p = msg.split(' ')
                settings.address6 = p[0].substringBefore('/')
                settings.prefix6 = p[0].substringAfter('/', "128").toIntOrNull() ?: 128
            }
            "ROUTE" -> {
                val p = msg.split(' ')
                if (p.size >= 2) settings.routes.add(p[0] to prefixOf(p[1]))
            }
            "ROUTE6" -> {
                val net = msg.substringBefore(' ')
                settings.routes6.add(net.substringBefore('/') to (net.substringAfter('/', "128").toIntOrNull() ?: 128))
            }
            "DNSSERVER", "DNS6SERVER" -> settings.dns.add(msg.trim())
            "DNSDOMAIN" -> settings.domain = msg.trim()
            "PERSIST_TUN_ACTION" -> answer = "OPEN_BEFORE_CLOSE"
            "OPENTUN" -> {
                val fd = try { establish(settings) } catch (e: Exception) { lastError = "VPN interface: ${e.message}"; null }
                if (fd == null) {
                    answer = "cancel"
                } else {
                    tun?.close()
                    tun = fd
                    client?.setFileDescriptorsForSend(arrayOf(fd.fileDescriptor))
                    send("needok ${quote(type)} ok")
                    client?.setFileDescriptorsForSend(null)
                    settings = Settings()
                    return
                }
            }
            "HTTPPROXY" -> {}
            else -> log("OpenVPN: unknown request $type")
        }
        send("needok ${quote(type)} $answer")
    }

    fun stop() {
        if (stopped) return
        stopped = true
        send("signal SIGTERM")
        val p = process
        if (p != null) {
            for (i in 0 until 30) { if (!p.isAlive) break; Thread.sleep(100) }
            if (p.isAlive) p.destroyForcibly()
        }
        try { client?.close() } catch (_: IOException) {}
        try { server?.close() } catch (_: IOException) {}
        try { serverSocket?.close() } catch (_: IOException) {}
        try { tun?.close() } catch (_: IOException) {}
        tun = null
        synchronized(connectedLock) { connectedLock.notifyAll() }
    }

    val alive: Boolean get() = !stopped && process?.isAlive == true

    companion object {
        fun prefixOf(mask: String): Int = try {
            InetAddress.getByName(mask).address.sumOf { Integer.bitCount(it.toInt() and 0xFF) }
        } catch (_: Exception) { 32 }

        /** Shown in the profile list: "server:port proto" from the config's first remote. */
        fun describe(config: String): Triple<String, Int, String> {
            var host = ""; var port = 1194; var proto = "udp"
            for (raw in config.lines()) {
                val p = raw.trim().split(Regex("\\s+"))
                when (p[0].lowercase()) {
                    "remote" -> if (host.isEmpty()) {
                        host = p.getOrElse(1) { "" }
                        p.getOrNull(2)?.toIntOrNull()?.let { port = it }
                        p.getOrNull(3)?.let { proto = it }
                    }
                    "port" -> p.getOrNull(1)?.toIntOrNull()?.let { port = it }
                    "proto" -> p.getOrNull(1)?.let { proto = it }
                }
            }
            return Triple(host, port, proto.removeSuffix("-client"))
        }
    }
}
