package com.tapik.vpn

import IPtProxy.Controller
import IPtProxy.IPtProxy
import IPtProxy.OnTransportEvents
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.IBinder
import org.json.JSONObject
import org.torproject.jni.TorService
import java.io.File
import java.io.IOException

/**
 * Tor inside the app (tor-android), optionally through bridges (obfs4, Snowflake, meek, WebTunnel via IPtProxy).
 * The VPN interface is then connected to Tor's SOCKS port by the tunnel engine (hev-socks5-tunnel).
 *
 * [bridges]: empty = plain Tor; "snowflake", "obfs4", "meek" = the built-in bridges of that kind;
 * otherwise bridge lines ("obfs4 1.2.3.4:443 FINGERPRINT cert=... iat-mode=0", one per line).
 */
class TorTunnel(private val context: Context, private val bridges: String, private val log: (String) -> Unit) {
    @Volatile var socksPort = 0; private set
    private var controller: Controller? = null
    private val started = mutableListOf<String>()
    private var service: TorService? = null
    private var connection: ServiceConnection? = null

    fun start(timeoutMs: Long = 180_000) {
        val lines = bridgeLines()
        val torrc = StringBuilder()
        torrc.append("SocksPort 127.0.0.1:auto\nDNSPort 0\nClientOnly 1\nAvoidDiskWrites 1\nSafeSocks 0\n")
        if (lines.isNotEmpty()) {
            val types = lines.map { it.substringBefore(' ').lowercase() }.toSet()
            val stateDir = File(context.filesDir, "pt_state").apply { mkdirs() }
            val c = IPtProxy.newController(stateDir.absolutePath, true, false, "WARN", object : OnTransportEvents {
                override fun connected(name: String?) {}
                override fun error(name: String?, e: Exception?) { log("Tor bridge $name: ${e?.message}") }
                override fun stopped(name: String?, e: Exception?) {}
            })
            controller = c
            torrc.append("UseBridges 1\n")
            for (type in types) {
                val transport = when (type) {
                    "obfs4" -> IPtProxy.Obfs4
                    "snowflake" -> IPtProxy.Snowflake
                    "meek_lite", "meek" -> IPtProxy.MeekLite
                    "webtunnel" -> IPtProxy.Webtunnel
                    else -> throw IOException("unsupported bridge type \"$type\" (use obfs4, snowflake, meek_lite or webtunnel)")
                }
                c.start(transport, "")
                started.add(transport)
                torrc.append("ClientTransportPlugin $type socks5 127.0.0.1:${c.port(transport)}\n")
            }
            lines.forEach { torrc.append("Bridge ").append(it).append('\n') }
            log("Tor: using ${lines.size} ${types.joinToString("/")} bridge(s)")
        }
        TorService.getTorrc(context).writeText(torrc.toString())
        TorService.getDefaultsTorrc(context).writeText("")

        val lock = Object()
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
                synchronized(lock) { service = (binder as TorService.LocalBinder).service; lock.notifyAll() }
            }
            override fun onServiceDisconnected(name: ComponentName?) { service = null }
        }
        connection = conn
        if (!context.bindService(Intent(context, TorService::class.java), conn, Context.BIND_AUTO_CREATE)) {
            throw IOException("Tor could not start")
        }
        val deadline = System.currentTimeMillis() + timeoutMs
        var lastProgress = ""
        while (System.currentTimeMillis() < deadline) {
            Thread.sleep(1000)
            val s = service ?: continue
            if (socksPort <= 0) socksPort = try { s.socksPort } catch (_: Exception) { 0 }
            val phase = try { s.getInfo("status/bootstrap-phase") ?: "" } catch (_: Exception) { "" }
            val progress = Regex("PROGRESS=(\\d+)").find(phase)?.groupValues?.get(1) ?: ""
            val summary = Regex("SUMMARY=\"([^\"]*)\"").find(phase)?.groupValues?.get(1) ?: ""
            if (progress.isNotEmpty() && progress != lastProgress) {
                lastProgress = progress
                log("Tor: $progress% $summary")
            }
            if (progress == "100" && socksPort > 0) return
        }
        stop()
        throw IOException("Tor did not connect in ${timeoutMs / 1000} s" +
            if (lines.isEmpty()) " (Tor may be blocked here: try bridges such as snowflake or obfs4)" else "")
    }

    private fun bridgeLines(): List<String> {
        val text = bridges.trim()
        if (text.isEmpty()) return emptyList()
        val builtin = text.lowercase().removePrefix("builtin:").trim()
        if (builtin in setOf("snowflake", "obfs4", "meek", "meek_lite", "webtunnel")) {
            val json = JSONObject(context.assets.open("tor_bridges.json").bufferedReader().readText())
            val key = if (builtin == "meek_lite") "meek" else builtin
            val list = json.optJSONArray(key) ?: throw IOException("no built-in $builtin bridges")
            return (0 until list.length()).map { list.getString(it).trim() }.map {
                if (it.startsWith("meek ")) "meek_lite " + it.removePrefix("meek ") else it
            }
        }
        return text.lines().map { it.trim().removePrefix("Bridge ").removePrefix("bridge ").trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
    }

    fun stop() {
        connection?.let { try { context.unbindService(it) } catch (_: Exception) {} }
        connection = null
        try { context.stopService(Intent(context, TorService::class.java)) } catch (_: Exception) {}
        service = null
        controller?.let { c -> started.forEach { try { c.stop(it) } catch (_: Exception) {} } }
        started.clear()
        controller = null
    }

    companion object {
        /** Tor and its bridges are built for arm64, armv7 and x86_64 only. */
        fun supported(): Boolean = android.os.Build.SUPPORTED_ABIS.any { it in setOf("arm64-v8a", "armeabi-v7a", "x86_64") }
    }
}
