package com.tapik.vpn

import android.content.Context
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import org.json.JSONObject
import java.io.BufferedReader
import java.io.StringReader
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL

/**
 * WireGuard through the official WireGuard Go backend (it runs its own VpnService). Used for the
 * bridge's WireGuard transport (keys come with the Tapik login) and for imported .conf files.
 */
class WireGuardTunnel(context: Context) {
    private val appContext = context.applicationContext
    private val backend = GoBackend(appContext)
    @Volatile var up = false
        private set

    private val tunnel = object : Tunnel {
        override fun getName() = "tapik"
        override fun onStateChange(newState: Tunnel.State) {
            up = newState == Tunnel.State.UP
        }
    }

    fun start(conf: String) {
        val config = Config.parse(BufferedReader(StringReader(conf)))
        backend.setState(tunnel, Tunnel.State.UP, config)
        up = true
    }

    fun stop() {
        try { backend.setState(tunnel, Tunnel.State.DOWN, null) } catch (_: Exception) {}
        up = false
    }

    /** (received, sent) bytes and the newest handshake time (ms since epoch, 0 = none yet). */
    fun stats(): Triple<Long, Long, Long> {
        val s = backend.getStatistics(tunnel)
        val handshake = s.peers().maxOfOrNull { s.peer(it)?.latestHandshakeEpochMillis ?: 0L } ?: 0L
        return Triple(s.totalRx(), s.totalTx(), handshake)
    }

    companion object {
        /** .conf text for the bridge's WireGuard server from the login's transports.wireguard. */
        fun bridgeConf(info: JSONObject, server: InetAddress): String {
            val host = server.hostAddress ?: throw BridgeException("no server address")
            val endpoint = if (host.contains(':')) "[$host]" else host
            return """
                [Interface]
                PrivateKey = ${info.getString("private_key")}
                Address = ${info.getString("address")}/32
                DNS = ${info.optString("dns", "1.1.1.1")}
                MTU = ${info.optInt("mtu", WgPrep.SAFE_MTU)}

                [Peer]
                PublicKey = ${info.getString("public_key")}
                AllowedIPs = 0.0.0.0/0, ::/0
                Endpoint = $endpoint:${info.getInt("port")}
                PersistentKeepalive = ${info.optInt("keepalive", WgPrep.DEFAULT_KEEPALIVE)}
            """.trimIndent().replace("\nPersistentKeepalive = 0", "")
        }

        /** Adds the per-app choice (IncludedApplications / ExcludedApplications) to a .conf. */
        fun withApps(conf: String, include: List<String>, exclude: List<String>): String {
            val lines = conf.lines().filterNot {
                val key = it.substringBefore('=').trim().lowercase()
                key == "includedapplications" || key == "excludedapplications"
            }.toMutableList()
            val at = lines.indexOfFirst { it.trim().equals("[Interface]", ignoreCase = true) }
            if (at < 0) return conf
            when {
                include.isNotEmpty() -> lines.add(at + 1, "IncludedApplications = ${include.joinToString(", ")}")
                exclude.isNotEmpty() -> lines.add(at + 1, "ExcludedApplications = ${exclude.joinToString(", ")}")
            }
            return lines.joinToString("\n")
        }

        /** Public IP / location seen through the tunnel. */
        fun exitLocation(): JSONObject {
            val conn = URL("http://ip-api.com/json/?fields=status,message,country,regionName,city,isp,query")
                .openConnection() as HttpURLConnection
            conn.connectTimeout = 10000
            conn.readTimeout = 10000
            try {
                val json = JSONObject(conn.inputStream.bufferedReader().readText())
                if (json.optString("status") != "success") throw BridgeException(json.optString("message", "lookup failed"))
                return json
            } finally {
                conn.disconnect()
            }
        }
    }
}
