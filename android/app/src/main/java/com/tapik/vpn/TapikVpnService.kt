package com.tapik.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import org.json.JSONObject
import java.io.File

/**
 * Full-tunnel VPN: every app, all IPv4/IPv6 traffic, DNS (resolved on the bridge via mapped DNS)
 * and UDP go through the bridge, so the exit location is the bridge's location.
 */
class TapikVpnService : VpnService() {
    private var tun: ParcelFileDescriptor? = null
    private var bridge: BridgeClient? = null
    private var worker: Thread? = null
    @Volatile private var stopping = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_DISCONNECT) {
            Thread { stopVpn() }.start()
            return START_NOT_STICKY
        }
        val profile = intent?.getStringExtra(EXTRA_PROFILE)?.let { Profile.fromJson(JSONObject(it)) }
            ?: ProfileStore.load(this).firstOrNull { it.id == ProfileStore.selectedId(this) } // Always-on VPN start
        if (profile == null) {
            VpnState.set(VpnState.Status.ERROR, getString(R.string.no_profile))
            stopSelf()
            return START_NOT_STICKY
        }
        startForegroundCompat(notification(getString(R.string.status_connecting), profile.title))
        if (worker?.isAlive == true) return START_STICKY
        stopping = false
        worker = Thread({ connect(profile) }, "tapik-connect").also { it.start() }
        return START_STICKY
    }

    private fun connect(profile: Profile) {
        VpnState.activeProfileId = profile.id
        VpnState.account = ""
        VpnState.location = ""
        VpnState.set(VpnState.Status.CONNECTING, "Connecting to ${profile.server}:${profile.port}" +
            if (profile.external) " (${profile.kind.uppercase()})" else " as ${profile.username}")
        VpnState.resetStats()
        val router = Services.router(this)
        val client = BridgeClient(profile, PinStore(this), { protect(it) }, VpnState::log, BuildConfig.VERSION_NAME,
            DeviceInfo.id(this), DeviceInfo.name(), protectUdp = { protect(it) }, router = router)
        try {
            client.resolve()
            if (!profile.external) {
                client.ping()
                VpnState.account = client.describeAccount()
                VpnState.log("Logged in. ${VpnState.account}")
                client.availableUpdate()?.let { offer ->
                    VpnState.update = offer
                    VpnState.log("Update ${offer.version} is available on the bridge (this is ${BuildConfig.VERSION_NAME}).")
                    if (offer.mandatory) throw BridgeException("update ${offer.version} is required before connecting")
                }
            }
            client.prepareTransport()
            if (router != null) {
                val names = Services.GROUPS.filter { it.key in Services.selected(this) }.joinToString(", ") { it.title.substringBefore(':') }
                VpnState.log("Selected-services mode: only $names" +
                    (if (Services.custom(this).isNotEmpty()) " + ${Services.custom(this).size} custom" else "") +
                    " go through the VPN; everything else connects directly.")
            }
            if (stopping) return
            val port = client.start(SOCKS_PORT)
            bridge = client
            if (Services.shareEnabled(this)) {
                val sharePort = Services.sharePort(this)
                if (client.startShare(sharePort, Services.shareUser(this), Services.sharePassword(this))) {
                    val where = ShareProxy.localAddresses().joinToString(", ") { "${it.second}:$sharePort" }
                    VpnState.sharing = where.ifEmpty { "port $sharePort" }
                    VpnState.log("Sharing for hotspot / Wi-Fi devices: SOCKS5 and HTTP proxy on ${VpnState.sharing}" +
                        if (Services.sharePassword(this).isNotEmpty()) " (with password)" else " (no password)")
                }
            }

            val builder = Builder()
                .setSession(profile.title)
                .setMtu(MTU)
                .addAddress(TUN_IPV4, 32)
                .addAddress(TUN_IPV6, 128)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDnsServer(MAPPED_DNS)
            applyAppFilter(builder)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)
            val fd = builder.establish() ?: throw BridgeException("VPN permission was revoked")
            tun = fd

            val config = File(filesDir, "tunnel.yml")
            config.writeText(
                """
                tunnel:
                  mtu: $MTU
                  ipv4: $TUN_IPV4
                  ipv6: '$TUN_IPV6'
                socks5:
                  port: $port
                  address: 127.0.0.1
                  udp: 'tcp'
                  username: '${client.socksUser}'
                  password: '${client.socksPassword}'
                mapdns:
                  address: $MAPPED_DNS
                  port: 53
                  network: 100.64.0.0
                  netmask: 255.192.0.0
                  cache-size: 10000
                misc:
                  task-stack-size: 81920
                  log-level: warn
                """.trimIndent()
            )
            if (!TProxy.TProxyStartService(config.absolutePath, fd.fd)) throw BridgeException("tunnel engine failed to start")
            VpnState.connectedAt = System.currentTimeMillis()
            VpnState.set(VpnState.Status.CONNECTED, if (router != null) "Connected (selected services only)."
                else "Connected. All traffic, DNS and UDP exit from the bridge.")
            updateNotification(getString(R.string.status_connected), profile.title)
            checkLocation(client)
            monitor(client, profile)
        } catch (e: Exception) {
            if (!stopping) {
                VpnState.set(VpnState.Status.ERROR, "Error: ${e.message}")
                stopVpn(keepError = true)
            }
        }
    }

    /** All apps, only the selected apps, or all except the selected apps. This app itself never uses the tunnel. */
    private fun applyAppFilter(builder: Builder) {
        val mode = AppFilter.mode(this)
        val selected = AppFilter.packages(this).filter { it != packageName && isInstalled(it) }
        when {
            mode == AppFilter.Mode.ONLY_SELECTED && selected.isNotEmpty() -> {
                selected.forEach { builder.addAllowedApplication(it) }
                VpnState.log("VPN only for ${selected.size} selected app(s); other apps connect directly.")
            }
            mode == AppFilter.Mode.EXCEPT_SELECTED -> {
                builder.addDisallowedApplication(packageName)
                selected.forEach { builder.addDisallowedApplication(it) }
                VpnState.log("VPN for all apps except ${selected.size} selected app(s).")
            }
            else -> {
                if (mode == AppFilter.Mode.ONLY_SELECTED) VpnState.log("No apps selected; using the VPN for all apps.")
                builder.addDisallowedApplication(packageName)
            }
        }
    }

    private fun isInstalled(pkg: String) = try {
        packageManager.getApplicationInfo(pkg, 0); true
    } catch (_: Exception) {
        false
    }

    private fun checkLocation(client: BridgeClient) {
        try {
            val info = client.exitLocation()
            VpnState.location = listOf("query", "city", "regionName", "country")
                .mapNotNull { info.optString(it).takeIf { v -> v.isNotBlank() } }.joinToString(" · ")
            VpnState.log("Exit location: ${VpnState.location} (${info.optString("isp")})")
        } catch (e: Exception) {
            VpnState.log("Exit location check failed: ${e.message}")
        }
    }

    private fun monitor(client: BridgeClient, profile: Profile) {
        var lastUp = 0L
        var lastDown = 0L
        while (!stopping && tun != null) {
            try { Thread.sleep(2000) } catch (_: InterruptedException) { break }
            val up = client.bytesUp.get()
            val down = client.bytesDown.get()
            VpnState.upRate = (up - lastUp) / 2
            VpnState.downRate = (down - lastDown) / 2
            VpnState.bytesUp = up
            VpnState.bytesDown = down
            VpnState.rttMs = client.rttMs
            VpnState.addSample(VpnState.upRate, VpnState.downRate)
            VpnState.traffic = "↓ ${BridgeClient.human(VpnState.downRate)}/s  ↑ ${BridgeClient.human(VpnState.upRate)}/s" +
                "   Σ ${BridgeClient.human(up + down)}"
            lastUp = up
            lastDown = down
            VpnState.notifyListeners()
            updateNotification(getString(R.string.status_connected), "${profile.title}   ${VpnState.traffic}")
        }
    }

    @Synchronized
    private fun stopVpn(keepError: Boolean = false) {
        stopping = true
        if (tun != null) {
            try { TProxy.TProxyStopService() } catch (_: Throwable) {}
        }
        try { tun?.close() } catch (_: Exception) {}
        tun = null
        bridge?.let { VpnState.log("Disconnected (sent ${BridgeClient.human(it.bytesUp.get())}, received ${BridgeClient.human(it.bytesDown.get())})") }
        bridge?.stop()
        bridge = null
        worker?.interrupt()
        VpnState.activeProfileId = null
        VpnState.traffic = ""
        VpnState.sharing = ""
        if (!keepError) VpnState.set(VpnState.Status.DISCONNECTED) else VpnState.notifyListeners()
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        Thread { stopVpn() }.start()
    }

    override fun onDestroy() {
        if (!stopping) stopVpn()
        super.onDestroy()
    }

    // ------------------------------------------------------------ notification
    private fun notification(title: String, text: String): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        if (manager.getNotificationChannel(CHANNEL) == null) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL, getString(R.string.notif_channel), NotificationManager.IMPORTANCE_LOW)
            )
        }
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        val disconnect = PendingIntent.getService(
            this, 1, Intent(this, TapikVpnService::class.java).setAction(ACTION_DISCONNECT), PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_vpn)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(open)
            .addAction(0, getString(R.string.disconnect), disconnect)
            .build()
    }

    private fun startForegroundCompat(notification: Notification) {
        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
        ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, type)
    }

    private fun updateNotification(title: String, text: String) {
        if (stopping) return
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notification(title, text))
    }

    companion object {
        const val ACTION_CONNECT = "com.tapik.vpn.CONNECT"
        const val ACTION_DISCONNECT = "com.tapik.vpn.DISCONNECT"
        const val EXTRA_PROFILE = "profile"
        const val SOCKS_PORT = 10808
        const val MTU = 8500
        const val TUN_IPV4 = "198.18.0.1"
        const val TUN_IPV6 = "fc00::1"
        const val MAPPED_DNS = "198.18.0.2"
        private const val CHANNEL = "vpn"
        private const val NOTIFICATION_ID = 1
    }
}
