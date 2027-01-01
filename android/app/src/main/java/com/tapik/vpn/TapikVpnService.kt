package com.tapik.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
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
    private var wireguard: WireGuardTunnel? = null
    private var pppTunnel: com.tapik.vpn.ppp.PppTunnel? = null
    private var pump: TunPump? = null
    private var openvpn: OpenVpnTunnel? = null
    private var tor: TorTunnel? = null
    private var relay: BridgeClient? = null
    private var worker: Thread? = null
    @Volatile private var controlGeneration: String? = null
    @Volatile private var stopping = false
    private var screenReceiver: BroadcastReceiver? = null
    private var lastNotified = ""
    private var lastNotifiedAt = 0L

    /** Tracks the screen so keepalives, statistics and the notification slow down while it is off. */
    private fun watchScreen() {
        if (screenReceiver != null) return
        VpnState.screenOn = getSystemService(PowerManager::class.java)?.isInteractive ?: true
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                VpnState.screenOn = intent.action != Intent.ACTION_SCREEN_OFF
            }
        }
        registerReceiver(receiver, IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
        })
        screenReceiver = receiver
    }

    private fun unwatchScreen() {
        screenReceiver?.let { try { unregisterReceiver(it) } catch (_: Exception) {} }
        screenReceiver = null
        VpnState.screenOn = true
    }

    /** Seconds until the next statistics update: every 2 s on screen, every 30 s with the screen off. */
    private fun statsPause(): Long = if (VpnState.screenOn) 2_000L else 30_000L

    /** Sleeps up to [ms], waking early when the screen comes on; false when the VPN is stopping. */
    private fun pauseStats(ms: Long): Boolean {
        val end = System.currentTimeMillis() + ms
        val wasOn = VpnState.screenOn
        while (!stopping) {
            val left = end - System.currentTimeMillis()
            if (left <= 0 || (!wasOn && VpnState.screenOn)) return true
            try { Thread.sleep(minOf(left, 2_000L)) } catch (_: InterruptedException) { return false }
        }
        return false
    }

    /** The traffic notification changes only while the screen is on, and at most every 5 s. */
    private fun trafficNotification(profile: Profile) {
        if (!VpnState.screenOn) return
        val now = System.currentTimeMillis()
        if (now - lastNotifiedAt < 5_000) return
        val text = "${profile.title}   ${VpnState.traffic}"
        if (text == lastNotified) return
        lastNotified = text
        lastNotifiedAt = now
        updateNotification(getString(R.string.status_connected), text)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_DISCONNECT) {
            val requested = intent.getStringExtra(EXTRA_CONTROL_GENERATION)
            if (requested == controlGeneration && VpnState.quickControls.claim(requested)) {
                stopping = true
                VpnState.notifyListeners()
                Thread { stopVpn() }.start()
                return START_NOT_STICKY
            }
            if (controlGeneration == null && worker?.isAlive != true) {
                // A stale notification may start an otherwise idle service. Do not reconnect,
                // and do not let its onDestroy reset a newer generation's UI state.
                stopping = true
                stopSelfResult(startId)
                return START_NOT_STICKY
            }
            return if (stopping) START_NOT_STICKY else START_STICKY
        }
        // Running/closing generation keeps its route and control identity.
        if (controlGeneration != null || worker?.isAlive == true) return START_STICKY
        val explicit = intent?.getStringExtra(EXTRA_PROFILE)?.let { Profile.fromJson(JSONObject(it)) }
        val saved = ProfileStore.load(this).firstOrNull { it.id == ProfileStore.selectedId(this) }
        // Both explicit start and Always-on/service restart revalidate persisted route.
        // A stale or malformed marker is an error, never a fallback to the editor mode.
        val effective = saved?.let { ProfileStore.effectiveProfile(this, it) }
        val profile = if (explicit == null) effective
            else effective?.takeIf { explicit.copy(fragment = it.fragment) == it }?.let { explicit }
        if (profile == null) {
            VpnState.set(VpnState.Status.ERROR, getString(
                if (saved == null) R.string.no_profile else R.string.route_selection_changed))
            stopSelf()
            return START_NOT_STICKY
        }
        controlGeneration = VpnState.quickControls.begin()
        if (controlGeneration == null) { stopSelfResult(startId); return START_NOT_STICKY }
        stopping = false
        VpnState.set(VpnState.Status.CONNECTING, getString(R.string.status_connecting))
        startForegroundCompat(notification(getString(R.string.status_connecting), profile.title))
        watchScreen()
        worker = Thread({ connect(profile) }, "tapik-connect").also { it.start() }
        return START_STICKY
    }

    private fun connect(profile: Profile) {
        val ingress = try { BridgeIngressChoice.endpoint(profile.ingressSpec()) }
        catch (_: IllegalArgumentException) {
            VpnState.set(VpnState.Status.ERROR, getString(R.string.ingress_invalid))
            stopVpn(keepError = true)
            return
        }
        VpnState.activeProfileId = profile.id
        VpnState.activeRoute = SavedRouteChoice.Route(profile.id, profile.title, profile.transport, profile.smartDnsMode, profile.ingressMode, profile.servicePolicy != null, profile.egressRoute)
        VpnState.account = ""
        VpnState.bridgeAccount = null
        VpnState.activeServicePolicy = null
        VpnState.activeServiceUdp = false
        VpnState.location = ""
        val targetMessage = if (ingress != null) getString(R.string.ingress_connecting, ingress.logicalBridge,
            ingress.tlsHost, ingress.port) else "Connecting to ${profile.server}:${profile.port}" +
                if (profile.external) " (${profile.kind.uppercase()})" else " as ${profile.username}"
        VpnState.set(VpnState.Status.CONNECTING, targetMessage)
        VpnState.resetStats()
        BridgeSmartDnsChoice.validationError(profile.smartDnsMode, profile.transport, profile.tls)?.let {
            VpnState.set(VpnState.Status.ERROR, it)
            stopVpn(keepError = true)
            return
        }
        if (profile.kind in OTHER_KINDS) {
            try {
                connectOther(profile)
            } catch (e: Exception) {
                if (!stopping) {
                    VpnState.set(VpnState.Status.ERROR, "Error: ${e.message}")
                    stopVpn(keepError = true)
                }
            }
            return
        }
        if (Services.iranDirect(this) && !Services.servicesMode(this)) Regions.refresh(this, VpnState::log)
        val router = if (profile.servicePolicy == null) Services.router(this) else null
        val client = BridgeClient(profile, PinStore(this), { protect(it) }, VpnState::log, BuildConfig.VERSION_NAME,
            DeviceInfo.id(this), DeviceInfo.name(), protectUdp = { protect(it) }, blockQuic = !profile.serviceUdp, router = router)
        try {
            // Stop/cleanup owns any failed strict ingress attempt.
            if (ingress != null || profile.egressRoute != null || profile.servicePolicy != null) bridge = client
            client.resolve()
            if (!profile.external) {
                client.ping()
                if (profile.transport == "tapik" && profile.tls) VpnState.bridgeAccount = client.accountCatalog ?: BridgeAccountCatalog.read(null)
                VpnState.account = client.describeAccount()
                VpnState.log("Logged in. ${VpnState.account}")
                client.availableUpdate()?.let { offer ->
                    VpnState.update = offer
                    VpnState.log("Update ${offer.version} is available on the bridge (this is ${BuildConfig.VERSION_NAME}).")
                    if (offer.mandatory) throw BridgeException("update ${offer.version} is required before connecting")
                }
            }
            if (profile.kind == "wireguard") {
                val conf = if (profile.external) {
                    // Safe MTU/keepalive and a DoH-resolved Endpoint for this connection; the saved profile is unchanged.
                    val doctor = Diagnose(DiagnoseTargets.load(this))
                    val prepared = WgPrep.prepare(profile.wgConf, resolve = { host ->
                        listOf(DiagEndpoint("1.1.1.1"), DiagEndpoint("8.8.8.8")).firstNotNullOfOrNull {
                            try { doctor.dohBare(it, host)?.takeIf { ips -> ips.isNotEmpty() } } catch (e: Exception) { null }
                        } ?: throw java.io.IOException("DoH did not answer")
                    })
                    prepared.notes.forEach { VpnState.log("[WireGuard] $it") }
                    prepared.text
                } else {
                    val info = client.accountInfo?.optJSONObject("transports")?.optJSONObject("wireguard")
                    if (info == null) {
                        VpnState.log("WireGuard is off on this bridge (or the server is older); using the Tapik protocol.")
                        null
                    } else WireGuardTunnel.bridgeConf(info, client.resolve())
                }
                if (conf != null) {
                    connectWireGuard(profile, conf, client)
                    return
                }
            }
            client.prepareTransport()
            if (router != null && router.direct) {
                VpnState.log("Iran direct: domestic sites connect directly, everything else through the VPN " +
                    "(${Regions.summary(Regions.load(this))}). Your operator sees the domestic traffic.")
            } else if (router != null) {
                val names = Services.GROUPS.filter { it.key in Services.selected(this) }.joinToString(", ") { it.title.substringBefore(':') }
                VpnState.log("Selected-services mode: only $names" +
                    (if (Services.custom(this).isNotEmpty()) " + ${Services.custom(this).size} custom" else "") +
                    " go through the VPN; everything else connects directly.")
            }
            if (stopping) return
            bridge = client // ensure failed explicit negotiation is cleaned up by stopVpn
            val port = client.start(SOCKS_PORT)
            VpnState.activeServicePolicy = profile.servicePolicy?.let(BridgeServicePolicy::decode)
            VpnState.activeServiceUdp = profile.serviceUdp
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

            startHev(fd, port, client.socksUser, client.socksPassword, udpInTcp = true)
            VpnState.connectedAt = System.currentTimeMillis()
            val connectedMessage = if (router != null && !router.direct) "Connected (selected services only)."
                else "Connected. All traffic, DNS and UDP exit from the bridge."
            VpnState.set(VpnState.Status.CONNECTED, if (profile.servicePolicy != null) getString(if (profile.serviceUdp) R.string.named_udp_active else R.string.service_policy_connected)
                else if (profile.egressRoute != null)
                getString(R.string.bridge_route_connected, profile.egressRoute)
                else if (profile.smartDnsMode == BridgeSmartDnsChoice.INHERIT) connectedMessage
                else "Connected. Bridge Smart DNS ${profile.smartDnsMode} (direct named TCP only)." +
                    (if (router != null) " Local bypass routes are unchanged." else ""))
            updateNotification(getString(R.string.status_connected), profile.title)
            if (profile.servicePolicy == null) checkLocation(client)
            monitor(client, profile)
        } catch (e: Exception) {
            if (!stopping) {
                VpnState.set(VpnState.Status.ERROR, "Error: ${e.message}")
                stopVpn(keepError = true)
            }
        }
    }

    /** hev-socks5-tunnel: the tun device → a local SOCKS5 server (the bridge client or Tor). */
    private fun startHev(fd: ParcelFileDescriptor, port: Int, user: String, password: String, udpInTcp: Boolean) {
        val auth = if (user.isNotEmpty()) "\n                  username: '$user'\n                  password: '$password'" else ""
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
                  udp: '${if (udpInTcp) "tcp" else "udp"}'$auth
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
    }

    // ------------------------------------------------------------ SSTP, L2TP, PPTP, OpenVPN, Tor
    private val protector = object : com.tapik.vpn.ppp.Protector {
        override fun protect(socket: java.net.Socket) = this@TapikVpnService.protect(socket)
        override fun protect(socket: java.net.DatagramSocket) = this@TapikVpnService.protect(socket)
    }

    private fun connectOther(profile: Profile) {
        if (Services.servicesMode(this)) VpnState.log("Selected-services mode is not available with ${profile.kind.uppercase()}: all traffic uses the tunnel.")
        else if (Services.iranDirect(this)) VpnState.log("Iran direct is not available with ${profile.kind.uppercase()}: all traffic uses the tunnel.")
        if (Services.shareEnabled(this)) VpnState.log("Hotspot sharing is available with Tapik bridge profiles only.")
        when (profile.kind) {
            "openvpn" -> connectOpenVpn(profile)
            "tor" -> connectTor(profile)
            else -> connectPpp(profile)
        }
    }

    /** IPv6 is not carried by these tunnels: it is routed into the VPN and dropped, so it cannot leak. */
    private fun blockIpv6(builder: Builder) {
        builder.addAddress(TUN_IPV6, 128).addRoute("::", 0)
    }

    private fun connectPpp(profile: Profile) {
        val log: (String) -> Unit = { VpnState.log(it) }
        val tunnel = when (profile.kind) {
            "pptp" -> {
                val via = ProfileStore.load(this).firstOrNull { it.id == profile.extra && !it.external }
                    ?: throw BridgeException("PPTP needs a Tapik bridge profile to relay it (Android apps cannot send GRE); choose one in the profile")
                VpnState.log("PPTP goes through the bridge of profile \"${via.title}\".")
                val client = BridgeClient(via, PinStore(this), { protect(it) }, VpnState::log, BuildConfig.VERSION_NAME,
                    DeviceInfo.id(this), DeviceInfo.name(), protectUdp = { protect(it) })
                client.resolve()
                client.ping()
                client.prepareTransport()
                relay = client
                com.tapik.vpn.ppp.PptpTunnel(profile.server, profile.port, profile.username, profile.password, { host, port ->
                    val stream = client.route(false, BridgeProtocol.encodeAddress(host, port))
                    object : com.tapik.vpn.ppp.ByteStream {
                        override fun read() = stream.readChunk()
                        override fun write(data: ByteArray) = stream.writeMessage(data)
                        override fun close() = stream.close()
                    }
                }, log)
            }
            else -> com.tapik.vpn.ppp.TunnelFactory.create(profile.kind, profile.server, profile.port, profile.username,
                profile.password, profile.extra, protector, log)
        }
        pppTunnel = tunnel
        val up = tunnel.connect(40_000)
        if (stopping) return
        val builder = Builder()
            .setSession(profile.title)
            .setMtu(minOf(up.mtu, 1400))
            .addAddress(up.address, 32)
            .addRoute("0.0.0.0", 0)
        blockIpv6(builder)
        val dns = up.dns.ifEmpty { listOf(java.net.InetAddress.getByName("1.1.1.1"), java.net.InetAddress.getByName("8.8.8.8")) }
        dns.forEach { builder.addDnsServer(it) }
        applyAppFilter(builder)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)
        val fd = builder.establish() ?: throw BridgeException("VPN permission was revoked")
        tun = fd
        val p = TunPump(fd, { b, o, l -> tunnel.send(b, o, l) }) { VpnState.log(it) }
        pump = p
        tunnel.onPacket = { b, o, l -> p.deliver(b, o, l) }
        tunnel.onClosed = { reason ->
            if (!stopping) {
                VpnState.set(VpnState.Status.ERROR, "Disconnected: $reason")
                Thread { stopVpn(keepError = true) }.start()
            }
        }
        p.start()
        connected(profile, "Connected (${profile.kind.uppercase()}). All IPv4 traffic uses the tunnel; IPv6 is blocked.")
        monitorCounters(profile, { tunnel.bytesOut to tunnel.bytesIn }) { !tunnel.closed }
    }

    private fun connectOpenVpn(profile: Profile) {
        val tunnel = OpenVpnTunnel(this, profile.wgConf, profile.username, profile.password, { protect(it) }, { st ->
            val builder = Builder().setSession(profile.title).setMtu(st.mtu.coerceIn(1280, 1500))
            if (st.address.isNotEmpty()) builder.addAddress(st.address, st.prefix)
            builder.addRoute("0.0.0.0", 0)
            if (st.address6.isNotEmpty()) builder.addAddress(st.address6, st.prefix6).addRoute("::", 0) else blockIpv6(builder)
            val dns = st.dns.ifEmpty { listOf("1.1.1.1", "8.8.8.8") }
            dns.forEach { try { builder.addDnsServer(it) } catch (_: Exception) {} }
            if (st.domain.isNotEmpty()) builder.addSearchDomain(st.domain)
            applyAppFilter(builder)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)
            builder.establish()?.also { tun = it }
        }, { VpnState.log(it) })
        openvpn = tunnel
        tunnel.start(90_000)
        if (stopping) return
        connected(profile, "Connected (OpenVPN). All traffic uses the tunnel.")
        monitorCounters(profile, { tunnel.bytesOut to tunnel.bytesIn }) { tunnel.alive }
        if (!stopping) {
            VpnState.set(VpnState.Status.ERROR, "OpenVPN stopped: ${tunnel.lastError.ifEmpty { "the connection ended" }}")
            stopVpn(keepError = true)
        }
    }

    private fun connectTor(profile: Profile) {
        if (!TorTunnel.supported()) throw BridgeException("Tor is not available on this processor (32-bit x86)")
        val t = TorTunnel(this, profile.extra, { VpnState.log(it) })
        tor = t
        VpnState.log("Starting Tor; the first connection can take a minute or two…")
        t.start()
        if (stopping) return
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
        startHev(fd, t.socksPort, "", "", udpInTcp = false)
        connected(profile, "Connected through Tor. TCP and DNS use Tor; other UDP (calls, QUIC) cannot.")
        monitorCounters(profile, {
            val s = try { TProxy.TProxyGetStats() } catch (_: Throwable) { null }
            if (s != null && s.size >= 4) s[1] to s[3] else 0L to 0L
        }) { true }
    }

    private fun connected(profile: Profile, message: String) {
        VpnState.connectedAt = System.currentTimeMillis()
        VpnState.set(VpnState.Status.CONNECTED, message)
        updateNotification(getString(R.string.status_connected), profile.title)
    }

    /** Statistics for tunnels that count their own bytes: [counters] gives (sent, received). */
    private fun monitorCounters(profile: Profile, counters: () -> Pair<Long, Long>, alive: () -> Boolean) {
        var lastUp = 0L
        var lastDown = 0L
        while (!stopping && alive()) {
            val pause = statsPause()
            val began = System.currentTimeMillis()
            if (!pauseStats(pause)) break
            val secs = ((System.currentTimeMillis() - began).coerceAtLeast(1000L)) / 1000
            val (up, down) = counters()
            VpnState.upRate = (up - lastUp).coerceAtLeast(0) / secs
            VpnState.downRate = (down - lastDown).coerceAtLeast(0) / secs
            VpnState.bytesUp = up
            VpnState.bytesDown = down
            VpnState.rttMs = -1
            VpnState.addSample(VpnState.upRate, VpnState.downRate)
            VpnState.traffic = "↓ ${BridgeClient.human(VpnState.downRate)}/s  ↑ ${BridgeClient.human(VpnState.upRate)}/s" +
                "   Σ ${BridgeClient.human(up + down)}"
            lastUp = up
            lastDown = down
            if (VpnState.screenOn) VpnState.notifyListeners()
            trafficNotification(profile)
        }
    }

    /** WireGuard runs in the WireGuard backend's own VPN service; this service keeps the notification and stats. */
    private fun connectWireGuard(profile: Profile, conf: String, client: BridgeClient) {
        if (Services.servicesMode(this)) VpnState.log("Selected-services mode is not available with WireGuard: all traffic uses the tunnel.")
        else if (Services.iranDirect(this)) VpnState.log("Iran direct is not available with WireGuard: all traffic uses the tunnel.")
        if (Services.shareEnabled(this)) VpnState.log("Hotspot sharing is not available with WireGuard.")
        val mode = AppFilter.mode(this)
        val selected = AppFilter.packages(this).filter { it != packageName && isInstalled(it) }
        val include = if (mode == AppFilter.Mode.ONLY_SELECTED && selected.isNotEmpty()) selected + packageName else emptyList()
        val exclude = if (mode == AppFilter.Mode.EXCEPT_SELECTED) selected else emptyList()
        val tunnel = WireGuardTunnel(this)
        wireguard = tunnel
        tunnel.start(WireGuardTunnel.withApps(conf, include, exclude))
        VpnState.log("WireGuard tunnel started (${profile.server}:${profile.port}, UDP).")
        var handshake = 0L
        for (i in 0 until 30) {
            if (stopping) return
            handshake = try { tunnel.stats().third } catch (_: Exception) { 0L }
            if (handshake > 0) break
            Thread.sleep(500)
        }
        if (handshake == 0L) VpnState.log("No WireGuard handshake yet: if it stays so, the UDP port is blocked " +
            "(try the Tapik, VLESS or Trojan protocol) or the keys are wrong.")
        VpnState.connectedAt = System.currentTimeMillis()
        VpnState.set(VpnState.Status.CONNECTED, "Connected (WireGuard). All traffic exits from the server.")
        updateNotification(getString(R.string.status_connected), profile.title)
        try {
            val info = WireGuardTunnel.exitLocation()
            VpnState.location = listOf("query", "city", "regionName", "country")
                .mapNotNull { info.optString(it).takeIf { v -> v.isNotBlank() } }.joinToString(" · ")
            VpnState.log("Exit location: ${VpnState.location} (${info.optString("isp")})")
        } catch (e: Exception) {
            VpnState.log("Exit location check failed: ${e.message}")
        }
        var lastUp = 0L
        var lastDown = 0L
        var warned = false
        while (!stopping && wireguard != null) {
            val pause = statsPause()
            val began = System.currentTimeMillis()
            if (!pauseStats(pause)) break
            val secs = ((System.currentTimeMillis() - began).coerceAtLeast(1000L)) / 1000
            val (down, up, last) = try { tunnel.stats() } catch (_: Exception) { Triple(lastDown, lastUp, 0L) }
            VpnState.upRate = (up - lastUp) / secs
            VpnState.downRate = (down - lastDown) / secs
            VpnState.bytesUp = up
            VpnState.bytesDown = down
            VpnState.rttMs = -1
            VpnState.addSample(VpnState.upRate, VpnState.downRate)
            VpnState.traffic = "↓ ${BridgeClient.human(VpnState.downRate)}/s  ↑ ${BridgeClient.human(VpnState.upRate)}/s" +
                "   Σ ${BridgeClient.human(up + down)}"
            if (last > 0 && System.currentTimeMillis() - last > 180_000 && !warned) {
                VpnState.log("No WireGuard handshake for 3 minutes: the server may be unreachable.")
                warned = true
            } else if (last > 0 && System.currentTimeMillis() - last < 180_000) warned = false
            lastUp = up
            lastDown = down
            if (VpnState.screenOn) VpnState.notifyListeners()
            trafficNotification(profile)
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
            val pause = statsPause()
            val began = System.currentTimeMillis()
            if (!pauseStats(pause)) break
            val secs = ((System.currentTimeMillis() - began).coerceAtLeast(1000L)) / 1000
            val up = client.bytesUp.get()
            val down = client.bytesDown.get()
            VpnState.upRate = (up - lastUp) / secs
            VpnState.downRate = (down - lastDown) / secs
            VpnState.bytesUp = up
            VpnState.bytesDown = down
            VpnState.rttMs = client.rttMs
            // Existing natural authenticated MUX reconnects refresh the snapshot; no extra PINGs
            // or locally estimated remaining balance are introduced.
            client.accountCatalog?.let { if (!stopping) VpnState.bridgeAccount = it }
            VpnState.addSample(VpnState.upRate, VpnState.downRate)
            VpnState.traffic = "↓ ${BridgeClient.human(VpnState.downRate)}/s  ↑ ${BridgeClient.human(VpnState.upRate)}/s" +
                "   Σ ${BridgeClient.human(up + down)}"
            lastUp = up
            lastDown = down
            if (VpnState.screenOn) VpnState.notifyListeners()
            trafficNotification(profile)
        }
    }

    @Synchronized
    private fun stopVpn(keepError: Boolean = false) {
        stopping = true
        val closingGeneration = controlGeneration
        VpnState.quickControls.retire(closingGeneration)
        closingGeneration?.let { QuickVpnControls.notificationDisconnect(this, it, noCreate = true)?.cancel() }
        VpnState.notifyListeners()
        unwatchScreen()
        val hadOther = pppTunnel != null || openvpn != null || tor != null
        if (hadOther) VpnState.log("Disconnected (sent ${BridgeClient.human(VpnState.bytesUp)}, received ${BridgeClient.human(VpnState.bytesDown)})")
        pump?.stop(); pump = null
        pppTunnel?.close(); pppTunnel = null
        openvpn?.stop(); openvpn = null
        relay?.stop(); relay = null
        if (tun != null && (bridge != null || tor != null)) {
            try { TProxy.TProxyStopService() } catch (_: Throwable) {}
        }
        tor?.stop(); tor = null
        try { tun?.close() } catch (_: Exception) {}
        tun = null
        wireguard?.let {
            VpnState.log("Disconnected (WireGuard; sent ${BridgeClient.human(VpnState.bytesUp)}, received ${BridgeClient.human(VpnState.bytesDown)})")
            it.stop()
        }
        wireguard = null
        bridge?.let { VpnState.log("Disconnected (sent ${BridgeClient.human(it.bytesUp.get())}, received ${BridgeClient.human(it.bytesDown.get())})") }
        bridge?.stop()
        bridge = null
        worker?.interrupt()
        VpnState.activeProfileId = null
        VpnState.bridgeAccount = null
        VpnState.activeServicePolicy = null
        VpnState.activeServiceUdp = false
        VpnState.account = ""
        VpnState.activeRoute = null
        VpnState.traffic = ""
        VpnState.sharing = ""
        if (!keepError) VpnState.set(VpnState.Status.DISCONNECTED) else VpnState.notifyListeners()
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        controlGeneration = null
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
        val disconnect = controlGeneration?.takeIf { it == VpnState.quickControls.current() }
            ?.let { QuickVpnControls.notificationDisconnect(this, it) }
        return NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_vpn)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setOnlyAlertOnce(true)
            .setContentIntent(open)
            .apply { if (disconnect != null) addAction(0, getString(R.string.disconnect), disconnect) }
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
        const val EXTRA_CONTROL_GENERATION = "control_generation"
        const val SOCKS_PORT = 10808
        const val MTU = 8500
        const val TUN_IPV4 = "198.18.0.1"
        const val TUN_IPV6 = "fc00::1"
        const val MAPPED_DNS = "198.18.0.2"
        private const val CHANNEL = "vpn"
        private const val NOTIFICATION_ID = 1
        val OTHER_KINDS = setOf("sstp", "l2tp", "pptp", "openvpn", "tor")
    }
}
