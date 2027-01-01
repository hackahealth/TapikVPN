package com.tapik.vpn

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

data class Profile(
    val id: String = UUID.randomUUID().toString(),
    var name: String = "",
    var server: String = "",
    var port: Int = 443,
    var username: String = "",
    var password: String = "",
    var domain: String = "",
    var sni: String = "",
    var path: String = "",
    var tls: Boolean = true,
    /** tapik, vless, trojan, wireguard (Tapik bridge through VLESS/Trojan/WireGuard),
     *  vless-link, trojan-link, wireguard-link (any such server; wireguard-link uses [wgConf]). */
    var transport: String = "tapik",
    /** A whole WireGuard .conf (wireguard-link) or OpenVPN .ovpn (openvpn-link). */
    var wgConf: String = "",
    /** sstp-link: certificate SHA-256 pin ("*" = any); l2tp-link: IPsec pre-shared key (empty = no IPsec);
     *  pptp-link: id of the Tapik bridge profile that relays it; tor-link: bridges (snowflake, obfs4, meek, webtunnel or lines). */
    var extra: String = "",
    /** Experimental: split the ClientHello to the Bridge (FragmentRelay.MODES); "" = normal. */
    var fragment: String = "",
    /** Per-profile selection for a TLS Tapik session; administrator controls availability. */
    var smartDnsMode: String = BridgeSmartDnsChoice.INHERIT,
    var ingressMode: String = BridgeIngressChoice.LEGACY,
    var ingressHost: String = "",
    var ingressPath: String = "",
    var ingressAuthorized: Boolean = false,
    var egressRoute: String? = null,
    var servicePolicy: String? = null,
    var serviceUdp: Boolean = false,
) {
    /** A plain VLESS/Trojan server: no Tapik account; [password] holds the UUID / Trojan password. */
    val external: Boolean get() = transport.endsWith("-link")
    val kind: String get() = transport.removeSuffix("-link")

    fun ingressSpec() = BridgeIngressChoice.Spec(ingressMode, server, port, domain, path,
        transport, tls, fragment, ingressHost, ingressPath, ingressAuthorized)

    fun toJson(): JSONObject = JSONObject()
        .put("id", id).put("name", name).put("server", server).put("port", port)
        .put("username", username).put("password", password)
        .put("domain", domain).put("sni", sni).put("path", path).put("tls", tls).put("transport", transport).put("wgConf", wgConf).put("extra", extra).put("fragment", fragment).put("smartDnsMode", smartDnsMode)
        .put("ingressMode", ingressMode).put("ingressHost", ingressHost)
        .put("ingressPath", ingressPath).put("ingressAuthorized", ingressAuthorized)
        .apply { egressRoute?.let { put("egressRoute", it) }; servicePolicy?.let { put("servicePolicy", it) }; if (serviceUdp) put("serviceUdp", true) }

    val title: String get() = name.ifBlank {
        when (kind) {
            "tor" -> "Tor"
            "openvpn" -> OpenVpnTunnel.describe(wgConf).let { "OpenVPN ${it.first}" }
            else -> if (username.isEmpty()) "$server:$port" else "$username@$server:$port"
        }
    }

    companion object {
        fun fromJson(o: JSONObject) = Profile(
            id = o.optString("id", UUID.randomUUID().toString()),
            name = o.optString("name"),
            server = o.optString("server"),
            port = o.optInt("port", 443),
            username = o.optString("username"),
            password = o.optString("password"),
            domain = o.optString("domain"),
            sni = o.optString("sni"),
            path = o.optString("path"),
            tls = o.optBoolean("tls", true),
            transport = o.optString("transport", "tapik").ifEmpty { "tapik" },
            wgConf = o.optString("wgConf"),
            extra = o.optString("extra"),
            fragment = o.optString("fragment"),
            smartDnsMode = BridgeSmartDnsChoice.storedMode(o.has("smartDnsMode"), o.opt("smartDnsMode")),
            serviceUdp = o.opt("serviceUdp") == true,
            servicePolicy = if (o.has("servicePolicy")) o.opt("servicePolicy") as? String ?: "" else null,
            egressRoute = if (o.has("egressRoute")) o.opt("egressRoute") as? String ?: "" else null,
            ingressMode = BridgeIngressChoice.storedMode(o.has("ingressMode"), o.opt("ingressMode")),
            ingressHost = o.opt("ingressHost") as? String ?: "",
            ingressPath = o.opt("ingressPath") as? String ?: "",
            ingressAuthorized = BridgeIngressChoice.storedAuthorized(o.opt("ingressAuthorized")),
        )

        /** A WireGuard .conf (official apps' format): server and port come from its Endpoint. */
        fun fromWireGuardConf(text: String, name: String = ""): Profile {
            val conf = text.trim()
            require(conf.contains("[Interface]", ignoreCase = true) && conf.contains("[Peer]", ignoreCase = true)) {
                "not a WireGuard config ([Interface] and [Peer] are needed)"
            }
            val endpoint = conf.lines().map { it.trim() }
                .firstOrNull { it.substringBefore('=').trim().equals("Endpoint", ignoreCase = true) }
                ?.substringAfter('=')?.trim() ?: throw IllegalArgumentException("the config has no Endpoint")
            val host = if (endpoint.startsWith("[")) endpoint.substringAfter('[').substringBefore(']')
                else endpoint.substringBeforeLast(':')
            val port = endpoint.substringAfterLast(':').toIntOrNull() ?: 51820
            require(host.isNotBlank()) { "the Endpoint has no server address" }
            return Profile(name = name, server = host, port = port, tls = false, transport = "wireguard-link", wgConf = conf)
        }

        /** vless://UUID@host:port?type=ws&security=tls&sni=..&path=..#name and trojan://PASSWORD@host:port?... */
        fun fromLink(link: String): Profile {
            val uri = try { java.net.URI(link.trim()) } catch (e: Exception) { throw IllegalArgumentException("invalid link") }
            val scheme = uri.scheme?.lowercase()
            require(scheme == "vless" || scheme == "trojan") { "only vless:// and trojan:// links are supported" }
            val query = (uri.rawQuery ?: "").split('&').filter { it.contains('=') }.associate {
                it.substringBefore('=').lowercase() to java.net.URLDecoder.decode(it.substringAfter('='), "UTF-8")
            }
            val type = query["type"] ?: "tcp"
            require(type == "ws" || type == "tcp") { "transport \"$type\" is not supported (use ws or tcp)" }
            require(query["security"] != "reality") { "Reality is not supported on Android" }
            require(query["flow"].isNullOrEmpty()) { "XTLS flow is not supported on Android" }
            val tls = (query["security"] ?: if (scheme == "trojan") "tls" else "none") == "tls"
            val sni = query["sni"] ?: query["host"] ?: ""
            val insecure = query["allowinsecure"] == "1" || query["insecure"] == "1"
            return Profile(
                name = java.net.URLDecoder.decode(uri.rawFragment ?: "", "UTF-8"),
                server = uri.host?.trim('[', ']') ?: throw IllegalArgumentException("no server in link"),
                port = if (uri.port > 0) uri.port else 443,
                username = "",
                password = java.net.URLDecoder.decode(uri.rawUserInfo ?: "", "UTF-8"),
                // A verified certificate (domain) unless the link allows any; then it is pinned on first use.
                domain = if (tls && !insecure) sni.ifEmpty { uri.host } else "",
                sni = if (insecure) sni else "",
                path = if (type == "ws") (query["path"] ?: "/") else "",
                tls = tls,
                transport = "$scheme-link",
            )
        }
    }
}

/** Profiles live in the app's private storage (not included in backups). */
object ProfileStore {
    private const val PREFS = "profiles"

    fun load(context: Context): MutableList<Profile> {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("list", "[]")
        val array = JSONArray(raw)
        return MutableList(array.length()) { Profile.fromJson(array.getJSONObject(it)) }
    }

    fun save(context: Context, profiles: List<Profile>) {
        val array = JSONArray()
        profiles.forEach { array.put(it.toJson()) }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString("list", array.toString()).apply()
    }

    fun selectedId(context: Context): String? =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("selected", null)

    private const val ROUTE_CHOICE = "selected_bridge_route"

    fun revision(profile: Profile) = SavedRouteChoice.selection(profile.id, profile.toJson().toString())

    private fun routeChoice(context: Context): BridgeRouteChoice.Stored {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (!prefs.contains(ROUTE_CHOICE)) return BridgeRouteChoice.Stored.None
        return try { BridgeRouteChoice.decode(prefs.getString(ROUTE_CHOICE, null)) }
        catch (_: Exception) { BridgeRouteChoice.Stored.Invalid }
    }

    /** The profile editor stays unchanged; only the active attempt receives the selected mode. */
    fun effectiveProfile(context: Context, saved: Profile): Profile? {
        if (BridgeIngressChoice.validationError(saved.ingressSpec()) != null) return null
        val stored = routeChoice(context)
        val mode = BridgeRouteChoice.effectiveMode(revision(saved), saved.transport, saved.tls,
            saved.smartDnsMode, stored) ?: return null
        val marker = (stored as? BridgeRouteChoice.Stored.Selected)?.marker
        val route = if (marker != null) marker.egress else saved.egressRoute
        val policy = if (marker != null) marker.policy else saved.servicePolicy
        if (policy != null && (BridgeServicePolicy.decode(policy)?.encode() != policy || mode != "inherit" ||
                route != null || !saved.tls || saved.transport != "tapik")) return null
        if (route != null && (!BridgeAccountCatalog.valid(route) || mode != "inherit" || !saved.tls || saved.transport != "tapik")) return null
        val udp = if (marker != null) marker.namedUdp else saved.serviceUdp
        if (udp && policy == null) return null
        return saved.copy(smartDnsMode = mode, egressRoute = route, servicePolicy = policy, serviceUdp = udp)
    }

    /** Explicit saved-route confirmation, atomically persists selection + validated revision marker.
     * Null mode returns to the saved profile's editor preference. No service action here.
     */
    fun selectRoute(context: Context, saved: Profile, mode: String?, egress: String? = null, policy: String? = null, namedUdp: Boolean = false): Boolean {
        if (BridgeIngressChoice.validationError(saved.ingressSpec()) != null) return false
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val editor = prefs.edit().putString("selected", saved.id)
        if (mode == null) editor.remove(ROUTE_CHOICE)
        else {
            if (mode !in BridgeRouteChoice.modes(saved.transport, saved.tls, saved.smartDnsMode)) return false
            val marker = BridgeRouteChoice.marker(revision(saved), mode, egress, policy, namedUdp) ?: return false
            val encoded = BridgeRouteChoice.encode(marker) ?: return false
            editor.putString(ROUTE_CHOICE, encoded)
        }
        if (editor.commit()) return true
        // Android may update the in-process preferences even if disk commit fails.
        // Block this process from applying an uncertain route; a new selection is required.
        prefs.edit().putString(ROUTE_CHOICE, "invalid").apply()
        return false
    }

    fun setSelected(context: Context, id: String?) {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val editor = prefs.edit().putString("selected", id)
        // A real change to a different saved profile discards that other profile's
        // selected route. A render of the same ID must not discard a stale marker.
        if (prefs.getString("selected", null) != id) editor.remove(ROUTE_CHOICE)
        editor.apply()
    }
}

/** Trust-on-first-use certificate pins for servers used without a domain. */
class PinStore(context: Context) {
    private val prefs = context.getSharedPreferences("pins", Context.MODE_PRIVATE)
    fun get(key: String): String? = prefs.getString(key, null)
    fun put(key: String, fingerprint: String) = prefs.edit().putString(key, fingerprint).apply()
    fun remove(key: String) = prefs.edit().remove(key).apply()
}
