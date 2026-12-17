package com.tapik.vpn

import android.content.Context
import java.net.InetAddress

/**
 * "Only selected services" mode and hotspot sharing settings.
 * GENERATED lists: keep in step with tapik_bridge/routing.py (same groups as the Windows client).
 */
object Services {
    class Group(val key: String, val title: String, val domains: List<String>, val cidrs: List<String>)

    val GROUPS = listOf(
        Group("ai", "AI: ChatGPT, Claude, Gemini, Copilot, Grok, Perplexity...",
            listOf("anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com", "clau.de", "openai.com", "chatgpt.com", "chat.com", "oaistatic.com", "oaiusercontent.com", "sora.com", "openaiapi-site.azureedge.net", "openaicom.imgix.net", "openaicomproductionae4b.blob.core.windows.net", "gemini.google.com", "gemini.google", "bard.google.com", "aistudio.google.com", "ai.google.dev", "generativelanguage.googleapis.com", "alkalimakersuite-pa.clients6.google.com", "makersuite.google.com", "notebooklm.google.com", "notebooklm.google", "labs.google", "deepmind.google", "deepmind.com", "proactivebackend-pa.googleapis.com", "geminiweb-pa.googleapis.com", "robinfrontend-pa.googleapis.com", "copilot.microsoft.com", "githubcopilot.com", "copilot-proxy.githubusercontent.com", "sydney.bing.com", "x.ai", "grok.com", "perplexity.ai", "pplx.ai", "mistral.ai", "meta.ai", "cursor.sh", "cursor.com", "cursorapi.com", "deepseek.com", "poe.com", "character.ai", "huggingface.co", "midjourney.com", "elevenlabs.io", "suno.com", "runwayml.com", "cohere.com", "together.ai", "groq.com", "openrouter.ai", "v0.dev", "lovable.dev", "bolt.new", "windsurf.com", "codeium.com", "challenges.cloudflare.com", "statsig.com", "statsigapi.net", "featuregates.org", "intercom.io", "intercomcdn.com", "stripe.com", "stripe.network", "js.stripe.com", "auth0.com", "sentry.io", "segment.io", "segment.com", "launchdarkly.com", "arkoselabs.com", "recaptcha.net", "hcaptcha.com"),
            emptyList()),
        Group("telegram", "Telegram",
            listOf("telegram.org", "telegram.me", "t.me", "telegra.ph", "telegram.dog", "tdesktop.com", "telesco.pe", "graph.org", "fragment.com", "cdn-telegram.org", "telegram-cdn.org"),
            listOf("91.105.192.0/23", "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22", "91.108.20.0/22", "91.108.56.0/22", "95.161.64.0/20", "149.154.160.0/20", "185.76.151.0/24", "2001:67c:4e8::/48", "2001:b28:f23c::/47", "2001:b28:f23f::/48", "2a0a:f280::/32")),
        Group("meta", "WhatsApp, Instagram (and Facebook)",
            listOf("whatsapp.com", "whatsapp.net", "wa.me", "instagram.com", "cdninstagram.com", "ig.me", "facebook.com", "facebook.net", "fbcdn.net", "fbsbx.com", "fb.com", "fb.me", "m.me", "messenger.com", "threads.net", "threads.com", "meta.com"),
            listOf("31.13.24.0/21", "31.13.64.0/18", "45.64.40.0/22", "57.144.0.0/14", "66.220.144.0/20", "69.63.176.0/20", "69.171.224.0/19", "74.119.76.0/22", "102.132.96.0/20", "129.134.0.0/16", "157.240.0.0/16", "163.70.128.0/17", "173.252.64.0/18", "179.60.192.0/22", "185.60.216.0/22", "204.15.20.0/22", "2a03:2880::/32", "2620:0:1c00::/40")),
        Group("youtube", "YouTube",
            listOf("youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com", "youtube-nocookie.com", "youtubei.googleapis.com", "youtube.googleapis.com", "yt.be", "youtubekids.com", "withyoutube.com", "wide-youtube.l.google.com", "jnn-pa.googleapis.com"),
            emptyList()),
        Group("x", "X (Twitter)",
            listOf("x.com", "twitter.com", "twimg.com", "t.co", "twitpic.com", "pscp.tv", "periscope.tv"),
            emptyList()),
    )
    val DEFAULT = setOf("ai", "telegram", "meta", "youtube")

    private const val PREFS = "routing"

    fun servicesMode(context: Context) = prefs(context).getBoolean("services_mode", false)
    fun setServicesMode(context: Context, on: Boolean) = prefs(context).edit().putBoolean("services_mode", on).apply()
    fun selected(context: Context): Set<String> = prefs(context).getStringSet("groups", DEFAULT) ?: DEFAULT
    fun setSelected(context: Context, keys: Set<String>) = prefs(context).edit().putStringSet("groups", keys).apply()
    fun custom(context: Context): List<String> =
        (prefs(context).getString("custom", "") ?: "").split(Regex("\\s+")).map { it.trim() }.filter { it.isNotEmpty() }
    fun setCustom(context: Context, text: String) = prefs(context).edit().putString("custom", text).apply()

    fun iranDirect(context: Context) = prefs(context).getBoolean("iran_direct", false)
    fun setIranDirect(context: Context, on: Boolean) = prefs(context).edit().putBoolean("iran_direct", on).apply()

    fun shareEnabled(context: Context) = prefs(context).getBoolean("share", false)
    fun setShareEnabled(context: Context, on: Boolean) = prefs(context).edit().putBoolean("share", on).apply()
    fun sharePort(context: Context) = prefs(context).getInt("share_port", 10809)
    fun shareUser(context: Context) = prefs(context).getString("share_user", "") ?: ""
    fun sharePassword(context: Context) = prefs(context).getString("share_password", "") ?: ""
    fun setShare(context: Context, port: Int, user: String, password: String) = prefs(context).edit()
        .putInt("share_port", port).putString("share_user", user).putString("share_password", password).apply()

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /** The router for one connection, or null when everything goes through the tunnel. */
    fun router(context: Context): Router? {
        if (!servicesMode(context)) {
            if (!iranDirect(context)) return null
            // "Iran direct": everything uses the tunnel except the domestic list.
            val list = Regions.load(context)
            return Router(list.domains, list.cidrs, direct = true)
        }
        val keys = selected(context)
        val domains = ArrayList<String>()
        val cidrs = ArrayList<String>()
        GROUPS.filter { it.key in keys }.forEach { domains += it.domains; cidrs += it.cidrs }
        for (item in custom(context)) {
            val v = item.lowercase().removePrefix("*.").trim('/')
            if (v.isEmpty()) continue
            if (v.contains('/') || v.contains(':') || v.replace(".", "").all { it.isDigit() }) {
                cidrs += if (v.contains('/')) v else v + if (v.contains(':')) "/128" else "/32"
            } else domains += v
        }
        return Router(domains, cidrs)
    }

    /**
     * [matches] is true when a destination uses the tunnel. Normally the list holds what goes through the
     * tunnel; with [direct] (Iran direct) it holds what goes directly and everything else uses the tunnel.
     */
    class Router(domains: List<String>, cidrs: List<String>, val direct: Boolean = false) {
        private val domains = domains.map { it.lowercase() }.toHashSet()
        private val networks = cidrs.mapNotNull { parse(it) }
        val size get() = domains.size + networks.size

        private fun parse(cidr: String): Pair<ByteArray, Int>? = try {
            val parts = cidr.split('/')
            require(parts.size <= 2)
            val ip = parts[0]
            val bits = if (parts.size == 2) parts[1].toInt().also { require(it >= 0) } else -1
            val address = InetAddress.getByName(ip).address
            val prefix = if (bits < 0) address.size * 8 else bits
            require(prefix in 0..address.size * 8) { "invalid CIDR prefix" }
            address to prefix
        } catch (_: Exception) { null }

        fun matchesHost(host: String): Boolean {
            var h = host.lowercase().trimEnd('.')
            while (true) {
                if (h in domains) return true
                val dot = h.indexOf('.')
                if (dot < 0) return false
                h = h.substring(dot + 1)
            }
        }

        fun matchesIp(ip: ByteArray): Boolean = networks.any { (net, bits) ->
            if (net.size != ip.size) return@any false
            var left = bits
            var i = 0
            while (left > 0) {
                val mask = if (left >= 8) 0xFF else (0xFF shl (8 - left)) and 0xFF
                if ((net[i].toInt() and mask) != (ip[i].toInt() and mask)) return@any false
                left -= 8
                i++
            }
            true
        }

        /** True when [address] (SOCKS form: ATYP ADDR PORT) goes through the tunnel. */
        fun matches(address: ByteArray): Boolean = contains(address) != direct

        /** [address] in SOCKS form (ATYP ADDR PORT) is on the list. */
        fun contains(address: ByteArray): Boolean = when (address[0].toInt()) {
            1 -> matchesIp(address.copyOfRange(1, 5))
            4 -> matchesIp(address.copyOfRange(1, 17))
            3 -> {
                val len = address[1].toInt() and 0xFF
                val host = String(address, 2, len, Charsets.US_ASCII)
                matchesHost(host) || (BridgeProtocol.isIpLiteral(host) &&
                    try { matchesIp(InetAddress.getByName(host).address) } catch (_: Exception) { false })
            }
            else -> false
        }
    }
}
