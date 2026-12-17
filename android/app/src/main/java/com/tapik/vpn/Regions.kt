package com.tapik.vpn

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.net.InetAddress

/**
 * Optional "Iran direct" list (same file and checks as tapik_bridge/regions.py): downloaded through the update
 * mirrors (downloads/ir-routing.json), cached for 24 hours, checked before use; the bundled asset
 * (domains only) is used until a download succeeded. Off by default.
 */
object Regions {
    const val NAME = "ir-routing.json"
    const val SEED_ASSET = "ir_routing_seed.json"
    const val MAX_AGE_MS = 24 * 3600 * 1000L
    const val MAX_BYTES = 2 * 1024 * 1024
    const val MAX_CIDRS = 20000
    const val MAX_DOMAINS = 5000
    private val DOMAIN = Regex("^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)*[a-z0-9-]{2,63}$")
    private val IP_LITERAL = Regex("^[0-9a-fA-F:.]+$")

    class RegionList(val version: Long, val updated: String, val domains: List<String>, val cidrs: List<String>)

    class RegionException(message: String) : Exception(message)

    /** Checked list; throws [RegionException] for anything unsafe to route by. */
    fun validate(version: Long, updated: String, domains: List<String>, cidrs: List<String>): RegionList {
        if (domains.size > MAX_DOMAINS || cidrs.size > MAX_CIDRS) throw RegionException("list too large")
        val cleanDomains = domains.map { d ->
            val v = d.trim().lowercase().removePrefix("*.").trimEnd('.')
            if (!DOMAIN.matches(v)) throw RegionException("bad domain $d")
            v
        }
        for (c in cidrs) checkCidr(c)
        return RegionList(version, updated, cleanDomains.distinct().sorted(), cidrs)
    }

    fun checkCidr(cidr: String) {
        val parts = cidr.split('/')
        if (parts.size != 2 || !IP_LITERAL.matches(parts[0])) throw RegionException("bad CIDR $cidr")
        val bits = parts[1].toIntOrNull() ?: throw RegionException("bad CIDR $cidr")
        val address = try { InetAddress.getByName(parts[0]) } catch (e: Exception) { throw RegionException("bad CIDR $cidr") }
        val raw = address.address
        val v4 = raw.size == 4
        if (bits !in (if (v4) 8..32 else 16..128)) throw RegionException("CIDR too wide or invalid $cidr")
        // strict: no host bits set
        for (i in raw.indices) {
            val keep = (bits - i * 8).coerceIn(0, 8)
            val mask = if (keep == 8) 0xFF else (0xFF shl (8 - keep)) and 0xFF
            if ((raw[i].toInt() and 0xFF) and mask.inv() and 0xFF != 0) throw RegionException("host bits set in $cidr")
        }
        val b0 = raw[0].toInt() and 0xFF
        val b1 = raw[1].toInt() and 0xFF
        val reserved = if (v4) b0 == 10 || b0 == 127 || b0 == 0 || b0 >= 224 || (b0 == 172 && b1 in 16..31) ||
            (b0 == 192 && b1 == 168) || (b0 == 169 && b1 == 254) || (b0 == 100 && b1 in 64..127)
        else (b0 and 0xFE) == 0xFC || b0 == 0xFF || (b0 == 0xFE && (b1 and 0xC0) == 0x80) || address.isLoopbackAddress ||
            address.isAnyLocalAddress
        if (reserved) throw RegionException("private/reserved CIDR $cidr")
    }

    fun parse(text: String): RegionList {
        if (text.length > MAX_BYTES) throw RegionException("file too large")
        val json = try { JSONObject(text) } catch (e: Exception) { throw RegionException("not JSON") }
        val d = json.optJSONArray("domains") ?: throw RegionException("domains missing")
        val c = json.optJSONArray("cidrs") ?: throw RegionException("cidrs missing")
        return validate(json.optLong("version"), json.optString("updated"),
            List(d.length()) { d.getString(it) }, List(c.length()) { c.getString(it) })
    }

    private fun cacheFile(context: Context) = File(File(context.filesDir, "regions"), NAME)

    /** The cached download when valid, else the bundled list. Never touches the network. */
    fun load(context: Context): RegionList {
        try {
            val f = cacheFile(context)
            if (f.exists()) return parse(f.readText())
        } catch (e: Exception) { }
        return parse(context.assets.open(SEED_ASSET).bufferedReader().use { it.readText() })
    }

    /** Downloads a newer list when the cache is older than 24 hours; keeps the old one on any failure. */
    fun refresh(context: Context, log: (String) -> Unit = {}) {
        val f = cacheFile(context)
        if (f.exists() && System.currentTimeMillis() - f.lastModified() < MAX_AGE_MS) return
        try {
            val text = GitHubUpdate.fetchText(NAME, MAX_BYTES, File(context.filesDir, "update_mirror"))
            val fresh = parse(text)
            val old = try { if (f.exists()) parse(f.readText()) else null } catch (e: Exception) { null }
            if (old != null && fresh.version < old.version) { f.setLastModified(System.currentTimeMillis()); return }
            f.parentFile?.mkdirs()
            val tmp = File(f.parentFile, ".$NAME.tmp")
            tmp.writeText(text)
            if (!tmp.renameTo(f)) { f.delete(); tmp.renameTo(f) }
        } catch (e: Exception) {
            log("[Iran direct] list not updated (${e.message}); using ${summary(load(context))}")
        }
    }

    fun summary(list: RegionList): String {
        val v6 = list.cidrs.count { it.contains(':') }
        return (if (list.version > 0) "version ${list.version}" else "bundled") +
            ": ${list.domains.size} domains, ${list.cidrs.size - v6} IPv4 / $v6 IPv6 ranges"
    }
}
