package com.tapik.vpn

import org.json.JSONObject

/** Whitelisted presentation/negotiation fields only. Never retain the full authenticated reply. */
object BridgeAccountCatalog {
    val names = Regex("[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
    fun valid(name: String) = names.matches(name) && name != "block"
    enum class Limit { UNKNOWN, UNLIMITED, VALUE }
    data class Amount(val state: Limit, val value: Long = 0)
    data class Row(val id: String, val kind: String, val transport: String, val health: String,
                   val available: Boolean, val sidecar: Boolean)
    data class Catalog(val bridgeDefault: Boolean, val smartDns: Boolean, val routes: List<Row>)
    data class Snapshot(val remaining: Amount, val days: Amount, val catalog: Catalog?, val legacy: Boolean, val policy: BridgeServicePolicy.Catalog? = null, val namedUdp: BridgeServiceUdp.Capability? = null)
    private fun amount(obj: JSONObject, key: String): Amount {
        if (!obj.has(key)) return Amount(Limit.UNKNOWN)
        val value = obj.opt(key)
        if (value === JSONObject.NULL) return Amount(Limit.UNLIMITED)
        if (value !is Int && value !is Long) return Amount(Limit.UNKNOWN)
        val n = (value as Number).toLong()
        return if (n >= 0) Amount(Limit.VALUE, n) else Amount(Limit.UNKNOWN)
    }
    fun read(info: JSONObject?): Snapshot {
        val obj = info ?: JSONObject()
        val catalog = obj.optJSONObject("route_catalog")
        return Snapshot(amount(obj, "remaining_bytes"), amount(obj, "days_remaining"),
            catalog?.let(::parseCatalog), !obj.has("route_catalog"), BridgeServicePolicy.catalog(obj), BridgeServiceUdp.capability(obj))
    }
    private fun parseCatalog(o: JSONObject): Catalog? {
        if (o.opt("version") != 1) return null
        val default = o.opt("bridge_default_allowed") as? Boolean ?: return null
        val smart = o.opt("smart_dns_choice") as? Boolean ?: return null
        val rows = o.optJSONArray("routes") ?: return null
        if (rows.length() > 1024) return null
        val ids = HashSet<String>()
        val safe = ArrayList<Row>()
        for (i in 0 until rows.length()) {
            val row = rows.optJSONObject(i) ?: return null
            val id = row.opt("id") as? String ?: return null
            if (!valid(id) || !ids.add(id)) return null
            val kind = row.opt("kind") as? String ?: return null
            val transport = row.opt("transport") as? String ?: return null
            val available = row.opt("available") as? Boolean ?: return null
            val health = if (row.has("health")) row.opt("health") as? String ?: return null else "unknown"
            if (kind !in setOf("direct","tor","socks5") || transport !in setOf("tcp-ip-only","tcp-ip-tor-domain") ||
                health !in setOf("unknown","ready","unavailable")) continue
            safe += Row(id, kind, transport, health, available && health != "unavailable", row.opt("provider") == "openvpn-sidecar")
        }
        return Catalog(default, smart, safe)
    }
    fun acknowledged(name: String, ack: JSONObject?) = valid(name) && ack != null &&
        ack.opt("version") == 1 && ack.opt("accepted") == true && ack.opt("route") == name &&
        ack.opt("transport") in setOf("tcp-ip-only", "tcp-ip-tor-domain")
}
