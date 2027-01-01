package com.tapik.vpn

import org.json.JSONObject
import java.time.LocalDate

/** Whitelisted presentation/negotiation fields only. Never retain the full authenticated reply. */
object BridgeAccountCatalog {
    val names = Regex("[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
    fun valid(name: String) = names.matches(name) && name != "block"
    enum class Limit { UNKNOWN, UNLIMITED, VALUE }
    data class Amount(val state: Limit, val value: Long = 0)
    data class Row(val id: String, val kind: String, val transport: String, val health: String,
                   val available: Boolean, val sidecar: Boolean)
    data class Catalog(val bridgeDefault: Boolean, val smartDns: Boolean, val routes: List<Row>)
    enum class ExpiryState { UNKNOWN, NONE, DATE }
    data class Expiry(val state: ExpiryState, val date: String? = null)
    data class Snapshot(val remaining: Amount, val days: Amount, val catalog: Catalog?, val legacy: Boolean,
                        val policy: BridgeServicePolicy.Catalog? = null, val namedUdp: BridgeServiceUdp.Capability? = null,
                        val used: Amount = Amount(Limit.UNKNOWN), val quota: Amount = Amount(Limit.UNKNOWN),
                        val expiry: Expiry = Expiry(ExpiryState.UNKNOWN), val capturedAt: Long = 0,
                        val configuredShecan: Boolean = false)
    enum class Failure { DISABLED, EXPIRED, QUOTA, DEVICE_LIMIT, UNAVAILABLE }
    fun failure(status: Int?) = when (status) {
        5 -> Failure.DISABLED
        6 -> Failure.EXPIRED
        7 -> Failure.QUOTA
        8 -> Failure.DEVICE_LIMIT
        else -> Failure.UNAVAILABLE
    }
    /** Presentation guard: a service route must have an available named account row.
     * Block needs no route; service Smart DNS is separately granted by the service policy
     * and depends on the available direct row (not the standalone DNS choice flag).
     */
    fun routeUnavailable(snapshot: Snapshot, route: String): Boolean {
        if (route == "block") return false
        val named = if (route == "smartdns") "direct" else route
        return snapshot.catalog?.routes?.firstOrNull { it.id == named }?.available != true
    }

    private fun amount(obj: JSONObject, key: String): Amount {
        if (!obj.has(key)) return Amount(Limit.UNKNOWN)
        val value = obj.opt(key)
        if (value === JSONObject.NULL) return Amount(Limit.UNLIMITED)
        if (value !is Int && value !is Long) return Amount(Limit.UNKNOWN)
        val n = (value as Number).toLong()
        return if (n >= 0) Amount(Limit.VALUE, n) else Amount(Limit.UNKNOWN)
    }
    fun read(info: JSONObject?): Snapshot {
        // A missing/malformed response is not a verified legacy catalog. No timestamp
        // or route grant may be inferred from the absence of a parsed account reply.
        if (info == null) return Snapshot(Amount(Limit.UNKNOWN), Amount(Limit.UNKNOWN), null, false)
        val obj = info
        val catalog = obj.optJSONObject("route_catalog")?.let(::parseCatalog)
        val used = amount(obj, "used_bytes").let { if (it.state == Limit.UNLIMITED) Amount(Limit.UNKNOWN) else it }
        val quota = amount(obj, "quota_bytes")
        // Older Bridge versions can omit remaining. Derive it only from well-typed authenticated
        // used/quota values; a malformed explicit remaining value is never replaced.
        val remaining = if (obj.has("remaining_bytes")) amount(obj, "remaining_bytes")
            else if (quota.state == Limit.VALUE && used.state == Limit.VALUE)
                Amount(Limit.VALUE, (quota.value - used.value).coerceAtLeast(0))
            else if (quota.state == Limit.UNLIMITED) Amount(Limit.UNLIMITED)
            else Amount(Limit.UNKNOWN)
        val expiry = if (!obj.has("expires")) Expiry(ExpiryState.UNKNOWN)
            else if (obj.opt("expires") === JSONObject.NULL) Expiry(ExpiryState.NONE)
            else (obj.opt("expires") as? String)?.takeIf { Regex("[0-9]{4}-[0-9]{2}-[0-9]{2}").matches(it) }
                ?.let { try { LocalDate.parse(it); Expiry(ExpiryState.DATE, it) } catch (_: Exception) { null } }
                ?: Expiry(ExpiryState.UNKNOWN)
        val days = if (!obj.has("days_remaining") && expiry.state == ExpiryState.NONE) Amount(Limit.UNLIMITED)
            else amount(obj, "days_remaining")
        // Operator-declared label, only when this authenticated account may select Smart DNS.
        val configuredShecan = catalog != null && catalog.bridgeDefault && catalog.smartDns &&
            obj.optJSONObject("smart_dns")?.opt("provider") == "shecan"
        return Snapshot(remaining, days, catalog, !obj.has("route_catalog"),
            BridgeServicePolicy.catalog(obj), BridgeServiceUdp.capability(obj), used, quota, expiry, System.currentTimeMillis(), configuredShecan)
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
