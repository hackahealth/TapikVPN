package com.tapik.vpn

import org.json.JSONObject

/** Server-owned domain groups. A client selects named route IDs, never declares group membership. */
object BridgeServicePolicy {
    data class Group(val id: String, val label: String, val routes: List<String>)
    data class Catalog(val groups: List<Group>, val defaults: List<String>)
    data class Choice(val groups: Map<String, String>, val default: String) {
        fun encode(): String = JSONObject().put("version", 1)
            .put("groups", JSONObject(groups.toSortedMap())).put("default", default).toString()
    }

    private fun routeId(s: String) = s == "block" || BridgeAccountCatalog.valid(s)
    private fun id(s: String) = BridgeAccountCatalog.valid(s) && s != "smartdns"

    private fun routeIds(value: Any?): List<String>? {
        val a = value as? org.json.JSONArray ?: return null
        if (a.length() !in 1..128) return null
        val list = (0 until a.length()).map { a.opt(it) as? String ?: return null }
        return list.takeIf { it.all(::routeId) && it.distinct().size == it.size }
    }

    fun catalog(info: JSONObject?): Catalog? {
        val o = info?.optJSONObject("service_routing") ?: return null
        if (o.opt("version") != 1 || o.opt("enabled") != true) return null
        val defaults = routeIds(o.opt("default_routes")) ?: return null
        if ("smartdns" in defaults) return null
        val a = o.optJSONArray("groups") ?: return null
        if (a.length() !in 1..64) return null
        val groups = (0 until a.length()).map {
            val row = a.optJSONObject(it) ?: return null
            val name = row.opt("id") as? String ?: return null
            val label = row.opt("label") as? String ?: return null
            val routes = routeIds(row.opt("routes")) ?: return null
            if (!id(name) || label.isBlank() || label.length > 120 || label.any(Char::isISOControl)) return null
            Group(name, label, routes)
        }
        if (groups.distinctBy { it.id }.size != groups.size) return null
        return Catalog(groups, defaults)
    }

    fun decode(raw: String?): Choice? {
        if (raw == null || raw.length > 12_000) return null
        return try {
            val o = JSONObject(raw)
            if (o.length() != 3 || o.opt("version") != 1) return null
            val g = o.optJSONObject("groups") ?: return null
            if (g.length() !in 1..64) return null
            val value = LinkedHashMap<String, String>()
            for (name in g.keys()) {
                val route = g.opt(name) as? String ?: return null
                if (!id(name) || !routeId(route)) return null
                value[name] = route
            }
            val other = o.opt("default") as? String ?: return null
            if (!routeId(other) || other == "smartdns") return null
            Choice(value, other)
        } catch (_: Exception) { null }
    }

    fun allowed(choice: Choice, catalog: Catalog): Boolean =
        choice.default in catalog.defaults && choice.groups.keys == catalog.groups.map { it.id }.toSet() &&
            catalog.groups.all { choice.groups[it.id] in it.routes }

    fun acknowledged(choice: Choice, info: JSONObject?): Boolean {
        val ack = info?.optJSONObject("service_routing_ack") ?: return false
        if (ack.opt("accepted") != true || ack.length() != 4) return false
        val echo = JSONObject().put("version", ack.opt("version")).put("groups", ack.opt("groups"))
            .put("default", ack.opt("default"))
        return decode(echo.toString()) == choice
    }
}
