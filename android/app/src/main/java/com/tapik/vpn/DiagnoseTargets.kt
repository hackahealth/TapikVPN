package com.tapik.vpn

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/** Reads assets/diagnose_targets.json (a copy of tapik_bridge/diagnose/targets.json, kept equal by
 *  tests/test_versions.py) into the subset [Diagnose] uses. */
object DiagnoseTargets {
    private fun strings(a: JSONArray?) = (0 until (a?.length() ?: 0)).map { a!!.getString(it) }

    fun load(context: Context): DiagTargets =
        parse(JSONObject(context.assets.open("diagnose_targets.json").bufferedReader().use { it.readText() }))

    fun parse(o: JSONObject): DiagTargets {
        val dns = o.getJSONArray("dns")
        val dnsSpecs = (0 until dns.length()).map { dns.getJSONObject(it) }
            .filter { it.optString("proto", "udp") == "udp" && it.optInt("qtype", 1) == 1 }
            .map { DiagDnsSpec(it.getString("id"), it.getString("server"), it.getString("name"), it.optInt("port", 53), it.optBoolean("domestic")) }
        val doh = o.getJSONArray("doh")
        val bare = (0 until doh.length()).map { doh.getJSONObject(it) }.filter { it.optBoolean("bare_ip") }
            .map { DiagEndpoint(it.getString("ip")) }
        val ports = o.getJSONObject("ports")
        val dpi = o.getJSONObject("dpi")
        fun ep(j: JSONObject) = DiagEndpoint(j.getString("ip"), j.optString("sni"), j.optInt("port", 443), j.optString("label"))
        val tiers = o.getJSONObject("tiers")
        val dom = tiers.getJSONObject("domestic")
        return DiagTargets(
            dns = dnsSpecs,
            sinkholes = strings(o.optJSONArray("sinkhole_prefixes")),
            safesearch = strings(o.optJSONArray("safesearch_ips")),
            dohBare = bare,
            dohName = o.optString("doh_reference_name", "x.com"),
            portsIp = ports.getString("fallback_ip"),
            ports = (0 until ports.getJSONArray("list").length()).map { ports.getJSONArray("list").getInt(it) },
            sniTrap = ep(dpi.getJSONObject("sni_trap")),
            sniControl = ep(dpi.getJSONObject("sni_control")),
            blockedName = ep(dpi.getJSONObject("blocked_name")),
            modes = strings(dpi.getJSONArray("modes")),
            domestic = DiagEndpoint(dom.getString("fallback"), port = dom.optInt("port", 443), label = dom.optString("label", "Domestic")),
            foreign = ep(tiers.getJSONObject("foreign")),
        )
    }
}
