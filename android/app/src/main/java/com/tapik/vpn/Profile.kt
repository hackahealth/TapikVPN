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
) {
    fun toJson(): JSONObject = JSONObject()
        .put("id", id).put("name", name).put("server", server).put("port", port)
        .put("username", username).put("password", password)
        .put("domain", domain).put("sni", sni).put("path", path).put("tls", tls)

    val title: String get() = name.ifBlank { "$username@$server:$port" }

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
        )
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

    fun setSelected(context: Context, id: String?) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString("selected", id).apply()
    }
}

/** Trust-on-first-use certificate pins for servers used without a domain. */
class PinStore(context: Context) {
    private val prefs = context.getSharedPreferences("pins", Context.MODE_PRIVATE)
    fun get(key: String): String? = prefs.getString(key, null)
    fun put(key: String, fingerprint: String) = prefs.edit().putString(key, fingerprint).apply()
    fun remove(key: String) = prefs.edit().remove(key).apply()
}
