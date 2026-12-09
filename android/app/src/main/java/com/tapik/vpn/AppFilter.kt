package com.tapik.vpn

import android.content.Context

/** Which apps use the VPN: all, only the selected ones, or all except the selected ones. */
object AppFilter {
    enum class Mode { ALL, ONLY_SELECTED, EXCEPT_SELECTED }

    private const val PREFS = "app_filter"

    fun mode(context: Context): Mode =
        runCatching { Mode.valueOf(prefs(context).getString("mode", Mode.ALL.name)!!) }.getOrDefault(Mode.ALL)

    fun setMode(context: Context, mode: Mode) = prefs(context).edit().putString("mode", mode.name).apply()

    fun packages(context: Context): Set<String> = prefs(context).getStringSet("packages", emptySet())!!.toSet()

    fun setPackages(context: Context, packages: Set<String>) =
        prefs(context).edit().putStringSet("packages", packages.toSet()).apply()

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
}
