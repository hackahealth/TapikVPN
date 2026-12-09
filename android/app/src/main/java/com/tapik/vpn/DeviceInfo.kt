package com.tapik.vpn

import android.content.Context
import android.os.Build

/** A random id for this installation (the bridge counts devices with it) and a readable device name. */
object DeviceInfo {
    private const val PREFS = "device"

    fun id(context: Context): String {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        prefs.getString("id", null)?.let { return it }
        val id = BridgeProtocol.randomBytes(8).joinToString("") { "%02x".format(it) }
        prefs.edit().putString("id", id).apply()
        return id
    }

    fun name(): String {
        val maker = Build.MANUFACTURER.orEmpty().replaceFirstChar { it.uppercase() }
        val model = Build.MODEL.orEmpty()
        return (if (model.startsWith(maker, ignoreCase = true)) model else "$maker $model").trim().take(60)
    }
}
