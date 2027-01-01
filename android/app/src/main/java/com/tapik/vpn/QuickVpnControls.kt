package com.tapik.vpn

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri

/** Immutable intents scoped to the current local service generation. */
object QuickVpnControls {
    fun openApp(context: Context): Intent =
        Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)

    fun disconnectIntent(context: Context, generation: String): Intent =
        Intent(context, TapikVpnService::class.java)
            .setAction(TapikVpnService.ACTION_DISCONNECT)
            // Data makes PendingIntent identity generation-specific; extras alone would not.
            .setData(Uri.parse("tapik-control://disconnect/$generation"))
            .putExtra(TapikVpnService.EXTRA_CONTROL_GENERATION, generation)

    fun notificationDisconnect(context: Context, generation: String, noCreate: Boolean = false): PendingIntent? =
        PendingIntent.getService(context, 1, disconnectIntent(context, generation),
            PendingIntent.FLAG_IMMUTABLE or (if (noCreate) PendingIntent.FLAG_NO_CREATE else PendingIntent.FLAG_UPDATE_CURRENT))

    /** The gate is checked here for UX and again by the intended private service. */
    fun disconnect(context: Context, generation: String): Boolean {
        if (VpnState.quickControls.current() != generation) return false
        return try { context.startService(disconnectIntent(context, generation)); true }
        catch (_: IllegalStateException) { false }
        catch (_: SecurityException) { false }
    }
}
