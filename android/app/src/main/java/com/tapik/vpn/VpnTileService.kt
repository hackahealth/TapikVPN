package com.tapik.vpn

import android.app.PendingIntent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/**
 * Tile controls the existing VPN generation, never reconnects or reads a saved profile.
 * When disconnected, it only opens the ordinary UI (where Connect uses route consent).
 */
class VpnTileService : TileService() {
    private var listening = false
    private val stateChanged: () -> Unit = { if (listening) renderTile() }

    override fun onStartListening() {
        super.onStartListening()
        listening = true
        VpnState.addListener(stateChanged)
        renderTile()
    }

    override fun onStopListening() {
        listening = false
        VpnState.removeListener(stateChanged)
        super.onStopListening()
    }

    override fun onDestroy() {
        listening = false
        VpnState.removeListener(stateChanged)
        super.onDestroy()
    }

    private fun renderTile() {
        val tile = qsTile ?: return
        val status = VpnState.status
        val active = VpnState.quickControls.current() != null
        val stopping = !active && status in setOf(VpnState.Status.CONNECTED, VpnState.Status.CONNECTING)
        val label = getString(when {
            stopping -> R.string.quick_stopping
            status == VpnState.Status.CONNECTED && active -> R.string.status_connected
            active -> R.string.status_connecting
            status == VpnState.Status.ERROR -> R.string.status_error
            else -> R.string.status_disconnected
        })
        tile.label = getString(R.string.app_name)
        if (Build.VERSION.SDK_INT >= 29) tile.subtitle = label
        if (Build.VERSION.SDK_INT >= 30) tile.stateDescription = label
        tile.contentDescription = getString(R.string.app_name) + ": " + label
        // A connection still negotiating is not yet an authenticated active VPN.
        // The ordinary app retains its existing cancel button.
        tile.state = if (stopping || (active && status != VpnState.Status.CONNECTED))
            Tile.STATE_UNAVAILABLE else if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.updateTile()
    }

    override fun onClick() {
        super.onClick()
        val requested = VpnState.quickControls.current()
        if (requested != null && VpnState.status != VpnState.Status.CONNECTED) return
        if (requested == null && VpnState.status in setOf(VpnState.Status.CONNECTED, VpnState.Status.CONNECTING)) return
        val act = Runnable {
            when (QuickControlGate.afterUnlock(requested, VpnState.quickControls.current())) {
                QuickControlGate.Action.OPEN_APP -> openActivity()
                QuickControlGate.Action.DISCONNECT -> if (VpnState.status == VpnState.Status.CONNECTED &&
                    !QuickVpnControls.disconnect(this, requested!!)) openActivity()
                QuickControlGate.Action.IGNORE -> Unit
            }
        }
        if (isLocked) unlockAndRun(act) else act.run()
    }

    @Suppress("DEPRECATION")
    private fun openActivity() {
        val intent = QuickVpnControls.openApp(this)
        if (Build.VERSION.SDK_INT >= 34) {
            val pending = PendingIntent.getActivity(this, 2, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            startActivityAndCollapse(pending)
        } else startActivityAndCollapse(intent)
    }
}
