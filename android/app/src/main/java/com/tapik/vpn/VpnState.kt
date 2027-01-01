package com.tapik.vpn

import android.os.Handler
import android.os.Looper
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Process-wide connection state shared by the service and the UI. */
object VpnState {
    enum class Status { DISCONNECTED, CONNECTING, CONNECTED, ERROR }

    val quickControls = QuickControlGate()

    @Volatile var status = Status.DISCONNECTED
        private set
    @Volatile var message = ""
        private set
    @Volatile var account = ""
    @Volatile var bridgeAccount: BridgeAccountCatalog.Snapshot? = null
    @Volatile var activeServicePolicy: BridgeServicePolicy.Choice? = null
    @Volatile var activeServiceUdp = false
    @Volatile var location = ""
    @Volatile var traffic = ""
    /** Addresses where the hotspot sharing proxy listens, while connected. */
    @Volatile var sharing = ""
    @Volatile var bytesUp = 0L
    @Volatile var bytesDown = 0L
    @Volatile var upRate = 0L
    @Volatile var downRate = 0L
    @Volatile var rttMs = -1L
    @Volatile var connectedAt = 0L
    /** Screen state (set by the VPN service): with the screen off the app wakes the radio and CPU as little as possible. */
    @Volatile var screenOn = true

    /** Speed samples (bytes/s, every 2 s) for the last 5 minutes: [up, down]. */
    const val SAMPLES = 150
    private val samples = ArrayDeque<LongArray>()

    fun addSample(up: Long, down: Long) {
        synchronized(samples) {
            samples.addLast(longArrayOf(up, down))
            while (samples.size > SAMPLES) samples.removeFirst()
        }
    }

    fun samples(): List<LongArray> = synchronized(samples) { samples.toList() }

    fun resetStats() {
        synchronized(samples) { samples.clear() }
        bytesUp = 0; bytesDown = 0; upRate = 0; downRate = 0; rttMs = -1; connectedAt = 0
    }
    @Volatile var activeProfileId: String? = null
    /** Immutable route identity reported by the service, never inferred from the UI selection. */
    @Volatile var activeRoute: SavedRouteChoice.Route? = null
    /** Newer client published on the bridge (shown by MainActivity). */
    @Volatile var update: BridgeClient.UpdateOffer? = null

    private val logLines = ArrayDeque<String>()
    private val listeners = mutableSetOf<() -> Unit>()
    private val main = Handler(Looper.getMainLooper())
    private val timeFormat = SimpleDateFormat("HH:mm:ss", Locale.US)

    fun set(newStatus: Status, newMessage: String = "") {
        status = newStatus
        message = newMessage
        if (newMessage.isNotEmpty()) log(newMessage) else notifyListeners()
    }

    fun log(line: String) {
        synchronized(logLines) {
            logLines.addLast("${timeFormat.format(Date())}  $line")
            while (logLines.size > 300) logLines.removeFirst()
        }
        notifyListeners()
    }

    fun logText(): String = synchronized(logLines) { logLines.joinToString("\n") }

    fun clearLog() {
        synchronized(logLines) { logLines.clear() }
        notifyListeners()
    }

    fun notifyListeners() {
        main.post { listeners.toList().forEach { it() } }
    }

    fun addListener(listener: () -> Unit) = main.post { listeners.add(listener); listener() }
    fun removeListener(listener: () -> Unit) = main.post { listeners.remove(listener) }
}
