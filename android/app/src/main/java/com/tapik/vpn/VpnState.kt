package com.tapik.vpn

import android.os.Handler
import android.os.Looper
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Process-wide connection state shared by the service and the UI. */
object VpnState {
    enum class Status { DISCONNECTED, CONNECTING, CONNECTED, ERROR }

    @Volatile var status = Status.DISCONNECTED
        private set
    @Volatile var message = ""
        private set
    @Volatile var account = ""
    @Volatile var location = ""
    @Volatile var traffic = ""
    @Volatile var activeProfileId: String? = null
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

    fun notifyListeners() {
        main.post { listeners.toList().forEach { it() } }
    }

    fun addListener(listener: () -> Unit) = main.post { listeners.add(listener); listener() }
    fun removeListener(listener: () -> Unit) = main.post { listeners.remove(listener) }
}
