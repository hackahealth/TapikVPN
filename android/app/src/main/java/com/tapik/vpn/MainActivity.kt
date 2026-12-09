package com.tapik.vpn

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.View
import android.widget.EditText
import android.widget.ImageButton
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import android.net.Uri
import java.io.File
import com.google.android.material.appbar.MaterialToolbar
import com.google.android.material.button.MaterialButton
import com.google.android.material.materialswitch.MaterialSwitch

class MainActivity : AppCompatActivity() {
    private lateinit var profiles: MutableList<Profile>
    private var selectedId: String? = null

    private lateinit var status: TextView
    private lateinit var selected: TextView
    private lateinit var account: TextView
    private lateinit var location: TextView
    private lateinit var connect: MaterialButton
    private lateinit var connectHint: TextView
    private lateinit var hero: View
    private lateinit var chart: SpeedChart
    private lateinit var statDown: TextView
    private lateinit var statUp: TextView
    private lateinit var statTotal: TextView
    private lateinit var statPing: TextView
    private lateinit var list: LinearLayout
    private lateinit var appMode: RadioGroup
    private lateinit var chooseApps: MaterialButton
    private lateinit var modeNote: TextView
    private var shownUpdate: String? = null
    private var downloading = false

    private val listener: () -> Unit = { render() }

    private val vpnPermission = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == RESULT_OK) startVpn() else toast(getString(R.string.vpn_denied))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        status = findViewById(R.id.status)
        selected = findViewById(R.id.selected)
        account = findViewById(R.id.account)
        location = findViewById(R.id.location)
        connect = findViewById(R.id.connect)
        connectHint = findViewById(R.id.connect_hint)
        hero = findViewById(R.id.hero)
        chart = findViewById(R.id.chart)
        statDown = findViewById(R.id.stat_down)
        statUp = findViewById(R.id.stat_up)
        statTotal = findViewById(R.id.stat_total)
        statPing = findViewById(R.id.stat_ping)
        list = findViewById(R.id.profiles)
        val toolbar = findViewById<MaterialToolbar>(R.id.toolbar)
        toolbar.inflateMenu(R.menu.main)
        toolbar.setOnMenuItemClickListener { item ->
            when (item.itemId) {
                R.id.menu_log -> startActivity(Intent(this, LogActivity::class.java))
                R.id.menu_updates -> checkForUpdates()
                R.id.menu_always_on -> showAlwaysOnHelp()
            }
            true
        }

        profiles = ProfileStore.load(this)
        selectedId = ProfileStore.selectedId(this) ?: profiles.firstOrNull()?.id

        appMode = findViewById(R.id.app_mode)
        chooseApps = findViewById(R.id.choose_apps)
        modeNote = findViewById(R.id.mode_note)
        appMode.check(
            when (AppFilter.mode(this)) {
                AppFilter.Mode.ALL -> R.id.mode_all
                AppFilter.Mode.ONLY_SELECTED -> R.id.mode_only
                AppFilter.Mode.EXCEPT_SELECTED -> R.id.mode_except
            }
        )
        appMode.setOnCheckedChangeListener { _, id ->
            val mode = when (id) {
                R.id.mode_only -> AppFilter.Mode.ONLY_SELECTED
                R.id.mode_except -> AppFilter.Mode.EXCEPT_SELECTED
                else -> AppFilter.Mode.ALL
            }
            AppFilter.setMode(this, mode)
            if (mode != AppFilter.Mode.ALL && AppFilter.packages(this).isEmpty()) toast(getString(R.string.none_selected))
            if (VpnState.status == VpnState.Status.CONNECTED) toast(getString(R.string.reconnect_to_apply))
            renderAppFilter()
        }
        chooseApps.setOnClickListener { startActivity(Intent(this, AppPickerActivity::class.java)) }

        findViewById<TextView>(R.id.version).text = getString(R.string.version_label, BuildConfig.VERSION_NAME)
        findViewById<View>(R.id.check_updates).setOnClickListener { checkForUpdates() }

        connect.setOnClickListener { onConnectClicked() }
        findViewById<View>(R.id.add).setOnClickListener { editProfile(null) }

        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }
        renderProfiles()
    }

    private val ticker = object : Runnable {
        override fun run() {
            if (VpnState.status == VpnState.Status.CONNECTED) render()
            connect.postDelayed(this, 1000)
        }
    }

    override fun onStart() {
        super.onStart()
        VpnState.addListener(listener)
        renderAppFilter()
        connect.postDelayed(ticker, 1000)
    }

    private fun showAlwaysOnHelp() {
        AlertDialog.Builder(this)
            .setTitle(R.string.always_on)
            .setMessage(R.string.always_on_help)
            .setPositiveButton(R.string.open_settings) { _, _ -> startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun renderAppFilter() {
        val mode = AppFilter.mode(this)
        chooseApps.text = getString(R.string.choose_apps_count, AppFilter.packages(this).size)
        chooseApps.isEnabled = mode != AppFilter.Mode.ALL
        modeNote.visibility = if (mode == AppFilter.Mode.ALL) View.GONE else View.VISIBLE
    }

    override fun onStop() {
        connect.removeCallbacks(ticker)
        VpnState.removeListener(listener)
        super.onStop()
    }

    private fun onConnectClicked() {
        when (VpnState.status) {
            VpnState.Status.CONNECTED, VpnState.Status.CONNECTING -> {
                startService(Intent(this, TapikVpnService::class.java).setAction(TapikVpnService.ACTION_DISCONNECT))
            }
            else -> {
                if (currentProfile() == null) { toast(getString(R.string.no_profile)); return }
                val intent = VpnService.prepare(this)
                if (intent != null) vpnPermission.launch(intent) else startVpn()
            }
        }
    }

    private fun startVpn() {
        val profile = currentProfile() ?: return
        val intent = Intent(this, TapikVpnService::class.java)
            .setAction(TapikVpnService.ACTION_CONNECT)
            .putExtra(TapikVpnService.EXTRA_PROFILE, profile.toJson().toString())
        ContextCompat.startForegroundService(this, intent)
    }

    private fun currentProfile() = profiles.firstOrNull { it.id == selectedId }

    private fun render() {
        val (text, background) = when (VpnState.status) {
            VpnState.Status.CONNECTED -> getString(R.string.status_connected) to R.drawable.bg_hero
            VpnState.Status.CONNECTING -> getString(R.string.status_connecting) to R.drawable.bg_hero_wait
            VpnState.Status.ERROR -> getString(R.string.status_error) to R.drawable.bg_hero_off
            VpnState.Status.DISCONNECTED -> getString(R.string.status_disconnected) to R.drawable.bg_hero_off
        }
        status.text = text
        hero.setBackgroundResource(background)
        val active = VpnState.status == VpnState.Status.CONNECTED || VpnState.status == VpnState.Status.CONNECTING
        connect.contentDescription = getString(if (active) R.string.disconnect else R.string.connect)
        connectHint.text = when {
            VpnState.status == VpnState.Status.CONNECTED && VpnState.connectedAt > 0 ->
                getString(R.string.connected_for, elapsed(System.currentTimeMillis() - VpnState.connectedAt))
            active -> getString(R.string.tap_to_cancel)
            else -> getString(R.string.tap_to_connect)
        }
        selected.text = currentProfile()?.let { "${it.title} · ${it.server}" } ?: getString(R.string.no_profile)
        location.text = when {
            VpnState.status == VpnState.Status.ERROR && VpnState.message.isNotEmpty() -> VpnState.message
            VpnState.location.isNotEmpty() -> "${getString(R.string.location)}: ${VpnState.location}"
            else -> ""
        }
        location.visibility = if (location.text.isNullOrEmpty()) View.GONE else View.VISIBLE
        account.text = VpnState.account
        account.visibility = if (VpnState.account.isEmpty()) View.GONE else View.VISIBLE
        val connected = VpnState.status == VpnState.Status.CONNECTED
        statDown.text = if (connected) SpeedChart.rate(VpnState.downRate * 8.0) else "-"
        statUp.text = if (connected) SpeedChart.rate(VpnState.upRate * 8.0) else "-"
        statTotal.text = if (connected) BridgeClient.human(VpnState.bytesUp + VpnState.bytesDown) else "-"
        statPing.text = if (connected && VpnState.rttMs >= 0) "${VpnState.rttMs} ms" else "-"
        statPing.setTextColor(ContextCompat.getColor(this, when {
            !connected || VpnState.rttMs < 0 -> R.color.status_wait
            VpnState.rttMs <= 250 -> R.color.status_ok
            VpnState.rttMs <= 600 -> R.color.status_wait
            else -> R.color.status_bad
        }))
        chart.update(VpnState.samples())
        for (i in 0 until list.childCount) list.getChildAt(i).isEnabled = !active
        VpnState.update?.let { if (it.version != shownUpdate) { shownUpdate = it.version; offerUpdate(it) } }
    }

    private fun elapsed(ms: Long): String {
        val s = ms / 1000
        return if (s >= 3600) "%d:%02d:%02d".format(s / 3600, s % 3600 / 60, s % 60) else "%02d:%02d".format(s / 60, s % 60)
    }

    // ------------------------------------------------------------ updates from the bridge
    private fun newClient(profile: Profile) =
        BridgeClient(profile, PinStore(this), { true }, VpnState::log, BuildConfig.VERSION_NAME,
            DeviceInfo.id(this), DeviceInfo.name())

    private fun checkForUpdates() {
        val profile = currentProfile() ?: run { toast(getString(R.string.no_profile)); return }
        Thread {
            try {
                val client = newClient(profile)
                client.ping()
                val offer = client.availableUpdate()
                runOnUiThread {
                    if (offer == null) toast(getString(R.string.up_to_date, BuildConfig.VERSION_NAME))
                    else { VpnState.update = offer; shownUpdate = offer.version; offerUpdate(offer) }
                }
            } catch (e: Exception) {
                runOnUiThread { toast("${getString(R.string.status_error)}: ${e.message}") }
            }
        }.start()
    }

    private fun offerUpdate(offer: BridgeClient.UpdateOffer) {
        if (isFinishing) return
        var message = getString(R.string.update_message, offer.version, BuildConfig.VERSION_NAME)
        if (offer.mandatory) message += "\n\n" + getString(R.string.update_required)
        if (offer.notes.isNotBlank()) message += "\n\n" + offer.notes
        AlertDialog.Builder(this)
            .setTitle(getString(R.string.update_title, offer.version))
            .setMessage(message)
            .setPositiveButton(R.string.update_now) { _, _ -> downloadUpdate() }
            .setNegativeButton(R.string.later, null)
            .show()
    }

    private fun downloadUpdate() {
        val profile = profiles.firstOrNull { it.id == VpnState.activeProfileId } ?: currentProfile() ?: return
        if (downloading) return
        if (!packageManager.canRequestPackageInstalls()) {
            toast(getString(R.string.allow_installs))
            startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:$packageName")))
            return
        }
        downloading = true
        val progressText = TextView(this).apply {
            val pad = (24 * resources.displayMetrics.density).toInt()
            setPadding(pad, pad, pad, pad)
            text = getString(R.string.downloading, 0)
        }
        val dialog = AlertDialog.Builder(this).setView(progressText).setCancelable(false).show()
        Thread {
            try {
                var lastPercent = -1
                val apk = newClient(profile).downloadUpdate(File(cacheDir, "updates")) { done, total ->
                    val percent = if (total > 0) (done * 100 / total).toInt() else 0
                    if (percent != lastPercent) {
                        lastPercent = percent
                        runOnUiThread { progressText.text = getString(R.string.downloading, percent) }
                    }
                }
                VpnState.log("Update downloaded and verified (SHA-256).")
                runOnUiThread { dialog.dismiss(); installApk(apk) }
            } catch (e: Exception) {
                VpnState.log("Update failed: ${e.message}")
                runOnUiThread { dialog.dismiss(); toast("${getString(R.string.status_error)}: ${e.message}") }
            } finally {
                downloading = false
            }
        }.start()
    }

    private fun installApk(apk: File) {
        val uri = FileProvider.getUriForFile(this, "$packageName.updates", apk)
        val intent = Intent(Intent.ACTION_VIEW)
            .setDataAndType(uri, "application/vnd.android.package-archive")
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        startActivity(intent)
    }

    private fun renderProfiles() {
        list.removeAllViews()
        for (profile in profiles) {
            val row = layoutInflater.inflate(R.layout.item_profile, list, false)
            row.findViewById<RadioButton>(R.id.radio).isChecked = profile.id == selectedId
            row.findViewById<TextView>(R.id.title).text = profile.title
            row.findViewById<TextView>(R.id.subtitle).text = "${profile.username}@${profile.server}:${profile.port}" +
                profile.domain.ifBlank { profile.sni }.let { if (it.isNotBlank()) "  ·  SNI $it" else "" } +
                (if (!profile.tls) "  ·  no TLS" else "")
            row.setOnClickListener {
                selectedId = profile.id
                ProfileStore.setSelected(this@MainActivity, profile.id)
                renderProfiles()
            }
            row.setOnLongClickListener { profileMenu(profile); true }
            row.findViewById<ImageButton>(R.id.more).setOnClickListener { profileMenu(profile) }
            list.addView(row)
        }
        if (selectedId != null) ProfileStore.setSelected(this, selectedId)
        render()
    }

    private fun profileMenu(profile: Profile) {
        val items = arrayOf(getString(R.string.edit), getString(R.string.forget_cert), getString(R.string.delete))
        AlertDialog.Builder(this)
            .setTitle(profile.title)
            .setItems(items) { _, which ->
                when (which) {
                    0 -> editProfile(profile)
                    1 -> PinStore(this).remove("${profile.server}:${profile.port}")
                    2 -> {
                        profiles.remove(profile)
                        if (selectedId == profile.id) selectedId = profiles.firstOrNull()?.id
                        ProfileStore.save(this, profiles)
                        renderProfiles()
                    }
                }
            }
            .show()
    }

    private fun editProfile(existing: Profile?) {
        val view = layoutInflater.inflate(R.layout.dialog_profile, null)
        val name = view.findViewById<EditText>(R.id.name)
        val server = view.findViewById<EditText>(R.id.server)
        val port = view.findViewById<EditText>(R.id.port)
        val username = view.findViewById<EditText>(R.id.username)
        val password = view.findViewById<EditText>(R.id.password)
        val domain = view.findViewById<EditText>(R.id.domain)
        val sni = view.findViewById<EditText>(R.id.sni)
        val path = view.findViewById<EditText>(R.id.path)
        val tls = view.findViewById<MaterialSwitch>(R.id.tls)
        existing?.let {
            name.setText(it.name); server.setText(it.server); port.setText(it.port.toString())
            username.setText(it.username); password.setText(it.password)
            domain.setText(it.domain); sni.setText(it.sni); path.setText(it.path); tls.isChecked = it.tls
        }
        val dialog = AlertDialog.Builder(this)
            .setTitle(if (existing == null) R.string.add_profile else R.string.edit)
            .setView(view)
            .setPositiveButton(R.string.save, null)
            .setNegativeButton(R.string.cancel, null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val portValue = port.text.toString().trim().toIntOrNull()
                if (server.text.isBlank() || portValue == null || portValue !in 1..65535 ||
                    username.text.isBlank() || password.text.isEmpty()
                ) {
                    toast(getString(R.string.fields_required)); return@setOnClickListener
                }
                val profile = existing ?: Profile()
                profile.name = name.text.toString().trim()
                profile.server = server.text.toString().trim()
                profile.port = portValue
                profile.username = username.text.toString().trim()
                profile.password = password.text.toString()
                profile.domain = domain.text.toString().trim()
                profile.sni = sni.text.toString().trim()
                profile.path = path.text.toString().trim()
                profile.tls = tls.isChecked
                if (existing == null) profiles.add(profile)
                selectedId = profile.id
                ProfileStore.save(this, profiles)
                renderProfiles()
                dialog.dismiss()
            }
        }
        dialog.show()
    }

    private fun toast(text: String) = Toast.makeText(this, text, Toast.LENGTH_LONG).show()
}
