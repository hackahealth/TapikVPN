package com.tapik.vpn

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.View
import android.widget.ArrayAdapter
import android.widget.EditText
import android.widget.Spinner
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
    private var onConfPicked: ((String) -> Unit)? = null
    private val pickConf = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) try {
            val text = contentResolver.openInputStream(uri)?.use { it.readBytes().toString(Charsets.UTF_8) } ?: ""
            onConfPicked?.invoke(text.removePrefix("\uFEFF"))
        } catch (e: Exception) {
            toast(getString(R.string.wg_conf_invalid, e.message ?: ""))
        }
    }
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
    private lateinit var routeMode: RadioGroup
    private lateinit var routeNote: TextView
    private lateinit var chooseServices: MaterialButton
    private lateinit var shareSwitch: MaterialSwitch
    private lateinit var iranDirect: MaterialSwitch
    private lateinit var shareInfo: TextView
    private var shownUpdate: String? = null
    private var downloading = false

    private val listener: () -> Unit = { render() }

    private data class PendingVpnRequest(val authorization: SavedRouteChoice.Attempt, val profile: Profile)
    private var pendingVpnRequest: PendingVpnRequest? = null

    private val vpnPermission = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        finishVpnPermission(result.resultCode == RESULT_OK)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        status = findViewById(R.id.status)
        selected = findViewById(R.id.selected)
        account = findViewById(R.id.account)
        findViewById<MaterialButton>(R.id.bridge_account_button).setOnClickListener { openBridgeAccount() }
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
                R.id.menu_target_diag -> startActivity(Intent(this, TargetDiagnosticsActivity::class.java))
                R.id.menu_doctor -> runDoctor()
                R.id.menu_auto -> autoConnect()
                R.id.menu_route -> chooseSavedRoute()
                R.id.menu_log -> startActivity(Intent(this, LogActivity::class.java))
                R.id.menu_updates -> checkForUpdates()
                R.id.menu_always_on -> showAlwaysOnHelp()
                R.id.menu_quick_controls -> quickControlsHelp()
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

        routeMode = findViewById(R.id.route_mode)
        routeNote = findViewById(R.id.route_note)
        chooseServices = findViewById(R.id.choose_services)
        routeMode.check(if (Services.servicesMode(this)) R.id.route_services else R.id.route_all)
        routeMode.setOnCheckedChangeListener { _, id ->
            Services.setServicesMode(this, id == R.id.route_services)
            if (VpnState.status == VpnState.Status.CONNECTED) toast(getString(R.string.reconnect_to_apply))
            renderRoute()
        }
        chooseServices.setOnClickListener { chooseServices() }
        iranDirect = findViewById(R.id.iran_direct)
        iranDirect.isChecked = Services.iranDirect(this)
        iranDirect.setOnCheckedChangeListener { _, on ->
            Services.setIranDirect(this, on)
            if (VpnState.status == VpnState.Status.CONNECTED) toast(getString(R.string.reconnect_to_apply))
            renderRoute()
        }

        shareSwitch = findViewById(R.id.share_switch)
        shareInfo = findViewById(R.id.share_info)
        shareSwitch.isChecked = Services.shareEnabled(this)
        shareSwitch.setOnCheckedChangeListener { _, on ->
            Services.setShareEnabled(this, on)
            if (VpnState.status == VpnState.Status.CONNECTED) toast(getString(R.string.reconnect_to_apply))
            renderShare()
        }
        findViewById<View>(R.id.share_settings).setOnClickListener { shareSettings() }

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
        renderRoute()
        renderShare()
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

    private fun renderRoute() {
        val services = Services.servicesMode(this)
        chooseServices.isEnabled = services
        val names = Services.GROUPS.filter { it.key in Services.selected(this) }.joinToString(", ") { it.title.substringBefore(':').substringBefore(" (") }
        iranDirect.isEnabled = !services
        routeNote.text = if (services) getString(R.string.route_note_services, names.ifEmpty { "-" })
            else if (Services.iranDirect(this)) getString(R.string.route_note_all) + "\n" +
                getString(R.string.iran_direct_note, Regions.summary(Regions.load(this)))
            else getString(R.string.route_note_all)
    }

    private fun chooseServices() {
        val groups = Services.GROUPS
        val checked = BooleanArray(groups.size) { groups[it].key in Services.selected(this) }
        val pad = (20 * resources.displayMetrics.density).toInt()
        val custom = EditText(this).apply {
            hint = getString(R.string.services_custom)
            setText(Services.custom(this@MainActivity).joinToString("\n"))
            minLines = 2
        }
        val box = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(pad, 0, pad, 0); addView(custom) }
        AlertDialog.Builder(this)
            .setTitle(R.string.choose_services)
            .setMultiChoiceItems(groups.map { it.title }.toTypedArray(), checked) { _, which, on -> checked[which] = on }
            .setView(box)
            .setPositiveButton(R.string.save) { _, _ ->
                Services.setSelected(this, groups.filterIndexed { i, _ -> checked[i] }.map { it.key }.toSet())
                Services.setCustom(this, custom.text.toString())
                if (VpnState.status == VpnState.Status.CONNECTED) toast(getString(R.string.reconnect_to_apply))
                renderRoute()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun renderShare() {
        if (!Services.shareEnabled(this)) {
            shareInfo.text = getString(R.string.share_off)
            return
        }
        val port = Services.sharePort(this)
        val where = VpnState.sharing.ifEmpty {
            ShareProxy.localAddresses().joinToString("\n") { "${it.second}:$port  (${it.first})" }.ifEmpty { "<phone IP>:$port" }
        }
        val auth = if (Services.sharePassword(this).isEmpty()) getString(R.string.share_no_password)
            else getString(R.string.share_with_password, Services.shareUser(this))
        shareInfo.text = getString(R.string.share_on, where, auth) + "\n\n" + getString(R.string.share_note)
    }

    private fun shareSettings() {
        val pad = (20 * resources.displayMetrics.density).toInt()
        val port = EditText(this).apply {
            hint = getString(R.string.share_port); inputType = android.text.InputType.TYPE_CLASS_NUMBER
            setText(Services.sharePort(this@MainActivity).toString())
        }
        val user = EditText(this).apply { hint = getString(R.string.share_user); setText(Services.shareUser(this@MainActivity)) }
        val password = EditText(this).apply { hint = getString(R.string.share_password); setText(Services.sharePassword(this@MainActivity)) }
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; setPadding(pad, pad / 2, pad, 0)
            addView(port); addView(user); addView(password)
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.share_title)
            .setView(box)
            .setPositiveButton(R.string.save) { _, _ ->
                val value = port.text.toString().toIntOrNull()?.takeIf { it in 1024..65535 } ?: 10809
                Services.setShare(this, value, user.text.toString().trim(), password.text.toString())
                if (VpnState.status == VpnState.Status.CONNECTED) toast(getString(R.string.reconnect_to_apply))
                renderShare()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    override fun onStop() {
        connect.removeCallbacks(ticker)
        VpnState.removeListener(listener)
        super.onStop()
    }

    private fun quickControlsHelp() {
        val builder = AlertDialog.Builder(this).setTitle(R.string.quick_title)
            .setMessage(R.string.quick_help).setNegativeButton(android.R.string.cancel, null)
        if (Build.VERSION.SDK_INT >= 33) builder.setPositiveButton(R.string.quick_add) { _, _ ->
            try {
                val bar = getSystemService(android.app.StatusBarManager::class.java) ?: throw IllegalStateException("Quick Settings unavailable")
                bar.requestAddTileService(android.content.ComponentName(this, VpnTileService::class.java),
                    getString(R.string.app_name), android.graphics.drawable.Icon.createWithResource(this, R.drawable.ic_stat_vpn),
                    mainExecutor) { result ->
                    toast(getString(if (result == android.app.StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED ||
                        result == android.app.StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED)
                        R.string.quick_added else R.string.quick_not_added))
                }
            } catch (_: Exception) { toast(getString(R.string.quick_not_added)) }
        }
        else builder.setPositiveButton(android.R.string.ok, null)
        builder.show()
    }

    private fun onConnectClicked() {
        when (VpnState.status) {
            VpnState.Status.CONNECTED, VpnState.Status.CONNECTING -> {
                val generation = VpnState.quickControls.current()
                if (generation == null || !QuickVpnControls.disconnect(this, generation)) toast(getString(R.string.quick_stopping))
            }
            else -> {
                val profile = currentProfile()
                if (profile == null) { toast(getString(R.string.no_profile)); return }
                requestConnection(profile)
            }
        }
    }

    private fun vpnIdle() = VpnState.status != VpnState.Status.CONNECTED && VpnState.status != VpnState.Status.CONNECTING

    private fun identity(profile: Profile) =
        SavedRouteChoice.selection(profile.id, profile.toJson().toString())

    private fun routeLabel(route: SavedRouteChoice.Route): String = when (route.kind) {
        SavedRouteChoice.Kind.BRIDGE -> if (route.transport == "tapik") when (route.smartDnsMode) {
            "off" -> getString(R.string.route_bridge_dns_off)
            "on" -> getString(R.string.route_bridge_dns_on)
            BridgeSmartDnsChoice.INHERIT -> getString(R.string.route_bridge_dns_default)
            else -> getString(R.string.route_bridge_profile)
        } else getString(R.string.route_bridge_profile)
        SavedRouteChoice.Kind.TOR -> getString(R.string.route_tor_profile)
        SavedRouteChoice.Kind.OTHER -> getString(R.string.route_other_profile, route.transport)
    }

    private fun ingressLabel(mode: String) = getString(when (mode) {
        BridgeIngressChoice.DIRECT -> R.string.ingress_direct
        BridgeIngressChoice.CDN -> R.string.ingress_cdn
        BridgeIngressChoice.WORKER -> R.string.ingress_worker
        BridgeIngressChoice.LEGACY -> R.string.ingress_legacy
        else -> R.string.ingress_invalid
    })

    private fun routeText(route: SavedRouteChoice.Route): String {
        val label = (if (route.servicePolicyActive) getString(R.string.service_policy_title) else route.namedRoute ?: routeLabel(route)) + if (route.ingressMode == BridgeIngressChoice.LEGACY) ""
            else " · " + ingressLabel(route.ingressMode)
        return getString(R.string.route_profile_label, route.title, label)
    }

    private fun descriptor(profile: Profile, mode: String = profile.smartDnsMode) =
        SavedRouteChoice.Route(profile.id, profile.title, profile.transport, mode, profile.ingressMode, profile.servicePolicy != null, profile.egressRoute)

    private data class RouteOption(val saved: Profile, val mode: String?) {
        val effectiveMode: String get() = mode ?: saved.smartDnsMode
    }

    /** Route confirmation persists a selection only, never connects or changes the profile editor. */
    private var catalogBusy = false
    private fun chooseSavedRoute() {
        if (VpnState.status == VpnState.Status.CONNECTED) {
            val actual = profiles.firstOrNull { it.id == VpnState.activeProfileId }
            val snapshot = VpnState.bridgeAccount
            if (actual != null && snapshot != null) showCatalog(actual.copy(), snapshot, false)
            else toast(getString(R.string.route_busy))
            return
        }
        if (!vpnIdle() || pendingVpnRequest != null || TargetProbeLease.active()) {
            toast(getString(R.string.route_busy)); return
        }
        val choices = profiles.filter { profile ->
            BridgeIngressChoice.validationError(profile.ingressSpec()) == null &&
            descriptor(profile).available(TorTunnel.supported(),
                profile.server.isNotBlank() && profile.port in 1..65535 &&
                    profile.username.isNotBlank() && profile.password.isNotBlank())
        }.flatMap { profile ->
            listOf(RouteOption(profile.copy(), null))
        }
        if (choices.isEmpty()) {
            AlertDialog.Builder(this).setTitle(R.string.choose_saved_route)
                .setMessage(getString(R.string.route_no_supported_profiles) + "\n\n" +
                    getString(R.string.route_dns_direct_unavailable))
                .setPositiveButton(android.R.string.ok, null).show()
            return
        }
        val labels = choices.map { routeText(descriptor(it.saved, it.effectiveMode)) } +
            getString(R.string.route_dns_direct_label)
        AlertDialog.Builder(this).setTitle(R.string.choose_saved_route)
            .setItems(labels.toTypedArray()) { _, which ->
                if (which == choices.size) {
                    // Informational only. No direct standalone runtime exists on Android.
                    AlertDialog.Builder(this).setTitle(R.string.route_dns_direct_label)
                        .setMessage(R.string.route_dns_direct_unavailable).setPositiveButton(android.R.string.ok, null).show()
                } else {
                    val proposed = choices[which]
                    if (proposed.saved.transport == "tapik" && proposed.saved.tls) {
                        loadCatalog(proposed.saved)
                        return@setItems
                    }
                    val message = getString(R.string.route_selection_notice) +
                        if (proposed.mode == null) "" else "\n\n" + getString(R.string.route_dns_choice_notice)
                    AlertDialog.Builder(this)
                        .setTitle(routeText(descriptor(proposed.saved, proposed.effectiveMode)))
                        .setMessage(message)
                        .setPositiveButton(R.string.route_select) { _, _ ->
                            if (!vpnIdle() || pendingVpnRequest != null || TargetProbeLease.active()) {
                                toast(getString(R.string.route_busy))
                            } else {
                                val saved = profiles.firstOrNull { it.id == proposed.saved.id }
                                if (saved == null || identity(saved) != identity(proposed.saved)) {
                                    toast(getString(R.string.route_selection_changed))
                                } else if (!ProfileStore.selectRoute(this, saved, proposed.mode)) {
                                    toast(getString(R.string.route_selection_changed))
                                } else {
                                    selectedId = saved.id
                                    renderProfiles()
                                }
                            }
                        }
                        .setNegativeButton(R.string.cancel, null).show()
                }
            }
            .setNegativeButton(R.string.cancel, null).show()
    }

    /** Direct access to account information for the selected saved profile. Never activates a route. */
    private fun openBridgeAccount() {
        if (VpnState.status == VpnState.Status.CONNECTED) {
            val actual = profiles.firstOrNull { it.id == VpnState.activeProfileId }
            val snapshot = VpnState.bridgeAccount
            if (actual != null && snapshot != null) showCatalog(actual.copy(), snapshot, false)
            else AlertDialog.Builder(this).setTitle(R.string.bridge_account_title)
                .setMessage(R.string.bridge_account_tls_only).setPositiveButton(android.R.string.ok, null).show()
            return
        }
        val saved = currentProfile() ?: run { toast(getString(R.string.no_profile)); return }
        if (saved.transport != "tapik" || !saved.tls) {
            AlertDialog.Builder(this).setTitle(R.string.bridge_account_title)
                .setMessage(R.string.bridge_account_tls_only).setPositiveButton(android.R.string.ok, null).show()
            return
        }
        loadCatalog(saved.copy())
    }

    private fun catalogFailure(status: Int?) = getString(when (BridgeAccountCatalog.failure(status)) {
        BridgeAccountCatalog.Failure.DISABLED -> R.string.bridge_error_disabled
        BridgeAccountCatalog.Failure.EXPIRED -> R.string.bridge_error_expired
        BridgeAccountCatalog.Failure.QUOTA -> R.string.bridge_error_quota
        BridgeAccountCatalog.Failure.DEVICE_LIMIT -> R.string.bridge_error_devices
        BridgeAccountCatalog.Failure.UNAVAILABLE -> R.string.bridge_fetch_error
    })

    private fun loadCatalog(saved: Profile) {
        if (catalogBusy || !vpnIdle() || pendingVpnRequest != null || TargetProbeLease.active()) {
            toast(getString(R.string.route_busy)); return
        }
        catalogBusy = true
        val selectedAtRequest = selectedId
        toast(getString(R.string.bridge_fetch))
        Thread {
            val c = newClient(saved.copy(smartDnsMode = "inherit", egressRoute = null, servicePolicy = null, serviceUdp = false))
            val outcome: Result<BridgeAccountCatalog.Snapshot> = try { Result.success(run { c.ping(); c.accountCatalog ?: BridgeAccountCatalog.read(null) }) }
                catch (e: Exception) { Result.failure(e) } finally { c.stop() }
            runOnUiThread {
                catalogBusy = false
                if (isFinishing || isDestroyed) return@runOnUiThread
                if (!vpnIdle() || pendingVpnRequest != null || TargetProbeLease.active() ||
                    selectedAtRequest != selectedId || profiles.none { identity(it) == identity(saved) }) {
                    toast(getString(R.string.route_selection_changed))
                } else outcome.fold({ snapshot -> showCatalog(saved, snapshot, true) }, { error ->
                    AlertDialog.Builder(this).setTitle(R.string.bridge_account_title)
                        .setMessage(catalogFailure((error as? BridgeException)?.status))
                        .setPositiveButton(R.string.bridge_retry) { _, _ ->
                            if (selectedAtRequest == selectedId && profiles.any { identity(it) == identity(saved) }) loadCatalog(saved)
                            else toast(getString(R.string.route_selection_changed))
                        }.setNegativeButton(android.R.string.cancel, null).show()
                })
            }
        }.start()
    }

    private fun formatAmount(a: BridgeAccountCatalog.Amount, bytes: Boolean) = when (a.state) {
            BridgeAccountCatalog.Limit.UNKNOWN -> getString(R.string.bridge_not_reported)
            BridgeAccountCatalog.Limit.UNLIMITED -> getString(if (bytes) R.string.bridge_unlimited else R.string.bridge_no_expiry)
            BridgeAccountCatalog.Limit.VALUE -> if (bytes) BridgeClient.human(a.value) else a.value.toString()
        }

    private fun accountSummary(s: BridgeAccountCatalog.Snapshot): String =
        getString(R.string.bridge_balance, formatAmount(s.remaining, true), formatAmount(s.days, false)) +
            "\n" + snapshotTime(s)

    private fun snapshotTime(s: BridgeAccountCatalog.Snapshot): String =
        getString(R.string.bridge_snapshot_time,
            if (s.capturedAt > 0) java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT,
                java.text.DateFormat.SHORT).format(java.util.Date(s.capturedAt)) else getString(R.string.bridge_not_reported))

    private fun accountDetails(s: BridgeAccountCatalog.Snapshot): String {
        val expiry = when (s.expiry.state) {
            BridgeAccountCatalog.ExpiryState.NONE -> getString(R.string.bridge_no_expiry)
            BridgeAccountCatalog.ExpiryState.UNKNOWN -> getString(R.string.bridge_not_reported)
            BridgeAccountCatalog.ExpiryState.DATE -> s.expiry.date.orEmpty()
        }
        return listOf(getString(R.string.bridge_used_quota, formatAmount(s.used, true), formatAmount(s.quota, true)),
            getString(R.string.bridge_expiry_date, expiry), accountSummary(s)).joinToString("\n")
    }

    private fun providerLabel(row: BridgeAccountCatalog.Row): String = getString(when {
        row.sidecar -> R.string.bridge_provider_openvpn
        row.kind == "tor" -> R.string.bridge_provider_tor
        row.kind == "direct" -> R.string.bridge_provider_direct
        else -> R.string.bridge_provider_socks
    })

    private fun serviceRouteLabel(id: String, snapshot: BridgeAccountCatalog.Snapshot): String = when (id) {
        "block" -> getString(R.string.service_policy_block)
        "smartdns" -> getString(R.string.bridge_service_dns) +
            if (BridgeAccountCatalog.routeUnavailable(snapshot, id)) " · " + getString(R.string.bridge_unavailable) else ""
        else -> snapshot.catalog?.routes?.firstOrNull { it.id == id }?.let {
            id + " · " + providerLabel(it) + if (!it.available) " · " + getString(R.string.bridge_unavailable) else ""
        } ?: (id + " · " + getString(R.string.bridge_unavailable))
    }

    private fun showCatalog(saved: Profile, snapshot: BridgeAccountCatalog.Snapshot, editable: Boolean) {
        val cat = snapshot.catalog
        val choices = mutableListOf<Triple<String, String?, String>>()
        val selectedAtOpen = selectedId
        val notes = mutableListOf(accountDetails(snapshot))
        val unavailable = mutableListOf<String>()
        val current = if (editable && selectedId == saved.id) ProfileStore.effectiveProfile(this, saved) else null
        val active = VpnState.activeRoute.takeIf { !editable }
        val currentMode = if (editable) current?.let { routeText(descriptor(it)) } else active?.let(::routeText)
        if (currentMode != null) notes += getString(if (editable) R.string.bridge_saved_selection else R.string.bridge_active_selection, currentMode)
        notes += getString(R.string.bridge_smartdns_scope)
        if (snapshot.configuredShecan) notes += getString(R.string.bridge_shecan_configured_unverified)
        if (!editable) notes += getString(R.string.bridge_readonly_snapshot)
        if (cat == null) {
            notes += getString(if (snapshot.legacy) R.string.bridge_legacy else R.string.bridge_invalid)
            if (snapshot.legacy) choices += Triple("inherit", null, getString(R.string.route_bridge_dns_default))
        } else {
            if (cat.bridgeDefault) choices += Triple("inherit", null, getString(R.string.route_bridge_dns_default))
            if (cat.smartDns && cat.bridgeDefault) {
                choices += Triple("off", null, getString(R.string.route_bridge_dns_off))
                choices += Triple("on", null, getString(if (snapshot.configuredShecan) R.string.bridge_shecan_choice else R.string.route_bridge_dns_on))
            }
            cat.routes.forEach { row ->
                val state = getString(when {
                    !row.available -> R.string.bridge_unavailable
                    row.health == "ready" -> R.string.bridge_ready
                    else -> R.string.bridge_unknown
                })
                val label = row.id + " · " + providerLabel(row) +
                    " · " + getString(if (row.transport == "tcp-ip-only") R.string.bridge_tcp_ip else R.string.bridge_tcp_domain) +
                    " · " + state
                if (row.available) choices += Triple("inherit", row.id, label) else unavailable += label
            }
            if (choices.isEmpty()) notes += getString(R.string.bridge_no_routes)
        }
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = (20 * resources.displayMetrics.density).toInt()
            setPadding(pad, pad / 2, pad, 0)
        }
        box.addView(TextView(this).apply { text = notes.joinToString("\n\n") })
        val builder = AlertDialog.Builder(this).setTitle(R.string.bridge_account_title)
            .setView(android.widget.ScrollView(this).apply { addView(box) })
            .setNegativeButton(android.R.string.cancel, null)
        if (editable) builder.setNeutralButton(R.string.bridge_refresh) { _, _ ->
            if (selectedAtOpen == selectedId && profiles.any { identity(it) == identity(saved) }) loadCatalog(saved)
            else toast(getString(R.string.route_selection_changed))
        }
        val dialog = builder.create()
        fun section(title: Int) {
            box.addView(TextView(this).apply {
                text = getString(title)
                setTypeface(typeface, android.graphics.Typeface.BOLD)
                setPadding(0, (12 * resources.displayMetrics.density).toInt(), 0, 4)
            })
        }
        snapshot.policy?.let { policy ->
            section(R.string.bridge_service_section)
            if (editable) box.addView(android.widget.Button(this).apply {
                text = getString(R.string.bridge_configure_policy)
                setOnClickListener { dialog.dismiss(); editServicePolicy(saved, snapshot, policy, selectedAtOpen) }
            }) else box.addView(TextView(this).apply {
                val active = VpnState.activeServicePolicy
                text = if (active == null) getString(R.string.service_policy_disconnect)
                    else (listOf(getString(R.string.service_policy_title),
                        getString(R.string.service_policy_default) + ": " + serviceRouteLabel(active.default, snapshot)) +
                        policy.groups.map { it.label + ": " + (active.groups[it.id]?.let { id -> serviceRouteLabel(id, snapshot) } ?: "—") } +
                        getString(if (VpnState.activeServiceUdp) R.string.named_udp_active else R.string.named_udp_tcp_only) + "\n" + getString(R.string.service_policy_disconnect)).joinToString("\n")
            })
        }
        section(R.string.bridge_single_section)
        choices.forEach { (mode, name, label) ->
            if (!editable) box.addView(TextView(this).apply { text = label })
            else box.addView(android.widget.Button(this).apply {
                text = label
                setOnClickListener {
                    dialog.dismiss()
                    AlertDialog.Builder(this@MainActivity).setTitle(label).setMessage(R.string.route_selection_notice)
                        .setPositiveButton(R.string.route_select) { _, _ ->
                            val current = profiles.firstOrNull { it.id == saved.id }
                            if (!vpnIdle() || pendingVpnRequest != null || TargetProbeLease.active() || current == null ||
                                selectedAtOpen != selectedId || identity(current) != identity(saved) || !ProfileStore.selectRoute(this@MainActivity, current, mode, name)) {
                                toast(getString(R.string.route_selection_changed))
                            } else { selectedId = current.id; renderProfiles() }
                        }.setNegativeButton(android.R.string.cancel, null).show()
                }
            })
        }
        if (unavailable.isNotEmpty()) {
            section(R.string.bridge_unavailable_section)
            box.addView(TextView(this).apply { text = unavailable.joinToString("\n") })
        }
        dialog.show()
    }

    private fun editServicePolicy(saved: Profile, snapshot: BridgeAccountCatalog.Snapshot, catalog: BridgeServicePolicy.Catalog, selectedAtOpen: String?) {
        val capability = snapshot.namedUdp
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = (20 * resources.displayMetrics.density).toInt()
            setPadding(pad, pad / 2, pad, 0)
        }
        box.addView(TextView(this).apply { text = getString(R.string.service_policy_notice) })
        val previousRaw = if (selectedId == saved.id) ProfileStore.effectiveProfile(this, saved)?.servicePolicy?.let(BridgeServicePolicy::decode) else null
        val previous = previousRaw?.takeIf { BridgeServicePolicy.allowed(it, catalog) &&
            (listOf(it.default) + it.groups.values).none { route -> BridgeAccountCatalog.routeUnavailable(snapshot, route) } }
        if (previousRaw != null && previous == null) box.addView(TextView(this).apply { text = getString(R.string.bridge_policy_changed) })
        fun spinner(label: String, values: List<String>, old: String?): Spinner {
            box.addView(TextView(this).apply { text = label })
            val list = listOf(getString(R.string.service_policy_choose)) + values.map { serviceRouteLabel(it, snapshot) }
            val spin = Spinner(this)
            spin.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, list)
            spin.setSelection(if (old == null) 0 else (values.indexOf(old) + 1))
            box.addView(spin)
            return spin
        }
        val other = spinner(getString(R.string.service_policy_default), catalog.defaults, previous?.default)
        val fields = catalog.groups.map { g -> g to spinner(g.label, g.routes, previous?.groups?.get(g.id)) }
        val udpSwitch = android.widget.CheckBox(this).apply {
            text = getString(if (capability != null) R.string.named_udp_opt_in else R.string.named_udp_unavailable)
            isEnabled = capability != null
            isChecked = capability != null && ProfileStore.effectiveProfile(this@MainActivity, saved)?.serviceUdp == true
        }
        box.addView(udpSwitch)
        val dialog = AlertDialog.Builder(this).setTitle(R.string.service_policy_title)
            .setView(android.widget.ScrollView(this).apply { addView(box) })
            .setNegativeButton(android.R.string.cancel, null).setPositiveButton(R.string.route_select, null).create()
        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val default = catalog.defaults.getOrNull(other.selectedItemPosition - 1)
                val groups = LinkedHashMap<String, String>()
                for ((g, spin) in fields) {
                    val chosen = g.routes.getOrNull(spin.selectedItemPosition - 1)
                    if (chosen != null) groups[g.id] = chosen
                }
                val current = profiles.firstOrNull { it.id == saved.id }
                val selected = default?.let { BridgeServicePolicy.Choice(groups, it) }
                if (selected == null || !BridgeServicePolicy.allowed(selected, catalog)) {
                    toast(getString(R.string.service_policy_choose)); return@setOnClickListener
                }
                if ((listOf(selected.default) + selected.groups.values).any { BridgeAccountCatalog.routeUnavailable(snapshot, it) }) {
                    toast(getString(R.string.bridge_choose_available)); return@setOnClickListener
                }
                if (udpSwitch.isChecked && !BridgeServiceUdp.permitted(selected, capability)) {
                    toast(getString(R.string.named_udp_requires_direct)); return@setOnClickListener
                }
                if (!vpnIdle() || pendingVpnRequest != null || TargetProbeLease.active() || current == null ||
                    selectedAtOpen != selectedId || identity(current) != identity(saved) ||
                    !ProfileStore.selectRoute(this, current, "inherit", policy = selected.encode(), namedUdp = udpSwitch.isChecked)) {
                    toast(getString(R.string.route_selection_changed)); return@setOnClickListener
                }
                selectedId = current.id
                dialog.dismiss()
                renderProfiles()
            }
        }
        dialog.show()
    }

    private fun consentIdentity(saved: Profile): SavedRouteChoice.Selection? =
        ProfileStore.effectiveProfile(this, saved)?.let { BridgeRouteChoice.consent(identity(saved), it.smartDnsMode, it.egressRoute, it.servicePolicy, it.serviceUdp) }

    /** Bind the permission attempt to the saved revision and chosen effective mode.
     * Auto can still supply its existing one-session fragment override only.
     */
    private fun requestConnection(saved: Profile, attempt: Profile = saved) {
        if (!vpnIdle() || pendingVpnRequest != null || TargetProbeLease.active()) {
            toast(getString(R.string.route_busy)); return
        }
        val effective = ProfileStore.effectiveProfile(this, saved)
        val approved = effective?.let { BridgeRouteChoice.consent(identity(saved), it.smartDnsMode, it.egressRoute, it.servicePolicy, it.serviceUdp) }
        if (effective == null || approved == null || currentProfile()?.let(::consentIdentity) != approved ||
            attempt.copy(fragment = saved.fragment, smartDnsMode = saved.smartDnsMode) != saved) {
            toast(getString(R.string.route_selection_changed)); return
        }
        val request = PendingVpnRequest(SavedRouteChoice.Attempt(approved),
            attempt.copy(smartDnsMode = effective.smartDnsMode, egressRoute = effective.egressRoute, servicePolicy = effective.servicePolicy, serviceUdp = effective.serviceUdp))
        pendingVpnRequest = request
        try {
            val intent = VpnService.prepare(this)
            if (intent != null) vpnPermission.launch(intent) else finishVpnPermission(true)
        } catch (_: Exception) {
            pendingVpnRequest = null
            toast(getString(R.string.vpn_denied))
        }
    }

    private fun finishVpnPermission(granted: Boolean) {
        val request = pendingVpnRequest
        pendingVpnRequest = null
        val decision = request?.authorization?.claim(currentProfile()?.let(::consentIdentity), granted,
            vpnIdle() && !TargetProbeLease.active())
        when (decision) {
            SavedRouteChoice.Claim.APPROVED -> startVpn(request!!.profile)
            SavedRouteChoice.Claim.DENIED -> toast(getString(R.string.vpn_denied))
            SavedRouteChoice.Claim.BUSY -> toast(getString(R.string.route_busy))
            else -> toast(getString(R.string.route_selection_changed))
        }
    }

    private fun startVpn(profile: Profile) {
        if (TargetProbeLease.active()) { toast(getString(R.string.target_diag_busy)); return }
        val intent = Intent(this, TapikVpnService::class.java)
            .setAction(TapikVpnService.ACTION_CONNECT)
            .putExtra(TapikVpnService.EXTRA_PROFILE, profile.toJson().toString())
        ContextCompat.startForegroundService(this, intent)
    }

    private fun currentProfile() = profiles.firstOrNull { it.id == selectedId }

    /** Quick doctor, then connect with the profile that suits this network best (AutoProtocol). */
    private fun autoConnect() {
        if (currentProfile()?.let { ProfileStore.effectiveProfile(this, it)?.let { p -> p.egressRoute != null || p.servicePolicy != null } } == true) {
            toast(getString(R.string.bridge_no_auto)); return
        }
        if (!vpnIdle() || pendingVpnRequest != null) {
            toast(getString(R.string.auto_disconnect_first)); return
        }
        if (profiles.isEmpty()) { toast(getString(R.string.no_profile)); return }
        if (currentProfile()?.ingressMode?.let { it != BridgeIngressChoice.LEGACY } == true) {
            toast(getString(R.string.ingress_manual)); return
        }
        val autoProfiles = profiles.filter { it.ingressMode == BridgeIngressChoice.LEGACY }
        if (autoProfiles.isEmpty()) { toast(getString(R.string.ingress_manual)); return }
        val first = autoProfiles.firstOrNull { it.server.isNotBlank() && !it.external && it.kind in setOf("tapik", "vless", "trojan") }
        val bridge = first?.let { DiagBridge(it.server, it.port, it.sni.ifBlank { it.domain }.ifBlank { null }) }
        if (!TargetProbeLease.acquire()) { toast(getString(R.string.target_diag_busy)); return }
        val dialog = try { AlertDialog.Builder(this).setTitle(R.string.auto_connect)
            .setMessage(R.string.doctor_running).setCancelable(false).show() }
            catch (_: Exception) { TargetProbeLease.release(); return }
        Thread {
            val choice = try {
                val report = Diagnose(DiagnoseTargets.load(this)).run(bridge)
                VpnState.log("[Auto] ${report.headlineEn}")
                val order = AutoProtocol.rank(autoProfiles, report)
                order.take(5).forEachIndexed { i, c ->
                    VpnState.log("[Auto] ${i + 1}. ${c.profile.title}: ${c.why.joinToString("; ").ifEmpty { "no problem seen" }}")
                }
                order.first()
            } catch (e: Exception) {
                VpnState.log("[Auto] failed: ${e.javaClass.simpleName}: ${e.message}")
                null
            } finally { TargetProbeLease.release() }
            runOnUiThread {
                dialog.dismiss()
                if (choice == null || isFinishing) return@runOnUiThread
                val saved = profiles.firstOrNull { it.id == choice.profile.id }
                if (saved == null || identity(saved) != identity(choice.profile) || !vpnIdle() || pendingVpnRequest != null) {
                    toast(getString(R.string.route_selection_changed))
                    return@runOnUiThread
                }
                selectedId = saved.id
                ProfileStore.setSelected(this, saved.id)
                renderProfiles()
                val attempt = saved.copy().also {
                    if (choice.fragment != null && it.fragment.isEmpty()) {
                        it.fragment = choice.fragment
                        VpnState.log("[Auto] This connection splits the ClientHello (${choice.fragment}).")
                    }
                }
                requestConnection(saved, attempt)
            }
        }.start()
    }

    /** Network doctor (Diagnose.kt). This app is always outside its own tunnel, so it measures the raw path. */
    private fun runDoctor() {
        val p = currentProfile()
        val bridge = p?.takeIf { it.ingressMode == BridgeIngressChoice.LEGACY &&
            it.server.isNotBlank() && it.kind in setOf("tapik", "vless", "trojan", "sstp") }
            ?.let { DiagBridge(it.server, it.port, it.sni.ifBlank { it.domain }.ifBlank { null }) }
        val persian = resources.configuration.locales[0].language == "fa"
        if (!TargetProbeLease.acquire()) { toast(getString(R.string.target_diag_busy)); return }
        val dialog = try { AlertDialog.Builder(this).setTitle(R.string.doctor_title)
            .setMessage(R.string.doctor_running).setCancelable(false).show() }
            catch (_: Exception) { TargetProbeLease.release(); return }
        VpnState.log("[Doctor] ${getString(R.string.doctor_running)}")
        Thread {
            val text = try {
                val report = Diagnose(DiagnoseTargets.load(this)).run(bridge)
                report.text(persian).lines().filter { it.isNotBlank() }.forEach { VpnState.log("[Doctor] $it") }
                buildString {
                    append(if (persian) report.headlineFa else report.headlineEn).append("\n\n")
                    for (f in if (persian) report.findingsFa else report.findingsEn) append("• ").append(f).append('\n')
                    append('\n').append(getString(R.string.doctor_counts, report.count(Diagnose.FAIL), report.count(Diagnose.WARN), report.count(Diagnose.OK)))
                    append('\n').append(getString(R.string.doctor_see_log))
                }
            } catch (e: Exception) {
                VpnState.log("[Doctor] failed: ${e.javaClass.simpleName}: ${e.message}")
                "${e.javaClass.simpleName}: ${e.message}"
            } finally { TargetProbeLease.release() }
            runOnUiThread {
                dialog.dismiss()
                if (!isFinishing) AlertDialog.Builder(this).setTitle(R.string.doctor_title).setMessage(text)
                    .setPositiveButton(R.string.log) { _, _ -> startActivity(Intent(this, LogActivity::class.java)) }
                    .setNegativeButton(R.string.cancel, null).show()
            }
        }.start()
    }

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
        selected.text = if (active) {
            val actual = VpnState.activeRoute
            if (actual == null) getString(R.string.route_active_unknown)
            else getString(if (VpnState.status == VpnState.Status.CONNECTED) R.string.route_active
                else R.string.route_attempting, routeText(actual))
        } else {
            currentProfile()?.let { saved ->
                val effective = ProfileStore.effectiveProfile(this, saved)
                if (effective == null) getString(R.string.route_selection_changed)
                else getString(R.string.route_selected, if (effective.servicePolicy != null) getString(R.string.service_policy_title) else effective.egressRoute ?: routeText(descriptor(effective)))
            } ?: getString(R.string.no_profile)
        }
        location.text = when {
            VpnState.status == VpnState.Status.ERROR && VpnState.message.isNotEmpty() -> VpnState.message
            VpnState.location.isNotEmpty() -> "${getString(R.string.location)}: ${VpnState.location}"
            else -> ""
        }
        location.visibility = if (location.text.isNullOrEmpty()) View.GONE else View.VISIBLE
        account.text = VpnState.bridgeAccount?.let(::accountSummary) ?: VpnState.account
        account.visibility = if (account.text.isNullOrEmpty()) View.GONE else View.VISIBLE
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
        if (Services.shareEnabled(this)) renderShare()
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
        toast(getString(R.string.github_checking))
        Thread {
            try {
                val release = GitHubUpdate.check(BuildConfig.VERSION_NAME, File(filesDir, "update_mirror"))
                runOnUiThread {
                    if (release == null) toast(getString(R.string.up_to_date, BuildConfig.VERSION_NAME))
                    else offerGitHubUpdate(release)
                }
            } catch (e: Exception) {
                VpnState.log("Update check on GitHub: ${e.message}")
                runOnUiThread { toast(getString(R.string.github_unreachable)); checkBridgeForUpdates() }
            }
        }.start()
    }

    private fun offerGitHubUpdate(release: GitHubUpdate.Release) {
        if (isFinishing) return
        var message = getString(R.string.update_message_github, release.version, BuildConfig.VERSION_NAME)
        if (release.notes.isNotBlank()) message += "\n\n" + release.notes.take(800)
        AlertDialog.Builder(this)
            .setTitle(getString(R.string.update_title, release.version))
            .setMessage(message)
            .setPositiveButton(R.string.update_now) { _, _ -> runDownload { progress -> GitHubUpdate.download(release, File(cacheDir, "updates"), progress, File(filesDir, "update_mirror")) } }
            .setNegativeButton(R.string.later, null)
            .show()
    }

    private fun checkBridgeForUpdates() {
        val profile = currentProfile()?.takeIf { !it.external } ?: return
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
        runDownload { progress -> newClient(profile).downloadUpdate(File(cacheDir, "updates"), progress) }
    }

    private fun runDownload(fetch: ((Long, Long) -> Unit) -> File) {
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
                val apk = fetch { done, total ->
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
            val proto = when (profile.transport) {
                "vless" -> "  ·  VLESS"; "trojan" -> "  ·  Trojan"
                "vless-link" -> "  ·  VLESS server"; "trojan-link" -> "  ·  Trojan server"
                "wireguard" -> "  ·  WireGuard"; "wireguard-link" -> "  ·  WireGuard config"
                "sstp-link" -> "  ·  SSTP"; "l2tp-link" -> if (profile.extra.isNotEmpty()) "  ·  L2TP/IPsec" else "  ·  L2TP"
                "pptp-link" -> "  ·  PPTP via bridge"; "openvpn-link" -> "  ·  OpenVPN"; "tor-link" -> ""; else -> ""
            }
            val plain = profile.kind in setOf("wireguard", "sstp", "l2tp", "pptp", "openvpn", "tor") && profile.external
            row.findViewById<TextView>(R.id.subtitle).text = when (profile.kind) {
                "tor" -> "Tor" + when (profile.extra.trim().lowercase()) { "" -> ""; "snowflake", "obfs4", "meek", "webtunnel" -> "  ·  ${profile.extra.trim()} bridges"; else -> "  ·  custom bridges" }
                "openvpn" -> OpenVpnTunnel.describe(profile.wgConf).let { "${it.first}:${it.second} ${it.third.uppercase()}" } + proto
                else -> if (profile.ingressMode != BridgeIngressChoice.LEGACY) {
                    val selected = try { BridgeIngressChoice.endpoint(profile.ingressSpec()) } catch (_: Exception) { null }
                    if (selected == null) getString(R.string.ingress_invalid)
                    else getString(R.string.ingress_peer_summary, selected.logicalBridge, selected.tlsHost, selected.port) +
                        " · " + ingressLabel(profile.ingressMode)
                } else (if (profile.external) "${profile.server}:${profile.port}" else "${profile.username}@${profile.server}:${profile.port}") + proto +
                    profile.domain.ifBlank { if (plain) "" else profile.sni }.let { if (it.isNotBlank()) "  ·  SNI $it" else "" } +
                    (if (!profile.tls && !plain) "  ·  no TLS" else "")
            }
            row.setOnClickListener {
                if (!vpnIdle() || pendingVpnRequest != null || TargetProbeLease.active()) {
                    toast(getString(R.string.route_busy))
                } else if (ProfileStore.selectRoute(this@MainActivity, profile, null)) {
                    // Profile card chooses its saved editor setting, clearing a route override.
                    selectedId = profile.id
                    renderProfiles()
                } else toast(getString(R.string.route_selection_changed))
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
        val smartDns = view.findViewById<Spinner>(R.id.smart_dns)
        val smartDnsLabel = view.findViewById<View>(R.id.smart_dns_label)
        val storedChoice = existing?.smartDnsMode ?: BridgeSmartDnsChoice.INHERIT
        val dnsModes = BridgeSmartDnsChoice.modes + (if (storedChoice in BridgeSmartDnsChoice.modes) emptyList() else listOf(storedChoice))
        val dnsLabels = listOf(R.string.smart_dns_inherit, R.string.smart_dns_on, R.string.smart_dns_off).map { getString(it) } +
            (if (dnsModes.size > 3) listOf(getString(R.string.smart_dns_invalid)) else emptyList())
        smartDns.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, dnsLabels)
        smartDns.setSelection(dnsModes.indexOf(storedChoice).coerceAtLeast(0))
        val ingress = view.findViewById<Spinner>(R.id.ingress_mode)
        val ingressLabelView = view.findViewById<View>(R.id.ingress_label)
        val ingressHost = view.findViewById<EditText>(R.id.ingress_host)
        val ingressPath = view.findViewById<EditText>(R.id.ingress_path)
        val ingressAuthorized = view.findViewById<android.widget.CheckBox>(R.id.ingress_authorized)
        val ingressNote = view.findViewById<View>(R.id.ingress_note)
        val storedIngress = existing?.ingressMode ?: BridgeIngressChoice.LEGACY
        val ingressModes = BridgeIngressChoice.modes +
            (if (storedIngress in BridgeIngressChoice.modes) emptyList() else listOf(storedIngress))
        ingress.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item,
            ingressModes.map { ingressLabel(it) })
        ingress.setSelection(ingressModes.indexOf(storedIngress).coerceAtLeast(0))
        ingressHost.setText(existing?.ingressHost.orEmpty())
        ingressPath.setText(existing?.ingressPath.orEmpty())
        ingressAuthorized.isChecked = false
        val wgConf = view.findViewById<EditText>(R.id.wg_conf)
        val importConf = view.findViewById<View>(R.id.import_conf)
        val transports = listOf("tapik", "vless", "trojan", "wireguard", "vless-link", "trojan-link", "wireguard-link",
            "openvpn-link", "sstp-link", "l2tp-link", "pptp-link", "tor-link")
        val transportNames = listOf(R.string.transport_tapik, R.string.transport_vless, R.string.transport_trojan,
            R.string.transport_wireguard, R.string.transport_vless_link, R.string.transport_trojan_link,
            R.string.transport_wireguard_link, R.string.transport_openvpn, R.string.transport_sstp, R.string.transport_l2tp,
            R.string.transport_pptp, R.string.transport_tor).map { getString(it) }
        val extra = view.findViewById<EditText>(R.id.extra)
        val note = view.findViewById<TextView>(R.id.proto_note)
        val via = view.findViewById<Spinner>(R.id.via)
        val viaLabel = view.findViewById<View>(R.id.via_label)
        val torMode = view.findViewById<Spinner>(R.id.tor_mode)
        val torLabel = view.findViewById<View>(R.id.tor_label)
        val bridgeProfiles = profiles.filter { !it.external && it.id != existing?.id }
        via.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, bridgeProfiles.map { it.title })
        bridgeProfiles.indexOfFirst { it.id == existing?.extra }.takeIf { it >= 0 }?.let { via.setSelection(it) }
        val torModes = listOf("", "snowflake", "obfs4", "meek", "webtunnel", "custom")
        torMode.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item,
            listOf(getString(R.string.tor_none), "Snowflake", "obfs4", "meek (Azure)", "WebTunnel", getString(R.string.tor_custom)))
        val existingTor = existing?.takeIf { it.kind == "tor" }?.extra?.trim() ?: ""
        torMode.setSelection(when { existingTor.isEmpty() -> 0; existingTor.lowercase() in torModes -> torModes.indexOf(existingTor.lowercase()); else -> 5 })
        val defaultPorts = mapOf("sstp-link" to 443, "l2tp-link" to 1701, "pptp-link" to 1723)
        val transport = view.findViewById<Spinner>(R.id.transport)
        transport.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, transportNames)
        transport.setSelection(transports.indexOf(existing?.transport ?: "tapik").coerceAtLeast(0))
        fun show(v: View, on: Boolean) { v.visibility = if (on) View.VISIBLE else View.GONE }
        fun updateFields() {
            val chosen = transports[transport.selectedItemPosition]
            val kind = chosen.removeSuffix("-link")
            val external = chosen.endsWith("-link")
            val ppp = kind in setOf("sstp", "l2tp", "pptp")
            val conf = chosen == "wireguard-link" || chosen == "openvpn-link"
            val torCustom = kind == "tor" && torMode.selectedItemPosition == 5
            show(username, !external || ppp || kind == "openvpn")
            show(smartDns, chosen == "tapik"); show(smartDnsLabel, chosen == "tapik")
            val selectedIngress = ingressModes[ingress.selectedItemPosition.coerceAtLeast(0)]
            val native = chosen == "tapik"
            val explicit = native && selectedIngress != BridgeIngressChoice.LEGACY
            val alternate = explicit && selectedIngress in listOf(BridgeIngressChoice.CDN, BridgeIngressChoice.WORKER)
            show(ingress, native); show(ingressLabelView, native); show(ingressNote, native)
            show(ingressHost, alternate); show(ingressPath, alternate); show(ingressAuthorized, explicit)
            show(wgConf, conf || torCustom)
            show(importConf, conf)
            (importConf as? android.widget.Button)?.setText(if (kind == "openvpn") R.string.import_ovpn else R.string.import_conf)
            wgConf.setHint(when { kind == "openvpn" -> R.string.ovpn_hint; torCustom -> R.string.tor_custom_hint; else -> R.string.wg_conf_hint })
            show(server, !conf && kind != "tor"); show(port, !conf && kind != "tor")
            show(password, !(chosen == "wireguard-link" || kind == "tor"))
            for (field in listOf<View>(domain, sni, path, tls)) show(field, !conf && !ppp && kind != "tor")
            show(extra, kind == "sstp" || kind == "l2tp")
            if (kind == "sstp") { extra.setHint(R.string.sstp_pin_hint); extra.inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS }
            if (kind == "l2tp") { extra.setHint(R.string.l2tp_psk_hint); extra.inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD }
            show(via, kind == "pptp"); show(viaLabel, kind == "pptp")
            show(torMode, kind == "tor"); show(torLabel, kind == "tor")
            val noteText = when (kind) { "sstp" -> R.string.note_sstp; "l2tp" -> R.string.note_l2tp; "pptp" -> R.string.note_pptp
                "openvpn" -> R.string.note_openvpn; "tor" -> R.string.note_tor; else -> 0 }
            show(note, noteText != 0)
            if (noteText != 0) note.setText(noteText)
            defaultPorts[chosen]?.let { def -> if (port.text.isBlank() || port.text.toString() in listOf("443", "1701", "1723")) port.setText(def.toString()) }
        }
        ingress.onItemSelectedListener = object : android.widget.AdapterView.OnItemSelectedListener {
            override fun onItemSelected(p: android.widget.AdapterView<*>?, v: View?, position: Int, id: Long) {
                ingressAuthorized.isChecked = false
                updateFields()
            }
            override fun onNothingSelected(p: android.widget.AdapterView<*>?) {}
        }
        val ingressWatcher = object : android.text.TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                ingressAuthorized.isChecked = false
            }
            override fun afterTextChanged(s: android.text.Editable?) {}
        }
        for (field in listOf(server, port, domain, path, ingressHost, ingressPath, username, password))
            field.addTextChangedListener(ingressWatcher)
        tls.setOnCheckedChangeListener { _, _ -> ingressAuthorized.isChecked = false }
        torMode.onItemSelectedListener = object : android.widget.AdapterView.OnItemSelectedListener {
            override fun onItemSelected(p: android.widget.AdapterView<*>?, v: View?, position: Int, id: Long) = updateFields()
            override fun onNothingSelected(p: android.widget.AdapterView<*>?) {}
        }
        onConfPicked = { text ->
            wgConf.setText(text.trim())
            transport.setSelection(transports.indexOf(if (text.contains("[Interface]", ignoreCase = true)) "wireguard-link" else "openvpn-link"))
        }
        importConf.setOnClickListener { pickConf.launch(arrayOf("*/*")) }
        transport.onItemSelectedListener = object : android.widget.AdapterView.OnItemSelectedListener {
            override fun onItemSelected(p: android.widget.AdapterView<*>?, v: View?, position: Int, id: Long) = updateFields()
            override fun onNothingSelected(p: android.widget.AdapterView<*>?) {}
        }
        view.findViewById<View>(R.id.import_link).setOnClickListener {
            val clip = (getSystemService(CLIPBOARD_SERVICE) as android.content.ClipboardManager).primaryClip
            val text = clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this)?.toString()?.trim() ?: ""
            if (OpenVpnTunnel.describe(text).first.isNotEmpty() && Regex("(?m)^\\s*(client|remote)\\b").containsMatchIn(text)) {
                wgConf.setText(text)
                transport.setSelection(transports.indexOf("openvpn-link"))
                toast(getString(R.string.link_imported))
                return@setOnClickListener
            }
            if (text.contains("[Interface]", ignoreCase = true)) {
                try {
                    Profile.fromWireGuardConf(text)
                    wgConf.setText(text)
                    transport.setSelection(transports.indexOf("wireguard-link"))
                    toast(getString(R.string.link_imported))
                } catch (e: Exception) {
                    toast(getString(R.string.wg_conf_invalid, e.message ?: ""))
                }
                return@setOnClickListener
            }
            try {
                val p = Profile.fromLink(text)
                name.setText(p.name); server.setText(p.server); port.setText(p.port.toString())
                username.setText(""); password.setText(p.password)
                domain.setText(p.domain); sni.setText(p.sni); path.setText(p.path); tls.isChecked = p.tls
                transport.setSelection(transports.indexOf(p.transport))
                toast(getString(R.string.link_imported))
            } catch (e: Exception) {
                toast(getString(R.string.link_invalid, e.message ?: ""))
            }
        }
        existing?.let {
            name.setText(it.name); server.setText(it.server); port.setText(it.port.toString())
            username.setText(it.username); password.setText(it.password)
            domain.setText(it.domain); sni.setText(it.sni); path.setText(it.path); tls.isChecked = it.tls
            wgConf.setText(if (it.kind == "tor") (if (existingTor.lowercase() !in torModes) it.extra else "") else it.wgConf)
            if (it.kind == "sstp" || it.kind == "l2tp") extra.setText(it.extra)
        }
        val dialog = AlertDialog.Builder(this)
            .setTitle(if (existing == null) R.string.add_profile else R.string.edit)
            .setView(view)
            .setPositiveButton(R.string.save, null)
            .setNegativeButton(R.string.cancel, null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val chosen = transports[transport.selectedItemPosition]
                val dnsChoice = if (chosen == "tapik") dnsModes[smartDns.selectedItemPosition.coerceAtLeast(0)] else BridgeSmartDnsChoice.INHERIT
                BridgeSmartDnsChoice.validationError(dnsChoice, chosen, tls.isChecked)?.let {
                    toast(getString(R.string.smart_dns_invalid_config)); return@setOnClickListener
                }
                if (chosen == "wireguard-link") {
                    val parsed = try { Profile.fromWireGuardConf(wgConf.text.toString()) } catch (e: Exception) {
                        toast(getString(R.string.wg_conf_invalid, e.message ?: "")); return@setOnClickListener
                    }
                    val profile = existing ?: Profile()
                    profile.name = name.text.toString().trim()
                    profile.server = parsed.server
                    profile.port = parsed.port
                    profile.username = ""
                    profile.password = ""
                    profile.tls = false
                    profile.transport = chosen
                    profile.smartDnsMode = BridgeSmartDnsChoice.INHERIT
                    profile.ingressMode = BridgeIngressChoice.LEGACY
                    profile.ingressHost = ""; profile.ingressPath = ""; profile.ingressAuthorized = false
                    profile.wgConf = parsed.wgConf
                    if (existing == null) profiles.add(profile)
                    selectedId = profile.id
                    ProfileStore.save(this, profiles)
                    renderProfiles()
                    dialog.dismiss()
                    return@setOnClickListener
                }
                val kind = chosen.removeSuffix("-link")
                if (kind == "openvpn" || kind == "tor") {
                    val text = wgConf.text.toString().trim()
                    if (kind == "openvpn" && OpenVpnTunnel.describe(text).first.isEmpty()) { toast(getString(R.string.ovpn_invalid)); return@setOnClickListener }
                    val mode = torModes[torMode.selectedItemPosition]
                    val profile = existing ?: Profile()
                    profile.name = name.text.toString().trim()
                    profile.transport = chosen
                    profile.smartDnsMode = BridgeSmartDnsChoice.INHERIT
                    profile.ingressMode = BridgeIngressChoice.LEGACY
                    profile.ingressHost = ""; profile.ingressPath = ""; profile.ingressAuthorized = false
                    profile.tls = false
                    profile.domain = ""; profile.sni = ""; profile.path = ""
                    if (kind == "openvpn") {
                        val (h, pt, _) = OpenVpnTunnel.describe(text)
                        profile.server = h; profile.port = pt; profile.wgConf = text
                        profile.username = username.text.toString().trim(); profile.password = password.text.toString()
                        profile.extra = ""
                    } else {
                        profile.server = ""; profile.port = 9050; profile.wgConf = ""; profile.username = ""; profile.password = ""
                        profile.extra = if (mode == "custom") text else mode
                    }
                    if (existing == null) profiles.add(profile)
                    selectedId = profile.id
                    ProfileStore.save(this, profiles)
                    renderProfiles()
                    dialog.dismiss()
                    return@setOnClickListener
                }
                if (kind == "pptp" && bridgeProfiles.isEmpty()) { toast(getString(R.string.pptp_no_bridge)); return@setOnClickListener }
                val ppp = kind in setOf("sstp", "l2tp", "pptp")
                val portValue = port.text.toString().trim().toIntOrNull()
                val external = chosen.endsWith("-link") && !ppp
                if (server.text.isBlank() || portValue == null || portValue !in 1..65535 ||
                    (!external && username.text.isBlank()) || password.text.isEmpty()
                ) {
                    toast(getString(if (external) R.string.fields_required_link else R.string.fields_required)); return@setOnClickListener
                }
                if (chosen == "vless-link") {
                    try { StandardTransport.uuidBytes(password.text.toString()) } catch (e: Exception) { toast(e.message ?: ""); return@setOnClickListener }
                }
                val selectedIngress = if (chosen == "tapik")
                    ingressModes[ingress.selectedItemPosition.coerceAtLeast(0)] else BridgeIngressChoice.LEGACY
                val alternateIngress = selectedIngress in listOf(BridgeIngressChoice.CDN, BridgeIngressChoice.WORKER)
                val ingressSpec = BridgeIngressChoice.Spec(selectedIngress, server.text.toString().trim(),
                    portValue, domain.text.toString().trim(), path.text.toString().trim(), chosen,
                    tls.isChecked, existing?.fragment.orEmpty(),
                    if (alternateIngress) ingressHost.text.toString().trim() else "",
                    if (alternateIngress) ingressPath.text.toString().trim() else "",
                    selectedIngress != BridgeIngressChoice.LEGACY && ingressAuthorized.isChecked)
                if (BridgeIngressChoice.validationError(ingressSpec) != null) {
                    toast(getString(R.string.ingress_invalid)); return@setOnClickListener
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
                profile.transport = chosen
                profile.smartDnsMode = dnsChoice
                profile.ingressMode = ingressSpec.mode
                profile.ingressHost = ingressSpec.ingressHost
                profile.ingressPath = ingressSpec.ingressPath
                profile.ingressAuthorized = ingressSpec.authorized
                profile.wgConf = ""
                profile.extra = when (kind) {
                    "sstp", "l2tp" -> extra.text.toString().trim()
                    "pptp" -> bridgeProfiles[via.selectedItemPosition.coerceAtLeast(0)].id
                    else -> ""
                }
                if (ppp) { profile.tls = kind == "sstp"; profile.domain = ""; profile.sni = ""; profile.path = "" }
                if (external) profile.username = ""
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
