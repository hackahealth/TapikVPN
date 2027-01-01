package com.tapik.vpn

import android.os.Bundle
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import java.util.concurrent.atomic.AtomicBoolean

/** Explicit foreground-only diagnostics. No access to saved profile credentials or VPN routing. */
class TargetDiagnosticsActivity : AppCompatActivity() {
    private lateinit var modes: RadioGroup
    private lateinit var siteMode: RadioButton
    private lateinit var configMode: RadioButton
    private lateinit var target: EditText
    private lateinit var port: EditText
    private lateinit var tls: CheckBox
    private lateinit var previewButton: Button
    private lateinit var probeButton: Button
    private lateinit var cancelButton: Button
    private lateinit var output: TextView
    private var request: TargetDiagnostics.Request? = null
    private var busy = false
    private var stop: AtomicBoolean? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val margin = (16 * resources.displayMetrics.density).toInt()
        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(margin, margin, margin, margin)
        }
        setContentView(ScrollView(this).apply { addView(body) })
        body.addView(TextView(this).apply {
            setText(R.string.target_diag_title)
            textSize = 22f
        })
        body.addView(TextView(this).apply { setText(R.string.target_diag_intro) })
        modes = RadioGroup(this).apply { orientation = RadioGroup.VERTICAL; isSaveEnabled = false }
        siteMode = RadioButton(this).apply { id = R.id.target_diag_site_mode; setText(R.string.target_diag_site); isSaveEnabled = false }
        configMode = RadioButton(this).apply { id = R.id.target_diag_config_mode; setText(R.string.target_diag_config); isSaveEnabled = false }
        modes.addView(siteMode)
        modes.addView(configMode)
        body.addView(modes)
        modes.check(siteMode.id)
        target = EditText(this).apply {
            id = R.id.target_diag_input
            setHint(R.string.target_diag_origin)
            isSingleLine = true
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            isSaveEnabled = false
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        }
        port = EditText(this).apply {
            id = R.id.target_diag_port_input
            setHint(R.string.target_diag_port)
            inputType = InputType.TYPE_CLASS_NUMBER
            setText("443")
            isSaveEnabled = false
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        }
        tls = CheckBox(this).apply {
            id = R.id.target_diag_tls_toggle
            setText(R.string.target_diag_tls)
            isChecked = true
            isSaveEnabled = false
        }
        body.addView(target)
        body.addView(port)
        body.addView(tls)
        previewButton = Button(this).apply {
            id = R.id.target_diag_preview_button
            setText(R.string.target_diag_preview)
            setOnClickListener { prepare() }
        }
        probeButton = Button(this).apply {
            id = R.id.target_diag_probe_button
            setText(R.string.target_diag_probe)
            isEnabled = false
            setOnClickListener { authorize() }
        }
        cancelButton = Button(this).apply {
            id = R.id.target_diag_cancel_button
            setText(R.string.target_diag_cancel_action)
            isEnabled = false
            setOnClickListener { cancelProbe() }
        }
        body.addView(previewButton)
        body.addView(probeButton)
        body.addView(cancelButton)
        output = TextView(this).apply {
            id = R.id.target_diag_output
            setText(R.string.target_diag_preview_first)
            setTextIsSelectable(true)
            isSaveEnabled = false
        }
        body.addView(output)
        body.addView(Button(this).apply { setText(R.string.target_diag_close); setOnClickListener { finish() } })
        val watcher = object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) { invalidatePreview() }
            override fun afterTextChanged(s: Editable?) {}
        }
        target.addTextChangedListener(watcher)
        port.addTextChangedListener(watcher)
        tls.setOnCheckedChangeListener { _, _ -> invalidatePreview() }
        modes.setOnCheckedChangeListener { _, _ -> modeChanged(); invalidatePreview() }
        modeChanged()
    }

    private fun modeChanged() {
        val endpoint = modes.checkedRadioButtonId == configMode.id
        port.visibility = if (endpoint) View.VISIBLE else View.GONE
        tls.visibility = if (endpoint) View.VISIBLE else View.GONE
        target.setHint(if (endpoint) R.string.target_diag_host else R.string.target_diag_origin)
    }

    private fun invalidatePreview() {
        if (busy) return
        request = null
        probeButton.isEnabled = false
        output.setText(R.string.target_diag_preview_first)
    }

    private fun input(): TargetDiagnostics.Request =
        if (modes.checkedRadioButtonId == configMode.id)
            TargetDiagnostics.config(target.text.toString(), port.text.toString().toIntOrNull() ?: 0, tls.isChecked)
        else TargetDiagnostics.site(target.text.toString())

    private fun prepare() {
        if (busy) return
        request = null
        probeButton.isEnabled = false
        try {
            val ready = input()
            request = ready
            render(TargetDiagnostics.preview(ready))
            probeButton.isEnabled = true
        } catch (_: Exception) {
            output.setText(R.string.target_diag_invalid)
        }
    }

    private fun vpnBusy() = VpnState.status == VpnState.Status.CONNECTED || VpnState.status == VpnState.Status.CONNECTING

    private fun authorize() {
        if (busy) return
        val ready = request ?: return
        if (vpnBusy() || TargetProbeLease.active()) {
            output.setText(R.string.target_diag_busy); return
        }
        AlertDialog.Builder(this).setTitle(R.string.target_diag_probe)
            .setMessage(R.string.target_diag_consent)
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton(android.R.string.ok) { _, _ ->
                val unchanged = try { input() == ready && request == ready } catch (_: Exception) { false }
                if (!unchanged) { invalidatePreview(); return@setPositiveButton }
                startProbe(ready)
            }.show()
    }

    private fun setBusy(active: Boolean) {
        busy = active
        for (view in listOf<View>(siteMode, configMode, target, port, tls, previewButton)) view.isEnabled = !active
        probeButton.isEnabled = false
        cancelButton.isEnabled = active
    }

    private fun startProbe(ready: TargetDiagnostics.Request) {
        if (busy || vpnBusy() || !TargetProbeLease.acquire()) {
            output.setText(R.string.target_diag_busy); return
        }
        if (vpnBusy()) { TargetProbeLease.release(); output.setText(R.string.target_diag_busy); return }
        val event = AtomicBoolean(false)
        stop = event
        request = null
        setBusy(true)
        output.setText(R.string.target_diag_running)
        try {
            Thread({
                val report = try {
                    TargetDiagnostics.run(ready, consent = true, seconds = 15,
                        cancelled = { event.get() || vpnBusy() })
                } catch (_: Exception) {
                    null
                } finally { TargetProbeLease.release() }
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    stop = null
                    setBusy(false)
                    if (report == null) output.setText(R.string.target_diag_failed) else render(report)
                }
            }, "Target-diagnostics").start()
        } catch (_: Exception) {
            TargetProbeLease.release()
            stop = null
            setBusy(false)
            output.setText(R.string.target_diag_failed)
        }
    }

    private fun cancelProbe() {
        stop?.set(true)
        if (busy) {
            cancelButton.isEnabled = false
            output.setText(R.string.target_diag_cancelling)
        }
    }

    override fun onStop() {
        // No background checking. Rotation, leaving the screen and app switching
        // cancel the bounded operation; its worker releases the lease when done.
        cancelProbe()
        request = null
        if (!busy) probeButton.isEnabled = false
        super.onStop()
    }

    override fun onDestroy() {
        stop?.set(true)
        request = null
        super.onDestroy()
    }

    private fun stageStatus(value: TargetDiagnostics.Status) = getString(when (value) {
        TargetDiagnostics.Status.PASSED -> R.string.target_diag_passed
        TargetDiagnostics.Status.FAILED -> R.string.target_diag_failed_stage
        TargetDiagnostics.Status.NOT_RUN -> R.string.target_diag_not_run
        TargetDiagnostics.Status.NOT_APPLICABLE -> R.string.target_diag_not_applicable
        TargetDiagnostics.Status.CANCELLED -> R.string.target_diag_cancelled
    })

    private fun evidence(value: TargetDiagnostics.Evidence?) = when (value) {
        TargetDiagnostics.Evidence.PUBLIC_ADDRESS -> getString(R.string.target_diag_ev_public)
        TargetDiagnostics.Evidence.LITERAL_ADDRESS -> getString(R.string.target_diag_ev_literal)
        TargetDiagnostics.Evidence.TCP_CONNECTED -> getString(R.string.target_diag_ev_tcp)
        TargetDiagnostics.Evidence.TLS_VERIFIED -> getString(R.string.target_diag_ev_tls)
        TargetDiagnostics.Evidence.HTTP_STATUS -> getString(R.string.target_diag_ev_http)
        TargetDiagnostics.Evidence.NO_ADDRESS -> getString(R.string.target_diag_ev_noaddr)
        TargetDiagnostics.Evidence.NON_PUBLIC_ADDRESS -> getString(R.string.target_diag_ev_badaddr)
        TargetDiagnostics.Evidence.RESOLVER_ERROR -> getString(R.string.target_diag_ev_dns)
        TargetDiagnostics.Evidence.TIME_LIMIT -> getString(R.string.target_diag_ev_timeout)
        TargetDiagnostics.Evidence.TLS_HANDSHAKE_FAILED -> getString(R.string.target_diag_ev_handshake)
        TargetDiagnostics.Evidence.TLS_ERROR -> getString(R.string.target_diag_ev_tls_error)
        TargetDiagnostics.Evidence.CONNECTION_ERROR -> getString(R.string.target_diag_ev_conn)
        TargetDiagnostics.Evidence.INVALID_RESPONSE -> getString(R.string.target_diag_ev_response)
        TargetDiagnostics.Evidence.LOCAL_ERROR -> getString(R.string.target_diag_ev_local)
        TargetDiagnostics.Evidence.CANCELLED -> getString(R.string.target_diag_cancelled)
        null -> "—"
    }

    private fun render(report: TargetDiagnostics.Report) {
        val title = getString(when (report.result) {
            TargetDiagnostics.Result.PREVIEW_ONLY -> R.string.target_diag_preview_only
            TargetDiagnostics.Result.INCONCLUSIVE -> R.string.target_diag_inconclusive
            TargetDiagnostics.Result.OBSERVED_HTTP -> R.string.target_diag_observed_http
            TargetDiagnostics.Result.OBSERVED_ENDPOINT -> R.string.target_diag_observed_endpoint
            TargetDiagnostics.Result.CANCELLED -> R.string.target_diag_cancelled
        })
        output.text = buildString {
            append(title).append("\n\n")
            for ((name, stage) in listOf("DNS" to report.dns, "TCP" to report.tcp,
                                            "TLS" to report.tls, "HTTP" to report.http)) {
                append(name).append(": ").append(stageStatus(stage.status)).append(" · ").append(evidence(stage.evidence))
                stage.ms?.let { append(" · ").append(it).append(" ms") }
                append('\n')
            }
            report.httpStatus?.let { append(getString(R.string.target_diag_http_code, it)).append('\n') }
            append('\n').append(getString(R.string.target_diag_limits))
        }
    }
}
