package com.tapik.vpn

import android.content.ClipData
import android.content.ClipboardManager
import android.os.Bundle
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.appbar.MaterialToolbar

/** Connection log on its own screen (menu > Log), so the main screen stays clean. */
class LogActivity : AppCompatActivity() {
    private lateinit var text: TextView
    private lateinit var scroll: ScrollView
    private val listener: () -> Unit = { render() }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_log)
        text = findViewById(R.id.log)
        scroll = findViewById(R.id.scroll)
        val toolbar = findViewById<MaterialToolbar>(R.id.toolbar)
        toolbar.setNavigationIcon(R.drawable.ic_back)
        toolbar.setNavigationOnClickListener { finish() }
        toolbar.inflateMenu(R.menu.log)
        toolbar.setOnMenuItemClickListener { item ->
            when (item.itemId) {
                R.id.menu_copy -> {
                    getSystemService(ClipboardManager::class.java)
                        ?.setPrimaryClip(ClipData.newPlainText("Tapik VPN log", VpnState.logText()))
                    Toast.makeText(this, R.string.copied, Toast.LENGTH_SHORT).show()
                }
                R.id.menu_clear -> VpnState.clearLog()
            }
            true
        }
    }

    override fun onStart() {
        super.onStart()
        VpnState.addListener(listener)
        render()
    }

    override fun onStop() {
        VpnState.removeListener(listener)
        super.onStop()
    }

    private fun render() {
        text.text = VpnState.logText().ifEmpty { getString(R.string.log_empty) }
        scroll.post { scroll.fullScroll(ScrollView.FOCUS_DOWN) }
    }
}
