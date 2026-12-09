package com.tapik.vpn

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageView
import android.widget.ListView
import android.widget.ProgressBar
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.materialswitch.MaterialSwitch
import java.util.concurrent.Executors

/** Lets the user tick the apps the VPN filter applies to. */
class AppPickerActivity : AppCompatActivity() {
    private class AppItem(val label: String, val packageName: String, val system: Boolean, val info: ApplicationInfo) {
        var icon: Drawable? = null
    }

    private var apps: List<AppItem> = emptyList()
    private var visible: List<AppItem> = emptyList()
    private val selected = HashSet<String>()
    private val iconLoader = Executors.newFixedThreadPool(2)

    private lateinit var listView: ListView
    private lateinit var search: EditText
    private lateinit var showSystem: MaterialSwitch
    private lateinit var count: TextView
    private val adapter = Adapter()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_app_picker)
        listView = findViewById(R.id.apps)
        search = findViewById(R.id.search)
        showSystem = findViewById(R.id.show_system)
        count = findViewById(R.id.count)
        val progress = findViewById<ProgressBar>(R.id.progress)
        listView.adapter = adapter
        selected.addAll(AppFilter.packages(this))

        listView.setOnItemClickListener { _, _, position, _ ->
            val item = visible[position]
            if (!selected.add(item.packageName)) selected.remove(item.packageName)
            adapter.notifyDataSetChanged()
            updateCount()
        }
        search.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) = filter()
        })
        showSystem.setOnCheckedChangeListener { _, _ -> filter() }
        findViewById<View>(R.id.select_all).setOnClickListener {
            visible.forEach { selected.add(it.packageName) }; adapter.notifyDataSetChanged(); updateCount()
        }
        findViewById<View>(R.id.clear).setOnClickListener {
            visible.forEach { selected.remove(it.packageName) }; adapter.notifyDataSetChanged(); updateCount()
        }
        findViewById<View>(R.id.done).setOnClickListener { finish() }

        Thread {
            val pm = packageManager
            val loaded = pm.getInstalledApplications(PackageManager.GET_META_DATA)
                .filter { it.packageName != packageName }
                .map {
                    AppItem(
                        pm.getApplicationLabel(it).toString(), it.packageName,
                        it.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0 &&
                            pm.getLaunchIntentForPackage(it.packageName) == null,
                        it,
                    )
                }
                .sortedWith(compareBy<AppItem> { it.packageName !in selected }.thenBy { it.label.lowercase() })
            runOnUiThread {
                apps = loaded
                progress.visibility = View.GONE
                filter()
            }
        }.start()
        updateCount()
    }

    override fun onPause() {
        super.onPause()
        AppFilter.setPackages(this, selected)
    }

    override fun onDestroy() {
        iconLoader.shutdownNow()
        super.onDestroy()
    }

    private fun filter() {
        val query = search.text.toString().trim().lowercase()
        visible = apps.filter {
            (showSystem.isChecked || !it.system || it.packageName in selected) &&
                (query.isEmpty() || it.label.lowercase().contains(query) || it.packageName.contains(query))
        }
        adapter.notifyDataSetChanged()
    }

    private fun updateCount() {
        count.text = getString(R.string.selected_count, selected.size)
    }

    private inner class Adapter : BaseAdapter() {
        override fun getCount() = visible.size
        override fun getItem(position: Int) = visible[position]
        override fun getItemId(position: Int) = position.toLong()

        override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
            val view = convertView ?: layoutInflater.inflate(R.layout.item_app, parent, false)
            val item = visible[position]
            view.findViewById<TextView>(R.id.label).text = item.label
            view.findViewById<TextView>(R.id.package_name).text = item.packageName
            view.findViewById<CheckBox>(R.id.check).isChecked = item.packageName in selected
            val iconView = view.findViewById<ImageView>(R.id.icon)
            iconView.tag = item.packageName
            val icon = item.icon
            if (icon != null) {
                iconView.setImageDrawable(icon)
            } else {
                iconView.setImageDrawable(null)
                iconLoader.execute {
                    val drawable = runCatching { packageManager.getApplicationIcon(item.info) }.getOrNull()
                    item.icon = drawable
                    runOnUiThread { if (iconView.tag == item.packageName) iconView.setImageDrawable(drawable) }
                }
            }
            return view
        }
    }
}
