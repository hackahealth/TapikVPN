package com.tapik.vpn

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.util.AttributeSet
import android.view.View
import androidx.core.content.ContextCompat

/** Download/upload speed of the last 5 minutes (VpnState samples, one every 2 s). */
class SpeedChart @JvmOverloads constructor(context: Context, attrs: AttributeSet? = null) : View(context, attrs) {
    private val density = resources.displayMetrics.density
    private val downColor = ContextCompat.getColor(context, R.color.chart_down)
    private val upColor = ContextCompat.getColor(context, R.color.chart_up)
    private val textColor: Int = run {
        val a = context.obtainStyledAttributes(intArrayOf(android.R.attr.textColorSecondary))
        val c = a.getColor(0, Color.GRAY)
        a.recycle()
        c
    }
    private val grid = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = textColor; alpha = 40; strokeWidth = density
    }
    private val label = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = textColor; textSize = 10 * density }
    private val line = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE; strokeWidth = 2 * density; strokeJoin = Paint.Join.ROUND
    }
    private val fill = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val path = Path()
    private var samples: List<LongArray> = emptyList()

    fun update(data: List<LongArray>) {
        samples = data
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        val left = 52 * density
        val top = 6 * density
        val bottom = height - 16 * density
        val right = width - 4 * density
        val plotH = bottom - top
        val plotW = right - left
        val peakBits = (samples.maxOfOrNull { maxOf(it[0], it[1]) } ?: 0L) * 8
        val maxBits = niceMax(peakBits.toDouble())
        for (i in 0..4) {
            val y = top + plotH * i / 4
            canvas.drawLine(left, y, right, y, grid)
            canvas.drawText(rate(maxBits * (4 - i) / 4), 0f, y + 4 * density, label)
        }
        canvas.drawText("-5 min", left, height - 2 * density, label)
        val now = "now"
        canvas.drawText(now, right - label.measureText(now), height - 2 * density, label)
        if (samples.size < 2) return
        val step = plotW / (VpnState.SAMPLES - 1)
        val start = VpnState.SAMPLES - samples.size
        for ((index, color) in listOf(1 to downColor, 0 to upColor)) {
            path.reset()
            samples.forEachIndexed { i, s ->
                val x = left + (start + i) * step
                val y = bottom - (s[index] * 8 / maxBits).coerceIn(0.0, 1.0).toFloat() * plotH
                if (i == 0) path.moveTo(x, y) else path.lineTo(x, y)
            }
            line.color = color
            canvas.drawPath(path, line)
            path.lineTo(left + (start + samples.size - 1) * step, bottom)
            path.lineTo(left + start * step, bottom)
            path.close()
            fill.color = color
            fill.alpha = if (index == 1) 50 else 35
            canvas.drawPath(path, fill)
        }
    }

    private fun niceMax(bits: Double): Double {
        if (bits <= 0) return 1_000_000.0
        var step = 1.0
        while (step * 10 <= bits) step *= 10
        for (m in listOf(1.0, 2.0, 2.5, 5.0, 10.0)) if (step * m >= bits) return step * m
        return step * 10
    }

    companion object {
        fun rate(bits: Double): String = when {
            bits >= 1e8 -> "%.0f Mbps".format(bits / 1e6)
            bits >= 1e6 -> "%.1f Mbps".format(bits / 1e6)
            bits >= 1e3 -> "%.0f kbps".format(bits / 1e3)
            else -> "%.0f bps".format(bits)
        }
    }
}
