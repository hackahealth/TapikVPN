"""Small Tk canvas charts (no extra packages): live speed graph and daily bars.

Used by the bridge server panel and the Windows client (customtkinter is Tk too).
"""

import tkinter as tk

LIGHT = {"bg": "#FFFFFF", "grid": "#E6E9EF", "text": "#6B7280", "down": "#2563EB", "up": "#F59E0B",
         "down_fill": "#DBE7FD", "up_fill": "#FDEFD3"}
DARK = {"bg": "#1E2430", "grid": "#2D3545", "text": "#9AA4B2", "down": "#3B9EFF", "up": "#F5A524",
        "down_fill": "#1F3756", "up_fill": "#4A3A1E"}


def fmt_rate(bytes_per_second):
    bits = bytes_per_second * 8
    if bits >= 1e8:
        return f"{bits / 1e6:.0f} Mbps"
    if bits >= 1e6:
        return f"{bits / 1e6:.1f} Mbps"
    if bits >= 1e3:
        return f"{bits / 1e3:.0f} kbps"
    return f"{bits:.0f} bps"


def fmt_bytes(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _nice_max(value):
    if value <= 0:
        return 1
    step = 1
    while step * 10 <= value:
        step *= 10
    for m in (1, 2, 2.5, 5, 10):
        if step * m >= value:
            return step * m
    return step * 10


class SpeedGraph(tk.Canvas):
    """Download/upload speed over the last minutes (one sample per call to add())."""

    def __init__(self, parent, seconds=600, interval=2.0, theme=LIGHT, height=150, **kw):
        super().__init__(parent, height=height, background=theme["bg"], highlightthickness=0, **kw)
        self.theme = theme
        self.interval = interval
        self.size = max(10, int(seconds / interval))
        self.samples = []      # (up_bps, down_bps) in bytes/s
        self.bind("<Configure>", lambda _e: self.redraw())

    def add(self, up_bps, down_bps):
        self.samples.append((max(0, up_bps), max(0, down_bps)))
        del self.samples[:-self.size]
        self.redraw()

    def clear(self):
        self.samples = []
        self.redraw()

    def redraw(self):
        self.delete("all")
        t = self.theme
        w, h = max(self.winfo_width(), 50), max(self.winfo_height(), 40)
        left, right, top, bottom = 74, 10, 10, 20
        pw, ph = w - left - right, h - top - bottom
        peak = max([max(u, d) for u, d in self.samples] or [0])
        ymax = _nice_max(peak * 8) / 8  # nice value in bits, kept in bytes
        for i in range(5):
            y = top + ph * i / 4
            self.create_line(left, y, w - right, y, fill=t["grid"])
            self.create_text(left - 6, y, text=fmt_rate(ymax * (4 - i) / 4), anchor="e", fill=t["text"],
                             font=("Segoe UI", 8))
        minutes = self.size * self.interval / 60
        for frac, label in ((0, f"-{minutes:g} min"), (0.5, f"-{minutes / 2:g} min"), (1, "now")):
            self.create_text(left + pw * frac, h - 4, text=label, anchor="s" if frac == 0.5 else ("sw" if frac == 0 else "se"),
                             fill=t["text"], font=("Segoe UI", 8))
        if len(self.samples) < 2:
            self.create_text(left + pw / 2, top + ph / 2, text="waiting for data...", fill=t["text"],
                             font=("Segoe UI", 9))
            return
        step = pw / (self.size - 1)
        start = self.size - len(self.samples)

        def points(index):
            pts = []
            for i, sample in enumerate(self.samples):
                x = left + (start + i) * step
                y = top + ph - min(sample[index] / ymax, 1) * ph
                pts += [x, y]
            return pts

        for index, line, fill in ((1, t["down"], t["down_fill"]), (0, t["up"], t["up_fill"])):
            pts = points(index)
            poly = [pts[0], top + ph] + pts + [pts[-2], top + ph]
            self.create_polygon(poly, fill=fill, outline="", stipple="gray50" if index == 0 else "")
            self.create_line(pts, fill=line, width=2, smooth=True)
        up, down = self.samples[-1]
        self.create_text(w - right - 4, top + 2, anchor="ne", font=("Segoe UI", 9, "bold"), fill=t["down"],
                         text=f"↓ {fmt_rate(down)}")
        self.create_text(w - right - 4, top + 18, anchor="ne", font=("Segoe UI", 9, "bold"), fill=t["up"],
                         text=f"↑ {fmt_rate(up)}")


class DailyBars(tk.Canvas):
    """Stacked upload/download bars, one per day: data = [(label, up_bytes, down_bytes)]."""

    def __init__(self, parent, theme=LIGHT, height=150, **kw):
        super().__init__(parent, height=height, background=theme["bg"], highlightthickness=0, **kw)
        self.theme = theme
        self.data = []
        self.title = ""
        self.bind("<Configure>", lambda _e: self.redraw())

    def set_data(self, data, title=""):
        self.data = list(data)
        self.title = title
        self.redraw()

    def redraw(self):
        self.delete("all")
        t = self.theme
        w, h = max(self.winfo_width(), 50), max(self.winfo_height(), 40)
        left, right, top, bottom = 74, 10, 22, 20
        pw, ph = w - left - right, h - top - bottom
        if self.title:
            self.create_text(left, 4, text=self.title, anchor="nw", fill=t["text"], font=("Segoe UI", 9, "bold"))
        if not self.data:
            self.create_text(left + pw / 2, top + ph / 2, text="no traffic yet", fill=t["text"], font=("Segoe UI", 9))
            return
        peak = max(u + d for _, u, d in self.data) or 1
        ymax = _nice_max(peak / 1048576) * 1048576
        for i in range(5):
            y = top + ph * i / 4
            self.create_line(left, y, w - right, y, fill=t["grid"])
            self.create_text(left - 6, y, text=fmt_bytes(ymax * (4 - i) / 4), anchor="e", fill=t["text"],
                             font=("Segoe UI", 8))
        n = len(self.data)
        slot = pw / n
        bar = max(2, slot * 0.7)
        every = max(1, n // 8)
        for i, (label, up, down) in enumerate(self.data):
            x0 = left + i * slot + (slot - bar) / 2
            y_down = top + ph - down / ymax * ph
            y_up = y_down - up / ymax * ph
            self.create_rectangle(x0, y_down, x0 + bar, top + ph, fill=t["down"], outline="")
            self.create_rectangle(x0, y_up, x0 + bar, y_down, fill=t["up"], outline="")
            if i % every == 0 or i == n - 1:
                self.create_text(x0 + bar / 2, h - 4, text=label, anchor="s", fill=t["text"], font=("Segoe UI", 8))
