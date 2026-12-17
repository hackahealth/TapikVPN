"""QR code window of the panel (roadmap phase 13): a user link or a WireGuard .conf as a QR code for phone apps.

Drawn with tk.PhotoImage, so no extra package is needed. Save as PNG (Tk 8.6) or SVG.
"""
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import qr


def photo(master, matrix, scale=6, border=4):
    n = len(matrix)
    size = (n + 2 * border) * scale
    img = tk.PhotoImage(master=master, width=size, height=size)
    img.put("#ffffff", to=(0, 0, size, size))
    for y in range(n):
        for x in range(n):
            if matrix[y][x]:
                x0, y0 = (x + border) * scale, (y + border) * scale
                img.put("#000000", to=(x0, y0, x0 + scale, y0 + scale))
    return img


class QrWindow(tk.Toplevel):
    """items: list of (label, text). Shows one QR code at a time; a list on top chooses which."""

    def __init__(self, parent, title, items, filename="tapik-qr"):
        super().__init__(parent)
        self.title(title)
        self.transient(parent)
        self.items = [(label, text) for label, text in items if text]
        self.filename = filename
        self.matrix = None
        if len(self.items) > 1:
            self.choice = tk.StringVar(value=self.items[0][0])
            box = ttk.Combobox(self, textvariable=self.choice, state="readonly",
                               values=[label for label, _ in self.items], width=40)
            box.pack(padx=12, pady=(12, 0))
            box.bind("<<ComboboxSelected>>", lambda _e: self.render())
        else:
            self.choice = tk.StringVar(value=self.items[0][0] if self.items else "")
        self.canvas = ttk.Label(self)
        self.canvas.pack(padx=12, pady=12)
        self.note = ttk.Label(self, foreground="#777", wraplength=420, justify="left")
        self.note.pack(padx=12, anchor="w")
        bar = ttk.Frame(self)
        bar.pack(fill="x", padx=12, pady=12)
        ttk.Button(bar, text="Save image...", command=self.save).pack(side="left")
        ttk.Button(bar, text="Close", command=self.destroy).pack(side="right")
        self.render()

    def current(self):
        return next((text for label, text in self.items if label == self.choice.get()), "")

    def render(self):
        text = self.current()
        try:
            self.matrix = qr.encode(text, ecl="L")
        except qr.QrError as error:
            self.matrix = None
            self.canvas.configure(image="", text=str(error))
            self.note.configure(text="Too long for one QR code: save the file and send it instead.")
            return
        n = len(self.matrix)
        scale = max(2, min(8, 480 // (n + 8)))
        self.image = photo(self, self.matrix, scale)
        self.canvas.configure(image=self.image, text="")
        self.note.configure(text="Scan with the phone app (v2rayNG, Hiddify, NekoBox, Streisand, WireGuard: "
                                 "+ -> Scan QR code). Anyone who sees this code can use the account.")

    def save(self):
        if self.matrix is None:
            return
        path = filedialog.asksaveasfilename(parent=self, defaultextension=".png", initialfile=self.filename,
                                            filetypes=[("PNG image", "*.png"), ("SVG image", "*.svg")])
        if not path:
            return
        try:
            if path.lower().endswith(".svg"):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(qr.to_svg(self.matrix))
            else:
                photo(self, self.matrix, 8).write(path, format="png")
        except (OSError, tk.TclError) as error:
            messagebox.showerror("QR code", str(error), parent=self)
