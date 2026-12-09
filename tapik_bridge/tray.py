"""Notification-area (system tray) icon for the Tk windows, via pystray when it is installed.

    tray = TrayIcon("TapikVPN", "assets/tapik.png", on_open=..., items=[("Connect", func), ...], on_exit=...)
    tray.start()     # returns False when no tray is available (then minimize instead of hiding)

Callbacks run on the tray thread: pass functions that only schedule work on the Tk thread.
"""

import os
import sys
import threading

ASSETS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "assets")


def asset(name):
    return os.path.join(ASSETS, name)


def set_app_id(app_id):
    """Windows: own taskbar button and icon instead of the generic Python one."""
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(app_id)
        except Exception:
            pass


def set_window_icon(window, name):
    """Window/taskbar icon from assets/<name>.ico (Windows) or .png."""
    try:
        if os.name == "nt" and os.path.exists(asset(name + ".ico")):
            window.iconbitmap(default=asset(name + ".ico"))
            return
        import tkinter as tk
        image = tk.PhotoImage(file=asset(name + ".png"))
        window.iconphoto(True, image)
        window._tapik_icon = image  # keep a reference
    except Exception:
        pass


class TrayIcon:
    def __init__(self, title, image_path, on_open, items=(), on_exit=None):
        self.title = title
        self.image_path = image_path
        self.on_open = on_open
        self.items = list(items)
        self.on_exit = on_exit
        self.icon = None

    def start(self):
        try:
            import pystray
            from PIL import Image
        except Exception:
            return False
        try:
            image = Image.open(self.image_path)
            entries = [pystray.MenuItem("Open", lambda *_: self.on_open(), default=True)]
            for label, func in self.items:
                entries.append(pystray.MenuItem(label, lambda *_a, f=func: f()))
            if self.on_exit:
                entries += [pystray.Menu.SEPARATOR, pystray.MenuItem("Exit", lambda *_: self.on_exit())]
            self.icon = pystray.Icon(self.title.replace(" ", ""), image, self.title, pystray.Menu(*entries))
            if sys.platform == "darwin":
                return False  # pystray needs the main thread there
            threading.Thread(target=self.icon.run, name="tray", daemon=True).start()
            return True
        except Exception:
            self.icon = None
            return False

    def set_title(self, text):
        if self.icon is not None:
            try:
                self.icon.title = text[:120]
            except Exception:
                pass

    def notify(self, text):
        if self.icon is not None:
            try:
                self.icon.notify(text, self.title)
            except Exception:
                pass

    def stop(self):
        if self.icon is not None:
            try:
                self.icon.stop()
            except Exception:
                pass
            self.icon = None
