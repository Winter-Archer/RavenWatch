#!/usr/bin/env python3
import os
import subprocess
import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib

try:
    gi.require_version("AyatanaAppIndicator3", "0.1")
    from gi.repository import AyatanaAppIndicator3 as AppIndicator
except ValueError:
    gi.require_version("AppIndicator3", "0.1")
    from gi.repository import AppIndicator3 as AppIndicator

ICON_NAME = "org.ravenwatch.antivirus"

class RavenWatchTray:
    def __init__(self):
        self.indicator = AppIndicator.Indicator.new(
            "ravenwatch-tray",
            ICON_NAME,
            AppIndicator.IndicatorCategory.APPLICATION_STATUS,
        )
        self.indicator.set_status(AppIndicator.IndicatorStatus.ACTIVE)
        self.indicator.set_title("RavenWatch Security")

        self.menu = Gtk.Menu()

        self.status_item = Gtk.MenuItem(label="● Sentinel: Checking...")
        self.status_item.set_sensitive(False)
        self.menu.append(self.status_item)

        self.menu.append(Gtk.SeparatorMenuItem())

        open_item = Gtk.MenuItem(label="Open RavenWatch Control Center")
        open_item.connect("activate", self.on_open_gui)
        self.menu.append(open_item)

        quit_item = Gtk.MenuItem(label="Hide Tray Icon")
        quit_item.connect("activate", lambda _: Gtk.main_quit())
        self.menu.append(quit_item)

        self.menu.show_all()
        self.indicator.set_menu(self.menu)

        self.update_status()
        GLib.timeout_add_seconds(5, self.update_status)

    def update_status(self):
        res = subprocess.run(
            ["systemctl", "is-active", "ravenwatch.service"],
            capture_output=True, text=True
        )
        active = res.stdout.strip() == "active"
        if active:
            self.status_item.set_label("● Sentinel: ACTIVE & GUARDING")
        else:
            self.status_item.set_label("▲ Sentinel: INACTIVE")
        return True

    def on_open_gui(self, _widget):
        subprocess.Popen(["/opt/ravenwatch/launch_gui.sh"])

if __name__ == "__main__":
    RavenWatchTray()
    Gtk.main()
