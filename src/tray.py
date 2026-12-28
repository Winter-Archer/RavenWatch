#!/usr/bin/env python3
import os
import json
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
ALERTS_FILE = "/var/lib/ravenwatch/data/alerts.jsonl"

class RavenWatchTray:
    def __init__(self):
        self.last_offset = self._get_initial_offset()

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
        GLib.timeout_add_seconds(2, self.check_new_alerts)

    def _get_initial_offset(self) -> int:
        try:
            if os.path.isfile(ALERTS_FILE):
                return os.path.getsize(ALERTS_FILE)
        except OSError:
            pass
        return 0

    def send_desktop_notification(self, alert: dict):
        sig = str(alert.get("signature") or alert.get("threat") or "Security Event")
        source = str(alert.get("ip") or alert.get("file") or "System")
        proc = str(alert.get("process") or "ravenwatch")
        sev = int(alert.get("severity", 2))
        urgency = "2" if sev <= 1 else "1"

        try:
            subprocess.Popen([
                "gdbus", "call", "--session",
                "--dest=org.freedesktop.Notifications",
                "--object-path=/org/freedesktop/Notifications",
                "--method=org.freedesktop.Notifications.Notify",
                "RavenWatch", "0", ICON_NAME,
                f"RavenWatch Alert ({proc})",
                f"{sig}\nTarget: {source}",
                "[]", f"{{'urgency': <byte {urgency}>}}", "6000"
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass

    def check_new_alerts(self) -> bool:
        try:
            if not os.path.isfile(ALERTS_FILE):
                return True
            current_size = os.path.getsize(ALERTS_FILE)
            if current_size < self.last_offset:
                self.last_offset = 0
            if current_size > self.last_offset:
                with open(ALERTS_FILE, "r", encoding="utf-8", errors="replace") as f:
                    f.seek(self.last_offset)
                    for line in f:
                        line = line.strip()
                        if line:
                            try:
                                self.send_desktop_notification(json.loads(line))
                            except json.JSONDecodeError:
                                continue
                    self.last_offset = f.tell()
        except OSError:
            pass
        return True

    def update_status(self) -> bool:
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
