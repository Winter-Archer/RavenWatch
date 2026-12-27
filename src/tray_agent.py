import os
import json
import subprocess
import gi

gi.require_version("Gtk", "3.0")
gi.require_version("AyatanaAppIndicator3", "0.1")

from gi.repository import Gtk, GLib, AyatanaAppIndicator3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ALERTS_FILE = "/var/lib/ravenwatch/quarantine/alerts.jsonl"
GUI_SCRIPT = "/opt/ravenwatch/ravenwatch_gui.py"
ICON_PATH = "ravenwatch"

class RavenWatchTray:
    def __init__(self):
        os.makedirs(os.path.dirname(ALERTS_FILE), exist_ok=True)
        if not os.path.exists(ALERTS_FILE):
            open(ALERTS_FILE, "w").close()

        self.last_offset = os.path.getsize(ALERTS_FILE)
        self.gui_process = None

        self.indicator = AyatanaAppIndicator3.Indicator.new(
            "ravenwatch-antivirus",
            "ravenwatch",
            AyatanaAppIndicator3.IndicatorCategory.SYSTEM_SERVICES
        )
        self.indicator.set_status(AyatanaAppIndicator3.IndicatorStatus.ACTIVE)
        self.indicator.set_title("RavenWatch — Perched & Vigilant")
        self.indicator.set_menu(self.build_menu())

        GLib.timeout_add_seconds(1, self.check_new_alerts)

    def build_menu(self):
        menu = Gtk.Menu()

        status_item = Gtk.MenuItem(label="● Sentinel Status: PERCHED & VIGILANT")
        status_item.set_sensitive(False)
        menu.append(status_item)

        menu.append(Gtk.SeparatorMenuItem())

        open_item = Gtk.MenuItem(label="▸ Open The Watch & Rookery")
        open_item.connect("activate", self.open_gui)
        menu.append(open_item)

        quit_item = Gtk.MenuItem(label="✕ Dismiss Sentinel")
        quit_item.connect("activate", self.quit_app)
        menu.append(quit_item)

        menu.show_all()
        return menu

    def open_gui(self, *args):
        if self.gui_process is None or self.gui_process.poll() is not None:
            self.gui_process = subprocess.Popen(["python3", GUI_SCRIPT])

    def show_action_dialog(self, alert):
        dialog = Gtk.MessageDialog(
            flags=0,
            message_type=Gtk.MessageType.WARNING,
            buttons=Gtk.ButtonsType.NONE,
            text=f"🐦‍⬛ Prey Intercepted: {alert['threat']}"
        )
        dialog.set_title("RavenWatch — Sentinel Alert")
        dialog.set_keep_above(True)
        dialog.format_secondary_text(
            f"Sentinel Action: {alert['action']}\n"
            f"Target Specimen: {alert['file']}\n"
            f"Intercepted At: {alert['time']}\n\n"
            "The specimen has been XOR-shrouded (0x5A) and caged inside The Rookery."
        )
        dialog.add_button("Dismiss", Gtk.ResponseType.CLOSE)
        btn_vault = dialog.add_button("Inspect in The Rookery", Gtk.ResponseType.ACCEPT)
        btn_vault.get_style_context().add_class("suggested-action")

        def on_response(dlg, response_id):
            dlg.destroy()
            if response_id == Gtk.ResponseType.ACCEPT:
                self.open_gui()

        dialog.connect("response", on_response)
        dialog.show_all()

    def send_threat_alert(self, alert):
        try:
            subprocess.Popen([
                "gdbus", "call", "--session",
                "--dest=org.freedesktop.Notifications",
                "--object-path=/org/freedesktop/Notifications",
                "--method=org.freedesktop.Notifications.Notify",
                "RavenWatch", "0", ICON_PATH,
                f"Prey Intercepted ({alert['threat']})",
                f"{alert['action']}: {alert['file']}",
                "[]", "{'urgency': <byte 2>}", "5000"
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass

        self.show_action_dialog(alert)

    def check_new_alerts(self):
        try:
            current_size = os.path.getsize(ALERTS_FILE)
            if current_size < self.last_offset:
                self.last_offset = 0

            if current_size > self.last_offset:
                with open(ALERTS_FILE, "r") as f:
                    f.seek(self.last_offset)
                    for line in f:
                        line = line.strip()
                        if line:
                            self.send_threat_alert(json.loads(line))
                    self.last_offset = f.tell()
        except Exception as e:
            print(f"Alert watcher error: {e}")
        return True

    def quit_app(self, *args):
        Gtk.main_quit()

if __name__ == "__main__":
    RavenWatchTray()
    Gtk.main()
