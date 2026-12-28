import sys
sys.argv[0] = "org.ravenwatch.antivirus"
import os
import subprocess
import threading
import gi

gi.require_version("Gtk", "4.0")
from gi.repository import Gtk, Gdk, GLib, Gio
GLib.set_prgname("org.ravenwatch.antivirus")
GLib.set_application_name("RavenWatch Security Center")
import json
from core.engine import RavenWatchEngine
from core.integrity import set_immutability, is_core_locked, verify_audit_chain
from core.fim import build_fim_baseline, verify_fim_baseline
from updater import SignatureUpdater

RAVEN_CSS = b"""
window {
    background-color: #1b1d24;
    color: #d8dce6;
}
headerbar {
    background-color: #16181e;
    border-bottom: 1px solid #2b2f3c;
}
stackswitcher button, stackswitcher togglebutton {
    background-color: #2b303e;
    color: #ffffff;
    border: 1px solid #454d63;
    border-radius: 6px;
    padding: 6px 14px;
    font-weight: 700;
}
stackswitcher button label, stackswitcher togglebutton label {
    color: #ffffff;
}
stackswitcher button:checked, stackswitcher togglebutton:checked {
    background-color: #485678;
    color: #ffffff;
    border: 2px solid #7989b8;
}
stackswitcher button:checked label, stackswitcher togglebutton:checked label {
    color: #ffffff;
}
button {
    background-color: #323848;
    color: #ffffff;
    border: 1px solid #4d566e;
    border-radius: 6px;
    padding: 6px 12px;
    font-weight: 600;
}
button label {
    color: #ffffff;
}
button.suggested-action {
    background: #485678;
    color: #ffffff;
    border: 1px solid #6476a3;
    font-weight: 600;
}
button.suggested-action label {
    color: #ffffff;
}
button.destructive-action {
    background: #6e353b;
    color: #ffffff;
    border: 1px solid #8f474f;
    font-weight: 600;
}
button.destructive-action label {
    color: #ffffff;
}
progressbar trough {
    background-color: #232630;
    min-height: 8px;
    border-radius: 4px;
}
progressbar progress {
    background-color: #6c7eb0;
    border-radius: 4px;
}
list, listbox {
    background-color: #21242d;
    border: 1px solid #2e323f;
    border-radius: 8px;
}
.title-3 {
    color: #cfd6e6;
    font-weight: 600;
}
"""

class RavenWatchWindow(Gtk.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="RavenWatch")
        self.set_default_size(800, 540)
        self.set_icon_name("security-high")
        self.apply_raven_theme()

        self.engine = RavenWatchEngine()
        self.updater = SignatureUpdater()
        self.detected_threats = []
        self.last_vault_count = len(self.engine.get_quarantined_items())

        main_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        main_box.set_margin_top(18)
        main_box.set_margin_bottom(18)
        main_box.set_margin_start(18)
        main_box.set_margin_end(18)
        self.set_child(main_box)

        header_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        self.status_label = Gtk.Label(label=self.get_shield_status_text())
        self.status_label.add_css_class("title-3")
        header_box.append(self.status_label)

        self.btn_guide = Gtk.Button(label="? Guide")
        self.btn_guide.connect("clicked", lambda b: self.show_welcome_tour(force=True))
        header_box.append(self.btn_guide)

        self.btn_update = Gtk.Button(label="↻ Summon Fresh Lore (Update)")
        self.btn_update.set_halign(Gtk.Align.END)
        self.btn_update.set_hexpand(True)
        self.btn_update.connect("clicked", self.on_update_signatures)
        header_box.append(self.btn_update)
        main_box.append(header_box)

        stack = Gtk.Stack()
        stack.set_transition_type(Gtk.StackTransitionType.SLIDE_LEFT_RIGHT)
        switcher = Gtk.StackSwitcher()
        switcher.set_stack(stack)
        main_box.append(switcher)
        main_box.append(stack)

        # TAB 1: THE WATCH (SCANNER)
        scan_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        scan_box.set_margin_top(20)

        btn_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.btn_quick = Gtk.Button(label="▸ Patrol Nest (Home Folder)")
        self.btn_quick.add_css_class("suggested-action")
        self.btn_quick.connect("clicked", self.on_quick_scan)

        self.btn_custom = Gtk.Button(label="◎ Scout Realm...")
        self.btn_custom.connect("clicked", self.on_custom_scan)

        self.btn_stop = Gtk.Button(label="Stop Scan")
        self.btn_stop.add_css_class("destructive-action")
        self.btn_stop.set_sensitive(False)
        self.btn_stop.connect("clicked", self.on_stop_scan)

        btn_row.append(self.btn_quick)
        btn_row.append(self.btn_custom)
        btn_row.append(self.btn_stop)
        scan_box.append(btn_row)

        self.progress_bar = Gtk.ProgressBar()
        scan_box.append(self.progress_bar)

        self.current_file_label = Gtk.Label(
            label="Perched & Watching: Kernel sentinel is passively guarding file writes & executions."
        )
        self.current_file_label.set_xalign(0)
        self.current_file_label.set_ellipsize(3)
        scan_box.append(self.current_file_label)

        stack.add_titled(scan_box, "scanner", "The Watch")

        # TAB 2: CAUGHT PREY (THREATS)
        threats_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        threats_box.set_margin_top(10)

        self.threats_list = Gtk.ListBox()
        self.threats_list.set_selection_mode(Gtk.SelectionMode.NONE)
        scroll_threats = Gtk.ScrolledWindow()
        scroll_threats.set_vexpand(True)
        scroll_threats.set_child(self.threats_list)
        threats_box.append(scroll_threats)

        self.btn_quarantine_all = Gtk.Button(label="■ Cage All Caught Prey")
        self.btn_quarantine_all.add_css_class("destructive-action")
        self.btn_quarantine_all.connect("clicked", self.on_quarantine_all)
        threats_box.append(self.btn_quarantine_all)

        stack.add_titled(threats_box, "threats", "Caught Prey (0)")

        # TAB 3: THE ROOKERY (QUARANTINE VAULT)
        vault_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        vault_box.set_margin_top(10)

        self.vault_list = Gtk.ListBox()
        self.vault_list.set_selection_mode(Gtk.SelectionMode.NONE)
        scroll_vault = Gtk.ScrolledWindow()
        scroll_vault.set_vexpand(True)
        scroll_vault.set_child(self.vault_list)
        vault_box.append(scroll_vault)

        stack.add_titled(vault_box, "vault", "The Rookery (Vault)")

        # TAB 4: THE PERCH (NETWORK IPS & ACTIVE BANS)
        ips_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        ips_box.set_margin_top(10)

        ips_hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        ips_lbl = Gtk.Label(label="Active Network Bans & Recent IPS Detections")
        ips_lbl.add_css_class("title-3")
        ips_lbl.set_xalign(0)
        ips_lbl.set_hexpand(True)

        btn_refresh_ips = Gtk.Button(label="↻ Refresh Shield")
        btn_refresh_ips.connect("clicked", lambda b: self.refresh_ips_ui())
        ips_hdr.append(ips_lbl)
        ips_hdr.append(btn_refresh_ips)
        ips_box.append(ips_hdr)

        self.ips_list = Gtk.ListBox()
        self.ips_list.set_selection_mode(Gtk.SelectionMode.NONE)
        scroll_ips = Gtk.ScrolledWindow()
        scroll_ips.set_vexpand(True)
        scroll_ips.set_child(self.ips_list)
        ips_box.append(scroll_ips)

        stack.add_titled(ips_box, "network", "The Perch (Network IPS)")

        # TAB 5: SANCTUARY POLICY (AV & EXCLUSION CONFIGURATION)
        cfg_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        cfg_box.set_margin_top(12)

        cfg_title = Gtk.Label(label="Antivirus Engine & Quarantine Policy")
        cfg_title.add_css_class("title-3")
        cfg_title.set_xalign(0)
        cfg_box.append(cfg_title)

        row_clam = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        lbl_clam = Gtk.Label(label="Auto-Quarantine High-Confidence ClamAV Detections")
        lbl_clam.set_xalign(0)
        lbl_clam.set_hexpand(True)
        self.sw_clam = Gtk.Switch()
        row_clam.append(lbl_clam)
        row_clam.append(self.sw_clam)
        cfg_box.append(row_clam)

        row_yara = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        lbl_yara = Gtk.Label(label="YARA Auto-Quarantine Severity Threshold")
        lbl_yara.set_xalign(0)
        lbl_yara.set_hexpand(True)
        self.yara_sev_combo = Gtk.ComboBoxText()
        self.yara_sev_combo.append_text("Critical Only (Zero False Positives)")
        self.yara_sev_combo.append_text("Critical & High")
        row_yara.append(lbl_yara)
        row_yara.append(self.yara_sev_combo)
        cfg_box.append(row_yara)

        row_size = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        lbl_size = Gtk.Label(label="Maximum File Scan Size Cap (MB)")
        lbl_size.set_xalign(0)
        lbl_size.set_hexpand(True)
        self.spin_max_mb = Gtk.SpinButton.new_with_range(10, 2048, 10)
        row_size.append(lbl_size)
        row_size.append(self.spin_max_mb)
        cfg_box.append(row_size)

        # Row 4: Kernel Anti-Tamper Immutability Switch
        row_tamper = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        lbl_tamper = Gtk.Label(label="Kernel Anti-Tamper Protection (chattr +i on Core & Policy)")
        lbl_tamper.set_xalign(0)
        lbl_tamper.set_hexpand(True)
        self.sw_tamper = Gtk.Switch()
        self.sw_tamper.set_active(is_core_locked())
        self.sw_tamper.connect("state-set", self.on_toggle_immutability)
        row_tamper.append(lbl_tamper)
        row_tamper.append(self.sw_tamper)
        cfg_box.append(row_tamper)

        # Audit Chain Verification Button
        btn_verify_log = Gtk.Button(label="🔐 Verify SHA-256 Tamper-Evident Audit Chain")
        btn_verify_log.connect("clicked", self.on_verify_audit_chain)
        cfg_box.append(btn_verify_log)

        # FIM Baseline Controls
        fim_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        btn_fim_audit = Gtk.Button(label="🛡 Audit FIM Baseline")
        btn_fim_audit.connect("clicked", self.on_audit_fim)
        btn_fim_reinit = Gtk.Button(label="↻ Re-Snapshot FIM Baseline")
        btn_fim_reinit.connect("clicked", self.on_reinit_fim)
        fim_row.append(btn_fim_audit)
        fim_row.append(btn_fim_reinit)
        cfg_box.append(fim_row)

        excl_hdr = Gtk.Label(label="Excluded Directories & Paths (Never Quarantined):")
        excl_hdr.add_css_class("title-3")
        excl_hdr.set_xalign(0)
        cfg_box.append(excl_hdr)

        excl_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.excl_entry = Gtk.Entry()
        self.excl_entry.set_placeholder_text("/path/to/exclude (e.g., /srv/games or /home/user/VMs)...")
        self.excl_entry.set_hexpand(True)
        btn_add_excl = Gtk.Button(label="+ Exclude Path")
        btn_add_excl.connect("clicked", self.on_add_excluded_path)
        excl_bar.append(self.excl_entry)
        excl_bar.append(btn_add_excl)
        cfg_box.append(excl_bar)

        self.excl_list = Gtk.ListBox()
        self.excl_list.set_selection_mode(Gtk.SelectionMode.NONE)
        scroll_excl = Gtk.ScrolledWindow()
        scroll_excl.set_vexpand(True)
        scroll_excl.set_child(self.excl_list)
        cfg_box.append(scroll_excl)

        btn_save_cfg = Gtk.Button(label="✔ Save & Apply")
        btn_save_cfg.add_css_class("suggested-action")
        btn_save_cfg.connect("clicked", self.on_save_policy_settings)
        cfg_box.append(btn_save_cfg)

        stack.add_titled(cfg_box, "settings", "Sanctuary Policy")
        self.stack = stack
        self.refresh_vault_ui()
        self.refresh_ips_ui()
        self.load_policy_ui()


        GLib.timeout_add_seconds(2, self.sync_background_state)
        GLib.idle_add(self.show_welcome_tour, False)

    def show_welcome_tour(self, force: bool = False):
        cfg = self._read_config()
        if not force and cfg.get("welcome_tour_completed", False):
            return False

        dialog = Gtk.Window(title="Welcome to RavenWatch v1.0.0", transient_for=self, modal=True)
        dialog.set_default_size(560, 420)

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.set_margin_top(20)
        box.set_margin_bottom(20)
        box.set_margin_start(22)
        box.set_margin_end(22)
        dialog.set_child(box)

        title = Gtk.Label(label="Welcome to RavenWatch — Linux Security Suite")
        title.add_css_class("title-3")
        title.set_xalign(0)
        box.append(title)

        intro = Gtk.Label(
            label="Your background sentinel is already active—protecting execution, files, and network traffic with zero cloud telemetry."
        )
        intro.set_wrap(True)
        intro.set_xalign(0)
        box.append(intro)

        guide_items = [
            "• The Watch: Run on-demand malware & offline heuristic patrols across folders.",
            "• Caught Prey: Review threats spotted during manual scans before caging them.",
            "• The Rookery (Vault): Inspect, restore & whitelist, or permanently purge quarantined files.",
            "• The Perch (Network IPS): Manage Suricata/nftables IP bans and trusted applications.",
            "• Sanctuary Policy: Tune quarantine thresholds, FIM baselines, and kernel anti-tamper locks."
        ]
        for line in guide_items:
            lbl = Gtk.Label(label=line)
            lbl.set_wrap(True)
            lbl.set_xalign(0)
            box.append(lbl)

        chk_dont_show = Gtk.CheckButton(label="Do not show this welcome tour again")
        chk_dont_show.set_active(True)
        box.append(chk_dont_show)

        btn_done = Gtk.Button(label="✔ Start Using RavenWatch")
        btn_done.add_css_class("suggested-action")
        def on_close_tour(_btn):
            if chk_dont_show.get_active():
                c = self._read_config()
                c["welcome_tour_completed"] = True
                self._write_config(c)
            dialog.destroy()

        btn_done.connect("clicked", on_close_tour)
        box.append(btn_done)
        dialog.present()
        return False

    def apply_raven_theme(self):
        provider = Gtk.CssProvider()
        provider.load_from_data(RAVEN_CSS)
        Gtk.StyleContext.add_provider_for_display(
            Gdk.Display.get_default(),
            provider,
            Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )

    def is_guard_running(self):
        res = subprocess.run(["pgrep", "-x", "realtime_guard"], capture_output=True)
        return res.returncode == 0

    def get_shield_status_text(self):
        if self.is_guard_running():
            return "● RavenWatch Sentinel: PERCHED & VIGILANT"
        return "▲ RavenWatch Sentinel: Resting (Manual Patrol Only)"

    def sync_background_state(self):
        items = self.engine.get_quarantined_items()
        if len(items) != self.last_vault_count:
            self.last_vault_count = len(items)
            self.refresh_vault_ui()
        return True

    def on_update_signatures(self, button):
        self.btn_update.set_sensitive(False)
        self.btn_quick.set_sensitive(False)
        threading.Thread(target=self._run_updates, daemon=True).start()

    def _run_updates(self):
        def set_status(msg):
            GLib.idle_add(self.status_label.set_text, msg)

        yara_ok, yara_msg = self.updater.update_yara_rules(set_status)
        clam_ok, clam_msg = self.updater.update_clamav_db(set_status)
        self.engine.reload_signatures()
        GLib.idle_add(self._on_updates_finished, yara_msg, clam_msg)

    def _on_updates_finished(self, yara_msg, clam_msg):
        self.btn_update.set_sensitive(True)
        self.btn_quick.set_sensitive(True)
        self.status_label.set_text(f"✦ {yara_msg} | {clam_msg}")

    def start_scan(self, target_dir):
        self.detected_threats.clear()
        self.clear_listbox(self.threats_list)
        self.update_threat_tab_title()

        self.btn_quick.set_sensitive(False)
        self.btn_custom.set_sensitive(False)
        self.btn_stop.set_sensitive(True)
        self.status_label.set_text(f"▸ Scouting Realm: {target_dir}")

        thread = threading.Thread(
            target=self.engine.scan_directory,
            args=(target_dir, self.on_scan_progress, self.on_threat_found, self.on_scan_done),
            daemon=True
        )
        thread.start()

    def on_quick_scan(self, button):
        import pwd
        target = os.path.expanduser("~")
        pk_uid = os.environ.get("PKEXEC_UID") or os.environ.get("SUDO_UID")
        if pk_uid and pk_uid.isdigit():
            try:
                target = pwd.getpwuid(int(pk_uid)).pw_dir
            except KeyError:
                pass
        self.start_scan(target)

    def on_custom_scan(self, button):
        dialog = Gtk.FileDialog(title="Select Realm to Scout")
        dialog.select_folder(self, None, self.on_folder_selected)

    def on_folder_selected(self, dialog, result):
        try:
            folder = dialog.select_folder_finish(result)
            if folder:
                self.start_scan(folder.get_path())
        except Exception:
            pass

    def on_stop_scan(self, button):
        self.engine.stop_requested = True
        self.current_file_label.set_text("Recalling Raven from patrol...")

    def on_scan_progress(self, filepath, count):
        GLib.idle_add(self._ui_progress, filepath, count)

    def _ui_progress(self, filepath, count):
        self.progress_bar.pulse()
        self.current_file_label.set_text(f"Scouted {count} scrolls | Inspecting: {filepath}")

    def on_threat_found(self, threat_info):
        GLib.idle_add(self._ui_threat_found, threat_info)

    def _ui_threat_found(self, threat_info):
        self.detected_threats.append(threat_info)
        self.update_threat_tab_title()

        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        row.set_margin_top(6)
        row.set_margin_bottom(6)
        lbl = Gtk.Label(label=f"[{threat_info['severity']}] {threat_info['threat']} -> {threat_info['path']}")
        lbl.set_xalign(0)
        lbl.set_hexpand(True)
        lbl.set_selectable(True)
        lbl.set_wrap(True)
        row.append(lbl)
        self.threats_list.append(row)

    def on_scan_done(self, count, stopped):
        GLib.idle_add(self._ui_scan_done, count, stopped)

    def _ui_scan_done(self, count, stopped):
        self.btn_quick.set_sensitive(True)
        self.btn_custom.set_sensitive(True)
        self.btn_stop.set_sensitive(False)
        self.progress_bar.set_fraction(1.0 if not stopped else 0.0)

        state = "Patrol Recalled" if stopped else "Patrol Complete"
        self.status_label.set_text(f"● {state}: {count} files inspected, {len(self.detected_threats)} threats spotted.")
        self.current_file_label.set_text(
            "Perched & Watching: Kernel sentinel is passively guarding file writes & executions."
        )

    def on_quarantine_all(self, button):
        for threat in self.detected_threats:
            self.engine.quarantine_file(threat["path"], threat["threat"])
        self.detected_threats.clear()
        self.clear_listbox(self.threats_list)
        self.update_threat_tab_title()
        self.refresh_vault_ui()
        self.status_label.set_text("■ All caught prey locked inside The Rookery.")

    def refresh_vault_ui(self):
        self.clear_listbox(self.vault_list)
        items = self.engine.get_quarantined_items()
        self.last_vault_count = len(items)

        if items:
            header_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
            header_row.set_margin_top(4)
            header_row.set_margin_bottom(8)

            hdr_lbl = Gtk.Label(label=f"Quarantined Specimens: {len(items)}")
            hdr_lbl.set_xalign(0)
            hdr_lbl.set_hexpand(True)

            btn_purge = Gtk.Button(label="Purge Vault")
            btn_purge.add_css_class("destructive-action")
            btn_purge.connect("clicked", self.on_purge_clicked)

            header_row.append(hdr_lbl)
            header_row.append(btn_purge)
            self.vault_list.append(header_row)

        for q_filename, meta in items.items():
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
            row.set_margin_top(6)
            row.set_margin_bottom(6)

            lbl = Gtk.Label(label=f"■ {meta['threat']} | Origin: {meta['original_path']} ({meta['date']})")
            lbl.set_xalign(0)
            lbl.set_hexpand(True)

            btn_restore = Gtk.Button(label="Release")
            btn_restore.connect("clicked", self.on_restore_clicked, q_filename)

            btn_delete = Gtk.Button(label="Delete")
            btn_delete.add_css_class("destructive-action")
            btn_delete.connect("clicked", self.on_delete_clicked, q_filename)

            row.append(lbl)
            row.append(btn_restore)
            row.append(btn_delete)
            self.vault_list.append(row)

    def _confirm_vault_action(self, heading: str, body: str, confirm_label: str, callback):
        dialog = Gtk.AlertDialog()
        dialog.set_message(heading)
        dialog.set_detail(body)
        dialog.set_buttons(["Cancel", confirm_label])
        dialog.set_cancel_button(0)
        dialog.set_default_button(0)

        def on_choice(dlg, res):
            try:
                if dlg.choose_finish(res) == 1:
                    callback()
            except Exception:
                pass

        dialog.choose(self, None, on_choice)

    def on_delete_clicked(self, button, q_filename):
        def do_delete():
            button.set_sensitive(False)
            self.status_label.set_text("✦ Permanently deleting specimen...")
            if self.engine.delete_file(q_filename):
                self.refresh_vault_ui()
                self.status_label.set_text("✦ Specimen permanently deleted from The Rookery.")
            else:
                button.set_sensitive(True)
                self.status_label.set_text("✦ Delete cancelled or failed.")

        self._confirm_vault_action(
            "Delete quarantined file permanently?",
            "This cannot be undone. The quarantined copy will be erased from disk.",
            "Delete",
            do_delete,
        )

    def on_purge_clicked(self, button):
        def do_purge():
            button.set_sensitive(False)
            self.status_label.set_text("✦ Purging all specimens from The Rookery...")
            if self.engine.purge_vault():
                self.refresh_vault_ui()
                self.status_label.set_text("✦ The Rookery has been purged.")
            else:
                button.set_sensitive(True)
                self.status_label.set_text("✦ Purge cancelled or failed.")

        self._confirm_vault_action(
            "Purge all quarantined files?",
            "This permanently deletes every file currently held in The Rookery.",
            "Purge All",
            do_purge,
        )

    def on_restore_clicked(self, button, q_filename):
        import threading
        button.set_sensitive(False)
        self.status_label.set_text("✦ Releasing specimen from The Rookery...")

        def worker():
            try:
                ok = self.engine.restore_file(q_filename, whitelist_path=True)
                GLib.idle_add(self._on_restore_done, button, ok, None)
            except Exception as e:
                GLib.idle_add(self._on_restore_done, button, False, str(e))

        threading.Thread(target=worker, daemon=True).start()

    def _on_restore_done(self, button, ok, err):
        button.set_sensitive(True)
        if ok:
            self.refresh_vault_ui()
            self.status_label.set_text("✦ Specimen released from The Rookery.")
        else:
            msg = f"✦ Release failed: {err}" if err else "✦ Release cancelled or failed."
            self.status_label.set_text(msg)

    def update_threat_tab_title(self):
        page = self.stack.get_page(self.stack.get_child_by_name("threats"))
        page.set_title(f"Caught Prey ({len(self.detected_threats)})")


    def refresh_ips_ui(self):
        if not hasattr(self, "ips_list"):
            return
        self.clear_listbox(self.ips_list)

        # Show active nftables banned IPs with Unban button
        nft_res = subprocess.run(
            ["nft", "list", "set", "inet", "ravenwatch", "blacklist_v4"],
            capture_output=True, text=True
        )
        banned_ips = []
        for line in nft_res.stdout.splitlines():
            line = line.strip()
            if "timeout" in line and not line.startswith("flags"):
                for token in line.rstrip(",").split(","):
                    parts = token.strip().split()
                    if parts:
                        banned_ips.append((parts[0], " ".join(parts[1:])))

        if banned_ips:
            hdr = Gtk.Label(label=f"● Active Firewall Blocks ({len(banned_ips)} IPs contained)")
            hdr.set_xalign(0)
            hdr.set_margin_top(4)
            hdr.set_margin_bottom(4)
            self.ips_list.append(hdr)

            for ip_addr, meta_txt in banned_ips[:50]:
                row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
                row.set_margin_top(4)
                row.set_margin_bottom(4)
                lbl = Gtk.Label(label=f"⛔ {ip_addr}  ({meta_txt})")
                lbl.set_xalign(0)
                lbl.set_hexpand(True)
                btn_unban = Gtk.Button(label="Unban")
                btn_unban.connect("clicked", self.on_unban_ip, ip_addr)
                row.append(lbl)
                row.append(btn_unban)
                self.ips_list.append(row)

        # Show recent unified alerts from alerts.jsonl
        alerts_file = "/var/lib/ravenwatch/data/alerts.jsonl"
        if os.path.isfile(alerts_file):
            with open(alerts_file, "r") as f:
                recent = f.readlines()[-30:]
            if recent:
                ahdr = Gtk.Label(label="● Recent Sentinel Alerts")
                ahdr.set_xalign(0)
                ahdr.set_margin_top(8)
                ahdr.set_margin_bottom(4)
                self.ips_list.append(ahdr)
                for line in reversed(recent):
                    try:
                        d = json.loads(line)
                        albl = Gtk.Label(
                            label=f"[{d.get('timestamp')}] {d.get('ip')} | {d.get('process')} -> {d.get('signature')}"
                        )
                        albl.set_xalign(0)
                        albl.set_ellipsize(3)
                        self.ips_list.append(albl)
                    except Exception:
                        pass

    def on_unban_ip(self, button, ip_addr):
        subprocess.run(
            ["nft", "delete", "element", "inet", "ravenwatch", "blacklist_v4", f"{{ {ip_addr} }}"],
            check=False
        )
        self.refresh_ips_ui()
        self.status_label.set_text(f"✦ Unbanned {ip_addr} from firewall blacklist.")

    def _read_config(self) -> dict:
        cfg_path = "/var/lib/ravenwatch/config.json"
        if os.path.isfile(cfg_path):
            with open(cfg_path, "r") as f:
                return json.load(f)
        return {}

    def _write_config(self, cfg: dict):
        cfg_path = "/var/lib/ravenwatch/config.json"
        was_locked = is_core_locked()
        if was_locked:
            set_immutability(False, [cfg_path])
        with open(cfg_path, "w") as f:
            json.dump(cfg, f, indent=4)
        if was_locked:
            set_immutability(True, [cfg_path])
        self.engine.reload_signatures()

    def on_toggle_immutability(self, switch, state):
        ok, errs = set_immutability(bool(state))
        if ok:
            mode = "LOCKED (Immutable)" if state else "UNLOCKED (Writable)"
            self.status_label.set_text(f"🔐 Anti-Tamper Core Status: {mode}")
        else:
            self.status_label.set_text(f"▲ Anti-Tamper error: {errs[0]}")
        return False

    def on_audit_fim(self, button):
        res = verify_fim_baseline(auto_init=True)
        if res["status"] == "clean":
            self.status_label.set_text(f"✔ FIM Verified: All {res['baseline_count']} critical files match SHA-256 baseline.")
        elif res["status"] == "initialized":
            self.status_label.set_text(f"✦ FIM Initialized: Snapshotted {res['baseline_count']} critical files.")
        else:
            m, a, d = len(res["modified"]), len(res["added"]), len(res["deleted"])
            self.status_label.set_text(f"⛔ FIM Drift Detected: {m} modified, {a} added, {d} deleted!")

    def on_reinit_fim(self, button):
        count = build_fim_baseline()
        self.status_label.set_text(f"✔ FIM Baseline Updated: {count} files hashed and sealed.")

    def on_verify_audit_chain(self, button):
        ok, count, msg = verify_audit_chain()
        prefix = "✔" if ok else "⛔ ALERT:"
        self.status_label.set_text(f"{prefix} {msg}")

    def load_policy_ui(self):
        if not hasattr(self, "sw_clam"):
            return
        cfg = self._read_config()
        self.sw_clam.set_active(bool(cfg.get("auto_quarantine_clamav", True)))
        sevs = cfg.get("auto_quarantine_yara_severities", ["Critical"])
        self.yara_sev_combo.set_active(1 if "High" in sevs else 0)
        self.spin_max_mb.set_value(float(cfg.get("max_yara_scan_mb", 100)))

        self.clear_listbox(self.excl_list)
        for prefix in cfg.get("excluded_prefixes", []):
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            row.set_margin_top(3)
            row.set_margin_bottom(3)
            lbl = Gtk.Label(label=f"📁 {prefix}")
            lbl.set_xalign(0)
            lbl.set_hexpand(True)
            btn_rm = Gtk.Button(label="Remove")
            btn_rm.connect("clicked", self.on_remove_excluded_path, prefix)
            row.append(lbl)
            row.append(btn_rm)
            self.excl_list.append(row)

    def on_add_excluded_path(self, button):
        path_str = self.excl_entry.get_text().strip()
        if not path_str:
            return
        cfg = self._read_config()
        excl = cfg.get("excluded_prefixes", [])
        if path_str not in excl:
            excl.append(path_str)
            cfg["excluded_prefixes"] = sorted(excl)
            self._write_config(cfg)
        self.excl_entry.set_text("")
        self.load_policy_ui()
        self.status_label.set_text(f"✦ Excluded '{path_str}' from quarantine.")

    def on_remove_excluded_path(self, button, path_str):
        cfg = self._read_config()
        cfg["excluded_prefixes"] = [p for p in cfg.get("excluded_prefixes", []) if p != path_str]
        self._write_config(cfg)
        self.load_policy_ui()
        self.status_label.set_text(f"✦ Removed '{path_str}' from exclusions.")

    def on_save_policy_settings(self, button):
        cfg = self._read_config()
        cfg["auto_quarantine_clamav"] = self.sw_clam.get_active()
        cfg["auto_quarantine_yara_severities"] = (
            ["Critical", "High"] if self.yara_sev_combo.get_active() == 1 else ["Critical"]
        )
        cfg["max_yara_scan_mb"] = int(self.spin_max_mb.get_value())
        self._write_config(cfg)
        self.status_label.set_text("✔ Enterprise Antivirus & IPS policy saved and active.")

    def clear_listbox(self, listbox):
        while True:
            row = listbox.get_row_at_index(0)
            if row is None:
                break
            listbox.remove(row)

class RavenWatchApp(Gtk.Application):
    def __init__(self):
        super().__init__(
            application_id="org.ravenwatch.antivirus",
            flags=Gio.ApplicationFlags.FLAGS_NONE
        )

    def do_activate(self):
        win = self.props.active_window
        if win is None:
            win = RavenWatchWindow(self)
        else:
            win.refresh_vault_ui()
        win.present()

if __name__ == "__main__":
    app = RavenWatchApp()
    app.run(None)
