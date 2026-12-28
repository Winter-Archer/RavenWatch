import json
import os
import pwd
import subprocess
import time
import threading
from concurrent.futures import ThreadPoolExecutor
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from core.firewall import block_ip
from core.attribution import (
    trace_and_queue_for_av,
    scan_with_ravenwatch,
    find_process_by_ip,
    is_process_whitelisted,
    load_whitelist,
)
from core.threat_intel import sync_feeds
from core.integrity import append_chained_alert, set_immutability
from core.fim import fim_monitor_loop
from updater import SignatureUpdater

EVE_LOG = "/var/log/suricata/eve.json"
FILESTORE_DIR = "/var/log/suricata/filestore"
ALERTS_LOG = "/var/lib/ravenwatch/data/alerts.jsonl"

SCAN_POOL = ThreadPoolExecutor(max_workers=2, thread_name_prefix="ng-scan")

def get_watch_targets() -> list[tuple[str, bool]]:
    wl = load_whitelist()
    skip = set(wl.get("skip_watch_folders", []))
    targets = [
        ("/etc/systemd/system", False),
        ("/etc/cron.d", False),
        ("/tmp", False),
        ("/dev/shm", False),
    ]
    for pw in pwd.getpwall():
        if 1000 <= pw.pw_uid < 60000 and os.path.isdir(pw.pw_dir):
            for sub in ("Downloads", "Desktop"):
                if sub not in skip:
                    p = os.path.join(pw.pw_dir, sub)
                    if os.path.isdir(p):
                        targets.append((p, True))
            for persist_sub in (".ssh", ".config/autostart", ".config/systemd/user"):
                p = os.path.join(pw.pw_dir, persist_sub)
                if os.path.isdir(p):
                    targets.append((p, True))
    return [(d, rec) for d, rec in targets if os.path.isdir(d)]

def log_alert(ip: str, severity: int, signature: str, proc_info: dict | None, staged: dict | str | None = None):
    verdict = staged.get("threat") or "Clean" if isinstance(staged, dict) else staged
    entry = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "ip": ip,
        "severity": severity,
        "signature": signature,
        "process": proc_info["name"] if proc_info else "External / Unknown",
        "staged_for_av": verdict,
    }
    append_chained_alert(entry)

class SecurityWatchHandler(FileSystemEventHandler):
    def _enqueue(self, path: str):
        if not path or os.path.isdir(path) or os.path.islink(path):
            return
        base = os.path.basename(path)
        if base.endswith((".crdownload", ".part", ".tmp", ".swp")):
            return
        if os.path.dirname(path) == "/tmp" and base.startswith("runc-process") and base[12:].isdigit():
            return
        SCAN_POOL.submit(self._worker, path, base)

    def _worker(self, path: str, base: str):
        res = scan_with_ravenwatch(path, is_carved=False)
        if res and res.get("threat"):
            log_alert("Local Disk", 1, f"AV Caught ({res['threat']}): {base}", {"name": "fs-guard"}, res)

    def on_closed(self, event):
        if not event.is_directory:
            self._enqueue(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self._enqueue(event.dest_path)

def start_folder_watcher():
    observer = Observer()
    handler = SecurityWatchHandler()
    targets = get_watch_targets()
    for d, rec in targets:
        try:
            observer.schedule(handler, d, recursive=rec)
        except PermissionError:
            pass
    observer.start()
    print(f"[INFO] Active filesystem watch targets: {len(targets)}", flush=True)

def handle_suricata_alert(target: str, severity: int, sig: str):
    proc_info = find_process_by_ip(target)
    if is_process_whitelisted(proc_info):
        return
    if block_ip(target, timeout="24h"):
        handoff = trace_and_queue_for_av(target, sig, proc_info=proc_info)
        log_alert(target, severity, sig, handoff.get("process"), handoff.get("av_verdict"))

def handle_carved_file(src_ip: str, fname: str, carved_path: str):
    proc_info = find_process_by_ip(src_ip)
    if is_process_whitelisted(proc_info):
        if os.path.isfile(carved_path):
            try:
                os.remove(carved_path)
            except OSError:
                pass
        return
    handoff = trace_and_queue_for_av(src_ip, f"Carved file: {fname}", carved_file=carved_path, proc_info=proc_info)
    log_alert(src_ip, 2, f"File Extracted: {fname}", handoff.get("process"), handoff.get("av_verdict"))

def tail_suricata():
    while not os.path.exists(EVE_LOG):
        time.sleep(1)

    f = open(EVE_LOG, "r")
    f.seek(0, os.SEEK_END)
    cur_inode = os.fstat(f.fileno()).st_ino

    while True:
        line = f.readline()
        if not line:
            try:
                if os.stat(EVE_LOG).st_ino != cur_inode:
                    f.close()
                    f = open(EVE_LOG, "r")
                    cur_inode = os.fstat(f.fileno()).st_ino
                    print("[INFO] Reopened rotated Suricata eve.json", flush=True)
            except FileNotFoundError:
                pass
            time.sleep(0.1)
            continue

        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue

        etype = event.get("event_type")
        if etype == "alert":
            alert = event.get("alert", {})
            severity = alert.get("severity", 3)
            sig = alert.get("signature", "Network Anomaly")
            src_ip = event.get("src_ip", "")
            dst_ip = event.get("dest_ip", "")
            if severity <= 2:
                target = src_ip if not src_ip.startswith(("192.168.", "10.", "127.")) else dst_ip
                if target:
                    SCAN_POOL.submit(handle_suricata_alert, target, severity, sig)
        elif etype == "fileinfo":
            finfo = event.get("fileinfo", {})
            if finfo.get("stored") and finfo.get("state") == "CLOSED":
                sha256 = finfo.get("sha256", "")
                fname = finfo.get("filename", "extracted.bin")
                if len(sha256) >= 2:
                    carved_path = os.path.join(FILESTORE_DIR, sha256[:2], sha256)
                    src_ip = event.get("src_ip", "unknown")
                    SCAN_POOL.submit(handle_carved_file, src_ip, fname, carved_path)

def supervise_realtime_guard():
    guard_bin = "/opt/ravenwatch/realtime_guard"
    while True:
        if os.path.isfile(guard_bin) and os.access(guard_bin, os.X_OK):
            proc = subprocess.Popen([guard_bin])
            proc.wait()
        time.sleep(3)

def session_definition_check():
    """Runs once per boot/session to ensure latest YARA and ClamAV definitions."""
    stamp_dir = "/run/ravenwatch"
    stamp_file = os.path.join(stamp_dir, "defs_checked.stamp")
    try:
        os.makedirs(stamp_dir, exist_ok=True)
        if os.path.exists(stamp_file):
            return
        time.sleep(15)  # Allow network & clamd to settle after boot
        updater = SignatureUpdater()
        y_ok, y_msg = updater.update_yara_rules()
        c_ok, c_msg = updater.update_clamav_db()
        print(f"[INFO] Session definition check -> YARA: {y_msg} | ClamAV: {c_msg}", flush=True)
        if y_ok or c_ok:
            try:
                import core.attribution as attr
                if hasattr(attr, "_ENGINE") and attr._ENGINE is not None:
                    attr._ENGINE.reload_signatures()
            except Exception:
                pass
        with open(stamp_file, "w") as sf:
            sf.write(time.strftime("%Y-%m-%d %H:%M:%S\n"))
    except Exception as exc:
        print(f"[WARN] Session definition check error: {exc}", flush=True)

if __name__ == "__main__":
    set_immutability(True)
    threading.Thread(target=sync_feeds, daemon=True).start()
    threading.Thread(target=session_definition_check, daemon=True).start()
    threading.Thread(target=supervise_realtime_guard, daemon=True).start()
    threading.Thread(target=fim_monitor_loop, daemon=True).start()
    start_folder_watcher()
    print("RavenWatch Unified IPS + Persistence Guard active...", flush=True)
    tail_suricata()
