import json
import os
import time
from datetime import datetime
import psutil
from core.engine import RavenWatchEngine

HANDOFF_FILE = "/var/lib/ravenwatch/data/handoff_queue.jsonl"
WHITELIST_FILE = "/var/lib/ravenwatch/config.json"
RAVENWATCH_DIR = "/var/lib/ravenwatch/quarantine"
RAVENWATCH_ALERTS = os.path.join(RAVENWATCH_DIR, "alerts.jsonl")

_av_engine = None

def get_av_engine() -> RavenWatchEngine:
    global _av_engine
    if _av_engine is None:
        _av_engine = RavenWatchEngine()
    return _av_engine

def load_whitelist() -> dict:
    default = {
        "whitelisted_processes": [
            "steam", "steamwebhelper", "steamcmd", "pressure-vessel-wrap",
            "Unturned_Headless.x86_64", "Unturned.x86_64",
            "firefox", "firefox-bin", "chrome", "brave", "discord",
            "apt", "apt-get", "dpkg", "snapd", "flatpak", "dockerd", "containerd"
        ],
        "whitelisted_path_prefixes": [],
        "skip_watch_folders": ["Downloads"],
    }
    if os.path.isfile(WHITELIST_FILE):
        try:
            with open(WHITELIST_FILE, "r") as f:
                default.update(json.load(f))
        except Exception:
            pass
    return default

def is_process_whitelisted(proc_info: dict | None) -> bool:
    if not proc_info:
        return False
    wl = load_whitelist()
    wl_procs = {p.lower() for p in wl.get("whitelisted_processes", [])}
    name = (proc_info.get("name") or "").lower()
    exe_path = proc_info.get("exe_path") or ""
    return name in wl_procs or os.path.basename(exe_path).lower() in wl_procs

def find_process_by_ip(remote_ip: str) -> dict | None:
    if not remote_ip:
        return None
    for conn in psutil.net_connections(kind="inet"):
        if conn.raddr and conn.raddr.ip == remote_ip and conn.pid:
            try:
                proc = psutil.Process(conn.pid)
                return {"pid": conn.pid, "name": proc.name(), "exe_path": proc.exe()}
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    return None

def scan_with_ravenwatch(filepath: str, is_carved: bool = False) -> dict | None:
    if not filepath or not os.path.isfile(filepath):
        return None
    try:
        engine = get_av_engine()
        res = engine.scan_file(filepath, is_carved=is_carved)
        if res and res.get("threat"):
            threat_name = res["threat"]
            if res.get("auto_quarantine"):
                quarantined = engine.quarantine_file(filepath, threat_name)
                action_label = "Auto-Quarantined" if quarantined else "Protected Path (Alert Only)"
            else:
                action_label = "Flagged for Review (Medium Confidence)"
                if is_carved and os.path.exists(filepath):
                    os.remove(filepath)

            os.makedirs(RAVENWATCH_DIR, exist_ok=True)
            with open(RAVENWATCH_ALERTS, "a") as f:
                f.write(json.dumps({
                    "file": filepath,
                    "threat": threat_name,
                    "severity": res.get("severity", "Medium"),
                    "action": action_label,
                    "time": datetime.now().strftime("%H:%M:%S"),
                }) + "\n")
            return res
        elif is_carved and os.path.exists(filepath):
            os.remove(filepath)
    except Exception as e:
        print(f"[WARN] RavenWatch scan error ({filepath}): {e}", flush=True)
    return None

def trace_and_queue_for_av(remote_ip: str, reason: str, carved_file: str | None = None, proc_info: dict | None = None) -> dict:
    matched_proc = proc_info or find_process_by_ip(remote_ip)
    if is_process_whitelisted(matched_proc):
        if carved_file and os.path.isfile(carved_file):
            try:
                os.remove(carved_file)
            except OSError:
                pass
        return {"remote_ip": remote_ip, "reason": reason, "process": matched_proc, "av_verdict": "Whitelisted"}

    av_verdict = None
    if carved_file:
        av_verdict = scan_with_ravenwatch(carved_file, is_carved=True)

    if matched_proc and not av_verdict:
        exe_path = matched_proc.get("exe_path", "")
        if exe_path.startswith(("/home/", "/tmp/", "/var/tmp/", "/dev/shm/")):
            av_verdict = scan_with_ravenwatch(exe_path, is_carved=False)

    record = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "remote_ip": remote_ip,
        "reason": reason,
        "process": matched_proc,
        "av_verdict": av_verdict,
    }
    os.makedirs(os.path.dirname(HANDOFF_FILE), exist_ok=True)
    with open(HANDOFF_FILE, "a") as f:
        f.write(json.dumps(record) + "\n")
    return record
