import hashlib
import json
import os
import pwd
import time
from core.integrity import append_chained_alert

FIM_BASELINE_FILE = "/var/lib/ravenwatch/data/fim_baseline.json"

DEFAULT_FIM_DIRS = [
    "/etc/systemd/system",
    "/etc/cron.d",
    "/usr/local/bin",
    "/usr/local/sbin",
]

def get_fim_targets() -> list[str]:
    targets = [d for d in DEFAULT_FIM_DIRS if os.path.isdir(d)]
    for pw in pwd.getpwall():
        if 1000 <= pw.pw_uid < 60000 and os.path.isdir(pw.pw_dir):
            for sub in (".ssh", ".config/autostart", ".config/systemd/user"):
                p = os.path.join(pw.pw_dir, sub)
                if os.path.isdir(p):
                    targets.append(p)
    return targets

def _sha256_file(filepath: str) -> str | None:
    try:
        if os.path.islink(filepath) or not os.path.isfile(filepath):
            return None
        h = hashlib.sha256()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except (PermissionError, OSError):
        return None

def collect_current_state() -> dict[str, dict]:
    state = {}
    for base_dir in get_fim_targets():
        for root, _, files in os.walk(base_dir):
            for fname in files:
                fpath = os.path.join(root, fname)
                digest = _sha256_file(fpath)
                if digest:
                    st = os.lstat(fpath)
                    state[fpath] = {
                        "sha256": digest,
                        "mode": oct(st.st_mode),
                        "uid": st.st_uid,
                        "size": st.st_size,
                    }
    return state

def build_fim_baseline() -> int:
    """Snapshots current SHA-256 hashes of all FIM targets into fim_baseline.json."""
    state = collect_current_state()
    os.makedirs(os.path.dirname(FIM_BASELINE_FILE), exist_ok=True)
    payload = {
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "file_count": len(state),
        "files": state,
    }
    with open(FIM_BASELINE_FILE, "w") as f:
        json.dump(payload, f, indent=2)
    return len(state)

def verify_fim_baseline(auto_init: bool = True) -> dict:
    """Compares live filesystem hashes against the stored FIM baseline."""
    if not os.path.isfile(FIM_BASELINE_FILE):
        if auto_init:
            count = build_fim_baseline()
            return {"status": "initialized", "baseline_count": count, "modified": [], "added": [], "deleted": []}
        return {"status": "missing", "baseline_count": 0, "modified": [], "added": [], "deleted": []}

    with open(FIM_BASELINE_FILE, "r") as f:
        baseline = json.load(f).get("files", {})

    current = collect_current_state()
    modified = []
    added = []
    deleted = []

    for fpath, cur_meta in current.items():
        if fpath not in baseline:
            added.append(fpath)
        elif cur_meta["sha256"] != baseline[fpath]["sha256"]:
            modified.append(fpath)

    for fpath in baseline:
        if fpath not in current:
            deleted.append(fpath)

    return {
        "status": "drift" if (modified or added or deleted) else "clean",
        "baseline_count": len(baseline),
        "modified": modified,
        "added": added,
        "deleted": deleted,
    }

def fim_monitor_loop(interval_sec: int = 300):
    """Background daemon loop that initializes baseline if needed and audits every 5 minutes."""
    res = verify_fim_baseline(auto_init=True)
    if res["status"] == "initialized":
        print(f"[INFO] Initialized FIM cryptographic baseline ({res['baseline_count']} files).", flush=True)

    alerted_drift = set()
    while True:
        time.sleep(interval_sec)
        audit = verify_fim_baseline(auto_init=True)
        if audit["status"] == "drift":
            for mpath in audit["modified"]:
                key = f"MOD:{mpath}"
                if key not in alerted_drift:
                    alerted_drift.add(key)
                    append_chained_alert({
                        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                        "ip": "Local FIM",
                        "severity": 1,
                        "signature": f"FIM Integrity Mutation: {mpath}",
                        "process": "fim-auditor",
                        "staged_for_av": "Baseline Hash Mismatch",
                    })
            for apath in audit["added"]:
                key = f"ADD:{apath}"
                if key not in alerted_drift:
                    alerted_drift.add(key)
                    append_chained_alert({
                        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                        "ip": "Local FIM",
                        "severity": 2,
                        "signature": f"FIM Unauthorized File Added: {apath}",
                        "process": "fim-auditor",
                        "staged_for_av": "New Persistence Artifact",
                    })
