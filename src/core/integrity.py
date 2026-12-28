import hashlib
import json
import os
import subprocess
import threading

ALERTS_LOG = "/var/lib/ravenwatch/data/alerts.jsonl"
_LOG_LOCK = threading.Lock()

IMMUTABLE_TARGETS = [
    "/opt/ravenwatch/daemon.py",
    "/opt/ravenwatch/gui.py",
    "/opt/ravenwatch/tray.py",
    "/opt/ravenwatch/updater.py",
    "/opt/ravenwatch/realtime_guard",
    "/opt/ravenwatch/rules.yar",
    "/opt/ravenwatch/core/engine.py",
    "/opt/ravenwatch/core/firewall.py",
    "/opt/ravenwatch/core/attribution.py",
    "/opt/ravenwatch/core/integrity.py",
    "/opt/ravenwatch/core/fim.py",
    "/opt/ravenwatch/core/heuristics.py",
    "/var/lib/ravenwatch/config.json",
    "/etc/nftables.d/ravenwatch.nft",
]

def set_immutability(lock: bool = True, extra_paths: list[str] | None = None) -> tuple[bool, list[str]]:
    """Applies (+i) or removes (-i) Linux kernel filesystem immutability on core files."""
    flag = "+i" if lock else "-i"
    targets = list(IMMUTABLE_TARGETS)
    if extra_paths:
        targets.extend(extra_paths)

    errors = []
    for path in targets:
        if os.path.isfile(path):
            res = subprocess.run(["chattr", flag, path], capture_output=True, text=True)
            if res.returncode != 0:
                errors.append(f"{path}: {res.stderr.strip()}")
    return (len(errors) == 0, errors)

def is_core_locked() -> bool:
    """Checks whether /opt/ravenwatch/daemon.py currently has the kernel immutable (+i) attribute."""
    target = "/opt/ravenwatch/daemon.py"
    if not os.path.isfile(target):
        return False
    res = subprocess.run(["lsattr", target], capture_output=True, text=True)
    if res.returncode == 0 and res.stdout:
        attrs = res.stdout.split()[0]
        return "i" in attrs
    return False

def _get_last_chain_hash() -> str:
    if not os.path.isfile(ALERTS_LOG):
        return "0" * 64
    try:
        with open(ALERTS_LOG, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            if size == 0:
                return "0" * 64
            offset = min(size, 4096)
            f.seek(-offset, os.SEEK_END)
            lines = f.read().decode("utf-8", errors="ignore").splitlines()
            for line in reversed(lines):
                line = line.strip()
                if line:
                    data = json.loads(line)
                    return data.get("chain_hash", "0" * 64)
    except Exception:
        pass
    return "0" * 64

def append_chained_alert(entry: dict):
    """Appends a tamper-evident JSONL entry linked via SHA-256 to the previous alert."""
    with _LOG_LOCK:
        os.makedirs(os.path.dirname(ALERTS_LOG), exist_ok=True)
        prev_hash = _get_last_chain_hash()
        entry["prev_hash"] = prev_hash
        canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"))
        entry["chain_hash"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        with open(ALERTS_LOG, "a") as f:
            f.write(json.dumps(entry) + "\n")

def verify_audit_chain() -> tuple[bool, int, str]:
    """Verifies the entire cryptographic SHA-256 hash chain of alerts.jsonl."""
    if not os.path.isfile(ALERTS_LOG):
        return True, 0, "Audit log is empty (valid)."

    expected_prev = "0" * 64
    count = 0
    with open(ALERTS_LOG, "r") as f:
        for line_num, raw in enumerate(f, 1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                record = json.loads(raw)
            except json.JSONDecodeError:
                return False, count, f"Corrupted JSON at line {line_num}"

            # Skip legacy pre-chain lines if present before chain started
            if "chain_hash" not in record:
                continue

            count += 1
            recorded_hash = record.pop("chain_hash")
            if record.get("prev_hash") != expected_prev:
                return False, count, f"Chain break at entry #{count} (line {line_num}): prev_hash mismatch"

            canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
            recomputed = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if recomputed != recorded_hash:
                return False, count, f"Tampering detected at entry #{count} (line {line_num}): SHA-256 mismatch"

            expected_prev = recorded_hash

    return True, count, f"Verified {count} tamper-evident audit entries intact."
