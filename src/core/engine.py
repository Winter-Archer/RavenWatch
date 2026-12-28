import threading
import os
import pwd
import json
import yara
import clamd
import hashlib
from datetime import datetime
from core.integrity import set_immutability, is_core_locked
from core.heuristics import analyze_payload_bytes

QUARANTINE_DIR = "/var/lib/ravenwatch/quarantine"
MANIFEST_FILE = os.path.join(QUARANTINE_DIR, "manifest.json")
POLICY_FILE = "/var/lib/ravenwatch/config.json"
LOCAL_RULES = "/opt/ravenwatch/rules.yar"
REMOTE_RULES = "/var/lib/ravenwatch/rules/community_rules.yar"

PROTECTED_SYSTEM_PREFIXES = (
    "/proc", "/sys", "/dev", "/run", "/boot", "/etc",
    "/bin", "/sbin", "/usr", "/lib", "/lib64", "/opt",
    "/var/lib/ravenwatch", "/var/lib/clamav", "/var/lib/dpkg",
)

class RavenWatchEngine:
    def __init__(self):
        os.makedirs(QUARANTINE_DIR, exist_ok=True)
        os.chmod(QUARANTINE_DIR, 0o751)
        if not os.path.exists(MANIFEST_FILE):
            with open(MANIFEST_FILE, "w") as f:
                json.dump({}, f)
        self.stop_requested = False
        self._clam_lock = threading.Lock()
        self.reload_signatures()

    def load_policy(self) -> dict:
        default = {
            "max_yara_scan_mb": 100,
            "auto_quarantine_clamav": True,
            "auto_quarantine_yara_severities": ["Critical"],
            "excluded_prefixes": [],
            "user_excluded_subpaths": [".steam", ".local/share/Steam"],
            "excluded_yara_rules": [],
        }
        if os.path.isfile(POLICY_FILE):
            try:
                with open(POLICY_FILE, "r") as f:
                    default.update(json.load(f))
            except Exception:
                pass
        return default

    def reload_signatures(self):
        rule_sources = {}
        if os.path.exists(LOCAL_RULES):
            rule_sources["local"] = LOCAL_RULES
        if os.path.exists(REMOTE_RULES):
            rule_sources["community"] = REMOTE_RULES
        self.rules = yara.compile(filepaths=rule_sources) if rule_sources else None

        try:
            self.clam = clamd.ClamdUnixSocket()
            self.clam.ping()
            self.clam_available = True
        except Exception:
            self.clam_available = False

    def get_sha256(self, filepath: str) -> str:
        sha256 = hashlib.sha256()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                sha256.update(chunk)
        return sha256.hexdigest()

    def is_protected_or_excluded(self, filepath: str, allow_system_read: bool = False) -> bool:
        if not filepath or os.path.islink(filepath):
            return True
        real_path = os.path.realpath(filepath)
        for self_dir in (
            "/opt/ravenwatch",
            "/var/lib/ravenwatch",
            "/var/lib/suricata",
            "/var/lib/docker",
            "/var/lib/containerd",
            "/var/lib/containers",
            "/var/lib/dpkg",
            "/var/cache",
            "/var/log",
            "/snap",
            "/timeshift",
        ):
            sbase = os.path.realpath(self_dir)
            if real_path == sbase or real_path.startswith(sbase + os.sep):
                return True

        # Never flag YARA signature files or ANY RavenWatch/NetGuard source, PDF manual, .deb, or staging artifact
        lower_full = real_path.lower()
        base_name = os.path.basename(lower_full)
        if base_name.endswith((".yar", ".yara", "_history")):
            return True
        if "ravenwatch" in lower_full or "netguard" in lower_full:
            return True

        if not allow_system_read:
            for prefix in PROTECTED_SYSTEM_PREFIXES:
                if real_path == prefix or real_path.startswith(prefix + os.sep):
                    return True

        policy = self.load_policy()
        for prefix in policy.get("excluded_prefixes", []):
            p = os.path.realpath(prefix)
            if real_path == p or real_path.startswith(p + os.sep):
                return True
        
        for prefix in policy.get("whitelisted_path_prefixes", []):
            if prefix and (filepath.startswith(prefix) or real_path.startswith(prefix)):
                return True
        
        for pw in pwd.getpwall():
            if 1000 <= pw.pw_uid < 60000 and os.path.isdir(pw.pw_dir):
                for sub in policy.get("user_excluded_subpaths", []):
                    upath = os.path.realpath(os.path.join(pw.pw_dir, sub))
                    if real_path == upath or real_path.startswith(upath + os.sep):
                        return True
        return False

    def scan_file(self, filepath: str, is_carved: bool = False) -> dict | None:
        try:
            if not filepath or os.path.islink(filepath) or not os.path.isfile(filepath):
                return None
            if not is_carved and self.is_protected_or_excluded(filepath):
                return None

            policy = self.load_policy()
            max_bytes = int(policy.get("max_yara_scan_mb", 100)) * 1024 * 1024
            st = os.lstat(filepath)
            if st.st_size == 0 or st.st_size > max_bytes:
                return None

            if self.clam_available:
                try:
                    with self._clam_lock:
                        clam_res = self.clam.scan(filepath)
                    if clam_res and filepath in clam_res:
                        status, signature = clam_res[filepath]
                        if status == "FOUND":
                            return {
                                "path": filepath,
                                "threat": f"ClamAV:{signature}",
                                "severity": "Critical",
                                "confidence": "high",
                                "auto_quarantine": bool(policy.get("auto_quarantine_clamav", True)),
                                "sha256": self.get_sha256(filepath),
                            }
                except Exception:
                    pass

            if self.rules:
                excluded_rules = set(policy.get("excluded_yara_rules", []))
                auto_sevs = set(policy.get("auto_quarantine_yara_severities", ["Critical"]))
                matches = [m for m in self.rules.match(filepath) if m.rule not in excluded_rules]

                if matches:
                    top = matches[0]
                    sev = str(top.meta.get("severity", "Medium"))
                    should_quarantine = sev in auto_sevs or is_carved
                    return {
                        "path": filepath,
                        "threat": f"YARA:{top.rule}",
                        "severity": sev,
                        "confidence": "high" if should_quarantine else "medium",
                        "auto_quarantine": should_quarantine,
                        "sha256": self.get_sha256(filepath),
                    }
            if policy.get("enable_offline_heuristics", True):
                with open(filepath, "rb") as hf:
                    sample = hf.read(1048576)
                h_res = analyze_payload_bytes(sample, filepath=filepath)
                if h_res:
                    return {
                        "path": filepath,
                        "threat": h_res["threat"],
                        "severity": h_res["severity"],
                        "confidence": h_res["confidence"],
                        "auto_quarantine": h_res["auto_quarantine"] or is_carved,
                        "sha256": self.get_sha256(filepath),
                    }
        except (PermissionError, OSError, yara.Error, clamd.ClamdError):
            pass
        return None

    def quarantine_file(self, filepath: str, threat_name: str) -> bool:
        if not filepath or os.path.islink(filepath) or not os.path.isfile(filepath):
            return False
        if self.is_protected_or_excluded(filepath):
            return False

        file_hash = self.get_sha256(filepath)
        q_filename = f"{file_hash}_{int(datetime.now().timestamp())}.quar"
        q_path = os.path.join(QUARANTINE_DIR, q_filename)

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(filepath, flags)
        xor_table = bytes(b ^ 0x5A for b in range(256))
        with os.fdopen(fd, "rb") as src, open(q_path, "wb") as dst:
            while True:
                chunk = src.read(1048576)
                if not chunk:
                    break
                dst.write(chunk.translate(xor_table))

        os.chmod(q_path, 0o000)
        os.remove(filepath)

        with open(MANIFEST_FILE, "r") as f:
            manifest = json.load(f)

        manifest[q_filename] = {
            "original_path": filepath,
            "threat": threat_name,
            "date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        with open(MANIFEST_FILE, "w") as f:
            json.dump(manifest, f, indent=4)
        return True

    def restore_file(self, q_filename: str, whitelist_path: bool = True) -> bool:
        q_path = os.path.join(QUARANTINE_DIR, q_filename)
        if not os.path.isfile(q_path) or not os.path.isfile(MANIFEST_FILE):
            return False
        with open(MANIFEST_FILE, "r") as f:
            manifest = json.load(f)
        entry = manifest.get(q_filename)
        if not entry:
            return False
        orig_path = entry["original_path"]
        os.makedirs(os.path.dirname(orig_path), exist_ok=True)
        os.chmod(q_path, 0o600)
        xor_table = bytes(b ^ 0x5A for b in range(256))
        with open(q_path, "rb") as src, open(orig_path, "wb") as dst:
            while True:
                chunk = src.read(1048576)
                if not chunk:
                    break
                dst.write(chunk.translate(xor_table))
        os.remove(q_path)
        del manifest[q_filename]
        with open(MANIFEST_FILE, "w") as f:
            json.dump(manifest, f, indent=4)
        if whitelist_path:
            policy = self.load_policy()
            prefixes = set(policy.get("excluded_prefixes", []))
            prefixes.add(orig_path)
            policy["excluded_prefixes"] = sorted(prefixes)
            was_locked = is_core_locked()
            if was_locked:
                set_immutability(False, [POLICY_FILE])
            with open(POLICY_FILE, "w") as f:
                json.dump(policy, f, indent=4)
            if was_locked:
                set_immutability(True, [POLICY_FILE])
        return True

    def get_quarantined_items(self) -> dict:
        if not os.path.isfile(MANIFEST_FILE):
            return {}
        try:
            with open(MANIFEST_FILE, "r") as f:
                return json.load(f)
        except Exception:
            return {}

    def delete_file(self, q_filename: str) -> bool:
        q_path = os.path.join(QUARANTINE_DIR, q_filename)
        if not os.path.isfile(MANIFEST_FILE):
            return False
        try:
            if os.path.exists(q_path):
                os.chmod(q_path, 0o600)
                os.remove(q_path)
            with open(MANIFEST_FILE, "r") as f:
                manifest = json.load(f)
            manifest.pop(q_filename, None)
            with open(MANIFEST_FILE, "w") as f:
                json.dump(manifest, f, indent=4)
            return True
        except Exception:
            return False

    def purge_vault(self) -> bool:
        try:
            items = self.get_quarantined_items()
            for q_filename in list(items.keys()):
                q_path = os.path.join(QUARANTINE_DIR, q_filename)
                if os.path.exists(q_path):
                    os.chmod(q_path, 0o600)
                    os.remove(q_path)
            with open(MANIFEST_FILE, "w") as f:
                json.dump({}, f, indent=4)
            return True
        except Exception:
            return False

    def scan_directory(self, target_dir: str, progress_cb=None, threat_cb=None, done_cb=None):
        self.stop_requested = False
        count = 0
        heavy_dir_names = {"node_modules", ".git", ".cache", ".nvm", ".cargo", "__pycache__", ".npm", ".pnpm-store", "venv", ".venv"}
        real_target = os.path.realpath(target_dir)
        explicit_sys_target = any(
            real_target == p or real_target.startswith(p + os.sep)
            for p in PROTECTED_SYSTEM_PREFIXES
        )
        try:
            root_dev = os.lstat(target_dir).st_dev
        except OSError:
            root_dev = None

        for root, dirs, files in os.walk(target_dir, followlinks=False):
            if self.stop_requested:
                break
            pruned = []
            for d in dirs:
                if d in heavy_dir_names:
                    continue
                full_d = os.path.join(root, d)
                if self.is_protected_or_excluded(full_d, allow_system_read=explicit_sys_target):
                    continue
                if root_dev is not None:
                    try:
                        if os.lstat(full_d).st_dev != root_dev:
                            continue
                    except OSError:
                        continue
                pruned.append(d)
            dirs[:] = pruned
            for fname in files:
                if self.stop_requested:
                    break
                fpath = os.path.join(root, fname)
                if os.path.islink(fpath) or self.is_protected_or_excluded(fpath, allow_system_read=explicit_sys_target):
                    continue
                count += 1
                if progress_cb and count % 25 == 0:
                    progress_cb(fpath, count)
                res = self.scan_file(fpath)
                if res and res.get("threat") and threat_cb:
                    threat_cb(res)
        if done_cb:
            done_cb(count, self.stop_requested)
