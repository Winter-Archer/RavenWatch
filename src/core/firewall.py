import ipaddress
import subprocess

def get_protected_infra_ips() -> set[str]:
    protected = {"127.0.0.1", "::1", "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"}
    try:
        out = subprocess.check_output(["ip", "route", "show", "default"], text=True)
        for line in out.splitlines():
            parts = line.split()
            if "via" in parts:
                protected.add(parts[parts.index("via") + 1])
    except Exception:
        pass
    try:
        with open("/etc/resolv.conf", "r") as f:
            for line in f:
                if line.startswith("nameserver"):
                    parts = line.split()
                    if len(parts) >= 2:
                        protected.add(parts[1])
    except Exception:
        pass
    return protected

def is_safe_to_block(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if not ip_obj.is_global:
        return False
    if ip_str in get_protected_infra_ips():
        return False
    return True

def block_ip(ip_str: str, timeout: str = "24h") -> bool:
    if not is_safe_to_block(ip_str):
        return False
    set_name = "blacklist_v6" if ":" in ip_str else "blacklist_v4"
    cmd = ["nft", "add", "element", "inet", "ravenwatch", set_name, f"{{ {ip_str} timeout {timeout} }}"]
    res = subprocess.run(cmd, capture_output=True, text=True)
    return res.returncode == 0
