import re
import time
import urllib.request
from core.firewall import block_ip

FEEDS = [
    "https://" + "rules." + "emergingthreats.net" + "/blockrules/compromised-ips.txt",
    "https://" + "raw." + "githubusercontent.com" + "/stamparm/ipsum/master/levels/3.txt",
]

IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

def sync_feeds():
    while True:
        count = 0
        for url in FEEDS:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "NetGuard-Sentinel/1.0"})
                with urllib.request.urlopen(req, timeout=20) as resp:
                    for raw_line in resp.read().decode("utf-8", errors="ignore").splitlines():
                        line = raw_line.split("#")[0].strip()
                        if not line:
                            continue
                        candidate = line.split()[0]
                        if IPV4_RE.match(candidate) and block_ip(candidate, timeout="12h"):
                            count += 1
            except Exception as e:
                print(f"[WARN] Threat feed error ({url}): {e}", flush=True)
        print(f"[INFO] Loaded {count} malicious IPs into nftables.", flush=True)
        time.sleep(21600)
