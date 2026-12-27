import math
import os
import re

STAGING_PREFIXES = ("/tmp/", "/dev/shm/", "/var/tmp/")

SUSPICIOUS_PATTERNS = [
    (re.compile(rb"memfd_create"), 40, "Fileless Execution (memfd_create)"),
    (re.compile(rb"LD_PRELOAD\s*="), 35, "Dynamic Linker Hijack (LD_PRELOAD)"),
    (re.compile(rb"/etc/ld\.so\.preload"), 45, "Persistent Preload Injection"),
    (re.compile(rb"base64\s+(-d|--decode).{0,40}\|\s*(ba)?sh"), 50, "Obfuscated Base64 Shell Pipeline"),
    (re.compile(rb"(curl|wget)\s+[^\n]{0,80}\|\s*(ba)?sh"), 45, "Remote Dropper Pipe-to-Shell"),
    (re.compile(rb"/dev/tcp/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/"), 50, "Bash Reverse Shell Socket"),
    (re.compile(rb"chmod\s+\+x\s+/tmp/|chmod\s+777\s+/tmp/"), 30, "Staging Payload Permission Escalation"),
]

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    entropy = 0.0
    for c in counts:
        if c:
            p = c / total
            entropy -= p * math.log2(p)
    return entropy

def analyze_payload_bytes(data: bytes, filepath: str = "") -> dict | None:
    """Performs 100% offline static entropy & Linux behavioral pattern scoring."""
    if not data or len(data) < 32:
        return None

    score = 0
    reasons = []
    is_elf = data[:4] == b"\x7fELF"
    is_script = data[:2] == b"#!" or filepath.endswith((".sh", ".py", ".pl"))
    in_staging = filepath.startswith(STAGING_PREFIXES)

    # 1. Shannon Entropy check on ELF binaries (detects UPX/custom packers/encrypted stubs)
    if is_elf:
        ent = shannon_entropy(data[:1048576])
        if ent >= 7.55:
            score += 55
            reasons.append(f"Packed/Encrypted ELF (Entropy {ent:.2f})")
        elif ent >= 7.25 and in_staging:
            score += 40
            reasons.append(f"High-Entropy Staging ELF (Entropy {ent:.2f})")

    # 2. Structural Linux syscall / obfuscation indicators
    if is_elf or is_script or in_staging:
        sample = data[:1048576]
        for rx, pts, label in SUSPICIOUS_PATTERNS:
            if rx.search(sample):
                score += pts
                reasons.append(label)

    # 3. Extra risk weight if dropped directly into /tmp or /dev/shm
    if in_staging and score > 0:
        score += 20

    if score >= 50:
        high_conf = score >= 70
        return {
            "threat": f"Heuristic:{reasons[0]}" if reasons else "Heuristic:AnomalousPayload",
            "severity": "Critical" if high_conf else "High",
            "confidence": "high" if high_conf else "medium",
            "auto_quarantine": high_conf,
            "score": score,
            "indicators": reasons,
        }
    return None
