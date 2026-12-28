# RavenWatch v1.0.0

> **Quick Install (Ubuntu / Debian `amd64`):** Download **`ravenwatch_1.0.0_amd64.deb`** from the [Latest Release Assets](../../releases/latest) and run `sudo apt install ./ravenwatch_1.0.0_amd64.deb` (do **not** download the raw Source Code ZIP unless building from source).


**Unified Endpoint Security, Kernel Pre-Execution Guard & Network IPS for Ubuntu / Debian Linux**

RavenWatch combines real-time malware detection, kernel-level `fanotify` execution gating, persistence monitoring, and automated Suricata/`nftables` intrusion prevention into a single lightweight `.deb` package with a unified desktop control center.

---

## Architecture Overview

RavenWatch operates across four coordinated defense layers under a single background service (`ravenwatch.service`):

| Defense Layer | Technology | Protection Scope |
| :--- | :--- | :--- |
| **1. Kernel Pre-Execution Guard** | Linux `fanotify` (`FAN_OPEN_EXEC_PERM`) | Intercepts ELF binaries and scripts in `/tmp`, `/dev/shm`, and `/var/tmp` at `execve()` and blocks malicious payloads (`Operation not permitted`) before execution begins. |
| **2. Real-Time AV & Safe Quarantine** | ClamAV + YARA + `O_NOFOLLOW` | Scans watched directories (`Downloads`, `Desktop`, persistence paths) and Suricata-carved files with multi-tier confidence scoring and constant-memory XOR quarantine. |
| **3. Persistence & Watchdog Guard** | `watchdog` (`inotify`) | Continuously monitors `/etc/systemd/system`, `/etc/cron.d`, `~/.ssh`, `~/.config/autostart`, and `~/.config/systemd/user` for unauthorized persistence changes. |
| **4. Network Intrusion Prevention** | Suricata + `nftables` | Inspects live network traffic, attributes connections to local PIDs, protects gateway/DNS/CDN infrastructure, and dynamically bans global threat IPs with automatic timeouts. |

---

## Quick Installation (Ubuntu / Debian)

Download `ravenwatch_1.0.0_amd64.deb` from the [Releases](../../releases) page and install it using `apt` so all system dependencies (`suricata`, `nftables`, `clamav-daemon`, `python3-yara`, `python3-psutil`, `python3-watchdog`, `python3-tk`, `pkexec`) are resolved automatically:

```bash
sudo apt update
sudo apt install ./ravenwatch_1.0.0_amd64.deb
```

During installation, RavenWatch automatically:
1. Detects your primary network interface and configures Suricata's `af-packet` capture.
2. Loads the persistent boot-safe `inet ravenwatch` firewall table (`/etc/nftables.d/ravenwatch.nft`).
3. Enables and starts `ravenwatch.service` alongside `suricata`, `clamav-daemon`, and `nftables`.

---

## Verifying Release Authenticity (GPG & SHA256)

Every official release includes `SHA256SUMS`, a detached GPG signature (`SHA256SUMS.asc`), and the release signing public key (`ravenwatch-release-key.asc`).

```bash
# 1. Import the RavenWatch release signing key
gpg --import ravenwatch-release-key.asc

# 2. Verify the cryptographic signature on SHA256SUMS
gpg --verify SHA256SUMS.asc SHA256SUMS

# 3. Verify the .deb package checksum
sha256sum -c SHA256SUMS
```

Confirm that `gpg --verify` reports **`Good signature`** and `sha256sum` outputs **`ravenwatch_1.0.0_amd64.deb: OK`** before installing.

---

## Desktop Control Center & Configuration

Launch **RavenWatch Security Center** from your desktop application menu, or run:

```bash
pkexec /usr/bin/python3 /opt/ravenwatch/gui.py
```

* **Live Shield & Alerts:** View real-time network blocks, persistence alerts, and AV detections logged to `/var/lib/ravenwatch/data/alerts.jsonl`.
* **Quarantine & Bans:** Inspect quarantined files and restore false positives with a single click (**Restore & Whitelist Selected**).
* **Exclusions & Policy:** Edit `/var/lib/ravenwatch/config.json` to customize `max_yara_scan_mb`, `auto_quarantine_yara_severities`, `excluded_prefixes`, and `whitelisted_processes`. User configurations are preserved across package upgrades.

---

## Running a Post-Install Self-Test

You can verify that real-time detection and quarantine are active using the harmless industry-standard EICAR antivirus test string:

```bash
# Drop the harmless EICAR test string into /tmp
printf '%s\n' 'X5O!P%@AP[4\PZX54(P^)7CC)7}EICAR-STANDARD-ANTIVIRUS-TEST-FILE!H+H*' > /tmp/eicar_test.txt

# Wait 3 seconds and verify RavenWatch quarantined the file
sleep 3
ls -la /tmp/eicar_test.txt 2>/dev/null || echo "Success: File quarantined!"
sudo cat /var/lib/ravenwatch/quarantine/manifest.json
```

*(You can restore or remove the test entry afterward from the **Quarantine & Bans** tab in the RavenWatch Security Center.)*

---

## Uninstallation

To stop all services and remove RavenWatch while preserving configuration files:

```bash
sudo apt remove ravenwatch
```

To completely purge all packages, quarantine storage, and configuration files:

```bash
sudo apt purge ravenwatch
sudo rm -rf /var/lib/ravenwatch
```

---

## Enterprise Offline Security Capabilities (Zero Cloud Required)

* **Offline Structural Entropy & Fileless Heuristics:** Analyzes Shannon entropy (`> 7.25`) and Linux attack primitives (`memfd_create`, `LD_PRELOAD` injection, encoded shell pipelines, and `/dev/tcp` reverse shells) locally to catch packed zero-day droppers without cloud lookups.
* **Cryptographic File Integrity Monitoring (FIM):** Maintains a local SHA-256 baseline of critical persistence paths (`/etc/systemd/system`, `/etc/cron.d`, `/usr/local/bin`, `~/.ssh`) and alerts immediately on unauthorized mutations.
* **Tamper-Evident Audit Chain & Kernel Immutability:** Links every alert in `alerts.jsonl` via cryptographic SHA-256 hash chaining (`prev_hash` -> `chain_hash`) and locks core binaries and configuration files with Linux kernel immutability (`chattr +i`).
