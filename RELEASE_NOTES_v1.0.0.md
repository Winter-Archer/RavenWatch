# RavenWatch v1.0.0 — Unified Endpoint Security & Network IPS Release

**RavenWatch** is an open-source, privacy-first endpoint security and network intrusion prevention suite built natively for 64-bit Ubuntu and Debian Linux systems.

> **Important Download Note for End Users:**  
> Download **`ravenwatch_1.0.0_amd64.deb`** directly from the **Assets** section below. Do **not** download GitHub's *Source code (zip/tar.gz)* archive unless you intend to compile the C kernel guard and package it manually.

---

### Quick Installation (Ubuntu / Debian `amd64`)
```bash
sudo apt update
sudo apt install ./ravenwatch_1.0.0_amd64.deb
```
*(After installation, launch **RavenWatch** from your Applications menu or log out and back in to start the system tray indicator automatically.)*

---

### Highlights
- **Kernel Pre-Execution Guard (`fanotify`):** Intercepts and blocks malicious ELF binaries and scripts in `/tmp`, `/dev/shm`, and `/var/tmp` before execution begins.
- **Thread-Safe Multi-Engine Detection:** Combines serialized ClamAV daemon scanning, YARA-Forge community rules, and an offline Shannon entropy & Linux behavioral heuristic scorer (`memfd_create`, `LD_PRELOAD`, reverse-shell detection).
- **Integrated Network IPS (`Suricata` + `nftables`):** Attributes suspicious traffic to local processes, protects gateway/DNS infrastructure, and dynamically contains malicious IPs.
- **Tamper-Evident Integrity & FIM:** Cryptographic SHA-256 hash-chained audit logs, automated File Integrity Monitoring baselines, and kernel `chattr +i` immutability on core binaries and configuration files.
- **Native GTK 4 Control Center & System Tray:** Manage Realm Scans (with selectable/copyable threat results), quarantine vault specimens, firewall bans, exclusions, and policies visually, with real-time desktop alert notifications and once-per-session automatic signature checks.

---

### Verify Release Authenticity
```bash
gpg --import ravenwatch-release-key.asc
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum -c SHA256SUMS
```
