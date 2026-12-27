# RavenWatch v1.0.0 — Initial Enterprise Release

**RavenWatch** is an open-source, privacy-first endpoint security and network intrusion prevention suite built natively for 64-bit Ubuntu and Debian Linux systems.

### Highlights
- **Kernel Pre-Execution Guard (`fanotify`):** Intercepts and blocks malicious ELF binaries and scripts in `/tmp`, `/dev/shm`, and `/var/tmp` before execution begins.
- **Multi-Engine Offline Detection:** Combines ClamAV signatures, YARA rules, and a 100% offline Shannon entropy & Linux behavioral heuristic scorer (`memfd_create`, `LD_PRELOAD`, reverse-shell detection).
- **Integrated Network IPS (`Suricata` + `nftables`):** Attributes suspicious traffic to local processes, protects gateway/DNS infrastructure, and dynamically contains malicious IPs.
- **Tamper-Evident Integrity & FIM:** Cryptographic SHA-256 hash-chained audit logs, automated File Integrity Monitoring baselines, and kernel `chattr +i` immutability on core binaries and configuration files.
- **Native GTK 4 Control Center & System Tray:** Manage scans, quarantine vault specimens, firewall bans, exclusions, and policies visually.

### Installation (Ubuntu / Debian `amd64`)
```bash
sudo apt update
sudo apt install ./ravenwatch_1.0.0_amd64.deb
```

### Verify Release Authenticity
```bash
gpg --import ravenwatch-release-key.asc
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum -c SHA256SUMS
```
