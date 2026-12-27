# Changelog

All notable changes to **RavenWatch** will be documented in this file.

## - 2026-12-26

### Added
- **Unified Endpoint & Network IPS Suite:** Integrated ClamAV, YARA, Linux `fanotify` pre-execution gating (`realtime_guard`), `watchdog` persistence monitoring, and Suricata + `nftables` network containment under `ravenwatch.service`.
- **100% Offline Enterprise Modules:**
  - `core/integrity.py`: Cryptographic SHA-256 hash-chained audit logging (`alerts.jsonl`) and Linux kernel filesystem immutability (`chattr +i`).
  - `core/fim.py`: Offline File Integrity Monitoring baseline for `/etc/systemd/system`, `/etc/cron.d`, `/usr/local/bin`, and `~/.ssh`.
  - `core/heuristics.py`: Local Shannon entropy analysis (`> 7.25`) and Linux fileless/injection pattern scoring (`memfd_create`, `LD_PRELOAD`, reverse shells).
- **GTK 4 Control Center & System Tray:** Five-tab dark-slate desktop UI (**The Watch**, **Caught Prey**, **The Rookery**, **The Perch**, and **Sanctuary Policy**), first-launch welcome guide, Polkit desktop elevation rules, and XDG autostart system tray applet.
- **Cryptographic Release Signing:** Detached GPG signatures (`SHA256SUMS.asc`) and public release signing key (`ravenwatch-release-key.asc`).
