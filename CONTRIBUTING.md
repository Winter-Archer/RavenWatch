# Contributing to RavenWatch

Thank you for helping improve RavenWatch!

## Areas for Contribution
- **Custom YARA Rules (`rules.yar`):** High-signal, low-false-positive rules targeting Linux ELF malware, persistence droppers, and webshells.
- **Distribution Testing:** Verification reports on Ubuntu LTS, Debian Stable, and Linux Mint releases.
- **Core & UI Enhancements:** Improvements to `core/` modules, `realtime_guard.c`, or the GTK 4 interface.

## Submission Guidelines
1. Keep all detection and behavioral analysis **100% local and offline** (no cloud telemetry or external API dependencies).
2. Ensure new YARA rules include `severity` metadata (`Critical`, `High`, or `Medium`) and avoid broad strings that trigger on legitimate Linux binaries.
3. Verify Python syntax (`python3 -m py_compile`) and C compilation (`gcc -O2 -Wall`) before opening a Pull Request.
