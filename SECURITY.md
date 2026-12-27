# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| 1.0.x | :white_check_mark: Active Support |

## Reporting a Vulnerability

Because RavenWatch operates with root privileges (`fanotify`, `nftables`, and quarantine enforcement), please **do not** disclose security vulnerabilities, sandbox escapes, or signature-bypass techniques in public GitHub Issues.

Instead, report vulnerabilities privately through:
1. **GitHub Private Vulnerability Reporting** under the **Security** tab of this repository, or
2. Encrypted email using the release GPG key (`ravenwatch-release-key.asc`).

Please include steps to reproduce, affected Ubuntu/Debian version, and kernel version (`uname -r`). We aim to acknowledge reports within 48 hours and issue a patched `.deb` release promptly.
