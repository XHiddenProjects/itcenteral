# Changelog

All notable changes to ITCenteral are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.0.1] - 2026-12-02

First release.

### Added

- **Agentless management** of Windows (including Server), Linux and macOS machines over WinRM and SSH, with nothing installed on managed devices. SSH host keys are pinned on first connect and a changed key is refused until an admin resets it.
- **Inventory:** hardware, operating system, network adapters, disks, installed software, hotfixes, services and Windows features. CSV export of inventory, software and vulnerabilities, and CSV import of devices.
- **Vulnerability management:**
  - Package CVE matching through OSV.dev for Debian, Ubuntu, Alpine, Rocky Linux and AlmaLinux, with CISA Known Exploited Vulnerabilities enrichment and CVSS scoring.
  - Pending Windows and macOS update detection, end-of-life operating system detection, and misconfiguration findings.
  - Findings are resolved automatically when they disappear, and can be marked as accepted risk.
- **Compliance and endpoint management (MDM-style):** 36 CIS-inspired baseline checks (13 Windows, 13 Linux, 10 macOS), policies scoped by OS or tag, optional auto-remediation of safe fixes, and a weighted compliance score per device and fleet.
- **Server management actions:** services, processes, logs, disks, listening ports, users, OS update installation, reboot, shutdown, and an admin-only audited script runner.
- **Application deployment:** install, update and uninstall across mixed fleets using MSI/EXE (https URL and mandatory SHA-256), Chocolatey, winget, apt/dnf/zypper/apk, macOS PKG, Homebrew or custom scripts, with per-device results and output.
- **Helpdesk:** tickets with priority, status, assignee, device link and comments; a knowledge base; and an optional public request portal (disabled by default and rate limited).
- **Network:** TCP discovery of private ranges, SNMP v1/v2c queries, TLS certificate checks, and ping, TCP, HTTP and TLS-expiry monitors.
- **Active Directory:** user search, unlock, enable, disable and password reset; group membership; computer listing; and a security audit covering stale accounts, password-never-expires, Kerberoastable accounts, AS-REP roastable accounts, unconstrained delegation, legacy operating systems and privileged group membership.
- **Automation:** scheduled jobs for scans, policy application, network discovery, AD audits and update checks.
- **Self-update:** checks GitHub Releases, verifies the SHA-256 checksum, backs up the current version, swaps in the update, restarts, and supports rollback. The desktop app updates through electron-updater.
- **Desktop app and packaging:** Electron shell with a bundled backend and the ITCenteral app icon; a GitHub Actions workflow that builds Windows (`.exe`, `.msi`), macOS (`.dmg`, Apple Silicon) and Linux (`.AppImage`, `.deb`) installers plus standalone server bundles, with build provenance attestations. Docker image and systemd unit included.
- **Web console:** dependency-free interface with light and dark themes, role-based navigation and a strict content security policy.
- **Access control and audit:** viewer, technician and admin roles; scrypt password hashing; login throttling; an encrypted credential vault; and an audit log of every state-changing action.
- **Project files:** MIT license, code of conduct, contributing guide, security policy (GitHub private vulnerability reporting), issue forms and a pull request template.

### Security

- The TLS certificate checker only negotiates TLS 1.2 or newer. Servers that offer nothing newer than TLS 1.1 now fail the handshake with a clear message instead of being inspected (CodeQL: use of insecure SSL/TLS version).
- API error responses no longer include raw exception text from libraries. The TLS and SNMP endpoints, SSH and WinRM connections, LDAP connections, GitHub update checks and update rollback now return short generic messages and write the details to the server log. Unexpected `ValueError`s from libraries return "Invalid request" (CodeQL: information exposure through an exception).

### Known limitations

- Package-level CVE matching covers only the Linux distributions listed above. Windows and macOS rely on update, end-of-life and configuration checks.
- MDM is agentless baseline management over SSH and WinRM. It is not Apple or Windows MDM protocol enrolment (no push, DEP/ABM, configuration-profile delivery or remote wipe).
- SNMP supports v1 and v2c only. Kerberos WinRM needs `krb5` on the host. AD password resets require LDAPS.
- macOS installers are built for Apple Silicon only, and installers are unsigned unless signing secrets are configured.

[Unreleased]: https://github.com/your-org/itcenteral/compare/v0.0.1...HEAD
[0.0.1]: https://github.com/your-org/itcenteral/releases/tag/v0.0.1
