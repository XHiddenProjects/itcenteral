# ITCenteral

Self-hosted IT operations console for mixed **Windows (incl. Server)**, **Linux** and **macOS** fleets, plus Android and iOS/iPadOS devices.
Each managed computer runs a small **agent** that connects *out* to ITCenteral (no inbound ports, no WinRM, no SSH). Download the agent installer for each operating system from the **Agents** page.

| Area | What it does |
|---|---|
| **Inventory** | Hardware, OS, network, disks, installed software, hotfixes, services, features. CSV exports. |
| **Vulnerabilities** | Linux package CVEs via [OSV.dev](https://osv.dev) (Debian, Ubuntu, Alpine, Rocky, AlmaLinux) enriched with the CISA **Known Exploited** catalogue; pending Windows/macOS OS updates; end-of-life OS detection; misconfiguration findings. |
| **Compliance & MDM** | 36 CIS-inspired baseline checks (13 Windows, 13 Linux, 10 macOS), policies scoped by OS/tag, optional auto-remediation of safe fixes. |
| **Agents** | One-click installers for Windows, Linux and macOS (self-enrolling, auto-updating), an iOS/iPadOS web-clip profile and an Android install link; enrolment keys, revoke, update and uninstall from the console. |
| **Backups** | Windows-Server-Backup-style plans for this server or any agent computer: entire server (bare-metal), volumes, or files and folders; weekday/time or interval schedules; local disk, network share or ITCenteral server; retention; restore and recovery guide. |
| **Server management** | Services, processes, logs, disks, ports, users, OS updates, reboot/shutdown, audited admin-only script runner. |
| **Deployment** | Install/update/uninstall across the fleet: MSI/EXE (URL + mandatory SHA-256), Chocolatey, winget, apt/dnf/zypper/apk, macOS PKG/Homebrew, custom scripts. Per-device results. |
| **Helpdesk** | Tickets (priority, status, device link, comments), knowledge base, optional public request portal. |
| **Network** | TCP discovery of private ranges, SNMP v1/v2c, TLS certificate checks, ping/TCP/HTTP/TLS uptime monitors. |
| **Active Directory** | User search, unlock/enable/disable/password reset, group membership, computers, and a security audit (stale accounts, Kerberoastable, AS-REP roastable, unconstrained delegation, privileged groups). |
| **Automation** | Scheduled jobs for scans, policies, discovery, AD audit, update checks. |
| **Self-update** | Checks GitHub Releases; verifies SHA-256; backs up; swaps; restarts; one-click rollback. Desktop app uses electron-updater. |

## Run it

**From source** (Python 3.11+)
```bash
pip install -r backend/requirements.txt
python backend/run.py          # prints a one-time setup token; open http://127.0.0.1:8787
```
**Docker:** `docker build -t itcenteral . && docker run -p 8787:8787 -v itcenteral-data:/data itcenteral` (put a TLS reverse proxy in front).
**Linux service:** see `scripts/itcenteral.service`.
**Desktop app:** download the installer from Releases (Windows `.exe`/`.msi`, macOS `.dmg`, Linux `.AppImage`/`.deb`). A standalone server bundle (`itcenteral-server-<os>.zip`, no Electron) is also published.

By default the server binds to `127.0.0.1`. Set `ITCENTERAL_HOST=0.0.0.0` only behind HTTPS and a firewall. Host and port can also be changed in **Settings → Server**; an environment variable always overrides the page (the Docker image sets both, so change them with `docker run -e` or `-p` instead).

| Variable | Default | Purpose |
|---|---|---|
| `ITCENTERAL_DATA` | `~/.itcenteral` | Database, keys, backups |
| `ITCENTERAL_HOST` / `ITCENTERAL_PORT` | `127.0.0.1` / `8787` | Listen address |
| `ITCENTERAL_MAX_UPLOAD_MB` | `512` | Largest installer file accepted for deployment uploads |
| `ITCENTERAL_UPDATE_TOKEN` | unset | Token for update downloads from a private repository |
| `ITCENTERAL_VAULT_KEY` | generated file | Your own Fernet key for the credential vault |
| `ITCENTERAL_ALLOW_PUBLIC_SCAN` | `0` | Allow discovery of non-private ranges |

## What is in the box

Dashboard and visualisers, devices and network map, vulnerabilities, compliance and MDM (Windows, Linux, macOS, Android, iOS), helpdesk, deployment (from a URL **or an uploaded installer file**), Active Directory, jobs, a documentation builder (Markdown, HTML and BBCode editors with Prism syntax highlighting, Mermaid, password-protected and role/user-restricted spaces and pages, optional public publishing at `/docs/<space>`), custom roles and privileges, automated and manual workflows (scheduled by weekday and time), a **Server** page (uptime, backup plans and recovery, certificate expiry and renewal, multi-device terminal), 23 interface languages (auto-detected; see `docs/LANGUAGES.md`), MFA and API keys, and plugins with hooks, themes, routes and a built-in GPS & anti-theft map ([docs/PLUGINS.md](docs/PLUGINS.md)). Pages use clean URLs such as `/devices/12`; the customer portal is at `/portal`. Host, port and TLS are configurable in **Settings → Server**.

## Adding computers (agents)

1. Open **Agents**, set the address computers should use to reach ITCenteral, and download the installer for the computer's OS:
   * **Windows** – `itcenteral-agent-windows.ps1` (right-click → *Run with PowerShell*; it asks for administrator rights, installs a scheduled task running as SYSTEM and adds an outbound firewall rule).
   * **Linux** – `sudo sh itcenteral-agent-linux.sh` (systemd service, or cron where systemd is absent).
   * **macOS** – double-click `itcenteral-agent-macos.command` (LaunchDaemon).
   * **iPhone / iPad** – open the link on the device and install the web-clip profile. **Android** – scan the QR code and install the page.
2. The computer appears under **Devices** within a minute. Agents update themselves when the server is updated.

Installers contain a short-lived enrolment key: share them only with computers you manage, and revoke keys on the Agents page. Mobile devices check in only while the app or page is used; they cannot be sent commands.

## Uninstalling

Removing ITCenteral keeps your data unless you choose otherwise, so a reinstall picks up where you left off. To remove **everything** and start from scratch:

* **Windows desktop app:** uninstall it and answer **Yes** to *Also delete ALL ITCenteral data?*
* **Linux `.deb`:** `sudo apt purge itcenteral` (`apt remove` keeps the data).
* **macOS or AppImage:** run `ITCenteral --reset-data`, then delete the app.
* **Server installs:** `sudo sh scripts/uninstall.sh --purge-data` (Linux/macOS) or `.\scripts\uninstall.ps1 -PurgeData` (elevated PowerShell).

Agents on managed computers are removed from the **Agents** page (Uninstall) before you delete the server.

## Security model

* First admin is created with a one-time token printed to the server console; roles: viewer / technician / admin.
* Passwords hashed with scrypt; sessions are signed JWTs; login throttling per user and IP; strict CSP and security headers; all remote data is HTML-escaped in the UI.
* Credentials are encrypted at rest (Fernet) and never returned by the API. Back up `vault.key` with the database.
* Management commands are fixed templates with validated, quoted parameters. Deployments require https URLs and SHA-256. Every mutating action is audit-logged.
* **The agent runs as SYSTEM/root, so ITCenteral administrators are effectively administrators of every managed machine.** Treat the ITCenteral host accordingly: HTTPS, network ACLs, strong admin passwords, least-privilege AD delegation. Agents authenticate with per-computer tokens stored hashed; see [SECURITY.md](SECURITY.md).

## Honest limits

* **Languages:** 23 packs ship and they cover navigation and common controls, not every sentence; untranslated text stays English. Packs can be added as files (`docs/LANGUAGES.md`).
* **Firewall:** installers open TCP 8787 only on the default port; if you change the port, open it yourself. Active Directory account creation and password changes need LDAPS.
* **Vulnerability matching** against package databases covers the Linux distros listed above. Windows and macOS rely on pending-update detection, EOL data and configuration checks, not per-application CVE matching. The bundled EOL table needs periodic updates.
* **MDM** here is agent-based baseline management. It is not Apple/Windows MDM protocol enrolment (APNs push, DEP/ABM, configuration-profile delivery, remote wipe).
* The TLS certificate checker only negotiates TLS 1.2 or newer. A server that offers nothing newer than TLS 1.1 shows up as a failed handshake ("may only support TLS older than 1.2") rather than a certificate report, which is itself a finding.
* SNMP is v1/v2c only. Password resets need LDAPS.
* Windows `winget` generally does not work from the agent's SYSTEM session; prefer MSI/Chocolatey.
* **Backups:** Windows images use `wbadmin` (needs Windows Server Backup and a dedicated drive or share; shares keep only the latest backup). Linux/macOS archives are crash-consistent file archives, not block images. The Windows agent, wbadmin/VSS paths and macOS were not run on real hardware by the author's test suite; test restores before relying on them.
* **Mobile:** Android and iOS/iPadOS cannot run a push-command agent without an app-store app or an MDM; they check in only while the page is open.
* Unsigned installers trigger SmartScreen/Gatekeeper warnings and macOS auto-update needs a signed build (see below).

## Releasing and updating

### Trigger a build and release

**Option A: push a tag** (recommended)
```bash
# 1. add the version's section to CHANGELOG.md, bump the version, commit and push
python scripts/set_version.py 0.0.2
git commit -am "Release 0.0.2" && git push
# 2. tag the commit; the tag starts the Build & Release workflow (v0.0.2 and 0.0.2 both work)
git tag v0.0.2
git push origin v0.0.2
```

**Option B: run it by hand.** GitHub → **Actions** → **Build & Release** → **Run workflow** → enter the version (`0.0.2`) and tick **publish** to also create the Release (tagged `v0.0.2` on the chosen branch). Without **publish** it only builds downloadable artifacts, which is handy for a dry run.

Progress is under the **Actions** tab. When it finishes, the Release appears under **Releases** with the installers, `SHA256SUMS.txt` and the notes from `CHANGELOG.md`. If a job fails, open it and read the failing step's log.

Repository settings to check once: **Settings → Actions → General → Workflow permissions** should allow Actions to run (the workflow requests the `contents: write` permission it needs), and **Settings → Code security** should have private vulnerability reporting on.

### What a release contains
`ITCenteral-<ver>-win-x64.exe` and `.msi` (Windows), `ITCenteral-<ver>-mac-arm64.dmg` and `.zip` (macOS, Apple Silicon), `ITCenteral-<ver>-linux-x64.AppImage` and `.deb` (Linux), `itcenteral-server-<os>.zip` standalone server bundles, `latest*.yml` (desktop auto-update), `itcenteral-update-<ver>.zip` (server self-update) and `SHA256SUMS.txt`. The workflow fails before publishing if any of them is missing.

### What the workflow does
Tests → freezes the backend with PyInstaller → smoke-tests it → builds Windows (NSIS + MSI), macOS (DMG + ZIP, Apple Silicon) and Linux (AppImage + deb) → publishes the Release with `latest*.yml` (desktop auto-update), `itcenteral-update-<ver>.zip` + `SHA256SUMS.txt` (source/server self-update) and build-provenance attestations.

### How running installs update
The desktop app updates itself through electron-updater. Server installs use **Settings → Updates**. Git checkouts are told to `git pull`. The update source is built into the app and is not configurable.

Without signing secrets the installers are built unsigned (the workflow unsets empty secrets so this works). On macOS an unsigned download may need right-click → Open, or `xattr -dr com.apple.quarantine /Applications/ITCenteral.app`.

Optional signing secrets: `CSC_LINK`, `CSC_KEY_PASSWORD` (Windows/macOS certificates), `APPLE_ID`, `APPLE_APP_SPECIFIC_PASSWORD`, `APPLE_TEAM_ID` (notarisation).

## Develop

```bash
pip install -r backend/requirements-dev.txt && python -m pytest tests -q   # 120+ tests incl. a real agent enrolling and polling
python scripts/build_backend.py                                           # frozen server -> build/backend
cd electron && npm install && npm start                                   # desktop shell (uses frozen build if present)
```
Layout: `backend/app` (FastAPI engines), `frontend` (dependency-free UI), `electron` (desktop shell), `assets` (icon artwork), `scripts`, `.github/workflows`, `tests`.

**App icon:** the artwork lives in `assets/icon.svg` (detailed) and `assets/icon-small.svg` (bolder, used for 16–32 px). The generated `electron/build/icon.{png,ico,icns}` and `frontend/icon.svg` are committed and picked up by electron-builder; after editing the SVGs run `python scripts/make_icons.py` (needs `rsvg-convert`, ImageMagick and Pillow).

## Community

[Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Security policy](SECURITY.md) · issue and pull request templates live in `.github/`.

## License

MIT — see [LICENSE](LICENSE). The copyright line is a placeholder; put your name or organisation in it before publishing.
