# ITCenteral

Agentless IT operations console for mixed **Windows (incl. Server)**, **Linux** and **macOS** fleets.
Nothing is installed on managed machines: ITCenteral talks **WinRM** to Windows and **SSH** to Linux/macOS.

| Area | What it does |
|---|---|
| **Inventory** | Hardware, OS, network, disks, installed software, hotfixes, services, features. CSV exports. |
| **Vulnerabilities** | Linux package CVEs via [OSV.dev](https://osv.dev) (Debian, Ubuntu, Alpine, Rocky, AlmaLinux) enriched with the CISA **Known Exploited** catalogue; pending Windows/macOS OS updates; end-of-life OS detection; misconfiguration findings. |
| **Compliance & MDM** | 36 CIS-inspired baseline checks (13 Windows, 13 Linux, 10 macOS), policies scoped by OS/tag, optional auto-remediation of safe fixes. |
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

By default the server binds to `127.0.0.1`. Set `ITCENTERAL_HOST=0.0.0.0` only behind HTTPS and a firewall.

| Variable | Default | Purpose |
|---|---|---|
| `ITCENTERAL_DATA` | `~/.itcenteral` | Database, keys, backups |
| `ITCENTERAL_HOST` / `ITCENTERAL_PORT` | `127.0.0.1` / `8787` | Listen address |
| `ITCENTERAL_REPO` | `your-org/itcenteral` | GitHub repo for updates (also editable in Settings) |
| `ITCENTERAL_VAULT_KEY` | generated file | Your own Fernet key for the credential vault |
| `ITCENTERAL_ALLOW_PUBLIC_SCAN` | `0` | Allow discovery of non-private ranges |

## Preparing targets

**Windows** – enable WinRM over HTTPS (production: use a CA-issued certificate / GPO):
```powershell
Enable-PSRemoting -Force
$c = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation Cert:\LocalMachine\My
New-Item WSMan:\LocalHost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $c.Thumbprint -Force
New-NetFirewallRule -DisplayName "WinRM HTTPS" -Direction Inbound -LocalPort 5986 -Protocol TCP -Action Allow
```
Use a dedicated admin account (local or domain). Self-signed certs need "Allow self-signed certificate" on the device (lab only).

**Linux** – SSH enabled, a dedicated user (key auth recommended) with `sudo`. **macOS** – System Settings → General → Sharing → Remote Login, with an admin user.
SSH host keys are pinned on first connect; a changed key is refused until an admin resets it.

## Security model

* First admin is created with a one-time token printed to the server console; roles: viewer / technician / admin.
* Passwords hashed with scrypt; sessions are signed JWTs; login throttling per user and IP; strict CSP and security headers; all remote data is HTML-escaped in the UI.
* Credentials are encrypted at rest (Fernet) and never returned by the API. Back up `vault.key` with the database.
* Management commands are fixed templates with validated, quoted parameters. Deployments require https URLs and SHA-256. Every mutating action is audit-logged.
* **The service account ITCenteral uses is effectively root/Administrator on every managed machine.** Treat the ITCenteral host accordingly: HTTPS, network ACLs, strong admin passwords, least-privilege AD delegation.

## Honest limits

* **Vulnerability matching** against package databases covers the Linux distros listed above. Windows and macOS rely on pending-update detection, EOL data and configuration checks, not per-application CVE matching. The bundled EOL table needs periodic updates.
* **MDM** here is agentless baseline management over SSH/WinRM. It is not Apple/Windows MDM protocol enrolment (APNs push, DEP/ABM, configuration-profile delivery, remote wipe).
* The TLS certificate checker only negotiates TLS 1.2 or newer. A server that offers nothing newer than TLS 1.1 shows up as a failed handshake ("may only support TLS older than 1.2") rather than a certificate report, which is itself a finding.
* SNMP is v1/v2c only. Kerberos WinRM needs `krb5` on the ITCenteral host. Password resets need LDAPS.
* Windows `winget` generally does not work from non-interactive remote sessions; prefer MSI/Chocolatey.
* Unsigned installers trigger SmartScreen/Gatekeeper warnings and macOS auto-update needs a signed build (see below).

## Releasing and updating

1. Create the GitHub repo, push this project, set `ITCENTERAL_REPO` (or Settings → Updates) to `owner/name`.
2. Move the `Unreleased` entries in `CHANGELOG.md` under the new version heading, then `git tag v0.0.2 && git push --tags` → **Build & Release** workflow:
   tests → freezes the backend with PyInstaller → smoke-tests it → builds Windows (NSIS + MSI), macOS (DMG + ZIP, Apple Silicon), Linux (AppImage + deb) → publishes the Release with `latest*.yml` (desktop auto-update), `itcenteral-update-<ver>.zip` + `SHA256SUMS.txt` (source/server self-update) and build-provenance attestations.
3. Running installs update themselves: the desktop app via electron-updater; server installs from **Settings → Updates**. Git checkouts are told to `git pull`.

Optional signing secrets: `CSC_LINK`, `CSC_KEY_PASSWORD` (Windows/macOS certificates), `APPLE_ID`, `APPLE_APP_SPECIFIC_PASSWORD`, `APPLE_TEAM_ID` (notarisation).

## Develop

```bash
pip install -r backend/requirements-dev.txt && python -m pytest tests -q   # 32 tests incl. a real SSH round-trip
python scripts/build_backend.py                                           # frozen server -> build/backend
cd electron && npm install && npm start                                   # desktop shell (uses frozen build if present)
```
Layout: `backend/app` (FastAPI engines), `frontend` (dependency-free UI), `electron` (desktop shell), `assets` (icon artwork), `scripts`, `.github/workflows`, `tests`.

**App icon:** the artwork lives in `assets/icon.svg` (detailed) and `assets/icon-small.svg` (bolder, used for 16–32 px). The generated `electron/build/icon.{png,ico,icns}` and `frontend/icon.svg` are committed and picked up by electron-builder; after editing the SVGs run `python scripts/make_icons.py` (needs `rsvg-convert`, ImageMagick and Pillow).

## Community

[Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Security policy](SECURITY.md) · issue and pull request templates live in `.github/`.

## License

MIT — see [LICENSE](LICENSE). The copyright line is a placeholder; put your name or organisation in it before publishing.
