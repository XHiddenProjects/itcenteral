# Changelog

All notable changes to ITCenteral are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.4] - 2026-12-12

### Added
- **Documentation access restrictions.** A space or a single page can be limited to chosen roles and/or named people (Space settings, Page settings, New page). A restriction on a page covers its sub-pages, administrators always see everything, and a page's author keeps access to their own page. Restricted spaces and pages are hidden from lists, search and version history, answer 403 when opened directly, show a "restricted" badge, and can never be published.
- Five more plugins: **Automatic device tags** (adds `os:<family>` to new devices), **Ticket SLA watch** (overdue open tickets by priority, admin-editable targets), **Documentation activity** (recently saved pages, filtered by what you may see), **Fleet snapshot** (device counts by status and OS) and **Scratchpad** (private notes kept in your own browser). The **Settings → Plugins** list is paginated (5, 10, 25 or 50 per page). Lists in the Ticket SLA, Doc activity and Fleet snapshot pages are paginated (10 per page). The Python-backed plugins still need administrators to allow Python plugins.

### Fixed
- **Inventory scan said "offline" while ping said online.** A scan that failed for any reason (an empty answer, a script error) marked the device offline even though its agent was reporting in. A failed scan or connection test now only marks a device offline when its agent has really gone quiet.
- **"Empty response from host" on Windows (for example domain controllers).** The inventory script hid its own errors and printed nothing when one part failed. Each section is now collected separately (failures are listed as warnings instead of losing everything), the agent reports the exit code and any error text when a job prints nothing, and writes the same to `agent.log`.
- HTML editor: a code block such as `<pre><code class="language-php"><?php echo "test" ?></code></pre>` rendered as an empty box because the browser treated `<?php` as a comment. Code inside `<pre><code>` is now shown exactly as typed.
- Code blocks in the Markdown, HTML and BBCode editors are trimmed, so they no longer start or end with empty lines (and common indentation is removed).
- The alert-box toolbar button is now called "Alert box" in every editor.

## [1.0.3] - 2026-12-12

### Added

- **`agent.log` on every agent computer.** Windows (`C:\ProgramData\ITCenteral\agent\agent.log`), Linux (`/opt/itcenteral/agent.log`) and macOS (`/usr/local/itcenteral/agent.log`) agents keep a small diagnostic log (under 200 KB, readable by SYSTEM/root only) with start-up, enrolment, updates, job start/finish, connection loss and restore, and refused-token entries.
- **View agent log from the console.** A log button on the Agents page and an *Agent log* button on a device's Agent card show the last 300 lines through the agent (administrators; audited as `agent_log_view`).
- Phones and tablets have no agent, so they have no agent log.

### Fixed

- **A restarted computer stayed "offline" for ten minutes or more** (`The agent on DC1 is offline (last seen 10 min ago)`, `did not pick up the job`). Causes addressed:
  - The Windows agent's scheduled task re-checked only every 5 minutes, and a self-update waited for that check. It now checks every minute, and an agent repairs an older task itself the next time it starts.
  - A busy agent (running a long job) was shown as offline because it was not polling. Heartbeats from a running job now count as being seen, and a second request to a busy agent says "busy with another job (running for N s)" instead of "did not pick up".
  - An agent whose token the server refuses (revoked, or the server was reset) retried only every 5 minutes without saying why; it now retries every minute and logs the reason.
- Offline and not-picked-up messages now say what to do after a restart and where to look.
- **A scan failed with "The agent on DC1 is offline (last seen 2 min ago)" right after its own inventory step had worked.** An agent is only seen when it polls, and an older agent does not poll while it runs a job, so a job longer than 75 seconds made the next request in the same scan look offline. Now an agent that posts a job result counts as seen at that moment, and a request to an older agent that is silent only because it is busy reports "busy with another job" instead of "offline".

## [1.0.2] - 2026-12-11

### Added

- **Backup progress.** A running backup now has a **Progress** button (in the plan row and the runs list) that opens a live report: state, time running, percentage when the backup tool reports one, an activity bar, and the latest output, refreshing every few seconds. Finished runs have a **Report** button with the full log. Starting a backup opens the progress view straight away. Runs interrupted by a server restart are marked failed instead of staying "running".
- Agents send a **heartbeat** every 15 seconds while a job runs, carrying the latest output, so long jobs (backups, scans) show real progress.

### Fixed

- **"The agent … stopped responding while the job was running"** during scans and other jobs. The server gave up on any job that outlasted a fixed time even though the agent was alive. It now gives up only when the agent has been silent for 2½ minutes, agents retry delivering a result up to four times, the Windows agent no longer loses the exit code of a finished job, and the message now says how long the agent was silent.
- **Backups shown as "failed" after they succeeded.** The plans table compared the stored status (`ok: 1 archive…`) with exactly `ok`, so every successful run looked failed; it now shows the real result and a short summary. On Windows, `wbadmin` progress messages on stderr could abort the script, a problem trimming old versions could fail a finished backup, and the result was judged only by the exit code; it is now judged by the exit code and `wbadmin`'s own completion message, and old-version trimming can no longer fail a backup.
- Error hints no longer tell you to check "credentials and the management port" (left over from the agentless version).
- Network page text still described agentless discovery.

## [1.0.1] - 2026-12-11

### Added

- **Uninstall and start from scratch.** Every way of removing ITCenteral can now also delete **all** its data (database, users, saved credentials, encryption keys, HTTPS certificates, backups held on that computer, uploaded installers, logs and settings), so the next install is a fresh one:
  - **Windows installer:** uninstalling asks *Also delete ALL ITCenteral data?* (default **No**). Updates never ask and never delete anything, and a silent uninstall keeps the data.
  - **Linux `.deb`:** `apt remove` keeps the data; `apt purge` deletes it.
  - **Any desktop build (including macOS and AppImage):** `ITCenteral --reset-data` asks once, then deletes the app's data folder.
  - **Server installs:** `scripts/uninstall.sh` (Linux/macOS) and `scripts/uninstall.ps1` (Windows) remove the service, scheduled task and firewall rule; add `--purge-data` / `-PurgeData` to delete the data too (typing `DELETE` is required unless `--yes` / `-Yes` is given).

### Fixed

- The Windows installer build failed on an unknown NSIS constant in the new uninstall code.
- Uninstalling the desktop app on Windows left its data folder behind with no way to remove it from the uninstaller.

## [1.0.0] - 2026-12-11

ITCenteral moves from agentless (WinRM/SSH) to an **agent** model. Read the upgrade notes below.

### Added

- **Agents.** A small outbound-only agent (PowerShell on Windows, POSIX shell on Linux and macOS) replaces WinRM and SSH. New **Agents** page: download a self-enrolling installer per OS (`.ps1`, `.sh`, `.command`), an iOS/iPadOS web-clip profile and an Android install link, manage expiring enrolment keys, update, ping, uninstall and revoke. Agents authenticate with per-computer tokens (stored hashed), update themselves, pin self-signed server certificates, and need no inbound ports. The installers add only an outbound firewall rule for the server port.
- **Backup plans, like Windows Server Backup.** Entire server (all volumes, system state, bare-metal recovery), specific volumes, or files and folders, for this server or any agent computer; scheduled by weekday and time or interval, or run once; to local/external disks, network shares or the ITCenteral server; Windows uses `wbadmin` with VSS and a dedicated drive (versions managed automatically) or share (latest only); retention by count and age; sealed archives; optional SFTP copy; verify, download, delete and restore; a recovery guide for same-server restore and bare-metal or different-hardware recovery on Windows, Linux and macOS.
- `.github/dependabot.yml` (GitHub Actions, pip, npm and Docker, weekly, grouped).
- Diagram dropdown in all three editors (Markdown, HTML, BBCode); unique toolbar icons.

### Changed

- Devices no longer have protocol, port, credential, sudo or insecure-TLS settings; a computer's address is optional until its agent enrols.
- Credentials are now only for the SFTP backup copy (password or key).
- Live discovery only finds hosts; **Adopt** creates a device and sends you to the Agents page.
- Deployment downloads installers through a one-time link on every OS; certificate renewal on Windows is left to the issuer.
- The GPS plugin reports a short success message instead of echoing the whole script.
- README, SECURITY.md and the starter knowledge base describe the agent model.

### Removed

- WinRM and SSH connectors, the enrolment token/commands, SSH host-key pinning and the `pywinrm` dependency; the old application-only backup/restore staging.

### Fixed

- BBCode `[code]` blocks lost new lines and tabs, and `[mermaid]` blocks failed to render (line breaks were turned into `<br>` inside `<pre>`).
- Deleted monitors and devices stayed in the uptime table.
- CodeQL: backup path validation no longer uses a backtracking regular expression, and agent uploads are confined to the device's upload folder with a resolved-path check.
- Restoring a backup onto the ITCenteral server now extracts into a named folder under `restores` in the data folder (CodeQL path alert); restoring onto an agent computer still accepts any folder.
- A backup test that assumed Linux tools on the Windows CI runner.

### Upgrade notes

- On first start 1.0.0 runs a **one-time clean-up**: it removes retired WinRM/SSH data, the old enrolment token and old backup policy (converted into backup storage settings), and queues a one-time clean-up on each computer the first time its agent connects (WinRM listener and certificates created by ITCenteral, firewall rules, renewal task, temporary files). WinRM itself is left enabled.
- Install the agent on each computer (Agents page); existing devices are matched by name.
- Windows agent, `wbadmin`/VSS backups and macOS were not run on real hardware during development; test a restore before relying on them. Android and iOS cannot receive pushed commands.

## [0.0.15] - 2026-12-09

### Added

- **Full-server or custom backups, like Windows Server Backup.** Choose **Full server** (database, settings, encryption keys, HTTPS certificate and key, plugins, uploaded installers, custom languages and logs) or **Custom** and tick only the items you want. Large servers are fine: the archive is written to disk and sealed in 4 MB pieces instead of being held in memory, and copied to SFTP as a file.
- **Full server now means the whole operating system, on Windows, Linux and macOS.** Besides the ITCenteral data, a full backup captures the operating system of the machine ITCenteral runs on, like Windows Server Backup. *Windows:* a bare-metal-recovery image of every fixed volume plus system state through Windows Server Backup (`wbadmin`), written to another drive or a network share you choose; old versions are removed with `wbadmin delete backup`. *Linux:* a tar archive of every local filesystem (ownership, ACLs and extended attributes kept; `/proc`, `/sys`, `/dev`, `/run`, `/tmp`, network mounts and the backup folders skipped). *macOS:* Time Machine when it is set up, otherwise an archive of the data volume. A `system-info` folder in the data backup records partitions, mounts, installed software, network and services needed to rebuild the machine. The *Entire operating system* item can also be ticked in a custom backup. The Server page tells you when the server lacks administrator/root rights or `wbadmin`. Whole-system backups run as background tasks.
- **Local and remote are independent, chosen with a pill toggle** (*This server* · *SFTP server* · *Both*) that shows only the fields for the choice. Neither is required on its own. With only the SFTP server ticked nothing stays on this server. A list of what is on the SFTP server can be shown from the page.
- **Backups on certain weekdays at a certain time.** Tick the days (Mon to Sun) and a start time (server time, default 02:00); without days, the backup still runs every N hours. Retention rules (newest N / older than N days) apply as before.
- **Restore from the Server page.** *Restore...* lets you pick which items to bring back. The choice is staged and applied at the next start, before the database is opened; every file it replaces is moved to a `restore-previous-<time>` folder in the data folder, never deleted. A staged restore can be cancelled. *Verify* now lists what a backup contains (full or custom) and checks every file.

- **`scripts/itcbak.py`** opens a sealed `.itcbak` backup on any computer (Windows, Linux or macOS) without ITCenteral, for recovery from another machine.

### Changed

- **Network discovery finds far more.** Hosts were being probed 128 at a time with 18 connections each, which made switches, firewalls and Windows drop the probes, so open ports and operating systems went missing. Discovery now probes fewer hosts at once, makes a slower second pass over every address that stayed silent, scans more ports (Kerberos, LDAP, SQL Server, MySQL, PostgreSQL, VNC, NFS and others), and for computers that hide every TCP port it uses the ping reply TTL, the NetBIOS name and MAC address (also queried over UDP 137) and the MAC maker (Dell, HP, Lenovo, Apple, VMware and others) to name the computer and tell Windows, Linux and Apple devices apart. A quiet re-scan no longer erases ports found earlier, and managed devices keep their known name and operating system. The vendor is shown under the MAC address.
- A backup that includes the encryption keys or the HTTPS private key (always the case for Full server) must be sealed with a passphrase. Policies saved by 0.0.14 with "include keys" are converted automatically; 0.0.14 backup files can still be verified and restored.
- GitHub Actions workflows use the latest action versions (see 0.0.14 notes).

### Fixed

- CodeQL: path built from a request in the backup download/verify/delete routes, and exception text shown in the backup and certificate responses.
- A test that depended on the clock resolution of the machine running it.

## [0.0.14] - 2026-12-09

### Added

- **Server page (administrators).** *Health & uptime* shows version, run time, database size, free disk and table sizes, with database check, compact and clean-up of old records, plus uptime and downtime percentages for the server itself (gaps while ITCenteral was stopped are recorded), every device and every monitor over 7, 30 or 90 days. *Backups* are scheduled (every N hours or at a time of day), written locally and optionally copied to an SFTP server, with a retention policy (keep the newest N and/or delete after N days, applied locally and remotely), optional passphrase sealing, verify and download. *Certificates* and *Terminal* are below. New privilege `server.manage`.
- **Certificate expiry for every device.** WinRM, Remote Desktop, LDAPS and HTTPS certificates are read from each device, and with a credential the Windows machine store and Let's Encrypt certificates on Linux/macOS. Checked every 12 hours; a `cert.expiring` event fires when one gets inside the warning window (30 days by default). **Renew** replaces the ITCenteral WinRM certificate remotely and re-pins it; **Renew expiring** does it for all devices; Linux/macOS run `certbot renew`.
- **Multi-device terminal.** Run one command on many devices of one operating system at once (10 in parallel, up to 100 devices) with per-device output and exit code; devices of another OS are skipped; every run is audited.
- **Workflow schedules by weekday and time.** *Runs on a schedule* can be limited to chosen days and run once at a time of day (server time).
- **Wake-on-LAN.** Sleeping devices are woken before WinRM or SSH connects (needs an armed wired network card on the same segment; the enrolment command arms it).
- **Downloadable scripts.** Long enrolment and GPS install commands are offered as a `.ps1` or `.sh` file to run; commands are syntax-highlighted.
- **Alerts to helpdesk tickets plugin** (certificate expiring, backup failed, critical finding, task failed).
- Events `cert.expiring` and `backup.failed`.

### Changed

- The Windows enrolment command forces `Enable-PSRemoting -Force -SkipNetworkProfileCheck`, opens WinRM on every network profile, uses a reliable administrator check (and self-elevates when run as a file), and refreshes the pinned certificate. WinRM calls use longer timeouts and fall back to the alternative port; long scripts are uploaded in pieces instead of one oversized command line.
- Installing OS updates retries the search, resets the update proxy, restarts the update services and, on failure, reports whether the device can reach Microsoft and whether a WSUS server is configured. Known Windows error codes (such as `0x80072EE2`) now come with a plain-language hint, and PowerShell error output is cleaned of CLIXML noise.
- GitHub Actions upgraded: checkout v7, setup-node v7, setup-python v7, upload-artifact v7, download-artifact v8, attest-build-provenance v4, action-gh-release v3.
- A backend that cannot be reached returns a clear error instead of a gateway error, and slow proxies get a friendly "took too long" message in the browser.

### Fixed

- GPS page error *Cannot set properties of null (setting 'innerHTML')*; the GPS popup now fits the screen; the GPS device shows why there is no fix; location reads use the Windows location API.
- Dialogs opening several layers deep and needing several clicks to close.
- The documentation editor choice did not offer HTML or BBCode.
- *Remediate* failing with a bare "error 1": the real error is shown with a hint.

## [0.0.13] - 2026-12-08

### Added

- **Workflow runs like GitHub Actions.** Each run has its own page with a step list on the left (queued, running with a spinner, waiting, succeeded, failed, skipped, cancelled) and the selected step's log on the right, updating live while the run is going. The runs list shows status icons, a step pipeline, duration, filters (workflow and status), Re-run and Delete. **Clear finished runs** removes history for one workflow or all (runs that are running or waiting are never removed).
- **Plugin and theme languages.** A plugin or theme pack can ship `lang/<code>.json`; the strings are merged into the chosen language while the plugin is enabled (plugins can never replace core wording). `ITC.t()` and `ITC.lang()` for plugin scripts. GPS and Theme swapper include Spanish, French and German packs. See `docs/PLUGINS.md`.
- **Windows enrolment repairs everything.** The enrolment command (run as administrator) now enables WinRM, replaces the WinRM HTTPS certificate and listener (old ones removed), replaces the firewall rule for TCP 5986 and reports the new certificate fingerprint, which the server stores in place of the old one. Linux enrolment opens SSH (22) in an active ufw or firewalld, and the server re-learns the host key. Re-running the command is always safe.
- **Device page shows the pinned WinRM certificate**, with a *Trust new certificate* button.

### Changed

- **WinRM over HTTPS pins the device certificate on first connect** (like SSH host keys) instead of requiring "Allow self-signed certificate" on every device. Self-signed certificates just work; a certificate that later changes is refused unless it now chains to a CA the server trusts, or the device is re-enrolled or re-trusted. The old per-device checkbox remains as "skip certificate checks entirely (insecure)".
- Discovery waits for all ports of a host at once, retries slow hosts, probes more ports, and also counts hosts that only answer ARP (firewalled Windows PCs on the same network) or ping (routed ranges). Devices are no longer marked offline just because every probed port is filtered.
- SSH connections retry up to three times and WinRM retries when the connection could not be made (never after a request was sent), so busy or Wi-Fi devices are reached on the second try.

### Fixed

- "WinRM connection failed: the device's TLS certificate is not trusted" on every scan of a self-signed Windows device.
- `.deb` package build (the firewall scripts used a `${...}` form that electron-builder reads as a macro).
- Workflow steps now record their own status and log lines; rejected runs show the step that was rejected.

### Security

- Certificate pins are compared in constant time, are replaced only by the enrolment token holder or an administrator, and every first pin or change is written to the audit log.
- Enrolment accepts a fingerprint only as 64 hex characters, and the Windows script restricts the firewall rule to the server's address when the enrolment URL is an IP address.
- Plugin language packs are plain text only, limited in size and count, and cannot override core strings; they are inserted as text nodes.

## [0.0.12] - 2026-12-07

### Added

- **Custom roles and privileges.** Settings, *Roles*: build roles from individual privileges (view, devices, deploy, Active Directory, workflows, docs and more) on top of the read-only baseline and assign them to users. Built-in roles are unchanged.
- **Workflows** (automated and manual): step-based flows with notify, run action, approval, wait and condition steps; start them by hand, on a schedule or from an event (device offline, ticket created, GPS stolen...). Runs, approvals and history are stored and audited.
- **Interface languages with auto-detect.** 23 bundled language packs (including Arabic and Hebrew, right-to-left), picked from the browser language or in *My account, Appearance* and on the sign-in page. Anyone can add a language as a JSON file in `<data folder>/lang/`; see `docs/LANGUAGES.md`. Not every language ships, and untranslated text stays English.
- **Prism.js syntax highlighting** for all bundled languages with its Copy, language label and line-number buttons, plus Wrap and Download.
- **Documentation editors** are now Markdown, HTML and BBCode, with line numbers and Tab / Shift+Tab indentation. Existing block and diagram pages are converted automatically.
- **Active Directory: create, edit and delete users and groups.** New privilege `ad.directory`. Built-in, privileged (`adminCount=1`) and the connection's own account are refused; new accounts are created disabled, get their password over LDAPS and are enabled afterwards (a failed step removes the half-made account).
- **GPS plugin:** device click shows its details with city, state and country (offline, bundled GeoNames data, CC BY 4.0); silent background reporting (hidden task); short install commands; "last check" uses the server clock.
- **Public address setting.** Links, QR codes and install commands always use your configured domain or the server's IP address.
- **Firewall on install:** the Windows installer and the Linux `.deb` open TCP 8787 (`scripts/open-firewall.sh` for manual installs). Existing rules are removed first, so updates and re-installs never fail or duplicate.

### Changed

- **Self-signed certificate generation replaces the previous certificate** (`itcenteral.crt` / `.key`, written atomically) instead of failing when one already exists; older timestamped copies are removed.
- Reporter installers stop and remove any earlier reporter, so only one task ever runs; the reporter keeps a single-instance lock.
- Windows installer is now per-machine (it asks for administrator rights) so it can add the firewall rule.
- The *Ocean* theme-swapper alias is removed; the themes remain under *Theme swapper*.

### Fixed

- **Copy buttons no longer return an error** on plain-http (LAN) installs: one shared helper uses the clipboard API where available and a safe fallback otherwise.
- Nothing is cut off at the screen edge: button rows wrap, wide modals fit narrow screens, enrolment buttons and tabs stay on screen.
- **GPS reporters stop when the plugin is turned off:** the server answers `410 Gone` and each reporter removes its own scheduled task, timer or launch daemon.

### Security

- CodeQL "DOM text reinterpreted as HTML" (`md.js`) fixed: author content and diagram SVG now pass through vendored DOMPurify 3.2.6 (MPL-2.0 / Apache-2.0) and are then rebuilt from allow-lists; no `innerHTML` from document text.
- Custom roles cannot grant privileges the acting administrator lacks, and unmapped admin routes are denied by default.
- Plugin routes of a disabled plugin return 410 to device agents rather than leaking whether a route exists; AD write operations are admin-only, audited (passwords never logged) and restricted to the configured base DN.

## [0.0.11] - 2026-12-06

### Added

- **Easy phone enrolment.** Devices, *Connect a phone* makes a short-lived link and QR code. On iOS it installs a web-clip profile, on Android an installable web app (PWA); the phone adds itself and starts checking in (`/mobile`).
- **Deploy to Android and iOS.** Packages can carry Android (store link or APK) and iOS (store link, web clip or signed IPA) entries; phones list them under *Apps*.
- **Software tab actions.** Update or uninstall software on a device from its Software tab (admin only, audited).
- **GPS reporter that runs on the device** (Windows, Linux, macOS) so locations no longer depend on a browser tab; installers and one-liners with the correct PowerShell command (no `curl` alias error). Location services can be forced on by policy.
- **Theme swapper** (formerly *Ocean*): 15 themes, each with light and dark versions.
- **Copy button** on every code block and **alert boxes** (`> [!NOTE]`, `[!TIP]`, `[!IMPORTANT]`, `[!WARNING]`, `[!CAUTION]`) in Markdown.
- **Knowledge base screenshots** for the step-by-step articles; unedited starter articles refresh automatically.

### Changed

- **Privileges:** read-only actions (services, processes, disk, users) no longer ask for root/administrator; a privilege probe on *Test connection* reports what the account can do, and failures show a hint.
- **Windows Update** runs as a one-time SYSTEM scheduled task, fixing `E_ACCESSDENIED` over remote sessions.
- Mermaid diagrams accept the full syntax (loose mode with a safe fallback).

### Fixed

- Active Directory table corners now match the rounded card.

### Security

- Mobile enrolment links and report tokens are random, stored hashed, expiring/revocable and rate limited. Software update/uninstall is admin-only. See `SECURITY.md` for the GPS reporter token file and web-clip signing limits.

## [0.0.10] - 2026-12-06

### Changed

- **GPS map uses OpenStreetMap.** The GPS & anti-theft page now shows a real street map (pan, zoom, fit) with the device bubbles, accuracy circles and trail drawn on top, instead of a blank grid. The map footer is replaced by a small "© OpenStreetMap" credit, which the OSM licence requires. The offline outline file is no longer shipped.

### Fixed

- **Active Directory page showed only an error** when a saved secret could not be read (`vault.key` mismatch). The tabs now stay visible with the message inside the page and an **Open Connection** button, so the bind password can be re-entered.
- CodeQL findings: a no-op `replace` in the SQL highlighter (`hl.js`) and substring checks on URLs in the GPS test (the test now compares exact host names parsed from the `img-src` directive).

### Security

- The Content-Security-Policy allows images from `https://tile.openstreetmap.org` **only while the GPS plugin is enabled**; with the plugin off the policy is unchanged (`img-src 'self' data:`). Tiles are fetched by the viewer's browser, so OpenStreetMap sees that viewer's IP address and the map area viewed, but never device names or coordinates.
- Documented in `SECURITY.md`, with the OSM tile usage policy and attribution requirement.

## [0.0.9] - 2026-12-06

### Added

- **GPS & anti-theft plugin** (built in, off until an administrator enables it under Settings → Plugins). A map (pan, zoom, fit) shows each device as a bubble with its accuracy circle, a dashed location trail and live/idle/stolen state, and it refreshes as new fixes arrive. Phones and laptops share their location by opening a tracking page (`/plugin-assets/gps/track.html#<token>`), or an MDM/script can post to `/api/pub/gps/report`. Technicians can also set a location by hand. **Mark stolen** makes the device lock itself every time it reports (every 15 seconds while stolen), shows an optional message, and tries to lock reachable Windows, Linux and macOS devices immediately. Events `gps.location`, `gps.stolen` and `gps.recovered` are available to webhooks and plugins.
- **Plugin routes:** server-side plugins can expose endpoints with `api.route()` at `/api/x/<id>/...` (role checked by the server) or `/api/pub/<id>/...` (the plugin authenticates the caller, for example with a device token). First-party plugins can declare `trusted_builtin` so they do not need the global Python-plugins switch.
- **Publish a documentation space** at `{url}/docs/<space-name>`: a read-only public site with search and navigation, `noindex` by default, with per-page "hide from the published site". Protected spaces cannot be published.
- **Syntax highlighting** for code blocks in the Markdown, block and published views, offline and with escaped output only.
- **Enrolment commands** for macOS, Linux and Windows, filled in with the server address.
- **Generate certificate** button (Settings → Server): creates a self-signed ECDSA certificate with the right names and fills in the paths.
- **Starter knowledge base** (14 articles) installed once on first start, or on demand from Knowledge base.
- **Audit log pagination**, search and actor filter.

### Fixed

- Mermaid diagrams: the full Mermaid syntax now works. Diagrams run in Mermaid's `loose` mode (HTML in labels, icons, click links), the drawn SVG is still sanitised before it is attached, and labels measured at zero size are redrawn as plain SVG text.
- `InvalidToken` crash on `/api/ad/users` when `vault.key` does not match stored secrets: a clear message now names the vault key and tells you to re-enter the secrets.
- WinRM errors were hidden by `'WinRMConnector' object has no attribute 'device'`; the real self-signed certificate hint is shown again.
- Dashboard KPI bars no longer overlap the sub-text.
- The light/dark toggle icon now reflects the current theme.
- Ticket portal email is validated with custom rules (clear inline messages) on both the browser and the server.

### Security

- Public documentation is anonymous and read-only, rate limited, and never includes protected or hidden pages. Document passwords remain an access barrier, not encryption.
- GPS tokens are random, shown once and stored only as SHA-256 hashes; reports are throttled per address; stolen-mode locking is best effort (see `SECURITY.md`).
- Mermaid `loose` mode is paired with the sanitiser (scripts, frames, `on*` handlers and `javascript:` links removed) and the existing CSP (`script-src 'self'`).

## [0.0.8] - 2026-12-05

### Fixed

- **Listen address and port could not be changed in the desktop app** ("Not changed (environment variable): host, port"). The desktop shell forced `ITCENTERAL_HOST` and `ITCENTERAL_PORT`, which override the settings page. It now reads the host and port you saved in Settings → Server (`config.json`) and connects to them, and no longer sets those variables itself. The only exception is when the default port 8787 is busy; then it picks a free port for that session.
- The Server settings page has a **Restart app** button in the desktop app, so saved host, port and HTTPS changes take effect without quitting by hand.
- When a value really is locked by an environment variable (for example `ITCENTERAL_HOST` and `ITCENTERAL_PORT` in the Docker image, where the container port is meant to stay fixed), the page now names the variable and says how to unlock it.

### Security

- The desktop shell's start-up check no longer disables certificate validation (CodeQL finding). With HTTPS enabled it only checks that the port accepts connections, and it never bypasses or trusts a certificate.
- No change to the security model. Host and port still follow the order environment variable, then config file, then default, and binding to a non-loopback address still has to be chosen explicitly.

## [0.0.7] - 2026-12-05

### Fixed

- **Settings tabs could not be opened:** clicking a tab in Settings reloaded the current tab again because the address still named the old one. Tabs now navigate to their own address (`/settings/server`, ...), so Back and Forward also work.
- **Webhooks tab failed to load** ("EVENTS.map is not a function"): the list of events is now read correctly and each event shows its description as a tooltip.
- **Update check:** an unexpected HTTP status from the update server (for example a 5xx) now shows a readable error instead of an internal server error. The related test no longer depends on internet access, which had made CI fail on machines that can reach GitHub.

### Changed

- **Node 24** is now used for CI and release builds and is the version to use for development (`CONTRIBUTING.md`). JavaScript actions in the workflows run on Node 24 as well.

### Security

- Code-scanning (CodeQL) findings addressed (path handling, socket binding, DOM text): file lookups for the UI, plugin assets, plugin installs and uploaded installers now resolve paths strictly inside their folders; the port-in-use check no longer binds a socket (it probes loopback instead); diagram source is no longer stored in the DOM and rendered diagrams are cleaned before they are attached.
- Uploaded-installer lookups accept only a 64-character hex hash and are confined to the uploads folder.

## [0.0.6] - 2026-12-04

### Added

- **Documentation builder:** spaces and nested pages with three editors (Markdown, block and diagram), Mermaid diagrams, tags, search, version history with restore, conflict detection when two people edit the same page, Markdown/HTML export, and optional password protection per space or page. A document password is an access barrier in the app, **not** encryption at rest.
- **Markdown editor** with live preview for knowledge-base articles, tickets and docs. Rendering is sanitised; Mermaid runs in strict mode under the existing CSP.
- **MFA and secret keys:** TOTP authenticator apps with QR enrolment and single-use backup codes, personal API keys (`itc_...`, stored only as hashes, cannot manage MFA or mint keys), an administrator reset, and an optional "require MFA" policy.
- **Mobile device management (Android and iOS):** devices check in with a per-device token; compliance checks cover OS version, screen lock, encryption, root/jailbreak, patch level, Play Protect and more.
- **Live device updater:** devices that appear on the network or enrol themselves are added automatically and the UI refreshes without reloading.
- **Active Directory auto-detect** from DNS and the host's domain.
- **Plugins:** themes, styles, UI scripts, custom validators, a hook/event bus, and opt-in Python server hooks. See `docs/PLUGINS.md`.
- **Server configuration page:** host, port, TLS, workers and more, with environment-variable locks shown. Applying a change offers a restart.
- **Deployment from an uploaded file:** packages can use an uploaded installer (`.msi .exe .pkg .deb .rpm`) instead of a URL. Files are stored by SHA-256; Linux/macOS targets receive them over SFTP and Windows targets download from a one-time, device-bound link. The hash is verified on the device before installing. Limit set by `ITCENTERAL_MAX_UPLOAD_MB` (default 512).
- Autofill for assignees and requesters, and a form validation framework with custom validators.
- Network map, dashboard visualisers (donut, gauge, trend, bars, heatmap), MAC address of the host ITCenteral runs on, and a Compliance & MDM page.
- Clean URLs without extensions (`/devices/12`, `/portal`); old `#/` links still work.

### Changed

- New design system with four themes (light, dark, midnight, high contrast) checked for WCAG AA contrast in CI, a collapsible sidebar, a command palette (Ctrl+K) and a responsive layout without overlap.
- Discovery and device lists show the computer name only, without the domain suffix.
- The update source is fixed and no longer shown or editable in Settings; a private-repository token can only be supplied through `ITCENTERAL_UPDATE_TOKEN`.
- Select-all checkboxes toggle (select and deselect) and show the partial state.

### Fixed

- **Scan failures are explained:** a failed scan stores a reference, a code (`E-USER`, `E-PARSE`, `E-TIMEOUT`, `E-NET`, `E-DB`, `E-INTERNAL`), a message and a hint, shown on the device with a link to the Activity tab.
- **Removing a device** turns the matching network host into *unmanaged* everywhere, and duplicate addresses return a clear 409 instead of an error.
- **Internal server errors:** unexpected errors now return a reference ID instead of a bare 500, with the details in the server log. A test visits every GET endpoint to make sure none returns 500.
- Hard-to-read text and borders in dark themes.
- Plugin assets are served from `/plugin-assets/...` as the UI expects.

### Security

- `SECURITY.md` documents MFA, API keys, the plugin trust model, document passwords, webhook protections, upload handling and the one-time download links.
- Webhook targets are signed and cloud-metadata addresses are blocked.

## [0.0.5] - 2026-12-03

### Fixed

- **macOS inventory scan crash:** the Linux/macOS firewall check failed with `AttributeError` on macOS because `wc -l` pads its output with spaces (`nft:       0`). The parser now accepts padded counts, so inventory and vulnerability scans complete on macOS runners. This also fixes the two failing macOS CI tests. A regression test covers it.

## [0.0.4] - 2026-12-03

### Fixed

- **Release build failure:** `electron-builder` stopped with `<folder> not a file` (seen on macOS) and blocked the whole release. GitHub passes a missing secret as an empty string, and an empty `CSC_LINK` is read as a file path. The packaging step now removes empty signing variables and turns off certificate auto-discovery when no certificate is configured, so installers build unsigned until signing secrets are added. Windows and Linux packaging had the same risk.

### Security

- `SECURITY.md` now explains how to verify downloads (`SHA256SUMS.txt` and build-provenance attestations) and that installers are unsigned unless signing secrets are set. Vulnerability reports still go through GitHub private vulnerability reporting only.

## [0.0.3] - 2026-12-02

### Fixed

- **Release assets:** the release now includes every installer. The upload step kept the `electron/dist/` folder path inside the artifact, so the publish step (`artifacts/*`) skipped the installers. All files are now collected into one flat folder first, and the release fails before publishing if any expected file is missing. A release contains:
  - Windows: `ITCenteral-<version>-win-x64.exe` (installer) and `.msi`
  - macOS (Apple Silicon): `.dmg` and `.zip`
  - Linux: `.AppImage` and `.deb`
  - standalone server bundles for Windows, macOS and Linux
  - auto-update metadata (`latest.yml`, `latest-mac.yml`, `latest-linux.yml`), the source-install update zip and `SHA256SUMS.txt`
- **Managed hosts without sudo:** privileged commands over SSH failed with exit code 127 when `sudo` was not installed on the target (minimal containers, some BSD-style systems). They now run without elevation instead.
- **CPU details on minimal Linux hosts:** the inventory reported 0 CPU cores when `lscpu` was missing. It now falls back to `nproc` and `/proc/cpuinfo`.
- **Windows and macOS CI:** the SSH integration tests assumed a GNU/Linux userland, so four of them failed on the Windows runner. Transport-level tests now run everywhere and tests that need Linux tools run on Linux only. A regression test covers the missing-sudo case.
- The release checksum file is now generated deterministically.

### Added

- `homepage` and `repository` metadata in the desktop package.

## [0.0.2] - 2026-12-02

### Security

- Fixed code scanning alert #4 (information exposure through an exception). The TLS certificate checker no longer returns the text of SSL errors in its "Not trusted" warning; it now maps OpenSSL verification codes to fixed messages such as "self-signed certificate" or "certificate has expired".
- Error text is now only shown for ITCenteral's own user-facing error types. Library or unexpected errors are written to the server log and shown as a generic message in API responses, task logs, deployment results, monitor details, compliance results and OSV lookup notes.

### Fixed

- The Build & Release workflow now starts for tags with or without a leading `v` (`0.0.2` and `v0.0.2`). Previously only `v*.*.*` tags matched, so pushing the tag `0.0.1` did not build anything.
- The CI workflow now also runs on pushes to `master`.

### Added

- The Build & Release workflow can be started manually from the Actions tab. Tick **publish** to also create a GitHub Release tagged `v<version>` from the selected branch.

### Changed

- The default update source is now `XHiddenProjects/itcenteral`, so update checks work without extra configuration. It can still be changed in Settings → Updates or with `ITCENTERAL_REPO`.
- Repository links and issue-template contact links point at the real repository.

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


[1.0.4]: https://github.com/XHiddenProjects/itcenteral/releases/tag/v1.0.4
[1.0.3]: https://github.com/XHiddenProjects/itcenteral/releases/tag/v1.0.3
[1.0.2]: https://github.com/XHiddenProjects/itcenteral/releases/tag/v1.0.2
[1.0.1]: https://github.com/XHiddenProjects/itcenteral/releases/tag/v1.0.1
[1.0.0]: https://github.com/XHiddenProjects/itcenteral/releases/tag/v1.0.0
[0.0.15]: https://github.com/XHiddenProjects/itcenteral/releases/tag/v0.0.15
[0.0.14]: https://github.com/XHiddenProjects/itcenteral/releases/tag/v0.0.14
[0.0.13]: https://github.com/XHiddenProjects/itcenteral/releases/tag/v0.0.13
[0.0.12]: https://github.com/XHiddenProjects/itcenteral/releases/tag/v0.0.12
[0.0.11]: https://github.com/XHiddenProjects/itcenteral/releases/tag/v0.0.11
[0.0.10]: https://github.com/XHiddenProjects/itcenteral/releases/tag/v0.0.10
[0.0.9]: https://github.com/XHiddenProjects/itcenteral/releases/tag/v0.0.9
[0.0.8]: https://github.com/XHiddenProjects/itcenteral/releases/tag/v0.0.8
[0.0.7]: https://github.com/XHiddenProjects/itcenteral/releases/tag/v0.0.7
[0.0.6]: https://github.com/XHiddenProjects/itcenteral/releases/tag/v0.0.6
[0.0.5]: https://github.com/XHiddenProjects/itcenteral/releases/tag/v0.0.5
[0.0.4]: https://github.com/XHiddenProjects/itcenteral/releases/tag/v0.0.4
[0.0.3]: https://github.com/XHiddenProjects/itcenteral/releases/tag/v0.0.3
[0.0.2]: https://github.com/XHiddenProjects/itcenteral/releases/tag/v0.0.2
[0.0.1]: https://github.com/XHiddenProjects/itcenteral/releases/tag/0.0.1
