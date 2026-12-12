# Security Policy

ITCenteral stores credentials and can run commands on managed machines, so we take security reports seriously.

## Supported versions

Only the **latest release** receives security fixes. Please update (Settings → Updates, or the desktop auto-updater) before reporting, to confirm the issue still exists.

| Version | Supported |
|---|---|
| Latest release (currently 1.0.4) | Yes |
| Older releases | No |

## Verifying downloads

Every release publishes `SHA256SUMS.txt` and GitHub build-provenance attestations for the installers.

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing          # Linux (macOS: shasum -a 256 -c ...)
gh attestation verify <downloaded-file> --repo XHiddenProjects/itcenteral
```

Installers are **unsigned** unless the maintainers configure code-signing secrets, so Windows SmartScreen and macOS Gatekeeper may warn. Verify the checksum or attestation before running an unsigned installer. Download only from this repository's Releases page.

## Security features and their limits

- **MFA:** optional TOTP (RFC 6238) with single-use backup codes. A code cannot be replayed, failed attempts are rate limited, and an administrator can reset a user's MFA. Administrators can require MFA for everyone.
- **API keys:** personal `itc_...` keys act with their owner's role. They are shown once and stored only as hashes. A key cannot manage MFA or create other keys, and revoking a key takes effect immediately.
- **Documentation access restrictions:** a space or page can be limited to roles and/or named people. This is enforced on the server for every read (page, list, search, versions, exports) and write, and a restriction on a page covers its sub-pages. Administrators (built-in admin role) always have access, and a page's author keeps access to their own page, so a restriction is **not a way to hide content from administrators or from anyone with database or backup access**. Restricted spaces and pages are never published. Restrictions and passwords are independent: a restricted page can also have a password.
- **Bundled plugins (1.0.4):** `ticket-sla` and `doc-activity` expose read-only routes to signed-in users (`doc-activity` filters by the caller's documentation access and stores only page ids and times); `ticket-sla` targets can be changed by administrators only. `device-tagger` writes only the `tags` column of devices. `fleet-snapshot` and `scratchpad` are browser-only; scratchpad notes stay in the browser's local storage on that computer and are not encrypted, so do not keep passwords in them. None of them bypasses the "allow Python plugins" switch.
- **Documentation passwords:** these are an **access barrier inside ITCenteral, not encryption at rest**. Locked content is withheld from the API, search and exports until unlocked, and unlock tokens are bound to the user who unlocked. Anyone with access to the database file or a backup can read the text. Do not store secrets in documents; use the credential vault.
- **Plugins:** static plugins (themes, UI scripts) run in the browser with the signed-in user's permissions. Python plugins run inside the server with full server privileges, are **off by default**, and can never be installed from the browser. Only install plugins you have read. See `docs/PLUGINS.md`.
- **Published documentation:** a published space is readable by anyone who can reach the server, without signing in. Protected spaces cannot be published, protected and hidden pages and their children are never served, responses carry `X-Robots-Tag: noindex` unless you opt in, and requests are rate limited. Publishing is a setting administrators can switch off. Do not publish anything you would not put on a public website.
- **GPS and anti-theft plugin:** location data is personal data; tell the people whose devices you track. Device tokens are random, shown once, stored only as hashes and throttled per address, but anyone holding a token can report a location for that device. Locations come only from what a device reports or a technician enters. "Mark stolen" is **best effort**: it tells the device to lock when it next reports and tries a lock command on reachable devices. It cannot stop someone who powers the device off, wipes it or reinstalls it, and it is not a substitute for your MDM's lost mode or remote wipe. Tracking pages need HTTPS (browsers refuse location on plain HTTP except localhost). Fixes are capped at 500 per device. The map loads tiles from `tile.openstreetmap.org` in the viewer's browser (the Content-Security-Policy allows that host only while the plugin is enabled), so OpenStreetMap sees the viewer's IP address and the tile areas viewed, never device names or coordinates of other users. Follow the [OSM tile usage policy](https://operations.osmfoundation.org/policies/tiles/) and keep the small © OpenStreetMap credit (required by the ODbL licence).
- **Phone enrolment and app deployment:** the enrolment link and QR code carry a random single-purpose token (`mde_`), stored hashed, expiring, revocable and rate limited; each phone then gets its own check-in token (`mdt_`). Treat the link like a password until it is used. The iOS web-clip profile is **unsigned** (iOS shows "Not Signed"), and installing an IPA needs HTTPS and a properly signed IPA.
- **GPS reporter:** the Windows and Linux reporters keep a per-device report token (`gpt_`, hashed on the server) in a file that local users of that computer can read; it can only submit that device's location. Location services are forced on through OS policy where the platform allows it, and tell the people being tracked. Phones only report while the tracking page is open; macOS needs CoreLocationCLI. Locking is best effort.
- **The agent:** managed computers run a small agent (PowerShell on Windows, POSIX shell on Linux and macOS) that makes **outbound HTTPS connections only**; nothing listens on the managed computer and no inbound firewall port, WinRM or SSH is needed. The agent runs as **SYSTEM / root**, so anyone who can run a script from ITCenteral can run it as that account: treat administrator access to ITCenteral as administrator access to every computer with an agent.
- **Agent identity:** installers carry a multi-use **enrolment key** (`enr_`, stored hashed, expiring between 1 hour and 90 days, revocable on the Agents page). Because the installer file contains that key, treat the file like a password and let the key expire. After enrolment each computer holds its own agent token (`agt_`), stored on the server only as a SHA-256 hash and in a file readable only by SYSTEM/root on the computer. Revoking a token disconnects that computer at once.
- **Agent log and self-repair:** every Windows, Linux and macOS agent keeps `agent.log` in its folder (readable only by SYSTEM/root and administrators, like the rest of that folder). Administrators can read its last lines from the console, which runs a fixed read-only command through the agent and is audited. It records events and error messages, never the token, enrolment key or job contents. At start the agent may rewrite its own scheduled task (SYSTEM only) to restart every minute; it changes nothing else on the computer.\n- **Server certificate trust:** with a CA-issued certificate the agent uses normal verification. With the built-in self-signed certificate the installer pins it (certificate SHA-256 on Windows, public-key pin with curl on Linux/macOS); a different certificate is refused.
- **Jobs, heartbeats and results:** while a job runs, its agent sends a heartbeat every 15 s with the last few KB of the job's output (stored with the job and shown to administrators in the backup progress view). Output can contain paths and other details of what the job did, so it is admin-only like job logs, never contains the agent token, and is dropped with the job after 14 days. Heartbeat, result, upload and download endpoints accept only the owning agent's token. Jobs are only handed to the agent that owns them, expire if not collected, and are audited. Backups are uploaded and restore archives downloaded through per-job endpoints that accept that agent's token only, with names checked against a fixed pattern. Agent updates are offered only by the server the agent already trusts (automatic update can be turned off on the Agents page).
- **Mobile devices:** iOS/iPadOS use a signed-in web clip profile and Android uses the installable page; neither can receive pushed commands, so they check in only while the app or page is used. They carry the single-purpose phone enrolment token described above.
- **Upgrading to 1.0.0:** the update runs a one-time clean-up (flag `cleanup_1_0_0`) that removes the retired WinRM/SSH connection data, the old enrolment token and old backup policy from the server, and queues a one-time clean-up job on each computer the first time its agent connects (ITCenteral's WinRM HTTPS listener, certificates, firewall rules and renewal task, and temporary files). WinRM itself is left enabled; turn it off yourself if nothing else uses it.
- **Backups:** plans run on this server or through an agent. Archives that land on this server are sealed with a passphrase (`.itcbak`, scrypt + Fernet, chunked); Windows full-server and volume images are written by `wbadmin` straight to a dedicated drive or share and are not sealed, so protect that target. A backup holds whatever you include, up to the whole server, which can contain `vault.key`, `jwt.key` and the HTTPS key: keep backups as protected as the server. Backup management is admin-only (`server.manage`) and audited; restore targets are checked and restores need administrator/root rights on the destination. SFTP copies trust the host key on first use.
- **Uninstall and data removal:** the data folder holds the database, `vault.key`, `jwt.key`, HTTPS keys and backups, so removing ITCenteral does **not** delete it by default. Deleting is always an explicit choice: the Windows uninstaller asks (default No, never during an update or a silent uninstall), `apt purge` deletes, `ITCenteral --reset-data` asks once, and `scripts/uninstall.sh --purge-data` / `scripts/uninstall.ps1 -PurgeData` require typing `DELETE` unless `--yes` is passed. These remove only ITCenteral's own folders; copies you made elsewhere (exported backups, SFTP copies, backup drives or shares) are not touched, and deletion is not secure erasure. Agents on managed computers are removed from the Agents page (or the installer's uninstall option), not by uninstalling the server.
- **Privileges and software actions:** read-only views do not need elevation; actions that change a computer run through the agent as SYSTEM/root, are admin-only and written to the audit log.
- **Firewall:** the server installers add one inbound rule for the ITCenteral port. The agent installers add only an **outbound** allow rule for that port.
- **Certificate monitoring:** expiry is read from certificates a device presents and, through its agent, its certificate store (read-only). Renewal on Linux/macOS runs `certbot renew` and is admin-only and audited; Windows certificates are renewed by whatever issued them.
- **Custom roles:** a custom role is the read-only baseline plus ticked privileges. An administrator can only grant privileges they hold themselves, routes without a privilege mapping are denied to non-admins, and role changes are audited.
- **Workflows:** only users with `workflows.manage` can create or edit flows; running one needs `workflows.run`. A flow's action steps use the same privilege checks as the matching manual action, approval steps record who answered, and flows cannot trigger on their own events (no recursion).
- **Code and document rendering:** Markdown, HTML and BBCode are cleaned by DOMPurify and then rebuilt from allow-lists (no author text reaches `innerHTML`); Prism only highlights text content already in the page.
- **Active Directory changes:** creating, editing and deleting users and groups is admin-only (`ad.directory`), audited without passwords, limited to the configured base DN, and refuses built-in or privileged accounts and groups and the account ITCenteral binds with. Passwords are only set over LDAPS.
- **GPS reporter off-switch:** when the GPS plugin is turned off the server answers reporters with `410 Gone` and each reporter removes its own scheduled task, timer or launch daemon. A device that is offline stays installed until it next reaches the server; remove it manually with the uninstall script if needed.
- **Error detail:** backup, SFTP, certificate and terminal failures show fixed, user-safe messages in the browser; the details are written to the server log.
- **Terminal:** running one command on many devices needs the same privilege as running a script (`devices.admin_actions`), is limited to 100 devices and 10 at a time, is confirmed in the browser and is written to the audit log for every device. Treat it as remote code execution for administrators.
- **Alerts to helpdesk tickets plugin:** a Python plugin (off by default, like all of them) that only creates tickets; it needs "allow Python plugins" turned on by an administrator.
- **Discovery:** besides TCP probing it sends one ICMP echo and one NetBIOS node-status query (UDP 137) to addresses that answered ARP or a port, and reads the local ARP table; it reads nothing from the hosts beyond what those replies expose. Probing uses short TCP connects, ARP-table lookups and the system `ping`; it sends nothing beyond that and only to addresses in the range you enter.
- **Workflow history:** clearing runs needs the `workflows.manage` privilege and is audited; running and waiting runs cannot be cleared.
- **Plugin language packs:** merged only while the plugin is enabled, plain text only, size-limited, and unable to replace core strings (so a plugin cannot re-label buttons such as "Delete").
- **Language packs:** packs are static JSON text inserted as text nodes (never HTML); a pack in the data folder can only change wording.
- **Content-Security-Policy:** scripts, connections and frames stay restricted to the application itself. The only external host ever added is `tile.openstreetmap.org` for images, and only while the GPS plugin is enabled. Turn the plugin off, or block that host, if viewers must not contact OpenStreetMap.
- **Vault key:** secrets are sealed with `vault.key` in the data folder. If the key is lost or replaced, stored credentials cannot be read and must be entered again; ITCenteral reports this as a clear error rather than a crash. Back up `vault.key` with the database.
- **Diagrams:** Mermaid runs in `loose` mode so its full syntax works. The rendered SVG is sanitised before display, and the CSP blocks inline scripts, but treat diagrams in documents from untrusted authors as you would any rich content.
- **Certificates:** the built-in generator creates a self-signed ECDSA P-256 certificate (up to 825 days) with the key stored mode 0600 in the data folder. Browsers will warn about it; use a certificate from your own CA for production.
- **Webhooks:** payloads are signed with an HMAC, and loopback, link-local and cloud-metadata targets are refused.
- **Deployment uploads:** only administrators can upload (`.msi .exe .pkg .deb .rpm`, size capped by `ITCENTERAL_MAX_UPLOAD_MB`). Files are stored by SHA-256 and the server computes the hash itself. The hash is verified on the target before anything is installed. Unreferenced files are deleted after 24 hours. Windows targets fetch the file from a one-time link bound to the device's IP address, valid for 30 minutes and at most two downloads; Linux and macOS targets receive it over SFTP. Serve ITCenteral over HTTPS when targets download over the network.
- **Update source:** the update repository is fixed in the application and not user-editable. A token for a private repository can only come from the `ITCENTERAL_UPDATE_TOKEN` environment variable.
- **Errors and logs:** unexpected errors return a reference ID; stack traces stay in the server log in the data folder and are never sent to the browser.

## Listen address and HTTPS

ITCenteral listens on `127.0.0.1` by default. Choosing `0.0.0.0` (all interfaces) in Settings → Server, or serving deployment downloads to Windows devices, exposes the service to your network: use HTTPS (a certificate and key in the same settings page, or a TLS reverse proxy) and a firewall. A value set by an environment variable always wins over the settings page, which is shown as locked.

## Automated code scanning

The repository is scanned with CodeQL. Findings are triaged and fixed in the next release; the release notes list security-relevant fixes under **Security**. Uploaded or extracted files are always resolved inside a fixed folder (UI files, plugin assets, installer uploads), and the server never binds a network socket just to test a setting.

## Reporting a vulnerability

**Please do not open a public issue, discussion, or pull request for a security problem.**

Report it privately using GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Only the maintainers can see the report.

Please include:

- The affected version and how you run ITCenteral (source, Docker, desktop, service).
- A clear description of the issue and its impact.
- Steps to reproduce, or a proof of concept.
- Any suggested fix, if you have one.

Do not include real credentials or data from systems you do not own.

## What to expect

- We aim to acknowledge reports within **3 business days**.
- We aim to provide an initial assessment within **10 business days**, and to keep you updated until it is resolved.
- When a fix is released, we will credit you in the release notes if you wish, and publish an advisory for significant issues.
- We ask for reasonable time to ship a fix before you disclose the issue publicly.

## Scope

Of particular interest:

- Authentication or authorization bypass, privilege escalation between roles.
- Command or script injection through any parameter (devices, packages, actions, AD, network tools).
- Exposure or weak protection of stored credentials, tokens, or the vault key.
- Cross-site scripting or request forgery in the web UI or desktop shell.
- Flaws in the self-update path (checksum verification, archive extraction, rollback).
- Server-side request forgery or unsafe network scanning behavior.

Out of scope:

- Findings that require an already-compromised admin account or host, beyond what an admin can legitimately do (administrators can run scripts by design).
- Running ITCenteral exposed to the internet without HTTPS or network controls, contrary to the documentation.
- Self-signed certificate warnings when the "allow self-signed" device option was enabled deliberately.
- Missing hardening on the managed machines themselves.
- Denial of service through unrealistic volumes of requests, and reports from automated scanners with no demonstrated impact.

## Good-faith research

If you act in good faith, avoid privacy violations and service disruption, and give us a chance to fix the problem before disclosure, we will not pursue action against you.

## Operating ITCenteral safely

See "Security model" in the [README](README.md): run it behind HTTPS, restrict network access, keep enrolment keys short-lived, and back up the vault key with the database.
