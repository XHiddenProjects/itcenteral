# Security Policy

ITCenteral stores credentials and can run commands on managed machines, so we take security reports seriously.

## Supported versions

Only the **latest release** receives security fixes. Please update (Settings → Updates, or the desktop auto-updater) before reporting, to confirm the issue still exists.

| Version | Supported |
|---|---|
| Latest release (currently 0.0.x, 0.0.15) | Yes |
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
- **Documentation passwords:** these are an **access barrier inside ITCenteral, not encryption at rest**. Locked content is withheld from the API, search and exports until unlocked, and unlock tokens are bound to the user who unlocked. Anyone with access to the database file or a backup can read the text. Do not store secrets in documents; use the credential vault.
- **Plugins:** static plugins (themes, UI scripts) run in the browser with the signed-in user's permissions. Python plugins run inside the server with full server privileges, are **off by default**, and can never be installed from the browser. Only install plugins you have read. See `docs/PLUGINS.md`.
- **Published documentation:** a published space is readable by anyone who can reach the server, without signing in. Protected spaces cannot be published, protected and hidden pages and their children are never served, responses carry `X-Robots-Tag: noindex` unless you opt in, and requests are rate limited. Publishing is a setting administrators can switch off. Do not publish anything you would not put on a public website.
- **GPS and anti-theft plugin:** location data is personal data; tell the people whose devices you track. Device tokens are random, shown once, stored only as hashes and throttled per address, but anyone holding a token can report a location for that device. Locations come only from what a device reports or a technician enters. "Mark stolen" is **best effort**: it tells the device to lock when it next reports and tries a lock command on reachable devices. It cannot stop someone who powers the device off, wipes it or reinstalls it, and it is not a substitute for your MDM's lost mode or remote wipe. Tracking pages need HTTPS (browsers refuse location on plain HTTP except localhost). Fixes are capped at 500 per device. The map loads tiles from `tile.openstreetmap.org` in the viewer's browser (the Content-Security-Policy allows that host only while the plugin is enabled), so OpenStreetMap sees the viewer's IP address and the tile areas viewed, never device names or coordinates of other users. Follow the [OSM tile usage policy](https://operations.osmfoundation.org/policies/tiles/) and keep the small © OpenStreetMap credit (required by the ODbL licence).
- **Phone enrolment and app deployment:** the enrolment link and QR code carry a random single-purpose token (`mde_`), stored hashed, expiring, revocable and rate limited; each phone then gets its own check-in token (`mdt_`). Treat the link like a password until it is used. The iOS web-clip profile is **unsigned** (iOS shows "Not Signed"), and installing an IPA needs HTTPS and a properly signed IPA.
- **GPS reporter:** the Windows and Linux reporters keep a per-device report token (`gpt_`, hashed on the server) in a file that local users of that computer can read; it can only submit that device's location. Location services are forced on through OS policy where the platform allows it, and tell the people being tracked. Phones only report while the tracking page is open; macOS needs CoreLocationCLI. Locking is best effort.
- **Privileges and software actions:** read-only views run without root/administrator; Windows updates run as a one-time SYSTEM scheduled task; update/uninstall of software is admin-only and written to the audit log.
- **Custom roles:** a custom role is the read-only baseline plus ticked privileges. An administrator can only grant privileges they hold themselves, routes without a privilege mapping are denied to non-admins, and role changes are audited.
- **Workflows:** only users with `workflows.manage` can create or edit flows; running one needs `workflows.run`. A flow's action steps use the same privilege checks as the matching manual action, approval steps record who answered, and flows cannot trigger on their own events (no recursion).
- **Code and document rendering:** Markdown, HTML and BBCode are cleaned by DOMPurify and then rebuilt from allow-lists (no author text reaches `innerHTML`); Prism only highlights text content already in the page.
- **Active Directory changes:** creating, editing and deleting users and groups is admin-only (`ad.directory`), audited without passwords, limited to the configured base DN, and refuses built-in or privileged accounts and groups and the account ITCenteral binds with. Passwords are only set over LDAPS.
- **GPS reporter off-switch:** when the GPS plugin is turned off the server answers reporters with `410 Gone` and each reporter removes its own scheduled task, timer or launch daemon. A device that is offline stays installed until it next reaches the server; remove it manually with the uninstall script if needed.
- **Firewall and certificates:** installers add one inbound rule for the default port (Windows: private and domain profiles; Linux: ufw or firewalld when active) after removing any earlier rule. Opening the port only matters if you change the listen address from `127.0.0.1`; use HTTPS and a strong admin password before doing so. Regenerating the self-signed certificate replaces the old key and certificate files; restart the server to use the new one.
- **WinRM certificate pinning:** for `winrm-https` the server stores the SHA-256 fingerprint of the device's certificate on first connect (trust on first use, same model as SSH host keys). Later connections must present the same certificate; a changed one is accepted only if it chains to a CA this server trusts, otherwise the connection is refused until the device is re-enrolled (the enrolment script reports its new fingerprint) or an administrator chooses *Trust new certificate*. Pins and re-pins are audited. TOFU cannot detect an attacker who is already in the middle on the very first connection; enrolling from the device itself avoids that, because the fingerprint arrives over the enrolment channel. "Skip certificate checks entirely" disables this protection for that device.
- **Enrolment script privileges:** the Windows command must run as administrator because it changes the WinRM listener, certificate store and firewall. It restricts the new firewall rule to the server's IP when the enrolment URL is an IP address. Read the command before running it; it is shown in full in the dialog.
- **Wake-on-LAN:** before connecting, the server sends a standard magic packet (UDP broadcast on the device's own network) to a device that does not answer. It reveals nothing and only reaches devices whose MAC address ITCenteral already knows. The enrolment command arms the network card so a sleeping computer can be woken; disable that in the adapter settings if you do not want it.
- **WinRM reachability:** the enrolment command opens TCP 5985 and 5986 on **every** network profile (a Public-profile rule used to be limited to the local subnet, which made remote connections time out), restricted to the server's address when it is known, and sets `LocalAccountTokenFilterPolicy` so local administrator accounts can manage the machine remotely. That policy weakens a Windows remote-UAC protection: use a dedicated management account with a long passphrase, and prefer domain accounts where you can.
- **Long scripts:** scripts too long for one command line are uploaded to a temporary file in pieces over the same authenticated session and removed afterwards; nothing is exposed on the network beyond WinRM or SSH itself.
- **Server management (`server.manage`, admin by default):** backups contain whatever you choose to include, up to the whole server (database, `vault.key`, `jwt.key`, the HTTPS private key, installers, logs), so backup folders are created with mode 0700 and **a backup that includes the keys or the HTTPS key is refused unless it is sealed with a passphrase** (scrypt, then Fernet in 4 MB pieces). The key plus the database decrypts every saved credential, so protect backup destinations like the server itself. The passphrase is stored only in sealed form. SFTP destinations use a saved credential, trust the host key on first use and refuse a changed key. Backup names are validated and resolved from the folder listing, so downloads, verification and deletion cannot leave the backup folder; symbolic links are never followed into a backup.
- **Whole-system backups:** capturing the operating system needs administrator / root rights, which ITCenteral never acquires by itself: Windows uses the operating system's own `wbadmin`, Linux uses `tar` (as root, or through passwordless `sudo -n tar` that you grant), macOS uses `tmutil` or `tar`. All commands are built from fixed arguments plus validated values (the image target must be a drive letter or a UNC share; nothing is passed through a shell). An operating-system archive contains every file on the machine, including secrets, so it is sealed with the backup passphrase when one is set; always set one, and protect SFTP destinations and share targets like the server itself. System-information files stored in the data backup list installed software and network settings.
- **Restore:** admin-only and audited. It only stages files; they are applied at the next start, archive member names are checked (no absolute paths, `..`, drive letters or backslashes), and every replaced file is moved to a `restore-previous-<time>` folder rather than deleted. Restoring `vault.key` or `jwt.key` replaces the keys that protect saved secrets and sign sessions (everyone is signed out), so restore them only from a backup you trust.
- **Error detail:** backup, SFTP, certificate and terminal failures show fixed, user-safe messages in the browser; the details are written to the server log.
- **Certificate monitoring and renewal:** checking reads the certificates a device presents on its TLS ports and, with a credential, its machine store (read-only). Renewal is admin-only, audited, and limited to the certificate ITCenteral created (`ITCenteral WinRM`) on Windows, or `certbot renew` on Linux/macOS; certificates from your own CA are never changed. The new fingerprint is pinned after the swap.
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

See "Security model" in the [README](README.md): run it behind HTTPS, restrict network access, use dedicated least-privilege service accounts for managed machines, and back up the vault key with the database.
