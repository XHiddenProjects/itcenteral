"""Starter knowledge base: how to use ITCenteral. Added on first run (or from Helpdesk > Knowledge base > Add starter articles).
Existing articles with the same title are never overwritten, so edits made by your team are safe."""

ARTICLES = [
    ("Welcome: how ITCenteral works", "start,overview", """# Welcome to ITCenteral

ITCenteral is an IT operations console. A small **agent** on each managed computer connects out to it (no inbound ports, no WinRM or SSH) and ITCenteral collects information on demand. Phones and tablets (Android and iOS) check in on their own.

![The dashboard](/kb/dashboard.png)

## The main areas

| Area | What it is for |
| --- | --- |
| **Dashboard** | Health at a glance: devices online, critical findings, compliance score, trends. |
| **Devices** | Your inventory. Add a device, scan it, see its software, patches and compliance. |
| **Vulnerabilities** | Findings matched against known vulnerabilities, with exploited ones flagged. |
| **Compliance & MDM** | Baseline checks for Windows, Linux, macOS, Android and iOS. |
| **Helpdesk** | Tickets, plus this knowledge base. |
| **Deployment** | Install or remove software from a URL or an uploaded installer. |
| **Documentation** | Your team's wiki: Markdown, blocks and diagrams, with optional passwords and public publishing. |
| **Network** | Discovered hosts and a map. Hosts without a device are shown as *unmanaged*. |
| **Active Directory** | Look up users and reset passwords or unlock accounts. |
| **Jobs & tasks** | Scheduled scans and what ran. |
| **Settings** | Accounts, credentials, server, discovery, webhooks, plugins, updates, logs. |

## A good first hour

1. Create your own account's **MFA** (Settings, My account).
2. Add a **credential** (Settings, Credentials) for the accounts ITCenteral will log in with.
3. Add your first **device** (Devices, Add device) and press **Scan**.
4. Turn on **Live discovery** (Settings) so new machines appear by themselves.
5. Read *Connecting a Windows computer*, *Connecting Linux and macOS* and *Phones and tablets*.

> [!TIP]
> Press **Ctrl+K** anywhere to search pages and devices.

Open **Settings, My account, Appearance** to pick a look from the **Theme swapper**: 15 themes, each with a light and a dark version."""),

    ("Roles and who can do what", "start,security,accounts", """# Roles

| Role | Can |
| --- | --- |
| **Viewer** | Look at everything allowed for their role. No changes. |
| **Technician** | Add and scan devices, work tickets, edit the knowledge base, use Active Directory actions, run deployments. |
| **Admin** | Everything, including users, credentials, server settings, plugins, webhooks and updates. |

Create accounts under **Settings, Users**. Give people the lowest role that lets them do their job. Admins can require **multi-factor authentication** for everyone and can reset someone's MFA if they lose their phone.

> Passwords need at least 12 characters. Long passphrases are better than complicated short ones."""),

    ("Connecting a computer: the ITCenteral agent", "devices,agent,windows,linux,macos,android,ios", """# Connecting a computer: the agent

Each computer runs a small **agent** that connects *out* to ITCenteral over HTTPS. Nothing listens on the computer, so no inbound firewall port, WinRM or SSH is needed.

## Install

1. Open **Agents**. Check the address computers should use to reach ITCenteral (it must be reachable from them) and press **Save**.
2. Download the installer for the operating system:
   - **Windows:** `itcenteral-agent-windows.ps1`. Right-click, *Run with PowerShell*. It asks for administrator rights, installs a scheduled task that runs as SYSTEM and adds an outbound firewall rule for the ITCenteral port.
   - **Linux:** `sudo sh itcenteral-agent-linux.sh` (a systemd service, or cron when systemd is missing).
   - **macOS:** double-click `itcenteral-agent-macos.command` (a LaunchDaemon).
3. The computer appears under **Devices** within a minute and is inventoried.

Each download contains a short-lived **enrolment key**. Treat the file like a password; revoke keys on the Agents page.

## Everyday use

- The agent updates itself when ITCenteral is updated (switch off under *Agents*).
- **Ping agent** on a device checks the connection; **Update** and **Uninstall** are on the Agents page.
- A computer that is off or asleep shows *agent offline*. Quick actions fail straight away; backups and queued jobs wait until it returns.

## Troubleshooting

- **Never appears:** the computer cannot reach the ITCenteral address (DNS, firewall, proxy). Open the address in a browser on that computer.
- **Certificate refused:** with the built-in self-signed certificate the agent pins it; if you replace the certificate, reinstall the agent or use a trusted certificate.
- **Upgrading from an older version:** ITCenteral removes its old WinRM certificates, firewall rules and temporary files once per computer the first time its agent connects. WinRM itself is left on.
"""),

    ("Phones: Android and iPhone/iPad agents", "agent,android,ios,mobile", """# Phones and tablets

Phones cannot run a command agent without an app-store app or an MDM. Instead:

- **iPhone / iPad:** on the Agents page press *iOS profile*, open the link on the device and install the web-clip profile.
- **Android:** scan the QR code from the Agents page (or the device's *Mobile* dialog) and install the page to the home screen.

They check in while the page is open. See *Phones and tablets (Android and iOS)* for location and policies.
"""),

    ("Phones and tablets (Android and iOS)", "mdm,android,ios,mobile", """# Phones and tablets

Mobile devices cannot be reached from outside, so they **check in** with ITCenteral.

## The easy way: a link or QR code

![Connect a phone](/kb/connect-phone.png)

1. Devices, **Connect a phone**.
2. Choose *Android* or *iOS* and give the phone a name.
3. Scan the **QR code** with the phone, or send it the link.
4. On **iOS** install the downloaded profile (Settings, Profile Downloaded). On **Android** open the page and choose *Install app* / *Add to Home screen*.

The phone adds itself as a device and starts checking in. Links expire and work once per phone.

> [!TIP]
> Use HTTPS on the server (Settings, Server): phones and the install prompts require it.

Software can be deployed to phones too: give a package an **Android** or **iOS** entry (store link, APK or IPA) and the phone page lists it under *Apps*.

## The manual way

1. Devices, **Add device**: choose *Android* or *iOS*. No address is needed.
2. Open the device and press **Create check-in token**. It is shown once.
3. Your management app or script sends the device's status to `POST /api/mobile/checkin` with the token in the `X-Device-Token` header.

```bash
curl -X POST https://YOUR-SERVER/api/mobile/checkin \\
  -H "X-Device-Token: mdt_..." -H "Content-Type: application/json" \\
  -d '{"os_version":"14","passcode_set":true,"encrypted":true,"jailbroken":false}'
```

## Compliance checks

ITCenteral judges the reported status against the minimum versions set under **Settings, Mobile** and checks for: screen lock, storage encryption, root or jailbreak, a recent security patch (Android), and more. A rooted or jailbroken phone always fails.

Find results under **Compliance & MDM**, filtered by platform.

> [!WARNING]
> A phone can only share its location while the ITCenteral page is open on it. Always-on tracking needs a management app from your MDM provider."""),

    ("Finding computers automatically", "discovery,network", """# Finding computers automatically

## Live discovery

Settings, **Live discovery**: choose the network ranges (for example `192.168.1.0/24`) and how often to look. New hosts appear under **Network** as *unmanaged*; **Adopt** creates a device for them, then install the agent on it from **Agents**.

Hosts are shown by their computer name only (no domain suffix).

### Why a host shows no open ports

Many computers (Windows with its firewall on, for example) silently drop every connection except the ones they need. ITCenteral scans a modest number of addresses at a time and retries, and also uses ICMP, ARP and NetBIOS to learn the name and type. A host that answers nothing is listed without ports.
"""),

    ("Scans, vulnerabilities and compliance", "scan,vulnerabilities,compliance", """# Scans, vulnerabilities and compliance

## Scanning a device

![A device page](/kb/device-overview.png)


Open Devices, pick a device, press **Scan**. ITCenteral connects, reads the operating system, software, patches and security settings, and stores the result. Scans also run on the schedule under **Jobs & tasks**.

If a scan fails, the device shows why: a plain-English message, a hint, and a short **reference** (like `a1b2c3`) that matches a detailed entry in **Settings, Logs**.

| Code | Meaning |
| --- | --- |
| E-USER | Something to fix in your settings, such as a missing credential. |
| E-NET | The device could not be reached or the certificate was refused. |
| E-TIMEOUT | It took too long. Try again or check the network. |
| E-PARSE | The device answered with something unexpected. |
| E-DB | A problem with the ITCenteral database. |
| E-INTERNAL | An unexpected bug. Send the reference to your administrator. |

## Software on a device

![The Software tab](/kb/device-software.png)

The **Software** tab lists what is installed. Press **Update** (shown when an update exists) or **Uninstall** on a row, then confirm. Only admins can do this, and it is written to the audit log.

## Vulnerabilities

Installed software is matched against known vulnerabilities. Findings marked **KEV** are known to be exploited in the wild: fix those first.

## Compliance

Each device is checked against a baseline for its platform. Use **Compliance & MDM** for the overall score and the failing checks."""),

    ("Deploying software", "deployment,packages", """# Deploying software

Deployment installs or removes a package on many devices at once.

## Create a package

![The deployment page](/kb/deployment.png)

![The new package form](/kb/new-package.png)


Deployment, **Add package**. For each operating system choose where the installer comes from:

- **From a URL**: give the download address and its **SHA-256** hash. The device checks the hash before installing.
- **Upload a file**: choose an installer (`.msi`, `.exe`, `.pkg`, `.deb` or `.rpm`). ITCenteral stores it and works out the hash itself.

Packages can also target **Android** and **iOS**. Give an Android package a store link or APK and an iOS package a store link, a web-clip or a signed IPA (iOS needs HTTPS to install an IPA).

Add installer arguments if needed (for example `/qn` for a silent MSI install).

## How uploaded files reach devices

- **All operating systems**: the device's agent downloads it from a **one-time link** that works only for that device, for 30 minutes. This needs ITCenteral to listen on a network address (not only `127.0.0.1`): see *HTTPS and server settings*.

## Run it

Pick the package, choose **Install** or **Uninstall**, select devices and start. Results show per device. Deployments are logged in the audit log."""),

    ("Helpdesk and the request portal", "helpdesk,tickets,portal", """# Helpdesk

Create tickets under **Helpdesk, Tickets**. Assignee and requester fields suggest people as you type. Write the description in Markdown: headings, lists and code blocks work, and code is colour-highlighted when you name a language (for example <code>```bash</code>).

![The helpdesk](/kb/helpdesk.png)

## The public request portal

Turn it on in Settings, then give staff the address `/portal`. People fill in name, email, subject and details; an invalid email address is rejected before anything is sent. Submissions are rate limited and appear as tickets in the *portal* category.

## Knowledge base

Write short, searchable articles here, with tags. Technicians can add and edit; everyone can read."""),

    ("Documentation: spaces, editors and publishing", "docs,wiki,publishing", """# Documentation

Documentation is your team's wiki. Make a **space** for each topic (for example *Runbooks*) and add pages inside it.

![The documentation page](/kb/docs.png)

## Three editors

| Editor | Best for |
| --- | --- |
| **Markdown** | Writing quickly, with a live preview. |
| **Blocks** | Notion-style editing: move, duplicate and change block types. |
| **Diagram** | Mermaid flowcharts, sequence diagrams and more. |

Press the **Copy** button on any code block to copy it. Quote blocks starting with `> [!NOTE]`, `[!TIP]`, `[!IMPORTANT]`, `[!WARNING]` or `[!CAUTION]` become coloured alert boxes.

> [!NOTE]
> Like this one.

Code blocks are highlighted for shell, PowerShell, Python, JavaScript, JSON, YAML, SQL, HTML, CSS and more.

## Passwords

A space or page can have a password. It keeps people out of the app's views, search and exports until it is entered. **It is not encryption**: someone with the database file can still read the text. Keep secrets in **Credentials**, not in documents.

## Publishing

Publish a space to make it readable by **anyone who can reach your server** at `/docs/space-name`, without signing in. Password-protected pages are never published. Unpublish at any time."""),

    ("Accounts, MFA and API keys", "security,mfa,accounts,api", """# Accounts, MFA and API keys

![My account](/kb/account.png)

## Two-step verification (MFA)

Settings, My account, **Set up MFA**. Scan the QR code with an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Authy) and enter the 6-digit code. You get **10 backup codes**: each works once. Store them somewhere safe.

Lost your phone? An admin can reset your MFA under Settings, Users.

## API keys

Settings, My account, **New key**. A key looks like `itc_...`, is shown **once**, and acts with your role:

```bash
curl -H "Authorization: Bearer itc_..." https://YOUR-SERVER/api/devices
```

Keys cannot manage MFA or create other keys. Revoke a key to stop it working immediately.

## Changing your password

Settings, My account, Change password (at least 12 characters)."""),

    ("HTTPS and server settings", "server,https,settings", """# HTTPS and server settings

Settings, **Server** controls the listen address, port, sign-in length, workers, log level and HTTPS.

## Listen address

- `127.0.0.1`: only this computer can open ITCenteral.
- `0.0.0.0`: every computer on the network can reach it. Use HTTPS and a firewall.

Changes apply after a restart (the page offers a button). If a value is locked, an **environment variable** is overriding it: the page names the variable.

![Server settings](/kb/settings-server.png)

## HTTPS in one click

Press **Generate self-signed certificate**. The form is filled in with this computer's names and addresses; press Generate, then **Save** and restart. Browsers warn about self-signed certificates until the certificate is trusted on each computer; use **Download certificate** to install it. For a production setup use a certificate from your own CA or a public one, or put a TLS reverse proxy in front.

## Backups

**Server, Backups** uses backup plans: entire server, volumes or files, on chosen weekdays and times, to a disk, share or the ITCenteral server, with retention rules and an optional SFTP copy. Archives held on the server are sealed with a passphrase. Use **Verify** and **Restore...** on the files, and the **Recovery guide** for bare-metal recovery.

By hand: back up the **data folder** (database, `vault.key`, `jwt.key`, uploads, plugins). `vault.key` encrypts saved passwords and tokens: **a database restored without its `vault.key` cannot decrypt them**, and you will have to re-enter credentials."""),

    ("Server management: uptime, backups, certificates and the terminal", "server,backups,uptime,certificates,terminal", """# Server management

Open **Server** in the sidebar (administrators).

## Health and uptime
Shows version, running time, database size, free disk and uptime for servers, devices and monitors. Deleted monitors and devices disappear from the table.

## Backups
Works like Windows Server Backup. Create a **backup plan**:

- **Computer:** this server, or any computer with the agent.
- **What:** *Entire server* (all volumes plus the system, for bare-metal recovery; on Windows also system state, using VSS), *Specific volumes*, or *Files & folders*.
- **When:** tick weekdays and a time, or run every N hours; **Run now** makes a one-time backup.
- **Where:** a disk on the computer (internal, external, USB), a network share, or the ITCenteral server (files and Linux/macOS only). Windows images need a dedicated drive such as `E:` (versions managed automatically) or a share like `\\nas\backups` (only the latest backup is kept).
- **How long:** keep the newest N and/or delete older than N days.
- **Protection:** archives stored on the ITCenteral server are sealed with the passphrase from *Backup storage* (`.itcbak`). Windows images are written by `wbadmin` straight to the target and are not sealed. An optional SFTP copy is available.

**Verify**, **Download**, **Delete** and **Restore...** work on files held on the server; the **Recovery guide** shows commands for same-server restores and bare-metal recovery on different hardware for Windows, Linux and macOS. Sealed files open anywhere with `python scripts/itcbak.py`.

A failed scheduled backup raises the `backup.failed` event, which webhooks, workflows and the *Alerts to helpdesk tickets* plugin can use.

## Certificates
Every device's certificates are checked every 12 hours through its agent. Renewal runs `certbot renew` on Linux/macOS devices that have it; Windows certificates are renewed by whatever issued them.

## Terminal
Runs one command on many selected devices at once through their agents and shows each result. Every run is audited.
"""),

    ("Plugins, themes and integrations", "plugins,themes,webhooks", """# Plugins, themes and webhooks

## Plugins

![The plugins page](/kb/plugins.png)

Settings, **Plugins** lists add-ons. A plugin can add colour themes, pages and form checks, and (if allowed) server-side code. Only install plugins you trust: server-side plugins run with the server's full privileges.

Built in: *Theme swapper* (15 themes, each with light and dark versions), *Hello page* (an example), *Python audit log*, and **GPS** (device locations on a map, live updates and an anti-theft lock).

Developers: see `docs/PLUGINS.md` in the repository.

## Webhooks

Settings, **Webhooks** sends events (device offline, scan failed, critical finding…) to another system such as Slack or a ticketing tool. Each delivery is signed so the receiver can verify it came from ITCenteral. Addresses on loopback or cloud-metadata ranges are refused.

## Themes

Settings, My account, Appearance: light, dark, midnight, high contrast, plus any theme from a plugin. The button in the top bar switches between light and dark."""),

    ("Troubleshooting and getting help", "troubleshooting,logs,support", """# Troubleshooting

## Something shows an error with a reference

Copy the **reference** (a short code such as `d91c8f`). Settings, **Logs**, search for it: the log has the full technical detail. Unexpected errors never show technical text on screen, only the reference.

## Quick checks

| Symptom | Try |
| --- | --- |
| A device is *offline* | Can the ITCenteral server reach its address and port? Check the firewall. |
| "authentication failed" | Re-enter the credential. |
| "A saved secret can no longer be read" | The `vault.key` file differs from the one that saved the secret. Re-enter the password, or restore the original `vault.key`. |
| Port or listen address cannot be changed | An environment variable is overriding it (the page names it). |
| Browser warns about the certificate | The certificate is self-signed. Trust it, or use a CA certificate. |
| Locked out of MFA | Use a backup code, or ask an admin to reset your MFA. |

## Reporting a security problem

Use GitHub's **private vulnerability reporting** for the project. Please do not post vulnerabilities in public issues."""),
]


def install(author: str = "system") -> int:
    """Insert any starter article whose title is not already present. Returns how many were added."""
    from . import db
    have = {r["title"] for r in db.q("SELECT title FROM kb")}
    n = 0
    for title, tags, body in ARTICLES:
        if title in have:
            # refresh starter articles nobody has edited (author is still "system" and never saved since creation)
            row = db.one("SELECT id, author, created, updated, body FROM kb WHERE title=?", (title,))
            if row and row["author"] == "system" and row["updated"] == row["created"] and row["body"] != body:
                db.update("kb", row["id"], body=body, tags=tags)
            continue
        t = __import__("time").time()
        db.insert("kb", title=title, body=body, tags=tags, author=author, created=t, updated=t)
        n += 1
    return n


def seed_once() -> None:
    """On first run only: if the knowledge base is empty and was never seeded, add the starter articles."""
    from . import db
    if db.get_setting("kb_seeded", False):
        return
    db.set_setting("kb_seeded", True)
    if not db.one("SELECT 1 x FROM kb LIMIT 1"):
        install()
