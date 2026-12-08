"""Starter knowledge base: how to use ITCenteral. Added on first run (or from Helpdesk > Knowledge base > Add starter articles).
Existing articles with the same title are never overwritten, so edits made by your team are safe."""

ARTICLES = [
    ("Welcome: how ITCenteral works", "start,overview", """# Welcome to ITCenteral

ITCenteral is an **agentless** IT operations console. It does not install anything on the computers it manages: it connects to them with the remote-management tools they already have (**WinRM** on Windows, **SSH** on Linux and macOS) and collects information on demand. Phones and tablets (Android and iOS) check in on their own.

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

    ("Connecting a Windows computer", "devices,windows,winrm", """# Connecting a Windows computer

ITCenteral talks to Windows through **WinRM**. HTTPS (port **5986**) is recommended.

## 1. Prepare the computer (run once in an elevated PowerShell)

```powershell
Enable-PSRemoting -Force
$c = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation Cert:\\LocalMachine\\My
New-Item WSMan:\\LocalHost\\Listener -Transport HTTPS -Address * -CertificateThumbPrint $c.Thumbprint -Force
New-NetFirewallRule -DisplayName "WinRM HTTPS" -Direction Inbound -LocalPort 5986 -Protocol TCP -Action Allow
```

On a domain, use a certificate from your own certificate authority and push the settings with Group Policy instead.

## 2. Add the credential

![Adding a credential](/kb/credentials.png)


Settings, Credentials, **Add credential**: type *Windows*, a dedicated administrator account (local or domain). Do not reuse a person's own account.

## 3. Add the device

![The Add device form: 1 name, 2 address, 3 credential, 4 protocol, 5 operating system](/kb/add-device-windows.png)

Fill in the numbered fields: **1** a name, **2** the address, **3** the credential, **4** the protocol and **5** the operating system.


Devices, **Add device**: operating system *Windows*, the IP address or name, protocol **winrm-https**, and the credential. Press **Test connection**, then **Scan**.

> [!NOTE]
> Reading information and installing Windows updates need different rights. Updates run as a one-time **SYSTEM** task on the computer, because Windows blocks the update service for remote sessions (the *E_ACCESSDENIED* error). The device page tells you if the account lacks the rights.

## If it fails

- **"certificate is not trusted"**: ITCenteral pins a Windows computer's WinRM certificate the first time it connects, so self-signed certificates normally just work. This message now means the certificate **changed** since then. Run the enrolment command on the computer again (it replaces the certificate and the server's copy), or open the device and choose **Trust new certificate**.
- **"authentication failed"**: wrong username or password, or the account is not an administrator.
- **"could not connect"**: the firewall blocks port 5986, or WinRM is not enabled.

Open the device and look at the red banner and the **Activity** tab: they show the reason and a reference number you can find in **Settings, Logs**."""),

    ("Connecting Linux and macOS", "devices,linux,macos,ssh", """# Connecting Linux and macOS

ITCenteral uses **SSH** (port 22).

## Linux

![Adding a Linux device](/kb/add-device-linux.png)

1. Make sure the SSH server is running (`sudo systemctl enable --now ssh` or `sshd`).
2. Create a dedicated user with sudo rights, and prefer **key** authentication.
3. In ITCenteral add a credential of type *SSH key* or *Password*, then add the device with protocol **ssh**.

## macOS

System Settings, General, Sharing, turn on **Remote Login** and allow the admin user you will use.

## Host keys

The first time ITCenteral connects it **pins the device's SSH host key**. If the key changes later (reinstall, or someone is impersonating the machine) the connection is refused. An admin can reset the pinned key from the device page after checking the change is expected.

## Privileged reads

> [!NOTE]
> ITCenteral asks for root only for actions that need it (updates, service control). Read-only views use the plain account. Tick **Use sudo** on the device when reading some information needs root. The account must be able to run those commands without a password prompt.

## Troubleshooting

| Message | Likely cause |
| --- | --- |
| connection refused or host unreachable | SSH is not running, wrong address, or a firewall. |
| host key changed | The machine was rebuilt or replaced. Verify, then reset the key. |
| authentication failed | Wrong password or key, or the user is not allowed to log in over SSH. |"""),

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

    ("Finding computers automatically", "discovery,network,enrolment", """# Finding computers automatically

## Live discovery

Settings, **Live discovery**: choose the network ranges (for example `192.168.1.0/24`) and how often to look. New hosts appear on the **Network** page and on the map. Turn on **Add automatically** and ITCenteral creates a device as soon as a host connects, using the default credential you choose.

Hosts are shown by their computer name only (no domain suffix).

## Self-enrolment

![Enrolment](/kb/enrolment.png)

A computer can add itself. Settings, Live discovery, **Create enrolment token**, then run the command shown for Linux, macOS or Windows on the machine. The address and token are already filled in. Rotate the token to stop old commands working.

## Unmanaged hosts

A host that was discovered but has no device is **unmanaged**. Deleting a device also turns its host back into unmanaged, so the Network page always matches reality."""),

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

- **Linux and macOS**: copied over SSH (SFTP), checked, installed, then removed.
- **Windows**: the device downloads it from a **one-time link** that works only for that device, for 30 minutes. This needs ITCenteral to listen on a network address (not only `127.0.0.1`): see *HTTPS and server settings*.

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

Back up the **data folder** (database, `vault.key`, `jwt.key`, uploads, plugins). `vault.key` encrypts saved passwords and tokens: **a database restored without its `vault.key` cannot decrypt them**, and you will have to re-enter credentials."""),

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
