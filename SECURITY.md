# Security Policy

ITCenteral stores credentials and can run commands on managed machines, so we take security reports seriously.

## Supported versions

Only the **latest release** receives security fixes. Please update (Settings → Updates, or the desktop auto-updater) before reporting, to confirm the issue still exists.

| Version | Supported |
|---|---|
| Latest release (currently 0.0.x, 0.0.4) | Yes |
| Older releases | No |

## Verifying downloads

Every release publishes `SHA256SUMS.txt` and GitHub build-provenance attestations for the installers.

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing          # Linux (macOS: shasum -a 256 -c ...)
gh attestation verify <downloaded-file> --repo XHiddenProjects/itcenteral
```

Installers are **unsigned** unless the maintainers configure code-signing secrets, so Windows SmartScreen and macOS Gatekeeper may warn. Verify the checksum or attestation before running an unsigned installer. Download only from this repository's Releases page.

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
