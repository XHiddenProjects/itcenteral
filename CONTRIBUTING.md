# Contributing to ITCenteral

Thanks for helping! This guide covers how to report problems, propose changes, and get a pull request merged. By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Before you start

- **Security problems:** do not open a public issue. Follow [SECURITY.md](SECURITY.md).
- **Bugs and ideas:** search existing issues first, then use the issue templates.
- **Large changes:** open an issue to discuss the approach before writing a lot of code. This avoids wasted work.

## Development setup

You need Python 3.11+ and Node 24 (Node is only needed for the desktop shell and syntax checks).

```bash
git clone https://github.com/XHiddenProjects/itcenteral.git
cd itcenteral
pip install -r backend/requirements-dev.txt
python -m pytest tests -q                 # run the test suite
python backend/run.py                     # start the server, open http://127.0.0.1:8787
```

Useful extras:

```bash
for f in frontend/*.js electron/*.js; do node --check "$f"; done    # JS syntax check (also run by CI)
python scripts/build_backend.py                                      # frozen server build with PyInstaller
cd electron && npm install && npm start                              # desktop shell
python scripts/make_icons.py                                         # regenerate icons after editing assets/*.svg
```

Set `ITCENTERAL_DATA` to a scratch directory while developing so you do not touch real data.

## Project layout

| Path | What lives there |
|---|---|
| `backend/app` | FastAPI app and engines (collectors, vulnerabilities, compliance, deployment, network, AD, updater) |
| `frontend` | Dependency-free web UI (no build step, no CDN) |
| `electron` | Desktop shell and installer config |
| `tests` | Unit, API and live agent integration tests |
| `.github/workflows` | CI and release pipelines |

## Making a change

1. Fork the repository and create a branch from `main` (`fix/short-name` or `feat/short-name`).
2. Make focused commits with clear messages (what and why).
3. Add or update tests. Bug fixes should include a test that fails without the fix.
4. Run the full test suite and the JS syntax check locally.
5. Update the README or other docs if behavior, settings, or requirements change, and add a line for the next version in `CHANGELOG.md`.
6. Open a pull request using the template. Link the issue it resolves.

CI runs the tests on Linux, Windows, and macOS. A pull request needs a green run and a maintainer review before merge.

## Standards

- **Security first.** This tool holds credentials and can run commands on every managed machine.
  - Never concatenate user input into a shell or PowerShell command. Use validated parameters and quoting, as in `actions.py` and `deploy.py`.
  - Escape all remote data before rendering it in the UI (`OD.esc`).
  - Never return secrets from the API, and never log them.
  - Every state-changing endpoint needs a role check and an audit-log entry.
- **Agent only.** Managed computers talk to ITCenteral through the outbound agent (`backend/app/agent.py`); do not add inbound connections (WinRM, SSH) to managed machines.
- **Cross-platform.** Changes to collectors or actions should consider Windows, Linux, and macOS. If you can only test one, say so in the pull request.
- **Python:** follow the existing style (type hints where helpful, small functions, no new heavy dependencies without discussion).
- **Frontend:** plain JavaScript, no frameworks or external scripts (the Content-Security-Policy is `script-src 'self'`).

## Adding a compliance check

Add an entry to `CHECKS` in `backend/app/compliance.py` with an id, OS family, title, severity, an evaluator that returns `("pass" | "fail" | "unknown", detail)`, and an optional safe remediation command. If the check needs new facts from the host, extend the matching collector script and parser in `collectors.py`, then add parser and evaluator tests using sample output.

## Reporting bugs well

Include the ITCenteral version, how you run it (source, Docker, desktop, service), the OS of the ITCenteral host and of the affected target, steps to reproduce, and the relevant task or server log. Remove hostnames, IP addresses, usernames, and secrets from anything you paste.

## License

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
