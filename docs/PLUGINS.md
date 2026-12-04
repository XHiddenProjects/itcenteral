# Plugins (add-ons)

A plugin is a folder with a `plugin.json`. It can add **themes**, **styles**, **UI scripts** (new pages, reactions to live events, custom form validators) and, if an administrator allows it, **server-side Python hooks**.

Manage plugins in **Settings → Plugins**. Examples live in the repository's `plugins/` folder: `theme-ocean`, `hello-page` and `python-audit-log`.

## Where plugins live

| Location | Origin | Notes |
|---|---|---|
| `plugins/` next to the app | built-in | Shipped with the release. Cannot be removed from the UI. |
| `<data folder>/plugins/` | user | Installed from the UI (static plugins only) or copied here by hand. |

The folder name must equal the plugin `id` (2-41 characters: lowercase letters, digits, `-`, `_`). A plugin does nothing until an administrator enables it.

## plugin.json

```json
{
  "id": "my-plugin",
  "name": "My plugin",
  "version": "1.0.0",
  "description": "What it does.",
  "author": "You",
  "themes": [{ "id": "ocean", "name": "Ocean", "dark": true, "css": "ocean.css" }],
  "ui": { "scripts": ["my.js"], "styles": ["my.css"] },
  "hooks": ["device.offline"]
}
```

- `themes[].css` must define `[data-theme="<id>"]` (see below). `dark` tells the UI which `color-scheme` family it belongs to for the light/dark toggle.
- `ui.scripts` / `ui.styles` are loaded only while the plugin is enabled, from `/plugin-assets/<id>/...`.
- `hooks` lists the events a server-side plugin subscribes to (informational; the code decides).
- Allowed file types for assets: `.css .js .json .svg .png .jpg .webp .woff2 .txt .md`.

## Themes

A theme is a CSS file that overrides the design tokens. Start from `plugins/theme-ocean/ocean.css`. Set at least `color-scheme`, the surfaces (`--bg`, `--panel`, `--text`, `--muted`), `--border` / `--border-strong`, `--brand`, and the status colours (`--ok --med --high --crit --low`). Keep text at WCAG AA contrast or better; `python scripts/check_contrast.py` checks the built-in themes and is a good model for checking yours.

## Browser API: `window.ITC`

Plugin scripts run under the app's CSP (`script-src 'self'`), so they must be files inside the plugin.

```js
ITC.registerPage({ id: 'hello', title: 'Hello', icon: 'plug', role: 'technician',
  render: async (el) => { el.innerHTML = '<div class="card">Hi ' + ITC.esc(ITC.me().username) + '</div>'; } });

ITC.hooks.on('device.offline', d => ITC.toast('Offline: ' + d.name));
ITC.validators['no-spaces'] = (value) => !/\s/.test(value) || 'No spaces allowed';
const devices = await ITC.api('/devices');
```

Available: `version`, `registerPage`, `hooks.on/emit`, `api(path, opts)`, `toast`, `esc`, `icon`, `addIcon`, `modal`, `confirm`, `field`, `table`, `card`, `badge`, `can(role)`, `me()` and `validators`. Use a validator in any form with `data-v="no-spaces"`.

## Events

| Event | When |
|---|---|
| `device.created` `device.updated` `device.deleted` | Device lifecycle (deleting makes the host unmanaged). |
| `device.discovered` | A new host appeared on the network. |
| `device.online` `device.offline` | Reachability changed. |
| `scan.completed` `scan.failed` | Inventory or vulnerability scans. |
| `compliance.changed` | A posture or compliance result changed. |
| `finding.critical` | A critical vulnerability was found. |
| `task.failed` | A background task failed. |
| `docs.saved` | A documentation page was saved. |
| `plugin.changed` `user.login` `user.mfa` | Administration events. |

Browser plugins receive the same events through `ITC.hooks`; the page polls `/api/events` every 5 seconds. Use `'*'` to receive everything.

## Server-side (Python) plugins

A folder containing `plugin.py` with a `register(api)` function:

```python
def register(api):
    def on_offline(event, data):
        api.logger.warning("offline: %s", data.get("name"))
    api.on("device.offline", on_offline)   # api.get/set store small plugin settings; api.emit sends plugin.<id>.<event>
```

**Trust model.** Python plugins run inside the server process with the server's privileges, so they can read the database and the credential vault. For that reason:

- They are **off by default**; an administrator must switch on *Allow Python plugins* in Settings → Plugins, and enable each plugin.
- They **cannot be installed from the browser**. Zip installs that contain `.py` files or a `backend` entry are rejected. Copy the folder to the server yourself.
- Only install code you have read. A handler that raises an error is logged and skipped; it never stops the server.

Static plugins (themes, UI scripts) run in the browser of whoever is signed in, with that user's permissions. Treat them with the same care.
