# Plugins (add-ons)

A plugin is a folder with a `plugin.json`. It can add **themes**, **styles**, **UI scripts** (new pages, reactions to live events, custom form validators) and, if an administrator allows it, **server-side Python hooks**.

Manage plugins in **Settings → Plugins**. Examples live in the repository's `plugins/` folder: `theme-swapper`, `gps`, `hello-page`, `python-audit-log`, `alert-tickets`, `device-tagger`, `ticket-sla`, `doc-activity`, `fleet-snapshot` and `scratchpad`.

| Plugin | Kind | What it does |
|---|---|---|
| `device-tagger` | Python hook | Adds `os:<family>` to new and enrolled devices; keeps your own tags. |
| `ticket-sla` | Python route + page | Lists open tickets past their priority's target (urgent 4 h, high 8 h, normal 24 h, low 72 h); administrators edit targets. Read-only. |
| `doc-activity` | Python hook + page | Recently saved documentation pages, filtered by what the viewer may see (restricted and password-protected pages are left out). |
| `fleet-snapshot` | Browser only | Device counts by status and operating system. |
| `scratchpad` | Browser only | Private notes kept in the viewer's own browser, never sent to the server. |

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

A theme is a CSS file that overrides the design tokens. Start from `plugins/theme-swapper/themes.css`. Set at least `color-scheme`, the surfaces (`--bg`, `--panel`, `--text`, `--muted`), `--border` / `--border-strong`, `--brand`, and the status colours (`--ok --med --high --crit --low`). Keep text at WCAG AA contrast or better; `python scripts/check_contrast.py` checks the built-in themes and is a good model for checking yours.

## Languages (plugins and themes)

A plugin or theme pack can translate its own text. Add `lang/<code>.json` next to `plugin.json`:

```json
{ "name": "Español", "strings": { "Mark stolen": "Marcar como robado", "Ocean": "Océano" } }
```

The keys are the exact English texts the plugin shows (button labels, headings, theme names, even the plugin's own name and description). While the plugin is **enabled**, its strings are merged into the interface language the person has chosen. Rules: plain text only; strings the core already translates cannot be replaced by a plugin; at most 2000 strings of 2000 characters; a plugin may also bring a language the core does not have (include `"name"`, and `"rtl": true` for right-to-left). Plugin scripts can translate text they build at run time with `ITC.t('English text')` and read the active language with `ITC.lang()`. The built-in GPS and Theme swapper plugins ship Spanish, French and German packs as examples.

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

## Plugin routes (server side)

A Python plugin can expose HTTP endpoints from `register(api)`:

```python
def register(api):
    def hello(ctx):                       # ctx: user, params, query, body (parsed JSON), headers, ip
        return {"hi": ctx["user"]["username"], "id": ctx["params"]["id"]}
    api.route("GET", "things/{id}", hello, auth="viewer")      # -> /api/x/<plugin-id>/things/<id>
    api.route("POST", "report", report, auth="public")          # -> /api/pub/<plugin-id>/report
```

- `auth` is `viewer`, `technician` or `admin`; the server checks the signed-in user's role before calling you. `public` skips sign-in, so the handler must authenticate the caller itself (for example by a hashed device token) and should use `security.throttle_check` / `throttle_fail`.
- Handlers return JSON-serialisable data. Raise `app.errors.UserError` for a message shown to the user. Bodies are limited to 200 KB.
- Routes exist only while the plugin is enabled and loaded. Define an optional `unload()` to clean up.
- First-party plugins inside the application may set `"trusted_builtin": true` in `plugin.json` so they run without *Allow Python plugins*. Plugins you install yourself never get this.

## GPS & anti-theft plugin

Enable **GPS & anti-theft** in Settings → Plugins. Open it from the sidebar, select a device and choose **Connect device** to get a one-time token, the tracking page address for phones and laptops, and a `curl` command for scripts or MDM. The device's report returns `{"stolen": bool, "lock": bool, "message": "..."}`: a script should lock the screen when `lock` is true. See `SECURITY.md` for the limits of anti-theft.
