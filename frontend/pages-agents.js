/* Agents: download the installer for each operating system, see every agent's version and last contact, update or remove agents. */
(() => {
'use strict';
const { esc, api, icon, badge, fmt, table, card, btn, field, $ } = OD;

const OSES = [
  ['windows', 'Windows', 'monitor', 'Windows 10 / 11 and Windows Server 2016+', 'Run as administrator (right-click, Run with PowerShell). Installs a hidden scheduled task that runs as SYSTEM and opens the outbound firewall port.'],
  ['linux', 'Linux', 'terminal', 'systemd distributions (and cron fallback)', 'sudo sh itcenteral-agent-linux.sh. Installs a systemd service, needs only curl and base64.'],
  ['macos', 'macOS', 'monitor', 'macOS 11 and later', 'Double-click or run with sudo. Installs a launchd daemon. Give it Full Disk Access if you want whole-disk backups.'],
];
const ago = ts => fmt.ago(ts);
let VIEW = null;

OD.routes.agents = { title: 'Agents', crumb: 'Operations', live: true, async render(el) { VIEW = el; await paint(); }, async live() { await paint(); } };

async function paint() {
  if (!VIEW || !VIEW.isConnected) return;
  const host = $('#agents-root', VIEW) || (() => { const d = document.createElement('div'); d.id = 'agents-root'; VIEW.replaceChildren(d); return d; })();
  const [o, urls] = await Promise.all([api('/agent'), api('/enroll/urls').catch(() => ({ urls: [] }))]);
  const keep = $('[name=ag_server]', host) ? $('[name=ag_server]', host).value : null, keepDays = $('[name=ag_days]', host) ? $('[name=ag_days]', host).value : '2';
  const server = keep || o.server || urls.urls[0] || location.origin;
  const outdated = o.agents.filter(a => a.outdated).length;
  host.innerHTML = `
    <div class="banner">${icon('shield')}<div><b>How agents work.</b> Each managed computer runs a small agent that calls this server over HTTPS (outbound only, nothing listens on the device), runs the jobs ITCenteral queues (scans, actions, deployments, backups) as SYSTEM / root and sends back the output. Nothing to open on the client, no passwords stored on the server.</div></div>
    ${o.tls ? '' : `<div class="banner warn">${icon('alert')}<div>This server uses plain HTTP, so agent tokens travel unencrypted. Turn on HTTPS under Settings, Server before enrolling real machines.</div></div>`}
    <div class="grid g2" style="margin-top:12px">
      <div class="card"><div class="hd"><h2>Download an installer</h2></div><div class="bd">
        ${field('Server address the agents will use', 'ag_server', { value: server, v: 'url', hint: urls.urls.length > 1 ? 'Other addresses of this server: ' + urls.urls.filter(u => u !== server).join(', ') : 'Edit it if the computers reach this server through a different name or a reverse proxy.' })}
        ${field('Installer is valid for', 'ag_days', { value: keepDays, opts: [['0.04', '1 hour'], ['2', '2 days'], ['7', '7 days'], ['30', '30 days'], ['90', '90 days (for group policy / mass roll-out)']], hint: 'The installer contains a one-purpose enrolment key. After it expires the installer stops working; download a new one. Agents that are already enrolled are not affected.' })}
        <div class="os-grid">${OSES.map(([k, n, i, sub, how]) => `<div class="os-card"><div class="os-h">${icon(i)}<div><b>${n}</b><div class="muted">${esc(sub)}</div></div></div><p class="muted">${esc(how)}</p>${btn('Download for ' + n, 'ag-dl', { id: k, icon: 'download', cls: 'primary' })}</div>`).join('')}</div>
        <h3>Phones and tablets</h3>
        <p class="muted">iOS, iPadOS and Android do not allow an app to run commands sent by a server without an app-store build or an MDM service. They check in instead: posture, compliance and location (if you enable it) are reported by the ITCenteral web app on the device.</p>
        <div class="gap">${btn('iPhone / iPad profile', 'ag-ios', { icon: 'download' })}${btn('Android: link and QR code', 'ag-android', { icon: 'phone' })}</div>
        <div class="gap mt">${btn('Revoke all installers', 'ag-revoke', { cls: 'danger sm', extra: o.keys ? '' : 'disabled' })}<span class="muted">${o.keys} installer key${o.keys === 1 ? '' : 's'} currently valid</span></div>
      </div></div>
      <div class="grid" style="align-content:start">
        ${card('Fleet', `<dl class="kv"><dt>Server version</dt><dd>${esc(o.version)}</dd><dt>Agents</dt><dd>${o.agents.length} (${o.agents.filter(a => a.online).length} online)</dd><dt>Out of date</dt><dd>${outdated ? badge(outdated + ' agents', 'warn') : badge('none', 'ok')}</dd></dl>
          ${field('Update agents automatically when the server is updated', 'ag_auto', { type: 'checkbox', value: o.autoupdate })}
          <div class="gap">${outdated ? btn('Update ' + outdated + ' now', 'ag-update-all', { icon: 'refresh', cls: 'primary' }) : ''}</div>`)}
        ${o.without_agent.length ? card('Computers without an agent', `<p class="muted">Discovered or added by hand. They cannot be scanned or managed until an agent is installed.</p><ul class="plain">${o.without_agent.slice(0, 12).map(d => `<li><a href="/devices/${d.id}">${esc(d.name)}</a> <span class="muted">${esc(d.address)} · ${esc(OD.osLabel(d.os_family))}</span></li>`).join('')}</ul>${o.without_agent.length > 12 ? `<p class="muted">and ${o.without_agent.length - 12} more</p>` : ''}`) : ''}
      </div>
    </div>
    <div class="card" style="margin-top:16px"><div class="hd"><h2>Agents</h2></div>${table([
      { h: 'Computer', f: a => `<a href="/devices/${a.id}"><b>${esc(a.name)}</b></a><div class="muted mono">${esc(a.address)}</div>` },
      { h: 'OS', f: a => esc(OD.osLabel(a.os_family)) },
      { h: 'Version', f: a => esc(a.version || '—') + (a.outdated ? ' ' + badge('update', 'warn') : '') },
      { h: 'Last contact', f: a => esc(ago(a.last_seen)) },
      { h: 'Status', f: a => badge(a.online ? 'online' : 'offline', a.online ? 'ok' : 'fail') },
      { h: '', cls: 'right', f: a => `${btn('', 'ag-log', { id: a.id, cls: 'sm', icon: 'list', extra: 'title="View agent log" aria-label="View agent log"' })}${btn('', 'ag-ping', { id: a.id, cls: 'sm', icon: 'activity', extra: 'title="Ping agent" aria-label="Ping agent"' })}${btn('', 'ag-upd', { id: a.id, cls: 'sm', icon: 'refresh', extra: 'title="Update agent" aria-label="Update agent"' })}${btn('', 'ag-rm', { id: a.id, cls: 'sm danger', icon: 'trash', extra: 'title="Uninstall agent" aria-label="Uninstall agent"' })}` },
    ], o.agents, { empty: 'No agents yet. Download an installer above and run it on a computer.' })}</div>`;
}

const val = n => ($(`[name=${n}]`) || {}).value;
async function fetchFile(path, body) {
  const r = await fetch('/api' + path, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + OD.token() }, body: JSON.stringify(body) });
  if (!r.ok) { let m = 'Download failed'; try { m = (await r.json()).detail || m; } catch (e) { /* keep default */ } throw new Error(typeof m === 'string' ? m : 'Check the server address'); }
  OD.saveBlob(await r.blob(), r.headers.get('X-Filename') || 'itcenteral-agent');
}
Object.assign(OD.acts, {
  'ag-dl': async el => {
    if (!OD.validate($('#agents-root'))) return;
    await fetchFile('/agent/installer', { os: el.dataset.id, days: +val('ag_days'), server: val('ag_server') });
    OD.toast(el.dataset.id === 'windows' ? 'Downloaded. Right-click it and choose Run with PowerShell.' : 'Downloaded. Run it as root: sudo sh <file>', 'ok');
  },
  'ag-ios': async () => { await fetchFile('/agent/mobile-profile', { server: val('ag_server'), hours: 24 }); OD.toast('Open the file on the iPhone or iPad (AirDrop or mail) and install it in Settings, Profile Downloaded.', 'ok'); },
  'ag-android': () => OD.acts['dev-mobile'](),
  'ag-revoke': () => OD.confirm('Revoke every installer?', async () => { await api('/agent/keys', { method: 'DELETE' }); paint(); }, { ok: 'Revoke', body: 'Installers already downloaded stop working. Agents that are already enrolled keep running.' }),
  'ag-auto': async el => { await api('/agent/settings', { method: 'PUT', body: { autoupdate: el.checked } }); OD.toast('Saved', 'ok'); },
  'ag-update-all': async () => { const o = await api('/agent'); for (const a of o.agents.filter(x => x.outdated)) await api(`/agent/${a.id}/update`, { method: 'POST' }); OD.toast('Updates queued; agents restart within a minute', 'ok'); setTimeout(paint, 3000); },
  'ag-upd': async el => { await api(`/agent/${el.dataset.id}/update`, { method: 'POST' }); OD.toast('Update queued', 'ok'); },
  'ag-log': async el => { try { const r = await api(`/agent/${el.dataset.id}/log`); OD.modal({ title: 'Agent log: ' + r.device, wide: true, footer: false, body: `<pre class="out" style="max-height:60vh;overflow:auto">${esc(r.text || 'The log is empty.')}</pre><p class="hint">Newest entries are at the bottom. The same file is on the computer in the agent's folder as <code>agent.log</code>.</p>` }); } catch (e) { OD.toast(e.message, 'err'); } },
  'ag-ping': async el => { const r = await api(`/devices/${el.dataset.id}/test`, { method: 'POST' }); OD.toast(`Agent ${r.agent_version || ''} answered in ${r.latency_ms} ms`, 'ok'); },
  'ag-rm': el => OD.confirm('Uninstall the agent from this computer?', async () => { await api(`/agent/${el.dataset.id}/remove`, { method: 'POST' }); OD.toast('Uninstall queued', 'ok'); setTimeout(paint, 3000); }, { ok: 'Uninstall', body: 'The agent removes itself the next time it checks in. The device stays in the list until you delete it.' }),
});
document.addEventListener('change', e => { const t = e.target.closest('[name=ag_auto]'); if (t) OD.acts['ag-auto'](t); });
})();
