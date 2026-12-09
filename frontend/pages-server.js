/* Server management: health and uptime, backups, certificate expiry and the multi-device terminal */
(() => {
'use strict';
const { esc, api, icon, badge, fmt, table, card, btn, field, tabs, $, $$ } = OD;
let TAB = 'health', TJOB = null, TT = null;
const bytes = n => n == null ? '—' : n > 1e9 ? (n / 1e9).toFixed(1) + ' GB' : n > 1e6 ? (n / 1e6).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1e3)) + ' KB';
const dur = s => s < 60 ? s + 's' : s < 3600 ? Math.round(s / 60) + ' min' : s < 86400 ? (s / 3600).toFixed(1) + ' h' : (s / 86400).toFixed(1) + ' d';

OD.routes.server = { title: 'Server', crumb: 'Infrastructure',
  async render(el) { el.innerHTML = tabs([['health', 'Health & uptime'], ['backups', 'Backups'], ['certs', 'Certificates'], ['terminal', 'Terminal']], TAB, 'sv-tab') + '<div id="sv-pane"></div>'; await pane(); } };
async function pane() {
  clearTimeout(TT);
  const p = $('#sv-pane'); if (!p) return;
  $$('[data-act=sv-tab]').forEach(b => { b.classList.toggle('active', b.dataset.id === TAB); b.setAttribute('aria-selected', b.dataset.id === TAB); });
  try { await ({ health, backups, certs, terminal })[TAB](p); } catch (e) { p.innerHTML = `<div class="banner warn">${esc(e.message)}</div>`; }
}

/* ---------- health & uptime ---------- */
let UD = 30;
async function health(p) {
  const [h, u] = await Promise.all([api('/server/health'), api('/server/uptime?days=' + UD)]);
  const used = h.disk_total ? Math.round(100 * (h.disk_total - h.disk_free) / h.disk_total) : 0;
  p.innerHTML = `<div class="grid cols3">
    ${card('This server', `<dl class="kv"><dt>Version</dt><dd>${esc(h.version)}</dd><dt>Running for</dt><dd>${fmt.uptime(h.uptime_s)}</dd><dt>Python</dt><dd>${esc(h.python)}</dd><dt>Threads</dt><dd>${h.threads}</dd><dt>Data folder</dt><dd><code>${esc(h.data_dir)}</code></dd></dl>`)}
    ${card('Storage', `<dl class="kv"><dt>Database</dt><dd>${bytes(h.db_bytes)}</dd><dt>Disk free</dt><dd>${bytes(h.disk_free)} of ${bytes(h.disk_total)} (${used}% used)</dd><dt>Backups</dt><dd>${h.backups} · last ${h.last_backup ? fmt.ago(h.last_backup) : 'never'}</dd></dl>
      <div class="gap">${btn('Check database', 'sv-dbcheck', { cls: 'sm' })}${btn('Compact', 'sv-vacuum', { cls: 'sm' })}${btn('Delete old records', 'sv-prune', { cls: 'sm' })}</div>`)}
    ${card('Records', `<dl class="kv">${Object.entries(h.tables).filter(([, n]) => n).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([k, n]) => `<dt>${esc(k)}</dt><dd>${n}</dd>`).join('')}</dl>`)}</div>
  ${card('Uptime and downtime', `<div class="toolbar"><div class="seg" role="group" aria-label="Period">${[7, 30, 90].map(d => `<button type="button" class="${UD === d ? 'on' : ''}" data-act="sv-days" data-id="${d}">${d} days</button>`).join('')}</div>
    <span class="muted">Servers, devices and monitors, from the moment ITCenteral first saw them change state. Gaps while ITCenteral itself was stopped count as server downtime.</span></div>` +
    table([{ h: 'Name', f: r => `<b>${esc(r.name)}</b> <span class="muted">${esc(r.kind)}</span>` }, { h: 'Now', f: r => badge(r.current === 'up' ? 'up' : r.current === 'down' ? 'down' : 'unknown', r.current === 'up' ? 'ok' : r.current === 'down' ? 'critical' : 'unknown') + ' <span class="muted">' + fmt.ago(r.since) + '</span>' },
      { h: `Uptime (${u.days} d)`, f: r => r.uptime_pct == null ? '—' : `<b>${r.uptime_pct}%</b>` }, { h: 'Downtime', f: r => r.down_seconds ? dur(r.down_seconds) : '—' },
      { h: 'Recent changes', f: r => r.events.slice(-4).map(e => `<span class="muted">${e.status} ${fmt.ago(e.ts)}</span>`).join(' · ') }], u.items, { empty: 'Nothing recorded yet. Devices and monitors appear here after their first status change.' }), { })}`;
}

/* ---------- backups ---------- */
async function backups(p) {
  const [b, creds] = await Promise.all([api('/server/backups'), api('/credentials').catch(() => [])]);
  const o = b.policy, r = o.remote;
  p.innerHTML = `${card('Schedule and retention', `<form id="bk-form" class="stack">
    ${field('Back up automatically', 'enabled', { type: 'checkbox', value: o.enabled })}
    <div class="row2">${field('Every (hours)', 'interval_hours', { type: 'number', value: o.interval_hours, attrs: 'min="1"' })}${field('Or once a day at (server time, optional)', 'time', { type: 'time', value: o.time })}</div>
    <div class="row2">${field('Keep the newest', 'keep_last', { type: 'number', value: o.keep_last, attrs: 'min="0"', hint: 'backups (0 = no count limit)' })}${field('Delete backups older than (days)', 'keep_days', { type: 'number', value: o.keep_days, attrs: 'min="0"', hint: '0 = never by age. A backup is kept if either rule keeps it.' })}</div>
    ${field('Local folder', 'local_dir', { value: o.local_dir, ph: o.effective_dir, hint: 'Full path; leave empty for the default inside the data folder. A mounted network share works here too.' })}
    ${field('Include the encryption keys (vault.key, jwt.key)', 'include_keys', { type: 'checkbox', value: o.include_keys })}
    ${field('Passphrase to seal backups', 'passphrase', { type: 'password', ph: o.passphrase_set ? '•••••••• (set — leave empty to keep)' : 'at least 8 characters', hint: 'Required when keys are included. Without the keys, a restored database cannot decrypt saved passwords.' })}
    <h4>Copy to an SFTP server (optional)</h4>
    ${field('Also copy backups over SFTP', 'r_enabled', { type: 'checkbox', value: r.enabled })}
    <div class="row2">${field('Host', 'r_host', { value: r.host })}${field('Port', 'r_port', { type: 'number', value: r.port })}</div>
    <div class="row2">${field('Remote folder', 'r_path', { value: r.path, ph: '/backups/itcenteral' })}${field('Saved credential', 'r_cred', { opts: [['', '— choose —'], ...creds.filter(c => c.kind === 'ssh_password' || c.kind === 'ssh_key' || c.kind === 'password').map(c => [c.id, c.name + ' (' + c.username + ')'])], value: r.credential_id || '' })}</div>
    <div class="hint">The server's host key is trusted the first time and checked on every copy after that. Old backups on the server are removed by the same retention rules.</div>
    <div class="gap">${btn('Save policy', 'sv-bk-save', { cls: 'primary' })}${btn('Back up now', 'sv-bk-run')}</div>
    ${o.last_status ? `<div class="hint">Last run ${fmt.ago(o.last_run)}: ${esc(o.last_status)}</div>` : ''}</form>`)}
  ${card('Backups', table([{ h: 'File', f: x => `<code>${esc(x.name)}</code>` }, { h: 'Size', f: x => bytes(x.size) }, { h: 'Created', f: x => fmt.date(x.ts) }, { h: 'Sealed', f: x => x.sealed ? badge('yes', 'ok') : badge('no', 'unknown') },
    { h: '', cls: 'right nowrap', f: x => btn('Verify', 'sv-bk-verify', { id: x.name, cls: 'sm' }) + ' ' + btn('Download', 'sv-bk-dl', { id: x.name, cls: 'sm' }) + ' ' + btn('', 'sv-bk-del', { id: x.name, icon: 'trash', cls: 'sm danger', extra: 'aria-label="Delete"' }) }], b.items, { empty: 'No backups yet' }) +
    `<p class="hint">Restore: stop ITCenteral, unzip the backup (open sealed <code>.itcbak</code> files with “Verify” first to check the passphrase), put <code>itcenteral.db</code> (and the key files) in the data folder and start it again.</p>`)}`;
}
const readPolicy = () => { const f = $('#bk-form'), v = n => f.elements[n]; return { enabled: v('enabled').checked, interval_hours: +v('interval_hours').value || 24, time: v('time').value, keep_last: +v('keep_last').value || 0, keep_days: +v('keep_days').value || 0,
  local_dir: v('local_dir').value.trim(), include_keys: v('include_keys').checked, passphrase: v('passphrase').value,
  remote: { enabled: v('r_enabled').checked, host: v('r_host').value.trim(), port: +v('r_port').value || 22, path: v('r_path').value.trim(), credential_id: +v('r_cred').value || null } }; };

/* ---------- certificates ---------- */
const CS = { ok: ['ok', 'ok'], soon: ['expiring', 'high'], expired: ['expired', 'critical'], unknown: ['not checked', 'unknown'] };
async function certs(p) {
  const c = await api('/certs'), admin = OD.can('admin');
  const need = c.items.filter(i => i.state === 'soon' || i.state === 'expired').length;
  p.innerHTML = card('Certificate expiry', `<div class="toolbar"><span class="muted">Checked every 12 hours${c.last_check ? ' · last ' + fmt.ago(c.last_check) : ''}. Warns ${c.warn_days} days before a certificate runs out.</span><span class="grow"></span>
    ${btn('Check all now', 'sv-cert-scan', { cls: 'sm' })}${admin ? btn(`Renew expiring (${need})`, 'sv-cert-renew-all', { cls: 'sm primary', extra: need ? '' : 'disabled' }) : ''}</div>` +
    table([{ h: 'Device', f: d => `<a href="/devices/${d.id}"><b>${esc(d.name)}</b></a> <span class="muted">${esc(OD.osLabel(d.os_family))}</span>` }, { h: 'State', f: d => badge(...CS[d.state]) },
      { h: 'Soonest expiry', f: d => d.cert_expiry ? `${fmt.date(d.cert_expiry)} <span class="muted">(${d.days_left < 0 ? 'expired ' + (-d.days_left) + ' d ago' : d.days_left + ' d'})</span>` : '—' },
      { h: 'Certificates', f: d => d.certs.length ? d.certs.map(x => `<div class="muted">${esc(x.label)} — ${x.days_left < 0 ? 'expired' : x.days_left + ' d'}</div>`).join('') : (d.error ? `<span class="muted">${esc(d.error)}</span>` : '<span class="muted">none found</span>') },
      { h: '', cls: 'right nowrap', f: d => btn('Check', 'sv-cert-one', { id: d.id, cls: 'sm' }) + (admin ? ' ' + btn('Renew', 'sv-cert-renew', { id: d.id, cls: 'sm', extra: d.certs.some(x => x.renewable || x.port === 5986) ? '' : 'disabled title="Nothing ITCenteral can renew on this device"' }) : '') }], c.items, { empty: 'No devices yet' }) +
    `<p class="hint">Renewal replaces the ITCenteral WinRM certificate on Windows devices with a new self-signed one and re-trusts it here, and runs <code>certbot renew</code> on Linux/macOS devices that have it. Certificates from your own certificate authority are reported but never changed.</p>`);
}

/* ---------- terminal ---------- */
let TOS = 'windows', TSEL = new Set(), TDEV = [], TLOG = [];
async function terminal(p) {
  TDEV = await api('/devices');
  const list = TDEV.filter(d => d.os_family === TOS);
  p.innerHTML = card('Terminal', `<p class="hint">Runs one command on every selected device at the same time (10 at once) and shows each device's output. Asleep devices are woken with Wake-on-LAN first. Every run is written to the audit log.</p>
    <div class="row2"><label class="f"><span>Operating system</span><select id="tm-os">${['windows', 'linux', 'macos'].map(o => `<option value="${o}" ${o === TOS ? 'selected' : ''}>${OD.osLabel(o)}</option>`).join('')}</select></label>
      <div class="f"><span>Devices (${list.length})</span><div class="gap">${btn('All online', 'tm-all', { cls: 'sm' })}${btn('All', 'tm-every', { cls: 'sm' })}${btn('None', 'tm-none', { cls: 'sm' })}</div></div></div>
    <div class="tm-devs" role="group" aria-label="Devices">${list.length ? list.map(d => `<label class="chk"><input type="checkbox" data-tm="${d.id}" ${TSEL.has(d.id) ? 'checked' : ''}> <span class="dot ${esc(d.status)}"></span> ${esc(d.name)}</label>`).join('') : '<span class="muted">No devices with this operating system</span>'}</div>
    <label class="f"><span>${TOS === 'windows' ? 'PowerShell' : 'Shell'} command</span><textarea id="tm-cmd" rows="4" spellcheck="false" placeholder="${TOS === 'windows' ? 'Get-Service | Where-Object Status -eq Running | Measure-Object' : 'uptime && df -h /'}"></textarea></label>
    <div class="gap">${btn('Run on selected', 'tm-run', { cls: 'primary', icon: 'play' })}<span id="tm-count" class="muted"></span></div>`) + '<div id="tm-out"></div>';
  count();
  if (TJOB) pollJob();
}
const count = () => { const e = $('#tm-count'); if (e) e.textContent = TSEL.size + ' selected'; };
async function pollJob() {
  clearTimeout(TT);
  const j = await api('/terminal/jobs/' + TJOB), out = $('#tm-out'); if (!out) return;
  const done = Object.values(j.results).filter(r => !['queued', 'running'].includes(r.status)).length, total = Object.keys(j.results).length;
  const S = { queued: 'unknown', running: 'info', done: 'ok', failed: 'critical', skipped: 'unknown' };
  out.innerHTML = card(`Results — ${done}/${total} finished`, Object.entries(j.results).map(([id, r]) => `<details class="tm-res" ${r.status === 'failed' || total <= 3 ? 'open' : ''}><summary>${badge(r.status, S[r.status])} <b>${esc(r.name)}</b>${r.rc != null ? ` <span class="muted">exit ${r.rc}</span>` : ''}</summary><pre class="wf-log" data-no-i18n>${esc((r.output || '').trim() || (r.status === 'running' ? 'Running…' : r.status === 'queued' ? 'Waiting for a free slot…' : 'No output.'))}</pre></details>`).join(''),
    { actions: j.finished ? btn('Copy all', 'tm-copy', { cls: 'sm' }) : '' });
  out._job = j;
  if (!j.finished && TAB === 'terminal') TT = setTimeout(() => pollJob().catch(() => {}), 1500);
}

Object.assign(OD.acts, {
  'sv-tab': el => { TAB = el.dataset.id; pane(); },
  'sv-days': el => { UD = +el.dataset.id; pane(); },
  'sv-dbcheck': async () => { const r = await api('/server/db/check', { method: 'POST' }); OD.toast('Database integrity: ' + r.integrity, r.integrity === 'ok' ? 'ok' : 'err'); },
  'sv-vacuum': async () => { const r = await api('/server/db/vacuum', { method: 'POST' }); OD.toast(`Compacted: ${bytes(r.before)} → ${bytes(r.after)}`, 'ok'); pane(); },
  'sv-prune': () => OD.confirm('Delete audit entries older than a year, hook logs older than 30 days, tasks older than 90 days and uptime history older than 400 days?', async () => { const r = await api('/server/prune', { method: 'POST' }); OD.toast('Removed ' + Object.values(r).reduce((a, b) => a + b, 0) + ' old records', 'ok'); pane(); }, { ok: 'Delete', title: 'Delete old records' }),
  'sv-bk-save': async () => { try { await api('/server/backups/policy', { method: 'PUT', body: readPolicy() }); OD.toast('Backup policy saved', 'ok'); pane(); } catch (e) { OD.toast(e.message, 'err'); } },
  'sv-bk-run': async el => { el.disabled = true; try { const r = await api('/server/backups/run', { method: 'POST' }); OD.toast('Backup created: ' + r.name, 'ok'); } catch (e) { OD.toast(e.message, 'err'); } pane(); },
  'sv-bk-dl': el => OD.download('/server/backups/' + encodeURIComponent(el.dataset.id), el.dataset.id),
  'sv-bk-del': el => OD.confirm('Delete this backup?', async () => { await api('/server/backups/' + encodeURIComponent(el.dataset.id), { method: 'DELETE' }); pane(); }, { ok: 'Delete' }),
  'sv-bk-verify': async el => {
    const name = el.dataset.id, run = async pw => { try { const r = await api(`/server/backups/${encodeURIComponent(name)}/verify`, { method: 'POST', body: { passphrase: pw || '' } });
      OD.modal({ title: 'Backup check', body: `<p>${r.ok ? badge('readable and intact', 'ok') : badge('database problem: ' + esc(r.integrity), 'critical')}</p><dl class="kv"><dt>Created by version</dt><dd>${esc(r.version || '—')}</dd><dt>Devices</dt><dd>${r.devices}</dd><dt>Users</dt><dd>${r.users}</dd><dt>Encryption keys inside</dt><dd>${r.has_keys ? 'yes' : 'no'}</dd></dl>`, footer: false }); } catch (e) { OD.toast(e.message, 'err'); } };
    if (name.endsWith('.itcbak')) { const m = OD.modal({ title: 'Passphrase', ok: 'Check', body: field('Passphrase (empty = the saved one)', 'pw', { type: 'password' }), onOk: () => run($('[name=pw]', m.el).value) }); } else run('');
  },
  'sv-cert-scan': async () => { await api('/certs/scan', { method: 'POST' }); OD.toast('Checking all devices in the background (see Jobs & tasks)', 'ok'); setTimeout(pane, 8000); },
  'sv-cert-one': async el => { el.disabled = true; try { await api(`/certs/${el.dataset.id}/scan`, { method: 'POST' }); } catch (e) { OD.toast(e.message, 'err'); } pane(); },
  'sv-cert-renew': el => OD.confirm('Renew the certificate on this device now? The connection is re-trusted automatically.', async () => { try { const r = await api(`/certs/${el.dataset.id}/renew`, { method: 'POST' }); OD.toast(r.message, 'ok'); } catch (e) { OD.toast(e.message, 'err'); } pane(); }, { ok: 'Renew', danger: false, title: 'Renew certificate' }),
  'sv-cert-renew-all': () => OD.confirm('Renew every certificate that is expired or inside the warning window?', async () => { const r = await api('/certs/renew-expiring', { method: 'POST' }); OD.toast(`Renewing ${r.count} device(s) in the background (see Jobs & tasks)`, 'ok'); }, { ok: 'Renew all', danger: false, title: 'Renew certificates' }),
  'tm-all': () => { TDEV.filter(d => d.os_family === TOS && d.status === 'online').forEach(d => TSEL.add(d.id)); terminal($('#sv-pane')); },
  'tm-every': () => { TDEV.filter(d => d.os_family === TOS).forEach(d => TSEL.add(d.id)); terminal($('#sv-pane')); },
  'tm-none': () => { TSEL.clear(); terminal($('#sv-pane')); },
  'tm-copy': () => { const j = $('#tm-out')._job; OD.copy(Object.values(j.results).map(r => `=== ${r.name} (${r.status}) ===\n${r.output}`).join('\n\n')); },
  'tm-run': async () => {
    const cmd = $('#tm-cmd').value.trim(), ids = TDEV.filter(d => d.os_family === TOS && TSEL.has(d.id)).map(d => d.id);
    if (!ids.length || !cmd) return OD.toast('Choose devices and enter a command', 'err');
    OD.confirm(`Run this command on ${ids.length} ${OD.osLabel(TOS)} device(s)?\n\n${cmd.slice(0, 300)}`, async () => {
      try { TJOB = (await api('/terminal/run', { method: 'POST', body: { command: cmd, device_ids: ids, os_family: TOS } })).job; pollJob(); } catch (e) { OD.toast(e.message, 'err'); }
    }, { ok: 'Run', title: 'Run on devices' });
  },
});
document.addEventListener('change', e => {
  if (e.target.id === 'tm-os') { TOS = e.target.value; TSEL.clear(); TJOB = null; terminal($('#sv-pane')); }
  else if (e.target.dataset && e.target.dataset.tm) { const id = +e.target.dataset.tm; e.target.checked ? TSEL.add(id) : TSEL.delete(id); count(); }
});
})();
