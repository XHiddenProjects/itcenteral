/* Server management: health and uptime, backups, certificate expiry and the multi-device terminal */
(() => {
'use strict';
const { esc, api, icon, badge, fmt, table, card, btn, field, tabs, $, $$ } = OD;
const DAYN = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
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
let BK = null;
const TYPEN = { full: 'Entire server', volumes: 'Volumes', files: 'Files & folders' };
const DESTN = { local: 'Disk on the computer', share: 'Network share', server: 'ITCenteral server' };
const when = p => p.days.length ? p.days.map(d => DAYN[d]).join(' ') + ' at ' + (p.time || '02:00') : 'every ' + p.interval_hours + ' h';
async function backups(p) {
  const b = BK = await api('/server/backups'), st = b.storage, r = st.remote;
  CREDS = (await api('/credentials').catch(() => [])).filter(c => c.kind === 'ssh_password' || c.kind === 'ssh_key');
  const runningOf = pid => (BK.runs || []).find(r => r.plan_id === pid && r.status === 'running');
  const run = x => x.status === 'ok' ? badge('ok', 'ok') : x.status === 'running' ? badge('running', 'info') : badge(x.status, 'critical');
  p.innerHTML = `${card('Backup plans', `<p class="hint">Back up <b>this server</b> or any computer that has the agent. <b>Entire server</b> works like Windows Server Backup (all volumes, system state, bare-metal recovery); <b>Volumes</b> and <b>Files &amp; folders</b> back up part of it. Run them on chosen weekdays at a set time, every few hours, or just once with Run now.</p>` +
    table([{ h: 'Plan', f: x => `<b>${esc(x.name)}</b>${x.enabled ? '' : ' ' + badge('paused')}` }, { h: 'Computer', f: x => esc(x.target) }, { h: 'What', f: x => TYPEN[x.type] + (x.items.length ? `<div class="muted">${x.items.map(esc).join(', ')}</div>` : '') },
      { h: 'Goes to', f: x => `${DESTN[x.dest_kind]}${x.dest ? ` <code>${esc(x.dest)}</code>` : ''}${x.sftp ? ' + SFTP' : ''}` }, { h: 'When', f: x => esc(when(x)) },
      { h: 'Last run', f: x => runningOf(x.id) ? badge('running…', 'running') + ' ' + (runningOf(x.id).pct != null ? Math.round(runningOf(x.id).pct) + '%' : '') : x.last_run ? `${fmt.ago(x.last_run)} ${x.last_status ? (x.last_status.startsWith('ok') ? badge('ok', 'ok') : badge('failed', 'critical')) : ''}${x.last_status ? ` <span class="muted" title="${esc(x.last_status)}">${esc(x.last_status.replace(/^(ok|failed): ?/, '').slice(0, 60))}</span>` : ''}` : 'never' },
      { h: '', cls: 'right nowrap', f: x => (runningOf(x.id) ? btn('Progress', 'sv-run-progress', { id: runningOf(x.id).id, cls: 'sm primary' }) : btn('Run now', 'sv-plan-run', { id: x.id, cls: 'sm' })) + ' ' + btn('Edit', 'sv-plan-edit', { id: x.id, cls: 'sm' }) + ' ' + btn('', 'sv-plan-del', { id: x.id, icon: 'trash', cls: 'sm', label: 'Delete plan' }) }], b.plans,
      { empty: 'No backup plans yet.' }) + `<div class="gap">${btn('New backup plan', 'sv-plan-edit', { cls: 'primary', id: 0 })}${btn('Recovery guide', 'sv-recovery')}</div>`)}
  ${card('Backup storage', `<form id="bk-form" class="stack">
    ${field('Passphrase to seal backups held on this server', 'passphrase', { type: 'password', ph: st.passphrase_set ? '•••••••• (set — leave empty to keep)' : 'at least 8 characters', hint: 'Archives that land on this server are encrypted (.itcbak). Windows full-server images go straight to the disk or share and are not sealed.' })}
    <fieldset class="bk-box"><legend>Optional SFTP copy (plans with “also copy to SFTP”)</legend>
    <div class="row2">${field('Host', 'r_host', { value: r.host || '' })}${field('Port', 'r_port', { type: 'number', value: r.port || 22 })}</div>
    <div class="row2">${field('Remote folder', 'r_path', { value: r.path || '', ph: '/backups/itcenteral' })}${field('Saved credential', 'r_cred', { opts: [['', '— choose —'], ...(CREDS || []).map(c => [c.id, c.name]).filter(Boolean)], value: r.credential_id || '' })}</div>
    <div class="hint">The server host key is trusted the first time and checked after that. Each computer gets its own sub-folder.</div></fieldset>
    <div class="gap">${btn('Save storage', 'sv-bk-save', { cls: 'primary' })}${r.host ? btn('Show SFTP files', 'sv-bk-remote', { cls: 'sm' }) : ''}</div><div id="bk-remote"></div></form>`)}
  ${card('Backup files on this server', table([{ h: 'File', f: x => `<code>${esc(x.name)}</code>` }, { h: 'From', f: x => esc(x.source) }, { h: 'Size', f: x => bytes(x.size) }, { h: 'Created', f: x => fmt.date(x.ts) }, { h: 'Sealed', f: x => x.sealed ? badge('yes', 'ok') : badge('no') },
    { h: '', cls: 'right nowrap', f: x => x.kind === 'info' ? btn('Download', 'sv-f-dl', { id: x.folder + '|' + x.name, cls: 'sm' }) + ' ' + btn('', 'sv-f-del', { id: x.folder + '|' + x.name, icon: 'trash', cls: 'sm', label: 'Delete' }) :
      btn('Verify', 'sv-f-verify', { id: x.folder + '|' + x.name, cls: 'sm' }) + ' ' + btn('Restore…', 'sv-f-restore', { id: x.folder + '|' + x.name, cls: 'sm' }) + ' ' + btn('Download', 'sv-f-dl', { id: x.folder + '|' + x.name, cls: 'sm' }) + ' ' + btn('', 'sv-f-del', { id: x.folder + '|' + x.name, icon: 'trash', cls: 'sm', label: 'Delete' }) }], b.files,
    { empty: 'Nothing is stored on this server. Plans that send backups to the ITCenteral server appear here.' }) + `<div class="gap">${btn('Restore a backup stored on a computer…', 'sv-dev-restore', { cls: 'sm' })}</div>`)}
  ${card('Recent runs', table([{ h: 'Plan', f: x => esc(x.plan_name) }, { h: 'Computer', f: x => esc(x.target) }, { h: 'Started', f: x => fmt.date(x.started) }, { h: 'Result', f: x => run(x) }, { h: 'Size', f: x => bytes(x.size) }, { h: 'Details', f: x => `<span class="muted">${esc((x.dest || '').slice(0, 120))}</span>` }, { h: '', cls: 'right', f: x => btn(x.status === 'running' ? 'Progress' : 'Report', 'sv-run-progress', { id: x.id, cls: 'sm' }) }], b.runs, { empty: 'No backups have run yet.' }))}`;
}
let CREDS = [];
const rd = (f, n) => f.elements[n];
function planModal(plan) {
  const isNew = !plan, p = plan || { name: '', device_id: null, type: 'full', items: [], dest_kind: 'local', dest: '', days: [6], time: '02:00', interval_hours: 24, enabled: true, keep_last: 7, keep_days: 30, sftp: false };
  const devs = (BK._devs || []).filter(d => d.agent && d.agent.installed && ['windows', 'linux', 'macos'].includes(d.os_family));
  const m = OD.modal({ title: isNew ? 'New backup plan' : 'Edit backup plan', ok: 'Save plan', wide: true, body: `<form id="pl-form" class="stack">
    ${field('Name', 'name', { value: p.name, req: true })}
    ${field('Computer', 'device_id', { opts: [['', 'This server (' + BK.storage.host.os + ')'], ...devs.map(d => [d.id, d.name + ' (' + OD.osLabel(d.os_family) + ')'])], value: p.device_id || '' })}
    <fieldset class="bk-box"><legend>What to back up</legend>
      <label class="chk"><input type="radio" name="type" value="full" ${p.type === 'full' ? 'checked' : ''}> <b>Entire server</b> — all volumes and the system, for bare-metal recovery (Windows: system state, VSS)</label>
      <label class="chk"><input type="radio" name="type" value="volumes" ${p.type === 'volumes' ? 'checked' : ''}> <b>Specific volumes</b> — list drives or mount points below</label>
      <label class="chk"><input type="radio" name="type" value="files" ${p.type === 'files' ? 'checked' : ''}> <b>Files &amp; folders</b> — list paths below</label>
      <label class="f" id="pl-items"><span>Volumes or paths (one per line)</span><textarea name="items" rows="3" spellcheck="false" placeholder="D:\\  or  /home  or  C:\\Data">${esc(p.items.join('\n'))}</textarea></label></fieldset>
    <fieldset class="bk-box"><legend>Where it goes</legend>
      <div class="row2">${field('Destination', 'dest_kind', { opts: [['local', 'A disk on the computer (internal, external, USB)'], ['share', 'A network share'], ['server', 'The ITCenteral server (files and Linux/macOS only)']], value: p.dest_kind })}${field('Drive, folder or share', 'dest', { value: p.dest, ph: 'E:  or  \\\\nas\\backups  or  /mnt/backup' })}</div>
      <div class="hint">Windows entire-server and volume backups need a dedicated drive such as <code>E:</code> (versions are managed automatically) or a share like <code>\\\\nas\\backups</code> (only the latest backup is kept).</div>
      ${field('Also copy to the SFTP server', 'sftp', { type: 'checkbox', value: p.sftp })}</fieldset>
    <fieldset class="wf-days"><legend>Run on these days (none ticked = every N hours)</legend>${DAYN.map((d, i) => `<label class="chk"><input type="checkbox" name="day${i}" ${p.days.includes(i) ? 'checked' : ''}> ${d}</label>`).join(' ')}</fieldset>
    <div class="row2">${field('At (server time)', 'time', { type: 'time', value: p.time || '02:00' })}${field('Otherwise every (hours)', 'interval_hours', { type: 'number', value: p.interval_hours, attrs: 'min="1"' })}</div>
    <div class="row2">${field('Keep the newest', 'keep_last', { type: 'number', value: p.keep_last, attrs: 'min="0"', hint: 'backups (0 = no limit)' })}${field('Delete older than (days)', 'keep_days', { type: 'number', value: p.keep_days, attrs: 'min="0"', hint: '0 = never' })}</div>
    ${field('Plan is active (scheduled runs)', 'enabled', { type: 'checkbox', value: p.enabled })}</form>`,
    onOk: async () => { const f = $('#pl-form', m.el);
      const body = { name: rd(f, 'name').value.trim(), device_id: +rd(f, 'device_id').value || null, type: f.elements.type.value, items: rd(f, 'items').value.split('\n').map(s => s.trim()).filter(Boolean), dest_kind: rd(f, 'dest_kind').value, dest: rd(f, 'dest').value.trim(),
        sftp: rd(f, 'sftp').checked, days: DAYN.map((_, i) => i).filter(i => rd(f, 'day' + i).checked), time: rd(f, 'time').value, interval_hours: +rd(f, 'interval_hours').value || 24, keep_last: +rd(f, 'keep_last').value || 0, keep_days: +rd(f, 'keep_days').value || 0, enabled: rd(f, 'enabled').checked };
      try { await api(isNew ? '/server/backups/plans' : '/server/backups/plans/' + p.id, { method: isNew ? 'POST' : 'PUT', body }); OD.toast('Backup plan saved', 'ok'); pane(); } catch (e) { OD.toast(e.message, 'err'); return false; } } });
  const sync = () => { const t = m.el.querySelector('[name=type]:checked').value; $('#pl-items', m.el).hidden = t === 'full'; };
  m.el.addEventListener('change', sync); sync();
}
const elapsed = s => s >= 3600 ? `${Math.floor(s / 3600)} h ${Math.floor(s % 3600 / 60)} min` : s >= 60 ? `${Math.floor(s / 60)} min ${s % 60} s` : s + ' s';
function progressModal(runId) {
  const m = OD.modal({ title: 'Backup progress', wide: true, footer: false, body: '<div id="bp-body" class="muted">Loading…</div>' });
  let stopped = false, last = '';
  const draw = r => {
    const run = r.status === 'running', pct = r.pct;
    const bar = run ? `<div class="bk-bar${pct == null ? ' indet' : ''}" role="progressbar" aria-valuemin="0" aria-valuemax="100" ${pct != null ? `aria-valuenow="${Math.round(pct)}"` : 'aria-label="Working, percentage unknown"'}><span style="${pct != null ? `width:${pct}%` : ''}"></span></div>` : '';
    const state = run ? (r.quiet_for > 120 ? badge('no news for ' + elapsed(r.quiet_for), 'partial') : badge('working', 'running')) : r.status === 'ok' ? badge('completed', 'ok') : badge('failed', 'critical');
    return `<div class="stack"><div class="gap">${state} <b>${esc(r.plan_name)}</b> <span class="muted">on ${esc(r.target)}</span></div>
      <div class="muted">Started ${fmt.date(r.started)} · ${run ? 'running for' : 'took'} ${elapsed(r.elapsed)}${pct != null ? ` · ${Math.round(pct)}% complete` : run ? ' · percentage not reported by the backup tool' : ''}${r.size ? ' · ' + bytes(r.size) : ''}</div>${bar}
      ${run ? `<div class="hint">${r.quiet_for > 120 ? 'The backup has printed nothing for a while. Large images can be quiet for long stretches, so give it time; if the computer went offline this ends by itself.' : 'The latest output is shown below and refreshes every few seconds. You can close this and come back with the Progress button.'}</div>` : ''}
      <div class="hint">${run ? 'Latest output' : 'Report'}</div><pre class="out" style="max-height:320px;overflow:auto">${esc((run ? r.progress : (r.detail || r.progress)) || 'No output yet.')}</pre></div>`;
  };
  const tick = async () => {
    if (stopped || !document.body.contains(m.el)) { stopped = true; return; }
    try { const r = await api('/server/backups/runs/' + runId); $('#bp-body', m.el).innerHTML = draw(r);
      if (r.status !== 'running') { stopped = true; if (last === 'running') pane(); last = r.status; return; } last = 'running';
    } catch (e) { $('#bp-body', m.el).innerHTML = `<div class="banner warn">${esc(e.message)}</div>`; stopped = true; return; }
    setTimeout(tick, 2500);
  };
  tick();
}
const fileKey = el => { const [folder, name] = el.dataset.id.split('|'); return { folder, name }; };
const pickTarget = (title, onGo) => { const devs = (BK._devs || []).filter(d => d.agent && d.agent.installed);
  const m = OD.modal({ title, ok: 'Restore', body: `<div class="stack">${field('Restore onto', 'dev', { opts: [['', 'This server'], ...devs.map(d => [d.id, d.name])] })}${field('Folder to restore into', 'target', { ph: '/restore/here  or  D:\\Restore', hint: 'On a computer: an empty full folder path. On this server: a folder name; files are extracted into the restores folder of the data folder.', req: true })}</div>`,
    onOk: async () => { try { await onGo(+$('[name=dev]', m.el).value || null, $('[name=target]', m.el).value.trim()); } catch (e) { OD.toast(e.message, 'err'); return false; } } }); };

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
    `<p class="hint">Renewal runs <code>certbot renew</code> on Linux/macOS devices that have it. Certificates from your own certificate authority are reported but never changed.</p>`);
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
  'sv-plan-edit': async el => { BK._devs = await api('/devices'); const id = +el.dataset.id; planModal(id ? BK.plans.find(x => x.id === id) : null); },
  'sv-plan-del': el => OD.confirm('Delete this backup plan? Backups already made are kept.', async () => { await api('/server/backups/plans/' + el.dataset.id, { method: 'DELETE' }); pane(); }, { ok: 'Delete' }),
  'sv-plan-run': async el => { el.disabled = true; try { const pid = +el.dataset.id; await api(`/server/backups/plans/${pid}/run`, { method: 'POST' });
      OD.toast('Backup started', 'ok'); await new Promise(r => setTimeout(r, 1200)); const b = await api('/server/backups'); BK = b; const r = b.runs.find(x => x.plan_id === pid && x.status === 'running') || b.runs.find(x => x.plan_id === pid);
      pane(); if (r) progressModal(r.id); } catch (e) { OD.toast(e.message, 'err'); el.disabled = false; } },
  'sv-run-progress': el => progressModal(+el.dataset.id),
  'sv-bk-save': async () => { const f = $('#bk-form'); try { await api('/server/backups/storage', { method: 'PUT', body: { passphrase: rd(f, 'passphrase').value, remote: { host: rd(f, 'r_host').value.trim(), port: +rd(f, 'r_port').value || 22, path: rd(f, 'r_path').value.trim(), credential_id: +rd(f, 'r_cred').value || null } } }); OD.toast('Backup storage saved', 'ok'); pane(); } catch (e) { OD.toast(e.message, 'err'); } },
  'sv-bk-remote': async () => { const box = $('#bk-remote'); try { const r = await api('/server/backups/remote'); box.innerHTML = table([{ h: 'File on the SFTP server', f: x => `<code>${esc(x.name)}</code>` }, { h: 'Size', f: x => bytes(x.size) }], r.items, { empty: 'Nothing there yet.' }); } catch (e) { box.innerHTML = `<div class="banner warn">${esc(e.message)}</div>`; } },
  'sv-f-dl': el => { const k = fileKey(el); OD.download(`/server/backups/file?folder=${encodeURIComponent(k.folder)}&name=${encodeURIComponent(k.name)}`, k.name); },
  'sv-f-del': el => OD.confirm('Delete this backup file?', async () => { await api('/server/backups/file/delete', { method: 'POST', body: fileKey(el) }); pane(); }, { ok: 'Delete' }),
  'sv-f-verify': async el => { const k = fileKey(el), go = async pw => { try { const r = await api('/server/backups/file/verify', { method: 'POST', body: { ...k, passphrase: pw || '' } }); OD.modal({ title: 'Backup check', footer: false, body: `<p>${r.ok ? badge('readable and intact', 'ok') : badge('problem', 'critical')}</p><pre class="out">${esc(r.ok ? `Archive read completely. ${r.files || 0} item(s), ${bytes(r.bytes)} uncompressed.` : (r.integrity || 'The archive could not be read'))}</pre>` }); } catch (e) { OD.toast(e.message, 'err'); } };
    if (k.name.endsWith('.itcbak')) { const m = OD.modal({ title: 'Passphrase', ok: 'Check', body: field('Passphrase (empty = the saved one)', 'pw', { type: 'password' }), onOk: () => go($('[name=pw]', m.el).value) }); } else go(''); },
  'sv-f-restore': el => { const k = fileKey(el); pickTarget('Restore ' + k.name, async (dev, target) => { const r = await api('/server/backups/file/restore', { method: 'POST', body: { ...k, target, device_id: dev } }); OD.toast(r.message || 'Restore started', 'ok'); }); },
  'sv-dev-restore': async () => { BK._devs = await api('/devices'); const devs = BK._devs.filter(d => d.agent && d.agent.installed);
    const m = OD.modal({ title: 'Restore a backup stored on a computer', ok: 'Restore', body: `<div class="stack">${field('Computer', 'dev', { opts: devs.map(d => [d.id, d.name]) })}${field('Archive path on that computer', 'path', { ph: '/mnt/backup/itcenteral-backup-….tar.gz', req: true })}${field('Restore into folder', 'target', { req: true })}</div>`,
      onOk: async () => { try { const r = await api('/server/backups/restore-on-device', { method: 'POST', body: { device_id: +$('[name=dev]', m.el).value, path: $('[name=path]', m.el).value.trim(), target: $('[name=target]', m.el).value.trim() } }); OD.toast(r.message || 'Restore started', 'ok'); } catch (e) { OD.toast(e.message, 'err'); return false; } } }); },
  'sv-recovery': () => { const R = BK.recovery; OD.modal({ title: 'Recovery guide', wide: true, footer: false, body: Object.entries(R).map(([os, items]) => `<h3>${esc(OD.osLabel(os))}</h3>` + items.map(([t, c]) => `<details ${os === BK.storage.host.family ? 'open' : ''}><summary><b>${esc(t)}</b></summary><pre class="out">${esc(c)}</pre></details>`).join('')).join('') + '<p class="hint">Windows images are Windows Server Backup format, so any Windows installation media can restore them, including onto different hardware. Linux and macOS archives are standard tar files readable on any of the three systems.</p>' }); },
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
document.addEventListener('submit', e => { if (e.target.id === 'bk-form' || e.target.id === 'pl-form') e.preventDefault(); });
document.addEventListener('change', e => {
  if (e.target.id === 'tm-os') { TOS = e.target.value; TSEL.clear(); TJOB = null; terminal($('#sv-pane')); }
  else if (e.target.dataset && e.target.dataset.tm) { const id = +e.target.dataset.tm; e.target.checked ? TSEL.add(id) : TSEL.delete(id); count(); }
});
})();
