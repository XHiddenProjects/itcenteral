/* Dashboard, Devices, Device detail, Vulnerabilities, Compliance & MDM */
(() => {
'use strict';
const { esc, api, icon, badge, fmt, table, card, btn, field, tabs, $, $$ } = OD;
const SEVC = { critical: '#d92d20', high: '#ee6a1f', medium: '#f5b301', low: '#3b82f6' };

const segBar = (parts, total) => total ? `<div class="bar">${parts.map(([c, n]) => n ? `<i style="width:${(100 * n / total).toFixed(2)}%;background:${c}"></i>` : '').join('')}</div>` : '<div class="bar"></div>';
const meter = (pct, color) => `<div class="meter"><i style="width:${Math.max(0, Math.min(100, pct))}%;background:${color}"></i></div>`;
const scoreColor = p => p >= 85 ? '#12b76a' : p >= 60 ? '#f5b301' : '#d92d20';
const osName = f => OD.osLabel(f);

/* =========================================================== Dashboard */
OD.routes.dashboard = { title: 'Dashboard', crumb: 'Overview', async render(el) {
  const d = await api('/dashboard');
  const f = d.findings, dv = d.devices, tk = d.tickets;
  const kpi = (l, v, s, extra = '') => `<div class="card kpi"><div class="lbl">${l}</div><div class="val" ${extra}>${v}</div><div class="sub">${s}</div></div>`;
  const totalF = f.critical + f.high + f.medium + f.low;
  const upd = d.update && d.update.available ? `<div class="banner">${icon('download')} ITCenteral ${esc(d.update.latest)} is available. <a href="#/settings/updates">Review update</a></div>` : '';
  el.innerHTML = upd + `
  <div class="grid g4" style="margin-bottom:16px">
    ${kpi('Devices', `${dv.online}<span class="muted" style="font-size:16px"> / ${dv.total}</span>`, `${dv.offline} offline`)}
    ${kpi('Critical + High', f.critical + f.high, `${f.medium} medium · ${f.low} low`, (f.critical + f.high) ? 'style="color:#d92d20"' : '')}
    ${kpi('Known exploited (KEV)', f.kev, 'CISA catalogue matches', f.kev ? 'style="color:#d92d20"' : '')}
    ${kpi('Compliance', d.compliance_pct == null ? '—' : d.compliance_pct + '%', 'weighted baseline pass rate')}
  </div>
  <div class="grid g-main">
    <div class="grid">
      ${card('Highest-risk devices', table([
        { h: 'Device', f: r => `<a href="#/device/${r.id}">${esc(r.name)}</a>` },
        { h: 'Critical/High findings', f: r => r.n },
        { h: 'Known exploited', f: r => r.kev ? badge(r.kev + ' KEV', 'kev') : '<span class="muted">—</span>' }], d.top_risk, { empty: 'No critical or high findings. Run a scan to populate.' }), { flush: true })}
      ${card('Recent activity', table([
        { h: 'Task', f: r => esc(r.kind) }, { h: 'Target', f: r => esc(r.target) },
        { h: 'Status', f: r => badge(r.status) }, { h: 'When', f: r => fmt.ago(r.created) }], d.recent_tasks, { empty: 'No tasks yet' }), { flush: true })}
    </div>
    <div class="grid" style="align-content:start">
      ${card('Open findings', `${segBar(Object.entries(SEVC).map(([k, c]) => [c, f[k]]), totalF)}<div class="legend">${Object.entries(SEVC).map(([k, c]) => `<span><i class="sw" style="background:${c}"></i>${k} <b>${f[k]}</b></span>`).join('')}</div>`)}
      ${card('Fleet by OS', `${segBar([['#2563eb', dv.by_os.windows], ['#eab308', dv.by_os.linux], ['#64748b', dv.by_os.macos]], dv.total)}<div class="legend"><span><i class="sw" style="background:#2563eb"></i>Windows <b>${dv.by_os.windows}</b></span><span><i class="sw" style="background:#eab308"></i>Linux <b>${dv.by_os.linux}</b></span><span><i class="sw" style="background:#64748b"></i>macOS <b>${dv.by_os.macos}</b></span></div>`)}
      ${card('Helpdesk', `<div class="gap wrap"><div>${badge(tk.open + ' open', 'high')}</div><div>${badge(tk.in_progress + ' in progress', 'running')}</div><div>${badge(tk.waiting + ' waiting', 'waiting')}</div></div><div class="mt"><a href="#/helpdesk">Open helpdesk →</a></div>`)}
      ${card('Network monitors', `<div class="gap">${badge(d.monitors.up + ' up', 'up')} ${badge(d.monitors.down + ' down', d.monitors.down ? 'down' : 'unknown')}</div><div class="mt"><a href="#/network">Open network →</a></div>`)}
    </div>
  </div>`;
} };

/* =========================================================== Devices */
let DEVS = [], SEL = new Set(), CREDS = [];
const devRow = d => `<tr class="click" data-act="dev-open" data-id="${d.id}">
  <td data-stop><input type="checkbox" data-change="dev-sel" data-id="${d.id}" ${SEL.has(d.id) ? 'checked' : ''} aria-label="Select ${esc(d.name)}"></td>
  <td><span class="dot ${esc(d.status)}"></span><b>${esc(d.name)}</b><div class="muted mono">${esc(d.address)}</div></td>
  <td>${esc(d.summary.os_name || osName(d.os_family))}<div class="muted">${esc(d.summary.model || '')}</div></td>
  <td>${(d.tags || '').split(',').filter(Boolean).map(t => `<span class="tag">${esc(t)}</span>`).join('')}</td>
  <td>${d.last_scan ? `${d.crit ? badge(d.crit + ' crit', 'critical') + ' ' : ''}${d.high ? badge(d.high + ' high', 'high') + ' ' : ''}${!d.crit && !d.high ? badge(d.open_findings ? d.open_findings + ' open' : 'clean', d.open_findings ? 'medium' : 'ok') : ''}` : '<span class="muted">not scanned</span>'}</td>
  <td>${d.cpass + d.cfail ? `<div class="gap">${meter(100 * d.cpass / (d.cpass + d.cfail), scoreColor(100 * d.cpass / (d.cpass + d.cfail)))}<span class="muted">${Math.round(100 * d.cpass / (d.cpass + d.cfail))}%</span></div>` : '<span class="muted">—</span>'}</td>
  <td class="muted nowrap">${fmt.ago(d.last_scan)}</td></tr>`;

function paintDevices() {
  const q = ($('#dq')?.value || '').toLowerCase(), os = $('#dos')?.value || '';
  const rows = DEVS.filter(d => (!os || d.os_family === os) && (!q || [d.name, d.address, d.tags, d.summary.os_name, d.summary.serial].join(' ').toLowerCase().includes(q)));
  $('#dev-body').innerHTML = rows.length ? `<div class="tw"><table><thead><tr><th style="width:34px"><input type="checkbox" data-change="dev-all" aria-label="Select all"></th><th>Device</th><th>Operating system</th><th>Tags</th><th>Vulnerabilities</th><th>Compliance</th><th>Last scan</th></tr></thead><tbody>${rows.map(devRow).join('')}</tbody></table></div>`
    : `<div class="empty">No devices match. ${OD.can('technician') ? 'Add one or discover hosts under Network.' : ''}</div>`;
  $('#sel-count').textContent = SEL.size ? `${SEL.size} selected` : '';
  $$('[data-needs-sel]').forEach(b => b.disabled = !SEL.size);
}

OD.routes.devices = { title: 'Devices', crumb: 'Inventory', async render(el) {
  [DEVS, CREDS] = await Promise.all([api('/devices'), api('/credentials').catch(() => [])]);
  SEL = new Set();
  el.innerHTML = `<div class="toolbar">
    <input id="dq" data-live="dev-filter" placeholder="Search name, IP, tag, serial…" aria-label="Search devices">
    <select id="dos" data-change="dev-filter" aria-label="OS filter"><option value="">All OS</option><option value="windows">Windows</option><option value="linux">Linux</option><option value="macos">macOS</option></select>
    <span class="muted" id="sel-count"></span><span class="grow"></span>
    ${OD.can('technician') ? btn('Scan selected', 'dev-scan-sel', { icon: 'refresh', extra: 'data-needs-sel disabled' }) + btn('Import CSV', 'dev-import', { icon: 'upload' }) + btn('Add device', 'dev-add', { icon: 'plus', cls: 'primary' }) : ''}
    ${btn('Export', 'dev-export', { icon: 'download' })}
  </div><div class="card"><div id="dev-body"></div></div>`;
  paintDevices();
} };
Object.assign(OD.acts, {
  'dev-filter': paintDevices,
  'dev-open': (el, e) => { if (e.target.closest('[data-stop]')) return; OD.go('#/device/' + el.dataset.id); },
  'dev-sel': el => { const id = +el.dataset.id; el.checked ? SEL.add(id) : SEL.delete(id); $('#sel-count').textContent = SEL.size ? `${SEL.size} selected` : ''; $$('[data-needs-sel]').forEach(b => b.disabled = !SEL.size); },
  'dev-all': el => { $$('#dev-body tbody input[type=checkbox]').forEach(c => { c.checked = el.checked; el.checked ? SEL.add(+c.dataset.id) : SEL.delete(+c.dataset.id); }); paintDevices(); },
  'dev-export': () => OD.download('/reports/inventory.csv', 'inventory.csv'),
  'dev-add': () => deviceModal(),
  'dev-scan-sel': () => OD.modal({ title: `Scan ${SEL.size} device(s)`, ok: 'Start scan', body: field('Scan type', 'mode', { opts: [['full', 'Full — inventory, compliance, vulnerabilities'], ['inventory', 'Inventory + compliance only'], ['vulns', 'Vulnerabilities only']] }),
    onOk: async el => { const t = await api('/scan/fleet', { method: 'POST', body: { device_ids: [...SEL], mode: OD.formData(el).mode } }); setTimeout(async () => { await OD.watchTask(t.task_id, 'Fleet scan'); OD.render(); }, 50); } }),
  'dev-import': () => OD.modal({ title: 'Import devices from CSV', ok: 'Import', body: `<p class="hint">Columns: <code>name,address,os_family,tags,role,credential</code> — os_family is windows, linux or macos; credential is the saved credential's name.</p><label class="f"><span>CSV file</span><input type="file" id="csvf" accept=".csv,text/csv"></label>`,
    onOk: async el => {
      const f = $('#csvf', el).files[0]; if (!f) throw new Error('Choose a file');
      const rows = parseCsv(await f.text()); const byName = Object.fromEntries(CREDS.map(c => [c.name, c.id]));
      const out = rows.map(r => ({ name: r.name || r.address, address: r.address, os_family: (r.os_family || '').toLowerCase(), tags: r.tags || '', role: r.role || 'workstation', credential_id: byName[r.credential] || null }));
      if (!out.length) throw new Error('No rows found');
      const res = await api('/devices/bulk', { method: 'POST', body: out }); OD.toast(`Imported ${res.imported} devices`, 'ok'); OD.render();
    } }),
});

function parseCsv(text) {
  const rows = []; let cur = [], f = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"' && text[i + 1] === '"') { f += '"'; i++; } else if (c === '"') q = false; else f += c; }
    else if (c === '"') q = true; else if (c === ',') { cur.push(f); f = ''; }
    else if (c === '\n' || c === '\r') { if (c === '\r' && text[i + 1] === '\n') i++; cur.push(f); f = ''; if (cur.some(x => x.trim())) rows.push(cur); cur = []; }
    else f += c;
  }
  if (f || cur.length) { cur.push(f); rows.push(cur); }
  const head = (rows.shift() || []).map(h => h.trim().toLowerCase());
  return rows.map(r => Object.fromEntries(head.map((h, i) => [h, (r[i] || '').trim()])));
}

function deviceModal(d) {
  const credOpts = [['', '— none —'], ...CREDS.map(c => [c.id, `${c.name} (${c.kind})`])];
  const protoFor = os => os === 'windows' ? [['winrm-https', 'WinRM over HTTPS (5986) — recommended'], ['winrm', 'WinRM over HTTP (5985)']] : [['ssh', 'SSH (22)']];
  const v = d || { os_family: 'linux', protocol: 'ssh', use_sudo: 1, role: 'workstation' };
  const m = OD.modal({ title: d ? 'Edit device' : 'Add device', ok: d ? 'Save' : 'Add device', body: `
    <div class="row2">${field('Name', 'name', { value: v.name, req: true })}${field('Address (IP or DNS)', 'address', { value: v.address, req: true })}</div>
    <div class="row2">${field('Operating system', 'os_family', { value: v.os_family, opts: [['windows', 'Windows / Windows Server'], ['linux', 'Linux'], ['macos', 'macOS']] })}<div id="proto-wrap">${field('Protocol', 'protocol', { value: v.protocol, opts: protoFor(v.os_family) })}</div></div>
    <div class="row2">${field('Port (optional)', 'port', { value: v.port || '', type: 'number', ph: 'default' })}${field('Credential', 'credential_id', { value: v.credential_id || '', opts: credOpts })}</div>
    <div class="row2">${field('Tags (comma separated)', 'tags', { value: v.tags })}${field('Role', 'role', { value: v.role, opts: ['workstation', 'laptop', 'server', 'domain-controller', 'hypervisor', 'database', 'other'] })}</div>
    ${field('Use sudo for privileged reads (Linux/macOS)', 'use_sudo', { type: 'checkbox', value: v.use_sudo })}
    ${field('Allow self-signed WinRM certificate (insecure — lab use only)', 'allow_insecure_tls', { type: 'checkbox', value: v.allow_insecure_tls })}
    ${field('Notes', 'notes', { type: 'textarea', value: v.notes, rows: 2 })}`,
  onOk: async el => {
    const f = OD.formData(el);
    const body = { ...f, port: f.port ? +f.port : null, credential_id: f.credential_id ? +f.credential_id : null };
    if (d) { await api('/devices/' + d.id, { method: 'PUT', body }); OD.toast('Device saved', 'ok'); OD.render(); }
    else { const r = await api('/devices', { method: 'POST', body }); OD.toast('Device added', 'ok'); OD.go('#/device/' + r.id); }
  } });
  $('[name=os_family]', m.el).addEventListener('change', e => { $('#proto-wrap', m.el).innerHTML = field('Protocol', 'protocol', { opts: protoFor(e.target.value) }); });
}

/* =========================================================== Device detail */
let D = null, DTAB = 'overview', DOUT = '';
OD.routes.device = { title: 'Device', crumb: 'Devices', nav: 'devices', async render(el, [id]) {
  if (!CREDS.length) CREDS = await api('/credentials').catch(() => []);
  D = await api('/devices/' + id); DTAB = 'overview'; DOUT = '';
  $('#page-title').textContent = D.name;
  const crit = (await api('/devices/' + id + '/findings')).filter(f => f.status === 'open');
  D.findings = crit;
  el.innerHTML = `<div class="toolbar">
      <span class="dot ${esc(D.status)}"></span><b style="font-size:16px">${esc(D.name)}</b>${badge(osName(D.os_family), 'unknown')}<span class="muted mono">${esc(D.address)}</span>
      <span class="grow"></span>
      ${OD.can('technician') ? btn('Test connection', 'd-test', { icon: 'check' }) + btn('Scan now', 'd-scan', { icon: 'refresh', cls: 'primary' }) + btn('Edit', 'd-edit', { icon: 'edit' }) : ''}
      ${OD.can('admin') ? btn('', 'd-del', { icon: 'trash', cls: 'danger', extra: 'title="Delete device" aria-label="Delete device"' }) : ''}
    </div><div id="dtabs"></div><div id="dpane"></div>`;
  paintDeviceTabs();
} };

function paintDeviceTabs() {
  const open = D.findings.length;
  $('#dtabs').innerHTML = tabs([['overview', 'Overview'], ['software', 'Software'], ['vulns', `Vulnerabilities${open ? ' (' + open + ')' : ''}`], ['compliance', 'Compliance'], ['manage', 'Manage']], DTAB, 'd-tab');
  paintPane();
}
async function paintPane() {
  const p = $('#dpane'), i = D.info || {}, s = D.security || {};
  if (DTAB === 'overview') {
    if (!D.last_scan) { p.innerHTML = `<div class="banner warn">${icon('alert')} This device has not been scanned yet. ${OD.can('technician') ? 'Click “Scan now” to collect inventory.' : ''}</div>` + connCard(); return; }
    const kv = o => `<dl class="kv">${o.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v == null || v === '' ? '—' : v}</dd>`).join('')}</dl>`;
    const disks = (i.disks || []).map(x => { const used = x.size_gb ? 100 * (x.size_gb - x.free_gb) / x.size_gb : 0; return `<div style="margin-bottom:9px"><div class="gap"><b class="mono">${esc(x.drive)}</b><span class="muted">${x.free_gb} GB free of ${x.size_gb} GB</span></div>${meter(used, used > 90 ? '#d92d20' : used > 75 ? '#f5b301' : '#2563eb')}</div>`; }).join('') || '—';
    const nics = (i.nics || []).map(n => `<div style="margin-bottom:6px"><b>${esc(n.name)}</b><div class="mono muted">${(n.ips || []).filter(Boolean).map(esc).join(', ')}${n.mac ? ' · ' + esc(n.mac) : ''}</div></div>`).join('') || '—';
    p.innerHTML = `<div class="grid g3">
      ${card('Operating system', kv([['OS', esc(i.os_name)], ['Version', esc(i.os_version)], ['Build / kernel', esc(i.build || i.kernel)], ['Architecture', esc(i.arch)], ['Hostname', esc(i.hostname)], ['Domain', i.domain ? esc(i.domain) + (i.domain_joined ? ' (joined)' : '') : '—'], ['Uptime', fmt.uptime(i.uptime_s)]]))}
      ${card('Hardware', kv([['Manufacturer', esc(i.manufacturer)], ['Model', esc(i.model)], ['Serial', `<span class="mono">${esc(i.serial)}</span>`], ['CPU', esc(i.cpu)], ['Logical cores', esc(i.cores)], ['Memory', fmt.mb(i.ram_mb)]]))}
      ${card('Security posture', kv([['Compliance', D.compliance_score == null ? '—' : D.compliance_score + '%'], ['Open findings', D.findings.length], ['Critical / High', `${D.findings.filter(f => f.severity === 'critical').length} / ${D.findings.filter(f => f.severity === 'high').length}`], ['Known exploited', D.findings.filter(f => f.kev).length], ['Software items', D.software_count]]))}
      ${card('Storage', disks)}${card('Network adapters', nics)}${connCard()}</div>`;
  } else if (DTAB === 'software') {
    p.innerHTML = `<div class="toolbar"><input id="swq" data-live="d-swq" placeholder="Filter software…" aria-label="Filter software"><span class="muted" id="swn"></span><span class="grow"></span>${btn('Export all', 'sw-export', { icon: 'download' })}</div><div class="card" id="swt"></div>`;
    D.sw = D.sw || await api(`/devices/${D.id}/software`); paintSw();
  } else if (DTAB === 'vulns') {
    p.innerHTML = `<div class="card">${table([
      { h: 'Severity', f: r => badge(r.severity) }, { h: 'ID', f: r => `<span class="mono">${esc(r.ref)}</span> ${r.kev ? badge('KEV', 'kev') : ''}` },
      { h: 'Component', f: r => `${esc(r.package)}<div class="muted mono">${esc(r.installed)}</div>` }, { h: 'Fixed in', f: r => esc(r.fixed || '—') },
      { h: 'Finding', f: r => esc(r.title) }, { h: 'Kind', f: r => badge(r.kind, 'unknown') }], D.findings, { empty: 'No open findings 🎉 — or run a scan.' })}</div>
      ${OD.can('technician') && D.findings.length ? `<div class="mt">${btn('Open helpdesk ticket for this device', 'd-ticket', { icon: 'lifebuoy' })}</div>` : ''}`;
  } else if (DTAB === 'compliance') {
    const cat = (await api('/compliance')).catalog; const rem = new Set(cat.filter(c => c.remediable).map(c => c.id));
    p.innerHTML = `<div class="card">${table([
      { h: 'Result', f: r => badge(r.result) }, { h: 'Check', f: r => `${esc(r.title)}<div class="muted mono">${esc(r.check_id)}</div>` }, { h: 'Severity', f: r => badge(r.severity) },
      { h: 'Detail', f: r => esc(r.detail || '') },
      { h: '', cls: 'right', f: r => r.result === 'fail' && rem.has(r.check_id) && OD.can('admin') ? btn('Remediate', 'd-remediate', { id: r.check_id, cls: 'sm' }) : '' }], D.compliance, { empty: 'No compliance data. Run a scan.' })}</div>`;
  } else if (DTAB === 'manage') {
    const groups = D.actions;
    p.innerHTML = `<div class="actions-grid">${groups.map(a => `<button class="act ${a.danger ? 'danger' : ''}" data-act="d-action" data-id="${a.id}" ${OD.can(a.role) ? '' : 'disabled title="Requires ' + a.role + ' role"'}><b>${esc(a.title)}</b><small>${a.role}${a.danger ? ' · disruptive' : ''}</small></button>`).join('')}</div>
      ${OD.can('admin') ? `<div class="mt">${card('Run script (admin, audited)', `<textarea id="scr" placeholder="${D.os_family === 'windows' ? 'PowerShell…' : 'sh script…'}"></textarea><div class="mt">${btn('Run', 'd-script', { icon: 'terminal', cls: 'primary' })}</div><p class="hint">Every execution is written to the audit log including the script text.</p>`)}</div>` : ''}
      <div class="mt" id="dout">${DOUT}</div>`;
  }
}
const connCard = () => card('Connection', `<dl class="kv"><dt>Protocol</dt><dd>${esc(D.protocol)}${D.port ? ':' + D.port : ''}</dd><dt>Credential</dt><dd>${esc((CREDS.find(c => c.id === D.credential_id) || {}).name || '—')}</dd><dt>Host key</dt><dd class="mono">${esc(D.host_key || 'pins on first connect')}</dd><dt>Last seen</dt><dd>${fmt.date(D.last_seen)}</dd><dt>Last scan</dt><dd>${fmt.date(D.last_scan)}</dd><dt>Tags</dt><dd>${(D.tags || '').split(',').filter(Boolean).map(t => `<span class="tag">${esc(t)}</span>`).join('') || '—'}</dd></dl>${D.host_key && OD.can('admin') ? `<div class="mt">${btn('Reset pinned host key', 'd-hostkey', { cls: 'sm' })}</div>` : ''}`);
function paintSw() {
  const q = ($('#swq')?.value || '').toLowerCase(); const rows = (D.sw || []).filter(s => !q || (s.name + ' ' + s.publisher).toLowerCase().includes(q));
  $('#swn').textContent = `${rows.length} of ${D.sw.length}`;
  $('#swt').innerHTML = table([{ h: 'Name', f: r => esc(r.name) }, { h: 'Version', f: r => `<span class="mono">${esc(r.version)}</span>` }, { h: 'Publisher', f: r => esc(r.publisher) }], rows.slice(0, 1500), { empty: 'No software recorded' });
}
const showOut = r => { DOUT = `<div class="card"><div class="hd"><h2>Output</h2>${badge(r.rc === 0 ? 'exit 0' : 'exit ' + r.rc, r.rc === 0 ? 'ok' : 'fail')}</div><div class="bd"><pre class="out">${esc(r.output || '(no output)')}</pre></div></div>`; const o = $('#dout'); if (o) o.innerHTML = DOUT; };
const scanDevice = async mode => { const t = await api(`/devices/${D.id}/scan`, { method: 'POST', body: { mode } }); await OD.watchTask(t.task_id, 'Scanning ' + D.name); OD.render(); };
Object.assign(OD.acts, {
  'd-tab': el => { DTAB = el.dataset.id; paintDeviceTabs(); },
  'd-swq': paintSw,
  'sw-export': () => OD.download('/reports/software.csv', 'software.csv'),
  'd-scan': () => scanDevice('full'),
  'd-test': async () => { const r = await api(`/devices/${D.id}/test`, { method: 'POST' }); OD.toast('Connected: ' + r.hostname, 'ok'); },
  'd-edit': () => deviceModal(D),
  'd-del': () => OD.confirm(`Delete ${D.name} and all its data?`, async () => { await api('/devices/' + D.id, { method: 'DELETE' }); OD.go('#/devices'); }, { ok: 'Delete' }),
  'd-hostkey': () => OD.confirm('Clear the pinned SSH host key? The next connection will trust whatever key the host presents.', async () => { await api(`/devices/${D.id}/clear-hostkey`, { method: 'POST' }); OD.render(); }, { ok: 'Clear' }),
  'd-remediate': el => OD.confirm(`Run the automated fix for ${el.dataset.id} on ${D.name}?`, async () => { const r = await api(`/devices/${D.id}/remediate`, { method: 'POST', body: { check_id: el.dataset.id } }); OD.toast(r.rc === 0 ? 'Remediation applied — rescan to verify' : 'Remediation returned exit ' + r.rc, r.rc === 0 ? 'ok' : 'err'); }, { ok: 'Run fix', danger: false }),
  'd-script': async el => { const s = $('#scr').value.trim(); if (!s) return; OD.confirm('Run this script on ' + D.name + '?', async () => showOut(await api(`/devices/${D.id}/script`, { method: 'POST', body: { script: s } })), { ok: 'Run', danger: true }); },
  'd-ticket': () => OD.acts['hd-new-for']?.({ dataset: { id: D.id } }),
  'd-action': el => {
    const a = D.actions.find(x => x.id === el.dataset.id);
    const run = async params => { const body = { params }; showOut(await api(`/devices/${D.id}/actions/${a.id}`, { method: 'POST', body })); };
    if (a.params.length) OD.modal({ title: a.title, ok: 'Run', danger: a.danger, body: a.params.map(p => field(p.name, p.name, { value: p.default ?? '', req: p.required })).join(''), onOk: async m => run(OD.formData(m)) });
    else if (a.danger) OD.confirm(`${a.title} on ${D.name}?`, () => run({}), { ok: 'Run' });
    else { el.disabled = true; run({}).finally(() => el.disabled = false); }
  },
});

/* =========================================================== Vulnerabilities */
let VF = { severity: '', kev: false, kind: '', status: 'open', q: '' };
OD.routes.vulns = { title: 'Vulnerabilities', crumb: 'Security', async render(el) {
  el.innerHTML = `<div class="toolbar">
    <input id="vq" data-live="v-filter" placeholder="CVE, package, device…" value="${esc(VF.q)}" aria-label="Search findings">
    <select id="vs" data-change="v-filter" aria-label="Severity"><option value="">All severities</option>${['critical', 'high', 'medium', 'low'].map(s => `<option ${VF.severity === s ? 'selected' : ''}>${s}</option>`).join('')}</select>
    <select id="vk" data-change="v-filter" aria-label="Kind"><option value="">All kinds</option>${[['package', 'Package CVEs'], ['os-update', 'Pending OS updates'], ['config', 'Misconfiguration'], ['eol', 'End of life']].map(([k, l]) => `<option value="${k}" ${VF.kind === k ? 'selected' : ''}>${l}</option>`).join('')}</select>
    <select id="vst" data-change="v-filter" aria-label="Status">${[['open', 'Open'], ['acknowledged', 'Acknowledged'], ['accepted_risk', 'Accepted risk'], ['resolved', 'Resolved'], ['', 'Any']].map(([k, l]) => `<option value="${k}" ${VF.status === k ? 'selected' : ''}>${l}</option>`).join('')}</select>
    <label class="chk" style="margin:0"><input type="checkbox" id="vkev" data-change="v-filter" ${VF.kev ? 'checked' : ''}> Known exploited only</label><span class="grow"></span>
    ${btn('Export CSV', 'v-export', { icon: 'download' })}</div><div class="card" id="vbody"></div>`;
  loadVulns();
} };
async function loadVulns() {
  VF = { q: $('#vq').value, severity: $('#vs').value, kind: $('#vk').value, status: $('#vst').value, kev: $('#vkev').checked };
  const qs = new URLSearchParams({ q: VF.q, severity: VF.severity, kind: VF.kind, status: VF.status, kev: VF.kev });
  const rows = await api('/vulns?' + qs);
  $('#vbody').innerHTML = table([
    { h: 'Severity', f: r => badge(r.severity) + (r.cvss ? `<div class="muted">CVSS ${r.cvss}</div>` : '') },
    { h: 'ID', f: r => `<span class="mono">${esc(r.ref)}</span> ${r.kev ? badge('KEV', 'kev') : ''}<div class="muted">${badge(r.kind, 'unknown')}</div>` },
    { h: 'Device', f: r => `<a href="#/device/${r.device_id}">${esc(r.device_name)}</a>` },
    { h: 'Component', f: r => `${esc(r.package)}<div class="muted mono">${esc(r.installed)}${r.fixed ? ' → ' + esc(r.fixed) : ''}</div>` },
    { h: 'Finding', f: r => esc(r.title) }, { h: 'Seen', cls: 'nowrap', f: r => fmt.ago(r.last_seen) },
    { h: '', cls: 'right', f: r => OD.can('technician') && r.status === 'open' ? btn('Accept risk', 'v-accept', { id: r.id, cls: 'sm' }) : badge(r.status) }], rows, { empty: 'No findings match these filters.' });
}
Object.assign(OD.acts, {
  'v-filter': OD.guard(loadVulns), 'v-export': () => OD.download('/reports/vulnerabilities.csv', 'vulnerabilities.csv'),
  'v-accept': el => OD.confirm('Mark this finding as accepted risk? It will be hidden from the open list.', async () => { await api('/vulns/' + el.dataset.id, { method: 'PUT', body: { status: 'accepted_risk' } }); loadVulns(); }, { ok: 'Accept risk', danger: false }),
});

/* =========================================================== Compliance & MDM */
let CAT = [];
OD.routes.compliance = { title: 'Compliance & MDM', crumb: 'Endpoint management', async render(el) {
  const [ov, pol] = await Promise.all([api('/compliance'), api('/mdm/policies')]); CAT = ov.catalog;
  el.innerHTML = `<div class="banner">${icon('shield')} Agentless endpoint management: policies evaluate hardening baselines gathered over SSH/WinRM and can auto-remediate supported settings. Full Apple MDM enrolment (APNs push) is not part of this tool.</div>
  <div class="grid">
  ${card('Policies', table([
    { h: 'Name', f: r => `<b>${esc(r.name)}</b><div class="muted">${esc(r.description)}</div>` }, { h: 'Scope', f: r => `${r.os_family ? osName(r.os_family) : 'All OS'}${r.tag_filter ? ' · tags: ' + esc(r.tag_filter) : ''}` },
    { h: 'Checks', f: r => r.checks.length }, { h: 'Auto-remediate', f: r => r.auto_remediate ? badge('on', 'ok') : badge('off', 'unknown') },
    { h: '', cls: 'right nowrap', f: r => OD.can('admin') ? btn('Apply now', 'p-apply', { id: r.id, cls: 'sm', icon: 'play' }) + ' ' + btn('', 'p-del', { id: r.id, cls: 'sm danger', icon: 'trash', extra: 'aria-label="Delete policy"' }) : '' }], pol, { empty: 'No policies yet. Create one to enforce a baseline.' }),
    { flush: true, actions: OD.can('admin') ? btn('New policy', 'p-new', { icon: 'plus', cls: 'primary' }) : '' })}
  ${card('Fleet compliance by check', table([
    { h: 'Check', f: r => `${esc(r.title)}<div class="muted mono">${esc(r.check_id)}</div>` }, { h: 'Severity', f: r => badge(r.severity) },
    { h: 'Pass', f: r => r.pass }, { h: 'Fail', f: r => r.fail ? `<b style="color:var(--crit)">${r.fail}</b>` : 0 }, { h: 'Unknown', f: r => r.unknown },
    { h: 'Compliance', f: r => { const t = r.pass + r.fail; return t ? `<div class="gap">${meter(100 * r.pass / t, scoreColor(100 * r.pass / t))}<span class="muted">${Math.round(100 * r.pass / t)}%</span></div>` : '—'; } }], ov.checks, { empty: 'No results yet. Scan devices first.' }), { flush: true })}
  </div>`;
} };
Object.assign(OD.acts, {
  'p-new': () => {
    const by = f => CAT.filter(c => c.os_family === f).map(c => `<label class="chk"><input type="checkbox" name="chk:${c.id}"> <span>${esc(c.title)} ${badge(c.severity)} ${c.remediable ? '<span class="muted">· fixable</span>' : ''}</span></label>`).join('');
    OD.modal({ title: 'New compliance policy', wide: true, ok: 'Create policy', body: `<div class="row2">${field('Name', 'name', { req: true })}${field('Scope', 'os_family', { opts: [['', 'All OS'], ['windows', 'Windows'], ['linux', 'Linux'], ['macos', 'macOS']] })}</div>
      ${field('Description', 'description')}${field('Only devices tagged (optional, comma separated)', 'tag_filter')}
      ${field('Automatically remediate failing checks that have a safe fix', 'auto_remediate', { type: 'checkbox' })}
      <div class="grid g3"><div><h3>Windows</h3>${by('windows')}</div><div><h3>Linux</h3>${by('linux')}</div><div><h3>macOS</h3>${by('macos')}</div></div>`,
    onOk: async el => { const f = OD.formData(el); const checks = Object.keys(f).filter(k => k.startsWith('chk:') && f[k]).map(k => k.slice(4)); if (!checks.length) throw new Error('Select at least one check');
      await api('/mdm/policies', { method: 'POST', body: { name: f.name, description: f.description, os_family: f.os_family, tag_filter: f.tag_filter, auto_remediate: f.auto_remediate, checks } }); OD.render(); } });
  },
  'p-apply': el => OD.confirm('Evaluate this policy across all in-scope devices now? Auto-remediation (if enabled) will change settings on those devices.', async () => { const t = await api(`/mdm/policies/${el.dataset.id}/apply`, { method: 'POST' }); setTimeout(async () => { await OD.watchTask(t.task_id, 'Applying policy'); OD.render(); }, 50); }, { ok: 'Apply', danger: false }),
  'p-del': el => OD.confirm('Delete this policy?', async () => { await api('/mdm/policies/' + el.dataset.id, { method: 'DELETE' }); OD.render(); }, { ok: 'Delete' }),
});
})();
