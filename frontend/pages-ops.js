/* Dashboard, Devices, Device detail, Vulnerabilities, Compliance & MDM */
(() => {
'use strict';
const { esc, api, icon, badge, fmt, table, card, btn, field, tabs, $, $$ } = OD;
const SEVC = OD.viz.SEV;

const segBar = (parts, total) => total ? `<div class="bar">${parts.map(([c, n]) => n ? `<i style="width:${(100 * n / total).toFixed(2)}%;background:${c}"></i>` : '').join('')}</div>` : '<div class="bar"></div>';
const meter = (pct, color) => `<div class="meter"><i style="width:${Math.max(0, Math.min(100, pct))}%;background:${color}"></i></div>`;
const scoreColor = p => p >= 85 ? 'var(--ok)' : p >= 60 ? 'var(--med)' : 'var(--crit)';
const MOBILE = f => f === 'android' || f === 'ios';
const osName = f => OD.osLabel(f);

/* =========================================================== Dashboard */
const dashPaint = (el, d) => {
  const f = d.findings, dv = d.devices, tk = d.tickets, V = OD.viz, T = d.trend || [];
  const kpi = (l, v, s, spark = '', extra = '') => `<div class="card kpi"><div class="lbl">${l}</div><div class="val" ${extra}>${v}</div><div class="sub">${s}</div>${spark}</div>`;
  const totalF = f.critical + f.high + f.medium + f.low;
  const upd = d.update && d.update.available ? `<div class="banner">${icon('download')}<div>ITCenteral ${esc(d.update.latest)} is available. <a href="/settings/updates">Review update</a></div></div>` : '';
  const unscanned = d.never_scanned ? `<div class="banner warn">${icon('alert')}<div>${d.never_scanned} device${d.never_scanned > 1 ? 's have' : ' has'} never been scanned. <a href="/devices">Open devices</a></div></div>` : '';
  const osParts = [['Windows', dv.by_os.windows, 'var(--c1)'], ['Linux', dv.by_os.linux, 'var(--c3)'], ['macOS', dv.by_os.macos, 'var(--c6)'], ['Android', dv.by_os.android || 0, 'var(--c2)'], ['iOS', dv.by_os.ios || 0, 'var(--c4)']].filter(p => p[1]);
  el.innerHTML = upd + unscanned + `
  <div class="grid g4" style="margin-bottom:16px">
    ${kpi('Devices online', `${dv.online}<span class="muted" style="font-size:1.1rem"> / ${dv.total}</span>`, `${dv.offline} offline`, V.spark(T.map(t => t.online)))}
    ${kpi('Critical + High', f.critical + f.high, `${f.medium} medium · ${f.low} low`, V.spark(T.map(t => t.critical + t.high), 'var(--crit)'), (f.critical + f.high) ? 'style="color:var(--crit)"' : '')}
    ${kpi('Known exploited (KEV)', f.kev, 'CISA catalogue matches', '', f.kev ? 'style="color:var(--crit)"' : '')}
    ${kpi('Compliance', d.compliance_pct == null ? '—' : d.compliance_pct + '%', 'weighted baseline pass rate', V.spark(T.map(t => t.compliance).filter(x => x != null), 'var(--ok)'))}
  </div>
  <div class="grid g-main" style="align-items:start">
    <div class="grid">
      ${card('Findings and compliance over time', V.trend(T, [['critical', 'Critical', 'var(--crit)'], ['high', 'High', 'var(--high)'], ['medium', 'Medium', 'var(--med)']]))}
      ${card('Highest-risk devices', table([
        { h: 'Device', f: r => `<a href="/devices/${r.id}">${esc(r.name)}</a>` },
        { h: 'Critical/High findings', f: r => r.n },
        { h: 'Known exploited', f: r => r.kev ? badge(r.kev + ' KEV', 'kev') : '<span class="muted">—</span>' }], d.top_risk, { empty: 'No critical or high findings. Run a scan to populate.' }), { flush: true })}
      ${card('Recent activity', table([
        { h: 'Task', f: r => esc(r.kind) }, { h: 'Target', f: r => esc(r.target) },
        { h: 'Status', f: r => badge(r.status) }, { h: 'When', f: r => fmt.ago(r.created) }], d.recent_tasks, { empty: 'No tasks yet', rowAttr: r => `data-act="task-open" data-id="${r.id}"` }), { flush: true })}
    </div>
    <div class="grid" style="align-content:start">
      ${card('Compliance score', V.gauge(d.compliance_pct, 'baseline pass rate'))}
      ${card('Open findings', V.donut(Object.entries(SEVC).map(([k, c]) => [k, f[k], c]), { center: totalF, sub: 'open' }))}
      ${card('Fleet by platform', osParts.length ? V.donut(osParts, { center: dv.total, sub: 'devices' }) : '<div class="empty">No devices yet</div>')}
      ${card('Helpdesk', `<div class="gap wrap"><div>${badge(tk.open + ' open', 'high')}</div><div>${badge(tk.in_progress + ' in progress', 'running')}</div><div>${badge(tk.waiting + ' waiting', 'waiting')}</div></div><div class="mt"><a href="/helpdesk">Open helpdesk →</a></div>`)}
      ${card('Network monitors', `<div class="gap">${badge(d.monitors.up + ' up', 'up')} ${badge(d.monitors.down + ' down', d.monitors.down ? 'down' : 'unknown')}</div><div class="mt"><a href="/network">Open network →</a></div>`)}
    </div>
  </div>`;
};
OD.routes.dashboard = { title: 'Dashboard', crumb: 'Overview', live: true, async render(el) { dashPaint(el, await api('/dashboard')); }, async live(el) { dashPaint(el, await api('/dashboard')); } };

/* =========================================================== Devices */
let DEVS = [], SEL = new Set(), CREDS = [];
const devRow = d => `<tr class="click" data-act="dev-open" data-id="${d.id}">
  <td data-stop><input type="checkbox" data-item="dev" data-change="dev-sel" data-id="${d.id}" ${SEL.has(d.id) ? 'checked' : ''} aria-label="Select ${esc(d.name)}"></td>
  <td><div class="gap"><span class="dot ${esc(d.status)}" title="${esc(d.status)}"></span><b>${esc(d.name)}</b>${d.managed_by === 'auto' ? badge('auto-added', 'low') : ''}${d.last_error ? badge('error', 'fail') : ''}</div><div class="muted mono">${MOBILE(d.os_family) ? 'checks in via API' : esc(d.address)}${d.summary.mac ? ' · ' + esc(d.summary.mac) : ''}</div></td>
  <td>${esc(d.summary.os_name || osName(d.os_family))}<div class="muted">${esc(d.summary.model || '')}</div></td>
  <td>${(d.tags || '').split(',').filter(Boolean).map(t => `<span class="tag">${esc(t)}</span>`).join('')}</td>
  <td>${d.last_scan ? `${d.crit ? badge(d.crit + ' crit', 'critical') + ' ' : ''}${d.high ? badge(d.high + ' high', 'high') + ' ' : ''}${!d.crit && !d.high ? badge(d.open_findings ? d.open_findings + ' open' : 'clean', d.open_findings ? 'medium' : 'ok') : ''}` : '<span class="muted">not scanned</span>'}</td>
  <td>${d.cpass + d.cfail ? `<div class="gap">${meter(100 * d.cpass / (d.cpass + d.cfail), scoreColor(100 * d.cpass / (d.cpass + d.cfail)))}<span class="muted">${Math.round(100 * d.cpass / (d.cpass + d.cfail))}%</span></div>` : '<span class="muted">—</span>'}</td>
  <td class="muted nowrap">${fmt.ago(d.last_scan)}</td></tr>`;

function paintDevices() {
  const q = ($('#dq')?.value || '').toLowerCase(), os = $('#dos')?.value || '';
  const rows = DEVS.filter(d => (!os || d.os_family === os) && (!q || [d.name, d.address, d.tags, d.summary.os_name, d.summary.serial].join(' ').toLowerCase().includes(q)));
  $('#dev-body').innerHTML = rows.length ? `<div class="tw"><table><thead><tr><th style="width:34px"><input type="checkbox" data-all="dev" data-change="dev-all" aria-label="Select all shown devices"></th><th>Device</th><th>Operating system</th><th>Tags</th><th>Vulnerabilities</th><th>Compliance</th><th>Last scan</th></tr></thead><tbody>${rows.map(devRow).join('')}</tbody></table></div>`
    : `<div class="empty">No devices match. ${OD.can('technician') ? 'Add one or discover hosts under Network.' : ''}</div>`;
  selUi();
}
function selUi() {
  $('#sel-count').textContent = SEL.size ? `${SEL.size} selected` : '';
  $$('[data-needs-sel]').forEach(b => b.disabled = !SEL.size);
  OD.syncMaster($('#view'));
}

OD.routes.devices = { title: 'Devices', crumb: 'Inventory', live: true,
  async live() { if (OD.path()[1]) return; DEVS = await api('/devices'); const ids = new Set(DEVS.map(d => d.id)); SEL = new Set([...SEL].filter(i => ids.has(i))); paintDevices(); },
  async render(el, args) {
  if (args && args[0]) return OD.routes.device.render(el, args);
  [DEVS, CREDS] = await Promise.all([api('/devices'), api('/credentials').catch(() => [])]);
  SEL = new Set();
  el.innerHTML = `<div class="toolbar">
    <input id="dq" data-live="dev-filter" placeholder="Search name, IP, tag, serial…" aria-label="Search devices">
    <select id="dos" data-change="dev-filter" aria-label="OS filter"><option value="">All OS</option><option value="windows">Windows</option><option value="linux">Linux</option><option value="macos">macOS</option><option value="android">Android</option><option value="ios">iOS</option></select>
    <span class="muted" id="sel-count"></span><span class="grow"></span>
    ${OD.can('technician') ? btn('Scan selected', 'dev-scan-sel', { icon: 'refresh', extra: 'data-needs-sel disabled' }) + btn('Import CSV', 'dev-import', { icon: 'upload' }) + (OD.can('admin') ? btn('Connect a phone', 'dev-mobile', { icon: 'phone' }) : '') + btn('Add device', 'dev-add', { icon: 'plus', cls: 'primary' }) : ''}
    ${btn('Export', 'dev-export', { icon: 'download' })}
  </div><div class="card"><div id="dev-body"></div></div>`;
  paintDevices();
} };
Object.assign(OD.acts, {
  'dev-filter': paintDevices,
  'dev-open': (el, e) => { if (e.target.closest('[data-stop]')) return; OD.go('/devices/' + el.dataset.id); },
  'dev-sel': el => { const id = +el.dataset.id; el.checked ? SEL.add(id) : SEL.delete(id); selUi(); },
  // the master checkbox toggles every *visible* row both ways (select all / deselect all); the row boxes were already set by OD's group handler
  'dev-all': el => { $$('#dev-body tbody input[data-item=dev]').forEach(c => { el.checked ? SEL.add(+c.dataset.id) : SEL.delete(+c.dataset.id); }); selUi(); },
  'dev-export': () => OD.download('/reports/inventory.csv', 'inventory.csv'),
  'dev-add': () => deviceModal(),
  'dev-mobile': async () => {
    let urls = []; try { urls = (await api('/enroll/urls')).urls || []; } catch (e) { /* use this page's address */ }
    const m = OD.modal({ title: 'Connect a phone or tablet', wide: true, ok: 'Create link', cancel: 'Close', body: `<p class="muted">Create a link and QR code. The person opens it on their phone, names the device and taps Connect — no app store, no typing of tokens. Several phones can use the same link until it expires.</p>
        ${field('Server address the phone will use', 'server', { req: true, v: 'required', value: urls[0] || await OD.base(), ph: 'https://itc.example.com' })}
        ${field('Link is valid for', 'hours', { value: '24', opts: [['1', '1 hour'], ['24', '1 day'], ['72', '3 days'], ['168', '7 days']] })}
        <p class="muted">Phones need to reach this address; browsers only allow “Install app” over HTTPS.</p><div data-out></div>`,
      onOk: async ov => {
        const r = await api('/enroll/mobile-link', { method: 'POST', body: { server: ov.querySelector('[name=server]').value.trim(), hours: +ov.querySelector('[name=hours]').value } });
        ov.querySelector('[data-out]').innerHTML = `<hr><div class="row2" style="align-items:center"><img src="${esc(r.qr)}" alt="QR code for the enrolment link" width="190" height="190" style="background:#fff;border-radius:8px">
          <div><p><b>Scan with the phone’s camera</b>, or send this link:</p><div class="cb"><button type="button" class="cb-copy" data-copy-code aria-label="Copy link">Copy</button><pre><code>${esc(r.url)}</code></pre></div>
          <p class="muted">Expires ${esc(new Date(r.expires * 1000).toLocaleString())}. <a href="#" data-act="mobile-revoke">Revoke now</a></p></div></div>
          <h3>What the person sees</h3><ol class="muted"><li>The page names the phone (they can change it) and shows what will be shared.</li><li><b>iPhone/iPad:</b> after connecting they can download a profile that adds a home-screen icon.</li><li><b>Android:</b> Chrome offers “Install app”; the device then checks in each time it opens.</li></ol>`;
        return false;
      } });
    return m;
  },
  'mobile-revoke': async () => { await api('/enroll/mobile-link', { method: 'DELETE' }); OD.toast('Enrolment link revoked', 'ok'); },
  'dev-scan-sel': () => OD.modal({ title: `Scan ${SEL.size} device(s)`, ok: 'Start scan', body: field('Scan type', 'mode', { opts: [['full', 'Full — inventory, compliance, vulnerabilities'], ['inventory', 'Inventory + compliance only'], ['vulns', 'Vulnerabilities only']] }),
    onOk: async el => { const t = await api('/scan/fleet', { method: 'POST', body: { device_ids: [...SEL], mode: OD.formData(el).mode } }); setTimeout(async () => { await OD.watchTask(t.task_id, 'Fleet scan'); OD.render(); }, 50); } }),
  'dev-import': () => OD.modal({ title: 'Import devices from CSV', ok: 'Import', body: `<p class="hint">Columns: <code>name,address,os_family,tags,role,credential</code>. os_family is windows, linux, macos, android or ios (mobile rows need no address). credential is the saved credential's name. Every row is checked first; nothing is imported if any row is invalid.</p><label class="f"><span>CSV file</span><input type="file" id="csvf" accept=".csv,text/csv"></label>`,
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
  const protoFor = os => os === 'windows' ? [['winrm-https', 'WinRM over HTTPS (5986) — recommended'], ['winrm', 'WinRM over HTTP (5985)']] : MOBILE(os) ? [['mobile', 'Check-in API (no direct connection)']] : [['ssh', 'SSH (22)']];
  const v = d || { os_family: 'linux', protocol: 'ssh', use_sudo: 1, role: 'workstation' };
  const parts = os => MOBILE(os) ? `<div class="banner">${icon('phone')}<div>Phones and tablets are not contacted. After adding it, create a check-in token on the device page and let your MDM or script report posture to <code>/api/mobile/checkin</code>.</div></div>` : `<div class="row2">${field('Address (IP or DNS)', 'address', { value: v.address, req: true, v: 'host', ph: 'host.example.com or 10.0.0.5' })}${field('Port (optional)', 'port', { value: v.port || '', type: 'number', ph: 'default', v: 'port' })}</div><div class="row2">${field('Credential', 'credential_id', { value: v.credential_id || '', opts: credOpts })}<div></div></div>`;
  const m = OD.modal({ title: d ? 'Edit device' : 'Add device', ok: d ? 'Save' : 'Add device', body: `
    <div class="row2">${field('Name', 'name', { value: v.name, req: true, v: 'max:100' })}${field('Operating system', 'os_family', { value: v.os_family, opts: [['windows', 'Windows / Windows Server'], ['linux', 'Linux'], ['macos', 'macOS'], ['android', 'Android'], ['ios', 'iOS / iPadOS']] })}</div>
    <div id="dm-parts">${parts(v.os_family)}</div>
    <div class="row2"><div id="proto-wrap">${field('Protocol', 'protocol', { value: v.protocol, opts: protoFor(v.os_family) })}</div>${field('Role', 'role', { value: v.role, opts: ['workstation', 'laptop', 'server', 'domain-controller', 'hypervisor', 'database', 'phone', 'tablet', 'other'] })}</div>
    ${field('Tags (comma separated)', 'tags', { value: v.tags })}
    <div id="dm-opts">${MOBILE(v.os_family) ? '' : field('Use sudo for privileged reads (Linux/macOS)', 'use_sudo', { type: 'checkbox', value: v.use_sudo }) + field('Skip WinRM certificate checks entirely (insecure; normally not needed — the certificate is pinned automatically)', 'allow_insecure_tls', { type: 'checkbox', value: v.allow_insecure_tls })}</div>
    ${field('Notes', 'notes', { type: 'textarea', value: v.notes, rows: 2 })}`,
  onOk: async el => {
    const f = OD.formData(el);
    const body = { ...f, address: f.address || '', port: f.port ? +f.port : null, credential_id: f.credential_id ? +f.credential_id : null };
    if (d) { await api('/devices/' + d.id, { method: 'PUT', body }); OD.toast('Device saved', 'ok'); OD.render(); }
    else { const r = await api('/devices', { method: 'POST', body }); OD.toast('Device added', 'ok'); OD.go('/devices/' + r.id); }
  } });
  $('[name=os_family]', m.el).addEventListener('change', e => {
    const os = e.target.value;
    $('#dm-parts', m.el).innerHTML = parts(os); $('#proto-wrap', m.el).innerHTML = field('Protocol', 'protocol', { opts: protoFor(os) });
    $('#dm-opts', m.el).innerHTML = MOBILE(os) ? '' : field('Use sudo for privileged reads (Linux/macOS)', 'use_sudo', { type: 'checkbox', value: true });
  });
}

/* =========================================================== Device detail */
let D = null, DTAB = 'overview', DOUT = '';
OD.routes.device = { title: 'Device', crumb: 'Devices', nav: 'devices', async render(el, [id]) {
  if (!CREDS.length) CREDS = await api('/credentials').catch(() => []);
  D = await api('/devices/' + id); DTAB = 'overview'; DOUT = '';
  $('#page-title').textContent = D.name; document.title = D.name + ' · ITCenteral';
  const crit = (await api('/devices/' + id + '/findings')).filter(f => f.status === 'open');
  D.findings = crit;
  el.innerHTML = `<div class="toolbar">
      <a class="btn ghost sm" href="/devices" aria-label="Back to devices">${icon('chevron').replace('<svg class="i"', '<svg class="i" style="transform:rotate(180deg)"')}</a><span class="dot ${esc(D.status)}"></span><b style="font-size:1.15rem">${esc(D.name)}</b>${badge(osName(D.os_family), 'unknown')}<span class="muted mono">${MOBILE(D.os_family) ? 'mobile device' : esc(D.address)}${D.summary && D.summary.mac ? ' · ' + esc(D.summary.mac) : ''}</span>
      <span class="grow"></span>
      ${OD.can('technician') ? (MOBILE(D.os_family) ? btn('Check-in token', 'd-mtoken', { icon: 'key', cls: 'primary' }) + btn('Edit posture', 'd-posture', { icon: 'edit' }) : btn('Test connection', 'd-test', { icon: 'check' }) + btn('Scan now', 'd-scan', { icon: 'refresh', cls: 'primary' })) + btn('Edit', 'd-edit', { icon: 'edit' }) : ''}
      ${OD.can('admin') ? btn('', 'd-del', { icon: 'trash', cls: 'danger', extra: 'title="Delete device" aria-label="Delete device"' }) : ''}
    </div>${errBanner(D)}<div id="dtabs"></div><div id="dpane"></div>`;
  paintDeviceTabs();
} };

// last failure with its reference, hint and where to look next (this is the "why did my scan fail" answer)
const errBanner = d => d.last_error ? `<div class="banner err">${icon('alert')}<div><b>Last attempt failed${d.last_error.at ? ' ' + fmt.ago(d.last_error.at) : ''}: ${esc(d.last_error.message || 'error')}</b>${d.last_error.hint ? `<div>${esc(d.last_error.hint)}</div>` : ''}<div class="muted" style="color:inherit;opacity:.85">Code ${esc(d.last_error.code || '')} · reference <code>${esc(d.last_error.ref || '')}</code>. Full task output is under the <a href="#" data-act="d-tab" data-id="activity">Activity</a> tab${OD.can('admin') ? '; the matching server log line is under Settings → Logs' : ''}.</div></div></div>` : '';
function paintDeviceTabs() {
  const open = D.findings.length, mob = MOBILE(D.os_family);
  $('#dtabs').innerHTML = tabs(mob ? [['overview', 'Overview'], ['vulns', `Findings${open ? ' (' + open + ')' : ''}`], ['compliance', 'Compliance'], ['activity', 'Activity']]
    : [['overview', 'Overview'], ['software', 'Software'], ['vulns', `Vulnerabilities${open ? ' (' + open + ')' : ''}`], ['compliance', 'Compliance'], ['manage', 'Manage'], ['activity', 'Activity']], DTAB, 'd-tab');
  paintPane();
}
async function paintPane() {
  const p = $('#dpane'), i = D.info || {}, s = D.security || {};
  if (DTAB === 'overview') {
    if (!D.last_scan) { p.innerHTML = `<div class="banner warn">${icon('alert')}<div>${MOBILE(D.os_family) ? 'This device has not checked in yet. Create a check-in token and configure your MDM or script to report posture.' : 'This device has not been scanned yet. ' + (OD.can('technician') ? 'Click “Scan now” to collect inventory.' : '')}</div></div>` + (MOBILE(D.os_family) ? '' : connCard()); return; }
    if (MOBILE(D.os_family)) return paintMobile(p);
    const kv = o => `<dl class="kv">${o.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v == null || v === '' ? '—' : v}</dd>`).join('')}</dl>`;
    const disks = (i.disks || []).map(x => { const used = x.size_gb ? 100 * (x.size_gb - x.free_gb) / x.size_gb : 0; return `<div style="margin-bottom:9px"><div class="gap"><b class="mono">${esc(x.drive)}</b><span class="muted">${x.free_gb} GB free of ${x.size_gb} GB</span></div>${meter(used, used > 90 ? '#d92d20' : used > 75 ? '#f5b301' : '#2563eb')}</div>`; }).join('') || '—';
    const nics = (i.nics || []).map(n => `<div style="margin-bottom:6px"><b>${esc(n.name)}</b><div class="mono muted">${(n.ips || []).filter(Boolean).map(esc).join(', ')}${n.mac ? ' · ' + esc(n.mac) : ''}</div></div>`).join('') || '—';
    p.innerHTML = `<div class="grid g3">
      ${card('Operating system', kv([['OS', esc(i.os_name)], ['Version', esc(i.os_version)], ['Build / kernel', esc(i.build || i.kernel)], ['Architecture', esc(i.arch)], ['Hostname', esc(i.hostname)], ['MAC address', i.mac ? `<span class="mono">${esc(i.mac)}</span>` : (D.summary.mac ? `<span class="mono">${esc(D.summary.mac)}</span>` : '—')], ['Domain', i.domain ? esc(i.domain) + (i.domain_joined ? ' (joined)' : '') : '—'], ['Uptime', fmt.uptime(i.uptime_s)]]))}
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
  } else if (DTAB === 'activity') {
    const rows = await api(`/devices/${D.id}/tasks`);
    p.innerHTML = `<p class="hint" style="margin-bottom:10px">Every scan and action on this device. Open a row for the full output, including the reason a task failed.</p><div class="card">${table([{ h: '#', f: r => r.id }, { h: 'Task', f: r => esc(r.kind) }, { h: 'Status', f: r => badge(r.status) }, { h: 'Started', f: r => fmt.ago(r.created) }, { h: 'By', f: r => esc(r.created_by) }, { h: 'Last line', f: r => `<span class="muted">${esc(((r.log || '').trim().split('\n').pop() || '').slice(0, 120))}</span>` }], rows, { empty: 'Nothing has run on this device yet.', rowAttr: r => `data-act="task-open" data-id="${r.id}"` })}</div>`;
  } else if (DTAB === 'manage') {
    const groups = D.actions;
    p.innerHTML = `<div class="actions-grid">${groups.map(a => `<button class="act ${a.danger ? 'danger' : ''}" data-act="d-action" data-id="${a.id}" ${OD.can(a.role) ? '' : 'disabled title="Requires ' + a.role + ' role"'}><b>${esc(a.title)}</b><small>${a.role}${a.danger ? ' · disruptive' : ''}</small></button>`).join('')}</div>
      ${OD.can('admin') ? `<div class="mt">${card('Run script (admin, audited)', `<textarea id="scr" placeholder="${D.os_family === 'windows' ? 'PowerShell…' : 'sh script…'}"></textarea><div class="mt">${btn('Run', 'd-script', { icon: 'terminal', cls: 'primary' })}</div><p class="hint">Every execution is written to the audit log including the script text.</p>`)}</div>` : ''}
      <div class="mt" id="dout">${DOUT}</div>`;
  }
}
function paintMobile(p) {
  const i = D.info || {}, s = D.security || {}, yn = (v, good = true) => v == null ? '<span class="muted">unknown</span>' : (v === good ? badge('yes', 'ok') : badge('no', 'fail'));
  const kv = o => `<dl class="kv">${o.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v == null || v === '' ? '—' : v}</dd>`).join('')}</dl>`;
  const ios = D.os_family === 'ios';
  p.innerHTML = `<div class="grid g3">
    ${card('Device', kv([['Platform', esc(i.os_name)], ['Model', esc([i.manufacturer, i.model].filter(Boolean).join(' '))], ['Serial', `<span class="mono">${esc(i.serial)}</span>`], ['Wi-Fi MAC', i.mac ? `<span class="mono">${esc(i.mac)}</span>` : '—'], ['Owner', esc(i.owner)], ['Ownership', esc(i.ownership)], ['Last check-in', fmt.date(i.last_checkin)]]))}
    ${card('Security posture', kv([['Passcode set', yn(s.passcode_set)], ['Encrypted', yn(s.encrypted)], [ios ? 'Jailbroken' : 'Rooted', yn(s.jailbroken, false)], ['Biometrics', yn(s.biometric)], ['Auto-updates', yn(s.auto_updates)], ['Find device', yn(s.find_my)], ['Screen lock', s.lock_timeout_s != null ? s.lock_timeout_s + ' s' : '—'], ['MDM enrolled', yn(s.mdm_enrolled)], ...(ios ? [['Supervised', yn(s.supervised)]] : [['Security patch', esc(s.security_patch || i.security_patch)], ['Play Protect', yn(s.play_protect)], ['Unknown sources', yn(s.unknown_sources, false)], ['Developer mode', yn(s.developer_mode, false)]]), ['VPN active', yn(s.vpn_active)]]))}
    ${card('Compliance', `${OD.viz.gauge(D.compliance_score, 'baseline pass rate')}<p class="hint">Thresholds are set under Settings → Mobile. Devices report posture; ITCenteral cannot push settings, lock or wipe a phone.</p>`)}</div>`;
}
const POSTURE_BOOLS = [['passcode_set', 'Passcode set'], ['encrypted', 'Storage encrypted'], ['jailbroken', 'Rooted / jailbroken'], ['biometric', 'Biometrics enrolled'], ['auto_updates', 'Automatic updates'], ['find_my', 'Find My / Find Hub'], ['mdm_enrolled', 'MDM enrolled'], ['supervised', 'Supervised (iOS)'], ['play_protect', 'Play Protect (Android)'], ['unknown_sources', 'Unknown sources allowed (Android)'], ['developer_mode', 'Developer options on (Android)'], ['vpn_active', 'VPN active']];
const connCard = () => card('Connection', `<dl class="kv"><dt>Protocol</dt><dd>${esc(D.protocol)}${D.port ? ':' + D.port : ''}</dd><dt>Credential</dt><dd>${esc((CREDS.find(c => c.id === D.credential_id) || {}).name || '—')}</dd><dt>${D.os_family === 'windows' ? 'TLS certificate' : 'Host key'}</dt><dd class="mono" style="overflow-wrap:anywhere">${esc(D.os_family === 'windows' ? (D.tls_pin ? 'SHA-256 ' + D.tls_pin : D.protocol === 'winrm-https' ? 'pinned automatically on first connect' : 'not used (plain WinRM)') : (D.host_key || 'pins on first connect'))}</dd><dt>Last seen</dt><dd>${fmt.date(D.last_seen)}</dd><dt>Last scan</dt><dd>${fmt.date(D.last_scan)}</dd><dt>Tags</dt><dd>${(D.tags || '').split(',').filter(Boolean).map(t => `<span class="tag">${esc(t)}</span>`).join('') || '—'}</dd></dl>${(D.host_key || D.tls_pin) && OD.can('admin') ? `<div class="mt">${btn(D.os_family === 'windows' ? 'Trust new certificate' : 'Reset pinned host key', 'd-hostkey', { cls: 'sm' })}</div>` : ''}`);
function paintSw() {
  const q = ($('#swq')?.value || '').toLowerCase(); const rows = (D.sw || []).filter(s => !q || (s.name + ' ' + s.publisher).toLowerCase().includes(q));
  $('#swn').textContent = `${rows.length} of ${D.sw.length}`;
  $('#swt').innerHTML = table([{ h: 'Name', f: r => esc(r.name) }, { h: 'Version', f: r => `<span class="mono">${esc(r.version)}</span>${r.fix ? ` <span class="badge medium" title="An open vulnerability is fixed in ${esc(r.fix)}">update to ${esc(r.fix)}</span>` : ''}` }, { h: 'Publisher', f: r => esc(r.publisher) },
    ...(OD.can('admin') && !MOBILE(D.os_family) ? [{ h: '', cls: 'right nowrap', f: r => (r.fix ? btn('Update', 'sw-update', { id: r.name, cls: 'sm primary' }) + ' ' : '') + btn('Uninstall', 'sw-uninstall', { id: r.name, cls: 'sm danger' }) }] : [])], rows.slice(0, 1500), { empty: 'No software recorded' });
}
const swDo = (name, action) => {
  const word = action === 'uninstall' ? 'Uninstall' : 'Update';
  OD.confirm(`${word} “${name}” on ${D.name}? This runs on the device with administrator rights${action === 'uninstall' ? ' and removes the program' : ''}.`, async () => {
    const t = OD.toast(`${word}ing ${name}…`, 'ok');
    try {
      const r = await api(`/devices/${D.id}/software/action`, { method: 'POST', body: { name, action } });
      OD.modal({ title: `${word} ${name}`, footer: false, body: `<p>${badge(r.ok ? 'done' : 'exit ' + r.rc, r.ok ? 'ok' : 'fail')} ${r.ok ? (action === 'uninstall' ? 'Removed.' : 'Updated. Rescan the device to refresh versions and findings.') : 'The device reported a problem.'}</p><pre class="out">${esc(r.output || '(no output)')}</pre>` });
      if (r.ok) { D.sw = null; if (DTAB === 'software') { D.sw = await api(`/devices/${D.id}/software`); paintSw(); } }
    } catch (e) { OD.toast(e.message, 'err'); }
  });
};
const showOut = r => { DOUT = `<div class="card"><div class="hd"><h2>Output</h2>${badge(r.rc === 0 ? 'exit 0' : 'exit ' + r.rc, r.rc === 0 ? 'ok' : 'fail')}</div><div class="bd"><pre class="out">${esc(r.output || '(no output)')}</pre></div></div>`; const o = $('#dout'); if (o) o.innerHTML = DOUT; };
const scanDevice = async mode => { const t = await api(`/devices/${D.id}/scan`, { method: 'POST', body: { mode } }); await OD.watchTask(t.task_id, 'Scanning ' + D.name); OD.render(); };
Object.assign(OD.acts, {
  'd-tab': el => { DTAB = el.dataset.id; paintDeviceTabs(); },
  'd-swq': paintSw,
  'sw-export': () => OD.download('/reports/software.csv', 'software.csv'),
  'sw-uninstall': el => swDo(el.dataset.id, 'uninstall'), 'sw-update': el => swDo(el.dataset.id, 'update'),
  'd-scan': () => scanDevice('full'),
  'd-test': async () => {
    try { const r = await api(`/devices/${D.id}/test`, { method: 'POST' }); OD.toast('Connected: ' + r.hostname + (r.privilege_note ? ' — ' + r.privilege_note : ''), r.privilege === 'standard' ? 'err' : 'ok'); OD.render(); }
    catch (e) { OD.toast(e.message, 'err'); OD.render(); }  // reload so the saved failure details show on the page
  },
  'd-mtoken': () => OD.confirm('Create a new check-in token? Any previous token for this device stops working.', async () => { const r = await api(`/devices/${D.id}/mobile-token`, { method: 'POST' });
    OD.modal({ title: 'Check-in token', footer: false, body: `<p>Shown once. Send it as the <code>X-Device-Token</code> header to <code>POST ${esc(location.origin)}/api/mobile/checkin</code>.</p><div class="secret-box">${esc(r.token)}</div><div class="mt gap"><button class="btn primary" data-act="copy-text" data-text="${esc(r.token)}">${icon('copy')} Copy</button><button class="btn" data-close>Done</button></div>` }); }, { ok: 'Create token', danger: false }),
  'copy-text': el => OD.copy(el.dataset.text),
  'd-posture': () => { const i = D.info || {}, s = D.security || {}, tri = k => field(POSTURE_BOOLS.find(b => b[0] === k)[1], k, { value: s[k] == null ? '' : String(s[k]), opts: [['', 'unknown'], ['true', 'yes'], ['false', 'no']] });
    OD.modal({ title: 'Edit reported posture', wide: true, ok: 'Save', body: `<p class="hint">Normally the device reports these itself. Edit only to correct a record or for a manual inventory.</p><div class="row2">${field('OS version', 'os_version', { value: i.os_version, ph: '17.4 or 14' })}${field('Security patch (Android, YYYY-MM-DD)', 'security_patch', { value: s.security_patch || i.security_patch, v: 'regex:^\\d{4}-\\d{2}-\\d{2}$' })}</div><div class="row2">${field('Manufacturer', 'manufacturer', { value: i.manufacturer })}${field('Model', 'model', { value: i.model })}</div><div class="row2">${field('Serial', 'serial', { value: i.serial })}${field('Wi-Fi MAC', 'wifi_mac', { value: i.mac, ph: 'aa:bb:cc:dd:ee:ff', v: 'mac' })}</div><div class="row2">${field('Owner', 'owner', { value: i.owner, people: true })}${field('Ownership', 'ownership', { value: i.ownership || '', opts: [['', 'unknown'], ['corporate', 'Corporate'], ['byod', 'Personal (BYOD)']] })}</div>${field('Screen-lock timeout (seconds)', 'lock_timeout_s', { type: 'number', value: s.lock_timeout_s ?? '', v: 'range:0-86400' })}<div class="row2">${POSTURE_BOOLS.map(b => tri(b[0])).join('')}</div>`,
      onOk: async m => { const f = OD.formData(m), body = {}; for (const [k, v] of Object.entries(f)) { if (v === '') continue; body[k] = v === 'true' ? true : v === 'false' ? false : k === 'lock_timeout_s' ? +v : v; } await api(`/devices/${D.id}/posture`, { method: 'PUT', body }); OD.toast('Posture saved', 'ok'); OD.render(); } }); },
  'd-edit': () => deviceModal(D),
  'd-del': () => OD.confirm(`Delete ${D.name} and all its data? If it was found by discovery it returns to the Network list as unmanaged.`, async () => { await api('/devices/' + D.id, { method: 'DELETE' }); OD.go('/devices'); }, { ok: 'Delete' }),
  'd-hostkey': () => OD.confirm('Forget the pinned SSH host key / TLS certificate? The next connection will trust whatever the device presents and pin that.', async () => { await api(`/devices/${D.id}/clear-hostkey`, { method: 'POST' }); OD.render(); }, { ok: 'Clear' }),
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
    { h: 'Device', f: r => `<a href="/devices/${r.device_id}">${esc(r.device_name)}</a>` },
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
  el.innerHTML = `<div class="banner">${icon('shield')} Agentless endpoint management: policies evaluate hardening baselines gathered over SSH/WinRM and can auto-remediate supported settings. Android and iOS devices are evaluated from the posture they report (passcode, encryption, jailbreak/root, OS version, patch level and more). Pushing settings, lock or wipe to phones needs APNs/FCM and is not part of this tool.</div>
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
    OD.modal({ title: 'New compliance policy', wide: true, ok: 'Create policy', body: `<div class="row2">${field('Name', 'name', { req: true })}${field('Scope', 'os_family', { opts: [['', 'All OS'], ['windows', 'Windows'], ['linux', 'Linux'], ['macos', 'macOS'], ['android', 'Android'], ['ios', 'iOS']] })}</div>
      ${field('Description', 'description')}${field('Only devices tagged (optional, comma separated)', 'tag_filter')}
      ${field('Automatically remediate failing checks that have a safe fix', 'auto_remediate', { type: 'checkbox' })}
      <div class="grid g3"><div><h3>Windows</h3>${by('windows')}</div><div><h3>Linux</h3>${by('linux')}</div><div><h3>macOS</h3>${by('macos')}</div></div><div class="grid g2 mt"><div><h3>Android</h3>${by('android')}</div><div><h3>iOS</h3>${by('ios')}</div></div>`,
    onOk: async el => { const f = OD.formData(el); const checks = Object.keys(f).filter(k => k.startsWith('chk:') && f[k]).map(k => k.slice(4)); if (!checks.length) throw new Error('Select at least one check');
      await api('/mdm/policies', { method: 'POST', body: { name: f.name, description: f.description, os_family: f.os_family, tag_filter: f.tag_filter, auto_remediate: f.auto_remediate, checks } }); OD.render(); } });
  },
  'p-apply': el => OD.confirm('Evaluate this policy across all in-scope devices now? Auto-remediation (if enabled) will change settings on those devices.', async () => { const t = await api(`/mdm/policies/${el.dataset.id}/apply`, { method: 'POST' }); setTimeout(async () => { await OD.watchTask(t.task_id, 'Applying policy'); OD.render(); }, 50); }, { ok: 'Apply', danger: false }),
  'p-del': el => OD.confirm('Delete this policy?', async () => { await api('/mdm/policies/' + el.dataset.id, { method: 'DELETE' }); OD.render(); }, { ok: 'Delete' }),
});
})();
