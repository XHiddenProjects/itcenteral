/* Helpdesk, Deployment, Network, Active Directory, Jobs, Settings */
(() => {
'use strict';
const { esc, api, icon, badge, fmt, table, card, btn, field, tabs, $, $$ } = OD;
const osName = f => OD.osLabel(f);
const sub = (id, fn) => (OD.acts[id] = fn);

/* =========================================================== Helpdesk */
let HT = 'tickets', HDEVS = [], HSTAT = 'active';
OD.routes.helpdesk = { title: 'Helpdesk', crumb: 'Service desk', async render(el) { await paintHelpdesk(el); } };
async function paintHelpdesk(el = $('#view')) {
  HDEVS = await api('/devices');
  el.innerHTML = tabs([['tickets', 'Tickets'], ['kb', 'Knowledge base']], HT, 'hd-tab') + '<div id="hd-pane"></div>';
  HT === 'tickets' ? await paintTickets() : await paintKb();
}
async function paintTickets() {
  const rows = await api('/tickets?status=' + HSTAT);
  $('#hd-pane').innerHTML = `<div class="toolbar"><select data-change="hd-stat" aria-label="Status filter">${[['active', 'Active'], ['', 'All'], ['open', 'Open'], ['in_progress', 'In progress'], ['waiting', 'Waiting'], ['resolved', 'Resolved'], ['closed', 'Closed']].map(([k, l]) => `<option value="${k}" ${HSTAT === k ? 'selected' : ''}>${l}</option>`).join('')}</select><span class="grow"></span>${OD.can('technician') ? btn('New ticket', 'hd-new', { icon: 'plus', cls: 'primary' }) : ''}</div>
  <div class="card">${table([
    { h: '#', f: r => '#' + r.id }, { h: 'Subject', f: r => `<b>${esc(r.title)}</b><div class="muted">${esc(r.category)}${r.requester ? ' · ' + esc(r.requester) : ''}</div>` },
    { h: 'Priority', f: r => badge(r.priority, r.priority === 'urgent' ? 'critical' : r.priority === 'high' ? 'high' : r.priority === 'low' ? 'low' : 'unknown') },
    { h: 'Status', f: r => badge(r.status.replace('_', ' '), r.status) }, { h: 'Device', f: r => r.device_name ? `<a href="/devices/${r.device_id}">${esc(r.device_name)}</a>` : '—' },
    { h: 'Assignee', f: r => esc(r.assignee || '—') }, { h: 'Updated', f: r => fmt.ago(r.updated) }], rows, { empty: 'No tickets', rowAttr: r => `data-act="hd-open" data-id="${r.id}"` })}</div>`;
}
async function paintKb(q = '') {
  const rows = await api('/kb?q=' + encodeURIComponent(q));
  $('#hd-pane').innerHTML = `<div class="toolbar"><input id="kbq" data-live="kb-search" placeholder="Search articles…" value="${esc(q)}" aria-label="Search knowledge base"><span class="grow"></span>${OD.can('technician') ? btn('New article', 'kb-new', { icon: 'plus', cls: 'primary' }) + btn('Add starter articles', 'kb-starter', { icon: 'book', extra: 'title="Adds how-to articles about using ITCenteral; existing articles are kept"' }) : ''}</div>
  <div class="card">${table([{ h: 'Title', f: r => `<b>${esc(r.title)}</b>` }, { h: 'Tags', f: r => (r.tags || '').split(',').filter(Boolean).map(t => `<span class="tag">${esc(t)}</span>`).join('') }, { h: 'Author', f: r => esc(r.author) }, { h: 'Updated', f: r => fmt.ago(r.updated) }], rows, { empty: 'No articles yet', rowAttr: r => `data-act="kb-open" data-id="${r.id}"` })}</div>`;
  const i = $('#kbq'); if (i && q) { i.focus(); i.setSelectionRange(q.length, q.length); }
}
const ticketForm = t => `${field('Subject', 'title', { value: t.title, req: true, v: 'min:3,max:200' })}${field('Description', 'body', { type: 'textarea', value: t.body, rows: 5 })}
  <div class="row2">${field('Priority', 'priority', { value: t.priority || 'normal', opts: ['low', 'normal', 'high', 'urgent'] })}${field('Status', 'status', { value: t.status || 'open', opts: ['open', 'in_progress', 'waiting', 'resolved', 'closed'] })}</div>
  <div class="row2">${field('Category', 'category', { value: t.category || 'general', opts: ['general', 'hardware', 'software', 'network', 'account', 'security', 'access', 'portal'] })}${field('Assignee', 'assignee', { value: t.assignee, people: true, v: 'max:80', hint: 'Start typing to pick a user or directory name' })}</div>
  <div class="row2">${field('Requester', 'requester', { value: t.requester, people: true, v: 'max:120' })}${field('Device', 'device_id', { value: t.device_id || '', opts: [['', '— none —'], ...HDEVS.map(d => [d.id, d.name])] })}</div>`;
const ticketBody = f => ({ ...f, device_id: f.device_id ? +f.device_id : null });
Object.assign(OD.acts, {
  'hd-tab': el => { HT = el.dataset.id; paintHelpdesk(); },
  'hd-stat': el => { HSTAT = el.value; paintTickets(); },
  'hd-new': () => OD.modal({ title: 'New ticket', body: ticketForm({}), ok: 'Create', onOk: async el => { await api('/tickets', { method: 'POST', body: ticketBody(OD.formData(el)) }); paintTickets(); } }),
  'hd-new-for': async el => { HDEVS = HDEVS.length ? HDEVS : await api('/devices'); const d = HDEVS.find(x => x.id === +el.dataset.id) || {}; OD.modal({ title: 'New ticket', body: ticketForm({ device_id: d.id, title: d.name ? `Issue on ${d.name}` : '', category: 'security' }), ok: 'Create', onOk: async m => { await api('/tickets', { method: 'POST', body: ticketBody(OD.formData(m)) }); OD.toast('Ticket created', 'ok'); } }); },
  'hd-open': async el => {
    const t = await api('/tickets/' + el.dataset.id); const can = OD.can('technician');
    const m = OD.modal({ title: `#${t.id} ${t.title}`, wide: true, ok: 'Save changes', footer: can, onOk: can ? async f => { await api('/tickets/' + t.id, { method: 'PUT', body: ticketBody(OD.formData($('#tform', f))) }); paintTickets(); } : null,
      body: `<div class="grid g-main"><div id="tform">${ticketForm(t)}</div><div><h3>Conversation</h3><div class="mt" id="cm">${t.comments.map(c => `<div class="cmt"><small>${esc(c.author)} · ${fmt.date(c.created)}</small><div class="pre-wrap">${esc(c.body)}</div></div>`).join('') || '<p class="muted">No comments yet.</p>'}</div>
      ${can ? `<textarea id="newc" rows="3" placeholder="Add a comment…"></textarea><div class="mt">${btn('Add comment', 'hd-comment', { id: t.id, cls: 'sm' })}${OD.can('admin') ? ' ' + btn('Delete ticket', 'hd-del', { id: t.id, cls: 'sm danger' }) : ''}</div>` : ''}</div></div>` });
  },
  'hd-comment': async el => { const v = $('#newc').value.trim(); if (!v) return; await api(`/tickets/${el.dataset.id}/comments`, { method: 'POST', body: { body: v } }); $('#cm').insertAdjacentHTML('beforeend', `<div class="cmt"><small>${esc(OD.me.username)} · just now</small><div class="pre-wrap">${esc(v)}</div></div>`); $('#newc').value = ''; },
  'hd-del': el => OD.confirm('Delete this ticket permanently?', async () => { await api('/tickets/' + el.dataset.id, { method: 'DELETE' }); $$('.overlay').forEach(o => o.remove()); paintTickets(); }, { ok: 'Delete' }),
  'kb-search': el => paintKb(el.value),
  'kb-new': () => kbModal({}),
  'kb-starter': async () => { const r = await api('/kb/starter', { method: 'POST' }); OD.toast(r.added ? `${r.added} starter articles added` : 'The starter articles are already there', 'ok'); paintKb(); },
  'kb-open': async el => { const a = (await api('/kb')).find(x => x.id === +el.dataset.id); OD.modal({ title: a.title, wide: true, footer: false, body: `<div class="muted" style="margin-bottom:10px">${esc(a.author)} · updated ${fmt.date(a.updated)}</div><div class="md" id="kbview"></div>${OD.can('technician') ? `<div class="mt">${btn('Edit', 'kb-edit', { id: a.id, icon: 'edit' })} ${btn('Delete', 'kb-del', { id: a.id, icon: 'trash', cls: 'danger' })}</div>` : ''}` }); OD.md.show($('#kbview'), a.body); },
  'kb-edit': async el => { const a = (await api('/kb')).find(x => x.id === +el.dataset.id); $$('.overlay').forEach(o => o.remove()); kbModal(a); },
  'kb-del': el => OD.confirm('Delete this article?', async () => { await api('/kb/' + el.dataset.id, { method: 'DELETE' }); $$('.overlay').forEach(o => o.remove()); paintKb(); }, { ok: 'Delete' }),
});
function kbModal(a) {
  let ed; const m = OD.modal({ title: a.id ? 'Edit article' : 'New article', wide: true, body: field('Title', 'title', { value: a.title, req: true, v: 'max:200' }) + field('Tags', 'tags', { value: a.tags, hint: 'comma separated' }) + '<div id="kbed"></div><p class="hint">Markdown with live preview. Diagrams: insert a Mermaid block from the toolbar.</p>',
    onOk: async el => { const f = OD.formData(el); await api(a.id ? '/kb/' + a.id : '/kb', { method: a.id ? 'PUT' : 'POST', body: { title: f.title, tags: f.tags, body: ed.get() } }); paintKb(); } });
  ed = OD.md.editor($('#kbed', m.el), { value: a.body || '' });
}

/* =========================================================== Deployment */
let DT = 'packages', PKGS = [];
OD.routes.deploy = { title: 'Application deployment', crumb: 'Software', async render(el) { await paintDeploy(el); } };
async function paintDeploy(el = $('#view')) {
  el.innerHTML = tabs([['packages', 'Packages'], ['history', 'Deployments']], DT, 'dp-tab') + '<div id="dp-pane"></div>';
  if (DT === 'packages') {
    PKGS = await api('/packages');
    $('#dp-pane').innerHTML = `<div class="toolbar"><span class="muted">Installers come from an https URL or a file you upload here. Every installer is verified by SHA-256 on the device before it runs.</span><span class="grow"></span>${OD.can('admin') ? btn('New package', 'pk-new', { icon: 'plus', cls: 'primary' }) : ''}</div><div class="card">${table([
      { h: 'Package', f: r => `<b>${esc(r.name)}</b> <span class="muted">${esc(r.version)}</span><div class="muted">${esc(r.description)}</div>` },
      { h: 'Platforms', f: r => Object.entries(r.defs).map(([o, d]) => `<span class="tag">${osName(o)} · ${esc(d.type)}${d.file ? ' · ' + icon('upload') + esc(d.filename) : ''}</span>`).join('') },
      { h: '', cls: 'right nowrap', f: r => OD.can('admin') ? btn('Deploy', 'pk-deploy', { id: r.id, icon: 'play', cls: 'sm primary' }) + ' ' + btn('', 'pk-edit', { id: r.id, icon: 'edit', cls: 'sm', extra: 'aria-label="Edit"' }) + ' ' + btn('', 'pk-del', { id: r.id, icon: 'trash', cls: 'sm danger', extra: 'aria-label="Delete"' }) : '' }], PKGS, { empty: 'No packages defined yet.' })}</div>`;
  } else {
    const rows = await api('/deployments');
    $('#dp-pane').innerHTML = `<div class="card">${table([{ h: '#', f: r => r.id }, { h: 'Package', f: r => `<b>${esc(r.package_name)}</b> <span class="muted">${esc(r.action)}</span>` }, { h: 'Status', f: r => badge(r.status) },
      { h: 'Results', f: r => Object.entries(r.counts).map(([k, v]) => badge(`${v} ${k}`, k)).join(' ') }, { h: 'By', f: r => esc(r.created_by) }, { h: 'When', f: r => fmt.ago(r.created) }], rows, { empty: 'No deployments yet', rowAttr: r => `data-act="dp-view" data-id="${r.id}"` })}</div>`;
  }
}
const PKG_TYPES = { android: [['', '— not supported —'], ['play', 'Google Play app (package name)'], ['apk', 'APK file (uploaded file or URL)'], ['link', 'Web link']], ios: [['', '— not supported —'], ['appstore', 'App Store app (numeric ID)'], ['ipa', 'IPA file (uploaded, signed for your devices)'], ['link', 'Web link']], windows: [['', '— not supported —'], ['msi', 'MSI installer (URL or uploaded file)'], ['exe', 'EXE installer (URL or uploaded file)'], ['choco', 'Chocolatey package'], ['winget', 'winget package'], ['ps', 'PowerShell script']], linux: [['', '— not supported —'], ['pkg', 'OS package (apt/dnf/zypper/apk)'], ['deb', '.deb package (uploaded file)'], ['rpm', '.rpm package (uploaded file)'], ['script', 'Shell script']], macos: [['', '— not supported —'], ['pkg_url', 'PKG installer (URL or uploaded file)'], ['brew', 'Homebrew formula'], ['script', 'Shell script']] };
const FILE_TYPES = { msi: '.msi', exe: '.exe', pkg_url: '.pkg', deb: '.deb', rpm: '.rpm', apk: '.apk', ipa: '.ipa' };
const UPLOAD_ONLY = ['deb', 'rpm', 'ipa'], PKG_OSES = ['windows', 'linux', 'macos', 'android', 'ios'], MOBILE_OS = os => os === 'android' || os === 'ios';
const sizeText = n => n >= 1048576 ? (n / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1024)) + ' KB';
const pkgBlock = (os, d = {}) => {
  const hasFile = !!d.file, src = hasFile || UPLOAD_ONLY.includes(d.type) ? 'upload' : 'url';
  return `<fieldset style="border:1px solid var(--border);border-radius:8px;margin-bottom:12px;padding:12px" data-os="${os}"><legend><b>${osName(os)}</b></legend>
  ${field('Method', `${os}.type`, { value: d.type || '', opts: PKG_TYPES[os] })}
  <div data-show="msi,exe,pkg_url,deb,rpm,apk,ipa">
    <div data-hide="deb,rpm,ipa">${field('Installer source', `${os}.src`, { value: src, opts: [['url', 'Download from an https URL'], ['upload', 'Upload a file to ITCenteral']] })}</div>
    <div data-src="url">${field('Installer URL (https)', `${os}.url`, { value: d.url, v: 'https' })}${field('SHA-256', `${os}.sha256`, { value: d.file ? '' : d.sha256, v: 'sha256', hint: 'Verified on the device before anything runs.' })}</div>
    <div data-src="upload"><label class="f"><span>Installer file</span><input type="file" data-up="${os}" accept=""><progress max="100" value="0" style="width:100%;display:none"></progress></label>
      <div class="hint" data-upinfo="${os}">${hasFile ? `Current file: <b>${esc(d.filename)}</b> (SHA-256 ${esc(d.file.slice(0, 12))}…). Choose a new file to replace it.` : 'The file is stored on this server, hashed, and verified on the device before it runs.'}</div>
      <input type="hidden" name="${os}.file" value="${esc(d.file || '')}"><div class="hint">${os === 'windows' ? 'Windows devices download it from this server through a one-time link, so the server must be reachable from the device (listen address 0.0.0.0).' : MOBILE_OS(os) ? 'The phone downloads it from this server when its owner taps Install on their ITCenteral page. iPhone installs need HTTPS and an IPA signed for your devices (enterprise or ad-hoc); Android needs “install unknown apps” allowed for the browser.' : 'Copied to the device over SFTP, then verified and installed.'}</div></div>
    ${MOBILE_OS(os) ? '' : field('Silent arguments (optional)', `${os}.args`, { value: d.args, v: 'args' })}
  </div>
  <div data-show="ipa">${field('Bundle identifier', `${os}.bundle_id`, { value: d.bundle_id, ph: 'com.example.app' })}<div class="row2">${field('App version', `${os}.bundle_version`, { value: d.bundle_version, ph: '1.0.0' })}${field('Display name', `${os}.title`, { value: d.title })}</div></div>
  <div data-show="link">${field('Link (https)', `${os}.link`, { value: d.type === 'link' ? d.url : '', v: 'https' })}</div>
  <div data-show="deb,rpm">${field('Package name (needed to uninstall)', `${os}.pname`, { value: d.type === 'deb' || d.type === 'rpm' ? d.name : '', ph: 'e.g. htop' })}</div>
  <div data-show="pkg,choco,winget,brew,play,appstore">${field('Package name / ID', `${os}.name`, { value: d.name, ph: os === 'android' ? 'com.slack' : os === 'ios' ? '618783545' : '' })}</div>
  <div data-show="ps,script">${field('Script (runs on install/update/uninstall)', `${os}.script`, { type: 'textarea', value: d.script, rows: 4 })}</div></fieldset>`;
};
function syncPkg(root) {
  $$('fieldset[data-os]', root).forEach(fs => {
    const t = $('select', fs).value, srcSel = $('[name$=".src"]', fs), src = UPLOAD_ONLY.includes(t) ? 'upload' : (srcSel ? srcSel.value : 'url');
    $$('[data-show]', fs).forEach(d => d.style.display = d.dataset.show.split(',').includes(t) ? '' : 'none');
    $$('[data-hide]', fs).forEach(d => d.style.display = d.dataset.hide.split(',').includes(t) ? 'none' : '');
    $$('[data-src]', fs).forEach(d => { const on = d.dataset.src === src && t in FILE_TYPES; d.style.display = on ? '' : 'none'; $$('[data-v]', d).forEach(i => { i.disabled = !on; }); });
    const fi = $('input[type=file]', fs); if (fi) fi.accept = FILE_TYPES[t] || '';
  });
}
function pkgModal(p) {
  let busy = 0;
  const m = OD.modal({ title: p ? 'Edit package' : 'New package', wide: true, body: `<div class="row2">${field('Name', 'name', { value: p?.name, req: true, v: 'max:80' })}${field('Version label', 'version', { value: p?.version, v: 'max:40' })}</div>${field('Description', 'description', { value: p?.description })}${PKG_OSES.map(o => pkgBlock(o, p?.defs?.[o])).join('')}`,
    onOk: async el => {
      if (busy) throw new Error('Wait for the file upload to finish');
      const f = OD.formData(el), defs = {};
      for (const os of PKG_OSES) {
        const t = f[`${os}.type`]; if (!t) continue; const g = k => (f[`${os}.${k}`] || '').trim();
        if (t in FILE_TYPES) {
          const up = UPLOAD_ONLY.includes(t) || g('src') === 'upload';
          if (up) { if (!g('file')) throw new Error(`${osName(os)}: choose an installer file to upload`); defs[os] = { type: t, file: g('file'), ...(g('args') ? { args: g('args') } : {}), ...(g('pname') ? { name: g('pname') } : {}), ...(t === 'ipa' ? { bundle_id: g('bundle_id'), bundle_version: g('bundle_version'), title: g('title') } : {}) }; }
          else { if (!g('url')) throw new Error(`${osName(os)}: enter the installer URL or switch to uploading a file`); defs[os] = { type: t, url: g('url'), sha256: g('sha256'), ...(g('args') ? { args: g('args') } : {}) }; }
        } else defs[os] = ['ps', 'script'].includes(t) ? { type: t, script: f[`${os}.script`] } : t === 'link' ? { type: t, url: g('link') } : { type: t, name: g('name') };
      }
      if (!Object.keys(defs).length) throw new Error('Choose a method for at least one operating system');
      await api(p ? '/packages/' + p.id : '/packages', { method: p ? 'PUT' : 'POST', body: { name: f.name, version: f.version, description: f.description, defs } }); paintDeploy();
    } });
  syncPkg(m.el);
  m.el.addEventListener('change', async e => {
    if (e.target.tagName === 'SELECT') syncPkg(m.el);
    const fi = e.target.closest('input[type=file][data-up]'); if (!fi || !fi.files[0]) return;
    const os = fi.dataset.up, file = fi.files[0], bar = $('progress', fi.parentElement), info = $(`[data-upinfo=${os}]`, m.el), hid = $(`[name="${os}.file"]`, m.el);
    bar.style.display = ''; bar.value = 0; busy++; info.textContent = `Uploading ${file.name}…`;
    try { const r = await OD.upload(file, pct => { bar.value = pct; }); hid.value = r.sha256; info.innerHTML = `Uploaded <b>${esc(r.name)}</b> (${sizeText(r.size)}, SHA-256 ${esc(r.sha256.slice(0, 12))}…).`; }
    catch (err) { hid.value = ''; info.innerHTML = `<span class="field-err">${esc(err.message)}</span>`; fi.value = ''; }
    finally { busy--; bar.style.display = 'none'; }
  });
}
async function viewDeployment(id) {
  const m = OD.modal({ title: 'Deployment #' + id, wide: true, footer: false, body: '<div id="dpv"></div>' });
  const tick = async () => {
    if (!document.body.contains(m.el)) return;
    const d = await api('/deployments/' + id);
    $('#dpv', m.el).innerHTML = `<div class="gap" style="margin-bottom:12px"><b>${esc(d.package_name)}</b> <span class="muted">${esc(d.action)}</span> ${badge(d.status)} ${d.status === 'running' ? '<span class="spin"></span>' : ''}</div>` +
      table([{ h: 'Device', f: r => esc(r.device_name) }, { h: 'Status', f: r => badge(r.status) }, { h: 'Exit', f: r => r.rc ?? '—' }, { h: 'Output', f: r => r.output ? `<details><summary>show</summary><pre class="out">${esc(r.output)}</pre></details>` : '' }], d.runs);
    if (d.status === 'running') setTimeout(() => tick().catch(() => {}), 2000);
  };
  await tick();
}
Object.assign(OD.acts, {
  'dp-tab': el => { DT = el.dataset.id; paintDeploy(); },
  'pk-new': () => pkgModal(), 'pk-edit': el => pkgModal(PKGS.find(p => p.id === +el.dataset.id)),
  'pk-del': el => OD.confirm('Delete this package definition?', async () => { await api('/packages/' + el.dataset.id, { method: 'DELETE' }); paintDeploy(); }, { ok: 'Delete' }),
  'dp-view': el => viewDeployment(el.dataset.id),
  'pk-deploy': async el => {
    const p = PKGS.find(x => x.id === +el.dataset.id), devs = await api('/devices');
    const m = OD.modal({ title: `Deploy ${p.name}`, wide: true, ok: 'Start deployment', danger: false,
      body: `${field('Action', 'action', { opts: [['install', 'Install'], ['update', 'Update / upgrade'], ['uninstall', 'Uninstall']] })}<div class="toolbar"><label class="chk" style="margin:0"><input type="checkbox" id="dall" data-all="dsel"> Select all supported</label><span class="muted">Only devices with a matching platform definition can be selected.</span></div>
      <div class="card"><div class="tw" style="max-height:300px">${table([{ h: '', f: r => `<input type="checkbox" class="dsel" data-item="dsel" data-id="${r.id}" ${p.defs[r.os_family] ? '' : 'disabled'}>` }, { h: 'Device', f: r => esc(r.name) }, { h: 'OS', f: r => osName(r.os_family) }, { h: 'Tags', f: r => esc(r.tags) }, { h: 'Method', f: r => p.defs[r.os_family] ? esc(p.defs[r.os_family].type) : '<span class="muted">unsupported</span>' }], devs)}</div></div>`,
      onOk: async el => { const ids = $$('.dsel:checked', el).map(c => +c.dataset.id); if (!ids.length) throw new Error('Select at least one device');
        const r = await api('/deployments', { method: 'POST', body: { package_id: p.id, action: OD.formData(el).action, device_ids: ids } }); setTimeout(() => viewDeployment(r.id), 50); } });
    OD.syncMaster(m.el);
  },
});

/* =========================================================== Network */
let NT = 'discovery', NCREDS = [];
OD.routes.network = { title: 'Network', crumb: 'Infrastructure', live: true, async render(el) { await paintNetwork(el); }, async live() { if (NT === 'discovery' || NT === 'map') await paintNetwork(); } };
async function paintNetwork(el = $('#view')) {
  el.innerHTML = tabs([['discovery', 'Discovery'], ['map', 'Map'], ['monitors', 'Monitors'], ['tls', 'TLS certificates']], NT, 'nw-tab') + '<div id="nw-pane"></div>';
  const p = $('#nw-pane');
  if (NT === 'discovery') {
    const rows = await api('/network/assets'); NCREDS = await api('/credentials').catch(() => []);
    p.innerHTML = `<div class="toolbar"><input id="cidr" placeholder="192.168.1.0/24" style="min-width:220px" aria-label="CIDR range" data-v="cidr">${OD.can('technician') ? btn('Discover hosts', 'nw-discover', { icon: 'play', cls: 'primary' }) : ''}<span class="muted">Agentless TCP probe of common management ports; private ranges only. Turn on live discovery in Settings to add hosts automatically.</span></div>
    <div class="card">${table([{ h: 'Address', f: r => `<b class="mono">${esc(r.address)}</b>` }, { h: 'Name', f: r => esc(r.hostname || '—') }, { h: 'MAC', f: r => `<span class="mono">${esc(r.mac || '—')}</span>${r.vendor ? `<div class="muted">${esc(r.vendor)}</div>` : ''}` }, { h: 'OS guess', f: r => esc(r.os_guess) },
      { h: 'Open ports', f: r => r.ports.map(x => `<span class="tag mono">${x}</span>`).join('') }, { h: 'SNMP', f: r => r.snmp.sysName ? `${esc(r.snmp.sysName)}<div class="muted">${esc((r.snmp.sysDescr || '').slice(0, 70))}</div>` : '—' },
      { h: 'Managed', f: r => r.device_id ? `<a href="/devices/${r.device_id}">${esc(r.device_name)}</a>` : badge('unmanaged', 'unknown') },
      { h: '', cls: 'right nowrap', f: r => OD.can('technician') ? btn('SNMP', 'nw-snmp', { id: r.id, cls: 'sm' }) + (r.device_id ? '' : ' ' + btn('Manage', 'nw-adopt', { id: r.id, cls: 'sm primary' })) + ' ' + btn('', 'nw-del', { id: r.id, cls: 'sm danger', icon: 'trash', extra: 'aria-label="Remove"' }) : '' }], rows, { empty: 'No hosts discovered yet.' })}</div>`;
    p._rows = rows;
  } else if (NT === 'map') {
    const t = await api('/network/topology');
    p.innerHTML = card('Network map', OD.viz.topology(t.nodes)) + (t.monitors.length ? `<div class="mt">${card('Monitors', t.monitors.map(m => `<span class="gap" style="display:inline-flex;margin:0 14px 6px 0">${badge(m.status)} ${esc(m.name)}</span>`).join(''))}</div>` : '');
    $$('.topo .node', p).forEach(n => { const go = () => n.dataset.dev ? OD.go('/devices/' + n.dataset.dev) : (NT = 'discovery', paintNetwork()); n.addEventListener('click', go); n.addEventListener('keydown', e => { if (e.key === 'Enter') go(); }); });
  } else if (NT === 'monitors') {
    const rows = await api('/network/monitors');
    p.innerHTML = `<div class="toolbar"><span class="grow"></span>${OD.can('technician') ? btn('Add monitor', 'mon-new', { icon: 'plus', cls: 'primary' }) : ''}</div><div class="card">${table([{ h: 'Name', f: r => `<b>${esc(r.name)}</b>` }, { h: 'Type', f: r => badge(r.kind, 'unknown') }, { h: 'Target', f: r => `<span class="mono">${esc(r.target)}${r.port ? ':' + r.port : ''}</span>` }, { h: 'Status', f: r => badge(r.status) },
      { h: 'Latency', f: r => r.latency_ms != null ? r.latency_ms + ' ms' : '—' }, { h: 'Detail', f: r => esc(r.detail || '') }, { h: 'Checked', f: r => fmt.ago(r.last_check) }, { h: '', cls: 'right', f: r => OD.can('technician') ? btn('', 'mon-del', { id: r.id, cls: 'sm danger', icon: 'trash', extra: 'aria-label="Delete"' }) : '' }], rows, { empty: 'No monitors configured.' })}</div>`;
  } else {
    p.innerHTML = `<div class="card"><div class="bd"><div class="row2">${field('Host', 'host', { ph: 'intranet.example.com' })}${field('Port', 'port', { value: '443', type: 'number' })}</div>${btn('Check certificate', 'tls-run', { icon: 'shield', cls: 'primary' })}<div class="mt" id="tls-out"></div></div></div>`;
  }
}
Object.assign(OD.acts, {
  'nw-tab': el => { NT = el.dataset.id; paintNetwork(); },
  'nw-discover': async () => { const c = $('#cidr').value.trim(); if (!c) return OD.toast('Enter a CIDR range', 'err'); if (!OD.validate($('#nw-pane'))) return; const t = await api('/network/discover', { method: 'POST', body: { cidr: c } }); await OD.watchTask(t.task_id, 'Discovering ' + c); paintNetwork(); },
  'nw-del': el => OD.confirm('Remove this host from the discovery list? (Managed devices must be deleted from Devices first.)', async () => { await api('/network/assets/' + el.dataset.id, { method: 'DELETE' }); paintNetwork(); }, { ok: 'Remove' }),
  'nw-snmp': el => OD.modal({ title: 'SNMP v1/v2c query', ok: 'Query', body: field('Community string', 'community', { value: 'public' }) + '<p class="hint">SNMPv3 is not supported. Community strings are sent in clear text on UDP/161.</p>', onOk: async m => { const r = await api(`/network/assets/${el.dataset.id}/snmp`, { method: 'POST', body: OD.formData(m) }); OD.toast('sysName: ' + (r.sysName || '(empty)'), 'ok'); paintNetwork(); } }),
  'nw-adopt': el => {
    const a = $('#nw-pane')._rows.find(x => x.id === +el.dataset.id), guess = /windows/i.test(a.os_guess) ? 'windows' : /macos/i.test(a.os_guess) ? 'macos' : 'linux';
    OD.modal({ title: 'Start managing ' + a.address, ok: 'Add to devices', body: field('Name', 'name', { value: a.hostname || a.address }) + field('Operating system', 'os_family', { value: guess, opts: [['windows', 'Windows'], ['linux', 'Linux'], ['macos', 'macOS']] }) + field('Credential', 'credential_id', { opts: NCREDS.map(c => [c.id, c.name]) }),
      onOk: async m => { const f = OD.formData(m); if (!f.credential_id) throw new Error('Create a credential first (Settings → Credentials)'); const r = await api(`/network/assets/${a.id}/adopt`, { method: 'POST', body: { name: f.name, os_family: f.os_family, credential_id: +f.credential_id } }); OD.go('/devices/' + r.device_id); } });
  },
  'mon-new': () => OD.modal({ title: 'Add monitor', ok: 'Add', body: field('Name', 'name', { req: true, v: 'max:80' }) + `<div class="row2">${field('Type', 'kind', { opts: [['ping', 'Ping (ICMP)'], ['tcp', 'TCP port'], ['http', 'HTTP(S) URL'], ['tls', 'TLS certificate expiry']] })}${field('Interval (seconds)', 'interval_s', { value: 300, type: 'number', v: 'range:30-86400' })}</div>` + field('Target', 'target', { ph: 'host, or https://url for HTTP', req: true, v: 'max:253' }) + field('Port (tcp/tls)', 'port', { type: 'number', v: 'port' }),
    onOk: async m => { const f = OD.formData(m); await api('/network/monitors', { method: 'POST', body: { ...f, interval_s: +f.interval_s, port: f.port ? +f.port : null } }); paintNetwork(); } }),
  'mon-del': async el => { await api('/network/monitors/' + el.dataset.id, { method: 'DELETE' }); paintNetwork(); },
  'tls-run': async el => {
    const f = OD.formData($('#nw-pane')); el.disabled = true; $('#tls-out').innerHTML = '<span class="spin"></span>';
    try { const r = await api('/network/tls', { method: 'POST', body: { host: f.host, port: +f.port || 443 } });
      $('#tls-out').innerHTML = (r.warnings.length ? `<div class="banner warn">${icon('alert')} ${r.warnings.map(esc).join(' · ')}</div>` : `<div class="banner">${icon('check')} Certificate looks healthy</div>`) +
        `<dl class="kv"><dt>Subject</dt><dd class="mono">${esc(r.subject)}</dd><dt>Issuer</dt><dd class="mono">${esc(r.issuer)}</dd><dt>Valid</dt><dd>${esc(r.not_before.slice(0, 10))} → ${esc(r.not_after.slice(0, 10))} (${r.days_left} days left)</dd><dt>Protocol</dt><dd>${esc(r.protocol)} · ${esc(r.cipher)}</dd><dt>Trusted chain</dt><dd>${r.trusted ? 'yes' : 'no'}</dd><dt>SANs</dt><dd class="mono">${r.san.map(esc).join(', ') || '—'}</dd></dl>`;
    } catch (e) { $('#tls-out').innerHTML = `<div class="banner warn">${esc(e.message)}</div>`; } finally { el.disabled = false; }
  },
});

/* =========================================================== Active Directory */
let AT = 'users', ADC = null;
OD.routes.ad = { title: 'Active Directory', crumb: 'Identity', async render(el) {
  if (!OD.can('technician')) throw new Error('Technician role required');
  ADC = OD.can('admin') ? await api('/ad/config') : { server: 'x' };
  if (!ADC.server) { el.innerHTML = `<div class="banner">${icon('users')} Active Directory is not configured yet.</div>` + (OD.can('admin') ? adConfigCard() : '<p class="muted">Ask an administrator to configure the directory connection.</p>'); return; }
  await paintAD(el);
} };
const adConfigCard = () => card('Directory connection', `<div class="banner">${icon('search')}<div>Let ITCenteral detect the domain from this computer and your domain-joined Windows devices. <button class="btn sm" data-act="ad-detect" style="margin-left:8px">Detect automatically</button></div></div><div id="ad-sugg"></div><div class="row2">${field('Domain controller (DNS name)', 'server', { value: ADC.server, ph: 'dc01.corp.example.com' })}${field('Port', 'port', { type: 'number', value: ADC.port || '' })}</div>
  <div class="row2">${field('Base DN', 'base_dn', { value: ADC.base_dn, ph: 'DC=corp,DC=example,DC=com' })}${field('Bind account', 'bind_user', { value: ADC.bind_user, ph: 'svc-itcenteral@corp.example.com' })}</div>
  ${field('Bind password', 'bind_password', { type: 'password', ph: ADC.has_password ? '•••••••• (unchanged)' : '' })}${field('Use LDAPS (required for password resets)', 'use_ssl', { type: 'checkbox', value: ADC.use_ssl !== false })}${field('Verify the DC certificate', 'verify_tls', { type: 'checkbox', value: ADC.verify_tls !== false })}
  <div id="adcfg">${btn('Save', 'ad-save', { cls: 'primary' })} ${btn('Save & test', 'ad-test', { icon: 'check' })}</div><p class="hint">Use a dedicated least-privilege service account; delegate only unlock/reset/enable rights you need.</p>`);
async function paintAD(el = $('#view')) {
  el.innerHTML = tabs([['users', 'Users'], ['groups', 'Groups'], ['computers', 'Computers'], ['audit', 'Security audit'], ...(OD.can('admin') ? [['config', 'Connection']] : [])], AT, 'ad-tab') + '<div id="ad-pane"></div>';
  const p = $('#ad-pane');
  try {
    if (AT === 'users') { p.innerHTML = `<div class="toolbar"><input id="adq" placeholder="Search name, logon, email…" aria-label="Search users" style="min-width:260px">${btn('Search', 'ad-search', { icon: 'refresh' })}<span class="grow"></span>${OD.has('ad.directory') ? btn('New user', 'adu-new', { cls: 'primary', icon: 'plus' }) : ''}</div><div class="card" id="adr"></div>`; await adUsers(''); }
    else if (AT === 'groups') { p.innerHTML = `<div class="toolbar"><input id="adq" placeholder="Search groups…" aria-label="Search groups">${btn('Search', 'ad-gsearch', { icon: 'refresh' })}<span class="grow"></span>${OD.has('ad.directory') ? btn('New group', 'adg-new', { cls: 'primary', icon: 'plus' }) : ''}</div><div class="card" id="adr"></div>`; await adGroups(''); }
    else if (AT === 'computers') { p.innerHTML = `<div class="toolbar"><input id="adq" placeholder="Search computers…" aria-label="Search computers">${btn('Search', 'ad-csearch', { icon: 'refresh' })}</div><div class="card" id="adr"></div>`; await adComps(''); }
    else if (AT === 'audit') await adAudit(p);
    else p.innerHTML = adConfigCard();
  } catch (e) { // keep the tabs so the connection (and its saved password) can still be fixed
    p.innerHTML = `<div class="banner err">${icon('alert')}<div>${esc(e.message)}${OD.can('admin') && AT !== 'config' ? ' <button class="btn sm" data-act="ad-tab" data-id="config" style="margin-left:8px">Open Connection</button>' : ''}</div></div>`;
  }
}
const stale = t => t && (Date.now() / 1000 - t) > 90 * 86400;
let adRows = {};
async function adUsers(q) {
  const rows = await api('/ad/users?q=' + encodeURIComponent(q)); adRows = Object.fromEntries(rows.map(r => [r.sam, r]));
  $('#adr').innerHTML = table([{ h: 'User', f: r => `<b>${esc(r.name || r.sam)}</b><div class="muted mono">${esc(r.sam)}${r.mail ? ' · ' + esc(r.mail) : ''}</div>` }, { h: 'Department', f: r => esc(r.department || '—') },
    { h: 'State', f: r => [r.enabled ? badge('enabled', 'ok') : badge('disabled', 'fail'), r.locked ? badge('locked', 'high') : '', r.pwd_never_expires ? badge('pwd never expires', 'medium') : ''].join(' ') },
    { h: 'Last logon', f: r => r.last_logon ? `<span class="${stale(r.last_logon) ? 'muted' : ''}">${fmt.ago(r.last_logon)}</span>` : 'never' },
    { h: '', cls: 'right nowrap', f: r => (r.locked ? btn('Unlock', 'adu-unlock', { id: r.sam, cls: 'sm' }) + ' ' : '') + btn('Reset password', 'adu-reset', { id: r.sam, cls: 'sm' }) + ' ' + (r.enabled ? btn('Disable', 'adu-disable', { id: r.sam, cls: 'sm danger' }) : btn('Enable', 'adu-enable', { id: r.sam, cls: 'sm' })) + (OD.has('ad.directory') ? ' ' + btn('Edit', 'adu-edit', { id: r.sam, cls: 'sm' }) + ' ' + btn('', 'adu-del', { id: r.sam, cls: 'sm danger', icon: 'trash', extra: 'aria-label="Delete user"' }) : '') }], rows, { empty: 'No users found' });
}
async function adGroups(q) {
  const rows = await api('/ad/groups?q=' + encodeURIComponent(q)); adRows = Object.fromEntries(rows.map(r => [r.dn, r]));
  $('#adr').innerHTML = table([{ h: 'Group', f: r => `<b>${esc(r.name)}</b><div class="muted">${esc(r.description)}</div>` }, { h: 'Direct members', f: r => r.members }, { h: '', cls: 'right nowrap', f: r => btn('Members', 'adg-members', { id: r.dn, cls: 'sm' }) + (OD.can('admin') ? ' ' + btn('Add user', 'adg-add', { id: r.dn, cls: 'sm' }) : '') + (OD.has('ad.directory') ? ' ' + btn('Edit', 'adg-edit', { id: r.dn, cls: 'sm' }) + ' ' + btn('', 'adg-del', { id: r.dn, cls: 'sm danger', icon: 'trash', extra: 'aria-label="Delete group"' }) : '') }], rows, { empty: 'No groups found' });
}
async function adComps(q) {
  const rows = await api('/ad/computers?q=' + encodeURIComponent(q));
  $('#adr').innerHTML = table([{ h: 'Computer', f: r => `<b>${esc(r.name)}</b><div class="muted mono">${esc(r.dns)}</div>` }, { h: 'Operating system', f: r => esc(r.os) + `<div class="muted">${esc(r.os_version)}</div>` }, { h: 'State', f: r => r.enabled ? badge('enabled', 'ok') : badge('disabled', 'fail') }, { h: 'Last logon', f: r => r.last_logon ? fmt.ago(r.last_logon) : 'never' }], rows, { empty: 'No computers found' });
}
async function adAudit(p) {
  const saved = await api('/ad/audit'), canRun = OD.can('admin');
  const head = `<div class="toolbar"><span class="muted">${saved ? 'Last run ' + fmt.date(saved.ts) : 'No audit has been run yet.'}</span><span class="grow"></span>${canRun ? btn('Run audit', 'ad-runaudit', { icon: 'play', cls: 'primary' }) : ''}</div>`;
  if (!saved) { p.innerHTML = head; return; }
  const d = saved.data, F = d.findings;
  const items = [['stale_users', `Enabled users inactive > ${d.stale_days} days`, 'medium'], ['stale_computers', `Enabled computers inactive > ${d.stale_days} days`, 'medium'], ['password_never_expires', 'Password never expires', 'medium'], ['password_not_required', 'Password not required', 'high'],
    ['no_kerberos_preauth', 'Kerberos pre-authentication disabled (AS-REP roastable)', 'high'], ['kerberoastable_users', 'User accounts with SPNs (Kerberoastable)', 'high'], ['unconstrained_delegation', 'Computers with unconstrained delegation', 'critical'], ['legacy_os_computers', 'Computers on legacy OS', 'high'], ['locked_out', 'Locked-out accounts', 'low']];
  p.innerHTML = head + `<div class="grid g4" style="margin-bottom:16px"><div class="card kpi"><div class="lbl">Users</div><div class="val">${d.summary.users}</div><div class="sub">${d.summary.enabled_users} enabled</div></div><div class="card kpi"><div class="lbl">Computers</div><div class="val">${d.summary.computers}</div></div>
    <div class="card kpi"><div class="lbl">Domain Admins</div><div class="val">${(d.privileged_groups['Domain Admins'] || []).length}</div><div class="sub">keep this list small</div></div><div class="card kpi"><div class="lbl">Issues</div><div class="val">${items.reduce((n, [k]) => n + (F[k] || []).length, 0)}</div></div></div>
    <div class="grid g2"><div class="grid">${items.map(([k, l, s]) => card(l, (F[k] || []).length ? `<div class="gap" style="margin-bottom:8px">${badge((F[k] || []).length + ' found', s)}</div><div class="mono muted" style="max-height:130px;overflow:auto">${F[k].slice(0, 200).map(esc).join(', ')}</div>` : badge('none', 'ok'))).join('')}</div>
    <div class="grid" style="align-content:start">${Object.entries(d.privileged_groups).map(([g, m]) => card(`${g} (${m.length})`, `<div class="mono muted" style="max-height:130px;overflow:auto">${m.map(esc).join(', ') || '—'}</div>`)).join('')}</div></div>`;
}
const adAct = (sam, action, extra = {}) => api(`/ad/users/${encodeURIComponent(sam)}/action`, { method: 'POST', body: { action, ...extra } }).then(r => { OD.toast(r.message, 'ok'); adUsers($('#adq')?.value || ''); });
Object.assign(OD.acts, {
  'ad-tab': el => { AT = el.dataset.id; paintAD(); }, 'ad-search': () => adUsers($('#adq').value), 'ad-gsearch': () => adGroups($('#adq').value), 'ad-csearch': () => adComps($('#adq').value),
  'ad-detect': async el => {
    el.disabled = true; const box = $('#ad-sugg'); box.innerHTML = '<span class="spin"></span> Looking…';
    try {
      const r = await api('/ad/autodetect'), sg = r.suggestions;
      box.innerHTML = sg.length ? sg.map((x, i) => `<div class="cmt"><div class="gap wrap"><b>${esc(x.domain)}</b>${x.reachable ? badge('DC reachable', 'ok') : badge('not reachable from here', 'unknown')}${x.use_ssl ? badge('LDAPS', 'ok') : ''}<span class="grow"></span><button class="btn sm primary" data-act="ad-use" data-id="${i}">Use these settings</button></div>
        <small>${esc(x.server || 'no domain controller found')} · base DN ${esc(x.base_dn)} · found via ${esc((x.sources || []).join(', '))}${x.joined_devices ? ` · ${x.joined_devices} domain-joined device(s)` : ''}</small></div>`).join('') : '<div class="banner warn">' + icon('alert') + '<div>No domain was detected. Enter the settings manually below.</div></div>';
      box._sg = sg;
    } finally { el.disabled = false; }
  },
  'ad-use': el => { const x = $('#ad-sugg')._sg[+el.dataset.id], v = $('#view'); const set = (n, val) => { const i = $(`[name=${n}]`, v); if (i && val != null) i.value = val; };
    set('server', x.server); set('port', x.port); set('base_dn', x.base_dn); const ssl = $('[name=use_ssl]', v); if (ssl) ssl.checked = !!x.use_ssl; OD.toast('Filled in — add the bind account and password, then Save & test', 'ok'); },
  'ad-save': async () => { const f = OD.formData($('#view')); await api('/ad/config', { method: 'PUT', body: { ...f, port: f.port ? +f.port : null } }); OD.toast('Saved', 'ok'); OD.render(); },
  'ad-test': async () => { await OD.acts['ad-save'](); const r = await api('/ad/test', { method: 'POST' }); OD.toast(`Connected to ${r.domain || 'directory'} (${r.tls ? 'encrypted' : 'NOT encrypted'})`, r.tls ? 'ok' : 'err'); },
  'ad-runaudit': async () => { const t = await api('/ad/audit', { method: 'POST' }); await OD.watchTask(t.task_id, 'AD security audit'); paintAD(); },
  'adu-unlock': el => adAct(el.dataset.id, 'unlock'), 'adu-enable': el => adAct(el.dataset.id, 'enable'),
  'adu-disable': el => OD.confirm(`Disable account ${el.dataset.id}?`, () => adAct(el.dataset.id, 'disable'), { ok: 'Disable' }),
  'adu-reset': el => OD.modal({ title: 'Reset password — ' + el.dataset.id, ok: 'Reset password', danger: true, body: field('New password', 'password', { type: 'password', hint: 'Min. 12 characters. Requires LDAPS.' }) + field('User must change at next logon', 'must_change', { type: 'checkbox', value: true }), onOk: async m => { const f = OD.formData(m); await adAct(el.dataset.id, 'reset_password', { password: f.password, must_change: f.must_change }); } }),
  'adu-new': () => OD.modal({ title: 'New user', ok: 'Create user', wide: true, body: `<div class="row2">${field('Logon name (sAMAccountName)', 'sam', { req: true, hint: 'Up to 20 letters, digits, . - _' })}${field('Display name', 'name', { hint: 'Defaults to first + last name' })}</div><div class="row2">${field('First name', 'first')}${field('Last name', 'last')}</div><div class="row2">${field('Email', 'mail')}${field('Department', 'department')}</div>${field('Job title', 'title')}${field('Container (optional)', 'ou', { hint: 'OU or CN distinguished name inside your base DN. Empty = CN=Users.' })}${field('Initial password', 'password', { type: 'password', req: true, hint: 'Min. 12 characters. Needs LDAPS.' })}<div class="row2">${field('Account enabled', 'enabled', { type: 'checkbox', value: true })}${field('Must change password at next logon', 'must_change', { type: 'checkbox', value: true })}</div>`,
    onOk: async m => { const f = OD.formData(m); const r = await api('/ad/users', { method: 'POST', body: { ...f, ou: f.ou || null, enabled: !!f.enabled, must_change: !!f.must_change } }); OD.toast(r.message, 'ok'); paintAD(); } }),
  'adu-edit': el => { const u = adRows[el.dataset.id] || {}; OD.modal({ title: 'Edit ' + el.dataset.id, ok: 'Save', body: `${field('Display name', 'name', { value: u.name || '' })}${field('Email', 'mail', { value: u.mail || '' })}<div class="row2">${field('Department', 'department', { value: u.department || '' })}${field('Job title', 'title', { value: u.title || '' })}</div>`,
    onOk: async m => { const r = await api('/ad/users/' + encodeURIComponent(el.dataset.id), { method: 'PATCH', body: OD.formData(m) }); OD.toast(r.message, 'ok'); paintAD(); } }); },
  'adu-del': el => OD.confirm(`Permanently delete account ${el.dataset.id}? This cannot be undone.`, async () => { const r = await api('/ad/users/' + encodeURIComponent(el.dataset.id), { method: 'DELETE' }); OD.toast(r.message, 'ok'); paintAD(); }, { ok: 'Delete' }),
  'adg-new': () => OD.modal({ title: 'New group', ok: 'Create group', body: `${field('Group name', 'name', { req: true })}${field('Description', 'description')}<div class="row2">${field('Scope', 'scope', { opts: [['global', 'Global'], ['universal', 'Universal'], ['domainlocal', 'Domain local']] })}${field('Type', 'security', { opts: [['1', 'Security'], ['0', 'Distribution']] })}</div>${field('Container (optional)', 'ou', { hint: 'OU or CN distinguished name inside your base DN. Empty = CN=Users.' })}`,
    onOk: async m => { const f = OD.formData(m); const r = await api('/ad/groups', { method: 'POST', body: { name: f.name, description: f.description || '', scope: f.scope || 'global', security: f.security !== '0', ou: f.ou || null } }); OD.toast(r.message, 'ok'); paintAD(); } }),
  'adg-edit': el => { const g = adRows[el.dataset.id] || {}; OD.modal({ title: 'Edit group ' + (g.name || ''), ok: 'Save', body: field('Description', 'description', { value: g.description || '' }),
    onOk: async m => { const r = await api('/ad/groups', { method: 'PATCH', body: { dn: el.dataset.id, description: OD.formData(m).description || '' } }); OD.toast(r.message, 'ok'); paintAD(); } }); },
  'adg-del': el => OD.confirm(`Permanently delete group ${(adRows[el.dataset.id] || {}).name || ''}? This cannot be undone.`, async () => { const r = await api('/ad/groups?dn=' + encodeURIComponent(el.dataset.id), { method: 'DELETE' }); OD.toast(r.message, 'ok'); paintAD(); }, { ok: 'Delete' }),
  'adg-members': async el => { const rows = await api('/ad/groups/members?dn=' + encodeURIComponent(el.dataset.id)); OD.modal({ title: 'Members (including nested)', wide: true, footer: false, body: table([{ h: 'User', f: r => esc(r.name || r.sam) }, { h: 'Logon', f: r => `<span class="mono">${esc(r.sam)}</span>` }, { h: 'State', f: r => r.enabled ? badge('enabled', 'ok') : badge('disabled', 'fail') }, { h: '', cls: 'right', f: r => OD.can('admin') ? btn('Remove', 'adg-remove', { id: r.sam, cls: 'sm danger', extra: `data-dn="${esc(el.dataset.id)}"` }) : '' }], rows, { empty: 'No members' }) }); },
  'adg-add': el => OD.modal({ title: 'Add user to group', ok: 'Add', body: field('User logon name (sAMAccountName)', 'sam'), onOk: async m => { const r = await api('/ad/groups/membership', { method: 'POST', body: { sam: OD.formData(m).sam, group_dn: el.dataset.id, add: true } }); OD.toast(r.message, 'ok'); } }),
  'adg-remove': el => OD.confirm(`Remove ${el.dataset.id} from this group?`, async () => { const r = await api('/ad/groups/membership', { method: 'POST', body: { sam: el.dataset.id, group_dn: el.dataset.dn, add: false } }); OD.toast(r.message, 'ok'); }, { ok: 'Remove' }),
});

/* =========================================================== Jobs */
OD.routes.jobs = { title: 'Scheduled jobs & tasks', crumb: 'Automation', async render(el) {
  const [jobs, tasks] = await Promise.all([api('/jobs'), api('/tasks')]);
  el.innerHTML = `<div class="grid">${card('Scheduled jobs', table([{ h: 'Name', f: r => `<b>${esc(r.name)}</b>` }, { h: 'Type', f: r => badge(r.kind.replace('_', ' '), 'unknown') }, { h: 'Every', f: r => r.interval_min >= 1440 && r.interval_min % 1440 === 0 ? r.interval_min / 1440 + ' d' : r.interval_min >= 60 && r.interval_min % 60 === 0 ? r.interval_min / 60 + ' h' : r.interval_min + ' min' },
    { h: 'Last run', f: r => fmt.ago(r.last_run) }, { h: 'Enabled', f: r => r.enabled ? badge('on', 'ok') : badge('off', 'unknown') }, { h: '', cls: 'right nowrap', f: r => OD.can('admin') ? btn(r.enabled ? 'Pause' : 'Resume', 'job-toggle', { id: r.id, cls: 'sm' }) + ' ' + btn('', 'job-del', { id: r.id, cls: 'sm danger', icon: 'trash', extra: 'aria-label="Delete"' }) : '' }], jobs, { empty: 'No scheduled jobs. Create one to scan automatically.' }), { flush: true, actions: OD.can('admin') ? btn('New job', 'job-new', { icon: 'plus', cls: 'primary' }) : '' })}
  ${card('Recent tasks', table([{ h: '#', f: r => r.id }, { h: 'Type', f: r => esc(r.kind) }, { h: 'Target', f: r => esc(r.target) }, { h: 'Status', f: r => badge(r.status) }, { h: 'By', f: r => esc(r.created_by) }, { h: 'Started', f: r => fmt.ago(r.created) }], tasks, { empty: 'No tasks yet', rowAttr: r => `data-act="task-open" data-id="${r.id}"` }), { flush: true })}</div>`;
} };
Object.assign(OD.acts, {
  'task-open': async el => { const t = await api('/tasks/' + el.dataset.id); OD.modal({ title: `Task #${t.id} — ${t.kind}`, wide: true, footer: false, body: `<div style="margin-bottom:10px">${badge(t.status)} <span class="muted">${esc(t.target)}</span></div><pre class="out">${esc(t.log || '(no output)')}</pre>` }); },
  'job-toggle': async el => { await api(`/jobs/${el.dataset.id}/toggle`, { method: 'PUT' }); OD.render(); },
  'job-del': el => OD.confirm('Delete this job?', async () => { await api('/jobs/' + el.dataset.id, { method: 'DELETE' }); OD.render(); }, { ok: 'Delete' }),
  'job-new': async () => {
    const pols = await api('/mdm/policies');
    OD.modal({ title: 'New scheduled job', ok: 'Create', body: field('Name', 'name', { req: true }) + `<div class="row2">${field('Job type', 'kind', { opts: [['full_scan', 'Full scan (inventory + vulnerabilities)'], ['inventory', 'Inventory + compliance'], ['vuln_scan', 'Vulnerability scan'], ['mdm_policy', 'Apply MDM policy'], ['net_discover', 'Network discovery'], ['ad_audit', 'AD security audit'], ['update_check', 'Check for ITCenteral updates']] })}${field('Repeat every (minutes)', 'interval_min', { type: 'number', value: 1440 })}</div>` +
      field('Only devices with tag (scans, optional)', 'tag') + field('MDM policy (policy jobs)', 'policy_id', { opts: [['', '—'], ...pols.map(p => [p.id, p.name])] }) + field('CIDR (discovery jobs)', 'cidr', { ph: '10.0.0.0/24' }),
      onOk: async m => { const f = OD.formData(m), params = {}; if (f.tag) params.tag = f.tag; if (f.policy_id) params.policy_id = +f.policy_id; if (f.cidr) params.cidr = f.cidr;
        await api('/jobs', { method: 'POST', body: { name: f.name, kind: f.kind, interval_min: +f.interval_min, params } }); OD.render(); } });
  },
});

})();
