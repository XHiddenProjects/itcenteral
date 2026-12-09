/* Settings: account (appearance, password, MFA, API keys), credentials, users, server, live discovery, mobile,
   webhooks, plugins, updates, logs, audit. */
(() => {
'use strict';
const { esc, api, icon, badge, fmt, table, card, btn, field, tabs, $, $$ } = OD;
let ST = 'account', LOGT = null;
const ACCENTS = ['#2456d6', '#0e9384', '#7c3aed', '#c4750a', '#d92d6a', '#475569'];

const tabList = () => [['account', 'My account'], ...(OD.can('technician') ? [['credentials', 'Credentials']] : []),
  ...(OD.can('admin') ? [['users', 'Users'], ['server', 'Server'], ['discovery', 'Live discovery'], ['mobile', 'Mobile'], ['webhooks', 'Webhooks'], ['plugins', 'Plugins'], ['updates', 'Updates'], ['logs', 'Logs'], ['audit', 'Audit log']] : [])];
OD.routes.settings = { title: 'Settings', crumb: 'Administration', async render(el, [tab]) {
  clearInterval(LOGT);
  if (tab) ST = tab; const items = tabList(); if (!items.find(([k]) => k === ST)) ST = 'account';
  if (OD.me.mfa_enroll_required) ST = 'account';
  el.innerHTML = tabs(items, ST, 'st-tab') + '<div id="st-pane"></div>';
  history.replaceState({}, '', '/settings/' + ST);
  await PANES[ST]($('#st-pane'));
} };
OD.acts['st-tab'] = el => OD.go('/settings/' + el.dataset.id);
const pane = () => $('#st-pane');
const reload = () => PANES[ST](pane());

/* ============================================================ account */
const PANES = {};
PANES.account = async p => {
  const [mfa, keys] = await Promise.all([api('/auth/mfa'), api('/auth/keys')]);
  const th = OD.themeList(), cur = OD.prefs.theme || 'system', fams = OD.themeFamilies(), swMode = (OD.prefs.mode === 'light' || OD.prefs.mode === 'dark') ? OD.prefs.mode : (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'), pv = id => `<div class="pv" data-theme="${id}" style="background:var(--bg)"><div style="background:var(--side)"></div><div style="padding:6px"><div style="height:8px;width:60%;background:var(--brand);border-radius:4px"></div><div style="height:6px;width:80%;background:var(--border-strong);border-radius:4px;margin-top:6px"></div></div></div>`;
  p.innerHTML = (OD.me.mfa_enroll_required ? `<div class="banner warn">${icon('lock')}<div><b>Your administrator requires multi-factor authentication.</b> Set it up below to continue using ITCenteral.</div></div>` : '') + `<div class="grid g2">
    ${card('Appearance', `<h3>Theme</h3><div class="theme-grid">${[['system', 'Match system'], ...th.map(t => [t.id, t.name])].map(([id, n]) => `<button class="theme-card ${cur === id ? 'on' : ''}" data-act="pref-theme" data-id="${esc(id)}" aria-pressed="${cur === id}">${id === 'system' ? '<div class="pv" style="background:linear-gradient(90deg,#f4f6fa 50%,#0c1220 50%)"></div>' : pv(esc(id))}<b>${esc(n)}</b></button>`).join('')}</div>
      ${fams.length ? `<h3 class="mt">Theme swapper</h3><p class="muted" style="margin:0 0 8px">Each theme has a light and a dark version. The light/dark button in the header switches between them.</p>
        <div class="seg" role="group" aria-label="Light or dark version">${[['system', 'Match system'], ['light', 'Light'], ['dark', 'Dark']].map(([m, n]) => `<button type="button" class="btn sm ${(OD.prefs.mode || 'system') === m ? 'primary' : ''}" data-act="pref-mode" data-id="${m}" aria-pressed="${(OD.prefs.mode || 'system') === m}">${n}</button>`).join('')}</div>
        <div class="theme-grid mt">${fams.map(f => `<button class="theme-card ${cur === f.id ? 'on' : ''}" data-act="pref-theme" data-id="${esc(f.id)}" aria-pressed="${cur === f.id}">${pv(esc(f.id + '-' + swMode))}<b>${esc(f.name)}</b></button>`).join('')}</div>` : ''}
      <h3 class="mt">Accent colour</h3><div class="swatches">${ACCENTS.map(c => `<button style="background:${c}" class="${(OD.prefs.accent || ACCENTS[0]) === c ? 'on' : ''}" data-act="pref-accent" data-id="${c}" aria-label="Accent ${c}"></button>`).join('')}<input type="color" value="${esc(OD.prefs.accent || ACCENTS[0])}" data-change="pref-accent-pick" aria-label="Custom accent colour"><button class="btn sm" data-act="pref-accent" data-id="">Reset</button></div>
      <div class="row2 mt">${field('Language', 'lang', { value: OD.i18n.current(), opts: OD.i18n.options(), attrs: 'data-change="pref-lang"', hint: 'Automatic follows your browser. More languages can be added as files in the data folder (see docs/LANGUAGES.md).' })}</div>
      <div class="row2 mt">${field('Density', 'density', { value: OD.prefs.density || 'comfortable', opts: [['comfortable', 'Comfortable'], ['compact', 'Compact']], attrs: 'data-change="pref-select"' })}${field('Text size', 'font', { value: OD.prefs.font || 'normal', opts: [['small', 'Small'], ['normal', 'Normal'], ['large', 'Large']], attrs: 'data-change="pref-select"' })}</div>`)}
    <div class="grid" style="align-content:start">
    ${card('Change password', field('Current password', 'current', { type: 'password', req: true }) + field('New password', 'new', { type: 'password', req: true, v: 'min:12', hint: 'At least 12 characters' }) + field('Repeat new password', 'again', { type: 'password', req: true, v: 'same:new' }) + btn('Update password', 'acct-pw', { cls: 'primary' }))}
    ${card('Two-step verification (MFA)', mfa.enabled ? `<p>${badge('enabled', 'ok')} Sign-in needs a code from your authenticator app. ${mfa.backup_codes_left} backup code${mfa.backup_codes_left === 1 ? '' : 's'} left.</p><div class="gap wrap">${btn('New backup codes', 'mfa-codes', { icon: 'refresh' })}${btn('Turn off', 'mfa-off', { cls: 'danger' })}</div>`
      : `<p>${badge('off', 'unknown')} Add a second step with any authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Authy…).</p>${btn('Set up MFA', 'mfa-setup', { icon: 'lock', cls: 'primary' })}`)}</div></div>
    <div class="mt">${card('API keys (secret keys)', `<p class="muted">Personal keys let scripts call the API as you with <code>Authorization: Bearer itc_…</code>. They carry your role, are stored only as a hash, and can be revoked at any time. Keys cannot manage MFA or create other keys.</p>${table([{ h: 'Name', f: r => `<b>${esc(r.name)}</b>` }, { h: 'Key', f: r => `<code>${esc(r.prefix)}…</code>` }, { h: 'Created', f: r => fmt.ago(r.created) }, { h: 'Last used', f: r => fmt.ago(r.last_used) }, { h: '', cls: 'right', f: r => btn('Revoke', 'key-del', { id: r.id, cls: 'sm danger' }) }], keys, { empty: 'No keys yet.' })}`, { actions: btn('New key', 'key-new', { icon: 'plus', cls: 'primary' }) })}</div>`;
};
Object.assign(OD.acts, {
  'pref-mode': el => { OD.savePrefs({ mode: el.dataset.id }); setTimeout(reload, 0); },
  'pref-theme': el => { OD.savePrefs({ theme: el.dataset.id }); setTimeout(reload, 0); },
  'pref-accent': el => { OD.savePrefs({ accent: el.dataset.id || null }); setTimeout(reload, 0); },
  'pref-accent-pick': el => OD.savePrefs({ accent: el.value }),
  'pref-lang': el => OD.i18n.set(el.value),
  'pref-select': el => OD.savePrefs({ [el.name]: el.value }),
  'acct-pw': async () => { if (!OD.validate(pane())) return; const f = OD.formData(pane()); await api('/auth/password', { method: 'POST', body: { current: f.current, new: f.new } }); OD.toast('Password updated', 'ok'); $$('[name=current],[name=new],[name=again]', pane()).forEach(i => i.value = ''); },
  'key-new': () => OD.modal({ title: 'New API key', ok: 'Create key', body: field('Name', 'name', { req: true, v: 'max:60', ph: 'e.g. backup script' }), onOk: async m => { const r = await api('/auth/keys', { method: 'POST', body: { name: OD.formData(m).name } });
    setTimeout(() => OD.modal({ title: 'Copy your key now', footer: false, body: `<div class="banner warn">${icon('alert')}<div>${esc(r.note)}</div></div><div class="secret-box">${esc(r.key)}</div><div class="mt gap"><button class="btn primary" data-act="copy-text" data-text="${esc(r.key)}">${icon('copy')} Copy</button><button class="btn" data-close>I have saved it</button></div>` }), 50); reload(); } }),
  'key-del': el => OD.confirm('Revoke this key? Anything using it stops working immediately.', async () => { await api('/auth/keys/' + el.dataset.id, { method: 'DELETE' }); reload(); }, { ok: 'Revoke' }),
  'mfa-setup': () => OD.modal({ title: 'Set up MFA', ok: 'Continue', body: `<p>Confirm your password to begin.</p>${field('Password', 'password', { type: 'password', req: true })}`, onOk: async m => {
    const r = await api('/auth/mfa/setup', { method: 'POST', body: { password: OD.formData(m).password } });
    setTimeout(() => OD.modal({ title: 'Scan and verify', ok: 'Turn on MFA', body: `<div style="text-align:center"><div class="qr"><img src="${esc(r.qr)}" alt="QR code for your authenticator app"></div></div><p class="hint" style="text-align:center">Can’t scan? Enter this key manually (time-based, 6 digits):</p><div class="secret-box">${esc(r.secret)}</div><div class="mt">${field('6-digit code from the app', 'code', { req: true, v: 'regex:^\\d{6}$', msg: 'Enter the 6 digits shown in the app', attrs: 'inputmode="numeric" autocomplete="one-time-code" maxlength="6"' })}</div>`,
      onOk: async m2 => { const e = await api('/auth/mfa/enable', { method: 'POST', body: { code: OD.formData(m2).code } }); OD.setToken(e.token); OD.me.mfa_enroll_required = false; OD.me.mfa_enabled = true;
        setTimeout(() => OD.modal({ title: 'Save your backup codes', footer: false, body: `<div class="banner warn">${icon('alert')}<div>Each code works once if you lose your phone. They are shown only now.</div></div><div class="codes">${e.backup_codes.map(c => `<span>${esc(c)}</span>`).join('')}</div><div class="mt gap"><button class="btn primary" data-act="copy-text" data-text="${esc(e.backup_codes.join('\n'))}">${icon('copy')} Copy</button><button class="btn" data-act="codes-dl" data-text="${esc(e.backup_codes.join('\n'))}">${icon('download')} Download</button><button class="btn" data-close>Done</button></div>` }), 50); OD.render(); } }), 50); } }),
  'codes-dl': el => OD.saveBlob(new Blob(['ITCenteral backup codes\n' + el.dataset.text + '\n'], { type: 'text/plain' }), 'itcenteral-backup-codes.txt'),
  'mfa-off': () => OD.modal({ title: 'Turn off MFA', ok: 'Turn off', danger: true, body: field('Password', 'password', { type: 'password', req: true }) + field('Current code or backup code', 'code', { req: true, v: 'otp' }), onOk: async m => { await api('/auth/mfa/disable', { method: 'POST', body: OD.formData(m) }); OD.toast('MFA turned off', 'ok'); OD.me.mfa_enabled = false; reload(); } }),
  'mfa-codes': () => OD.modal({ title: 'New backup codes', ok: 'Generate', body: '<p class="hint">Old codes stop working.</p>' + field('Password', 'password', { type: 'password', req: true }) + field('Current code', 'code', { req: true, v: 'otp' }), onOk: async m => { const r = await api('/auth/mfa/backup-codes', { method: 'POST', body: OD.formData(m) });
    setTimeout(() => OD.modal({ title: 'New backup codes', footer: false, body: `<div class="codes">${r.backup_codes.map(c => `<span>${esc(c)}</span>`).join('')}</div><div class="mt gap"><button class="btn primary" data-act="copy-text" data-text="${esc(r.backup_codes.join('\n'))}">${icon('copy')} Copy</button><button class="btn" data-close>Done</button></div>` }), 50); reload(); } }),
});

/* ============================================================ credentials */
PANES.credentials = async p => {
  const rows = await api('/credentials');
  p.innerHTML = `<div class="toolbar"><span class="muted">Secrets are encrypted at rest (Fernet) and never sent back to the browser.</span><span class="grow"></span>${OD.can('admin') ? btn('Add credential', 'cr-new', { icon: 'plus', cls: 'primary' }) : ''}</div><div class="card">${table([{ h: 'Name', f: r => `<b>${esc(r.name)}</b>` }, { h: 'Type', f: r => badge(r.kind, 'unknown') }, { h: 'Username', f: r => `<span class="mono">${esc(r.username)}</span>` }, { h: 'Devices', f: r => r.devices }, { h: '', cls: 'right', f: r => OD.can('admin') ? btn('', 'cr-del', { id: r.id, cls: 'sm danger', icon: 'trash', extra: 'aria-label="Delete"' }) : '' }], rows, { empty: 'No credentials yet. Add one before adding devices.' })}</div>`;
};
const credForm = kind => ({ ssh_password: field('Password', 'password', { type: 'password', req: true }) + field('sudo password (if different)', 'sudo_password', { type: 'password' }),
  ssh_key: field('Private key (PEM/OpenSSH)', 'private_key', { type: 'textarea', rows: 6, req: true }) + field('Key passphrase', 'passphrase', { type: 'password' }) + field('sudo password (if required)', 'sudo_password', { type: 'password' }),
  winrm: field('Password', 'password', { type: 'password', req: true }) + field('Authentication', 'transport', { opts: [['ntlm', 'NTLM'], ['kerberos', 'Kerberos (needs krb5)'], ['credssp', 'CredSSP'], ['basic', 'Basic (HTTPS only)']] }) }[kind]);
Object.assign(OD.acts, {
  'cr-new': () => { const m = OD.modal({ title: 'Add credential', ok: 'Save', body: `${field('Name', 'name', { req: true, v: 'max:80' })}${field('Type', 'kind', { opts: [['ssh_password', 'SSH — password (Linux/macOS)'], ['ssh_key', 'SSH — private key (Linux/macOS)'], ['winrm', 'WinRM (Windows)']] })}${field('Username', 'username', { req: true, v: 'max:120' })}<div id="cf">${credForm('ssh_password')}</div>`,
    onOk: async el => { const f = OD.formData(el); Object.keys(f).forEach(k => f[k] === '' && delete f[k]); await api('/credentials', { method: 'POST', body: f }); reload(); } });
    $('[name=kind]', m.el).addEventListener('change', e => { $('#cf', m.el).innerHTML = credForm(e.target.value); }); },
  'cr-del': el => OD.confirm('Delete this credential?', async () => { await api('/credentials/' + el.dataset.id, { method: 'DELETE' }); reload(); }, { ok: 'Delete' }),
});

/* ============================================================ users */
let USERS = [], ROLES = null;
PANES.users = async p => {
  [USERS, ROLES] = await Promise.all([api('/users'), api('/roles')]);
  const roleBadge = r => badge(r, r === 'admin' ? 'high' : ['viewer', 'technician'].includes(r) ? 'unknown' : 'info');
  p.innerHTML = `<div class="toolbar"><span class="grow"></span>${btn('Add user', 'us-new', { icon: 'plus', cls: 'primary' })}</div><div class="card">${table([{ h: 'User', f: r => `<b>${esc(r.username)}</b><div class="muted">${esc(r.email || '')}</div>` }, { h: 'Role', f: r => roleBadge(r.role) }, { h: 'MFA', f: r => r.mfa_enabled ? badge('on', 'ok') : badge('off', 'unknown') }, {
    h: '', cls: 'right nowrap', f: r => btn('Edit', 'us-edit', { id: r.id, cls: 'sm' }) + (r.mfa_enabled ? ' ' + btn('Reset MFA', 'us-mfa', { id: r.id, cls: 'sm' }) : '') + (r.username !== OD.me.username ? ' ' + btn('', 'us-del', { id: r.id, cls: 'sm danger', icon: 'trash', extra: 'aria-label="Delete"' }) : '') }], USERS)}</div>
    <div class="toolbar mt"><h3 style="margin:0">Roles</h3><span class="grow"></span>${btn('New role', 'role-new', { icon: 'plus' })}</div>
    <p class="hint">Viewer, technician and admin are built in. A custom role starts with read-only access and adds only the privileges you tick. You can only give privileges you have yourself.</p>
    <div class="card">${table([{ h: 'Role', f: r => `<b>${esc(r.name)}</b>${r.builtin ? ' ' + badge('built in', 'unknown') : ''}<div class="muted">${esc(r.description || '')}</div>` }, { h: 'Privileges', f: r => r.name === 'admin' ? 'All' : `${r.privs.length} of ${ROLES.privileges.length}` }, { h: 'Users', f: r => r.users },
    { h: '', cls: 'right nowrap', f: r => btn(r.builtin ? 'View' : 'Edit', 'role-edit', { id: r.name, cls: 'sm' }) + (r.builtin ? '' : ' ' + btn('', 'role-del', { id: r.id, cls: 'sm danger', icon: 'trash', extra: 'aria-label="Delete role"' })) }], ROLES.roles)}</div>`;
};
async function userModal(u) {
  const rs = (ROLES || await api('/roles')).roles;
  OD.modal({ title: u ? 'Edit user' : 'Add user', body: field('Username', 'username', { value: u?.username, req: true, v: 'username' }) + field('Email', 'email', { value: u?.email, v: 'email' }) + field('Role', 'role', { value: u?.role || 'viewer', opts: rs.map(r => [r.name, `${r.name} — ${r.description || 'custom role'}`]) }) + field(u ? 'New password (leave blank to keep)' : 'Password', 'password', { type: 'password', req: !u, v: 'password' }),
    onOk: async el => { const f = OD.formData(el); if (!f.password) delete f.password; await api(u ? '/users/' + u.id : '/users', { method: u ? 'PUT' : 'POST', body: f }); reload(); } });
}
function roleModal(r) {
  const { privileges, roles } = ROLES, ro = r && r.builtin, have = new Set(r ? r.privs : []);
  const groups = [...new Set(privileges.map(p => p.group))];
  const grid = groups.map(g => `<fieldset class="priv-group"><legend>${esc(g)}</legend>${privileges.filter(p => p.group === g).map(p => `<label class="chk"><input type="checkbox" name="priv" value="${esc(p.id)}" ${have.has(p.id) ? 'checked' : ''} ${ro ? 'disabled' : ''}> ${esc(p.label)}</label>`).join('')}</fieldset>`).join('');
  const tpl = ro ? '' : field('Start from', 'tpl', { value: '', opts: [['', 'Keep my selection'], ...roles.filter(x => x.builtin).map(x => [x.name, `Copy the ${x.name} privileges`])] });
  OD.modal({ title: r ? (ro ? `Built-in role: ${r.name}` : `Edit role: ${r.name}`) : 'New role', wide: true, ok: ro ? 'Close' : 'Save',
    body: `${field('Name', 'name', { value: r?.name, req: true, attrs: r ? 'disabled' : '', ph: 'helpdesk-lead', hint: 'Lower-case letters, digits, - and _. Cannot be changed later.' })}${field('Description', 'description', { value: r?.description, v: 'max:200' })}${tpl}<div class="priv-grid">${grid}</div>`,
    onOk: async el => { if (ro) return; const f = OD.formData(el), privs = [...el.querySelectorAll('input[name=priv]:checked')].map(i => i.value);
      const body = { name: r ? r.name : f.name, description: f.description || '', privs };
      await api(r ? '/roles/' + r.id : '/roles', { method: r ? 'PUT' : 'POST', body }); reload(); } });
  const m = document.querySelector('.modal'), sel = m && m.querySelector('[name=tpl]');
  if (sel) sel.addEventListener('change', () => { const t = roles.find(x => x.name === sel.value); if (t) m.querySelectorAll('input[name=priv]').forEach(i => { i.checked = t.privs.includes(i.value); }); });
}
Object.assign(OD.acts, {
  'role-new': () => roleModal(), 'role-edit': el => roleModal(ROLES.roles.find(r => r.name === el.dataset.id)),
  'role-del': el => OD.confirm('Delete this role?', async () => { await api('/roles/' + el.dataset.id, { method: 'DELETE' }); reload(); }, { ok: 'Delete' }),
  'us-new': () => userModal(), 'us-edit': el => userModal(USERS.find(u => u.id === +el.dataset.id)),
  'us-del': el => OD.confirm('Delete this user?', async () => { await api('/users/' + el.dataset.id, { method: 'DELETE' }); reload(); }, { ok: 'Delete' }),
  'us-mfa': el => OD.confirm('Turn off MFA for this user? They can enrol again at next sign-in. Use this when they lost their device and backup codes.', async () => { await api(`/users/${el.dataset.id}/mfa/reset`, { method: 'POST' }); OD.toast('MFA reset', 'ok'); reload(); }, { ok: 'Reset MFA' }),
});

/* ============================================================ server configuration */
function waitRestart(url) {
  const m = OD.modal({ title: 'Restarting…', footer: false, body: '<div class="gap"><span class="spin"></span> Waiting for the server to come back…</div>' });
  let n = 0; const iv = setInterval(async () => { n++; try { const r = await fetch((url || '') + '/api/setup/status', { mode: url ? 'no-cors' : 'same-origin' }); if ((r.ok || r.type === 'opaque') && n > 2) { clearInterval(iv); url ? (location.href = url + '/') : location.reload(); } } catch (e) { /* still down */ } if (n > 90) { clearInterval(iv); m.close(); OD.toast('The server did not respond. Check the service and the new host/port.', 'err'); } }, 2000);
}
PANES.server = async p => {
  const s = await api('/settings/server'), it = s.items, fld = (label, k, o = {}) => {
    const lock = it[k].source === 'env';
    return field(label, k, { value: it[k].value, ...o, attrs: (lock ? 'disabled ' : '') + (o.attrs || ''), hint: (o.hint ? o.hint + ' ' : '') + (lock ? `Locked: the environment variable ${it[k].env} is set, so this cannot be changed here. Remove that variable (or change it where it is set, e.g. your service or Docker configuration) and restart.` : `Default ${it[k].default === '' ? '(none)' : it[k].default}.`) });
  };
  p.innerHTML = `${s.restart_required ? `<div class="banner warn">${icon('alert')}<div>Saved changes will apply after a restart. ${s.can_restart || DESK ? '' : 'This packaged build cannot restart itself; quit and reopen the app or restart the service.'} ${s.can_restart ? btn('Restart now', 'srv-restart', { cls: 'sm', extra: 'style="margin-left:8px"' }) : DESK ? btn('Restart app now', 'srv-app-restart', { cls: 'sm', extra: 'style="margin-left:8px"' }) : ''}</div></div>` : ''}
    <div class="grid g2"><div class="card"><div class="hd"><h2>Network</h2></div><div class="bd">
      ${fld('Listen address (host)', 'host', { req: true, v: 'host', hint: '127.0.0.1 = this computer only, 0.0.0.0 = all interfaces.' })}${fld('Port', 'port', { type: 'number', req: true, v: 'port' })}
      ${fld('Public address (domain or IP)', 'public_url', { v: 'max:200', ph: 'https://itc.example.com or http://192.168.1.10:8787', hint: 'Every link and command (enrolment, phone links, GPS reporter, documentation links, download links) uses this address. Leave blank to use this server\u2019s own IP address and port. Applies immediately.' })}
      ${fld('HTTPS certificate file (PEM)', 'tls_cert', { v: 'max:500', ph: '/path/fullchain.pem' })}${fld('HTTPS private key file', 'tls_key', { v: 'max:500', ph: '/path/privkey.pem' })}
      <div class="gap" style="margin:-4px 0 8px">${btn('Generate self-signed certificate', 'cert-gen', { icon: 'lock', extra: it.tls_cert.source === 'env' || it.tls_key.source === 'env' ? 'disabled title="Locked by an environment variable"' : '' })}</div>
      <p class="hint">${s.tls_active ? badge('HTTPS on', 'ok') : badge('HTTP', 'unknown')} Provide both files to serve HTTPS directly, generate a self-signed pair with the button above, or keep HTTP behind a TLS reverse proxy. Browsers warn about self-signed certificates until you trust the certificate on each computer; for production use a certificate from your own CA or a public one.</p></div></div>
    <div class="card"><div class="hd"><h2>Behaviour</h2></div><div class="bd">
      ${fld('Sign-in session length (hours)', 'session_hours', { type: 'number', v: 'range:1-720' })}${fld('Worker processes', 'workers', { type: 'number', v: 'range:1-128' })}${fld('Log level', 'log_level', { opts: ['DEBUG', 'INFO', 'WARNING', 'ERROR'] })}
      ${fld('Allow scanning public IP ranges', 'allow_public_scan', { type: 'checkbox' })}</div></div></div>
    <div class="mt gap">${btn('Save configuration', 'srv-save', { cls: 'primary', icon: 'save' })}${s.can_restart ? btn('Restart server', 'srv-restart', { icon: 'refresh' }) : DESK ? btn('Restart app', 'srv-app-restart', { icon: 'refresh' }) : ''}</div>
    <div class="mt">${card('Where things live', `<dl class="kv"><dt>Version</dt><dd>v${esc(s.version)} (${esc(s.mode)})</dd><dt>Data folder</dt><dd class="mono">${esc(s.data_dir)}</dd><dt>Config file</dt><dd class="mono">${esc(s.config_file)}</dd><dt>Log file</dt><dd class="mono">${esc(s.log_file)}</dd></dl><p class="hint">Precedence: environment variable, then the config file, then the default.</p>`)}</div>`;
  p._s = s;
};
const DESK = !!(window.itcenteralDesktop && window.itcenteralDesktop.restart);   // the desktop app can restart itself
Object.assign(OD.acts, {
  'cert-gen': async () => {
    const d = await api('/settings/server/certificate');
    OD.modal({ title: 'Generate a self-signed certificate', ok: 'Generate', body: `<p class="hint">Creates a certificate and private key in the data folder (the key is readable only by the account running ITCenteral). Nothing changes until you save the settings and restart.</p>
      ${field('Host names and IP addresses it should cover (one per line)', 'names', { type: 'textarea', value: d.names.join('\n'), rows: 5, req: true, hint: 'Filled in from this computer. Add the DNS name people type into the browser, if any.' })}
      ${field('Valid for (days)', 'days', { type: 'number', value: d.days, v: 'required,range:1-825', hint: 'Browsers refuse certificates valid for more than 825 days.' })}`,
      onOk: async m => { const f = OD.formData(m), names = (f.names || '').split(/[\s,;]+/).map(x => x.trim()).filter(Boolean);
        const r = await api('/settings/server/certificate', { method: 'POST', body: { names, days: +f.days } });
        const set = (n, v) => { const i = pane().querySelector(`[name=${n}]`); if (i) { i.value = v; i.dispatchEvent(new Event('input', { bubbles: true })); } };
        set('tls_cert', r.tls_cert); set('tls_key', r.tls_key);
        const url = URL.createObjectURL(new Blob([r.cert_pem], { type: 'application/x-pem-file' }));
        OD.modal({ title: 'Certificate created', footer: false, body: `<div class="banner ok">${icon('check')}<div>The certificate and key paths were filled in. Press <b>Save</b>, then restart, to switch HTTPS on.</div></div>
          <dl class="kv"><dt>Covers</dt><dd class="mono">${esc(r.names.join(', '))}</dd><dt>Expires</dt><dd>${esc(new Date(r.not_after).toLocaleDateString())}</dd><dt>SHA-256</dt><dd class="mono" style="word-break:break-all">${esc(r.sha256)}</dd><dt>Certificate</dt><dd class="mono">${esc(r.tls_cert)}</dd><dt>Private key</dt><dd class="mono">${esc(r.tls_key)}</dd></dl>
          <p class="hint">Self-signed: browsers will warn until the certificate is trusted. Download it to install it as a trusted certificate on the computers that use ITCenteral. Compare the SHA-256 above with what the browser shows before trusting it.</p>
          <div class="mt gap"><a class="btn primary" href="${url}" download="itcenteral.crt">${icon('download')} Download certificate</a><button class="btn" data-close>Close</button></div>` });
      } });
  },
  'srv-app-restart': () => OD.confirm('Restart ITCenteral now? The window closes and reopens with the new settings.', () => window.itcenteralDesktop.restart(), { ok: 'Restart', danger: false }),
  'srv-save': async () => { if (!OD.validate(pane())) return; const f = OD.formData(pane()), cur = pane()._s.items;
    const body = { host: f.host.trim(), port: +f.port, session_hours: +f.session_hours, workers: +f.workers, allow_public_scan: !!f.allow_public_scan, log_level: f.log_level, tls_cert: f.tls_cert || '', tls_key: f.tls_key || '', public_url: (f.public_url || '').trim() };
    if (!!body.tls_cert !== !!body.tls_key) throw new Error('Provide both the certificate and the key, or neither');
    const r = await api('/settings/server', { method: 'PUT', body }); OD.resetBase(); OD.toast('Saved — restart to apply', 'ok'); (r.warnings || []).forEach(w => OD.toast(w, 'err'));
    if (r.locked_by_environment.length) OD.toast('Not changed, locked by environment variable: ' + r.locked_by_environment.map(k => cur[k].env).join(', ') + '. Remove it to edit here.', 'err');
    pane()._new = { port: body.port, tls: !!body.tls_cert, host: body.host, was: cur.port.running }; reload(); },
  'srv-restart': () => OD.confirm('Restart the server now? Everyone is signed out of in-flight operations; running scans stop.', async () => { const s = await api('/settings/server'), port = s.items.port.value, tls = !!(s.items.tls_cert.value && s.items.tls_key.value);
    await api('/settings/server/restart', { method: 'POST' }); const changed = port !== +(location.port || (location.protocol === 'https:' ? 443 : 80)) || tls !== (location.protocol === 'https:');
    waitRestart(changed ? `${tls ? 'https' : 'http'}://${location.hostname}:${port}` : ''); }, { ok: 'Restart', danger: false }),
});

/* ============================================================ live discovery + enrolment */
PANES.discovery = async p => {
  const [r, creds] = await Promise.all([api('/live'), api('/credentials').catch(() => [])]), c = r.config, st = r.status;
  const copt = [['', '— none (add as unmanaged) —'], ...creds.map(x => [x.id, `${x.name} (${x.kind})`])];
  p.innerHTML = `<div class="grid g2"><div class="card"><div class="hd"><h2>Live device discovery</h2></div><div class="bd">
      <p class="muted">Scans your networks on a timer and adds new hosts automatically. With a credential chosen, hosts are added as managed devices and scanned; without one they appear as unmanaged on the Network page. Online/offline status stays current.</p>
      ${field('Enable live discovery', 'enabled', { type: 'checkbox', value: c.enabled })}${field('Check every (seconds)', 'interval_s', { type: 'number', value: c.interval_s, v: 'range:30-86400', req: true })}
      ${field('Ranges (one CIDR per line)', 'ranges', { type: 'textarea', rows: 3, value: (c.ranges || []).join('\n'), ph: '10.0.0.0/24', hint: `Leave empty to use this computer's own networks: ${(r.auto_ranges || []).join(', ') || 'none detected'}` })}
      ${field('Add found hosts as managed devices', 'auto_add', { type: 'checkbox', value: c.auto_add })}
      <div class="row2">${field('Credential for Linux/macOS hosts', 'cred_unix', { value: c.cred_unix || '', opts: copt })}${field('Credential for Windows hosts', 'cred_windows', { value: c.cred_windows || '', opts: copt })}</div>
      <div class="gap">${btn('Save', 'live-save', { cls: 'primary' })}${btn('Run now', 'live-run', { icon: 'play' })}</div></div></div>
    <div class="grid" style="align-content:start">${card('Last run', `<dl class="kv"><dt>When</dt><dd>${st.last_run ? fmt.date(st.last_run) : 'not yet'}</dd><dt>Ranges</dt><dd class="mono">${esc((st.ranges || []).join(', ') || '—')}</dd><dt>Hosts found</dt><dd>${st.found}</dd><dt>Added</dt><dd>${st.added}</dd><dt>Error</dt><dd>${st.error ? badge(st.error, 'fail') : '—'}</dd></dl>`)}
      ${card('Self-enrolment', `<p class="muted">Let a machine register itself when it comes online: it calls the enrolment endpoint with a token, and ITCenteral adds it using its source IP address. Mobile devices use per-device check-in tokens instead.</p>${r.enroll.enabled ? `<p>${badge('token active', 'ok')}</p><div class="gap">${btn('Show commands', 'enr-cmds', { icon: 'terminal' })}${btn('Rotate token', 'enr-new', { icon: 'refresh' })}${btn('Turn off', 'enr-off', { cls: 'danger' })}</div>` : btn('Create enrolment token', 'enr-new', { icon: 'key', cls: 'primary' })}`)}</div></div>`;
};
Object.assign(OD.acts, {
  'live-save': async () => { const f = OD.formData(pane()), ranges = (f.ranges || '').split(/[\n,]+/).map(x => x.trim()).filter(Boolean), bad = ranges.find(x => OD.validators.cidr(x) !== true);
    if (bad) throw new Error(`“${bad}” is not a valid CIDR range (example: 192.168.1.0/24)`); if (!OD.validate(pane())) return;
    await api('/live', { method: 'PUT', body: { enabled: f.enabled, interval_s: +f.interval_s, ranges, auto_add: f.auto_add, cred_unix: f.cred_unix ? +f.cred_unix : null, cred_windows: f.cred_windows ? +f.cred_windows : null } }); OD.toast('Saved', 'ok'); reload(); },
  'live-run': async () => { await api('/live/run', { method: 'POST' }); OD.toast('Discovery started — new hosts appear live', 'ok'); setTimeout(reload, 4000); },
  'enr-off': () => OD.confirm('Turn off self-enrolment?', async () => { await api('/enroll/token', { method: 'DELETE' }); reload(); }, { ok: 'Turn off' }),
  'enr-new': async () => { const r = await api('/enroll/token', { method: 'POST' }); await enrolModal(r.token); reload(); },
  'enr-cmds': () => enrolModal(''),
  'enr-download': el => { const a = el.closest('.modal, [role=dialog]')._enrArgs; if (!a) return; const txt = enrolCmd(a[0], a[1], a[2], a[3], true).replace(/\n/g, a[0] === 'windows' ? '\r\n' : '\n');
    OD.saveBlob(new Blob([a[0] === 'windows' ? '\ufeff' + txt : txt], { type: 'text/plain' }), enrolFileName(a[0]));
    OD.toast(a[0] === 'windows' ? 'Downloaded. Right-click it and choose "Run with PowerShell" (it asks for administrator rights itself).' : 'Downloaded. Run it with: sh ' + enrolFileName(a[0]), 'ok'); },
  'enr-copy-cmd': el => { const t = $('#enr-cmd', el.closest('.modal, [role=dialog]'))?.textContent || ''; OD.copy(t, 'Command copied'); },
});

/* Enrolment: ready-to-run commands per operating system, with this server's reachable address and the token filled in. */
const shq = v => `'${String(v).replace(/'/g, `'\\''`)}'`, psq = v => `'${String(v).replace(/'/g, "''")}'`;
function enrolCmd(os, url, token, insecure, file) {
  const t = token || '<ENROLMENT-TOKEN>', u = url.replace(/\/+$/, '') + '/api/enroll', k = insecure && /^https:/.test(u);
  if (os === 'windows') {
    let hostIp = ''; try { const h = new URL(u).hostname; if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) hostIp = h; } catch (e) { /* not a URL yet */ }
    const ra = hostIp ? ` -RemoteAddress ${hostIp}` : '';
    // Needs administrator rights. Re-running is safe: it replaces the WinRM certificate, HTTPS listener and firewall rules, and the server replaces its copy of the fingerprint.
    return `${k ? '[System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }\n' : ''}$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {${file ? `
    Start-Process powershell -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File \`"$PSCommandPath\`""; exit` : `
    throw 'Run this in an elevated PowerShell (Run as administrator)'`}
}
# WinRM on, whatever the network type (Public/Private/Domain) and even if it was half-configured before
Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
Set-Item WSMan:\\localhost\\MaxTimeoutms 1800000 -ErrorAction SilentlyContinue
Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name LocalAccountTokenFilterPolicy -Value 1 -Type DWord -ErrorAction SilentlyContinue
# a computer that is asleep can be woken by the server (Wake-on-LAN magic packet)
Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object { try { Set-NetAdapterPowerManagement -Name $_.Name -WakeOnMagicPacket Enabled -ErrorAction Stop } catch {} }
# replace the certificate and the HTTPS listener
Get-ChildItem WSMan:\\localhost\\Listener | Where-Object { $_.Keys -contains 'Transport=HTTPS' } | Remove-Item -Recurse -Force
Get-ChildItem Cert:\\LocalMachine\\My | Where-Object { $_.FriendlyName -eq 'ITCenteral WinRM' } | Remove-Item -Force
$dns = @($env:COMPUTERNAME, 'localhost'); try { $dns += [System.Net.Dns]::GetHostEntry('').HostName } catch {}
$c = New-SelfSignedCertificate -DnsName ($dns | Select-Object -Unique) -CertStoreLocation Cert:\\LocalMachine\\My -FriendlyName 'ITCenteral WinRM' -NotAfter (Get-Date).AddYears(2)
New-Item -Path WSMan:\\localhost\\Listener -Transport HTTPS -Address * -CertificateThumbPrint $c.Thumbprint -Force | Out-Null
# firewall: open WinRM (5985 and 5986) on every network profile, for the server only when its address is known
foreach ($r in @(@('ITCenteral WinRM HTTPS', 5986), @('ITCenteral WinRM HTTP', 5985))) {
  Remove-NetFirewallRule -DisplayName $r[0] -ErrorAction SilentlyContinue
  New-NetFirewallRule -DisplayName $r[0] -Direction Inbound -Protocol TCP -LocalPort $r[1] -Action Allow -Profile Any${ra} | Out-Null
}
Set-Service WinRM -StartupType Automatic; Restart-Service WinRM
$fp = ([BitConverter]::ToString($c.GetCertHash('SHA256')) -replace '-', '').ToLower()
Invoke-RestMethod -Method Post -Uri ${psq(u)} -ContentType 'application/json' -Body (@{ token = ${psq(t)}; name = $env:COMPUTERNAME; os_family = 'windows'; tls_sha256 = $fp; winrm_port = 5986 } | ConvertTo-Json)
${file ? "Write-Host 'Done. This computer is enrolled.'; Start-Sleep -Seconds 4" : ''}`.trimEnd();
  }
  const host = os === 'macos' ? '$(scutil --get LocalHostName 2>/dev/null || hostname -s)' : '$(hostname -s)';
  const post = `curl -fsS${k ? 'k' : ''} -X POST ${shq(u)} -H 'Content-Type: application/json' -d "{\\"token\\":\\"${t}\\",\\"name\\":\\"${host}\\",\\"os_family\\":\\"${os}\\"}"`;
  if (os === 'linux') return `${file ? '#!/bin/sh\n' : ''}# opens SSH (22) in ufw / firewalld if one is active, then registers; safe to run again
S=""; [ "$(id -u)" = 0 ] || S=sudo
if command -v ufw >/dev/null 2>&1 && $S ufw status 2>/dev/null | grep -q "Status: active"; then $S ufw allow 22/tcp >/dev/null; fi
if command -v firewall-cmd >/dev/null 2>&1 && $S firewall-cmd --state >/dev/null 2>&1; then $S firewall-cmd --permanent --add-service=ssh >/dev/null && $S firewall-cmd --reload >/dev/null; fi
# wake-on-LAN for the wired network card (needs ethtool)
if command -v ethtool >/dev/null 2>&1; then for i in $(ls /sys/class/net | grep -E '^(en|eth)'); do $S ethtool -s "$i" wol g >/dev/null 2>&1 || true; done; fi
${post}`;
  return file ? '#!/bin/sh\n' + post : post;
}
const enrolLang = os => os === 'windows' ? 'powershell' : 'bash';
const enrolFileName = os => os === 'windows' ? 'itcenteral-enrol.ps1' : os === 'macos' ? 'itcenteral-enrol.command' : 'itcenteral-enrol.sh';
async function enrolModal(token) {
  let info = { urls: [], listens_on_loopback: false, tls: false, port: 8787 };
  try { info = await api('/enroll/urls'); } catch (e) { /* fall back to the address in the browser */ }
  const urls = info.urls.length ? info.urls : [await OD.base()], OSES = [['linux', 'Linux'], ['macos', 'macOS'], ['windows', 'Windows (PowerShell)']];
  const m = OD.modal({ title: token ? 'Enrolment token created' : 'Enrolment commands', footer: false, body: `
    ${token ? `<div class="banner warn">${icon('alert')}<div>The token is shown only now. Anyone who has it can add a device from their IP address. Rotate it to revoke.</div></div>` : ''}
    ${info.listens_on_loopback ? `<div class="banner warn">${icon('alert')}<div>This server only listens on this computer (127.0.0.1), so other machines cannot reach it. Set the listen address to <b>0.0.0.0</b> under Settings → Server and restart, then use the commands below.</div></div>` : ''}
    ${field('Server address the devices will use', 'enr_url', { value: urls[0], v: 'url', hint: urls.length > 1 ? 'Other addresses of this server: ' + urls.slice(1).join(', ') : 'Edit if devices reach this server through a different name or a reverse proxy.' })}
    ${field('Enrolment token', 'enr_tok', { value: token, ph: 'Paste your token (it is not stored here)', attrs: 'autocomplete="off" spellcheck="false"' })}
    ${/^https:/.test(urls[0]) ? field('This server uses a self-signed certificate', 'enr_insecure', { type: 'checkbox', hint: 'Adds an option that skips certificate checks. Only use it on a network you trust: the token is sent without verifying the server.' }) : ''}
    <div class="tabs" role="tablist" id="enr-tabs">${OSES.map(([k, l], i) => `<button type="button" role="tab" class="${i ? '' : 'active'}" data-os="${k}">${l}</button>`).join('')}</div>
    <div id="enr-cmd-box" class="enr-code"></div>
    <p class="hint">Run it on the machine you want to add. It registers using its own IP address and computer name, and appears in Devices right away. Running it again is safe and repairs a device: on Windows it replaces the WinRM certificate, listener and firewall rule and the server trusts the new certificate automatically (run PowerShell as administrator); on Linux it opens SSH in an active firewall and the server re-learns the host key.</p>
    <div class="mt gap">${token ? `<button type="button" class="btn" data-act="copy-text" data-text="${esc(token)}">${icon('copy')} Copy token</button>` : ''}<button type="button" class="btn primary" data-act="enr-copy-cmd">${icon('copy')} Copy command</button><button type="button" class="btn" data-act="enr-download">${icon('download')} Download script file</button><button type="button" class="btn" data-close>Done</button></div>` });
  const root = document.querySelector('.modal, [role=dialog]') || document;
  let os = 'linux';
  const draw = () => { const g = n => ($(`[name=${n}]`, root) || {}).value, ins = $('[name=enr_insecure]', root);
    root._enrArgs = [os, g('enr_url') || urls[0], (g('enr_tok') || '').trim(), !!(ins && ins.checked)];
    const box = $('#enr-cmd-box', root); const pre = document.createElement('pre'), code = document.createElement('code');
    pre.id = 'enr-cmd'; code.className = 'language-' + enrolLang(os); code.textContent = enrolCmd(os, g('enr_url') || urls[0], (g('enr_tok') || '').trim(), ins && ins.checked);
    pre.appendChild(code); box.replaceChildren(pre); if (OD.md) OD.md.highlight(box); };
  root.addEventListener('input', draw); root.addEventListener('change', draw);
  $('#enr-tabs', root).addEventListener('click', e => { const b = e.target.closest('[data-os]'); if (!b) return; os = b.dataset.os; $$('#enr-tabs button', root).forEach(x => x.classList.toggle('active', x === b)); draw(); });
  draw();
}

/* ============================================================ mobile thresholds */
PANES.mobile = async p => {
  const m = await api('/settings/mobile');
  p.innerHTML = card('Mobile compliance thresholds', `<p class="muted">Android and iOS devices report their own posture; these values decide pass/fail for the OS-version and patch checks.</p><div class="row2">${field('Minimum iOS major version', 'min_ios', { type: 'number', value: m.min_ios, v: 'range:1-99' })}${field('Minimum Android major version', 'min_android', { type: 'number', value: m.min_android, v: 'range:1-99' })}</div>${field('Maximum age of the Android security patch (days)', 'patch_days', { type: 'number', value: m.patch_days, v: 'range:7-730' })}${btn('Save', 'mob-save', { cls: 'primary' })}
    <p class="hint mt">ITCenteral evaluates reported posture only. Pushing profiles, locking or wiping phones needs Apple APNs / Google FCM and is out of scope.</p>`);
};
OD.acts['mob-save'] = async () => { if (!OD.validate(pane())) return; const f = OD.formData(pane()); await api('/settings/mobile', { method: 'PUT', body: { min_ios: +f.min_ios, min_android: +f.min_android, patch_days: +f.patch_days } }); OD.toast('Saved', 'ok'); };

/* ============================================================ webhooks + hook activity */
let WH = [], EVENTS = [], EVDESC = {};
PANES.webhooks = async p => {
  let evs; [WH, evs] = await Promise.all([api('/webhooks'), api('/hooks/events')]); EVDESC = Array.isArray(evs) ? {} : evs; EVENTS = Array.isArray(evs) ? evs : Object.keys(evs); const log = await api('/hooks/log');
  p.innerHTML = `<div class="grid">${card('Webhooks', `<p class="muted">ITCenteral sends a signed JSON POST (<code>X-ITCenteral-Signature: sha256=…</code>, HMAC of the body with your secret) when an event happens. Private-network and link-local targets are allowed only if you enter them deliberately; cloud-metadata addresses are blocked.</p>${table([{ h: 'Name', f: r => `<b>${esc(r.name)}</b><div class="muted mono">${esc(r.url)}</div>` }, { h: 'Events', f: r => `<span class="muted">${esc(r.events === '*' ? 'all events' : r.events)}</span>` }, { h: 'State', f: r => r.enabled ? badge('on', 'ok') : badge('off', 'unknown') }, { h: 'Last delivery', f: r => r.last_fired ? `${fmt.ago(r.last_fired)} ${badge(String(r.last_status), r.last_status >= 200 && r.last_status < 300 ? 'ok' : 'fail')}` : '—' },
      { h: '', cls: 'right nowrap', f: r => btn('Test', 'wh-test', { id: r.id, cls: 'sm' }) + ' ' + btn('Edit', 'wh-edit', { id: r.id, cls: 'sm' }) + ' ' + btn('', 'wh-del', { id: r.id, cls: 'sm danger', icon: 'trash', extra: 'aria-label="Delete"' }) }], WH, { empty: 'No webhooks yet.' })}`, { actions: btn('Add webhook', 'wh-new', { icon: 'plus', cls: 'primary' }) })}
    ${card('Recent hook activity', table([{ h: 'When', f: r => fmt.ago(r.ts) }, { h: 'Source', f: r => esc(r.source) }, { h: 'Event', f: r => `<span class="mono">${esc(r.event)}</span>` }, { h: 'Result', f: r => r.ok ? badge('ok', 'ok') : badge('failed', 'fail') }, { h: 'Detail', f: r => `<span class="muted">${esc(r.detail || '')}</span>` }], log, { empty: 'No hook activity yet.' }), { flush: true })}
    ${card('Events you can subscribe to', `<div class="gap wrap">${EVENTS.map(e => `<code title="${esc(EVDESC[e] || '')}">${esc(e)}</code>`).join(' ')}</div>`)}</div>`;
};
function whModal(w) {
  const sel = w ? (w.events === '*' ? ['*'] : w.events.split(',')) : ['*'];
  OD.modal({ title: w ? 'Edit webhook' : 'Add webhook', wide: true, body: `<div class="row2">${field('Name', 'name', { value: w?.name, req: true, v: 'max:60' })}${field('URL', 'url', { value: w?.url, req: true, v: 'url', ph: 'https://example.com/hook' })}</div>${field(w?.has_secret ? 'Signing secret (blank keeps the current one)' : 'Signing secret (recommended)', 'secret', { type: 'password', v: 'max:200' })}
    ${field('All events', 'ev_all', { type: 'checkbox', value: sel.includes('*') })}<div class="grid g3" style="gap:0 12px">${EVENTS.map(e => `<label class="chk"><input type="checkbox" name="ev:${esc(e)}" ${sel.includes(e) ? 'checked' : ''}> <span class="mono" title="${esc(EVDESC[e] || '')}">${esc(e)}</span></label>`).join('')}</div>${field('Enabled', 'enabled', { type: 'checkbox', value: w ? w.enabled : true })}`,
    onOk: async m => { const f = OD.formData(m), picked = EVENTS.filter(e => f['ev:' + e]); const events = f.ev_all || !picked.length ? '*' : picked.join(','); const body = { name: f.name, url: f.url, secret: f.secret || null, events, enabled: f.enabled }; await api(w ? '/webhooks/' + w.id : '/webhooks', { method: w ? 'PUT' : 'POST', body }); reload(); } });
}
Object.assign(OD.acts, {
  'wh-new': () => whModal(), 'wh-edit': el => whModal(WH.find(x => x.id === +el.dataset.id)),
  'wh-del': el => OD.confirm('Delete this webhook?', async () => { await api('/webhooks/' + el.dataset.id, { method: 'DELETE' }); reload(); }, { ok: 'Delete' }),
  'wh-test': async el => { const r = await api(`/webhooks/${el.dataset.id}/test`, { method: 'POST' }); OD.toast('Receiver answered: ' + r.status, r.status >= 200 && r.status < 300 ? 'ok' : 'err'); reload(); },
});

/* ============================================================ plugins */
PANES.plugins = async p => {
  const r = await api('/plugins');
  p.innerHTML = `<div class="banner warn">${icon('alert')}<div><b>Plugins run with the privileges of this app.</b> Browser plugins can read everything you can see; Python plugins run on the server. Install only code you trust. Python plugins are off unless an administrator allows them below.</div></div>
    <div class="grid">${card('Installed plugins', table([{ h: 'Plugin', f: x => `<b>${esc(x.name)}</b> <span class="muted">v${esc(x.version)}</span><div class="muted">${esc(x.description)}</div>` }, { h: 'Provides', f: x => [x.ui ? badge('interface', 'low') : '', x.themes.length ? badge(x.themes.length + ' theme' + (x.themes.length > 1 ? 's' : ''), 'low') : '', x.hooks.length ? badge(x.hooks.length + ' hook' + (x.hooks.length > 1 ? 's' : ''), 'low') : '', x.has_python ? badge('python', 'high') : ''].join(' ') }, { h: 'Source', f: x => esc(x.origin) },
      { h: 'Enabled', f: x => `<label class="chk" style="margin:0"><input type="checkbox" data-change="pl-toggle" data-id="${esc(x.id)}" ${x.enabled ? 'checked' : ''} aria-label="Enable ${esc(x.name)}"></label>`, cls: 'center' }, { h: '', cls: 'right', f: x => x.origin === 'user' ? btn('', 'pl-del', { id: x.id, cls: 'sm danger', icon: 'trash', extra: 'aria-label="Remove"' }) : '' }], r.plugins, { empty: 'No plugins found.' }), { flush: true, actions: `<label class="btn primary" style="cursor:pointer">${icon('upload')} Install .zip<input type="file" id="plzip" accept=".zip" data-change="pl-install" style="display:none"></label>` })}
    ${card('Python plugins', `<label class="chk"><input type="checkbox" data-change="pl-py" ${r.allow_python ? 'checked' : ''}> <span>Allow enabled plugins to run Python code on this server</span></label><p class="hint">Installing from the browser never accepts Python files — a plugin with server code must be copied by an administrator into <code class="mono">${esc(r.dir)}</code>. Plugin folders with <code>plugin.json</code> add pages, themes, styles and hooks; see docs/PLUGINS.md.</p>`)}</div>`;
};
Object.assign(OD.acts, {
  'pl-toggle': async el => { await api(`/plugins/${el.dataset.id}/enabled`, { method: 'PUT', body: { enabled: el.checked } }); OD.toast(el.checked ? 'Enabled — reloading to apply' : 'Disabled — reloading to apply', 'ok'); setTimeout(() => location.reload(), 900); },
  'pl-py': async el => { if (el.checked && !confirm('Python plugins run with full access to this server and its data. Allow them?')) { el.checked = false; return; } await api('/plugins/allow-python', { method: 'PUT', body: { allow: el.checked } }); OD.toast('Saved', 'ok'); },
  'pl-del': el => OD.confirm('Remove this plugin and its files?', async () => { await api('/plugins/' + el.dataset.id, { method: 'DELETE' }); OD.toast('Removed — reloading', 'ok'); setTimeout(() => location.reload(), 800); }, { ok: 'Remove' }),
  'pl-install': async el => { const f = el.files[0]; if (!f) return; if (f.size > 2e6) throw new Error('Plugin archives are limited to 2 MB');
    const await_buf = await f.arrayBuffer(); const b64 = (() => { const u = new Uint8Array(await_buf); let o = ''; for (let i = 0; i < u.length; i += 8192) o += String.fromCharCode.apply(null, u.subarray(i, i + 8192)); return btoa(o); })(); const r = await api('/plugins/install', { method: 'POST', body: { zip_base64: b64 } }); OD.toast(`Installed “${r.id}”. Enable it to use it.`, 'ok'); el.value = ''; reload(); },
});

/* ============================================================ updates (the source repository is fixed and never shown) */
PANES.updates = async p => {
  const s = await api('/settings');
  p.innerHTML = `<div class="grid g2">${card('Updates', `<dl class="kv"><dt>Installed</dt><dd><b>v${esc(s.version)}</b></dd><dt>Install type</dt><dd>${esc(s.mode)}</dd></dl><div class="mt">${btn('Check for updates', 'up-check', { icon: 'refresh', cls: 'primary' })}</div><p class="hint mt">Releases are fetched from the official ITCenteral project and verified (SHA-256) before installing.</p>`)}${card('Release', '<div id="up-out" class="muted">Click “Check for updates”.</div>')}</div>
    <div class="grid g2 mt">${card('Self-service portal', `<p>Allow anyone who can reach this server to submit helpdesk tickets (rate limited, no login). Disabled by default.</p><label class="chk"><input type="checkbox" data-change="portal-toggle" ${s.portal_enabled ? 'checked' : ''}> Enable public ticket submission at <code>/portal</code></label>`)}
    ${card('Security policy', `${field('Require multi-factor authentication for', 'require_mfa', { value: s.require_mfa, opts: [['off', 'Nobody (optional)'], ['admins', 'Administrators'], ['all', 'Everyone']], attrs: 'data-change="mfa-policy"' })}<p class="hint">Users without MFA are asked to set it up at their next sign-in. You must have MFA on your own account first.</p>`)}</div>`;
};
Object.assign(OD.acts, {
  'portal-toggle': async el => { await api('/settings/portal', { method: 'PUT', body: { enabled: el.checked } }); OD.toast('Updated', 'ok'); },
  'mfa-policy': async el => { try { await api('/settings/mfa-policy', { method: 'PUT', body: { mode: el.value } }); OD.toast('Policy saved', 'ok'); } catch (e) { reload(); throw e; } },
  'up-check': async () => {
    const r = await api('/update/check'), o = $('#up-out');
    if (!r.configured) { o.innerHTML = `<div class="banner warn">${icon('alert')}<div>${esc(r.message || 'Update checking is not available.')}</div></div>`; return; }
    o.innerHTML = r.available ? `<div class="banner">${icon('download')}<div>Version <b>${esc(r.latest)}</b> is available (you have ${esc(r.current)}).</div></div><pre class="out" style="max-height:200px">${esc(r.notes || 'No release notes')}</pre><div class="mt gap wrap">${r.mode === 'source' ? btn('Install update & restart', 'up-apply', { icon: 'download', cls: 'primary' }) : r.mode === 'packaged' && r.installer ? `<a class="btn primary" href="${esc(r.installer.url)}" rel="noopener">${icon('download')} Download installer</a>` : ''}${r.mode === 'source' ? btn('Roll back', 'up-rollback') : ''}</div>${r.mode === 'git-checkout' ? '<p class="hint">Git checkout detected — update with <code>git pull</code>.</p>' : ''}${r.mode === 'packaged' ? '<p class="hint">Desktop installs also update themselves automatically.</p>' : ''}`
      : `<div class="banner ok">${icon('check')}<div>You are on the latest version (v${esc(r.current)}).</div></div>${r.mode === 'source' ? btn('Roll back to previous version', 'up-rollback') : ''}`;
  },
  'up-apply': () => OD.confirm('Download, verify (SHA-256) and install the update? The server restarts and the page reloads.', async () => { await api('/update/apply', { method: 'POST' }); waitRestart(); }, { ok: 'Update now', danger: false }),
  'up-rollback': () => OD.confirm('Restore the previous version from backup and restart?', async () => { await api('/update/rollback', { method: 'POST' }); waitRestart(); }, { ok: 'Roll back' }),
});

/* ============================================================ logs */
PANES.logs = async p => {
  p.innerHTML = `<div class="toolbar"><input id="lq" data-live="log-load" placeholder="Filter text, e.g. a reference like a1b2c3" aria-label="Filter log" style="min-width:260px"><select id="ll" data-change="log-load" aria-label="Level"><option value="">All levels</option><option>WARNING</option><option>ERROR</option></select><select id="ln" data-change="log-load" aria-label="Lines"><option>200</option><option selected>400</option><option>1000</option></select><label class="chk" style="margin:0"><input type="checkbox" id="lauto" data-change="log-auto"> Auto-refresh</label><span class="grow"></span>${btn('Refresh', 'log-load', { icon: 'refresh' })}${btn('Download', 'log-dl', { icon: 'download' })}</div><p class="hint" id="lfile" style="margin-bottom:8px"></p><pre class="out" id="logout" style="max-height:65vh">Loading…</pre>`;
  await OD.acts['log-load']();
};
let logT = null;
OD.acts['log-load'] = async () => { clearTimeout(logT); logT = setTimeout(async () => { const out = $('#logout'); if (!out) return; const r = await api(`/logs?lines=${$('#ln').value}&q=${encodeURIComponent($('#lq').value)}&level=${$('#ll').value}`); $('#lfile').textContent = 'File: ' + r.file + ' · when something fails, search for the reference (ref xxxxxx) shown in the error.'; const bottom = out.scrollTop + out.clientHeight >= out.scrollHeight - 30; out.textContent = r.lines.join('\n') || '(no matching lines)'; if (bottom) out.scrollTop = out.scrollHeight; }, 150); };
OD.acts['log-auto'] = el => { clearInterval(LOGT); if (el.checked) LOGT = setInterval(() => OD.acts['log-load'](), 4000); };
OD.acts['log-dl'] = async () => { const r = await api(`/logs?lines=1000&q=${encodeURIComponent($('#lq').value)}&level=${$('#ll').value}`); OD.saveBlob(new Blob([r.lines.join('\n') + '\n'], { type: 'text/plain' }), 'itcenteral.log'); };

/* ============================================================ audit */
let AU = { page: 1, size: 50, q: '', actor: '' }, auT = null;
async function paintAudit() {
  const m = await api(`/audit?page=${AU.page}&size=${AU.size}&q=${encodeURIComponent(AU.q)}&actor=${encodeURIComponent(AU.actor)}`);
  AU.page = m.page;
  const t = $('#au-body'); if (!t) return;
  t.innerHTML = table([{ h: 'Time', cls: 'nowrap', f: r => fmt.date(r.ts) }, { h: 'Actor', f: r => esc(r.actor) }, { h: 'Action', f: r => `<span class="mono">${esc(r.action)}</span>` }, { h: 'Target', f: r => esc(r.target) }, { h: 'Detail', f: r => `<span class="muted">${esc((r.detail || '').slice(0, 140))}</span>` }, { h: 'IP', f: r => `<span class="mono">${esc(r.ip)}</span>` }], m.rows, { empty: 'No matching entries' }) + OD.pager(m, 'au-page');
  const sel = $('#au-actor'); if (sel && sel.options.length <= 1) sel.innerHTML = `<option value="">All people</option>` + m.actors.map(a => `<option ${a === AU.actor ? 'selected' : ''}>${esc(a)}</option>`).join('');
}
PANES.audit = async p => {
  p.innerHTML = `<div class="card"><div class="gap" style="padding:12px 14px;flex-wrap:wrap"><input type="search" id="au-q" data-live="au-search" placeholder="Search actor, action, target, detail or IP…" aria-label="Search the audit log" value="${esc(AU.q)}" style="max-width:380px"><select id="au-actor" data-change="au-actor" aria-label="Filter by person" style="width:auto"><option value="">All people</option></select></div><div id="au-body"><div class="empty">Loading…</div></div></div>`;
  await paintAudit();
};
Object.assign(OD.acts, {
  'au-page': el => { AU.page = +el.dataset.page || 1; paintAudit(); },
  'au-page-size': el => { AU.size = +el.value; AU.page = 1; paintAudit(); },
  'au-search': el => { clearTimeout(auT); auT = setTimeout(() => { AU.q = el.value.trim(); AU.page = 1; paintAudit(); }, 300); },
  'au-actor': el => { AU.actor = el.value; AU.page = 1; paintAudit(); },
});
})();
