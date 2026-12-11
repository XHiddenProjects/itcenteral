/* ITCenteral UI core: API client, helpers, forms + validation, modal/toast, router, hooks, themes.
   No external dependencies (CSP: script-src 'self'). Plugins extend it through window.ITC (see docs/PLUGINS.md). */
(() => {
'use strict';
const OD = window.OD = { routes: {}, acts: {}, me: null, navExtra: [], validators: {}, themes: [], prefs: {}, dirty: null };
const esc = OD.esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const $ = OD.$ = (s, r = document) => r.querySelector(s);
const $$ = OD.$$ = (s, r = document) => [...r.querySelectorAll(s)];

/* ---------- icons ---------- */
const IC = {
  'tb-underline': '<path d="M6 4v7a6 6 0 0 0 12 0V4"/><path d="M4 21h16"/>',
  'tb-strike': '<path d="M4 12h16"/><path d="M16 6.5C15 5 13.7 4.5 12 4.5c-2.5 0-4 1.3-4 3 0 1.4 1 2.3 3 3"/><path d="M8 17.5c1 1.5 2.5 2 4.2 2 2.5 0 4-1.2 4-3 0-.7-.2-1.2-.6-1.7"/>',
  'tb-center': '<path d="M4 6h16M7 12h10M5 18h14"/>',
  'tb-para': '<path d="M13 4v16M17 4v16M13 4H9.500a4.500 4.500 0 0 0 0 9H13"/>',
  dashboard: '<rect x="3" y="3" width="7" height="9"/><rect x="14" y="3" width="7" height="5"/><rect x="14" y="12" width="7" height="9"/><rect x="3" y="16" width="7" height="5"/>',
  monitor: '<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/>',
  phone: '<rect x="6" y="2" width="12" height="20" rx="3"/><path d="M11 18h2"/>',
  shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
  check: '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><path d="M22 4L12 14.01l-3-3"/>',
  lifebuoy: '<circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="4"/><path d="M4.93 4.93l4.24 4.24M14.83 14.83l4.24 4.24M14.83 9.17l4.24-4.24M4.93 19.07l4.24-4.24"/>',
  package: '<path d="M16.5 9.4l-9-5.19M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><path d="M3.27 6.96L12 12.01l8.73-5.05M12 22.08V12"/>',
  globe: '<circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>',
  users: '<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"/>',
  clock: '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.6 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.6a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
  plus: '<path d="M12 5v14M5 12h14"/>', refresh: '<path d="M23 4v6h-6M1 20v-6h6"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/>',
  download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3"/>', upload: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M17 8l-5-5-5 5M12 3v12"/>',
  trash: '<path d="M3 6h18M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6M10 11v6M14 11v6M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/>',
  play: '<polygon points="5 3 19 12 5 21 5 3"/>', terminal: '<path d="M4 17l6-6-6-6M12 19h8"/>',
  moon: '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>', sun: '<circle cx="12" cy="12" r="5"/><path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42"/>',
  logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>',
  alert: '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0zM12 9v4M12 17h.01"/>',
  x: '<path d="M18 6L6 18M6 6l12 12"/>', edit: '<path d="M12 20h9M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/>',
  book: '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20V2H6.5A2.5 2.5 0 0 0 4 4.5v15z"/>', server: '<rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><path d="M6 6h.01M6 18h.01"/>',
  menu: '<path d="M3 6h18M3 12h18M3 18h18"/>', search: '<circle cx="11" cy="11" r="8"/><path d="M21 21l-4.35-4.35"/>',
  lock: '<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>', unlock: '<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/>',
  key: '<circle cx="7.5" cy="15.5" r="4.5"/><path d="M10.7 12.3L21 2M16 7l3 3"/>', file: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h5"/>',
  folder: '<path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/>',
  chevron: '<path d="M9 18l6-6-6-6"/>', down: '<path d="M6 9l6 6 6-6"/>', up: '<path d="M18 15l-6-6-6 6"/>',
  copy: '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  plug: '<path d="M12 22v-5M9 8V2M15 8V2M18 8v5a6 6 0 0 1-12 0V8z"/>', palette: '<circle cx="13.5" cy="6.5" r="1.5"/><circle cx="17.5" cy="10.5" r="1.5"/><circle cx="8.5" cy="7.5" r="1.5"/><circle cx="6.5" cy="12.5" r="1.5"/><path d="M12 2a10 10 0 1 0 0 20c1.1 0 2-.9 2-2 0-.5-.2-1-.5-1.3-.3-.3-.5-.8-.5-1.2 0-1.1.9-2 2-2h2.3A5.9 5.9 0 0 0 23 11.5C23 6.3 18 2 12 2z"/>',
  activity: '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>', list: '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
  save: '<path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><path d="M17 21v-8H7v8M7 3v5h8"/>', eye: '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>',
  history: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5M12 7v5l4 2"/>', link: '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>',
  code: '<path d="M16 18l6-6-6-6M8 6l-6 6 6 6"/>', quote: '<path d="M3 21c3 0 7-1 7-8V5c0-1.25-.76-2-2-2H4c-1.25 0-2 .75-2 2v6c0 1.25.75 2 2 2h4M15 21c3 0 7-1 7-8V5c0-1.25-.76-2-2-2h-4c-1.25 0-2 .75-2 2v6c0 1.25.75 2 2 2h4"/>',
  bold: '<path d="M6 4h8a4 4 0 0 1 0 8H6zM6 12h9a4 4 0 0 1 0 8H6z"/>', italic: '<path d="M19 4h-9M14 20H5M15 4L9 20"/>', image: '<rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><path d="M21 15l-5-5L5 21"/>',
  grid: '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18M3 15h18M9 3v18M15 3v18"/>', share: '<circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><path d="M8.6 13.5l6.8 4M15.4 6.5l-6.8 4"/>',
  mail: '<path d="M4 4h16a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z"/><path d="M22 6l-10 7L2 6"/>', zap: '<path d="M13 2L3 14h9l-1 8 10-12h-9z"/>',
};
OD.icon = n => `<svg class="i" viewBox="0 0 24 24" aria-hidden="true">${IC[n] || ''}</svg>`;
OD.addIcon = (name, paths) => { IC[name] = paths; };

/* ---------- formatting ---------- */
OD.fmt = {
  date: t => t ? new Date(t * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '—',
  ago: t => { if (!t) return 'never'; const s = Math.max(0, Date.now() / 1000 - t); if (s < 60) return 'just now'; if (s < 3600) return Math.floor(s / 60) + 'm ago'; if (s < 86400) return Math.floor(s / 3600) + 'h ago'; return Math.floor(s / 86400) + 'd ago'; },
  uptime: s => { if (s == null) return '—'; const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600); return d ? `${d}d ${h}h` : `${h}h ${Math.floor(s % 3600 / 60)}m`; },
  mb: m => m ? (m >= 1024 ? (m / 1024).toFixed(m % 1024 ? 1 : 0) + ' GB' : m + ' MB') : '—',
};
OD.badge = (txt, cls) => `<span class="badge ${esc(cls || String(txt).toLowerCase().replace(/\s+/g, '_'))}">${esc(txt)}</span>`;
OD.osLabel = f => ({ windows: 'Windows', linux: 'Linux', macos: 'macOS', android: 'Android', ios: 'iOS' }[f] || f);
const RANK = { viewer: 1, technician: 2, admin: 3 };
OD.can = role => (OD.me?.level || RANK[OD.me?.role] || 0) >= RANK[role];  // coarse show/hide; the server decides each request
OD.has = priv => !!OD.me && (OD.me.privs || []).includes(priv);

/* ---------- API ---------- */
let token = null;
try { token = sessionStorage.getItem('od_token'); } catch (e) { /* storage blocked */ }
OD.token = () => token;
OD.setToken = t => { token = t; try { t ? sessionStorage.setItem('od_token', t) : sessionStorage.removeItem('od_token'); } catch (e) { /* ignore */ } };
OD.hasToken = () => !!token;
const docUnlock = {}; // per-browser-session unlock tokens for protected docs: {"space:3": token}
OD.docUnlock = docUnlock;
function parseErr(d, status) {
  const fields = {};
  let msg = 'Request failed';
  if (d && typeof d === 'object' && Array.isArray(d.detail)) {
    msg = d.detail.map(x => { const loc = (x.loc || []).filter(p => p !== 'body'); if (loc.length) fields[loc[loc.length - 1]] = x.msg; return `${loc.join('.')}: ${x.msg}`; }).join('; ');
  } else if (d && typeof d.detail === 'string') msg = d.detail;
  else if (typeof d === 'string' && d) msg = d.slice(0, 300);
  else if (status) msg = `Request failed (HTTP ${status})`;
  return { msg, fields };
}
OD.api = async (path, { method = 'GET', body, headers: extra } = {}) => {
  const headers = { ...(extra || {}) };
  if (token) headers.Authorization = 'Bearer ' + token;
  if (path.startsWith('/docs/')) { const t = Object.values(docUnlock).filter(x => x.expires * 1000 > Date.now()).map(x => x.token); if (t.length) headers['X-Doc-Unlock'] = t.join(','); }
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let r;
  try { r = await fetch('/api' + path, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined }); }
  catch (e) { throw new Error('Cannot reach the server. Check that ITCenteral is running and your network is up.'); }
  const ct = r.headers.get('content-type') || '';
  const data = ct.includes('json') ? await r.json().catch(() => null) : await r.text().catch(() => '');
  if (r.status === 401 && token && !path.startsWith('/auth/login')) { OD.setToken(null); OD.onLogout && OD.onLogout(); throw new Error('Session expired — please sign in again'); }
  if ([502, 503, 504].includes(r.status) && !ct.includes('json')) throw Object.assign(new Error('The server did not answer in time (HTTP ' + r.status + '). If ITCenteral runs behind a reverse proxy, raise its timeout (proxy_read_timeout 600s for nginx) for long jobs such as scripts and updates.'), { status: r.status });
  if (!r.ok) { const { msg, fields } = parseErr(data, r.status); const e = new Error(msg); e.status = r.status; e.fields = fields; throw e; }
  return data;
};
/* the one address links and commands should use (set under Settings, Server; otherwise this server's own IP and port) */
let baseP = null;
OD.base = () => baseP || (baseP = OD.api('/server/base').then(r => r.base).catch(() => { baseP = null; return location.origin; }));
OD.resetBase = () => { baseP = null; };
OD.download = async (path, name) => {
  const r = await fetch('/api' + path, { headers: { Authorization: 'Bearer ' + token } });
  if (!r.ok) return OD.toast('Download failed', 'err');
  OD.saveBlob(await r.blob(), name);
};
OD.saveBlob = (blob, name) => {
  const url = URL.createObjectURL(blob);
  const a = Object.assign(document.createElement('a'), { href: url, download: name });
  document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 5000);
};
// Upload a File as the raw request body (streams; reports progress). Resolves with the server's JSON.
OD.upload = (file, onProgress, path = '/packages/upload') => new Promise((resolve, reject) => {
  const x = new XMLHttpRequest();
  x.open('POST', '/api' + path + '?filename=' + encodeURIComponent(file.name));
  if (token) x.setRequestHeader('Authorization', 'Bearer ' + token);
  x.setRequestHeader('Content-Type', 'application/octet-stream');
  x.upload.onprogress = e => { if (e.lengthComputable && onProgress) onProgress(Math.round(100 * e.loaded / e.total)); };
  x.onerror = () => reject(new Error('Upload failed — the connection was interrupted'));
  x.onload = () => { let d = null; try { d = JSON.parse(x.responseText); } catch (e) { /* not json */ } if (x.status >= 200 && x.status < 300) resolve(d); else reject(new Error(x.status === 413 ? 'The file is larger than the server allows' : parseErr(d, x.status).msg)); };
  x.send(file);
});
/* copy to clipboard: async API on secure pages, execCommand fallback on plain http (LAN installs), never throws */
OD.copyRaw = async text => {
  text = String(text == null ? '' : text);
  try { if (navigator.clipboard && window.isSecureContext) { await navigator.clipboard.writeText(text); return true; } } catch (e) { /* fall through */ }
  const t = document.createElement('textarea'); t.value = text; t.setAttribute('readonly', ''); t.style.cssText = 'position:fixed;top:0;left:0;opacity:0';
  const prev = document.activeElement; document.body.appendChild(t); t.select(); t.setSelectionRange(0, text.length);
  let ok = false; try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
  t.remove(); try { prev && prev.focus && prev.focus(); } catch (e) { /* ignore */ }
  return ok;
};
OD.copy = async (text, msg) => { const ok = await OD.copyRaw(text); OD.toast(ok ? (msg || 'Copied') : 'Copy failed — select the text and copy it manually', ok ? 'ok' : 'err'); return ok; };

/* ---------- toast / modal ---------- */
OD.toast = (msg, kind = '') => {
  const host = $('#toasts'); if (!host) return;
  const t = Object.assign(document.createElement('div'), { className: 'toast ' + kind, textContent: msg });
  t.setAttribute('role', kind === 'err' ? 'alert' : 'status');
  host.appendChild(t);
  setTimeout(() => t.remove(), kind === 'err' ? 10000 : 4200);
};
OD.guard = fn => async (...a) => { try { return await fn(...a); } catch (e) { OD.toast(e.message || String(e), 'err'); } };

OD.modal = ({ title, body, wide, ok = 'Save', cancel = 'Cancel', onOk, footer = true, danger = false, validate = true }) => {
  const host = $('#modal-host');
  const last = host.lastElementChild;   // the same dialog asked for twice within a moment (double click, a repeated listener): show the one that is open
  if (last && last._sig === title + '|' + body.length && Date.now() - last._t < 1500) return last._handle;
  const ov = document.createElement('div');
  ov._sig = title + '|' + body.length; ov._t = Date.now();
  ov.className = 'overlay';
  const tid = 'mt' + Math.random().toString(36).slice(2, 7);
  ov.innerHTML = `<div class="modal ${wide ? 'wide' : ''}" role="dialog" aria-modal="true" aria-labelledby="${tid}"><div class="hd"><h2 id="${tid}">${esc(title)}</h2><button class="btn ghost sm" data-close aria-label="Close">${OD.icon('x')}</button></div>
    <div class="bd">${body}</div>${footer ? `<div class="ft"><button class="btn" data-close>${esc(cancel)}</button>${onOk ? `<button class="btn ${danger ? 'danger' : 'primary'}" data-ok>${esc(ok)}</button>` : ''}</div>` : ''}</div>`;
  const prevFocus = document.activeElement;
  const close = () => { ov.remove(); document.removeEventListener('keydown', onKey); try { prevFocus && prevFocus.focus && prevFocus.focus(); } catch (e) { /* ignore */ } };
  const onKey = e => {
    if (e.key === 'Escape' && ov === host.lastElementChild) close();
    if (e.key === 'Tab' && ov === host.lastElementChild) { // keep focus inside the dialog
      const f = $$('button:not([disabled]),input:not([disabled]):not([type=hidden]),select,textarea,a[href],[tabindex]:not([tabindex="-1"])', ov).filter(x => x.offsetParent);
      if (!f.length) return; const first = f[0], last = f[f.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); } else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }
  };
  document.addEventListener('keydown', onKey);
  ov.addEventListener('mousedown', e => { if (e.target === ov) close(); });
  ov.addEventListener('click', e => { if (e.target.closest('[data-close]')) close(); });
  const okb = $('[data-ok]', ov);
  if (okb) okb.addEventListener('click', async () => {
    if (validate && !OD.validate(ov)) { OD.toast('Please fix the highlighted fields', 'err'); return; }
    okb.disabled = true;
    const old = Array.from(okb.childNodes); const sp = document.createElement('span'); sp.className = 'spin'; okb.replaceChildren(sp);
    try { const r = await onOk(ov, close); if (r !== false) close(); }
    catch (e) { if (e.fields && OD.showFieldErrors(ov, e.fields)) OD.toast(e.message, 'err'); else OD.toast(e.message || String(e), 'err'); }
    finally { okb.disabled = false; okb.replaceChildren(...old); }
  });
  host.appendChild(ov);
  const first = $('input:not([type=hidden]),select,textarea', ov) || $('[data-ok]', ov); if (first) first.focus();
  return (ov._handle = { el: ov, close });
};
OD.confirm = (msg, onYes, { ok = 'Confirm', danger = true, title = 'Please confirm' } = {}) =>
  OD.modal({ title, body: `<p class="pre-wrap">${esc(msg)}</p>`, ok, danger, validate: false, onOk: async () => { await onYes(); } });
OD.closeModals = () => $$('.overlay').forEach(o => o.remove());

OD.formData = root => {
  const o = {};
  $$('[name]', root).forEach(el => {
    if (el.type === 'checkbox') o[el.name] = el.checked;
    else if (el.type === 'radio') { if (el.checked) o[el.name] = el.value; }
    else o[el.name] = el.value;
  });
  return o;
};

/* ---------- validation ----------
   field(..., { v: 'required,email,min:12' }) puts rules on the input; OD.validate(root) checks them all.
   Add your own with OD.validators.name = (value, arg, allValues) => true | 'error message'. */
/* keep in step with backend/app/validate.py and portal.js */
OD.isEmail = v => v.length <= 254 && v === v.trim() && /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}$/.test(v) && v.split('@')[0].length <= 64;
const V = OD.validators;
Object.assign(V, {
  required: v => String(v).trim() !== '' || 'This field is required',
  min: (v, a) => !v || String(v).length >= +a || `At least ${a} characters`,
  max: (v, a) => !v || String(v).length <= +a || `At most ${a} characters`,
  email: v => !v || OD.isEmail(v) || 'Enter a valid email address, for example name@company.com',
  int: v => !v || /^-?\d+$/.test(v) || 'Enter a whole number',
  port: v => !v || (/^\d+$/.test(v) && +v >= 1 && +v <= 65535) || 'Port must be 1–65535',
  range: (v, a) => { if (!v) return true; const [lo, hi] = a.split('-').map(Number); return (+v >= lo && +v <= hi) || `Enter a number between ${lo} and ${hi}`; },
  host: v => !v || /^(\d{1,3}(\.\d{1,3}){3}|[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*|[0-9a-fA-F:]+)$/.test(v.trim()) || 'Enter an IP address or host name (no http:// or path)',
  cidr: v => !v || /^(\d{1,3}\.){3}\d{1,3}\/([0-9]|[12]\d|3[0-2])$/.test(v.trim()) || 'Use CIDR notation such as 192.168.1.0/24',
  url: v => { if (!v) return true; try { const u = new URL(v); return ['http:', 'https:'].includes(u.protocol) || 'Must start with http:// or https://'; } catch (e) { return 'Enter a full URL'; } },
  https: v => !v || /^https:\/\//i.test(v) || 'Must start with https://',
  sha256: v => !v || /^[A-Fa-f0-9]{64}$/.test(v.trim()) || 'SHA-256 is 64 hexadecimal characters',
  username: v => !v || /^[A-Za-z0-9._@\-]{2,64}$/.test(v) || 'Use 2–64 letters, digits, dot, dash, underscore or @',
  docslug: v => !v || (/^[a-z0-9](?:[a-z0-9-]{0,58}[a-z0-9])$/.test(v) && !v.includes('--') && /[a-z]/.test(v)) || 'Use 2–60 lowercase letters, digits and single hyphens, with at least one letter',
  slug: v => !v || /^[a-z0-9\-]{2,30}$/.test(v) || 'Use 2–30 lowercase letters, digits or dashes',
  mac: v => !v || /^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$/.test(v.trim()) || 'Use the form aa:bb:cc:dd:ee:ff',
  regex: (v, a) => !v || new RegExp(a).test(v) || 'Invalid format',
  args: v => !v || /^[A-Za-z0-9 \/_.=\-:\\"]{0,200}$/.test(v) || 'Only letters, digits, space and / _ . = - : \\ " are allowed',
  same: (v, a, all) => v === all[a] || 'Does not match',
  otp: v => /^(\d{6}|[A-Za-z0-9\-]{8,12})$/.test(String(v).replace(/\s/g, '')) || 'Enter the 6-digit code (or a backup code)',
  notself: (v, a, all) => !v || v !== all[a] || 'Must be different',
});
function checkField(el, all) {
  const rules = (el.dataset.v || '').split(',').map(s => s.trim()).filter(Boolean);
  if (el.type === 'checkbox' || el.disabled) return true;
  for (const r of rules) {
    const [name, ...rest] = r.split(':'); const fn = V[name]; if (!fn) continue;
    const res = fn(el.value, rest.join(':'), all);
    if (res !== true) return el.dataset.vmsg && name === 'required' ? el.dataset.vmsg : res;
  }
  return true;
}
const mark = (el, msg) => {
  const lab = el.closest('label.f') || el.parentElement; if (!lab) return;
  lab.classList.toggle('invalid', msg !== true);
  let e = lab.querySelector(':scope > .field-err');
  if (msg === true) { if (e) e.remove(); el.removeAttribute('aria-invalid'); return; }
  if (!e) { e = document.createElement('div'); e.className = 'field-err'; e.setAttribute('role', 'alert'); lab.appendChild(e); }
  e.textContent = msg; el.setAttribute('aria-invalid', 'true');
};
OD.validate = root => {
  const all = OD.formData(root); let bad = null;
  $$('[data-v]', root).forEach(el => { const r = checkField(el, all); mark(el, r); if (r !== true && !bad) bad = el; });
  if (bad) bad.focus();
  return !bad;
};
OD.showFieldErrors = (root, fields) => {
  let any = false;
  Object.entries(fields).forEach(([k, m]) => { const el = $(`[name="${CSS.escape(k)}"]`, root); if (el) { mark(el, m); any = true; } });
  return any;
};
document.addEventListener('focusout', e => { const el = e.target; if (el.dataset && el.dataset.v) { const root = el.closest('.modal,form,#view') || document; mark(el, checkField(el, OD.formData(root))); } });
document.addEventListener('input', e => { const el = e.target; if (el.dataset && el.dataset.v && el.closest('label.f.invalid')) mark(el, checkField(el, OD.formData(el.closest('.modal,form,#view') || document))); });

/* ---------- people autofill (assignee / requester) ---------- */
let peopleTimer = null;
function ensureList(id) { let dl = document.getElementById(id); if (!dl) { dl = document.createElement('datalist'); dl.id = id; document.body.appendChild(dl); } return dl; }
const fillPeople = async q => {
  try { const rows = await OD.api('/people?q=' + encodeURIComponent(q || '')); ensureList('dl-people').innerHTML = rows.map(p => `<option value="${esc(p.value)}">${esc(p.label || p.kind)}</option>`).join(''); } catch (e) { /* autofill is optional */ }
};
document.addEventListener('focusin', e => { if (e.target.dataset && e.target.dataset.people != null) fillPeople(e.target.value); });
document.addEventListener('input', e => { if (e.target.dataset && e.target.dataset.people != null) { clearTimeout(peopleTimer); peopleTimer = setTimeout(() => fillPeople(e.target.value), 200); } });

OD.field = (label, name, { type = 'text', value = '', ph = '', opts, req, hint, rows, v, people, attrs = '', msg } = {}) => {
  const rules = [req ? 'required' : '', v || ''].filter(Boolean).join(',');
  const vattr = rules ? `data-v="${esc(rules)}"${msg ? ` data-vmsg="${esc(msg)}"` : ''}` : '';
  let ctl;
  if (opts) ctl = `<select name="${name}" ${vattr} ${attrs}>${opts.map(o => { const [val, l] = Array.isArray(o) ? o : [o, o]; return `<option value="${esc(val)}" ${String(val) === String(value) ? 'selected' : ''}>${esc(l)}</option>`; }).join('')}</select>`;
  else if (type === 'textarea') ctl = `<textarea name="${name}" rows="${rows || 4}" placeholder="${esc(ph)}" ${vattr} ${attrs}>${esc(value)}</textarea>`;
  else if (type === 'checkbox') return `<label class="chk"><input type="checkbox" name="${name}" ${value ? 'checked' : ''} ${attrs}> <span>${esc(label)}</span></label>`;
  else ctl = `<input name="${name}" type="${type}" value="${esc(value)}" placeholder="${esc(ph)}" ${vattr} ${people ? 'data-people list="dl-people"' : ''} ${type === 'password' ? 'autocomplete="new-password"' : 'autocomplete="off"'} ${attrs}>`;
  return `<label class="f"><span>${esc(label)}${req ? ' <b class="req" aria-hidden="true">*</b>' : ''}</span>${ctl}${hint ? `<div class="hint">${esc(hint)}</div>` : ''}</label>`;
};

/* ---------- select-all groups (master toggles items; master reflects items incl. indeterminate) ---------- */
OD.syncMaster = root => {
  $$('input[data-all]', root || document).forEach(m => {
    const scope = m.closest('.modal,#view') || document;
    const items = $$(`input[data-item="${m.dataset.all}"]:not(:disabled)`, scope), n = items.filter(i => i.checked).length;
    m.checked = items.length > 0 && n === items.length; m.indeterminate = n > 0 && n < items.length; m.disabled = !items.length;
  });
};
document.addEventListener('change', e => {
  const t = e.target; if (!(t instanceof HTMLInputElement)) return;
  const scope = t.closest('.modal,#view') || document;
  if (t.dataset.all) { $$(`input[data-item="${t.dataset.all}"]:not(:disabled)`, scope).forEach(i => { i.checked = t.checked; }); t.indeterminate = false; }
  if (t.dataset.item || t.dataset.all) OD.syncMaster(scope);
});

/* ---------- tables / cards ---------- */
OD.table = (cols, rows, { empty = 'Nothing here yet', rowAttr } = {}) => {
  if (!rows.length) return `<div class="empty">${esc(empty)}</div>`;
  return `<div class="tw"><table><thead><tr>${cols.map(c => `<th class="${c.cls || ''}" ${c.w ? `style="width:${c.w}"` : ''}>${c.hh != null ? c.hh : esc(c.h)}</th>`).join('')}</tr></thead><tbody>${
    rows.map(r => `<tr ${rowAttr ? rowAttr(r) + ' class="click"' : ''}>${cols.map(c => `<td class="${c.cls || ''}">${c.f(r)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
};
OD.card = (title, body, { actions = '', flush = false } = {}) =>
  `<section class="card"><div class="hd"><h2>${esc(title)}</h2><span class="grow"></span>${actions}</div><div class="bd ${flush ? 'flush' : ''}">${body}</div></section>`;
OD.btn = (label, act, { id, icon, cls = '', extra = '' } = {}) =>
  `<button class="btn ${cls}" data-act="${act}" ${id != null ? `data-id="${esc(id)}"` : ''} ${extra}>${icon ? OD.icon(icon) : ''}${label ? esc(label) : ''}</button>`;
OD.tabs = (items, active, act = 'tab') =>
  `<div class="tabs" role="tablist">${items.map(([k, l]) => `<button role="tab" aria-selected="${k === active}" class="${k === active ? 'active' : ''}" data-act="${act}" data-id="${k}">${esc(l)}</button>`).join('')}</div>`;

/* ---------- background task viewer: failures are explained, not hidden ---------- */
OD.watchTask = (taskId, title = 'Task') => new Promise(resolve => {
  const m = OD.modal({ title, wide: true, footer: false, body: `<div class="gap" style="margin-bottom:10px"><span id="ts"></span></div><div id="tfail"></div><pre class="out" id="tl">Queued…</pre><p class="hint">Full task logs are kept under Jobs &amp; tasks, and server-side details in Settings → Logs (administrators).</p>` });
  let stop = false;
  const tick = async () => {
    if (stop || !document.body.contains(m.el)) return resolve();
    try {
      const t = await OD.api('/tasks/' + taskId);
      $('#ts', m.el).innerHTML = OD.badge(t.status) + (['queued', 'running'].includes(t.status) ? ' <span class="spin"></span>' : '');
      const pre = $('#tl', m.el); pre.textContent = t.log || '(no output yet)'; pre.scrollTop = pre.scrollHeight;
      if (t.status === 'failed') {
        const lines = (t.log || '').split('\n').filter(l => /\b(E-[A-Z]+|error|failed|timed out|refused|denied)\b/i.test(l));
        $('#tfail', m.el).innerHTML = `<div class="banner err">${OD.icon('alert')}<div><b>This task failed.</b> ${lines.length ? 'Reason: ' + esc(lines[lines.length - 1].replace(/^\[[^\]]*\]\s*/, '')) : 'See the log below.'}</div></div>`;
      }
      if (['done', 'failed'].includes(t.status)) { stop = true; return resolve(t); }
    } catch (e) { stop = true; return resolve(); }
    setTimeout(tick, 1500);
  };
  tick();
});

/* ---------- delegated actions ---------- */
document.addEventListener('click', e => {
  const link = e.target.closest('a[href^="/"]');
  if (link && !e.defaultPrevented && !e.ctrlKey && !e.metaKey && !e.shiftKey && e.button === 0 && !link.target && !link.hasAttribute('download')) {
    const p = link.getAttribute('href');
    if (!/^\/(api|plugin-assets|portal)(\/|$)/.test(p) && !/\.[a-z0-9]{2,5}($|\?)/i.test(p) && OD.me) { e.preventDefault(); OD.go(p); return; }
  }
  const el = e.target.closest('[data-act]');
  if (!el) return;
  const stop = e.target.closest('[data-stop]');
  if (stop && stop !== el && el.contains(stop)) return;
  const fn = OD.acts[el.dataset.act];
  if (fn) { e.preventDefault(); OD.guard(fn)(el, e); }
});
document.addEventListener('input', e => { const el = e.target.closest('[data-live]'); if (el && OD.acts[el.dataset.live]) OD.acts[el.dataset.live](el, e); });
document.addEventListener('change', e => { const el = e.target.closest('[data-change]'); if (el && OD.acts[el.dataset.change]) OD.guard(OD.acts[el.dataset.change])(el, e); });
window.addEventListener('beforeunload', e => { if (OD.dirty) { e.preventDefault(); e.returnValue = ''; } });

/* ---------- router (History API; clean URLs like /devices/12) ---------- */
const norm = p => { p = String(p || '/'); if (p.startsWith('#')) p = p.slice(1); if (!p.startsWith('/')) p = '/' + p; return p; };
OD.go = p => {
  p = norm(p);
  if (OD.dirty && !window.confirm('You have unsaved changes. Leave this page and discard them?')) return;
  OD.dirty = null;
  if (location.pathname + location.search === p) OD.render(); else { history.pushState({}, '', p); OD.render(); }
};
OD.path = () => location.pathname.replace(/^\/+|\/+$/g, '').split('/').filter(Boolean).map(decodeURIComponent);
OD.render = async () => {
  const view = $('#view'); if (!view) return;
  const [name = 'dashboard', ...args] = OD.path();
  const route = OD.routes[name];
  if (!route) { history.replaceState({}, '', '/'); return OD.render(); }
  OD.$$('.nav a').forEach(a => { const on = a.dataset.route === (route.nav || name); a.classList.toggle('active', on); if (on) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); });
  $('#page-title').textContent = route.title || '';
  $('#page-crumb').textContent = route.crumb || 'ITCenteral';
  document.title = (route.title ? route.title + ' · ' : '') + 'ITCenteral';
  OD.current = route; OD.currentArgs = args;
  const my = OD.renderId = (OD.renderId || 0) + 1;
  view.innerHTML = '<div class="empty"><span class="spin"></span></div>';
  try { await route.render(view, args); if (my === OD.renderId) { OD.hooks.emit('route', { name, args }); view.focus && view.setAttribute('tabindex', '-1'); } }
  catch (e) { if (my === OD.renderId) view.innerHTML = `<div class="banner warn">${OD.icon('alert')}<div>${esc(e.message)}</div></div>`; }
  $('.shell')?.classList.remove('open');
};
window.addEventListener('popstate', () => { if (OD.dirty && !window.confirm('You have unsaved changes. Leave this page and discard them?')) { history.pushState({}, '', OD.lastPath); return; } OD.dirty = null; OD.render(); });
OD.lastPath = location.pathname;
const _push = history.pushState.bind(history); history.pushState = (...a) => { _push(...a); OD.lastPath = location.pathname; };

/* ---------- hook bus (frontend) ---------- */
const H = {};
OD.hooks = {
  on: (ev, fn) => { (H[ev] = H[ev] || []).push(fn); return () => { H[ev] = (H[ev] || []).filter(f => f !== fn); }; },
  emit: (ev, data) => { [...(H[ev] || []), ...(H['*'] || [])].forEach(fn => { try { fn(data, ev); } catch (e) { console.warn('hook failed', ev, e); } }); },
};

/* ---------- live events: the server pushes nothing; we poll a cheap endpoint ---------- */
let lastEv = null, liveTimer = null, refreshT = null;
const NOTE = { 'device.discovered': 'New device found', 'device.online': 'Device online', 'device.offline': 'Device offline', 'scan.failed': 'Scan failed', 'finding.critical': 'Critical finding', 'compliance.changed': 'Compliance changed' };
const REFRESH = /^(device|scan|finding|compliance|ticket|deployment|task)\./;
async function pollEvents() {
  clearTimeout(liveTimer);
  if (!token || !OD.me) return;
  if (!document.hidden) {
    try {
      const r = await OD.api('/events?since=' + (lastEv ?? 0));
      const first = lastEv === null; lastEv = r.last; OD.setLive(true);
      if (!first) {
        let refresh = false;
        r.events.forEach(ev => {
          OD.hooks.emit(ev.event, ev.data || {}); OD.hooks.emit('event', ev);
          if (NOTE[ev.event]) OD.toast(`${NOTE[ev.event]}: ${(ev.data || {}).name || (ev.data || {}).hostname || (ev.data || {}).address || (ev.data || {}).title || ''}`.trim().replace(/:$/, ''), /fail|offline|critical/.test(ev.event) ? 'err' : 'ok');
          if (REFRESH.test(ev.event)) refresh = true;
        });
        if (refresh) { clearTimeout(refreshT); refreshT = setTimeout(() => OD.liveRefresh(), 600); }
      }
    } catch (e) { OD.setLive(false); }
  }
  liveTimer = setTimeout(pollEvents, 5000);
}
OD.startLive = () => { lastEv = null; pollEvents(); };
OD.stopLive = () => { clearTimeout(liveTimer); lastEv = null; };
OD.setLive = on => { const el = $('#live'); if (el) { el.classList.toggle('off', !on); el.lastChild.textContent = on ? 'Live' : 'Offline'; } };
OD.liveRefresh = async () => { // refresh the open page without disturbing someone who is typing or has a dialog open
  const r = OD.current; if (!r || !r.live || $('.overlay') || OD.dirty) return;
  const a = document.activeElement; if (a && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName) && a.closest('#view') && a.type !== 'checkbox') return;
  try { await r.live($('#view'), OD.currentArgs); } catch (e) { /* next event retries */ }
};

/* ---------- themes & preferences ---------- */
OD.BUILTIN_THEMES = [['light', 'Light', false], ['dark', 'Dark', true], ['midnight', 'Midnight', true], ['contrast', 'High contrast', true]];
const lum = hex => { const c = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255).map(v => v <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4); return .2126 * c[0] + .7152 * c[1] + .0722 * c[2]; };
const mix = (hex, to, t) => '#' + [1, 3, 5].map(i => Math.round(parseInt(hex.slice(i, i + 2), 16) * (1 - t) + to * t).toString(16).padStart(2, '0')).join('');
OD.applyPrefs = (p = OD.prefs) => {
  OD.prefs = p; const root = document.documentElement;
  let t = p.theme || 'system';
  const sysDark = matchMedia('(prefers-color-scheme: dark)').matches;
  if (t === 'system') t = sysDark ? 'dark' : 'light';
  const fam = OD.themes.filter(x => x.family === t); // a theme family (Theme swapper) resolves to its light or dark version
  if (fam.length) { const mode = p.mode === 'light' || p.mode === 'dark' ? p.mode : (sysDark ? 'dark' : 'light'); t = (fam.find(x => x.mode === mode) || fam[0]).id; }
  if (!OD.BUILTIN_THEMES.some(x => x[0] === t) && !OD.themes.some(x => x.id === t)) t = 'light';
  root.dataset.theme = t;
  root.dataset.density = p.density || 'comfortable'; root.dataset.font = p.font || 'normal';
  ['--brand', '--brand-d', '--on-brand'].forEach(k => root.style.removeProperty(k));
  if (p.accent && /^#[0-9a-f]{6}$/i.test(p.accent)) { // accent keeps the text on it readable: pick black/white by luminance
    const dark = getComputedStyle(root).colorScheme.includes('dark'); let a = p.accent;
    if (!dark && lum(a) > .35) a = mix(a, 0, .45); if (dark && lum(a) < .18) a = mix(a, 255, .45);
    root.style.setProperty('--brand', a); root.style.setProperty('--brand-d', dark ? mix(a, 255, .12) : mix(a, 0, .15)); root.style.setProperty('--on-brand', lum(a) > .3 ? '#0b1020' : '#fff');
  }
  $('.shell')?.classList.toggle('collapsed', p.sidebar === 'collapsed');
  OD.syncThemeButton();
  try { localStorage.setItem('od_prefs', JSON.stringify(p)); } catch (e) { /* ignore */ }
};
/* The header button shows the theme you would switch TO: a sun while the screen is dark, a moon while it is light. */
/* Pager bar: OD.pager({ page, pages, total, size }, 'act-name'). Buttons call OD.acts[act](el) with data-page. */
OD.pager = (m, act, sizes = [25, 50, 100, 200]) => {
  const first = m.total ? (m.page - 1) * m.size + 1 : 0, last = Math.min(m.total, m.page * m.size);
  const win = []; for (let i = Math.max(1, m.page - 2); i <= Math.min(m.pages, m.page + 2); i++) win.push(i);
  const b = (label, pg, { dis, cur, aria } = {}) => `<button type="button" class="btn sm ${cur ? 'primary' : ''}" data-act="${act}" data-page="${pg}" ${dis ? 'disabled' : ''} ${cur ? 'aria-current="page"' : ''} aria-label="${aria || 'Page ' + label}">${label}</button>`;
  return `<nav class="pager" aria-label="Pagination"><span class="muted">${m.total ? `${first.toLocaleString()}–${last.toLocaleString()} of ${m.total.toLocaleString()}` : 'No entries'}</span><span class="grow"></span>
    <label class="muted">Per page <select data-change="${act}-size" aria-label="Rows per page" style="width:auto;padding:3px 8px">${sizes.map(n => `<option ${n === m.size ? 'selected' : ''}>${n}</option>`).join('')}</select></label>
    ${b('«', 1, { dis: m.page <= 1, aria: 'First page' })}${b('‹', m.page - 1, { dis: m.page <= 1, aria: 'Previous page' })}${win[0] > 1 ? '<span class="muted">…</span>' : ''}${win.map(i => b(i, i, { cur: i === m.page })).join('')}${win[win.length - 1] < m.pages ? '<span class="muted">…</span>' : ''}${b('›', m.page + 1, { dis: m.page >= m.pages, aria: 'Next page' })}${b('»', m.pages, { dis: m.page >= m.pages, aria: 'Last page' })}</nav>`;
};
OD.syncThemeButton = () => {
  const b = $('[data-act=theme]'); if (!b) return;
  const dark = getComputedStyle(document.documentElement).colorScheme.includes('dark');
  b.innerHTML = OD.icon(dark ? 'sun' : 'moon'); b.title = dark ? 'Switch to light theme' : 'Switch to dark theme'; b.setAttribute('aria-label', b.title);
};
matchMedia('(prefers-color-scheme: dark)').addEventListener?.('change', () => { if ((OD.prefs.theme || 'system') === 'system') OD.applyPrefs(); });
OD.savePrefs = async patch => { const p = { ...OD.prefs, ...patch }; OD.applyPrefs(p); if (token) await OD.api('/auth/prefs', { method: 'PUT', body: p }).catch(() => {}); };
try { OD.prefs = JSON.parse(localStorage.getItem('od_prefs') || '{}') || {}; } catch (e) { OD.prefs = {}; }
OD.applyPrefs();
matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => { if ((OD.prefs.theme || 'system') === 'system') OD.applyPrefs(); });
OD.themeList = () => [...OD.BUILTIN_THEMES.map(([id, name, dark]) => ({ id, name, dark })), ...OD.themes.filter(x => !x.family)];
/* theme families from plugins: [{ id, name }] */
OD.themeFamilies = () => { const seen = new Map(); OD.themes.forEach(x => { if (x.family && !seen.has(x.family)) seen.set(x.family, { id: x.family, name: x.name }); }); return [...seen.values()]; };

/* ---------- plugin API (window.ITC) ---------- */
window.ITC = Object.freeze({
  version: 1, highlight: el => (OD.md ? OD.md.highlight(el) : Promise.resolve()), save: (name, text) => OD.saveBlob(new Blob([text], { type: 'text/plain' }), name), t: s => OD.t(s), lang: () => (OD.i18n && OD.i18n.code) || 'en',
  hooks: OD.hooks, api: (p, o) => OD.api(p, o), base: () => OD.base(), toast: OD.toast, esc, icon: OD.icon, addIcon: OD.addIcon,
  modal: OD.modal, confirm: OD.confirm, field: OD.field, table: OD.table, card: OD.card, badge: OD.badge, can: OD.can,
  me: () => ({ username: OD.me?.username, role: OD.me?.role }),
  validators: OD.validators,
  registerPage: ({ id, title, crumb = 'Plugins', icon = 'plug', group = 'Plugins', role, render }) => {
    if (!/^[a-z0-9\-]{2,30}$/.test(id) || OD.routes[id]) throw new Error('Invalid or duplicate page id: ' + id);
    OD.routes[id] = { title, crumb, render: (el, args) => render(el, args) }; OD.navExtra.push({ id, title, icon, group, role });
  },
});
})();
