/* ITCenteral UI core: API client, helpers, modal/toast, router. No external dependencies (CSP: script-src 'self'). */
(() => {
'use strict';
const OD = window.OD = { routes: {}, acts: {}, me: null };
const esc = OD.esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const $ = OD.$ = (s, r = document) => r.querySelector(s);
OD.$$ = (s, r = document) => [...r.querySelectorAll(s)];

/* ---------- icons ---------- */
const IC = {
  dashboard: '<rect x="3" y="3" width="7" height="9"/><rect x="14" y="3" width="7" height="5"/><rect x="14" y="12" width="7" height="9"/><rect x="3" y="16" width="7" height="5"/>',
  monitor: '<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/>',
  shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
  check: '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><path d="M22 4L12 14.01l-3-3"/>',
  lifebuoy: '<circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="4"/><path d="M4.93 4.93l4.24 4.24M14.83 14.83l4.24 4.24M14.83 9.17l4.24-4.24M4.93 19.07l4.24-4.24"/>',
  package: '<path d="M16.5 9.4l-9-5.19M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><path d="M3.27 6.96L12 12.01l8.73-5.05M12 22.08V12"/>',
  globe: '<circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>',
  users: '<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"/>',
  clock: '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.6 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.6a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  refresh: '<path d="M23 4v6h-6M1 20v-6h6"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/>',
  download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3"/>',
  upload: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M17 8l-5-5-5 5M12 3v12"/>',
  trash: '<path d="M3 6h18M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6M10 11v6M14 11v6M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/>',
  play: '<polygon points="5 3 19 12 5 21 5 3"/>',
  terminal: '<path d="M4 17l6-6-6-6M12 19h8"/>',
  moon: '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>',
  logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>',
  alert: '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0zM12 9v4M12 17h.01"/>',
  x: '<path d="M18 6L6 18M6 6l12 12"/>',
  edit: '<path d="M12 20h9M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/>',
  book: '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20V2H6.5A2.5 2.5 0 0 0 4 4.5v15z"/>',
  server: '<rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><path d="M6 6h.01M6 18h.01"/>',
  logo: '<path d="M9 11l5 5-5 5M17 21h7" transform="translate(-4 -6) scale(.95)"/>',
};
OD.icon = n => `<svg class="i" viewBox="0 0 24 24" aria-hidden="true">${IC[n] || ''}</svg>`;

/* ---------- formatting ---------- */
OD.fmt = {
  date: t => t ? new Date(t * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '—',
  ago: t => {
    if (!t) return 'never';
    const s = Math.max(0, Date.now() / 1000 - t);
    if (s < 60) return 'just now';
    if (s < 3600) return Math.floor(s / 60) + 'm ago';
    if (s < 86400) return Math.floor(s / 3600) + 'h ago';
    return Math.floor(s / 86400) + 'd ago';
  },
  uptime: s => { if (s == null) return '—'; const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600); return d ? `${d}d ${h}h` : `${h}h ${Math.floor(s % 3600 / 60)}m`; },
  mb: m => m ? (m >= 1024 ? (m / 1024).toFixed(m % 1024 ? 1 : 0) + ' GB' : m + ' MB') : '—',
};
OD.badge = (txt, cls) => `<span class="badge ${esc(cls || String(txt).toLowerCase().replace(/\s+/g, '_'))}">${esc(txt)}</span>`;
OD.osLabel = f => ({ windows: 'Windows', linux: 'Linux', macos: 'macOS' }[f] || f);
OD.can = role => ({ viewer: 1, technician: 2, admin: 3 }[OD.me?.role] || 0) >= ({ viewer: 1, technician: 2, admin: 3 }[role]);

/* ---------- API ---------- */
let token = null;
try { token = sessionStorage.getItem('od_token'); } catch (e) { /* storage blocked */ }
OD.setToken = t => { token = t; try { t ? sessionStorage.setItem('od_token', t) : sessionStorage.removeItem('od_token'); } catch (e) { /* ignore */ } };
OD.hasToken = () => !!token;
function errText(d) {
  if (!d) return 'Request failed';
  if (typeof d === 'string') return d;
  if (typeof d.detail === 'string') return d.detail;
  if (Array.isArray(d.detail)) return d.detail.map(x => `${(x.loc || []).slice(1).join('.')}: ${x.msg}`).join('; ');
  return JSON.stringify(d);
}
OD.api = async (path, { method = 'GET', body } = {}) => {
  const headers = {};
  if (token) headers.Authorization = 'Bearer ' + token;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const r = await fetch('/api' + path, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  const ct = r.headers.get('content-type') || '';
  const data = ct.includes('json') ? await r.json().catch(() => null) : await r.text();
  if (r.status === 401 && token && !path.startsWith('/auth/login')) { OD.setToken(null); OD.onLogout && OD.onLogout(); throw new Error('Session expired — please sign in again'); }
  if (!r.ok) throw new Error(errText(data) + (r.status === 403 ? '' : ''));
  return data;
};
OD.download = async (path, name) => {
  const r = await fetch('/api' + path, { headers: { Authorization: 'Bearer ' + token } });
  if (!r.ok) return OD.toast('Download failed', 'err');
  const url = URL.createObjectURL(await r.blob());
  const a = Object.assign(document.createElement('a'), { href: url, download: name });
  document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 5000);
};

/* ---------- toast / modal ---------- */
OD.toast = (msg, kind = '') => {
  const t = Object.assign(document.createElement('div'), { className: 'toast ' + kind, textContent: msg });
  $('#toasts').appendChild(t);
  setTimeout(() => t.remove(), kind === 'err' ? 8000 : 4200);
};
OD.guard = fn => async (...a) => { try { return await fn(...a); } catch (e) { OD.toast(e.message || String(e), 'err'); } };

OD.modal = ({ title, body, wide, ok = 'Save', cancel = 'Cancel', onOk, footer = true, danger = false }) => {
  const host = $('#modal-host');
  const ov = document.createElement('div');
  ov.className = 'overlay';
  ov.innerHTML = `<div class="modal ${wide ? 'wide' : ''}" role="dialog" aria-modal="true"><div class="hd"><h2>${esc(title)}</h2><button class="btn ghost sm" data-close aria-label="Close">${OD.icon('x')}</button></div>
    <div class="bd">${body}</div>${footer ? `<div class="ft"><button class="btn" data-close>${esc(cancel)}</button>${onOk ? `<button class="btn ${danger ? 'danger' : 'primary'}" data-ok>${esc(ok)}</button>` : ''}</div>` : ''}</div>`;
  const close = () => { ov.remove(); document.removeEventListener('keydown', onKey); };
  const onKey = e => { if (e.key === 'Escape') close(); };
  document.addEventListener('keydown', onKey);
  ov.addEventListener('mousedown', e => { if (e.target === ov) close(); });
  ov.addEventListener('click', e => { if (e.target.closest('[data-close]')) close(); });
  const okb = $('[data-ok]', ov);
  if (okb) okb.addEventListener('click', async () => {
    okb.disabled = true;
    const old = okb.innerHTML; okb.innerHTML = '<span class="spin"></span>';
    try { const r = await onOk(ov, close); if (r !== false) close(); }
    catch (e) { OD.toast(e.message || String(e), 'err'); }
    finally { okb.disabled = false; okb.innerHTML = old; }
  });
  host.appendChild(ov);
  const first = $('input,select,textarea', ov); if (first) first.focus();
  return { el: ov, close };
};
OD.confirm = (msg, onYes, { ok = 'Confirm', danger = true, title = 'Please confirm' } = {}) =>
  OD.modal({ title, body: `<p class="pre-wrap">${esc(msg)}</p>`, ok, danger, onOk: async (_, c) => { await onYes(); } });

OD.formData = root => {
  const o = {};
  OD.$$('[name]', root).forEach(el => {
    if (el.type === 'checkbox') o[el.name] = el.checked;
    else if (el.type === 'radio') { if (el.checked) o[el.name] = el.value; }
    else o[el.name] = el.value;
  });
  return o;
};
OD.field = (label, name, { type = 'text', value = '', ph = '', opts, req, hint, rows } = {}) => {
  let ctl;
  if (opts) ctl = `<select name="${name}">${opts.map(o => { const [v, l] = Array.isArray(o) ? o : [o, o]; return `<option value="${esc(v)}" ${String(v) === String(value) ? 'selected' : ''}>${esc(l)}</option>`; }).join('')}</select>`;
  else if (type === 'textarea') ctl = `<textarea name="${name}" rows="${rows || 4}" placeholder="${esc(ph)}">${esc(value)}</textarea>`;
  else if (type === 'checkbox') return `<label class="chk"><input type="checkbox" name="${name}" ${value ? 'checked' : ''}> <span>${esc(label)}</span></label>`;
  else ctl = `<input name="${name}" type="${type}" value="${esc(value)}" placeholder="${esc(ph)}" ${req ? 'required' : ''} autocomplete="off">`;
  return `<label class="f"><span>${esc(label)}</span>${ctl}${hint ? `<div class="hint">${esc(hint)}</div>` : ''}</label>`;
};

/* ---------- table helper ---------- */
OD.table = (cols, rows, { empty = 'Nothing here yet', rowAttr } = {}) => {
  if (!rows.length) return `<div class="empty">${esc(empty)}</div>`;
  return `<div class="tw"><table><thead><tr>${cols.map(c => `<th class="${c.cls || ''}">${esc(c.h)}</th>`).join('')}</tr></thead><tbody>${
    rows.map(r => `<tr ${rowAttr ? rowAttr(r) + ' class="click"' : ''}>${cols.map(c => `<td class="${c.cls || ''}">${c.f(r)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
};
OD.card = (title, body, { actions = '', flush = false } = {}) =>
  `<section class="card"><div class="hd"><h2>${esc(title)}</h2><span class="grow"></span>${actions}</div><div class="bd ${flush ? 'flush' : ''}">${body}</div></section>`;
OD.btn = (label, act, { id, icon, cls = '', extra = '' } = {}) =>
  `<button class="btn ${cls}" data-act="${act}" ${id != null ? `data-id="${esc(id)}"` : ''} ${extra}>${icon ? OD.icon(icon) : ''}${label ? esc(label) : ''}</button>`;
OD.tabs = (items, active, act = 'tab') =>
  `<div class="tabs" role="tablist">${items.map(([k, l]) => `<button role="tab" class="${k === active ? 'active' : ''}" data-act="${act}" data-id="${k}">${esc(l)}</button>`).join('')}</div>`;

/* ---------- background task viewer ---------- */
OD.watchTask = (taskId, title = 'Task') => new Promise(resolve => {
  const m = OD.modal({ title, wide: true, footer: false, body: `<div class="gap" style="margin-bottom:10px"><span id="ts"></span></div><pre class="out" id="tl">Queued…</pre>` });
  let stop = false;
  const tick = async () => {
    if (stop || !document.body.contains(m.el)) return resolve();
    try {
      const t = await OD.api('/tasks/' + taskId);
      $('#ts', m.el).innerHTML = OD.badge(t.status) + (['queued', 'running'].includes(t.status) ? ' <span class="spin"></span>' : '');
      const pre = $('#tl', m.el); pre.textContent = t.log || '(no output yet)'; pre.scrollTop = pre.scrollHeight;
      if (['done', 'failed'].includes(t.status)) { stop = true; return resolve(t); }
    } catch (e) { stop = true; return resolve(); }
    setTimeout(tick, 1500);
  };
  tick();
});

/* ---------- delegated actions ---------- */
document.addEventListener('click', e => {
  const el = e.target.closest('[data-act]');
  if (!el) return;
  const stop = e.target.closest('[data-stop]');
  if (stop && stop !== el && el.contains(stop)) return; // clicks on checkboxes inside clickable rows
  const fn = OD.acts[el.dataset.act];
  if (fn) { e.preventDefault(); OD.guard(fn)(el, e); }
});
document.addEventListener('input', e => { const el = e.target.closest('[data-live]'); if (el && OD.acts[el.dataset.live]) OD.acts[el.dataset.live](el, e); });
document.addEventListener('change', e => { const el = e.target.closest('[data-change]'); if (el && OD.acts[el.dataset.change]) OD.guard(OD.acts[el.dataset.change])(el, e); });

/* ---------- router ---------- */
OD.go = h => { if (location.hash === h) OD.render(); else location.hash = h; };
OD.render = async () => {
  const view = $('#view'); if (!view) return;
  const [name, ...args] = (location.hash.replace(/^#\/?/, '') || 'dashboard').split('/');
  const route = OD.routes[name] || OD.routes.dashboard;
  OD.$$('.nav a').forEach(a => a.classList.toggle('active', a.dataset.route === (route.nav || name)));
  $('#page-title').textContent = route.title || '';
  $('#page-crumb').textContent = route.crumb || 'ITCenteral';
  view.innerHTML = '<div class="empty"><span class="spin"></span></div>';
  try { await route.render(view, args); }
  catch (e) { view.innerHTML = `<div class="banner warn">${OD.icon('alert')} ${esc(e.message)}</div>`; }
};
window.addEventListener('hashchange', () => OD.render());
})();
