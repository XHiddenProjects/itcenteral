/* Boot: setup / login (with MFA step), app shell, command palette, preferences, plugin loader. */
(() => {
'use strict';
const { esc, api, icon, $ } = OD;
const root = () => $('#root');

const NAV = [
  ['Operations', [['dashboard', 'Dashboard', 'dashboard'], ['devices', 'Devices', 'monitor'], ['agents', 'Agents', 'download', 'admin'], ['vulns', 'Vulnerabilities', 'shield'], ['compliance', 'Compliance & MDM', 'check']]],
  ['Service', [['helpdesk', 'Helpdesk', 'lifebuoy'], ['deploy', 'Deployment', 'package'], ['docs', 'Documentation', 'book']]],
  ['Infrastructure', [['network', 'Network', 'globe'], ['ad', 'Active Directory', 'users', 'technician'], ['jobs', 'Jobs & tasks', 'clock'], ['workflows', 'Workflows', 'activity', 'technician'], ['server', 'Server', 'server', 'admin']]],
  ['Admin', [['settings', 'Settings', 'settings']]],
];

function authScreen({ setup, mfa }) {
  const brand = `<div class="brand"><img class="logo-img big" src="/icon.svg" alt="">ITCenteral</div>`;
  if (mfa) {
    root().innerHTML = `<div class="auth"><form class="card" id="authf" autocomplete="off">${brand}<h1>Two-step verification</h1><p>Enter the 6-digit code from your authenticator app, or one of your backup codes.</p>
      ${OD.field('Verification code', 'code', { req: true, v: 'otp', attrs: 'inputmode="numeric" autocomplete="one-time-code"' })}
      <button class="btn primary" style="width:100%" id="authb">Verify</button><div id="auth-err" class="field-err" role="alert" style="margin-top:12px"></div>
      <p style="margin:14px 0 0"><a href="/" id="back">Back to sign in</a></p></form></div>`;
    $('#back').addEventListener('click', e => { e.preventDefault(); boot(); });
    $('#authf').addEventListener('submit', async e => {
      e.preventDefault(); if (!OD.validate($('#authf'))) return; const b = $('#authb'); b.disabled = true;
      try { const r = await api('/auth/login/mfa', { method: 'POST', body: { mfa_token: mfa, code: $('[name=code]').value.replace(/\s/g, '') } }); OD.setToken(r.token); boot(); }
      catch (err) { $('#auth-err').textContent = err.message; b.disabled = false; }
    });
    return;
  }
  root().innerHTML = `<div class="auth"><form class="card" id="authf" autocomplete="off">${brand}
    <h1>${setup ? 'Create administrator' : 'Sign in'}</h1><p>${setup ? 'First run. Enter the setup token printed in the server console.' : 'IT operations console'}</p>
    ${setup ? (window.itcenteralDesktop && window.itcenteralDesktop.setupToken ? `<input type="hidden" name="token" value="${esc(window.itcenteralDesktop.setupToken)}">` : OD.field('Setup token', 'token', { req: true })) : ''}
    ${OD.field('Username', 'username', { req: true, v: setup ? 'username' : '' })}
    ${OD.field('Password', 'password', { type: 'password', req: true, v: setup ? 'min:12' : '', hint: setup ? 'At least 12 characters' : '' })}
    <button class="btn primary" style="width:100%" id="authb">${setup ? 'Create account' : 'Sign in'}</button>
    <div id="auth-err" class="field-err" role="alert" style="margin-top:12px"></div>
    ${OD.i18n.list.length > 1 ? `<div style="margin-top:14px"><label class="muted" for="lang-pick" style="font-size:.8rem">Language</label><select id="lang-pick" aria-label="Language">${OD.i18n.options().map(([v, n]) => `<option value="${esc(v)}"${v === OD.i18n.current() ? ' selected' : ''}>${esc(n)}</option>`).join('')}</select></div>` : ''}</form></div>`;
  const lp = $('#lang-pick'); if (lp) lp.addEventListener('change', () => OD.i18n.set(lp.value));
  $('#authf').addEventListener('submit', async e => {
    e.preventDefault(); if (!OD.validate($('#authf'))) return; const b = $('#authb'); b.disabled = true;
    try {
      const r = await api(setup ? '/setup' : '/auth/login', { method: 'POST', body: OD.formData($('#authf')) });
      if (r.mfa_required) return authScreen({ mfa: r.mfa_token });
      OD.setToken(r.token); boot();
    } catch (err) { $('#auth-err').textContent = err.message; b.disabled = false; }
  });
}

function navItems() {
  const extra = OD.navExtra.filter(x => !x.role || OD.can(x.role));
  const groups = NAV.map(([g, items]) => [g, items.filter(([, , , role]) => !role || OD.can(role))]);
  if (extra.length) groups.splice(groups.length - 1, 0, ['Plugins', extra.map(x => [x.id, x.title, x.icon])]);
  return groups;
}
function shell() {
  const nav = navItems().map(([g, items]) => `<div class="grp">${esc(g)}</div>` + items.map(([k, l, i]) => `<a href="/${k}" data-route="${k}" title="${esc(l)}">${icon(i)}<span>${esc(l)}</span></a>`).join('')).join('');
  root().innerHTML = `<div class="shell ${OD.prefs.sidebar === 'collapsed' ? 'collapsed' : ''}"><div class="scrim" data-act="menu"></div><aside class="side"><div class="brand"><img class="logo-img" src="/icon.svg" alt=""><div>ITCenteral<small>v${esc(OD.me.version)}</small></div></div>
    <nav class="nav" aria-label="Main">${nav}</nav>
    <div class="foot"><span class="avatar">${esc(OD.me.username[0])}</span><div class="who"><b>${esc(OD.me.username)}</b><span>${esc(OD.me.role)}</span></div>
      <a class="btn ghost sm" href="/settings/account" title="My account" aria-label="My account">${icon('settings')}</a>
      <button class="btn ghost sm" data-act="logout" title="Sign out" aria-label="Sign out">${icon('logout')}</button></div></aside>
    <div class="main"><header class="top"><button class="btn ghost sm" data-act="menu" aria-label="Toggle navigation">${icon('menu')}</button><div class="title"><span class="crumb" id="page-crumb"></span><h1 id="page-title"></h1></div><span class="grow"></span>
      <span class="live-dot" id="live" title="Live updates"><i></i><span>Live</span></span>
      <button class="search" data-act="palette" aria-label="Search and commands">${icon('search')}<span>Search…</span><kbd>Ctrl K</kbd></button>
      <button class="btn ghost sm" data-act="theme" title="Toggle light/dark" aria-label="Toggle light or dark theme">${icon('moon')}</button></header>
    <main class="content" id="view"></main></div></div>`;
}

OD.acts.menu = () => {
  const s = $('.shell');
  if (matchMedia('(max-width:820px)').matches) s.classList.toggle('open');
  else OD.savePrefs({ sidebar: s.classList.toggle('collapsed') ? 'collapsed' : 'expanded' });
};
OD.acts.theme = () => {
  const dark = getComputedStyle(document.documentElement).colorScheme.includes('dark');
  if (OD.themeFamilies().some(f => f.id === OD.prefs.theme)) OD.savePrefs({ mode: dark ? 'light' : 'dark' }); // stay in the chosen family
  else OD.savePrefs({ theme: dark ? 'light' : 'dark' });
};
OD.acts.logout = () => { OD.setToken(null); OD.stopLive(); OD.me = null; boot(); };
OD.onLogout = () => { OD.stopLive(); OD.me = null; boot(); };

/* ---------- command palette ---------- */
OD.acts.palette = async () => {
  if ($('.pal')) return;
  let devs = []; api('/devices').then(d => { devs = d; draw(); }).catch(() => {});
  const cmds = () => [
    ...navItems().flatMap(([, items]) => items.map(([k, l, i]) => ({ t: 'Go to ' + l, k: 'page', run: () => OD.go('/' + k) }))),
    { t: 'Toggle light / dark', k: 'action', run: () => OD.acts.theme() }, { t: 'Add device', k: 'action', run: () => { OD.go('/devices'); setTimeout(() => OD.acts['dev-add']?.(), 400); } },
    { t: 'Sign out', k: 'action', run: () => OD.acts.logout() },
    ...devs.map(d => ({ t: d.name + ' · ' + d.address, k: 'device', run: () => OD.go('/devices/' + d.id) })),
  ];
  const ov = document.createElement('div'); ov.className = 'pal';
  ov.innerHTML = `<div role="dialog" aria-modal="true" aria-label="Command palette"><input type="text" placeholder="Type a page, device or command…" aria-label="Search" autocomplete="off"><ul role="listbox"></ul></div>`;
  document.body.appendChild(ov);
  const inp = $('input', ov), ul = $('ul', ov); let sel = 0, rows = [];
  const close = () => { ov.remove(); document.removeEventListener('keydown', key, true); };
  function draw() { const q = inp.value.toLowerCase(); rows = cmds().filter(c => c.t.toLowerCase().includes(q)).slice(0, 40); sel = Math.min(sel, Math.max(0, rows.length - 1));
    ul.innerHTML = rows.map((c, i) => `<li role="option" class="${i === sel ? 'sel' : ''}" data-i="${i}">${esc(c.t)}<small>${c.k}</small></li>`).join('') || '<li class="muted">No matches</li>'; ul.children[sel]?.scrollIntoView?.({ block: 'nearest' }); }
  function key(e) { if (e.key === 'Escape') { e.preventDefault(); close(); } else if (e.key === 'ArrowDown') { e.preventDefault(); sel = Math.min(rows.length - 1, sel + 1); draw(); } else if (e.key === 'ArrowUp') { e.preventDefault(); sel = Math.max(0, sel - 1); draw(); } else if (e.key === 'Enter' && rows[sel]) { e.preventDefault(); const r = rows[sel]; close(); r.run(); } }
  document.addEventListener('keydown', key, true); inp.addEventListener('input', () => { sel = 0; draw(); });
  ov.addEventListener('mousedown', e => { if (e.target === ov) close(); }); ul.addEventListener('click', e => { const li = e.target.closest('li[data-i]'); if (li) { const r = rows[+li.dataset.i]; close(); r.run(); } });
  draw(); inp.focus();
};
document.addEventListener('keydown', e => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k' && OD.me && !e.target.closest('.ed')) { e.preventDefault(); OD.acts.palette(); } });

/* ---------- plugins: styles, themes and scripts are loaded only for enabled plugins ---------- */
async function loadPlugins() {
  let list = []; try { list = await api('/plugins/active'); } catch (e) { return; }
  const add = (tag, attrs) => new Promise(res => { const el = Object.assign(document.createElement(tag), attrs, { onload: res, onerror: res }); document.head.appendChild(el); });
  OD.themes = []; const loaded = new Set();
  for (const p of list) {
    for (const t of p.themes) { OD.themes.push({ id: t.id, name: t.name, dark: t.dark, family: t.family || null, mode: t.mode || null, plugin: p.id }); if (!loaded.has(t.css)) { loaded.add(t.css); await add('link', { rel: 'stylesheet', href: t.css }); } }
    for (const s of p.styles) await add('link', { rel: 'stylesheet', href: s });
  }
  for (const p of list) for (const s of p.scripts) await add('script', { src: s, defer: true });
}

async function boot() {
  await OD.i18n.ready;
  try {
    if (OD.hasToken()) {
      try {
        OD.me = await api('/auth/me');
        try { OD.applyPrefs({ ...OD.prefs, ...(await api('/auth/prefs')) }); } catch (e) { /* defaults */ }
        if (!OD.navExtra.length) await loadPlugins();
        OD.applyPrefs(); shell(); OD.syncThemeButton(); OD.startLive();
        if (OD.me.mfa_enroll_required && OD.path()[0] !== 'settings') history.replaceState({}, '', '/settings/account');
        return OD.render();
      } catch (e) { OD.setToken(null); }
    }
    const s = await api('/setup/status');
    authScreen({ setup: s.needed });
  } catch (e) {
    root().innerHTML = `<div class="auth"><div class="card"><h1>Cannot reach server</h1><p>${esc(e.message)}</p><button class="btn primary" data-act="reload">Retry</button></div></div>`;
  }
}
OD.acts.reload = () => location.reload();
OD.boot = boot;
// old bookmarks (#/devices/3) keep working
if (/^#\//.test(location.hash)) history.replaceState({}, '', location.hash.slice(1));
boot();
})();
