/* Boot: setup / login screens, app shell, theme. */
(() => {
'use strict';
const { esc, api, icon, $ } = OD;
const root = () => $('#root');

const NAV = [
  ['Operations', [['dashboard', 'Dashboard', 'dashboard'], ['devices', 'Devices', 'monitor'], ['vulns', 'Vulnerabilities', 'shield'], ['compliance', 'Compliance & MDM', 'check']]],
  ['Service', [['helpdesk', 'Helpdesk', 'lifebuoy'], ['deploy', 'Deployment', 'package']]],
  ['Infrastructure', [['network', 'Network', 'globe'], ['ad', 'Active Directory', 'users', 'technician'], ['jobs', 'Jobs & tasks', 'clock']]],
  ['Admin', [['settings', 'Settings', 'settings']]],
];

function theme(t) {
  try { if (t) localStorage.setItem('od_theme', t); t = t || localStorage.getItem('od_theme'); } catch (e) { /* ignore */ }
  if (t) document.documentElement.dataset.theme = t;
}
theme();

function authScreen({ setup }) {
  root().innerHTML = `<div class="auth"><form class="card" id="authf" autocomplete="off">
    <div class="brand" style="padding:0;color:var(--text)"><img class="logo-img big" src="icon.svg" alt="">ITCenteral</div>
    <h1>${setup ? 'Create administrator' : 'Sign in'}</h1>
    <p>${setup ? 'First run. Enter the setup token printed in the server console.' : 'IT operations console'}</p>
    ${setup ? (window.itcenteralDesktop && window.itcenteralDesktop.setupToken
      ? `<input type="hidden" name="token" value="${esc(window.itcenteralDesktop.setupToken)}">`
      : OD.field('Setup token', 'token', { req: true })) : ''}
    ${OD.field('Username', 'username', { req: true })}
    ${OD.field('Password', 'password', { type: 'password', req: true, hint: setup ? 'At least 12 characters' : '' })}
    <button class="btn primary" style="width:100%;justify-content:center" id="authb">${setup ? 'Create account' : 'Sign in'}</button>
    <div id="auth-err" class="hint" style="color:var(--crit);margin-top:12px" role="alert"></div></form></div>`;
  $('#authf').addEventListener('submit', async e => {
    e.preventDefault();
    const b = $('#authb'); b.disabled = true;
    try {
      const r = await api(setup ? '/setup' : '/auth/login', { method: 'POST', body: OD.formData($('#authf')) });
      OD.setToken(r.token); boot();
    } catch (err) { $('#auth-err').textContent = err.message; b.disabled = false; }
  });
}

function shell() {
  const nav = NAV.map(([g, items]) => `<div class="grp">${g}</div>` + items
    .filter(([, , , role]) => !role || OD.can(role))
    .map(([k, l, i]) => `<a href="#/${k}" data-route="${k}">${icon(i)}<span>${l}</span></a>`).join('')).join('');
  root().innerHTML = `<div class="shell"><aside class="side"><div class="brand"><img class="logo-img" src="icon.svg" alt=""><div>ITCenteral<small>v${esc(OD.me.version)}</small></div></div>
    <nav class="nav" aria-label="Main">${nav}</nav>
    <div class="foot"><span class="avatar">${esc(OD.me.username[0])}</span><div style="flex:1;min-width:0"><div style="color:#fff;overflow:hidden;text-overflow:ellipsis">${esc(OD.me.username)}</div><div>${esc(OD.me.role)}</div></div>
      <button class="btn ghost sm" data-act="theme" style="color:#b6c2d4" title="Toggle theme" aria-label="Toggle theme">${icon('moon')}</button>
      <button class="btn ghost sm" data-act="logout" style="color:#b6c2d4" title="Sign out" aria-label="Sign out">${icon('logout')}</button></div></aside>
    <div class="main"><header class="top"><div class="title"><span class="crumb" id="page-crumb"></span><h1 id="page-title"></h1></div><span class="grow"></span></header>
    <main class="content" id="view"></main></div></div>`;
}

OD.acts.theme = () => {
  const cur = document.documentElement.dataset.theme || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  theme(cur === 'dark' ? 'light' : 'dark');
};
OD.acts.logout = () => { OD.setToken(null); boot(); };
OD.onLogout = () => boot();

async function boot() {
  try {
    if (OD.hasToken()) {
      try { OD.me = await api('/auth/me'); shell(); return OD.render(); } catch (e) { OD.setToken(null); }
    }
    const s = await api('/setup/status');
    authScreen({ setup: s.needed });
  } catch (e) {
    root().innerHTML = `<div class="auth"><div class="card"><h1>Cannot reach server</h1><p>${esc(e.message)}</p><button class="btn primary" onclick="location.reload()">Retry</button></div></div>`;
  }
}
boot();
})();
