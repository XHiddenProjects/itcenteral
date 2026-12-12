/* Documentation builder: spaces, nested pages, Markdown / HTML / BBCode editors, password protection, history, export. */
(() => {
'use strict';
const { esc, api, icon, badge, fmt, btn, field, $, $$ } = OD;
const MD = OD.md;
const EDITORS = { markdown: 'Markdown', html: 'HTML', bbcode: 'BBCode' };
let DS = null, SPACES = [], SPACE = null, PAGES = [], PAGE = null, ED = null, SAVE = null, saveT = null, DIRTY = false;

const lockNote = 'A password controls who can open this in ITCenteral. The content itself is not encrypted at rest — keep secrets in Credentials, not in documents.';
const setSave = (txt, cls = '') => { const e = $('#savestate'); if (e) { e.textContent = txt; e.style.color = cls === 'err' ? 'var(--crit)' : ''; } };
const dirty = v => { DIRTY = v; OD.dirty = v ? true : null; };

OD.routes.docs = { title: 'Documentation', crumb: 'Knowledge', async render(el, [sid, pid]) {
  dirty(false); clearTimeout(saveT); ED = null; PAGE = null;
  [DS, SPACES] = await Promise.all([api('/docs/settings'), api('/docs/spaces')]);
  if (!sid) return paintSpaces(el);
  SPACE = SPACES.find(s => s.id === +sid);
  if (!SPACE) throw new Error('That space does not exist (it may have been deleted).');
  $('#page-title').textContent = SPACE.name; $('#page-crumb').textContent = 'Documentation';
  await paintSpace(el, pid ? +pid : null);
} };

/* ---------- spaces ---------- */
function paintSpaces(el) {
  el.innerHTML = `<div class="toolbar"><input id="dsq" data-live="doc-search" placeholder="Search all documentation…" aria-label="Search documentation" style="min-width:260px"><span class="grow"></span>
    ${OD.can('admin') ? btn('Settings', 'doc-settings', { icon: 'settings' }) : ''}${OD.can('technician') ? btn('New space', 'doc-newspace', { icon: 'plus', cls: 'primary' }) : ''}</div><div id="dsr"></div>
    <div class="grid g3" id="dsgrid">${SPACES.map(s => `<a class="card" href="/docs/${s.id}" style="padding:16px;color:inherit;text-decoration:none"><div class="gap">${icon('book')}<b style="font-size:1.05rem">${esc(s.name)}</b><span class="grow"></span>${s.protected ? badge('locked', 'medium') : ''}${s.restricted ? badge('restricted', 'medium') : ''}</div><p class="muted" style="margin:8px 0 10px">${esc(s.description || 'No description')}</p><div class="gap wrap">${badge(s.pages + ' page' + (s.pages === 1 ? '' : 's'), 'unknown')}${badge(EDITORS[s.editor], 'low')}<span class="muted">${fmt.ago(s.updated)}</span></div></a>`).join('') || `<div class="empty card" style="grid-column:1/-1">No documentation spaces yet. ${OD.can('technician') ? 'Create one to start — for example “Runbooks” or “Network”.' : ''}</div>`}</div>`;
}
let dsT = null;
OD.acts['doc-search'] = el => { clearTimeout(dsT); dsT = setTimeout(async () => {
  const q = el.value.trim(), out = $('#dsr'), grid = $('#dsgrid'); if (!out) return;
  if (q.length < 2) { out.innerHTML = ''; grid.style.display = ''; return; }
  const rows = await api('/docs/search?q=' + encodeURIComponent(q)); grid.style.display = 'none';
  out.innerHTML = `<div class="card">${OD.table([{ h: 'Page', f: r => `<a href="/docs/${r.space_id}/${r.id}"><b>${esc(r.title)}</b></a><div class="muted">${esc(r.snippet)}</div>` }, { h: 'Space', f: r => esc(r.space_name) }, { h: 'Updated', f: r => fmt.ago(r.updated) }], rows, { empty: 'No matches. Password-protected spaces are searched only after you unlock them.' })}</div>`;
}, 250); };


/* ---------- who can see it ---------- */
let ACC = null;
const accessOptions = async () => { if (!ACC) { try { ACC = await api('/docs/access-options'); } catch (e) { ACC = { roles: [], users: [] }; } } return ACC; };
const accessBlock = (cur, what) => {
  const c = cur || { roles: [], users: [] }, on = !!((c.roles || []).length || (c.users || []).length);
  const box = (n, v, lbl) => `<label class="chk" style="display:inline-flex;gap:6px;margin:3px 12px 3px 0"><input type="checkbox" name="${n}${esc(v)}" ${(n === 'ar:' ? c.roles : c.users).includes(v) ? 'checked' : ''}> ${esc(lbl)}</label>`;
  return `<h3 class="mt">Who can see this ${what}</h3>
    ${field('Limit to specific roles or people', 'acc_on', { type: 'checkbox', value: on, hint: 'Off means everyone with access to Documentation. Administrators can always see everything. A restricted space or page is hidden from lists and search, and can never be published.' })}
    <div id="acc-pick" ${on ? '' : 'hidden'}><div class="muted" style="margin:6px 0 2px">Roles</div><div>${ACC.roles.map(r => box('ar:', r, r)).join('')}</div>
    <div class="muted" style="margin:8px 0 2px">People</div><div style="max-height:140px;overflow:auto">${ACC.users.map(u => box('au:', u, u)).join('')}</div></div>`;
};
const readAccess = m => {
  const f = OD.formData(m);
  if (!f.acc_on) return { roles: [], users: [] };
  const pick = pre => Object.keys(f).filter(k => k.startsWith(pre) && f[k]).map(k => k.slice(pre.length));
  return { roles: pick('ar:'), users: pick('au:') };
};
document.addEventListener('change', e => { if (e.target && e.target.name === 'acc_on') { const b = $('#acc-pick'); if (b) b.hidden = !e.target.checked; } });
async function spaceModal(s) {
  await accessOptions();
  const eds = DS.editors.map(k => [k, EDITORS[k]]);
  OD.modal({ title: s ? 'Space settings' : 'New space', ok: s ? 'Save' : 'Create space', body: `${field('Name', 'name', { value: s?.name, req: true, v: 'max:80' })}${field('Description', 'description', { value: s?.description, v: 'max:300' })}
    ${field('Default editor for new pages', 'editor', { value: s?.editor || DS.default_editor, opts: eds })}
    ${DS.allow_protection ? `<h3 class="mt">Password protection</h3>${field(s?.protected ? 'New password (leave blank to keep the current one)' : 'Password (optional)', 'password', { type: 'password', v: 'min:' + DS.min_password_length, req: !s && DS.protect_new_spaces, hint: `At least ${DS.min_password_length} characters. ${lockNote}` })}${s?.protected && !DS.protect_new_spaces ? field('Remove password protection', 'remove_password', { type: 'checkbox' }) : ''}` : ''}
    ${accessBlock(s?.access, 'space')}
    ${s && OD.can('admin') ? `<div class="mt">${btn('Delete space', 'doc-delspace', { icon: 'trash', cls: 'danger' })}</div>` : ''}`,
  onOk: async m => { const f = OD.formData(m), body = { name: f.name, description: f.description || '', editor: f.editor, password: f.password || null, remove_password: !!f.remove_password, access: readAccess(m) };
    if (s) { await api('/docs/spaces/' + s.id, { method: 'PUT', body }); OD.toast('Saved', 'ok'); OD.render(); } else { const r = await api('/docs/spaces', { method: 'POST', body }); OD.go('/docs/' + r.id); } } });
}
const slugify = n => n.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60).replace(/-+$/, '');
async function publishModal() {
  const s = SPACE, base = await OD.base(), url = slug => `${base}/docs/${slug}`;
  const published = s.published, hidden = PAGES.filter(p => p.hide_public).length, locked = PAGES.filter(p => p.protected).length;
  if (s.protected) return OD.modal({ title: 'Publish space', footer: false, body: `<div class="banner warn">${icon('lock')}<div>This space has a password, so it cannot be published: a published space is readable by everyone. Remove the password in <b>Space settings</b> first, or publish a different space.</div></div><div class="mt gap"><button class="btn" data-close>OK</button></div>` });
  OD.modal({ title: published ? 'Published documentation' : 'Publish this space', ok: published ? 'Update address' : 'Publish', body: `
    ${published ? `<div class="banner ok">${icon('check')}<div>This space is live. Anyone who can reach this server can read it, without signing in.</div></div>
      <div class="secret-box" id="pub-url">${esc(url(s.slug))}</div><div class="gap mt"><a class="btn sm" href="/docs/${esc(s.slug)}" target="_blank" rel="noopener">${icon('globe')} Open</a><button type="button" class="btn sm" data-act="copy-text" data-text="${esc(url(s.slug))}">${icon('copy')} Copy link</button></div>` :
      `<div class="banner warn">${icon('alert')}<div><b>Publishing makes this space public.</b> Anyone who can reach this server (your network, or the internet if it is exposed) can read it without signing in. Do not publish anything confidential.</div></div>`}
    ${field('Address', 'slug', { value: s.slug || slugify(s.name), req: true, v: 'required,docslug', hint: 'Lowercase letters, numbers and hyphens, with at least one letter.' })}
    <div class="muted" style="margin:-6px 0 10px">Public link: <span class="mono" id="pub-prev">${esc(url(s.slug || slugify(s.name)))}</span></div>
    ${field('Let search engines list it', 'indexing', { type: 'checkbox', value: s.pub_index, hint: 'Off by default: the pages are readable by anyone with the link but are marked not to be indexed.' })}
    <p class="hint">Not published, ever: pages with a password${locked ? ` (${locked} here)` : ''}, and pages you mark <i>Hide from the published site</i> in Page settings${hidden ? ` (${hidden} here)` : ''}. Changes you save appear on the public page immediately.</p>
    ${published ? `<div class="mt">${btn('Unpublish', 'doc-unpublish', { icon: 'x', cls: 'danger' })}</div>` : ''}`,
    onOk: async m => { const f = OD.formData(m); const r = await api(`/docs/spaces/${s.id}/publish`, { method: 'POST', body: { slug: f.slug, indexing: !!f.indexing } });
      SPACES = await api('/docs/spaces'); SPACE = SPACES.find(x => x.id === s.id); OD.toast(`Published at ${url(r.slug)}`, 'ok'); OD.render(); } });
  const slug = $('[name=slug]'); slug && slug.addEventListener('input', () => { const v = $('#pub-prev'); if (v) v.textContent = url(slug.value.trim() || '…'); });
}
Object.assign(OD.acts, {
  'doc-publish': () => publishModal(),
  'doc-unpublish': () => OD.confirm('Take this space offline? The public address stops working at once.', async () => { await api(`/docs/spaces/${SPACE.id}/publish`, { method: 'DELETE' }); SPACES = await api('/docs/spaces'); SPACE = SPACES.find(x => x.id === SPACE.id); OD.closeModals(); OD.toast('Unpublished', 'ok'); OD.render(); }, { ok: 'Unpublish' }),
  'doc-newspace': () => spaceModal(), 'doc-spaceset': () => spaceModal(SPACE),
  'doc-delspace': () => OD.confirm(`Delete the space “${SPACE.name}” and every page in it? This cannot be undone.`, async () => { await api('/docs/spaces/' + SPACE.id, { method: 'DELETE' }); OD.closeModals(); OD.go('/docs'); }, { ok: 'Delete space' }),
  'doc-settings': () => OD.modal({ title: 'Documentation settings', wide: true, ok: 'Save', body: `<div class="row2"><div><h3>Editors</h3>${Object.entries(EDITORS).map(([k, l]) => field(l + ' editor', 'ed_' + k, { type: 'checkbox', value: DS.editors.includes(k) })).join('')}${field('Default editor', 'default_editor', { value: DS.default_editor, opts: Object.entries(EDITORS) })}${field('Diagram theme', 'mermaid_theme', { value: DS.mermaid_theme, opts: [['default', 'Match app theme'], ['dark', 'Dark'], ['forest', 'Forest'], ['neutral', 'Neutral']] })}</div>
      <div><h3>Security and behaviour</h3>${field('Allow publishing spaces to a public address', 'allow_publishing', { type: 'checkbox', value: DS.allow_publishing })}${field('Allow password protection', 'allow_protection', { type: 'checkbox', value: DS.allow_protection })}${field('Require a password on every new space', 'protect_new_spaces', { type: 'checkbox', value: DS.protect_new_spaces })}${field('Minimum password length', 'min_password_length', { type: 'number', value: DS.min_password_length, v: 'range:4-128' })}${field('Stay unlocked for (minutes)', 'unlock_minutes', { type: 'number', value: DS.unlock_minutes, v: 'range:1-1440' })}${field('Versions kept per page', 'versions_kept', { type: 'number', value: DS.versions_kept, v: 'range:1-200' })}${field('Autosave while editing', 'autosave', { type: 'checkbox', value: DS.autosave })}${field('Allow export (Markdown / HTML)', 'allow_export', { type: 'checkbox', value: DS.allow_export })}</div></div><p class="hint">${esc(lockNote)}</p>`,
    onOk: async m => { const f = OD.formData(m), editors = Object.keys(EDITORS).filter(k => f['ed_' + k]); if (!editors.length) throw new Error('Keep at least one editor enabled'); if (!editors.includes(f.default_editor)) throw new Error('The default editor must be one of the enabled editors');
      DS = await api('/docs/settings', { method: 'PUT', body: { default_editor: f.default_editor, editors, allow_protection: f.allow_protection, allow_publishing: !!f.allow_publishing, unlock_minutes: +f.unlock_minutes, min_password_length: +f.min_password_length, mermaid_theme: f.mermaid_theme, allow_export: f.allow_export, protect_new_spaces: f.protect_new_spaces, versions_kept: +f.versions_kept, autosave: f.autosave } }); OD.toast('Settings saved', 'ok'); } }),
});

/* ---------- unlock ---------- */
function lockScreen(el, kind, row) {
  el.innerHTML = `<div class="card lockbox" style="padding:28px"><div style="font-size:2rem">${icon('lock')}</div><h2 style="margin:10px 0 4px">${esc(row.name || row.title)} is locked</h2><p class="muted">Enter the ${kind} password to open it.</p>
    <form id="ulf">${field('Password', 'password', { type: 'password', req: true })}<button class="btn primary" style="width:100%">Unlock</button></form><div class="hint" style="margin-top:10px">${esc(lockNote)}</div></div>`;
  $('#ulf', el).addEventListener('submit', OD.guard(async e => { e.preventDefault(); if (!OD.validate($('#ulf', el))) return;
    const r = await api(`/docs/${kind === 'space' ? 'spaces' : 'pages'}/${row.id}/unlock`, { method: 'POST', body: { password: $('[name=password]', el).value } });
    OD.docUnlock[kind + ':' + row.id] = r; OD.render(); }));
  $('[name=password]', el).focus();
}

/* ---------- space view ---------- */
const kids = pid => PAGES.filter(p => (p.parent_id || null) === pid);
const tree = (pid = null) => kids(pid).map(p => `<div><div class="tree-item ${PAGE && PAGE.id === p.id ? 'active' : ''}" data-act="doc-open" data-id="${p.id}" role="link" tabindex="0">${icon(p.protected ? 'lock' : p.restricted ? 'users' : 'file')}<span class="tw2">${esc(p.title)}</span></div>${kids(p.id).length ? `<div class="tree-kids">${tree(p.id)}</div>` : ''}</div>`).join('');
async function paintSpace(el, pid) {
  try { PAGES = await api(`/docs/spaces/${SPACE.id}/pages`); }
  catch (e) { if (e.status === 423) return lockScreen(el, 'space', SPACE); throw e; }
  el.innerHTML = `<div class="docs"><aside class="card doc-tree"><div class="gap" style="padding:6px 8px 10px"><b class="tw2" style="flex:1;overflow:hidden;text-overflow:ellipsis">${esc(SPACE.name)}</b>${SPACE.protected ? icon('lock') : ''}${OD.can('technician') && DS.allow_publishing ? `<button class="btn ghost sm" data-act="doc-publish" title="${SPACE.published ? 'Published: /docs/' + esc(SPACE.slug) : 'Publish this space'}" aria-label="Publish">${icon('globe')}${SPACE.published ? '<span class="pub-dot" aria-hidden="true"></span>' : ''}</button>` : ''}${OD.can('technician') ? `<button class="btn ghost sm" data-act="doc-spaceset" aria-label="Space settings">${icon('settings')}</button>` : ''}<a class="btn ghost sm" href="/docs" aria-label="All spaces">${icon('grid')}</a></div>
    ${OD.can('technician') ? `<div style="padding:0 8px 8px">${btn('New page', 'doc-newpage', { icon: 'plus', cls: 'sm primary', extra: 'style="width:100%"' })}</div>` : ''}<div id="dtree">${tree() || '<div class="empty">No pages yet</div>'}</div></aside><section id="doc-main" style="min-width:0"></section></div>`;
  $('#dtree').addEventListener('keydown', e => { if (e.key === 'Enter' && e.target.dataset.act) OD.acts['doc-open'](e.target); });
  if (pid) await openPage(pid);
  else $('#doc-main').innerHTML = `<div class="card"><div class="bd"><h2>${esc(SPACE.name)}</h2><p class="muted">${esc(SPACE.description || '')}</p>${PAGES.length ? '<p>Choose a page on the left.</p>' : '<p>This space is empty.</p>'}</div></div>`;
}

async function pageModal(parent) {
  await accessOptions();
  const eds = DS.editors.map(k => [k, EDITORS[k]]);
  OD.modal({ title: parent ? 'New sub-page' : 'New page', ok: 'Create page', body: `${field('Title', 'title', { req: true, v: 'max:200' })}<div class="row2">${field('Editor', 'editor', { value: SPACE.editor && DS.editors.includes(SPACE.editor) ? SPACE.editor : DS.default_editor, opts: eds })}${field('Parent page', 'parent_id', { value: parent || '', opts: [['', '— top level —'], ...PAGES.map(p => [p.id, p.title])] })}</div>${field('Tags', 'tags', { hint: 'comma separated' })}
    ${DS.allow_protection ? field('Page password (optional)', 'password', { type: 'password', v: 'min:' + DS.min_password_length, hint: lockNote }) : ''}
    ${accessBlock(null, 'page')}`,
  onOk: async m => { const f = OD.formData(m); const r = await api('/docs/pages', { method: 'POST', body: { space_id: SPACE.id, parent_id: f.parent_id ? +f.parent_id : null, title: f.title, editor: f.editor, tags: f.tags || '', body: '', password: f.password || null, access: readAccess(m) } }); OD.go(`/docs/${SPACE.id}/${r.id}`); } });
}

async function openPage(pid) {
  const main = $('#doc-main'); main.innerHTML = '<div class="empty"><span class="spin"></span></div>';
  try { PAGE = await api('/docs/pages/' + pid); }
  catch (e) { if (e.status === 423) { const row = PAGES.find(p => p.id === pid) || { id: pid, title: 'This page' }; return lockScreen(main, 'page', row); } throw e; }
  history.replaceState({}, '', `/docs/${SPACE.id}/${pid}`); $('#page-title').textContent = PAGE.title; $('#dtree').innerHTML = tree() || '';
  const can = OD.can('technician'), th = DS.mermaid_theme;
  main.innerHTML = `<div class="doc-head"><input class="title" id="dtitle" value="${esc(PAGE.title)}" aria-label="Page title" maxlength="200" ${can ? '' : 'readonly'}>${PAGE.restricted ? badge('restricted', 'medium') : ''}${PAGE.protected ? badge('locked', 'medium') : ''}${badge(EDITORS[PAGE.editor], 'low')}</div>
    <div class="toolbar"><input id="dtags" value="${esc(PAGE.tags)}" placeholder="tags, comma separated" aria-label="Tags" style="min-width:200px" ${can ? '' : 'readonly'}><span class="savestate" id="savestate" role="status">v${PAGE.version} · ${esc(PAGE.author)} · ${fmt.ago(PAGE.updated)}</span><span class="grow"></span>
      ${can ? btn('Save', 'doc-save', { icon: 'save', cls: 'primary' }) + btn('Sub-page', 'doc-newsub', { icon: 'plus' }) : ''}${btn('History', 'doc-history', { icon: 'history' })}${DS.allow_export ? btn('Export', 'doc-export', { icon: 'download' }) : ''}${can ? btn('', 'doc-pageset', { icon: 'settings', extra: 'aria-label="Page settings" title="Page settings"' }) : ''}</div><div id="dedit"></div>`;
  const host = $('#dedit'), mark = () => { if (!DIRTY) { dirty(true); setSave('Unsaved changes'); } if (DS.autosave && can) { clearTimeout(saveT); saveT = setTimeout(() => save(true), 2500); } };
  if (!can) { host.innerHTML = `<div class="card"><div class="bd md" id="rd"></div></div>`; await MD.show($('#rd'), PAGE.body, th, PAGE.editor); return; }
  ED = MD.editor(host, { value: PAGE.body, mermaidTheme: th, onChange: mark, kind: PAGE.editor });
  $('#dtitle').addEventListener('input', mark); $('#dtags').addEventListener('input', mark);
}
const payload = (extra = {}) => ({ title: $('#dtitle').value.trim() || 'Untitled', body: ED.get(), blocks: null, editor: PAGE.editor, tags: $('#dtags').value, parent_id: PAGE.parent_id, base_version: PAGE.version, ...extra });
async function save(auto) {
  if (!PAGE || !ED) return;
  clearTimeout(saveT); setSave('Saving…');
  try { const r = await api('/docs/pages/' + PAGE.id, { method: 'PUT', body: payload() }); PAGE.version = r.version; PAGE.title = $('#dtitle').value.trim() || 'Untitled'; const m = PAGES.find(p => p.id === PAGE.id); if (m) { m.title = PAGE.title; $('#dtree').innerHTML = tree(); }
    dirty(false); setSave(`Saved ${new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })} · v${r.version}`); if (!auto) OD.toast('Saved', 'ok'); }
  catch (e) { setSave(e.status === 409 ? 'Conflict — someone else saved first' : 'Save failed', 'err'); OD.toast(e.message, 'err'); }
}
Object.assign(OD.acts, {
  'doc-newpage': () => pageModal(null), 'doc-newsub': () => pageModal(PAGE.id),
  'doc-open': el => { if (DIRTY && !confirm('Discard unsaved changes on this page?')) return; dirty(false); clearTimeout(saveT); return openPage(+el.dataset.id); },
  'doc-save': () => save(false),
  'doc-history': async () => {
    const rows = await api(`/docs/pages/${PAGE.id}/versions`);
    OD.modal({ title: 'Version history', wide: true, footer: false, body: OD.table([{ h: 'Saved', f: r => fmt.date(r.created) }, { h: 'By', f: r => esc(r.author) }, { h: 'Title', f: r => esc(r.title) }, { h: 'Size', f: r => r.size + ' chars' }, { h: '', cls: 'right nowrap', f: r => btn('View', 'doc-vview', { id: r.id, cls: 'sm' }) + (OD.can('technician') ? ' ' + btn('Restore', 'doc-vrestore', { id: r.id, cls: 'sm primary' }) : '') }], rows, { empty: 'No earlier versions yet. A version is kept each time you save.' }) });
  },
  'doc-vview': async el => { const v = await api(`/docs/pages/${PAGE.id}/versions/${el.dataset.id}`); const m = OD.modal({ title: `${v.title} — ${fmt.date(v.created)}`, wide: true, footer: false, body: '<div class="md" id="vv"></div>' }); await MD.show($('#vv', m.el), v.body, DS.mermaid_theme, v.editor); },
  'doc-vrestore': el => OD.confirm('Restore this version? The current text is saved to history first, so nothing is lost.', async () => { await api(`/docs/pages/${PAGE.id}/restore/${el.dataset.id}`, { method: 'POST' }); OD.closeModals(); dirty(false); OD.toast('Restored', 'ok'); openPage(PAGE.id); }, { ok: 'Restore', danger: false }),
  'doc-export': () => { const t = PAGE.title.replace(/[^\w\- ]+/g, '').trim() || 'page', body = ED.get(), kind = PAGE.editor, ext = { markdown: 'md', html: 'html', bbcode: 'bbcode' }[kind] || 'txt';
    OD.modal({ title: 'Export', ok: 'Download', body: field('Format', 'fmt', { opts: [['src', `Source (.${ext})`], ['html', 'Web page (.html, diagrams as source)']] }),
      onOk: m => { const f = OD.formData(m).fmt; if (f === 'src') return OD.saveBlob(new Blob([body], { type: 'text/plain' }), t + '.' + ext);
        const box = document.createElement('div'); box.append(MD.sanitize(MD.docHtml(body, kind)));
        OD.saveBlob(new Blob([`<!doctype html><meta charset="utf-8"><title>${esc(PAGE.title)}</title><style>body{font:16px/1.6 system-ui,sans-serif;max-width:820px;margin:2rem auto;padding:0 1rem}pre{background:#f4f4f4;padding:1rem;overflow:auto}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 10px}blockquote{border-left:4px solid #888;margin-left:0;padding-left:1rem;color:#555}</style><h1>${esc(PAGE.title)}</h1>${box.innerHTML}`], { type: 'text/html' }), t + '.html'); } }); },
  'doc-pageset': async () => {
    await accessOptions();
    const opts = [['', '— top level —'], ...PAGES.filter(p => p.id !== PAGE.id).map(p => [p.id, p.title])];
    OD.modal({ title: 'Page settings', ok: 'Save', body: `${field('Location', 'parent_id', { value: PAGE.parent_id || '', opts })}${DS.allow_protection ? `<h3 class="mt">Password protection</h3>${field(PAGE.protected ? 'New password (blank keeps the current one)' : 'Password', 'password', { type: 'password', v: 'min:' + DS.min_password_length, hint: lockNote })}${PAGE.protected ? field('Remove password', 'remove_password', { type: 'checkbox' }) : ''}` : ''}${SPACE.published ? field('Hide from the published site', 'hide_public', { type: 'checkbox', value: PAGE.hide_public, hint: 'Use for drafts or internal notes in a published space. Its sub-pages are hidden too.' }) : ''}${accessBlock(PAGE.access, 'page')}<div class="mt">${btn('Delete page', 'doc-delpage', { icon: 'trash', cls: 'danger' })}</div>`,
      onOk: async m => { const f = OD.formData(m); PAGE.parent_id = f.parent_id ? +f.parent_id : null; await api('/docs/pages/' + PAGE.id, { method: 'PUT', body: payload({ password: f.password || null, remove_password: !!f.remove_password, access: readAccess(m), hide_public: SPACE.published ? !!f.hide_public : PAGE.hide_public }) }); dirty(false); OD.toast('Saved', 'ok'); PAGES = await api(`/docs/spaces/${SPACE.id}/pages`); openPage(PAGE.id); } });
  },
  'doc-delpage': () => OD.confirm(`Delete “${PAGE.title}”? Its sub-pages move up one level.`, async () => { await api('/docs/pages/' + PAGE.id, { method: 'DELETE' }); OD.closeModals(); dirty(false); OD.go('/docs/' + SPACE.id); }, { ok: 'Delete page' }),
});
document.addEventListener('keydown', e => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's' && ED && $('#doc-main')) { e.preventDefault(); save(false); } });
})();
