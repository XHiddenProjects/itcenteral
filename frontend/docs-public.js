/* Published documentation viewer (read-only, no sign-in). Content comes from /api/public/docs/<slug> and is rendered by the same
   safe Markdown renderer as the app: every piece of text is escaped, diagrams run in Mermaid strict mode. */
(() => {
'use strict';
const { esc, $, $$ } = OD;
const parts = location.pathname.split('/').filter(Boolean);   // ['docs', slug, '12-title']
const SLUG = decodeURIComponent(parts[1] || ''), BASE = '/docs/' + encodeURIComponent(SLUG);
let SPACE = null, PAGES = [], CUR = null;
const dark = matchMedia('(prefers-color-scheme: dark)');
const theme = () => { document.documentElement.dataset.theme = dark.matches ? 'dark' : 'light'; };
theme(); dark.addEventListener?.('change', () => { theme(); if (CUR) render(CUR); });

const slugOf = t => String(t).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60);
const href = p => `${BASE}/${p.id}-${slugOf(p.title) || 'page'}`;
const idFromPath = () => { const m = (parts[2] || '').match(/^(\d+)/); return m ? +m[1] : null; };
const get = async path => { const r = await fetch('/api/public/docs/' + path, { headers: { Accept: 'application/json' } }); if (!r.ok) { const e = new Error(r.status === 404 ? 'not found' : r.status === 429 ? 'Too many requests, please wait a minute.' : 'Could not load this page.'); e.status = r.status; throw e; } return r.json(); };

function navTree(parent = null) {
  const kids = PAGES.filter(p => (p.parent_id || null) === parent);
  return kids.map(p => `<a href="${href(p)}" data-id="${p.id}" ${CUR === p.id ? 'aria-current="page"' : ''}>${esc(p.title)}</a>${PAGES.some(c => c.parent_id === p.id) ? `<div class="kid">${navTree(p.id)}</div>` : ''}`).join('');
}
function drawNav() { $('#pd-nav').innerHTML = navTree() || '<div class="muted" style="padding:8px">No pages are published yet.</div>'; }

async function render(id, push) {
  const main = $('#pd-main'); CUR = id; drawNav();
  if (id == null) { main.innerHTML = `<h1 class="pd-title">${esc(SPACE.name)}</h1>${SPACE.description ? `<p class="pd-meta">${esc(SPACE.description)}</p>` : ''}${PAGES.length ? '<p>Choose a page from the list.</p>' : '<div class="empty">Nothing has been published here yet.</div>'}`; $('#pd-toc').innerHTML = ''; document.title = SPACE.name; return; }
  main.innerHTML = '<div class="empty">Loading…</div>';
  try {
    const p = await get(`${encodeURIComponent(SLUG)}/pages/${id}`);
    if (push) history.pushState({ id }, '', href(p));
    document.title = `${p.title} · ${SPACE.name}`;
    main.innerHTML = `<h1 class="pd-title">${esc(p.title)}</h1><div class="pd-meta">Updated ${new Date(p.updated * 1000).toLocaleDateString(undefined, { year: 'numeric', month: 'long', day: 'numeric' })}</div><div class="md" id="pd-body"></div>`;
    const body = $('#pd-body'); OD.md.mount(body, OD.md.docHtml(p.body || '', p.editor));
    const used = new Set(), heads = $$('h2,h3', body);
    heads.forEach(h => { let s = slugOf(h.textContent) || 'section'; while (used.has(s)) s += '-x'; used.add(s); h.id = s; const a = document.createElement('a'); a.className = 'anchor'; a.href = '#' + s; a.setAttribute('aria-label', 'Link to this section'); a.textContent = '#'; h.appendChild(a); });
    $('#pd-toc').innerHTML = heads.length > 1 ? '<b>On this page</b>' + heads.map(h => `<a class="${h.tagName === 'H3' ? 'l3' : ''}" href="#${h.id}">${esc(h.firstChild.textContent)}</a>`).join('') : '';
    OD.md.mermaid(body, dark.matches ? 'dark' : 'default'); OD.md.highlight(body);
    if (location.hash) $('#' + CSS.escape(location.hash.slice(1)))?.scrollIntoView();
    else if (push) window.scrollTo(0, 0);
    $('#pd-nav').classList.remove('open'); $('#pd-menu').setAttribute('aria-expanded', 'false');
  } catch (e) { main.innerHTML = `<div class="empty">${e.status === 404 ? 'This page is not available.' : esc(e.message)}</div>`; }
}

/* in-site links navigate without a full reload; everything else behaves normally */
document.addEventListener('click', e => {
  const a = e.target.closest('a[href]'); if (!a || e.ctrlKey || e.metaKey || e.shiftKey || a.target === '_blank' || a.origin !== location.origin) return;
  if (a.id === 'pd-home') { e.preventDefault(); history.pushState({}, '', BASE); render(null); return; }
  const m = a.pathname.match(new RegExp('^' + BASE.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '/(\\d+)'));
  if (m && PAGES.some(p => p.id === +m[1])) { e.preventDefault(); render(+m[1], true); }
});
addEventListener('popstate', () => render(idFromPath()));
$('#pd-menu').addEventListener('click', () => { const n = $('#pd-nav'), o = n.classList.toggle('open'); $('#pd-menu').setAttribute('aria-expanded', String(o)); });

/* search */
let st = null; const box = $('#pd-q'); let res = null;
const closeRes = () => { res && res.remove(); res = null; };
box.addEventListener('input', () => { clearTimeout(st); st = setTimeout(async () => {
  const q = box.value.trim(); closeRes(); if (q.length < 2) return;
  try { const rows = await get(`${encodeURIComponent(SLUG)}/search?q=${encodeURIComponent(q)}`); closeRes();
    res = document.createElement('div'); res.className = 'pd-results'; res.setAttribute('role', 'listbox');
    res.innerHTML = rows.length ? rows.map(r => `<a href="${href(r)}" data-id="${r.id}">${esc(r.title)}<small>${esc(r.snippet)}</small></a>`).join('') : '<div class="muted" style="padding:10px 12px">No matches</div>';
    $('#pd-search').appendChild(res); res.addEventListener('click', () => { closeRes(); box.value = ''; });
  } catch (e) { /* ignore */ } }, 250); });
document.addEventListener('keydown', e => { if (e.key === 'Escape') closeRes(); if (e.key === '/' && document.activeElement !== box && !/input|textarea/i.test(document.activeElement.tagName)) { e.preventDefault(); box.focus(); } });
$('#pd-search').addEventListener('submit', e => e.preventDefault());

(async () => {
  try {
    const d = await get(encodeURIComponent(SLUG)); SPACE = d; PAGES = d.pages;
    $('#pd-name').textContent = d.name; $('#pd-home').href = BASE;
    $('#pd-foot').textContent = `Published with ITCenteral · last updated ${new Date(d.updated * 1000).toLocaleDateString()}`;
    const want = idFromPath(); render(want && PAGES.some(p => p.id === want) ? want : (parts[2] ? null : (PAGES[0] ? PAGES[0].id : null)));
  } catch (e) { $('#pd-main').innerHTML = '<div class="empty">This documentation is not available.</div>'; $('#pd-nav').innerHTML = ''; }
})();
})();
