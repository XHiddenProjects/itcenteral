/* Interface language: auto-detect from the browser, or the person's choice. Packs are plain JSON files (frontend/lang/<code>.json,
   or <data folder>/lang/<code>.json, which wins) mapping the English text to the translation. Text that has no entry stays English.
   Translation is exact-match on visible text, placeholder, title and aria-label, so user data (names, tickets, code, docs) is never touched. */
(() => {
'use strict';
const I = window.OD = window.OD || {}; const L = I.i18n = { code: 'en', rtl: false, list: [], strings: null };
const SKIP = 'PRE,CODE,TEXTAREA,SCRIPT,STYLE,NOSCRIPT,.md,.mono,[data-no-i18n],[contenteditable]';
const ATTRS = ['placeholder', 'title', 'aria-label'];
const pref = () => { try { return (JSON.parse(localStorage.getItem('od_prefs') || '{}') || {}).lang || 'auto'; } catch (e) { return 'auto'; } };

/* pick a pack from the browser's preferred languages: exact (zh-TW), script/region aliases, then the base language (fr-CA -> fr) */
function detect(list) {
  const have = new Set(list.map(x => x.code.toLowerCase()));
  const alias = { 'zh-hans': 'zh-cn', 'zh-sg': 'zh-cn', 'zh-hant': 'zh-tw', 'zh-hk': 'zh-tw', 'zh-mo': 'zh-tw', zh: 'zh-cn', iw: 'he', in: 'id', no: 'nb', nn: 'nb' };
  for (const raw of (navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language || 'en'])) {
    const l = String(raw || '').toLowerCase().replace('_', '-');
    for (const c of [l, alias[l], l.split('-')[0], alias[l.split('-')[0]]]) if (c && have.has(c)) return list.find(x => x.code.toLowerCase() === c).code;
  }
  return 'en';
}
const skipped = n => { const p = n.nodeType === 3 ? n.parentElement : n; return !p || !!p.closest(SKIP); };
function trText(n) {
  const v = n.nodeValue; if (!v || !v.trim()) return;
  const m = /^(\s*)([\s\S]*?)(\s*)$/.exec(v); const t = L.strings[m[2]];
  if (t && t !== m[2] && !skipped(n)) n.nodeValue = m[1] + t + m[3];
}
function trEl(root) {
  if (root.nodeType === 3) return trText(root);
  if (root.nodeType !== 1 || root.closest(SKIP)) return;
  const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT, { acceptNode: n => n.nodeType === 1 && n.matches(SKIP) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT });
  const els = [root]; let n;
  while ((n = w.nextNode())) { if (n.nodeType === 3) trText(n); else els.push(n); }
  els.forEach(e => ATTRS.forEach(a => { const v = e.getAttribute && e.getAttribute(a); if (v && L.strings[v] && L.strings[v] !== v) e.setAttribute(a, L.strings[v]); }));
}
L.t = s => (L.strings && L.strings[s]) || s;
OD.t = L.t;
L.apply = () => {
  document.documentElement.lang = L.code; document.documentElement.dir = L.rtl ? 'rtl' : 'ltr';
  if (!L.strings) return;
  trEl(document.body);
  new MutationObserver(ms => { for (const m of ms) { if (m.type === 'childList') m.addedNodes.forEach(trEl); else if (m.type === 'characterData') trText(m.target); else if (m.type === 'attributes') trEl(m.target); } })
    .observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ATTRS });
};
L.set = code => { try { const p = JSON.parse(localStorage.getItem('od_prefs') || '{}') || {}; p.lang = code; localStorage.setItem('od_prefs', JSON.stringify(p)); } catch (e) { /* ignore */ } if (OD.savePrefs) OD.savePrefs({ lang: code }); setTimeout(() => location.reload(), 60); };
L.options = () => [['auto', OD.t('Automatic (browser language)')], ...L.list.map(x => [x.code, x.name])];
L.current = pref;

L.ready = (async () => {
  try {
    const r = await fetch('/lang/index.json', { cache: 'no-cache' }); L.list = r.ok ? await r.json() : [];
    const p = pref(); const code = p === 'auto' ? detect(L.list) : (L.list.some(x => x.code === p) ? p : 'en');
    const meta = L.list.find(x => x.code === code); L.code = code; L.rtl = !!(meta && meta.rtl);
    if (code !== 'en') { const pr = await fetch('/lang/' + encodeURIComponent(code) + '.json', { cache: 'no-cache' }); if (pr.ok) L.strings = (await pr.json()).strings || null; }
  } catch (e) { /* offline or no packs: English */ }
  const go = () => L.apply(); if (document.body) go(); else document.addEventListener('DOMContentLoaded', go);
})();
})();
