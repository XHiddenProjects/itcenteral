/* Markdown renderer + editors (Markdown, block, diagram). Output is built from escaped text only, so pasted
   documents cannot inject script or HTML. Mermaid is vendored and lazy-loaded (securityLevel: loose, with our own sanitiser below and a CSP that blocks inline script). */
(() => {
'use strict';
const { esc, $, $$, icon } = OD;
/* GitHub-style alert boxes:  > [!NOTE]  > [!TIP]  > [!IMPORTANT]  > [!WARNING]  > [!CAUTION]  (INFO, SUCCESS and DANGER are accepted too).
   Text after the tag becomes the title.  Icons are fixed SVG paths; the body is rendered like any other Markdown. */
const ALERTS = {
  note: ['Note', '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>'],
  tip: ['Tip', '<path d="M9 18h6M10 21h4M12 3a6 6 0 0 0-4 10.5c.7.7 1 1.5 1 2.5h6c0-1 .3-1.8 1-2.5A6 6 0 0 0 12 3z"/>'],
  important: ['Important', '<path d="M4 5h16v11H9l-5 4z"/><path d="M12 8v3M12 13.5h.01"/>'],
  warning: ['Warning', '<path d="M12 3 2 20h20z"/><path d="M12 10v4M12 17h.01"/>'],
  caution: ['Caution', '<path d="M8 3h8l5 5v8l-5 5H8l-5-5V8z"/><path d="M12 8v5M12 16h.01"/>'],
};
const MD = OD.md = {};

/* ---------- renderer ---------- */
const safeUrl = u => { u = u.trim().replace(/&amp;/g, '&'); return /^(https?:\/\/|mailto:|\/(?!\/)|#)/i.test(u) ? esc(u) : null; };
const safeImg = u => { u = u.trim().replace(/&amp;/g, '&'); return /^(\/(?!\/)|data:image\/(png|jpe?g|gif|webp);base64,)/i.test(u) ? esc(u) : null; };
function inline(s) {
  const codes = []; s = esc(s);
  s = s.replace(/`([^`\n]+)`/g, (_, c) => { codes.push(c); return `\u0000${codes.length - 1}\u0000`; });
  s = s.replace(/!\[([^\]]*)\]\(([^)\s]+)(?:\s+&quot;[^&]*&quot;)?\)/g, (m, alt, u) => { const x = safeImg(u); return x ? `<img src="${x}" alt="${alt}">` : `<a href="${safeUrl(u) || '#'}" rel="noopener noreferrer" target="_blank">${alt || u}</a>`; });
  s = s.replace(/\[([^\]]+)\]\(([^)\s]+)(?:\s+&quot;[^&]*&quot;)?\)/g, (m, t, u) => { const x = safeUrl(u); return x ? `<a href="${x}" rel="noopener noreferrer" ${x.startsWith('#') || x.startsWith('/') ? '' : 'target="_blank"'}>${t}</a>` : m; });
  s = s.replace(/(^|[\s(])(https?:\/\/[^\s<)]+)/g, (m, p, u) => `${p}<a href="${u}" rel="noopener noreferrer" target="_blank">${u}</a>`);
  s = s.replace(/\*\*([^*]+)\*\*|__([^_]+)__/g, (m, a, b) => `<strong>${a || b}</strong>`).replace(/(^|[^*\w])\*([^*\n]+)\*(?!\*)/g, '$1<em>$2</em>').replace(/(^|[^_\w])_([^_\n]+)_(?![_\w])/g, '$1<em>$2</em>').replace(/~~([^~]+)~~/g, '<del>$1</del>');
  return s.replace(/\u0000(\d+)\u0000/g, (_, i) => `<code>${codes[+i]}</code>`);
}
MD.inline = inline;
/* fenced code: the language label comes from the fence (escaped); Prism colours it after the page is mounted (MD.enhance) */
const codeBlock = (code, lang) => { const l = String(lang || '').toLowerCase().replace(/[^\w+#.-]/g, '');
  return `<pre class="line-numbers"><code class="language-${esc(l || 'none')}">${esc(code)}</code></pre>`; };
/* copy button for plain command boxes (.cb: enrolment commands, GPS reporter...). Documents use Prism's own toolbar instead. */
if (!window.__cbCopy) {
  window.__cbCopy = true;
  document.addEventListener('click', async e => {
    const b = e.target.closest && e.target.closest('[data-copy-code]'); if (!b) return;
    const code = b.parentElement.querySelector('pre code'); if (!code) return;
    const text = code.textContent;
    const ok = window.OD && OD.copyRaw ? await OD.copyRaw(text) : false;
    b.textContent = ok ? 'Copied' : 'Press Ctrl+C'; b.classList.toggle('done', ok);
    clearTimeout(b._t); b._t = setTimeout(() => { b.textContent = 'Copy'; b.classList.remove('done'); }, 1800);
  });
}
/* Prism's own copy button: route it through OD.copyRaw so it also works on plain-http installs (capture phase, replaces Prism's handler) */
if (!window.__prismCopy) {
  window.__prismCopy = true;
  document.addEventListener('click', async e => {
    const b = e.target.closest && e.target.closest('.copy-to-clipboard-button'); if (!b) return;
    const pre = b.closest('.code-toolbar') && b.closest('.code-toolbar').querySelector('pre'); const code = pre && pre.querySelector('code'); if (!code) return;
    e.stopImmediatePropagation(); e.preventDefault();
    const ok = await OD.copyRaw(code.textContent); const sp = b.querySelector('span') || b;
    sp.textContent = ok ? 'Copied!' : 'Press Ctrl+C to copy'; clearTimeout(b._t); b._t = setTimeout(() => { sp.textContent = 'Copy'; }, 2500);
  }, true);
}
MD.render = src => {
  const lines = String(src || '').replace(/\r\n?/g, '\n').split('\n'); const out = []; let i = 0;
  const isTable = (a, b) => a && b && a.includes('|') && /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(b);
  const cells = l => l.trim().replace(/^\||\|$/g, '').split('|').map(c => c.trim());
  while (i < lines.length) {
    const l = lines[i];
    if (/^\s*$/.test(l)) { i++; continue; }
    let m;
    if ((m = l.match(/^(\s*)(`{3,}|~{3,})\s*([\w-]*)/))) { // fenced block
      const fence = m[2], buf = []; i++;
      while (i < lines.length && !lines[i].trim().startsWith(fence)) buf.push(lines[i++]); i++;
      const code = buf.join('\n');
      out.push(m[3].toLowerCase() === 'mermaid' ? `<pre class="mermaid">${esc(code)}</pre>` : codeBlock(code, m[3])); continue;
    }
    if ((m = l.match(/^(#{1,6})\s+(.*?)\s*#*$/))) { out.push(`<h${m[1].length}>${inline(m[2])}</h${m[1].length}>`); i++; continue; }
    if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(l)) { out.push('<hr>'); i++; continue; }
    if (/^\s*>/.test(l)) { const buf = []; while (i < lines.length && /^\s*>/.test(lines[i])) buf.push(lines[i++].replace(/^\s*>\s?/, '')); const al = /^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION|INFO|SUCCESS|DANGER)\][ \t]*(.*)$/i.exec(buf[0] || '');
      if (al) { const k = ({ info: 'note', success: 'tip', danger: 'caution' })[al[1].toLowerCase()] || al[1].toLowerCase(), ti = al[2].trim() || ALERTS[k][0];
        out.push(`<div class="alert alert-${k}" role="note"><p class="alert-t"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ALERTS[k][1]}</svg><span>${esc(ti)}</span></p>${MD.render(buf.slice(1).join('\n'))}</div>`); continue; }
      out.push(`<blockquote>${MD.render(buf.join('\n'))}</blockquote>`); continue; }
    if (isTable(l, lines[i + 1])) {
      const head = cells(l), al = cells(lines[i + 1]).map(c => c.startsWith(':') && c.endsWith(':') ? 'center' : c.endsWith(':') ? 'right' : ''); i += 2; const body = [];
      while (i < lines.length && lines[i].includes('|') && !/^\s*$/.test(lines[i])) body.push(cells(lines[i++]));
      const td = (t, c, k) => `<${t}${al[k] ? ` style="text-align:${al[k]}"` : ''}>${inline(c)}</${t}>`;
      out.push(`<table><thead><tr>${head.map((c, k) => td('th', c, k)).join('')}</tr></thead><tbody>${body.map(r => `<tr>${head.map((_, k) => td('td', r[k] || '', k)).join('')}</tr>`).join('')}</tbody></table>`); continue;
    }
    if (/^\s*([-*+]|\d+[.)])\s+/.test(l)) { // lists with nesting by indentation
      const items = []; while (i < lines.length && (/^\s*([-*+]|\d+[.)])\s+/.test(lines[i]) || (/^\s+\S/.test(lines[i]) && items.length))) { const mm = lines[i].match(/^(\s*)([-*+]|\d+[.)])\s+(.*)/); if (mm) items.push({ ind: mm[1].replace(/\t/g, '    ').length, ord: /\d/.test(mm[2]), t: mm[3] }); else items[items.length - 1].t += ' ' + lines[i].trim(); i++; }
      const build = (idx, ind) => { let h = '', tag = null; while (idx < items.length && items[idx].ind >= ind) { const it = items[idx]; if (it.ind > ind) { const r = build(idx, it.ind); h = h.replace(/<\/li>$/, r.html + '</li>'); idx = r.idx; continue; }
        const t = it.ord ? 'ol' : 'ul'; if (!tag) { tag = t; } const task = it.t.match(/^\[([ xX])\]\s+(.*)/);
        h += task ? `<li class="task"><input type="checkbox" disabled ${task[1] !== ' ' ? 'checked' : ''}> ${inline(task[2])}</li>` : `<li>${inline(it.t)}</li>`; idx++; }
        return { html: `<${tag || 'ul'}>${h}</${tag || 'ul'}>`, idx }; };
      out.push(build(0, items[0].ind).html); continue;
    }
    const buf = []; while (i < lines.length && !/^\s*$/.test(lines[i]) && !/^(#{1,6}\s|\s*>|\s*(`{3,}|~{3,})|\s*([-*+]|\d+[.)])\s+)/.test(lines[i]) && !isTable(lines[i], lines[i + 1])) buf.push(lines[i++]);
    if (!buf.length) { buf.push(lines[i++]); }
    out.push(`<p>${buf.map(inline).join('<br>')}</p>`);
  }
  return out.join('\n');
};

/* ---------- mermaid (vendored, lazy) ---------- */
let mmP = null, mmCount = 0, mmTheme = '';
const mmLoad = () => mmP || (mmP = new Promise((res, rej) => { const s = document.createElement('script'); s.src = '/vendor/mermaid.min.js'; s.onload = () => res(window.mermaid); s.onerror = () => { mmP = null; rej(new Error('Diagram engine could not be loaded')); }; document.head.appendChild(s); }));
/* Diagram source typed in an editor is kept in memory (not in the DOM), and the rendered SVG is parsed and cleaned before it is
   attached, so text is never re-read as HTML. Mermaid runs in 'loose' mode so the full syntax works (HTML in labels, icons,
   click links); the sanitiser in mountSvg and the page CSP are what keep that safe. */
const mmSrc = new WeakMap();
MD.setDiagram = (box, text) => { mmSrc.set(box, String(text)); };
function mountSvg(box, svg) {
  // Parsed as HTML so labels like <br> do not break parsing; Mermaid labels live in <foreignObject>, so it is kept, but everything
  // that can run code (scripts, frames, on* handlers, javascript: links) is removed before the SVG is attached.
  const body = DOMPurify.sanitize(String(svg), { RETURN_DOM: true, USE_PROFILES: { svg: true, svgFilters: true, html: true }, ADD_TAGS: ['foreignObject'], HTML_INTEGRATION_POINTS: { foreignobject: true } }), el = body.querySelector('svg');
  if (!el) throw new Error('Diagram could not be drawn');
  el.querySelectorAll('script,iframe,object,embed,link,meta,base,form,style[src],animate,set').forEach(n => n.remove());
  [el, ...el.querySelectorAll('*')].forEach(n => [...n.attributes].forEach(a => { if (/^on/i.test(a.name) || (/^(?:xlink:)?href$/i.test(a.name) && /^\s*(?:javascript|data):/i.test(a.value))) n.removeAttribute(a.name); }));
  el.querySelectorAll('a').forEach(a => { a.setAttribute('rel', 'noopener noreferrer'); if (a.getAttribute('target') !== '_self') a.setAttribute('target', '_blank'); });
  box.replaceChildren(document.importNode(el, true));
}
MD.mermaid = async (root, theme) => {
  const boxes = $$('.mermaid-box', root); if (!boxes.length) return;
  let mm; try { mm = await mmLoad(); } catch (e) { boxes.forEach(b => { b.innerHTML = `<div class="mermaid-err">${esc(e.message)}</div>`; }); return; }
  const dark = getComputedStyle(document.documentElement).colorScheme.includes('dark');
  const want = (theme && theme !== 'default' ? theme : '') || (dark ? 'dark' : 'default');
  if (mmTheme !== want) { mm.initialize({ startOnLoad: false, securityLevel: 'loose', theme: want, fontFamily: 'Inter, system-ui, sans-serif', flowchart: { htmlLabels: true, useMaxWidth: true }, markdownAutoWrap: true }); mmTheme = want; }
  for (const b of boxes) {
    const src = mmSrc.has(b) ? mmSrc.get(b) : (b.dataset.src || ''); if (!src.trim()) { b.innerHTML = '<span class="muted">Empty diagram</span>'; continue; }
    try {
      const { svg } = await mm.render('mmd' + (++mmCount), src); mountSvg(b, svg);
      // Safety net: if HTML labels were measured at zero size (hidden pane, missing font), redraw them as plain SVG text.
      const bad = $$('foreignObject', b).some(f => f.textContent.trim() && b.offsetParent && (f.getBoundingClientRect().width < 1 || f.getBoundingClientRect().height < 1));
      if (bad && !/htmlLabels/.test(src)) { const r = await mm.render('mmd' + (++mmCount), '%%{init: {"flowchart":{"htmlLabels":false},"htmlLabels":false}}%%\n' + src); mountSvg(b, r.svg); }
    }
    catch (e) { document.getElementById('dmmd' + mmCount)?.remove(); b.innerHTML = `<div class="mermaid-err">Diagram error: ${esc(String(e.message || e).split('\n').slice(0, 3).join('\n'))}</div>`; }
  }
};


const DIAGRAMS = {
  Flowchart: 'flowchart TD\n  A[Start] --> B{Decision}\n  B -- Yes --> C[Do it]\n  B -- No --> D[Skip]\n  C --> E[End]\n  D --> E',
  Sequence: 'sequenceDiagram\n  participant U as User\n  participant S as Server\n  U->>S: Request\n  S-->>U: Response',
  'Network / architecture': 'flowchart LR\n  Internet((Internet)) --> FW[Firewall]\n  FW --> SW[Core switch]\n  SW --> SRV[(Servers)]\n  SW --> WIFI[Wi-Fi APs]\n  WIFI --> CL[Clients]',
  'Class': 'classDiagram\n  class Device {\n    +String name\n    +scan()\n  }\n  class Ticket\n  Device "1" --> "*" Ticket',
  State: 'stateDiagram-v2\n  [*] --> Open\n  Open --> InProgress\n  InProgress --> Resolved\n  Resolved --> [*]',
  'Entity relationship': 'erDiagram\n  DEVICE ||--o{ FINDING : has\n  DEVICE ||--o{ TICKET : raises',
  Gantt: 'gantt\n  title Rollout\n  dateFormat YYYY-MM-DD\n  section Plan\n  Design :a1, 2026-01-05, 7d\n  section Build\n  Deploy :after a1, 10d',
  Pie: 'pie title Fleet by OS\n  "Windows" : 40\n  "Linux" : 35\n  "macOS" : 25',
  Mindmap: 'mindmap\n  root((IT))\n    Network\n    Security\n    Helpdesk',
  Timeline: 'timeline\n  title Incident\n  09:00 : Alert\n  09:20 : Triage\n  10:00 : Fixed',
};
MD.DIAGRAMS = DIAGRAMS;
const diagramOpts = () => `<option value="">Insert diagram…</option>${Object.keys(DIAGRAMS).map(k => `<option>${esc(k)}</option>`).join('')}`;


/* ---------- sanitiser: everything shown from a document goes through here ----------
   Text is first cleaned by DOMPurify (vendored), then rebuilt and rebuilt element by element from an allow-list of tags,
   attributes, classes and CSS properties. Nothing the author typed is ever assigned to innerHTML. */
const HTMLNS = 'http://www.w3.org/1999/xhtml', SVGNS = 'http://www.w3.org/2000/svg';
const TAGS = new Set('a abbr b blockquote br caption code col colgroup dd del details div dl dt em figcaption figure h1 h2 h3 h4 h5 h6 hr i img input ins kbd li mark ol p pre q s samp section small span strong sub summary sup table tbody td tfoot th thead tr u ul'.split(' '));
const SVG_TAGS = new Set('svg path circle line polyline polygon rect g'.split(' '));
const DROP = new Set('script style iframe frame frameset object embed applet link meta base form textarea select option noscript template title head audio video source track canvas math xmp plaintext noembed button'.split(' '));
const ATTR_ALL = new Set(['title', 'lang', 'dir', 'role', 'data-lang', 'data-src']);
const ATTR_BY = { td: ['colspan', 'rowspan', 'align'], th: ['colspan', 'rowspan', 'align', 'scope'], ol: ['start', 'type'], details: ['open'], img: ['alt', 'width', 'height'], input: ['checked', 'disabled'], col: ['span'] };
const ATTR_SVG = new Set('viewBox width height fill stroke stroke-width stroke-linecap stroke-linejoin d cx cy r x y x1 x2 y1 y2 points rx ry'.split(' '));
const CLASS_OK = /^(?:alert(?:-[a-z]+)?|language-[\w+#.-]+|lang-[\w+#.-]+|line-numbers|task|mermaid(?:-box|-src)?|muted|center|spoiler|bb-[a-z0-9-]+)$/;
const COLOR_OK = /^(?:#[0-9a-f]{3,8}|[a-z]{3,20}|rgba?\(\s*\d{1,3}\s*,\s*\d{1,3}\s*,\s*\d{1,3}\s*(?:,\s*[\d.]+\s*)?\))$/i;
const hrefOk = u => /^(?:https?:\/\/|mailto:|\/(?!\/)|#)/i.test(u.trim());
const srcOk = u => /^(?:\/(?!\/)|data:image\/(?:png|jpe?g|gif|webp);base64,)/i.test(u.trim());
function cleanStyle(v) {
  const out = [];
  String(v).split(';').forEach(d => { const i = d.indexOf(':'); if (i < 0) return; const k = d.slice(0, i).trim().toLowerCase(), x = d.slice(i + 1).trim();
    if (k === 'text-align' && /^(?:left|right|center|justify)$/.test(x)) out.push(`text-align:${x}`);
    else if (k === 'color' && COLOR_OK.test(x)) out.push(`color:${x}`); });
  return out.join(';');
}
function cleanNode(from, to) {
  for (const n of [...from.childNodes]) {
    if (n.nodeType === 3) { to.appendChild(document.createTextNode(n.nodeValue)); continue; }
    if (n.nodeType !== 1) continue;
    const t = n.localName, svg = n.namespaceURI === SVGNS;
    if (DROP.has(t)) continue;
    if (!svg && t === 'pre' && /(?:^|\s)mermaid(?:\s|$)/.test(n.getAttribute('class') || '')) { // <pre class="mermaid"> becomes a diagram
      const d = document.createElement('div'); d.className = 'mermaid-box'; d.setAttribute('data-src', n.textContent);
      const pre = document.createElement('pre'); pre.className = 'mermaid-src'; pre.textContent = n.textContent; d.appendChild(pre); to.appendChild(d); continue; }
    if (svg ? !SVG_TAGS.has(t) : !TAGS.has(t)) { cleanNode(n, to); continue; } // unknown tag: keep its text, drop the tag
    if (t === 'input' && (n.getAttribute('type') || '').toLowerCase() !== 'checkbox') continue;
    const el = svg ? document.createElementNS(SVGNS, t) : document.createElement(t);
    for (const a of [...n.attributes]) {
      const k = a.name.toLowerCase(), v = a.value;
      if (svg) { if (ATTR_SVG.has(a.name) && !/url\s*\(|javascript:/i.test(v)) el.setAttribute(a.name, v); continue; }
      if (k === 'class') { const c = v.split(/\s+/).filter(x => CLASS_OK.test(x)); if (c.length) el.setAttribute('class', c.join(' ')); }
      else if (k === 'style') { const st = cleanStyle(v); if (st) el.setAttribute('style', st); }
      else if (k === 'href' && t === 'a') { if (hrefOk(v)) el.setAttribute('href', v.trim()); }
      else if (k === 'src' && t === 'img') { if (srcOk(v)) el.setAttribute('src', v.trim()); }
      else if (k.startsWith('aria-') || ATTR_ALL.has(k) || (ATTR_BY[t] || []).includes(k)) {
        if (/^(?:width|height|colspan|rowspan|start|span)$/.test(k) && !/^\d{1,4}$/.test(v)) continue;
        el.setAttribute(k, v); }
    }
    if (t === 'a') { el.setAttribute('rel', 'noopener noreferrer'); const h = el.getAttribute('href') || ''; if (h && !h.startsWith('#') && !h.startsWith('/')) el.setAttribute('target', '_blank'); }
    if (t === 'input') { el.setAttribute('type', 'checkbox'); el.setAttribute('disabled', ''); }
    if (t === 'svg') { el.setAttribute('aria-hidden', 'true'); }
    cleanNode(n, el); to.appendChild(el);
  }
}
MD.sanitize = html => {
  /* DOMPurify first (a second, independent filter that also parses the text without running anything), then our own allow-list rebuild */
  const body = DOMPurify.sanitize(String(html || ''), { RETURN_DOM: true });
  const frag = document.createDocumentFragment(); cleanNode(body, frag);
  frag.querySelectorAll('pre > code').forEach(c => { c.textContent = tidyCode(c.textContent); });
  return frag;
};
MD.mount = (el, html) => { el.replaceChildren(MD.sanitize(html)); };

/* ---------- BBCode ----------
   [b] [i] [u] [s] [sub] [sup] [code] [code=lang] [quote] [quote=Name] [url] [url=link] [img] [color=red] [size=1-7] [center] [left] [right]
   [list] [list=1] [*] [table] [tr] [th] [td] [h1]-[h3] [hr] [spoiler] [note] [tip] [warning] [mermaid] [noparse].  Unknown tags stay as text. */
const BB_SIMPLE = { b: 'strong', i: 'em', u: 'u', s: 'del', sub: 'sub', sup: 'sup', h1: 'h1', h2: 'h2', h3: 'h3', table: 'table', tr: 'tr', th: 'th', td: 'td', center: 'div class="center"', left: 'div style="text-align:left"', right: 'div style="text-align:right"' };
const BB_ALERT = { note: 'note', tip: 'tip', warning: 'warning', important: 'important', caution: 'caution' };
const closeOf = o => o.split(' ')[0];
MD.bbcode = src => {
  const text = String(src || '').replace(/\r\n?/g, '\n'), out = [], stack = []; let i = 0;
  const re = /\[(\/?)([a-z0-9*]+)(?:=([^\]\n]{0,300}))?\]/gi, esct = esc;
  const raw = (name, from) => { const m = new RegExp('\\[/' + name + '\\]', 'i').exec(text.slice(from)); return m ? [text.slice(from, from + m.index), from + m.index + m[0].length] : [text.slice(from), text.length]; };
  let m;
  while ((m = re.exec(text))) {
    out.push(esct(text.slice(i, m.index))); i = re.lastIndex;
    const close = !!m[1], name = m[2].toLowerCase(), arg = m[3] === undefined ? '' : m[3].trim();
    const known = name in BB_SIMPLE || name in BB_ALERT || ['code', 'quote', 'url', 'img', 'color', 'size', 'list', '*', 'hr', 'spoiler', 'mermaid', 'noparse', 'email'].includes(name);
    if (!known) { out.push(esct(m[0])); continue; }
    if (close) { // close the nearest matching open tag, closing anything opened inside it
      const k = stack.map(x => x.name).lastIndexOf(name);
      if (k < 0) { out.push(esct(m[0])); continue; }
      while (stack.length > k) { const t = stack.pop(); out.push(t.end); }
      continue; }
    if (name === 'hr') { out.push('<hr>'); continue; }
    if (name === 'noparse') { const [t, nx] = raw('noparse', i); out.push(esct(t)); i = re.lastIndex = nx; continue; }
    if (name === 'code') { const [t, nx] = raw('code', i); const l = /^[\w+#.-]{1,30}$/.test(arg) ? arg.toLowerCase() : 'none'; out.push(`<pre class="line-numbers"><code class="language-${esc(l)}">${esct(t.replace(/^\n/, ''))}</code></pre>`); i = re.lastIndex = nx; continue; }
    if (name === 'mermaid') { const [t, nx] = raw('mermaid', i); out.push(`<pre class="mermaid">${esct(t.replace(/^\n/, ''))}</pre>`); i = re.lastIndex = nx; continue; }
    if (name === 'img') { const [t, nx] = raw('img', i); const u = t.trim(); out.push(srcOk(u) ? `<img src="${esc(u)}" alt="">` : esct(m[0] + t + '[/img]')); i = re.lastIndex = nx; continue; }
    if (name === 'email') { const [t, nx] = raw('email', i); const u = t.trim(); out.push(/^[^\s@<>"]+@[^\s@<>"]+$/.test(u) ? `<a href="mailto:${esc(u)}">${esc(u)}</a>` : esct(t)); i = re.lastIndex = nx; continue; }
    if (name === 'url') {
      if (arg) { out.push(hrefOk(arg) ? `<a href="${esc(arg)}">` : '<span>'); stack.push({ name, end: hrefOk(arg) ? '</a>' : '</span>' }); }
      else { const [t, nx] = raw('url', i); const u = t.trim(); out.push(hrefOk(u) ? `<a href="${esc(u)}">${esct(u)}</a>` : esct(t)); i = re.lastIndex = nx; }
      continue; }
    if (name === 'quote') { out.push(`<blockquote>${arg ? `<p><b>${esc(arg)}</b> wrote:</p>` : ''}`); stack.push({ name, end: '</blockquote>' }); continue; }
    if (name === 'color') { out.push(COLOR_OK.test(arg) ? `<span style="color:${esc(arg)}">` : '<span>'); stack.push({ name, end: '</span>' }); continue; }
    if (name === 'size') { const n = Math.min(7, Math.max(1, parseInt(arg, 10) || 3)); out.push(`<span class="bb-size-${n}">`); stack.push({ name, end: '</span>' }); continue; }
    if (name === 'spoiler') { out.push(`<details class="spoiler"><summary>${arg ? esc(arg) : 'Spoiler'}</summary>`); stack.push({ name, end: '</details>' }); continue; }
    if (name in BB_ALERT) { const k = BB_ALERT[name]; out.push(`<div class="alert alert-${k}" role="note"><p class="alert-t">${ALERTS[k][0]}</p>`); stack.push({ name, end: '</div>' }); continue; }
    if (name === 'list') { const o = /^(1|a|A|i|I)$/.test(arg); out.push(o ? `<ol${arg === '1' ? '' : ` type="${arg}"`}>` : '<ul>'); stack.push({ name, end: o ? '</ol>' : '</ul>' }); continue; }
    if (name === '*') { const top = stack[stack.length - 1]; if (top && top.name === '*') out.push(stack.pop().end); out.push('<li>'); stack.push({ name: '*', end: '</li>' }); continue; }
    const tag = BB_SIMPLE[name]; out.push(`<${tag}>`); stack.push({ name, end: `</${closeOf(tag)}>` });
  }
  out.push(esct(text.slice(i)));
  while (stack.length) out.push(stack.pop().end);
  const pres = []; // code and diagrams keep their real new lines and tabs: hide them while line breaks become <br>
  const html = out.join('').replace(/<pre[\s\S]*?<\/pre>/g, x => { pres.push(x); return '\u0000' + (pres.length - 1) + '\u0000'; });
  return html.replace(/\n/g, '<br>').replace(/(<\/(?:pre|ul|ol|li|table|tr|blockquote|h[1-3]|details|div)>|<(?:ul|ol|table|tr)[^>]*>)<br>/g, '$1').replace(/\u0000(\d+)\u0000(?:<br>)?/g, (_, n) => pres[+n]);
};
/* the one entry point every page view uses: kind is markdown, html or bbcode (older pages without a kind are Markdown) */
/* raw HTML: what sits inside <pre><code> is code, so `<?php`, `<div>` and `&` there are shown as typed instead of being parsed as tags or comments */
const asCode = x => x.replace(/&(?!(?:[a-z][a-z0-9]*|#\d+|#x[0-9a-f]+);)/gi, '&amp;').replace(/</g, '&lt;');
const protectHtmlCode = src => String(src || '')
  .replace(/(<pre\b[^>]*>\s*<code\b[^>]*>)([\s\S]*?)(<\/code>\s*<\/pre>)/gi, (_, a, b, c) => a + asCode(b) + c)
  .replace(/(<pre\b[^>]*\bclass\s*=\s*["'][^"']*\bmermaid\b[^"']*["'][^>]*>)((?:(?!<code)[\s\S])*?)(<\/pre>)/gi, (_, a, b, c) => a + asCode(b) + c);
/* code blocks lose the indentation they were typed with and the blank lines at the start and end */
const tidyCode = t => { const lines = String(t).replace(/\r\n?/g, '\n').split('\n'); while (lines.length && !lines[0].trim()) lines.shift(); while (lines.length && !lines[lines.length - 1].trim()) lines.pop();
  const ind = lines.filter(l => l.trim()).map(l => l.match(/^[ \t]*/)[0]); let cut = ind.length ? ind.reduce((a, b) => { let i = 0; while (i < a.length && i < b.length && a[i] === b[i]) i++; return a.slice(0, i); }) : '';
  return lines.map(l => l.startsWith(cut) ? l.slice(cut.length) : l.trimStart()).join('\n').trim(); };
MD.tidyCode = tidyCode;
MD.docHtml = (src, kind) => kind === 'html' ? protectHtmlCode(src) : kind === 'bbcode' ? MD.bbcode(src) : MD.render(src);

/* ---------- Prism (vendored, lazy): every language, line numbers and a button bar on each code block ---------- */
let prismP = null;
const loadScript = src => new Promise((res, rej) => { const s = document.createElement('script'); s.src = src; s.onload = res; s.onerror = () => rej(new Error('Could not load ' + src)); document.head.appendChild(s); });
const prismLoad = () => prismP || (prismP = (async () => {
  window.Prism = { manual: true, disableWorkerMessageHandler: true };
  await loadScript('/vendor/prism/prism.bundle.min.js');
  const P = window.Prism; P.plugins.autoloader.languages_path = '/vendor/prism/components/';
  const btn = (label, title, fn) => env => { const b = document.createElement('button'); b.type = 'button'; b.textContent = label; b.title = title; b.addEventListener('click', () => fn(env, b)); return b; };
  P.plugins.toolbar.registerButton('wrap', btn('Wrap', 'Wrap long lines', (env, b) => { const pre = env.element.parentElement; pre.classList.toggle('wrap'); b.textContent = pre.classList.contains('wrap') ? 'No wrap' : 'Wrap'; window.dispatchEvent(new Event('resize')); }));
  P.plugins.toolbar.registerButton('download', btn('Download', 'Download this code as a file', env => { OD.saveBlob(new Blob([env.element.textContent], { type: 'text/plain' }), 'code-' + ((env.language || 'text').replace(/[^\w-]/g, '') || 'text') + '.txt'); }));
  return P;
})().catch(e => { prismP = null; throw e; }));
let langP = null;
MD.languages = () => langP || (langP = fetch('/vendor/prism/languages.json').then(r => r.json()).then(j => j.languages).catch(() => ({ bash: 'Bash', powershell: 'PowerShell', python: 'Python', javascript: 'JavaScript', json: 'JSON', yaml: 'YAML', sql: 'SQL', markup: 'HTML / XML', css: 'CSS' })));
/* colour every code block under root (a no-op for blocks already done or very large) */
MD.highlight = async root => {
  const codes = $$('pre > code', root).filter(c => !c.closest('.mermaid-box') && !c.dataset.hl && c.textContent.length < 150000); if (!codes.length) return;
  let P; try { P = await prismLoad(); } catch (e) { return; }
  codes.forEach(c => { c.dataset.hl = '1'; c.parentElement.classList.add('line-numbers'); if (!/(?:^|\s)language-/.test(c.className)) c.className = 'language-none'; try { P.highlightElement(c); } catch (e) { /* leave the block plain */ } });
};
/* show a document: sanitise, mount, then diagrams and syntax colours */
MD.show = (el, src, theme, kind) => { MD.mount(el, MD.docHtml(src, kind)); return Promise.all([MD.mermaid(el, theme), MD.highlight(el)]); };

/* ---------- editors: Markdown, HTML, BBCode (tabs, line numbers, live preview) ---------- */
const wrap = (ta, a, b = a, ph = 'text') => {
  const s = ta.selectionStart, e = ta.selectionEnd, sel = ta.value.slice(s, e) || ph;
  ta.setRangeText(a + sel + b, s, e, 'end'); ta.setSelectionRange(s + a.length, s + a.length + sel.length); ta.focus(); ta.dispatchEvent(new Event('input'));
};
const linePrefix = (ta, p) => {
  const s = ta.selectionStart, e = ta.selectionEnd, v = ta.value, a = v.lastIndexOf('\n', s - 1) + 1; let b = v.indexOf('\n', e); if (b < 0) b = v.length;
  const blk = v.slice(a, b).split('\n').map((l, i) => typeof p === 'function' ? p(l, i) : p + l).join('\n'); ta.setRangeText(blk, a, b, 'select'); ta.focus(); ta.dispatchEvent(new Event('input'));
};
const insertAt = (ta, text) => { const s = ta.selectionStart; const pre = s && ta.value[s - 1] !== '\n' ? '\n\n' : ''; ta.setRangeText(pre + text + '\n', s, ta.selectionEnd, 'end'); ta.focus(); ta.dispatchEvent(new Event('input')); };
const put = (ta, text) => { ta.setRangeText(text, ta.selectionStart, ta.selectionEnd, 'end'); ta.focus(); ta.dispatchEvent(new Event('input')); };
const ask = (ta, a, b, ph) => wrap(ta, a, b, ph);

const TB_MD = [['bold', 'Bold (Ctrl+B)', t => wrap(t, '**')], ['italic', 'Italic (Ctrl+I)', t => wrap(t, '*')], ['code', 'Inline code', t => wrap(t, '`', '`', 'code')], null,
  ['H1', 'Heading 1', t => linePrefix(t, '# ')], ['H2', 'Heading 2', t => linePrefix(t, '## ')], ['H3', 'Heading 3', t => linePrefix(t, '### ')], null,
  ['list', 'Bulleted list', t => linePrefix(t, '- ')], ['1.', 'Numbered list', t => linePrefix(t, (l, i) => `${i + 1}. ${l}`)], ['☑', 'Task list', t => linePrefix(t, '- [ ] ')], ['quote', 'Quote', t => linePrefix(t, '> ')],
  ['alert', 'Alert box', t => insertAt(t, '> [!NOTE]\n> Text')], null,
  ['link', 'Link (Ctrl+K)', t => { const s = t.selectionStart, sel = t.value.slice(s, t.selectionEnd) || 'link text'; t.setRangeText(`[${sel}](https://)`, s, t.selectionEnd, 'end'); t.focus(); t.dispatchEvent(new Event('input')); }],
  ['grid', 'Table', t => insertAt(t, '| Column A | Column B |\n| --- | --- |\n| Cell | Cell |')], ['—', 'Divider', t => insertAt(t, '---')]];
const TB_HTML = [['bold', 'Bold', t => wrap(t, '<strong>', '</strong>')], ['italic', 'Italic', t => wrap(t, '<em>', '</em>')], ['underline', 'Underline', t => wrap(t, '<u>', '</u>')], ['code', 'Inline code', t => wrap(t, '<code>', '</code>', 'code')], null,
  ['H1', 'Heading 1', t => wrap(t, '<h1>', '</h1>', 'Heading')], ['H2', 'Heading 2', t => wrap(t, '<h2>', '</h2>', 'Heading')], ['H3', 'Heading 3', t => wrap(t, '<h3>', '</h3>', 'Heading')], ['para', 'Paragraph', t => wrap(t, '<p>', '</p>')], null,
  ['list', 'Bulleted list', t => insertAt(t, '<ul>\n\t<li>Item</li>\n\t<li>Item</li>\n</ul>')], ['1.', 'Numbered list', t => insertAt(t, '<ol>\n\t<li>Item</li>\n\t<li>Item</li>\n</ol>')], ['quote', 'Quote', t => wrap(t, '<blockquote>', '</blockquote>', 'Quote')],
  ['alert', 'Alert box', t => insertAt(t, '<div class="alert alert-note"><p class="alert-t">Note</p><p>Text</p></div>')], null,
  ['link', 'Link', t => wrap(t, '<a href="https://">', '</a>', 'link text')], ['image', 'Image (from this server or a data: image)', t => put(t, '<img src="/kb/dashboard.png" alt="Description">')],
  ['grid', 'Table', t => insertAt(t, '<table>\n\t<thead><tr><th>Column A</th><th>Column B</th></tr></thead>\n\t<tbody><tr><td>Cell</td><td>Cell</td></tr></tbody>\n</table>')], ['—', 'Divider', t => insertAt(t, '<hr>')]];
const TB_BB = [['bold', 'Bold', t => wrap(t, '[b]', '[/b]')], ['italic', 'Italic', t => wrap(t, '[i]', '[/i]')], ['underline', 'Underline', t => wrap(t, '[u]', '[/u]')], ['strike', 'Strikethrough', t => wrap(t, '[s]', '[/s]')], ['code', 'Inline code', t => wrap(t, '[code]', '[/code]', 'code')], null,
  ['H1', 'Heading 1', t => wrap(t, '[h1]', '[/h1]', 'Heading')], ['H2', 'Heading 2', t => wrap(t, '[h2]', '[/h2]', 'Heading')], ['H3', 'Heading 3', t => wrap(t, '[h3]', '[/h3]', 'Heading')], null,
  ['list', 'Bulleted list', t => insertAt(t, '[list]\n[*] Item\n[*] Item\n[/list]')], ['1.', 'Numbered list', t => insertAt(t, '[list=1]\n[*] Item\n[*] Item\n[/list]')], ['quote', 'Quote', t => wrap(t, '[quote]', '[/quote]', 'Quote')],
  ['alert', 'Alert box', t => wrap(t, '[note]', '[/note]', 'Text')], null,
  ['link', 'Link', t => wrap(t, '[url=https://]', '[/url]', 'link text')], ['image', 'Image', t => put(t, '[img]/kb/dashboard.png[/img]')], ['color', 'Colour', t => wrap(t, '[color=red]', '[/color]')], ['center', 'Centre', t => wrap(t, '[center]', '[/center]')],
  ['grid', 'Table', t => insertAt(t, '[table]\n[tr][th]Column A[/th][th]Column B[/th][/tr]\n[tr][td]Cell[/td][td]Cell[/td][/tr]\n[/table]')], ['—', 'Divider', t => insertAt(t, '[hr]')], ['spoiler', 'Spoiler', t => wrap(t, '[spoiler=Title]', '[/spoiler]', 'Hidden text')]];
const TOOLBARS = { markdown: TB_MD, html: TB_HTML, bbcode: TB_BB };
const CODE_FENCE = { markdown: (l, c) => '```' + l + '\n' + c + '\n```', html: (l, c) => `<pre><code class="language-${l || 'none'}">${esc(c)}</code></pre>`, bbcode: (l, c) => `[code${l ? '=' + l : ''}]\n${c}\n[/code]` };
const DIAGRAM_FENCE = { markdown: d => '```mermaid\n' + d + '\n```', html: d => '<pre class="mermaid">\n' + esc(d) + '\n</pre>', bbcode: d => '[mermaid]\n' + d + '\n[/mermaid]' };
const COMMON_LANGS = ['bash', 'powershell', 'batch', 'python', 'javascript', 'typescript', 'json', 'yaml', 'sql', 'markup', 'css', 'docker', 'diff', 'markdown', 'ini', 'toml', 'c', 'cpp', 'csharp', 'java', 'go', 'rust', 'php', 'ruby', 'lua', 'kotlin', 'swift', 'nginx', 'apacheconf', 'regex', 'xml-doc'];
const KIND_NAME = { markdown: 'Markdown', html: 'HTML', bbcode: 'BBCode' };
const TBI = { bold: 'bold', italic: 'italic', code: 'code', link: 'link', list: 'list', quote: 'quote', grid: 'grid', image: 'image', underline: 'tb-underline', strike: 'tb-strike', color: 'palette', center: 'tb-center', spoiler: 'eye', alert: 'alert', para: 'tb-para' };
const bar = kind => TOOLBARS[kind].map((b, i) => b ? `<button type="button" class="btn ghost sm" title="${esc(b[1])}" aria-label="${esc(b[1])}" data-tb="${i}">${TBI[b[0]] ? icon(TBI[b[0]]) : esc(b[0])}</button>` : '<span class="ed-sep" aria-hidden="true"></span>').join('');

/* a textarea with a line-number gutter, real Tab characters (Esc then Tab leaves the box) and indent/outdent of whole selections */
function codeArea(ta, { onInput } = {}) {
  const wrapEl = document.createElement('div'); wrapEl.className = 'ed-code';
  const gut = document.createElement('div'); gut.className = 'ed-gutter'; gut.setAttribute('aria-hidden', 'true');
  ta.parentNode.insertBefore(wrapEl, ta); wrapEl.append(gut, ta); ta.setAttribute('wrap', 'off'); ta.spellcheck = false;
  let lines = 0, trap = true;
  const number = () => { const n = ta.value.split('\n').length; if (n !== lines) { lines = n; gut.textContent = Array.from({ length: n }, (_, i) => i + 1).join('\n'); gut.style.minWidth = (String(n).length + 1.4) + 'ch'; } gut.scrollTop = ta.scrollTop; };
  ta.addEventListener('scroll', () => { gut.scrollTop = ta.scrollTop; });
  ta.addEventListener('input', () => { number(); onInput && onInput(); });
  ta.addEventListener('keydown', e => {
    if (e.key === 'Escape') { trap = false; return; }
    if (e.key !== 'Tab' || e.ctrlKey || e.metaKey || e.altKey) { trap = true; return; }
    if (!trap) { trap = true; return; } // Esc was pressed: let Tab move focus
    e.preventDefault();
    const v = ta.value, s = ta.selectionStart, en = ta.selectionEnd, multi = v.slice(s, en).includes('\n');
    if (!e.shiftKey && !multi) { ta.setRangeText('\t', s, en, 'end'); }
    else { const a = v.lastIndexOf('\n', s - 1) + 1; let b = v.indexOf('\n', en); if (b < 0) b = v.length;
      const blk = v.slice(a, b).split('\n').map(l => e.shiftKey ? l.replace(/^(?:\t| {1,4})/, '') : '\t' + l).join('\n'); ta.setRangeText(blk, a, b, 'select'); }
    ta.dispatchEvent(new Event('input'));
  });
  number();
  return { number };
}
/* kind: markdown | html | bbcode */
MD.editor = (host, { value = '', onChange, mermaidTheme, readOnly, kind = 'markdown' } = {}) => {
  if (!TOOLBARS[kind]) kind = 'markdown';
  const tb = TOOLBARS[kind];
  host.replaceChildren();
  host.insertAdjacentHTML('beforeend', `<div class="ed"><div class="ed-bar" role="toolbar" aria-label="${KIND_NAME[kind]} formatting">${bar(kind)}
    <select data-cb aria-label="Insert a code block with syntax highlighting" style="width:auto;padding:3px 8px"><option value="">Code block…</option></select>
    <select data-dg aria-label="Insert diagram" style="width:auto;padding:3px 8px">${diagramOpts()}</select><span class="grow"></span>
    <button type="button" class="btn ghost sm" data-vm="only-edit">Write</button><button type="button" class="btn ghost sm" data-vm="">Split</button><button type="button" class="btn ghost sm" data-vm="only-view">Preview</button></div>
    <div class="ed-split"><textarea class="ed-src" aria-label="${KIND_NAME[kind]} source" ${readOnly ? 'readonly' : ''}></textarea><div class="ed-prev md" aria-live="off"></div></div>
    <p class="hint ed-hint">${KIND_NAME[kind]} · Tab inserts a tab, Shift+Tab removes one, Esc then Tab leaves the box.</p></div>`);
  const ta = $('.ed-src', host), pv = $('.ed-prev', host), split = $('.ed-split', host); ta.value = value; let t = null;
  const paint = () => MD.show(pv, ta.value, mermaidTheme, kind);
  codeArea(ta, { onInput: () => { onChange && onChange(ta.value); clearTimeout(t); t = setTimeout(paint, 250); } });
  const sel = $('[data-cb]', host);
  MD.languages().then(all => {
    const common = COMMON_LANGS.filter(k => all[k]), rest = Object.keys(all).filter(k => !common.includes(k)).sort((a, b) => String(all[a]).localeCompare(String(all[b])));
    const og = (label, keys) => { const g = document.createElement('optgroup'); g.label = label; keys.forEach(k => { const o = document.createElement('option'); o.value = k; o.textContent = all[k]; g.appendChild(o); }); return g; };
    sel.append(og('Common', common), og('All languages', rest));
  });
  sel.addEventListener('change', e => { const k = e.target.value; e.target.selectedIndex = 0; if (k) insertAt(ta, CODE_FENCE[kind](k, 'code')); });
  ta.addEventListener('keydown', e => {
    if (!(e.ctrlKey || e.metaKey)) return;
    if (kind === 'markdown') { if (e.key === 'b') { e.preventDefault(); wrap(ta, '**'); } else if (e.key === 'i') { e.preventDefault(); wrap(ta, '*'); } else if (e.key === 'k') { e.preventDefault(); tb.find(b => b && b[0] === 'link')[2](ta); } }
    else if (e.key === 'b') { e.preventDefault(); tb[0][2](ta); } else if (e.key === 'i') { e.preventDefault(); tb[1][2](ta); }
  });
  if (kind === 'markdown') ta.addEventListener('keydown', e => { if (e.key !== 'Enter' || e.ctrlKey || e.metaKey) return; // continue lists
    const v = ta.value, s = ta.selectionStart, ls = v.lastIndexOf('\n', s - 1) + 1, m = v.slice(ls, s).match(/^(\s*)([-*+]|\d+\.)\s(\[[ x]\]\s)?(.*)$/);
    if (m && s === ta.selectionEnd) { e.preventDefault(); if (!m[4]) { ta.setRangeText('', ls, s, 'end'); } else { const n = /\d/.test(m[2]) ? (parseInt(m[2]) + 1) + '.' : m[2]; ta.setRangeText(`\n${m[1]}${n} ${m[3] ? '[ ] ' : ''}`, s, s, 'end'); } ta.dispatchEvent(new Event('input')); } });
  host.addEventListener('click', e => {
    const b = e.target.closest('[data-tb]'); if (b) { e.preventDefault(); const def = tb[+b.dataset.tb]; def && def[2](ta); }
    const v = e.target.closest('[data-vm]'); if (v) split.className = 'ed-split ' + v.dataset.vm;
  });
  const dg = $('[data-dg]', host); if (dg) dg.addEventListener('change', e => { const k = e.target.value; if (k) insertAt(ta, DIAGRAM_FENCE[kind](DIAGRAMS[k])); e.target.value = ''; });
  paint();
  return { get: () => ta.value, set: v => { ta.value = v; ta.dispatchEvent(new Event('input')); }, focus: () => ta.focus(), refresh: paint, kind };
};
MD.KINDS = KIND_NAME;
})();
