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
/* fenced code: highlighted by hl.js when the language is known (the label comes from the fence, escaped) */
const codeBlock = (code, lang) => { const l = String(lang || '').toLowerCase().replace(/[^\w+#.-]/g, '');
  const hi = window.ITCHighlight ? window.ITCHighlight(code, l) : esc(code);
  return `<div class="cb"><button type="button" class="cb-copy" data-copy-code aria-label="Copy code to clipboard">Copy</button><pre${l ? ` data-lang="${esc(l)}"` : ''}><code${l ? ` class="lang-${esc(l)}"` : ''}>${hi}</code></pre></div>`; };
/* one delegated handler for every rendered code block (app, editors preview and the public docs site) */
if (!window.__cbCopy) {
  window.__cbCopy = true;
  document.addEventListener('click', async e => {
    const b = e.target.closest && e.target.closest('[data-copy-code]'); if (!b) return;
    const code = b.parentElement.querySelector('pre code'); if (!code) return;
    const text = code.textContent;
    let ok = false;
    try { await navigator.clipboard.writeText(text); ok = true; } catch (x) {
      const t = document.createElement('textarea'); t.value = text; t.setAttribute('readonly', ''); t.style.cssText = 'position:fixed;opacity:0';
      document.body.appendChild(t); t.select(); try { ok = document.execCommand('copy'); } catch (y) { ok = false; } t.remove();
    }
    b.textContent = ok ? 'Copied' : 'Press Ctrl+C'; b.classList.toggle('done', ok);
    clearTimeout(b._t); b._t = setTimeout(() => { b.textContent = 'Copy'; b.classList.remove('done'); }, 1800);
  });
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
      out.push(m[3].toLowerCase() === 'mermaid' ? `<div class="mermaid-box" data-src="${esc(code)}"><pre class="mermaid-src">${esc(code)}</pre></div>` : codeBlock(code, m[3])); continue;
    }
    if ((m = l.match(/^(#{1,6})\s+(.*?)\s*#*$/))) { out.push(`<h${m[1].length}>${inline(m[2])}</h${m[1].length}>`); i++; continue; }
    if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(l)) { out.push('<hr>'); i++; continue; }
    if (/^\s*>/.test(l)) { const buf = []; while (i < lines.length && /^\s*>/.test(lines[i])) buf.push(lines[i++].replace(/^\s*>\s?/, '')); const al = /^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION|INFO|SUCCESS|DANGER)\][ \t]*(.*)$/i.exec(buf[0] || '');
      if (al) { const rawK = ({ info: 'note', success: 'tip', danger: 'caution' })[al[1].toLowerCase()] || al[1].toLowerCase(); const k = Object.prototype.hasOwnProperty.call(ALERTS, rawK) ? rawK : 'note'; const ti = al[2].trim() || ALERTS[k][0];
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
  const doc = new DOMParser().parseFromString(svg, 'text/html'), el = doc.body.querySelector('svg');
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
const sanitizeRenderedDom = root => {
  const blockedTags = new Set(['script', 'style', 'iframe', 'object', 'embed', 'link', 'meta', 'base', 'form']);
  root.querySelectorAll('*').forEach(node => {
    const tag = node.tagName.toLowerCase();
    if (blockedTags.has(tag)) { node.remove(); return; }
    [...node.attributes].forEach(attr => {
      const n = attr.name.toLowerCase(), v = attr.value || '';
      if (n.startsWith('on')) node.removeAttribute(attr.name);
      else if ((n === 'href' || n === 'src' || n === 'xlink:href') && /^\s*(javascript:|vbscript:|data:text\/html)/i.test(v)) node.removeAttribute(attr.name);
    });
  });
};
MD.show = (el, src, theme) => {
  const tmp = document.createElement('div');
  tmp.innerHTML = MD.render(src);
  sanitizeRenderedDom(tmp);
  el.replaceChildren(...tmp.childNodes);
  return MD.mermaid(el, theme);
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

/* ---------- Markdown editor ---------- */
const wrap = (ta, a, b = a, ph = 'text') => {
  const s = ta.selectionStart, e = ta.selectionEnd, sel = ta.value.slice(s, e) || ph;
  ta.setRangeText(a + sel + b, s, e, 'end'); ta.setSelectionRange(s + a.length, s + a.length + sel.length); ta.focus(); ta.dispatchEvent(new Event('input'));
};
const linePrefix = (ta, p) => {
  const s = ta.selectionStart, e = ta.selectionEnd, v = ta.value, a = v.lastIndexOf('\n', s - 1) + 1; let b = v.indexOf('\n', e); if (b < 0) b = v.length;
  const blk = v.slice(a, b).split('\n').map((l, i) => typeof p === 'function' ? p(l, i) : p + l).join('\n'); ta.setRangeText(blk, a, b, 'select'); ta.focus(); ta.dispatchEvent(new Event('input'));
};
const insertAt = (ta, text) => { const s = ta.selectionStart; const pre = s && ta.value[s - 1] !== '\n' ? '\n\n' : ''; ta.setRangeText(pre + text + '\n', s, ta.selectionEnd, 'end'); ta.focus(); ta.dispatchEvent(new Event('input')); };
const TB = [['bold', 'Bold (Ctrl+B)', t => wrap(t, '**')], ['italic', 'Italic (Ctrl+I)', t => wrap(t, '*')], ['code', 'Inline code', t => wrap(t, '`', '`', 'code')], null,
  ['H1', 'Heading 1', t => linePrefix(t, '# ')], ['H2', 'Heading 2', t => linePrefix(t, '## ')], ['H3', 'Heading 3', t => linePrefix(t, '### ')], null,
  ['list', 'Bulleted list', t => linePrefix(t, '- ')], ['1.', 'Numbered list', t => linePrefix(t, (l, i) => `${i + 1}. ${l}`)], ['☑', 'Task list', t => linePrefix(t, '- [ ] ')], ['quote', 'Quote', t => linePrefix(t, '> ')], ['alert', 'Alert box (> [!NOTE], TIP, IMPORTANT, WARNING, CAUTION)', t => linePrefix(t, (l, i) => (i ? '> ' : '> [!NOTE]\n> ') + l)], null,
  ['link', 'Link (Ctrl+K)', t => { const s = t.selectionStart, sel = t.value.slice(s, t.selectionEnd) || 'link text'; t.setRangeText(`[${sel}](https://)`, s, t.selectionEnd, 'end'); t.focus(); t.dispatchEvent(new Event('input')); }],
  ['grid', 'Table', t => insertAt(t, '| Column A | Column B |\n| --- | --- |\n| Cell | Cell |')], ['code', 'Code block', t => insertAt(t, '```\ncode\n```'), 'file'], ['—', 'Divider', t => insertAt(t, '---')]];
MD.editor = (host, { value = '', onChange, mermaidTheme, readOnly } = {}) => {
  host.innerHTML = `<div class="ed"><div class="ed-bar" role="toolbar" aria-label="Formatting">${TB.map(b => b ? `<button type="button" class="btn ghost sm" title="${esc(b[1])}" aria-label="${esc(b[1])}" data-tb="${esc(b[0])}">${['bold', 'italic', 'code', 'link', 'grid', 'list', 'quote'].includes(b[0]) ? icon(b[3] || b[0]) : esc(b[3] ? 'Code' : b[0])}</button>` : '<span class="sep"></span>').join('')}
    <select data-cb aria-label="Insert code block with highlighting" style="width:auto;padding:3px 8px"><option value="">Code block…</option>${(window.ITCHighlight ? window.ITCHighlight.languages : []).map(([k, l]) => `<option value="${esc(k)}">${esc(l)}</option>`).join('')}</select>
    <select data-dg aria-label="Insert diagram" style="width:auto;padding:3px 8px">${diagramOpts()}</select><span class="grow"></span>
    <button type="button" class="btn ghost sm" data-vm="only-edit">Write</button><button type="button" class="btn ghost sm" data-vm="">Split</button><button type="button" class="btn ghost sm" data-vm="only-view">Preview</button></div>
    <div class="ed-split"><textarea class="ed-src" spellcheck="true" aria-label="Markdown source" ${readOnly ? 'readonly' : ''}></textarea><div class="ed-prev md" aria-live="off"></div></div></div>`;
  const ta = $('.ed-src', host), pv = $('.ed-prev', host), split = $('.ed-split', host); ta.value = value; let t = null;
  $('[data-cb]', host).addEventListener('change', e => { const k = e.target.value; e.target.selectedIndex = 0; insertAt(ta, '```' + k + '\ncode\n```'); });
  const paint = () => MD.show(pv, ta.value, mermaidTheme);
  ta.addEventListener('input', () => { onChange && onChange(ta.value); clearTimeout(t); t = setTimeout(paint, 250); });
  ta.addEventListener('keydown', e => {
    if (e.ctrlKey || e.metaKey) { if (e.key === 'b') { e.preventDefault(); wrap(ta, '**'); } else if (e.key === 'i') { e.preventDefault(); wrap(ta, '*'); } else if (e.key === 'k') { e.preventDefault(); TB.find(b => b && b[0] === 'link')[2](ta); } }
    else if (e.key === 'Tab') { e.preventDefault(); linePrefix(ta, e.shiftKey ? l => l.replace(/^( {1,2}|\t)/, '') : l => '  ' + l); }
    else if (e.key === 'Enter') { const v = ta.value, s = ta.selectionStart, ls = v.lastIndexOf('\n', s - 1) + 1, m = v.slice(ls, s).match(/^(\s*)([-*+]|\d+\.)\s(\[[ x]\]\s)?(.*)$/); // continue lists
      if (m && s === ta.selectionEnd) { e.preventDefault(); if (!m[4]) { ta.setRangeText('', ls, s, 'end'); } else { const n = /\d/.test(m[2]) ? (parseInt(m[2]) + 1) + '.' : m[2]; ta.setRangeText(`\n${m[1]}${n} ${m[3] ? '[ ] ' : ''}`, s, s, 'end'); } ta.dispatchEvent(new Event('input')); } }
  });
  host.addEventListener('click', e => { const b = e.target.closest('[data-tb]'); if (b) { e.preventDefault(); const def = TB.find(x => x && x[0] === b.dataset.tb); def && def[2](ta); } const v = e.target.closest('[data-vm]'); if (v) split.className = 'ed-split ' + v.dataset.vm; });
  $('[data-dg]', host).addEventListener('change', e => { const k = e.target.value; if (k) insertAt(ta, '```mermaid\n' + DIAGRAMS[k] + '\n```'); e.target.value = ''; });
  paint();
  return { get: () => ta.value, set: v => { ta.value = v; paint(); }, focus: () => ta.focus(), refresh: paint };
};

/* ---------- diagram editor (whole page is one Mermaid diagram) ---------- */
MD.diagram = (host, { value = '', onChange, mermaidTheme, readOnly } = {}) => {
  host.innerHTML = `<div class="ed"><div class="ed-bar"><select data-dg aria-label="Start from a template" style="width:auto;padding:3px 8px">${diagramOpts().replace('Insert diagram…', 'Start from template…')}</select><span class="grow"></span><button type="button" class="btn ghost sm" data-svg>${icon('download')} SVG</button></div>
    <div class="ed-split"><textarea class="ed-src" spellcheck="false" aria-label="Mermaid source" ${readOnly ? 'readonly' : ''}></textarea><div class="ed-prev md"><div class="mermaid-box"></div></div></div></div>`;
  const ta = $('.ed-src', host), box = $('.mermaid-box', host); ta.value = value || DIAGRAMS.Flowchart; let t = null;
  const paint = () => { MD.setDiagram(box, ta.value); return MD.mermaid(host, mermaidTheme); };
  ta.addEventListener('input', () => { onChange && onChange(ta.value); clearTimeout(t); t = setTimeout(paint, 350); });
  ta.addEventListener('keydown', e => { if (e.key === 'Tab') { e.preventDefault(); ta.setRangeText('  ', ta.selectionStart, ta.selectionEnd, 'end'); } });
  $('[data-dg]', host).addEventListener('change', e => { const k = e.target.value; if (k && (!ta.value.trim() || confirm('Replace the current diagram with this template?'))) { ta.value = DIAGRAMS[k]; ta.dispatchEvent(new Event('input')); } e.target.value = ''; });
  $('[data-svg]', host).addEventListener('click', () => { const s = $('svg', box); if (s) OD.saveBlob(new Blob([new XMLSerializer().serializeToString(s)], { type: 'image/svg+xml' }), 'diagram.svg'); else OD.toast('Nothing to export yet', 'err'); });
  paint(); if (onChange && !value) onChange(ta.value);
  return { get: () => ta.value, set: v => { ta.value = v; paint(); }, refresh: paint };
};

/* ---------- block editor ---------- */
const BT = [['text', 'Text'], ['h1', 'Heading 1'], ['h2', 'Heading 2'], ['h3', 'Heading 3'], ['bullets', 'Bulleted list'], ['numbers', 'Numbered list'], ['todo', 'To-do list'], ['quote', 'Quote'], ['callout', 'Callout'], ['code', 'Code'], ['diagram', 'Diagram'], ['table', 'Table'], ['divider', 'Divider']];
const bid = () => Math.random().toString(36).slice(2, 9);
MD.blocksToMarkdown = blocks => (blocks || []).map(b => {
  const t = b.text || '', ls = t.split('\n');
  switch (b.type) {
    case 'h1': return '# ' + t; case 'h2': return '## ' + t; case 'h3': return '### ' + t;
    case 'bullets': return ls.map(l => '- ' + l).join('\n'); case 'numbers': return ls.map((l, i) => `${i + 1}. ${l}`).join('\n');
    case 'todo': return ls.map(l => (/^\[x\]\s/i.test(l) ? '- [x] ' + l.slice(4) : '- [ ] ' + l.replace(/^\[ \]\s/, ''))).join('\n');
    case 'quote': return ls.map(l => '> ' + l).join('\n'); case 'callout': return '> [!NOTE]\n' + ls.map(l => '> ' + l).join('\n');
    case 'code': return '```' + (/^[\w+#.-]{1,20}$/.test(b.lang || '') ? b.lang : '') + '\n' + t + '\n```'; case 'diagram': return '```mermaid\n' + t + '\n```'; case 'divider': return '---';
    case 'table': { const rows = ls.map(l => l.split('|').map(c => c.trim())); if (!rows.length) return ''; const w = Math.max(...rows.map(r => r.length)); const pad = r => '| ' + Array.from({ length: w }, (_, i) => r[i] || '').join(' | ') + ' |'; return [pad(rows[0]), '| ' + Array(w).fill('---').join(' | ') + ' |', ...rows.slice(1).map(pad)].join('\n'); }
    default: return t;
  }
}).join('\n\n');
MD.blocks = (host, { blocks, onChange, mermaidTheme, readOnly } = {}) => {
  let list = (blocks && blocks.length ? blocks : [{ id: bid(), type: 'text', text: '' }]).map(b => ({ id: b.id || bid(), type: b.type || 'text', text: b.text || '', ...(b.lang ? { lang: String(b.lang) } : {}) }));
  const changed = () => onChange && onChange(list);
  const body = b => {
    if (b.type === 'divider') return '<hr style="border:0;border-top:2px solid var(--border);margin:12px 0">';
    const ph = { bullets: 'One item per line', numbers: 'One item per line', todo: 'One task per line; start with [x] when done', code: 'code', diagram: 'Mermaid source, e.g. flowchart TD; A-->B', table: 'Cells separated by |, one row per line; first row is the header', callout: 'Callout text', quote: 'Quote', h1: 'Heading', h2: 'Heading', h3: 'Heading' }[b.type] || "Type something…";
    return `<textarea class="${b.type}" rows="${Math.max(1, b.text.split('\n').length)}" placeholder="${esc(ph)}" aria-label="${esc(b.type)} block" ${readOnly ? 'readonly' : ''} data-t>${esc(b.text)}</textarea>${b.type === 'code' && b.lang && window.ITCHighlight ? `<div class="md code-prev" style="margin-top:6px">${codeBlock(b.text, b.lang)}</div>` : ''}${b.type === 'diagram' ? `<div class="md" style="margin-top:6px"><div class="mermaid-box" data-src="${esc(b.text)}"></div></div>` : ''}`;
  };
  const draw = (focusId) => {
    host.innerHTML = `<div class="ed"><div class="blocks">${list.map((b, i) => `<div class="blk ${b.type === 'callout' ? 'callout-box' : ''}" data-i="${i}"><div class="handle">${readOnly ? '' : `<button type="button" data-m="up" aria-label="Move block up" title="Move up">${icon('up')}</button><button type="button" data-m="down" aria-label="Move block down" title="Move down">${icon('down')}</button>`}</div><div class="body">
      ${readOnly ? '' : `<div class="gap" style="margin-bottom:2px"><select data-ty aria-label="Block type" style="width:auto;padding:1px 6px;font-size:.78rem">${BT.map(([k, l]) => `<option value="${k}" ${k === b.type ? 'selected' : ''}>${l}</option>`).join('')}</select>${b.type === 'code' ? `<select data-bl class="code-lang" aria-label="Code language">${(window.ITCHighlight ? window.ITCHighlight.languages : []).map(([k, l]) => `<option value="${esc(k)}" ${k === (b.lang || '') ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select>` : ''}<button type="button" class="btn ghost sm" data-m="dup" title="Duplicate" aria-label="Duplicate block">${icon('copy')}</button><button type="button" class="btn ghost sm" data-m="del" title="Delete" aria-label="Delete block">${icon('trash')}</button><button type="button" class="btn ghost sm" data-m="add" title="Add a block below" aria-label="Add block below">${icon('plus')}</button></div>`}${body(b)}</div></div>`).join('')}</div>
      ${readOnly ? '' : `<div class="blk-add"><span class="muted" style="align-self:center">Add:</span>${BT.map(([k, l]) => `<button type="button" class="btn sm" data-add="${k}">${l}</button>`).join('')}</div>`}</div>`;
    $$('textarea[data-t]', host).forEach(ta => { const fit = () => { ta.style.height = 'auto'; ta.style.height = Math.min(ta.scrollHeight + 2, 600) + 'px'; }; ta.addEventListener('focus', fit); ta.addEventListener('input', fit); fit(); });
    MD.mermaid(host, mermaidTheme);
    if (focusId != null) { const t = $(`.blk[data-i="${focusId}"] textarea`, host); t && t.focus(); }
  };
  host.addEventListener('input', e => {
    const ta = e.target.closest('textarea[data-t]'); if (!ta) return; const i = +ta.closest('.blk').dataset.i; list[i].text = ta.value; changed();
    if (list[i].type === 'code' && list[i].lang) { const pv = $('.code-prev', ta.closest('.blk')); if (pv) pv.innerHTML = codeBlock(ta.value, list[i].lang); }
    if (list[i].type === 'diagram') { clearTimeout(host._dt); host._dt = setTimeout(() => { const bx = $('.mermaid-box', ta.closest('.blk')); if (bx) { MD.setDiagram(bx, ta.value); MD.mermaid(ta.closest('.blk'), mermaidTheme); } }, 400); }
  });
  host.addEventListener('keydown', e => { const ta = e.target.closest('textarea[data-t]'); if (!ta || e.shiftKey || e.key !== 'Enter') return; const i = +ta.closest('.blk').dataset.i, b = list[i];
    if (['text', 'h1', 'h2', 'h3', 'quote'].includes(b.type)) { e.preventDefault(); list.splice(i + 1, 0, { id: bid(), type: b.type.startsWith('h') ? 'text' : b.type === 'quote' ? 'quote' : 'text', text: '' }); changed(); draw(i + 1); } });
  host.addEventListener('change', e => { const l = e.target.closest('[data-bl]'); if (l) { const i = +l.closest('.blk').dataset.i; list[i].lang = l.value; changed(); draw(i); return; } const s = e.target.closest('[data-ty]'); if (!s) return; const i = +s.closest('.blk').dataset.i; list[i].type = s.value; if (s.value === 'diagram' && !list[i].text.trim()) list[i].text = DIAGRAMS.Flowchart; changed(); draw(i); });
  host.addEventListener('click', e => {
    const add = e.target.closest('[data-add]'); if (add) { list.push({ id: bid(), type: add.dataset.add, text: add.dataset.add === 'diagram' ? DIAGRAMS.Flowchart : '' }); changed(); draw(list.length - 1); return; }
    const m = e.target.closest('[data-m]'); if (!m) return; const i = +m.closest('.blk').dataset.i;
    if (m.dataset.m === 'up' && i > 0) { [list[i - 1], list[i]] = [list[i], list[i - 1]]; changed(); draw(i - 1); }
    else if (m.dataset.m === 'down' && i < list.length - 1) { [list[i + 1], list[i]] = [list[i], list[i + 1]]; changed(); draw(i + 1); }
    else if (m.dataset.m === 'dup') { list.splice(i + 1, 0, { ...list[i], id: bid() }); changed(); draw(i + 1); }
    else if (m.dataset.m === 'add') { list.splice(i + 1, 0, { id: bid(), type: 'text', text: '' }); changed(); draw(i + 1); }
    else if (m.dataset.m === 'del') { list.splice(i, 1); if (!list.length) list.push({ id: bid(), type: 'text', text: '' }); changed(); draw(Math.max(0, i - 1)); }
  });
  draw();
  return { get: () => list, markdown: () => MD.blocksToMarkdown(list), refresh: () => draw() };
};
})();
