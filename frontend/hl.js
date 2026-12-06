/* Dependency-free syntax highlighter for fenced code blocks. Input is escaped before it reaches the page and the only
   markup produced is <span class="tk-…">, so highlighted code cannot inject HTML. Large blocks are left plain. */
(() => {
'use strict';
const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const esc = s => String(s).replace(/[&<>"']/g, c => ESC[c]);
const words = w => '\\b(?:' + w.trim().split(/\s+/).join('|') + ')\\b';
const STR = `"(?:\\\\.|[^"\\\\\\n])*"|'(?:\\\\.|[^'\\\\\\n])*'`;
const NUM = '\\b(?:0[xX][0-9a-fA-F_]+|\\d[\\d_]*\\.?\\d*(?:[eE][+-]?\\d+)?)\\b';
const FN = '\\b[A-Za-z_$][\\w$]*(?=\\()';

const JS = words('async await break case catch class const continue debugger default delete do else export extends finally for from function if import in instanceof let new of return static super switch this throw try typeof var void while with yield interface type enum implements public private protected readonly namespace declare as');
const PY = words('and as assert async await break class continue def del elif else except finally for from global if import in is lambda nonlocal not or pass raise return try while with yield match case self cls');
const SH = words('if then else elif fi for while until do done case esac in function select time return exit export local readonly declare unset source alias sudo echo cd ls cat grep sed awk curl wget chmod chown mkdir rm cp mv systemctl apt apt-get dnf yum brew docker git ssh scp tar');
const PS = words('begin break catch class continue data do dynamicparam else elseif end exit filter finally for foreach from function if in param process return switch throw trap try until using var while workflow');
const SQL = words('select from where and or not insert into values update set delete create alter drop table index view database join inner left right outer full cross on group by order having limit offset union all distinct as null is in like between exists case when then else end primary key foreign references default unique constraint begin commit rollback grant revoke with count sum avg min max');
const CL = words('abstract auto bool break case catch char class const continue default defer delete do double else enum explicit export extern final finally float fn for foreach func go goto if impl implements import include inline int interface internal let long loop match mod move mut namespace new null nullptr override package private protected pub public readonly ref return select self short signed sizeof static string struct super switch template this throw trait try type typedef typeof union unsafe unsigned use using var virtual void volatile where while yield async await fun val object echo require function');
const LIT = words('true false null undefined NaN Infinity None True False nil');

const R = (c, re) => [c, re];
const COMMON_C = [R('c', '//[^\\n]*|/\\*[\\s\\S]*?\\*/')];
const LANGS = {
  js: [...COMMON_C, R('s', '`(?:\\\\[\\s\\S]|[^`\\\\])*`|' + STR), R('k', JS), R('l', LIT), R('n', NUM), R('f', FN)],
  json: [R('a', '"(?:\\\\.|[^"\\\\\\n])*"(?=\\s*:)'), R('s', '"(?:\\\\.|[^"\\\\\\n])*"'), R('l', LIT), R('n', '-?\\b\\d[\\d.eE+-]*\\b')],
  python: [R('c', '#[^\\n]*'), R('s', '(?:[rRbBfFuU]{0,2})(?:"""[\\s\\S]*?"""|\'\'\'[\\s\\S]*?\'\'\'|"(?:\\\\.|[^"\\\\\\n])*"|\'(?:\\\\.|[^\'\\\\\\n])*\')'), R('v', '@[A-Za-z_][\\w.]*'), R('k', PY), R('l', LIT), R('n', NUM), R('f', FN)],
  bash: [R('c', '(?<![^\\s])#[^\\n]*'), R('s', STR), R('v', '\\$(?:\\{[^}\\n]*\\}|\\(|[A-Za-z_]\\w*|[0-9@#?*$!-])'), R('a', '(?<=\\s)--?[A-Za-z][\\w-]*'), R('k', SH), R('n', NUM)],
  powershell: [R('c', '<#[\\s\\S]*?#>|#[^\\n]*'), R('s', STR), R('v', '\\$(?:\\{[^}\\n]*\\}|[\\w:]+)'), R('f', '\\b[A-Za-z]+-[A-Za-z]+\\b'), R('a', '(?<=\\s)-[A-Za-z]\\w*'), R('k', PS), R('l', '\\$(?:true|false|null)\\b'), R('n', NUM)],
  sql: [R('c', '--[^\\n]*|/\\*[\\s\\S]*?\\*/'), R('s', "'(?:''|[^'])*'"), R('k', SQL.replace(/\\b/g, '\\b')), R('n', NUM), R('f', FN)],
  yaml: [R('c', '(?<![^\\s])#[^\\n]*'), R('a', '^[ \\t-]*[\\w.\\-/"\']+(?=[ \\t]*:(?:[ \\t]|$))'), R('s', STR), R('l', '\\b(?:true|false|null|yes|no|on|off)\\b'), R('n', NUM), R('v', '[&*][\\w-]+')],
  css: [R('c', '/\\*[\\s\\S]*?\\*/'), R('s', STR), R('k', '@[\\w-]+'), R('a', '[\\w-]+(?=\\s*:)'), R('n', '#[0-9a-fA-F]{3,8}\\b|-?\\b\\d[\\d.]*(?:px|em|rem|%|vh|vw|s|ms|deg)?\\b'), R('f', '[\\w-]+(?=\\()')],
  clike: [...COMMON_C, R('c', '(?<![^\\s])#[^\\n]*(?=\\n)'), R('s', '`[^`]*`|' + STR), R('k', CL), R('l', LIT), R('n', NUM), R('f', FN)],
  ini: [R('c', '(?<![^\\s])[#;][^\\n]*'), R('k', '^\\[[^\\]\\n]+\\]'), R('a', '^[\\w.\\-]+(?=[ \\t]*=)'), R('s', STR), R('l', LIT), R('n', NUM)],
  diff: [R('add', '^\\+[^\\n]*'), R('del', '^-[^\\n]*'), R('k', '^@@[^\\n]*'), R('c', '^(?:diff|index|---|\\+\\+\\+)[^\\n]*')],
  docker: [R('c', '(?<![^\\s])#[^\\n]*'), R('k', '^(?:FROM|RUN|CMD|LABEL|EXPOSE|ENV|ADD|COPY|ENTRYPOINT|VOLUME|USER|WORKDIR|ARG|ONBUILD|STOPSIGNAL|HEALTHCHECK|SHELL|AS)\\b'), R('s', STR), R('v', '\\$\\{?\\w+\\}?'), R('n', NUM)],
};
const ALIAS = { javascript: 'js', jsx: 'js', mjs: 'js', ts: 'js', typescript: 'js', tsx: 'js', node: 'js', json: 'json', jsonc: 'json', python: 'python', py: 'python', python3: 'python',
  bash: 'bash', sh: 'bash', shell: 'bash', zsh: 'bash', console: 'bash', powershell: 'powershell', ps1: 'powershell', pwsh: 'powershell', ps: 'powershell', sql: 'sql', mysql: 'sql', postgres: 'sql', postgresql: 'sql', sqlite: 'sql',
  yaml: 'yaml', yml: 'yaml', css: 'css', scss: 'css', less: 'css', c: 'clike', cpp: 'clike', 'c++': 'clike', h: 'clike', cs: 'clike', csharp: 'clike', java: 'clike', go: 'clike', golang: 'clike', rust: 'clike', rs: 'clike', php: 'clike', kotlin: 'clike', swift: 'clike',
  ini: 'ini', toml: 'ini', conf: 'ini', cfg: 'ini', env: 'ini', diff: 'diff', patch: 'diff', dockerfile: 'docker', docker: 'docker', html: 'html', xml: 'html', svg: 'html', xhtml: 'html' };

const compiled = {};
function engine(name) {
  if (compiled[name]) return compiled[name];
  const rules = LANGS[name]; if (!rules) return null;
  let re; try { re = new RegExp(rules.map(r => '(' + r[1] + ')').join('|'), (name === 'sql' ? 'gmi' : 'gm')); } catch (e) { return null; }
  return (compiled[name] = { re, rules });
}
function tokenize(code, name) {
  const e = engine(name); if (!e) return esc(code);
  let out = '', last = 0, m; e.re.lastIndex = 0;
  while ((m = e.re.exec(code))) {
    if (!m[0]) { e.re.lastIndex++; continue; }
    let gi = 1; while (gi <= e.rules.length && m[gi] === undefined) gi++;
    out += esc(code.slice(last, m.index)) + `<span class="tk-${e.rules[gi - 1][0]}">${esc(m[0])}</span>`; last = m.index + m[0].length;
  }
  return out + esc(code.slice(last));
}
function html(code) {  // tags are split into name / attributes / values; text between tags stays plain
  return String(code).split(/(<!--[\s\S]*?-->|<\/?[A-Za-z][^>]*>)/g).map((part, i) => {
    if (i % 2 === 0) return esc(part);
    if (part.startsWith('<!--')) return `<span class="tk-c">${esc(part)}</span>`;
    const m = part.match(/^(<\/?)([A-Za-z][\w:-]*)([\s\S]*?)(\/?>)$/); if (!m) return esc(part);
    const attrs = m[3].replace(/([\w:.-]+)(\s*=\s*)("[^"]*"|'[^']*'|[^\s"'>]+)?|\s+|[^\s]/g, (a, k, eq, v) => k ? `<span class="tk-a">${esc(k)}</span>${esc(eq || '')}${v ? `<span class="tk-s">${esc(v)}</span>` : ''}` : esc(a));
    return `${esc(m[1])}<span class="tk-k">${esc(m[2])}</span>${attrs}${esc(m[4])}`;
  }).join('');
}
/* highlight(code, lang) -> safe HTML string. Unknown languages come back escaped and unstyled. */
window.ITCHighlight = (code, lang) => {
  code = String(code); const name = ALIAS[String(lang || '').toLowerCase()];
  if (!name || code.length > 30000) return esc(code);
  try { return name === 'html' ? html(code) : tokenize(code, name); } catch (e) { return esc(code); }
};
window.ITCHighlight.languages = [['', 'Plain text'], ['bash', 'Shell'], ['powershell', 'PowerShell'], ['python', 'Python'], ['javascript', 'JavaScript / TypeScript'], ['json', 'JSON'], ['yaml', 'YAML'], ['sql', 'SQL'], ['html', 'HTML / XML'], ['css', 'CSS'], ['ini', 'INI / TOML'], ['dockerfile', 'Dockerfile'], ['diff', 'Diff'], ['java', 'C / C++ / C# / Java / Go / Rust / PHP']];
})();
