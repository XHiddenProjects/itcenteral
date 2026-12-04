/* Dependency-free SVG visualizers. Colours come from CSS tokens, so every theme (and plugin theme) works. */
(() => {
'use strict';
const { esc } = OD;
const V = OD.viz = {};
const col = i => `var(--c${(i % 6) + 1})`;
const SEV = { critical: 'var(--crit)', high: 'var(--high)', medium: 'var(--med)', low: 'var(--low)' };
V.SEV = SEV; V.col = col;

/* donut: parts = [[label, value, color?]] */
V.donut = (parts, { center = '', sub = '' } = {}) => {
  const total = parts.reduce((n, p) => n + p[1], 0), R = 52, C = 2 * Math.PI * R; let off = 0;
  const segs = total ? parts.map((p, i) => { const len = C * p[1] / total, s = p[1] ? `<circle r="${R}" cx="70" cy="70" fill="none" stroke="${p[2] || col(i)}" stroke-width="16" stroke-dasharray="${len} ${C - len}" stroke-dashoffset="${-off}" transform="rotate(-90 70 70)"><title>${esc(p[0])}: ${p[1]}</title></circle>` : ''; off += len; return s; }).join('') : `<circle r="${R}" cx="70" cy="70" fill="none" stroke="var(--gray-bg)" stroke-width="16"/>`;
  return `<div class="donut-wrap"><svg class="viz" viewBox="0 0 140 140" role="img" aria-label="${esc(parts.map(p => p[0] + ' ' + p[1]).join(', '))}">${segs}<text x="70" y="68" text-anchor="middle" class="t-main" style="font-size:24px">${esc(center === '' ? total : center)}</text><text x="70" y="86" text-anchor="middle">${esc(sub)}</text></svg>
    <div class="legend" style="flex-direction:column;gap:6px;margin:0">${parts.map((p, i) => `<span><i class="sw" style="background:${p[2] || col(i)}"></i>${esc(p[0])} <b>${p[1]}</b></span>`).join('')}</div></div>`;
};

const a_path = (c, d, L) => `<path d="M20 90 A70 70 0 0 1 160 90" fill="none" stroke="${c}" stroke-width="16" stroke-linecap="round" stroke-dasharray="${d} ${L}"/>`;
/* half-circle gauge for a 0-100 score */
V.gauge = (pct, label = '') => {
  const v = pct == null ? 0 : Math.max(0, Math.min(100, pct)), R = 70, L = Math.PI * R, c = pct == null ? 'var(--muted)' : v >= 85 ? 'var(--ok)' : v >= 60 ? 'var(--med)' : 'var(--crit)';
  return `<svg class="viz" viewBox="0 0 180 112" role="img" aria-label="${esc(label)} ${pct == null ? 'no data' : v + ' percent'}"><path d="M20 90 A70 70 0 0 1 160 90" fill="none" stroke="var(--gray-bg)" stroke-width="16" stroke-linecap="round"/>
    ${pct == null || v === 0 ? '' : a_path(c, L * v / 100, L)}
    <text x="90" y="82" text-anchor="middle" class="t-main" style="font-size:30px">${pct == null ? '—' : v + '%'}</text><text x="90" y="104" text-anchor="middle">${esc(label)}</text></svg>`;
};

/* tiny trend line for KPI cards */
V.spark = (vals, color = 'var(--brand)', w = 90, h = 30) => {
  if (!vals || vals.length < 2) return '';
  const mn = Math.min(...vals), mx = Math.max(...vals), rg = mx - mn || 1;
  const pts = vals.map((v, i) => `${(i / (vals.length - 1) * (w - 4) + 2).toFixed(1)},${(h - 3 - (v - mn) / rg * (h - 6)).toFixed(1)}`).join(' ');
  return `<svg class="spark viz" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" aria-hidden="true"><polyline points="${pts}" fill="none" stroke="${color}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/></svg>`;
};

/* multi-series line/area chart over time: rows are metric samples, series = [[key,label,color]] */
V.trend = (rows, series, { h = 190, pct = false } = {}) => {
  if (!rows || rows.length < 2) return '<div class="empty">Trends appear after a few hours of data. Scans and the scheduler record a sample automatically.</div>';
  const W = 600, pad = { l: 34, r: 10, t: 10, b: 22 }, iw = W - pad.l - pad.r, ih = h - pad.t - pad.b;
  const t0 = rows[0].ts, t1 = rows[rows.length - 1].ts || t0 + 1;
  const mx = pct ? 100 : Math.max(1, ...rows.flatMap(r => series.map(s => r[s[0]] || 0)));
  const X = t => pad.l + (t - t0) / (t1 - t0 || 1) * iw, Y = v => pad.t + ih - (v / mx) * ih;
  const ticks = [0, .5, 1].map(f => `<line class="grid-l" x1="${pad.l}" x2="${W - pad.r}" y1="${Y(mx * f)}" y2="${Y(mx * f)}"/><text x="${pad.l - 6}" y="${Y(mx * f) + 4}" text-anchor="end">${Math.round(mx * f)}${pct ? '%' : ''}</text>`).join('');
  const days = Math.max(1, Math.round((t1 - t0) / 86400));
  const xl = [0, 1].map(f => `<text x="${f ? W - pad.r : pad.l}" y="${h - 5}" text-anchor="${f ? 'end' : 'start'}">${new Date((t0 + (t1 - t0) * f) * 1000).toLocaleDateString([], { month: 'short', day: 'numeric' })}</text>`).join('');
  const lines = series.map(([k, l, c], i) => { const pts = rows.map(r => `${X(r.ts).toFixed(1)},${Y(r[k] || 0).toFixed(1)}`).join(' '); return `<polyline points="${pts}" fill="none" stroke="${c || col(i)}" stroke-width="2" stroke-linejoin="round"><title>${esc(l)}</title></polyline>`; }).join('');
  return `<svg class="viz" viewBox="0 0 ${W} ${h}" role="img" aria-label="Trend over the last ${days} days">${ticks}${lines}${xl}</svg><div class="legend">${series.map(([k, l, c], i) => `<span><i class="sw" style="background:${c || col(i)}"></i>${esc(l)}</span>`).join('')}</div>`;
};

/* horizontal bars: items = [[label, value, color?, href?]] */
V.bars = (items, { max } = {}) => {
  const m = max || Math.max(1, ...items.map(i => i[1]));
  return items.length ? `<div style="display:grid;gap:9px">${items.map((it, i) => `<div><div class="gap" style="justify-content:space-between;font-size:.9rem"><span>${it[3] ? `<a href="${esc(it[3])}">${esc(it[0])}</a>` : esc(it[0])}</span><b>${it[1]}</b></div><div class="meter"><i style="width:${(100 * it[1] / m).toFixed(1)}%;background:${it[2] || col(i)}"></i></div></div>`).join('')}</div>` : '<div class="empty">No data</div>';
};

/* heatmap grid: cells = [{label, level 0..4}] */
V.heat = (cells, cols = 14) => `<div class="hm" style="grid-template-columns:repeat(${cols},minmax(0,1fr))">${cells.map(c => `<i title="${esc(c.label)}" style="background:${c.level ? `color-mix(in srgb,var(--brand) ${[0, 25, 50, 75, 100][c.level]}%,var(--gray-bg))` : 'var(--gray-bg)'}"></i>`).join('')}</div>`;

/* network map: nodes grouped by subnet, each subnet a ring around a hub. Managed = filled, unmanaged = outlined. */
V.topology = (nodes, { onClick } = {}) => {
  if (!nodes.length) return '<div class="empty">No hosts discovered yet. Run discovery or enable live discovery in Settings.</div>';
  const subs = {}; nodes.forEach(n => (subs[n.subnet] = subs[n.subnet] || []).push(n));
  const names = Object.keys(subs).sort(), W = 900, per = Math.min(names.length, 3), rows = Math.ceil(names.length / per), cw = W / per, ch = 420, H = rows * ch;
  let out = '';
  names.forEach((s, si) => {
    const cx = (si % per) * cw + cw / 2, cy = Math.floor(si / per) * ch + ch / 2, list = subs[s], R = Math.min(cw, ch) / 2 - 56;
    out += `<circle cx="${cx}" cy="${cy}" r="${R}" fill="none" stroke="var(--border)" stroke-dasharray="3 5"/><circle cx="${cx}" cy="${cy}" r="26" fill="var(--panel)" stroke="var(--border-strong)" stroke-width="2"/><text x="${cx}" y="${cy + 3}" text-anchor="middle" class="lbl2">${esc(s.replace('.0/24', ''))}</text>`;
    list.forEach((n, i) => {
      const a = (i / list.length) * Math.PI * 2 - Math.PI / 2, x = cx + R * Math.cos(a), y = cy + R * Math.sin(a);
      const color = n.managed ? (n.status === 'online' ? 'var(--ok)' : n.status === 'offline' ? 'var(--crit)' : 'var(--brand)') : 'var(--med)';
      out += `<g class="node" data-id="${n.id}" data-dev="${n.device_id || ''}" tabindex="0" role="link" aria-label="${esc(n.name)} ${esc(n.address)} ${n.managed ? 'managed' : 'unmanaged'}"><line x1="${cx}" y1="${cy}" x2="${x}" y2="${y}" stroke="var(--border)"/><circle cx="${x}" cy="${y}" r="11" fill="${n.managed ? color : 'var(--panel)'}" stroke="${color}" stroke-width="2.5"><title>${esc(n.name)} · ${esc(n.address)}${n.mac ? ' · ' + esc(n.mac) : ''} · ${esc(n.os)}</title></circle>
        <text x="${x}" y="${y + 25}" text-anchor="middle">${esc(n.name.length > 16 ? n.name.slice(0, 15) + '…' : n.name)}</text><text x="${x}" y="${y + 36}" text-anchor="middle" class="lbl2">${esc(n.address)}</text></g>`;
    });
  });
  return `<svg class="topo" viewBox="0 0 ${W} ${H}" style="height:${Math.min(H, 560)}px" role="group" aria-label="Network map">${out}</svg>
    <div class="legend"><span><i class="sw" style="background:var(--ok)"></i>Managed · online</span><span><i class="sw" style="background:var(--crit)"></i>Managed · offline</span><span><i class="sw" style="background:var(--med)"></i>Unmanaged</span></div>`;
};
})();
