/* Fleet snapshot: counts per status and OS, computed in the browser from /api/devices. */
(() => {
  const PER = 10;
  const pager = (total, page) => { const pages = Math.max(1, Math.ceil(total / PER)); return total <= PER ? '' : `<nav class="pager gap mt" aria-label="Pagination"><button class="btn" data-pg="${page - 1}" ${page <= 1 ? 'disabled' : ''}>Previous</button><span class="muted">Page ${page} of ${pages} · ${total} in total</span><button class="btn" data-pg="${page + 1}" ${page >= pages ? 'disabled' : ''}>Next</button></nav>`; };
  const wire = (el, go) => el.querySelectorAll('[data-pg]').forEach(b => b.addEventListener('click', () => go(+b.dataset.pg)));
  const count = (rows, key) => rows.reduce((m, r) => { const k = r[key] || 'unknown'; m[k] = (m[k] || 0) + 1; return m; }, {});
  const chips = m => Object.entries(m).sort((a, b) => b[1] - a[1]).map(([k, n]) => `<span class="badge ${ITC.esc(k)}" style="margin:2px 6px 2px 0">${ITC.esc(k)}: ${n}</span>`).join('') || '<span class="muted">none</span>';
  ITC.registerPage({
    id: 'fleet-snapshot', title: 'Fleet snapshot', icon: 'server', role: 'viewer',
    render: async function draw(el, _a, page = 1) {
      el.innerHTML = '<p class="muted">Loading…</p>';
      const rows = await ITC.api('/devices');
      const bad = rows.filter(d => d.status === 'offline' || d.status === 'down');
      el.innerHTML = ITC.card('Devices', `<p style="font-size:1.6rem;margin:0"><b>${rows.length}</b> <span class="muted" style="font-size:1rem">in total</span></p><h3>By status</h3><div>${chips(count(rows, 'status'))}</div><h3>By operating system</h3><div>${chips(count(rows, 'os_family'))}</div>`)
        + ITC.card('Needs attention', bad.length ? '<ul>' + bad.slice((page - 1) * PER, page * PER).map(d => `<li>${ITC.esc(d.name)} <span class="muted">${ITC.esc(d.address || '')}</span></li>`).join('') + '</ul>' + pager(bad.length, page) : '<p class="muted">Every device is reachable.</p>');
      wire(el, n => draw(el, null, n));
    },
  });
})();
