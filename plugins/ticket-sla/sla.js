/* Ticket SLA watch: a read-only list of tickets that have waited longer than their target. */
(() => {
  const PER = 10;
  const pager = (total, page) => { const pages = Math.max(1, Math.ceil(total / PER)); return total <= PER ? '' : `<nav class="pager gap mt" aria-label="Pagination"><button class="btn" data-pg="${page - 1}" ${page <= 1 ? 'disabled' : ''}>Previous</button><span class="muted">Page ${page} of ${pages} · ${total} in total</span><button class="btn" data-pg="${page + 1}" ${page >= pages ? 'disabled' : ''}>Next</button></nav>`; };
  const wire = (el, go) => el.querySelectorAll('[data-pg]').forEach(b => b.addEventListener('click', () => go(+b.dataset.pg)));
  const hrs = h => (h >= 48 ? Math.round(h / 24) + ' d' : Math.round(h) + ' h');
  ITC.registerPage({
    id: 'ticket-sla', title: 'Ticket SLA', icon: 'clock', role: 'viewer',
    render: async function draw(el, _a, page = 1) {
      el.innerHTML = '<p class="muted">Loading…</p>';
      let r;
      try { r = await ITC.api('/x/ticket-sla/overdue?page=' + page); } catch (e) { el.innerHTML = ITC.card('Ticket SLA', '<p class="muted">Not available. An administrator must allow Python plugins and enable this plugin.</p>'); return; }
      const t = r.targets;
      const rows = r.tickets.map(x => `<tr><td><a href="/tickets">#${x.id}</a> ${ITC.esc(x.title)}</td><td>${ITC.badge(x.priority, x.priority === 'urgent' ? 'critical' : x.priority)}</td><td>${ITC.esc(x.assignee || '—')}</td><td>${hrs(x.age_hours)}</td><td>${hrs(x.target_hours)}</td><td><b>+${hrs(x.over_by_hours)}</b></td></tr>`).join('');
      el.innerHTML = ITC.card('Overdue tickets', r.tickets.length
        ? `<div class="tablewrap"><table><thead><tr><th>Ticket</th><th>Priority</th><th>Assignee</th><th>Waiting</th><th>Target</th><th>Over by</th></tr></thead><tbody>${rows}</tbody></table></div>${pager(r.total, r.page)}`
        : '<p class="muted">Every open ticket is within its target.</p>')
        + ITC.card('Targets', `<p class="muted">Hours a ticket may stay open, by priority: urgent ${t.urgent}, high ${t.high}, normal ${t.normal}, low ${t.low}.</p>`
          + (ITC.can('admin') ? '<button class="btn" id="sla-edit">Change targets</button>' : ''));
      wire(el, n => draw(el, null, n));
      const b = el.querySelector('#sla-edit');
      if (b) b.addEventListener('click', () => ITC.modal({
        title: 'SLA targets (hours)', ok: 'Save',
        body: ['urgent', 'high', 'normal', 'low'].map(k => ITC.field(k[0].toUpperCase() + k.slice(1), k, { type: 'number', value: t[k], v: 'req' })).join(''),
        onOk: async m => { const body = {}; Object.keys(t).forEach(k => { body[k] = +m.querySelector('[name=' + k + ']').value; }); await ITC.api('/x/ticket-sla/targets', { method: 'POST', body }); ITC.toast('Saved', 'ok'); },
      }));
    },
  });
})();
