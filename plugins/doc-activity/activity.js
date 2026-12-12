/* Documentation activity: recent pages the signed-in person is allowed to see. */
(() => {
  const PER = 10;
  const pager = (total, page) => { const pages = Math.max(1, Math.ceil(total / PER)); return total <= PER ? '' : `<nav class="pager gap mt" aria-label="Pagination"><button class="btn" data-pg="${page - 1}" ${page <= 1 ? 'disabled' : ''}>Previous</button><span class="muted">Page ${page} of ${pages} · ${total} in total</span><button class="btn" data-pg="${page + 1}" ${page >= pages ? 'disabled' : ''}>Next</button></nav>`; };
  const wire = (el, go) => el.querySelectorAll('[data-pg]').forEach(b => b.addEventListener('click', () => go(+b.dataset.pg)));
  ITC.registerPage({
    id: 'doc-activity', title: 'Doc activity', icon: 'book', role: 'viewer',
    render: async function draw(el, _a, page = 1) {
      let r;
      try { r = await ITC.api('/x/doc-activity/recent?page=' + page); } catch (e) { el.innerHTML = ITC.card('Doc activity', '<p class="muted">Not available. An administrator must allow Python plugins and enable this plugin.</p>'); return; }
      el.innerHTML = ITC.card('Recently saved pages', r.pages.length
        ? '<ul>' + r.pages.map(p => `<li><a href="/docs/${p.space_id}/${p.page_id}">${ITC.esc(p.title)}</a> <span class="muted">in ${ITC.esc(p.space)} · ${p.new ? 'created' : 'edited'} ${new Date(p.ts * 1000).toLocaleString()}</span></li>`).join('') + '</ul>' + pager(r.total, r.page)
        : '<p class="muted">Nothing saved since this plugin was enabled.</p>');
      wire(el, n => draw(el, null, n));
    },
  });
})();
