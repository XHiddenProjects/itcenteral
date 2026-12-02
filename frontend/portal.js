(() => {
'use strict';
const f = document.getElementById('f'), msg = document.getElementById('msg');
fetch('/api/portal/status').then(r => r.json()).then(s => { if (!s.enabled) { f.innerHTML = '<h1>Unavailable</h1><p>The request portal is not enabled.</p>'; } });
f.addEventListener('submit', async e => {
  e.preventDefault();
  const body = Object.fromEntries(new FormData(f));
  const r = await fetch('/api/portal/tickets', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const d = await r.json().catch(() => ({}));
  msg.textContent = r.ok ? `Thanks — your request was received (reference #${d.ticket}).` : (typeof d.detail === 'string' ? d.detail : 'Could not submit. Check the fields and try again.');
  if (r.ok) f.reset();
});
})();
