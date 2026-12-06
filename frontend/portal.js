/* Public request portal. Standalone (no app scripts): validates in the browser, and the server checks everything again. */
(() => {
'use strict';
const f = document.getElementById('f'), msg = document.getElementById('msg'), btn = f.querySelector('button');
fetch('/api/portal/status').then(r => r.json()).then(s => { if (!s.enabled) { f.innerHTML = '<h1>Unavailable</h1><p>The request portal is not enabled.</p>'; } }).catch(() => {});

/* same email rule as the app and the server (backend/app/validate.py) */
const isEmail = v => v.length <= 254 && v === v.trim() && v.split('@')[0].length <= 64 &&
  /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}$/.test(v);
const RULES = {
  name: v => v.trim().length >= 1 ? (/[<>]/.test(v) ? 'Please remove the < and > characters' : true) : 'Enter your name',
  email: v => !v.trim() ? 'Enter your email address' : isEmail(v.trim()) ? true : 'Enter a valid email address, for example name@company.com',
  title: v => v.trim().length >= 3 ? true : 'Give your request a short subject (at least 3 characters)',
  body: v => v.length <= 5000 ? true : 'Please keep the details under 5000 characters',
};
function show(input, text) {
  const label = input.closest('label.f'); let err = label.querySelector('.field-err');
  label.classList.toggle('invalid', text !== true);
  input.setAttribute('aria-invalid', text === true ? 'false' : 'true');
  if (text === true) { err && err.remove(); input.removeAttribute('aria-describedby'); return true; }
  if (!err) { err = document.createElement('div'); err.className = 'field-err'; err.id = 'err-' + input.name; label.appendChild(err); input.setAttribute('aria-describedby', err.id); }
  err.textContent = text; return false;
}
const check = input => show(input, RULES[input.name] ? RULES[input.name](input.value) : true);
f.querySelectorAll('input[name],textarea[name]').forEach(i => { i.addEventListener('blur', () => check(i)); i.addEventListener('input', () => { if (i.closest('label.f').classList.contains('invalid')) check(i); }); });

f.addEventListener('submit', async e => {
  e.preventDefault(); msg.textContent = '';
  const inputs = [...f.querySelectorAll('input[name],textarea[name]')], bad = inputs.filter(i => !check(i));
  if (bad.length) { bad[0].focus(); return; }
  const body = Object.fromEntries(inputs.map(i => [i.name, i.name === 'email' ? i.value.trim() : i.value]));
  btn.disabled = true;
  try {
    const r = await fetch('/api/portal/tickets', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const d = await r.json().catch(() => ({}));
    if (r.ok) { msg.textContent = `Thanks — your request was received (reference #${d.ticket}).`; f.reset(); }
    else if (r.status === 422 && Array.isArray(d.detail)) { // server-side field errors shown next to the field
      d.detail.forEach(x => { const i = f.querySelector(`[name="${x.loc && x.loc[x.loc.length - 1]}"]`); if (i) show(i, String(x.msg).replace(/^Value error, /, '')); });
      msg.textContent = 'Please fix the highlighted fields.';
    } else msg.textContent = typeof d.detail === 'string' ? d.detail : 'Could not submit. Check the fields and try again.';
  } catch (err) { msg.textContent = 'Could not reach the server. Try again in a moment.'; }
  btn.disabled = false;
});
})();
