/* Scratchpad: notes saved in this browser only, keyed by username. */
(() => {
  const key = () => 'itc_scratchpad:' + (ITC.me().username || '');
  const load = () => { try { return localStorage.getItem(key()) || ''; } catch (e) { return ''; } };
  const save = v => { try { localStorage.setItem(key(), v); return true; } catch (e) { return false; } };
  ITC.registerPage({
    id: 'scratchpad', title: 'Scratchpad', icon: 'file', role: 'viewer',
    render(el) {
      el.innerHTML = ITC.card('Scratchpad', '<p class="muted">Saved in this browser only. Do not store passwords here.</p><textarea id="pad" rows="16" style="width:100%" maxlength="20000" aria-label="Notes"></textarea><div class="gap mt"><button class="btn" id="pad-dl">Download</button><button class="btn danger" id="pad-clear">Clear</button><span class="muted" id="pad-st"></span></div>');
      const t = el.querySelector('#pad'), st = el.querySelector('#pad-st');
      t.value = load();
      let h = null;
      t.addEventListener('input', () => { clearTimeout(h); h = setTimeout(() => { st.textContent = save(t.value) ? 'Saved' : 'Could not save in this browser'; }, 400); });
      el.querySelector('#pad-dl').addEventListener('click', () => ITC.save('scratchpad.txt', t.value));
      el.querySelector('#pad-clear').addEventListener('click', () => ITC.confirm('Clear all notes?', () => { t.value = ''; save(''); st.textContent = 'Cleared'; }, { ok: 'Clear' }));
    },
  });
})();
