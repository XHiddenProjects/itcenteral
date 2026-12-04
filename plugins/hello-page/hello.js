/* UI plugin example. The whole API is window.ITC (see docs/PLUGINS.md). */
(() => {
  const seen = [];
  ITC.hooks.on('device.discovered', d => { seen.unshift(`${new Date().toLocaleTimeString()} discovered ${d.name || d.address}`); seen.length = Math.min(seen.length, 20); });
  ITC.hooks.on('device.offline', d => { seen.unshift(`${new Date().toLocaleTimeString()} offline ${d.name || d.address}`); seen.length = Math.min(seen.length, 20); });
  ITC.registerPage({
    id: 'hello', title: 'Hello plugin', icon: 'plug',
    render(el) {
      const me = ITC.me();
      el.innerHTML = ITC.card('Hello, ' + me.username, `<p>This page was added by a plugin. You are signed in as <b>${ITC.esc(me.role)}</b>.</p><h3>Recent events seen since you opened this tab</h3>${seen.length ? '<ul>' + seen.map(s => `<li>${ITC.esc(s)}</li>`).join('') + '</ul>' : '<p class="muted">Nothing yet.</p>'}`);
    },
  });
  // Custom form validator, usable as data-v="no-spaces" or field(..., { v: 'no-spaces' })
  ITC.validators['no-spaces'] = v => !/\s/.test(v) || 'Spaces are not allowed';
})();
