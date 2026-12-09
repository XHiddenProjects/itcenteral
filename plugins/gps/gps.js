/* GPS & anti-theft page. Uses only the public window.ITC API. The map is a small slippy map: OpenStreetMap tiles (loaded by the
   browser) with device bubbles drawn on top. Tile servers are only contacted while this page is open. */
(() => {
  const { esc } = ITC;
  ITC.addIcon('map-pin', '<path d="M20 10c0 6-8 12-8 12S4 16 4 10a8 8 0 0 1 16 0z"/><circle cx="12" cy="10" r="3"/>');
  const TILE = 256, MAXZ = 18;
  const state = { skew: 0, pop: false, sig: '', devs: [], sel: null, trail: [], el: null, fitted: false, z: 2, c: { lat: 20, lon: 0 }, tiles: new Map() };
  const TILE_URL = (z, x, y) => `https://tile.openstreetmap.org/${z}/${x}/${y}.png`;
  const clampLat = l => Math.max(-85.0511, Math.min(85.0511, l));
  // Web Mercator <-> world pixels at zoom z
  const wx = (lon, z) => (lon + 180) / 360 * TILE * 2 ** z;
  const wy = (lat, z) => { const r = clampLat(lat) * Math.PI / 180; return (1 - Math.log(Math.tan(r) + 1 / Math.cos(r)) / Math.PI) / 2 * TILE * 2 ** z; };
  const lonOf = (x, z) => x / (TILE * 2 ** z) * 360 - 180;
  const latOf = (y, z) => { const n = Math.PI - 2 * Math.PI * y / (TILE * 2 ** z); return 180 / Math.PI * Math.atan(Math.sinh(n)); };
  const box = () => { const m = state.el && state.el.querySelector('[data-map]'); return m ? { w: m.clientWidth || 600, h: m.clientHeight || 400 } : { w: 600, h: 400 }; };
  const origin = () => { const { w, h } = box(); return { x: wx(state.c.lon, state.z) - w / 2, y: wy(state.c.lat, state.z) - h / 2 }; };
  const toPx = (lat, lon) => { const o = origin(); return { x: wx(lon, state.z) - o.x, y: wy(lat, state.z) - o.y }; };

  // "now" is the server's clock (this browser's may be minutes off), so a fix that just arrived never reads as old
  const nowS = () => Date.now() / 1000 + state.skew;
  const ago = ts => {
    if (!ts) return 'never';
    const s = Math.max(0, nowS() - ts);
    return s < 60 ? 'just now' : s < 3600 ? Math.floor(s / 60) + ' min ago' : s < 86400 ? Math.floor(s / 3600) + ' h ago' : Math.floor(s / 86400) + ' d ago';
  };
  const fresh = d => d.fix && nowS() - d.fix.ts < 600;
  const lastCheck = d => Math.max(d.last_seen || 0, d.fix ? d.fix.ts : 0) || null;
  const coord = f => `${f.lat.toFixed(5)}, ${f.lon.toFixed(5)}`;

  // Tiles: reused between redraws so panning does not flicker. They are plain <img> elements loaded straight from OpenStreetMap.
  function paintTiles(layer) {
    const { w, h } = box(), o = origin(), n = 2 ** state.z, keep = new Set();
    for (let tx = Math.floor(o.x / TILE); tx <= Math.floor((o.x + w) / TILE); tx++) {
      for (let ty = Math.floor(o.y / TILE); ty <= Math.floor((o.y + h) / TILE); ty++) {
        if (ty < 0 || ty >= n) continue;
        const key = `${state.z}/${((tx % n) + n) % n}/${ty}/${tx}`; keep.add(key);
        let im = state.tiles.get(key);
        if (!im) {
          im = new Image(); im.alt = ''; im.draggable = false; im.referrerPolicy = 'origin'; im.className = 'gps-tile';
          im.src = TILE_URL(state.z, ((tx % n) + n) % n, ty); im.onerror = () => im.remove();
          state.tiles.set(key, im); layer.appendChild(im);
        }
        im.style.transform = `translate(${Math.round(tx * TILE - o.x)}px,${Math.round(ty * TILE - o.y)}px)`;
      }
    }
    for (const [k, im] of state.tiles) if (!keep.has(k)) { im.remove(); state.tiles.delete(k); }
  }

  function pinsSvg() {
    const { w, h } = box();
    const mpp = lat => 156543.03392 * Math.cos(clampLat(lat) * Math.PI / 180) / 2 ** state.z; // metres per pixel
    const line = state.trail.length > 1 ? `<polyline class="gps-trail" points="${state.trail.map(t => { const p = toPx(t.lat, t.lon); return p.x.toFixed(1) + ',' + p.y.toFixed(1); }).join(' ')}"/>` : '';
    const pins = state.devs.filter(d => d.fix).map(d => {
      const { x, y } = toPx(d.fix.lat, d.fix.lon), sel = d.id === state.sel;
      if (x < -40 || y < -40 || x > w + 40 || y > h + 40) return '';
      const accR = d.fix.acc ? d.fix.acc / mpp(d.fix.lat) : 0;
      return `<g class="gps-pin ${d.stolen ? 'stolen' : fresh(d) ? 'live' : 'old'} ${sel ? 'sel' : ''}" data-pin="${d.id}" tabindex="0" role="button" aria-label="${esc(d.name)}, ${d.stolen ? 'stolen, ' : ''}seen ${ago(d.fix.ts)}">
        ${accR > 6 ? `<circle class="gps-acc" cx="${x}" cy="${y}" r="${Math.min(accR, 2000)}"/>` : ''}
        <circle class="gps-pulse" cx="${x}" cy="${y}" r="14"/>
        <circle class="gps-dot" cx="${x}" cy="${y}" r="${sel ? 9 : 7}"/>
        <text x="${x + 13}" y="${y + 4}" class="gps-lab">${esc(d.name)}</text></g>`;
    }).join('');
    return `<svg class="gps-map" width="${w}" height="${h}" role="group" aria-label="Device locations on a map">${line}${pins}</svg>`;
  }

  // The card that opens beside a device when it is clicked: everything known about it at a glance
  function popup() {
    const d = state.devs.find(x => x.id === state.sel); if (!state.pop || !d || !d.fix) return '';
    const { w, h } = box(), { x, y } = toPx(d.fix.lat, d.fix.lon); if (x < -40 || y < -40 || x > w + 40 || y > h + 40) return '';
    const f = d.fix, pw = Math.min(264, w - 16), ph = 205;   // keep the card fully inside the map, whichever side the pin is on
    const clamp = (v, lo, hi) => Math.max(lo, Math.min(v, Math.max(lo, hi)));
    const left = clamp(x + 16 + pw > w - 8 ? x - pw - 16 : x + 16, 8, w - pw - 8), top = clamp(y - 20, 8, h - ph - 8);
    return `<div class="gps-pop" style="left:${Math.round(left)}px;top:${Math.round(top)}px;width:${pw}px" role="dialog" aria-label="${esc(d.name)} details">
      <button type="button" class="gps-x" data-g="closepop" aria-label="Close">×</button>
      <b>${esc(d.name)}</b> ${d.stolen ? '<span class="badge critical">Stolen</span>' : fresh(d) ? '<span class="badge ok">Live</span>' : '<span class="badge gray">Idle</span>'}
      ${f.place ? `<div class="gps-place">${esc(f.place)}</div>` : ''}
      <dl class="gps-kv"><dt>Position</dt><dd>${coord(f)}</dd><dt>Accuracy</dt><dd>${f.acc ? '±' + Math.round(f.acc) + ' m' : 'unknown'}</dd><dt>Last check-in</dt><dd>${ago(lastCheck(d))}</dd><dt>Device</dt><dd>${esc(d.os_family)} · ${esc(d.address || '')}</dd></dl></div>`;
  }
  function drawMap() {
    const m = state.el && state.el.querySelector('[data-map]'); if (!m) return;
    let layer = m.querySelector('.gps-tiles');
    if (!layer) { m.innerHTML = '<div class="gps-tiles"></div><div class="gps-over"></div><a class="gps-credit" href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener noreferrer">© OpenStreetMap</a>'; layer = m.querySelector('.gps-tiles'); }
    paintTiles(layer); m.querySelector('.gps-over').innerHTML = pinsSvg() + popup();
  }

  function panel() {
    const d = state.devs.find(x => x.id === state.sel);
    if (!d) return '<p class="muted">Select a device on the map or in the list.</p>';
    const f = d.fix;
    return `<h3 style="margin:0 0 6px">${esc(d.name)} ${d.stolen ? '<span class="badge critical">Stolen</span>' : ''}</h3>
      <p class="muted" style="margin:0 0 8px">${esc(d.address)} · ${esc(d.os_family)}</p>
      ${f ? `<dl class="gps-kv"><dt>Place</dt><dd>${f.place ? esc(f.place) : 'unknown'}</dd><dt>Position</dt><dd>${coord(f)}</dd><dt>Accuracy</dt><dd>${f.acc ? '±' + Math.round(f.acc) + ' m' : 'unknown'}</dd><dt>Source</dt><dd>${esc(f.source)}</dd><dt>Last fix</dt><dd>${ago(f.ts)}</dd><dt>Last check-in</dt><dd>${ago(lastCheck(d))}</dd></dl>` : '<p class="muted">No location yet.</p>'}
      ${d.why && (!f || (d.last_seen || 0) > (f.ts || 0)) ? `<p class="gps-alert" style="background:var(--med-bg);color:var(--med)" role="status">Checked in but no position: ${esc(d.why)}</p>` : ''}
      ${d.stolen ? `<p class="gps-alert" role="status">Marked stolen ${ago(d.stolen_at)}. The device locks itself each time it reports.${d.message ? ' Message: ' + esc(d.message) : ''}</p>` : ''}
      <div class="gps-actions">
        <button class="btn sm" data-g="setup">Connect / install reporter</button>
        <button class="btn sm" data-g="set">Set location</button>
        ${d.has_token && ITC.can('admin') && d.os_family !== 'android' && d.os_family !== 'ios' ? '<button class="btn sm" data-g="remove">Remove reporter</button>' : ''}
        ${!ITC.can('technician') ? '' : d.stolen ? '<button class="btn sm primary" data-g="recover">Mark recovered</button>' : '<button class="btn sm danger" data-g="stolen">Mark stolen…</button>'}
      </div>`;
  }

  function draw() {
    const el = state.el; if (!el || !el.isConnected) return;
    const side = el.querySelector('[data-side]'), list = el.querySelector('[data-list]');
    if (!side || !list) { state.el = null; return; }      // the page was replaced by another one: nothing to draw into
    drawMap();
    side.innerHTML = panel();
    const rows = state.devs.map(d => `<tr data-row="${d.id}" class="${d.id === state.sel ? 'sel' : ''}" tabindex="0"><td>${esc(d.name)}${d.fix && d.fix.place ? `<div class="muted" style="font-size:.78rem">${esc(d.fix.place)}</div>` : ''}</td><td>${d.stolen ? '<span class="badge critical">Stolen</span>' : d.fix ? (fresh(d) ? '<span class="badge ok">Live</span>' : '<span class="badge gray">Idle</span>') : '<span class="badge gray">No fix</span>'}</td><td class="muted">${lastCheck(d) ? ago(lastCheck(d)) : '—'}</td></tr>`).join('');
    list.innerHTML = rows ? `<table class="tbl"><thead><tr><th>Device</th><th>State</th><th>Last check-in</th></tr></thead><tbody>${rows}</tbody></table>` : '<p class="muted" style="padding:var(--pad)">No devices yet.</p>';
  }

  async function load() {
    const r = await ITC.api('/x/gps/devices');
    state.skew = r.now - Date.now() / 1000;
    const sig = JSON.stringify(r.devices);
    if (sig === state.sig && state.fitted) return; // nothing changed: leave the page exactly as it is
    state.sig = sig;
    state.devs = r.devices;
    if (state.sel && !state.devs.some(d => d.id === state.sel)) state.sel = null;
    if (!state.fitted) { fit(); state.fitted = true; }
    draw();
  }
  async function loadTrail() {
    state.trail = state.sel ? (await ITC.api(`/x/gps/devices/${state.sel}/trail`)).trail : [];
    draw();
  }
  function fit() {
    const f = state.devs.filter(d => d.fix).map(d => d.fix);
    if (!f.length) { state.z = 2; state.c = { lat: 20, lon: 0 }; return; }
    const { w, h } = box(), pad = 80;
    const lats = f.map(p => p.lat), lons = f.map(p => p.lon);
    state.c = { lat: (Math.min(...lats) + Math.max(...lats)) / 2, lon: (Math.min(...lons) + Math.max(...lons)) / 2 };
    let z = 15;
    while (z > 1 && (Math.abs(wx(Math.max(...lons), z) - wx(Math.min(...lons), z)) > w - pad || Math.abs(wy(Math.min(...lats), z) - wy(Math.max(...lats), z)) > h - pad)) z--;
    state.z = z;
  }
  function zoom(dz, px, py) { // zoom about a screen point (default: the centre)
    const z = Math.max(1, Math.min(MAXZ, state.z + dz)); if (z === state.z) return;
    const { w, h } = box(), o = origin();
    px = px ?? w / 2; py = py ?? h / 2;
    const lon = lonOf(o.x + px, state.z), lat = latOf(o.y + py, state.z);
    state.z = z;
    state.c = { lat: latOf(wy(lat, z) - py + h / 2, z), lon: lonOf(wx(lon, z) - px + w / 2, z) };
    draw();
  }
  function select(id) {
    state.sel = id; state.pop = true; const d = state.devs.find(x => x.id === id);
    if (d && d.fix) { const { w, h } = box(), p = toPx(d.fix.lat, d.fix.lon); if (p.x < 30 || p.y < 30 || p.x > w - 30 || p.y > h - 30) state.c = { lat: d.fix.lat, lon: d.fix.lon }; }
    loadTrail();
  }

    const codeBox = (t, lang) => `<pre><code class="language-${lang || 'none'}">${esc(t)}</code></pre>`;
  async function setup(d) {
    const mobile = d.os_family === 'android' || d.os_family === 'ios';
    let urls = [];
    try { urls = (await ITC.api('/enroll/urls')).urls || []; } catch (e) { /* not an administrator: fall back to this page's address */ }
    const guess = urls[0] || (await ITC.base());
    const m = ITC.modal({
      title: 'Connect ' + d.name, wide: true, ok: 'Generate', cancel: 'Close',
      body: `<p class="muted">${mobile ? 'Phones and tablets only allow background location from an installed app or your MDM, so this shares location while the tracking page is open.' : 'This installs a small background reporter on the device. It reads the device’s own location service, turns that service on, keeps reporting even when nobody is signed in to ITCenteral, and locks the device when it is marked stolen.'}</p>
        ${ITC.field('Server address the device will use', 'server', { req: true, v: 'required', value: guess, ph: 'http://192.168.1.10:8787' })}
        <p class="muted">Use an address the device can reach from wherever it might be. A stolen laptop on another network needs a public address (or a VPN).</p>
        ${mobile || !ITC.can('admin') ? '' : '<label class="chk"><input type="checkbox" name="push"> Also install it now over the device’s existing connection</label>'}
        <div data-out></div>`,
      onOk: async ov => {
        const server = ov.querySelector('[name=server]').value.trim();
        const push = !!(ov.querySelector('[name=push]') || {}).checked;
        const r = await ITC.api(`/x/gps/devices/${d.id}/reporter`, { method: 'POST', body: { server, push } });
        const out = ov.querySelector('[data-out]');
        const win = d.os_family === 'windows';
        out.innerHTML = `<hr><p><strong>Token</strong> (shown once; creating a new one replaces it)</p>${codeBox(r.token, 'none')}
          ${mobile ? `<p><strong>Tracking page</strong> — open it on the phone and allow location access. Keep it open for live updates.</p>${codeBox(r.tracking_page)}
            <p class="muted">The token sits after the “#”, so it is not sent to a web server in the address. Location needs HTTPS (or localhost).</p>`
          : `${r.pushed ? `<p class="gps-ok" role="status">Installed on the device. ${esc(r.output)}</p>` : r.output ? `<p class="gps-alert" role="status">${esc(r.output)}</p>` : ''}
            <p><strong>${win ? 'Run in an elevated PowerShell on the device' : 'Run on the device'}</strong></p>${codeBox(r.command, win ? 'powershell' : 'bash')}<p><button type="button" class="btn sm" data-dl>Download installer file</button> <span class="muted">Run the file instead of pasting the command${win ? ' (right-click, Run with PowerShell; it asks for administrator rights)' : ' (sh file)'}.</span></p>
            <p class="muted">The code in this command works once and expires in ${r.code_minutes} minutes. It downloads the installer from your server, stops and removes any earlier copy of the reporter (so only one ever runs), then sets up the reporter and the location service. To remove it later use <b>Remove reporter</b>, or run:</p>${codeBox(r.remove_command)}`}
          <p><strong>Report from your own script or MDM</strong></p>
          ${codeBox(win ? `Invoke-RestMethod -Method Post -Uri '${server}/api/pub/gps/report' -Headers @{ 'X-Device-Token' = '${r.token}' } -ContentType 'application/json' -Body '{"lat":51.5072,"lon":-0.1276}'`
            : `curl -fsS -X POST '${server}/api/pub/gps/report' -H 'X-Device-Token: ${r.token}' -H 'Content-Type: application/json' -d '{"lat":51.5072,"lon":-0.1276}'`, win ? 'powershell' : 'bash')}
          <p class="muted">Replace the example numbers with the real latitude and longitude. The reply includes <code>"lock": true</code> when the device is marked stolen. Leave out lat/lon to just check in.</p>`;
        const dl = out.querySelector('[data-dl]');
        if (dl) dl.addEventListener('click', async () => {
          try {
            const rr = await fetch('/api/pub/gps/install?os=' + encodeURIComponent(d.os_family) + '&server=' + encodeURIComponent(server), { headers: { 'X-Device-Token': r.token } });
            if (!rr.ok) throw new Error('The installer could not be downloaded (' + rr.status + ')');
            ITC.save(win ? 'itcenteral-location-install.ps1' : 'itcenteral-location-install.sh', (win ? '\ufeff' : '') + (await rr.text()));
          } catch (e) { ITC.toast(e.message, 'err'); }
        });
        ITC.highlight(out);
        await load();
        return false; // keep the dialog open to show the commands
      },
    });
    return m;
  }
  function setLocation(d) {
    ITC.modal({
      title: 'Set location for ' + d.name, ok: 'Save',
      body: ITC.field('Latitude', 'lat', { req: true, v: 'required', value: d.fix ? String(d.fix.lat) : '', ph: '51.5072' }) + ITC.field('Longitude', 'lon', { req: true, v: 'required', value: d.fix ? String(d.fix.lon) : '', ph: '-0.1276' }),
      onOk: async ov => {
        const lat = parseFloat(ov.querySelector('[name=lat]').value), lon = parseFloat(ov.querySelector('[name=lon]').value);
        if (!(lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180)) throw new Error('Latitude must be -90 to 90 and longitude -180 to 180');
        await ITC.api(`/x/gps/devices/${d.id}/location`, { method: 'POST', body: { lat, lon } });
        await load(); await loadTrail();
      },
    });
  }
  function markStolen(d) {
    ITC.modal({
      title: 'Mark ' + d.name + ' as stolen?', ok: 'Mark stolen', danger: true,
      body: `<p>ITCenteral will try to lock the device now and tell it to lock every time it reports. It reports every 15 seconds while stolen. Anyone using the device will see the message below.</p>${ITC.field('Message shown on the lock screen (optional)', 'message', { ph: 'This device was reported stolen. Call 555-0100.' })}
        <p class="muted">A lock cannot stop someone who wipes or reinstalls the device. For phones, also use your MDM's lost-mode or wipe.</p>`,
      onOk: async ov => {
        const r = await ITC.api(`/x/gps/devices/${d.id}/stolen`, { method: 'POST', body: { stolen: true, message: ov.querySelector('[name=message]').value } });
        ITC.toast(r.lock || 'Marked stolen'); await load();
      },
    });
  }

  ITC.registerPage({
    id: 'gps', title: 'GPS & anti-theft', icon: 'map-pin', role: 'viewer',
    async render(el) {
      state.el = el; state.tiles.clear(); state.fitted = false; state.sel = null; state.trail = [];
      el.innerHTML = `<div class="gps-wrap"><section class="card"><div class="hd"><h2>Device locations</h2><span class="grow"></span>
        <button class="btn sm" data-g="in" aria-label="Zoom in">+</button><button class="btn sm" data-g="out" aria-label="Zoom out">−</button><button class="btn sm" data-g="fit">Fit devices</button></div>
        <div class="bd flush gps-box" data-map></div></section>
        <div class="gps-col"><section class="card"><div class="hd"><h2>Selected device</h2></div><div class="bd" data-side></div></section>
        <section class="card"><div class="hd"><h2>Devices</h2></div><div class="bd flush" data-list></div></section></div></div>`;
      const mapBox = el.querySelector('[data-map]');
      if (el._gpsClick) el.removeEventListener('click', el._gpsClick);   // render() can run again on the same element: never stack listeners (that opened several dialogs at once)
      el.addEventListener('click', el._gpsClick = async e => {
        const pin = e.target.closest('[data-pin]'), row = e.target.closest('[data-row]'), b = e.target.closest('[data-g]');
        if (pin) return select(+pin.dataset.pin);
        if (row) return select(+row.dataset.row);
        if (!b) return;
        const d = state.devs.find(x => x.id === state.sel), a = b.dataset.g;
        try {
          if (a === 'closepop') { state.pop = false; draw(); return; }
          if (a === 'remove') { ITC.confirm(`Stop and remove the location reporter on ${d.name}? It will no longer report.`, async () => { const r = await ITC.api(`/x/gps/devices/${d.id}/reporter/remove`, { method: 'POST', body: {} }); ITC.toast(r.pushed ? 'Reporter removed' : (r.output || 'Reporter forgotten; run the remove command on the device'), r.pushed ? 'ok' : 'err'); state.sig = ''; await load(); }, { ok: 'Remove' }); return; }
          if (a === 'in') zoom(1); else if (a === 'out') zoom(-1); else if (a === 'fit') { fit(); draw(); }
          else if (d && a === 'setup') await setup(d);
          else if (d && a === 'set') setLocation(d);
          else if (d && a === 'stolen') markStolen(d);
          else if (d && a === 'recover') { await ITC.api(`/x/gps/devices/${d.id}/stolen`, { method: 'POST', body: { stolen: false } }); ITC.toast('Marked recovered'); await load(); }
        } catch (err) { ITC.toast(err.message, 'err'); }
      });
      el.addEventListener('keydown', e => { if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('[data-pin],[data-row]')) { e.preventDefault(); e.target.click ? e.target.dispatchEvent(new MouseEvent('click', { bubbles: true })) : 0; } });
      let wheelAt = 0;
      mapBox.addEventListener('wheel', e => {
        e.preventDefault(); if (Date.now() - wheelAt < 150) return; wheelAt = Date.now();
        const r = mapBox.getBoundingClientRect(); zoom(e.deltaY < 0 ? 1 : -1, e.clientX - r.left, e.clientY - r.top);
      }, { passive: false });
      let drag = null;
      mapBox.addEventListener('pointerdown', e => { if (!e.target.closest('[data-pin],a,.gps-pop')) { drag = { x: e.clientX, y: e.clientY, o: origin() }; mapBox.setPointerCapture(e.pointerId); } });
      const end = () => { drag = null; };
      mapBox.addEventListener('pointerup', end); mapBox.addEventListener('pointercancel', end);
      mapBox.addEventListener('pointermove', e => {
        if (!drag) return; const { w, h } = box();
        state.c = { lat: latOf(drag.o.y - (e.clientY - drag.y) + h / 2, state.z), lon: lonOf(drag.o.x - (e.clientX - drag.x) + w / 2, state.z) };
        drawMap();
      });
      new ResizeObserver(() => { if (el.isConnected) drawMap(); }).observe(mapBox);
      await load();
    },
  });

  // Live: the server publishes events; refresh whenever one arrives while the page is open.
  let t = null;
  const alive = () => !!(state.el && state.el.isConnected && state.el.querySelector('[data-side]'));
  const refresh = () => { if (!alive()) return; clearTimeout(t); t = setTimeout(async () => { try { await load(); if (state.sel) await loadTrail(); } catch (e) { /* retried on next event */ } }, 400); };
  ['gps.location', 'gps.stolen', 'gps.recovered', 'device.online', 'device.offline'].forEach(ev => ITC.hooks.on(ev, refresh));
  setInterval(() => { if (alive()) draw(); }, 30000); // keep "x min ago" and the Live/Idle state honest
})();
