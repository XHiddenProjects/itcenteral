/* Phone-side page: enrol with the link's token, then check in with what the browser can honestly report. */
(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const KEY = 'itc_device';
  const ua = navigator.userAgent || '';
  const platform = /Android/i.test(ua) ? 'android' : (/iPhone|iPad|iPod/i.test(ua) || (/Macintosh/i.test(ua) && navigator.maxTouchPoints > 1)) ? 'ios' : '';
  const store = { get() { try { return JSON.parse(localStorage.getItem(KEY) || 'null'); } catch (e) { return null; } },
    set(v) { try { localStorage.setItem(KEY, JSON.stringify(v)); } catch (e) { /* private mode */ } }, clear() { try { localStorage.removeItem(KEY); } catch (e) { /* ignore */ } } };
  const say = t => { $('msg').textContent = t || ''; };

  function facts() {
    let os = '', model = '', maker = '';
    if (platform === 'android') {
      os = (ua.match(/Android\s([\d.]+)/) || [])[1] || '';
      model = ((ua.match(/Android[^;]*;\s*([^)]+?)(?:\sBuild|\))/) || [])[1] || '').trim();
    } else if (platform === 'ios') {
      os = ((ua.match(/OS\s([\d_]+)/) || [])[1] || '').replace(/_/g, '.');
      model = /iPad/.test(ua) ? 'iPad' : 'iPhone'; maker = 'Apple';
    }
    return { os_version: os.slice(0, 40), model: model.slice(0, 80), manufacturer: maker };
  }
  async function call(path, body, token) {
    const r = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json', ...(token ? { 'X-Device-Token': token } : {}) }, body: JSON.stringify(body) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { const e = new Error(typeof j.detail === 'string' ? j.detail : 'Request failed (' + r.status + ')'); e.status = r.status; throw e; }
    return j;
  }
  function show(which) { ['enrol', 'done'].forEach(k => { $(k).hidden = k !== which; }); }
  function paintDone(dev, when) {
    show('done'); $('lead').textContent = '';
    $('status').textContent = 'Connected as “' + dev.name + '”.';
    const f = facts(), rows = [['Last check-in', when ? new Date(when).toLocaleString() : 'just now'], ['Model', f.model || 'unknown'], ['OS version', f.os_version || 'unknown']];
    $('facts').replaceChildren(...rows.flatMap(([k, v]) => { const a = document.createElement('dt'), b = document.createElement('dd'); a.textContent = k; b.textContent = v; return [a, b]; }));
    $('ios').hidden = platform !== 'ios' || navigator.standalone; $('android').hidden = platform !== 'android' || matchMedia('(display-mode: standalone)').matches;
  }
  async function loadApps(dev) {
    try {
      const r = await fetch('/api/mobile/apps', { headers: { 'X-Device-Token': dev.token } }); if (!r.ok) return;
      const apps = (await r.json()).apps || [];
      $('apps').hidden = !apps.length;
      $('applist').replaceChildren(...apps.map(a => {
        const li = document.createElement('li'), b = document.createElement('button'), t = document.createElement('div');
        t.textContent = a.name + (a.version ? ' ' + a.version : ''); t.className = 'appname'; b.type = 'button'; b.textContent = 'Install';
        b.onclick = async () => { b.disabled = true; try { const o = await call('/api/mobile/apps/' + a.id + '/open', {}, dev.token); location.href = o.url; } catch (e) { say(e.message); } finally { b.disabled = false; } };
        li.append(t, b); return li;
      }));
    } catch (e) { /* the list is optional */ }
  }
  async function checkin(dev, quiet) {
    try { const r = await call('/api/mobile/checkin', facts(), dev.token); paintDone(dev, r.checked * 1000); say(''); loadApps(dev); }
    catch (e) {
      if (e.status === 401) { store.clear(); say('This device is no longer connected. Ask your administrator for a new enrolment link.'); show('enrol'); $('enrol').hidden = true; $('lead').textContent = ''; }
      else if (!quiet) { paintDone(dev); say('Could not reach the server: ' + e.message); }
    }
  }
  function profile(dev) { // an unsigned configuration profile that adds one home-screen web clip (iOS)
    const id = 'com.itcenteral.webclip.' + (crypto.randomUUID ? crypto.randomUUID() : Date.now());
    const x = s => s.replace(/[<>&"']/g, c => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&apos;' }[c]));
    const url = location.origin + '/mobile#d=' + encodeURIComponent(dev.token);
    const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict>
<key>PayloadContent</key><array><dict>
<key>FullScreen</key><true/><key>IsRemovable</key><true/><key>Label</key><string>ITCenteral</string><key>URL</key><string>${x(url)}</string>
<key>PayloadType</key><string>com.apple.webClip.managed</string><key>PayloadVersion</key><integer>1</integer>
<key>PayloadIdentifier</key><string>${x(id)}.clip</string><key>PayloadUUID</key><string>${x(crypto.randomUUID ? crypto.randomUUID().toUpperCase() : '9C5E6E3A-0000-4000-8000-000000000001')}</string>
</dict></array>
<key>PayloadDisplayName</key><string>ITCenteral</string><key>PayloadDescription</key><string>Adds an ITCenteral icon to the home screen.</string>
<key>PayloadIdentifier</key><string>${x(id)}</string><key>PayloadType</key><string>Configuration</string><key>PayloadVersion</key><integer>1</integer>
<key>PayloadUUID</key><string>${x(crypto.randomUUID ? crypto.randomUUID().toUpperCase() : '9C5E6E3A-0000-4000-8000-000000000002')}</string>
</dict></plist>`;
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([xml], { type: 'application/x-apple-aspen-config' })); a.download = 'ITCenteral.mobileconfig';
    document.body.appendChild(a); a.click(); a.remove();
  }

  async function start() {
    const h = new URLSearchParams(location.hash.replace(/^#/, '').includes('=') ? location.hash.slice(1) : '');
    const raw = location.hash.slice(1);
    let dev = store.get();
    if (h.get('d') && (!dev || dev.token !== h.get('d'))) { dev = { token: h.get('d'), name: 'This device' }; store.set(dev); history.replaceState(null, '', location.pathname); }
    if (!platform) { $('lead').textContent = 'Open this page on the phone or tablet you want to connect.'; return; }
    if (dev) { $('lead').textContent = 'Checking in…'; return checkin(dev); }
    if (/^mde_/.test(raw)) {
      $('lead').textContent = 'Connect this ' + (platform === 'ios' ? 'iPhone or iPad' : 'Android device') + ' to your IT team.';
      show('enrol'); $('name').value = facts().model || ''; $('name').focus();
      $('form').addEventListener('submit', async e => {
        e.preventDefault(); const name = $('name').value.trim();
        $('nameerr').textContent = name ? '' : 'Enter a name for this device.'; if (!name) { $('name').setAttribute('aria-invalid', 'true'); return; }
        $('go').disabled = true; say('');
        try { const r = await call('/api/enroll/mobile', { token: raw, name, platform }); dev = { token: r.token, name: r.name }; store.set(dev); history.replaceState(null, '', location.pathname); await checkin(dev); }
        catch (err) { say(err.message); } finally { $('go').disabled = false; }
      });
      return;
    }
    $('lead').textContent = 'This device is not connected. Open the enrolment link or scan the QR code your administrator gave you.';
  }
  let deferred = null;
  addEventListener('beforeinstallprompt', e => { e.preventDefault(); deferred = e; $('install').hidden = false; $('androidhelp').hidden = true; });
  $('install').onclick = async () => { if (deferred) { deferred.prompt(); await deferred.userChoice; deferred = null; $('install').hidden = true; } };
  $('profile').onclick = () => { const d = store.get(); if (d) profile(d); };
  $('again').onclick = () => { const d = store.get(); if (d) checkin(d); };
  $('forget').onclick = () => { store.clear(); location.href = '/mobile'; };
  document.addEventListener('visibilitychange', () => { const d = store.get(); if (document.visibilityState === 'visible' && d) checkin(d, true); });
  if ('serviceWorker' in navigator && isSecureContext) navigator.serviceWorker.register('/sw.js').catch(() => {});
  start();
})();
