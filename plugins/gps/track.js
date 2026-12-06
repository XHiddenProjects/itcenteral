/* Runs on the device being tracked. The token comes from the address after "#" and is only sent to this server. */
(() => {
  const tok = location.hash.slice(1), $ = id => document.getElementById(id);
  let watch = null, timer = null, last = null, interval = 60;
  const say = t => { $('st').textContent = t; };
  async function send() {
    try {
      const r = await fetch('/api/pub/gps/report', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Device-Token': tok },
        body: JSON.stringify(last ? { lat: last.latitude, lon: last.longitude, acc: last.accuracy || undefined } : {}) });
      if (!r.ok) throw new Error(r.status === 401 ? 'This link is no longer valid. Ask your IT team for a new one.' : 'Server error ' + r.status);
      const j = await r.json(); interval = j.interval || 60;
      $('lock').hidden = !j.lock;
      if (j.lock) $('lock').textContent = j.message || 'This device has been reported stolen. Contact your IT team.';
      say('Sharing. Last update ' + new Date().toLocaleTimeString() + '.');
    } catch (e) { say(e.message); }
    timer = setTimeout(send, interval * 1000);
  }
  function stop() { if (watch != null) navigator.geolocation.clearWatch(watch); clearTimeout(timer); watch = null; $('go').hidden = false; $('stop').hidden = true; say('Not sharing.'); }
  $('stop').onclick = stop;
  $('go').onclick = () => {
    if (!tok.startsWith('gpt_')) return say('This link is missing its token. Open the full link you were given.');
    if (!navigator.geolocation) return say('This browser cannot provide a location.');
    if (!isSecureContext) return say('Location needs HTTPS (or localhost). Ask your administrator to enable HTTPS on ITCenteral.');
    $('go').hidden = true; $('stop').hidden = false; say('Waiting for location permission…');
    watch = navigator.geolocation.watchPosition(p => { const first = !last; last = p.coords; if (first) { clearTimeout(timer); send(); } },
      e => say(e.code === 1 ? 'Location permission was denied.' : 'Could not get a location.'), { enableHighAccuracy: true, maximumAge: 10000 });
  };
})();
