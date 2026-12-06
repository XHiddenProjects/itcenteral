/* Minimal service worker: lets Chrome offer "Install app". It caches nothing, so the page always comes from the server. */
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', () => {});
