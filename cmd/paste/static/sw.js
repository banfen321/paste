'use strict';
// __VERSION__ is replaced by the server with the build id, so every release gets a fresh cache
// and `activate` removes the old ones (no stale-forever cache-first worker).
const CACHE_NAME = 'paste-__VERSION__';
const SHELL = ['/', '/app.css', '/hl.js', '/media.js', '/passkey.js', '/devlogic.js', '/app.js', '/devices.js', '/settings.js', '/invite.html', '/invite.js', '/manifest.webmanifest', '/icon-192.png', '/icon-512.png'];

self.addEventListener('install', e => {
  self.skipWaiting();
  e.waitUntil(caches.open(CACHE_NAME).then(c => c.addAll(SHELL.map(u => new Request(u, { cache: 'reload' })))));
});

self.addEventListener('activate', e => {
  e.waitUntil(caches.keys()
    .then(keys => Promise.all(keys.filter(k => k !== CACHE_NAME).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener('fetch', e => {
  const req = e.request, url = new URL(req.url);
  // Never touch the API, health checks, non-GET or cross-origin requests.
  if (req.method !== 'GET' || url.origin !== location.origin || url.pathname.startsWith('/api/') || url.pathname.startsWith('/s/') || url.pathname.startsWith('/wasm/') || url.pathname.startsWith('/oidc/') || url.pathname === '/healthz' || url.pathname === '/sw.js') return;
  if (req.mode === 'navigate') { // HTML: network-first so a new shell is picked up immediately
    e.respondWith(fetch(req).catch(() => caches.match('/')));
    return;
  }
  e.respondWith(caches.match(req).then(hit => hit || fetch(req).then(res => {
    if (res.ok) { const copy = res.clone(); caches.open(CACHE_NAME).then(c => c.put(req, copy)); }
    return res;
  })));
});
