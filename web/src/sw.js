// Countersign service worker. Keeps one verified copy of the page on this device and serves only that copy.
// The page hash below is written in at build time, so any change to the page changes this file, which is how
// the browser notices an update. An update never takes over by itself: it waits until the person accepts it.
const PAGE_HASH = '__HASH__';
const VERSION = '__VERSION__';
const CACHE = 'countersign-' + PAGE_HASH;
const FILES = ['./', './manifest.webmanifest', './icon-180.png', './icon-512.png'];
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');

self.addEventListener('install', (e) => e.waitUntil((async () => {
  const cache = await caches.open(CACHE);
  for (const f of FILES) {
    const res = await fetch(f, { cache: 'no-store' });
    if (!res.ok) throw new Error('could not fetch ' + f);
    if (f === './') {
      const got = hex(await crypto.subtle.digest('SHA-256', await res.clone().arrayBuffer()));
      if (got !== PAGE_HASH) throw new Error('the page served does not match the hash this worker was built for');
    }
    await cache.put(f, res);
  }
})()));

self.addEventListener('activate', (e) => e.waitUntil((async () => {
  for (const k of await caches.keys()) if (k.startsWith('countersign-') && k !== CACHE) await caches.delete(k);
  await self.clients.claim();
})()));

// Same-origin requests are answered from the saved copy and never from the network.
self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== self.location.origin) return;
  e.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const hit = await cache.match(e.request.mode === 'navigate' || u.pathname.endsWith('/index.html') ? './' : e.request, { ignoreSearch: true });
    return hit || new Response('Not part of the saved copy.', { status: 404, headers: { 'content-type': 'text/plain' } });
  })());
});

self.addEventListener('message', (e) => {
  if (e.data === 'hash' && e.ports[0]) e.ports[0].postMessage({ hash: PAGE_HASH, version: VERSION });
  if (e.data === 'accept') self.skipWaiting();
});
