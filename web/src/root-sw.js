// In earlier builds the verifier lived at the top of this site and saved itself there. It now lives under
// /verify/. A browser that still holds the old top-level worker fetches this file as its update: this worker
// takes over, removes its own registration and reloads the open pages from the network. It answers no requests
// and stores nothing, and it leaves the verifier's own worker under /verify/ alone.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil((async () => {
  await self.clients.claim();
  const open = await self.clients.matchAll({ type: 'window' });
  await self.registration.unregister();
  for (const c of open) c.navigate(c.url).catch(() => { /* the page reloads itself or is closed */ });
})()));
