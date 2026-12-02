// MtaaniHost service worker: makes the site installable and keeps the app shell available offline.
// Pages and the shell are network-first, so a new push shows up on the next open or automatic refresh.
// API calls, sites and billing redirects are never cached, so projects and logs are always live.
const CACHE = 'mtaanihost-shell-v2';
const SHELL = ['/', '/index.html', '/manifest.json', '/icon-192.png', '/icon-512.png', '/icon-512-maskable.png'];
const PAGES = ['/', '/index.html'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', e => {
  e.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', e => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/s/') || url.pathname.startsWith('/billing/')) return;

  // Pages: always try the network first, so the newest build is used. Fall back to the saved copy when offline.
  if (e.request.mode === 'navigate' || PAGES.includes(url.pathname)) {
    e.respondWith(
      fetch(e.request)
        .then(res => { const copy = res.clone(); caches.open(CACHE).then(c => c.put('/index.html', copy)); return res; })
        .catch(() => caches.match('/index.html'))
    );
    return;
  }

  // Icons and manifest: cache first.
  e.respondWith(caches.match(e.request).then(hit => hit || fetch(e.request)));
});
