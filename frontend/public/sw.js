// THREATNEX Safe Offline App-Shell Service Worker (M45)
// SECURITY RULE: NEVER cache /api/, auth, or non-GET threat intelligence payloads.
const SHELL_CACHE = "threatnex-shell-v2";
const SHELL_ASSETS = [
  "/",
  "/index.html",
  "/manifest.webmanifest",
  "/icons/threatnex-icon.svg",
  "/icons/threatnex-192.png",
  "/icons/threatnex-512.png",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(SHELL_CACHE).then((cache) => cache.addAll(SHELL_ASSETS))
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== SHELL_CACHE).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  const url = new URL(req.url);

  // CRITICAL SECURITY BYPASS: Never cache API calls, non-GET requests, or cross-origin requests.
  if (req.method !== "GET" || url.origin !== self.location.origin || url.pathname.startsWith("/api/")) {
    return;
  }

  const isShellAsset =
    SHELL_ASSETS.includes(url.pathname) || url.pathname.startsWith("/assets/");
  if (!isShellAsset) {
    return;
  }

  // Network-first for HTML shell so browsers always pick up the latest built bundle.
  if (url.pathname === "/" || url.pathname === "/index.html") {
    event.respondWith(
      fetch(req)
        .then((resp) => {
          if (resp && resp.ok && resp.type === "basic") {
            const clone = resp.clone();
            caches.open(SHELL_CACHE).then((cache) => cache.put(req, clone));
          }
          return resp;
        })
        .catch(() => caches.match(req))
    );
    return;
  }

  event.respondWith(
    caches.match(req).then((cached) => {
      if (cached) return cached;
      return fetch(req).then((resp) => {
        if (resp && resp.ok && resp.type === "basic") {
          const clone = resp.clone();
          caches.open(SHELL_CACHE).then((cache) => cache.put(req, clone));
        }
        return resp;
      });
    })
  );
});
