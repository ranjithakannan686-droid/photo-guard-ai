/* ============================================================================
   PHOTO GUARD AI — Security-First Service Worker (PWA)
   Caches ONLY public static shell assets & offline fallback page.
   NEVER caches authenticated HTML, /api/*, /media/*, or /reports/* files.
   ============================================================================ */

const CACHE_NAME = "photo-guard-ai-static-v1";
const OFFLINE_URL = "/offline";

const STATIC_ASSETS = [
  OFFLINE_URL,
  "/static/css/style.css",
  "/static/css/dashboard.css",
  "/static/js/main.js",
  "/static/js/dashboard.js",
  "/static/js/detection.js",
  "/static/images/favicon.svg",
  "/static/images/icon-192.png",
  "/static/images/icon-512.png",
  "/static/images/icon-maskable-512.png",
  "/static/manifest.json",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(STATIC_ASSETS)).then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys.filter((key) => key !== CACHE_NAME).map((key) => caches.delete(key))
        )
      )
      .then(() => self.clients.claim())
  );
});

function isPrivateOrDynamic(url) {
  const path = url.pathname;
  return (
    path.startsWith("/api/") ||
    path.startsWith("/media/") ||
    path.startsWith("/reports/download/") ||
    path === "/logout" ||
    path === "/login" ||
    path === "/register"
  );
}

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (isPrivateOrDynamic(url)) return;

  // Navigation requests: Network-first, fallback to /offline when disconnected
  if (req.mode === "navigate") {
    event.respondWith(
      fetch(req).catch(() => caches.match(OFFLINE_URL))
    );
    return;
  }

  // Public static assets: Cache-first with background refresh
  if (url.pathname.startsWith("/static/")) {
    event.respondWith(
      caches.match(req).then((cached) => {
        const networkFetch = fetch(req)
          .then((resp) => {
            if (resp && resp.status === 200 && resp.type === "basic") {
              const copy = resp.clone();
              caches.open(CACHE_NAME).then((cache) => cache.put(req, copy));
            }
            return resp;
          })
          .catch(() => cached);
        return cached || networkFetch;
      })
    );
  }
});
