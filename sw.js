/* PADO TV — service worker (só web/PWA; registro em src/main.tsx).
 *
 * Estratégia conservadora p/ nunca prender o cliente numa versão
 * velha nem cachear dado do provedor:
 * - Navegação: network-first (HTML novo sempre que houver rede),
 *   cache só como fallback offline.
 * - Assets estáticos same-origin com hash (JS/CSS/fontes/ícones):
 *   cache-first — o nome muda a cada build.
 * - Todo o resto (cross-origin: Supabase, cors-proxy, streams,
 *   posters; e qualquer não-GET) passa direto, sem cache.
 */
const CACHE = "pado-tv-shell-v2";
const STATIC_RE = /\.(?:js|css|png|ico|svg|woff2?|webmanifest)$/;

self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))
      )
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const { request } = event;
  if (request.method !== "GET") return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  if (request.mode === "navigate") {
    event.respondWith(
      fetch(request)
        .then((res) => {
          const copy = res.clone();
          caches.open(CACHE).then((c) => c.put(request, copy));
          return res;
        })
        .catch(() => caches.match(request, { ignoreSearch: true }))
    );
    return;
  }

  if (STATIC_RE.test(url.pathname)) {
    event.respondWith(
      caches.match(request).then(
        (hit) =>
          hit ||
          fetch(request).then((res) => {
            if (res.ok) {
              const copy = res.clone();
              caches.open(CACHE).then((c) => c.put(request, copy));
            }
            return res;
          })
      )
    );
  }
});
