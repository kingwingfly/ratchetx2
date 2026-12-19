// Streams attachments to the page's players as they are fetched, and caches the core app shell
// (HTML, CSS, main WASM/JS, `vault_kdf`, `slh_signer`, `call-crypto-worker`, manifest, and icons —
// excluding the heavy `preview_*` workers) so an installed PWA can open offline to browse local
// vault history.
//
// A player's request for `/media/<token>` goes to the page that opened the stream, which fetches
// and decrypts the chunk the asked range starts in, and only it, so a video or audio plays, and
// seeks, while it downloads. The keys stay in the page: this only passes the plaintext of a range
// through, in memory, and never stores `/media/` bytes in CacheStorage.

// How long a page may take for a range, as it waits for a chunk still being uploaded, in
// milliseconds.
const PATIENCE = 120_000;

// Populated by `scripts/post_build.sh` with a build hash (including this worker's own source),
// exact content-hashed core `/assets/*` URLs (excluding `preview_*` workers), expected SHA-256 hex
// digests of unhashed entrypoints (`/` and `/manifest.webmanifest`), and expected SHA-256 + kind
// metadata for every precached shell asset (`Round 8f M10`).
const APP_SHELL_VERSION = '__APP_SHELL_VERSION__';
const APP_SHELL_ASSETS = [];
const APP_SHELL_ENTRYPOINT_HASHES = {};
const APP_SHELL_ASSET_META = {};
const APP_SHELL_CACHE_PREFIX = 'e2ee-shell-';
const APP_SHELL_CACHE = /^[0-9a-f]{8,}$/.test(APP_SHELL_VERSION)
  ? `${APP_SHELL_CACHE_PREFIX}${APP_SHELL_VERSION}`
  : null;
const VERIFIED_SHELL_MARKER_URL = '/__e2ee_shell_verified__';
const PRUNABLE_CACHES_MARKER_URL = '/__e2ee_prunable_caches__';
const APP_SHELL_ASSET_SET = new Set(APP_SHELL_ASSETS);
const HASHED_CORE_ASSET_RE =
  /^\/assets\/(?:snippets\/[^/]+-[0-9a-f]{16}\/.+\.js|[A-Za-z0-9_.-]+-[0-9a-f]{8,}(?:_bg\.wasm|_loader\.js|\.(?:js|css|png)))$/;
// Lazily verified once per worker lifetime so offline shell repair survives SW restarts.
// `shellNeedsFullRehash` distinguishes known cache damage from cold-start unknown state (`P3-2`).
let shellVerifiedComplete = false;
let shellNeedsFullRehash = false;
let shellRepairPromise = null;
let shellVerifyPromise = null;
// Set when activated via `SKIP_WAITING` or while existing window clients are open so older
// clients can keep loading their immutable hashed assets from the prior shell cache until a safe
// lifecycle point (`Round 8a #2`).
let activatedViaSkipWaiting = false;
let pendingOldCachePrune = false;
// Specific prior-generation cache names observed when THIS service worker activated, so deferred
// pruning can NEVER delete caches installed by a newer build C (`Round 8a diff #1`).
const prunableOldCaches = new Set();
const MAX_RETAINED_PREVIOUS_CACHES = 2;

const SECURITY_HEADERS = {
  'Cache-Control': 'no-store',
  'Content-Security-Policy': "default-src 'none'; sandbox",
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
};

const SAFE_MEDIA_MIME = /^(audio|video)\/[a-z0-9.+-]+$/i;

function safeMediaMime(mime) {
  return typeof mime === 'string' && SAFE_MEDIA_MIME.test(mime.trim())
    ? mime.trim()
    : 'application/octet-stream';
}

function isCacheableResponse(response) {
  return Boolean(
    response && response.status === 200 && response.type === 'basic' && !response.redirected,
  );
}

function expectedKindForPath(path) {
  if (path === '/') {
    return 'html';
  }
  if (path === '/manifest.webmanifest') {
    return 'manifest';
  }
  const meta = APP_SHELL_ASSET_META[path];
  if (meta && typeof meta.kind === 'string') {
    return meta.kind;
  }
  if (path.endsWith('.wasm')) return 'wasm';
  if (path.endsWith('.js') || path.endsWith('.mjs')) return 'js';
  if (path.endsWith('.css')) return 'css';
  if (path.endsWith('.png')) return 'png';
  if (path.endsWith('.svg')) return 'svg';
  if (path.endsWith('.json')) return 'json';
  return 'other';
}

function expectedHashForPath(path) {
  if (path === '/' || path === '/manifest.webmanifest') {
    const h = APP_SHELL_ENTRYPOINT_HASHES[path];
    return typeof h === 'string' && /^[0-9a-f]{64}$/.test(h) ? h : null;
  }
  const meta = APP_SHELL_ASSET_META[path];
  return meta && typeof meta.sha256 === 'string' && /^[0-9a-f]{64}$/.test(meta.sha256)
    ? meta.sha256
    : null;
}

function isValidAssetContentType(path, response) {
  if (!response || !response.headers || typeof response.headers.get !== 'function') {
    return true;
  }
  const raw = response.headers.get('content-type');
  if (!raw) {
    return true;
  }
  const mime = raw.split(';')[0].trim().toLowerCase();
  const kind = expectedKindForPath(path);
  switch (kind) {
    case 'html':
      return mime === 'text/html';
    case 'manifest':
      return mime === 'application/manifest+json' || mime === 'application/json';
    case 'wasm':
      return mime === 'application/wasm';
    case 'js':
      return (
        mime === 'text/javascript' ||
        mime === 'application/javascript' ||
        mime === 'application/x-javascript' ||
        mime === 'text/ecmascript' ||
        mime === 'application/ecmascript'
      );
    case 'css':
      return mime === 'text/css';
    case 'png':
      return mime === 'image/png';
    case 'svg':
      return mime === 'image/svg+xml';
    case 'json':
      return mime === 'application/json' || mime.endsWith('+json');
    default:
      return mime !== 'text/html' && mime !== 'application/xhtml+xml';
  }
}

async function verifyResponseIntegrity(path, response) {
  if (!isCacheableResponse(response) || !isValidAssetContentType(path, response)) {
    return false;
  }
  const expectedHash = expectedHashForPath(path);
  if (expectedHash && typeof crypto !== 'undefined' && crypto.subtle) {
    const buf = await response.clone().arrayBuffer();
    const actualHash = await sha256Hex(buf);
    if (actualHash !== expectedHash) {
      return false;
    }
  }
  return true;
}

async function hasVerifiedShellMarker(cache) {
  try {
    const marker = await cache.match(VERIFIED_SHELL_MARKER_URL);
    if (!marker) {
      return false;
    }
    const text = await marker.text();
    return text === APP_SHELL_VERSION;
  } catch {
    return false;
  }
}

async function writeVerifiedShellMarker(cache) {
  try {
    await cache.put(
      VERIFIED_SHELL_MARKER_URL,
      new Response(APP_SHELL_VERSION, {
        status: 200,
        headers: { 'Content-Type': 'text/plain' },
      }),
    );
  } catch {
    // Best-effort marker write.
  }
}

async function persistPrunableOldCaches(names) {
  if (!APP_SHELL_CACHE || typeof self.caches === 'undefined') {
    return;
  }
  try {
    if (!(await self.caches.has(APP_SHELL_CACHE))) {
      return;
    }
    const cache = await self.caches.open(APP_SHELL_CACHE);
    if (!names || names.length === 0) {
      await cache.delete(PRUNABLE_CACHES_MARKER_URL);
      return;
    }
    await cache.put(
      PRUNABLE_CACHES_MARKER_URL,
      new Response(JSON.stringify(names), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );
  } catch {
    // Best-effort persistence for SW restart resilience.
  }
}

async function loadPersistedPrunableOldCaches() {
  if (!APP_SHELL_CACHE || typeof self.caches === 'undefined') {
    return [];
  }
  try {
    if (!(await self.caches.has(APP_SHELL_CACHE))) {
      return [];
    }
    const cache = await self.caches.open(APP_SHELL_CACHE);
    const hit = await cache.match(PRUNABLE_CACHES_MARKER_URL);
    if (!hit) {
      return [];
    }
    const parsed = JSON.parse(await hit.text());
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed.filter(
      (name) =>
        typeof name === 'string' &&
        name.startsWith(APP_SHELL_CACHE_PREFIX) &&
        name !== APP_SHELL_CACHE,
    );
  } catch {
    return [];
  }
}

async function sha256Hex(buffer) {
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  const bytes = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < bytes.byteLength; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

async function precacheAppShell({ isRepair = false, forceRehash = false } = {}) {
  if (!APP_SHELL_CACHE || APP_SHELL_ASSETS.length === 0 || typeof self.caches === 'undefined') {
    return;
  }
  let created = false;
  try {
    const alreadyExists = await self.caches.has(APP_SHELL_CACHE);
    const existingNames = (await self.caches.keys()).filter(
      (name) => name.startsWith(APP_SHELL_CACHE_PREFIX) && name !== APP_SHELL_CACHE,
    );
    const existingCaches = await Promise.all(existingNames.map((name) => self.caches.open(name)));
    const cache = await self.caches.open(APP_SHELL_CACHE);
    created = !alreadyExists;

    const entrypoints = ['/', '/manifest.webmanifest'];
    // Round 8f M10 + P3-2: Fast-path when this exact shell generation already passed full integrity
    // verification (`VERIFIED_SHELL_MARKER_URL`) AND every entry is still present with a valid
    // cacheable response and expected Content-Type, unless `forceRehash` was requested after
    // detected damage.
    if (alreadyExists && !forceRehash) {
      const markerOk = await hasVerifiedShellMarker(cache);
      if (markerOk) {
        const allPaths = [...entrypoints, ...APP_SHELL_ASSETS];
        const present = await Promise.all(allPaths.map((path) => cache.match(path)));
        const allValid = present.every(
          (hit, idx) => hit && isCacheableResponse(hit) && isValidAssetContentType(allPaths[idx], hit),
        );
        if (allValid) {
          shellVerifiedComplete = true;
          shellNeedsFullRehash = false;
          return;
        }
      }
    }

    // Fetch unhashed entrypoints fresh and verify their stamped SHA-256 digests + Content-Type so
    // a mid-deploy race can never cache HTML/manifest from build B alongside hashed assets from A.
    for (const path of entrypoints) {
      const existing = await cache.match(path);
      if (existing && (await verifyResponseIntegrity(path, existing))) {
        continue;
      }
      if (existing) {
        await cache.delete(path).catch(() => {});
      }
      const response = await fetch(new Request(path, { cache: 'no-cache' }));
      if (!(await verifyResponseIntegrity(path, response))) {
        throw new Error(`cannot precache ${path}: invalid response or digest mismatch`);
      }
      await cache.put(path, response);
    }

    // Content-hashed `/assets/*` files are immutable, but both existing entries AND reused
    // older-cache entries must pass Content-Type + SHA-256 verification (`Round 8f M10`).
    // Process sequentially to avoid holding multiple large WASM ArrayBuffer clones in memory
    // simultaneously (`Round 8f P3-2`).
    for (const path of APP_SHELL_ASSETS) {
      const existing = await cache.match(path);
      if (existing) {
        if (await verifyResponseIntegrity(path, existing)) {
          continue;
        }
        await cache.delete(path).catch(() => {});
      }
      let response = null;
      for (const oldCache of existingCaches) {
        const hit = await oldCache.match(path);
        if (hit && (await verifyResponseIntegrity(path, hit))) {
          response = hit;
          break;
        }
      }
      if (!response) {
        const fetched = await fetch(path);
        if (!(await verifyResponseIntegrity(path, fetched))) {
          throw new Error(`cannot precache ${path}: invalid response or digest mismatch`);
        }
        response = fetched;
      }
      await cache.put(path, response);
    }
    await writeVerifiedShellMarker(cache);
    shellVerifiedComplete = true;
    shellNeedsFullRehash = false;
  } catch (err) {
    if (created) {
      await self.caches.delete(APP_SHELL_CACHE).catch(() => {});
    }
    if (isRepair) {
      return;
    }
    // On an update install, abort so the already-active healthy service worker stays in control.
    // On first install, swallow so `/media/` streaming still activates cleanly; the next online
    // navigation will check and repair the cache lazily even across SW idle restarts.
    if (self.registration && self.registration.active) {
      throw err;
    }
    shellVerifiedComplete = false;
  }
}

function isExpectedCurrentShellPath(path) {
  return path === '/' || path === '/manifest.webmanifest' || APP_SHELL_ASSET_SET.has(path);
}

async function verifyCurrentShellComplete(event, expectedPath = null) {
  if (!APP_SHELL_CACHE || typeof self.caches === 'undefined') {
    return;
  }
  // Round 8h L2: Share a single in-flight full completeness probe across concurrent cold-start
  // requests so 8 parallel fetches don't perform 8× full cache scans (168 matches -> 18 matches).
  if (expectedPath === null && shellVerifyPromise) {
    return shellVerifyPromise;
  }
  const run = (async () => {
    try {
      if (!(await self.caches.has(APP_SHELL_CACHE))) {
        shellVerifiedComplete = false;
        shellNeedsFullRehash = true;
        scheduleShellRepair(event);
        return;
      }
      const cache = await self.caches.open(APP_SHELL_CACHE);
      const markerOk = await hasVerifiedShellMarker(cache);
      if (!markerOk) {
        shellVerifiedComplete = false;
        shellNeedsFullRehash = true;
        scheduleShellRepair(event);
        return;
      }
      const pathsToCheck =
        expectedPath !== null ? [expectedPath] : ['/', '/manifest.webmanifest', ...APP_SHELL_ASSETS];
      const hits = await Promise.all(pathsToCheck.map((path) => cache.match(path)));
      const allHealthy = hits.every(
        (hit, idx) =>
          hit && isCacheableResponse(hit) && isValidAssetContentType(pathsToCheck[idx], hit),
      );
      if (!allHealthy) {
        await cache.delete(VERIFIED_SHELL_MARKER_URL).catch(() => {});
        shellVerifiedComplete = false;
        shellNeedsFullRehash = true;
        scheduleShellRepair(event);
        return;
      }
      if (expectedPath === null) {
        shellVerifiedComplete = true;
        shellNeedsFullRehash = false;
      }
    } catch {
      // Ignore transient CacheStorage errors during background completeness probes.
    }
  })();
  if (expectedPath === null) {
    shellVerifyPromise = run.finally(() => {
      shellVerifyPromise = null;
    });
    return shellVerifyPromise;
  }
  return run;
}

function scheduleShellRepair(event, { checkPath = null } = {}) {
  if (!APP_SHELL_CACHE) {
    return;
  }
  // Round 8f P3-2: On cold start (`!shellVerifiedComplete && !shellNeedsFullRehash`), inspect the
  // persisted verification marker and entry completeness FIRST before triggering a full rehash!
  if (shellVerifiedComplete || !shellNeedsFullRehash) {
    const check = verifyCurrentShellComplete(
      event,
      shellVerifiedComplete ? checkPath : null,
    );
    if (event && typeof event.waitUntil === 'function') {
      event.waitUntil(check);
    }
    return;
  }
  if (shellRepairPromise) {
    return;
  }
  const repair = precacheAppShell({ isRepair: true, forceRehash: true }).finally(() => {
    shellRepairPromise = null;
  });
  shellRepairPromise = repair;
  if (event && typeof event.waitUntil === 'function') {
    event.waitUntil(repair);
  }
}

async function pruneOldShellCaches({ preserveForOpenClients = false } = {}) {
  if (!APP_SHELL_CACHE || typeof self.caches === 'undefined') {
    return;
  }
  try {
    if (!(await self.caches.has(APP_SHELL_CACHE))) {
      return;
    }
    const oldNames = (await self.caches.keys()).filter(
      (name) => name.startsWith(APP_SHELL_CACHE_PREFIX) && name !== APP_SHELL_CACHE,
    );
    if (oldNames.length === 0) {
      prunableOldCaches.clear();
      pendingOldCachePrune = false;
      return;
    }
    let hasOpenClients = false;
    if (preserveForOpenClients && self.clients && typeof self.clients.matchAll === 'function') {
      const openWindows = await self.clients.matchAll({
        type: 'window',
        includeUncontrolled: true,
      });
      hasOpenClients = openWindows.length > 0;
    }
    if (preserveForOpenClients && (activatedViaSkipWaiting || hasOpenClients)) {
      // Keep the most recent prior immutable asset caches while existing tabs from an older build
      // may still lazy-load hashed assets (`Round 8a #2`), recording ONLY those exact prior-build
      // names in `prunableOldCaches` so a later build C's cache can never be deleted by B
      // (`Round 8a diff #1`).
      pendingOldCachePrune = true;
      const toDelete =
        oldNames.length > MAX_RETAINED_PREVIOUS_CACHES
          ? oldNames.slice(0, oldNames.length - MAX_RETAINED_PREVIOUS_CACHES)
          : [];
      const toRetain = oldNames.slice(toDelete.length);
      prunableOldCaches.clear();
      for (const name of toRetain) {
        prunableOldCaches.add(name);
      }
      await persistPrunableOldCaches(toRetain);
      await Promise.all(toDelete.map((name) => self.caches.delete(name)));
      return;
    }
    prunableOldCaches.clear();
    pendingOldCachePrune = false;
    await persistPrunableOldCaches([]);
    await Promise.all(oldNames.map((name) => self.caches.delete(name)));
  } catch {
    // Never block `clients.claim()` if CacheStorage is restricted.
  }
}

async function maybePruneDeferredShellCaches(event) {
  if (!APP_SHELL_CACHE || typeof self.caches === 'undefined') {
    return;
  }
  // Round 8f L3: Reconstruct persisted deferred-prune eligibility after a service-worker idle
  // restart (still strictly scoped to prior-generation cache names recorded at activation so newer
  // installing/waiting builds can never be deleted).
  if (prunableOldCaches.size === 0) {
    const persisted = await loadPersistedPrunableOldCaches();
    if (persisted.length === 0) {
      pendingOldCachePrune = false;
      return;
    }
    for (const name of persisted) {
      prunableOldCaches.add(name);
    }
    pendingOldCachePrune = true;
  }
  if (!pendingOldCachePrune || prunableOldCaches.size === 0) {
    pendingOldCachePrune = false;
    return;
  }
  try {
    if (self.clients && typeof self.clients.matchAll === 'function') {
      const openWindows = await self.clients.matchAll({
        type: 'window',
        includeUncontrolled: true,
      });
      // Round 8f L3: Prefer `event.replacesClientId` on navigation requests (per Service Workers
      // spec) and conservatively retain caches whenever client identity is uncertain.
      const replacedClientId =
        event && typeof event.replacesClientId === 'string' && event.replacesClientId
          ? event.replacesClientId
          : event && typeof event.clientId === 'string' && event.clientId
            ? event.clientId
            : null;
      const remainingOtherWindows = openWindows.filter(
        (client) => !replacedClientId || client.id !== replacedClientId,
      );
      if (remainingOtherWindows.length > 0) {
        return;
      }
    } else {
      return;
    }
    // Never prune while a newer build is already installing or waiting.
    if (self.registration && (self.registration.installing || self.registration.waiting)) {
      return;
    }
    const targets = Array.from(prunableOldCaches).filter((name) => name !== APP_SHELL_CACHE);
    prunableOldCaches.clear();
    pendingOldCachePrune = false;
    activatedViaSkipWaiting = false;
    await persistPrunableOldCaches([]);
    await Promise.all(targets.map((name) => self.caches.delete(name)));
  } catch {
    // Ignore transient client/cache enumeration errors.
  }
}

async function matchCurrentShellCache(path) {
  if (!APP_SHELL_CACHE || typeof self.caches === 'undefined') {
    return undefined;
  }
  try {
    if (await self.caches.has(APP_SHELL_CACHE)) {
      const cache = await self.caches.open(APP_SHELL_CACHE);
      return await cache.match(path);
    }
  } catch {
    // Ignore CacheStorage errors.
  }
  return undefined;
}

async function matchAnyShellAsset(path) {
  if (typeof self.caches === 'undefined') {
    return undefined;
  }
  try {
    // Round 8f P2-12: Validate EVERY candidate inside the search loop so a corrupt/wrong-MIME
    // entry in the current cache invalidates the verification marker and continues searching
    // older caches for a valid copy!
    const currentHit = await matchCurrentShellCache(path);
    if (currentHit) {
      if (isCacheableResponse(currentHit) && isValidAssetContentType(path, currentHit)) {
        return currentHit;
      }
      shellVerifiedComplete = false;
      shellNeedsFullRehash = true;
      if (APP_SHELL_CACHE && (await self.caches.has(APP_SHELL_CACHE))) {
        const curCache = await self.caches.open(APP_SHELL_CACHE);
        await curCache.delete(VERIFIED_SHELL_MARKER_URL).catch(() => {});
      }
    }
    const names = (await self.caches.keys()).filter(
      (name) => name.startsWith(APP_SHELL_CACHE_PREFIX) && name !== APP_SHELL_CACHE,
    );
    for (const name of names) {
      const cache = await self.caches.open(name);
      const hit = await cache.match(path);
      if (hit && isCacheableResponse(hit) && isValidAssetContentType(path, hit)) {
        return hit;
      }
    }
  } catch {
    // Ignore CacheStorage errors.
  }
  return undefined;
}

async function networkFirstShell(request, cacheKey, event) {
  try {
    const response = await fetch(request);
    if (response.status >= 500) {
      const cached = await matchCurrentShellCache(cacheKey);
      if (cached) {
        return cached;
      }
      if (isExpectedCurrentShellPath(cacheKey)) {
        shellVerifiedComplete = false;
      }
      return response;
    }
    if (response.ok) {
      // Full shell completeness check on online navigation catches externally evicted cache entries
      // during a long-lived worker (`Round 8a #18`), and prunes deferred older caches once safe
      // even after a service-worker idle restart (`Round 8f L3`).
      scheduleShellRepair(event, { checkPath: cacheKey === '/' ? null : cacheKey });
      if (cacheKey === '/' && event && typeof event.waitUntil === 'function') {
        event.waitUntil(maybePruneDeferredShellCaches(event));
      }
    }
    return response;
  } catch (err) {
    const cached = await matchCurrentShellCache(cacheKey);
    if (cached) {
      return cached;
    }
    if (isExpectedCurrentShellPath(cacheKey)) {
      shellVerifiedComplete = false;
    }
    throw err;
  }
}

async function networkFirstHashedAsset(request, cacheKey, event) {
  try {
    const response = await fetch(request);
    // Immutable content-hashed assets can return 404 after a newer deployment removes older files
    // (or 5xx during transient outages): fall back to any exact hash match across shell caches so
    // both existing pages and freshly reloaded tabs during waiting-SW handoff keep working.
    if (
      response.status === 404 ||
      response.status >= 500 ||
      (response.ok && !isValidAssetContentType(cacheKey, response))
    ) {
      const cached = await matchAnyShellAsset(cacheKey);
      if (cached) {
        return cached;
      }
      if (isExpectedCurrentShellPath(cacheKey)) {
        shellVerifiedComplete = false;
        shellNeedsFullRehash = true;
      }
      return response;
    }
    if (response.ok) {
      if (APP_SHELL_ASSET_SET.has(cacheKey)) {
        scheduleShellRepair(event, { checkPath: cacheKey });
      } else if (!shellVerifiedComplete) {
        scheduleShellRepair(event, { checkPath: null });
      }
    }
    return response;
  } catch (err) {
    const cached = await matchAnyShellAsset(cacheKey);
    if (cached) {
      return cached;
    }
    if (isExpectedCurrentShellPath(cacheKey)) {
      shellVerifiedComplete = false;
      shellNeedsFullRehash = true;
    }
    throw err;
  }
}

self.addEventListener('install', (event) => {
  // Activate immediately on first install so `/media/` streaming works right away. On updates,
  // wait naturally until existing pages reload/close so open tabs keep their matching hashed
  // asset cache without mid-session version skew.
  const isFirstInstall = !self.registration || !self.registration.active;
  event.waitUntil(
    precacheAppShell().then(() => (isFirstInstall ? self.skipWaiting() : undefined)),
  );
});

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'SKIP_WAITING') {
    activatedViaSkipWaiting = true;
    self.skipWaiting();
  }
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    pruneOldShellCaches({ preserveForOpenClients: true }).then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin) {
    return;
  }
  // `/media/<token>` is handled first (including non-GET 405 guards) and never touches caches.
  if (url.pathname.startsWith('/media/')) {
    event.respondWith(serve(event.request, event.clientId, url.pathname.slice('/media/'.length)));
    return;
  }
  if (event.request.method !== 'GET') {
    return;
  }
  if (
    event.request.mode === 'navigate' &&
    (url.pathname === '/' || url.pathname === '/index.html')
  ) {
    event.respondWith(networkFirstShell(event.request, '/', event));
    return;
  }
  if (url.pathname === '/manifest.webmanifest' && event.request.cache !== 'no-store') {
    event.respondWith(networkFirstShell(event.request, '/manifest.webmanifest', event));
    return;
  }
  if (
    APP_SHELL_ASSET_SET.has(url.pathname) ||
    (HASHED_CORE_ASSET_RE.test(url.pathname) && !url.pathname.includes('preview_'))
  ) {
    event.respondWith(networkFirstHashedAsset(event.request, url.pathname, event));
  }
});

function fetchRange(page, msg, signal) {
  if (signal && signal.aborted) {
    return Promise.resolve({ aborted: true });
  }
  const channel = new MessageChannel();
  return new Promise((resolve) => {
    let settled = false;
    const finish = (result) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      if (signal) {
        signal.removeEventListener('abort', onAbort);
      }
      channel.port1.onmessage = null;
      channel.port1.onmessageerror = null;
      channel.port1.close();
      resolve(result);
    };
    const notifyPageAbort = () => {
      try {
        channel.port1.postMessage({ aborted: true });
      } catch {
        // Port may already be closed or transferred.
      }
    };
    const onAbort = () => {
      notifyPageAbort();
      finish({ aborted: true });
    };
    const timer = setTimeout(() => {
      notifyPageAbort();
      finish({ error: 504 });
    }, PATIENCE);
    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }
    channel.port1.onmessage = (message) => finish(message.data);
    // Round 8f L2: Fail immediately on structured-clone decode errors instead of waiting 120s.
    channel.port1.onmessageerror = () => finish({ error: 502 });
    try {
      page.postMessage(msg, [channel.port2]);
    } catch {
      finish({ error: 404 });
    }
  });
}

function errorResponse(status, size) {
  const headers = { ...SECURITY_HEADERS };
  if (status === 405) {
    headers.Allow = 'GET';
  }
  if (status === 416 && size !== undefined) {
    headers['Content-Range'] = `bytes */${size}`;
  }
  return new Response(null, { status, headers });
}

function parseSingleByteRangeSpec(part) {
  const maxSafe = BigInt(Number.MAX_SAFE_INTEGER);
  const forward = /^(\d+)-(\d*)$/.exec(part);
  if (forward) {
    const startBig = BigInt(forward[1]);
    const hasEnd = forward[2].length > 0;
    const endBig = hasEnd ? BigInt(forward[2]) : null;
    if (endBig !== null && endBig < startBig) {
      return { invalid: true };
    }
    if (startBig > maxSafe) {
      return { unsatisfiable: true };
    }
    const start = Number(startBig);
    const end =
      endBig === null ? undefined : Number(endBig > maxSafe ? maxSafe : endBig);
    return { start, end };
  }
  const suffix = /^-(\d+)$/.exec(part);
  if (suffix) {
    const lenBig = BigInt(suffix[1]);
    if (lenBig === 0n) {
      return { invalid: true };
    }
    const length = Number(lenBig > maxSafe ? maxSafe : lenBig);
    return { suffix: length };
  }
  return { invalid: true };
}

function parseRange(header) {
  const trimmed = header.trim();
  const eq = trimmed.indexOf('=');
  if (eq === -1) {
    return { invalid: true };
  }
  const unit = trimmed.slice(0, eq).trim().toLowerCase();
  if (unit !== 'bytes') {
    // RFC 9110 §14.1.2: unrecognized range units are ignored rather than returning 416.
    return { unsupportedUnit: true };
  }
  const spec = trimmed.slice(eq + 1).trim();
  if (!spec) {
    return { invalid: true };
  }
  // Round 8f L1: Valid multi-range requests (e.g. `bytes=0-1,4-5`) are unsupported by our
  // single-range streamer; per RFC 9110 §14.2, ignore the Range header and serve 200 OK instead
  // of returning a false 416.
  if (spec.includes(',')) {
    const parts = spec.split(',').map((p) => p.trim());
    if (parts.length > 1 && parts.every((p) => p.length > 0 && !parseSingleByteRangeSpec(p).invalid)) {
      return { unsupportedMultiRange: true };
    }
    return { invalid: true };
  }
  return parseSingleByteRangeSpec(spec);
}

function extractValidatedChunkBytes(reply, { expectedStart = null, expectedSize = null, allowEmpty = false } = {}) {
  if (!reply || typeof reply !== 'object') {
    return null;
  }
  const { size, start, bytes } = reply;
  if (!Number.isSafeInteger(size) || size < 0) {
    return null;
  }
  if (expectedSize !== null && size !== expectedSize) {
    return null;
  }
  if (start !== undefined && (!Number.isSafeInteger(start) || start < 0)) {
    return null;
  }
  const actualStart = start ?? 0;
  if (expectedStart !== null && actualStart !== expectedStart) {
    return null;
  }
  const isBuffer =
    bytes instanceof ArrayBuffer ||
    (ArrayBuffer.isView(bytes) && !(bytes instanceof DataView));
  if (!isBuffer) {
    return null;
  }
  const view =
    bytes instanceof ArrayBuffer
      ? new Uint8Array(bytes)
      : new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (!allowEmpty && view.byteLength === 0) {
    return null;
  }
  if (size > 0 && actualStart + view.byteLength > size) {
    return null;
  }
  return { size, start: actualStart, bytes: view };
}

function createChunkedStream(
  page,
  token,
  firstBytes,
  initialOffset,
  endExclusive,
  expectedSize,
  signal,
) {
  let offset = initialOffset;
  let first = firstBytes;
  let streamController = null;
  let settled = false;
  const streamAbort = new AbortController();
  const cleanupAbort = () => {
    if (signal) {
      signal.removeEventListener('abort', onRequestAbort);
    }
  };
  const onRequestAbort = () => {
    streamAbort.abort();
    cleanupAbort();
    if (!settled && streamController) {
      settled = true;
      try {
        streamController.error(new DOMException('Aborted', 'AbortError'));
      } catch {
        // Ignore if stream was already closed or errored.
      }
    }
  };
  if (signal) {
    signal.addEventListener('abort', onRequestAbort, { once: true });
  }
  return new ReadableStream({
    start(controller) {
      streamController = controller;
      if (signal && signal.aborted) {
        onRequestAbort();
      }
    },
    async pull(controller) {
      if (streamAbort.signal.aborted) {
        cleanupAbort();
        settled = true;
        controller.error(new DOMException('Aborted', 'AbortError'));
        return;
      }
      if (first !== null) {
        controller.enqueue(first);
        first = null;
        if (offset >= endExclusive) {
          cleanupAbort();
          settled = true;
          controller.close();
        }
        return;
      }
      // Pass `end: endExclusive - 1` so Rust slices the final chunk to the exact remaining byte
      // count (avoiding over-transferring up to 2 MiB for tiny cross-chunk tails), while Rust's
      // single-chunk `media_range` still caps every IPC reply at one 2 MiB chunk.
      const next = await fetchRange(
        page,
        { media: token, start: offset, end: endExclusive - 1 },
        streamAbort.signal,
      );
      if (streamAbort.signal.aborted || next?.aborted) {
        cleanupAbort();
        if (!settled) {
          settled = true;
          controller.error(new DOMException('Aborted', 'AbortError'));
        }
        return;
      }
      // Round 8f L2 + P3-3: Check null/non-object first, then validate expected start offset,
      // stable resource size, valid byte buffer, and forward progress via shared validator.
      const validated =
        next && next.error === undefined
          ? extractValidatedChunkBytes(next, {
              expectedStart: offset,
              expectedSize,
              allowEmpty: false,
            })
          : null;
      if (!validated) {
        cleanupAbort();
        if (!settled) {
          settled = true;
          controller.error(
            new Error(`media stream failed (${next?.error ?? 'inconsistent-chunk'})`),
          );
        }
        return;
      }
      let nextChunk = validated.bytes;
      const remaining = endExclusive - offset;
      if (nextChunk.byteLength > remaining) {
        nextChunk = nextChunk.subarray(0, remaining);
      }
      if (nextChunk.byteLength === 0 || settled) {
        return;
      }
      controller.enqueue(nextChunk);
      offset += nextChunk.byteLength;
      if (offset >= endExclusive) {
        cleanupAbort();
        settled = true;
        controller.close();
      }
    },
    cancel() {
      settled = true;
      cleanupAbort();
      streamAbort.abort();
    },
  });
}

async function serve(request, clientId, token) {
  if (request.method !== 'GET') {
    return errorResponse(405);
  }
  // Allow `<audio>`/`<video>` destinations plus Safari/iOS AVFoundation media requests that emit
  // `destination === ''` with a `Range` header, while continuing to reject navigations and
  // non-Range generic fetches.
  const isAllowedDestination =
    request.destination === 'audio' ||
    request.destination === 'video' ||
    (request.destination === '' && request.headers.has('Range'));
  if (request.mode === 'navigate' || !isAllowedDestination) {
    return errorResponse(403);
  }
  const page = clientId && (await self.clients.get(clientId));
  if (!page) {
    return errorResponse(404);
  }
  const rangeHeader = request.headers.get('Range');
  const parsedRange = rangeHeader !== null ? parseRange(rangeHeader) : null;
  if (parsedRange !== null && !parsedRange.unsupportedUnit && !parsedRange.unsupportedMultiRange) {
    const spec = parsedRange.unsatisfiable ? { invalid: true } : parsedRange;
    const reply = await fetchRange(page, { media: token, ...spec }, request.signal);
    if (!reply || typeof reply !== 'object') {
      return errorResponse(502);
    }
    if (reply.aborted) {
      return errorResponse(499);
    }
    const { size: rawSize, mime, error } = reply;
    if (error !== undefined) {
      return errorResponse(error, rawSize);
    }
    if (rawSize === 0) {
      return errorResponse(416, rawSize);
    }
    const expectedStart =
      spec.start !== undefined
        ? spec.start
        : spec.suffix !== undefined && Number.isSafeInteger(rawSize) && rawSize > 0
          ? Math.max(0, rawSize - spec.suffix)
          : null;
    const validated = extractValidatedChunkBytes(reply, {
      expectedStart,
      allowEmpty: false,
    });
    if (!validated) {
      return errorResponse(502);
    }
    const { size, start, bytes } = validated;
    const explicitTargetEnd =
      spec.end !== undefined
        ? Math.min(spec.end, size - 1)
        : spec.suffix !== undefined
          ? size - 1
          : null;
    if (explicitTargetEnd !== null && start > explicitTargetEnd) {
      return errorResponse(416, size);
    }
    if (explicitTargetEnd === null || start + bytes.byteLength - 1 >= explicitTargetEnd) {
      // Open-ended range (single chunk so player asks for the rest) or closed/suffix range
      // satisfied in a single reply.
      const slice =
        explicitTargetEnd !== null && start + bytes.byteLength - 1 > explicitTargetEnd
          ? bytes.subarray(0, explicitTargetEnd - start + 1)
          : bytes;
      return new Response(slice, {
        status: 206,
        headers: {
          ...SECURITY_HEADERS,
          'Accept-Ranges': 'bytes',
          'Content-Length': String(slice.byteLength),
          'Content-Range': `bytes ${start}-${start + slice.byteLength - 1}/${size}`,
          'Content-Type': safeMediaMime(mime),
        },
      });
    }
    if (request.signal && request.signal.aborted) {
      return errorResponse(499);
    }
    const endExclusive = explicitTargetEnd + 1;
    const rangeHeaders = {
      ...SECURITY_HEADERS,
      'Accept-Ranges': 'bytes',
      'Content-Length': String(endExclusive - start),
      'Content-Range': `bytes ${start}-${explicitTargetEnd}/${size}`,
      'Content-Type': safeMediaMime(mime),
    };
    const body = createChunkedStream(
      page,
      token,
      bytes,
      start + bytes.byteLength,
      endExclusive,
      size,
      request.signal,
    );
    return new Response(body, { status: 206, headers: rangeHeaders });
  }

  // Non-Range GET: respond with RFC 9110 200 OK (including 0-byte streams) and stream chunks on
  // demand if multi-chunk, cancelling any pending MessagePort wait if the consumer aborts.
  const firstReply = await fetchRange(page, { media: token, whole: true }, request.signal);
  if (!firstReply || typeof firstReply !== 'object') {
    return errorResponse(502);
  }
  if (firstReply.aborted) {
    return errorResponse(499);
  }
  if (firstReply.error !== undefined) {
    return errorResponse(firstReply.error, firstReply.size);
  }
  const validatedFirst = extractValidatedChunkBytes(firstReply, {
    expectedStart: 0,
    allowEmpty: firstReply.size === 0,
  });
  if (!validatedFirst) {
    return errorResponse(502);
  }
  const { size, bytes } = validatedFirst;
  const { mime } = firstReply;
  const headers = {
    ...SECURITY_HEADERS,
    'Accept-Ranges': 'bytes',
    'Content-Length': String(size),
    'Content-Type': safeMediaMime(mime),
  };
  if (size === 0 || bytes.byteLength >= size) {
    return new Response(bytes, { status: 200, headers });
  }
  if (request.signal && request.signal.aborted) {
    return errorResponse(499);
  }
  const body = createChunkedStream(
    page,
    token,
    bytes,
    bytes.byteLength,
    size,
    size,
    request.signal,
  );
  return new Response(body, { status: 200, headers });
}
