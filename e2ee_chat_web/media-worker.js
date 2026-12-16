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

// Populated by `scripts/post_build.sh` with a build hash and the exact content-hashed core
// `/assets/*` URLs (excluding `preview_*` workers).
const APP_SHELL_VERSION = '__APP_SHELL_VERSION__';
const APP_SHELL_ASSETS = [];
const APP_SHELL_CACHE_PREFIX = 'e2ee-shell-';
const APP_SHELL_CACHE = /^[0-9a-f]{8,}$/.test(APP_SHELL_VERSION)
  ? `${APP_SHELL_CACHE_PREFIX}${APP_SHELL_VERSION}`
  : null;
const APP_SHELL_ASSET_SET = new Set(APP_SHELL_ASSETS);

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

async function precacheAppShell() {
  if (!APP_SHELL_CACHE || APP_SHELL_ASSETS.length === 0 || typeof self.caches === 'undefined') {
    return;
  }
  let created = false;
  try {
    const existingNames = (await self.caches.keys()).filter(
      (name) => name.startsWith(APP_SHELL_CACHE_PREFIX) && name !== APP_SHELL_CACHE,
    );
    const existingCaches = await Promise.all(existingNames.map((name) => self.caches.open(name)));
    const cache = await self.caches.open(APP_SHELL_CACHE);
    created = true;

    // Fetch unhashed entrypoints fresh so the cached snapshot matches this build's hashed assets
    // atomically without ever mixing an older HTML shell with newer bundles.
    const entrypoints = ['/', '/manifest.webmanifest'];
    await Promise.all(
      entrypoints.map(async (path) => {
        const response = await fetch(new Request(path, { cache: 'no-cache' }));
        if (!isCacheableResponse(response)) {
          throw new Error(`cannot precache ${path}: HTTP ${response.status}`);
        }
        await cache.put(path, response);
      }),
    );

    // Content-hashed `/assets/*` files are immutable: copy exact hash matches from an older shell
    // cache before fetching from the network.
    await Promise.all(
      APP_SHELL_ASSETS.map(async (path) => {
        if (await cache.match(path)) {
          return;
        }
        let response = null;
        for (const oldCache of existingCaches) {
          const hit = await oldCache.match(path);
          if (hit && isCacheableResponse(hit)) {
            response = hit;
            break;
          }
        }
        if (!response) {
          const fetched = await fetch(path);
          if (!isCacheableResponse(fetched)) {
            throw new Error(`cannot precache ${path}: HTTP ${fetched.status}`);
          }
          response = fetched;
        }
        await cache.put(path, response);
      }),
    );
  } catch (err) {
    if (created) {
      await self.caches.delete(APP_SHELL_CACHE).catch(() => {});
    }
    // On an update install, abort so the already-active healthy service worker stays in control.
    // On first install, swallow so `/media/` streaming still activates cleanly.
    if (self.registration && self.registration.active) {
      throw err;
    }
  }
}

async function pruneOldShellCaches() {
  if (!APP_SHELL_CACHE || typeof self.caches === 'undefined') {
    return;
  }
  try {
    if (!(await self.caches.has(APP_SHELL_CACHE))) {
      return;
    }
    const names = await self.caches.keys();
    await Promise.all(
      names
        .filter((name) => name.startsWith(APP_SHELL_CACHE_PREFIX) && name !== APP_SHELL_CACHE)
        .map((name) => self.caches.delete(name)),
    );
  } catch {
    // Never block `clients.claim()` if CacheStorage is restricted.
  }
}

async function matchShellCache(path) {
  if (typeof self.caches === 'undefined') {
    return undefined;
  }
  try {
    if (APP_SHELL_CACHE && (await self.caches.has(APP_SHELL_CACHE))) {
      const cache = await self.caches.open(APP_SHELL_CACHE);
      return await cache.match(path);
    }
    const names = (await self.caches.keys()).filter((name) =>
      name.startsWith(APP_SHELL_CACHE_PREFIX),
    );
    for (const name of names) {
      const cache = await self.caches.open(name);
      const hit = await cache.match(path);
      if (hit) {
        return hit;
      }
    }
  } catch {
    // Ignore CacheStorage errors.
  }
  return undefined;
}

async function networkFirstShell(request, cacheKey) {
  try {
    return await fetch(request);
  } catch (err) {
    const cached = await matchShellCache(cacheKey);
    if (cached) {
      return cached;
    }
    throw err;
  }
}

self.addEventListener('install', (event) => {
  event.waitUntil(precacheAppShell().then(() => self.skipWaiting()));
});

self.addEventListener('activate', (event) => {
  event.waitUntil(pruneOldShellCaches().then(() => self.clients.claim()));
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
    event.respondWith(networkFirstShell(event.request, '/'));
    return;
  }
  if (url.pathname === '/manifest.webmanifest' && event.request.cache !== 'no-store') {
    event.respondWith(networkFirstShell(event.request, '/manifest.webmanifest'));
    return;
  }
  if (APP_SHELL_ASSET_SET.has(url.pathname)) {
    event.respondWith(networkFirstShell(event.request, url.pathname));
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
      channel.port1.close();
      resolve(result);
    };
    const onAbort = () => {
      try {
        channel.port1.postMessage({ aborted: true });
      } catch {
        // Port may already be closed or transferred.
      }
      finish({ aborted: true });
    };
    const timer = setTimeout(() => finish({ error: 504 }), PATIENCE);
    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }
    channel.port1.onmessage = (message) => finish(message.data);
    try {
      page.postMessage(msg, [channel.port2]);
    } catch {
      finish({ error: 404 });
    }
  });
}

function errorResponse(status, size) {
  const headers = { ...SECURITY_HEADERS };
  if (status === 416 && size !== undefined) {
    headers['Content-Range'] = `bytes */${size}`;
  }
  return new Response(null, { status, headers });
}

function parseRange(header) {
  const trimmed = header.trim();
  const forward = /^bytes=(\d+)-(\d*)$/.exec(trimmed);
  if (forward) {
    const start = Number(forward[1]);
    const end = forward[2] ? Number(forward[2]) : undefined;
    if (
      Number.isSafeInteger(start) &&
      (end === undefined || (Number.isSafeInteger(end) && end >= start))
    ) {
      return { start, end };
    }
    return { invalid: true };
  }
  const suffix = /^bytes=-(\d+)$/.exec(trimmed);
  if (suffix) {
    const length = Number(suffix[1]);
    if (Number.isSafeInteger(length) && length > 0) {
      return { suffix: length };
    }
  }
  return { invalid: true };
}

function createChunkedStream(page, token, firstBytes, initialOffset, endExclusive, rangeEnd, signal) {
  let offset = initialOffset;
  let first = firstBytes;
  const streamAbort = new AbortController();
  const onRequestAbort = () => streamAbort.abort();
  const cleanupAbort = () => {
    if (signal) {
      signal.removeEventListener('abort', onRequestAbort);
    }
  };
  if (signal) {
    signal.addEventListener('abort', onRequestAbort, { once: true });
  }
  return new ReadableStream({
    async pull(controller) {
      if (streamAbort.signal.aborted) {
        cleanupAbort();
        controller.error(new DOMException('Aborted', 'AbortError'));
        return;
      }
      if (first !== null) {
        controller.enqueue(first);
        first = null;
        if (offset >= endExclusive) {
          cleanupAbort();
          controller.close();
        }
        return;
      }
      const nextMsg =
        rangeEnd !== undefined
          ? { media: token, start: offset, end: rangeEnd }
          : { media: token, start: offset };
      const next = await fetchRange(page, nextMsg, streamAbort.signal);
      if (next.aborted || streamAbort.signal.aborted) {
        cleanupAbort();
        controller.error(new DOMException('Aborted', 'AbortError'));
        return;
      }
      if (next.error !== undefined || !next.bytes || next.bytes.byteLength === 0) {
        cleanupAbort();
        controller.error(new Error(`media stream failed (${next.error ?? 'empty'})`));
        return;
      }
      let nextChunk = new Uint8Array(next.bytes);
      const remaining = endExclusive - offset;
      if (nextChunk.byteLength > remaining) {
        nextChunk = nextChunk.subarray(0, remaining);
      }
      controller.enqueue(nextChunk);
      offset += nextChunk.byteLength;
      if (offset >= endExclusive) {
        cleanupAbort();
        controller.close();
      }
    },
    cancel() {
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
  if (rangeHeader !== null) {
    const spec = parseRange(rangeHeader.trim());
    const reply = await fetchRange(page, { media: token, ...spec }, request.signal);
    if (reply.aborted) {
      return errorResponse(499);
    }
    const { size, start, mime, bytes, error } = reply;
    if (error !== undefined) {
      return errorResponse(error, size);
    }
    if (size === 0 || !bytes || bytes.byteLength === 0) {
      return errorResponse(416, size);
    }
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
          ? new Uint8Array(bytes).subarray(0, explicitTargetEnd - start + 1)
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
      new Uint8Array(bytes),
      start + bytes.byteLength,
      endExclusive,
      explicitTargetEnd,
      request.signal,
    );
    return new Response(body, { status: 206, headers: rangeHeaders });
  }

  // Non-Range GET: respond with RFC 9110 200 OK (including 0-byte streams) and stream chunks on
  // demand if multi-chunk, cancelling any pending MessagePort wait if the consumer aborts.
  const firstReply = await fetchRange(page, { media: token, whole: true }, request.signal);
  if (firstReply.aborted) {
    return errorResponse(499);
  }
  if (firstReply.error !== undefined) {
    return errorResponse(firstReply.error, firstReply.size);
  }
  const { size, mime, bytes } = firstReply;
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
    new Uint8Array(bytes),
    bytes.byteLength,
    size,
    undefined,
    request.signal,
  );
  return new Response(body, { status: 200, headers });
}
