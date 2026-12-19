import { expect, test } from '@playwright/test';
import {
  TEST_PASSPHRASE,
  createVault,
  establishChat,
  lockVault,
  readIdentityInfo,
  sendTextMessage,
  unlockVault,
} from './helpers.ts';

function readPngDimensions(bytes: Uint8Array): { width: number; height: number } {
  // PNG header: 8-byte signature + 4-byte IHDR length + 4-byte "IHDR" + 4-byte width + 4-byte height.
  if (bytes.byteLength < 24) {
    throw new Error(`PNG too short (${bytes.byteLength} bytes)`);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const width = view.getUint32(16, false);
  const height = view.getUint32(20, false);
  return { width, height };
}

test.describe('Chrome PWA installability, core app-shell cache, badging, and launchQueue', () => {
  test('serves valid manifest, hashed immutable PNG icons, and passes Chromium installability checks', async ({
    browserName,
    page,
  }) => {
    await page.emulateMedia({ colorScheme: 'light' });
    await page.goto('/');

    // Wait for `media-worker.js` to register and control the page.
    await page.evaluate(async () => {
      await navigator.serviceWorker.ready;
      if (!navigator.serviceWorker.controller) {
        await new Promise<void>((resolve) => {
          navigator.serviceWorker.addEventListener('controllerchange', () => resolve(), {
            once: true,
          });
        });
      }
    });

    const meta = await page.evaluate(async () => {
      const manifestHref =
        document.querySelector('link[rel="manifest"]')?.getAttribute('href') ?? '';
      const themeColor =
        document.querySelector('meta[name="theme-color"]')?.getAttribute('content') ?? '';
      const appleIconHref =
        document.querySelector('link[rel="apple-touch-icon"]')?.getAttribute('href') ?? '';

      const manifestResp = await fetch('/manifest.webmanifest', { cache: 'no-store' });
      const manifestJson = await manifestResp.json();

      const appleResp = appleIconHref ? await fetch(appleIconHref, { cache: 'no-store' }) : null;
      const appleBytes = appleResp ? Array.from(new Uint8Array(await appleResp.arrayBuffer())) : [];

      const iconChecks = await Promise.all(
        (manifestJson.icons as Array<{ src: string; sizes: string; purpose?: string }>).map(
          async (icon) => {
            const resp = await fetch(icon.src, { cache: 'no-store' });
            const bytes = Array.from(new Uint8Array(await resp.arrayBuffer()));
            return {
              src: icon.src,
              sizes: icon.sizes,
              purpose: icon.purpose ?? '',
              status: resp.status,
              contentType: resp.headers.get('content-type') ?? '',
              cacheControl: resp.headers.get('cache-control') ?? '',
              bytes,
            };
          },
        ),
      );

      return {
        manifestHref,
        themeColor,
        appleIconHref,
        manifestStatus: manifestResp.status,
        manifestCacheControl: manifestResp.headers.get('cache-control') ?? '',
        manifestContentType: manifestResp.headers.get('content-type') ?? '',
        manifestJson,
        appleStatus: appleResp?.status ?? 0,
        appleContentType: appleResp?.headers.get('content-type') ?? '',
        appleCacheControl: appleResp?.headers.get('cache-control') ?? '',
        appleBytes,
        iconChecks,
      };
    });

    expect(meta.manifestHref).toBe('/manifest.webmanifest');
    expect(meta.themeColor).toBe('#eef3f9');
    expect(meta.appleIconHref).toMatch(/^\/assets\/apple-touch-icon-[0-9a-f]{8,}\.png$/);
    expect(meta.appleStatus).toBe(200);
    expect(meta.appleContentType).toContain('image/png');
    expect(meta.appleCacheControl).toBe('public, max-age=31536000, immutable');
    expect(readPngDimensions(new Uint8Array(meta.appleBytes))).toEqual({ width: 180, height: 180 });

    expect(meta.manifestStatus).toBe(200);
    expect(meta.manifestCacheControl).toBe('no-cache');
    expect(meta.manifestContentType).toContain('application/manifest+json');
    expect(meta.manifestJson.id).toBe('/');
    expect(meta.manifestJson.name).toBe('ratchetx2 chat');
    expect(meta.manifestJson.short_name).toBe('ratchetx2');
    expect(meta.manifestJson.start_url).toBe('/');
    expect(meta.manifestJson.scope).toBe('/');
    expect(meta.manifestJson.display).toBe('standalone');
    expect(meta.manifestJson.background_color).toBe('#eef3f9');
    expect(meta.manifestJson.theme_color).toBe('#eef3f9');
    expect(meta.manifestJson.launch_handler).toEqual({
      client_mode: ['focus-existing', 'auto'],
    });

    expect(meta.iconChecks).toHaveLength(4);
    for (const icon of meta.iconChecks) {
      expect(icon.src).toMatch(/^\/assets\/icon-(?:maskable-)?(?:192|512)-[0-9a-f]{8,}\.png$/);
      expect(icon.status).toBe(200);
      expect(icon.contentType).toContain('image/png');
      expect(icon.cacheControl).toBe('public, max-age=31536000, immutable');
      const [w, h] = icon.sizes.split('x').map(Number);
      expect(readPngDimensions(new Uint8Array(icon.bytes))).toEqual({ width: w, height: h });
    }

    if (browserName === 'chromium') {
      const cdp = await page.context().newCDPSession(page);
      const manifestAudit = await cdp.send('Page.getAppManifest');
      expect(manifestAudit.errors).toEqual([]);
      expect(manifestAudit.url).toMatch(/\/manifest\.webmanifest$/);
      const installability = await cdp.send('Page.getInstallabilityErrors');
      expect(installability.installabilityErrors).toEqual([]);
    }
  });

  test('precaches core app shell (excluding preview workers) and unlocks local vault history offline', async ({
    browser,
    browserName,
  }) => {
    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    const alicePage = await aliceCtx.newPage();
    const bobPage = await bobCtx.newPage();

    try {
      await establishChat(alicePage, bobPage, 'AliceOffline', 'BobOffline');
      const secretHistory = 'Readable offline from cached PWA shell!';
      await sendTextMessage(alicePage, secretHistory);
      await expect(bobPage.locator('.messages .bubble', { hasText: secretHistory })).toBeVisible();

      // Verify `e2ee-shell-*` CacheStorage contains the exact stamped core shell (HTML, manifest,
      // CSS, init, main JS/WASM, vault_kdf, slh_signer, call-crypto-worker, icons, snippets),
      // separates internal metadata keys (`/__e2ee_shell_verified__`, `/__e2ee_prunable_caches__`),
      // and contains zero `preview_*` workers (`Round 8g H1`).
      const cacheInfo = await alicePage.evaluate(async () => {
        await navigator.serviceWorker.ready;
        const swText = await (await fetch('/media-worker.js', { cache: 'no-store' })).text();
        const verMatch = swText.match(/const APP_SHELL_VERSION = '([^']+)';/);
        const assetsMatch = swText.match(/const APP_SHELL_ASSETS = (\[[^\n]+\]);/);
        const expectedVersion = verMatch ? verMatch[1] : null;
        const stampedAssets = assetsMatch ? (JSON.parse(assetsMatch[1]) as string[]) : [];

        const names = (await caches.keys()).filter((n) => n.startsWith('e2ee-shell-'));
        const entries: string[] = [];
        let verifiedMarkerText: string | null = null;
        for (const name of names) {
          const cache = await caches.open(name);
          const reqs = await cache.keys();
          for (const req of reqs) {
            const pathname = new URL(req.url).pathname;
            entries.push(pathname);
            if (pathname === '/__e2ee_shell_verified__') {
              const hit = await cache.match(req);
              verifiedMarkerText = hit ? (await hit.text()).trim() : null;
            }
          }
        }
        return {
          names,
          entries: entries.sort(),
          expectedVersion,
          stampedAssets,
          verifiedMarkerText,
        };
      });

      expect(cacheInfo.names).toHaveLength(1);
      expect(cacheInfo.expectedVersion).toMatch(/^[0-9a-f]{16}$/);
      expect(cacheInfo.verifiedMarkerText).toBe(cacheInfo.expectedVersion);

      const INTERNAL_SW_META = new Set(['/__e2ee_shell_verified__', '/__e2ee_prunable_caches__']);
      const cachedResources = cacheInfo.entries.filter((p) => !INTERNAL_SW_META.has(p));
      const expectedResources = ['/', '/manifest.webmanifest', ...cacheInfo.stampedAssets].sort();
      expect(cachedResources).toEqual(expectedResources);

      const snippetEntries = cachedResources.filter((p) =>
        /^\/assets\/snippets\/[^/]+-[0-9a-f]{16}\/.+\.js$/.test(p),
      );
      const appSnippets = snippetEntries.filter((p) =>
        /^\/assets\/snippets\/e2ee_chat_web-[0-9a-f]{16}\/.+\.js$/.test(p),
      );
      expect(appSnippets).toHaveLength(1);
      expect(appSnippets[0]).toMatch(
        /^\/assets\/snippets\/e2ee_chat_web-[0-9a-f]{16}\/inline0\.js$/,
      );
      expect(cachedResources).toHaveLength(18 + snippetEntries.length);
      expect(cachedResources).toContain('/');
      expect(cachedResources).toContain('/manifest.webmanifest');
      expect(cachedResources.some((p) => /^\/assets\/style-[0-9a-f]+\.css$/.test(p))).toBe(true);
      expect(cachedResources.some((p) => /^\/assets\/init-[0-9a-f]+\.js$/.test(p))).toBe(true);
      expect(
        cachedResources.some((p) => /^\/assets\/e2ee_chat_web-[0-9a-f]+_bg\.wasm$/.test(p)),
      ).toBe(true);
      const kdfWasmUrl = cachedResources.find((p) => /^\/assets\/vault_kdf-[0-9a-f]+_bg\.wasm$/.test(p));
      expect(kdfWasmUrl).toBeTruthy();
      expect(
        cachedResources.some((p) => /^\/assets\/slh_signer-[0-9a-f]+_bg\.wasm$/.test(p)),
      ).toBe(true);
      expect(
        cachedResources.some((p) => /^\/assets\/call-crypto-worker-[0-9a-f]+\.js$/.test(p)),
      ).toBe(true);
      expect(cachedResources.filter((p) => p.includes('preview_'))).toEqual([]);

      // Simulate external CacheStorage eviction of one KDF asset + marker, reload online to
      // trigger automatic shell repair, verify restoration, then perform cold offline unlock (`H1`).
      await lockVault(alicePage);
      await alicePage.evaluate(
        async ({ cacheName, targetUrl }) => {
          const cache = await caches.open(cacheName);
          await cache.delete(targetUrl);
          await cache.delete('/__e2ee_shell_verified__');
        },
        { cacheName: cacheInfo.names[0], targetUrl: kdfWasmUrl! },
      );
      await alicePage.reload({ waitUntil: 'domcontentloaded' });
      await expect(
        alicePage.locator('dialog.modal').getByRole('heading', { name: 'Unlock your vault' }),
      ).toBeVisible();
      await expect
        .poll(async () =>
          alicePage.evaluate(
            async ({ cacheName, targetUrl, expectedVer }) => {
              const cache = await caches.open(cacheName);
              const kdfHit = await cache.match(targetUrl);
              const markerHit = await cache.match('/__e2ee_shell_verified__');
              const markerVal = markerHit ? (await markerHit.text()).trim() : null;
              return Boolean(kdfHit) && markerVal === expectedVer;
            },
            {
              cacheName: cacheInfo.names[0],
              targetUrl: kdfWasmUrl!,
              expectedVer: cacheInfo.expectedVersion!,
            },
          ),
        )
        .toBe(true);

      // Disable Chromium's HTTP cache (simulating a cold OS PWA launch), switch Alice's browser
      // context completely offline, reload strictly from `e2ee-shell-*` CacheStorage, and unlock
      // using the repaired cached `vault_kdf` Argon2id worker.
      if (browserName === 'chromium') {
        const aliceCdp = await aliceCtx.newCDPSession(alicePage);
        await aliceCdp.send('Network.enable');
        await aliceCdp.send('Network.setCacheDisabled', { cacheDisabled: true });
      }
      await aliceCtx.setOffline(true);
      await alicePage.reload({ waitUntil: 'domcontentloaded' });
      await unlockVault(alicePage, TEST_PASSPHRASE);

      await alicePage.locator('.chats .chat-item', { hasText: 'BobOffline' }).click();
      await expect(alicePage.locator('.messages .bubble', { hasText: secretHistory })).toBeVisible();
    } finally {
      await aliceCtx.setOffline(false).catch(() => {});
      await aliceCtx.close();
      await bobCtx.close();
    }
  });

  test('shows quiet Settings install option only after beforeinstallprompt and hides on install', async ({
    page,
  }) => {
    await createVault(page, 'Installer', TEST_PASSPHRASE, { signIn: false });

    // No pushy install button by default before Chrome fires `beforeinstallprompt`.
    await page.getByRole('button', { name: 'Settings' }).click();
    const dialog = page.locator('dialog.modal');
    await expect(dialog.getByRole('heading', { name: 'Settings' })).toBeVisible();
    await expect(dialog.getByRole('button', { name: 'Install app', exact: true })).toHaveCount(0);
    await dialog.getByRole('button', { name: 'Close', exact: true }).click();

    // Fire synthetic `beforeinstallprompt` and assert `preventDefault()` suppresses auto-banners.
    const defaultPrevented = await page.evaluate(() => {
      const evt = new Event('beforeinstallprompt', { cancelable: true }) as Event & {
        prompt: () => Promise<void>;
        userChoice: Promise<{ outcome: string }>;
      };
      (window as unknown as { __pwaPromptCalls: number }).__pwaPromptCalls = 0;
      evt.prompt = async () => {
        (window as unknown as { __pwaPromptCalls: number }).__pwaPromptCalls += 1;
      };
      evt.userChoice = Promise.resolve({ outcome: 'accepted' });
      window.dispatchEvent(evt);
      return evt.defaultPrevented;
    });
    expect(defaultPrevented).toBe(true);

    // Settings now reveals the quiet secondary "Install app" button.
    await page.getByRole('button', { name: 'Settings' }).click();
    const installBtn = dialog.getByRole('button', { name: 'Install app', exact: true });
    await expect(installBtn).toBeVisible();
    await installBtn.click();

    await expect(installBtn).toHaveCount(0);
    await expect(
      dialog.locator('.toast.visible', { hasText: 'Installed ratchetx2 chat.' }),
    ).toBeVisible();
    const promptCalls = await page.evaluate(
      () => (window as unknown as { __pwaPromptCalls: number }).__pwaPromptCalls,
    );
    expect(promptCalls).toBe(1);

    // If a second `beforeinstallprompt` fires and Chrome emits `appinstalled` externally, the
    // button hides without user clicking Settings.
    await page.evaluate(() => {
      const evt = new Event('beforeinstallprompt', { cancelable: true });
      window.dispatchEvent(evt);
    });
    await expect(installBtn).toBeVisible();
    await page.evaluate(() => {
      window.dispatchEvent(new Event('appinstalled'));
    });
    await expect(installBtn).toHaveCount(0);
  });

  test('syncs unread count to navigator.setAppBadge and clears on read and vault lock', async ({
    browser,
  }) => {
    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    await bobCtx.addInitScript(() => {
      const record = (entry: number | 'clear') => {
        const list = JSON.parse(sessionStorage.getItem('e2e_badge_calls') || '[]') as Array<
          number | 'clear'
        >;
        list.push(entry);
        sessionStorage.setItem('e2e_badge_calls', JSON.stringify(list));
      };
      Object.defineProperty(Navigator.prototype, 'setAppBadge', {
        configurable: true,
        writable: true,
        value: async (count?: number) => {
          record(typeof count === 'number' ? count : 1);
        },
      });
      Object.defineProperty(Navigator.prototype, 'clearAppBadge', {
        configurable: true,
        writable: true,
        value: async () => {
          record('clear');
        },
      });
    });

    const alicePage = await aliceCtx.newPage();
    const bobPage = await bobCtx.newPage();

    try {
      await establishChat(alicePage, bobPage, 'AliceBadge', 'BobBadge');

      const readBadges = () =>
        bobPage.evaluate(
          () =>
            JSON.parse(sessionStorage.getItem('e2e_badge_calls') || '[]') as Array<
              number | 'clear'
            >,
        );

      // Close Bob's open chat so the next message increments unread count -> setAppBadge(1).
      await bobPage.getByRole('button', { name: 'Close the chat' }).click();
      await expect(bobPage.locator('.pane.welcome')).toBeVisible();

      await bobPage.evaluate(() => {
        sessionStorage.setItem('e2e_badge_calls', '[]');
      });

      await sendTextMessage(alicePage, 'Unread badge ping #1');
      await expect.poll(readBadges).toContain(1);

      // Opening the chat marks it read -> clearAppBadge().
      await bobPage.locator('.chats .chat-item', { hasText: 'AliceBadge' }).click();
      await expect
        .poll(async () => {
          const calls = await readBadges();
          return calls[calls.length - 1];
        })
        .toBe('clear');

      // Generate another unread message, then lock the vault -> clearAppBadge() on lock/teardown.
      await bobPage.getByRole('button', { name: 'Close the chat' }).click();
      await sendTextMessage(alicePage, 'Unread badge ping #2');
      await expect
        .poll(async () => {
          const calls = await readBadges();
          return calls[calls.length - 1];
        })
        .toBe(1);

      await lockVault(bobPage);
      await expect
        .poll(async () => {
          const calls = await readBadges();
          return calls[calls.length - 1];
        })
        .toBe('clear');
    } finally {
      await aliceCtx.close();
      await bobCtx.close();
    }
  });

  test('routes window.launchQueue same-origin #chat= invites while unlocked and locked, ignoring plain and cross-origin launches', async ({
    browser,
  }) => {
    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();

    await aliceCtx.addInitScript(() => {
      type LaunchConsumer = (params: { targetURL?: string }) => void;
      const state: { consumer: LaunchConsumer | null } = { consumer: null };
      (window as unknown as { __pwaLaunch: typeof state }).__pwaLaunch = state;
      Object.defineProperty(window, 'launchQueue', {
        configurable: true,
        writable: true,
        value: {
          setConsumer(fn: LaunchConsumer) {
            state.consumer = fn;
          },
        },
      });
    });

    const alicePage = await aliceCtx.newPage();
    const bobPage = await bobCtx.newPage();

    try {
      await createVault(alicePage, 'AliceLaunch');
      await createVault(bobPage, 'BobLaunch');
      const bobId = await readIdentityInfo(bobPage);

      const origin = new URL(alicePage.url()).origin;
      const hash = new URL(bobId.inviteLink).hash;
      const sameOriginInvite = `${origin}/${hash}`;

      // 1. Plain relaunch (`/`) and cross-origin URL must NOT open any modal.
      await alicePage.evaluate(
        ({ plainUrl, evilUrl }) => {
          const consumer = (
            window as unknown as {
              __pwaLaunch: { consumer: ((p: { targetURL?: string }) => void) | null };
            }
          ).__pwaLaunch.consumer;
          if (!consumer) throw new Error('launchQueue consumer was not registered');
          consumer({ targetURL: plainUrl });
          consumer({ targetURL: evilUrl });
        },
        { plainUrl: `${origin}/`, evilUrl: `https://evil.example/${hash}` },
      );

      const dialog = alicePage.locator('dialog.modal');
      await expect(dialog).not.toHaveAttribute('open', '');

      // 2. Same-origin `#chat=...` invite opens `NewChat` prefilled while unlocked.
      await alicePage.evaluate((url) => {
        (
          window as unknown as {
            __pwaLaunch: { consumer: ((p: { targetURL?: string }) => void) | null };
          }
        ).__pwaLaunch.consumer?.({ targetURL: url });
      }, sameOriginInvite);

      await expect(dialog.getByRole('heading', { name: 'New chat' })).toBeVisible();
      await expect(dialog.locator('#peer-key')).toHaveValue(bobId.key);
      await expect(dialog.locator('#peer-name')).toHaveValue('BobLaunch');
      await dialog.getByRole('button', { name: 'Cancel', exact: true }).click();
      await expect(dialog).not.toHaveAttribute('open', '');

      // 3. Same-origin `#chat=...` invite arriving while locked is staged and opens upon unlock.
      await lockVault(alicePage);
      await alicePage.evaluate((url) => {
        (
          window as unknown as {
            __pwaLaunch: { consumer: ((p: { targetURL?: string }) => void) | null };
          }
        ).__pwaLaunch.consumer?.({ targetURL: url });
      }, sameOriginInvite);

      await unlockVault(alicePage, TEST_PASSPHRASE);
      await expect(dialog.getByRole('heading', { name: 'New chat' })).toBeVisible();
      await expect(dialog.locator('#peer-key')).toHaveValue(bobId.key);
      await expect(dialog.locator('#peer-name')).toHaveValue('BobLaunch');
    } finally {
      await aliceCtx.close();
      await bobCtx.close();
    }
  });
});
