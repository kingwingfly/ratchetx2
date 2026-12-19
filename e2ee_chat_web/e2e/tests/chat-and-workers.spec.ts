import { expect, test } from '@playwright/test';
import {
  createVault,
  establishChat,
  fixturePath,
  lockVault,
  protoFields,
  readIdentityInfo,
  sendFiles,
  sendTextMessage,
  startChatRequest,
  unlockVault,
} from './helpers.ts';

test.describe('chat handshake, encrypted exchange, and compiled preview workers', () => {
  test('Alice and Bob exchange handshake, messages, and attachments exercising all compiled preview workers', async ({
    browser,
  }) => {
    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    const alicePage = await aliceCtx.newPage();
    const bobPage = await bobCtx.newPage();

    const pageErrors: string[] = [];
    alicePage.on('pageerror', (err) => pageErrors.push(`alice: ${err.message}`));
    bobPage.on('pageerror', (err) => pageErrors.push(`bob: ${err.message}`));

    try {
      await establishChat(alicePage, bobPage, 'Alice', 'Bob');

      // 0. Verify content-hashed asset manifest, zero inline scripts, unhashed root
      //    `media-worker.js`, and disjoint Cloudflare `_headers` caching policy.
      const assetMeta = await alicePage.evaluate(async () => {
        const meta = document.querySelector('meta[name="e2ee-worker-manifest"]');
        const manifestRaw = meta?.getAttribute('content') ?? '';
        const manifest = manifestRaw ? (JSON.parse(manifestRaw) as Record<string, string>) : {};
        const scripts = Array.from(document.scripts).map((s) => ({
          src: s.getAttribute('src') ?? '',
          inlineLen: (s.textContent ?? '').trim().length,
        }));
        const preload =
          document.querySelector('link[rel="modulepreload"]')?.getAttribute('href') ?? '';
        const stylesheet =
          document.querySelector('link[rel="stylesheet"]')?.getAttribute('href') ?? '';
        const swReg = await navigator.serviceWorker.ready;
        const rootResp = await fetch('/', { cache: 'no-store' });
        const swResp = await fetch('/media-worker.js', { cache: 'no-store' });
        const searchWorkerUrl = manifest.search ?? '';
        const workerResp = searchWorkerUrl
          ? await fetch(searchWorkerUrl, { cache: 'no-store' })
          : null;
        return {
          manifest,
          scripts,
          preload,
          stylesheet,
          swScriptUrl: swReg.active?.scriptURL ?? '',
          rootCacheControl: rootResp.headers.get('cache-control') ?? '',
          rootCsp: rootResp.headers.get('content-security-policy') ?? '',
          swStatus: swResp.status,
          swCacheControl: swResp.headers.get('cache-control') ?? '',
          workerStatus: workerResp?.status ?? 0,
          workerCacheControl: workerResp?.headers.get('cache-control') ?? '',
          workerNosniff: workerResp?.headers.get('x-content-type-options') ?? '',
        };
      });
      const expectedManifestKeys = [
        'vault_kdf',
        'slh_signer',
        'call-crypto',
        'pdf',
        'audio',
        'search',
        'diagram',
        'markdown',
        'code_web',
        'code_systems',
        'code_apps',
        'code_scripts',
      ];
      expect(Object.keys(assetMeta.manifest).sort()).toEqual([...expectedManifestKeys].sort());
      for (const key of expectedManifestKeys) {
        if (key === 'call-crypto') {
          expect(assetMeta.manifest[key], `manifest.${key}`).toMatch(
            /^\/assets\/call-crypto-worker-[0-9a-f]+\.js$/,
          );
        } else {
          const prefix = key === 'vault_kdf' || key === 'slh_signer' ? key : `preview_${key}`;
          expect(assetMeta.manifest[key], `manifest.${key}`).toMatch(
            new RegExp(`^/assets/${prefix}-[0-9a-f]+_loader\\.js$`),
          );
        }
      }
      expect(assetMeta.scripts).toHaveLength(1);
      expect(assetMeta.scripts[0].src).toMatch(/^\/assets\/init-[0-9a-f]+\.js$/);
      expect(assetMeta.scripts[0].inlineLen).toBe(0);
      expect(assetMeta.preload).toMatch(/^\/assets\/e2ee_chat_web-[0-9a-f]+\.js$/);
      expect(assetMeta.stylesheet).toMatch(/^\/assets\/style-[0-9a-f]+\.css$/);
      expect(assetMeta.swScriptUrl).toMatch(/\/media-worker\.js$/);
      expect(assetMeta.rootCacheControl).toBe('no-cache');
      // Parse the complete CSP directive set instead of relying on a single substring (`Round 8d M12`).
      const cspDirectives = new Map<string, string[]>();
      for (const rawDirective of assetMeta.rootCsp.split(';')) {
        const parts = rawDirective.trim().split(/\s+/).filter(Boolean);
        if (parts.length > 0) {
          cspDirectives.set(parts[0].toLowerCase(), parts.slice(1));
        }
      }
      expect(cspDirectives.get('default-src')).toEqual(["'self'"]);
      expect(cspDirectives.get('script-src')).toEqual(["'self'", "'wasm-unsafe-eval'"]);
      expect(cspDirectives.get('script-src-elem')).toBeUndefined();
      expect(cspDirectives.get('worker-src')).toEqual(["'self'"]);
      expect(cspDirectives.get('style-src')).toEqual(["'self'"]);
      expect(cspDirectives.get('style-src-elem')).toBeUndefined();
      expect(cspDirectives.get('style-src-attr')).toBeUndefined();
      expect(cspDirectives.get('object-src')).toEqual(["'none'"]);
      expect(cspDirectives.get('base-uri')).toEqual(["'none'"]);
      expect(cspDirectives.get('form-action')).toEqual(["'none'"]);
      expect(cspDirectives.get('frame-src')).toEqual(["'none'"]);
      expect(cspDirectives.get('frame-ancestors')).toEqual(["'none'"]);
      expect(assetMeta.swStatus).toBe(200);
      expect(assetMeta.swCacheControl).toBe('no-cache');
      expect(assetMeta.workerStatus).toBe(200);
      expect(assetMeta.workerCacheControl).toBe('public, max-age=31536000, immutable');
      expect(assetMeta.workerNosniff).toBe('nosniff');

      // 1. Bidirectional encrypted text exchange over live cf dev DO + WS.
      const aliceMsg = 'Hello Bob over real PQ ratchet!';
      await sendTextMessage(alicePage, aliceMsg);
      await expect(bobPage.locator('.messages .bubble', { hasText: aliceMsg })).toBeVisible();

      const bobMsg = 'Hi Alice, encrypted reply received!';
      await sendTextMessage(bobPage, bobMsg);
      await expect(alicePage.locator('.messages .bubble', { hasText: bobMsg })).toBeVisible();

      // 2. Send attachments covering all compiled preview workers:
      //    - preview_code_systems (sample.rs) + preview_search
      //    - preview_code_web (sample.ts)
      //    - preview_code_scripts (sample.py)
      //    - preview_code_apps (sample.java)
      //    - preview_diagram (diagram.md)
      //    - preview_pdf (sample-15pages.pdf)
      //    - preview_audio (sample.wav)
      await sendFiles(alicePage, [
        fixturePath('sample.rs'),
        fixturePath('sample.ts'),
        fixturePath('sample.py'),
        fixturePath('sample.java'),
        fixturePath('diagram.md'),
        fixturePath('sample-15pages.pdf'),
        fixturePath('sample.wav'),
      ]);

      const viewer = bobPage.locator('dialog.viewer');
      const closeViewer = async () => {
        await viewer.getByRole('button', { name: 'Close', exact: true }).click();
        await expect(viewer).not.toHaveAttribute('open', '');
      };

      // (a) preview_code_systems + preview_search
      const rsCard = bobPage.locator('.messages .file-card', { hasText: 'sample.rs' });
      await expect(rsCard).toBeVisible();
      await rsCard.click();
      await expect(viewer).toHaveAttribute('open', '');
      const rsCode = viewer.locator('pre.code code[data-lang="rust"]');
      await expect(rsCode).toBeVisible();
      await expect(rsCode.locator('span[class^="hl-"]').first()).toBeVisible();
      await expect(viewer.locator('pre.code')).not.toHaveAttribute('data-error');

      // Exercise `preview_search` worker in the open code viewer.
      const searchInput = viewer.locator('.search input[type="search"]');
      await expect(searchInput).toBeVisible();
      await searchInput.fill('SEARCH_MARKER_RUST');
      await expect(viewer.locator('.search-count')).toHaveText('1 / 1');
      await closeViewer();

      // (b) preview_code_web
      const tsCard = bobPage.locator('.messages .file-card', { hasText: 'sample.ts' });
      await expect(tsCard).toBeVisible();
      await tsCard.click();
      await expect(viewer).toHaveAttribute('open', '');
      const tsCode = viewer.locator('pre.code code[data-lang="typescript"]');
      await expect(tsCode).toBeVisible();
      await expect(tsCode.locator('span[class^="hl-"]').first()).toBeVisible();
      await expect(viewer.locator('pre.code')).not.toHaveAttribute('data-error');
      await closeViewer();

      // (c) preview_code_scripts
      const pyCard = bobPage.locator('.messages .file-card', { hasText: 'sample.py' });
      await expect(pyCard).toBeVisible();
      await pyCard.click();
      await expect(viewer).toHaveAttribute('open', '');
      const pyCode = viewer.locator('pre.code code[data-lang="python"]');
      await expect(pyCode).toBeVisible();
      await expect(pyCode.locator('span[class^="hl-"]').first()).toBeVisible();
      await expect(viewer.locator('pre.code')).not.toHaveAttribute('data-error');
      await closeViewer();

      // (d) preview_code_apps
      const javaCard = bobPage.locator('.messages .file-card', { hasText: 'sample.java' });
      await expect(javaCard).toBeVisible();
      await javaCard.click();
      await expect(viewer).toHaveAttribute('open', '');
      const javaCode = viewer.locator('pre.code code[data-lang="java"]');
      await expect(javaCode).toBeVisible();
      await expect(javaCode.locator('span[class^="hl-"]').first()).toBeVisible();
      await expect(viewer.locator('pre.code')).not.toHaveAttribute('data-error');
      await closeViewer();

      // (e) preview_markdown + preview_diagram + preview_code_systems (Markdown with Mermaid & Rust)
      const mdCard = bobPage.locator('.messages .file-card', { hasText: 'diagram.md' });
      await expect(mdCard).toBeVisible();
      await mdCard.click();
      await expect(viewer).toHaveAttribute('open', '');
      await expect(viewer.locator('.markdown h1')).toHaveText('E2EE Preview Smoke Document');
      const diagramImg = viewer.locator('img.diagram');
      await expect(diagramImg).toBeVisible();
      const diagramSrc = await diagramImg.getAttribute('src');
      expect(diagramSrc).toMatch(/^data:image\/svg\+xml;base64,/);
      const decodedSvg = Buffer.from(
        diagramSrc!.replace(/^data:image\/svg\+xml;base64,/, ''),
        'base64',
      ).toString('utf8');
      expect(decodedSvg).toContain('<svg');
      // `<Enhanced>` also highlights fenced Rust inside the asynchronously rendered Markdown.
      await expect(
        viewer.locator('.markdown pre code[data-lang="rust"] span[class^="hl-"]').first(),
      ).toBeVisible();

      // Toggle Document -> Slides (lazily calls `preview_markdown` `slides` RPC) -> Document.
      await viewer.getByRole('button', { name: 'View as slides', exact: true }).click();
      await expect(viewer.locator('.slides .slide h1')).toHaveText('E2EE Preview Smoke Document');
      await expect(viewer.locator('.slides .slides-bar span')).toHaveText('1 / 1');
      await viewer.getByRole('button', { name: 'View as a document', exact: true }).click();
      await expect(viewer.locator('.markdown h1')).toHaveText('E2EE Preview Smoke Document');
      await expect(viewer.locator('img.diagram')).toBeVisible();
      await closeViewer();

      // (f) preview_pdf
      const pdfCard = bobPage.locator('.messages .file-card', { hasText: 'sample-15pages.pdf' });
      await expect(pdfCard).toBeVisible();
      await pdfCard.click();
      await expect(viewer).toHaveAttribute('open', '');
      await expect(viewer.locator('.pdf .pdf-page')).toHaveCount(15);
      const drawnCanvas = viewer.locator('.pdf canvas[data-drawn="yes"]').first();
      await expect(drawnCanvas).toBeVisible();
      const dims = await drawnCanvas.evaluate((c: HTMLCanvasElement) => ({
        w: c.width,
        h: c.height,
      }));
      expect(dims.w).toBeGreaterThan(0);
      expect(dims.h).toBeGreaterThan(0);
      await closeViewer();

      // (g) preview_audio (inline audio clip opens AudioView and displays worker-extracted tags)
      // All attachments are remote and lazy-load via IntersectionObserver (`when_shown`), so
      // scroll `.inline-media` into view after earlier file-card clicks may have scrolled up.
      const wavInline = bobPage.locator('.messages .inline-media', { hasText: 'sample.wav' });
      await expect(wavInline).toBeAttached();
      await wavInline.scrollIntoViewIfNeeded();
      const wavClipButton = wavInline.locator('.clip-name');
      await expect(wavClipButton).toBeVisible();
      await wavClipButton.click();
      await expect(viewer).toHaveAttribute('open', '');
      await expect(viewer.locator('.track-text strong')).toHaveText('Fixture Tone');
      await expect(viewer.locator('.track-text .artist')).toHaveText('E2EE Test');
      await closeViewer();

      expect(pageErrors).toEqual([]);
    } finally {
      await aliceCtx.close();
      await bobCtx.close();
    }
  });

  test('reopening IndexedDB between two initial verifications retains the first greeting exactly once', async ({
    browser,
  }) => {
    const contexts = await Promise.all([browser.newContext(), browser.newContext(), browser.newContext()]);
    const [recipient, first, second] = await Promise.all(contexts.map((ctx) => ctx.newPage()));
    let releaseManifest!: () => void;
    const manifestGate = new Promise<void>((resolve) => { releaseManifest = resolve; });
    try {
      await recipient.routeWebSocket('**/notifications*', (ws) => ws.close());
      await createVault(recipient, 'Inbox recipient');
      const { key } = await readIdentityInfo(recipient);
      await lockVault(recipient);
      await createVault(first, 'First greeting');
      await createVault(second, 'Second greeting');
      const secondIdentity = await readIdentityInfo(second);
      const sent = [
        await startChatRequest(first, key, 'Inbox recipient'),
        await startChatRequest(second, key, 'Inbox recipient'),
      ];

      let blocked = false;
      await recipient.route('**/handshake.v3.HandshakeService/GetManifestV3', async (route) => {
        const request = protoFields(route.request().postDataBuffer()!);
        if (request.bytes(1).toString('hex') === secondIdentity.accountId) {
          blocked = true;
          await manifestGate;
          // Lock reloads the document that issued the first blocked request.
          await route.continue().catch(() => {});
        } else {
          await route.continue();
        }
      });
      const [list] = await Promise.all([
        recipient.waitForResponse(async (r) => r.url().endsWith('/ListInitialMessagesV3')
          && r.ok() && protoFields(await r.body()).allBytes(1).length === 2),
        unlockVault(recipient),
      ]);
      const listed = protoFields(await list.body()).allBytes(1);
      for (const [index, wire] of listed.entries()) {
        const delivery = protoFields(wire);
        expect(delivery.uint(1)).toBe(sent[index].id);
        expect(delivery.uint(2)).toBe(sent[index].enqueuedAt);
        expect(delivery.bytes(3).equals(sent[index].body)).toBe(true);
      }
      await expect.poll(() => blocked).toBe(true);
      await recipient.getByRole('button', { name: 'Your identity' }).click();
      const dialog = recipient.locator('dialog.modal');
      await dialog.locator('#my-name').fill('Saved between initials');
      await dialog.getByRole('button', { name: 'Save', exact: true }).click();
      await expect(dialog).not.toHaveAttribute('open', '');

      await lockVault(recipient);
      await unlockVault(recipient);
      await expect(recipient.locator('.sidebar-foot .whoami strong')).toHaveText('Saved between initials');
      await expect(recipient.locator('.chat-item')).toHaveCount(1);
      await recipient.locator('.chat-item').click();
      const greeting = recipient.locator('.messages .note', { hasText: 'started this chat, as “First greeting”' });
      await expect(greeting).toHaveCount(1);
      releaseManifest();
      await expect(recipient.locator('.chat-item')).toHaveCount(2);
      await expect(greeting).toHaveCount(1);
    } finally {
      releaseManifest();
      await Promise.all(contexts.map((ctx) => ctx.close()));
    }
  });

  test('preview worker crash recovers cleanly on subsequent call without hanging FIFO queue', async ({
    browser,
  }) => {
    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    const alicePage = await aliceCtx.newPage();
    const bobPage = await bobCtx.newPage();

    try {
      // Intercept Bob's hashed `preview_code_systems-*_loader.js`:
      // 1st start: 404 before READY (deploy skew) -> actionable reload notice, vault stays unlocked.
      // 2nd start: runtime crash after READY -> `preview failed` error without hanging FIFO queue.
      // 3rd start: allow the real compiled hashed worker to load and highlight cleanly.
      let loaderRequests = 0;
      await bobPage.route('**/preview_code_systems*loader.js', async (route) => {
        loaderRequests += 1;
        if (loaderRequests === 1) {
          await route.fulfill({
            status: 404,
            contentType: 'text/plain; charset=utf-8',
            body: 'Not Found',
          });
        } else if (loaderRequests === 2) {
          await route.fulfill({
            status: 200,
            contentType: 'application/javascript; charset=utf-8',
            body: 'self.postMessage("ready"); self.onmessage = () => { throw new Error("e2e simulated preview worker crash"); };',
          });
        } else {
          await route.continue();
        }
      });

      await establishChat(alicePage, bobPage, 'AliceCrash', 'BobCrash');
      await sendFiles(alicePage, fixturePath('sample.rs'));

      const rsCard = bobPage.locator('.messages .file-card', { hasText: 'sample.rs' });
      await expect(rsCard).toBeVisible();

      const viewer = bobPage.locator('dialog.viewer');

      // 1st open: pre-READY 404 deploy skew surfaces actionable reload notice without locking vault.
      await rsCard.click();
      await expect(viewer).toHaveAttribute('open', '');
      await expect(viewer.locator('pre.code')).toHaveAttribute(
        'data-error',
        /newer version of this app was deployed/i,
      );
      expect(loaderRequests).toBe(1);
      await viewer.getByRole('button', { name: 'Close', exact: true }).click();
      await expect(viewer).not.toHaveAttribute('open', '');
      await expect(bobPage.getByRole('button', { name: 'Lock the vault' })).toBeVisible();

      // 2nd open: post-READY uncaught crash fails cleanly without hanging UI.
      await rsCard.click();
      await expect(viewer).toHaveAttribute('open', '');
      await expect(viewer.locator('pre.code')).toHaveAttribute('data-error', /preview failed/i);
      expect(loaderRequests).toBe(2);
      await viewer.getByRole('button', { name: 'Close', exact: true }).click();
      await expect(viewer).not.toHaveAttribute('open', '');

      // 3rd open: fresh worker spawns, FIFO queue is not stuck, syntax highlighting succeeds.
      await rsCard.click();
      await expect(viewer).toHaveAttribute('open', '');
      const rsCode = viewer.locator('pre.code code[data-lang="rust"]');
      await expect(rsCode).toBeVisible();
      await expect(rsCode.locator('span[class^="hl-"]').first()).toBeVisible();
      await expect(viewer.locator('pre.code')).not.toHaveAttribute('data-error');
      expect(loaderRequests).toBeGreaterThanOrEqual(3);
    } finally {
      await aliceCtx.close();
      await bobCtx.close();
    }
  });

  test('sender sees awaiting-acceptance notice and queued messages deliver automatically once peer accepts', async ({
    browser,
  }) => {
    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    const alicePage = await aliceCtx.newPage();
    const bobPage = await bobCtx.newPage();

    const pageErrors: string[] = [];
    alicePage.on('pageerror', (err) => pageErrors.push(`alice: ${err.message}`));
    bobPage.on('pageerror', (err) => pageErrors.push(`bob: ${err.message}`));

    try {
      await createVault(alicePage, 'AlicePending');
      await createVault(bobPage, 'BobPending');
      const bobIdentity = await readIdentityInfo(bobPage);

      // Alice starts a chat with Bob; New Chat dialog explains acceptance before delivery.
      await alicePage.locator('.sidebar').getByRole('button', { name: 'New chat' }).click();
      const aliceDialog = alicePage.locator('dialog.modal');
      await expect(aliceDialog.getByRole('heading', { name: 'New chat' })).toBeVisible();
      await expect(aliceDialog).toContainText(/messages you send deliver once they accept/i);
      await aliceDialog.locator('#peer-key').fill(bobIdentity.key);
      await aliceDialog.locator('#peer-name').fill('BobPending');
      await aliceDialog.getByRole('button', { name: 'Start', exact: true }).click();

      // Alice immediately sees the awaiting-acceptance notice in the banner, sidebar, composer,
      // and Contact Info dialog.
      await expect(alicePage.locator('.banner.awaiting-acceptance')).toBeVisible();
      await expect(alicePage.locator('.banner.awaiting-acceptance')).toContainText(
        /Waiting for BobPending to accept your chat request/i,
      );
      await expect(alicePage.locator('.chat-item .chat-sub').first()).toHaveText(
        'waiting for acceptance',
      );
      await expect(alicePage.locator('.composer textarea')).toHaveAttribute(
        'placeholder',
        'Write a message (delivers once accepted)',
      );

      await alicePage.getByRole('button', { name: 'About this chat' }).click();
      await expect(aliceDialog.getByRole('heading', { name: 'Chat', exact: true })).toBeVisible();
      await expect(aliceDialog).toContainText(
        /Waiting for BobPending to accept your chat request\. Messages will deliver once they accept\./,
      );
      await aliceDialog.getByRole('button', { name: 'Cancel', exact: true }).click();
      await expect(aliceDialog).not.toHaveAttribute('open', '');

      // Alice queues a message before Bob accepts: stays pending with explicit tooltip, and does
      // not appear on Bob's side until Bob clicks Accept.
      const queuedMsg = 'Queued before Bob accepts!';
      await sendTextMessage(alicePage, queuedMsg);
      const pendingStatus = alicePage
        .locator('.message.me', { hasText: queuedMsg })
        .locator('.meta .status');
      await expect(pendingStatus).toHaveAttribute('aria-label', 'waiting for peer to accept');
      await expect(alicePage.locator('.banner.awaiting-acceptance')).toBeVisible();
      await expect(alicePage.locator('.chat-item .chat-sub').first()).toHaveText(
        'waiting for acceptance',
      );

      const bobChatItem = bobPage.locator('.chat-item').first();
      await expect(bobChatItem).toBeVisible();
      await bobChatItem.click();
      await expect(bobPage.locator('.pane')).toBeVisible();
      await expect(bobPage.locator('.messages .bubble', { hasText: queuedMsg })).toHaveCount(0);

      // Bob accepts the chat request: Alice's banner disappears and the queued message delivers
      // automatically without Alice resending anything.
      await bobPage.getByRole('button', { name: /accept or delete/i }).click();
      const bobDialog = bobPage.locator('dialog.modal');
      await expect(bobDialog.getByRole('heading', { name: 'Chat request' })).toBeVisible();
      await bobDialog.getByRole('button', { name: 'Accept', exact: true }).click();
      await expect(bobDialog).not.toHaveAttribute('open', '');

      await expect(bobPage.locator('.messages .bubble', { hasText: queuedMsg })).toBeVisible();
      await expect(alicePage.locator('.banner.awaiting-acceptance')).toBeHidden();
      await expect(alicePage.locator('.composer textarea')).toHaveAttribute(
        'placeholder',
        'Write a message',
      );
      await expect(pendingStatus).not.toHaveAttribute('aria-label', 'waiting for peer to accept');
      await expect(alicePage.locator('.chat-item .chat-sub').first()).toContainText(queuedMsg);

      expect(pageErrors).toEqual([]);
    } finally {
      await aliceCtx.close();
      await bobCtx.close();
    }
  });
});
