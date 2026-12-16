import fs from 'node:fs';
import path from 'node:path';
import {
  expect,
  test,
  type Browser,
  type BrowserContext,
  type Page,
  type Response,
} from '@playwright/test';
import { establishChat, openSettings, sendFiles, sendTextMessage } from './helpers.ts';

const SCREENSHOT_DIR = process.env.E2E_SCREENSHOT_DIR?.trim() || '';
const MEDIA_VIEWPORT = { width: 1280, height: 800 };

async function maybeCaptureScreenshot(page: Page, filename: string): Promise<void> {
  if (!SCREENSHOT_DIR) return;
  fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
  await page.screenshot({
    path: path.join(SCREENSHOT_DIR, filename),
    fullPage: false,
  });
}

async function createMediaPeer(
  browser: Browser,
  label: string,
  pageErrors: string[],
  cspErrors: string[],
): Promise<{ ctx: BrowserContext; page: Page }> {
  const ctx = await browser.newContext({
    viewport: MEDIA_VIEWPORT,
    colorScheme: 'dark',
    permissions: ['microphone', 'camera'],
  });
  await ctx.addInitScript(() => {
    const violations: string[] = [];
    (window as unknown as { __e2eCspViolations?: string[] }).__e2eCspViolations = violations;
    window.addEventListener('securitypolicyviolation', (event) => {
      violations.push(
        `${event.effectiveDirective || event.violatedDirective}: ${event.blockedURI || '(inline)'}`,
      );
    });
  });
  const page = await ctx.newPage();
  page.on('pageerror', (err) => pageErrors.push(`${label}: ${err.message}`));
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const text = msg.text();
      if (/violates the following content security policy|refused to (load|execute|apply|connect|create|frame)/i.test(text)) {
        cspErrors.push(`${label}: ${text}`);
      }
    }
  });
  return { ctx, page };
}

async function collectDomCspViolations(page: Page, label: string): Promise<string[]> {
  const list = await page
    .evaluate(() => (window as unknown as { __e2eCspViolations?: string[] }).__e2eCspViolations ?? [])
    .catch(() => []);
  return list.map((v) => `${label}: ${v}`);
}

async function readIntTestId(page: Page, testId: string): Promise<number> {
  const raw = (await page.getByTestId(testId).textContent())?.trim() ?? '0';
  const parsed = Number.parseInt(raw.replace(/[^0-9]/g, ''), 10);
  return Number.isFinite(parsed) ? parsed : 0;
}

function parseTimerSecs(raw: string): number {
  const parts = raw.trim().split(':').map((p) => Number.parseInt(p, 10));
  if (parts.some((n) => !Number.isFinite(n))) return -1;
  if (parts.length === 2) return parts[0] * 60 + parts[1];
  if (parts.length === 3) return parts[0] * 3600 + parts[1] * 60 + parts[2];
  return -1;
}

async function readRemoteVideoProgress(page: Page): Promise<{
  ready: boolean;
  totalVideoFrames: number;
  hasPlaybackQuality: boolean;
  currentTime: number;
}> {
  return page.evaluate(() => {
    const v = document.getElementById('call-remote-video') as HTMLVideoElement | null;
    if (!v) {
      return { ready: false, totalVideoFrames: 0, hasPlaybackQuality: false, currentTime: 0 };
    }
    const ready = v.videoWidth > 0 && v.videoHeight > 0 && v.readyState >= 2;
    const quality =
      typeof v.getVideoPlaybackQuality === 'function' ? v.getVideoPlaybackQuality() : null;
    const totalVideoFrames =
      quality && Number.isFinite(quality.totalVideoFrames) ? quality.totalVideoFrames : 0;
    return {
      ready,
      totalVideoFrames,
      hasPlaybackQuality: quality !== null,
      currentTime: Number.isFinite(v.currentTime) ? v.currentTime : 0,
    };
  });
}

/**
 * Build a minimal, standards-compliant, Chromium-playable audio-only WebM/Opus container in memory
 * (EBML header `DocType="webm"`, Segment, Info, Tracks with single `A_OPUS` `TrackType=2` track,
 * and a Cluster of five 20 ms RFC 6716 Opus silence frames) for end-to-end container sniffing tests.
 */
function buildAudioOnlyOpusWebm(): Buffer {
  const ebmlId = (id: number): Buffer => {
    const bytes: number[] = [];
    for (let v = id; v > 0; v = Math.floor(v / 256)) bytes.unshift(v & 0xff);
    return Buffer.from(bytes);
  };
  const ebmlSize = (len: number): Buffer => {
    if (len < 0x7f) return Buffer.from([0x80 | len]);
    if (len < 0x3fff) return Buffer.from([0x40 | (len >> 8), len & 0xff]);
    return Buffer.from([
      0x10 | ((len >> 24) & 0x0f),
      (len >> 16) & 0xff,
      (len >> 8) & 0xff,
      len & 0xff,
    ]);
  };
  const ebmlElem = (id: number, payload: Buffer): Buffer =>
    Buffer.concat([ebmlId(id), ebmlSize(payload.length), payload]);
  const f32 = (n: number): Buffer => {
    const b = Buffer.alloc(4);
    b.writeFloatBE(n, 0);
    return b;
  };

  const ebmlHeader = ebmlElem(
    0x1a45dfa3,
    Buffer.concat([
      ebmlElem(0x4286, Buffer.from([1])), // EBMLVersion = 1
      ebmlElem(0x42f7, Buffer.from([1])), // EBMLReadVersion = 1
      ebmlElem(0x42f2, Buffer.from([4])), // EBMLMaxIDLength = 4
      ebmlElem(0x42f3, Buffer.from([8])), // EBMLMaxSizeLength = 8
      ebmlElem(0x4282, Buffer.from('webm', 'ascii')), // DocType = "webm"
      ebmlElem(0x4287, Buffer.from([4])), // DocTypeVersion = 4
      ebmlElem(0x4285, Buffer.from([2])), // DocTypeReadVersion = 2
    ]),
  );

  const info = ebmlElem(
    0x1549a966,
    Buffer.concat([
      ebmlElem(0x2ad7b1, Buffer.from([0x0f, 0x42, 0x40])), // TimestampScale = 1_000_000 ns
      ebmlElem(0x4489, f32(100.0)), // Duration = 100 ms
    ]),
  );

  const opusHead = Buffer.alloc(19);
  opusHead.write('OpusHead', 0, 'ascii');
  opusHead[8] = 1; // version
  opusHead[9] = 1; // channels = 1 (mono)
  opusHead.writeUInt16LE(312, 10); // pre-skip
  opusHead.writeUInt32LE(48000, 12); // input sample rate
  opusHead.writeInt16LE(0, 16); // output gain
  opusHead[18] = 0; // channel mapping family

  const audioSettings = ebmlElem(
    0xe1,
    Buffer.concat([
      ebmlElem(0xb5, f32(48000.0)), // SamplingFrequency
      ebmlElem(0x9f, Buffer.from([1])), // Channels = 1
    ]),
  );

  const trackEntry = ebmlElem(
    0xae,
    Buffer.concat([
      ebmlElem(0xd7, Buffer.from([1])), // TrackNumber = 1
      ebmlElem(0x73c5, Buffer.from([1])), // TrackUID = 1
      ebmlElem(0x83, Buffer.from([2])), // TrackType = 2 (audio)
      ebmlElem(0x86, Buffer.from('A_OPUS', 'ascii')), // CodecID = "A_OPUS"
      ebmlElem(0x63a2, opusHead), // CodecPrivate (OpusHead)
      ebmlElem(0x56aa, Buffer.from([0x63, 0x2e, 0xa0])), // CodecDelay = 6.5 ms
      ebmlElem(0x56bb, Buffer.from([0x04, 0xc4, 0xb4, 0x00])), // SeekPreRoll = 80 ms
      audioSettings,
    ]),
  );
  const tracks = ebmlElem(0x1654ae6b, trackEntry);

  const blocks = [0, 20, 40, 60, 80].map((ts) =>
    ebmlElem(0xa3, Buffer.from([0x81, (ts >> 8) & 0xff, ts & 0xff, 0x80, 0xf8, 0xff, 0xfe])),
  );
  const cluster = ebmlElem(
    0x1f43b675,
    Buffer.concat([ebmlElem(0xe7, Buffer.from([0])), ...blocks]),
  );
  const segment = ebmlElem(0x18538067, Buffer.concat([info, tracks, cluster]));
  return Buffer.concat([ebmlHeader, segment]);
}

test.describe('Pure-PQC 1:1 WebRTC calls and encrypted voice messages (chromium-media)', () => {
  test('1:1 Pure-PQC E2EE video call over open modal, AES-256-GCM video frames, mute sync, ML-KEM-1024 rekey, minimize & chat, and call log', async ({
    browser,
  }) => {
    const pageErrors: string[] = [];
    const cspErrors: string[] = [];
    const alice = await createMediaPeer(browser, 'alice', pageErrors, cspErrors);
    const bob = await createMediaPeer(browser, 'bob', pageErrors, cspErrors);

    try {
      await establishChat(alice.page, bob.page, 'Alice', 'Bob');
      await sendTextMessage(alice.page, 'Ready for our Pure-PQC video call?');
      await expect(
        bob.page.locator('.messages .bubble', { hasText: 'Ready for our Pure-PQC video call?' }),
      ).toBeVisible();

      // Open Settings modal on Bob BEFORE Alice calls to prove IncomingCallPopover layers above
      // and remains clickable over an open modal `<dialog>`.
      const bobSettings = await openSettings(bob.page);
      await expect(bobSettings).toHaveAttribute('open', '');

      // Alice initiates a 1:1 Pure-PQC video call.
      await expect(alice.page.getByTestId('call-video-btn')).toBeEnabled();
      await alice.page.getByTestId('call-video-btn').click();
      await expect(alice.page.getByTestId('call-overlay')).toBeVisible();
      // Pre-connect media controls that renegotiate SDP stay disabled until Connected.
      await expect(alice.page.getByTestId('call-camera-btn')).toBeDisabled();
      await expect(alice.page.getByTestId('call-screen-share-btn')).toBeDisabled();

      // Bob receives strictly one incoming call popover cleanly above the open Settings modal.
      const incomingCards = bob.page.getByTestId('incoming-call-card');
      await expect(incomingCards).toHaveCount(1);
      await expect(incomingCards).toBeVisible();
      await expect(incomingCards).toContainText('Incoming video call');
      await expect(incomingCards).toContainText('Pure-PQC E2EE');

      const acceptVideoBtn = bob.page.getByTestId('call-accept-video-btn');
      await expect(acceptVideoBtn).toBeVisible();
      await expect(acceptVideoBtn).toBeEnabled();

      // Verify hit-testing reaches the Accept button inside the top-layer popover (not the modal).
      await expect
        .poll(async () => {
          const box = await acceptVideoBtn.boundingBox();
          if (!box) return false;
          return bob.page.evaluate(
            ({ x, y }) => {
              const top = document.elementFromPoint(x, y);
              return Boolean(top && top.closest('[data-testid="call-accept-video-btn"]'));
            },
            { x: box.x + box.width / 2, y: box.y + box.height / 2 },
          );
        })
        .toBe(true);

      await maybeCaptureScreenshot(bob.page, '01-incoming-video-call.png');

      // Bob accepts video: Settings modal dismisses automatically and CallOverlay opens on both.
      await acceptVideoBtn.click();
      await expect(bobSettings).not.toHaveAttribute('open', '');
      await expect(incomingCards).toHaveCount(0);
      await expect(bob.page.getByTestId('call-overlay')).toBeVisible();

      // Both peers reach Connected (timer replaces phase text) and timer advances.
      const aliceTimer = alice.page.getByTestId('call-timer');
      const bobTimer = bob.page.getByTestId('call-timer');
      await expect(aliceTimer).toBeVisible({ timeout: 30_000 });
      await expect(bobTimer).toBeVisible({ timeout: 30_000 });
      await expect
        .poll(async () => parseTimerSecs((await aliceTimer.textContent()) ?? ''))
        .toBeGreaterThanOrEqual(1);
      await expect
        .poll(async () => parseTimerSecs((await bobTimer.textContent()) ?? ''))
        .toBeGreaterThanOrEqual(1);
      await expect(alice.page.getByTestId('call-camera-btn')).toBeEnabled();
      await expect(alice.page.getByTestId('call-screen-share-btn')).toBeEnabled();

      // Per-call SAS digits (`XXXXX XXXXX`) match identically on Alice and Bob.
      const aliceSasEl = alice.page.getByTestId('call-sas-digits');
      const bobSasEl = bob.page.getByTestId('call-sas-digits');
      await expect(aliceSasEl).toHaveText(/^\d{5} \d{5}$/);
      await expect(bobSasEl).toHaveText(/^\d{5} \d{5}$/);
      const aliceSas = ((await aliceSasEl.textContent()) ?? '').trim();
      const bobSas = ((await bobSasEl.textContent()) ?? '').trim();
      expect(aliceSas).toBe(bobSas);

      // Open Pure-PQC verification & telemetry drawer on both peers.
      await alice.page.getByTestId('call-sas-badge').click();
      await bob.page.getByTestId('call-sas-badge').click();
      await expect(alice.page.getByTestId('call-stats-panel')).toBeVisible();
      await expect(bob.page.getByTestId('call-stats-panel')).toBeVisible();
      await expect(alice.page.getByTestId('call-stats-sas')).toHaveText(aliceSas);
      await expect(bob.page.getByTestId('call-stats-sas')).toHaveText(bobSas);
      await expect(alice.page.getByTestId('call-epoch')).toHaveText('Epoch #0');
      await expect(bob.page.getByTestId('call-epoch')).toHaveText('Epoch #0');

      // Real AES-256-GCM frame encryption & decryption counts climb on both peers.
      await expect.poll(() => readIntTestId(alice.page, 'call-stat-encrypted')).toBeGreaterThan(0);
      await expect.poll(() => readIntTestId(alice.page, 'call-stat-decrypted')).toBeGreaterThan(0);
      await expect.poll(() => readIntTestId(bob.page, 'call-stat-encrypted')).toBeGreaterThan(0);
      await expect.poll(() => readIntTestId(bob.page, 'call-stat-decrypted')).toBeGreaterThan(0);

      // Both remote `<video id="call-remote-video">` streams decode real video frames.
      for (const [name, p] of [
        ['alice', alice.page],
        ['bob', bob.page],
      ] as const) {
        const remoteVideo = p.getByTestId('call-remote-video');
        await expect(remoteVideo, `${name} remote video visible`).toBeVisible();
        await expect
          .poll(
            () =>
              p.evaluate(() => {
                const v = document.getElementById('call-remote-video') as HTMLVideoElement | null;
                return Boolean(v && v.videoWidth > 0 && v.videoHeight > 0 && v.readyState >= 2);
              }),
            { message: `${name} remote video decoded frames` },
          )
          .toBe(true);
      }

      // Mute propagation over E2EE DataChannel: Alice mutes -> Bob sees `call-remote-muted`, then unmutes.
      const aliceMuteBtn = alice.page.getByTestId('call-mute-btn');
      await aliceMuteBtn.click();
      await expect(aliceMuteBtn).toHaveAttribute('aria-pressed', 'true');
      await expect(bob.page.getByTestId('call-remote-muted')).toBeVisible();
      await expect(bob.page.getByTestId('call-remote-muted')).toContainText('Peer muted');

      await aliceMuteBtn.click();
      await expect(aliceMuteBtn).toHaveAttribute('aria-pressed', 'false');
      await expect(bob.page.getByTestId('call-remote-muted')).toHaveCount(0);

      // Mid-call ML-KEM-1024 rekey: epoch advances to #1 on BOTH peers, rekey button re-enables
      // cleanly, and bidirectional Epoch #1 media + remote video decoding continue strictly after.
      const rekeyBtn = alice.page.getByTestId('call-rekey-btn');
      await expect(rekeyBtn).toBeEnabled();
      await rekeyBtn.click();

      await expect(alice.page.getByTestId('call-epoch')).toHaveText('Epoch #1');
      await expect(bob.page.getByTestId('call-epoch')).toHaveText('Epoch #1');
      await expect(rekeyBtn).toBeEnabled();

      // Wait one 1 s stats refresh cycle AFTER both peers reach Epoch #1 so any epoch-0 frames
      // straddling the transition are flushed before capturing fresh post-rekey baselines.
      const aliceEncAtEpoch1 = await readIntTestId(alice.page, 'call-stat-encrypted');
      const aliceDecAtEpoch1 = await readIntTestId(alice.page, 'call-stat-decrypted');
      const bobEncAtEpoch1 = await readIntTestId(bob.page, 'call-stat-encrypted');
      const bobDecAtEpoch1 = await readIntTestId(bob.page, 'call-stat-decrypted');

      await expect
        .poll(() => readIntTestId(alice.page, 'call-stat-encrypted'))
        .toBeGreaterThan(aliceEncAtEpoch1);
      await expect
        .poll(() => readIntTestId(alice.page, 'call-stat-decrypted'))
        .toBeGreaterThan(aliceDecAtEpoch1);
      await expect
        .poll(() => readIntTestId(bob.page, 'call-stat-encrypted'))
        .toBeGreaterThan(bobEncAtEpoch1);
      await expect
        .poll(() => readIntTestId(bob.page, 'call-stat-decrypted'))
        .toBeGreaterThan(bobDecAtEpoch1);

      // Capture fresh post-rekey baselines (both E2EE counters and decoded remote video frames)
      // strictly AFTER Epoch #1 has settled, then verify both peers' counters and remote `<video>`
      // decoded frame counts continue advancing on Epoch #1.
      const aliceEncPostRekey = await readIntTestId(alice.page, 'call-stat-encrypted');
      const aliceDecPostRekey = await readIntTestId(alice.page, 'call-stat-decrypted');
      const bobEncPostRekey = await readIntTestId(bob.page, 'call-stat-encrypted');
      const bobDecPostRekey = await readIntTestId(bob.page, 'call-stat-decrypted');
      const aliceVideoPostRekey = await readRemoteVideoProgress(alice.page);
      const bobVideoPostRekey = await readRemoteVideoProgress(bob.page);
      expect(aliceVideoPostRekey.ready, 'alice remote video ready after Epoch #1').toBe(true);
      expect(bobVideoPostRekey.ready, 'bob remote video ready after Epoch #1').toBe(true);

      await expect
        .poll(() => readIntTestId(alice.page, 'call-stat-encrypted'))
        .toBeGreaterThan(aliceEncPostRekey);
      await expect
        .poll(() => readIntTestId(alice.page, 'call-stat-decrypted'))
        .toBeGreaterThan(aliceDecPostRekey);
      await expect
        .poll(() => readIntTestId(bob.page, 'call-stat-encrypted'))
        .toBeGreaterThan(bobEncPostRekey);
      await expect
        .poll(() => readIntTestId(bob.page, 'call-stat-decrypted'))
        .toBeGreaterThan(bobDecPostRekey);

      for (const [name, p, baseline] of [
        ['alice', alice.page, aliceVideoPostRekey],
        ['bob', bob.page, bobVideoPostRekey],
      ] as const) {
        await expect
          .poll(
            async () => {
              const cur = await readRemoteVideoProgress(p);
              if (!cur.ready) return false;
              if (cur.hasPlaybackQuality && baseline.hasPlaybackQuality) {
                return cur.totalVideoFrames > baseline.totalVideoFrames;
              }
              return cur.currentTime > baseline.currentTime;
            },
            { message: `${name} remote video decoded new frames after Epoch #1 rekey` },
          )
          .toBe(true);
      }

      await maybeCaptureScreenshot(alice.page, '02-active-video-call-stats.png');

      // Minimize call -> live minimized strip + mini video PiP appear; send a text message while live.
      await alice.page.getByTestId('call-minimize-btn').click();
      await expect(alice.page.getByTestId('call-overlay')).toHaveCount(0);
      await expect(alice.page.getByTestId('call-minimized-bar')).toBeVisible();
      await expect(alice.page.getByTestId('call-mini-timer')).toHaveText(/^\d+:\d{2}$/);
      await expect(alice.page.getByTestId('call-mini-pip')).toBeVisible();

      const midCallText = 'Chatting live while our Pure-PQC video call is minimized!';
      await sendTextMessage(alice.page, midCallText);
      await expect(alice.page.getByTestId('call-minimized-bar')).toBeVisible();

      await maybeCaptureScreenshot(alice.page, '03-minimized-call-chatting.png');

      // Expand call back to full overlay and verify remote video remains active.
      await alice.page.getByTestId('call-expand-btn').click();
      await expect(alice.page.getByTestId('call-minimized-bar')).toHaveCount(0);
      await expect(alice.page.getByTestId('call-overlay')).toBeVisible();
      await expect
        .poll(() =>
          alice.page.evaluate(() => {
            const v = document.getElementById('call-remote-video') as HTMLVideoElement | null;
            return Boolean(v && v.videoWidth > 0 && v.readyState >= 2);
          }),
        )
        .toBe(true);

      // Observe any toast emitted during or after normal connected-call hangup on both peers.
      for (const p of [alice.page, bob.page]) {
        await p.evaluate(() => {
          const seen: string[] = [];
          (window as unknown as { __e2eHangupToasts?: string[] }).__e2eHangupToasts = seen;
          const toast = document.querySelector('body > .toast');
          if (!toast) return;
          const initialText = toast.classList.contains('visible')
            ? (toast.textContent ?? '').trim()
            : '';
          const record = () => {
            if (toast.classList.contains('visible')) {
              const text = (toast.textContent ?? '').trim();
              if (text && text !== initialText && seen[seen.length - 1] !== text) seen.push(text);
            }
          };
          const obs = new MutationObserver(record);
          obs.observe(toast, {
            attributes: true,
            attributeFilter: ['class'],
            childList: true,
            characterData: true,
            subtree: true,
          });
          (window as unknown as { __e2eHangupToastObs?: MutationObserver }).__e2eHangupToastObs =
            obs;
        });
      }

      // Hang up -> overlays close cleanly on both peers and compact call-log notes appear.
      await alice.page.getByTestId('call-hangup-btn').click();
      await expect(alice.page.getByTestId('call-overlay')).toHaveCount(0);
      await expect(bob.page.getByTestId('call-overlay')).toHaveCount(0);

      await expect(alice.page.getByTestId('call-log-note').last()).toContainText(
        /Video call · \d+:\d{2}/,
      );
      await expect(bob.page.getByTestId('call-log-note').last()).toContainText(
        /Video call · \d+:\d{2}/,
      );
      await expect(bob.page.locator('.messages .bubble', { hasText: midCallText })).toBeVisible();

      // Let deferred post-hangup DC flush/close callbacks and delayed teardown timers (~1 s)
      // settle, then verify zero error or declined toasts appeared on either peer during or after
      // normal hangup.
      await alice.page.waitForTimeout(1_000);
      for (const [name, p] of [
        ['alice', alice.page],
        ['bob', bob.page],
      ] as const) {
        const hangupToasts = await p.evaluate(() => {
          const w = window as unknown as {
            __e2eHangupToasts?: string[];
            __e2eHangupToastObs?: MutationObserver;
          };
          w.__e2eHangupToastObs?.disconnect();
          return w.__e2eHangupToasts ?? [];
        });
        expect(hangupToasts, `${name} zero toasts emitted on normal hangup`).toEqual([]);
        const unexpectedVisible = (await p.locator('body > .toast.visible').allTextContents())
          .map((t) => t.trim())
          .filter((t) => t.length > 0 && !/^Rotated ML-KEM-1024 call keys to epoch #1\.$/.test(t));
        expect(
          unexpectedVisible,
          `${name} zero error/declined toasts visible after normal hangup`,
        ).toEqual([]);
      }
      await expect(bob.page.locator('body > .toast.visible')).toHaveCount(0);

      const domCsp = [
        ...(await collectDomCspViolations(alice.page, 'alice')),
        ...(await collectDomCspViolations(bob.page, 'bob')),
      ];
      expect(pageErrors, 'zero pageerror events').toEqual([]);
      expect([...cspErrors, ...domCsp], 'zero CSP violation errors').toEqual([]);
    } finally {
      await alice.ctx.close();
      await bob.ctx.close();
    }
  });

  test('audio call decline, fail-closed relay-only privacy toggle, and encrypted voice messages', async ({
    browser,
  }) => {
    const pageErrors: string[] = [];
    const cspErrors: string[] = [];
    const alice = await createMediaPeer(browser, 'alice', pageErrors, cspErrors);
    const bob = await createMediaPeer(browser, 'bob', pageErrors, cspErrors);

    try {
      await establishChat(alice.page, bob.page, 'Alice', 'Bob');
      await sendTextMessage(alice.page, 'Testing voice calls and encrypted voice notes.');
      await expect(
        bob.page.locator('.messages .bubble', {
          hasText: 'Testing voice calls and encrypted voice notes.',
        }),
      ).toBeVisible();

      // 1. Audio call decline -> clean teardown and declined call-log note on both peers.
      await alice.page.getByTestId('call-audio-btn').click();
      await expect(alice.page.getByTestId('call-overlay')).toBeVisible();

      const incomingCard = bob.page.getByTestId('incoming-call-card');
      await expect(incomingCard).toBeVisible();
      await expect(incomingCard).toContainText('Incoming voice call');
      await expect(bob.page.getByTestId('call-accept-audio-btn')).toBeVisible();
      await expect(bob.page.getByTestId('call-accept-video-btn')).toHaveCount(0);

      await bob.page.getByTestId('call-decline-btn').click();
      await expect(incomingCard).toHaveCount(0);
      await expect(alice.page.getByTestId('call-overlay')).toHaveCount(0);
      await expect(alice.page.locator('body > .toast.visible')).toContainText(/Call declined/i);

      await expect(alice.page.getByTestId('call-log-note').last()).toContainText(
        'Declined voice call',
      );
      await expect(bob.page.getByTestId('call-log-note').last()).toContainText(
        'Declined voice call',
      );

      // 2. Fail-closed relay-only privacy toggle when no TURN server is configured.
      let aliceSettings = await openSettings(alice.page);
      const relayToggle = aliceSettings.getByTestId('relay-only-toggle');
      await expect(relayToggle).not.toBeChecked();
      await aliceSettings.locator('label.switch-row').click();
      await expect(relayToggle).toBeChecked();
      await aliceSettings.getByRole('button', { name: 'Close', exact: true }).click();
      await expect(aliceSettings).not.toHaveAttribute('open', '');

      // Attempt to place a call with relay-only enabled -> server returns relayAvailable:false ->
      // call fails closed with an explicit privacy notice and never rings Bob.
      await alice.page.getByTestId('call-audio-btn').click();
      await expect(alice.page.locator('body > .toast.visible')).toContainText(
        /Relay-only calls are enabled.*no TURN relay/i,
      );
      await expect(alice.page.getByTestId('call-overlay')).toHaveCount(0);
      await expect(bob.page.getByTestId('incoming-call-card')).toHaveCount(0);

      // Disable relay-only toggle cleanly.
      aliceSettings = await openSettings(alice.page);
      await expect(aliceSettings.getByTestId('relay-only-toggle')).toBeChecked();
      await aliceSettings.locator('label.switch-row').click();
      await expect(aliceSettings.getByTestId('relay-only-toggle')).not.toBeChecked();
      await aliceSettings.getByRole('button', { name: 'Close', exact: true }).click();
      await expect(aliceSettings).not.toHaveAttribute('open', '');

      // 3. Encrypted voice messages: Record & Cancel discards cleanly with zero message sent.
      await alice.page.getByTestId('voice-record-btn').click();
      await expect(alice.page.getByTestId('voice-recorder-bar')).toBeVisible();
      await expect(alice.page.getByTestId('voice-rec-timer')).toBeVisible();
      await expect(alice.page.getByTestId('voice-live-waveform')).toBeVisible();
      await expect(alice.page.getByTestId('voice-send-btn')).toBeEnabled();
      await expect(alice.page.locator('[data-testid="voice-live-waveform"] rect')).toHaveCount(32);

      await alice.page.getByTestId('voice-cancel-btn').click();
      await expect(alice.page.getByTestId('voice-recorder-bar')).toHaveCount(0);
      await expect(alice.page.locator('.composer textarea')).toBeVisible();
      await expect(alice.page.getByTestId('voice-bubble')).toHaveCount(0);
      await expect(bob.page.getByTestId('voice-bubble')).toHaveCount(0);

      // 4. Record ~4s and Send -> encrypted voice bubble arrives on Bob (NOT a `<video>`!).
      await alice.page.getByTestId('voice-record-btn').click();
      await expect(alice.page.getByTestId('voice-recorder-bar')).toBeVisible();
      await expect(alice.page.getByTestId('voice-send-btn')).toBeEnabled();
      await expect
        .poll(async () =>
          parseTimerSecs((await alice.page.getByTestId('voice-rec-timer').textContent()) ?? ''),
        )
        .toBeGreaterThanOrEqual(4);

      await alice.page.getByTestId('voice-send-btn').click();
      await expect(alice.page.getByTestId('voice-recorder-bar')).toHaveCount(0);

      const aliceVoiceBubble = alice.page.getByTestId('voice-bubble');
      const bobVoiceBubble = bob.page.getByTestId('voice-bubble');
      await expect(aliceVoiceBubble).toHaveCount(1);
      await expect(bobVoiceBubble).toHaveCount(1);
      await expect(bobVoiceBubble).toBeVisible();

      // Strictly `<audio>` inside voice bubble; zero `<video>` elements in timeline (verifies
      // audio-only WebM Opus sniffing fix).
      await expect(bobVoiceBubble.locator('audio.voice-audio-el')).toHaveCount(1);
      await expect(bob.page.locator('.messages video')).toHaveCount(0);
      await expect(bobVoiceBubble.getByTestId('voice-waveform')).toBeVisible();
      await expect(bobVoiceBubble.getByTestId('voice-duration')).toContainText(/\d+:\d{2}/);

      // 5. Bob plays the encrypted voice note at 1×, pauses mid-clip (proving Pause truly stops
      // playback rather than waiting for natural end), resumes, and cycles speed `1× -> 1.5× -> 2×`.
      const playBtn = bobVoiceBubble.getByTestId('voice-play-btn');
      const speedBtn = bobVoiceBubble.getByTestId('voice-speed-btn');
      await expect(speedBtn).toHaveText('1×');

      const readVoiceAudioState = () =>
        bob.page.evaluate(() => {
          const a = document.querySelector(
            '[data-testid="voice-bubble"] audio',
          ) as HTMLAudioElement | null;
          if (!a) return null;
          const fallbackDur = Number.parseFloat(
            document
              .querySelector('[data-testid="voice-bubble"] [data-testid="voice-waveform"]')
              ?.getAttribute('aria-valuemax') ?? '0',
          );
          const duration =
            Number.isFinite(a.duration) && a.duration > 0 ? a.duration : fallbackDur;
          return {
            paused: a.paused,
            ended: a.ended,
            readyState: a.readyState,
            currentTime: a.currentTime,
            duration,
            playbackRate: a.playbackRate,
          };
        });

      await playBtn.click();
      await expect
        .poll(async () => {
          const st = await readVoiceAudioState();
          return Boolean(st && st.readyState >= 2 && !st.paused && !st.ended && st.currentTime > 0.05);
        })
        .toBe(true);
      await expect(playBtn).toHaveAttribute('aria-label', 'Pause voice message');

      // Pause while still at 1× well before the end of the ~4s clip.
      await playBtn.click();
      const pausedState = await readVoiceAudioState();
      expect(pausedState).not.toBeNull();
      expect(pausedState!.paused, 'audio is paused immediately after clicking Pause').toBe(true);
      expect(pausedState!.ended, 'audio did not simply reach natural end').toBe(false);
      expect(pausedState!.duration, 'recorded voice clip has finite duration').toBeGreaterThan(1);
      expect(pausedState!.currentTime, 'paused mid-clip rather than reset to 0').toBeGreaterThan(
        0.05,
      );
      expect(
        pausedState!.currentTime,
        'paused strictly before end of clip',
      ).toBeLessThan(pausedState!.duration - 0.1);
      await expect(playBtn).toHaveAttribute('aria-label', 'Play voice message');

      // Confirm currentTime stays frozen across 350 ms while paused.
      await bob.page.waitForTimeout(350);
      const afterPauseWait = await readVoiceAudioState();
      expect(afterPauseWait).not.toBeNull();
      expect(afterPauseWait!.paused).toBe(true);
      expect(afterPauseWait!.ended).toBe(false);
      expect(
        Math.abs(afterPauseWait!.currentTime - pausedState!.currentTime),
        'currentTime stayed frozen while paused',
      ).toBeLessThan(0.01);

      // Resume playback and cycle playback speed `1× -> 1.5× -> 2×`.
      await playBtn.click();
      await expect(playBtn).toHaveAttribute('aria-label', 'Pause voice message');

      await speedBtn.click();
      await expect(speedBtn).toHaveText('1.5×');
      await expect
        .poll(async () => (await readVoiceAudioState())?.playbackRate ?? 0)
        .toBe(1.5);

      await speedBtn.click();
      await expect(speedBtn).toHaveText('2×');
      await expect
        .poll(async () => (await readVoiceAudioState())?.playbackRate ?? 0)
        .toBe(2);

      await maybeCaptureScreenshot(bob.page, '04-call-log-and-voice-message.png');

      // 6. Audio-only WebM container sniffing independent of `voice_note` metadata:
      //    Send an ordinary `.weba` file attachment carrying a minimal valid Opus-only WebM
      //    container with generic `application/octet-stream` declared MIME so ONLY chunk-0 EBML
      //    sniffing (`DocType="webm"`, single `TrackType=2` `A_OPUS` track) can classify and serve
      //    it as `audio/webm` (strictly NOT `video/webm`), rendered as an inline `<audio>` element
      //    with zero `<video>` elements in the timeline.
      const mediaResponses = new Map<string, Array<{ status: number; contentType: string }>>();
      const onBobResponse = (res: Response) => {
        const pathname = new URL(res.url()).pathname;
        if (!pathname.startsWith('/media/')) return;
        const list = mediaResponses.get(pathname) ?? [];
        list.push({
          status: res.status(),
          contentType: (res.headers()['content-type'] ?? '').trim().toLowerCase(),
        });
        mediaResponses.set(pathname, list);
      };
      bob.page.on('response', onBobResponse);
      try {
        await sendFiles(alice.page, [
          {
            name: 'audio-only-opus.weba',
            mimeType: 'application/octet-stream',
            buffer: buildAudioOnlyOpusWebm(),
          },
        ]);

        const webmInline = bob.page.locator('.messages .inline-media', {
          hasText: 'audio-only-opus.weba',
        });
        await expect(webmInline).toBeAttached();
        await webmInline.scrollIntoViewIfNeeded();

        // Ordinary attachment (NOT `voice_note`): voice-bubble count stays 1, inline element is
        // strictly `<audio>` inside `.clip.audio`, and zero `<video>` elements appear on either peer.
        await expect(bob.page.getByTestId('voice-bubble')).toHaveCount(1);
        const webmAudio = webmInline.locator('.clip.audio audio');
        await expect(webmAudio).toHaveCount(1);
        await expect(webmInline.locator('video')).toHaveCount(0);
        await expect(bob.page.locator('.messages video')).toHaveCount(0);
        await expect(alice.page.locator('.messages video')).toHaveCount(0);

        // Wait for `<audio src="/media/<token>">` to fetch through `media-worker.js` and decode
        // metadata cleanly, then assert the served `Content-Type` is strictly `audio/webm`.
        await expect
          .poll(async () => {
            const state = await webmAudio.evaluate((el: HTMLAudioElement) => ({
              src: el.getAttribute('src') ?? '',
              readyState: el.readyState,
              hasError: el.error !== null,
            }));
            if (!state.src.startsWith('/media/') || state.hasError || state.readyState < 1) {
              return null;
            }
            const resps = mediaResponses.get(state.src);
            return resps && resps.length > 0 ? { src: state.src, resps } : null;
          })
          .not.toBeNull();

        const webmSrc = (await webmAudio.getAttribute('src')) ?? '';
        expect(webmSrc).toMatch(/^\/media\/[0-9a-f]+$/);
        const served = mediaResponses.get(webmSrc) ?? [];
        expect(served.length, 'media-worker.js served at least one response for audio-only WebM').toBeGreaterThan(0);
        for (const resp of served) {
          expect([200, 206]).toContain(resp.status);
          expect(
            resp.contentType,
            'container sniffing must serve audio/webm (never video/webm or octet-stream)',
          ).toBe('audio/webm');
        }
      } finally {
        bob.page.off('response', onBobResponse);
      }

      const domCsp = [
        ...(await collectDomCspViolations(alice.page, 'alice')),
        ...(await collectDomCspViolations(bob.page, 'bob')),
      ];
      expect(pageErrors, 'zero pageerror events').toEqual([]);
      expect([...cspErrors, ...domCsp], 'zero CSP violation errors').toEqual([]);
    } finally {
      await alice.ctx.close();
      await bob.ctx.close();
    }
  });
});
