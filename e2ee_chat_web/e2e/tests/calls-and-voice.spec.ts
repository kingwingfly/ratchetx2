import fs from 'node:fs';
import path from 'node:path';
import { expect, test, type Browser, type BrowserContext, type Page } from '@playwright/test';
import { establishChat, openSettings, sendTextMessage } from './helpers.ts';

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

      // Mid-call ML-KEM-1024 rekey: epoch advances to #1 on BOTH peers and media continues flowing.
      const aliceEncBefore = await readIntTestId(alice.page, 'call-stat-encrypted');
      const aliceDecBefore = await readIntTestId(alice.page, 'call-stat-decrypted');
      const bobEncBefore = await readIntTestId(bob.page, 'call-stat-encrypted');
      const bobDecBefore = await readIntTestId(bob.page, 'call-stat-decrypted');

      const rekeyBtn = alice.page.getByTestId('call-rekey-btn');
      await expect(rekeyBtn).toBeEnabled();
      await rekeyBtn.click();

      await expect(alice.page.getByTestId('call-epoch')).toHaveText('Epoch #1');
      await expect(bob.page.getByTestId('call-epoch')).toHaveText('Epoch #1');

      await expect
        .poll(() => readIntTestId(alice.page, 'call-stat-encrypted'))
        .toBeGreaterThan(aliceEncBefore);
      await expect
        .poll(() => readIntTestId(alice.page, 'call-stat-decrypted'))
        .toBeGreaterThan(aliceDecBefore);
      await expect
        .poll(() => readIntTestId(bob.page, 'call-stat-encrypted'))
        .toBeGreaterThan(bobEncBefore);
      await expect
        .poll(() => readIntTestId(bob.page, 'call-stat-decrypted'))
        .toBeGreaterThan(bobDecBefore);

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

      // 4. Record ~2.2s and Send -> encrypted voice bubble arrives on Bob (NOT a `<video>`!).
      await alice.page.getByTestId('voice-record-btn').click();
      await expect(alice.page.getByTestId('voice-recorder-bar')).toBeVisible();
      await expect(alice.page.getByTestId('voice-send-btn')).toBeEnabled();
      await expect
        .poll(async () =>
          parseTimerSecs((await alice.page.getByTestId('voice-rec-timer').textContent()) ?? ''),
        )
        .toBeGreaterThanOrEqual(2);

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

      // 5. Bob plays the encrypted voice note, cycles speed `1× -> 1.5× -> 2×`, and pauses cleanly.
      const playBtn = bobVoiceBubble.getByTestId('voice-play-btn');
      const speedBtn = bobVoiceBubble.getByTestId('voice-speed-btn');
      await expect(speedBtn).toHaveText('1×');

      await playBtn.click();
      await expect
        .poll(() =>
          bob.page.evaluate(() => {
            const a = document.querySelector(
              '[data-testid="voice-bubble"] audio',
            ) as HTMLAudioElement | null;
            return Boolean(a && a.readyState >= 2 && a.currentTime > 0.05);
          }),
        )
        .toBe(true);

      await speedBtn.click();
      await expect(speedBtn).toHaveText('1.5×');
      await expect
        .poll(() =>
          bob.page.evaluate(() => {
            const a = document.querySelector(
              '[data-testid="voice-bubble"] audio',
            ) as HTMLAudioElement | null;
            return a?.playbackRate ?? 0;
          }),
        )
        .toBe(1.5);

      await speedBtn.click();
      await expect(speedBtn).toHaveText('2×');
      await expect
        .poll(() =>
          bob.page.evaluate(() => {
            const a = document.querySelector(
              '[data-testid="voice-bubble"] audio',
            ) as HTMLAudioElement | null;
            return a?.playbackRate ?? 0;
          }),
        )
        .toBe(2);

      // Pause cleanly if still playing (or if clip ended right as speed reached 2x, restart briefly
      // and pause immediately so pause control is deterministically exercised).
      const stillPlaying = await bob.page.evaluate(() => {
        const a = document.querySelector(
          '[data-testid="voice-bubble"] audio',
        ) as HTMLAudioElement | null;
        return Boolean(a && !a.paused);
      });
      if (!stillPlaying) {
        // Reset speed back to 1x and restart briefly so we can verify pause stops active playback.
        await speedBtn.click();
        await expect(speedBtn).toHaveText('1×');
        await playBtn.click();
        await expect
          .poll(() =>
            bob.page.evaluate(() => {
              const a = document.querySelector(
                '[data-testid="voice-bubble"] audio',
              ) as HTMLAudioElement | null;
              return Boolean(a && !a.paused && a.currentTime > 0.05);
            }),
          )
          .toBe(true);
      }
      await playBtn.click();
      await expect
        .poll(() =>
          bob.page.evaluate(() => {
            const a = document.querySelector(
              '[data-testid="voice-bubble"] audio',
            ) as HTMLAudioElement | null;
            return Boolean(a && a.paused);
          }),
        )
        .toBe(true);
      await expect(playBtn).toHaveAttribute('aria-label', 'Play voice message');

      await maybeCaptureScreenshot(bob.page, '04-call-log-and-voice-message.png');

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
