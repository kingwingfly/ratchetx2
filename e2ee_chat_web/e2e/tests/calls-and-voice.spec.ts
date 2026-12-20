import fs from 'node:fs';
import path from 'node:path';
import {
  expect,
  test,
  type Browser,
  type BrowserContext,
  type Locator,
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
  contextOverrides: Partial<Parameters<Browser['newContext']>[0]> = {},
): Promise<{ ctx: BrowserContext; page: Page }> {
  const ctx = await browser.newContext({
    viewport: MEDIA_VIEWPORT,
    colorScheme: 'dark',
    permissions: ['microphone', 'camera'],
    ...contextOverrides,
  });
  await ctx.addInitScript(() => {
    const violations: string[] = [];
    (window as unknown as { __e2eCspViolations?: string[] }).__e2eCspViolations = violations;
    const record = (event: SecurityPolicyViolationEvent) => {
      const entry = `${event.effectiveDirective || event.violatedDirective}: ${event.blockedURI || '(inline)'}`;
      if (violations[violations.length - 1] !== entry) {
        violations.push(entry);
      }
    };
    document.addEventListener('securitypolicyviolation', record, true);

    // Track live RTCPeerConnection instances in the test harness (zero production hooks)
    // so E2E can inspect per-kind audio/video WebRTC RTP stats across ML-KEM-1024 rekeys.
    const pcs: RTCPeerConnection[] = [];
    (window as unknown as { __e2ePcs?: RTCPeerConnection[] }).__e2ePcs = pcs;
    const OrigPC = window.RTCPeerConnection;
    if (typeof OrigPC === 'function') {
      const pruneClosed = () => {
        for (let i = pcs.length - 1; i >= 0; i -= 1) {
          if (pcs[i].signalingState === 'closed' || pcs[i].connectionState === 'closed') {
            pcs.splice(i, 1);
          }
        }
      };
      const WrappedPC = new Proxy(OrigPC, {
        construct(target, args) {
          pruneClosed();
          const pc = Reflect.construct(target, args) as RTCPeerConnection;
          pcs.push(pc);
          const origClose = pc.close.bind(pc);
          pc.close = () => {
            try {
              origClose();
            } finally {
              pruneClosed();
            }
          };
          pc.addEventListener('connectionstatechange', () => {
            if (pc.connectionState === 'closed' || pc.signalingState === 'closed') {
              pruneClosed();
            }
          });
          return pc;
        },
      });
      window.RTCPeerConnection = WrappedPC;
    }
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
  const list = await page.evaluate(() => {
    const violations = (window as unknown as { __e2eCspViolations?: string[] }).__e2eCspViolations;
    if (!Array.isArray(violations)) {
      throw new Error('CSP violation probe __e2eCspViolations is missing');
    }
    return violations;
  });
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

/**
 * Stub `navigator.mediaDevices.getDisplayMedia` on headless Linux so screen-share E2EE tests
 * run deterministically without X11/Wayland capture while still exercising the 100% real WebRTC
 * dual-transceiver (`STREAM_SCREEN = 3` AES-256-GCM) and Web Audio screen-audio mixer pipelines.
 */
async function installSyntheticDisplayMedia(
  ctx: BrowserContext,
  screenLabel = 'SCREEN',
  hueOffset = 0,
): Promise<void> {
  await ctx.addInitScript(
    ({ label, hueStart }: { label: string; hueStart: number }) => {
      const syntheticGetDisplayMedia = async (
        constraints?: DisplayMediaStreamOptions,
      ): Promise<MediaStream> => {
        const canvas = document.createElement('canvas');
        canvas.width = 640;
        canvas.height = 360;
        const ctx2d = canvas.getContext('2d');
        let frame = 0;
        const draw = () => {
          if (!ctx2d) return;
          frame += 1;
          ctx2d.fillStyle = `hsl(${(hueStart + frame * 12) % 360}, 65%, 24%)`;
          ctx2d.fillRect(0, 0, canvas.width, canvas.height);
          ctx2d.fillStyle = '#9ae6b5';
          ctx2d.fillRect((frame * 14) % (canvas.width - 80), 48, 80, 80);
          ctx2d.fillStyle = '#ffffff';
          ctx2d.font = 'bold 28px monospace';
          ctx2d.fillText(`${label} #${frame}`, 28, 220);
        };
        draw();
        const timer = window.setInterval(draw, 66);
        const stream = canvas.captureStream(15);
        const videoTrack = stream.getVideoTracks()[0] ?? null;

        let audioCtx: AudioContext | null = null;
        let osc: OscillatorNode | null = null;
        let audioTrack: MediaStreamTrack | null = null;
        if (constraints && constraints.audio) {
          try {
            const AudioCtx =
              window.AudioContext ||
              (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
            if (AudioCtx) {
              audioCtx = new AudioCtx();
              if (audioCtx.state === 'suspended') {
                void audioCtx.resume().catch(() => {});
              }
              osc = audioCtx.createOscillator();
              osc.frequency.value = hueStart === 0 ? 440 : 554;
              const gain = audioCtx.createGain();
              gain.gain.value = 0.05;
              const dest = audioCtx.createMediaStreamDestination();
              osc.connect(gain);
              gain.connect(dest);
              osc.start();
              audioTrack = dest.stream.getAudioTracks()[0] ?? null;
              if (audioTrack) {
                stream.addTrack(audioTrack);
              }
            }
          } catch {
            // Fall back cleanly to video-only display capture if AudioContext creation fails.
          }
        }

        const cleanup = () => {
          window.clearInterval(timer);
          if (osc) {
            try {
              osc.stop();
              osc.disconnect();
            } catch {
              // Ignore cleanup errors on closed audio nodes.
            }
            osc = null;
          }
          if (audioTrack) {
            try {
              audioTrack.stop();
            } catch {
              // Ignore.
            }
            audioTrack = null;
          }
          if (audioCtx) {
            void audioCtx.close().catch(() => {});
            audioCtx = null;
          }
        };

        if (videoTrack) {
          const origStop = videoTrack.stop.bind(videoTrack);
          videoTrack.stop = () => {
            cleanup();
            origStop();
          };
          videoTrack.addEventListener('ended', cleanup, { once: true });
        }

        // Optional controllable acquisition gate for E2E pending-cancellation tests (`Round 8g M8`).
        const ctrl = (
          window as unknown as {
            __e2eDisplayMediaControl?: {
              holdNext?: boolean;
              pendingCalls: number;
              lastIssuedTracks: MediaStreamTrack[];
              release?: () => void;
            };
          }
        ).__e2eDisplayMediaControl;
        if (ctrl) {
          ctrl.lastIssuedTracks = stream.getTracks();
          if (ctrl.holdNext) {
            ctrl.holdNext = false;
            ctrl.pendingCalls += 1;
            await new Promise<void>((resolve) => {
              ctrl.release = resolve;
            });
          }
        }

        return stream;
      };

      (
        window as unknown as {
          __e2eDisplayMediaControl?: {
            holdNext: boolean;
            pendingCalls: number;
            lastIssuedTracks: MediaStreamTrack[];
            release?: () => void;
          };
        }
      ).__e2eDisplayMediaControl = {
        holdNext: false,
        pendingCalls: 0,
        lastIssuedTracks: [],
      };

      if (navigator.mediaDevices) {
        Object.defineProperty(navigator.mediaDevices, 'getDisplayMedia', {
          configurable: true,
          writable: true,
          value: syntheticGetDisplayMedia,
        });
      }
    },
    { label: screenLabel, hueStart: hueOffset },
  );
}

async function readVideoProgress(
  page: Page,
  elementId = 'call-remote-video',
): Promise<{
  ready: boolean;
  videoWidth: number;
  videoHeight: number;
  totalVideoFrames: number;
  hasPlaybackQuality: boolean;
  currentTime: number;
}> {
  return page.evaluate((id) => {
    const v = document.getElementById(id) as HTMLVideoElement | null;
    if (!v) {
      return {
        ready: false,
        videoWidth: 0,
        videoHeight: 0,
        totalVideoFrames: 0,
        hasPlaybackQuality: false,
        currentTime: 0,
      };
    }
    const ready = v.videoWidth > 0 && v.videoHeight > 0 && v.readyState >= 2;
    const quality =
      typeof v.getVideoPlaybackQuality === 'function' ? v.getVideoPlaybackQuality() : null;
    const totalVideoFrames =
      quality && Number.isFinite(quality.totalVideoFrames) ? quality.totalVideoFrames : 0;
    return {
      ready,
      videoWidth: v.videoWidth,
      videoHeight: v.videoHeight,
      totalVideoFrames,
      hasPlaybackQuality: quality !== null,
      currentTime: Number.isFinite(v.currentTime) ? v.currentTime : 0,
    };
  }, elementId);
}

async function readRemoteVideoProgress(page: Page) {
  return readVideoProgress(page, 'call-remote-video');
}

type AudioRtpStats = {
  pcCount: number;
  inboundPackets: number;
  inboundBytes: number;
  outboundPackets: number;
  outboundBytes: number;
  decodedSamples: number;
};

async function readAudioRtpStats(page: Page): Promise<AudioRtpStats> {
  return page.evaluate(async () => {
    const rawPcs = (window as unknown as { __e2ePcs?: RTCPeerConnection[] }).__e2ePcs ?? [];
    const activePcs = rawPcs.filter(
      (pc) => pc.signalingState !== 'closed' && pc.connectionState !== 'closed',
    );
    let inboundPackets = 0;
    let inboundBytes = 0;
    let outboundPackets = 0;
    let outboundBytes = 0;
    let decodedSamples = 0;
    for (const pc of activePcs) {
      let stats: RTCStatsReport;
      try {
        stats = await pc.getStats();
      } catch {
        continue;
      }
      stats.forEach((entry: Record<string, unknown>) => {
        const kind = entry.kind ?? entry.mediaType;
        if (kind !== 'audio') return;
        if (entry.type === 'inbound-rtp') {
          if (typeof entry.packetsReceived === 'number' && Number.isFinite(entry.packetsReceived)) {
            inboundPackets += entry.packetsReceived;
          }
          if (typeof entry.bytesReceived === 'number' && Number.isFinite(entry.bytesReceived)) {
            inboundBytes += entry.bytesReceived;
          }
          if (
            typeof entry.totalSamplesReceived === 'number' &&
            Number.isFinite(entry.totalSamplesReceived)
          ) {
            const concealed =
              typeof entry.concealedSamples === 'number' &&
              Number.isFinite(entry.concealedSamples)
                ? entry.concealedSamples
                : 0;
            decodedSamples += Math.max(0, entry.totalSamplesReceived - concealed);
          }
        } else if (entry.type === 'outbound-rtp') {
          if (typeof entry.packetsSent === 'number' && Number.isFinite(entry.packetsSent)) {
            outboundPackets += entry.packetsSent;
          }
          if (typeof entry.bytesSent === 'number' && Number.isFinite(entry.bytesSent)) {
            outboundBytes += entry.bytesSent;
          }
        }
      });
    }
    return {
      pcCount: activePcs.length,
      inboundPackets,
      inboundBytes,
      outboundPackets,
      outboundBytes,
      decodedSamples,
    };
  });
}

async function wakeCallChrome(page: Page): Promise<void> {
  const overlay = page.getByTestId('call-overlay');
  const box = await overlay.boundingBox();
  if (box) {
    // Move mouse across the overlay to wake auto-hidden chrome (#5) like a real user reaching for controls.
    await page.mouse.move(box.x + box.width * 0.5, box.y + box.height * 0.5);
    await page.mouse.move(box.x + box.width * 0.5 + 8, box.y + box.height * 0.5 + 8);
  }
  await expect(overlay).not.toHaveClass(/\bchrome-hidden\b/);
}

async function expectVideoFramesAdvancing(
  page: Page,
  elementId: string,
  label: string,
): Promise<void> {
  await expect
    .poll(async () => (await readVideoProgress(page, elementId)).ready, {
      message: `${label} (#${elementId}) ready with decoded video dimensions`,
    })
    .toBe(true);
  const baseline = await readVideoProgress(page, elementId);
  await expect
    .poll(
      async () => {
        const cur = await readVideoProgress(page, elementId);
        if (!cur.ready) return false;
        if (cur.hasPlaybackQuality && baseline.hasPlaybackQuality) {
          return cur.totalVideoFrames > baseline.totalVideoFrames;
        }
        return cur.currentTime > baseline.currentTime;
      },
      { message: `${label} (#${elementId}) decoded video frames advancing` },
    )
    .toBe(true);
}

type RectBox = { x: number; y: number; width: number; height: number };

async function mustBoundingBox(locator: Locator, label: string): Promise<RectBox> {
  const box = await locator.boundingBox();
  expect(box, `${label} has bounding box`).not.toBeNull();
  return box!;
}

function expectBoxesNonOverlapping(items: Array<{ label: string; box: RectBox }>): void {
  for (let i = 0; i < items.length; i += 1) {
    for (let j = i + 1; j < items.length; j += 1) {
      const a = items[i];
      const b = items[j];
      const disjoint =
        a.box.x + a.box.width <= b.box.x + 2 ||
        b.box.x + b.box.width <= a.box.x + 2 ||
        a.box.y + a.box.height <= b.box.y + 2 ||
        b.box.y + b.box.height <= a.box.y + 2;
      expect(
        disjoint,
        `${a.label} (${JSON.stringify(a.box)}) and ${b.label} (${JSON.stringify(b.box)}) must not overlap`,
      ).toBe(true);
    }
  }
}

function expectBoxesIdentical(actual: RectBox, expected: RectBox, label: string): void {
  expect(Math.abs(actual.x - expected.x), `${label} x unchanged`).toBeLessThanOrEqual(0.5);
  expect(Math.abs(actual.y - expected.y), `${label} y unchanged`).toBeLessThanOrEqual(0.5);
  expect(Math.abs(actual.width - expected.width), `${label} width unchanged`).toBeLessThanOrEqual(
    0.5,
  );
  expect(Math.abs(actual.height - expected.height), `${label} height unchanged`).toBeLessThanOrEqual(
    0.5,
  );
}

async function readPreviewSnapshot(
  tile: Locator,
  label: string,
): Promise<{
  source: string;
  x: string;
  y: string;
  w: string;
  box: RectBox;
}> {
  const [source, x, y, w, box] = await Promise.all([
    tile.getAttribute('data-video-source'),
    tile.getAttribute('data-pip-x'),
    tile.getAttribute('data-pip-y'),
    tile.getAttribute('data-pip-w'),
    mustBoundingBox(tile, label),
  ]);
  return {
    source: source ?? '',
    x: x ?? '',
    y: y ?? '',
    w: w ?? '',
    box,
  };
}

async function dragElementBy(
  page: Page,
  tile: Locator,
  dx: number,
  dy: number,
  label: string,
): Promise<void> {
  const box = await mustBoundingBox(tile, label);
  const startX = box.x + box.width / 2;
  const startY = box.y + box.height / 2;
  await page.mouse.move(startX, startY);
  await page.mouse.down();
  await page.mouse.move(startX + dx, startY + dy, { steps: 10 });
  await page.mouse.up();
}

async function dragCornerHandleBy(
  page: Page,
  handle: Locator,
  corner: 'nw' | 'ne' | 'sw' | 'se',
  dx: number,
  dy: number,
  label: string,
): Promise<void> {
  const box = await mustBoundingBox(handle, label);
  const startX = corner === 'nw' || corner === 'sw' ? box.x + 4 : box.x + box.width - 4;
  const startY = corner === 'nw' || corner === 'ne' ? box.y + 4 : box.y + box.height - 4;
  await page.mouse.move(startX, startY);
  await page.mouse.down();
  await page.mouse.move(startX + dx, startY + dy, { steps: 10 });
  await page.mouse.up();
}

async function expectZeroInlineStyles(locator: Locator, label: string): Promise<void> {
  await expect(locator, `${label} has zero inline style attribute`).not.toHaveAttribute('style');
  await expect(
    locator.locator('[style]'),
    `${label} descendants have zero inline style attributes`,
  ).toHaveCount(0);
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
  test('1:1 Pure-PQC E2EE video call over open modal, 4-stream unified call compositor (both peers camera+screen), corner drag-resize & swap invariance, multi-hide/reset, shortcuts/PTT, in-call chat badge, ML-KEM-1024 rekey, and call-log callback', async ({
    browser,
  }) => {
    const pageErrors: string[] = [];
    const cspErrors: string[] = [];
    const alice = await createMediaPeer(browser, 'alice', pageErrors, cspErrors);
    await installSyntheticDisplayMedia(alice.ctx, 'ALICE SCREEN', 0);
    const bob = await createMediaPeer(browser, 'bob', pageErrors, cspErrors);
    await installSyntheticDisplayMedia(bob.ctx, 'BOB SCREEN', 180);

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
      // Screen sharing requires SDP renegotiation and stays disabled pre-connect (while turning
      // an already-enabled camera OFF on an outgoing video call is intentionally allowed as soon
      // as initial local media is ready).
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

      // Capture fresh post-rekey baselines (aggregate E2EE counters, decoded remote video frames,
      // AND audio-specific WebRTC RTP stats) strictly AFTER Epoch #1 has settled, then verify both
      // peers' counters, remote `<video>` frames, and bidirectional audio RTP continue advancing.
      const aliceEncPostRekey = await readIntTestId(alice.page, 'call-stat-encrypted');
      const aliceDecPostRekey = await readIntTestId(alice.page, 'call-stat-decrypted');
      const bobEncPostRekey = await readIntTestId(bob.page, 'call-stat-encrypted');
      const bobDecPostRekey = await readIntTestId(bob.page, 'call-stat-decrypted');
      const aliceVideoPostRekey = await readRemoteVideoProgress(alice.page);
      const bobVideoPostRekey = await readRemoteVideoProgress(bob.page);
      const aliceAudioPostRekey = await readAudioRtpStats(alice.page);
      const bobAudioPostRekey = await readAudioRtpStats(bob.page);
      expect(aliceVideoPostRekey.ready, 'alice remote video ready after Epoch #1').toBe(true);
      expect(bobVideoPostRekey.ready, 'bob remote video ready after Epoch #1').toBe(true);
      expect(
        aliceAudioPostRekey.pcCount,
        'alice active RTCPeerConnection tracked after Epoch #1',
      ).toBeGreaterThanOrEqual(1);
      expect(
        bobAudioPostRekey.pcCount,
        'bob active RTCPeerConnection tracked after Epoch #1',
      ).toBeGreaterThanOrEqual(1);
      expect(
        aliceAudioPostRekey.outboundPackets,
        'alice outbound audio RTP active before post-rekey check',
      ).toBeGreaterThan(0);
      expect(
        aliceAudioPostRekey.inboundPackets,
        'alice inbound audio RTP active before post-rekey check',
      ).toBeGreaterThan(0);
      expect(
        bobAudioPostRekey.outboundPackets,
        'bob outbound audio RTP active before post-rekey check',
      ).toBeGreaterThan(0);
      expect(
        bobAudioPostRekey.inboundPackets,
        'bob inbound audio RTP active before post-rekey check',
      ).toBeGreaterThan(0);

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

      for (const [name, p, baseline] of [
        ['alice', alice.page, aliceAudioPostRekey],
        ['bob', bob.page, bobAudioPostRekey],
      ] as const) {
        await expect
          .poll(
            async () => {
              const cur = await readAudioRtpStats(p);
              if (cur.pcCount < 1) return false;
              const rtpAdvancing =
                cur.outboundPackets > baseline.outboundPackets &&
                cur.inboundPackets > baseline.inboundPackets &&
                cur.inboundBytes > baseline.inboundBytes;
              if (!rtpAdvancing) return false;
              if (baseline.decodedSamples > 0) {
                return cur.decodedSamples > baseline.decodedSamples;
              }
              return true;
            },
            {
              message: `${name} bidirectional audio RTP (outbound packetsSent & inbound packetsReceived/bytesReceived) advancing after Epoch #1 rekey`,
            },
          )
          .toBe(true);
      }

      await maybeCaptureScreenshot(alice.page, '02-active-video-call-stats.png');

      // Close stats drawer via Escape on Alice (tests Escape shortcut) and badge toggle on Bob.
      await alice.page.keyboard.press('Escape');
      await expect(alice.page.getByTestId('call-stats-panel')).toHaveCount(0);
      await bob.page.getByTestId('call-sas-badge').click();
      await expect(bob.page.getByTestId('call-stats-panel')).toHaveCount(0);

      // Unified 1-Main + 3-Preview Call Window Compositor with ALL 4 simultaneous video streams:
      // BOTH Alice AND Bob keep camera ON AND start screen sharing simultaneously, exercising
      // dual E2EE video transceivers (`STREAM_VIDEO = 2` + `STREAM_SCREEN = 3`) and the screen-audio
      // mixer in both directions (`remote-screen`, `remote-camera`, `local-camera`, `local-screen`).
      const aliceShareBtn = alice.page.getByTestId('call-screen-share-btn');
      const aliceCamBtn = alice.page.getByTestId('call-camera-btn');
      const bobShareBtn = bob.page.getByTestId('call-screen-share-btn');
      const bobCamBtn = bob.page.getByTestId('call-camera-btn');
      const aliceRemoteVideo = alice.page.getByTestId('call-remote-video');
      const bobRemoteVideo = bob.page.getByTestId('call-remote-video');

      const alicePreview0 = alice.page.getByTestId('call-preview-0');
      const alicePreview1 = alice.page.getByTestId('call-preview-1');
      const alicePreview2 = alice.page.getByTestId('call-preview-2');
      const bobPreview0 = bob.page.getByTestId('call-preview-0');
      const bobPreview1 = bob.page.getByTestId('call-preview-1');
      const bobPreview2 = bob.page.getByTestId('call-preview-2');

      // Step 1: Alice starts screen sharing while her camera stays ON.
      await wakeCallChrome(alice.page);
      await expect(aliceCamBtn).toHaveAttribute('aria-pressed', 'true');
      await aliceShareBtn.click();
      await expect(aliceShareBtn).toHaveAttribute('aria-pressed', 'true');
      await expect(aliceCamBtn).toHaveAttribute('aria-pressed', 'true');
      await expect(alice.page.getByTestId('call-local-share-pill')).toContainText(
        'Sharing screen + audio',
      );
      await expect(alicePreview0).toBeVisible();
      await expect(alicePreview2).toBeVisible();
      await expect(alicePreview2).toHaveAttribute('data-video-source', 'local-screen');
      await expect(alicePreview2).toContainText('Your screen · audio');

      // Wait for Alice's screen stream to arrive cleanly on Bob before Bob starts his screen share
      // so the second SDP renegotiation runs from a settled state.
      await expect(bob.page.getByTestId('call-remote-share-pill')).toBeVisible();
      await expect(bobRemoteVideo).toHaveAttribute('data-video-source', 'remote-screen');
      await expect(bobPreview1).toBeVisible();
      await expect(bobPreview1).toHaveAttribute('data-video-source', 'remote-camera');

      // Step 2: Bob ALSO starts screen sharing while his camera stays ON -> 4 live video sources
      // on BOTH Alice and Bob simultaneously!
      await wakeCallChrome(bob.page);
      await expect(bobCamBtn).toHaveAttribute('aria-pressed', 'true');
      await bobShareBtn.click();
      await expect(bobShareBtn).toHaveAttribute('aria-pressed', 'true');
      await expect(bobCamBtn).toHaveAttribute('aria-pressed', 'true');
      await expect(bob.page.getByTestId('call-local-share-pill')).toContainText(
        'Sharing screen + audio',
      );

      // Verify 4-stream unified compositor on BOTH Alice and Bob simultaneously.
      for (const [peerName, p, remoteName] of [
        ['alice', alice.page, 'Bob'],
        ['bob', bob.page, 'Alice'],
      ] as const) {
        const mainVideo = p.getByTestId('call-remote-video');
        await expect(p.getByTestId('call-local-share-pill')).toContainText(
          'Sharing screen + audio',
        );
        await expect(p.getByTestId('call-remote-share-pill')).toContainText('Peer sharing screen');
        await expect(mainVideo).toBeVisible();
        await expect(mainVideo).toHaveAttribute('data-video-source', 'remote-screen');
        await expect(mainVideo).toHaveClass(/\bfit-contain\b/);
        await expect(mainVideo).not.toHaveClass(/\bmirrored\b/);
        await expectZeroInlineStyles(mainVideo, `${peerName} main stage video`);
        await expectVideoFramesAdvancing(p, 'call-remote-video', `${peerName} main remote-screen`);

        // Default layout has zero customizations yet -> Reset layout button absent.
        await expect(p.getByTestId('call-reset-layout-btn')).toHaveCount(0);

        const expectedSlots = [
          {
            slot: 0,
            source: 'local-camera',
            x: '50',
            y: '50',
            label: 'You',
            mirrored: true,
            isScreen: false,
          },
          {
            slot: 1,
            source: 'remote-camera',
            x: '50',
            y: '0',
            label: remoteName,
            mirrored: false,
            isScreen: false,
          },
          {
            slot: 2,
            source: 'local-screen',
            x: '0',
            y: '50',
            label: 'Your screen · audio',
            mirrored: false,
            isScreen: true,
          },
        ] as const;

        const previewBoxes: Array<{ label: string; box: RectBox }> = [];
        for (const cfg of expectedSlots) {
          const tile = p.getByTestId(`call-preview-${cfg.slot}`);
          const video = p.getByTestId(`call-preview-video-${cfg.slot}`);
          await expect(tile, `${peerName} preview-${cfg.slot} visible`).toBeVisible();
          await expect(tile).toHaveAttribute('data-video-source', cfg.source);
          await expect(tile).toHaveAttribute('data-pip-x', cfg.x);
          await expect(tile).toHaveAttribute('data-pip-y', cfg.y);
          await expect(tile).toHaveAttribute('data-pip-w', '7');
          await expect(tile).toContainText(cfg.label);
          await expectZeroInlineStyles(tile, `${peerName} preview-${cfg.slot}`);

          if (cfg.mirrored) {
            await expect(video).toHaveClass(/\bmirrored\b/);
          } else {
            await expect(video).not.toHaveClass(/\bmirrored\b/);
          }
          if (cfg.isScreen) {
            await expect(video).toHaveClass(/\bscreen-share\b/);
          } else {
            await expect(video).not.toHaveClass(/\bscreen-share\b/);
          }

          // Uniform controls on ALL 3 previews (camera AND screen): strictly Hide + sibling
          // interactive swap hit-target (`role="button"`, `tabindex="0"`, `aria-keyshortcuts="Enter Space"`),
          // ZERO redundant Swap overlay buttons and ZERO S/M/L size presets!
          const controls = tile.locator('.call-pip-controls');
          await expect(controls.locator('button')).toHaveCount(1);
          await expect(tile.getByTestId(`call-preview-hide-btn-${cfg.slot}`)).toBeVisible();
          await expect(tile.getByTestId(`call-preview-swap-btn-${cfg.slot}`)).toHaveCount(0);
          await expect(tile.getByTestId('call-pip-size-btn')).toHaveCount(0);
          await expect(controls.locator('button', { hasText: /^(S|M|L)$/ })).toHaveCount(0);

          await expect(tile).toHaveAttribute('role', 'group');
          await expect(tile).not.toHaveAttribute('tabindex');
          const swapHit = tile.getByTestId(`call-preview-swap-hit-${cfg.slot}`);
          await expect(swapHit).toBeVisible();
          await expect(swapHit).toHaveAttribute('role', 'button');
          await expect(swapHit).toHaveAttribute('tabindex', '0');
          await expect(swapHit).toHaveAttribute('aria-keyshortcuts', 'Enter Space');
          await expect(swapHit).toHaveAttribute(
            'aria-label',
            `Swap ${cfg.label} with main view`,
          );

          // All 4 corner resize handles present on every preview window.
          for (const corner of ['nw', 'ne', 'sw', 'se'] as const) {
            await expect(
              tile.getByTestId(`call-preview-resize-${corner}-${cfg.slot}`),
            ).toBeAttached();
          }

          previewBoxes.push({
            label: `${peerName} preview-${cfg.slot} (${cfg.source})`,
            box: await mustBoundingBox(tile, `${peerName} preview-${cfg.slot}`),
          });
          await expectVideoFramesAdvancing(
            p,
            `call-preview-video-${cfg.slot}`,
            `${peerName} preview-${cfg.slot} (${cfg.source})`,
          );
        }

        expectBoxesNonOverlapping(previewBoxes);
      }

      await maybeCaptureScreenshot(alice.page, '02b-four-stream-compositor.png');

      // Corner drag-to-resize + Position/Size Invariance Across Swap-Away & Swap-Back on Alice:
      // Test BOTH a camera preview (`call-preview-0`: `local-camera`) AND a screen preview
      // (`call-preview-2`: `local-screen`)!
      const aliceResetLayoutBtn = alice.page.getByTestId('call-reset-layout-btn');

      // (A) Camera preview (`call-preview-0` starting at bottom-right `(50, 50)`, `w=7`):
      // 1. Drag to a new position -> assert `data-pip-x`/`data-pip-y` and visual box moved.
      const cam0InitialBox = await mustBoundingBox(alicePreview0, 'alice preview-0 initial');
      await dragElementBy(alice.page, alicePreview0, -180, -130, 'alice preview-0 drag');
      const cam0DraggedX = Number.parseInt(
        (await alicePreview0.getAttribute('data-pip-x')) ?? '50',
        10,
      );
      const cam0DraggedY = Number.parseInt(
        (await alicePreview0.getAttribute('data-pip-y')) ?? '50',
        10,
      );
      expect(cam0DraggedX, 'preview-0 data-pip-x moved left').toBeLessThan(50);
      expect(cam0DraggedY, 'preview-0 data-pip-y moved up').toBeLessThan(50);
      const cam0DraggedBox = await mustBoundingBox(alicePreview0, 'alice preview-0 dragged');
      expect(cam0DraggedBox.x, 'preview-0 visually moved left').toBeLessThan(cam0InitialBox.x - 80);
      expect(cam0DraggedBox.y, 'preview-0 visually moved up').toBeLessThan(cam0InitialBox.y - 60);
      await expectZeroInlineStyles(alicePreview0, 'alice preview-0 after drag');
      await expect(aliceResetLayoutBtn).toBeVisible();

      // 2. Corner drag-to-resize via top-left handle (`nw-0`) -> grows up-left while opposite
      //    bottom-right corner stays anchored and aspect ratio stays ~16:9!
      const cam0AnchorRight = cam0DraggedBox.x + cam0DraggedBox.width;
      const cam0AnchorBottom = cam0DraggedBox.y + cam0DraggedBox.height;
      await dragCornerHandleBy(
        alice.page,
        alicePreview0.getByTestId('call-preview-resize-nw-0'),
        'nw',
        -120,
        -68,
        'alice preview-0 nw resize',
      );
      const cam0Resized = await readPreviewSnapshot(alicePreview0, 'alice preview-0 resized');
      expect(Number.parseInt(cam0Resized.w, 10), 'preview-0 data-pip-w grew').toBeGreaterThan(7);
      expect(
        cam0Resized.box.width,
        'preview-0 rendered width grew meaningfully',
      ).toBeGreaterThan(cam0DraggedBox.width + 50);
      expect(
        Math.abs(cam0Resized.box.width / cam0Resized.box.height - 16 / 9),
        'preview-0 preserved ~16:9 aspect ratio during resize',
      ).toBeLessThan(0.1);
      expect(
        Math.abs(cam0Resized.box.x + cam0Resized.box.width - cam0AnchorRight),
        'preview-0 opposite right edge stayed anchored within 1 grid step',
      ).toBeLessThanOrEqual(14);
      expect(
        Math.abs(cam0Resized.box.y + cam0Resized.box.height - cam0AnchorBottom),
        'preview-0 opposite bottom edge stayed anchored within 1 grid step',
      ).toBeLessThanOrEqual(14);
      await expectZeroInlineStyles(alicePreview0, 'alice preview-0 after nw resize');

      // (B) Screen preview (`call-preview-2` starting at bottom-left `(0, 50)`, `w=7`):
      // 1. Drag right & up -> assert `data-pip-x`/`data-pip-y` and visual box moved.
      const scr2InitialBox = await mustBoundingBox(alicePreview2, 'alice preview-2 initial');
      await dragElementBy(alice.page, alicePreview2, 140, -140, 'alice preview-2 drag');
      const scr2DraggedX = Number.parseInt(
        (await alicePreview2.getAttribute('data-pip-x')) ?? '0',
        10,
      );
      const scr2DraggedY = Number.parseInt(
        (await alicePreview2.getAttribute('data-pip-y')) ?? '50',
        10,
      );
      expect(scr2DraggedX, 'preview-2 data-pip-x moved right').toBeGreaterThan(0);
      expect(scr2DraggedY, 'preview-2 data-pip-y moved up').toBeLessThan(50);
      const scr2DraggedBox = await mustBoundingBox(alicePreview2, 'alice preview-2 dragged');
      expect(scr2DraggedBox.x, 'preview-2 visually moved right').toBeGreaterThan(
        scr2InitialBox.x + 60,
      );
      expect(scr2DraggedBox.y, 'preview-2 visually moved up').toBeLessThan(scr2InitialBox.y - 60);
      await expectZeroInlineStyles(alicePreview2, 'alice preview-2 after drag');

      // 2. Corner drag-to-resize via top-right handle (`ne-2`) -> grows up-right while opposite
      //    bottom-left corner stays anchored and aspect ratio stays ~16:9!
      const scr2AnchorLeft = scr2DraggedBox.x;
      const scr2AnchorBottom = scr2DraggedBox.y + scr2DraggedBox.height;
      await dragCornerHandleBy(
        alice.page,
        alicePreview2.getByTestId('call-preview-resize-ne-2'),
        'ne',
        130,
        -75,
        'alice preview-2 ne resize',
      );
      const scr2Resized = await readPreviewSnapshot(alicePreview2, 'alice preview-2 resized');
      expect(Number.parseInt(scr2Resized.w, 10), 'preview-2 data-pip-w grew').toBeGreaterThan(7);
      expect(
        scr2Resized.box.width,
        'preview-2 rendered width grew meaningfully',
      ).toBeGreaterThan(scr2DraggedBox.width + 50);
      expect(
        Math.abs(scr2Resized.box.width / scr2Resized.box.height - 16 / 9),
        'preview-2 preserved ~16:9 aspect ratio during resize',
      ).toBeLessThan(0.1);
      expect(
        Math.abs(scr2Resized.box.x - scr2AnchorLeft),
        'preview-2 opposite left edge stayed anchored within 1 grid step',
      ).toBeLessThanOrEqual(14);
      expect(
        Math.abs(scr2Resized.box.y + scr2Resized.box.height - scr2AnchorBottom),
        'preview-2 opposite bottom edge stayed anchored within 1 grid step',
      ).toBeLessThanOrEqual(14);
      await expectZeroInlineStyles(alicePreview2, 'alice preview-2 after ne resize');

      // (C) Swap-Away & Swap-Back Position/Size Invariance via direct body click on screen preview (`preview-2`):
      await expect(aliceRemoteVideo).toHaveAttribute('data-video-source', 'remote-screen');
      await expect(alicePreview2).toHaveAttribute('data-video-source', 'local-screen');
      const scr2ClickPos = await mustBoundingBox(alicePreview2, 'alice preview-2 body click');
      await alice.page.mouse.click(
        scr2ClickPos.x + scr2ClickPos.width / 2,
        scr2ClickPos.y + scr2ClickPos.height / 2,
      );
      await expect(aliceRemoteVideo).toHaveAttribute('data-video-source', 'local-screen');
      await expect(aliceRemoteVideo).toHaveClass(/\bfit-contain\b/);
      await expect(aliceRemoteVideo).not.toHaveClass(/\bmirrored\b/);
      await expect(alicePreview2).toHaveAttribute('data-video-source', 'remote-screen');
      await expect(alice.page.getByTestId('call-preview-video-2')).toHaveClass(/\bscreen-share\b/);
      await expect(alice.page.getByTestId('call-preview-video-2')).not.toHaveClass(/\bmirrored\b/);

      const scr2AfterSwapAway = await readPreviewSnapshot(
        alicePreview2,
        'alice preview-2 after swap-away',
      );
      expect(scr2AfterSwapAway.x).toBe(scr2Resized.x);
      expect(scr2AfterSwapAway.y).toBe(scr2Resized.y);
      expect(scr2AfterSwapAway.w).toBe(scr2Resized.w);
      expectBoxesIdentical(scr2AfterSwapAway.box, scr2Resized.box, 'preview-2 swap-away');
      await expectVideoFramesAdvancing(
        alice.page,
        'call-remote-video',
        'alice main stage after swapping local-screen in',
      );
      await expectVideoFramesAdvancing(
        alice.page,
        'call-preview-video-2',
        'alice preview-2 after swapping remote-screen in',
      );

      // Click preview-2 body again to swap BACK -> original sources return, position & size STILL identical!
      await alice.page.mouse.click(
        scr2ClickPos.x + scr2ClickPos.width / 2,
        scr2ClickPos.y + scr2ClickPos.height / 2,
      );
      await expect(aliceRemoteVideo).toHaveAttribute('data-video-source', 'remote-screen');
      await expect(alicePreview2).toHaveAttribute('data-video-source', 'local-screen');
      const scr2AfterSwapBack = await readPreviewSnapshot(
        alicePreview2,
        'alice preview-2 after swap-back',
      );
      expect(scr2AfterSwapBack.x).toBe(scr2Resized.x);
      expect(scr2AfterSwapBack.y).toBe(scr2Resized.y);
      expect(scr2AfterSwapBack.w).toBe(scr2Resized.w);
      expectBoxesIdentical(scr2AfterSwapBack.box, scr2Resized.box, 'preview-2 swap-back');

      // (D) Swap-Away & Swap-Back Position/Size Invariance via DIRECT BODY CLICK on camera preview (`preview-0`):
      await expect(alicePreview0).toHaveAttribute('data-video-source', 'local-camera');
      const cam0ClickPos = await mustBoundingBox(alicePreview0, 'alice preview-0 body click');
      await alice.page.mouse.click(
        cam0ClickPos.x + cam0ClickPos.width / 2,
        cam0ClickPos.y + cam0ClickPos.height / 2,
      );
      await expect(aliceRemoteVideo).toHaveAttribute('data-video-source', 'local-camera');
      await expect(aliceRemoteVideo).toHaveClass(/\bmirrored\b/);
      await expect(aliceRemoteVideo).toHaveClass(/\bfit-cover\b/);
      await expect(alicePreview0).toHaveAttribute('data-video-source', 'remote-screen');
      await expect(alice.page.getByTestId('call-preview-video-0')).not.toHaveClass(/\bmirrored\b/);
      await expect(alice.page.getByTestId('call-preview-video-0')).toHaveClass(/\bscreen-share\b/);

      const cam0AfterSwapAway = await readPreviewSnapshot(
        alicePreview0,
        'alice preview-0 after body swap-away',
      );
      expect(cam0AfterSwapAway.x).toBe(cam0Resized.x);
      expect(cam0AfterSwapAway.y).toBe(cam0Resized.y);
      expect(cam0AfterSwapAway.w).toBe(cam0Resized.w);
      expectBoxesIdentical(cam0AfterSwapAway.box, cam0Resized.box, 'preview-0 body swap-away');
      await expectVideoFramesAdvancing(
        alice.page,
        'call-remote-video',
        'alice main stage showing local-camera',
      );
      await expectVideoFramesAdvancing(
        alice.page,
        'call-preview-video-0',
        'alice preview-0 showing remote-screen',
      );

      // Click preview-0 body again to swap BACK -> original sources return, position & size STILL identical!
      await alice.page.mouse.click(
        cam0ClickPos.x + cam0ClickPos.width / 2,
        cam0ClickPos.y + cam0ClickPos.height / 2,
      );
      await expect(aliceRemoteVideo).toHaveAttribute('data-video-source', 'remote-screen');
      await expect(aliceRemoteVideo).toHaveClass(/\bfit-contain\b/);
      await expect(aliceRemoteVideo).not.toHaveClass(/\bmirrored\b/);
      await expect(alicePreview0).toHaveAttribute('data-video-source', 'local-camera');
      await expect(alice.page.getByTestId('call-preview-video-0')).toHaveClass(/\bmirrored\b/);
      const cam0AfterSwapBack = await readPreviewSnapshot(
        alicePreview0,
        'alice preview-0 after body swap-back',
      );
      expect(cam0AfterSwapBack.x).toBe(cam0Resized.x);
      expect(cam0AfterSwapBack.y).toBe(cam0Resized.y);
      expect(cam0AfterSwapBack.w).toBe(cam0Resized.w);
      expectBoxesIdentical(cam0AfterSwapBack.box, cam0Resized.box, 'preview-0 body swap-back');

      // (D2) Keyboard swap via sibling `.call-pip-swap-hit` (`focus()` + `Enter`) swaps with the
      // main stage and swaps back cleanly while preserving preview-0's position and size.
      const swapHit0 = alicePreview0.getByTestId('call-preview-swap-hit-0');
      await swapHit0.focus();
      await expect(swapHit0).toBeFocused();
      await alice.page.keyboard.press('Enter');
      await expect(aliceRemoteVideo).toHaveAttribute('data-video-source', 'local-camera');
      await expect(aliceRemoteVideo).toHaveClass(/\bmirrored\b/);
      await expect(aliceRemoteVideo).toHaveClass(/\bfit-cover\b/);
      await expect(alicePreview0).toHaveAttribute('data-video-source', 'remote-screen');
      await expect(alice.page.getByTestId('call-preview-video-0')).not.toHaveClass(/\bmirrored\b/);
      await expect(alice.page.getByTestId('call-preview-video-0')).toHaveClass(/\bscreen-share\b/);
      const cam0AfterKeySwapAway = await readPreviewSnapshot(
        alicePreview0,
        'alice preview-0 after Enter swap-away',
      );
      expect(cam0AfterKeySwapAway.x).toBe(cam0Resized.x);
      expect(cam0AfterKeySwapAway.y).toBe(cam0Resized.y);
      expect(cam0AfterKeySwapAway.w).toBe(cam0Resized.w);
      expectBoxesIdentical(cam0AfterKeySwapAway.box, cam0Resized.box, 'preview-0 Enter swap-away');

      await expect(swapHit0).toBeFocused();
      await alice.page.keyboard.press('Enter');
      await expect(aliceRemoteVideo).toHaveAttribute('data-video-source', 'remote-screen');
      await expect(aliceRemoteVideo).toHaveClass(/\bfit-contain\b/);
      await expect(aliceRemoteVideo).not.toHaveClass(/\bmirrored\b/);
      await expect(alicePreview0).toHaveAttribute('data-video-source', 'local-camera');
      await expect(alice.page.getByTestId('call-preview-video-0')).toHaveClass(/\bmirrored\b/);
      const cam0AfterKeySwapBack = await readPreviewSnapshot(
        alicePreview0,
        'alice preview-0 after Enter swap-back',
      );
      expect(cam0AfterKeySwapBack.x).toBe(cam0Resized.x);
      expect(cam0AfterKeySwapBack.y).toBe(cam0Resized.y);
      expect(cam0AfterKeySwapBack.w).toBe(cam0Resized.w);
      expectBoxesIdentical(cam0AfterKeySwapBack.box, cam0Resized.box, 'preview-0 Enter swap-back');

      // (E) Uniform Hide/Restore Bar (hide BOTH a camera preview AND a screen preview):
      await alicePreview0.getByTestId('call-preview-hide-btn-0').click();
      await expect(alicePreview0).toBeHidden();
      await alicePreview2.getByTestId('call-preview-hide-btn-2').click();
      await expect(alicePreview2).toBeHidden();

      const hiddenPipsBar = alice.page.getByTestId('call-hidden-pips-bar');
      const restoreBtn0 = alice.page.getByTestId('call-preview-show-btn-0');
      const restoreBtn2 = alice.page.getByTestId('call-preview-show-btn-2');
      await expect(hiddenPipsBar).toBeVisible();
      await expect(restoreBtn0).toBeVisible();
      await expect(restoreBtn0).toContainText('Show You');
      await expect(restoreBtn2).toBeVisible();
      await expect(restoreBtn2).toContainText('Show Your screen · audio');

      // Restore screen preview (`preview-2`) -> reappears at its exact preserved `(x, y, w)` and box!
      await restoreBtn2.click();
      await expect(restoreBtn2).toHaveCount(0);
      await expect(restoreBtn0).toBeVisible();
      await expect(alicePreview2).toBeVisible();
      const scr2Restored = await readPreviewSnapshot(alicePreview2, 'alice preview-2 restored');
      expect(scr2Restored.source).toBe('local-screen');
      expect(scr2Restored.x).toBe(scr2Resized.x);
      expect(scr2Restored.y).toBe(scr2Resized.y);
      expect(scr2Restored.w).toBe(scr2Resized.w);
      expectBoxesIdentical(scr2Restored.box, scr2Resized.box, 'preview-2 restored');
      await expectVideoFramesAdvancing(
        alice.page,
        'call-preview-video-2',
        'alice preview-2 after restore',
      );

      // Also customize main stage focus (`preview-1` remote-camera -> main via direct body click)
      // so Reset layout exercises resetting custom focus, hidden previews, custom positions, AND
      // custom widths in one click!
      const cam1ClickPos = await mustBoundingBox(alicePreview1, 'alice preview-1 body click');
      await alice.page.mouse.click(
        cam1ClickPos.x + cam1ClickPos.width / 2,
        cam1ClickPos.y + cam1ClickPos.height / 2,
      );
      await expect(aliceRemoteVideo).toHaveAttribute('data-video-source', 'remote-camera');
      await expect(alicePreview1).toHaveAttribute('data-video-source', 'remote-screen');
      await expect(aliceResetLayoutBtn).toBeVisible();
      await expect(aliceResetLayoutBtn).toContainText('Reset layout');

      // (F) One-Click Reset Layout -> restores all 3 positions/widths/visibility + default main stage!
      await aliceResetLayoutBtn.click();
      await expect(aliceResetLayoutBtn).toHaveCount(0);
      await expect(hiddenPipsBar).toHaveCount(0);
      await expect(aliceRemoteVideo).toHaveAttribute('data-video-source', 'remote-screen');
      await expect(aliceRemoteVideo).toHaveClass(/\bfit-contain\b/);

      await expect(alicePreview0).toBeVisible();
      await expect(alicePreview0).toHaveAttribute('data-video-source', 'local-camera');
      await expect(alicePreview0).toHaveAttribute('data-pip-x', '50');
      await expect(alicePreview0).toHaveAttribute('data-pip-y', '50');
      await expect(alicePreview0).toHaveAttribute('data-pip-w', '7');

      await expect(alicePreview1).toBeVisible();
      await expect(alicePreview1).toHaveAttribute('data-video-source', 'remote-camera');
      await expect(alicePreview1).toHaveAttribute('data-pip-x', '50');
      await expect(alicePreview1).toHaveAttribute('data-pip-y', '0');
      await expect(alicePreview1).toHaveAttribute('data-pip-w', '7');

      await expect(alicePreview2).toBeVisible();
      await expect(alicePreview2).toHaveAttribute('data-video-source', 'local-screen');
      await expect(alicePreview2).toHaveAttribute('data-pip-x', '0');
      await expect(alicePreview2).toHaveAttribute('data-pip-y', '50');
      await expect(alicePreview2).toHaveAttribute('data-pip-w', '7');

      // (G) Connected-call preview keyboard suite (`Round 8d M1, M2`):
      //     Exercise Space swap + repeat suppression (without activating PTT while muted!),
      //     Arrow move, Shift+Arrow resize, boundary clamps, Ctrl/Alt/Meta ignore, Hide/Show/Reset
      //     focus transfer, aria-describedby hint, overlapping preview focus z-index boost, and
      //     zero inline styles.
      await wakeCallChrome(alice.page);
      await aliceMuteBtn.click();
      await expect(aliceMuteBtn).toHaveAttribute('aria-pressed', 'true');

      const preview0Swap = alicePreview0.locator('.call-pip-swap-hit');
      await preview0Swap.focus();
      await expect(preview0Swap).toBeFocused();
      const describedBy = await preview0Swap.getAttribute('aria-describedby');
      expect(describedBy).toBe('call-pip-kbd-hint');
      await expect(alice.page.locator('#call-pip-kbd-hint')).toContainText(/arrow/i);

      // Space on focused preview swaps source cleanly WITHOUT toggling mute / PTT; repeated Space
      // keydowns are suppressed so neither a second swap nor PTT fires.
      await alice.page.keyboard.down('Space');
      await expect(aliceRemoteVideo).toHaveAttribute('data-video-source', 'local-camera');
      await expect(alicePreview0).toHaveAttribute('data-video-source', 'remote-screen');
      await expect(preview0Swap).toBeFocused();
      await expect(aliceMuteBtn).toHaveAttribute('aria-pressed', 'true');
      await preview0Swap.evaluate((el) => {
        for (let i = 0; i < 3; i += 1) {
          el.dispatchEvent(
            new KeyboardEvent('keydown', { key: ' ', code: 'Space', repeat: true, bubbles: true, cancelable: true }),
          );
        }
      });
      await alice.page.keyboard.up('Space');
      await expect(aliceRemoteVideo).toHaveAttribute('data-video-source', 'local-camera');
      await expect(alicePreview0).toHaveAttribute('data-video-source', 'remote-screen');
      await expect(aliceMuteBtn).toHaveAttribute('aria-pressed', 'true');

      // Swap back to default main stage via Space before geometry assertions.
      await alice.page.keyboard.press('Space');
      await expect(aliceRemoteVideo).toHaveAttribute('data-video-source', 'remote-screen');
      await expect(alicePreview0).toHaveAttribute('data-video-source', 'local-camera');
      await expect(preview0Swap).toBeFocused();

      // Arrow movement & Shift+Arrow resizing update BOTH data attributes AND rendered bounding box.
      const kbdBefore = await readPreviewSnapshot(alicePreview0, 'preview-0 kbd start');
      expect([kbdBefore.x, kbdBefore.y, kbdBefore.w]).toEqual(['50', '50', '7']);

      await alice.page.keyboard.press('ArrowLeft');
      await expect(alicePreview0).toHaveAttribute('data-pip-x', '48');
      await expect(alicePreview0).toHaveAttribute('data-pip-y', '50');
      await expect(alicePreview0).toHaveAttribute('data-pip-w', '7');

      await alice.page.keyboard.press('ArrowUp');
      await expect(alicePreview0).toHaveAttribute('data-pip-x', '48');
      await expect(alicePreview0).toHaveAttribute('data-pip-y', '48');
      await expect(alicePreview0).toHaveAttribute('data-pip-w', '7');
      const kbdMoved = await readPreviewSnapshot(alicePreview0, 'preview-0 kbd moved');
      expect(kbdMoved.box.x).toBeLessThan(kbdBefore.box.x);
      expect(kbdMoved.box.y).toBeLessThan(kbdBefore.box.y);

      await alice.page.keyboard.press('Shift+ArrowRight');
      await expect(alicePreview0).toHaveAttribute('data-pip-w', '9');
      const kbdGrown = await readPreviewSnapshot(alicePreview0, 'preview-0 kbd grown');
      expect(kbdGrown.box.width).toBeGreaterThan(kbdMoved.box.width + 2);

      await alice.page.keyboard.press('Shift+ArrowDown');
      await expect(alicePreview0).toHaveAttribute('data-pip-w', '7');

      // Ctrl/Alt/Meta + Arrow keys leave geometry completely untouched.
      for (const chord of ['Control+ArrowLeft', 'Alt+ArrowUp', 'Meta+ArrowRight']) {
        await alice.page.keyboard.press(chord);
      }
      await expect(alicePreview0).toHaveAttribute('data-pip-x', '48');
      await expect(alicePreview0).toHaveAttribute('data-pip-y', '48');
      await expect(alicePreview0).toHaveAttribute('data-pip-w', '7');

      // Boundary clamping keeps coordinates within 0..50 and width within 0..24.
      for (let i = 0; i < 4; i += 1) {
        await alice.page.keyboard.press('ArrowRight');
        await alice.page.keyboard.press('ArrowDown');
      }
      await expect(alicePreview0).toHaveAttribute('data-pip-x', '50');
      await expect(alicePreview0).toHaveAttribute('data-pip-y', '50');
      for (let i = 0; i < 10; i += 1) {
        await alice.page.keyboard.press('Shift+ArrowLeft');
      }
      await expect(alicePreview0).toHaveAttribute('data-pip-w', '0');

      // Overlapping preview keyboard focus boost (`Round 8d M2`): bring preview-1 to top z-order,
      // then focus preview-0 and confirm its computed z-index is raised (`>= 86`).
      const preview0ZFocused = await alicePreview0.evaluate((el) =>
        Number.parseInt(getComputedStyle(el).zIndex || '0', 10),
      );
      expect(preview0ZFocused).toBeGreaterThanOrEqual(86);

      // Keyboard Hide -> focus transfers to Show button; Keyboard Show -> focus returns to preview;
      // Keyboard Reset layout -> restores defaults cleanly with zero inline styles.
      const hide0Btn = alicePreview0.getByTestId('call-preview-hide-btn-0');
      await hide0Btn.focus();
      await alice.page.keyboard.press('Enter');
      await expect(alicePreview0).toBeHidden();
      await expect(restoreBtn0).toBeVisible();
      await expect(restoreBtn0).toBeFocused();

      await alice.page.keyboard.press('Enter');
      await expect(alicePreview0).toBeVisible();
      await expect(preview0Swap).toBeFocused();

      await expect(aliceResetLayoutBtn).toBeVisible();
      await aliceResetLayoutBtn.focus();
      await alice.page.keyboard.press('Enter');
      await expect(aliceResetLayoutBtn).toHaveCount(0);
      await expect(alicePreview0).toHaveAttribute('data-pip-w', '7');
      await expectZeroInlineStyles(
        alice.page.getByTestId('call-overlay'),
        'alice overlay after kbd preview suite',
      );

      // Unmute Alice again before continuing camera/share teardown.
      await wakeCallChrome(alice.page);
      await aliceMuteBtn.click();
      await expect(aliceMuteBtn).toHaveAttribute('aria-pressed', 'false');

      // Stop screen sharing on BOTH peers cleanly -> cameras stay ON and both return to 1-Main + 1-Preview!
      await wakeCallChrome(bob.page);
      await bobShareBtn.click();
      await expect(bobShareBtn).toHaveAttribute('aria-pressed', 'false');
      await expect(bob.page.getByTestId('call-local-share-pill')).toHaveCount(0);
      await expect(bobPreview2).toBeHidden();
      await expect(bobCamBtn).toHaveAttribute('aria-pressed', 'true');
      await expect(bobPreview0).toBeVisible();

      await expect(alice.page.getByTestId('call-remote-share-pill')).toHaveCount(0);
      await expect(alicePreview1).toBeHidden();
      await expect(aliceRemoteVideo).toHaveAttribute('data-video-source', 'remote-camera');
      await expect(aliceRemoteVideo).toHaveClass(/\bfit-cover\b/);

      await wakeCallChrome(alice.page);
      await aliceShareBtn.click();
      await expect(aliceShareBtn).toHaveAttribute('aria-pressed', 'false');
      await expect(alice.page.getByTestId('call-local-share-pill')).toHaveCount(0);
      await expect(alicePreview2).toBeHidden();
      await expect(aliceCamBtn).toHaveAttribute('aria-pressed', 'true');
      await expect(alicePreview0).toBeVisible();
      await expect(aliceResetLayoutBtn).toHaveCount(0);

      await expect(bob.page.getByTestId('call-remote-share-pill')).toHaveCount(0);
      await expect(bobPreview1).toBeHidden();
      await expect(bobRemoteVideo).toBeVisible();
      await expect(bobRemoteVideo).toHaveAttribute('data-video-source', 'remote-camera');
      await expect(bobRemoteVideo).toHaveClass(/\bfit-cover\b/);
      await expectVideoFramesAdvancing(
        bob.page,
        'call-remote-video',
        'bob remote camera after stopping screen share',
      );
      await expectVideoFramesAdvancing(
        alice.page,
        'call-remote-video',
        'alice remote camera after stopping screen share',
      );

      // Fit toggle (#4) on Alice's main video stage:
      await wakeCallChrome(alice.page);
      const aliceFitBtn = alice.page.getByTestId('call-fit-btn');
      await expect(aliceRemoteVideo).toHaveClass(/\bfit-cover\b/);
      await expect(aliceFitBtn).toHaveAttribute('aria-pressed', 'false');
      await aliceFitBtn.click();
      await expect(aliceRemoteVideo).toHaveClass(/\bfit-contain\b/);
      await expect(aliceFitBtn).toHaveAttribute('aria-pressed', 'true');
      await aliceFitBtn.click();
      await expect(aliceRemoteVideo).toHaveClass(/\bfit-cover\b/);
      await expect(aliceFitBtn).toHaveAttribute('aria-pressed', 'false');

      // Keyboard Shortcuts & Push-to-Talk (#7 + H1 regression):
      // First click the Mute button directly (even if button retains/took focus), then immediately
      // hold `Space` to prove PTT works cleanly without sticky unmute, release `Space` (re-muted),
      // and press `m` to unmute. Then verify `m` mute -> hold `Space` -> release `Space` -> `m` unmute.
      await aliceMuteBtn.click();
      await expect(aliceMuteBtn).toHaveAttribute('aria-pressed', 'true');
      await expect(bob.page.getByTestId('call-remote-muted')).toBeVisible();

      await alice.page.keyboard.down(' ');
      await expect(alice.page.getByTestId('call-ptt-badge')).toBeVisible();
      await expect(aliceMuteBtn).toHaveAttribute('aria-pressed', 'false');
      await expect(bob.page.getByTestId('call-remote-muted')).toHaveCount(0);

      await alice.page.keyboard.up(' ');
      await expect(alice.page.getByTestId('call-ptt-badge')).toHaveCount(0);
      await expect(aliceMuteBtn).toHaveAttribute('aria-pressed', 'true');
      await expect(bob.page.getByTestId('call-remote-muted')).toBeVisible();

      // Unmute via `m`, then re-mute via `m` and verify PTT again from keyboard-only state.
      await alice.page.keyboard.press('m');
      await expect(aliceMuteBtn).toHaveAttribute('aria-pressed', 'false');
      await expect(bob.page.getByTestId('call-remote-muted')).toHaveCount(0);

      await alice.page.keyboard.press('m');
      await expect(aliceMuteBtn).toHaveAttribute('aria-pressed', 'true');
      // Space on explicitly focused Mute button triggers PTT (no sticky unmute on keyup), while
      // Space on any OTHER focused call button (e.g. Fit toggle) preserves normal button activation
      // without unmuting the microphone.
      await wakeCallChrome(alice.page);
      await aliceMuteBtn.focus();
      await alice.page.keyboard.down(' ');
      await expect(alice.page.getByTestId('call-ptt-badge')).toBeVisible();
      await expect(aliceMuteBtn).toHaveAttribute('aria-pressed', 'false');
      await alice.page.keyboard.up(' ');
      await expect(alice.page.getByTestId('call-ptt-badge')).toHaveCount(0);
      await expect(aliceMuteBtn).toHaveAttribute('aria-pressed', 'true');

      await wakeCallChrome(alice.page);
      await aliceFitBtn.focus();
      await alice.page.keyboard.press(' ');
      await expect(alice.page.getByTestId('call-ptt-badge')).toHaveCount(0);
      await expect(aliceMuteBtn).toHaveAttribute('aria-pressed', 'true');
      await expect(aliceFitBtn).toHaveAttribute('aria-pressed', 'true');
      await alice.page.keyboard.press(' ');
      await expect(aliceFitBtn).toHaveAttribute('aria-pressed', 'false');
      await expect(aliceMuteBtn).toHaveAttribute('aria-pressed', 'true');

      await alice.page.keyboard.press('m');
      await expect(aliceMuteBtn).toHaveAttribute('aria-pressed', 'false');
      await expect(bob.page.getByTestId('call-remote-muted')).toHaveCount(0);

      // Customize Alice's preview-0 position & size BEFORE minimizing into chat so we prove
      // `CallCompositorState` persists across minimize -> expand within the same call!
      await wakeCallChrome(alice.page);
      await dragElementBy(alice.page, alicePreview0, -160, -120, 'alice preview-0 pre-minimize drag');
      await dragCornerHandleBy(
        alice.page,
        alicePreview0.getByTestId('call-preview-resize-nw-0'),
        'nw',
        -90,
        -50,
        'alice preview-0 pre-minimize nw resize',
      );
      const preMinPreview0 = await readPreviewSnapshot(
        alicePreview0,
        'alice preview-0 before minimize',
      );
      expect(Number.parseInt(preMinPreview0.x, 10), 'pre-minimize preview-0 x moved left').toBeLessThan(
        50,
      );
      expect(Number.parseInt(preMinPreview0.y, 10), 'pre-minimize preview-0 y moved up').toBeLessThan(
        50,
      );
      expect(
        Number.parseInt(preMinPreview0.w, 10),
        'pre-minimize preview-0 w grew',
      ).toBeGreaterThan(7);
      await expect(aliceResetLayoutBtn).toBeVisible();

      // In-Call Chat Badge (#8) + Minimize into Chat:
      // Bob clicks in-call Chat button to minimize into chat and sends Alice a text message while
      // Alice is still inside the expanded full-viewport call overlay.
      await wakeCallChrome(bob.page);
      await bob.page.getByTestId('call-chat-btn').click();
      await expect(bob.page.getByTestId('call-overlay')).toHaveCount(0);
      await expect(bob.page.getByTestId('call-minimized-bar')).toBeVisible();

      const inCallFromBob = 'Unread message sent while Alice is in expanded call!';
      await sendTextMessage(bob.page, inCallFromBob);

      // Alice's in-call Chat button shows the unread badge; clicking it minimizes into chat.
      await wakeCallChrome(alice.page);
      const aliceChatBtn = alice.page.getByTestId('call-chat-btn');
      await expect(aliceChatBtn).toBeVisible();
      await expect(alice.page.getByTestId('call-chat-unread')).toBeVisible();
      await expect(alice.page.getByTestId('call-chat-unread')).toHaveText('1');
      await aliceChatBtn.click();
      await expect(alice.page.getByTestId('call-overlay')).toHaveCount(0);
      await expect(alice.page.getByTestId('call-minimized-bar')).toBeVisible();
      await expect(alice.page.getByTestId('call-mini-timer')).toHaveText(/^\d+:\d{2}$/);
      const aliceMiniPip = alice.page.getByTestId('call-mini-pip');
      await expect(aliceMiniPip).toBeVisible();
      await expect(aliceMiniPip).toHaveAttribute('data-pip-x', '50');
      await expect(aliceMiniPip).toHaveAttribute('data-pip-y', '50');
      await expect(aliceMiniPip).toHaveAttribute('data-pip-w', '7');
      await expectZeroInlineStyles(aliceMiniPip, 'alice mini PiP initial');
      await expect(
        alice.page.locator('.messages .bubble', { hasText: inCallFromBob }),
      ).toBeVisible();
      // Minimizing into the open chat reconciles read state and clears the unread badge.
      await expect(alice.page.locator('.chat-item .badge')).toHaveCount(0);

      const midCallText = 'Chatting live while our Pure-PQC video call is minimized!';
      await sendTextMessage(alice.page, midCallText);
      await expect(alice.page.getByTestId('call-minimized-bar')).toBeVisible();

      // Minimized floating preview is draggable and corner-resizable (`nw`) with zero inline styles!
      const miniInitialBox = await mustBoundingBox(aliceMiniPip, 'alice mini PiP initial');
      await dragElementBy(alice.page, aliceMiniPip, -180, -160, 'alice mini PiP drag');
      await expect(alice.page.getByTestId('call-overlay')).toHaveCount(0);
      await expect(alice.page.getByTestId('call-minimized-bar')).toBeVisible();
      const miniDraggedX = Number.parseInt(
        (await aliceMiniPip.getAttribute('data-pip-x')) ?? '50',
        10,
      );
      const miniDraggedY = Number.parseInt(
        (await aliceMiniPip.getAttribute('data-pip-y')) ?? '50',
        10,
      );
      expect(miniDraggedX, 'mini PiP data-pip-x moved left').toBeLessThan(50);
      expect(miniDraggedY, 'mini PiP data-pip-y moved up').toBeLessThan(50);
      const miniDraggedBox = await mustBoundingBox(aliceMiniPip, 'alice mini PiP dragged');
      expect(miniDraggedBox.x, 'mini PiP visually moved left').toBeLessThan(
        miniInitialBox.x - 80,
      );
      expect(miniDraggedBox.y, 'mini PiP visually moved up').toBeLessThan(miniInitialBox.y - 60);
      await expectZeroInlineStyles(aliceMiniPip, 'alice mini PiP after drag');

      const miniAnchorRight = miniDraggedBox.x + miniDraggedBox.width;
      const miniAnchorBottom = miniDraggedBox.y + miniDraggedBox.height;
      await dragCornerHandleBy(
        alice.page,
        aliceMiniPip.getByTestId('call-mini-pip-resize-nw'),
        'nw',
        -100,
        -56,
        'alice mini PiP nw resize',
      );
      await expect(alice.page.getByTestId('call-overlay')).toHaveCount(0);
      await expect(alice.page.getByTestId('call-minimized-bar')).toBeVisible();
      const miniResizedW = Number.parseInt(
        (await aliceMiniPip.getAttribute('data-pip-w')) ?? '7',
        10,
      );
      expect(miniResizedW, 'mini PiP data-pip-w grew after nw corner drag').toBeGreaterThan(7);
      const miniResizedBox = await mustBoundingBox(aliceMiniPip, 'alice mini PiP resized');
      expect(
        miniResizedBox.width,
        'mini PiP rendered width grew meaningfully',
      ).toBeGreaterThan(miniDraggedBox.width + 40);
      expect(
        Math.abs(miniResizedBox.width / miniResizedBox.height - 16 / 9),
        'mini PiP preserved ~16:9 aspect ratio during resize',
      ).toBeLessThan(0.1);
      expect(
        Math.abs(miniResizedBox.x + miniResizedBox.width - miniAnchorRight),
        'mini PiP opposite right edge stayed anchored within 1 grid step',
      ).toBeLessThanOrEqual(16);
      expect(
        Math.abs(miniResizedBox.y + miniResizedBox.height - miniAnchorBottom),
        'mini PiP opposite bottom edge stayed anchored within 1 grid step',
      ).toBeLessThanOrEqual(16);
      await expectZeroInlineStyles(aliceMiniPip, 'alice mini PiP after nw resize');

      await maybeCaptureScreenshot(alice.page, '03-minimized-call-chatting.png');

      // Expand call back to full overlay on both peers and verify remote video remains active.
      await alice.page.getByTestId('call-expand-btn').click();
      await bob.page.getByTestId('call-expand-btn').click();
      await expect(alice.page.getByTestId('call-minimized-bar')).toHaveCount(0);
      await expect(alice.page.getByTestId('call-overlay')).toBeVisible();
      await expect(bob.page.getByTestId('call-overlay')).toBeVisible();
      await expect
        .poll(() =>
          alice.page.evaluate(() => {
            const v = document.getElementById('call-remote-video') as HTMLVideoElement | null;
            return Boolean(v && v.videoWidth > 0 && v.readyState >= 2);
          }),
        )
        .toBe(true);

      // Verify `CallCompositorState` persisted across minimize -> expand within the same call:
      // preview-0 retains its exact custom `data-pip-x`, `data-pip-y`, `data-pip-w`, and box.
      await expect(alicePreview0).toBeVisible();
      await expect(alicePreview0).toHaveAttribute('data-video-source', preMinPreview0.source);
      await expect(alicePreview0).toHaveAttribute('data-pip-x', preMinPreview0.x);
      await expect(alicePreview0).toHaveAttribute('data-pip-y', preMinPreview0.y);
      await expect(alicePreview0).toHaveAttribute('data-pip-w', preMinPreview0.w);
      const postExpandPreview0 = await readPreviewSnapshot(
        alicePreview0,
        'alice preview-0 after minimize -> expand',
      );
      expectBoxesIdentical(
        postExpandPreview0.box,
        preMinPreview0.box,
        'preview-0 layout preserved across minimize -> expand',
      );
      await expect(aliceResetLayoutBtn).toBeVisible();
      await expectZeroInlineStyles(alicePreview0, 'alice preview-0 after minimize -> expand');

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
      await wakeCallChrome(alice.page);
      await alice.page.getByTestId('call-hangup-btn').click();
      await expect(alice.page.getByTestId('call-overlay')).toHaveCount(0);
      await expect(bob.page.getByTestId('call-overlay')).toHaveCount(0);

      const aliceLastCallLog = alice.page.getByTestId('call-log-note').last();
      const bobLastCallLog = bob.page.getByTestId('call-log-note').last();
      await expect(aliceLastCallLog).toContainText(/Video call · \d+:\d{2}/);
      await expect(bobLastCallLog).toContainText(/Video call · \d+:\d{2}/);

      // Call-Log Redial (#10): one-tap Call back button is present and enabled on both peers.
      const aliceCallbackBtn = aliceLastCallLog.getByTestId('call-log-callback-btn');
      const bobCallbackBtn = bobLastCallLog.getByTestId('call-log-callback-btn');
      await expect(aliceCallbackBtn).toBeVisible();
      await expect(aliceCallbackBtn).toBeEnabled();
      await expect(aliceCallbackBtn).toHaveAttribute('aria-label', 'Video call back');
      await expect(bobCallbackBtn).toBeVisible();
      await expect(bobCallbackBtn).toBeEnabled();
      await expect(bobCallbackBtn).toHaveAttribute('aria-label', 'Video call back');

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
      // On an outgoing audio call (`video_enabled == false`), BOTH turning camera ON and starting
      // screen share require SDP renegotiation and must remain disabled pre-connect.
      await expect(alice.page.getByTestId('call-camera-btn')).toBeDisabled();
      await expect(alice.page.getByTestId('call-screen-share-btn')).toBeDisabled();

      const incomingCard = bob.page.getByTestId('incoming-call-card');
      await expect(incomingCard).toBeVisible();
      await expect(incomingCard).toContainText('Incoming voice call');
      await expect(bob.page.getByTestId('call-accept-audio-btn')).toBeVisible();
      await expect(bob.page.getByTestId('call-accept-video-btn')).toHaveCount(0);
      // Confirm still disabled once offer is delivered & local audio media is ready while ringing.
      await expect(alice.page.getByTestId('call-camera-btn')).toBeDisabled();
      await expect(alice.page.getByTestId('call-screen-share-btn')).toBeDisabled();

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
      await expect(
        alice.page.getByTestId('call-log-note').last().getByTestId('call-log-callback-btn'),
      ).toBeEnabled();
      await expect(
        alice.page.getByTestId('call-log-note').last().getByTestId('call-log-callback-btn'),
      ).toHaveAttribute('aria-label', 'Voice call back');

      // 2. Fail-closed relay-only privacy toggle when no TURN server is configured.
      let aliceSettings = await openSettings(alice.page);
      const relayToggle = aliceSettings.getByTestId('relay-only-toggle');
      const allowDirectBtn = aliceSettings.getByTestId('call-transport-allow-direct');
      const preferRelayBtn = aliceSettings.getByTestId('call-transport-prefer-relay');
      await expect(relayToggle).not.toBeChecked();
      await expect(allowDirectBtn).toBeEnabled();
      await aliceSettings.locator('label.switch-row').click();
      await expect(relayToggle).toBeChecked();
      await expect(allowDirectBtn).toBeDisabled();
      await expect(allowDirectBtn).toHaveAttribute('aria-pressed', 'false');
      await expect(allowDirectBtn).not.toHaveClass(/\bactive\b/);
      await expect(preferRelayBtn).toBeDisabled();
      await expect(preferRelayBtn).toHaveAttribute('aria-pressed', 'true');
      const allowDirectDisabledStyles = await allowDirectBtn.evaluate((el) => {
        const cs = getComputedStyle(el);
        const toggleCs = getComputedStyle(el.closest('.theme-mode-toggle')!);
        return {
          cursor: cs.cursor,
          opacity: parseFloat(cs.opacity),
          filter: toggleCs.filter,
        };
      });
      expect(allowDirectDisabledStyles.cursor).toBe('not-allowed');
      expect(allowDirectDisabledStyles.opacity).toBeLessThan(0.6);
      expect(allowDirectDisabledStyles.filter).toContain('grayscale(1)');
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
      await expect(aliceSettings.getByTestId('call-transport-allow-direct')).toBeEnabled();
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

      // 3b. Voice Pause/Resume & Preview Before Sending (#11) + Escape Discard Shortcut (#13):
      await alice.page.getByTestId('voice-record-btn').click();
      const recorderBar = alice.page.getByTestId('voice-recorder-bar');
      const recTimer = alice.page.getByTestId('voice-rec-timer');
      const pauseBtn = alice.page.getByTestId('voice-pause-btn');
      await expect(recorderBar).toBeVisible();
      await expect
        .poll(async () => parseTimerSecs((await recTimer.textContent()) ?? ''))
        .toBeGreaterThanOrEqual(1);

      // Pause recording -> paused class + "Paused" badge + timer freezes across 1.2 s.
      await pauseBtn.click();
      await expect(recorderBar).toHaveClass(/\bpaused\b/);
      await expect(recorderBar).toContainText('Paused');
      await expect(pauseBtn).toHaveAttribute('aria-label', 'Resume voice recording');
      const pausedTimerText = ((await recTimer.textContent()) ?? '').trim();
      const pausedTimerSecs = parseTimerSecs(pausedTimerText);
      await alice.page.waitForTimeout(1_200);
      expect(((await recTimer.textContent()) ?? '').trim(), 'timer stayed frozen while paused').toBe(
        pausedTimerText,
      );

      // Resume recording -> paused state clears and timer advances strictly past paused value.
      await pauseBtn.click();
      await expect(recorderBar).not.toHaveClass(/\bpaused\b/);
      await expect(pauseBtn).toHaveAttribute('aria-label', 'Pause voice recording');
      await expect
        .poll(async () => parseTimerSecs((await recTimer.textContent()) ?? ''))
        .toBeGreaterThan(pausedTimerSecs);

      // Stop & enter Preview -> verify preview bar, play/pause, waveform seeking, and Escape discard (`Round 8g M7`).
      await alice.page.getByTestId('voice-preview-btn').click();
      await expect(recorderBar).toHaveCount(0);
      const previewBar = alice.page.getByTestId('voice-preview-bar');
      await expect(previewBar).toBeVisible();
      const previewPlayBtn = previewBar.getByTestId('voice-preview-play-btn');
      const previewWave = previewBar.getByTestId('voice-preview-waveform');
      await expect(previewPlayBtn).toBeVisible();
      await expect(previewPlayBtn).toBeEnabled();
      await expect(previewWave).toBeVisible();
      await expect(
        previewBar.locator('[data-testid="voice-preview-waveform"] rect'),
      ).toHaveCount(40);
      await expect(previewBar.getByTestId('voice-preview-duration')).toContainText(/\d+:\d{2}/);

      // Play preview, pause, seek waveform to ~50%, and confirm aria-valuenow updates before Escape discards.
      await previewPlayBtn.click();
      await expect(previewPlayBtn).toHaveAttribute('aria-label', 'Pause voice preview');
      await previewPlayBtn.click();
      await expect(previewPlayBtn).toHaveAttribute('aria-label', 'Play voice preview');
      const previewBox = await previewWave.boundingBox();
      expect(previewBox).not.toBeNull();
      await alice.page.mouse.click(
        previewBox!.x + previewBox!.width * 0.5,
        previewBox!.y + previewBox!.height / 2,
      );
      await expect
        .poll(async () =>
          Number.parseFloat((await previewWave.getAttribute('aria-valuenow')) ?? '0'),
        )
        .toBeGreaterThan(0.2);

      await alice.page.keyboard.press('Escape');
      await expect(previewBar).toHaveCount(0);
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

      const readVoiceAudioState = (bubbleIndex = 0) =>
        bob.page.evaluate((idx) => {
          const bubbles = document.querySelectorAll('[data-testid="voice-bubble"]');
          const bubble = bubbles[idx] as HTMLElement | undefined;
          const a = bubble?.querySelector('audio') as HTMLAudioElement | null;
          if (!a || !bubble) return null;
          const wave = bubble.querySelector('[data-testid="voice-waveform"]');
          const ariaDuration = Number.parseFloat(wave?.getAttribute('aria-valuemax') ?? '0');
          const ariaNow = Number.parseFloat(wave?.getAttribute('aria-valuenow') ?? '0');
          const nativeDuration = Number.isFinite(a.duration) && a.duration > 0 ? a.duration : null;
          const duration = nativeDuration ?? ariaDuration;
          return {
            paused: a.paused,
            ended: a.ended,
            readyState: a.readyState,
            currentTime: a.currentTime,
            duration,
            nativeDuration,
            ariaDuration,
            ariaNow,
            playbackRate: a.playbackRate,
          };
        }, bubbleIndex);

      await playBtn.click();
      await expect
        .poll(async () => {
          const st = await readVoiceAudioState();
          return Boolean(st && st.readyState >= 2 && !st.paused && !st.ended && st.currentTime > 0.05);
        })
        .toBe(true);
      await expect(playBtn).toHaveAttribute('aria-label', 'Pause voice message');

      // Pause while still at 1× well before the end of the ~4s clip, and confirm currentTime stays
      // frozen across 350 ms BEFORE running the seeking assertions (`Round 8g diff P1-4`).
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

      await bob.page.waitForTimeout(350);
      const afterPauseWait = await readVoiceAudioState();
      expect(afterPauseWait).not.toBeNull();
      expect(afterPauseWait!.paused).toBe(true);
      expect(afterPauseWait!.ended).toBe(false);
      expect(
        Math.abs(afterPauseWait!.currentTime - pausedState!.currentTime),
        'currentTime stayed frozen while paused',
      ).toBeLessThan(0.01);

      // M7: Verify paused waveform seeking (click 75% & 25% + keyboard End/Home/ArrowRight)
      // genuinely moves both native `audio.currentTime` and `aria-valuenow` while paused, then
      // return to an interior position (25%) so subsequent resume + speed assertions stay mid-clip!
      const bobWave = bobVoiceBubble.getByTestId('voice-waveform');
      const bobWaveBox = await bobWave.boundingBox();
      expect(bobWaveBox).not.toBeNull();
      const seekDur = pausedState!.duration;
      await bob.page.mouse.click(
        bobWaveBox!.x + bobWaveBox!.width * 0.75,
        bobWaveBox!.y + bobWaveBox!.height / 2,
      );
      await expect
        .poll(async () => {
          const st = await readVoiceAudioState();
          return Boolean(
            st &&
              st.paused &&
              Math.abs(st.currentTime - seekDur * 0.75) <= Math.max(0.6, seekDur * 0.15) &&
              Math.abs(st.ariaNow - seekDur * 0.75) <= Math.max(0.6, seekDur * 0.15),
          );
        })
        .toBe(true);
      await bob.page.mouse.click(
        bobWaveBox!.x + bobWaveBox!.width * 0.25,
        bobWaveBox!.y + bobWaveBox!.height / 2,
      );
      await expect
        .poll(async () => {
          const st = await readVoiceAudioState();
          return Boolean(
            st &&
              st.paused &&
              Math.abs(st.currentTime - seekDur * 0.25) <= Math.max(0.6, seekDur * 0.15) &&
              Math.abs(st.ariaNow - seekDur * 0.25) <= Math.max(0.6, seekDur * 0.15),
          );
        })
        .toBe(true);
      await bobWave.focus();
      await bob.page.keyboard.press('End');
      await expect
        .poll(async () => {
          const st = await readVoiceAudioState();
          return Boolean(st && st.ariaNow >= seekDur - 0.5);
        })
        .toBe(true);
      await bob.page.keyboard.press('Home');
      await expect
        .poll(async () => {
          const st = await readVoiceAudioState();
          return Boolean(st && st.currentTime <= 0.4 && st.ariaNow <= 0.4);
        })
        .toBe(true);
      await bob.page.keyboard.press('ArrowRight');
      await expect
        .poll(async () => {
          const st = await readVoiceAudioState();
          return Boolean(st && st.currentTime > 0.2 && st.ariaNow > 0.2);
        })
        .toBe(true);
      // Seek back to 25% interior before resuming playback (`diff P1-4`).
      await bob.page.mouse.click(
        bobWaveBox!.x + bobWaveBox!.width * 0.25,
        bobWaveBox!.y + bobWaveBox!.height / 2,
      );
      await expect
        .poll(async () => {
          const st = await readVoiceAudioState();
          return Boolean(st && st.currentTime < seekDur - 0.5);
        })
        .toBe(true);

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

      // Pause bubble #1 cleanly before recording bubble #2 so we control exact consecutive autoplay timing.
      const stBeforeSecond = await readVoiceAudioState(0);
      if (stBeforeSecond && !stBeforeSecond.paused) {
        await playBtn.click();
        await expect(playBtn).toHaveAttribute('aria-label', 'Play voice message');
      }

      // 5b. Record a second consecutive voice note -> Preview -> Play preview briefly -> press
      //     Enter to send (#11 & #13), then verify Bob's consecutive auto-play (#12)!
      await alice.page.getByTestId('voice-record-btn').click();
      await expect(recorderBar).toBeVisible();
      await expect
        .poll(async () => parseTimerSecs((await recTimer.textContent()) ?? ''))
        .toBeGreaterThanOrEqual(2);
      await alice.page.getByTestId('voice-preview-btn').click();
      await expect(previewBar).toBeVisible();

      await previewPlayBtn.click();
      await expect(previewPlayBtn).toHaveAttribute('aria-label', 'Pause voice preview');
      await expect
        .poll(() =>
          alice.page.evaluate(() => {
            const a = document.querySelector(
              '[data-testid="voice-preview-bar"] audio',
            ) as HTMLAudioElement | null;
            return Boolean(a && a.readyState >= 2 && !a.paused && !a.ended && a.currentTime > 0.05);
          }),
        )
        .toBe(true);

      // Blur focused play button via non-interactive duration label, then press Enter to send.
      await previewBar.getByTestId('voice-preview-duration').click();
      await alice.page.keyboard.press('Enter');
      await expect(previewBar).toHaveCount(0);
      await expect(alice.page.locator('.composer textarea')).toBeVisible();

      await expect(aliceVoiceBubble).toHaveCount(2);
      await expect(bobVoiceBubble).toHaveCount(2);
      await expect(bob.page.locator('.messages video')).toHaveCount(0);

      // Auto-Play Consecutive Voice Notes (#12) on Bob:
      // Play bubble #1 and seek near its end (~88% across waveform) so it finishes naturally and
      // automatically starts playing consecutive bubble #2!
      const bobBubble1 = bobVoiceBubble.nth(0);
      const bobBubble2 = bobVoiceBubble.nth(1);
      const bobPlay1 = bobBubble1.getByTestId('voice-play-btn');
      const bobPlay2 = bobBubble2.getByTestId('voice-play-btn');
      await expect(bobPlay2).toHaveAttribute('aria-label', 'Play voice message');

      await bobPlay1.click();
      await expect(bobPlay1).toHaveAttribute('aria-label', 'Pause voice message');
      await expect
        .poll(async () => {
          const st = await readVoiceAudioState(0);
          return Boolean(st && st.readyState >= 2 && !st.paused && !st.ended);
        })
        .toBe(true);

      const wave1Box = await bobBubble1.getByTestId('voice-waveform').boundingBox();
      expect(wave1Box, 'first voice bubble waveform has bounding box').not.toBeNull();
      await bob.page.mouse.click(
        wave1Box!.x + wave1Box!.width * 0.9,
        wave1Box!.y + wave1Box!.height / 2,
      );

      // Once bubble #1 finishes, bubble #1 resets to Play and bubble #2 auto-plays!
      await expect(bobPlay1).toHaveAttribute('aria-label', 'Play voice message');
      await expect(bobPlay2).toHaveAttribute('aria-label', 'Pause voice message');
      await expect
        .poll(
          async () => {
            const st = await readVoiceAudioState(1);
            return Boolean(st && st.readyState >= 2 && !st.paused && !st.ended && st.currentTime > 0.05);
          },
          { message: 'second consecutive voice bubble auto-played after first ended' },
        )
        .toBe(true);

      // Stop bubble #2 cleanly before the container-sniffing attachment check.
      await bobPlay2.click();
      await expect(bobPlay2).toHaveAttribute('aria-label', 'Play voice message');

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

        // Ordinary attachment (NOT `voice_note`): voice-bubble count stays 2, inline element is
        // strictly `<audio>` inside `.clip.audio`, and zero `<video>` elements appear on either peer.
        await expect(bob.page.getByTestId('voice-bubble')).toHaveCount(2);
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

  test('Auto-PiP and MediaSession mute/camera/hangup controls with privacy-safe metadata and clean teardown', async ({
    browser,
  }) => {
    const pageErrors: string[] = [];
    const cspErrors: string[] = [];
    const alice = await createMediaPeer(browser, 'alice', pageErrors, cspErrors);
    const bob = await createMediaPeer(browser, 'bob', pageErrors, cspErrors);

    await alice.ctx.addInitScript(() => {
      type MediaSessionSpy = {
        trigger: (action: string) => void;
        setVisibility: (state: DocumentVisibilityState) => void;
        simulateOsPipClose: () => void;
        snapshot: () => {
          metadata: { title: string; artist: string } | null;
          playbackState: string;
          registeredActions: Record<string, boolean>;
          lastMicActive: boolean | null;
          lastCamActive: boolean | null;
          pipActive: boolean;
          pipElementId: string | null;
          pipEnterCount: number;
          pipExitCount: number;
        };
      };

      const handlers: Record<string, ((details?: unknown) => void) | null> = {};
      let lastMicActive: boolean | null = null;
      let lastCamActive: boolean | null = null;
      let fakePipEl: HTMLVideoElement | null = null;
      let pipEnterCount = 0;
      let pipExitCount = 0;
      let visState: DocumentVisibilityState = 'visible';

      const ms = navigator.mediaSession as unknown as {
        metadata: MediaMetadata | null;
        playbackState: MediaSessionPlaybackState;
        setActionHandler?: (action: string, fn: ((details?: unknown) => void) | null) => void;
        setMicrophoneActive?: (active: boolean) => void;
        setCameraActive?: (active: boolean) => void;
      } | undefined;

      let trackedMetadata: { title: string; artist: string } | null = null;
      let trackedPlaybackState: string = 'none';

      if (ms) {
        const origSetActionHandler =
          typeof ms.setActionHandler === 'function' ? ms.setActionHandler.bind(ms) : null;
        ms.setActionHandler = (action: string, fn: ((details?: unknown) => void) | null) => {
          handlers[action] = fn;
          if (origSetActionHandler) {
            try {
              origSetActionHandler(action, fn);
            } catch {
              // Ignore browser-specific unsupported action errors while keeping spy accurate.
            }
          }
        };

        const origSetMic =
          typeof ms.setMicrophoneActive === 'function' ? ms.setMicrophoneActive.bind(ms) : null;
        ms.setMicrophoneActive = (active: boolean) => {
          const val = Boolean(active);
          lastMicActive = val;
          if (origSetMic) {
            try {
              origSetMic(val);
            } catch {
              // Ignore browser errors.
            }
          }
        };

        const origSetCam =
          typeof ms.setCameraActive === 'function' ? ms.setCameraActive.bind(ms) : null;
        ms.setCameraActive = (active: boolean) => {
          const val = Boolean(active);
          lastCamActive = val;
          if (origSetCam) {
            try {
              origSetCam(val);
            } catch {
              // Ignore browser errors.
            }
          }
        };

        const proto = Object.getPrototypeOf(ms) as Record<string, unknown> | null;
        const metaDesc = proto ? Object.getOwnPropertyDescriptor(proto, 'metadata') : undefined;
        Object.defineProperty(ms, 'metadata', {
          configurable: true,
          get() {
            if (metaDesc?.get) {
              try {
                return metaDesc.get.call(ms);
              } catch {
                // Fall back to tracked metadata.
              }
            }
            return trackedMetadata;
          },
          set(val: MediaMetadata | null) {
            trackedMetadata = val
              ? { title: String(val.title ?? ''), artist: String(val.artist ?? '') }
              : null;
            if (metaDesc?.set) {
              try {
                metaDesc.set.call(ms, val);
              } catch {
                // Ignore browser errors.
              }
            }
          },
        });

        const stateDesc = proto
          ? Object.getOwnPropertyDescriptor(proto, 'playbackState')
          : undefined;
        Object.defineProperty(ms, 'playbackState', {
          configurable: true,
          get() {
            if (stateDesc?.get) {
              try {
                return stateDesc.get.call(ms);
              } catch {
                // Fall back to tracked state.
              }
            }
            return trackedPlaybackState;
          },
          set(val: string) {
            trackedPlaybackState = String(val);
            if (stateDesc?.set) {
              try {
                stateDesc.set.call(ms, val);
              } catch {
                // Ignore browser errors.
              }
            }
          },
        });
      }

      Object.defineProperty(document, 'pictureInPictureEnabled', {
        configurable: true,
        get: () => true,
      });
      Object.defineProperty(document, 'pictureInPictureElement', {
        configurable: true,
        get: () => fakePipEl,
      });
      Object.defineProperty(document, 'visibilityState', {
        configurable: true,
        get: () => visState,
      });
      Object.defineProperty(document, 'hidden', {
        configurable: true,
        get: () => visState !== 'visible',
      });

      HTMLVideoElement.prototype.requestPictureInPicture = async function (
        this: HTMLVideoElement,
      ) {
        if (this.disablePictureInPicture) {
          throw new DOMException('PiP disabled', 'InvalidStateError');
        }
        fakePipEl = this;
        pipEnterCount += 1;
        this.dispatchEvent(new Event('enterpictureinpicture'));
        return { width: 320, height: 180 } as unknown as PictureInPictureWindow;
      };

      document.exitPictureInPicture = async () => {
        const prev = fakePipEl;
        fakePipEl = null;
        pipExitCount += 1;
        if (prev) {
          prev.dispatchEvent(new Event('leavepictureinpicture'));
        }
      };

      const spy: MediaSessionSpy = {
        trigger(action: string) {
          const fn = handlers[action];
          if (typeof fn !== 'function') {
            throw new Error(`MediaSession action '${action}' is not registered`);
          }
          fn({});
        },
        setVisibility(state: DocumentVisibilityState) {
          visState = state;
          document.dispatchEvent(new Event('visibilitychange'));
        },
        simulateOsPipClose() {
          const prev = fakePipEl;
          fakePipEl = null;
          if (prev) {
            prev.dispatchEvent(new Event('leavepictureinpicture'));
          }
        },
        snapshot() {
          const meta = ms?.metadata
            ? { title: String(ms.metadata.title ?? ''), artist: String(ms.metadata.artist ?? '') }
            : trackedMetadata;
          const playbackState = ms ? String(ms.playbackState) : trackedPlaybackState;
          return {
            metadata: meta,
            playbackState,
            registeredActions: {
              play: typeof handlers.play === 'function',
              pause: typeof handlers.pause === 'function',
              togglemicrophone: typeof handlers.togglemicrophone === 'function',
              togglecamera: typeof handlers.togglecamera === 'function',
              hangup: typeof handlers.hangup === 'function',
              enterpictureinpicture: typeof handlers.enterpictureinpicture === 'function',
            },
            lastMicActive,
            lastCamActive,
            pipActive: fakePipEl !== null,
            pipElementId: fakePipEl ? fakePipEl.id : null,
            pipEnterCount,
            pipExitCount,
          };
        },
      };

      (window as unknown as { __e2eMediaSession?: MediaSessionSpy }).__e2eMediaSession = spy;
    });

    const readSpy = () =>
      alice.page.evaluate(() => {
        const w = window as unknown as {
          __e2eMediaSession?: { snapshot: () => Record<string, unknown> };
        };
        return w.__e2eMediaSession!.snapshot();
      }) as Promise<{
        metadata: { title: string; artist: string } | null;
        playbackState: string;
        registeredActions: Record<string, boolean>;
        lastMicActive: boolean | null;
        lastCamActive: boolean | null;
        pipActive: boolean;
        pipElementId: string | null;
        pipEnterCount: number;
        pipExitCount: number;
      }>;

    try {
      await establishChat(alice.page, bob.page, 'Alice', 'Bob');

      // Start and connect a 1:1 Pure-PQC video call.
      await alice.page.getByTestId('call-video-btn').click();
      await expect(alice.page.getByTestId('call-overlay')).toBeVisible();
      await expect(bob.page.getByTestId('incoming-call-card')).toBeVisible();
      await bob.page.getByTestId('call-accept-video-btn').click();

      await expect(alice.page.getByTestId('call-timer')).toBeVisible({ timeout: 30_000 });
      await expect(bob.page.getByTestId('call-timer')).toBeVisible({ timeout: 30_000 });
      await expectVideoFramesAdvancing(alice.page, 'call-remote-video', 'alice remote video');

      // Verify `disablepictureinpicture` is set ONLY on the 3 preview `<video>` tiles and NOT on
      // the main stage (`#call-remote-video`).
      await expect(alice.page.getByTestId('call-remote-video')).not.toHaveAttribute(
        'disablepictureinpicture',
      );
      for (const slot of [0, 1, 2]) {
        await expect(alice.page.getByTestId(`call-preview-video-${slot}`)).toHaveAttribute(
          'disablepictureinpicture',
          '',
        );
      }

      // 1. Privacy-safe MediaSession metadata, playbackState, and all 6 action handlers (including
      //    `play`/`pause` live-call guards).
      await expect
        .poll(async () => {
          const snap = await readSpy();
          return (
            snap.playbackState === 'playing' &&
            snap.registeredActions.play &&
            snap.registeredActions.pause &&
            snap.registeredActions.togglemicrophone &&
            snap.registeredActions.togglecamera &&
            snap.registeredActions.hangup &&
            snap.registeredActions.enterpictureinpicture
          );
        })
        .toBe(true);

      const activeSnap = await readSpy();
      expect(activeSnap.metadata, 'MediaSession metadata populated').not.toBeNull();
      expect(activeSnap.metadata!.title).toContain('Encrypted call');
      expect(activeSnap.metadata!.title).not.toContain('Alice');
      expect(activeSnap.metadata!.title).not.toContain('Bob');
      expect(activeSnap.metadata!.artist).toBe('Pure-PQC E2EE');
      expect(activeSnap.metadata!.artist).not.toContain('Alice');
      expect(activeSnap.metadata!.artist).not.toContain('Bob');
      expect(activeSnap.playbackState).toBe('playing');
      expect(activeSnap.lastMicActive).toBe(true);
      expect(activeSnap.lastCamActive).toBe(true);

      // Headset/keyboard media Pause must be a no-op so remote call audio is never muted.
      const remoteAudioStillPlaying = await alice.page.evaluate(() => {
        (window as unknown as { __e2eMediaSession: { trigger: (a: string) => void } })
          .__e2eMediaSession.trigger('pause');
        const audioEl = document.getElementById('call-remote-audio') as HTMLAudioElement | null;
        return audioEl ? !audioEl.paused : true;
      });
      expect(remoteAudioStillPlaying).toBe(true);
      expect((await readSpy()).playbackState).toBe('playing');

      // 2. Triggering `togglemicrophone` toggles `call-mute-btn` and `setMicrophoneActive`.
      const aliceMuteBtn = alice.page.getByTestId('call-mute-btn');
      await alice.page.evaluate(() => {
        (window as unknown as { __e2eMediaSession: { trigger: (a: string) => void } })
          .__e2eMediaSession.trigger('togglemicrophone');
      });
      await expect(aliceMuteBtn).toHaveAttribute('aria-pressed', 'true');
      await expect.poll(async () => (await readSpy()).lastMicActive).toBe(false);

      await alice.page.evaluate(() => {
        (window as unknown as { __e2eMediaSession: { trigger: (a: string) => void } })
          .__e2eMediaSession.trigger('togglemicrophone');
      });
      await expect(aliceMuteBtn).toHaveAttribute('aria-pressed', 'false');
      await expect.poll(async () => (await readSpy()).lastMicActive).toBe(true);

      // 3. Triggering `togglecamera` toggles `call-camera-btn` and `setCameraActive`.
      const aliceCamBtn = alice.page.getByTestId('call-camera-btn');
      await alice.page.evaluate(() => {
        (window as unknown as { __e2eMediaSession: { trigger: (a: string) => void } })
          .__e2eMediaSession.trigger('togglecamera');
      });
      await expect(aliceCamBtn).toHaveAttribute('aria-pressed', 'false');
      await expect.poll(async () => (await readSpy()).lastCamActive).toBe(false);

      await alice.page.evaluate(() => {
        (window as unknown as { __e2eMediaSession: { trigger: (a: string) => void } })
          .__e2eMediaSession.trigger('togglecamera');
      });
      await expect(aliceCamBtn).toHaveAttribute('aria-pressed', 'true');
      await expect.poll(async () => (await readSpy()).lastCamActive).toBe(true);

      // 4. Triggering `enterpictureinpicture` enters Auto-PiP (`call-browser-pip-btn` gains
      //    `.active` / `aria-pressed="true"` / `"Exit Picture-in-Picture"`), and returning via
      //    `visibilitychange` (`visibilityState === 'visible'`) auto-exits PiP cleanly!
      await wakeCallChrome(alice.page);
      const alicePipBtn = alice.page.getByTestId('call-browser-pip-btn');
      await expect(alicePipBtn).toBeVisible();
      await expect(alicePipBtn).toHaveAttribute('aria-pressed', 'false');
      await expect(alicePipBtn).not.toHaveClass(/\bactive\b/);
      await expect(alicePipBtn).toHaveAttribute('aria-label', 'Picture-in-Picture');
      await expect(alicePipBtn).toHaveAttribute('title', 'Picture-in-Picture');

      await alice.page.evaluate(() => {
        const ms = (
          window as unknown as {
            __e2eMediaSession: {
              setVisibility: (s: DocumentVisibilityState) => void;
              trigger: (a: string) => void;
            };
          }
        ).__e2eMediaSession;
        ms.setVisibility('hidden');
        ms.trigger('enterpictureinpicture');
      });
      await expect(alicePipBtn).toHaveClass(/\bactive\b/);
      await expect(alicePipBtn).toHaveAttribute('aria-pressed', 'true');
      await expect(alicePipBtn).toHaveAttribute('aria-label', 'Exit Picture-in-Picture');
      await expect(alicePipBtn).toHaveAttribute('title', 'Exit Picture-in-Picture');
      const autoPipSnap = await readSpy();
      expect(autoPipSnap.pipActive).toBe(true);
      expect(autoPipSnap.pipElementId).toBe('call-remote-video');

      await alice.page.evaluate(() => {
        (
          window as unknown as {
            __e2eMediaSession: { setVisibility: (s: DocumentVisibilityState) => void };
          }
        ).__e2eMediaSession.setVisibility('visible');
      });
      await expect(alicePipBtn).not.toHaveClass(/\bactive\b/);
      await expect(alicePipBtn).toHaveAttribute('aria-pressed', 'false');
      await expect(alicePipBtn).toHaveAttribute('aria-label', 'Picture-in-Picture');
      await expect(alicePipBtn).toHaveAttribute('title', 'Picture-in-Picture');
      await expect.poll(async () => (await readSpy()).pipActive).toBe(false);

      // 5. Manual PiP toggle stays open across `visibilitychange -> visible`, responds cleanly to
      //    native OS PiP close (`leavepictureinpicture`), exits cleanly on minimize (M1) so
      //    expanding never shows stale "Exit Picture-in-Picture", and exits via button click.
      await wakeCallChrome(alice.page);
      await alicePipBtn.click();
      await expect(alicePipBtn).toHaveClass(/\bactive\b/);
      await expect(alicePipBtn).toHaveAttribute('aria-pressed', 'true');

      await alice.page.evaluate(() => {
        const ms = (
          window as unknown as {
            __e2eMediaSession: { setVisibility: (s: DocumentVisibilityState) => void };
          }
        ).__e2eMediaSession;
        ms.setVisibility('hidden');
        ms.setVisibility('visible');
      });
      await expect(alicePipBtn).toHaveClass(/\bactive\b/);
      await expect(alicePipBtn).toHaveAttribute('aria-pressed', 'true');
      expect((await readSpy()).pipActive).toBe(true);

      // Native OS `×` close fires `leavepictureinpicture` without calling `exitPictureInPicture`.
      await alice.page.evaluate(() => {
        (window as unknown as { __e2eMediaSession: { simulateOsPipClose: () => void } })
          .__e2eMediaSession.simulateOsPipClose();
      });
      await expect(alicePipBtn).not.toHaveClass(/\bactive\b/);
      await expect(alicePipBtn).toHaveAttribute('aria-pressed', 'false');
      await expect(alicePipBtn).toHaveAttribute('aria-label', 'Picture-in-Picture');
      expect((await readSpy()).pipActive).toBe(false);

      // Re-enter manual PiP, then minimize the call -> PiP MUST exit and clear `pip_active`.
      await wakeCallChrome(alice.page);
      await alicePipBtn.click();
      await expect(alicePipBtn).toHaveClass(/\bactive\b/);
      await expect(alicePipBtn).toHaveAttribute('aria-pressed', 'true');
      expect((await readSpy()).pipActive).toBe(true);

      await wakeCallChrome(alice.page);
      await alice.page.getByTestId('call-minimize-btn').click();
      await expect(alice.page.getByTestId('call-minimized-bar')).toBeVisible();
      await expect(alice.page.getByTestId('call-overlay')).toHaveCount(0);
      await expect.poll(async () => (await readSpy()).pipActive).toBe(false);

      // Expanding back shows `Picture-in-Picture` (not stuck on `Exit Picture-in-Picture`), and
      // manual toggle enters and exits cleanly on the remounted `#call-remote-video`.
      await alice.page.getByTestId('call-expand-btn').click();
      await expect(alice.page.getByTestId('call-overlay')).toBeVisible();
      await expectVideoFramesAdvancing(alice.page, 'call-remote-video', 'alice remote video after expand');
      await wakeCallChrome(alice.page);
      await expect(alicePipBtn).not.toHaveClass(/\bactive\b/);
      await expect(alicePipBtn).toHaveAttribute('aria-pressed', 'false');
      await expect(alicePipBtn).toHaveAttribute('aria-label', 'Picture-in-Picture');

      await alicePipBtn.click();
      await expect(alicePipBtn).toHaveClass(/\bactive\b/);
      await expect(alicePipBtn).toHaveAttribute('aria-pressed', 'true');
      expect((await readSpy()).pipActive).toBe(true);

      await wakeCallChrome(alice.page);
      await alicePipBtn.click();
      await expect(alicePipBtn).not.toHaveClass(/\bactive\b/);
      await expect(alicePipBtn).toHaveAttribute('aria-pressed', 'false');
      expect((await readSpy()).pipActive).toBe(false);

      // 6. Triggering `hangup` via MediaSession ends the call on both peers and clears all 6
      //    handlers to `null`, `metadata === null`, `playbackState === 'none'`.
      await alice.page.evaluate(() => {
        (window as unknown as { __e2eMediaSession: { trigger: (a: string) => void } })
          .__e2eMediaSession.trigger('hangup');
      });
      await expect(alice.page.getByTestId('call-overlay')).toHaveCount(0);
      await expect(bob.page.getByTestId('call-overlay')).toHaveCount(0);

      await expect
        .poll(async () => {
          const snap = await readSpy();
          return (
            snap.metadata === null &&
            snap.playbackState === 'none' &&
            !snap.registeredActions.play &&
            !snap.registeredActions.pause &&
            !snap.registeredActions.togglemicrophone &&
            !snap.registeredActions.togglecamera &&
            !snap.registeredActions.hangup &&
            !snap.registeredActions.enterpictureinpicture &&
            snap.lastMicActive === false &&
            snap.lastCamActive === false
          );
        })
        .toBe(true);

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

  test('minimized call controls, pending screen-share cancel, safe mini-PiP bounds, compact preview chrome, and device picker keyboard flow (M2, M3, M4, M8)', async ({
    browser,
  }) => {
    const pageErrors: string[] = [];
    const cspErrors: string[] = [];
    const alice = await createMediaPeer(browser, 'alice-mini', pageErrors, cspErrors, {
      viewport: { width: 390, height: 844 },
      hasTouch: true,
      isMobile: true,
    });
    const bob = await createMediaPeer(browser, 'bob-mini', pageErrors, cspErrors);

    try {
      await installSyntheticDisplayMedia(alice.ctx, 'ALICE_HOLD', 40);
      // Seed a multi-device inventory with long labels so the device picker listbox scrolls (`M4`).
      await alice.ctx.addInitScript(() => {
        if (!navigator.mediaDevices) return;
        const fakeDevices = [
          {
            deviceId: 'mic-1',
            kind: 'audioinput',
            label: 'Built-in Studio Condenser Microphone Array With Very Long Descriptive Name 01',
            groupId: 'g1',
          },
          {
            deviceId: 'mic-2',
            kind: 'audioinput',
            label: 'USB-C External Broadcast Interface Audio Input Channel 02',
            groupId: 'g2',
          },
          {
            deviceId: 'mic-3',
            kind: 'audioinput',
            label: 'Bluetooth Hands-Free Headset Microphone Wideband 03',
            groupId: 'g3',
          },
          {
            deviceId: 'mic-4',
            kind: 'audioinput',
            label: 'Virtual Loopback Microphone Capture Device 04',
            groupId: 'g4',
          },
          {
            deviceId: 'mic-5',
            kind: 'audioinput',
            label: 'Conference Room Echo-Cancelling Tabletop Microphone 05',
            groupId: 'g5',
          },
          {
            deviceId: 'mic-6',
            kind: 'audioinput',
            label: 'Backup Portable USB Microphone 06',
            groupId: 'g6',
          },
          {
            deviceId: 'cam-1',
            kind: 'videoinput',
            label: 'Integrated Front Wide Camera (FaceTime HD)',
            groupId: 'g1',
          },
          {
            deviceId: 'spk-1',
            kind: 'audiooutput',
            label: 'Built-in Stereo Speakers (System Default)',
            groupId: 'g1',
          },
          {
            deviceId: 'spk-2',
            kind: 'audiooutput',
            label: 'Studio Reference Headphones Output',
            groupId: 'g2',
          },
        ].map((d) => ({ ...d, toJSON: () => d }));
        Object.defineProperty(navigator.mediaDevices, 'enumerateDevices', {
          configurable: true,
          writable: true,
          value: async () => fakeDevices,
        });
      });

      await establishChat(alice.page, bob.page, 'AliceMini', 'BobMini');
      await alice.page.getByTestId('call-video-btn').click();
      await expect(bob.page.getByTestId('incoming-call-card')).toBeVisible();
      await bob.page.getByTestId('call-accept-video-btn').click();
      await expect(alice.page.getByTestId('call-overlay')).toBeVisible();
      await expect(alice.page.getByTestId('call-timer')).toHaveText(/^\d+:\d{2}$/);

      // M3 + diff P3-1: Shrink stage preview to minimum width step and verify compact chrome hides
      // text label AND shrinks Hide button dimensions to <= 20px.
      const stagePip0 = alice.page.getByTestId('call-preview-0');
      const swapHit0 = alice.page.getByTestId('call-preview-swap-hit-0');
      await expect(stagePip0).toBeVisible();
      await swapHit0.focus();
      for (let i = 0; i < 6; i += 1) {
        await alice.page.keyboard.press('Shift+ArrowLeft');
      }
      await expect(stagePip0).toHaveAttribute('data-pip-w', '0');
      const compactPipMetrics = await alice.page.evaluate(() => {
        const pip = document.querySelector('[data-testid="call-preview-0"]') as HTMLElement | null;
        const labelSpan = pip?.querySelector('.call-local-pip-tag span') as HTMLElement | null;
        const hideBtn = pip?.querySelector('.call-pip-btn') as HTMLElement | null;
        if (!pip) return null;
        const r = pip.getBoundingClientRect();
        return {
          width: r.width,
          labelHidden: !labelSpan || getComputedStyle(labelSpan).display === 'none',
          hideBtnWidth: hideBtn ? hideBtn.getBoundingClientRect().width : 0,
        };
      });
      expect(compactPipMetrics).not.toBeNull();
      expect(compactPipMetrics!.labelHidden, 'M3: compact preview hides overlapping source text').toBe(
        true,
      );
      expect(compactPipMetrics!.hideBtnWidth, 'P3: compact preview shrinks Hide button <= 20px').toBeLessThanOrEqual(
        20.5,
      );

      // M4 + diff P2-8: Open Devices panel, wait for initial heading focus, navigate long scrollable
      // microphone menu via End, poll until rAF scrolls `mic-6` into BOTH menu and panel viewports,
      // and confirm Escape restores focus cleanly.
      const devicesBtn = alice.page.getByTestId('call-devices-btn');
      await devicesBtn.click();
      await expect(alice.page.locator('.call-devices-panel strong')).toBeFocused();
      const micTrigger = alice.page.getByTestId('call-select-mic');
      await expect(micTrigger).toBeVisible();
      await micTrigger.focus();
      await alice.page.keyboard.press('ArrowDown');
      const micMenu = alice.page.getByTestId('call-select-mic-menu');
      await expect(micMenu).toBeVisible();
      await alice.page.keyboard.press('End');
      await expect
        .poll(async () =>
          alice.page.evaluate(() => {
            const trigger = document.querySelector('[data-testid="call-select-mic"]');
            const menu = document.querySelector('[data-testid="call-select-mic-menu"]');
            const panel = document.querySelector('.call-devices-panel');
            const activeId = trigger?.getAttribute('aria-activedescendant');
            const activeOpt = activeId ? document.getElementById(activeId) : null;
            if (!menu || !panel || !activeOpt) return null;
            const mr = menu.getBoundingClientRect();
            const pr = panel.getBoundingClientRect();
            const or = activeOpt.getBoundingClientRect();
            return {
              deviceId: activeOpt.getAttribute('data-device-id'),
              optHeight: or.height,
              visibleInMenu: or.top >= mr.top - 2 && or.bottom <= mr.bottom + 2,
              visibleInPanel: or.top >= pr.top - 2 && or.bottom <= pr.bottom + 2,
            };
          }),
        )
        .toEqual(
          expect.objectContaining({
            deviceId: 'mic-6',
            visibleInMenu: true,
            visibleInPanel: true,
          }),
        );
      const optHeight = await alice.page.evaluate(() => {
        const activeId = document
          .querySelector('[data-testid="call-select-mic"]')
          ?.getAttribute('aria-activedescendant');
        return activeId ? document.getElementById(activeId)?.getBoundingClientRect().height ?? 0 : 0;
      });
      expect(optHeight, 'M4: flex: none prevents option row compression').toBeGreaterThanOrEqual(36);
      await alice.page.keyboard.press('Escape');
      await expect(micMenu).toHaveCount(0);
      await expect(micTrigger).toBeFocused();
      await alice.page.keyboard.press('Escape');
      await expect(devicesBtn).toBeFocused();

      // M8: Hold getDisplayMedia, start screen share, minimize while starting, Stop sharing from
      // minimized bar, release delayed stream, verify tracks are stopped and sharing stays inactive!
      await alice.page.evaluate(() => {
        const c = (
          window as unknown as {
            __e2eDisplayMediaControl?: { holdNext: boolean };
          }
        ).__e2eDisplayMediaControl;
        if (c) c.holdNext = true;
      });
      await alice.page.getByTestId('call-screen-share-btn').click();
      await expect
        .poll(async () =>
          alice.page.evaluate(
            () =>
              (
                window as unknown as {
                  __e2eDisplayMediaControl?: { pendingCalls: number };
                }
              ).__e2eDisplayMediaControl?.pendingCalls ?? 0,
          ),
        )
        .toBeGreaterThanOrEqual(1);

      await alice.page.getByTestId('call-minimize-btn').click();
      const miniBar = alice.page.getByTestId('call-minimized-bar');
      await expect(miniBar).toBeVisible();
      const miniStopShare = alice.page.getByTestId('call-mini-stop-share-btn');
      await expect(miniStopShare).toBeVisible();
      await miniStopShare.click();

      // Release the delayed getDisplayMedia stream and verify every track is immediately stopped!
      await alice.page.evaluate(() => {
        const c = (
          window as unknown as {
            __e2eDisplayMediaControl?: { release?: () => void };
          }
        ).__e2eDisplayMediaControl;
        c?.release?.();
      });
      await expect
        .poll(async () =>
          alice.page.evaluate(() => {
            const c = (
              window as unknown as {
                __e2eDisplayMediaControl?: { lastIssuedTracks: MediaStreamTrack[] };
              }
            ).__e2eDisplayMediaControl;
            return Boolean(
              c &&
                c.lastIssuedTracks.length > 0 &&
                c.lastIssuedTracks.every((t) => t.readyState === 'ended'),
            );
          }),
        )
        .toBe(true);
      await expect(miniStopShare).toHaveCount(0);

      // M8: Toggle mute from minimized bar and verify state persists on overlay & peer.
      const miniMuteBtn = alice.page.getByTestId('call-mini-mute-btn');
      await miniMuteBtn.click();
      await expect(miniMuteBtn).toHaveAttribute('aria-pressed', 'true');
      await expect(bob.page.getByTestId('call-remote-muted')).toBeVisible();

      // M2 + diff P2-14: Fill a multiline draft in composer, push minimized PiP to (0,0) and
      // (50,50) extremes, verify data attributes reach both extremes, AND assert the actual PiP
      // rect stays strictly below `.pane-head.bottom` and strictly above `.composer.top`!
      const composer = alice.page.locator('.composer textarea');
      await composer.fill('Line 1\nLine 2\nLine 3\nLine 4\nLine 5');
      const miniPip = alice.page.getByTestId('call-mini-pip');
      await expect(miniPip).toBeVisible();
      const miniExpandPipBtn = miniPip.locator('.call-mini-pip-expand');
      await miniExpandPipBtn.focus();
      for (let i = 0; i < 30; i += 1) {
        await alice.page.keyboard.press('ArrowUp');
        await alice.page.keyboard.press('ArrowLeft');
      }
      await expect(miniPip).toHaveAttribute('data-pip-x', '0');
      await expect(miniPip).toHaveAttribute('data-pip-y', '0');
      await expect
        .poll(async () =>
          alice.page.evaluate(() => {
            const pip = document.querySelector('[data-testid="call-mini-pip"]')?.getBoundingClientRect();
            const head = document.querySelector('.pane-head')?.getBoundingClientRect();
            const bar = document.querySelector('[data-testid="call-minimized-bar"]')?.getBoundingClientRect();
            if (!pip || !bar) return false;
            const upperBottom = Math.max(bar.bottom, head?.bottom ?? 0);
            return pip.top >= upperBottom - 1;
          }),
        )
        .toBe(true);
      const topControlsReachable = await alice.page.evaluate(() => {
        const ids = ['call-mini-mute-btn', 'call-expand-btn', 'call-mini-hangup-btn'];
        return ids.every((id) => {
          const btn = document.querySelector(`[data-testid="${id}"]`) as HTMLElement | null;
          if (!btn) return false;
          const r = btn.getBoundingClientRect();
          const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
          return Boolean(hit && (hit === btn || btn.contains(hit)));
        });
      });
      expect(topControlsReachable, 'M2: top minimized call controls must stay unobstructed by mini-PiP').toBe(
        true,
      );

      for (let i = 0; i < 30; i += 1) {
        await alice.page.keyboard.press('ArrowDown');
        await alice.page.keyboard.press('ArrowRight');
      }
      await expect(miniPip).toHaveAttribute('data-pip-x', '50');
      await expect(miniPip).toHaveAttribute('data-pip-y', '50');
      await expect
        .poll(async () =>
          alice.page.evaluate(() => {
            const pip = document.querySelector('[data-testid="call-mini-pip"]')?.getBoundingClientRect();
            const comp = document.querySelector('.composer')?.getBoundingClientRect();
            return Boolean(pip && comp && pip.bottom <= comp.top + 1);
          }),
        )
        .toBe(true);

      // Hang up directly from the minimized call bar (`M8`).
      await alice.page.getByTestId('call-mini-hangup-btn').click();
      await expect(miniBar).toHaveCount(0);
      await expect(bob.page.getByTestId('call-overlay')).toHaveCount(0);

      const domCsp = [
        ...(await collectDomCspViolations(alice.page, 'alice-mini')),
        ...(await collectDomCspViolations(bob.page, 'bob-mini')),
      ];
      expect(pageErrors, 'zero pageerror events').toEqual([]);
      expect([...cspErrors, ...domCsp], 'zero CSP violation errors').toEqual([]);
    } finally {
      await alice.ctx.close();
      await bob.ctx.close();
    }
  });
});
