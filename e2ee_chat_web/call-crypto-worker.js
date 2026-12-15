// Dedicated WebRTC Encoded Transform Worker for end-to-end encrypted audio & video frames.
//
// Security properties:
// - Strict fail-closed: drops ALL outgoing and incoming frames until directional AES-256-GCM
//   keys (derived from the session's pure-PQC ML-KEM-1024 + HKDF-SHA512 call key agreement)
//   are installed via `{ type: "setKeys", ... }`.
// - Non-extractable WebCrypto `CryptoKey`s; transferred key `Uint8Array` buffers are zeroed
//   immediately after `crypto.subtle.importKey`.
// - Unique 96-bit IV per (epoch, stream_tag, counter): `base_iv XOR (stream_tag || epoch || counter)`
//   where `stream_tag` is 1 for audio and 2 for video, preventing IV reuse across media tracks.
// - Codec payload header preservation: keeps minimal packetizer headers at byte 0 and
//   authenticates both the 12-byte trailer and unencrypted prefix bytes in AES-256-GCM AAD.
// - Per-(epoch, stream_tag) 64-frame sliding replay window committed only after tag verification.
// - Multi-epoch receive ring retaining current + previous 2 epochs for seamless mid-call rekeying.
//
// Frame wire layout:
//   [ unencrypted_prefix (prefix_len B) ]
//   [ AES-256-GCM ciphertext + 16 B authentication tag ]
//   [ trailer (12 B):
//       epoch (u32 BE) | counter (u32 BE) | prefix_len (u16 BE) | stream_tag (u8) | magic (0x52) ]
//
// AAD layout:
//   [ trailer (12 B) || unencrypted_prefix (prefix_len B) ]

'use strict';

const VERSION_MAGIC = 0x52;
const TRAILER_LEN = 12;
const GCM_TAG_LEN = 16;
const MIN_ENCRYPTED_LEN = TRAILER_LEN + GCM_TAG_LEN;
const STREAM_AUDIO = 1;
const STREAM_VIDEO = 2;
const MAX_RECV_EPOCHS = 3;
const MAX_COUNTER = 0xffffffff;
const MAX_ANNEXB_PREFIX = 512;
const REPLAY_WINDOW = 64;
const REPLAY_MASK = (1n << BigInt(REPLAY_WINDOW)) - 1n;

/** Incremented by `clearKeys` so an in-flight `importKey` or `encrypt` can never use cleared keys. */
let clearGeneration = 0;

/** Highest installed key epoch in the current call (`-1` when no keys are installed). */
let highestEpoch = -1;

/** Serializes `setKeys` calls so concurrent `importKey` awaits cannot race. */
let setKeysQueue = Promise.resolve();

/**
 * Active outbound encryption state for the latest installed epoch.
 * @type {null | {
 *   epoch: number,
 *   key: CryptoKey,
 *   baseIv: Uint8Array,
 *   counters: Record<number, number>,
 * }}
 */
let sendState = null;

/**
 * Retained inbound decryption epochs (current + previous 2 epochs).
 * @type {Map<number, {
 *   epoch: number,
 *   key: CryptoKey,
 *   baseIv: Uint8Array,
 *   replay: Map<number, { initialized: boolean, highest: number, bitmap: bigint }>,
 * }>}
 */
const recvEpochs = new Map();

const stats = {
  encrypted: 0,
  decrypted: 0,
  dropped: 0,
};

function zeroBytes(bytes) {
  if (bytes instanceof Uint8Array) {
    bytes.fill(0);
  }
}

function toUint8Array(value) {
  if (value instanceof Uint8Array) {
    return value;
  }
  if (value instanceof ArrayBuffer) {
    return new Uint8Array(value);
  }
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  return null;
}

function streamTagForKind(mediaKind) {
  if (mediaKind === 'audio') {
    return STREAM_AUDIO;
  }
  if (mediaKind === 'video') {
    return STREAM_VIDEO;
  }
  return 0;
}

/**
 * Derive a unique 12-byte AES-GCM IV by XORing the 12-byte epoch base IV with
 * `[stream_tag (u32 BE) | epoch (u32 BE) | counter (u32 BE)]`.
 */
function deriveFrameIv(baseIv, streamTag, epoch, counter) {
  const iv = new Uint8Array(12);
  const mask = new Uint8Array(12);
  const view = new DataView(mask.buffer);
  view.setUint32(0, streamTag >>> 0, false);
  view.setUint32(4, epoch >>> 0, false);
  view.setUint32(8, counter >>> 0, false);
  for (let i = 0; i < 12; i += 1) {
    iv[i] = baseIv[i] ^ mask[i];
  }
  return iv;
}

function writeTrailer(dest, offset, epoch, counter, prefixLen, streamTag) {
  const view = new DataView(dest.buffer, dest.byteOffset + offset, TRAILER_LEN);
  view.setUint32(0, epoch >>> 0, false);
  view.setUint32(4, counter >>> 0, false);
  view.setUint16(8, prefixLen & 0xffff, false);
  dest[offset + 10] = streamTag & 0xff;
  dest[offset + 11] = VERSION_MAGIC;
}

function readTrailer(bytes) {
  const offset = bytes.byteLength - TRAILER_LEN;
  const view = new DataView(bytes.buffer, bytes.byteOffset + offset, TRAILER_LEN);
  return {
    epoch: view.getUint32(0, false),
    counter: view.getUint32(4, false),
    prefixLen: view.getUint16(8, false),
    streamTag: bytes[offset + 10],
    magic: bytes[offset + 11],
  };
}

function buildAad(trailerSlice, prefixSlice) {
  const aad = new Uint8Array(TRAILER_LEN + prefixSlice.byteLength);
  aad.set(trailerSlice, 0);
  if (prefixSlice.byteLength > 0) {
    aad.set(prefixSlice, TRAILER_LEN);
  }
  return aad;
}

/**
 * Return the leading Annex-B start code length (`4` for `00 00 00 01`, `3` for `00 00 01`), or `0`
 * if `bytes` does not start with an Annex-B start code.
 */
function leadingAnnexBStartLen(bytes) {
  const n = bytes.byteLength;
  if (n >= 4 && bytes[0] === 0 && bytes[1] === 0 && bytes[2] === 0 && bytes[3] === 1) {
    return 4;
  }
  if (n >= 3 && bytes[0] === 0 && bytes[1] === 0 && bytes[2] === 1) {
    return 3;
  }
  return 0;
}

/**
 * Find the next Annex-B start code (`00 00 01` or `00 00 00 01`) at or after `from`, stopping at
 * `limit` bytes. Returns `{ pos, len }` or `null`.
 */
function findAnnexBStartCode(bytes, from, limit = bytes.byteLength) {
  const n = Math.min(bytes.byteLength, limit);
  for (let i = from; i + 2 < n; i += 1) {
    if (bytes[i] === 0 && bytes[i + 1] === 0) {
      if (bytes[i + 2] === 1) {
        return { pos: i, len: 3 };
      }
      if (i + 3 < n && bytes[i + 2] === 0 && bytes[i + 3] === 1) {
        return { pos: i, len: 4 };
      }
    }
  }
  return null;
}

/**
 * Compute unencrypted prefix length for an H.264 Annex-B video frame.
 * Passes leading non-VCL parameter/delimiter NAL units (SPS=7, PPS=8, AUD=9) plus the start code
 * and 1-byte NAL header of the following NAL unit into AAD, bounded strictly by
 * `MAX_ANNEXB_PREFIX`, while keeping SEI (6) and slice payloads encrypted. Falls back to preserving
 * only the first start code + 1-byte NAL header on invalid headers, trailing EOF start codes,
 * missing VCL slices, or prefixes exceeding `MAX_ANNEXB_PREFIX`.
 */
function computeAnnexBPrefixLen(bytes) {
  const n = bytes.byteLength;
  const firstStartLen = leadingAnnexBStartLen(bytes);
  if (firstStartLen === 0) {
    return 0;
  }

  let offset = 0;
  let startLen = firstStartLen;
  const fallback = Math.min(firstStartLen + 1, n, MAX_ANNEXB_PREFIX, 0xffff);

  // Bounded scan over leading parameter NAL units so malformed streams cannot spin or leave
  // oversized prefixes unencrypted.
  for (let hops = 0; hops < 16; hops += 1) {
    const nalHeaderPos = offset + startLen;
    if (nalHeaderPos >= n || nalHeaderPos + 1 > MAX_ANNEXB_PREFIX) {
      return fallback;
    }
    const nalHeader = bytes[nalHeaderPos];
    // H.264 NAL unit header requires forbidden_zero_bit (MSB) === 0.
    if ((nalHeader & 0x80) !== 0) {
      return fallback;
    }
    const nalType = nalHeader & 0x1f;
    // Leading non-VCL parameter/delimiter units only: SPS (7), PPS (8), AUD (9).
    // SEI (6) is intentionally NOT skipped so arbitrary SEI metadata stays encrypted.
    if (nalType === 7 || nalType === 8 || nalType === 9) {
      const next = findAnnexBStartCode(bytes, nalHeaderPos + 1, MAX_ANNEXB_PREFIX);
      if (!next) {
        // Standalone parameter-set frame or parameter prefix exceeding MAX_ANNEXB_PREFIX.
        return fallback;
      }
      offset = next.pos;
      startLen = next.len;
      continue;
    }
    return Math.min(nalHeaderPos + 1, n, MAX_ANNEXB_PREFIX, 0xffff);
  }

  return fallback;
}

/**
 * Determine how many leading bytes of an encoded media frame stay unencrypted (and authenticated
 * in AAD) so browser RTP packetizers/depacketizers can frame the payload cleanly.
 */
function computePrefixLen(bytes, frameType, mediaKind, codecMime) {
  const n = bytes.byteLength;
  if (n === 0 || mediaKind === 'audio') {
    return 0;
  }

  const mime = typeof codecMime === 'string' ? codecMime.toLowerCase() : '';

  // Check explicit non-Annex-B codec MIME types before Annex-B start-code sniffing so VP8/VP9/AV1
  // frames beginning with `00 00 01` are never misparsed as H.264 NAL streams.
  if (mime.includes('vp9') || mime.includes('av1') || mime.includes('av01')) {
    return Math.min(1, n);
  }

  if (mime.includes('vp8')) {
    const isKey = frameType === 'key' || (bytes[0] & 1) === 0;
    return Math.min(isKey ? 10 : 3, n);
  }

  // H.264 / Annex-B start code (`00 00 00 01` or `00 00 01`). When `mime` is omitted, also require
  // a valid H.264 `forbidden_zero_bit === 0` on the leading NAL header before treating the frame as
  // Annex-B (e.g., VP8 keyframes starting with `00 00 01 9d 01 2a` have MSB = 1 at byte 3).
  const annexBStartLen = leadingAnnexBStartLen(bytes);
  if (annexBStartLen > 0) {
    if (mime !== '' || (annexBStartLen < n && (bytes[annexBStartLen] & 0x80) === 0)) {
      return computeAnnexBPrefixLen(bytes);
    }
  }

  // VP8 default when mimeType is omitted: 10 bytes for keyframe, 3 bytes for delta frame.
  if (mime === '') {
    const isKey = frameType === 'key' || (bytes[0] & 1) === 0;
    return Math.min(isKey ? 10 : 3, n);
  }

  // Fallback for any other video codec: preserve minimal 1-byte header.
  return Math.min(1, n);
}

function getReplayWindow(epochEntry, streamTag) {
  let win = epochEntry.replay.get(streamTag);
  if (!win) {
    win = { initialized: false, highest: 0, bitmap: 0n };
    epochEntry.replay.set(streamTag, win);
  }
  return win;
}

function replayAllows(win, counter) {
  if (!win.initialized) {
    return true;
  }
  if (counter > win.highest) {
    return true;
  }
  const diff = win.highest - counter;
  if (diff >= REPLAY_WINDOW) {
    return false;
  }
  return (win.bitmap & (1n << BigInt(diff))) === 0n;
}

function replayCommit(win, counter) {
  if (!win.initialized) {
    win.initialized = true;
    win.highest = counter;
    win.bitmap = 1n;
    return;
  }
  if (counter > win.highest) {
    const shift = counter - win.highest;
    if (shift >= REPLAY_WINDOW) {
      win.bitmap = 1n;
    } else {
      win.bitmap = ((win.bitmap << BigInt(shift)) | 1n) & REPLAY_MASK;
    }
    win.highest = counter;
    return;
  }
  const diff = win.highest - counter;
  if (diff < REPLAY_WINDOW) {
    win.bitmap |= 1n << BigInt(diff);
  }
}

function frameCodecMime(frame) {
  if (!frame) {
    return '';
  }
  if (typeof frame.mimeType === 'string') {
    return frame.mimeType;
  }
  if (typeof frame.getMetadata === 'function') {
    try {
      const meta = frame.getMetadata();
      if (meta && typeof meta.mimeType === 'string') {
        return meta.mimeType;
      }
    } catch {
      // Metadata lookup is best-effort.
    }
  }
  return '';
}

async function encryptFrame(frame, mediaKind, controller) {
  const clearGen = clearGeneration;
  const streamTag = streamTagForKind(mediaKind);
  const state = sendState;
  if (!state || streamTag === 0 || !frame || !(frame.data instanceof ArrayBuffer)) {
    stats.dropped += 1;
    return;
  }

  const counter = state.counters[streamTag] ?? 1;
  if (counter > MAX_COUNTER) {
    stats.dropped += 1;
    return;
  }
  state.counters[streamTag] = counter + 1;

  const input = new Uint8Array(frame.data);
  const prefixLen = computePrefixLen(input, frame.type, mediaKind, frameCodecMime(frame));
  const prefix = input.subarray(0, prefixLen);
  const plaintext = input.subarray(prefixLen);

  const trailer = new Uint8Array(TRAILER_LEN);
  writeTrailer(trailer, 0, state.epoch, counter, prefixLen, streamTag);
  const aad = buildAad(trailer, prefix);
  const iv = deriveFrameIv(state.baseIv, streamTag, state.epoch, counter);

  try {
    const ciphertextBuf = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
      state.key,
      plaintext,
    );
    // Drop in-flight encrypted frames if keys were cleared while SubtleCrypto awaited.
    if (clearGen !== clearGeneration) {
      stats.dropped += 1;
      return;
    }
    const ciphertext = new Uint8Array(ciphertextBuf);
    const output = new Uint8Array(prefixLen + ciphertext.byteLength + TRAILER_LEN);
    if (prefixLen > 0) {
      output.set(prefix, 0);
    }
    output.set(ciphertext, prefixLen);
    output.set(trailer, prefixLen + ciphertext.byteLength);
    frame.data = output.buffer;
    stats.encrypted += 1;
    controller.enqueue(frame);
  } catch {
    stats.dropped += 1;
  }
}

async function decryptFrame(frame, mediaKind, controller) {
  const expectedTag = streamTagForKind(mediaKind);
  if (
    expectedTag === 0 ||
    recvEpochs.size === 0 ||
    !frame ||
    !(frame.data instanceof ArrayBuffer)
  ) {
    stats.dropped += 1;
    return;
  }

  const input = new Uint8Array(frame.data);
  if (input.byteLength < MIN_ENCRYPTED_LEN) {
    stats.dropped += 1;
    return;
  }

  const trailer = readTrailer(input);
  if (trailer.magic !== VERSION_MAGIC || trailer.streamTag !== expectedTag) {
    stats.dropped += 1;
    return;
  }

  const maxPrefix = input.byteLength - MIN_ENCRYPTED_LEN;
  if (trailer.prefixLen > maxPrefix) {
    stats.dropped += 1;
    return;
  }

  const epochEntry = recvEpochs.get(trailer.epoch);
  if (!epochEntry) {
    stats.dropped += 1;
    return;
  }

  const replayWin = getReplayWindow(epochEntry, expectedTag);
  if (!replayAllows(replayWin, trailer.counter)) {
    stats.dropped += 1;
    return;
  }

  const prefix = input.subarray(0, trailer.prefixLen);
  const ciphertext = input.subarray(trailer.prefixLen, input.byteLength - TRAILER_LEN);
  const trailerSlice = input.subarray(input.byteLength - TRAILER_LEN);
  const aad = buildAad(trailerSlice, prefix);
  const iv = deriveFrameIv(epochEntry.baseIv, expectedTag, trailer.epoch, trailer.counter);

  try {
    const plaintextBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
      epochEntry.key,
      ciphertext,
    );

    // Re-verify epoch retention and replay window before committing, in case keys rotated or
    // cleared while SubtleCrypto awaited.
    if (recvEpochs.get(trailer.epoch) !== epochEntry || !replayAllows(replayWin, trailer.counter)) {
      stats.dropped += 1;
      return;
    }
    replayCommit(replayWin, trailer.counter);

    const plaintext = new Uint8Array(plaintextBuf);
    const output = new Uint8Array(trailer.prefixLen + plaintext.byteLength);
    if (trailer.prefixLen > 0) {
      output.set(prefix, 0);
    }
    if (plaintext.byteLength > 0) {
      output.set(plaintext, trailer.prefixLen);
    }
    frame.data = output.buffer;
    stats.decrypted += 1;
    controller.enqueue(frame);
  } catch {
    stats.dropped += 1;
  }
}

function createFrameTransform(operation, mediaKind) {
  if (operation === 'encrypt') {
    return new TransformStream({
      transform(frame, controller) {
        return encryptFrame(frame, mediaKind, controller);
      },
    });
  }
  if (operation === 'decrypt') {
    return new TransformStream({
      transform(frame, controller) {
        return decryptFrame(frame, mediaKind, controller);
      },
    });
  }
  // Fail closed on unknown operation.
  return new TransformStream({
    transform() {
      stats.dropped += 1;
    },
  });
}

function attachTransformPipe(readable, writable, operation, mediaKind) {
  if (!readable || !writable) {
    return;
  }
  const transform = createFrameTransform(operation, mediaKind);
  readable
    .pipeThrough(transform)
    .pipeTo(writable)
    .catch(() => {
      // Stream closed during hangup or track replacement.
    });
}

function pruneRecvEpochs() {
  if (recvEpochs.size <= MAX_RECV_EPOCHS) {
    return;
  }
  const sorted = Array.from(recvEpochs.keys()).sort((a, b) => b - a);
  const stale = sorted.slice(MAX_RECV_EPOCHS);
  for (const oldEpoch of stale) {
    const entry = recvEpochs.get(oldEpoch);
    if (entry) {
      zeroBytes(entry.baseIv);
    }
    recvEpochs.delete(oldEpoch);
  }
}

async function handleSetKeys(msg, clearGen) {
  const epoch = msg.epoch;
  const sendKeyBytes = toUint8Array(msg.sendKey);
  const sendIvBytes = toUint8Array(msg.sendIv);
  const recvKeyBytes = toUint8Array(msg.recvKey);
  const recvIvBytes = toUint8Array(msg.recvIv);
  let sendIvCopy = null;
  let recvIvCopy = null;

  try {
    if (clearGen !== clearGeneration) {
      self.postMessage({
        type: 'keysError',
        requestId: msg.requestId ?? null,
        error: 'keys cleared during installation',
      });
      return;
    }

    if (
      !Number.isInteger(epoch) ||
      epoch < 0 ||
      epoch > MAX_COUNTER ||
      !sendKeyBytes ||
      sendKeyBytes.byteLength !== 32 ||
      !sendIvBytes ||
      sendIvBytes.byteLength !== 12 ||
      !recvKeyBytes ||
      recvKeyBytes.byteLength !== 32 ||
      !recvIvBytes ||
      recvIvBytes.byteLength !== 12
    ) {
      self.postMessage({
        type: 'keysError',
        requestId: msg.requestId ?? null,
        error: 'invalid key material parameters',
      });
      return;
    }

    // Strictly monotonic epoch progression prevents AES-256-GCM nonce reuse and replay-window
    // resets on duplicate or stale `setKeys` invocations.
    if (epoch <= highestEpoch || recvEpochs.has(epoch)) {
      self.postMessage({
        type: 'keysError',
        requestId: msg.requestId ?? null,
        error: `duplicate or stale key epoch ${epoch} (highest ${highestEpoch})`,
      });
      return;
    }

    sendIvCopy = new Uint8Array(12);
    sendIvCopy.set(sendIvBytes);
    recvIvCopy = new Uint8Array(12);
    recvIvCopy.set(recvIvBytes);
    zeroBytes(sendIvBytes);
    zeroBytes(recvIvBytes);

    const [sendCryptoKey, recvCryptoKey] = await Promise.all([
      crypto.subtle.importKey('raw', sendKeyBytes, { name: 'AES-GCM' }, false, ['encrypt']),
      crypto.subtle.importKey('raw', recvKeyBytes, { name: 'AES-GCM' }, false, ['decrypt']),
    ]);

    if (clearGen !== clearGeneration) {
      self.postMessage({
        type: 'keysError',
        requestId: msg.requestId ?? null,
        error: 'keys cleared during installation',
      });
      return;
    }

    if (epoch <= highestEpoch || recvEpochs.has(epoch)) {
      self.postMessage({
        type: 'keysError',
        requestId: msg.requestId ?? null,
        error: `duplicate or stale key epoch ${epoch} (highest ${highestEpoch})`,
      });
      return;
    }

    if (sendState) {
      zeroBytes(sendState.baseIv);
    }
    const installedSendIv = sendIvCopy;
    const installedRecvIv = recvIvCopy;
    sendIvCopy = null;
    recvIvCopy = null;

    highestEpoch = epoch;
    sendState = {
      epoch,
      key: sendCryptoKey,
      baseIv: installedSendIv,
      counters: {
        [STREAM_AUDIO]: 1,
        [STREAM_VIDEO]: 1,
      },
    };

    recvEpochs.set(epoch, {
      epoch,
      key: recvCryptoKey,
      baseIv: installedRecvIv,
      replay: new Map(),
    });
    pruneRecvEpochs();

    self.postMessage({
      type: 'keysInstalled',
      requestId: msg.requestId ?? null,
      epoch,
    });
  } catch (err) {
    self.postMessage({
      type: 'keysError',
      requestId: msg.requestId ?? null,
      error: err instanceof Error ? err.message : String(err),
    });
  } finally {
    zeroBytes(sendKeyBytes);
    zeroBytes(recvKeyBytes);
    zeroBytes(sendIvBytes);
    zeroBytes(recvIvBytes);
    zeroBytes(sendIvCopy);
    zeroBytes(recvIvCopy);
  }
}

function enqueueSetKeys(msg) {
  const clearGen = clearGeneration;
  setKeysQueue = setKeysQueue
    .then(() => handleSetKeys(msg, clearGen))
    .catch(() => {
      // Errors are handled and reported inside `handleSetKeys`.
    });
}

function handleClearKeys(msg) {
  clearGeneration += 1;
  highestEpoch = -1;
  if (sendState) {
    zeroBytes(sendState.baseIv);
    sendState = null;
  }
  for (const entry of recvEpochs.values()) {
    zeroBytes(entry.baseIv);
  }
  recvEpochs.clear();
  self.postMessage({
    type: 'keysCleared',
    requestId: msg?.requestId ?? null,
  });
}

// Register `onrtctransform` synchronously at top-level so `RTCRtpScriptTransform` events can
// never race worker initialization.
self.onrtctransform = (event) => {
  const transformer = event?.transformer;
  const options = transformer?.options ?? {};
  attachTransformPipe(
    transformer?.readable,
    transformer?.writable,
    options.operation,
    options.mediaKind,
  );
};

self.onmessage = (event) => {
  const msg = event?.data;
  if (!msg || typeof msg !== 'object') {
    return;
  }
  switch (msg.type) {
    case 'setKeys':
      enqueueSetKeys(msg);
      break;
    case 'clearKeys':
      handleClearKeys(msg);
      break;
    case 'legacyTransform':
      attachTransformPipe(msg.readable, msg.writable, msg.operation, msg.mediaKind);
      break;
    case 'getStats':
      self.postMessage({
        type: 'stats',
        requestId: msg.requestId ?? null,
        encrypted: stats.encrypted,
        decrypted: stats.decrypted,
        dropped: stats.dropped,
        activeSendEpoch: sendState ? sendState.epoch : null,
        recvEpochs: Array.from(recvEpochs.keys()).sort((a, b) => a - b),
      });
      break;
    default:
      break;
  }
};
