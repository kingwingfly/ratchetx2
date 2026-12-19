// Dedicated WebRTC Encoded Transform Worker for end-to-end encrypted audio & video frames.
//
// Security properties:
// - Strict fail-closed: drops ALL outgoing and incoming frames until directional AES-256-GCM
//   keys (derived from the session's pure-PQC ML-KEM-1024 + HKDF-SHA512 call key agreement)
//   are installed via `{ type: "setKeys", ... }`.
// - Non-extractable WebCrypto `CryptoKey`s; transferred key `Uint8Array` buffers are zeroed
//   immediately after `crypto.subtle.importKey`.
// - Unique 96-bit IV per (epoch, stream_tag, counter): `base_iv XOR (stream_tag || epoch || counter)`
//   where `stream_tag` is 1 for audio, 2 for video, and 3 for screen, preventing IV reuse across media tracks.
// - Codec payload header preservation: keeps minimal packetizer headers at byte 0 and
//   authenticates both the 12-byte trailer and unencrypted prefix bytes in AES-256-GCM AAD.
// - Per-(epoch, stream_tag) 64-frame sliding replay window committed only after tag verification.
// - Multi-epoch receive ring retaining current + previous 2 epochs for seamless mid-call rekeying.
//
// Frame wire layouts:
//
// 1. Standard non-Annex-B frames (Opus, VP8, VP9, AV1 — magic `0x52`):
//   [ unencrypted_prefix (prefix_len B) ]
//   [ AES-256-GCM ciphertext + 16 B authentication tag ]
//   [ trailer (12 B):
//       epoch (u32 BE) | counter (u32 BE) | prefix_len (u16 BE) | stream_tag (u8) | magic (0x52) ]
//   AAD: [ trailer (12 B) || unencrypted_prefix (prefix_len B) ]
//
// 2. H.264 Annex-B video frames (magic `0x53`, RBSP emulation-prevention stuffed):
//   [ unencrypted_prefix (prefix_len B) ]
//   [ RBSP-stuffed( AES-256-GCM ciphertext + 16 B tag || epoch (u32 BE) | counter (u32 BE) ) ]
//   [ footer (4 B, all bytes >= 0x80 or 0x53 — never contains 0x00):
//       0x80 | ((prefix_len >> 7) & 0x7f) | 0x80 | (prefix_len & 0x7f) |
//       0x80 | (stream_tag & 0x7f)        | magic (0x53) ]
//   AAD: [ epoch (u32 BE) | counter (u32 BE) | footer (4 B) || unencrypted_prefix (prefix_len B) ]

'use strict';

const VERSION_MAGIC = 0x52;
const VERSION_MAGIC_ANNEXB = 0x53;
const TRAILER_LEN = 12;
const ANNEXB_META_LEN = 8;
const ANNEXB_FOOTER_LEN = 4;
const GCM_TAG_LEN = 16;
const MIN_ENCRYPTED_LEN = TRAILER_LEN + GCM_TAG_LEN;
const MIN_ANNEXB_ENCRYPTED_LEN = GCM_TAG_LEN + ANNEXB_META_LEN + ANNEXB_FOOTER_LEN;
const STREAM_AUDIO = 1;
const STREAM_VIDEO = 2;
const STREAM_SCREEN = 3;
const MAX_RECV_EPOCHS = 3;
const MAX_COUNTER = 0xffffffff;
const MAX_ANNEXB_PREFIX = 2048;
const ANNEXB_VCL_SLICE_HEADER_BYTES = 2;
const MAX_ANNEXB_VCL_SLICE_HEADER_BYTES = 16;
const MAX_ANNEXB_SEI_NAL_BYTES = 256;
const MAX_ANNEXB_SEI_TOTAL_BYTES = 512;
const KEYFRAME_REQUEST_THROTTLE_MS = 1000;
const REPLAY_WINDOW = 64;
const REPLAY_MASK = (1n << BigInt(REPLAY_WINDOW)) - 1n;

/** Incremented by `clearKeys` so an in-flight `importKey` or `encrypt` can never use cleared keys. */
let clearGeneration = 0;

/**
 * Set when `clearKeys({ shutdown: true })` signals final call teardown so expected pipeline abort
 * errors during `pc.close()` stay silent while standalone `clearKeys()` + newer-epoch reinstall
 * keeps reporting real transform failures (`P2.2`).
 */
let workerShuttingDown = false;

/**
 * Highest installed key epoch across this worker's lifetime (`-1` before first install).
 * Never reset on `clearKeys()` so a reused worker can never reinstall an old epoch and repeat
 * AES-256-GCM nonces (`P2.2`, RFC 5116 §3.1).
 */
let highestEpoch = -1;

/** Serializes `setKeys` calls so concurrent `importKey` awaits cannot race. */
let setKeysQueue = Promise.resolve();

/**
 * Active outbound encryption state for the current send epoch.
 * @type {null | {
 *   epoch: number,
 *   key: CryptoKey,
 *   baseIv: Uint8Array,
 *   counters: Record<number, number>,
 * }}
 */
let sendState = null;

/**
 * Deferred outbound encryption state staged via `setKeys({ deferSendActivation: true })` so a
 * Responder can keep sending on the previous epoch until the first authenticated inbound frame of
 * the new epoch arrives (or until explicitly activated via `{ type: "activateSendEpoch", epoch }`).
 * @type {null | {
 *   epoch: number,
 *   key: CryptoKey,
 *   baseIv: Uint8Array,
 *   counters: Record<number, number>,
 * }}
 */
let stagedSendState = null;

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

/**
 * Negotiated codec MIME hints keyed by `"<operation>:<mediaKind>"` or `"<mediaKind>"`, used when
 * `frame.getMetadata?.()?.mimeType` is absent (Firefox and some Safari builds).
 * @type {Map<string, string>}
 */
const codecHints = new Map();

/**
 * Negotiated RTP payload-type -> MIME mappings keyed by `"<operation>:<mediaKind>:<pt>"` or
 * `"<mediaKind>:<pt>"` so multi-codec video/screen streams resolve the exact active codec from
 * `frame.getMetadata?.()?.payloadType` even when `frame.mimeType` is absent (`P3.6`).
 * @type {Map<string, string>}
 */
const payloadTypeCodecs = new Map();

/**
 * Active inbound video/screen `RTCRtpScriptTransformer` instances for PLI keyframe requests on
 * `setKeys` and initial decrypt drops.
 * @type {Set<any>}
 */
const activeVideoReceivers = new Set();

/**
 * Per-receiver timestamp (ms) of the last `sendKeyFrameRequest()` invocation for drop-triggered
 * throttling, so a recent PLI on camera video never throttles a newly attached screen stream.
 * @type {WeakMap<any, number>}
 */
const lastKeyFrameRequestByReceiver = new WeakMap();

/**
 * Inbound video/screen receiver `RTCRtpScriptTransformer` instances still awaiting their first
 * cleanly decrypted frame (populated on receiver attach and `setKeys`, cleared per receiver once
 * a frame on that receiver decrypts cleanly).
 * @type {Set<any>}
 */
const receiversAwaitingKeyframe = new Set();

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

function isVideoKind(mediaKind) {
  return mediaKind === 'video' || mediaKind === 'screen';
}

function isVideoTag(tag) {
  return tag === STREAM_VIDEO || tag === STREAM_SCREEN;
}

function streamTagForKind(mediaKind) {
  if (mediaKind === 'audio') {
    return STREAM_AUDIO;
  }
  if (mediaKind === 'video') {
    return STREAM_VIDEO;
  }
  if (mediaKind === 'screen') {
    return STREAM_SCREEN;
  }
  return 0;
}

/**
 * Derive a unique 12-byte AES-GCM IV by XORing the 12-byte epoch base IV with
 * `[stream_tag (u32 BE) | epoch (u32 BE) | counter (u32 BE)]` in a single allocation.
 */
function deriveFrameIv(baseIv, streamTag, epoch, counter) {
  const iv = new Uint8Array(12);
  const s = streamTag >>> 0;
  const e = epoch >>> 0;
  const c = counter >>> 0;
  iv[0] = baseIv[0] ^ ((s >>> 24) & 0xff);
  iv[1] = baseIv[1] ^ ((s >>> 16) & 0xff);
  iv[2] = baseIv[2] ^ ((s >>> 8) & 0xff);
  iv[3] = baseIv[3] ^ (s & 0xff);
  iv[4] = baseIv[4] ^ ((e >>> 24) & 0xff);
  iv[5] = baseIv[5] ^ ((e >>> 16) & 0xff);
  iv[6] = baseIv[6] ^ ((e >>> 8) & 0xff);
  iv[7] = baseIv[7] ^ (e & 0xff);
  iv[8] = baseIv[8] ^ ((c >>> 24) & 0xff);
  iv[9] = baseIv[9] ^ ((c >>> 16) & 0xff);
  iv[10] = baseIv[10] ^ ((c >>> 8) & 0xff);
  iv[11] = baseIv[11] ^ (c & 0xff);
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

function writeAnnexBFooter(dest, offset, prefixLen, streamTag) {
  dest[offset] = 0x80 | ((prefixLen >> 7) & 0x7f);
  dest[offset + 1] = 0x80 | (prefixLen & 0x7f);
  dest[offset + 2] = 0x80 | (streamTag & 0x7f);
  dest[offset + 3] = VERSION_MAGIC_ANNEXB;
}

function readAnnexBFooter(bytes) {
  const offset = bytes.byteLength - ANNEXB_FOOTER_LEN;
  const b0 = bytes[offset];
  const b1 = bytes[offset + 1];
  const b2 = bytes[offset + 2];
  const b3 = bytes[offset + 3];
  if (
    (b0 & 0x80) === 0 ||
    (b1 & 0x80) === 0 ||
    (b2 & 0x80) === 0 ||
    b3 !== VERSION_MAGIC_ANNEXB
  ) {
    return null;
  }
  return {
    prefixLen: ((b0 & 0x7f) << 7) | (b1 & 0x7f),
    streamTag: b2 & 0x7f,
    magic: b3,
  };
}

function countTrailingZeros(bytes) {
  const n = bytes.byteLength;
  if (n >= 2 && bytes[n - 1] === 0 && bytes[n - 2] === 0) {
    return 2;
  }
  if (n >= 1 && bytes[n - 1] === 0) {
    return 1;
  }
  return 0;
}

/**
 * Compute how many extra RBSP emulation-prevention bytes (`0x03`) are required when concatenating
 * `partA` and `partB` after a prefix ending in `initZeros` zero bytes.
 */
function rbspStuffPairExtra(partA, partB, initZeros = 0) {
  let zeros = initZeros;
  let extra = 0;
  for (let i = 0; i < partA.byteLength; i += 1) {
    const b = partA[i];
    if (zeros === 2 && b <= 0x03) {
      extra += 1;
      zeros = 0;
    }
    zeros = b === 0 ? Math.min(zeros + 1, 2) : 0;
  }
  for (let i = 0; i < partB.byteLength; i += 1) {
    const b = partB[i];
    if (zeros === 2 && b <= 0x03) {
      extra += 1;
      zeros = 0;
    }
    zeros = b === 0 ? Math.min(zeros + 1, 2) : 0;
  }
  return extra;
}

/**
 * Write RBSP-stuffed `(partA || partB)` directly into `dest` starting at `offset`, avoiding
 * intermediate concatenated `rawBody` and `stuffedBody` allocations on every H.264 frame.
 */
function rbspStuffPairInto(dest, offset, partA, partB, initZeros = 0) {
  let zeros = initZeros;
  let w = offset;
  for (let i = 0; i < partA.byteLength; i += 1) {
    const b = partA[i];
    if (zeros === 2 && b <= 0x03) {
      dest[w] = 0x03;
      w += 1;
      zeros = 0;
    }
    dest[w] = b;
    w += 1;
    zeros = b === 0 ? Math.min(zeros + 1, 2) : 0;
  }
  for (let i = 0; i < partB.byteLength; i += 1) {
    const b = partB[i];
    if (zeros === 2 && b <= 0x03) {
      dest[w] = 0x03;
      w += 1;
      zeros = 0;
    }
    dest[w] = b;
    w += 1;
    zeros = b === 0 ? Math.min(zeros + 1, 2) : 0;
  }
  return w;
}

/**
 * Parse the 3 variable-length unsigned Exp-Golomb (`ue(v)`) H.264 slice-header fields
 * (`first_mb_in_slice`, `slice_type`, `pic_parameter_set_id`) starting at `sliceStart` (immediately
 * after the 1-byte VCL NAL header), skipping RBSP `00 00 03` emulation-prevention bytes, and return
 * the exact byte length to preserve so libwebrtc's H.264 depacketizer can parse the slice header
 * even when high PPS IDs or large `first_mb_in_slice` exceed 2 bytes.
 */
function computeVclSliceHeaderBytes(bytes, sliceStart, maxEnd) {
  const available = maxEnd - sliceStart;
  if (available <= 0) {
    return 0;
  }
  const fallback = Math.min(ANNEXB_VCL_SLICE_HEADER_BYTES, available);
  const scanEnd = Math.min(maxEnd, sliceStart + MAX_ANNEXB_VCL_SLICE_HEADER_BYTES);
  let bytePos = sliceStart;
  let bitPos = 8;
  let curByte = 0;
  let zeros = 0;
  let lastConsumedByte = sliceStart;

  const nextBit = () => {
    if (bitPos >= 8) {
      while (bytePos < scanEnd) {
        const b = bytes[bytePos];
        bytePos += 1;
        if (zeros === 2 && b === 0x03) {
          zeros = 0;
          continue;
        }
        zeros = b === 0 ? Math.min(zeros + 1, 2) : 0;
        curByte = b;
        bitPos = 0;
        lastConsumedByte = bytePos;
        break;
      }
      if (bitPos >= 8) {
        return -1;
      }
    }
    const bit = (curByte >>> (7 - bitPos)) & 1;
    bitPos += 1;
    return bit;
  };

  for (let field = 0; field < 3; field += 1) {
    let leadingZeros = 0;
    for (;;) {
      const bit = nextBit();
      if (bit === -1) {
        return fallback;
      }
      if (bit === 1) {
        break;
      }
      leadingZeros += 1;
      if (leadingZeros > 20) {
        return fallback;
      }
    }
    for (let k = 0; k < leadingZeros; k += 1) {
      if (nextBit() === -1) {
        return fallback;
      }
    }
  }

  const parsedBytes = lastConsumedByte - sliceStart;
  return Math.min(Math.max(parsedBytes, ANNEXB_VCL_SLICE_HEADER_BYTES), available);
}

/**
 * Reverse canonical H.264 Annex-B RBSP emulation-prevention byte stuffing strictly forward from
 * `initZeros`, rejecting any non-canonical unescaped `00 00 00..02` or invalid `00 00 03` escape.
 */
function rbspUnstuff(stuffed, initZeros = 0) {
  const n = stuffed.byteLength;
  let zeros = initZeros;
  let removed = 0;
  for (let i = 0; i < n; i += 1) {
    const b = stuffed[i];
    if (zeros === 2) {
      if (b === 0x03) {
        if (i + 1 >= n || stuffed[i + 1] > 0x03) {
          return null;
        }
        removed += 1;
        zeros = 0;
        continue;
      }
      if (b <= 0x02) {
        return null;
      }
    }
    zeros = b === 0 ? Math.min(zeros + 1, 2) : 0;
  }
  if (removed === 0) {
    return stuffed;
  }
  const out = new Uint8Array(n - removed);
  zeros = initZeros;
  let w = 0;
  for (let i = 0; i < n; i += 1) {
    const b = stuffed[i];
    if (zeros === 2 && b === 0x03) {
      zeros = 0;
      continue;
    }
    out[w] = b;
    w += 1;
    zeros = b === 0 ? Math.min(zeros + 1, 2) : 0;
  }
  return out;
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
 * Canonicalize every 3-byte Annex-B start code (`00 00 01`) inside `prefix` into a 4-byte start
 * code (`00 00 00 01`) without altering existing 4-byte start codes (`00 00 00 01`), so RFC 6184
 * `VideoRtpDepacketizerH264`'s unconditional 4-byte reconstruction matches `prefix` and
 * `prefixLen` byte-for-byte on receive.
 *
 * Returns `null` if the canonicalized prefix would exceed `maxLen`.
 */
function canonicalizeAnnexBPrefix(prefix, maxLen = MAX_ANNEXB_PREFIX) {
  const n = prefix.byteLength;
  let extra = 0;
  for (let i = 0; i < n; ) {
    if (
      i + 3 < n &&
      prefix[i] === 0 &&
      prefix[i + 1] === 0 &&
      prefix[i + 2] === 0 &&
      prefix[i + 3] === 1
    ) {
      i += 4;
    } else if (i + 2 < n && prefix[i] === 0 && prefix[i + 1] === 0 && prefix[i + 2] === 1) {
      extra += 1;
      i += 3;
    } else {
      i += 1;
    }
  }
  const canonicalLen = n + extra;
  if (canonicalLen > maxLen) {
    return null;
  }
  if (extra === 0) {
    return prefix;
  }
  const out = new Uint8Array(canonicalLen);
  let w = 0;
  for (let i = 0; i < n; ) {
    if (
      i + 3 < n &&
      prefix[i] === 0 &&
      prefix[i + 1] === 0 &&
      prefix[i + 2] === 0 &&
      prefix[i + 3] === 1
    ) {
      out[w] = 0;
      out[w + 1] = 0;
      out[w + 2] = 0;
      out[w + 3] = 1;
      w += 4;
      i += 4;
    } else if (i + 2 < n && prefix[i] === 0 && prefix[i + 1] === 0 && prefix[i + 2] === 1) {
      out[w] = 0;
      out[w + 1] = 0;
      out[w + 2] = 0;
      out[w + 3] = 1;
      w += 4;
      i += 3;
    } else {
      out[w] = prefix[i];
      w += 1;
      i += 1;
    }
  }
  return out;
}

/**
 * Compute unencrypted prefix length for an H.264 Annex-B video frame.
 * Passes leading non-VCL parameter/delimiter NAL units (SPS=7, PPS=8, AUD=9), plus bounded small
 * SEI (6) NAL units (each <= 256 B, total <= 512 B) when immediately followed by a VCL slice NAL
 * (1..5) — e.g. Apple VideoToolbox `SPS(7) -> PPS(8) -> SEI(6) -> IDR(5)` — plus the start code,
 * 1-byte NAL header, and up to 2 VCL slice-header bytes (`first_mb_in_slice`/`slice_type`/
 * `pic_parameter_set_id`) of the following VCL slice NAL into AAD, bounded strictly so the
 * 4-byte-start-code-canonicalized prefix fits within `MAX_ANNEXB_PREFIX`, while keeping
 * large/unbounded/standalone SEI and all slice payloads encrypted.
 */
function computeAnnexBPrefixLen(bytes) {
  const n = bytes.byteLength;
  const firstStartLen = leadingAnnexBStartLen(bytes);
  if (firstStartLen === 0) {
    return 0;
  }

  let offset = 0;
  let startLen = firstStartLen;
  let canonicalExtra = firstStartLen === 3 ? 1 : 0;
  const maxCanonical = Math.min(MAX_ANNEXB_PREFIX, 0x3fff);
  const fallback = Math.min(firstStartLen + 1, n, maxCanonical - canonicalExtra);
  let totalSeiBytes = 0;
  let firstSkippedSeiStop = null;

  // Bounded scan over leading parameter NAL units so malformed streams cannot spin or leave
  // oversized prefixes or unbounded SEI metadata unencrypted.
  for (let hops = 0; hops < 16; hops += 1) {
    const nalHeaderPos = offset + startLen;
    if (nalHeaderPos >= n || nalHeaderPos + 1 + canonicalExtra > maxCanonical) {
      return firstSkippedSeiStop ?? fallback;
    }
    const nalHeader = bytes[nalHeaderPos];
    // H.264 NAL unit header requires forbidden_zero_bit (MSB) === 0.
    if ((nalHeader & 0x80) !== 0) {
      return firstSkippedSeiStop ?? fallback;
    }
    const nalType = nalHeader & 0x1f;
    // Leading non-VCL parameter/delimiter units: SPS (7), PPS (8), AUD (9).
    if (nalType === 7 || nalType === 8 || nalType === 9) {
      if (firstSkippedSeiStop !== null) {
        return firstSkippedSeiStop;
      }
      const next = findAnnexBStartCode(bytes, nalHeaderPos + 1, maxCanonical - canonicalExtra);
      if (!next) {
        // Standalone parameter-set frame or parameter prefix exceeding MAX_ANNEXB_PREFIX.
        return fallback;
      }
      offset = next.pos;
      startLen = next.len;
      if (startLen === 3) {
        canonicalExtra += 1;
      }
      continue;
    }
    // Bounded small SEI (6) immediately preceding a VCL slice NAL (1..5). Large, unbounded, or
    // non-VCL-followed SEI payloads stay encrypted.
    if (nalType === 6) {
      const seiStop = Math.min(nalHeaderPos + 1, n, maxCanonical - canonicalExtra);
      const next = findAnnexBStartCode(bytes, nalHeaderPos + 1, maxCanonical - canonicalExtra);
      if (!next) {
        return firstSkippedSeiStop ?? seiStop;
      }
      const seiBytes = next.pos - nalHeaderPos;
      if (
        seiBytes > MAX_ANNEXB_SEI_NAL_BYTES ||
        totalSeiBytes + seiBytes > MAX_ANNEXB_SEI_TOTAL_BYTES
      ) {
        return firstSkippedSeiStop ?? seiStop;
      }
      if (firstSkippedSeiStop === null) {
        firstSkippedSeiStop = seiStop;
      }
      totalSeiBytes += seiBytes;
      offset = next.pos;
      startLen = next.len;
      if (startLen === 3) {
        canonicalExtra += 1;
      }
      continue;
    }
    // VCL slice NAL (1..5): preserve start code + 1-byte NAL header + exact Exp-Golomb
    // slice-header bytes (`first_mb_in_slice`, `slice_type`, `pic_parameter_set_id`) so
    // libwebrtc's receiver SPS/PPS tracker can parse the slice header without dropping IDRs.
    if (nalType >= 1 && nalType <= 5) {
      const sliceStart = nalHeaderPos + 1;
      let maxSliceEnd = Math.min(
        sliceStart + MAX_ANNEXB_VCL_SLICE_HEADER_BYTES,
        n,
        maxCanonical - canonicalExtra,
      );
      const next = findAnnexBStartCode(bytes, sliceStart, Math.min(n, maxSliceEnd + 3));
      if (next && next.pos < maxSliceEnd) {
        maxSliceEnd = next.pos;
      }
      return sliceStart + computeVclSliceHeaderBytes(bytes, sliceStart, maxSliceEnd);
    }
    if (firstSkippedSeiStop !== null) {
      return firstSkippedSeiStop;
    }
    return Math.min(nalHeaderPos + 1, n, maxCanonical - canonicalExtra);
  }

  return firstSkippedSeiStop ?? fallback;
}

/**
 * Determine how many leading bytes of an encoded media frame stay unencrypted (and authenticated
 * in AAD) so browser RTP packetizers/depacketizers can frame the payload cleanly, and whether
 * H.264 Annex-B RBSP byte stuffing (`VERSION_MAGIC_ANNEXB`) must be applied.
 */
function computePrefixInfo(bytes, frameType, mediaKind, codecMime) {
  const n = bytes.byteLength;
  if (n === 0 || !isVideoKind(mediaKind)) {
    return { prefixLen: 0, isAnnexB: false };
  }

  const mime = typeof codecMime === 'string' ? codecMime.trim().toLowerCase() : '';

  // Check explicit non-Annex-B codec MIME types before Annex-B start-code sniffing so VP8/VP9
  // frames beginning with `00 00 01` are never misparsed as H.264 NAL streams.
  // Note: AV1 requires full OBU-aware framing for RTP packetization and is excluded from
  // negotiated codecs in `bridge.rs::preferVp8Codec` alongside HEVC/H.265.
  if (mime.includes('vp9') || mime.includes('av1') || mime.includes('av01')) {
    return { prefixLen: Math.min(1, n), isAnnexB: false };
  }

  if (mime.includes('vp8')) {
    const isKey = frameType === 'key' || (bytes[0] & 1) === 0;
    return { prefixLen: Math.min(isKey ? 10 : 3, n), isAnnexB: false };
  }

  // HEVC / H.265 uses 2-byte NAL headers and must never be routed into 1-byte H.264 Annex-B
  // parsing (e.g. HEVC IDR header `0x26` has `0x26 & 0x1f === 6`, which H.264 treats as SEI).
  if (mime.includes('h265') || mime.includes('hevc')) {
    return { prefixLen: Math.min(2, n), isAnnexB: false };
  }

  // H.264 / Annex-B start code (`00 00 00 01` or `00 00 01`). When `mime` is omitted, also require
  // a valid H.264 `forbidden_zero_bit === 0` on the leading NAL header before treating the frame as
  // Annex-B (e.g., VP8 keyframes starting with `00 00 01 9d 01 2a` have MSB = 1 at byte 3).
  const annexBStartLen = leadingAnnexBStartLen(bytes);
  if (annexBStartLen > 0) {
    const isExplicitH264 = mime.includes('h264') || mime.includes('avc');
    if (isExplicitH264 || (mime === '' && annexBStartLen < n && (bytes[annexBStartLen] & 0x80) === 0)) {
      return { prefixLen: computeAnnexBPrefixLen(bytes), isAnnexB: true };
    }
  }

  // VP8 default when mimeType is omitted: 10 bytes for keyframe, 3 bytes for delta frame.
  if (mime === '') {
    const isKey = frameType === 'key' || (bytes[0] & 1) === 0;
    return { prefixLen: Math.min(isKey ? 10 : 3, n), isAnnexB: false };
  }

  // Fallback for any other video codec: preserve minimal 1-byte header.
  return { prefixLen: Math.min(1, n), isAnnexB: false };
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
    const trimmed = frame.mimeType.trim();
    if (trimmed) {
      return trimmed;
    }
  }
  if (typeof frame.getMetadata === 'function') {
    try {
      const meta = frame.getMetadata();
      if (meta && typeof meta.mimeType === 'string') {
        const trimmed = meta.mimeType.trim();
        if (trimmed) {
          return trimmed;
        }
      }
    } catch {
      // Metadata lookup is best-effort.
    }
  }
  return '';
}

function framePayloadType(frame) {
  if (!frame || typeof frame.getMetadata !== 'function') {
    return null;
  }
  try {
    const meta = frame.getMetadata();
    if (meta && Number.isInteger(meta.payloadType) && meta.payloadType >= 0) {
      return meta.payloadType;
    }
  } catch {
    // Metadata lookup is best-effort.
  }
  return null;
}

function normalizeCodecHint(mimeType) {
  return typeof mimeType === 'string' ? mimeType.trim() : '';
}

function normalizeHintOperation(op) {
  if (op === 'encrypt' || op === 'send' || op === 'outbound') {
    return 'encrypt';
  }
  if (op === 'decrypt' || op === 'recv' || op === 'receive' || op === 'inbound') {
    return 'decrypt';
  }
  return '';
}

function setCodecHint(mediaKind, mimeType, operation = '', payloadTypes = null) {
  if (mediaKind !== 'audio' && !isVideoKind(mediaKind)) {
    return;
  }
  const hint = normalizeCodecHint(mimeType);
  const op = normalizeHintOperation(operation);
  const key = op ? `${op}:${mediaKind}` : mediaKind;
  if (hint) {
    codecHints.set(key, hint);
  } else {
    codecHints.delete(key);
  }
  if (payloadTypes && typeof payloadTypes === 'object') {
    const prefix = `${key}:`;
    for (const existing of Array.from(payloadTypeCodecs.keys())) {
      if (existing.startsWith(prefix)) {
        payloadTypeCodecs.delete(existing);
      }
    }
    for (const [ptKey, ptMime] of Object.entries(payloadTypes)) {
      const pt = Number(ptKey);
      const norm = normalizeCodecHint(ptMime);
      if (Number.isInteger(pt) && pt >= 0 && norm) {
        payloadTypeCodecs.set(`${prefix}${pt}`, norm);
      }
    }
  }
}

function resolveCodecMime(frame, operation, mediaKind, pipeCodecMime = '') {
  const fromFrame = frameCodecMime(frame);
  if (fromFrame) {
    return fromFrame;
  }
  const op = normalizeHintOperation(operation);
  const pt = framePayloadType(frame);
  if (pt !== null) {
    if (op) {
      const byDirectedPt = payloadTypeCodecs.get(`${op}:${mediaKind}:${pt}`);
      if (byDirectedPt) {
        return byDirectedPt;
      }
    }
    const bySharedPt = payloadTypeCodecs.get(`${mediaKind}:${pt}`);
    if (bySharedPt) {
      return bySharedPt;
    }
    if (mediaKind === 'screen') {
      if (op) {
        const byVideoDirectedPt = payloadTypeCodecs.get(`${op}:video:${pt}`);
        if (byVideoDirectedPt) {
          return byVideoDirectedPt;
        }
      }
      const byVideoSharedPt = payloadTypeCodecs.get(`video:${pt}`);
      if (byVideoSharedPt) {
        return byVideoSharedPt;
      }
    }
  }
  if (op) {
    const directed = codecHints.get(`${op}:${mediaKind}`);
    if (directed) {
      return directed;
    }
  }
  const shared = codecHints.get(mediaKind);
  if (shared) {
    return shared;
  }
  if (mediaKind === 'screen') {
    if (op) {
      const videoDirected = codecHints.get(`${op}:video`);
      if (videoDirected) {
        return videoDirected;
      }
    }
    const videoShared = codecHints.get('video');
    if (videoShared) {
      return videoShared;
    }
  }
  return normalizeCodecHint(pipeCodecMime);
}

/**
 * Best-effort PLI keyframe request on active video/screen receiver `RTCRtpScriptTransformer`
 * instances. Forced on `setKeys` / new video/screen receiver attach; throttled per receiver to at
 * most once per `KEYFRAME_REQUEST_THROTTLE_MS` on initial inbound decrypt drops.
 */
function requestVideoKeyFrames({ force = false, receiver = null } = {}) {
  const now = Date.now();
  const targets = receiver ? [receiver] : Array.from(activeVideoReceivers);
  for (const transformer of targets) {
    if (!transformer || typeof transformer.sendKeyFrameRequest !== 'function') {
      continue;
    }
    if (!force) {
      const lastAt = lastKeyFrameRequestByReceiver.get(transformer) ?? 0;
      if (now - lastAt < KEYFRAME_REQUEST_THROTTLE_MS) {
        continue;
      }
    }
    try {
      const maybePromise = transformer.sendKeyFrameRequest();
      if (maybePromise && typeof maybePromise.catch === 'function') {
        maybePromise.catch(() => {
          // Best-effort PLI; receiver may not be ready or may not support sendKeyFrameRequest.
        });
      }
      lastKeyFrameRequestByReceiver.set(transformer, now);
    } catch {
      // Best-effort PLI; ignore unsupported or invalid-state errors.
    }
  }
}

function noteVideoDecryptDrop(transformer = null) {
  if (recvEpochs.size === 0) {
    return;
  }
  if (transformer) {
    if (receiversAwaitingKeyframe.has(transformer)) {
      requestVideoKeyFrames({ force: false, receiver: transformer });
    }
    return;
  }
  for (const rx of receiversAwaitingKeyframe) {
    requestVideoKeyFrames({ force: false, receiver: rx });
  }
}

async function encryptFrame(frame, mediaKind, controller, pipeCodecMime = '') {
  const clearGen = clearGeneration;
  const streamTag = streamTagForKind(mediaKind);
  const state = sendState;
  if (!state || streamTag === 0 || !frame || !(frame.data instanceof ArrayBuffer)) {
    stats.dropped += 1;
    return;
  }

  const counter = state.counters[streamTag] ?? 0;
  if (counter > MAX_COUNTER) {
    stats.dropped += 1;
    return;
  }
  state.counters[streamTag] = counter + 1;

  const input = new Uint8Array(frame.data);
  const codecMime = resolveCodecMime(frame, 'encrypt', mediaKind, pipeCodecMime);
  const { prefixLen: rawPrefixLen, isAnnexB } = computePrefixInfo(
    input,
    frame.type,
    mediaKind,
    codecMime,
  );
  const iv = deriveFrameIv(state.baseIv, streamTag, state.epoch, counter);

  if (isAnnexB) {
    let rawPrefix = input.subarray(0, rawPrefixLen);
    let plaintext = input.subarray(rawPrefixLen);
    let prefix = canonicalizeAnnexBPrefix(rawPrefix, MAX_ANNEXB_PREFIX);
    if (!prefix) {
      // Defensive fallback if canonicalizing unexpected 3-byte start codes inside a large prefix
      // would exceed `MAX_ANNEXB_PREFIX`: preserve only the canonicalized leading NAL header
      // (plus the Exp-Golomb VCL slice-header bytes if the leading NAL itself is a VCL slice).
      const firstStartLen = leadingAnnexBStartLen(input);
      let fallbackRawLen = Math.min(firstStartLen + 1, input.byteLength);
      if (firstStartLen > 0 && firstStartLen < input.byteLength) {
        const firstNalType = input[firstStartLen] & 0x1f;
        if ((input[firstStartLen] & 0x80) === 0 && firstNalType >= 1 && firstNalType <= 5) {
          const sliceStart = firstStartLen + 1;
          let maxSliceEnd = Math.min(
            sliceStart + MAX_ANNEXB_VCL_SLICE_HEADER_BYTES,
            input.byteLength,
          );
          const next = findAnnexBStartCode(
            input,
            sliceStart,
            Math.min(input.byteLength, maxSliceEnd + 3),
          );
          if (next && next.pos < maxSliceEnd) {
            maxSliceEnd = next.pos;
          }
          fallbackRawLen = sliceStart + computeVclSliceHeaderBytes(input, sliceStart, maxSliceEnd);
        }
      }
      rawPrefix = input.subarray(0, fallbackRawLen);
      plaintext = input.subarray(fallbackRawLen);
      prefix = canonicalizeAnnexBPrefix(rawPrefix, MAX_ANNEXB_PREFIX) ?? rawPrefix;
    }
    const prefixLen = prefix.byteLength;
    const aad = new Uint8Array(TRAILER_LEN + prefixLen);
    const metaView = new DataView(aad.buffer, aad.byteOffset, ANNEXB_META_LEN);
    metaView.setUint32(0, state.epoch >>> 0, false);
    metaView.setUint32(4, counter >>> 0, false);
    writeAnnexBFooter(aad, ANNEXB_META_LEN, prefixLen, streamTag);
    if (prefixLen > 0) {
      aad.set(prefix, TRAILER_LEN);
    }
    const metaSlice = aad.subarray(0, ANNEXB_META_LEN);
    const footerSlice = aad.subarray(ANNEXB_META_LEN, TRAILER_LEN);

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
      const trailingZeros = countTrailingZeros(prefix);
      const extra = rbspStuffPairExtra(ciphertext, metaSlice, trailingZeros);
      const output = new Uint8Array(
        prefixLen + ciphertext.byteLength + ANNEXB_META_LEN + extra + ANNEXB_FOOTER_LEN,
      );
      if (prefixLen > 0) {
        output.set(prefix, 0);
      }
      if (extra === 0) {
        output.set(ciphertext, prefixLen);
        output.set(metaSlice, prefixLen + ciphertext.byteLength);
      } else {
        rbspStuffPairInto(output, prefixLen, ciphertext, metaSlice, trailingZeros);
      }
      output.set(footerSlice, output.byteLength - ANNEXB_FOOTER_LEN);
      frame.data = output.buffer;
      controller.enqueue(frame);
      stats.encrypted += 1;
    } catch {
      stats.dropped += 1;
    }
    return;
  }

  const prefixLen = rawPrefixLen;
  const prefix = input.subarray(0, prefixLen);
  const plaintext = input.subarray(prefixLen);
  const aad = new Uint8Array(TRAILER_LEN + prefixLen);
  writeTrailer(aad, 0, state.epoch, counter, prefixLen, streamTag);
  if (prefixLen > 0) {
    aad.set(prefix, TRAILER_LEN);
  }
  const trailer = aad.subarray(0, TRAILER_LEN);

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
    controller.enqueue(frame);
    stats.encrypted += 1;
  } catch {
    stats.dropped += 1;
  }
}

async function decryptFrame(frame, mediaKind, controller, transformer = null) {
  const expectedTag = streamTagForKind(mediaKind);
  const drop = () => {
    stats.dropped += 1;
    if (isVideoTag(expectedTag)) {
      noteVideoDecryptDrop(transformer);
    }
  };
  if (
    expectedTag === 0 ||
    recvEpochs.size === 0 ||
    !frame ||
    !(frame.data instanceof ArrayBuffer)
  ) {
    drop();
    return;
  }

  const input = new Uint8Array(frame.data);
  if (input.byteLength < Math.min(MIN_ENCRYPTED_LEN, MIN_ANNEXB_ENCRYPTED_LEN)) {
    drop();
    return;
  }

  const magic = input[input.byteLength - 1];
  let epoch = 0;
  let counter = 0;
  let prefixLen = 0;
  let prefix = null;
  let ciphertext = null;
  let aad = null;

  if (magic === VERSION_MAGIC) {
    if (input.byteLength < MIN_ENCRYPTED_LEN) {
      drop();
      return;
    }
    const trailer = readTrailer(input);
    if (trailer.streamTag !== expectedTag) {
      drop();
      return;
    }
    const maxPrefix = input.byteLength - MIN_ENCRYPTED_LEN;
    if (trailer.prefixLen > maxPrefix) {
      drop();
      return;
    }
    epoch = trailer.epoch;
    counter = trailer.counter;
    prefixLen = trailer.prefixLen;
    prefix = input.subarray(0, prefixLen);
    ciphertext = input.subarray(prefixLen, input.byteLength - TRAILER_LEN);
    const trailerSlice = input.subarray(input.byteLength - TRAILER_LEN);
    aad = prefixLen === 0 ? trailerSlice : buildAad(trailerSlice, prefix);
  } else if (magic === VERSION_MAGIC_ANNEXB) {
    if (input.byteLength < MIN_ANNEXB_ENCRYPTED_LEN) {
      drop();
      return;
    }
    const footer = readAnnexBFooter(input);
    if (!footer || footer.streamTag !== expectedTag) {
      drop();
      return;
    }
    const maxPrefix = input.byteLength - MIN_ANNEXB_ENCRYPTED_LEN;
    if (footer.prefixLen > maxPrefix) {
      drop();
      return;
    }
    prefixLen = footer.prefixLen;
    prefix = input.subarray(0, prefixLen);
    const stuffedBody = input.subarray(prefixLen, input.byteLength - ANNEXB_FOOTER_LEN);
    const rawBody = rbspUnstuff(stuffedBody, countTrailingZeros(prefix));
    if (!rawBody || rawBody.byteLength < GCM_TAG_LEN + ANNEXB_META_LEN) {
      drop();
      return;
    }
    const metaOffset = rawBody.byteLength - ANNEXB_META_LEN;
    const metaSlice = rawBody.subarray(metaOffset);
    const metaView = new DataView(metaSlice.buffer, metaSlice.byteOffset, ANNEXB_META_LEN);
    epoch = metaView.getUint32(0, false);
    counter = metaView.getUint32(4, false);
    ciphertext = rawBody.subarray(0, metaOffset);

    const header = new Uint8Array(TRAILER_LEN);
    header.set(metaSlice, 0);
    header.set(input.subarray(input.byteLength - ANNEXB_FOOTER_LEN), ANNEXB_META_LEN);
    aad = buildAad(header, prefix);
  } else {
    drop();
    return;
  }

  const epochEntry = recvEpochs.get(epoch);
  if (!epochEntry) {
    drop();
    return;
  }

  const replayWin = getReplayWindow(epochEntry, expectedTag);
  if (!replayAllows(replayWin, counter)) {
    drop();
    return;
  }

  const iv = deriveFrameIv(epochEntry.baseIv, expectedTag, epoch, counter);

  let plaintextBuf = null;
  let outputBuf = null;
  let handedOff = false;
  try {
    plaintextBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
      epochEntry.key,
      ciphertext,
    );

    // Re-verify epoch retention and replay window before committing, in case keys rotated or
    // cleared while SubtleCrypto awaited.
    if (recvEpochs.get(epoch) !== epochEntry || !replayAllows(replayWin, counter)) {
      drop();
      return;
    }
    replayCommit(replayWin, counter);

    // Promote deferred Responder send state as soon as the first authenticated inbound frame of
    // the staged epoch is decrypted, avoiding a 1-RTT media gap during mid-call rekeying.
    if (stagedSendState && epoch >= stagedSendState.epoch) {
      promoteStagedSendState();
    }

    if (prefixLen === 0) {
      // Zero-prefix frames (all audio) hand the decrypted ArrayBuffer directly to WebRTC without
      // an extra plaintext copy.
      frame.data = plaintextBuf;
    } else {
      const plaintext = new Uint8Array(plaintextBuf);
      outputBuf = new Uint8Array(prefixLen + plaintext.byteLength);
      outputBuf.set(prefix, 0);
      if (plaintext.byteLength > 0) {
        outputBuf.set(plaintext, prefixLen);
        plaintext.fill(0);
      }
      plaintextBuf = null;
      frame.data = outputBuf.buffer;
    }
    controller.enqueue(frame);
    handedOff = true;
    stats.decrypted += 1;
    if (isVideoTag(expectedTag) && transformer) {
      if (frame.type === 'key') {
        receiversAwaitingKeyframe.delete(transformer);
      } else if (receiversAwaitingKeyframe.has(transformer)) {
        // Keep requesting a keyframe (throttled) while only delta frames have decrypted.
        requestVideoKeyFrames({ force: false, receiver: transformer });
      }
    }
  } catch {
    drop();
  } finally {
    // Round 8f L5: Wipe any temporary decrypted plaintext buffer that was abandoned before
    // `controller.enqueue(frame)` succeeded (e.g. key clear during decrypt, replay rejection, or
    // enqueue failure).
    if (!handedOff) {
      if (plaintextBuf) {
        zeroBytes(new Uint8Array(plaintextBuf));
      }
      if (outputBuf) {
        zeroBytes(outputBuf);
      }
    }
  }
}

function createFrameTransform(operation, mediaKind, pipeCodecMime = '', transformer = null) {
  if (operation === 'encrypt') {
    return new TransformStream({
      transform(frame, controller) {
        return encryptFrame(frame, mediaKind, controller, pipeCodecMime);
      },
    });
  }
  if (operation === 'decrypt') {
    return new TransformStream({
      transform(frame, controller) {
        return decryptFrame(frame, mediaKind, controller, transformer);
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

function attachTransformPipe(
  readable,
  writable,
  operation,
  mediaKind,
  codecMime = '',
  transformer = null,
  transformId = null,
) {
  if (!readable || !writable) {
    return;
  }
  const trackVideoReceiver =
    operation === 'decrypt' && isVideoKind(mediaKind) && Boolean(transformer);
  if (trackVideoReceiver) {
    activeVideoReceivers.add(transformer);
    receiversAwaitingKeyframe.add(transformer);
    if (recvEpochs.size > 0) {
      requestVideoKeyFrames({ force: true, receiver: transformer });
    }
  }
  const transform = createFrameTransform(operation, mediaKind, codecMime, transformer);
  let errored = false;
  readable
    .pipeThrough(transform)
    .pipeTo(writable)
    .catch((err) => {
      errored = true;
      // Expected teardown during final call shutdown (`clearKeys({ shutdown: true })`) is silent;
      // standalone key clearing followed by reinstalling a newer epoch keeps reporting real pipe
      // failures so pre-existing pipes cannot fail silently (`P2.2`).
      if (!workerShuttingDown) {
        self.postMessage({
          type: 'transformError',
          transformId,
          operation,
          mediaKind,
          name: err && typeof err.name === 'string' ? err.name : 'Error',
          error: err instanceof Error ? err.message : String(err),
        });
      }
    })
    .finally(() => {
      if (trackVideoReceiver) {
        activeVideoReceivers.delete(transformer);
        receiversAwaitingKeyframe.delete(transformer);
      }
      // Emit a terminal completion event on clean pipe closure so the bridge can release strong
      // `transformOwners` and `intentionallyStoppedTransforms` entries (`P2.3`).
      if (!errored && transformId !== null && !workerShuttingDown) {
        self.postMessage({
          type: 'transformClosed',
          transformId,
          operation,
          mediaKind,
        });
      }
    });
}

function promoteStagedSendState() {
  if (!stagedSendState) {
    return null;
  }
  if (sendState) {
    zeroBytes(sendState.baseIv);
  }
  sendState = stagedSendState;
  stagedSendState = null;
  return sendState.epoch;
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

    // Round 8f L5: Shorten raw AES key buffer lifetimes by wiping each raw key immediately as its
    // own `importKey` promise settles (with the outer `finally` remaining as an extra safety net).
    const [sendCryptoKey, recvCryptoKey] = await Promise.all([
      crypto.subtle
        .importKey('raw', sendKeyBytes, { name: 'AES-GCM' }, false, ['encrypt'])
        .finally(() => zeroBytes(sendKeyBytes)),
      crypto.subtle
        .importKey('raw', recvKeyBytes, { name: 'AES-GCM' }, false, ['decrypt'])
        .finally(() => zeroBytes(recvKeyBytes)),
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

    const installedSendIv = sendIvCopy;
    const installedRecvIv = recvIvCopy;
    sendIvCopy = null;
    recvIvCopy = null;

    const nextSendState = {
      epoch,
      key: sendCryptoKey,
      baseIv: installedSendIv,
      counters: {
        [STREAM_AUDIO]: 0,
        [STREAM_VIDEO]: 0,
        [STREAM_SCREEN]: 0,
      },
    };
    const deferSend = Boolean(msg.deferSendActivation);

    highestEpoch = epoch;
    if (deferSend) {
      // If a prior deferred epoch was already staged, the peer has completed another authenticated
      // rekey beyond it: promote the previous staged epoch before staging the new one so our active
      // send epoch never falls behind the peer's 3-epoch receive window during rapid rekeys.
      if (stagedSendState) {
        promoteStagedSendState();
      }
      stagedSendState = nextSendState;
    } else {
      if (stagedSendState) {
        zeroBytes(stagedSendState.baseIv);
        stagedSendState = null;
      }
      if (sendState) {
        zeroBytes(sendState.baseIv);
      }
      sendState = nextSendState;
    }

    recvEpochs.set(epoch, {
      epoch,
      key: recvCryptoKey,
      baseIv: installedRecvIv,
      replay: new Map(),
    });
    pruneRecvEpochs();

    for (const rx of activeVideoReceivers) {
      receiversAwaitingKeyframe.add(rx);
    }
    requestVideoKeyFrames({ force: true });

    self.postMessage({
      type: 'keysInstalled',
      requestId: msg.requestId ?? null,
      epoch,
      sendActivated: !deferSend,
      activeSendEpoch: sendState ? sendState.epoch : null,
      stagedSendEpoch: stagedSendState ? stagedSendState.epoch : null,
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

function handleActivateSendEpoch(msg, clearGen) {
  const requestId = msg.requestId ?? null;
  if (clearGen !== clearGeneration || workerShuttingDown) {
    self.postMessage({
      type: 'keysError',
      requestId,
      error: 'keys cleared before send epoch activation',
    });
    return;
  }
  const requestedEpoch = msg.epoch;
  if (
    requestedEpoch !== undefined &&
    requestedEpoch !== null &&
    (!Number.isInteger(requestedEpoch) || requestedEpoch < 0 || requestedEpoch > MAX_COUNTER)
  ) {
    self.postMessage({
      type: 'keysError',
      requestId,
      error: `invalid send activation epoch ${String(requestedEpoch)}`,
    });
    return;
  }
  if (
    stagedSendState &&
    (requestedEpoch === undefined ||
      requestedEpoch === null ||
      stagedSendState.epoch === requestedEpoch)
  ) {
    promoteStagedSendState();
    self.postMessage({
      type: 'sendEpochActivated',
      requestId,
      epoch: sendState ? sendState.epoch : null,
      activated: true,
      alreadyActive: false,
      activeSendEpoch: sendState ? sendState.epoch : null,
      stagedSendEpoch: stagedSendState ? stagedSendState.epoch : null,
    });
    return;
  }
  if (
    sendState &&
    (requestedEpoch === undefined ||
      requestedEpoch === null ||
      sendState.epoch === requestedEpoch)
  ) {
    self.postMessage({
      type: 'sendEpochActivated',
      requestId,
      epoch: sendState.epoch,
      activated: false,
      alreadyActive: true,
      activeSendEpoch: sendState.epoch,
      stagedSendEpoch: stagedSendState ? stagedSendState.epoch : null,
    });
    return;
  }
  self.postMessage({
    type: 'keysError',
    requestId,
    error: `send epoch ${requestedEpoch ?? 'unspecified'} is not staged or active`,
  });
}

function enqueueActivateSendEpoch(msg) {
  const clearGen = clearGeneration;
  setKeysQueue = setKeysQueue
    .then(() => handleActivateSendEpoch(msg, clearGen))
    .catch(() => {
      // Activation errors are reported inside `handleActivateSendEpoch`; keep queue healthy.
    });
}

function handleClearKeys(msg) {
  clearGeneration += 1;
  if (msg && msg.shutdown === true) {
    workerShuttingDown = true;
    codecHints.clear();
    payloadTypeCodecs.clear();
  }
  // P2.2: Never reset `highestEpoch` on `clearKeys()` so a reused worker can never reinstall a
  // previously used epoch and repeat AES-256-GCM nonces.
  receiversAwaitingKeyframe.clear();
  for (const rx of activeVideoReceivers) {
    receiversAwaitingKeyframe.add(rx);
    lastKeyFrameRequestByReceiver.delete(rx);
  }
  if (stagedSendState) {
    zeroBytes(stagedSendState.baseIv);
    stagedSendState = null;
  }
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
    clearGeneration,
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
    options.codecMime,
    transformer,
    options.transformId ?? null,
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
    case 'activateSendEpoch':
      enqueueActivateSendEpoch(msg);
      break;
    case 'clearKeys':
      handleClearKeys(msg);
      break;
    case 'setCodecHint':
      setCodecHint(
        msg.mediaKind,
        msg.mimeType ?? msg.codecMime,
        msg.operation ?? msg.direction,
        msg.payloadTypes ?? null,
      );
      if (msg.requestId !== undefined && msg.requestId !== null) {
        self.postMessage({
          type: 'codecHintSet',
          requestId: msg.requestId,
          mediaKind: msg.mediaKind ?? null,
        });
      }
      break;
    case 'legacyTransform':
      attachTransformPipe(
        msg.readable,
        msg.writable,
        msg.operation,
        msg.mediaKind,
        msg.codecMime,
        null,
        msg.transformId ?? null,
      );
      break;
    case 'getStats':
      self.postMessage({
        type: 'stats',
        requestId: msg.requestId ?? null,
        encrypted: stats.encrypted,
        decrypted: stats.decrypted,
        dropped: stats.dropped,
        activeSendEpoch: sendState ? sendState.epoch : null,
        stagedSendEpoch: stagedSendState ? stagedSendState.epoch : null,
        recvEpochs: Array.from(recvEpochs.keys()).sort((a, b) => a - b),
      });
      break;
    default:
      break;
  }
};
