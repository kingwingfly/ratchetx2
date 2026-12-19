import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { webcrypto } from 'node:crypto';

async function flushMicrotasks(rounds = 16) {
  for (let i = 0; i < rounds; i += 1) {
    await Promise.resolve();
  }
}

async function waitForCondition(predicate, label, timeoutMs = 500) {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() >= deadline) {
      throw new Error(`Timed out waiting for: ${label}`);
    }
    await new Promise((r) => setTimeout(r, 5));
  }
}

const workerSourcePath = process.env.CALL_CRYPTO_WORKER_PATH;
assert.ok(workerSourcePath, 'CALL_CRYPTO_WORKER_PATH env var must be set');
const workerSource = fs.readFileSync(workerSourcePath, 'utf8');

// Host real `call-crypto-worker.js` inside an isolated VM context implementing the Worker global.
function createRealCryptoWorker() {
  let hostOnMessage = null;
  let hostOnError = null;
  let hostOnMessageError = null;
  const hostMessages = [];
  let lastReceivedSetKeys = null;
  let terminated = false;

  const workerSelf = {
    onmessage: null,
    onrtctransform: null,
    crypto: webcrypto,
    console,
    Uint8Array,
    ArrayBuffer,
    DataView,
    BigInt,
    Map,
    Set,
    WeakMap,
    Promise,
    Error,
    TypeError,
    Number,
    Math,
    Date,
    String,
    Boolean,
    Array,
    Object,
    TransformStream: globalThis.TransformStream,
    ReadableStream: globalThis.ReadableStream,
    WritableStream: globalThis.WritableStream,
    setTimeout,
    clearTimeout,
    queueMicrotask,
    postMessage(msg) {
      if (terminated) return;
      hostMessages.push(msg);
      queueMicrotask(() => {
        if (!terminated && typeof hostOnMessage === 'function') {
          hostOnMessage({ data: msg });
        }
      });
    },
  };
  workerSelf.self = workerSelf;
  workerSelf.globalThis = workerSelf;
  vm.runInNewContext(workerSource, workerSelf, { filename: 'call-crypto-worker.js' });

  return {
    _workerSelf: workerSelf,
    _hostMessages: hostMessages,
    getLastReceivedSetKeys() {
      return lastReceivedSetKeys;
    },
    get onmessage() {
      return hostOnMessage;
    },
    set onmessage(fn) {
      hostOnMessage = fn;
    },
    get onerror() {
      return hostOnError;
    },
    set onerror(fn) {
      hostOnError = fn;
    },
    get onmessageerror() {
      return hostOnMessageError;
    },
    set onmessageerror(fn) {
      hostOnMessageError = fn;
    },
    postMessage(msg, transfer) {
      if (terminated) return;
      const cloned = structuredClone(msg, transfer ? { transfer } : undefined);
      if (msg && msg.type === 'setKeys') {
        lastReceivedSetKeys = cloned;
      }
      queueMicrotask(() => {
        if (!terminated && typeof workerSelf.onmessage === 'function') {
          workerSelf.onmessage({ data: cloned });
        }
      });
    },
    dispatchRtcTransform(transformer) {
      if (terminated) return;
      workerSelf.onrtctransform({ transformer });
    },
    terminate() {
      terminated = true;
    },
  };
}

class FakeTrack {
  constructor(kind, id) {
    this.kind = kind;
    this.id = id;
    this.label = id;
    this.enabled = true;
    this.readyState = 'live';
    this.onended = null;
  }
  getSettings() {
    return {};
  }
  stop() {
    this.readyState = 'ended';
  }
}

class FakeMediaStream {
  constructor(tracks = []) {
    this._tracks = [...tracks];
  }
  getTracks() {
    return [...this._tracks];
  }
  getAudioTracks() {
    return this._tracks.filter((t) => t.kind === 'audio');
  }
  getVideoTracks() {
    return this._tracks.filter((t) => t.kind === 'video');
  }
  addTrack(t) {
    if (!this._tracks.includes(t)) this._tracks.push(t);
  }
  removeTrack(t) {
    this._tracks = this._tracks.filter((x) => x !== t);
  }
}

class FakeSender {
  constructor(track, kind) {
    this.track = track || null;
    this._kind = kind || track?.kind || 'audio';
    this.transform = null;
  }
  getParameters() {
    return {
      codecs: [
        { payloadType: 96, mimeType: 'video/VP8' },
        { payloadType: 102, mimeType: 'video/H264' },
      ],
    };
  }
}
FakeSender.prototype.transform = null;

class FakeReceiver {
  constructor(kind) {
    this.track = new FakeTrack(kind, `remote-${kind}`);
    this.transform = null;
  }
  getParameters() {
    return {
      codecs: [
        { payloadType: 96, mimeType: 'video/VP8' },
        { payloadType: 102, mimeType: 'video/H264' },
      ],
    };
  }
}
FakeReceiver.prototype.transform = null;

class FakeRTCRtpScriptTransform {
  constructor(worker, options) {
    this.worker = worker;
    this.options = options;
  }
}

class FakeRTCPeerConnection {
  constructor() {
    this.signalingState = 'stable';
    this.iceConnectionState = 'connected';
    this.connectionState = 'connected';
    this._transceivers = [];
  }
  getTransceivers() {
    return this._transceivers;
  }
  async getStats() {
    return new Map();
  }
  close() {
    this.signalingState = 'closed';
  }
}

let workerFactory = createRealCryptoWorker;
class WorkerShim {
  constructor() {
    return workerFactory();
  }
}

globalThis.MediaStream = FakeMediaStream;
globalThis.Worker = WorkerShim;
globalThis.RTCPeerConnection = FakeRTCPeerConnection;
globalThis.RTCRtpSender = FakeSender;
globalThis.RTCRtpReceiver = FakeReceiver;
globalThis.RTCRtpScriptTransform = FakeRTCRtpScriptTransform;
Object.defineProperty(globalThis, 'crypto', {
  configurable: true,
  value: webcrypto,
});
Object.defineProperty(globalThis, 'navigator', {
  configurable: true,
  value: {
    mediaDevices: {
      getUserMedia: async () => new FakeMediaStream([]),
      enumerateDevices: async () => [],
    },
  },
});

function keyBytes(fill) {
  return new Uint8Array(32).fill(fill);
}
function ivBytes(fill) {
  return new Uint8Array(12).fill(fill);
}

// ===========================================================================
// P2.1 + P2.2: Real worker RPC strictness, monotonic highestEpoch across
// clearKeys(), clearKeys() rejecting pending requests, and non-shutdown
// transformError remaining active after standalone clearKeys() + newer epoch
// ===========================================================================
{
  const errors = [];
  const ctrl = new JsCallController('/worker.js', '[]', false, {
    onError: (msg) => errors.push(msg),
  });
  const w = ctrl.worker;

  // Install epoch 0 (deferred send activation)
  const sk0 = keyBytes(0x11);
  const rk0 = keyBytes(0x22);
  const siv0 = ivBytes(0x33);
  const riv0 = ivBytes(0x44);
  await ctrl.installKeys(0, sk0, siv0, rk0, riv0, true);
  // Caller-owned buffers must NEVER be mutated (on wasm32 they are `&[u8]` linear-memory views),
  // while the transferred key buffers inside `call-crypto-worker.js` MUST be zeroed after importKey!
  assert.equal(sk0[0], 0x11, 'caller sendKey slice must not be mutated through &[u8] view');
  const received0 = w.getLastReceivedSetKeys();
  assert.ok(received0, 'worker received setKeys message');
  assert.equal(received0.sendKey.every((b) => b === 0), true, 'transferred sendKey wiped by worker');
  assert.equal(received0.recvKey.every((b) => b === 0), true, 'transferred recvKey wiped by worker');
  assert.equal(received0.sendIv.every((b) => b === 0), true, 'transferred sendIv wiped by worker');
  assert.equal(received0.recvIv.every((b) => b === 0), true, 'transferred recvIv wiped by worker');

  // P2.1: Activating an unavailable epoch (99) MUST surface an error (not silently succeed!)
  const errorsBeforeBadEpoch = errors.length;
  ctrl.activateSendEpoch(99);
  await flushMicrotasks();
  assert.equal(errors.length, errorsBeforeBadEpoch + 1, 'P2.1: invalid epoch activation emits onError');
  assert.match(errors[errors.length - 1], /epoch 99|not staged/i);

  // Activating staged epoch 0 succeeds, and re-activating is idempotent (`alreadyActive: true`)
  const errorsBeforeGoodEpoch = errors.length;
  ctrl.activateSendEpoch(0);
  await flushMicrotasks();
  ctrl.activateSendEpoch(0);
  await flushMicrotasks();
  assert.equal(errors.length, errorsBeforeGoodEpoch, 'P2.1: idempotent activation emits no error');

  // Check real worker stats round-trip
  const statsJson = await ctrl.getStats();
  const stats = JSON.parse(statsJson);
  assert.equal(stats.activeSendEpoch, 0);

  // P3 #11: Attach a pre-existing controllable transform stream BEFORE clearKeys(), then clear
  // keys, install newer epoch 1, and THEN fail the ORIGINAL pre-existing stream. Even though it
  // was created prior to clearKeys(), standalone clearKeys() must NOT silence its transformError!
  let failPreExistingStream;
  const preExistingReadable = new ReadableStream({
    pull() {
      return new Promise((_, reject) => {
        failPreExistingStream = reject;
      });
    },
  });
  const sinkWritable = new WritableStream({});
  w.dispatchRtcTransform({
    readable: preExistingReadable,
    writable: sinkWritable,
    options: {
      operation: 'encrypt',
      mediaKind: 'audio',
      codecMime: 'audio/opus',
      transformId: 42,
    },
  });
  await waitForCondition(() => typeof failPreExistingStream === 'function', 'preExistingStream pull');

  // P2.2: Standalone clearKeys() followed by attempting to reinstall epoch 0 MUST reject!
  ctrl.clearKeys();
  await flushMicrotasks();
  await assert.rejects(
    () => ctrl.installKeys(0, keyBytes(0x11), ivBytes(0x33), keyBytes(0x22), ivBytes(0x44), false),
    /epoch|monotonic|already/i,
    'P2.2: worker must never allow reinstalling an already-used epoch after clearKeys()',
  );

  // Installing newer epoch 1 succeeds after standalone clearKeys()
  await ctrl.installKeys(1, keyBytes(0x55), ivBytes(0x77), keyBytes(0x66), ivBytes(0x88), false);

  // P3 #9: Standalone activateSendEpoch immediately followed by clearKeys() + epoch 2 install
  // MUST NOT emit a spurious fatal activation error!
  const errorsBeforeClearCancel = errors.length;
  ctrl.activateSendEpoch(1);
  ctrl.clearKeys();
  await ctrl.installKeys(2, keyBytes(0x99), ivBytes(0xaa), keyBytes(0xbb), ivBytes(0xcc), false);
  await flushMicrotasks();
  assert.equal(
    errors.length,
    errorsBeforeClearCancel,
    'P3 #9: standalone clearKeys() cancelling activateSendEpoch must not emit fatal onError',
  );

  // Now fail the ORIGINAL stream attached BEFORE clearKeys() and await its transformError event.
  failPreExistingStream(new Error('injected pre-existing pipeline crash'));
  await waitForCondition(
    () =>
      w._hostMessages.some(
        (m) =>
          m.type === 'transformError' &&
          String(m.error).includes('injected pre-existing pipeline crash'),
      ) && errors.some((e) => e.includes('Call encryption stream failed (encrypt audio)')),
    'pre-existing pipeline transformError after standalone clearKeys()',
  );

  // P2.3: Normal pipe completion emits transformClosed so bridge cleans up transformOwners and
  // intentionallyStoppedTransforms
  const transformId = 77;
  ctrl.transformOwners.set(transformId, {});
  ctrl.intentionallyStoppedTransforms.add(transformId);
  const emptyReadable = new ReadableStream({
    start(controller) {
      controller.close();
    },
  });
  const closedWritable = new WritableStream({});
  w.dispatchRtcTransform({
    readable: emptyReadable,
    writable: closedWritable,
    options: {
      operation: 'encrypt',
      mediaKind: 'audio',
      codecMime: 'audio/opus',
      transformId,
    },
  });
  await waitForCondition(
    () =>
      !ctrl.transformOwners.has(transformId) &&
      !ctrl.intentionallyStoppedTransforms.has(transformId),
    'transformClosed cleanup',
  );

  ctrl.dispose();
}

// ===========================================================================
// P3.6: Multi-codec payload-type map resolves H.264 (Annex-B 0x53) vs VP8 (0x52)
// when `frame.getMetadata().mimeType` is absent
// ===========================================================================
{
  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  const w = ctrl.worker;
  await ctrl.installKeys(0, keyBytes(0xaa), ivBytes(0xcc), keyBytes(0xbb), ivBytes(0xdd), false);

  // Register payload-type map for video encrypt: PT 96 = video/VP8, PT 102 = video/H264
  w.postMessage({
    type: 'setCodecHint',
    operation: 'encrypt',
    mediaKind: 'video',
    mimeType: 'video/VP8',
    payloadTypes: { '96': 'video/VP8', '102': 'video/H264' },
  });
  await flushMicrotasks();

  // Build two synthetic video frames WITHOUT `mimeType` in metadata:
  // Frame A: PT 102 (H.264 Annex-B IDR NAL: 00 00 00 01 65 88 84 21 ...)
  // Frame B: PT 96  (VP8 keyframe payload)
  const h264Payload = new Uint8Array([
    0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
  ]);
  const vp8Payload = new Uint8Array([
    0x10, 0x01, 0x00, 0x9d, 0x01, 0x2a, 0x80, 0x02, 0xe0, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
  ]);
  const frames = [
    {
      type: 'key',
      data: h264Payload.buffer.slice(0),
      getMetadata() {
        return { payloadType: 102 };
      },
    },
    {
      type: 'key',
      data: vp8Payload.buffer.slice(0),
      getMetadata() {
        return { payloadType: 96 };
      },
    },
  ];
  const encryptedOutputs = [];
  const readable = new ReadableStream({
    start(controller) {
      for (const f of frames) controller.enqueue(f);
      controller.close();
    },
  });
  const writable = new WritableStream({
    write(chunk) {
      encryptedOutputs.push(new Uint8Array(chunk.data));
    },
  });
  w.dispatchRtcTransform({
    readable,
    writable,
    options: {
      operation: 'encrypt',
      mediaKind: 'video',
      codecMime: 'video/VP8',
      transformId: 99,
    },
  });
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(encryptedOutputs.length, 2, 'P3.6: both multi-codec video frames encrypted');
  assert.equal(
    encryptedOutputs[0][encryptedOutputs[0].length - 1],
    0x53,
    'P3.6: PT 102 resolved to H.264 Annex-B trailer magic 0x53 despite video/VP8 fallback hint',
  );
  assert.equal(
    encryptedOutputs[1][encryptedOutputs[1].length - 1],
    0x52,
    'P3.6: PT 96 resolved to standard VP8 trailer magic 0x52',
  );
  ctrl.dispose();
}

// ===========================================================================
// P2.1: Bridge rejects wrong response type, wrong epoch, and worker stats errors
// (no fake-zero stats fallback!) + clearKeys() rejects in-flight setKeys()
// ===========================================================================
{
  let responder = null;
  workerFactory = () => {
    let onmessage = null;
    return {
      get onmessage() {
        return onmessage;
      },
      set onmessage(fn) {
        onmessage = fn;
      },
      postMessage(msg) {
        if (responder) responder(msg, (reply) => queueMicrotask(() => onmessage?.({ data: reply })));
      },
      terminate() {},
    };
  };

  const ctrl = new JsCallController('/worker.js', '[]', false, {});

  // Wrong response type for setKeys
  responder = (msg, send) => {
    if (msg.type === 'setKeys') send({ type: 'keysCleared', requestId: msg.requestId });
  };
  await assert.rejects(
    () => ctrl.installKeys(0, keyBytes(1), ivBytes(3), keyBytes(2), ivBytes(4), false),
    /unexpected worker response/i,
    'P2.1: wrong worker reply type must reject',
  );

  // Wrong epoch echoed back
  responder = (msg, send) => {
    if (msg.type === 'setKeys') {
      send({ type: 'keysInstalled', requestId: msg.requestId, epoch: 7, sendActivated: true });
    }
  };
  await assert.rejects(
    () => ctrl.installKeys(0, keyBytes(1), ivBytes(3), keyBytes(2), ivBytes(4), false),
    /unexpected worker response/i,
    'P2.1: mismatched epoch reply must reject',
  );

  // Worker stats error must reject instead of returning fake zeroes
  responder = (msg, send) => {
    if (msg.type === 'getStats') {
      send({ type: 'keysError', requestId: msg.requestId, error: 'worker stats unavailable' });
    }
  };
  await assert.rejects(
    () => ctrl.getStats(),
    /worker stats unavailable/i,
    'P2.1: getStats() must surface worker error instead of returning fake zeroes',
  );

  // P2.2: clearKeys() rejects pending setKeys() requests immediately
  responder = (msg, send) => {
    if (msg.type === 'clearKeys') {
      send({ type: 'keysCleared', requestId: msg.requestId });
    }
    // Intentionally leave setKeys unanswered so clearKeys() must reject it!
  };
  const pendingInstall = ctrl.installKeys(1, keyBytes(1), ivBytes(3), keyBytes(2), ivBytes(4), false);
  await flushMicrotasks();
  ctrl.clearKeys();
  await assert.rejects(pendingInstall, /cleared/i, 'P2.2: clearKeys() rejects pending installKeys');

  ctrl.dispose();
}

// ===========================================================================
// Round 8f L5: Abandoned decrypted plaintext buffer is wiped to all-zeroes in
// `finally` when keys are cleared mid-decryption (and when enqueue throws).
// ===========================================================================
{
  const realWorker = createRealCryptoWorker();
  const sendKey = keyBytes(0x31);
  const sendIv = ivBytes(0x41);
  const recvKey = keyBytes(0x31);
  const recvIv = ivBytes(0x41);
  const installDone = new Promise((resolve, reject) => {
    realWorker.onmessage = ({ data }) => {
      if (data?.type === 'keysInstalled') resolve(data);
      if (data?.type === 'keysError') reject(new Error(data.error));
    };
  });
  realWorker.postMessage({
    type: 'setKeys',
    requestId: 1,
    epoch: 0,
    sendKey,
    sendIv,
    recvKey,
    recvIv,
    deferSendActivation: false,
  });
  await installDone;

  // Encrypt one non-zero synthetic 48-byte audio frame.
  const rawAudio = new Uint8Array(48);
  rawAudio.fill(0xa5);
  const encryptedFrames = [];
  const encReadable = new ReadableStream({
    start(c) {
      c.enqueue({
        type: 'audio',
        data: rawAudio.slice().buffer,
        getMetadata() {
          return {};
        },
      });
      c.close();
    },
  });
  const encWritable = new WritableStream({
    write(frame) {
      encryptedFrames.push(frame);
    },
  });
  realWorker.dispatchRtcTransform({
    readable: encReadable,
    writable: encWritable,
    options: { operation: 'encrypt', mediaKind: 'audio', codecMime: 'audio/opus', transformId: 901 },
  });
  await waitForCondition(() => encryptedFrames.length === 1, 'L5 encrypt synthetic audio frame');

  // Intercept `webcrypto.subtle.decrypt` used inside the worker VM context to capture the returned
  // plaintext ArrayBuffer AND trigger `clearKeys` before decrypt resolves.
  const origDecrypt = webcrypto.subtle.decrypt.bind(webcrypto.subtle);
  let capturedPlaintext = null;
  webcrypto.subtle.decrypt = async (...args) => {
    const buf = await origDecrypt(...args);
    capturedPlaintext = new Uint8Array(buf);
    realWorker.postMessage({ type: 'clearKeys', requestId: 2 });
    return buf;
  };
  try {
    const decryptedFrames = [];
    const decReadable = new ReadableStream({
      start(c) {
        c.enqueue({
          type: 'audio',
          data: encryptedFrames[0].data.slice(0),
          getMetadata() {
            return {};
          },
        });
        c.close();
      },
    });
    const decWritable = new WritableStream({
      write(frame) {
        decryptedFrames.push(frame);
      },
    });
    realWorker.dispatchRtcTransform({
      readable: decReadable,
      writable: decWritable,
      options: { operation: 'decrypt', mediaKind: 'audio', codecMime: 'audio/opus', transformId: 902 },
    });
    await waitForCondition(() => capturedPlaintext !== null, 'L5 decrypt intercepted');
    await flushMicrotasks();
    assert.equal(decryptedFrames.length, 0, 'L5: frame dropped after clearKeys during decrypt');
    assert.equal(capturedPlaintext.byteLength, 48);
    assert.ok(
      capturedPlaintext.every((b) => b === 0),
      'L5: abandoned plaintext buffer must be zeroed in finally',
    );
  } finally {
    webcrypto.subtle.decrypt = origDecrypt;
  }

  // Round 8f Diff-Review P3-5: Use a fresh real crypto worker and verify that if frame delivery
  // throws on BOTH zero-prefix audio AND prefixed VP8 video frames, the abandoned plaintext buffer
  // is wiped to all-zeroes in `finally`!
  const realWorker2 = createRealCryptoWorker();
  const reinstallDone = new Promise((resolve, reject) => {
    realWorker2.onmessage = ({ data }) => {
      if (data?.type === 'keysInstalled') resolve(data);
      if (data?.type === 'keysError') reject(new Error(data.error));
    };
  });
  realWorker2.postMessage({
    type: 'setKeys',
    requestId: 1,
    epoch: 0,
    sendKey: keyBytes(0x31),
    sendIv: ivBytes(0x41),
    recvKey: keyBytes(0x31),
    recvIv: ivBytes(0x41),
    deferSendActivation: false,
  });
  await reinstallDone;

  // Encrypt one VP8 keyframe (10-byte unencrypted prefix + 40-byte payload).
  const rawVideo = new Uint8Array(50);
  rawVideo[0] = 0x00; // VP8 keyframe bit 0 === 0 -> 10-byte prefix
  rawVideo.fill(0x5a, 10);
  const encVideoFrames = [];
  realWorker2.dispatchRtcTransform({
    readable: new ReadableStream({
      start(c) {
        c.enqueue({
          type: 'key',
          data: rawVideo.slice().buffer,
          getMetadata() {
            return {};
          },
        });
        c.close();
      },
    }),
    writable: new WritableStream({
      write(frame) {
        encVideoFrames.push(frame);
      },
    }),
    options: { operation: 'encrypt', mediaKind: 'video', codecMime: 'video/VP8', transformId: 903 },
  });
  await waitForCondition(() => encVideoFrames.length === 1, 'P3-5 encrypt synthetic VP8 keyframe');

  // Decrypt with a throwing/aborted frame setter so decrypt throws after decrypting!
  // Zero-prefix audio path:
  const origDecrypt2 = webcrypto.subtle.decrypt.bind(webcrypto.subtle);
  let audioPlain = null;
  let videoPlain = null;
  webcrypto.subtle.decrypt = async (...args) => {
    const buf = await origDecrypt2(...args);
    if (!audioPlain) {
      audioPlain = new Uint8Array(buf);
    } else {
      videoPlain = new Uint8Array(buf);
    }
    return buf;
  };
  try {
    const throwingAudioFrame = {
      type: 'audio',
      get data() {
        return this._data;
      },
      set data(v) {
        this._data = v;
        throw new Error('simulated enqueue/data setter failure');
      },
      _data: encryptedFrames[0].data.slice(0),
      getMetadata() {
        return {};
      },
    };
    realWorker2.dispatchRtcTransform({
      readable: new ReadableStream({
        start(c) {
          c.enqueue(throwingAudioFrame);
          c.close();
        },
      }),
      writable: new WritableStream({ write() {} }),
      options: { operation: 'decrypt', mediaKind: 'audio', codecMime: 'audio/opus', transformId: 904 },
    });
    await waitForCondition(() => audioPlain !== null, 'P3-5 audio decrypt intercepted');
    await flushMicrotasks();
    assert.ok(
      audioPlain.every((b) => b === 0),
      'P3-5: audio plaintext zeroed in finally when frame assignment/enqueue throws',
    );

    const throwingVideoFrame = {
      type: 'key',
      get data() {
        return this._data;
      },
      set data(v) {
        this._data = v;
        throw new Error('simulated video enqueue/data setter failure');
      },
      _data: encVideoFrames[0].data.slice(0),
      getMetadata() {
        return {};
      },
    };
    realWorker2.dispatchRtcTransform({
      readable: new ReadableStream({
        start(c) {
          c.enqueue(throwingVideoFrame);
          c.close();
        },
      }),
      writable: new WritableStream({ write() {} }),
      options: { operation: 'decrypt', mediaKind: 'video', codecMime: 'video/VP8', transformId: 905 },
    });
    await waitForCondition(() => videoPlain !== null, 'P3-5 video decrypt intercepted');
    await flushMicrotasks();
    assert.ok(
      videoPlain.every((b) => b === 0),
      'P3-5: prefixed video plaintext zeroed in finally when frame assignment/enqueue throws',
    );
  } finally {
    webcrypto.subtle.decrypt = origDecrypt2;
  }
}

await flushMicrotasks();

console.log('ALL_WORKER_RPC_TESTS_PASSED');
