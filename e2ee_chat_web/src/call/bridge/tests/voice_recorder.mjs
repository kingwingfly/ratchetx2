import assert from 'node:assert/strict';

async function flushMicrotasks(rounds = 12) {
  for (let i = 0; i < rounds; i += 1) {
    await Promise.resolve();
  }
}

class FakeTrack {
  constructor(id) {
    this.kind = 'audio';
    this.id = id;
    this.readyState = 'live';
    this.onended = null;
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
}

class FakeAudioContext {
  constructor() {
    this.state = 'running';
    this.sampleRate = 48000;
    this.destination = {};
  }
  resume() {
    return Promise.resolve();
  }
  createBuffer() {
    return {};
  }
  createBufferSource() {
    return { buffer: null, connect() {}, start() {} };
  }
  createMediaStreamSource() {
    return {
      disconnected: false,
      connect() {},
      disconnect() {
        this.disconnected = true;
      },
    };
  }
  createAnalyser() {
    return {
      fftSize: 256,
      getFloatTimeDomainData(buf) {
        buf.fill(0.1);
      },
    };
  }
}

class FakeEventTarget {
  constructor() {
    this._listeners = new Map();
  }
  addEventListener(type, fn) {
    if (!this._listeners.has(type)) this._listeners.set(type, new Set());
    this._listeners.get(type).add(fn);
  }
  removeEventListener(type, fn) {
    this._listeners.get(type)?.delete(fn);
  }
  dispatch(type) {
    const set = this._listeners.get(type);
    if (!set) return;
    for (const fn of [...set]) fn({ type, target: this });
  }
  listenerCount(type) {
    return this._listeners.get(type)?.size || 0;
  }
}

let fakeNow = 1000;
Object.defineProperty(globalThis, 'performance', {
  configurable: true,
  value: { now: () => fakeNow },
});

const doc = new FakeEventTarget();
globalThis.document = doc;
globalThis.AudioContext = FakeAudioContext;
globalThis.MediaStream = FakeMediaStream;

let lastTrack = null;
Object.defineProperty(globalThis, 'navigator', {
  configurable: true,
  value: {
    mediaDevices: {
      getUserMedia: async () => {
        lastTrack = new FakeTrack(`voice-mic-${Math.random()}`);
        return new FakeMediaStream([lastTrack]);
      },
    },
  },
});

let mediaRecorderFactory = null;
class FakeMediaRecorder {
  constructor(stream, options) {
    this.stream = stream;
    this.options = options || null;
    this.state = 'inactive';
    this.mimeType = options?.mimeType || '';
    this.ondataavailable = null;
    this.onstop = null;
    this.onerror = null;
    if (mediaRecorderFactory) {
      mediaRecorderFactory(this, options);
    }
  }
  start() {
    if (this._startError) {
      throw this._startError;
    }
    this.state = 'recording';
  }
  stop() {
    if (this._onStopEmitSize > 0) {
      this.emitChunk(this._onStopEmitSize, this._onStopEmitMime || this.mimeType || 'audio/webm;codecs=opus');
    }
    this.state = 'inactive';
    queueMicrotask(() => this.onstop?.());
  }
  pause() {
    this.state = 'paused';
  }
  resume() {
    this.state = 'recording';
  }
  emitChunk(size, type = '') {
    this.ondataavailable?.({ data: new Blob([new Uint8Array(size)], { type }) });
  }
  fireUnexpectedStop() {
    this.state = 'inactive';
    this.onstop?.();
  }
}
FakeMediaRecorder.isTypeSupported = (mime) =>
  mime === 'audio/webm;codecs=opus' || mime === 'audio/mp4';
globalThis.MediaRecorder = FakeMediaRecorder;

// ===========================================================================
// P2.11 (case A): Unexpected onstop with NO chunks immediately releases mic,
// clears active recording state, and calls onError once
// ===========================================================================
{
  let activeRecorder = null;
  mediaRecorderFactory = (rec) => {
    activeRecorder = rec;
  };
  const maxEvents = [];
  const errors = [];
  await js_voice_start(
    ['audio/webm;codecs=opus'],
    null,
    (unexpected) => maxEvents.push(unexpected),
    (msg) => errors.push(msg),
  );
  assert.equal(js_voice_is_recording(), true);
  const micTrack = lastTrack;
  assert.equal(micTrack.readyState, 'live');

  activeRecorder.fireUnexpectedStop();
  assert.equal(js_voice_is_recording(), false, 'P2.11: js_voice_is_recording() false immediately');
  assert.equal(micTrack.readyState, 'ended', 'P2.11: mic track released immediately');
  assert.equal(doc.listenerCount('visibilitychange'), 0, 'P2.11: visibility listener detached');
  assert.deepEqual(maxEvents, [], 'P2.11: empty unexpected stop does not trigger preview');
  assert.equal(errors.length, 1, 'P2.11: onError called once for empty unexpected stop');
}

// ===========================================================================
// P2.11 (case B): Unexpected onstop WITH partial chunks releases mic immediately,
// emits onMaxReached(true), and js_voice_stop() resolves with stopStatus='stop_error'
// ===========================================================================
{
  let activeRecorder = null;
  mediaRecorderFactory = (rec) => {
    activeRecorder = rec;
  };
  const maxEvents = [];
  const errors = [];
  await js_voice_start(
    ['audio/webm;codecs=opus'],
    null,
    (unexpected) => maxEvents.push(unexpected),
    (msg) => errors.push(msg),
  );
  const micTrack = lastTrack;
  activeRecorder.emitChunk(128, 'audio/webm;codecs=opus');

  activeRecorder.fireUnexpectedStop();
  assert.equal(js_voice_is_recording(), false, 'P2.11: partial unexpected stop flips is_recording false');
  assert.equal(micTrack.readyState, 'ended', 'P2.11: mic track released immediately');
  assert.deepEqual(maxEvents, [true], 'P2.11: onMaxReached(true) notifies unexpected partial stop');
  assert.deepEqual(errors, []);

  const result = await js_voice_stop();
  assert.equal(result.stopStatus, 'stop_error', 'P2.11: partial unexpected stop forces preview via stop_error');
  assert.equal(result.blob.size, 128);
}

// ===========================================================================
// P2.12: Throwing `new Blob(...)` during finish() still settles stopPromise
// cleanly (rejecting instead of hanging forever) and releases mic + listeners
// ===========================================================================
{
  let activeRecorder = null;
  mediaRecorderFactory = (rec) => {
    activeRecorder = rec;
  };
  await js_voice_start(['audio/webm;codecs=opus'], null, null, null);
  const micTrack = lastTrack;
  activeRecorder.emitChunk(64, 'audio/webm;codecs=opus');

  const OrigBlob = globalThis.Blob;
  globalThis.Blob = class {
    constructor() {
      throw new Error('simulated OOM during Blob construction');
    }
  };
  await assert.rejects(
    () => js_voice_stop(),
    /simulated OOM/,
    'P2.12: finish() must reject stopPromise if Blob constructor throws',
  );
  globalThis.Blob = OrigBlob;

  assert.equal(micTrack.readyState, 'ended', 'P2.12: mic released in finally even when Blob throws');
  assert.equal(js_voice_is_recording(), false, 'P2.12: activeVoiceRec cleared on finalization error');
  assert.equal(doc.listenerCount('visibilitychange'), 0);
}

// ===========================================================================
// P2.13: Ordered candidate fallback across constructor AND synchronous start()
// failure, plus default-constructor fallbackMime === ''
// ===========================================================================
{
  const attempts = [];
  let startedRec = null;
  mediaRecorderFactory = (rec, opts) => {
    attempts.push(opts ? `${opts.mimeType || ''}:${opts.audioBitsPerSecond || ''}` : 'default');
    if (opts?.mimeType === 'audio/webm;codecs=opus' && opts?.audioBitsPerSecond) {
      throw new Error('NotSupportedError: ctor rejects bitrate');
    }
    if (opts?.mimeType === 'audio/webm;codecs=opus') {
      rec._startError = new Error('NotSupportedError: start() rejects webm');
      return;
    }
    if (opts?.mimeType === 'audio/mp4') {
      rec._startError = new Error('NotSupportedError: start() rejects mp4');
      return;
    }
    // Default constructor succeeds with empty mimeType!
    rec.mimeType = '';
    startedRec = rec;
  };

  await js_voice_start(['audio/webm;codecs=opus', 'audio/mp4'], null, null, null);
  assert.deepEqual(
    attempts,
    [
      'audio/webm;codecs=opus:32000',
      'audio/webm;codecs=opus:',
      'audio/mp4:32000',
      'audio/mp4:',
      'default',
    ],
    'P2.13: tries all candidates with and without bitrate across ctor & start() before default ctor',
  );
  assert.ok(startedRec, 'P2.13: default constructor recorder started');

  startedRec.emitChunk(32, '');
  const res = await js_voice_stop();
  assert.equal(res.observedMime, '', 'P2.13: default ctor with empty chunk type yields empty observedMime');
  assert.equal(
    res.fallbackMime,
    '',
    'P2.13: default ctor MUST NOT fabricate first candidate as fallbackMime',
  );
}

// ===========================================================================
// P3.12: 50 MiB recorded-bytes cap AND visibilitychange duration cap enforce
// max-reached cleanly even when background timers are throttled
// ===========================================================================
{
  // (a) Recorded byte cap (50 MiB)
  let activeRecorder = null;
  mediaRecorderFactory = (rec) => {
    activeRecorder = rec;
  };
  const maxEventsA = [];
  await js_voice_start(['audio/webm;codecs=opus'], null, (u) => maxEventsA.push(u), null);
  activeRecorder.emitChunk(50 * 1024 * 1024, 'audio/webm;codecs=opus');
  assert.deepEqual(maxEventsA, [false], 'P3.12: reaching 50 MiB byte cap triggers onMaxReached(false)');
  js_voice_cancel_active();

  // (b) visibilitychange enforces 10-minute duration cap without waiting for interval tick
  const maxEventsB = [];
  fakeNow = 10_000;
  await js_voice_start(['audio/webm;codecs=opus'], null, (u) => maxEventsB.push(u), null);
  fakeNow = 10_000 + 10 * 60 * 1000 + 1;
  doc.dispatch('visibilitychange');
  assert.deepEqual(
    maxEventsB,
    [false],
    'P3.12: visibilitychange triggers onMaxReached(false) when duration cap elapsed in background',
  );
  js_voice_cancel_active();
  // (c) P2 #8b: Single terminal chunk > 50 MiB arriving AFTER explicit stop() MUST reject cleanly
  mediaRecorderFactory = (rec) => {
    rec._onStopEmitSize = 50 * 1024 * 1024 + 1;
    rec._onStopEmitMime = 'audio/webm;codecs=opus';
  };
  await js_voice_start(['audio/webm;codecs=opus'], null, null, null);
  await assert.rejects(
    () => js_voice_stop(),
    /50 MiB/i,
    'P2 #8b: oversized terminal chunk after explicit stop() must reject instead of returning complete',
  );
  assert.equal(js_voice_is_recording(), false);

  // (d) P2 #8a: Microphone track.onended preserves terminal audio chunk into preview (`stop_error`)
  mediaRecorderFactory = (rec) => {
    rec._onStopEmitSize = 160;
    rec._onStopEmitMime = 'audio/webm;codecs=opus';
  };
  const interruptedMax = [];
  const interruptedErrs = [];
  await js_voice_start(
    ['audio/webm;codecs=opus'],
    null,
    (unexpected) => interruptedMax.push(unexpected),
    (msg) => interruptedErrs.push(msg),
  );
  const micTrackA = lastTrack;
  micTrackA.stop();
  micTrackA.onended?.();
  assert.equal(js_voice_is_recording(), false, 'P2 #8a: is_recording immediately false on track.onended');
  await flushMicrotasks(20);
  assert.deepEqual(interruptedMax, [true], 'P2 #8a: recovered audio routed to preview via onMaxReached(true)');
  assert.deepEqual(interruptedErrs, []);
  const recovered = await js_voice_stop();
  assert.equal(recovered.stopStatus, 'stop_error');
  assert.equal(recovered.blob.size, 160);

  // (e) P2 #8a empty case: track.onended with zero terminal bytes notifies onError once
  mediaRecorderFactory = (rec) => {
    rec._onStopEmitSize = 0;
  };
  const emptyMax = [];
  const emptyErrs = [];
  await js_voice_start(
    ['audio/webm;codecs=opus'],
    null,
    (unexpected) => emptyMax.push(unexpected),
    (msg) => emptyErrs.push(msg),
  );
  const micTrackB = lastTrack;
  micTrackB.stop();
  micTrackB.onended?.();
  await flushMicrotasks(20);
  assert.deepEqual(emptyMax, []);
  assert.equal(emptyErrs.length, 1, 'P2 #8a: empty track.onended notifies onError once');
}

await flushMicrotasks();

console.log('ALL_VOICE_RECORDER_TESTS_PASSED');
