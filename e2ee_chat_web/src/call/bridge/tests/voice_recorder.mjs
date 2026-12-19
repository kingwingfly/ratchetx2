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

// ===========================================================================
// P1-01 (case F): MediaRecorder.onerror after flushed chunks recovers partial
// audio into preview (`stopStatus: 'stop_error'`) instead of discarding it
// ===========================================================================
{
  let activeRecorder = null;
  let startedTimeslice = undefined;
  mediaRecorderFactory = (rec) => {
    activeRecorder = rec;
    const origStart = rec.start.bind(rec);
    rec.start = (timeslice) => {
      startedTimeslice = timeslice;
      origStart(timeslice);
    };
    rec._onStopEmitSize = 128;
    rec._onStopEmitMime = 'audio/webm;codecs=opus';
  };
  const maxEvents = [];
  const errEvents = [];
  await js_voice_start(
    ['audio/webm;codecs=opus'],
    null,
    (unexpected) => maxEvents.push(unexpected),
    (msg) => errEvents.push(msg),
  );
  assert.equal(startedTimeslice, 1000, 'P1-01: non-MP4 recording starts with 1000ms timeslice');
  activeRecorder.emitChunk(512, 'audio/webm;codecs=opus');
  activeRecorder.onerror?.({ error: { message: 'MediaRecorder encoder hiccup' } });
  await flushMicrotasks(20);
  assert.deepEqual(maxEvents, [true], 'P1-01: onerror with flushed chunks recovers into preview');
  assert.deepEqual(errEvents, [], 'P1-01: recovered onerror does not discard via onError');
  const recovered = await js_voice_stop();
  assert.equal(recovered.stopStatus, 'stop_error');
  assert.equal(recovered.blob.size, 640);
}

// ===========================================================================
// P1-01 (case G): Recorder becoming `inactive` BEFORE queued final
// `ondataavailable` + `onstop` retains the terminal 128-byte chunk
// ===========================================================================
{
  let activeRecorder = null;
  mediaRecorderFactory = (rec) => {
    activeRecorder = rec;
  };
  const maxEvents = [];
  const errEvents = [];
  await js_voice_start(
    ['audio/webm;codecs=opus'],
    null,
    (unexpected) => maxEvents.push(unexpected),
    (msg) => errEvents.push(msg),
  );
  activeRecorder.emitChunk(512, 'audio/webm;codecs=opus');
  // Simulate browser flipping state to `inactive` BEFORE queued dataavailable + onstop fire!
  activeRecorder.state = 'inactive';
  lastTrack.stop();
  lastTrack.onended?.();
  // Queued final chunk and stop event arrive right afterward:
  activeRecorder.emitChunk(128, 'audio/webm;codecs=opus');
  activeRecorder.onstop?.();
  await flushMicrotasks(20);
  assert.deepEqual(maxEvents, [true], 'P1-01: inactive-before-final-chunk recovers into preview');
  assert.deepEqual(errEvents, []);
  const recovered = await js_voice_stop();
  assert.equal(recovered.stopStatus, 'stop_error');
  assert.equal(recovered.blob.size, 640, 'P1-01: final 128-byte chunk retained (512 + 128)');
}

// ===========================================================================
// P1-01 (case H): Explicit cancellation during interrupted recovery discards
// audio cleanly without invoking preview or error callbacks
// ===========================================================================
{
  let activeRecorder = null;
  mediaRecorderFactory = (rec) => {
    activeRecorder = rec;
    // Delay stop settlement until cancel runs
    rec.stop = () => {
      rec.state = 'inactive';
    };
  };
  const maxEvents = [];
  const errEvents = [];
  await js_voice_start(
    ['audio/webm;codecs=opus'],
    null,
    (unexpected) => maxEvents.push(unexpected),
    (msg) => errEvents.push(msg),
  );
  activeRecorder.emitChunk(512, 'audio/webm;codecs=opus');
  activeRecorder.onerror?.({ error: { message: 'transient error' } });
  js_voice_cancel_active();
  await flushMicrotasks(20);
  assert.deepEqual(maxEvents, [], 'P1-01: explicit cancel suppresses preview callback');
  assert.deepEqual(errEvents, [], 'P1-01: explicit cancel suppresses error callback');
  assert.equal(js_voice_is_recording(), false);
}

// ===========================================================================
// P1-01 (case I): Tick timer observing `inactive` BEFORE queued terminal
// `ondataavailable` + `onstop` keeps listeners alive and retains final bytes
// ===========================================================================
{
  let activeRecorder = null;
  mediaRecorderFactory = (rec) => {
    activeRecorder = rec;
  };
  const maxEvents = [];
  const errEvents = [];
  await js_voice_start(
    ['audio/webm;codecs=opus'],
    null,
    (unexpected) => maxEvents.push(unexpected),
    (msg) => errEvents.push(msg),
  );
  activeRecorder.emitChunk(512, 'audio/webm;codecs=opus');
  activeRecorder.state = 'inactive';
  // Let the 100ms voice tick timer fire and observe `inactive` before final chunk arrives.
  await new Promise((r) => setTimeout(r, 130));
  activeRecorder.emitChunk(128, 'audio/webm;codecs=opus');
  activeRecorder.onstop?.();
  await flushMicrotasks(20);
  assert.deepEqual(maxEvents, [true], 'P1-01: timer-observed inactive recovers into preview');
  assert.deepEqual(errEvents, []);
  const recovered = await js_voice_stop();
  assert.equal(recovered.stopStatus, 'stop_error');
  assert.equal(recovered.blob.size, 640, 'P1-01: timer path retains terminal 128-byte chunk');
}

// ===========================================================================
// P1-01 (case J): User clicks Send (`js_voice_stop`) AFTER unexpected
// `inactive` before queued `onstop` -> MUST resolve `stop_error` (not complete)
// ===========================================================================
{
  let activeRecorder = null;
  mediaRecorderFactory = (rec) => {
    activeRecorder = rec;
  };
  await js_voice_start(['audio/webm;codecs=opus'], null, null, null);
  activeRecorder.emitChunk(512, 'audio/webm;codecs=opus');
  activeRecorder.state = 'inactive';
  const stopPromise = js_voice_stop();
  activeRecorder.emitChunk(128, 'audio/webm;codecs=opus');
  activeRecorder.onstop?.();
  const res = await stopPromise;
  assert.equal(
    res.stopStatus,
    'stop_error',
    'P1-01: explicit stop after unexpected inactivity must force preview (stop_error)',
  );
  assert.equal(res.blob.size, 640);
}

// ===========================================================================
// P1-01 (case K): `onerror` arriving AFTER explicit `js_voice_stop()` while
// awaiting `onstop` marks result `stop_error` and preserves terminal audio
// ===========================================================================
{
  let activeRecorder = null;
  mediaRecorderFactory = (rec) => {
    activeRecorder = rec;
    rec.stop = () => {
      rec.state = 'inactive';
      // Defer error + terminal chunk + stop until caller triggers them.
    };
  };
  await js_voice_start(['audio/webm;codecs=opus'], null, null, null);
  activeRecorder.emitChunk(512, 'audio/webm;codecs=opus');
  const stopPromise = js_voice_stop();
  activeRecorder.onerror?.({ error: { message: 'post-stop encoder error' } });
  activeRecorder.emitChunk(128, 'audio/webm;codecs=opus');
  activeRecorder.onstop?.();
  const res = await stopPromise;
  assert.equal(
    res.stopStatus,
    'stop_error',
    'P1-01: encoder error during pending stop must force preview (stop_error)',
  );
  assert.equal(res.blob.size, 640);
}

// ===========================================================================
// P3-09 (case L): Unknown/default empty-MIME recorder fallback omits timeslice
// so Safari default-constructor MP4 is never fragmented
// ===========================================================================
{
  let startedTimeslice = 'unset';
  mediaRecorderFactory = (rec, options) => {
    if (options && options.mimeType) {
      rec.start = () => {
        throw new Error('NotSupportedError: explicit mimeType rejected');
      };
      return;
    }
    rec.mimeType = '';
    const origStart = rec.start.bind(rec);
    rec.start = (timeslice) => {
      startedTimeslice = timeslice;
      origStart(timeslice);
    };
    rec._onStopEmitSize = 64;
    rec._onStopEmitMime = 'audio/mp4';
  };
  await js_voice_start(['audio/webm;codecs=opus'], null, null, null);
  assert.equal(
    startedTimeslice,
    undefined,
    'unknown/default MIME constructor must omit timeslice',
  );
  const res = await js_voice_stop();
  assert.equal(res.stopStatus, 'complete');
}

// ===========================================================================
// Round 8d diff P2 (case M): Interrupted JS finalization immediately reports
// `js_voice_is_finalizing() === true` before terminal `onstop` fires, so a
// call arriving in that window skips cancel and `js_voice_stop()` recovers
// the full 640-byte clip as `stop_error`
// ===========================================================================
{
  let activeRecorder = null;
  mediaRecorderFactory = (rec) => {
    activeRecorder = rec;
    rec.stop = () => {
      rec.state = 'inactive';
      // Delay terminal chunk + `onstop` until caller triggers them.
    };
  };
  const maxEvents = [];
  const errors = [];
  await js_voice_start(
    ['audio/webm;codecs=opus'],
    null,
    (unexpected) => maxEvents.push(unexpected),
    (msg) => errors.push(msg),
  );
  assert.equal(js_voice_is_finalizing(), false);
  fakeNow += 2600;
  activeRecorder.emitChunk(512, 'audio/webm;codecs=opus');
  // Simulate track interruption before `stop_and_collect()` has been called.
  lastTrack.onended?.();
  assert.equal(
    js_voice_is_finalizing(),
    true,
    'JS interrupted finalization must report finalizing immediately before terminal onstop',
  );
  // Incoming call path checks `js_voice_is_finalizing()` and adopts finalization via `js_voice_stop()`
  // instead of cancelling.
  const stopPromise = js_voice_stop();
  activeRecorder.emitChunk(128, 'audio/webm;codecs=opus');
  activeRecorder.onstop?.();
  const res = await stopPromise;
  assert.equal(res.stopStatus, 'stop_error');
  assert.equal(res.blob.size, 640);
  assert.equal(res.durationMs, 2600);
  assert.deepEqual(errors, []);
  assert.equal(js_voice_is_finalizing(), false);
}

await flushMicrotasks();

console.log('ALL_VOICE_RECORDER_TESTS_PASSED');
