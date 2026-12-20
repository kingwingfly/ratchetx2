import assert from 'node:assert/strict';

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function flushMicrotasks(rounds = 12) {
  for (let i = 0; i < rounds; i += 1) {
    await Promise.resolve();
  }
}

class FakeTrack {
  constructor(kind, id, deviceId = null, facingMode = null) {
    this.kind = kind;
    this.id = id;
    this.label = id;
    this.enabled = true;
    this.readyState = 'live';
    this._deviceId = deviceId;
    this._facingMode = facingMode;
    this.onended = null;
    this.onmute = null;
    this.onunmute = null;
  }
  getSettings() {
    const s = {};
    if (this._deviceId) s.deviceId = this._deviceId;
    if (this._facingMode) s.facingMode = this._facingMode;
    return s;
  }
  stop() {
    this.readyState = 'ended';
  }
  fireEnded() {
    this.readyState = 'ended';
    if (typeof this.onended === 'function') {
      this.onended();
    }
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
  getTrackById(id) {
    return this._tracks.find((t) => t.id === id) || null;
  }
  addTrack(track) {
    if (!this._tracks.includes(track)) {
      this._tracks.push(track);
    }
  }
  removeTrack(track) {
    this._tracks = this._tracks.filter((t) => t !== track);
  }
}

let mixedCounter = 0;
let audioCtxStateOverride = 'running';
let audioCtxResumeReject = false;
let audioCtxStaySuspended = false;
let activeOscillators = [];

class FakeAudioContext {
  constructor() {
    this.state = audioCtxStateOverride;
    this.sampleRate = 48000;
    this.currentTime = 0;
    this.destination = {};
  }
  resume() {
    if (audioCtxResumeReject) {
      return Promise.reject(new Error('AudioContext resume blocked'));
    }
    if (!audioCtxStaySuspended) {
      this.state = 'running';
    }
    return Promise.resolve();
  }
  createBuffer() {
    return {};
  }
  createBufferSource() {
    return { buffer: null, connect() {}, start() {} };
  }
  createOscillator() {
    const osc = {
      type: 'sine',
      frequency: { value: 440 },
      stopped: false,
      disconnected: false,
      connect() {},
      start() {},
      stop() {
        this.stopped = true;
      },
      disconnect() {
        this.disconnected = true;
      },
    };
    activeOscillators.push(osc);
    return osc;
  }
  createAnalyser() {
    return {
      fftSize: 256,
      getFloatTimeDomainData() {},
    };
  }
  createMediaStreamSource(stream) {
    return {
      stream,
      track: stream.getAudioTracks()[0] || null,
      disconnected: false,
      connect() {},
      disconnect() {
        this.disconnected = true;
      },
    };
  }
  createGain() {
    return {
      gain: {
        value: 1,
        setValueAtTime() {},
        exponentialRampToValueAtTime() {},
      },
      disconnected: false,
      connect() {},
      disconnect() {
        this.disconnected = true;
      },
    };
  }
  createMediaStreamDestination() {
    mixedCounter += 1;
    const mixedTrack = new FakeTrack('audio', `mixed-${mixedCounter}`);
    return {
      stream: new FakeMediaStream([mixedTrack]),
    };
  }
}

class FakeWorker {
  constructor() {
    this.onmessage = null;
    this.onerror = null;
    this.onmessageerror = null;
    this.messages = [];
  }
  postMessage(msg) {
    this.messages.push(msg);
    if (msg && msg.requestId !== undefined) {
      queueMicrotask(() => {
        if (msg.type === 'setKeys') {
          this.onmessage?.({
            data: {
              type: 'keysInstalled',
              requestId: msg.requestId,
              epoch: msg.epoch,
              sendActivated: !Boolean(msg.deferSendActivation),
            },
          });
        } else if (msg.type === 'activateSendEpoch') {
          this.onmessage?.({
            data: {
              type: 'sendEpochActivated',
              requestId: msg.requestId,
              epoch: msg.epoch,
              activated: true,
            },
          });
        } else if (msg.type === 'clearKeys') {
          this.onmessage?.({
            data: { type: 'keysCleared', requestId: msg.requestId },
          });
        } else if (msg.type === 'getStats') {
          this.onmessage?.({
            data: {
              type: 'stats',
              requestId: msg.requestId,
              encrypted: 0,
              decrypted: 0,
              dropped: 0,
              activeSendEpoch: null,
            },
          });
        }
      });
    }
  }
  terminate() {}
}

let transformCtorShouldThrow = false;
class FakeRTCRtpScriptTransform {
  constructor(worker, options) {
    if (transformCtorShouldThrow) {
      throw new Error('forced transform construction failure');
    }
    this.worker = worker;
    this.options = options;
  }
}

class FakeSender {
  constructor(track, kind, pc) {
    this.track = track || null;
    this._kind = kind || track?.kind || 'audio';
    this.transform = null;
    this._pc = pc;
  }
  async replaceTrack(nextTrack) {
    if (this._pc._replaceTrackHook) {
      await this._pc._replaceTrackHook(this, nextTrack);
    }
    this.track = nextTrack;
  }
  getParameters() {
    return { codecs: [] };
  }
}

class FakeReceiver {
  constructor(kind) {
    this.track = new FakeTrack(kind, `remote-${kind}`);
    this.transform = null;
  }
  getParameters() {
    return { codecs: [] };
  }
}

class FakeTransceiver {
  constructor(kind, sender, direction = 'sendrecv', createdByAddTrack = false) {
    this.mid = null;
    this.direction = direction;
    this.currentDirection = null;
    this.stopped = undefined; // Test standard-only `direction === 'stopped'` when needed
    this.sender = sender;
    this.receiver = new FakeReceiver(kind);
    this._kind = kind;
    this._createdByAddTrack = createdByAddTrack;
  }
  stop() {
    this.direction = 'stopped';
    this.currentDirection = 'stopped';
  }
}

class FakeRTCPeerConnection {
  constructor() {
    this.signalingState = 'stable';
    this.iceConnectionState = 'connected';
    this.connectionState = 'connected';
    this.localDescription = null;
    this.remoteDescription = null;
    this._transceivers = [];
    this._nextMid = 0;
    this._replaceTrackHook = null;
    this._createOfferHook = null;
    this._createAnswerHook = null;
    this._setLocalHook = null;
    this._setRemoteHook = null;
    this._addIceHook = null;
    this._addedIce = [];
    this._pendingLocalMids = new Set();
    this._setLocalCalls = 0;
    this._rollbackCalls = 0;
    this._opQueue = Promise.resolve();
  }
  getTransceivers() {
    return this._transceivers;
  }
  addTrack(track) {
    const sender = new FakeSender(track, track.kind, this);
    const t = new FakeTransceiver(track.kind, sender, 'sendrecv', true);
    this._transceivers.push(t);
    return sender;
  }
  addTransceiver(trackOrKind, init = {}) {
    const isTrack = typeof trackOrKind !== 'string';
    const kind = isTrack ? trackOrKind.kind : trackOrKind;
    const track = isTrack ? trackOrKind : null;
    const sender = new FakeSender(track, kind, this);
    const t = new FakeTransceiver(kind, sender, init.direction || 'sendrecv', false);
    this._transceivers.push(t);
    return t;
  }
  removeTrack(sender) {
    sender.track = null;
  }
  createDataChannel(label) {
    return { label, readyState: 'open', send() {}, close() {} };
  }
  _buildSdp(ufrag = 'locufrag') {
    const lines = ['v=0', `a=ice-ufrag:${ufrag}`];
    for (const t of this._transceivers) {
      if (t.stopped === true || t.direction === 'stopped' || t.currentDirection === 'stopped') continue;
      if (t.mid === null) {
        t.mid = String(this._nextMid++);
        this._pendingLocalMids.add(t.mid);
      }
      lines.push(`m=${t._kind} 9 UDP/TLS/RTP/SAVPF 96`);
      lines.push(`a=mid:${t.mid}`);
    }
    return lines.join('\r\n') + '\r\n';
  }
  async createOffer() {
    if (this._createOfferHook) {
      await this._createOfferHook();
    }
    return { type: 'offer', sdp: this._buildSdp('locufrag') };
  }
  _serializeOp(fn) {
    const next = this._opQueue.then(fn, fn);
    this._opQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }
  async createAnswer() {
    return await this._serializeOp(async () => {
      if (this._createAnswerHook) {
        await this._createAnswerHook();
      }
      if (this.signalingState !== 'have-remote-offer') {
        throw new Error(`InvalidStateError: createAnswer in ${this.signalingState}`);
      }
      return { type: 'answer', sdp: this._buildSdp('ansufrag') };
    });
  }
  async setLocalDescription(desc) {
    return await this._serializeOp(async () => {
      if (this._setLocalHook) {
        await this._setLocalHook(desc);
      }
      this._setLocalCalls += 1;
      if (desc.type === 'rollback') {
        this._rollbackCalls += 1;
        this._pendingLocalMids.clear();
        this.localDescription = null;
        this.signalingState = 'stable';
        return;
      }
      this.localDescription = desc;
      if (desc.type === 'offer') {
        this.signalingState = 'have-local-offer';
      } else if (desc.type === 'answer') {
        this.signalingState = 'stable';
      }
    });
  }
  async setRemoteDescription(desc) {
    return await this._serializeOp(async () => {
      if (this._setRemoteHook) {
        await this._setRemoteHook(desc);
      }
      if (desc.type === 'rollback') {
        this._rollbackCalls += 1;
        this.remoteDescription = this._currentRemoteDescription || null;
        this.signalingState = 'stable';
        return;
      }
      this.remoteDescription = desc;
      if (desc.type === 'offer') {
        this.signalingState = 'have-remote-offer';
      } else if (desc.type === 'answer') {
        this._currentRemoteDescription = desc;
        this.signalingState = 'stable';
      }
    });
  }
  async addIceCandidate(init) {
    if (this._addIceHook) {
      await this._addIceHook(init);
    }
    this._addedIce.push(init);
  }
  close() {
    this.signalingState = 'closed';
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
}

class FakeMediaElement extends FakeEventTarget {
  constructor(id, opts = {}) {
    super();
    this.id = id;
    this.isConnected = opts.isConnected ?? true;
    this.hidden = false;
    this.srcObject = null;
    this.muted = Boolean(opts.muted);
    this.paused = false;
    this.readyState = 2;
    this.videoWidth = 640;
    this._sinkErr = opts.sinkErr || null;
    this._sinkId = '';
    this._sinkCalls = [];
    this._requestPipGate = null;
    if (opts.hasStandardPip) {
      this.requestPictureInPicture = async () => {
        if (this._requestPipGate) {
          const g = this._requestPipGate;
          this._requestPipGate = null;
          await g;
        }
        globalThis.document.pictureInPictureElement = this;
        this.dispatch('enterpictureinpicture');
        return { width: 320, height: 180 };
      };
    }
  }
  closest() {
    return null;
  }
  play() {
    this.paused = false;
    return Promise.resolve();
  }
  async setSinkId(id) {
    this._sinkCalls.push(id);
    if (this._sinkErr) {
      throw this._sinkErr;
    }
    this._sinkId = id;
  }
}

class FakeDocument extends FakeEventTarget {
  constructor() {
    super();
    this.pictureInPictureEnabled = true;
    this.pictureInPictureElement = null;
    this.visibilityState = 'visible';
    this._elements = new Map();
    this._exitPipCalls = 0;
    this.exitPictureInPicture = async () => {
      this._exitPipCalls += 1;
      const prev = this.pictureInPictureElement;
      this.pictureInPictureElement = null;
      if (prev) prev.dispatch('leavepictureinpicture');
    };
  }
  register(el) {
    el.isConnected = true;
    this._elements.set(el.id, el);
  }
  unregister(id) {
    const el = this._elements.get(id);
    if (el) {
      el.isConnected = false;
      this._elements.delete(id);
    }
  }
  getElementById(id) {
    return this._elements.get(id) || null;
  }
}

FakeSender.prototype.transform = null;
FakeReceiver.prototype.transform = null;
globalThis.MediaStream = FakeMediaStream;
globalThis.AudioContext = FakeAudioContext;
globalThis.Worker = FakeWorker;
globalThis.RTCPeerConnection = FakeRTCPeerConnection;
globalThis.RTCRtpSender = FakeSender;
globalThis.RTCRtpReceiver = FakeReceiver;
globalThis.RTCRtpScriptTransform = FakeRTCRtpScriptTransform;
globalThis.HTMLMediaElement = { prototype: { setSinkId() {} } };
globalThis.HTMLVideoElement = { prototype: {} };
if (!globalThis.crypto || !globalThis.crypto.subtle) {
  Object.defineProperty(globalThis, 'crypto', {
    configurable: true,
    value: { subtle: {} },
  });
}

let nextUserMedia = null;
let nextDisplayMedia = null;
let getUserMediaCalls = 0;
let wakeLockRequests = 0;
let wakeLockSentinels = [];
let mediaSessionObj = null;

function installEnv(doc) {
  globalThis.document = doc;
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: {
      mediaSession: mediaSessionObj,
      wakeLock: {
        request: async () => {
          wakeLockRequests += 1;
          const s = {
            released: false,
            onrelease: null,
            async release() {
              this.released = true;
              if (typeof this.onrelease === 'function') this.onrelease();
            },
          };
          wakeLockSentinels.push(s);
          return s;
        },
      },
      mediaDevices: {
        getUserMedia: async (constraints) => {
          getUserMediaCalls += 1;
          if (!nextUserMedia) throw new Error('unexpected getUserMedia');
          return await nextUserMedia(constraints);
        },
        getDisplayMedia: async () => {
          if (!nextDisplayMedia) throw new Error('unexpected getDisplayMedia');
          return await nextDisplayMedia();
        },
        enumerateDevices: async () => [],
      },
    },
  });
}

const doc = new FakeDocument();
installEnv(doc);

// ===========================================================================
// P1.1 + P1.5: stopMediaAndKeys() synchronously stops pending mic/camera/screen
// tracks & pending mixers AND immediately rejects unsettled WebRTC promises
// ===========================================================================
{
  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  const mic1 = new FakeTrack('audio', 'mic-p11', 'dev-mic-1');
  nextUserMedia = async () => new FakeMediaStream([mic1]);
  await ctrl.startLocalMedia(true, false, 'dev-mic-1', null, null);

  // Start a switchAudioDevice that hangs inside replaceTrack(mic2)
  const mic2 = new FakeTrack('audio', 'mic-p11-2', 'dev-mic-2');
  nextUserMedia = async () => new FakeMediaStream([mic2]);
  const neverSettles = deferred();
  ctrl.pc._replaceTrackHook = () => neverSettles.promise;
  const switchPromise = ctrl.switchAudioDevice('dev-mic-2');
  await flushMicrotasks();

  // Start an unsettled setRemoteDescription() call too (P1.5)
  const srdNeverSettles = deferred();
  ctrl.pc._setRemoteHook = () => srdNeverSettles.promise;
  const srdPromise = ctrl.handleOfferAndCreateAnswer('v=0\r\na=ice-ufrag:rem1\r\n', true);
  await flushMicrotasks();

  // Synchronously stop media & keys BEFORE either promise resolves!
  ctrl.stopMediaAndKeys();
  assert.equal(mic1.readyState, 'ended', 'P1.1: committed mic stopped synchronously');
  assert.equal(mic2.readyState, 'ended', 'P1.1: pending replacement mic stopped synchronously');

  // Both hung promises MUST reject immediately without resolving neverSettles/srdNeverSettles
  await assert.rejects(switchPromise, /disposed|stopped/i);
  await assert.rejects(srdPromise, /disposed|stopped/i);
  ctrl.dispose();
}

// ===========================================================================
// P1.2: Mute pressed during superseded mic rollback keeps restored raw mic muted
// ===========================================================================
{
  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  const mic1 = new FakeTrack('audio', 'mic-p12-1', 'dev-mic-1');
  nextUserMedia = async () => new FakeMediaStream([mic1]);
  await ctrl.startLocalMedia(true, false, 'dev-mic-1', null, null);

  const mic2 = new FakeTrack('audio', 'mic-p12-2', 'dev-mic-2');
  const mic3 = new FakeTrack('audio', 'mic-p12-3', 'dev-mic-3');
  let callIdx = 0;
  nextUserMedia = async () => {
    callIdx += 1;
    return new FakeMediaStream([callIdx === 1 ? mic2 : mic3]);
  };

  const mic2Gate = deferred();
  let rollbackObservedEnabled = null;
  ctrl.pc._replaceTrackHook = async (sender, track) => {
    if (track === mic2) {
      await mic2Gate.promise;
    } else if (track === mic1) {
      rollbackObservedEnabled = mic1.enabled;
    }
  };

  const p2 = ctrl.switchAudioDevice('dev-mic-2');
  await flushMicrotasks();
  // Supersede with mic3 while mic2 is mid-replaceTrack AND mute audio!
  const p3 = ctrl.switchAudioDevice('dev-mic-3');
  ctrl.setAudioMuted(true);
  assert.equal(mic1.enabled, false, 'P1.2: live mic1 muted immediately');
  assert.equal(mic2.enabled, false, 'P1.2: pending mic2 muted immediately');

  mic2Gate.resolve();
  await assert.rejects(p2, /superseded/i);
  await p3;
  assert.equal(ctrl.localAudioTrack, mic3);
  assert.equal(mic3.enabled, false, 'P1.2: final committed mic3 stays muted');
  assert.equal(mic2.readyState, 'ended');
  if (rollbackObservedEnabled !== null) {
    assert.equal(rollbackObservedEnabled, false, 'P1.2: restored mic1 never enabled while muted');
  }
  ctrl.dispose();
}

// ===========================================================================
// P1.3 + P3.14: stopScreenShare synchronously stops display audio while mic
// replaceTrack hangs; ended screen track rejected; mixer rebuild failure emits
// onScreenAudioEnded once
// ===========================================================================
{
  const screenAudioEndedEvents = [];
  const ctrl = new JsCallController('/worker.js', '[]', false, {
    onScreenAudioEnded: () => screenAudioEndedEvents.push(1),
  });
  const mic1 = new FakeTrack('audio', 'mic-p13', 'dev-mic-1');
  nextUserMedia = async () => new FakeMediaStream([mic1]);
  await ctrl.startLocalMedia(true, false, 'dev-mic-1', null, null);

  // Ended display video track must be rejected during startScreenShare
  const deadScrVid = new FakeTrack('video', 'dead-scr');
  deadScrVid.stop();
  nextDisplayMedia = async () => new FakeMediaStream([deadScrVid]);
  await assert.rejects(() => ctrl.startScreenShare(), /ended/i);

  // Start real screen share with audio
  const scrVid = new FakeTrack('video', 'live-scr-vid');
  const scrAud = new FakeTrack('audio', 'live-scr-aud');
  nextDisplayMedia = async () => new FakeMediaStream([scrVid, scrAud]);
  const res = await ctrl.startScreenShare();
  assert.equal(res.hasAudio, true);

  // Hang a mic switch inside replaceTrack, then call stopScreenShare()
  const mic2 = new FakeTrack('audio', 'mic-p13-2', 'dev-mic-2');
  nextUserMedia = async () => new FakeMediaStream([mic2]);
  const hangGate = deferred();
  ctrl.pc._replaceTrackHook = async (sender, track) => {
    if (track && track.id.startsWith('mixed-')) {
      await hangGate.promise;
    }
  };
  const switchP = ctrl.switchAudioDevice('dev-mic-2');
  await flushMicrotasks();

  const stopP = ctrl.stopScreenShare();
  // Synchronously BEFORE hangGate resolves, display video & audio tracks must already be stopped!
  assert.equal(scrVid.readyState, 'ended', 'P1.3: display video stopped synchronously');
  assert.equal(scrAud.readyState, 'ended', 'P1.3: display audio stopped synchronously');

  hangGate.resolve();
  await Promise.all([switchP, stopP]);
  assert.equal(ctrl.screenAudioMixer, null);
  assert.equal(ctrl.audioSender.track, mic2);

  // P3.14: When AudioContext stays suspended during switchAudioDevice while screen audio is live,
  // mixer rebuild fails -> raw mic restored AND onScreenAudioEnded emitted once.
  const scrVid2 = new FakeTrack('video', 'live-scr-vid-2');
  const scrAud2 = new FakeTrack('audio', 'live-scr-aud-2');
  nextDisplayMedia = async () => new FakeMediaStream([scrVid2, scrAud2]);
  ctrl.pc._replaceTrackHook = null;
  const res2 = await ctrl.startScreenShare();
  assert.equal(res2.hasAudio, true);

  // Force shared AudioContext into suspended state that refuses resume
  const sharedCtx = getSharedAudioContext(false);
  sharedCtx.state = 'suspended';
  audioCtxStaySuspended = true;
  audioCtxResumeReject = true;
  const mic3 = new FakeTrack('audio', 'mic-p314', 'dev-mic-3');
  nextUserMedia = async () => new FakeMediaStream([mic3]);
  await ctrl.switchAudioDevice('dev-mic-3');
  assert.equal(ctrl.audioSender.track, mic3, 'P3.14: falls back to raw mic3 when mixer rebuild fails');
  assert.equal(ctrl.screenAudioTrack, null, 'P3.14: screen audio cleared after mixer rebuild failure');
  assert.equal(screenAudioEndedEvents.length, 1, 'P3.14: onScreenAudioEnded emitted once');

  audioCtxStaySuspended = false;
  audioCtxResumeReject = false;
  sharedCtx.state = 'running';
  ctrl.dispose();
}

// ===========================================================================
// P1.4: Fail-closed pc.ontrack stops untransformed remote track, does not
// attach it to remoteStream, emits fatal onError once, and blocks SDP handlers
// ===========================================================================
{
  const errors = [];
  const remoteStates = [];
  const ctrl = new JsCallController('/worker.js', '[]', false, {
    onError: (msg) => errors.push(msg),
    onRemoteTrack: (a, v, s) => remoteStates.push({ a, v, s }),
  });

  transformCtorShouldThrow = true;
  const incomingTrack = new FakeTrack('audio', 'unencrypted-remote-audio');
  const fakeRx = new FakeReceiver('audio');
  fakeRx.track = incomingTrack;
  ctrl.pc.ontrack({
    track: incomingTrack,
    receiver: fakeRx,
    transceiver: { mid: '0', receiver: fakeRx },
    streams: [new FakeMediaStream([incomingTrack])],
  });
  transformCtorShouldThrow = false;

  assert.equal(incomingTrack.readyState, 'ended', 'P1.4: untransformed remote track stopped immediately');
  assert.equal(ctrl.remoteStream.getTracks().length, 0, 'P1.4: untransformed track never added to remoteStream');
  assert.equal(errors.length, 1, 'P1.4: fatal media encryption error emitted once');
  assert.equal(ctrl.mediaEncryptionFailed, true);

  // Second failure must not spam duplicate onError
  ctrl._failMediaEncryption('duplicate failure');
  assert.equal(errors.length, 1, 'P1.4: _failMediaEncryption is idempotent');

  // SDP handlers fail closed once mediaEncryptionFailed is set
  await assert.rejects(() => ctrl.createOffer(false, false), /encryption/i);
  await assert.rejects(() => ctrl.handleOfferAndCreateAnswer('v=0\r\n', true), /encryption/i);
  await assert.rejects(() => ctrl.handleAnswer('v=0\r\n'), /encryption/i);
  ctrl.dispose();
}

// ===========================================================================
// P2.4 + P2.6: Polite glare preempts suspended createOffer() via negotiationGen
// AND standard-only `direction === 'stopped'` transceiver is skipped
// ===========================================================================
{
  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  const mic1 = new FakeTrack('audio', 'mic-p24');
  nextUserMedia = async () => new FakeMediaStream([mic1]);
  await ctrl.startLocalMedia(true, false, null, null, null);

  // Add a standard-only stopped video transceiver (`stopped === undefined`, `direction === 'stopped'`)
  const stoppedT = ctrl.pc.addTransceiver('video', { direction: 'stopped' });
  stoppedT.stopped = undefined;
  stoppedT.currentDirection = 'stopped';

  // Camera enable must skip the stopped transceiver and allocate/use a fresh usable one
  const cam1 = new FakeTrack('video', 'cam-p26', 'dev-cam-1', 'user');
  nextUserMedia = async () => new FakeMediaStream([cam1]);
  await ctrl.setVideoEnabled(true);
  assert.notEqual(ctrl.videoSender, stoppedT.sender, 'P2.6: stopped transceiver must not be reused');

  // Polite glare while createOffer() is suspended:
  const offerGate = deferred();
  ctrl.pc._createOfferHook = () => offerGate.promise;
  const staleOfferPromise = ctrl.createOffer(false, false);
  await flushMicrotasks();
  assert.equal(ctrl.makingOffer, true);

  // Remote offer arrives while polite peer is suspended inside createOffer()!
  const answer = await ctrl.handleOfferAndCreateAnswer('v=0\r\na=ice-ufrag:peer24\r\n', true);
  assert.ok(answer.length > 0, 'P2.4: polite peer answers incoming offer immediately');
  assert.equal(ctrl.pc.signalingState, 'stable');
  const setLocalCallsAfterAnswer = ctrl.pc._setLocalCalls;

  // Now the old createOffer() finally resolves -> returns empty superseded sentinel and NEVER calls setLocalDescription!
  offerGate.resolve();
  assert.equal(
    await staleOfferPromise,
    '',
    'P2.4 + P2 #5: superseded createOffer returns empty sentinel',
  );
  assert.equal(
    ctrl.pc._setLocalCalls,
    setLocalCallsAfterAnswer,
    'P2.4: superseded createOffer must never install stale local offer',
  );

  // P1 #1: Polite remote offer arriving while `setLocalDescription(offer)` is ALREADY pending on
  // a serialized RTCPeerConnection MUST NOT suffer a stale rollback into `have-remote-offer`!
  ctrl.pc._createOfferHook = null;
  const sldGate = deferred();
  ctrl.pc._setLocalHook = async (desc) => {
    if (desc.type === 'offer') {
      await sldGate.promise;
    }
  };
  const localOffer2 = ctrl.createOffer(false, false);
  await flushMicrotasks();
  assert.equal(ctrl.pc.signalingState, 'stable', 'setLocalDescription(offer) still suspended');

  // Polite remote offer arrives while local `setLocalDescription(offer)` is suspended!
  const remoteAnswer2Promise = ctrl.handleOfferAndCreateAnswer(
    'v=0\r\na=ice-ufrag:peer24b\r\n',
    true,
  );
  await flushMicrotasks();

  // Release suspended local `setLocalDescription(offer)` -> local offer returns '' WITHOUT
  // rolling back on its own; winning polite remote offer owns rollback exclusively and answers!
  sldGate.resolve();
  ctrl.pc._setLocalHook = null;
  const [supersededResult, winningAnswer] = await Promise.all([
    localOffer2,
    remoteAnswer2Promise,
  ]);
  assert.equal(supersededResult, '', 'P1 #1: superseded local offer returns empty sentinel');
  assert.ok(winningAnswer.length > 0, 'P1 #1: winning polite offer answered cleanly');
  assert.equal(ctrl.pc._rollbackCalls, 1, 'P1 #1: strictly ONE rollback owned by winning polite offer');
  assert.equal(ctrl.pc.signalingState, 'stable', 'P1 #1: connection settles cleanly in stable');
  ctrl.dispose();
}

// ===========================================================================
// P2.7: Serialized ICE queue, separate pendingRemoteEoc never evicted by 128
// candidates, and ignored-offer ufrag drops late candidates even with existing
// remoteDescription
// ===========================================================================
{
  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  const mic1 = new FakeTrack('audio', 'mic-p27');
  nextUserMedia = async () => new FakeMediaStream([mic1]);
  await ctrl.startLocalMedia(true, false, null, null, null);

  // Queue 130 remote candidates + EOC BEFORE remoteDescription is set
  const adds = [];
  for (let i = 0; i < 130; i += 1) {
    adds.push(ctrl.addIceCandidate(`candidate:${i}`, '0', 0, 'goodufrag'));
  }
  adds.push(ctrl.addIceCandidate('', null, null, null)); // EOC
  await Promise.all(adds);
  assert.equal(ctrl.pendingRemoteCandidates.length, 128, 'P2.7: bounded to 128 candidates');
  assert.equal(ctrl.pendingRemoteEoc, true, 'P2.7: EOC stored separately and never evicted');

  // Apply remote offer with ufrag 'goodufrag' -> drains 128 candidates + EOC null
  await ctrl.handleOfferAndCreateAnswer('v=0\r\na=ice-ufrag:goodufrag\r\n', true);
  assert.equal(ctrl.pc._addedIce.length, 129, 'P2.7: drained 128 candidates plus EOC');
  assert.equal(ctrl.pc._addedIce[128], null, 'P2.7: EOC delivered after all buffered candidates');
  assert.equal(ctrl.pendingRemoteEoc, false);

  // Impolite glare ignores remote offer with ufrag 'badufrag'; subsequent candidates with
  // usernameFragment 'badufrag' (OR inline `ufrag badufrag` from older peers!) must be dropped
  // even though remoteDescription is already set, while valid candidates matching
  // `acceptedRemoteUfrag` ('goodufrag') MUST still pass through (`P2 #4`)!
  await ctrl.createOffer(false, false);
  const ignored = await ctrl.handleOfferAndCreateAnswer('v=0\r\na=ice-ufrag:badufrag\r\n', false);
  assert.equal(ignored, '');
  const beforeCount = ctrl.pc._addedIce.length;
  await ctrl.addIceCandidate('candidate:ignored', '0', 0, 'badufrag');
  await ctrl.addIceCandidate('candidate:1 1 udp 1 127.0.0.1 9 typ host ufrag badufrag', '0', 0, null);
  assert.equal(
    ctrl.pc._addedIce.length,
    beforeCount,
    'P2.7 + P2 #4: ignored ufrag candidates (explicit and inline) dropped',
  );
  await ctrl.addIceCandidate('candidate:1 1 udp 1 127.0.0.1 9 typ host ufrag goodufrag', '0', 0, null);
  assert.equal(
    ctrl.pc._addedIce.length,
    beforeCount + 1,
    'P2 #4: valid candidate matching acceptedRemoteUfrag is NOT dropped during ignored glare',
  );
  ctrl.dispose();
}

// ===========================================================================
// P2.9: Suspended AudioContext preserves raw mic on startScreenShare with audio
// ===========================================================================
{
  const sharedCtx = getSharedAudioContext(true);
  sharedCtx.state = 'suspended';
  audioCtxStaySuspended = true;
  audioCtxResumeReject = true;

  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  const mic1 = new FakeTrack('audio', 'mic-p29');
  nextUserMedia = async () => new FakeMediaStream([mic1]);
  await ctrl.startLocalMedia(true, false, null, null, null);

  const scrVid = new FakeTrack('video', 'scr-p29-vid');
  const scrAud = new FakeTrack('audio', 'scr-p29-aud');
  nextDisplayMedia = async () => new FakeMediaStream([scrVid, scrAud]);
  const res = await ctrl.startScreenShare();
  assert.equal(res.hasAudio, false, 'P2.9: suspended AudioContext must not claim screen audio active');
  assert.equal(ctrl.screenAudioMixer, null);
  assert.equal(ctrl.audioSender.track, mic1, 'P2.9: raw mic preserved when AudioContext cannot run');
  assert.equal(scrAud.readyState, 'ended', 'P2.9: unused screen audio track stopped');

  audioCtxStaySuspended = false;
  audioCtxResumeReject = false;
  sharedCtx.state = 'running';
  ctrl.dispose();
}

// ===========================================================================
// P2.10 + P3.13: Audible element setSinkId failure not masked by muted video,
// and legacy attachRemoteMedia(videoId, null) combines live video + remote audio
// ===========================================================================
{
  const testDoc = new FakeDocument();
  const remoteAudEl = new FakeMediaElement('call-remote-audio', {
    sinkErr: new Error('NotFoundError: speaker unplugged'),
  });
  const remoteVidEl = new FakeMediaElement('call-remote-video', { muted: true });
  testDoc.register(remoteAudEl);
  testDoc.register(remoteVidEl);
  installEnv(testDoc);

  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  ctrl.attachMediaStreams('call-remote-video', null, null, null, 'call-remote-audio');

  await assert.rejects(
    () => ctrl.setAudioOutputDevice('spk-dead'),
    /unplugged/i,
    'P2.10: muted video accepting setSinkId must NOT mask audible element failure',
  );
  assert.notEqual(ctrl.selectedAudioOutputDeviceId, 'spk-dead', 'P2.10: failed sink not cached');

  // P3.13: Legacy attachRemoteMedia(videoId, null) constructs combined stream with remote audio
  const remAudio = new FakeTrack('audio', 'rem-aud-p313');
  const remVideo = new FakeTrack('video', 'rem-vid-p313');
  ctrl.remoteStream.addTrack(remAudio);
  ctrl.remoteCameraTrack = remVideo;
  ctrl.remoteCameraStream = new FakeMediaStream([remVideo]);
  ctrl.attachRemoteMedia('call-remote-video', null);
  assert.equal(remoteVidEl.muted, false, 'P3.13: legacy video element must be unmuted');
  assert.ok(remoteVidEl.srcObject, 'P3.13: legacy video element has combined MediaStream');
  assert.equal(
    remoteVidEl.srcObject.getAudioTracks().length,
    1,
    'P3.13: combined stream includes live remote audio track',
  );
  assert.equal(
    remoteVidEl.srcObject.getVideoTracks().length,
    1,
    'P3.13: combined stream includes live remote video track',
  );
  ctrl.dispose();
}

// ===========================================================================
// P2.15 + P3.1 + P3.2 + P3.3 + P3.4 + P3-1:
// - Detached pending PiP exits cleanly on resolution
// - MediaSession rejected promises cause zero unhandledRejections
// - Released Wake Lock sentinel is reacquired on visibilitychange
// - Committed mic track.onended cleans up localAudioTrack
// - Camera-off switchVideoDevice does NOT invoke getUserMedia
// - Draining old bridge disposal leaves new call's ringtone alive
// ===========================================================================
{
  const testDoc = new FakeDocument();
  const pipVid = new FakeMediaElement('call-remote-video', { hasStandardPip: true });
  testDoc.register(pipVid);

  mediaSessionObj = {
    metadata: null,
    playbackState: 'none',
    setActionHandler() {},
    setMicrophoneActive() {
      return Promise.reject(new Error('NotAllowedError: async mic state rejected'));
    },
    setCameraActive() {
      return Promise.reject(new Error('NotAllowedError: async cam state rejected'));
    },
  };
  wakeLockRequests = 0;
  wakeLockSentinels = [];
  installEnv(testDoc);

  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  await flushMicrotasks();
  assert.equal(wakeLockRequests, 1, 'P3.2: initial Wake Lock acquired');

  // Simulate OS silently releasing sentinel (released === true without onrelease clearing ref)
  wakeLockSentinels[0].released = true;
  ctrl.onForegroundReturn();
  await flushMicrotasks();
  assert.equal(wakeLockRequests, 2, 'P3.2: released Wake Lock sentinel reacquired on foreground return');

  const mic1 = new FakeTrack('audio', 'mic-p33', 'dev-mic-1');
  nextUserMedia = async () => new FakeMediaStream([mic1]);
  await ctrl.startLocalMedia(true, false, 'dev-mic-1', null, null);
  wakeLockSentinels[1].released = true;
  testDoc.visibilityState = 'visible';
  testDoc.dispatch('visibilitychange');
  await flushMicrotasks();
  assert.equal(wakeLockRequests, 3, 'P3.2: released Wake Lock sentinel also reacquired on visibilitychange');
  ctrl.setAudioMuted(true); // triggers rejected MediaSession setMicrophoneActive promise (P3.1)
  await flushMicrotasks();

  // P3.4: switchVideoDevice while camera is OFF must NOT call getUserMedia
  const gumBefore = getUserMediaCalls;
  await ctrl.switchVideoDevice('dev-cam-preferred');
  assert.equal(getUserMediaCalls, gumBefore, 'P3.4: camera-off switchVideoDevice defers getUserMedia');
  assert.equal(ctrl.selectedVideoDeviceId, 'dev-cam-preferred');

  // P3.3 + P2 #7: Committed mic firing onended detaches localAudioTrack cleanly, notifies
  // onLocalAudioEnded, and updates MediaSession microphoneActive to false!
  let localAudioEndedCount = 0;
  ctrl.callbacks.onLocalAudioEnded = () => {
    localAudioEndedCount += 1;
  };
  mic1.fireEnded();
  await ctrl.audioOpQueue;
  await flushMicrotasks();
  assert.equal(ctrl.localAudioTrack, null, 'P3.3: committed mic onended clears localAudioTrack');
  assert.equal(localAudioEndedCount, 1, 'P2 #7: onLocalAudioEnded callback invoked');

  // P2.15: Unmounting element while manual requestPictureInPicture is pending exits PiP on settle
  const pipGate = deferred();
  pipVid._requestPipGate = pipGate.promise;
  const pipPromise = ctrl.togglePictureInPicture('call-remote-video');
  await flushMicrotasks();
  testDoc.unregister('call-remote-video'); // detach before requestPictureInPicture settles
  pipGate.resolve();
  const pipEntered = await pipPromise;
  await flushMicrotasks();
  assert.equal(pipEntered, false, 'P2.15: detached pending PiP returns false');
  assert.equal(testDoc.pictureInPictureElement, null, 'P2.15: detached pending PiP immediately exited');
  assert.ok(testDoc._exitPipCalls >= 1);

  // P3-1: Ringtone ownership across overlapping calls
  activeOscillators = [];
  const call1 = ctrl;
  const call2 = new JsCallController('/worker.js', '[]', false, {});
  call1.playRingtone(true);
  const call1Token = call1.ringtoneToken;
  assert.ok(call1Token > 0);
  call2.playRingtone(false);
  const call2Token = call2.ringtoneToken;
  assert.notEqual(call2Token, call1Token);
  const call2OscCountBefore = activeOscillators.length;
  // Disposing call1 MUST NOT silence call2's ringtone!
  call1.dispose();
  assert.ok(activeRingtone && activeRingtone.token === call2Token, 'P3-1: call1 dispose preserves call2 ringtone');
  assert.equal(activeOscillators.length, call2OscCountBefore);
  call2.dispose();
  assert.equal(activeRingtone, null, 'P3-1: call2 dispose stops its own ringtone');
}

// ===========================================================================
// P2 #2: Ending previous mic during switchAudioDevice MUST NOT detach new mic
// ===========================================================================
{
  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  const mic1 = new FakeTrack('audio', 'mic-p22-1', 'dev-mic-1');
  nextUserMedia = async () => new FakeMediaStream([mic1]);
  await ctrl.startLocalMedia(true, false, 'dev-mic-1', null, null);

  const mic2 = new FakeTrack('audio', 'mic-p22-2', 'dev-mic-2');
  nextUserMedia = async () => new FakeMediaStream([mic2]);
  const switchGate = deferred();
  ctrl.pc._replaceTrackHook = async (_sender, track) => {
    if (track === mic2) {
      await switchGate.promise;
    }
  };
  const switchP = ctrl.switchAudioDevice('dev-mic-2');
  await flushMicrotasks();
  // Old mic dies while replacement mic2 is awaiting replaceTrack!
  mic1.fireEnded();
  switchGate.resolve();
  await switchP;
  await ctrl.audioOpQueue;
  await flushMicrotasks();
  assert.equal(ctrl.localAudioTrack, mic2, 'P2 #2: new mic2 stays committed');
  assert.equal(ctrl.audioSender.track, mic2, 'P2 #2: old mic onended must NOT replaceTrack(null) over mic2');
  ctrl.dispose();
}

// ===========================================================================
// P2 #3: Single-camera flipCamera fallback registers pendingTracks & checks live
// ===========================================================================
{
  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  const mic = new FakeTrack('audio', 'mic-p23', 'dev-mic');
  const cam1 = new FakeTrack('video', 'cam-p23-1', 'only-cam', 'user');
  nextUserMedia = async (c) => {
    const tracks = [];
    if (c?.audio) tracks.push(mic);
    if (c?.video) tracks.push(cam1);
    return new FakeMediaStream(tracks);
  };
  await ctrl.startLocalMedia(true, true, 'dev-mic', 'only-cam', null);

  // Opposite-facing fails with OverconstrainedError; single-camera fallback returns same deviceId.
  const camFallback = new FakeTrack('video', 'cam-p23-fb', 'only-cam', 'user');
  nextUserMedia = async (c) => {
    if (c?.video?.facingMode?.exact === 'environment') {
      throw Object.assign(new Error('Overconstrained'), { name: 'OverconstrainedError' });
    }
    return new FakeMediaStream([camFallback]);
  };
  const fbGate = deferred();
  ctrl.pc._replaceTrackHook = async (_sender, track) => {
    if (track === camFallback) {
      await fbGate.promise;
    }
  };
  const flipP = ctrl.flipCamera();
  await flushMicrotasks();
  // Synchronous stopMediaAndKeys MUST stop pending single-camera fallback track immediately!
  ctrl.stopMediaAndKeys();
  assert.equal(
    camFallback.readyState,
    'ended',
    'P2 #3: single-camera flip fallback track stopped synchronously on stopMediaAndKeys()',
  );
  fbGate.resolve();
  await assert.rejects(flipP, /disposed|stopped/i);
  ctrl.dispose();

  // Case B: single-camera fallback track ends during replaceTrack -> never committed!
  const ctrl2 = new JsCallController('/worker.js', '[]', false, {});
  const micB = new FakeTrack('audio', 'mic-p23b', 'dev-mic');
  const camB1 = new FakeTrack('video', 'cam-p23b-1', 'only-cam', 'user');
  nextUserMedia = async (c) => {
    const tracks = [];
    if (c?.audio) tracks.push(micB);
    if (c?.video) tracks.push(camB1);
    return new FakeMediaStream(tracks);
  };
  await ctrl2.startLocalMedia(true, true, 'dev-mic', 'only-cam', null);
  const camBFallback = new FakeTrack('video', 'cam-p23b-fb', 'only-cam', 'user');
  nextUserMedia = async (c) => {
    if (c?.video?.facingMode?.exact === 'environment') {
      throw Object.assign(new Error('Overconstrained'), { name: 'OverconstrainedError' });
    }
    return new FakeMediaStream([camBFallback]);
  };
  ctrl2.pc._replaceTrackHook = async (_sender, track) => {
    if (track === camBFallback) {
      camBFallback.stop(); // dies mid-replace!
    }
  };
  await assert.rejects(() => ctrl2.flipCamera(), /ended during flip/i);
  assert.notEqual(ctrl2.localVideoTrack, camBFallback, 'P2 #3: ended fallback track never committed');
  ctrl2.dispose();
}

// ===========================================================================
// P2 #6: Media-element refresh during setAudioOutputDevice cannot revert A->B->A
// ===========================================================================
{
  const sinkDoc = new FakeDocument();
  const audEl = new FakeMediaElement('call-remote-audio');
  const vidEl = new FakeMediaElement('call-remote-video', { muted: true });
  const auxGate = deferred();
  const origVidSetSink = vidEl.setSinkId.bind(vidEl);
  vidEl.setSinkId = async (id) => {
    if (id === 'spk-B') {
      await auxGate.promise;
    }
    return await origVidSetSink(id);
  };
  sinkDoc.register(audEl);
  sinkDoc.register(vidEl);
  installEnv(sinkDoc);

  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  ctrl.attachMediaStreams('call-remote-video', null, null, null, 'call-remote-audio');
  await ctrl.setAudioOutputDevice('spk-A');
  assert.equal(audEl._sinkId, 'spk-A');

  const switchToB = ctrl.setAudioOutputDevice('spk-B');
  await flushMicrotasks();
  assert.equal(audEl._sinkId, 'spk-B', 'audible element updated to B');

  // Trigger a DOM refresh while auxiliary muted video is still awaiting setSinkId('spk-B')!
  ctrl._syncRemoteElements();
  auxGate.resolve();
  await switchToB;
  await ctrl.sinkOpQueue;
  await flushMicrotasks();
  assert.equal(audEl._sinkId, 'spk-B', 'P2 #6: audible element stays on B (never reverted to A)');
  assert.deepEqual(audEl._sinkCalls, ['spk-A', 'spk-B'], 'P2 #6: no stale A write after B');
  ctrl.dispose();
}

// ===========================================================================
// P2 #7: startLocalMedia fails closed if requested audio or video track is ended
// ===========================================================================
{
  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  const deadMic = new FakeTrack('audio', 'dead-mic-p27');
  const liveCam = new FakeTrack('video', 'live-cam-p27');
  deadMic.stop();
  nextUserMedia = async () => new FakeMediaStream([deadMic, liveCam]);
  await assert.rejects(
    () => ctrl.startLocalMedia(true, true, null, null, null),
    /ended/i,
    'P2 #7: startLocalMedia must reject when requested microphone track is already ended',
  );
  assert.equal(ctrl.localAudioTrack, null);
  assert.equal(ctrl.localVideoTrack, null);
  assert.equal(liveCam.readyState, 'ended', 'P2 #7: companion video track unwound on startup failure');
  ctrl.dispose();
}

// ===========================================================================
// Round 6b P1.3 + Diff Review #3: setAudioOutputDevice stays pending when
// #call-remote-audio is not mounted yet, gates playback behind pending sink
// routing, and fires onAudioOutputConfirmed once setSinkId succeeds.
// ===========================================================================
{
  const pendingDoc = new FakeDocument();
  installEnv(pendingDoc);

  const confirmedEvents = [];
  const ctrl = new JsCallController('/worker.js', '[]', false, {
    onAudioOutputConfirmed: (id) => confirmedEvents.push(id),
  });
  await ctrl.setAudioOutputDevice('spk-usb-pending');
  assert.equal(
    ctrl.selectedAudioOutputDeviceId,
    null,
    'P1.3: speaker must remain unconfirmed when no audible element was present',
  );
  assert.equal(ctrl.getSelectedAudioOutputDeviceId(), '');
  assert.deepEqual(confirmedEvents, []);

  // Attach remote audio track and a gated setSinkId to prove playback waits for sink routing!
  const sinkGate = deferred();
  const audEl = new FakeMediaElement('call-remote-audio');
  const events = [];
  const origSetSink = audEl.setSinkId.bind(audEl);
  audEl.setSinkId = async (id) => {
    events.push(`setSinkId:start:${id}`);
    await sinkGate.promise;
    await origSetSink(id);
    events.push(`setSinkId:done:${id}`);
  };
  audEl.play = () => {
    events.push(`play:${audEl._sinkId}`);
    return Promise.resolve();
  };
  pendingDoc.register(audEl);
  ctrl.remoteAudioStream = new FakeMediaStream([new FakeTrack('audio', 'rem-aud-p13')]);
  ctrl.attachMediaStreams(null, null, null, null, 'call-remote-audio');
  await flushMicrotasks(5);
  assert.deepEqual(
    events,
    ['setSinkId:start:spk-usb-pending'],
    'Diff Review #3: play() must wait until pending initial setSinkId() finishes',
  );

  sinkGate.resolve();
  await ctrl.sinkOpQueue;
  await flushMicrotasks(10);
  assert.equal(audEl._sinkId, 'spk-usb-pending', 'P1.3: pending speaker applied on mount');
  assert.equal(
    ctrl.selectedAudioOutputDeviceId,
    'spk-usb-pending',
    'P1.3: speaker confirmed once setSinkId succeeded on audible element',
  );
  assert.equal(ctrl.getSelectedAudioOutputDeviceId(), 'spk-usb-pending');
  assert.deepEqual(confirmedEvents, ['spk-usb-pending']);
  assert.deepEqual(events, [
    'setSinkId:start:spk-usb-pending',
    'setSinkId:done:spk-usb-pending',
    'play:spk-usb-pending',
  ]);
  ctrl.dispose();
}

// ===========================================================================
// Round 6b Diff Review #1 (P1 privacy): Unexpected microphone disconnect forces
// bridge `audioMuted = true` so a replacement microphone via switchAudioDevice
// starts muted and NEVER transmits while the UI reports muted.
// ===========================================================================
{
  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  const mic1 = new FakeTrack('audio', 'mic-disconnect-1');
  nextUserMedia = async () => new FakeMediaStream([mic1]);
  await ctrl.startLocalMedia(true, false, null, null, null);
  assert.equal(ctrl.audioMuted, false);
  assert.equal(mic1.enabled, true);

  // Unexpected OS disconnect while unmuted (fires track.onended):
  mic1.fireEnded();
  await ctrl.audioSenderOpQueue;
  await flushMicrotasks(10);
  assert.equal(
    ctrl.audioMuted,
    true,
    'P1 privacy: unexpected mic disconnect must align bridge audioMuted = true',
  );

  // User selects a replacement microphone while still muted -> replacement MUST stay muted!
  const mic2 = new FakeTrack('audio', 'mic-replacement-2');
  nextUserMedia = async () => new FakeMediaStream([mic2]);
  await ctrl.switchAudioDevice('mic-replacement-2');
  assert.equal(ctrl.localAudioTrack, mic2);
  assert.equal(
    mic2.enabled,
    false,
    'P1 privacy: replacement microphone after disconnect must inherit muted state',
  );
  ctrl.dispose();
}

// ===========================================================================
// Round 8f H1: Camera Off is synchronous & high-priority — disables active
// camera track + sender track immediately while a camera flip is awaiting
// enumerateDevices(), leaves screen-share track untouched, and invalidates
// the flip continuation so it cannot re-enable capture.
// ===========================================================================
{
  const doc = new FakeDocument();
  installEnv(doc);
  const enumGate = deferred();
  globalThis.navigator.mediaDevices.enumerateDevices = async () => {
    await enumGate.promise;
    return [
      { kind: 'videoinput', deviceId: 'cam-front', label: 'Front Camera' },
      { kind: 'videoinput', deviceId: 'cam-rear', label: 'Back Camera' },
    ];
  };

  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  const mic = new FakeTrack('audio', 'h1-mic');
  const cam = new FakeTrack('video', 'h1-cam');
  const scr = new FakeTrack('video', 'h1-scr');
  nextUserMedia = async () => new FakeMediaStream([mic, cam]);
  await ctrl.startLocalMedia(true, true, null, null, null);
  nextDisplayMedia = async () => new FakeMediaStream([scr]);
  await ctrl.startScreenShare();

  // Start a flip that blocks on `enumerateDevices()`.
  const flipPromise = ctrl.flipCamera();
  await flushMicrotasks(4);

  // Immediately turn Camera Off while the flip is still awaiting `enumerateDevices()`.
  let disableResolved = false;
  const disableRes = await ctrl.setVideoEnabled(false).then((v) => {
    disableResolved = true;
    return v;
  });
  assert.equal(disableResolved, true, 'H1: Camera Off must complete without blocking on flip');
  assert.equal(disableRes, false);
  assert.equal(ctrl.videoEnabled, false);
  assert.equal(cam.enabled, false, 'H1: local camera track disabled synchronously');
  assert.equal(ctrl.videoSender.track.enabled, false, 'H1: camera sender track disabled immediately');
  assert.equal(scr.enabled, true, 'H1: screen share track must remain untouched');
  assert.equal(scr.readyState, 'live');

  // Let `enumerateDevices()` settle; flip must reject as superseded and never re-enable video.
  enumGate.resolve();
  await assert.rejects(flipPromise, /camera flip superseded/);
  assert.equal(ctrl.videoEnabled, false);
  assert.equal(cam.enabled, false);
  ctrl.dispose();
}

// ===========================================================================
// Round 8f M6: Microphone `onended` during active screen-audio mixing must
// NOT call nonexistent `setMicMuted()`, must mute mixer micGain, clear
// localAudioTrack, and fire `onLocalAudioEnded`.
// ===========================================================================
{
  const doc = new FakeDocument();
  installEnv(doc);
  let audioEndedCount = 0;
  const ctrl = new JsCallController('/worker.js', '[]', false, {
    onLocalAudioEnded: () => {
      audioEndedCount += 1;
    },
  });
  const mic = new FakeTrack('audio', 'm6-mic');
  const scrVid = new FakeTrack('video', 'm6-scr-vid');
  const scrAud = new FakeTrack('audio', 'm6-scr-aud');
  nextUserMedia = async () => new FakeMediaStream([mic]);
  await ctrl.startLocalMedia(true, false, null, null, null);
  nextDisplayMedia = async () => new FakeMediaStream([scrVid, scrAud]);
  const res = await ctrl.startScreenShare();
  assert.equal(res.hasAudio, true);
  assert.ok(ctrl.screenAudioMixer, 'M6: screen audio mixer active');

  mic.fireEnded();
  await ctrl.audioOpQueue;
  await flushMicrotasks(10);
  assert.equal(ctrl.audioMuted, true, 'M6: bridge forced muted on mic disconnect');
  assert.equal(ctrl.localAudioTrack, null, 'M6: ended mic track cleared');
  assert.equal(
    ctrl.screenAudioMixer.micGain.gain.value,
    0,
    'M6: active mixer micGain zeroed without TypeError',
  );
  assert.equal(audioEndedCount, 1, 'M6: onLocalAudioEnded fired during active screen-audio mix');
  ctrl.dispose();
}

// ===========================================================================
// Round 8f M7: Screen-audio teardown silences display audio immediately,
// restores raw mic BEFORE stopping mixedTrack (with 1 bounded retry), and
// surfaces muted + onLocalAudioEnded if sender restoration fails persistently.
// ===========================================================================
{
  // Part A: Transient single failure recovers on bounded retry without false mute.
  const doc = new FakeDocument();
  installEnv(doc);
  let audioEndedCount = 0;
  const ctrl = new JsCallController('/worker.js', '[]', false, {
    onLocalAudioEnded: () => {
      audioEndedCount += 1;
    },
  });
  const mic = new FakeTrack('audio', 'm7a-mic');
  const scrVid = new FakeTrack('video', 'm7a-scr-vid');
  const scrAud = new FakeTrack('audio', 'm7a-scr-aud');
  nextUserMedia = async () => new FakeMediaStream([mic]);
  await ctrl.startLocalMedia(true, false, null, null, null);
  nextDisplayMedia = async () => new FakeMediaStream([scrVid, scrAud]);
  await ctrl.startScreenShare();
  const mixer = ctrl.screenAudioMixer;
  const origReplace = ctrl.audioSender.replaceTrack.bind(ctrl.audioSender);
  let replaceAttempts = 0;
  let mixedTrackLiveDuringFirstRestore = false;
  ctrl.audioSender.replaceTrack = async (t) => {
    replaceAttempts += 1;
    if (replaceAttempts === 1) {
      mixedTrackLiveDuringFirstRestore = mixer.mixedTrack.readyState === 'live';
      assert.equal(mixer.screenGain.gain.value, 0, 'M7: display audio silenced before restore');
      throw new Error('transient replaceTrack failure');
    }
    return await origReplace(t);
  };
  await ctrl.stopScreenShare();
  assert.equal(mixedTrackLiveDuringFirstRestore, true, 'M7: mixedTrack stays live until restore finishes');
  assert.equal(replaceAttempts, 2, 'M7: bounded retry succeeded on second attempt');
  assert.equal(ctrl.audioSender.track, mic, 'M7: raw mic restored on sender');
  assert.equal(ctrl.audioMuted, false);
  assert.equal(audioEndedCount, 0);
  assert.equal(mixer.mixedTrack.readyState, 'ended', 'M7: mixer disposed after restore');
  ctrl.dispose();

  // Part B: Persistent restoration failure must NOT silently report unmuted over ended sender.
  let audioEndedB = 0;
  const ctrlB = new JsCallController('/worker.js', '[]', false, {
    onLocalAudioEnded: () => {
      audioEndedB += 1;
    },
  });
  const micB = new FakeTrack('audio', 'm7b-mic');
  const scrVidB = new FakeTrack('video', 'm7b-scr-vid');
  const scrAudB = new FakeTrack('audio', 'm7b-scr-aud');
  nextUserMedia = async () => new FakeMediaStream([micB]);
  await ctrlB.startLocalMedia(true, false, null, null, null);
  nextDisplayMedia = async () => new FakeMediaStream([scrVidB, scrAudB]);
  await ctrlB.startScreenShare();
  ctrlB.audioSender.replaceTrack = async () => {
    throw new Error('persistent replaceTrack failure');
  };
  await ctrlB.stopScreenShare();
  assert.equal(ctrlB.audioMuted, true, 'M7: persistent restore failure forces muted state');
  assert.equal(micB.enabled, false, 'M7: raw mic disabled on restore failure');
  assert.equal(audioEndedB, 1, 'M7: onLocalAudioEnded notified on persistent restore failure');
  ctrlB.dispose();
}

// ===========================================================================
// Round 8f M8: Canceled screen-share request does NOT trigger a fallback
// getDisplayMedia() attempt when the first attempt rejects with OverconstrainedError.
// ===========================================================================
{
  const doc = new FakeDocument();
  installEnv(doc);
  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  const mic = new FakeTrack('audio', 'm8-mic');
  nextUserMedia = async () => new FakeMediaStream([mic]);
  await ctrl.startLocalMedia(true, false, null, null, null);

  let displayCalls = 0;
  const firstPicker = deferred();
  nextDisplayMedia = async () => {
    displayCalls += 1;
    return await firstPicker.promise;
  };
  const startPromise = ctrl.startScreenShare();
  await flushMicrotasks(4);
  assert.equal(displayCalls, 1);

  // User cancels screen share while first picker is pending.
  await ctrl.stopScreenShare();

  // First picker rejects with fallback-eligible OverconstrainedError.
  const err = new Error('constraints not supported');
  err.name = 'OverconstrainedError';
  firstPicker.reject(err);
  await assert.rejects(startPromise, /screen share superseded/);
  assert.equal(
    displayCalls,
    1,
    'M8: canceled screen share must NOT invoke a second getDisplayMedia fallback attempt',
  );
  ctrl.dispose();
}

// ===========================================================================
// Round 8f M9: Remounted remote audio element with an already-confirmed speaker
// preference stays muted and does NOT play before its own setSinkId() resolves,
// and stays muted + emits onAudioOutputError if setSinkId() fails.
// ===========================================================================
{
  const doc = new FakeDocument();
  installEnv(doc);
  const sinkErrors = [];
  const ctrl = new JsCallController('/worker.js', '[]', false, {
    onAudioOutputError: (msg) => sinkErrors.push(msg),
  });
  const aud1 = new FakeMediaElement('call-remote-audio');
  aud1.muted = true;
  doc.register(aud1);
  ctrl.remoteAudioStream = new FakeMediaStream([new FakeTrack('audio', 'm9-rem-aud')]);
  ctrl.attachMediaStreams(null, null, null, null, 'call-remote-audio');
  await ctrl.setAudioOutputDevice('spk-headset');
  assert.equal(ctrl.confirmedAudioOutputDeviceId, 'spk-headset');

  // Remount a brand-new `#call-remote-audio` element (starting muted like the Leptos template).
  const aud2 = new FakeMediaElement('call-remote-audio');
  aud2.muted = true;
  const sinkGate2 = deferred();
  const events2 = [];
  const origSink2 = aud2.setSinkId.bind(aud2);
  aud2.setSinkId = async (id) => {
    events2.push(`setSinkId:start:${id}:muted=${aud2.muted}`);
    await sinkGate2.promise;
    await origSink2(id);
    events2.push(`setSinkId:done:${id}`);
  };
  aud2.play = () => {
    events2.push(`play:${aud2._sinkId}:muted=${aud2.muted}`);
    return Promise.resolve();
  };
  doc.register(aud2);
  ctrl.attachMediaStreams(null, null, null, null, 'call-remote-audio');
  await flushMicrotasks(5);
  assert.deepEqual(
    events2,
    ['setSinkId:start:spk-headset:muted=true'],
    'M9: remounted element must remain muted and wait for setSinkId before play()',
  );
  assert.equal(aud2.muted, true);

  sinkGate2.resolve();
  await ctrl.sinkOpQueue;
  await flushMicrotasks(10);
  assert.equal(aud2.muted, false, 'M9: element unmuted once setSinkId succeeded');
  assert.deepEqual(events2, [
    'setSinkId:start:spk-headset:muted=true',
    'setSinkId:done:spk-headset',
    'play:spk-headset:muted=false',
  ]);
  assert.deepEqual(sinkErrors, []);

  // Part B: Failing setSinkId on a remounted element must NOT play/unmute onto default speaker
  // and must explicitly notify via onAudioOutputError.
  const aud3 = new FakeMediaElement('call-remote-audio');
  aud3.muted = true;
  let aud3Played = false;
  aud3.setSinkId = async () => {
    throw new Error('headset unplugged');
  };
  aud3.play = () => {
    aud3Played = true;
    return Promise.resolve();
  };
  doc.register(aud3);
  ctrl.attachMediaStreams(null, null, null, null, 'call-remote-audio');
  await ctrl.sinkOpQueue;
  await flushMicrotasks(10);
  assert.equal(aud3Played, false, 'M9: failed setSinkId must NOT start audible playback on wrong sink');
  assert.equal(aud3.muted, true, 'M9: failed setSinkId keeps element muted');
  assert.equal(sinkErrors.length, 1, 'M9: routing failure surfaced explicitly via onAudioOutputError');
  assert.match(sinkErrors[0], /headset unplugged/);
  ctrl.dispose();
}

// ===========================================================================
// Round 8f H3: Post-setRemoteDescription(offer) failure rolls back remote
// offer to `stable`, restores previous acceptedRemoteUfrag, and allows
// subsequent remote and local negotiations to succeed (or surfaces an
// unrecoverable error if rollback itself fails).
// ===========================================================================
{
  const doc = new FakeDocument();
  installEnv(doc);
  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  const mic = new FakeTrack('audio', 'h3-mic');
  nextUserMedia = async () => new FakeMediaStream([mic]);
  await ctrl.startLocalMedia(true, false, null, null, null);

  // Establish initial accepted remote ufrag.
  await ctrl.handleOfferAndCreateAnswer('v=0\r\na=ice-ufrag:ufrag-init\r\n', false);
  assert.equal(ctrl.acceptedRemoteUfrag, 'ufrag-init');
  assert.equal(ctrl.pc.signalingState, 'stable');

  // Inject a single createAnswer() rejection on impolite peer.
  const origCreateAnswer = ctrl.pc.createAnswer.bind(ctrl.pc);
  let failOnce = true;
  ctrl.pc.createAnswer = async () => {
    if (failOnce) {
      failOnce = false;
      throw new Error('transient createAnswer failure');
    }
    return await origCreateAnswer();
  };
  await assert.rejects(
    ctrl.handleOfferAndCreateAnswer('v=0\r\na=ice-ufrag:ufrag-bad\r\n', false),
    /transient createAnswer failure/,
  );
  assert.equal(ctrl.pc.signalingState, 'stable', 'H3: failed remote offer rolled back to stable');
  assert.equal(
    ctrl.acceptedRemoteUfrag,
    'ufrag-init',
    'H3: acceptedRemoteUfrag restored after remote rollback',
  );

  // Subsequent valid remote offer AND local offer must both succeed cleanly.
  const ans = await ctrl.handleOfferAndCreateAnswer('v=0\r\na=ice-ufrag:ufrag-next\r\n', false);
  assert.ok(ans.length > 0, 'H3: next valid remote offer succeeds after rollback recovery');
  assert.equal(ctrl.pc.signalingState, 'stable');
  const locOffer = await ctrl.createOffer(false, false);
  assert.ok(locOffer.length > 0, 'H3: local offer succeeds after rollback recovery');
  await ctrl.rollbackLocalOffer();

  // If remote rollback itself fails, throw an unrecoverable error so Rust terminates cleanly.
  const origSetRemote = ctrl.pc.setRemoteDescription.bind(ctrl.pc);
  ctrl.pc.setRemoteDescription = async (desc) => {
    if (desc?.type === 'rollback') {
      throw new Error('rollback unsupported');
    }
    return await origSetRemote(desc);
  };
  ctrl.pc.createAnswer = async () => {
    throw new Error('answer broke');
  };
  await assert.rejects(
    ctrl.handleOfferAndCreateAnswer('v=0\r\na=ice-ufrag:ufrag-unrec\r\n', false),
    /unrecoverable/,
  );
  ctrl.dispose();
}

// ===========================================================================
// Round 8f H4: Per-ufrag remote ICE buffering preserves future-generation
// candidates/EOCs across restarts, drops retired-generation EOCs instead of
// calling addIceCandidate(null), and preserves outbound EOC usernameFragment.
// ===========================================================================
{
  const doc = new FakeDocument();
  installEnv(doc);
  const emittedIce = [];
  const ctrl = new JsCallController('/worker.js', '[]', false, {
    onIceCandidate: (json) => emittedIce.push(json),
  });
  const mic = new FakeTrack('audio', 'h4-mic');
  nextUserMedia = async () => new FakeMediaStream([mic]);
  await ctrl.startLocalMedia(true, false, null, null, null);

  // Accept initial remote ufrag 'ufrag-1'.
  await ctrl.handleOfferAndCreateAnswer('v=0\r\na=ice-ufrag:ufrag-1\r\n', true);
  assert.equal(ctrl.acceptedRemoteUfrag, 'ufrag-1');
  const afterGen1 = ctrl.pc._addedIce.length;

  // Future-generation ('ufrag-2') candidate + EOC arrive BEFORE the restart SDP!
  await ctrl.addIceCandidate('candidate:future-2', '0', 0, 'ufrag-2');
  await ctrl.addIceCandidate('', null, null, 'ufrag-2');
  assert.equal(
    ctrl.pc._addedIce.length,
    afterGen1,
    'H4: future-generation candidate and EOC must be buffered rather than failing prematurely',
  );

  // Now the restart offer carrying 'ufrag-2' arrives -> drains ONLY 'ufrag-2' candidate + scoped EOC!
  await ctrl.handleOfferAndCreateAnswer('v=0\r\na=ice-ufrag:ufrag-2\r\n', true);
  assert.equal(ctrl.pc._addedIce.length, afterGen1 + 2, 'H4: future-gen candidate + EOC flushed');
  assert.equal(ctrl.pc._addedIce[afterGen1].candidate, 'candidate:future-2');
  assert.deepEqual(
    ctrl.pc._addedIce[afterGen1 + 1],
    { candidate: '', usernameFragment: 'ufrag-2' },
    'H4: EOC delivered with generation-specific usernameFragment',
  );

  // Stale EOC for retired 'ufrag-1' must be dropped and NEVER passed as addIceCandidate(null)!
  const afterGen2 = ctrl.pc._addedIce.length;
  await ctrl.addIceCandidate('', null, null, 'ufrag-1');
  assert.equal(
    ctrl.pc._addedIce.length,
    afterGen2,
    'H4: retired-generation EOC must NOT affect current generation via addIceCandidate(null)',
  );

  // Outbound EOC callback preserves event.candidate.usernameFragment.
  emittedIce.length = 0;
  ctrl.pc.onicecandidate({ candidate: { candidate: '', usernameFragment: 'local-u2' } });
  assert.equal(emittedIce.length, 1);
  assert.deepEqual(
    JSON.parse(emittedIce[0]),
    { candidate: '', usernameFragment: 'local-u2' },
    'H4: outbound EOC retains explicit usernameFragment',
  );
  ctrl.dispose();
}

// ===========================================================================
// Round 8f Diff-Review P1-2: Polite glare `rollbackLocalOffer()` mid-`createAnswer()`
// must NOT defeat post-setRemoteDescription remote rollback when `createAnswer()` rejects.
// ===========================================================================
{
  const doc = new FakeDocument();
  installEnv(doc);
  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  const mic = new FakeTrack('audio', 'p12-mic');
  nextUserMedia = async () => new FakeMediaStream([mic]);
  await ctrl.startLocalMedia(true, false, null, null, null);
  await ctrl.handleOfferAndCreateAnswer('v=0\r\na=ice-ufrag:ufrag-p12-base\r\n', true);

  // Create a local offer so we are in `have-local-offer` for polite glare.
  await ctrl.createOffer(false, false);
  assert.equal(ctrl.pc.signalingState, 'have-local-offer');

  const answerGate = deferred();
  ctrl.pc.createAnswer = async () => {
    await answerGate.promise;
    throw new Error('simulated createAnswer failure after glare rollback');
  };

  const offerPromise = ctrl.handleOfferAndCreateAnswer(
    'v=0\r\na=ice-ufrag:ufrag-p12-glare\r\n',
    true,
  );
  await flushMicrotasks(12);
  assert.equal(ctrl.pc.signalingState, 'have-remote-offer');

  // A concurrent `rollbackLocalOffer()` bumps `negotiationGen` synchronously, NOT `remoteOfferOpGen`.
  const rollbackPromise = ctrl.rollbackLocalOffer();
  answerGate.resolve();
  await assert.rejects(offerPromise, /simulated createAnswer failure/);
  await rollbackPromise;
  assert.equal(
    ctrl.pc.signalingState,
    'stable',
    'P1-2: remote rollback must still run despite intervening negotiationGen bump',
  );
  assert.equal(
    ctrl.acceptedRemoteUfrag,
    'ufrag-p12-base',
    'P1-2: acceptedRemoteUfrag restored after remote rollback',
  );
  ctrl.dispose();
}

// ===========================================================================
// Round 8f Diff-Review P1-4: Failing initial `startLocalMedia` audio output
// routing keeps `pendingAudioOutputDeviceId`, keeps element muted, does not
// play on default sink, and fires `onAudioOutputError`.
// ===========================================================================
{
  const doc = new FakeDocument();
  installEnv(doc);
  const sinkErrors = [];
  const ctrl = new JsCallController('/worker.js', '[]', false, {
    onAudioOutputError: (msg) => sinkErrors.push(msg),
  });
  const aud = new FakeMediaElement('call-remote-audio');
  aud.muted = true;
  let audPlayed = false;
  aud.setSinkId = async () => {
    throw new Error('preferred speaker disconnected');
  };
  aud.play = () => {
    audPlayed = true;
    return Promise.resolve();
  };
  doc.register(aud);
  // Real call flow: `#call-remote-audio` is registered in the DOM before `startLocalMedia`,
  // then `startLocalMedia(..., 'spk-dead')` runs, then remote audio arrives.
  ctrl.attachMediaStreams(null, null, null, null, 'call-remote-audio');

  const mic = new FakeTrack('audio', 'p14-mic');
  nextUserMedia = async () => new FakeMediaStream([mic]);
  await ctrl.startLocalMedia(true, false, null, null, 'spk-dead');
  await ctrl.sinkOpQueue;
  await flushMicrotasks(10);

  assert.equal(ctrl.pendingAudioOutputDeviceId, 'spk-dead', 'P1-4: pending speaker retained');
  assert.equal(aud.muted, true, 'P1-4: audible element stays muted on initial routing failure');
  assert.equal(audPlayed, false, 'P1-4: must NOT play onto default speaker after failure');
  assert.equal(sinkErrors.length, 1, 'P1-4: onAudioOutputError emitted on initial routing failure');
  assert.match(sinkErrors[0], /preferred speaker disconnected/);

  // Even once remote audio arrives, routing failure keeps playback muted instead of leaking to default output.
  ctrl.remoteAudioStream = new FakeMediaStream([new FakeTrack('audio', 'p14-rem')]);
  ctrl.attachMediaStreams(null, null, null, null, 'call-remote-audio');
  await ctrl.sinkOpQueue;
  await flushMicrotasks(10);
  assert.equal(aud.muted, true, 'P1-4: remote audio arrival stays muted while preferred sink fails');
  assert.equal(audPlayed, false, 'P1-4: remote audio arrival must NOT play onto default sink');
  ctrl.dispose();
}

// ===========================================================================
// Round 8f Diff-Review P2-1: Superseded Share A mixer teardown must NOT tear
// down replacement Share B's active mixer & screen-audio track.
// ===========================================================================
{
  const doc = new FakeDocument();
  installEnv(doc);
  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  const mic = new FakeTrack('audio', 'p21-mic');
  nextUserMedia = async () => new FakeMediaStream([mic]);
  await ctrl.startLocalMedia(true, false, null, null, null);

  // Suspend Share A's mixer audioSender.replaceTrack().
  const shareAReplaceGate = deferred();
  const origReplace = ctrl.audioSender.replaceTrack.bind(ctrl.audioSender);
  let blockFirstMixed = true;
  ctrl.audioSender.replaceTrack = async (track) => {
    if (blockFirstMixed && track?.id?.startsWith('mixed-')) {
      blockFirstMixed = false;
      await shareAReplaceGate.promise;
    }
    return await origReplace(track);
  };

  nextDisplayMedia = async () =>
    new FakeMediaStream([new FakeTrack('video', 'p21-vA'), new FakeTrack('audio', 'p21-aA')]);
  const shareAPromise = ctrl.startScreenShare();
  await flushMicrotasks(12);

  // Stop Share A while its mixer install is blocked, then start Share B with audio!
  const stopAPromise = ctrl.stopScreenShare();
  shareAReplaceGate.resolve();
  await assert.rejects(shareAPromise, /screen share superseded/);
  await stopAPromise;

  nextDisplayMedia = async () =>
    new FakeMediaStream([new FakeTrack('video', 'p21-vB'), new FakeTrack('audio', 'p21-aB')]);
  const shareBRes = await ctrl.startScreenShare();
  assert.equal(shareBRes.hasAudio, true, 'P2-1: Share B installed audio mixer');
  assert.ok(ctrl.screenAudioMixer, 'P2-1: Share B mixer active');
  assert.equal(ctrl.screenAudioMixer.mixedTrack.readyState, 'live', 'P2-1: Share B mixed track live');
  assert.equal(ctrl.audioSender.track, ctrl.screenAudioMixer.mixedTrack);

  // Calling stale opGen teardown must be a no-op on Share B's mixer!
  await ctrl._teardownScreenAudioMixerUnlocked(true, null, ctrl.screenAudioMixerOpGen - 1);
  assert.ok(ctrl.screenAudioMixer, 'P2-1: stale opGen teardown must NOT dismantle Share B mixer');
  assert.equal(ctrl.screenAudioMixer.mixedTrack.readyState, 'live');
  ctrl.dispose();
}

// ===========================================================================
// Round 8f Diff-Review P2-6: Persistent mic restoration failure marks
// `audioSenderBroken` so `setAudioMuted(false)` throws until a live mic is reattached.
// ===========================================================================
{
  const doc = new FakeDocument();
  installEnv(doc);
  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  const mic1 = new FakeTrack('audio', 'p26-mic1');
  nextUserMedia = async () => new FakeMediaStream([mic1]);
  await ctrl.startLocalMedia(true, false, null, null, null);

  nextDisplayMedia = async () =>
    new FakeMediaStream([new FakeTrack('video', 'p26-sv'), new FakeTrack('audio', 'p26-sa')]);
  await ctrl.startScreenShare();

  const origReplace = ctrl.audioSender.replaceTrack.bind(ctrl.audioSender);
  ctrl.audioSender.replaceTrack = async () => {
    throw new Error('persistent restore failure');
  };
  await ctrl.stopScreenShare();
  assert.equal(ctrl.audioSenderBroken, true, 'P2-6: audioSenderBroken set on persistent restore fail');
  assert.throws(
    () => ctrl.setAudioMuted(false),
    /Microphone audio output was lost/,
    'P2-6: unmute must fail while audioSenderBroken is true',
  );

  // Reattaching a fresh mic via switchAudioDevice clears `audioSenderBroken` and allows unmute!
  ctrl.audioSender.replaceTrack = origReplace;
  const mic2 = new FakeTrack('audio', 'p26-mic2', 'mic-dev-2');
  nextUserMedia = async () => new FakeMediaStream([mic2]);
  await ctrl.switchAudioDevice('mic-dev-2');
  assert.equal(ctrl.audioSenderBroken, false, 'P2-6: switchAudioDevice clears audioSenderBroken');
  ctrl.setAudioMuted(false);
  assert.equal(ctrl.audioMuted, false);
  assert.equal(mic2.enabled, true);
  ctrl.dispose();
}

// ===========================================================================
// Round 8f Diff-Review P2-7: Replacing `#call-remote-audio` during deferred
// `setSinkId()` detaches & mutes the stale element so it never plays audio.
// ===========================================================================
{
  const doc = new FakeDocument();
  installEnv(doc);
  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  const audOld = new FakeMediaElement('call-remote-audio');
  audOld.muted = true;
  const oldSinkGate = deferred();
  let oldPlayed = false;
  audOld.setSinkId = async (id) => {
    await oldSinkGate.promise;
    audOld._sinkId = id;
  };
  audOld.play = () => {
    oldPlayed = true;
    return Promise.resolve();
  };
  doc.register(audOld);
  ctrl.remoteAudioStream = new FakeMediaStream([new FakeTrack('audio', 'p27-rem')]);
  ctrl.attachMediaStreams(null, null, null, null, 'call-remote-audio');
  oldPlayed = false;
  const setSinkPromise = ctrl.setAudioOutputDevice('spk-1');
  await flushMicrotasks(5);

  // Replace DOM element while `audOld.setSinkId()` is still in flight!
  const audNew = new FakeMediaElement('call-remote-audio');
  audNew.muted = true;
  let newPlayed = false;
  audNew.play = () => {
    newPlayed = true;
    return Promise.resolve();
  };
  doc.register(audNew);
  ctrl.attachMediaStreams(null, null, null, null, 'call-remote-audio');
  oldSinkGate.resolve();
  await setSinkPromise.catch(() => {});
  await ctrl.sinkOpQueue;
  await flushMicrotasks(10);

  assert.equal(audOld.srcObject, null, 'P2-7: replaced audio element detached');
  assert.equal(audOld.muted, true, 'P2-7: replaced audio element stays muted');
  assert.equal(oldPlayed, false, 'P2-7: replaced audio element must NOT call play()');
  assert.equal(audNew.muted, false, 'P2-7: new mounted audio element unmuted after sink routing');
  assert.equal(newPlayed, true, 'P2-7: new mounted audio element plays');
  ctrl.dispose();
}

// ===========================================================================
// Round 8f Diff-Review P2-8: Early candidates/EOC for forthcoming remote answer C
// arriving while impolite peer has `ignoreOffer = true` for colliding offer B
// are preserved and flushed when answer C is applied.
// ===========================================================================
{
  const doc = new FakeDocument();
  installEnv(doc);
  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  const mic = new FakeTrack('audio', 'p28-mic');
  nextUserMedia = async () => new FakeMediaStream([mic]);
  await ctrl.startLocalMedia(true, false, null, null, null);
  await ctrl.handleOfferAndCreateAnswer('v=0\r\na=ice-ufrag:ufrag-A\r\n', false);

  // Create local offer (impolite) -> colliding remote offer B is ignored (`ignoreOffer = true`).
  await ctrl.createOffer(false, false);
  const ignored = await ctrl.handleOfferAndCreateAnswer('v=0\r\na=ice-ufrag:ufrag-B\r\n', false);
  assert.equal(ignored, '', 'P2-8: impolite peer ignores colliding remote offer B');
  assert.equal(ctrl.ignoreOffer, true);

  // Candidate + EOC for forthcoming answer C arrive BEFORE setRemoteAnswer(C)!
  const beforeCount = ctrl.pc._addedIce.length;
  await ctrl.addIceCandidate('candidate:for-C', '0', 0, 'ufrag-C');
  await ctrl.addIceCandidate('', null, null, 'ufrag-C');
  // Untracked/ambiguous untagged candidate during ignoreOffer is still dropped.
  await ctrl.addIceCandidate('candidate:untagged-ambiguous', '0', 0, null);
  assert.equal(ctrl.pc._addedIce.length, beforeCount, 'P2-8: future C candidates buffered, not added yet');

  await ctrl.handleAnswer('v=0\r\na=ice-ufrag:ufrag-C\r\n');
  assert.equal(
    ctrl.pc._addedIce.length,
    beforeCount + 2,
    'P2-8: buffered ufrag-C candidate + EOC flushed on setRemoteAnswer(C)',
  );
  assert.equal(ctrl.pc._addedIce[beforeCount].candidate, 'candidate:for-C');
  assert.deepEqual(ctrl.pc._addedIce[beforeCount + 1], {
    candidate: '',
    usernameFragment: 'ufrag-C',
  });
  ctrl.dispose();
}

// ===========================================================================
// Round 8f Diff-Review P3-1: Camera Off while `_restorePreviousCamera` awaits
// `replaceTrack()` detaches the abandoned track from `videoSender`.
// ===========================================================================
{
  const doc = new FakeDocument();
  installEnv(doc);
  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  const mic = new FakeTrack('audio', 'p31-mic');
  const cam1 = new FakeTrack('video', 'p31-cam1', 'cam-1');
  nextUserMedia = async () => new FakeMediaStream([mic, cam1]);
  await ctrl.startLocalMedia(true, true, null, 'cam-1', null);

  const restoreGate = deferred();
  const camRestored = new FakeTrack('video', 'p31-cam-restored', 'cam-1');
  nextUserMedia = async () => new FakeMediaStream([camRestored]);
  const origReplace = ctrl.videoSender.replaceTrack.bind(ctrl.videoSender);
  let gateOnce = true;
  ctrl.videoSender.replaceTrack = async (t) => {
    if (gateOnce && t === camRestored) {
      gateOnce = false;
      const res = await origReplace(t);
      await restoreGate.promise;
      return res;
    }
    return await origReplace(t);
  };

  const restoreOpGen = ctrl.cameraOpGen;
  const restorePromise = ctrl._restorePreviousCamera('cam-1', null, true, restoreOpGen);
  await flushMicrotasks(8);
  assert.equal(ctrl.videoSender.track, camRestored);

  // User turns camera off while `_restorePreviousCamera` is awaiting `replaceTrack()`!
  await ctrl.setVideoEnabled(false);
  restoreGate.resolve();
  const restored = await restorePromise;
  assert.equal(restored, false, 'P3-1: superseded camera restore returns false');
  assert.equal(camRestored.readyState, 'ended', 'P3-1: abandoned restored track stopped');
  assert.equal(ctrl.videoSender.track, null, 'P3-1: abandoned restored track detached from videoSender');
  ctrl.dispose();
}

// ===========================================================================
// Mobile camera orientation: portrait/landscape capture constraints + live
// device rotation via `applyConstraints` and clean `replaceTrack` fallback.
// ===========================================================================
{
  const prevScreen = globalThis.screen;
  const prevInnerW = globalThis.innerWidth;
  const prevInnerH = globalThis.innerHeight;
  const prevAddEventListener = globalThis.addEventListener;
  const prevRemoveEventListener = globalThis.removeEventListener;
  const prevMatchMedia = globalThis.matchMedia;
  try {
    const orientationListeners = new Set();
    const windowOrientListeners = new Set();
    const windowResizeListeners = new Set();
    const mediaQueryListeners = new Set();
    let coarsePointer = false;
    const fakeOrientation = {
      type: 'portrait-primary',
      addEventListener(type, fn) {
        if (type === 'change') orientationListeners.add(fn);
      },
      removeEventListener(type, fn) {
        if (type === 'change') orientationListeners.delete(fn);
      },
      emitChange() {
        for (const fn of Array.from(orientationListeners)) {
          fn();
        }
      },
    };
    Object.defineProperty(globalThis, 'screen', {
      configurable: true,
      value: { orientation: fakeOrientation },
    });
    globalThis.addEventListener = (type, fn) => {
      if (type === 'orientationchange') windowOrientListeners.add(fn);
      if (type === 'resize') windowResizeListeners.add(fn);
    };
    globalThis.removeEventListener = (type, fn) => {
      if (type === 'orientationchange') windowOrientListeners.delete(fn);
      if (type === 'resize') windowResizeListeners.delete(fn);
    };
    globalThis.matchMedia = (query) => ({
      matches:
        query === '(pointer: coarse)' || query === '(any-pointer: coarse)'
          ? coarsePointer
          : query === '(orientation: portrait)'
            ? fakeOrientation.type.startsWith('portrait')
            : query === '(orientation: landscape)'
              ? fakeOrientation.type.startsWith('landscape')
              : false,
      addEventListener(type, fn) {
        if (type === 'change') mediaQueryListeners.add(fn);
      },
      removeEventListener(type, fn) {
        if (type === 'change') mediaQueryListeners.delete(fn);
      },
    });
    globalThis.innerWidth = 390;
    globalThis.innerHeight = 844;

    const doc = new FakeDocument();
    installEnv(doc);
    const ctrl = new JsCallController('/worker.js', '[]', false, {});
    assert.equal(orientationListeners.size, 1, 'screen.orientation change listener installed');
    assert.equal(windowOrientListeners.size, 1, 'window orientationchange listener installed');
    assert.equal(windowResizeListeners.size, 1, 'window resize listener installed');
    assert.equal(mediaQueryListeners.size, 1, 'matchMedia orientation listener installed');

    const capturedConstraints = [];
    const makeOrientTrack = (id, width, height, applyUpdatesDims = true) => {
      const t = new FakeTrack('video', id, 'front-cam', 'user');
      t._w = width;
      t._h = height;
      t._appliedConstraints = [];
      t.getSettings = () => ({
        deviceId: t._deviceId,
        facingMode: t._facingMode,
        width: t._w,
        height: t._h,
      });
      t.applyConstraints = async (c) => {
        t._appliedConstraints.push(c);
        if (applyUpdatesDims && c?.width?.ideal && c?.height?.ideal) {
          t._w = c.width.ideal;
          t._h = c.height.ideal;
        }
      };
      return t;
    };

    // 1. Portrait phone startup requests uncropped vertical 720x1280 caps (`resizeMode: 'none'`,
    //    no `aspectRatio` crop that causes Android sensor-space double-rotation, no hard fps max=30).
    const mic = new FakeTrack('audio', 'rot-mic');
    const cam1 = makeOrientTrack('rot-cam-1', 720, 1280, true);
    nextUserMedia = async (c) => {
      capturedConstraints.push(c);
      return new FakeMediaStream([mic, cam1]);
    };
    await ctrl.startLocalMedia(true, true, null, null, null);
    assert.equal(capturedConstraints.length, 1);
    assert.equal(capturedConstraints[0].video.width.ideal, 720, 'portrait requests width.ideal=720');
    assert.equal(
      capturedConstraints[0].video.height.ideal,
      1280,
      'portrait requests height.ideal=1280',
    );
    assert.equal(
      capturedConstraints[0].video.resizeMode,
      'none',
      'cold-start portrait uses resizeMode=none to avoid sensor-space cropping',
    );
    assert.equal(
      capturedConstraints[0].video.aspectRatio,
      undefined,
      'cold-start portrait must not force aspectRatio crop before knowing browser coordinate space',
    );
    assert.equal(
      capturedConstraints[0].video.frameRate.max,
      undefined,
      'frameRate cap must not enforce a brittle max=30 cliff',
    );
    assert.equal(ctrl.lastCameraOrientation, 'portrait');

    // 1a. Cold-start portrait `flipCamera()` where `getUserMedia` initially returns a landscape
    //     1280x720 back camera escalates through distinct strategies via `applyConstraints` BEFORE
    //     commit, learns the winning strategy for portrait, and reuses it on the next flip.
    const rearCam = makeOrientTrack('rot-rear-1', 1280, 720, true);
    rearCam._deviceId = 'rear-cam';
    rearCam._facingMode = 'environment';
    let flipGumConstraints = null;
    nextUserMedia = async (c) => {
      flipGumConstraints = c;
      return new FakeMediaStream([rearCam]);
    };
    const flipJson = await ctrl.flipCamera();
    const flipInfo = JSON.parse(flipJson);
    assert.equal(flipInfo.facingMode, 'environment');
    assert.equal(flipGumConstraints.video.width.ideal, 720, 'back camera flip requests portrait width');
    assert.equal(flipGumConstraints.video.height.ideal, 1280, 'back camera flip requests portrait height');
    assert.equal(flipGumConstraints.video.resizeMode, 'none');
    assert.ok(
      rearCam._appliedConstraints.length >= 1,
      'cold-start landscape back camera immediately repaired via applyConstraints before commit',
    );
    assert.equal(rearCam.getSettings().width, 720);
    assert.equal(rearCam.getSettings().height, 1280);
    assert.equal(ctrl.localVideoTrack, rearCam);
    assert.equal(
      ctrl.learnedOrientationStrategy.portrait,
      'bounded',
      'learns winning portrait strategy from successful applyConstraints repair',
    );
    // Reset learned strategy for the clean rotation tests below.
    ctrl.learnedOrientationStrategy.portrait = null;

    // Flip back to front camera (`cam1b`) for the rotation tests below.
    const cam1b = makeOrientTrack('rot-cam-1b', 720, 1280, true);
    nextUserMedia = async () => new FakeMediaStream([cam1b]);
    await ctrl.flipCamera();
    assert.equal(ctrl.localVideoTrack, cam1b);

    // 1b. Spurious orientation event when orientation has NOT changed is a no-op even if a mobile
    //     driver reports raw landscape sensor dims via `getSettings()` alongside CVO metadata.
    cam1b._w = 1280;
    cam1b._h = 720;
    let spuriousGumCalls = 0;
    nextUserMedia = async () => {
      spuriousGumCalls += 1;
      return new FakeMediaStream([makeOrientTrack('unexpected-spurious', 720, 1280)]);
    };
    await ctrl._syncCameraOrientation();
    assert.equal(cam1b._appliedConstraints.length, 0, 'no-op when orientation did not change');
    assert.equal(spuriousGumCalls, 0, 'no re-capture on spurious same-orientation event');
    cam1b._w = 720;
    cam1b._h = 1280;

    // 2. Live rotation portrait -> landscape uses seamless in-place `applyConstraints` when it updates dims.
    fakeOrientation.type = 'landscape-primary';
    globalThis.innerWidth = 844;
    globalThis.innerHeight = 390;
    let gumCallsOnInPlaceRotate = 0;
    nextUserMedia = async (c) => {
      gumCallsOnInPlaceRotate += 1;
      capturedConstraints.push(c);
      return new FakeMediaStream([makeOrientTrack('unexpected', 1280, 720)]);
    };
    await ctrl._syncCameraOrientation();
    assert.equal(cam1b._appliedConstraints.length, 1, 'applyConstraints invoked on rotation');
    assert.equal(cam1b._appliedConstraints[0].width.ideal, 1280);
    assert.equal(cam1b._appliedConstraints[0].height.ideal, 720);
    assert.equal(cam1b._appliedConstraints[0].resizeMode, 'none');
    assert.equal(gumCallsOnInPlaceRotate, 0, 'no re-capture needed when applyConstraints rotates track');
    assert.equal(ctrl.localVideoTrack, cam1b);
    assert.equal(ctrl.lastCameraOrientation, 'landscape');

    // 3. Live rotation landscape -> portrait when `applyConstraints` does NOT update track dims
    //    (e.g., iOS Safari / rigid mobile driver) cleanly releases & re-captures + replaceTrack().
    cam1b.applyConstraints = async () => {
      // Simulate silent no-op (dimensions remain landscape 1280x720).
    };
    fakeOrientation.type = 'portrait-primary';
    globalThis.innerWidth = 390;
    globalThis.innerHeight = 844;
    const cam2 = makeOrientTrack('rot-cam-2', 720, 1280, false);
    const recapConstraints = [];
    nextUserMedia = async (c) => {
      recapConstraints.push(c);
      assert.equal(
        cam1b.readyState,
        'ended',
        'previous camera track stopped before getUserMedia (mobile hardware lock)',
      );
      return new FakeMediaStream([cam2]);
    };
    await ctrl._syncCameraOrientation();
    assert.equal(recapConstraints.length, 1, 're-captured camera on rotation fallback');
    assert.equal(recapConstraints[0].video.width.ideal, 720);
    assert.equal(recapConstraints[0].video.height.ideal, 1280);
    assert.equal(ctrl.localVideoTrack, cam2);
    assert.equal(ctrl.videoSender.track, cam2);
    assert.equal(ctrl.lastCameraOrientation, 'portrait');

    // 4. Rotation while camera is OFF does NOT call getUserMedia or re-enable camera;
    //    re-enabling camera triggers orientation sync cleanly.
    await ctrl.setVideoEnabled(false);
    fakeOrientation.type = 'landscape-primary';
    globalThis.innerWidth = 844;
    globalThis.innerHeight = 390;
    let gumWhileOff = 0;
    nextUserMedia = async () => {
      gumWhileOff += 1;
      return new FakeMediaStream([makeOrientTrack('rot-cam-3', 1280, 720, true)]);
    };
    await ctrl._syncCameraOrientation();
    assert.equal(gumWhileOff, 0, 'rotation while camera off does not re-open camera');
    assert.equal(ctrl.videoEnabled, false);
    assert.equal(ctrl.lastCameraOrientation, 'portrait', 'retains live disabled track orientation');

    // 5. Desktop narrow window (`pointer: fine`, `screen.orientation = landscape-primary`,
    //    `innerWidth < innerHeight`) keeps landscape constraints, while coarse-pointer mobile
    //    devices trust the portrait viewport even if `screen.orientation.type` is stale!
    globalThis.innerWidth = 500;
    globalThis.innerHeight = 900;
    fakeOrientation.type = 'landscape-primary';
    coarsePointer = false;
    const desktopPresets = ctrl._videoConstraintPresets(null, 'user');
    assert.equal(desktopPresets[0].width.ideal, 1280, 'landscape desktop stays 1280x720 in narrow window');
    assert.equal(desktopPresets[0].height.ideal, 720);
    coarsePointer = true;
    const mobileStaleScreenPresets = ctrl._videoConstraintPresets(null, 'user');
    assert.equal(
      mobileStaleScreenPresets[0].width.ideal,
      720,
      'coarse-pointer mobile trusts portrait viewport over stale screen.orientation.type',
    );
    assert.equal(mobileStaleScreenPresets[0].height.ideal, 1280);
    coarsePointer = false;

    // 6. Disposal removes all orientation listeners and cancels any pending debounce/audit timers.
    fakeOrientation.emitChange();
    assert.notEqual(ctrl.orientationSyncTimer, null, 'debounced sync scheduled');
    ctrl.dispose();
    assert.equal(ctrl.orientationSyncTimer, null, 'dispose clears orientation debounce timer');
    assert.equal(ctrl.orientationAuditTimer, null, 'dispose clears post-capture audit timer');
    assert.equal(orientationListeners.size, 0, 'dispose removes screen.orientation listener');
    assert.equal(windowOrientListeners.size, 0, 'dispose removes window orientationchange listener');
    assert.equal(windowResizeListeners.size, 0, 'dispose removes window resize listener');
    assert.equal(mediaQueryListeners.size, 0, 'dispose removes matchMedia orientation listener');

    // 7. Post-capture first-frame orientation audit: when a portrait cold-start track has empty
    //    getSettings() at t=0 and `<video>` decodes landscape 1280x720 on `loadedmetadata`,
    //    the bridge automatically escalates to a distinct `'native'` strategy (no forced width/
    //    height/aspectRatio crop!) and never loops once repaired.
    fakeOrientation.type = 'portrait-primary';
    globalThis.innerWidth = 390;
    globalThis.innerHeight = 844;
    const doc2 = new FakeDocument();
    installEnv(doc2);
    const localPreviewEl = new FakeMediaElement('call-preview-video-0', { muted: true });
    const previewListeners = new Map();
    localPreviewEl.addEventListener = (type, fn) => {
      if (!previewListeners.has(type)) previewListeners.set(type, new Set());
      previewListeners.get(type).add(fn);
    };
    localPreviewEl.removeEventListener = (type, fn) => {
      previewListeners.get(type)?.delete(fn);
    };
    localPreviewEl.emit = (type) => {
      for (const fn of Array.from(previewListeners.get(type) || [])) {
        fn();
      }
    };
    doc2.register(localPreviewEl);

    const ctrl2 = new JsCallController('/worker.js', '[]', false, {});
    const mic2 = new FakeTrack('audio', 'audit-mic');
    // Simulate a cold-start track whose getSettings() initially reports 0x0 and whose
    // applyConstraints is a no-op so Phase 2 exact-deviceId re-capture must run with `'native'`.
    const coldCam = makeOrientTrack('audit-cold-cam', 0, 0, false);
    coldCam.applyConstraints = async () => {};
    const repairedCam = makeOrientTrack('audit-repaired-cam', 720, 1280, false);
    let repairGumCalls = 0;
    nextUserMedia = async (c) => {
      if (c.audio) {
        return new FakeMediaStream([mic2, coldCam]);
      }
      repairGumCalls += 1;
      assert.equal(c.video.deviceId?.exact, 'front-cam', 'post-capture audit re-opens exact deviceId');
      assert.equal(c.video.resizeMode, 'none', 'first repair escalation uses uncropped native strategy');
      assert.equal(c.video.width, undefined, 'native repair omits asymmetric width constraint');
      assert.equal(c.video.height, undefined, 'native repair omits asymmetric height constraint');
      return new FakeMediaStream([repairedCam]);
    };
    await ctrl2.startLocalMedia(true, true, null, null, null);
    ctrl2.attachMediaStreams(null, null, 'call-preview-video-0', null, null);
    assert.equal(repairGumCalls, 0, 'no premature re-capture before video metadata decodes');

    // First decoded frame on `<video>` reveals landscape 1280x720 while phone is portrait!
    localPreviewEl.videoWidth = 1280;
    localPreviewEl.videoHeight = 720;
    localPreviewEl.emit('loadedmetadata');
    await ctrl2.cameraOpQueue;
    await flushMicrotasks(15);

    assert.equal(repairGumCalls, 1, 'post-capture audit triggered exactly one Phase-2 repair');
    assert.equal(ctrl2.localVideoTrack, repairedCam, 'repaired portrait camera committed');
    assert.equal(ctrl2.videoSender.track, repairedCam, 'repaired portrait camera sent to peer');
    assert.equal(ctrl2.learnedOrientationStrategy.portrait, 'native', 'learns winning native strategy');

    // Even if the element somehow emitted another landscape resize event on the repaired track,
    // `orientationRepairedTracks` prevents an infinite re-capture loop.
    localPreviewEl.emit('resize');
    await ctrl2.cameraOpQueue;
    await flushMicrotasks(10);
    assert.equal(repairGumCalls, 1, 'repaired track never loops post-capture repair');
    ctrl2.dispose();
    assert.equal(previewListeners.get('loadedmetadata')?.size ?? 0, 0, 'loadedmetadata listener cleaned up');
    assert.equal(previewListeners.get('loadeddata')?.size ?? 0, 0, 'loadeddata listener cleaned up');
    assert.equal(previewListeners.get('resize')?.size ?? 0, 0, 'resize listener cleaned up');
    assert.equal(previewListeners.get('playing')?.size ?? 0, 0, 'playing listener cleaned up');

    // 8. Decoded `<video>` disagreement with `track.getSettings()` (e.g., driver claims 720x1280
    //    while decoded pixels on `playing` are actually landscape 1280x720) skips Phase-1
    //    `applyConstraints` and runs one Phase-2 exact-deviceId re-capture; disabling video clears
    //    any pending audit listeners immediately.
    const doc3 = new FakeDocument();
    installEnv(doc3);
    const localPreviewEl3 = new FakeMediaElement('call-preview-video-0', { muted: true });
    localPreviewEl3.readyState = 0;
    localPreviewEl3.videoWidth = 0;
    localPreviewEl3.videoHeight = 0;
    const previewListeners3 = new Map();
    localPreviewEl3.addEventListener = (type, fn) => {
      if (!previewListeners3.has(type)) previewListeners3.set(type, new Set());
      previewListeners3.get(type).add(fn);
    };
    localPreviewEl3.removeEventListener = (type, fn) => {
      previewListeners3.get(type)?.delete(fn);
    };
    localPreviewEl3.emit = (type) => {
      for (const fn of Array.from(previewListeners3.get(type) || [])) {
        fn();
      }
    };
    doc3.register(localPreviewEl3);

    const ctrl3 = new JsCallController('/worker.js', '[]', false, {});
    const mic3 = new FakeTrack('audio', 'audit-mic-3');
    const cvoLieCam = makeOrientTrack('audit-cvo-lie-cam', 720, 1280, true);
    const cvoFixedCam = makeOrientTrack('audit-cvo-fixed-cam', 720, 1280, true);
    let cvoRepairGumCalls = 0;
    nextUserMedia = async (c) => {
      if (c.audio) {
        return new FakeMediaStream([mic3, cvoLieCam]);
      }
      cvoRepairGumCalls += 1;
      assert.equal(c.video.deviceId?.exact, 'front-cam');
      return new FakeMediaStream([cvoFixedCam]);
    };
    await ctrl3.startLocalMedia(true, true, null, null, null);
    ctrl3.attachMediaStreams(null, null, 'call-preview-video-0', null, null);
    assert.equal(cvoRepairGumCalls, 0);

    // Even if `loadedmetadata` fires before `readyState >= 1`, audit stays armed until `playing`!
    localPreviewEl3.emit('loadedmetadata');
    assert.equal(cvoRepairGumCalls, 0, 'audit waits for readyState >= 1');

    localPreviewEl3.readyState = 2;
    localPreviewEl3.videoWidth = 1280;
    localPreviewEl3.videoHeight = 720;
    localPreviewEl3.emit('playing');
    await ctrl3.cameraOpQueue;
    await flushMicrotasks(15);

    assert.equal(
      cvoLieCam._appliedConstraints.length,
      0,
      'skips Phase-1 applyConstraints when track.getSettings() already falsely claimed portrait',
    );
    assert.equal(cvoRepairGumCalls, 1, 'CVO mismatch triggers one Phase-2 exact-deviceId repair');
    assert.equal(ctrl3.localVideoTrack, cvoFixedCam);

    // Flip to back camera, then turn camera off before first frame: audit listeners clear immediately.
    const rearPendingCam = makeOrientTrack('audit-rear-pending', 0, 0, false);
    rearPendingCam._deviceId = 'rear-cam';
    rearPendingCam._facingMode = 'environment';
    localPreviewEl3.readyState = 0;
    localPreviewEl3.videoWidth = 0;
    localPreviewEl3.videoHeight = 0;
    nextUserMedia = async () => new FakeMediaStream([rearPendingCam]);
    await ctrl3.flipCamera();
    assert.equal(previewListeners3.get('playing')?.size ?? 0, 1, 'audit armed on flipped rear camera');
    await ctrl3.setVideoEnabled(false);
    assert.equal(previewListeners3.get('playing')?.size ?? 0, 0, 'camera off clears audit listeners');
    assert.equal(ctrl3.orientationAuditTimer, null, 'camera off clears audit timer');
    ctrl3.dispose();

    // 9. Sensor-space mobile escalation (`uncropped` -> `native` -> `swapped`): when a driver
    //    yields landscape-cropped frames for both `uncropped` and `native`, and ONLY produces
    //    portrait `720x1280` when given sensor-space `1280x720` (`swapped`), the controller
    //    escalates cleanly, learns `'swapped'` for portrait, and reuses it on `flipCamera()`!
    const doc4 = new FakeDocument();
    installEnv(doc4);
    const localPreviewEl4 = new FakeMediaElement('call-preview-video-0', { muted: true });
    localPreviewEl4.readyState = 0;
    localPreviewEl4.videoWidth = 0;
    localPreviewEl4.videoHeight = 0;
    const previewListeners4 = new Map();
    localPreviewEl4.addEventListener = (type, fn) => {
      if (!previewListeners4.has(type)) previewListeners4.set(type, new Set());
      previewListeners4.get(type).add(fn);
    };
    localPreviewEl4.removeEventListener = (type, fn) => {
      previewListeners4.get(type)?.delete(fn);
    };
    localPreviewEl4.emit = (type) => {
      for (const fn of Array.from(previewListeners4.get(type) || [])) {
        fn();
      }
    };
    doc4.register(localPreviewEl4);

    const ctrl4 = new JsCallController('/worker.js', '[]', false, {});
    const mic4 = new FakeTrack('audio', 'sensor-mic');
    const sensorStartCam = makeOrientTrack('sensor-cam-start', 0, 0, false);
    sensorStartCam.applyConstraints = async () => {};
    const sensorNativeCam = makeOrientTrack('sensor-cam-native', 0, 0, false);
    sensorNativeCam.applyConstraints = async () => {};
    const sensorSwappedCam = makeOrientTrack('sensor-cam-swapped', 720, 1280, false);
    const sensorRearCam = makeOrientTrack('sensor-rear-swapped', 720, 1280, false);
    sensorRearCam._deviceId = 'rear-cam';
    sensorRearCam._facingMode = 'environment';
    const sensorRequests = [];
    nextUserMedia = async (c) => {
      sensorRequests.push(c.video);
      if (c.audio) {
        return new FakeMediaStream([mic4, sensorStartCam]);
      }
      if (c.video.facingMode?.exact === 'environment') {
        return new FakeMediaStream([sensorRearCam]);
      }
      if (c.video.width === undefined) {
        return new FakeMediaStream([sensorNativeCam]);
      }
      return new FakeMediaStream([sensorSwappedCam]);
    };

    await ctrl4.startLocalMedia(true, true, null, null, null);
    ctrl4.attachMediaStreams(null, null, 'call-preview-video-0', null, null);
    // Start track decodes landscape-cropped 720x405 -> triggers repair #1 (`native`).
    localPreviewEl4.readyState = 2;
    localPreviewEl4.videoWidth = 720;
    localPreviewEl4.videoHeight = 405;
    localPreviewEl4.emit('loadedmetadata');
    await ctrl4.cameraOpQueue;
    await flushMicrotasks(15);
    assert.equal(ctrl4.localVideoTrack, sensorNativeCam, 'repair #1 tries native uncropped');

    // Suppose `native` ALSO decodes 720x405 -> repair #2 escalates to `swapped` (`1280x720` uncropped)!
    localPreviewEl4.emit('loadedmetadata');
    await ctrl4.cameraOpQueue;
    await flushMicrotasks(15);
    assert.equal(ctrl4.localVideoTrack, sensorSwappedCam, 'repair #2 escalates to swapped sensor strategy');
    assert.equal(sensorRequests[2].width.ideal, 1280, 'swapped strategy requests landscape sensor width 1280');
    assert.equal(sensorRequests[2].height.ideal, 720, 'swapped strategy requests landscape sensor height 720');
    assert.equal(ctrl4.learnedOrientationStrategy.portrait, 'swapped', 'learns swapped strategy for portrait');

    // Now flipping to rear camera immediately uses learned `'swapped'` strategy on attempt #1!
    await ctrl4.flipCamera();
    const rearReq = sensorRequests[sensorRequests.length - 1];
    assert.equal(rearReq.facingMode.exact, 'environment');
    assert.equal(rearReq.width.ideal, 1280, 'flipCamera reuses learned swapped strategy immediately');
    assert.equal(rearReq.height.ideal, 720);
    assert.equal(ctrl4.localVideoTrack, sensorRearCam);
    ctrl4.dispose();
  } finally {
    if (prevScreen === undefined) {
      delete globalThis.screen;
    } else {
      Object.defineProperty(globalThis, 'screen', { configurable: true, value: prevScreen });
    }
    globalThis.innerWidth = prevInnerW;
    globalThis.innerHeight = prevInnerH;
    globalThis.addEventListener = prevAddEventListener;
    globalThis.removeEventListener = prevRemoveEventListener;
    globalThis.matchMedia = prevMatchMedia;
  }
}

await flushMicrotasks(20);

console.log('ALL_LIFECYCLE_CAPTURE_TESTS_PASSED');
