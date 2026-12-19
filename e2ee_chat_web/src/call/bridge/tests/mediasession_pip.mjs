import assert from 'node:assert/strict';

async function flushMicrotasks(rounds = 8) {
  for (let i = 0; i < rounds; i += 1) {
    await Promise.resolve();
  }
}

class FakeTrack {
  constructor(kind, id) {
    this.kind = kind;
    this.id = id;
    this.label = id;
    this.enabled = true;
    this.readyState = 'live';
    this.onended = null;
    this.onmute = null;
    this.onunmute = null;
  }
  getSettings() {
    return { deviceId: `dev-${this.id}` };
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

class FakeAudioContext {
  constructor() {
    this.state = 'running';
    this.sampleRate = 48000;
    this.currentTime = 0;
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
  createAnalyser() {
    return { fftSize: 256, getFloatTimeDomainData() {} };
  }
  createMediaStreamSource() {
    return { connect() {}, disconnect() {} };
  }
}

class FakeWorker {
  constructor() {
    this.onmessage = null;
    this.onerror = null;
    this.onmessageerror = null;
  }
  postMessage() {}
  terminate() {}
}

class FakeRTCRtpScriptTransform {
  constructor(worker, options) {
    this.worker = worker;
    this.options = options;
  }
}

class FakeSender {
  constructor(track, kind) {
    this.track = track || null;
    this._kind = kind || track?.kind || 'audio';
    this.transform = null;
  }
  async replaceTrack(next) {
    this.track = next;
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
  constructor(kind, sender, direction = 'sendrecv') {
    this.mid = null;
    this.direction = direction;
    this.currentDirection = direction;
    this.stopped = false;
    this.sender = sender;
    this.receiver = new FakeReceiver(kind);
    this._kind = kind;
  }
  stop() {
    this.stopped = true;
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
  }
  getTransceivers() {
    return this._transceivers;
  }
  addTrack(track) {
    const sender = new FakeSender(track, track.kind);
    this._transceivers.push(new FakeTransceiver(track.kind, sender, 'sendrecv'));
    return sender;
  }
  addTransceiver(trackOrKind, init = {}) {
    const isTrack = typeof trackOrKind !== 'string';
    const kind = isTrack ? trackOrKind.kind : trackOrKind;
    const track = isTrack ? trackOrKind : null;
    const sender = new FakeSender(track, kind);
    const t = new FakeTransceiver(kind, sender, init.direction || 'sendrecv');
    this._transceivers.push(t);
    return t;
  }
  removeTrack(sender) {
    sender.track = null;
  }
  close() {
    this.signalingState = 'closed';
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
if (!globalThis.crypto || !globalThis.crypto.subtle) {
  Object.defineProperty(globalThis, 'crypto', {
    configurable: true,
    value: { subtle: {} },
  });
}

class FakeEventTarget {
  constructor() {
    this._listeners = new Map();
  }
  addEventListener(type, fn) {
    if (!this._listeners.has(type)) {
      this._listeners.set(type, new Set());
    }
    this._listeners.get(type).add(fn);
  }
  removeEventListener(type, fn) {
    this._listeners.get(type)?.delete(fn);
  }
  dispatch(type) {
    const set = this._listeners.get(type);
    if (!set) return;
    for (const fn of [...set]) {
      fn({ type, target: this });
    }
  }
  listenerCount(type) {
    return this._listeners.get(type)?.size || 0;
  }
}

class FakeVideoElement extends FakeEventTarget {
  constructor(id, opts = {}) {
    super();
    this.id = id;
    this.hidden = Boolean(opts.hidden);
    this.isConnected = opts.isConnected ?? true;
    this.disablePictureInPicture = Boolean(opts.disablePictureInPicture);
    this.srcObject = opts.srcObject || null;
    this.readyState = opts.readyState ?? 2;
    this.videoWidth = opts.videoWidth ?? 640;
    this.playsInline = false;
    this.muted = true;
    this.paused = false;
    this._playCalls = 0;
    this._parentHidden = Boolean(opts.parentHidden);
    this._requestPipError = null;
    this._requestPipGate = null;
    this._requestPipCalls = 0;
    this.webkitPresentationMode = 'inline';
    this._webkitModeCalls = [];
    this._webkitSupported = opts.webkitSupported ?? false;
    this._webkitSilentRefuse = Boolean(opts.webkitSilentRefuse);
    if (opts.hasStandardPip) {
      this.requestPictureInPicture = async () => {
        this._requestPipCalls += 1;
        if (this._requestPipGate) {
          const gate = this._requestPipGate;
          this._requestPipGate = null;
          await gate;
        }
        if (this._requestPipError) {
          throw this._requestPipError;
        }
        globalThis.document.pictureInPictureElement = this;
        this.dispatch('enterpictureinpicture');
        return { width: 320, height: 180 };
      };
    }
    if (opts.hasWebkitPip) {
      this.webkitSupportsPresentationMode = (mode) =>
        mode === 'picture-in-picture' ? Boolean(this._webkitSupported) : true;
      this.webkitSetPresentationMode = (mode) => {
        this._webkitModeCalls.push(mode);
        if (this._webkitSilentRefuse && mode === 'picture-in-picture') {
          return;
        }
        this.webkitPresentationMode = mode;
        this.dispatch('webkitpresentationmodechanged');
      };
    }
  }
  closest(selector) {
    if (selector === '[hidden]' && (this.hidden || this._parentHidden)) {
      return this;
    }
    return null;
  }
  play() {
    this._playCalls += 1;
    this.paused = false;
    return Promise.resolve();
  }
}

class FakeDocument extends FakeEventTarget {
  constructor(opts = {}) {
    super();
    this.pictureInPictureEnabled = Boolean(opts.pictureInPictureEnabled);
    this.pictureInPictureElement = null;
    this.visibilityState = 'visible';
    this._elements = new Map();
    this._exitPipCalls = 0;
    this._probeFactory = opts.probeFactory || null;
    if (opts.hasExitPip !== false) {
      this.exitPictureInPicture = async () => {
        this._exitPipCalls += 1;
        const prev = this.pictureInPictureElement;
        this.pictureInPictureElement = null;
        if (prev) {
          prev.dispatch('leavepictureinpicture');
        }
      };
    }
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
  createElement(tag) {
    if (tag === 'video' && this._probeFactory) {
      return this._probeFactory();
    }
    return new FakeVideoElement('probe');
  }
  setVisibility(state) {
    this.visibilityState = state;
    this.dispatch('visibilitychange');
  }
}

let nextUserMedia = null;
function installProfile({
  documentObj,
  mediaSessionObj,
  mediaMetadataCtor,
  htmlVideoProto,
}) {
  globalThis.document = documentObj;
  globalThis.MediaMetadata = mediaMetadataCtor;
  globalThis.HTMLVideoElement = htmlVideoProto ? { prototype: htmlVideoProto } : undefined;
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: {
      mediaSession: mediaSessionObj,
      mediaDevices: {
        getUserMedia: async (constraints) => {
          if (nextUserMedia) {
            return await nextUserMedia(constraints);
          }
          const tracks = [];
          if (constraints?.audio) tracks.push(new FakeTrack('audio', 'mic-default'));
          if (constraints?.video) tracks.push(new FakeTrack('video', 'cam-default'));
          return new FakeMediaStream(tracks);
        },
        enumerateDevices: async () => [],
      },
    },
  });
}

// ===========================================================================
// Profile 1: Chrome / Edge Desktop
// ===========================================================================
{
  const handlers = new Map();
  const micActiveLog = [];
  const camActiveLog = [];
  const ms = {
    metadata: null,
    playbackState: 'none',
    setActionHandler(action, fn) {
      handlers.set(action, fn);
    },
    setMicrophoneActive(active) {
      micActiveLog.push(Boolean(active));
    },
    setCameraActive(active) {
      camActiveLog.push(Boolean(active));
    },
  };
  class FakeMediaMetadata {
    constructor(init) {
      this.title = init.title;
      this.artist = init.artist;
    }
  }

  const doc = new FakeDocument({ pictureInPictureEnabled: true });
  const remoteVideoTrack = new FakeTrack('video', 'rem-cam-1');
  const remoteAudioTrack = new FakeTrack('audio', 'rem-aud-1');
  const remoteVideoEl = new FakeVideoElement('call-remote-video', {
    hasStandardPip: true,
    srcObject: new FakeMediaStream([remoteVideoTrack]),
    readyState: 2,
  });
  const miniVideoEl = new FakeVideoElement('call-mini-video', {
    hasStandardPip: true,
    srcObject: new FakeMediaStream([new FakeTrack('video', 'mini-cam-1')]),
    readyState: 2,
  });
  const remoteAudioEl = new FakeVideoElement('call-remote-audio');
  doc.register(remoteVideoEl);
  doc.register(miniVideoEl);
  doc.register(remoteAudioEl);

  installProfile({
    documentObj: doc,
    mediaSessionObj: ms,
    mediaMetadataCtor: FakeMediaMetadata,
    htmlVideoProto: {},
  });

  assert.equal(js_is_pip_supported(), true, 'Chrome desktop supports standard PiP');

  const actionsReceived = [];
  const pipChanges = [];
  const ctrl = new JsCallController('/worker.js', '[]', false, {
    onMediaSessionAction: (action) => actionsReceived.push(action),
    onPipStateChanged: (active) => pipChanges.push(active),
  });
  await ctrl.startLocalMedia(true, true, null, null, null);
  ctrl.remoteStream.addTrack(remoteAudioTrack);
  ctrl.remoteCameraTrack = remoteVideoTrack;
  ctrl.remoteCameraStream = remoteVideoEl.srcObject;
  ctrl.attachMediaStreams('call-remote-video', null, null, null, 'call-remote-audio');

  // Privacy-safe metadata and playbackState.
  assert.ok(ms.metadata instanceof FakeMediaMetadata);
  assert.equal(ms.metadata.title, 'ratchetx2 · Encrypted call');
  assert.equal(ms.metadata.artist, 'Pure-PQC E2EE');
  assert.equal(ms.playbackState, 'playing');

  // All 6 MediaSession handlers registered (including L4 play/pause guards).
  for (const action of [
    'play',
    'pause',
    'togglemicrophone',
    'togglecamera',
    'hangup',
    'enterpictureinpicture',
  ]) {
    assert.equal(typeof handlers.get(action), 'function', `Chrome registers ${action}`);
  }
  assert.equal(micActiveLog.at(-1), true, 'initial mic active');
  assert.equal(camActiveLog.at(-1), true, 'initial camera active');

  // L4: `play` resumes paused remote audio via `resumeMedia()`; `pause` is a no-op that never
  // pauses `#call-remote-audio` or mutates playbackState.
  remoteAudioEl.paused = true;
  const playCallsBefore = remoteAudioEl._playCalls;
  handlers.get('play')();
  assert.ok(remoteAudioEl._playCalls > playCallsBefore, 'MediaSession play invokes resumeMedia()');
  assert.equal(remoteAudioEl.paused, false);
  handlers.get('pause')();
  assert.equal(remoteAudioEl.paused, false, 'MediaSession pause must not pause live call audio');
  assert.equal(ms.playbackState, 'playing');
  assert.deepEqual(actionsReceived, [], 'play/pause do not emit call action callbacks');

  // Action handlers forward to Rust callback.
  handlers.get('togglemicrophone')();
  handlers.get('togglecamera')();
  handlers.get('hangup')();
  assert.deepEqual(actionsReceived, ['togglemicrophone', 'togglecamera', 'hangup']);

  // Mute/unmute and camera toggles keep MediaSession indicators synced.
  ctrl.setAudioMuted(true);
  assert.equal(micActiveLog.at(-1), false);
  ctrl.setAudioMuted(false);
  assert.equal(micActiveLog.at(-1), true);
  await ctrl.setVideoEnabled(false);
  assert.equal(camActiveLog.at(-1), false);
  await ctrl.setVideoEnabled(true);
  assert.equal(camActiveLog.at(-1), true);
  ctrl.syncMediaSessionState(true, false);
  assert.equal(micActiveLog.at(-1), false);
  assert.equal(camActiveLog.at(-1), false);
  ctrl.syncMediaSessionState(false, true);
  assert.equal(micActiveLog.at(-1), true);
  assert.equal(camActiveLog.at(-1), true);

  // Auto-PiP picks `#call-remote-video` while tab is hidden, and `visibilitychange -> visible` auto-exits it.
  doc.setVisibility('hidden');
  handlers.get('enterpictureinpicture')();
  await flushMicrotasks();
  assert.equal(doc.pictureInPictureElement, remoteVideoEl);
  assert.equal(ctrl.autoEnteredPip, true);
  assert.equal(pipChanges.at(-1), true);

  doc.setVisibility('visible');
  await flushMicrotasks();
  assert.equal(doc.pictureInPictureElement, null, 'visibilitychange -> visible auto-exits auto-PiP');
  assert.equal(ctrl.autoEnteredPip, false);
  assert.equal(pipChanges.at(-1), false);

  // Auto-PiP falls back to `#call-mini-video` when `#call-remote-video` is hidden.
  remoteVideoEl.hidden = true;
  doc.setVisibility('hidden');
  handlers.get('enterpictureinpicture')();
  await flushMicrotasks();
  assert.equal(doc.pictureInPictureElement, miniVideoEl, 'auto-PiP falls back to #call-mini-video');
  assert.equal(ctrl.autoEnteredPip, true);
  assert.equal(pipChanges.at(-1), true);

  // Closing OS PiP window via native `leavepictureinpicture` clears `pipActive` & `autoEnteredPip`.
  doc.pictureInPictureElement = null;
  miniVideoEl.dispatch('leavepictureinpicture');
  assert.equal(ctrl.autoEnteredPip, false);
  assert.equal(pipChanges.at(-1), false);

  // L1: Tab returns to `visible` while `requestPictureInPicture()` is still pending ->
  // auto-PiP immediately exits upon resolution and never stays open over a visible tab.
  remoteVideoEl.hidden = false;
  doc.setVisibility('hidden');
  let releaseAutoGate;
  remoteVideoEl._requestPipGate = new Promise((resolve) => {
    releaseAutoGate = resolve;
  });
  const exitCallsBeforeL1 = doc._exitPipCalls;
  const pendingAuto = ctrl._enterAutoPictureInPicture();
  // User returns to the tab before `requestPictureInPicture()` resolves.
  doc.setVisibility('visible');
  releaseAutoGate();
  await pendingAuto;
  await flushMicrotasks();
  assert.equal(doc.pictureInPictureElement, null, 'L1: auto-PiP racing visible tab exits immediately');
  assert.ok(doc._exitPipCalls > exitCallsBeforeL1, 'L1: exitPictureInPicture invoked');
  assert.equal(ctrl.autoEnteredPip, false);
  assert.equal(ctrl.pipActive, false);

  // L2: Manual PiP request pending while tab is hidden blocks concurrent auto-PiP so manual PiP
  // is never misclassified as auto-entered.
  let releaseManualGate;
  remoteVideoEl._requestPipGate = new Promise((resolve) => {
    releaseManualGate = resolve;
  });
  const callsBeforeL2 = remoteVideoEl._requestPipCalls;
  const pendingManual = ctrl.togglePictureInPicture('call-remote-video');
  assert.equal(ctrl.pipRequestPending, true, 'L2: pipRequestPending set during manual toggle');
  assert.equal(remoteVideoEl._requestPipCalls, callsBeforeL2 + 1);
  doc.setVisibility('hidden');
  await ctrl._enterAutoPictureInPicture();
  assert.equal(
    remoteVideoEl._requestPipCalls,
    callsBeforeL2 + 1,
    'L2: auto-PiP skips while manual pipRequestPending is true',
  );
  releaseManualGate();
  assert.equal(await pendingManual, true);
  assert.equal(ctrl.pipRequestPending, false);
  assert.equal(ctrl.autoEnteredPip, false);
  assert.equal(ctrl.pipActive, true);
  assert.equal(doc.pictureInPictureElement, remoteVideoEl);
  doc.setVisibility('visible');
  await flushMicrotasks();
  assert.equal(
    doc.pictureInPictureElement,
    remoteVideoEl,
    'L2: manual PiP stays open after visibilitychange -> visible',
  );
  assert.equal(await ctrl.togglePictureInPicture('call-remote-video'), false);
  assert.equal(doc.pictureInPictureElement, null);

  // Auto-PiP swallows `NotAllowedError` cleanly without unhandled rejection.
  doc.setVisibility('hidden');
  remoteVideoEl._requestPipError = Object.assign(new Error('denied'), { name: 'NotAllowedError' });
  await ctrl._enterAutoPictureInPicture();
  assert.equal(doc.pictureInPictureElement, null);
  assert.equal(ctrl.autoEnteredPip, false);
  assert.equal(ctrl.pipActive, false);
  remoteVideoEl._requestPipError = null;

  // Audio-only / no metadata (`readyState === 0`) skips auto-PiP cleanly.
  remoteVideoEl.readyState = 0;
  miniVideoEl.hidden = true;
  await ctrl._enterAutoPictureInPicture();
  assert.equal(doc.pictureInPictureElement, null);
  remoteVideoEl.readyState = 2;
  miniVideoEl.hidden = false;
  doc.setVisibility('visible');

  // Manual PiP toggle sets `autoEnteredPip = false` and NEVER auto-exits on `visibilitychange -> visible`!
  const enteredManual = await ctrl.togglePictureInPicture('call-remote-video');
  assert.equal(enteredManual, true);
  assert.equal(ctrl.autoEnteredPip, false);
  assert.equal(doc.pictureInPictureElement, remoteVideoEl);
  assert.equal(pipChanges.at(-1), true);

  // Triggering `enterpictureinpicture` while already in manual PiP is a no-op (keeps `autoEnteredPip = false`).
  doc.setVisibility('hidden');
  await ctrl._enterAutoPictureInPicture();
  assert.equal(ctrl.autoEnteredPip, false);

  doc.setVisibility('visible');
  await flushMicrotasks();
  assert.equal(
    doc.pictureInPictureElement,
    remoteVideoEl,
    'manual PiP MUST stay open across visibilitychange -> visible',
  );
  assert.equal(ctrl.pipActive, true);

  // M1-a: Minimizing via `exitPipIfDetached('call-remote-video')` exits PiP before unmount so
  // minimized view never holds a frozen detached PiP window or blocks Auto-PiP to `#call-mini-video`.
  ctrl.exitPipIfDetached('call-remote-video');
  await flushMicrotasks();
  assert.equal(doc.pictureInPictureElement, null, 'M1-a: minimize exits PiP on unmounting element');
  assert.equal(ctrl.pipActive, false);
  assert.equal(pipChanges.at(-1), false);

  doc.unregister('call-remote-video');
  doc.setVisibility('hidden');
  await ctrl._enterAutoPictureInPicture();
  assert.equal(
    doc.pictureInPictureElement,
    miniVideoEl,
    'M1-a: Auto-PiP to #call-mini-video works cleanly after minimize exited #call-remote-video PiP',
  );
  doc.setVisibility('visible');
  await flushMicrotasks();
  assert.equal(doc.pictureInPictureElement, null);

  // M1-b: `attachMediaStreams` exits PiP when `pipVideoEl` is detached or no longer in `activeIds`.
  doc.register(remoteVideoEl);
  ctrl.attachMediaStreams('call-remote-video', null, null, null, 'call-remote-audio');
  assert.equal(await ctrl.togglePictureInPicture('call-remote-video'), true);
  assert.equal(doc.pictureInPictureElement, remoteVideoEl);
  doc.unregister('call-remote-video');
  ctrl.attachMediaStreams('call-mini-video', null, null, null, 'call-remote-audio');
  await flushMicrotasks();
  assert.equal(
    doc.pictureInPictureElement,
    null,
    'M1-b: attachMediaStreams exits PiP on detached/unused element',
  );
  assert.equal(ctrl.pipActive, false);

  // M1-c: Even if an old detached call element survived in PiP across unmount/remount, clicking
  // `togglePictureInPicture('call-remote-video')` on the new element ALWAYS exits instead of re-entering!
  doc.register(remoteVideoEl);
  ctrl.attachMediaStreams('call-remote-video', null, null, null, 'call-remote-audio');
  assert.equal(await ctrl.togglePictureInPicture('call-remote-video'), true);
  assert.equal(doc.pictureInPictureElement, remoteVideoEl);
  remoteVideoEl.isConnected = false;
  const remountedRemoteVideoEl = new FakeVideoElement('call-remote-video', {
    hasStandardPip: true,
    srcObject: new FakeMediaStream([remoteVideoTrack]),
    readyState: 2,
  });
  doc.register(remountedRemoteVideoEl);
  const exitedDetached = await ctrl.togglePictureInPicture('call-remote-video');
  assert.equal(exitedDetached, false, 'M1-c: toggle exits detached call PiP instead of re-entering');
  assert.equal(doc.pictureInPictureElement, null);
  assert.equal(remountedRemoteVideoEl._requestPipCalls, 0);
  assert.equal(ctrl.pipActive, false);

  // Also exiting when another call element (`#call-mini-video`) is in PiP exits cleanly.
  assert.equal(await ctrl.togglePictureInPicture('call-mini-video'), true);
  assert.equal(doc.pictureInPictureElement, miniVideoEl);
  assert.equal(
    await ctrl.togglePictureInPicture('call-remote-video'),
    false,
    'M1-c: toggle exits any active call video element in PiP',
  );
  assert.equal(doc.pictureInPictureElement, null);
  assert.equal(remountedRemoteVideoEl._requestPipCalls, 0);
  doc.register(remoteVideoEl);

  // Draining Call 1's delayed `dispose()` MUST NEVER wipe Call 2's MediaSession or PiP!
  // Scenario A: Call 1 stops media (enters draining_bridges), Call 2 starts immediately, Call 1 disposes 300 ms later.
  ctrl.stopMediaAndKeys();
  assert.equal(ms.metadata, null);
  assert.equal(ms.playbackState, 'none');
  for (const action of [
    'play',
    'pause',
    'togglemicrophone',
    'togglecamera',
    'hangup',
    'enterpictureinpicture',
  ]) {
    assert.equal(handlers.get(action), null, `Call 1 teardown cleared ${action}`);
  }
  assert.equal(micActiveLog.at(-1), false);
  assert.equal(camActiveLog.at(-1), false);
  assert.equal(doc.listenerCount('visibilitychange'), 0, 'visibilitychange listener cleaned up');

  const call2Actions = [];
  const ctrl2 = new JsCallController('/worker.js', '[]', false, {
    onMediaSessionAction: (a) => call2Actions.push(a),
  });
  await ctrl2.startLocalMedia(true, true, null, null, null);
  await ctrl2.togglePictureInPicture('call-remote-video');
  assert.equal(doc.pictureInPictureElement, remoteVideoEl);
  assert.equal(ms.playbackState, 'playing');

  // Delayed Call 1 dispose while Call 2 is active.
  ctrl.dispose();
  assert.equal(ms.playbackState, 'playing', 'Call 1 delayed dispose must not wipe Call 2 playbackState');
  assert.equal(ms.metadata?.title, 'ratchetx2 · Encrypted call');
  assert.equal(typeof handlers.get('togglemicrophone'), 'function');
  assert.equal(typeof handlers.get('pause'), 'function');
  assert.equal(doc.pictureInPictureElement, remoteVideoEl, 'Call 1 delayed dispose must not exit Call 2 PiP');
  handlers.get('togglemicrophone')();
  assert.deepEqual(call2Actions, ['togglemicrophone']);

  // Scenario B: Call 3 takes over BEFORE Call 2 disposes -> Call 2's `dispose()` must NOT wipe Call 3!
  const call3Actions = [];
  const ctrl3 = new JsCallController('/worker.js', '[]', false, {
    onMediaSessionAction: (a) => call3Actions.push(a),
  });
  await ctrl3.startLocalMedia(true, false, null, null, null);
  ctrl2.dispose();
  assert.equal(ms.playbackState, 'playing', 'superseded Call 2 dispose must not wipe Call 3');
  assert.equal(typeof handlers.get('hangup'), 'function');
  handlers.get('hangup')();
  assert.deepEqual(call3Actions, ['hangup']);

  ctrl3.dispose();
  assert.equal(ms.metadata, null);
  assert.equal(ms.playbackState, 'none');
  assert.equal(doc.listenerCount('visibilitychange'), 0);
}

// ===========================================================================
// Profile 2: Safari (macOS / iOS) — WebRTC MediaSession actions throw TypeError
// while play/pause succeed; webkitSetPresentationMode PiP supported
// ===========================================================================
{
  const attemptedActions = [];
  const safariHandlers = new Map();
  const ms = {
    metadata: null,
    playbackState: 'none',
    setActionHandler(action, fn) {
      attemptedActions.push([action, fn !== null]);
      if (action === 'play' || action === 'pause') {
        safariHandlers.set(action, fn);
        return;
      }
      throw new TypeError(`Unsupported MediaSessionAction: ${action}`);
    },
    // Safari omits setMicrophoneActive / setCameraActive.
  };
  class FakeMediaMetadata {
    constructor(init) {
      this.title = init.title;
      this.artist = init.artist;
    }
  }

  const doc = new FakeDocument({
    pictureInPictureEnabled: false,
    hasExitPip: false,
    probeFactory: () => new FakeVideoElement('probe', { hasWebkitPip: true, webkitSupported: true }),
  });
  const safariVideo = new FakeVideoElement('call-remote-video', {
    hasWebkitPip: true,
    webkitSupported: true,
    srcObject: new FakeMediaStream([new FakeTrack('video', 'safari-vid')]),
    readyState: 2,
  });
  doc.register(safariVideo);

  installProfile({
    documentObj: doc,
    mediaSessionObj: ms,
    mediaMetadataCtor: FakeMediaMetadata,
    htmlVideoProto: { webkitSetPresentationMode() {} },
  });

  assert.equal(js_is_pip_supported(), true, 'Safari with webkitSupportsPresentationMode=true supports PiP');

  const safariPipChanges = [];
  const ctrl = new JsCallController('/worker.js', '[]', false, {
    onPipStateChanged: (active) => safariPipChanges.push(active),
  });
  // Must NOT throw even though all 4 WebRTC setActionHandler calls throw TypeError!
  await ctrl.startLocalMedia(true, true, null, null, null);
  assert.equal(attemptedActions.length, 6, 'all 6 MediaSession actions attempted individually');
  assert.equal(typeof safariHandlers.get('play'), 'function', 'Safari registers play');
  assert.equal(typeof safariHandlers.get('pause'), 'function', 'Safari registers pause');
  assert.equal(ms.metadata?.title, 'ratchetx2 · Encrypted call');
  assert.equal(ms.playbackState, 'playing');

  // Mute/camera toggle must not throw without setMicrophoneActive/setCameraActive.
  ctrl.setAudioMuted(true);
  await ctrl.setVideoEnabled(false);

  // L3: Safari silent refusal MUST leave `pipActive === false` until `webkitpresentationmodechanged`!
  safariVideo._webkitSilentRefuse = true;
  assert.equal(
    await ctrl.togglePictureInPicture('call-remote-video'),
    false,
    'L3: Safari silent refusal returns false (non-optimistic)',
  );
  assert.equal(ctrl.pipActive, false);
  assert.deepEqual(safariPipChanges, [], 'L3: no optimistic onPipStateChanged(true) on silent refusal');

  doc.setVisibility('hidden');
  await ctrl._enterAutoPictureInPicture();
  assert.equal(ctrl.pipActive, false, 'L3: auto-PiP silent refusal leaves pipActive false');
  assert.equal(ctrl.autoEnteredPip, false, 'L3: autoEnteredPip stays false until event confirms');
  assert.deepEqual(safariPipChanges, []);

  // Once Safari fires `webkitpresentationmodechanged` with `'picture-in-picture'`, state updates
  // and `pendingAutoPip` is promoted to `autoEnteredPip`.
  safariVideo.webkitPresentationMode = 'picture-in-picture';
  safariVideo.dispatch('webkitpresentationmodechanged');
  assert.equal(ctrl.pipActive, true);
  assert.equal(ctrl.autoEnteredPip, true);
  assert.equal(ctrl.pendingAutoPip, false);
  assert.equal(safariPipChanges.at(-1), true);
  doc.setVisibility('visible');
  assert.equal(safariVideo.webkitPresentationMode, 'inline');
  assert.equal(ctrl.autoEnteredPip, false);
  assert.equal(safariPipChanges.at(-1), false);
  safariVideo._webkitSilentRefuse = false;

  // Manual Safari PiP toggle uses webkitSetPresentationMode & tracks webkitpresentationmodechanged.
  assert.equal(await ctrl.togglePictureInPicture('call-remote-video'), true);
  assert.equal(safariVideo.webkitPresentationMode, 'picture-in-picture');
  assert.equal(safariPipChanges.at(-1), true);
  assert.equal(ctrl.autoEnteredPip, false);

  // Manual Safari PiP stays open on visibilitychange -> visible.
  doc.setVisibility('visible');
  assert.equal(safariVideo.webkitPresentationMode, 'picture-in-picture');

  // M1 on Safari: remounting `#call-remote-video` while old element is in webkit PiP exits cleanly.
  safariVideo.isConnected = false;
  const safariRemounted = new FakeVideoElement('call-remote-video', {
    hasWebkitPip: true,
    webkitSupported: true,
    srcObject: safariVideo.srcObject,
    readyState: 2,
  });
  doc.register(safariRemounted);
  assert.equal(
    await ctrl.togglePictureInPicture('call-remote-video'),
    false,
    'M1 Safari: toggle exits old webkit PiP instead of re-entering',
  );
  assert.equal(safariVideo.webkitPresentationMode, 'inline');
  assert.equal(safariRemounted._webkitModeCalls.length, 0);
  assert.equal(safariPipChanges.at(-1), false);
  doc.register(safariVideo);

  // OS Safari PiP close fires webkitpresentationmodechanged -> updates pip_active to false!
  assert.equal(await ctrl.togglePictureInPicture('call-remote-video'), true);
  safariVideo.webkitPresentationMode = 'inline';
  safariVideo.dispatch('webkitpresentationmodechanged');
  assert.equal(safariPipChanges.at(-1), false);

  // Auto-PiP on Safari enters via webkitSetPresentationMode while hidden and auto-exits on visible.
  doc.setVisibility('hidden');
  await ctrl._enterAutoPictureInPicture();
  assert.equal(safariVideo.webkitPresentationMode, 'picture-in-picture');
  assert.equal(ctrl.autoEnteredPip, true);
  assert.equal(safariPipChanges.at(-1), true);
  doc.setVisibility('visible');
  assert.equal(safariVideo.webkitPresentationMode, 'inline');
  assert.equal(ctrl.autoEnteredPip, false);
  assert.equal(safariPipChanges.at(-1), false);

  ctrl.dispose();
  assert.equal(safariHandlers.get('play'), null, 'Safari dispose clears play');
  assert.equal(safariHandlers.get('pause'), null, 'Safari dispose clears pause');
  assert.equal(ms.metadata, null);
  assert.equal(ms.playbackState, 'none');
}

// ===========================================================================
// Profile 3: Firefox — WebRTC MediaSession actions throw TypeError, no PiP API
// ===========================================================================
{
  const ms = {
    metadata: null,
    playbackState: 'none',
    setActionHandler(action) {
      throw new TypeError(`'${action}' is not a valid value for enumeration MediaSessionAction`);
    },
  };
  const doc = new FakeDocument({ pictureInPictureEnabled: false, hasExitPip: false });
  const ffVideo = new FakeVideoElement('call-remote-video', {
    srcObject: new FakeMediaStream([new FakeTrack('video', 'ff-vid')]),
    readyState: 2,
  });
  doc.register(ffVideo);

  installProfile({
    documentObj: doc,
    mediaSessionObj: ms,
    mediaMetadataCtor: undefined,
    htmlVideoProto: {},
  });

  assert.equal(js_is_pip_supported(), false, 'Firefox reports js_is_pip_supported() === false');

  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  await ctrl.startLocalMedia(true, true, null, null, null);
  ctrl.setAudioMuted(true);
  await ctrl.setVideoEnabled(false);
  await ctrl._enterAutoPictureInPicture();
  await assert.rejects(
    () => ctrl.togglePictureInPicture('call-remote-video'),
    /not supported/i,
  );
  ctrl.dispose();
  assert.equal(ms.playbackState, 'none');
}

// ===========================================================================
// Profile 4: iOS WebView (PiP disabled) — webkitSetPresentationMode exists on
// prototype, but webkitSupportsPresentationMode('picture-in-picture') === false
// ===========================================================================
{
  const doc = new FakeDocument({
    pictureInPictureEnabled: false,
    hasExitPip: false,
    probeFactory: () => new FakeVideoElement('probe', { hasWebkitPip: true, webkitSupported: false }),
  });
  const webviewVideo = new FakeVideoElement('call-remote-video', {
    hasWebkitPip: true,
    webkitSupported: false,
    srcObject: new FakeMediaStream([new FakeTrack('video', 'wv-vid')]),
    readyState: 2,
  });
  doc.register(webviewVideo);

  installProfile({
    documentObj: doc,
    mediaSessionObj: undefined,
    mediaMetadataCtor: undefined,
    htmlVideoProto: { webkitSetPresentationMode() {} },
  });

  assert.equal(
    js_is_pip_supported(),
    false,
    'iOS WebView with webkitSupportsPresentationMode("picture-in-picture") === false must report false',
  );

  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  await ctrl.startLocalMedia(true, true, null, null, null);
  await ctrl._enterAutoPictureInPicture();
  assert.equal(webviewVideo._webkitModeCalls.length, 0);
  await assert.rejects(
    () => ctrl.togglePictureInPicture('call-remote-video'),
    /not supported/i,
  );
  ctrl.dispose();
}

console.log('ALL_MEDIASESSION_PIP_CROSS_PLATFORM_TESTS_PASSED');
