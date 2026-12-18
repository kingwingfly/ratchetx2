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

async function flushMicrotasks(rounds = 8) {
  for (let i = 0; i < rounds; i += 1) {
    await Promise.resolve();
  }
}

class FakeTrack {
  constructor(kind, id, deviceId = null) {
    this.kind = kind;
    this.id = id;
    this.label = id;
    this.enabled = true;
    this.readyState = 'live';
    this._deviceId = deviceId;
    this.onended = null;
    this.onmute = null;
    this.onunmute = null;
  }
  getSettings() {
    return this._deviceId ? { deviceId: this._deviceId } : {};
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
class FakeAudioContext {
  constructor() {
    this.state = 'running';
    this.sampleRate = 48000;
    this.currentTime = 0;
    this.destination = {};
  }
  resume() {
    this.state = 'running';
    return Promise.resolve();
  }
  createBuffer() {
    return {};
  }
  createBufferSource() {
    return { buffer: null, connect() {}, start() {} };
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
      gain: { value: 1 },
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
  }
  postMessage(msg) {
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
        } else {
          this.onmessage?.({ data: { type: 'ok', requestId: msg.requestId } });
        }
      });
    }
  }
  terminate() {}
}

class FakeRTCRtpScriptTransform {
  constructor(worker, options) {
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
    this.stopped = false;
    this.sender = sender;
    this.receiver = new FakeReceiver(kind);
    this._kind = kind;
    this._createdByAddTrack = createdByAddTrack;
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
    this._nextMid = 0;
    this._replaceTrackHook = null;
    this._createOfferHook = null;
    this._rejectIce = false;
    this._setRemoteCalls = 0;
    this._rollbackCalls = 0;
    this._pendingLocalMids = new Set();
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
  _buildSdp() {
    const lines = ['v=0'];
    for (const t of this._transceivers) {
      if (t.stopped) continue;
      if (t.mid === null) {
        t.mid = String(this._nextMid++);
        this._pendingLocalMids.add(t.mid);
      }
      lines.push(`m=${t._kind} 9 UDP/TLS/RTP/SAVPF 96`);
      lines.push(`a=mid:${t.mid}`);
    }
    return lines.join('\r\n') + '\r\n';
  }
  _parseMids(sdp) {
    const sections = [];
    let cur = null;
    for (const raw of sdp.split(/\r?\n/)) {
      if (raw.startsWith('m=')) {
        cur = { kind: raw.slice(2).split(' ')[0], mid: null };
        sections.push(cur);
      } else if (cur && raw.startsWith('a=mid:')) {
        cur.mid = raw.slice(6).trim();
      }
    }
    return sections;
  }
  async createOffer() {
    if (this._createOfferHook) {
      await this._createOfferHook();
    }
    return { type: 'offer', sdp: this._buildSdp() };
  }
  async createAnswer() {
    return { type: 'answer', sdp: this._buildSdp() };
  }
  async setLocalDescription(desc) {
    if (desc.type === 'rollback') {
      this._rollbackCalls += 1;
      for (const t of this._transceivers) {
        if (this._pendingLocalMids.has(t.mid)) {
          t.mid = null;
          t.currentDirection = null;
        }
      }
      this._pendingLocalMids.clear();
      this.localDescription = null;
      this.signalingState = 'stable';
      return;
    }
    this.localDescription = desc;
    if (desc.type === 'offer') {
      this.signalingState = 'have-local-offer';
    } else if (desc.type === 'answer') {
      this._pendingLocalMids.clear();
      for (const t of this._transceivers) {
        if (!t.stopped && t.mid !== null) {
          t.currentDirection = t.direction;
        }
      }
      this.signalingState = 'stable';
    }
  }
  async setRemoteDescription(desc) {
    this._setRemoteCalls += 1;
    this.remoteDescription = desc;
    const sections = this._parseMids(desc.sdp || '');
    for (const sec of sections) {
      const existing = this._transceivers.find((t) => !t.stopped && t.mid === sec.mid);
      if (!existing) {
        // JSEP 5.10: only transceivers created by `addTrack` are reusable for incoming m-lines;
        // `addTransceiver` transceivers remain unassociated (`mid === null`) after rollback.
        const unassoc = this._transceivers.find(
          (t) => !t.stopped && t.mid === null && t._kind === sec.kind && t._createdByAddTrack,
        );
        if (unassoc) {
          unassoc.mid = sec.mid;
        } else {
          const sender = new FakeSender(null, sec.kind, this);
          const t = new FakeTransceiver(sec.kind, sender, 'recvonly');
          t.mid = sec.mid;
          this._transceivers.push(t);
        }
      }
    }
    if (desc.type === 'offer') {
      this.signalingState = 'have-remote-offer';
    } else if (desc.type === 'answer') {
      this._pendingLocalMids.clear();
      for (const t of this._transceivers) {
        if (!t.stopped && t.mid !== null) {
          t.currentDirection = t.direction;
        }
      }
      this.signalingState = 'stable';
    }
  }
  async addIceCandidate(init) {
    if (this._rejectIce && init !== null) {
      throw new Error('OperationError: candidate for ignored offer');
    }
  }
  close() {
    this.signalingState = 'closed';
  }
}

// Install browser globals for JsCallController.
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

let nextUserMedia = null;
let nextDisplayMedia = null;
Object.defineProperty(globalThis, 'navigator', {
  configurable: true,
  value: {
    mediaDevices: {
      getUserMedia: async () => {
        if (!nextUserMedia) throw new Error('unexpected getUserMedia');
        return await nextUserMedia();
      },
      getDisplayMedia: async () => {
        if (!nextDisplayMedia) throw new Error('unexpected getDisplayMedia');
        return await nextDisplayMedia();
      },
      enumerateDevices: async () => [],
    },
  },
});

async function makeController() {
  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  const mic1 = new FakeTrack('audio', 'mic-1', 'dev-mic-1');
  nextUserMedia = async () => new FakeMediaStream([mic1]);
  await ctrl.startLocalMedia(true, false, 'dev-mic-1', null, null);
  return { ctrl, mic1 };
}

// ---------------------------------------------------------------------------
// Test 1 (#1 / H1 / Opus L1): Mute pressed while switchAudioDevice awaits replaceTrack
// ---------------------------------------------------------------------------
{
  const { ctrl, mic1 } = await makeController();
  const mic2 = new FakeTrack('audio', 'mic-2', 'dev-mic-2');
  nextUserMedia = async () => new FakeMediaStream([mic2]);

  const gate = deferred();
  ctrl.pc._replaceTrackHook = async (sender, track) => {
    if (track === mic2) {
      await gate.promise;
    }
  };

  const switchPromise = ctrl.switchAudioDevice('dev-mic-2');
  await flushMicrotasks();
  // User presses Mute while `replaceTrack(mic2)` is still pending!
  ctrl.setAudioMuted(true);
  assert.equal(mic2.enabled, false, 'pending raw replacement mic must mute immediately');

  gate.resolve();
  await switchPromise;

  assert.equal(ctrl.audioMuted, true);
  assert.equal(ctrl.localAudioTrack, mic2);
  assert.equal(ctrl.audioSender.track, mic2);
  assert.equal(mic2.enabled, false, 'committed mic must stay disabled when muted mid-switch');
  assert.equal(mic1.readyState, 'ended', 'old mic stopped after commit');
  ctrl.dispose();
}

// ---------------------------------------------------------------------------
// Test 1b (#1 / H1 mixed path): Mute pressed while mixed switchAudioDevice awaits replaceTrack
// ---------------------------------------------------------------------------
{
  const { ctrl, mic1 } = await makeController();
  const scrVid = new FakeTrack('video', 'scr-vid-h1m');
  const scrAud = new FakeTrack('audio', 'scr-aud-h1m');
  nextDisplayMedia = async () => new FakeMediaStream([scrVid, scrAud]);
  const startRes = await ctrl.startScreenShare();
  assert.equal(startRes.hasAudio, true);
  assert.equal(ctrl.screenAudioMixer.micGain.gain.value, 1);

  const mic2 = new FakeTrack('audio', 'mic-2-h1m', 'dev-mic-2');
  nextUserMedia = async () => new FakeMediaStream([mic2]);
  const mixGate = deferred();
  ctrl.pc._replaceTrackHook = async (sender, track) => {
    if (sender === ctrl.audioSender && track && track.id.startsWith('mixed-')) {
      await mixGate.promise;
    }
  };

  const switchPromise = ctrl.switchAudioDevice('dev-mic-2');
  await flushMicrotasks();
  assert.ok(ctrl.pendingAudioMixer, 'pendingAudioMixer tracked during mixed replaceTrack');
  ctrl.setAudioMuted(true);
  assert.equal(
    ctrl.pendingAudioMixer.micGain.gain.value,
    0,
    'pending mixed replacement micGain must mute immediately before replaceTrack resolves',
  );

  mixGate.resolve();
  await switchPromise;
  assert.equal(ctrl.audioMuted, true);
  assert.equal(ctrl.localAudioTrack, mic2);
  assert.equal(ctrl.screenAudioMixer.micGain.gain.value, 0, 'committed mixer micGain stays 0');
  assert.equal(mic2.enabled, true, 'mixed mic stays enabled behind zeroed micGain');
  assert.equal(mic1.readyState, 'ended');
  ctrl.dispose();
}

// ---------------------------------------------------------------------------
// Test 2 (#1 / H2): Muted user starting screen share with audio never enables raw mic early
// ---------------------------------------------------------------------------
{
  const { ctrl, mic1 } = await makeController();
  ctrl.setAudioMuted(true);
  assert.equal(mic1.enabled, false);
  assert.equal(ctrl.audioSender.track, mic1);

  const scrVid = new FakeTrack('video', 'scr-vid-1');
  const scrAud = new FakeTrack('audio', 'scr-aud-1');
  nextDisplayMedia = async () => new FakeMediaStream([scrVid, scrAud]);

  const mixGate = deferred();
  let observedMicEnabledBeforeMixCommit = null;
  let observedMicGainBeforeMixCommit = null;
  ctrl.pc._replaceTrackHook = async (sender, track) => {
    if (sender === ctrl.audioSender && track && track.id.startsWith('mixed-')) {
      observedMicEnabledBeforeMixCommit = mic1.enabled;
      observedMicGainBeforeMixCommit = ctrl.pendingAudioMixer?.micGain?.gain?.value;
      await mixGate.promise;
    }
  };

  const sharePromise = ctrl.startScreenShare();
  await flushMicrotasks();
  assert.equal(
    observedMicEnabledBeforeMixCommit,
    false,
    'raw mic MUST remain disabled while replaceTrack(mixedTrack) is in flight',
  );
  assert.equal(observedMicGainBeforeMixCommit, 0, 'micGain must initialize to 0 while muted');
  assert.equal(mic1.enabled, false, 'raw mic still disabled while awaiting replaceTrack');

  mixGate.resolve();
  const res = await sharePromise;
  assert.equal(res.hasAudio, true);
  assert.equal(ctrl.audioSender.track, ctrl.screenAudioMixer.mixedTrack);
  assert.equal(ctrl.screenAudioMixer.micGain.gain.value, 0, 'micGain stays 0 after commit');
  assert.equal(mic1.enabled, true, 'mic enabled only after mixedTrack is active on audioSender');
  ctrl.dispose();
}

// ---------------------------------------------------------------------------
// Test 3 (#1 / H3): stopScreenShare / track.onended during mixer setup restores raw mic & mute
// ---------------------------------------------------------------------------
{
  const { ctrl, mic1 } = await makeController();
  const scrVid = new FakeTrack('video', 'scr-vid-h3');
  const scrAud = new FakeTrack('audio', 'scr-aud-h3');
  nextDisplayMedia = async () => new FakeMediaStream([scrVid, scrAud]);

  const mixGate = deferred();
  let obsoleteMixedTrack = null;
  ctrl.pc._replaceTrackHook = async (sender, track) => {
    if (sender === ctrl.audioSender && track && track.id.startsWith('mixed-')) {
      obsoleteMixedTrack = track;
      await mixGate.promise;
    }
  };

  const sharePromise = ctrl.startScreenShare();
  await flushMicrotasks();

  // Browser fires `track.onended` while `_setupScreenAudioMixer` is awaiting `replaceTrack`!
  scrVid.fireEnded();
  await flushMicrotasks();

  mixGate.resolve();
  await assert.rejects(sharePromise, /superseded/);
  // Wait for queued teardown inside `audioOpQueue` to settle completely.
  await ctrl.audioOpQueue;

  assert.equal(ctrl.screenTrack, null);
  assert.equal(ctrl.screenAudioTrack, null);
  assert.equal(ctrl.screenAudioMixer, null);
  assert.equal(scrAud.readyState, 'ended', 'obsolete display audio track must be stopped');
  assert.equal(obsoleteMixedTrack.readyState, 'ended', 'obsolete mixed track must be stopped');
  assert.equal(ctrl.audioSender.track, mic1, 'raw mic must be restored onto audioSender');

  ctrl.setAudioMuted(true);
  assert.equal(mic1.enabled, false, 'subsequent mute must disable restored raw mic');
  ctrl.dispose();
}

// ---------------------------------------------------------------------------
// Test 4 (#1 / Gemini H1): Overlapping startScreenShare & switchAudioDevice (both orders)
// ---------------------------------------------------------------------------
{
  // Order A: startScreenShare mixer replaceTrack pending while switchAudioDevice runs
  const { ctrl, mic1 } = await makeController();
  const scrVid = new FakeTrack('video', 'scr-vid-oa');
  const scrAud = new FakeTrack('audio', 'scr-aud-oa');
  nextDisplayMedia = async () => new FakeMediaStream([scrVid, scrAud]);

  const firstMixGate = deferred();
  let firstMixedTrack = null;
  ctrl.pc._replaceTrackHook = async (sender, track) => {
    if (sender === ctrl.audioSender && track && track.id.startsWith('mixed-') && !firstMixedTrack) {
      firstMixedTrack = track;
      await firstMixGate.promise;
    }
  };

  const sharePromise = ctrl.startScreenShare();
  await flushMicrotasks();

  const mic2 = new FakeTrack('audio', 'mic-2-oa', 'dev-mic-2');
  nextUserMedia = async () => new FakeMediaStream([mic2]);
  const switchPromise = ctrl.switchAudioDevice('dev-mic-2');
  await flushMicrotasks();

  firstMixGate.resolve();
  await Promise.all([sharePromise, switchPromise]);

  assert.equal(ctrl.localAudioTrack, mic2);
  assert.equal(ctrl.screenAudioTrack, scrAud);
  assert.ok(ctrl.screenAudioMixer, 'mixer must be rebuilt with new mic2 + live scrAud');
  assert.notEqual(ctrl.screenAudioMixer.mixedTrack, firstMixedTrack);
  assert.equal(firstMixedTrack.readyState, 'ended', 'first mixer disposed cleanly');
  assert.equal(ctrl.audioSender.track, ctrl.screenAudioMixer.mixedTrack);
  assert.equal(ctrl.screenAudioMixer.micSource.track, mic2);
  assert.equal(mic1.readyState, 'ended');

  // Mute must mute mic2 via the active rebuilt mixer's micGain!
  ctrl.setAudioMuted(true);
  assert.equal(ctrl.screenAudioMixer.micGain.gain.value, 0);

  // Order B: stopScreenShare while switchAudioDevice(mic3) is awaiting mixer replaceTrack
  const mic3 = new FakeTrack('audio', 'mic-3-oa', 'dev-mic-3');
  nextUserMedia = async () => new FakeMediaStream([mic3]);
  const switchGate = deferred();
  ctrl.pc._replaceTrackHook = async (sender, track) => {
    if (sender === ctrl.audioSender && track && track.id.startsWith('mixed-')) {
      await switchGate.promise;
    }
  };
  const switch3Promise = ctrl.switchAudioDevice('dev-mic-3');
  await flushMicrotasks();
  const stopPromise = ctrl.stopScreenShare();
  await flushMicrotasks();

  switchGate.resolve();
  await Promise.all([switch3Promise, stopPromise]);

  assert.equal(ctrl.localAudioTrack, mic3);
  assert.equal(mic2.readyState, 'ended');
  assert.equal(mic3.readyState, 'live');
  assert.equal(ctrl.screenAudioMixer, null);
  assert.equal(ctrl.audioSender.track, mic3, 'teardown must restore NEW mic3, never stopped mic2');
  assert.equal(mic3.enabled, false, 'mute state preserved on restored raw mic3');
  ctrl.dispose();
}

// ---------------------------------------------------------------------------
// Test 4c (#1 / Gemini H1 reverse order): switchAudioDevice replaceTrack pending while
// startScreenShare queues _setupScreenAudioMixer behind it
// ---------------------------------------------------------------------------
{
  const { ctrl, mic1 } = await makeController();
  const mic2 = new FakeTrack('audio', 'mic-2-rev', 'dev-mic-2');
  nextUserMedia = async () => new FakeMediaStream([mic2]);

  const switchGate = deferred();
  ctrl.pc._replaceTrackHook = async (sender, track) => {
    if (sender === ctrl.audioSender && track === mic2) {
      await switchGate.promise;
    }
  };
  const switchPromise = ctrl.switchAudioDevice('dev-mic-2');
  await flushMicrotasks();

  const scrVid = new FakeTrack('video', 'scr-vid-rev');
  const scrAud = new FakeTrack('audio', 'scr-aud-rev');
  nextDisplayMedia = async () => new FakeMediaStream([scrVid, scrAud]);
  const sharePromise = ctrl.startScreenShare();
  await flushMicrotasks();

  switchGate.resolve();
  await Promise.all([switchPromise, sharePromise]);

  assert.equal(ctrl.localAudioTrack, mic2);
  assert.equal(mic1.readyState, 'ended');
  assert.equal(mic2.readyState, 'live');
  assert.equal(ctrl.screenAudioMixer.micSource.track, mic2, 'mixer must feed live mic2, never stopped mic1');
  assert.equal(ctrl.audioSender.track, ctrl.screenAudioMixer.mixedTrack);
  ctrl.dispose();
}

// ---------------------------------------------------------------------------
// Test 5 (#2 / H5): Impolite peer ignores colliding offer (both have-local-offer & makingOffer),
// polite peer rolls back, cleans orphans, and recovers simultaneous dual screen share
// ---------------------------------------------------------------------------
{
  const { ctrl: impolite } = await makeController();
  const { ctrl: polite } = await makeController();

  // Initial audio-only negotiation to reach `stable`.
  const initOffer = await impolite.createOffer(false, true);
  const initAnswer = await polite.handleOfferAndCreateAnswer(initOffer, true);
  await impolite.handleAnswer(initAnswer);
  assert.equal(impolite.pc.signalingState, 'stable');
  assert.equal(polite.pc.signalingState, 'stable');

  // Verify `makingOffer === true` collision check on impolite peer:
  const offerGate = deferred();
  impolite.pc._createOfferHook = () => offerGate.promise;
  const sVidImp = new FakeTrack('video', 'imp-scr');
  nextDisplayMedia = async () => new FakeMediaStream([sVidImp]);
  await impolite.startScreenShare();
  const impOfferPromise = impolite.createOffer(false, false);
  await flushMicrotasks();
  assert.equal(impolite.makingOffer, true);

  const sVidPol = new FakeTrack('video', 'pol-scr');
  nextDisplayMedia = async () => new FakeMediaStream([sVidPol]);
  await polite.startScreenShare();
  const polOffer = await polite.createOffer(false, false);
  assert.equal(polite.pc.signalingState, 'have-local-offer');

  // Colliding offer arriving while impolite peer has `makingOffer === true` is ignored!
  const remoteCallsBefore = impolite.pc._setRemoteCalls;
  const ignoredWhileMaking = await impolite.handleOfferAndCreateAnswer(polOffer, false);
  assert.equal(ignoredWhileMaking, '', 'impolite peer must return empty sentinel during makingOffer');
  assert.equal(impolite.ignoreOffer, true);
  assert.equal(impolite.pc._setRemoteCalls, remoteCallsBefore);

  offerGate.resolve();
  impolite.pc._createOfferHook = null;
  const impOffer = await impOfferPromise;
  assert.equal(impolite.makingOffer, false);
  assert.equal(impolite.pc.signalingState, 'have-local-offer');

  // Colliding offer arriving while impolite peer is in `have-local-offer` is ALSO ignored!
  const ignoredInHaveLocalOffer = await impolite.handleOfferAndCreateAnswer(polOffer, false);
  assert.equal(ignoredInHaveLocalOffer, '', 'impolite peer must ignore offer in have-local-offer');
  assert.equal(impolite.pc.signalingState, 'have-local-offer');
  assert.equal(impolite.pc._setRemoteCalls, remoteCallsBefore);

  // Candidates for the ignored offer must suppress addIceCandidate errors per Perfect Negotiation.
  impolite.pc._rejectIce = true;
  await impolite.addIceCandidate('candidate:stale', '0', 0);
  impolite.pc._rejectIce = false;

  // Polite peer receives impolite's offer in `have-local-offer`: rolls back, accepts, answers!
  const polAnswer = await polite.handleOfferAndCreateAnswer(impOffer, true);
  assert.ok(polAnswer.length > 0, 'polite peer must answer after rollback');
  assert.equal(polite.pc._rollbackCalls, 1);
  assert.equal(polite.pc.signalingState, 'stable');

  // Impolite peer applies polite's answer -> resets `ignoreOffer` and reaches `stable`!
  await impolite.handleAnswer(polAnswer);
  assert.equal(impolite.ignoreOffer, false);
  assert.equal(impolite.pc.signalingState, 'stable');

  // Polite peer recovers its rolled-back screen share and renegotiates cleanly!
  const needsFollowup = await polite.recoverRolledBackVideo();
  assert.equal(needsFollowup, true, 'polite peer must detect rolled-back screen track');
  const polOffer2 = await polite.createOffer(false, false);
  const impAnswer2 = await impolite.handleOfferAndCreateAnswer(polOffer2, false);
  assert.ok(impAnswer2.length > 0, 'impolite peer accepts follow-up offer once stable');
  await polite.handleAnswer(impAnswer2);
  assert.equal(impolite.pc.signalingState, 'stable');
  assert.equal(polite.pc.signalingState, 'stable');
  assert.equal(impolite.screenSender.track, sVidImp);
  assert.equal(polite.screenSender.track, sVidPol);

  impolite.dispose();
  polite.dispose();
}

// ---------------------------------------------------------------------------
// Test 6 (#5 / M4): rollbackLocalOffer returns have-local-offer -> stable & cleans orphans
// ---------------------------------------------------------------------------
{
  const { ctrl } = await makeController();
  const sVid = new FakeTrack('video', 'scr-rollback');
  nextDisplayMedia = async () => new FakeMediaStream([sVid]);
  await ctrl.startScreenShare();

  await ctrl.createOffer(false, false);
  assert.equal(ctrl.pc.signalingState, 'have-local-offer');

  await ctrl.rollbackLocalOffer();
  assert.equal(ctrl.pc.signalingState, 'stable', 'rollbackLocalOffer must restore stable state');
  assert.equal(ctrl.ignoreOffer, false);
  const liveOrphans = ctrl.pc
    .getTransceivers()
    .filter((t) => t._kind === 'video' && !t.stopped && (t.mid === null || t.mid === undefined));
  assert.equal(liveOrphans.length, 0, 'unassociated video transceivers must be cleaned up');

  // Subsequent createOffer succeeds cleanly now that signalingState is stable again.
  const nextSdp = await ctrl.createOffer(false, false);
  assert.ok(nextSdp.length > 0);
  ctrl.dispose();
}

console.log('ALL_BRIDGE_JS_TESTS_PASSED');
