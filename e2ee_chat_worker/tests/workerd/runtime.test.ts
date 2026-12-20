import { env, exports } from "cloudflare:workers";
import {
  createExecutionContext,
  evictDurableObject,
  runDurableObjectAlarm,
  runInDurableObject,
  waitOnExecutionContext,
} from "cloudflare:test";
import { describe, expect, it, vi } from "vitest";
import WorkerEntrypoint from "../../build/worker/shim.mjs";
import {
  AUDIENCE,
  ORIGIN,
  base64UrlEncode,
  buildInitialV3,
  connectPost,
  decodeAckInitialMessagesV3Response,
  decodeAckMessagesV3Response,
  decodeErrorDetailReason,
  decodeFetchSignedV3Response,
  decodeGetChunkResponse,
  decodeGetServerInfoV3Response,
  decodeListInitialMessagesV3Response,
  decodeNotificationV3,
  decodePublishV3Response,
  decodePushV3Response,
  decodeRefillPrekeysV3Response,
  decodeRevokeWriteTokenV3Response,
  decodeSendInitialV3Response,
  decodeStartUploadResponse,
  encodeClaimBundleV3Request,
  encodeDeleteAttachmentRequest,
  encodeGetChunkRequest,
  encodeGetManifestV3Request,
  encodePushV3Request,
  encodePutChunkRequest,
  encodeStartUploadRequest,
  fromHex,
  hashWriteTokenV3,
  hex,
  pbBytes,
  pqcIdentity,
  sha256,
  signAckInitialV3,
  signAckMessagesV3,
  signFetchSignedV3,
  signInCookie,
  decodePbFields,
  signGetOwnStateV3,
  signListInitialV3,
  signPublishV3,
  signRefillPrekeysV3,
  signRegisterWriteTokenV3,
  signRevokeWriteTokenV3,
  signSubscribeV3,
  utf8,
  verifyClaimedBundleV3,
  verifyManifestV3,
  wsSubprotocolHeaderV3,
} from "./helpers";

const MS_PER_DAY = 86_400_000;
const CERT_TTL_MS = 90 * MS_PER_DAY;

function waitForMessage(ws: WebSocket, timeoutMs = 5000): Promise<string | ArrayBuffer | Blob> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("timed out waiting for WS message")), timeoutMs);
    const onMessage = (event: MessageEvent) => {
      clearTimeout(timer);
      ws.removeEventListener("message", onMessage);
      ws.removeEventListener("close", onClose);
      resolve(event.data as string | ArrayBuffer | Blob);
    };
    const onClose = (event: CloseEvent) => {
      clearTimeout(timer);
      ws.removeEventListener("message", onMessage);
      ws.removeEventListener("close", onClose);
      reject(new Error(`WS closed unexpectedly (${event.code}: ${event.reason})`));
    };
    ws.addEventListener("message", onMessage);
    ws.addEventListener("close", onClose);
  });
}

async function binaryFrameBytes(frame: string | ArrayBuffer | Blob): Promise<Uint8Array> {
  if (frame instanceof ArrayBuffer) return new Uint8Array(frame);
  if (frame instanceof Blob) return new Uint8Array(await frame.arrayBuffer());
  throw new Error(`expected binary WebSocket frame, got string: ${frame}`);
}

function waitForClose(ws: WebSocket, timeoutMs = 5000): Promise<{ code: number; reason: string }> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("timed out waiting for WS close")), timeoutMs);
    const onClose = (event: CloseEvent) => {
      clearTimeout(timer);
      ws.removeEventListener("close", onClose);
      resolve({ code: event.code, reason: event.reason });
    };
    ws.addEventListener("close", onClose);
  });
}

describe("workerd Pure-PQC v3 runtime", () => {
  // -------------------------------------------------------------------------
  // 1. /auth/password login, hardened cookie parser, CSRF/Origin rejections
  // -------------------------------------------------------------------------
  it("enforces /auth/password login, hardened cookie helper (duplicate & >4096B), CSRF/Origin rejections, and removes x-e2ee-pq", async () => {
    const anon = await exports.default.fetch(`${ORIGIN}/auth`);
    expect(anon.status).toBe(200);
    expect(await anon.json()).toEqual({});
    expect(anon.headers.get("cache-control")).toBe("no-store");
    expect(anon.headers.get("x-content-type-options")).toBe("nosniff");
    expect(anon.headers.get("referrer-policy")).toBe("no-referrer");
    expect(anon.headers.get("x-e2ee-pq")).toBeNull();
    expect(anon.headers.get("date")).toBeTruthy();

    // Cross-site / cross-origin POSTs to /auth/password and /auth/sign-out are rejected.
    const crossSite = await exports.default.fetch(`${ORIGIN}/auth/password`, {
      method: "POST",
      headers: { "Sec-Fetch-Site": "cross-site" },
      body: env.PASSWORD,
    });
    expect(crossSite.status).toBe(403);
    expect(await crossSite.text()).toBe("not from this server's page");

    const sameSite = await exports.default.fetch(`${ORIGIN}/auth/password`, {
      method: "POST",
      headers: { "Sec-Fetch-Site": "same-site" },
      body: env.PASSWORD,
    });
    expect(sameSite.status).toBe(403);

    const badOrigin = await exports.default.fetch(`${ORIGIN}/auth/password`, {
      method: "POST",
      headers: { Origin: "https://evil.example" },
      body: env.PASSWORD,
    });
    expect(badOrigin.status).toBe(403);

    const badReferer = await exports.default.fetch(`${ORIGIN}/auth/sign-out`, {
      method: "POST",
      headers: { Referer: "https://evil.example/form" },
    });
    expect(badReferer.status).toBe(403);

    // Wrong password returns 403.
    const wrong = await exports.default.fetch(`${ORIGIN}/auth/password`, {
      method: "POST",
      headers: {
        Origin: ORIGIN,
        "CF-Connecting-IP": "198.51.100.77",
      },
      body: "not-the-password",
    });
    expect(wrong.status).toBe(403);
    expect(await wrong.text()).toBe("wrong password");

    // Valid password issues a signed __Host-e2ee-chat cookie with strict attributes.
    const login = await exports.default.fetch(`${ORIGIN}/auth/password`, {
      method: "POST",
      headers: {
        Origin: ORIGIN,
        "CF-Connecting-IP": "198.51.100.2",
      },
      body: env.PASSWORD,
    });
    expect(login.status).toBe(200);
    const setCookie = login.headers.get("set-cookie");
    expect(setCookie).toBeTruthy();
    expect(setCookie).toMatch(
      /^__Host-e2ee-chat=[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+; Path=\/; Max-Age=\d+; HttpOnly; Secure; SameSite=Strict$/,
    );
    const claims = (await login.json()) as { subject: string; expires: number };
    expect(claims.subject).toBe("password");
    expect(claims.expires).toBeGreaterThan(Date.now());

    const cookiePair = setCookie!.split(";")[0];

    // Valid cookie authenticates GET /auth.
    const authed = await exports.default.fetch(`${ORIGIN}/auth`, {
      headers: { Cookie: cookiePair },
    });
    expect(authed.status).toBe(200);
    expect(await authed.json()).toEqual(claims);

    // Duplicate __Host-e2ee-chat cookies are rejected.
    const dupCookie = await exports.default.fetch(`${ORIGIN}/auth`, {
      headers: { Cookie: `${cookiePair}; ${cookiePair}` },
    });
    expect(await dupCookie.json()).toEqual({});

    // Oversized Cookie header (> 4096 bytes) is rejected.
    const hugeCookie = `${cookiePair}; pad=${"a".repeat(4100)}`;
    const oversizedAuth = await exports.default.fetch(`${ORIGIN}/auth`, {
      headers: { Cookie: hugeCookie },
    });
    expect(await oversizedAuth.json()).toEqual({});

    // Tampered cookie is rejected both on GET /auth and on write Connect RPCs.
    const tamperedCookie = `${cookiePair.slice(0, -1)}${cookiePair.endsWith("A") ? "B" : "A"}`;
    const badAuth = await exports.default.fetch(`${ORIGIN}/auth`, {
      headers: { Cookie: tamperedCookie },
    });
    expect(await badAuth.json()).toEqual({});

    const deleteHash = await sha256(utf8("delete-token-16b"));
    const unauthedUpload = await connectPost(
      "/attachment.v1.AttachmentService/StartUpload",
      encodeStartUploadRequest(1, deleteHash),
      tamperedCookie,
    );
    expect(unauthedUpload.status).toBe(403);
    expect(await unauthedUpload.json()).toMatchObject({ code: "permission_denied" });

    // POST /auth/sign-out clears the cookie with Max-Age=0 and hardened attributes.
    const signOut = await exports.default.fetch(`${ORIGIN}/auth/sign-out`, {
      method: "POST",
      headers: { "Sec-Fetch-Site": "same-origin", Cookie: cookiePair },
    });
    expect(signOut.status).toBe(200);
    expect(await signOut.json()).toEqual({});
    expect(signOut.headers.get("set-cookie")).toBe(
      "__Host-e2ee-chat=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict",
    );
  });

  // -------------------------------------------------------------------------
  // 2. Real R2 BUCKET (`v2/attachments/` opaque keys, only_if, AttachmentV2 alarm)
  // -------------------------------------------------------------------------
  it("keeps attachment.v1 intact: opaque v2/attachments/ R2 keys, only_if immutability, only_if_incomplete, and AttachmentV2 alarm", async () => {
    const cookie = await signInCookie(env.PASSWORD, "198.51.100.10");
    const deleteToken = new Uint8Array(16).fill(0x5a);
    const deleteHash = await sha256(deleteToken);

    const startRes = await connectPost(
      "/attachment.v1.AttachmentService/StartUpload",
      encodeStartUploadRequest(2, deleteHash),
      cookie,
      exports.default,
      { "CF-Connecting-IP": "198.51.100.10" },
    );
    expect(startRes.status).toBe(200);
    const { id, uploadToken, expires } = decodeStartUploadResponse(
      new Uint8Array(await startRes.arrayBuffer()),
    );
    expect(id.length).toBe(16);
    expect(uploadToken.length).toBe(16);
    expect(expires).toBeGreaterThan(BigInt(Date.now()));

    const chunk0V1 = utf8("chunk-0-original-ciphertext-bytes");
    const put0 = await connectPost(
      "/attachment.v1.AttachmentService/PutChunk",
      encodePutChunkRequest(id, uploadToken, 0, chunk0V1),
      cookie,
    );
    expect(put0.status).toBe(200);

    const key0 = `v2/attachments/${hex(id)}/0`;
    const key1 = `v2/attachments/${hex(id)}/1`;
    expect(await env.BUCKET.get(`attachments/${hex(id)}/0`)).toBeNull();
    const stored0 = await env.BUCKET.get(key0);
    expect(stored0).not.toBeNull();
    expect(new Uint8Array(await stored0!.arrayBuffer())).toEqual(chunk0V1);

    const chunk1Existing = utf8("chunk-1-preexisting-r2-bytes!!");
    const chunk1Overwrite = utf8("chunk-1-attempted-overwrite-data");
    await env.BUCKET.put(key1, chunk1Existing);

    const put1 = await connectPost(
      "/attachment.v1.AttachmentService/PutChunk",
      encodePutChunkRequest(id, uploadToken, 1, chunk1Overwrite),
      cookie,
    );
    expect(put1.status).toBe(200);

    const get1 = await connectPost(
      "/attachment.v1.AttachmentService/GetChunk",
      encodeGetChunkRequest(id, 1),
    );
    expect(get1.status).toBe(200);
    const decoded1 = decodeGetChunkResponse(new Uint8Array(await get1.arrayBuffer()));
    expect(decoded1.uploaded).toBe(true);
    expect(decoded1.data).toEqual(chunk1Existing);

    const attStub = env.ATTACHMENTS.get(env.ATTACHMENTS.idFromName(hex(id)));
    const scheduledAlarm = await runInDurableObject(attStub, (_inst, state) =>
      state.storage.getAlarm(),
    );
    expect(scheduledAlarm).not.toBeNull();
    // An early alarm delivery before `created_at + FILE_RETENTION_DAYS` MUST preserve the live
    // attachment and reschedule the alarm rather than prematurely deleting active chunks.
    expect(await runDurableObjectAlarm(attStub)).toBe(true);
    expect(await env.BUCKET.get(key0)).not.toBeNull();
    expect(await env.BUCKET.get(key1)).not.toBeNull();
    const rescheduledAlarm = await runInDurableObject(attStub, (_inst, state) =>
      state.storage.getAlarm(),
    );
    expect(rescheduledAlarm).not.toBeNull();

    // Once `created_at` has aged past retention, firing the alarm deletes all R2 chunks and the row.
    await runInDurableObject(attStub, (_inst, state) => {
      state.storage.sql.exec("UPDATE attachment SET created_at = 0 WHERE only = 0");
    });
    expect(await runDurableObjectAlarm(attStub)).toBe(true);

    expect(await env.BUCKET.get(key0)).toBeNull();
    expect(await env.BUCKET.get(key1)).toBeNull();

    const afterAlarmGet = await connectPost(
      "/attachment.v1.AttachmentService/GetChunk",
      encodeGetChunkRequest(id, 0),
    );
    expect(afterAlarmGet.status).toBe(404);
    expect(await afterAlarmGet.json()).toMatchObject({ code: "not_found" });

    // Explicit delete + only_if_incomplete semantics.
    const start2 = await connectPost(
      "/attachment.v1.AttachmentService/StartUpload",
      encodeStartUploadRequest(1, deleteHash),
      cookie,
      exports.default,
      { "CF-Connecting-IP": "198.51.100.10" },
    );
    const att2 = decodeStartUploadResponse(new Uint8Array(await start2.arrayBuffer()));
    expect(
      (
        await connectPost(
          "/attachment.v1.AttachmentService/PutChunk",
          encodePutChunkRequest(att2.id, att2.uploadToken, 0, utf8("explicit-delete-chunk")),
          cookie,
        )
      ).status,
    ).toBe(200);
    const key2 = `v2/attachments/${hex(att2.id)}/0`;
    expect(await env.BUCKET.get(key2)).not.toBeNull();

    const badDel = await connectPost(
      "/attachment.v1.AttachmentService/DeleteAttachment",
      encodeDeleteAttachmentRequest(att2.id, new Uint8Array(16).fill(0x00)),
    );
    expect(badDel.status).toBe(401);
    expect(await badDel.json()).toMatchObject({ code: "unauthenticated" });

    const condComplete = await connectPost(
      "/attachment.v1.AttachmentService/DeleteAttachment",
      encodeDeleteAttachmentRequest(att2.id, att2.uploadToken, true),
    );
    expect(condComplete.status).toBe(200);
    expect(await env.BUCKET.get(key2)).not.toBeNull();

    const goodDel = await connectPost(
      "/attachment.v1.AttachmentService/DeleteAttachment",
      encodeDeleteAttachmentRequest(att2.id, deleteToken),
    );
    expect(goodDel.status).toBe(200);
    expect(await env.BUCKET.get(key2)).toBeNull();

    const start3 = await connectPost(
      "/attachment.v1.AttachmentService/StartUpload",
      encodeStartUploadRequest(2, deleteHash),
      cookie,
      exports.default,
      { "CF-Connecting-IP": "198.51.100.10" },
    );
    const att3 = decodeStartUploadResponse(new Uint8Array(await start3.arrayBuffer()));
    expect(
      (
        await connectPost(
          "/attachment.v1.AttachmentService/PutChunk",
          encodePutChunkRequest(att3.id, att3.uploadToken, 0, utf8("incomplete-chunk-zero")),
          cookie,
        )
      ).status,
    ).toBe(200);
    const key3 = `v2/attachments/${hex(att3.id)}/0`;
    expect(await env.BUCKET.get(key3)).not.toBeNull();
    const condIncomplete = await connectPost(
      "/attachment.v1.AttachmentService/DeleteAttachment",
      encodeDeleteAttachmentRequest(att3.id, att3.uploadToken, true),
    );
    expect(condIncomplete.status).toBe(200);
    expect(await env.BUCKET.get(key3)).toBeNull();
  });

  // -------------------------------------------------------------------------
  // 3. v3 routes, legacy v1/v2 404, GetServerInfoV3, and per-route max_body caps
  // -------------------------------------------------------------------------
  it("serves GetServerInfoV3 (protocol_version=3), rejects legacy v1/v2 routes with 404, and enforces per-route max_body caps", async () => {
    const cookie = await signInCookie(env.PASSWORD, "198.51.100.15");

    // GetServerInfoV3 works at the Front Worker edge without sign-in cookie.
    const infoRes = await connectPost(
      "/handshake.v3.HandshakeService/GetServerInfoV3",
      new Uint8Array(0),
    );
    expect(infoRes.status).toBe(200);
    expect(infoRes.headers.get("x-e2ee-pq")).toBeNull();
    const info = decodeGetServerInfoV3Response(new Uint8Array(await infoRes.arrayBuffer()));
    expect(info.serverId).toBe(AUDIENCE);
    expect(info.protocolVersion).toBe(3);
    expect(info.serverTime).toBeGreaterThan(0n);

    // Legacy v1 and v2 paths return 404.
    for (const legacy of [
      "/handshake.v1.HandshakeService/Publish",
      "/mailbox.v1.MailboxService/Push",
      "/handshake.v2.HandshakeService/GetServerInfo",
      "/handshake.v2.HandshakeService/PublishV2",
      "/handshake.v2.HandshakeService/ClaimBundle",
      "/mailbox.v2.MailboxService/PushV2",
      "/mailbox.v2.MailboxService/FetchSigned",
    ]) {
      const res = await connectPost(legacy, new Uint8Array(0), cookie);
      expect(res.status, `expected 404 for ${legacy}`).toBe(404);
    }

    // Per-route max_body caps (§6.1) enforced BEFORE DO routing.
    const caps: [string, number, boolean][] = [
      ["/handshake.v3.HandshakeService/GetServerInfoV3", 1024, false],
      ["/handshake.v3.HandshakeService/GetManifestV3", 4 * 1024, false],
      ["/handshake.v3.HandshakeService/ClaimBundleV3", 4 * 1024, true],
      ["/handshake.v3.HandshakeService/GetOwnStateV3", 12 * 1024, false],
      ["/handshake.v3.HandshakeService/ListInitialMessagesV3", 12 * 1024, false],
      ["/handshake.v3.HandshakeService/AckInitialMessagesV3", 16 * 1024, false],
      ["/handshake.v3.HandshakeService/SendInitialV3", 32 * 1024, true],
      ["/handshake.v3.HandshakeService/PublishV3", 256 * 1024, true],
      ["/handshake.v3.HandshakeService/RefillPrekeysV3", 256 * 1024, true],
      ["/mailbox.v3.MailboxService/FetchSignedV3", 12 * 1024, false],
      ["/mailbox.v3.MailboxService/AckMessagesV3", 12 * 1024, false],
      ["/mailbox.v3.MailboxService/RegisterWriteTokenV3", 12 * 1024, false],
      ["/mailbox.v3.MailboxService/RevokeWriteTokenV3", 12 * 1024, false],
      ["/mailbox.v3.MailboxService/PushV3", 96 * 1024, true],
    ];
    for (const [path, maxBody, needsCookie] of caps) {
      const oversized = await connectPost(
        path,
        new Uint8Array(maxBody + 1),
        needsCookie ? cookie : undefined,
        exports.default,
        { "CF-Connecting-IP": "198.51.100.16" },
      );
      expect(oversized.status, `expected 429 for ${path} at ${maxBody + 1}B`).toBe(429);
      expect(await oversized.json()).toMatchObject({ code: "resource_exhausted" });
    }
  });

  // -------------------------------------------------------------------------
  // 4. Full Pure-PQC v3 Handshake lifecycle:
  //    PublishV3 (SLH-DSA + ML-DSA + ML-KEM + RFC 9162 Merkle), ClaimBundleV3
  //    with known_cert_seq omission, RefillPrekeysV3 + max_batch_id anti-replay,
  //    normal rotation (resign + superseded_certs + 35d alarm) vs
  //    compromise_revoke=true, CertExpired vs StaleCertSeq typed errors,
  //    and byte-budgeted ListInitialMessagesV3 + 30d TTL alarm
  // -------------------------------------------------------------------------
  it("runs full Pure-PQC v3 handshake: PublishV3, ClaimBundleV3 Merkle proofs, RefillPrekeysV3 anti-replay, normal vs compromise rotation, CertExpired vs StaleCertSeq, and byte-budgeted inbox", async () => {
    const cookie = await signInCookie(env.PASSWORD, "198.51.100.18");
    const bob = await pqcIdentity(101);
    const alice = await pqcIdentity(102);
    const now = Date.now();
    const notifyKey1 = new Uint8Array(32).fill(0x11);
    const notifyKey2 = new Uint8Array(32).fill(0x22);
    const notifyKey3 = new Uint8Array(32).fill(0x33);
    const notifyKey4 = new Uint8Array(32).fill(0x44);

    // 4a. Initial PublishV3: cert_seq=1, gen=1, 2-leaf OPK batch (batch_id=1).
    const pub1 = await signPublishV3({
      rootSeed: bob.rootSeed,
      opSeed: 1001,
      certSeq: 1,
      certIssuedAt: now - 10_000,
      certExpiresAt: now + CERT_TTL_MS,
      timestamp: now,
      manifestSeq: 1,
      generation: 1,
      notifyKey: notifyKey1,
      mode: "install",
      opkCount: 2,
      batchId: 1,
    });
    const pub1Res = await connectPost(
      "/handshake.v3.HandshakeService/PublishV3",
      pub1.request,
      cookie,
    );
    expect(pub1Res.status).toBe(200);
    expect(decodePublishV3Response(new Uint8Array(await pub1Res.arrayBuffer()))).toEqual({
      notifyKeyGen: 1n,
      certSeq: 1n,
    });

    // 4b. PublishV3 same cert_seq=1 + manifest_seq=2 (hits DO-memory CertVerifyCache).
    const pub1b = await signPublishV3({
      rootSeed: bob.rootSeed,
      opSeed: 1001,
      certSeq: 1,
      certIssuedAt: now - 10_000,
      certExpiresAt: now + CERT_TTL_MS,
      timestamp: now + 100,
      manifestSeq: 2,
      base: {cert_seq: 1, manifest_seq: 1, max_batch_id: 1},
      generation: 1,
      notifyKey: new Uint8Array(32).fill(0x12),
      mode: "resign",
      spkEkB64: pub1.spkEkB64,
      batches: [pub1.initialBatch!],
    });
    const pub1bRes = await connectPost(
      "/handshake.v3.HandshakeService/PublishV3",
      pub1b.request,
      cookie,
    );
    expect(pub1bRes.status).toBe(200);
    expect(decodePublishV3Response(new Uint8Array(await pub1bRes.arrayBuffer()))).toEqual({
      notifyKeyGen: 2n,
      certSeq: 1n,
    });

    // 4c. ClaimBundleV3 (known_cert_seq=0) -> full SLH-DSA cert + ML-DSA manifest/SPK + RFC 9162 OPK leaf 0.
    const claim1Res = await connectPost(
      "/handshake.v3.HandshakeService/ClaimBundleV3",
      encodeClaimBundleV3Request(bob.accountId, 0n),
      cookie,
      exports.default,
      { "CF-Connecting-IP": "198.51.100.18" },
    );
    expect(claim1Res.status).toBe(200);
    const verified1 = await verifyClaimedBundleV3({
      responseBytes: new Uint8Array(await claim1Res.arrayBuffer()),
      nowMs: now + 200,
      expectedAccountIdHex: bob.accountIdHex,
      knownCertSeq: 0,
    });
    expect(verified1).toMatchObject({
      ok: true,
      cert_seq: 1,
      revoked_before_seq: 0,
      has_cert: true,
      generation: 1,
      spk_id_hex: pub1.spkIdHex,
      has_opk: true,
      opk_batch_id: 1,
      opk_leaf_index: 0,
      opk_leaf_count: 2,
    });

    // 4d. ClaimBundleV3 (known_cert_seq=1) -> omits 52 KB cert, claims leaf 1 (exhausting batch 1!).
    const claim2Res = await connectPost(
      "/handshake.v3.HandshakeService/ClaimBundleV3",
      encodeClaimBundleV3Request(bob.accountId, 1n),
      cookie,
      exports.default,
      { "CF-Connecting-IP": "198.51.100.18" },
    );
    expect(claim2Res.status).toBe(200);
    const verified2 = await verifyClaimedBundleV3({
      responseBytes: new Uint8Array(await claim2Res.arrayBuffer()),
      pinnedCertB64: pub1.certB64,
      nowMs: now + 300,
      expectedAccountIdHex: bob.accountIdHex,
      knownCertSeq: 1,
    });
    expect(verified2).toMatchObject({
      ok: true,
      cert_seq: 1,
      has_cert: false,
      has_opk: true,
      opk_batch_id: 1,
      opk_leaf_index: 1,
      opk_leaf_count: 2,
    });

    // 4e. RefillPrekeysV3: replaying exhausted batch_id=1 MUST fail (max_batch_id persisted!);
    //     fresh batch_id=2 succeeds.
    const replayRefill = await signRefillPrekeysV3({
      rootSeed: bob.rootSeed,
      opSeed: 1001,
      certSeq: 1,
      timestamp: now + 400,
      generation: 1,
      batchId: 1,
      opkCount: 2,
    });
    const replayRefillRes = await connectPost(
      "/handshake.v3.HandshakeService/RefillPrekeysV3",
      replayRefill.request,
      cookie,
    );
    expect(replayRefillRes.status).toBe(400);
    expect(await replayRefillRes.json()).toMatchObject({ code: "out_of_range" });

    const refill2 = await signRefillPrekeysV3({
      rootSeed: bob.rootSeed,
      opSeed: 1001,
      certSeq: 1,
      timestamp: now + 500,
      generation: 1,
      batchId: 2,
      opkCount: 2,
    });
    const refill2Res = await connectPost(
      "/handshake.v3.HandshakeService/RefillPrekeysV3",
      refill2.request,
      cookie,
    );
    expect(refill2Res.status).toBe(200);
    expect(decodeRefillPrekeysV3Response(new Uint8Array(await refill2Res.arrayBuffer()))).toEqual({
      remainingOpks: 2,
      liveBatches: 1,
    });

    const ownerId = decodePbFields(refill2.request).find(f => f.fieldNumber === 7)!.bytes!;
    const owner = await connectPost("/handshake.v3.HandshakeService/GetOwnStateV3",
      await signGetOwnStateV3(bob.rootSeed, 1001, 1, ownerId), cookie);
    expect(owner.status).toBe(200);
    const snapshot = decodePbFields(new Uint8Array(await owner.arrayBuffer()));
    expect(snapshot.find(f => f.fieldNumber === 9)?.varint).toBe(2n);
    const savedReceipt = snapshot.find(f => f.fieldNumber === 13)!.bytes!;
    const retry = await connectPost("/handshake.v3.HandshakeService/RefillPrekeysV3", refill2.request, cookie);
    expect(new Uint8Array(await retry.arrayBuffer())).toEqual(savedReceipt);

    // 4f. Normal rotation: cert_seq=2, new op_seed=1002, compromise_revoke=false, mode="resign"
    //     (keeps SPK gen=1 and re-signs SPK + live OPK batch 2 under op_seed=1002!).
    const pub2 = await signPublishV3({
      rootSeed: bob.rootSeed,
      opSeed: 1002,
      certSeq: 2,
      certIssuedAt: now - 5_000,
      certExpiresAt: now + CERT_TTL_MS,
      timestamp: now + 600,
      manifestSeq: 3,
      base: {cert_seq: 1, manifest_seq: 2, max_batch_id: 2},
      generation: 1,
      compromiseRevoke: false,
      notifyKey: notifyKey2,
      mode: "resign",
      spkEkB64: pub1.spkEkB64,
      batches: [
        {
          batchId: refill2.batchId,
          leafCount: refill2.leafCount,
          merkleRootHex: refill2.merkleRootHex,
        },
      ],
    });
    const pub2Res = await connectPost(
      "/handshake.v3.HandshakeService/PublishV3",
      pub2.request,
      cookie,
    );
    expect(pub2Res.status).toBe(200);
    expect(decodePublishV3Response(new Uint8Array(await pub2Res.arrayBuffer()))).toEqual({
      notifyKeyGen: 3n,
      certSeq: 2n,
    });

    // GetManifestV3: known_cert_seq=2 skips active cert; requested_cert_seq=1 returns superseded cert + superseded_at!
    const mfRes = await connectPost(
      "/handshake.v3.HandshakeService/GetManifestV3",
      encodeGetManifestV3Request(bob.accountId, 2n, 1n),
    );
    expect(mfRes.status).toBe(200);
    const verifiedMf = await verifyManifestV3({
      responseBytes: new Uint8Array(await mfRes.arrayBuffer()),
      pinnedCertB64: pub2.certB64,
      nowMs: now + 700,
      expectedAccountIdHex: bob.accountIdHex,
      knownCertSeq: 2,
      requestedCertSeq: 1,
    });
    expect(verifiedMf).toMatchObject({
      ok: true,
      cert_seq: 2,
      revoked_before_seq: 0,
      has_cert: false,
      manifest_seq: 3,
      generation: 1,
      requested_cert_seq: 1,
    });
    expect(verifiedMf.requested_superseded_at).toBeGreaterThan(0);

    // ClaimBundleV3 after normal rotation claims a re-signed OPK from batch 2 under cert_seq=2!
    const claim3Res = await connectPost(
      "/handshake.v3.HandshakeService/ClaimBundleV3",
      encodeClaimBundleV3Request(bob.accountId, 2n),
      cookie,
      exports.default,
      { "CF-Connecting-IP": "198.51.100.18" },
    );
    expect(claim3Res.status).toBe(200);
    const verified3 = await verifyClaimedBundleV3({
      responseBytes: new Uint8Array(await claim3Res.arrayBuffer()),
      pinnedCertB64: pub2.certB64,
      nowMs: now + 700,
      expectedAccountIdHex: bob.accountIdHex,
      knownCertSeq: 2,
    });
    expect(verified3).toMatchObject({
      ok: true,
      cert_seq: 2,
      has_cert: false,
      has_opk: true,
      opk_batch_id: 2,
      opk_leaf_index: 0,
    });

    // 4g. Typed error distinction: StaleCertSeq (reason=2) vs CertExpired (reason=1)!
    const staleListRes = await connectPost(
      "/handshake.v3.HandshakeService/ListInitialMessagesV3",
      await signListInitialV3({
        rootSeed: bob.rootSeed,
        opSeed: 1001,
        certSeq: 1,
        timestamp: now + 800,
      }),
    );
    expect(staleListRes.status).toBe(401);
    expect(staleListRes.headers.get("www-authenticate")).toBe('ConnectV3 realm="e2ee-chat"');
    const staleJson = (await staleListRes.json()) as {
      code: string;
      details?: { type: string; value: string }[];
    };
    expect(staleJson.code).toBe("unauthenticated");
    expect(decodeErrorDetailReason(staleJson)).toBe(2); // ERROR_REASON_STALE_CERT_SEQ

    // Backdate active cert's expires_at in DO SQLite to test CertExpired (reason=1).
    const bobStub = env.IDENTITIES.get(env.IDENTITIES.idFromName(bob.accountIdHex));
    const savedExpiresAt = await runInDurableObject(bobStub, (_inst, state) => {
      const row = state.storage.sql
        .exec("SELECT expires_at FROM identity_cert WHERE only = 0")
        .one();
      state.storage.sql.exec("UPDATE identity_cert SET expires_at = 1 WHERE only = 0");
      return Number(row.expires_at);
    });
    const expiredListRes = await connectPost(
      "/handshake.v3.HandshakeService/ListInitialMessagesV3",
      await signListInitialV3({
        rootSeed: bob.rootSeed,
        opSeed: 1002,
        certSeq: 2,
        timestamp: now + 800,
      }),
    );
    expect(expiredListRes.status).toBe(401);
    const expiredJson = (await expiredListRes.json()) as {
      code: string;
      details?: { type: string; value: string }[];
    };
    expect(expiredJson.code).toBe("unauthenticated");
    expect(decodeErrorDetailReason(expiredJson)).toBe(1); // ERROR_REASON_CERT_EXPIRED

    // Restore expires_at and test production-scheduled 35-day superseded_certs DO alarm purge!
    const scheduledSupersededAlarm = await runInDurableObject(bobStub, async (_inst, state) => {
      const alarm = await state.storage.getAlarm();
      state.storage.sql.exec(
        "UPDATE identity_cert SET expires_at = ? WHERE only = 0",
        savedExpiresAt,
      );
      state.storage.sql.exec("UPDATE superseded_certs SET superseded_at = 1");
      return alarm;
    });
    expect(scheduledSupersededAlarm).not.toBeNull();
    expect(scheduledSupersededAlarm!).toBeGreaterThan(Date.now());
    expect(await runDurableObjectAlarm(bobStub)).toBe(true);
    const remainingSuperseded = await runInDurableObject(bobStub, async (_inst, state) => ({
      count: Number(state.storage.sql.exec("SELECT count(*) AS c FROM superseded_certs").one().c),
      nextAlarm: await state.storage.getAlarm(),
    }));
    expect(remainingSuperseded).toEqual({ count: 0, nextAlarm: null });
    const mfAfterPurge = await connectPost(
      "/handshake.v3.HandshakeService/GetManifestV3",
      encodeGetManifestV3Request(bob.accountId, 2n, 1n),
    );
    expect(mfAfterPurge.status).toBe(200);
    const verifiedAfterPurge = await verifyManifestV3({
      responseBytes: new Uint8Array(await mfAfterPurge.arrayBuffer()),
      pinnedCertB64: pub2.certB64,
      nowMs: now + 900,
      expectedAccountIdHex: bob.accountIdHex,
      knownCertSeq: 2,
      requestedCertSeq: 1,
    });
    expect(verifiedAfterPurge.requested_cert_seq).toBeNull();

    // 4h. Compromise rotation: cert_seq=3, compromise_revoke=true -> advances revoked_before_seq=3
    //     and drops superseded_certs immediately (even fresh cert_seq=2 is gone).
    const pub3 = await signPublishV3({
      rootSeed: bob.rootSeed,
      opSeed: 1003,
      certSeq: 3,
      certIssuedAt: now - 1_000,
      certExpiresAt: now + CERT_TTL_MS,
      timestamp: now + 1_000,
      manifestSeq: 4,
      base: {cert_seq: 2, manifest_seq: 3, max_batch_id: 2},
      generation: 1,
      compromiseRevoke: true,
      notifyKey: notifyKey3,
      mode: "resign",
      spkEkB64: pub1.spkEkB64,
      batches: [
        {
          batchId: refill2.batchId,
          leafCount: refill2.leafCount,
          merkleRootHex: refill2.merkleRootHex,
        },
      ],
    });
    const pub3Res = await connectPost(
      "/handshake.v3.HandshakeService/PublishV3",
      pub3.request,
      cookie,
    );
    expect(pub3Res.status).toBe(200);
    expect(decodePublishV3Response(new Uint8Array(await pub3Res.arrayBuffer()))).toEqual({
      notifyKeyGen: 4n,
      certSeq: 3n,
    });

    const mfComp = await connectPost(
      "/handshake.v3.HandshakeService/GetManifestV3",
      encodeGetManifestV3Request(bob.accountId, 3n, 2n),
    );
    expect(mfComp.status).toBe(200);
    const verifiedComp = await verifyManifestV3({
      responseBytes: new Uint8Array(await mfComp.arrayBuffer()),
      pinnedCertB64: pub3.certB64,
      nowMs: now + 1_100,
      expectedAccountIdHex: bob.accountIdHex,
      knownCertSeq: 3,
      requestedCertSeq: 2,
    });
    expect(verifiedComp.revoked_before_seq).toBe(3);
    expect(verifiedComp.requested_cert_seq).toBeNull();

    // Also test a subsequent non-compromise install (gen=2) preserves SPK gen=1 for in-flight initials.
    const pub4 = await signPublishV3({
      rootSeed: bob.rootSeed,
      opSeed: 1003,
      certSeq: 3,
      certIssuedAt: now - 1_000,
      certExpiresAt: now + CERT_TTL_MS,
      timestamp: now + 1_200,
      manifestSeq: 5,
      base: {cert_seq: 3, manifest_seq: 4, max_batch_id: 2},
      generation: 2,
      compromiseRevoke: false,
      notifyKey: notifyKey4,
      mode: "install",
      opkCount: 1,
      batchId: 3,
    });
    expect(
      (await connectPost("/handshake.v3.HandshakeService/PublishV3", pub4.request, cookie)).status,
    ).toBe(200);

    // 4i. SendInitialV3 + byte-budgeted ListInitialMessagesV3 (select BEFORE marking listed=1!)
    //     + AckInitialMessagesV3 + 30-day inbox TTL alarm.
    const sentIds: number[] = [];
    for (let i = 0; i < 3; i++) {
      const init = await buildInitialV3({
        senderRootSeed: alice.rootSeed,
        recipientAccountIdHex: bob.accountIdHex,
        manifestDigestHex: pub4.manifestDigestHex,
        spkIdHex: pub4.spkIdHex,
        seedByte: 0x50 + i,
        padContentBytes: 5_000, // total encoded InitialMessageV3 ~ 8.4 KiB
      });
      const sendRes = await connectPost(
        "/handshake.v3.HandshakeService/SendInitialV3",
        init.request,
        cookie,
        exports.default,
        { "CF-Connecting-IP": "198.51.100.18" },
      );
      expect(sendRes.status).toBe(200);
      const sent = decodeSendInitialV3Response(new Uint8Array(await sendRes.arrayBuffer()));
      expect(sent.enqueuedAt).toBeGreaterThan(0n);
      sentIds.push(Number(sent.id));
    }

    // Budget too small for the first message returns empty page with hasMore=true and exact requiredBytes.
    const tinyBudgetRes = await connectPost(
      "/handshake.v3.HandshakeService/ListInitialMessagesV3",
      await signListInitialV3({
        rootSeed: bob.rootSeed,
        opSeed: 1003,
        certSeq: 3,
        timestamp: Date.now(),
        afterId: 0,
        maxBytes: 64,
      }),
    );
    expect(tinyBudgetRes.status).toBe(200);
    const tinyPage = decodeListInitialMessagesV3Response(
      new Uint8Array(await tinyBudgetRes.arrayBuffer()),
    );
    expect(tinyPage.messages).toEqual([]);
    expect(tinyPage.hasMore).toBe(true);
    expect(tinyPage.requiredBytes).toBeGreaterThan(64);

    // One byte below `requiredBytes` still returns an empty page requesting the exact same budget.
    const underByOneRes = await connectPost(
      "/handshake.v3.HandshakeService/ListInitialMessagesV3",
      await signListInitialV3({
        rootSeed: bob.rootSeed,
        opSeed: 1003,
        certSeq: 3,
        timestamp: Date.now(),
        afterId: 0,
        maxBytes: tinyPage.requiredBytes - 1,
      }),
    );
    expect(underByOneRes.status).toBe(200);
    const underByOnePage = decodeListInitialMessagesV3Response(
      new Uint8Array(await underByOneRes.arrayBuffer()),
    );
    expect(underByOnePage).toEqual({
      messages: [],
      hasMore: true,
      requiredBytes: tinyPage.requiredBytes,
    });

    // Exact `requiredBytes` budget fits ONLY msg 1, matches wire byte length exactly, and leaves msg 2 & msg 3 listed=0!
    const page1Res = await connectPost(
      "/handshake.v3.HandshakeService/ListInitialMessagesV3",
      await signListInitialV3({
        rootSeed: bob.rootSeed,
        opSeed: 1003,
        certSeq: 3,
        timestamp: Date.now(),
        afterId: 0,
        maxBytes: tinyPage.requiredBytes,
      }),
    );
    expect(page1Res.status).toBe(200);
    const page1Bytes = new Uint8Array(await page1Res.arrayBuffer());
    expect(page1Bytes.length).toBe(tinyPage.requiredBytes);
    const page1 = decodeListInitialMessagesV3Response(page1Bytes);
    expect(page1.hasMore).toBe(true);
    expect(page1.requiredBytes).toBe(0);
    expect(page1.messages.length).toBe(1);
    expect(Number(page1.messages[0].id)).toBe(sentIds[0]);

    const listedFlags = await runInDurableObject(bobStub, (_inst, state) =>
      state.storage.sql
        .exec("SELECT id, listed FROM inbox_v3 ORDER BY id")
        .toArray()
        .map((r) => ({ id: Number(r.id), listed: Number(r.listed) })),
    );
    expect(listedFlags).toEqual([
      { id: sentIds[0], listed: 1 },
      { id: sentIds[1], listed: 0 },
      { id: sentIds[2], listed: 0 },
    ]);

    // List remainder with afterId = sentIds[0], maxBytes = 0 (default 1 MiB cap).
    const page2Res = await connectPost(
      "/handshake.v3.HandshakeService/ListInitialMessagesV3",
      await signListInitialV3({
        rootSeed: bob.rootSeed,
        opSeed: 1003,
        certSeq: 3,
        timestamp: Date.now(),
        afterId: sentIds[0],
        maxBytes: 0,
      }),
    );
    expect(page2Res.status).toBe(200);
    const page2 = decodeListInitialMessagesV3Response(new Uint8Array(await page2Res.arrayBuffer()));
    expect(page2.hasMore).toBe(false);
    expect(page2.messages.map((m) => Number(m.id))).toEqual([sentIds[1], sentIds[2]]);

    // Ack first two initials.
    const ackInitRes = await connectPost(
      "/handshake.v3.HandshakeService/AckInitialMessagesV3",
      await signAckInitialV3({
        rootSeed: bob.rootSeed,
        opSeed: 1003,
        certSeq: 3,
        timestamp: Date.now(),
        ids: [sentIds[0], sentIds[1]],
      }),
    );
    expect(ackInitRes.status).toBe(200);
    expect(decodeAckInitialMessagesV3Response(new Uint8Array(await ackInitRes.arrayBuffer()))).toBe(
      2,
    );

    // Backdate 3rd initial > 30 days and fire production-scheduled alarm -> pruned from inbox_v3.
    const inboxAlarm = await runInDurableObject(bobStub, async (_inst, state) => {
      const alarm = await state.storage.getAlarm();
      state.storage.sql.exec("UPDATE inbox_v3 SET enqueued_at = 1");
      return alarm;
    });
    expect(inboxAlarm).not.toBeNull();
    expect(await runDurableObjectAlarm(bobStub)).toBe(true);
    const remainingInbox = await runInDurableObject(bobStub, (_inst, state) =>
      Number(state.storage.sql.exec("SELECT count(*) AS c FROM inbox_v3").one().c),
    );
    expect(remainingInbox).toBe(0);
  });

  // -------------------------------------------------------------------------
  // 5. IdentityV3 SCHEMA_V8 mailbox: 64-byte SHA-512 write tokens, PushV3 with
  //    carried initial + quota accounting, zero mailbox R2, eviction,
  //    transactionSync throw-rollback, piggybacked prefix ACK, auth-before-dedup,
  //    and alarm cleanup
  // -------------------------------------------------------------------------
  it("enforces SCHEMA_V8 mailbox: SHA-512 write tokens, PushV3 carried-initial quota accounting, eviction, rollback, prefix ACK, auth-before-dedup, and alarm cleanup", async () => {
    const cookie = await signInCookie(env.PASSWORD, "198.51.100.20");
    const bob = await pqcIdentity(201);
    const alice = await pqcIdentity(202);
    const now = Date.now();

    const pub = await signPublishV3({
      rootSeed: bob.rootSeed,
      opSeed: 2001,
      certSeq: 1,
      certIssuedAt: now - 10_000,
      certExpiresAt: now + CERT_TTL_MS,
      timestamp: now,
      manifestSeq: 1,
      generation: 1,
      notifyKey: new Uint8Array(32).fill(0x55),
      mode: "install",
      opkCount: 1,
    });
    expect(
      (await connectPost("/handshake.v3.HandshakeService/PublishV3", pub.request, cookie)).status,
    ).toBe(200);

    const peerSlotA = new Uint8Array(32).fill(0xa1);
    const peerSlotB = new Uint8Array(32).fill(0xb1);
    const writeTokenA = new Uint8Array(32).fill(0xa2);
    const writeTokenB = new Uint8Array(32).fill(0xb2);
    const tokenHashA = await hashWriteTokenV3(writeTokenA);
    const tokenHashB = await hashWriteTokenV3(writeTokenB);
    expect(tokenHashA.length).toBe(64);
    expect(tokenHashB.length).toBe(64);
    const cid1 = new Uint8Array(16).fill(0x44);

    // Unregistered write_token -> 409 aborted.
    const rejectedPush = await connectPost(
      "/mailbox.v3.MailboxService/PushV3",
      encodePushV3Request({
        recipient: bob.accountId,
        header: utf8("h0"),
        content: utf8("c0"),
        writeToken: writeTokenA,
        clientMessageId: cid1,
      }),
      cookie,
    );
    expect(rejectedPush.status).toBe(409);
    expect(await rejectedPush.json()).toMatchObject({ code: "aborted" });

    // Register write tokens for peer A and peer B (requires NO sign-in cookie).
    expect(
      (
        await connectPost(
          "/mailbox.v3.MailboxService/RegisterWriteTokenV3",
          await signRegisterWriteTokenV3({
            rootSeed: bob.rootSeed,
            opSeed: 2001,
            certSeq: 1,
            timestamp: Date.now(),
            peerSlotId: peerSlotA,
            tokenHash: tokenHashA,
            grantVersion: 1,
            pinActive: true,
          }),
        )
      ).status,
    ).toBe(200);
    expect(
      (
        await connectPost(
          "/mailbox.v3.MailboxService/RegisterWriteTokenV3",
          await signRegisterWriteTokenV3({
            rootSeed: bob.rootSeed,
            opSeed: 2001,
            certSeq: 1,
            timestamp: Date.now(),
            peerSlotId: peerSlotB,
            tokenHash: tokenHashB,
            grantVersion: 1,
            pinActive: true,
          }),
        )
      ).status,
    ).toBe(200);

    // Push > 64 KiB inline envelope (within 96 KiB wire body) -> 429 resource_exhausted.
    const tooBigInline = await connectPost(
      "/mailbox.v3.MailboxService/PushV3",
      encodePushV3Request({
        recipient: bob.accountId,
        header: utf8("hdr"),
        content: new Uint8Array(65 * 1024),
        writeToken: writeTokenA,
      }),
      cookie,
    );
    expect(tooBigInline.status).toBe(429);
    expect(await tooBigInline.json()).toMatchObject({ code: "resource_exhausted" });

    // Push with carried InitialMessageV3 (~8 KiB) + idempotency cid1!
    const carried = await buildInitialV3({
      senderRootSeed: alice.rootSeed,
      recipientAccountIdHex: bob.accountIdHex,
      manifestDigestHex: pub.manifestDigestHex,
      spkIdHex: pub.spkIdHex,
      seedByte: 0x77,
      padContentBytes: 4_000,
    });
    const push1Body = encodePushV3Request({
      recipient: bob.accountId,
      header: utf8("h1"),
      content: utf8("payload-from-a"),
      carriedInitial: carried.initialBytes,
      writeToken: writeTokenA,
      clientMessageId: cid1,
    });
    const push1 = await connectPost("/mailbox.v3.MailboxService/PushV3", push1Body, cookie);
    expect(push1.status).toBe(200);
    expect(decodePushV3Response(new Uint8Array(await push1.arrayBuffer()))).toBe(1n);

    // Idempotent retry returns seq 1 without duplicating.
    const push1Retry = await connectPost("/mailbox.v3.MailboxService/PushV3", push1Body, cookie);
    expect(push1Retry.status).toBe(200);
    expect(decodePushV3Response(new Uint8Array(await push1Retry.arrayBuffer()))).toBe(1n);

    const push2 = await connectPost(
      "/mailbox.v3.MailboxService/PushV3",
      encodePushV3Request({
        recipient: bob.accountId,
        header: utf8("h2"),
        content: utf8("payload-from-b"),
        writeToken: writeTokenB,
      }),
      cookie,
    );
    expect(push2.status).toBe(200);
    expect(decodePushV3Response(new Uint8Array(await push2.arrayBuffer()))).toBe(2n);

    // Zero mailbox objects ever written to R2.
    expect((await env.BUCKET.list({ prefix: "messages/" })).objects.length).toBe(0);

    // Inspect IdentityV3 DO: SCHEMA_V8 (schema_version == 8), exact carried-initial bytes charged
    // against peer_grants & recipient_stats, and transactionSync throw-rollback.
    const expectedPush1Bytes =
      utf8("h1").length + utf8("payload-from-a").length + carried.initialBytes.length;
    const expectedPush2Bytes = utf8("h2").length + utf8("payload-from-b").length;
    const bobStub = env.IDENTITIES.get(env.IDENTITIES.idFromName(bob.accountIdHex));
    const inspection = await runInDurableObject(bobStub, (_inst, state) => {
      const schemaVersion = Number(
        state.storage.sql.exec("SELECT schema_version FROM meta WHERE only = 0").one()
          .schema_version,
      );
      const totalBytes = Number(
        state.storage.sql.exec("SELECT total_bytes FROM recipient_stats WHERE only = 0").one()
          .total_bytes,
      );
      const peerABytes = Number(
        state.storage.sql
          .exec("SELECT total_bytes FROM peer_grants WHERE peer_slot_id = ?", peerSlotA)
          .one().total_bytes,
      );
      let threw = false;
      try {
        state.storage.transactionSync(() => {
          state.storage.sql.exec(
            "INSERT INTO dedup_counts (token_hash, count) VALUES (?, ?)",
            new Uint8Array(64).fill(0xee),
            99,
          );
          throw new Error("intentional rollback");
        });
      } catch {
        threw = true;
      }
      const rolledBack = Number(
        state.storage.sql
          .exec(
            "SELECT count(*) AS count FROM dedup_counts WHERE token_hash = ?",
            new Uint8Array(64).fill(0xee),
          )
          .one().count,
      );
      return { schemaVersion, totalBytes, peerABytes, threw, rolledBack };
    });
    expect(inspection.schemaVersion).toBe(8);
    expect(inspection.threw).toBe(true);
    expect(inspection.rolledBack).toBe(0);
    // Carried initial bytes MUST be accounted to the exact byte in peer A and recipient totals!
    expect(inspection.peerABytes).toBe(expectedPush1Bytes);
    expect(inspection.totalBytes).toBe(expectedPush1Bytes + expectedPush2Bytes);

    // Evict IdentityV3 DO and verify persisted rows survive cold restart.
    await evictDurableObject(bobStub);

    // Fetch page 1 (limit=1) -> seq 1 with 64-byte tokenHashA, carriedInitial with enqueuedAt > 0, hasMore=true.
    const fetch1 = await connectPost(
      "/mailbox.v3.MailboxService/FetchSignedV3",
      await signFetchSignedV3({
        rootSeed: bob.rootSeed,
        opSeed: 2001,
        certSeq: 1,
        timestamp: Date.now(),
        afterSequence: 0,
        limit: 1,
      }),
    );
    expect(fetch1.status).toBe(200);
    const page1 = decodeFetchSignedV3Response(new Uint8Array(await fetch1.arrayBuffer()));
    expect(page1.hasMore).toBe(true);
    expect(page1.messages.length).toBe(1);
    expect(page1.messages[0].sequence).toBe(1n);
    expect(page1.messages[0].tokenHash).toEqual(tokenHashA);
    expect(page1.messages[0].content).toEqual(utf8("payload-from-a"));
    expect(page1.messages[0].carriedInitial).toBeDefined();
    expect(page1.messages[0].carriedInitial!.enqueuedAt).toBeGreaterThan(0n);

    // Verify WorkerSql::transaction_sync_result rolls back piggybacked ACK on inner Ok(Err(Corrupt))
    // inside real DO SQLite: corrupt row 2's token_hash, fetch with ackUpToSequence=1 -> 500/503,
    // verify row 1 + counters are 100% preserved, then restore row 2's token_hash.
    await runInDurableObject(bobStub, (_inst, state) => {
      state.storage.sql.exec(
        "UPDATE mailbox_v3 SET token_hash = ? WHERE sequence = 2",
        new Uint8Array(8).fill(0xff),
      );
    });
    const corruptFetch = await connectPost(
      "/mailbox.v3.MailboxService/FetchSignedV3",
      await signFetchSignedV3({
        rootSeed: bob.rootSeed,
        opSeed: 2001,
        certSeq: 1,
        timestamp: Date.now(),
        afterSequence: 0,
        limit: 10,
        ackUpToSequence: 1,
      }),
    );
    expect(corruptFetch.status).toBeGreaterThanOrEqual(500);
    await corruptFetch.text();
    const afterCorruptRollback = await runInDurableObject(bobStub, (_inst, state) => {
      const count = Number(state.storage.sql.exec("SELECT count(*) AS c FROM mailbox_v3").one().c);
      const totalBytes = Number(
        state.storage.sql.exec("SELECT total_bytes FROM recipient_stats WHERE only = 0").one()
          .total_bytes,
      );
      state.storage.sql.exec(
        "UPDATE mailbox_v3 SET token_hash = ? WHERE sequence = 2",
        tokenHashB,
      );
      return { count, totalBytes };
    });
    expect(afterCorruptRollback).toEqual({
      count: 2,
      totalBytes: inspection.totalBytes,
    });

    // Piggybacked ACK of seq 1 while fetching after seq 1 -> returns seq 2, hasMore=false.
    const fetch2 = await connectPost(
      "/mailbox.v3.MailboxService/FetchSignedV3",
      await signFetchSignedV3({
        rootSeed: bob.rootSeed,
        opSeed: 2001,
        certSeq: 1,
        timestamp: Date.now(),
        afterSequence: 1,
        limit: 10,
        ackUpToSequence: 1,
      }),
    );
    expect(fetch2.status).toBe(200);
    const page2 = decodeFetchSignedV3Response(new Uint8Array(await fetch2.arrayBuffer()));
    expect(page2.hasMore).toBe(false);
    expect(page2.messages.length).toBe(1);
    expect(page2.messages[0].sequence).toBe(2n);
    expect(page2.messages[0].tokenHash).toEqual(tokenHashB);
    const afterSeq1Ack = await runInDurableObject(bobStub, (_inst, state) => ({
      totalBytes: Number(
        state.storage.sql.exec("SELECT total_bytes FROM recipient_stats WHERE only = 0").one()
          .total_bytes,
      ),
      peerABytes: Number(
        state.storage.sql
          .exec("SELECT total_bytes FROM peer_grants WHERE peer_slot_id = ?", peerSlotA)
          .one().total_bytes,
      ),
    }));
    expect(afterSeq1Ack).toEqual({ totalBytes: expectedPush2Bytes, peerABytes: 0 });

    // Explicit AckMessagesV3 rejects > last_sequence (seq 3) and accepts seq 2.
    const futureAck = await connectPost(
      "/mailbox.v3.MailboxService/AckMessagesV3",
      await signAckMessagesV3({
        rootSeed: bob.rootSeed,
        opSeed: 2001,
        certSeq: 1,
        timestamp: Date.now(),
        upToSequence: 3,
      }),
    );
    expect(futureAck.status).toBe(400);
    expect(await futureAck.json()).toMatchObject({ code: "invalid_argument" });

    const goodAck = await connectPost(
      "/mailbox.v3.MailboxService/AckMessagesV3",
      await signAckMessagesV3({
        rootSeed: bob.rootSeed,
        opSeed: 2001,
        certSeq: 1,
        timestamp: Date.now(),
        upToSequence: 2,
      }),
    );
    expect(goodAck.status).toBe(200);
    expect(decodeAckMessagesV3Response(new Uint8Array(await goodAck.arrayBuffer()))).toBe(1n);
    const afterSeq2Ack = await runInDurableObject(bobStub, (_inst, state) => ({
      totalBytes: Number(
        state.storage.sql.exec("SELECT total_bytes FROM recipient_stats WHERE only = 0").one()
          .total_bytes,
      ),
      peerBBytes: Number(
        state.storage.sql
          .exec("SELECT total_bytes FROM peer_grants WHERE peer_slot_id = ?", peerSlotB)
          .one().total_bytes,
      ),
    }));
    expect(afterSeq2Ack).toEqual({ totalBytes: 0, peerBBytes: 0 });

    // Revoke peer A -> auth-before-dedup rejects cid1 retry with 409 aborted and pulls the DO
    // alarm earlier (11m revocation tombstone beats 24h dedup / 30d message deadlines).
    const beforeRevokeAlarm = await runInDurableObject(bobStub, async (_inst, state) =>
      state.storage.getAlarm(),
    );
    expect(beforeRevokeAlarm).not.toBeNull();
    const revokeA = await connectPost(
      "/mailbox.v3.MailboxService/RevokeWriteTokenV3",
      await signRevokeWriteTokenV3({
        rootSeed: bob.rootSeed,
        opSeed: 2001,
        certSeq: 1,
        timestamp: Date.now(),
        peerSlotId: peerSlotA,
        minGrantVersion: 5,
      }),
    );
    expect(revokeA.status).toBe(200);
    expect(decodeRevokeWriteTokenV3Response(new Uint8Array(await revokeA.arrayBuffer()))).toBe(1);

    const revokedRetry = await connectPost("/mailbox.v3.MailboxService/PushV3", push1Body, cookie);
    expect(revokedRetry.status).toBe(409);
    expect(await revokedRetry.json()).toMatchObject({ code: "aborted" });

    // Backdate dedup & revoked peer_grants tombstone and fire production-scheduled IdentityV3
    // alarm -> zeroed `dedup_counts` and empty expired `peer_grants` tombstones are pruned cleanly.
    const afterRevokeAlarm = await runInDurableObject(bobStub, async (_inst, state) => {
      const alarm = await state.storage.getAlarm();
      state.storage.sql.exec("UPDATE dedup SET expires_at = 1");
      state.storage.sql.exec("UPDATE peer_grants SET revoked_at = 1 WHERE revoked_at > 0");
      return alarm;
    });
    expect(afterRevokeAlarm).not.toBeNull();
    expect(afterRevokeAlarm!).toBeLessThan(beforeRevokeAlarm!);
    expect(await runDurableObjectAlarm(bobStub)).toBe(true);
    const afterAlarm = await runInDurableObject(bobStub, async (_inst, state) => ({
      dedup: Number(state.storage.sql.exec("SELECT count(*) AS c FROM dedup").one().c),
      dedupCounts: Number(state.storage.sql.exec("SELECT count(*) AS c FROM dedup_counts").one().c),
      revokedPeerA: Number(
        state.storage.sql
          .exec("SELECT count(*) AS c FROM peer_grants WHERE peer_slot_id = ?", peerSlotA)
          .one().c,
      ),
      nextAlarm: await state.storage.getAlarm(),
    }));
    expect(afterAlarm).toEqual({ dedup: 0, dedupCounts: 0, revokedPeerA: 0, nextAlarm: null });
  });

  // -------------------------------------------------------------------------
  // 6. notify.v3 WebSocket `/notifications`:
  //    unknown account -> 401 with ZERO SQLite allocation, HMAC-SHA512 verify,
  //    same-ms distinct-nonce reconnect, replay -> 401, 256-entry ws_replay cap
  //    without evicting live entries, hibernation, immediate old-gen eviction on
  //    PublishV3 (`NotifyKeyRotated` + close 1008), and session_expires alarm
  // -------------------------------------------------------------------------
  it("enforces notify.v3 WebSockets: unknown-account 401 with zero SQLite allocation, HMAC-SHA512 auth, replay cap 256, hibernation, and old-gen socket eviction on PublishV3", async () => {
    const cookie = await signInCookie(env.PASSWORD, "198.51.100.30");
    const bob = await pqcIdentity(301);
    const victim = await pqcIdentity(302);
    const wsUrl = `${ORIGIN}/notifications`;
    const now = Date.now();
    const notifyKeyGen1 = new Uint8Array(32).fill(0x91);
    const notifyKeyGen2 = new Uint8Array(32).fill(0x92);

    // Publish Bob (notify_key_gen = 1) + register write token for live notification push.
    const pub1 = await signPublishV3({
      rootSeed: bob.rootSeed,
      opSeed: 3001,
      certSeq: 1,
      certIssuedAt: now - 10_000,
      certExpiresAt: now + CERT_TTL_MS,
      timestamp: now,
      manifestSeq: 1,
      generation: 1,
      notifyKey: notifyKeyGen1,
      mode: "install",
      opkCount: 1,
    });
    const pub1Res = await connectPost(
      "/handshake.v3.HandshakeService/PublishV3",
      pub1.request,
      cookie,
    );
    expect(pub1Res.status).toBe(200);
    await pub1Res.arrayBuffer();

    const writeToken = new Uint8Array(32).fill(0x77);
    const tokenHash = await hashWriteTokenV3(writeToken);
    const regTokenRes = await connectPost(
      "/mailbox.v3.MailboxService/RegisterWriteTokenV3",
      await signRegisterWriteTokenV3({
        rootSeed: bob.rootSeed,
        opSeed: 3001,
        certSeq: 1,
        timestamp: Date.now(),
        peerSlotId: new Uint8Array(32).fill(0x70),
        tokenHash,
        grantVersion: 1,
        pinActive: true,
      }),
    );
    expect(regTokenRes.status).toBe(200);
    await regTokenRes.arrayBuffer();

    // Non-WS -> 426 (+ Upgrade: websocket + Connection: Upgrade + Date), unauthed -> 403, cross-origin -> 403, missing subprotocol -> 400.
    const nonWsRes = await exports.default.fetch(wsUrl, {
      headers: { Cookie: cookie, "CF-Connecting-IP": "198.51.100.30" },
    });
    expect(nonWsRes.status).toBe(426);
    expect(nonWsRes.headers.get("upgrade")).toBe("websocket");
    expect(nonWsRes.headers.get("connection")).toBe("Upgrade");
    expect(nonWsRes.headers.get("date")).toBeTruthy();
    expect(
      (
        await exports.default.fetch(wsUrl, {
          headers: { Upgrade: "websocket", "CF-Connecting-IP": "198.51.100.30" },
        })
      ).status,
    ).toBe(403);
    const crossOrigin = await exports.default.fetch(wsUrl, {
      headers: {
        Upgrade: "websocket",
        Origin: "https://evil.example",
        Cookie: cookie,
        "CF-Connecting-IP": "198.51.100.30",
      },
    });
    expect(crossOrigin.status).toBe(403);
    expect(await crossOrigin.text()).toBe("cross-origin WebSocket refused");
    expect(
      (
        await exports.default.fetch(wsUrl, {
          headers: {
            Upgrade: "websocket",
            Origin: ORIGIN,
            Cookie: cookie,
            "CF-Connecting-IP": "198.51.100.30",
          },
        })
      ).status,
    ).toBe(400);

    // Oversized Sec-WebSocket-Protocol (> 2560 B) -> 400 at edge.
    expect(
      (
        await exports.default.fetch(wsUrl, {
          headers: {
            Upgrade: "websocket",
            Origin: ORIGIN,
            Cookie: cookie,
            "Sec-WebSocket-Protocol": `e2ee-notify.v3, notify.v3.${"A".repeat(2560)}`,
            "CF-Connecting-IP": "198.51.100.30",
          },
        })
      ).status,
    ).toBe(400);

    // Unknown account_id -> 401 AND ZERO SQLite tables allocated in victim's IdentityV3 DO!
    const unknownSub = await signSubscribeV3({
      rootSeed: victim.rootSeed,
      notifyKey: new Uint8Array(32).fill(0xfe),
      notifyKeyGen: 1,
      timestamp: Date.now(),
    });
    const unknownRes = await exports.default.fetch(wsUrl, {
      headers: {
        Upgrade: "websocket",
        Origin: ORIGIN,
        Cookie: cookie,
        "Sec-WebSocket-Protocol": wsSubprotocolHeaderV3(unknownSub.headerValue),
        "CF-Connecting-IP": "198.51.100.30",
      },
    });
    expect(unknownRes.status).toBe(401);
    const victimStub = env.IDENTITIES.get(env.IDENTITIES.idFromName(victim.accountIdHex));
    const victimTables = await runInDurableObject(victimStub, (_inst, state) =>
      Number(
        state.storage.sql
          .exec("SELECT count(*) AS count FROM sqlite_master WHERE type = 'table'")
          .one().count,
      ),
    );
    expect(victimTables).toBe(0);

    // Wrong MAC (wrong notify_key) and wrong notify_key_gen -> 401.
    const wrongKeySub = await signSubscribeV3({
      rootSeed: bob.rootSeed,
      notifyKey: new Uint8Array(32).fill(0x00),
      notifyKeyGen: 1,
      timestamp: Date.now(),
    });
    const wrongKeyRes = await exports.default.fetch(wsUrl, {
      headers: {
        Upgrade: "websocket",
        Origin: ORIGIN,
        Cookie: cookie,
        "Sec-WebSocket-Protocol": wsSubprotocolHeaderV3(wrongKeySub.headerValue),
        "CF-Connecting-IP": "198.51.100.30",
      },
    });
    expect(wrongKeyRes.status).toBe(401);
    await wrongKeyRes.text();

    const wrongGenSub = await signSubscribeV3({
      rootSeed: bob.rootSeed,
      notifyKey: notifyKeyGen1,
      notifyKeyGen: 2,
      timestamp: Date.now(),
    });
    const wrongGenRes = await exports.default.fetch(wsUrl, {
      headers: {
        Upgrade: "websocket",
        Origin: ORIGIN,
        Cookie: cookie,
        "Sec-WebSocket-Protocol": wsSubprotocolHeaderV3(wrongGenSub.headerValue),
        "CF-Connecting-IP": "198.51.100.30",
      },
    });
    expect(wrongGenRes.status).toBe(401);
    await wrongGenRes.text();

    // Valid upgrade -> 101 echoing ONLY clean `e2ee-notify.v3` (never `notify.v3.<b64>`).
    const sharedTs = Date.now();
    const nonce1 = new Uint8Array(16).fill(0x11);
    const nonce2 = new Uint8Array(16).fill(0x22);
    const sub1 = await signSubscribeV3({
      rootSeed: bob.rootSeed,
      notifyKey: notifyKeyGen1,
      notifyKeyGen: 1,
      timestamp: sharedTs,
      nonce: nonce1,
    });
    const upgrade1 = await exports.default.fetch(wsUrl, {
      headers: {
        Upgrade: "websocket",
        Origin: ORIGIN,
        Cookie: cookie,
        "Sec-WebSocket-Protocol": wsSubprotocolHeaderV3(sub1.headerValue, "e2ee-notify.v3"),
        "CF-Connecting-IP": "198.51.100.30",
      },
    });
    expect(upgrade1.status).toBe(101);
    expect(upgrade1.headers.get("sec-websocket-protocol")).toBe("e2ee-notify.v3");
    const ws1 = upgrade1.webSocket!;
    expect(ws1).not.toBeNull();
    ws1.accept();

    // Same-ms reconnect with distinct nonce using alternate clean token `notify.v3` -> 101 echoing `notify.v3`.
    const sub2 = await signSubscribeV3({
      rootSeed: bob.rootSeed,
      notifyKey: notifyKeyGen1,
      notifyKeyGen: 1,
      timestamp: sharedTs,
      nonce: nonce2,
    });
    const upgrade2 = await exports.default.fetch(wsUrl, {
      headers: {
        Upgrade: "websocket",
        Origin: ORIGIN,
        Cookie: cookie,
        "Sec-WebSocket-Protocol": wsSubprotocolHeaderV3(sub2.headerValue, "notify.v3"),
        "CF-Connecting-IP": "198.51.100.30",
      },
    });
    expect(upgrade2.status).toBe(101);
    expect(upgrade2.headers.get("sec-websocket-protocol")).toBe("notify.v3");
    const ws2 = upgrade2.webSocket!;
    ws2.accept();
    const ws2Closed = waitForClose(ws2);
    ws2.close(1000, "done");
    await ws2Closed;

    // Exact replay of sub1 -> 401!
    const replayRes = await exports.default.fetch(wsUrl, {
      headers: {
        Upgrade: "websocket",
        Origin: ORIGIN,
        Cookie: cookie,
        "Sec-WebSocket-Protocol": wsSubprotocolHeaderV3(sub1.headerValue),
        "CF-Connecting-IP": "198.51.100.30",
      },
    });
    expect(replayRes.status).toBe(401);
    await replayRes.text();

    // Auto-response ping -> pong and sender-blind Notification { message: true } before & after hibernation.
    const pongPromise = waitForMessage(ws1);
    ws1.send("ping");
    expect(await pongPromise).toBe("pong");

    const notifPromise = waitForMessage(ws1);
    const push1NotifRes = await connectPost(
      "/mailbox.v3.MailboxService/PushV3",
      encodePushV3Request({
        recipient: bob.accountId,
        header: utf8("ws-h"),
        content: utf8("ws-c"),
        writeToken,
      }),
      cookie,
    );
    expect(push1NotifRes.status).toBe(200);
    await push1NotifRes.arrayBuffer();
    expect(decodeNotificationV3(await binaryFrameBytes(await notifPromise))).toEqual({
      message: true,
    });

    const bobStub = env.IDENTITIES.get(env.IDENTITIES.idFromName(bob.accountIdHex));
    await evictDurableObject(bobStub, { webSockets: "hibernate" });

    const hibPong = waitForMessage(ws1);
    ws1.send("ping");
    expect(await hibPong).toBe("pong");

    const hibNotif = waitForMessage(ws1);
    const push2NotifRes = await connectPost(
      "/mailbox.v3.MailboxService/PushV3",
      encodePushV3Request({
        recipient: bob.accountId,
        header: utf8("ws-h2"),
        content: utf8("ws-c2"),
        writeToken,
      }),
      cookie,
    );
    expect(push2NotifRes.status).toBe(200);
    await push2NotifRes.arrayBuffer();
    expect(decodeNotificationV3(await binaryFrameBytes(await hibNotif))).toEqual({
      message: true,
    });

    // ws_replay 256-entry cap: fill to 256 live entries -> 257th distinct nonce rejected with 429
    // WITHOUT evicting any live entry!
    await runInDurableObject(bobStub, (_inst, state) => {
      const existing = Number(state.storage.sql.exec("SELECT count(*) AS c FROM ws_replay").one().c);
      const futureExp = Date.now() + 300_000;
      for (let i = existing; i < 256; i++) {
        const key = new Uint8Array(64);
        key[0] = 0xdd;
        key[1] = (i >> 8) & 0xff;
        key[2] = i & 0xff;
        state.storage.sql.exec(
          "INSERT INTO ws_replay (replay_key, expires_at) VALUES (?, ?)",
          key,
          futureExp,
        );
      }
    });
    const subCap = await signSubscribeV3({
      rootSeed: bob.rootSeed,
      notifyKey: notifyKeyGen1,
      notifyKeyGen: 1,
      timestamp: Date.now(),
      nonce: new Uint8Array(16).fill(0xee),
    });
    const capRes = await exports.default.fetch(wsUrl, {
      headers: {
        Upgrade: "websocket",
        Origin: ORIGIN,
        Cookie: cookie,
        "Sec-WebSocket-Protocol": wsSubprotocolHeaderV3(subCap.headerValue),
        "CF-Connecting-IP": "198.51.100.31",
      },
    });
    expect(capRes.status).toBe(429);
    await capRes.text();
    const replayCountAfterCap = await runInDurableObject(bobStub, (_inst, state) =>
      Number(state.storage.sql.exec("SELECT count(*) AS c FROM ws_replay").one().c),
    );
    expect(replayCountAfterCap).toBe(256);

    // Clear synthetic replay rows so we can test new-gen reconnect after PublishV3 rotation.
    await runInDurableObject(bobStub, (_inst, state) => {
      state.storage.sql.exec("DELETE FROM ws_replay");
    });

    // Hibernate Bob's gen:1 socket, then rotate notify_key via PublishV3 -> gen:2!
    // Old-gen hibernated socket MUST immediately receive NotifyKeyRotated(2) AND close (1008)!
    await evictDurableObject(bobStub, { webSockets: "hibernate" });

    const rotatedFramePromise = waitForMessage(ws1);
    const rotatedClosePromise = waitForClose(ws1);

    const pub2 = await signPublishV3({
      rootSeed: bob.rootSeed,
      opSeed: 3001,
      certSeq: 1,
      certIssuedAt: now - 10_000,
      certExpiresAt: now + CERT_TTL_MS,
      timestamp: Date.now(),
      manifestSeq: 2,
      base: {cert_seq: 1, manifest_seq: 1, max_batch_id: 1},
      generation: 1,
      notifyKey: notifyKeyGen2,
      mode: "resign",
      spkEkB64: pub1.spkEkB64,
      batches: [pub1.initialBatch!],
    });
    const pub2Res = await connectPost(
      "/handshake.v3.HandshakeService/PublishV3",
      pub2.request,
      cookie,
    );
    expect(pub2Res.status).toBe(200);
    expect(decodePublishV3Response(new Uint8Array(await pub2Res.arrayBuffer()))).toEqual({
      notifyKeyGen: 2n,
      certSeq: 1n,
    });

    expect(decodeNotificationV3(await binaryFrameBytes(await rotatedFramePromise))).toEqual({
      notifyKeyRotated: 2n,
    });
    const rotClosed = await rotatedClosePromise;
    expect(rotClosed.code).toBe(1008);
    expect(rotClosed.reason).toBe("notify key rotated");

    // Reconnecting with old gen:1 key -> 401; reconnecting with new gen:2 key -> 101!
    const oldGenReconnect = await signSubscribeV3({
      rootSeed: bob.rootSeed,
      notifyKey: notifyKeyGen1,
      notifyKeyGen: 1,
      timestamp: Date.now(),
    });
    const oldGenRes = await exports.default.fetch(wsUrl, {
      headers: {
        Upgrade: "websocket",
        Origin: ORIGIN,
        Cookie: cookie,
        "Sec-WebSocket-Protocol": wsSubprotocolHeaderV3(oldGenReconnect.headerValue),
        "CF-Connecting-IP": "198.51.100.31",
      },
    });
    expect(oldGenRes.status).toBe(401);
    await oldGenRes.text();

    const newGenReconnect = await signSubscribeV3({
      rootSeed: bob.rootSeed,
      notifyKey: notifyKeyGen2,
      notifyKeyGen: 2,
      timestamp: Date.now(),
    });
    const upgradeGen2 = await exports.default.fetch(wsUrl, {
      headers: {
        Upgrade: "websocket",
        Origin: ORIGIN,
        Cookie: cookie,
        "Sec-WebSocket-Protocol": wsSubprotocolHeaderV3(newGenReconnect.headerValue),
        "CF-Connecting-IP": "198.51.100.31",
      },
    });
    expect(upgradeGen2.status).toBe(101);
    const wsExp = upgradeGen2.webSocket!;
    wsExp.accept();

    // Sign-in cookie `session_expires` survives hibernation; after draining `ws_replay` so cookie
    // expiry is the sole remaining deadline, production alarm recomputation schedules the exact
    // `session_expires` timestamp and closes the expired socket (1008).
    await evictDurableObject(bobStub, { webSockets: "hibernate" });
    const initialSessionExpires = await runInDurableObject(bobStub, async (_inst, state) => {
      const sockets = state.getWebSockets();
      expect(sockets.length).toBe(1);
      const serverWs = sockets[0];
      const att = serverWs.deserializeAttachment() as
        | Map<string, unknown>
        | Record<string, unknown>;
      const prev = att instanceof Map ? att.get("session_expires") : att.session_expires;
      // Expire all DB deadlines so the next alarm run leaves ONLY this socket's cookie deadline.
      state.storage.sql.exec("UPDATE ws_replay SET expires_at = 1");
      state.storage.sql.exec("UPDATE mailbox_v3 SET created_at = 1");
      state.storage.sql.exec("UPDATE superseded_certs SET superseded_at = 1");
      return Number(prev);
    });
    expect(initialSessionExpires).toBeGreaterThan(Date.now());
    expect(await runDurableObjectAlarm(bobStub)).toBe(true);

    const exactSocketAlarm = await runInDurableObject(bobStub, async (_inst, state) => {
      const remainingDb =
        Number(state.storage.sql.exec("SELECT count(*) AS c FROM ws_replay").one().c) +
        Number(state.storage.sql.exec("SELECT count(*) AS c FROM mailbox_v3").one().c) +
        Number(state.storage.sql.exec("SELECT count(*) AS c FROM superseded_certs").one().c);
      expect(remainingDb).toBe(0);
      const alarm = await state.storage.getAlarm();
      const sockets = state.getWebSockets();
      expect(sockets.length).toBe(1);
      const serverWs = sockets[0];
      const att = serverWs.deserializeAttachment() as
        | Map<string, unknown>
        | Record<string, unknown>;
      const expiredAt = Date.now() - 1;
      if (att instanceof Map) {
        att.set("session_expires", expiredAt);
        serverWs.serializeAttachment(att);
      } else {
        serverWs.serializeAttachment({ ...att, session_expires: expiredAt });
      }
      return alarm;
    });
    expect(exactSocketAlarm).toBe(initialSessionExpires);

    const expClosePromise = waitForClose(wsExp);
    expect(await runDurableObjectAlarm(bobStub)).toBe(true);
    const expClosed = await expClosePromise;
    expect(expClosed.code).toBe(1008);
    expect(expClosed.reason).toBe("session expired");
    expect(await runInDurableObject(bobStub, (_inst, state) => state.storage.getAlarm())).toBeNull();
  });

  // -------------------------------------------------------------------------
  // 7. All 4 GA `[[ratelimits]]` bindings
  // -------------------------------------------------------------------------
  it("enforces all 4 [[ratelimits]] bindings with exact HTTP status codes and Retry-After headers", async () => {
    // 7a. AUTH_RATE_LIMITER (20/60s) on POST /auth/password -> 429 + Retry-After: 60.
    const authIp = "198.51.100.201";
    for (let i = 0; i < 20; i++) {
      const ok = await exports.default.fetch(`${ORIGIN}/auth/password`, {
        method: "POST",
        headers: { "Sec-Fetch-Site": "same-origin", "CF-Connecting-IP": authIp },
        body: env.PASSWORD,
      });
      expect(ok.status).toBe(200);
    }
    const authLimited = await exports.default.fetch(`${ORIGIN}/auth/password`, {
      method: "POST",
      headers: { "Sec-Fetch-Site": "same-origin", "CF-Connecting-IP": authIp },
      body: env.PASSWORD,
    });
    expect(authLimited.status).toBe(429);
    expect(authLimited.headers.get("retry-after")).toBe("60");

    // 7b. WS_RATE_LIMITER (30/60s) on GET /notifications -> 429 + Retry-After: 60.
    const wsIp = "198.51.100.202";
    for (let i = 0; i < 30; i++) {
      const res = await exports.default.fetch(`${ORIGIN}/notifications`, {
        headers: { Upgrade: "websocket", "CF-Connecting-IP": wsIp },
      });
      expect(res.status).toBe(403);
    }
    const wsLimited = await exports.default.fetch(`${ORIGIN}/notifications`, {
      headers: { Upgrade: "websocket", "CF-Connecting-IP": wsIp },
    });
    expect(wsLimited.status).toBe(429);
    expect(wsLimited.headers.get("retry-after")).toBe("60");

    // 7c. HANDSHAKE_RATE_LIMITER (30/60s) on ClaimBundleV3 & SendInitialV3 ->
    //     Connect Code::Unavailable (HTTP 503 JSON + Retry-After: 60, NEVER resource_exhausted!).
    const hsIp = "198.51.100.203";
    const hsCookie = await signInCookie(env.PASSWORD, hsIp);
    const target = await pqcIdentity(401);
    const sender = await pqcIdentity(402);
    const claimBody = encodeClaimBundleV3Request(target.accountId, 0n);
    for (let i = 0; i < 30; i++) {
      const res = await connectPost(
        "/handshake.v3.HandshakeService/ClaimBundleV3",
        claimBody,
        hsCookie,
        exports.default,
        { "CF-Connecting-IP": hsIp },
      );
      expect(res.status).toBe(404);
    }
    const claimLimited = await connectPost(
      "/handshake.v3.HandshakeService/ClaimBundleV3",
      claimBody,
      hsCookie,
      exports.default,
      { "CF-Connecting-IP": hsIp },
    );
    expect(claimLimited.status).toBe(503);
    expect(claimLimited.headers.get("retry-after")).toBe("60");
    expect(await claimLimited.json()).toMatchObject({ code: "unavailable" });

    const init = await buildInitialV3({
      senderRootSeed: sender.rootSeed,
      recipientAccountIdHex: target.accountIdHex,
      manifestDigestHex: "11".repeat(64),
      spkIdHex: "22".repeat(64),
    });
    for (let i = 0; i < 30; i++) {
      const res = await connectPost(
        "/handshake.v3.HandshakeService/SendInitialV3",
        init.request,
        hsCookie,
        exports.default,
        { "CF-Connecting-IP": hsIp },
      );
      expect(res.status).toBe(404);
    }
    const initLimited = await connectPost(
      "/handshake.v3.HandshakeService/SendInitialV3",
      init.request,
      hsCookie,
      exports.default,
      { "CF-Connecting-IP": hsIp },
    );
    expect(initLimited.status).toBe(503);
    expect(initLimited.headers.get("retry-after")).toBe("60");
    expect(await initLimited.json()).toMatchObject({ code: "unavailable" });

    // 7d. UPLOAD_RATE_LIMITER (30/60s) on StartUpload ->
    //     Connect Code::Unavailable (HTTP 503 JSON + Retry-After: 60).
    const upIp = "198.51.100.204";
    const upCookie = await signInCookie(env.PASSWORD, upIp);
    const deleteHash = await sha256(utf8("rl-delete-token-"));
    const startBody = encodeStartUploadRequest(1, deleteHash);
    for (let i = 0; i < 30; i++) {
      const res = await connectPost(
        "/attachment.v1.AttachmentService/StartUpload",
        startBody,
        upCookie,
        exports.default,
        { "CF-Connecting-IP": upIp },
      );
      expect(res.status).toBe(200);
    }
    const uploadLimited = await connectPost(
      "/attachment.v1.AttachmentService/StartUpload",
      startBody,
      upCookie,
      exports.default,
      { "CF-Connecting-IP": upIp },
    );
    expect(uploadLimited.status).toBe(503);
    expect(uploadLimited.headers.get("retry-after")).toBe("60");
    expect(await uploadLimited.json()).toMatchObject({ code: "unavailable" });
  });

  // -------------------------------------------------------------------------
  // 8. LargeBodyPermit (`503` Connect `Code::Unavailable` + `Retry-After: 1`)
  // -------------------------------------------------------------------------
  it("enforces LargeBodyPermit (max 4 concurrent PutChunk/GetChunk/FetchSignedV3/ListInitialMessagesV3)", async () => {
    const cookie = await signInCookie(env.PASSWORD, "198.51.100.205");
    const bob = await pqcIdentity(501);
    const now = Date.now();
    const pub = await signPublishV3({
      rootSeed: bob.rootSeed,
      opSeed: 5001,
      certSeq: 1,
      certIssuedAt: now - 10_000,
      certExpiresAt: now + CERT_TTL_MS,
      timestamp: now,
      manifestSeq: 1,
      generation: 1,
      notifyKey: new Uint8Array(32).fill(0x88),
      mode: "install",
    });
    expect(
      (await connectPost("/handshake.v3.HandshakeService/PublishV3", pub.request, cookie)).status,
    ).toBe(200);

    const controllers: ReadableStreamDefaultController<Uint8Array>[] = [];
    const inFlight: Promise<Response>[] = [];

    for (let i = 0; i < 4; i++) {
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controllers.push(controller);
          controller.enqueue(new Uint8Array([0x0a, 0x01]));
        },
      });
      inFlight.push(connectPost("/attachment.v1.AttachmentService/PutChunk", stream, cookie));
    }

    await new Promise((resolve) => setTimeout(resolve, 25));

    const busyGet = await connectPost(
      "/attachment.v1.AttachmentService/GetChunk",
      encodeGetChunkRequest(new Uint8Array(16).fill(0x99), 0),
    );
    expect(busyGet.status).toBe(503);
    expect(busyGet.headers.get("retry-after")).toBe("1");
    expect(await busyGet.json()).toMatchObject({ code: "unavailable" });

    const fetchBody = await signFetchSignedV3({
      rootSeed: bob.rootSeed,
      opSeed: 5001,
      certSeq: 1,
      timestamp: Date.now(),
    });
    const busyFetch = await connectPost("/mailbox.v3.MailboxService/FetchSignedV3", fetchBody);
    expect(busyFetch.status).toBe(503);
    expect(busyFetch.headers.get("retry-after")).toBe("1");
    expect(await busyFetch.json()).toMatchObject({ code: "unavailable" });

    const listBody = await signListInitialV3({
      rootSeed: bob.rootSeed,
      opSeed: 5001,
      certSeq: 1,
      timestamp: Date.now(),
    });
    const busyList = await connectPost(
      "/handshake.v3.HandshakeService/ListInitialMessagesV3",
      listBody,
    );
    expect(busyList.status).toBe(503);
    expect(busyList.headers.get("retry-after")).toBe("1");
    expect(await busyList.json()).toMatchObject({ code: "unavailable" });

    for (const controller of controllers) controller.close();
    const settled = await Promise.all(inFlight);
    for (const res of settled) {
      expect(res.status).toBe(400);
    }

    const freeFetch = await connectPost("/mailbox.v3.MailboxService/FetchSignedV3", fetchBody);
    expect(freeFetch.status).toBe(200);
    const freeList = await connectPost(
      "/handshake.v3.HandshakeService/ListInitialMessagesV3",
      listBody,
    );
    expect(freeList.status).toBe(200);
  });

  // -------------------------------------------------------------------------
  // 9. Fail-closed /notifications auth without PASSWORD, lazy R2 binding,
  //    fail-closed rate limiters, and StartUpload upfront R2 check
  // -------------------------------------------------------------------------
  it("fails closed on /notifications when PASSWORD is unset, tolerates missing ATTACHMENTS on core RPCs, and fails closed on missing/broken rate limiter", async () => {
    {
      const ctx = createExecutionContext();
      const minimalEnv = Object.assign(Object.create(Object.getPrototypeOf(env)), env, {
        PASSWORD: undefined,
        BUCKET: undefined,
        ATTACHMENTS: undefined,
      });
      const worker = new WorkerEntrypoint(ctx, minimalEnv);

      const unauthedWs = await worker.fetch(
        new Request(`${ORIGIN}/notifications`, {
          headers: { Upgrade: "websocket", "CF-Connecting-IP": "198.51.100.210" },
        }),
      );
      expect(unauthedWs.status).toBe(403);

      const infoRes = await worker.fetch(
        new Request(`${ORIGIN}/handshake.v3.HandshakeService/GetServerInfoV3`, {
          method: "POST",
          headers: {
            "content-type": "application/proto",
            "connect-protocol-version": "1",
          },
          body: new Uint8Array(0),
        }),
      );
      expect(infoRes.status).toBe(200);
      await waitOnExecutionContext(ctx);
    }

    {
      const ctx = createExecutionContext();
      const missingRlEnv = Object.assign(Object.create(Object.getPrototypeOf(env)), env, {
        AUTH_RATE_LIMITER: undefined,
      });
      const worker = new WorkerEntrypoint(ctx, missingRlEnv);
      const res = await worker.fetch(
        new Request(`${ORIGIN}/auth/password`, {
          method: "POST",
          headers: {
            "Sec-Fetch-Site": "same-origin",
            "CF-Connecting-IP": "198.51.100.211",
          },
          body: env.PASSWORD,
        }),
      );
      expect(res.status).toBe(429);
      await waitOnExecutionContext(ctx);
    }

    for (const [idx, badLimiter] of [
      {
        limit() {
          throw new Error("boom sync");
        },
      },
      {
        limit() {
          return Promise.reject(new Error("boom async"));
        },
      },
      {
        limit() {
          return Promise.resolve({ success: "not-a-bool" });
        },
      },
      {
        limit() {
          return { success: true };
        },
      },
      {
        limit() {
          return null;
        },
      },
      {
        limit() {
          return undefined;
        },
      },
    ].entries()) {
      const ctx = createExecutionContext();
      const badEnv = Object.assign(Object.create(Object.getPrototypeOf(env)), env, {
        AUTH_RATE_LIMITER: badLimiter,
      });
      const worker = new WorkerEntrypoint(ctx, badEnv);
      const res = await worker.fetch(
        new Request(`${ORIGIN}/auth/password`, {
          method: "POST",
          headers: {
            "Sec-Fetch-Site": "same-origin",
            "CF-Connecting-IP": `198.51.100.${212 + idx}`,
          },
          body: env.PASSWORD,
        }),
      );
      expect(res.status).toBe(429);
      await waitOnExecutionContext(ctx);
    }

    {
      const cookie = await signInCookie(env.PASSWORD, "198.51.100.220");
      const ctx = createExecutionContext();
      let doIdFromNameCalls = 0;
      const spyAttachmentNs = {
        idFromName(name: string) {
          doIdFromNameCalls++;
          return env.ATTACHMENTS.idFromName(name);
        },
        get: env.ATTACHMENTS.get.bind(env.ATTACHMENTS),
      };
      const noR2Env = Object.assign(Object.create(Object.getPrototypeOf(env)), env, {
        BUCKET: undefined,
        ATTACHMENTS: spyAttachmentNs,
      });
      const worker = new WorkerEntrypoint(ctx, noR2Env);
      const deleteHash = await sha256(utf8("no-r2-delete-token"));
      const res = await worker.fetch(
        new Request(`${ORIGIN}/attachment.v1.AttachmentService/StartUpload`, {
          method: "POST",
          headers: {
            "content-type": "application/proto",
            "connect-protocol-version": "1",
            "CF-Connecting-IP": "198.51.100.220",
            Cookie: cookie,
          },
          body: encodeStartUploadRequest(1, deleteHash),
        }),
      );
      expect(res.status).toBeGreaterThanOrEqual(500);
      expect(doIdFromNameCalls).toBe(0);
      await waitOnExecutionContext(ctx);
    }

    // Verify clean unused helpers import check doesn't leave dead imports
    expect(base64UrlEncode(new Uint8Array([1, 2, 3])).length).toBeGreaterThan(0);
    expect(fromHex("abcd")).toEqual(new Uint8Array([0xab, 0xcd]));
    expect(pbBytes(1, new Uint8Array([1])).length).toBeGreaterThan(0);
  });

  // -------------------------------------------------------------------------
  // 10. Stateless zero-knowledge POST /ice endpoint
  // -------------------------------------------------------------------------
  it("enforces auth, same-origin, method, body cap, rate limit, coturn HMAC, and zero-DO isolation on POST /ice", async () => {
    const cookie = await signInCookie(env.PASSWORD, "198.51.100.230");

    // 10a. Non-POST methods -> 405 with Allow: POST and no-cache headers.
    for (const method of ["GET", "PUT", "DELETE", "OPTIONS"]) {
      const res = await exports.default.fetch(`${ORIGIN}/ice`, {
        method,
        headers: {
          "Sec-Fetch-Site": "same-origin",
          Cookie: cookie,
          "CF-Connecting-IP": "198.51.100.230",
        },
      });
      expect(res.status, `expected 405 for ${method} /ice`).toBe(405);
      expect(res.headers.get("allow")).toBe("POST");
      expect(res.headers.get("cache-control")).toBe("no-store");
      expect(res.headers.get("pragma")).toBe("no-cache");
      expect(res.headers.get("x-content-type-options")).toBe("nosniff");
      expect(res.headers.get("referrer-policy")).toBe("no-referrer");
    }

    // 10b. Cross-origin POSTs -> 403 (even with a valid session cookie).
    for (const headers of [
      { "Sec-Fetch-Site": "cross-site", Cookie: cookie },
      { "Sec-Fetch-Site": "same-site", Cookie: cookie },
      { Origin: "https://evil.example", Cookie: cookie },
      { Referer: "https://evil.example/call", Cookie: cookie },
      { Origin: "https://evil.example" },
    ]) {
      const res = await exports.default.fetch(`${ORIGIN}/ice`, {
        method: "POST",
        headers: { ...headers, "CF-Connecting-IP": "198.51.100.230" },
      });
      expect(res.status).toBe(403);
      expect(res.headers.get("cache-control")).toBe("no-store");
      expect(res.headers.get("pragma")).toBe("no-cache");
    }

    // 10c. Unauthenticated same-origin POSTs -> 401.
    const tamperedCookie = `${cookie.slice(0, -1)}${cookie.endsWith("A") ? "B" : "A"}`;
    for (const cookieHeader of [undefined, tamperedCookie, `${cookie}; ${cookie}`]) {
      const headers: Record<string, string> = {
        "Sec-Fetch-Site": "same-origin",
        "CF-Connecting-IP": "198.51.100.230",
      };
      if (cookieHeader !== undefined) {
        headers.Cookie = cookieHeader;
      }
      const res = await exports.default.fetch(`${ORIGIN}/ice`, {
        method: "POST",
        headers,
      });
      expect(res.status).toBe(401);
      expect(res.headers.get("cache-control")).toBe("no-store");
      expect(res.headers.get("pragma")).toBe("no-cache");
    }

    // 10d. Oversized request body (> 1024 bytes) -> 413.
    const oversized = await exports.default.fetch(`${ORIGIN}/ice`, {
      method: "POST",
      headers: {
        "Sec-Fetch-Site": "same-origin",
        Cookie: cookie,
        "CF-Connecting-IP": "198.51.100.230",
      },
      body: "a".repeat(1025),
    });
    expect(oversized.status).toBe(413);
    expect(oversized.headers.get("cache-control")).toBe("no-store");
    expect(oversized.headers.get("pragma")).toBe("no-cache");

    // 10e. Valid cookie + same-origin with default (unconfigured) env -> empty 200 OK JSON.
    const emptyRes = await exports.default.fetch(`${ORIGIN}/ice`, {
      method: "POST",
      headers: {
        "Sec-Fetch-Site": "same-origin",
        Cookie: cookie,
        "CF-Connecting-IP": "198.51.100.230",
      },
      body: "{}",
    });
    expect(emptyRes.status).toBe(200);
    expect(emptyRes.headers.get("content-type")).toBe("application/json");
    expect(emptyRes.headers.get("cache-control")).toBe("no-store");
    expect(emptyRes.headers.get("pragma")).toBe("no-cache");
    expect(emptyRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(emptyRes.headers.get("referrer-policy")).toBe("no-referrer");
    expect(emptyRes.headers.get("date")).toBeTruthy();
    expect(await emptyRes.json()).toEqual({
      iceServers: [],
      relayAvailable: false,
      ttl: 3600,
    });

    // 10f. STUN_URLS-only env -> relayAvailable: false, no DO calls.
    {
      const ctx = createExecutionContext();
      let doCalls = 0;
      const spyNs = {
        idFromName() {
          doCalls++;
          throw new Error("POST /ice must never touch Durable Objects");
        },
      };
      const stunEnv = Object.assign(Object.create(Object.getPrototypeOf(env)), env, {
        IDENTITIES: spyNs,
        ATTACHMENTS: spyNs,
        STUN_URLS: "STUN:stun.example.com:3478, https://ignored.example",
      });
      const worker = new WorkerEntrypoint(ctx, stunEnv);
      const res = await worker.fetch(
        new Request(`${ORIGIN}/ice`, {
          method: "POST",
          headers: {
            "Sec-Fetch-Site": "same-origin",
            Cookie: cookie,
            "CF-Connecting-IP": "198.51.100.231",
          },
        }),
      );
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({
        iceServers: [{ urls: ["stun:stun.example.com:3478"] }],
        relayAvailable: false,
        ttl: 3600,
      });
      expect(doCalls).toBe(0);
      await waitOnExecutionContext(ctx);
    }

    // 10g. Self-hosted coturn HMAC-SHA1 env -> relayAvailable: true + verifiable HMAC credential.
    {
      const ctx = createExecutionContext();
      const turnSecret = "coturn-test-shared-secret-value";
      const coturnEnv = Object.assign(Object.create(Object.getPrototypeOf(env)), env, {
        TURN_SECRET: turnSecret,
        TURN_URLS:
          "turn:turn.example.com:3478?transport=UDP, turns:turn.example.com:5349?transport=tcp, http://evil.example",
        STUN_URLS: "stun:stun.example.com:3478",
        TURN_TTL_SECONDS: "600",
      });
      const worker = new WorkerEntrypoint(ctx, coturnEnv);
      const beforeSecs = Math.floor(Date.now() / 1000);
      const res = await worker.fetch(
        new Request(`${ORIGIN}/ice`, {
          method: "POST",
          headers: {
            Origin: ORIGIN,
            Cookie: cookie,
            "CF-Connecting-IP": "198.51.100.232",
          },
        }),
      );
      const afterSecs = Math.ceil(Date.now() / 1000);
      expect(res.status).toBe(200);
      expect(res.headers.get("cache-control")).toBe("no-store");
      expect(res.headers.get("pragma")).toBe("no-cache");
      const body = (await res.json()) as {
        iceServers: Array<{ urls: string[]; username?: string; credential?: string }>;
        relayAvailable: boolean;
        ttl: number;
      };
      expect(body.relayAvailable).toBe(true);
      expect(body.ttl).toBe(600);
      expect(body.iceServers.length).toBe(2);
      expect(body.iceServers[0]).toEqual({ urls: ["stun:stun.example.com:3478"] });
      const turn = body.iceServers[1];
      expect(turn.urls).toEqual([
        "turn:turn.example.com:3478?transport=udp",
        "turns:turn.example.com:5349?transport=tcp",
      ]);
      expect(turn.username).toMatch(/^\d+:[0-9a-f]{32}$/);
      const expiry = Number(turn.username!.split(":")[0]);
      expect(expiry).toBeGreaterThanOrEqual(beforeSecs + 600);
      expect(expiry).toBeLessThanOrEqual(afterSecs + 600);

      // Independently verify HMAC-SHA1 credential using WebCrypto.
      const hmacKey = await crypto.subtle.importKey(
        "raw",
        utf8(turnSecret),
        { name: "HMAC", hash: "SHA-1" },
        false,
        ["sign"],
      );
      const sig = new Uint8Array(
        await crypto.subtle.sign("HMAC", hmacKey, utf8(turn.username!)),
      );
      const expectedB64 = btoa(String.fromCharCode(...sig));
      expect(turn.credential).toBe(expectedB64);
      await waitOnExecutionContext(ctx);
    }

    // 10h. Cloudflare Realtime TURN env -> calls generate-ice-servers, normalizes object/array
    //      responses, and maps upstream errors to 502 with no-store.
    {
      const cfKeyId = "cf-turn-key-123";
      const cfToken = "cf-turn-api-token-secret";
      const cfEnv = Object.assign(Object.create(Object.getPrototypeOf(env)), env, {
        TURN_KEY_ID: cfKeyId,
        TURN_API_TOKEN: cfToken,
        TURN_TTL_SECONDS: "900",
      });
      const expectedUrl = `https://rtc.live.cloudflare.com/v1/turn/keys/${cfKeyId}/credentials/generate-ice-servers`;
      const fetchSpy = vi.spyOn(globalThis, "fetch");
      try {
        fetchSpy.mockImplementationOnce(async (input) => {
          const req = input instanceof Request ? input : new Request(input);
          expect(req.url).toBe(expectedUrl);
          expect(req.method).toBe("POST");
          expect(req.headers.get("authorization")).toBe(`Bearer ${cfToken}`);
          expect(req.headers.get("content-type")).toBe("application/json");
          expect(await req.json()).toEqual({ ttl: 900 });
          return new Response(
            JSON.stringify({
              iceServers: {
                urls: [
                  "stun:stun.cloudflare.com:3478",
                  "turn:turn.cloudflare.com:3478?transport=udp",
                  "turns:turn.cloudflare.com:5349?transport=tcp",
                ],
                username: "cf-ephemeral-user",
                credential: "cf-ephemeral-cred",
              },
            }),
            { status: 201, headers: { "content-type": "application/json" } },
          );
        });

        const ctxOk = createExecutionContext();
        const workerOk = new WorkerEntrypoint(ctxOk, cfEnv);
        const cfRes = await workerOk.fetch(
          new Request(`${ORIGIN}/ice`, {
            method: "POST",
            headers: {
              "Sec-Fetch-Site": "same-origin",
              Cookie: cookie,
              "CF-Connecting-IP": "198.51.100.235",
            },
          }),
        );
        expect(cfRes.status).toBe(200);
        expect(cfRes.headers.get("cache-control")).toBe("no-store");
        expect(cfRes.headers.get("pragma")).toBe("no-cache");
        expect(await cfRes.json()).toEqual({
          iceServers: [
            {
              urls: [
                "stun:stun.cloudflare.com:3478",
                "turn:turn.cloudflare.com:3478?transport=udp",
                "turns:turn.cloudflare.com:5349?transport=tcp",
              ],
              username: "cf-ephemeral-user",
              credential: "cf-ephemeral-cred",
            },
          ],
          relayAvailable: true,
          ttl: 900,
        });
        await waitOnExecutionContext(ctxOk);

        // Upstream 500 -> 502 with no-store (never leaks upstream body/token).
        fetchSpy.mockImplementationOnce(
          async () => new Response("upstream failure", { status: 500 }),
        );
        const ctxErr = createExecutionContext();
        const workerErr = new WorkerEntrypoint(ctxErr, cfEnv);
        const cfErrRes = await workerErr.fetch(
          new Request(`${ORIGIN}/ice`, {
            method: "POST",
            headers: {
              "Sec-Fetch-Site": "same-origin",
              Cookie: cookie,
              "CF-Connecting-IP": "198.51.100.236",
            },
          }),
        );
        expect(cfErrRes.status).toBe(502);
        expect(cfErrRes.headers.get("cache-control")).toBe("no-store");
        expect(cfErrRes.headers.get("pragma")).toBe("no-cache");
        expect(await cfErrRes.text()).not.toContain(cfToken);
        await waitOnExecutionContext(ctxErr);

        // Fallback alias `TURN_KEY_API_TOKEN` (Cloudflare Realtime TURN docs name) also works.
        fetchSpy.mockImplementationOnce(async (input) => {
          const req = input instanceof Request ? input : new Request(input);
          expect(req.url).toBe(expectedUrl);
          expect(req.headers.get("authorization")).toBe(`Bearer ${cfToken}`);
          return new Response(
            JSON.stringify({
              iceServers: [
                {
                  urls: ["turns:turn.cloudflare.com:5349?transport=tcp"],
                  username: "cf-alias-user",
                  credential: "cf-alias-cred",
                },
              ],
            }),
            { status: 201, headers: { "content-type": "application/json" } },
          );
        });
        const aliasEnv = Object.assign(Object.create(Object.getPrototypeOf(env)), env, {
          TURN_KEY_ID: cfKeyId,
          TURN_KEY_API_TOKEN: cfToken,
        });
        const ctxAlias = createExecutionContext();
        const workerAlias = new WorkerEntrypoint(ctxAlias, aliasEnv);
        const aliasRes = await workerAlias.fetch(
          new Request(`${ORIGIN}/ice`, {
            method: "POST",
            headers: {
              "Sec-Fetch-Site": "same-origin",
              Cookie: cookie,
              "CF-Connecting-IP": "198.51.100.237",
            },
          }),
        );
        expect(aliasRes.status).toBe(200);
        expect((await aliasRes.json()) as { relayAvailable: boolean }).toMatchObject({
          relayAvailable: true,
        });
        await waitOnExecutionContext(ctxAlias);
        expect(fetchSpy).toHaveBeenCalledTimes(3);
      } finally {
        fetchSpy.mockRestore();
      }
    }

    // 10h-2. Half-configured TURN providers fail closed with 500 instead of silently falling back
    //        to `relayAvailable: false` (e.g., if `TURN_KEY_ID` was wiped as a plain-text var).
    for (const [label, partialEnv, ip] of [
      ["TURN_API_TOKEN without TURN_KEY_ID", { TURN_API_TOKEN: "orphan-token" }, "198.51.100.238"],
      ["TURN_KEY_ID without TURN_API_TOKEN", { TURN_KEY_ID: "orphan-key-id" }, "198.51.100.239"],
      ["TURN_SECRET without TURN_URLS", { TURN_SECRET: "orphan-secret" }, "198.51.100.240"],
      [
        "TURN_URLS without TURN_SECRET",
        { TURN_URLS: "turns:turn.example.com:5349?transport=tcp" },
        "198.51.100.241",
      ],
    ] as const) {
      const ctx = createExecutionContext();
      const envPartial = Object.assign(Object.create(Object.getPrototypeOf(env)), env, partialEnv);
      const worker = new WorkerEntrypoint(ctx, envPartial);
      const res = await worker.fetch(
        new Request(`${ORIGIN}/ice`, {
          method: "POST",
          headers: {
            "Sec-Fetch-Site": "same-origin",
            Cookie: cookie,
            "CF-Connecting-IP": ip,
          },
        }),
      );
      expect(res.status, `expected 500 for ${label}`).toBe(500);
      expect(res.headers.get("cache-control")).toBe("no-store");
      expect(res.headers.get("pragma")).toBe("no-cache");
      await waitOnExecutionContext(ctx);
    }

    // 10i. ICE_RATE_LIMITER (20/60s) -> 429 + Retry-After: 60, and fails closed when missing.
    {
      const iceIp = "198.51.100.233";
      // Ensure a distinct expiry millisecond so `rlCookie` gets a fresh rate-limit token bucket.
      await new Promise((resolve) => setTimeout(resolve, 2));
      const rlCookie = await signInCookie(env.PASSWORD, iceIp);
      expect(rlCookie).not.toBe(cookie);
      for (let i = 0; i < 20; i++) {
        const ok = await exports.default.fetch(`${ORIGIN}/ice`, {
          method: "POST",
          headers: {
            "Sec-Fetch-Site": "same-origin",
            Cookie: rlCookie,
            "CF-Connecting-IP": iceIp,
          },
        });
        expect(ok.status).toBe(200);
      }
      const limited = await exports.default.fetch(`${ORIGIN}/ice`, {
        method: "POST",
        headers: {
          "Sec-Fetch-Site": "same-origin",
          Cookie: rlCookie,
          "CF-Connecting-IP": iceIp,
        },
      });
      expect(limited.status).toBe(429);
      expect(limited.headers.get("retry-after")).toBe("60");
      expect(limited.headers.get("cache-control")).toBe("no-store");
      expect(limited.headers.get("pragma")).toBe("no-cache");

      const ctx = createExecutionContext();
      const missingRlEnv = Object.assign(Object.create(Object.getPrototypeOf(env)), env, {
        ICE_RATE_LIMITER: undefined,
      });
      const worker = new WorkerEntrypoint(ctx, missingRlEnv);
      const failClosed = await worker.fetch(
        new Request(`${ORIGIN}/ice`, {
          method: "POST",
          headers: {
            "Sec-Fetch-Site": "same-origin",
            Cookie: rlCookie,
            "CF-Connecting-IP": "198.51.100.234",
          },
        }),
      );
      expect(failClosed.status).toBe(429);
      await waitOnExecutionContext(ctx);
    }
  });
});
