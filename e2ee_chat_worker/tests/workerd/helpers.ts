import { env, exports } from "cloudflare:workers";

export const ORIGIN = "https://e2ee-chat.test";
export const AUDIENCE = "e2ee-chat.test";
export const MAX_SAFE_INTEGER = 9007199254740991n;

// ---------------------------------------------------------------------------
// Byte & encoding utilities
// ---------------------------------------------------------------------------

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function utf8(s: string): Uint8Array {
  return textEncoder.encode(s);
}

export function decodeUtf8(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

export function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const chunk of chunks) total += chunk.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

export function hex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) {
    out += b.toString(16).padStart(2, "0");
  }
  return out;
}

export function fromHex(input: string): Uint8Array {
  if (input.length % 2 !== 0) throw new Error(`invalid hex length: ${input.length}`);
  const out = new Uint8Array(input.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(input.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function base64Encode(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function base64Decode(encoded: string): Uint8Array {
  const binary = atob(encoded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function base64UrlEncode(bytes: Uint8Array): string {
  return base64Encode(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

/** Used strictly by `attachment.v1` `delete_hash` (`SHA-256(delete_token)`). */
export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency protobuf binary codec
// ---------------------------------------------------------------------------

function encodeVarint(value: bigint): Uint8Array {
  if (value < 0n) throw new RangeError("negative varint");
  const bytes: number[] = [];
  let v = value;
  while (v >= 0x80n) {
    bytes.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  bytes.push(Number(v));
  return Uint8Array.from(bytes);
}

function encodeTag(fieldNumber: number, wireType: 0 | 2): Uint8Array {
  return encodeVarint(BigInt((fieldNumber << 3) | wireType));
}

export function pbVarint(fieldNumber: number, value: bigint | number | boolean): Uint8Array {
  const v = typeof value === "boolean" ? (value ? 1n : 0n) : BigInt(value);
  if (v === 0n) return new Uint8Array(0);
  return concatBytes(encodeTag(fieldNumber, 0), encodeVarint(v));
}

export function pbBytes(fieldNumber: number, bytes: Uint8Array): Uint8Array {
  if (bytes.length === 0) return new Uint8Array(0);
  return concatBytes(encodeTag(fieldNumber, 2), encodeVarint(BigInt(bytes.length)), bytes);
}

export function pbBytesAlways(fieldNumber: number, bytes: Uint8Array): Uint8Array {
  return concatBytes(encodeTag(fieldNumber, 2), encodeVarint(BigInt(bytes.length)), bytes);
}

export function pbString(fieldNumber: number, value: string): Uint8Array {
  if (value.length === 0) return new Uint8Array(0);
  return pbBytes(fieldNumber, utf8(value));
}

interface PbField {
  fieldNumber: number;
  wireType: number;
  varint?: bigint;
  bytes?: Uint8Array;
}

function readVarint(buf: Uint8Array, pos: number): { value: bigint; next: number } {
  let value = 0n;
  let shift = 0n;
  let i = pos;
  while (i < buf.length) {
    const b = buf[i++];
    value |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) return { value, next: i };
    shift += 7n;
  }
  throw new Error("truncated protobuf varint");
}

export function decodePbFields(buf: Uint8Array): PbField[] {
  const fields: PbField[] = [];
  let pos = 0;
  while (pos < buf.length) {
    const tag = readVarint(buf, pos);
    pos = tag.next;
    const fieldNumber = Number(tag.value >> 3n);
    const wireType = Number(tag.value & 7n);
    if (wireType === 0) {
      const v = readVarint(buf, pos);
      pos = v.next;
      fields.push({ fieldNumber, wireType, varint: v.value });
    } else if (wireType === 2) {
      const len = readVarint(buf, pos);
      pos = len.next;
      const end = pos + Number(len.value);
      fields.push({ fieldNumber, wireType, bytes: buf.subarray(pos, end) });
      pos = end;
    } else if (wireType === 1) {
      pos += 8;
    } else if (wireType === 5) {
      pos += 4;
    } else {
      throw new Error(`unsupported protobuf wire type ${wireType}`);
    }
  }
  return fields;
}

// ---------------------------------------------------------------------------
// Offline Pure-PQC v3 signer & verifier backed by `POST /conformance/pqc`
// (real Rust `pq_identity` SLH-DSA-SHA2-256f + ML-DSA-87 + `x3dh` ML-KEM-1024
//  + RFC 9162 Merkle batches + `protocol` HMAC-SHA512; zero ECC anywhere)
// ---------------------------------------------------------------------------

async function pqcCall<T>(payload: Record<string, unknown>): Promise<T> {
  const res = await exports.default.fetch(`${ORIGIN}/conformance/pqc`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.CONFORMANCE_TOKEN}`,
      "content-type": "application/json",
    },
    body: JSON.stringify(payload),
  });
  const text = await res.text();
  if (res.status !== 200) {
    throw new Error(`conformance/pqc (${String(payload.action)}) failed ${res.status}: ${text}`);
  }
  return JSON.parse(text) as T;
}

export interface PqcIdentity {
  rootSeed: number;
  accountId: Uint8Array;
  accountIdHex: string;
  rootPk: Uint8Array;
}

const identityCache = new Map<number, PqcIdentity>();

export async function pqcIdentity(rootSeed: number): Promise<PqcIdentity> {
  const cached = identityCache.get(rootSeed);
  if (cached) return cached;
  const res = await pqcCall<{ account_id_hex: string; root_pk_b64: string }>({
    action: "identity",
    root_seed: rootSeed,
  });
  const id: PqcIdentity = {
    rootSeed,
    accountId: fromHex(res.account_id_hex),
    accountIdHex: res.account_id_hex,
    rootPk: base64Decode(res.root_pk_b64),
  };
  identityCache.set(rootSeed, id);
  return id;
}

export async function hashWriteTokenV3(token: Uint8Array): Promise<Uint8Array> {
  const res = await pqcCall<{ token_hash_hex: string }>({
    action: "hash_write_token",
    token_hex: hex(token),
  });
  return fromHex(res.token_hash_hex);
}

export interface SignedPublishV3 {
  request: Uint8Array;
  certB64: string;
  accountIdHex: string;
  spkIdHex: string;
  spkEkB64: string;
  manifestDigestHex: string;
  initialBatch?: {
    batchId: number;
    leafCount: number;
    merkleRootHex: string;
  };
}

export async function signPublishV3(params: {
  base?: { cert_seq: number; manifest_seq: number; max_batch_id: number | null };
  rootSeed: number;
  opSeed: number;
  certSeq: number;
  certIssuedAt: number;
  certExpiresAt: number;
  audience?: string;
  timestamp: number;
  manifestSeq: number;
  manifestIssuedAt?: number;
  manifestExpiresAt?: number;
  generation: number;
  compromiseRevoke?: boolean;
  notifyKey: Uint8Array;
  mode?: "install" | "resign";
  opkCount?: number;
  batchId?: number;
  spkEkB64?: string;
  batches?: { batchId: number; leafCount: number; merkleRootHex: string }[];
}): Promise<SignedPublishV3> {
  const res = await pqcCall<{
    request_b64: string;
    cert_b64: string;
    account_id_hex: string;
    spk_id_hex: string;
    spk_ek_b64: string;
    manifest_digest_hex: string;
    initial_batch: { batch_id: number; leaf_count: number; merkle_root_hex: string } | null;
  }>({
    action: "sign_publish_v3",
    expected_base: params.base ?? {cert_seq: 0, manifest_seq: 0, max_batch_id: null},
    root_seed: params.rootSeed,
    op_seed: params.opSeed,
    cert_seq: params.certSeq,
    cert_issued_at: params.certIssuedAt,
    cert_expires_at: params.certExpiresAt,
    audience: params.audience ?? AUDIENCE,
    timestamp: params.timestamp,
    manifest_seq: params.manifestSeq,
    manifest_issued_at: params.manifestIssuedAt ?? params.timestamp,
    manifest_expires_at: params.manifestExpiresAt ?? params.timestamp + 3_600_000,
    generation: params.generation,
    compromise_revoke: params.compromiseRevoke ?? false,
    notify_key_hex: hex(params.notifyKey),
    mode: params.mode ?? "install",
    opk_count: params.opkCount ?? 0,
    batch_id: params.batchId ?? 1,
    spk_ek_b64: params.spkEkB64,
    batches: (params.batches ?? []).map((b) => ({
      batch_id: b.batchId,
      leaf_count: b.leafCount,
      merkle_root_hex: b.merkleRootHex,
    })),
  });
  return {
    request: base64Decode(res.request_b64),
    certB64: res.cert_b64,
    accountIdHex: res.account_id_hex,
    spkIdHex: res.spk_id_hex,
    spkEkB64: res.spk_ek_b64,
    manifestDigestHex: res.manifest_digest_hex,
    initialBatch: res.initial_batch
      ? {
          batchId: res.initial_batch.batch_id,
          leafCount: res.initial_batch.leaf_count,
          merkleRootHex: res.initial_batch.merkle_root_hex,
        }
      : undefined,
  };
}

export async function signRefillPrekeysV3(params: {
  rootSeed: number;
  opSeed: number;
  certSeq: number;
  expectedBase?: { cert_seq: number; manifest_seq: number; max_batch_id: number };
  audience?: string;
  timestamp: number;
  generation: number;
  batchId: number;
  opkCount: number;
}): Promise<{
  request: Uint8Array;
  batchId: number;
  leafCount: number;
  merkleRootHex: string;
}> {
  const res = await pqcCall<{
    request_b64: string;
    batch_id: number;
    leaf_count: number;
    merkle_root_hex: string;
  }>({
    action: "sign_refill_prekeys_v3",
    expected_base: params.expectedBase ?? { cert_seq: params.certSeq, manifest_seq: 2, max_batch_id: 1 },
    root_seed: params.rootSeed,
    op_seed: params.opSeed,
    cert_seq: params.certSeq,
    audience: params.audience ?? AUDIENCE,
    timestamp: params.timestamp,
    generation: params.generation,
    batch_id: params.batchId,
    opk_count: params.opkCount,
  });
  return {
    request: base64Decode(res.request_b64),
    batchId: res.batch_id,
    leafCount: res.leaf_count,
    merkleRootHex: res.merkle_root_hex,
  };
}

export async function signGetOwnStateV3(rootSeed: number, opSeed: number, certSeq: number, operationId: Uint8Array): Promise<Uint8Array> {
  const res = await pqcCall<{ request_b64: string }>({
    action: "sign_get_own_state_v3", root_seed: rootSeed, op_seed: opSeed, cert_seq: certSeq,
    audience: AUDIENCE, timestamp: Date.now(), operation_id: hex(operationId),
  });
  return base64Decode(res.request_b64);
}

export async function signListInitialV3(params: {
  rootSeed: number;
  opSeed: number;
  certSeq: number;
  audience?: string;
  timestamp: number;
  afterId?: number;
  maxBytes?: number;
}): Promise<Uint8Array> {
  const res = await pqcCall<{ request_b64: string }>({
    action: "sign_list_initial_v3",
    root_seed: params.rootSeed,
    op_seed: params.opSeed,
    cert_seq: params.certSeq,
    audience: params.audience ?? AUDIENCE,
    timestamp: params.timestamp,
    after_id: params.afterId ?? 0,
    max_bytes: params.maxBytes ?? 0,
  });
  return base64Decode(res.request_b64);
}

export async function signAckInitialV3(params: {
  rootSeed: number;
  opSeed: number;
  certSeq: number;
  audience?: string;
  timestamp: number;
  ids: number[];
}): Promise<Uint8Array> {
  const res = await pqcCall<{ request_b64: string }>({
    action: "sign_ack_initial_v3",
    root_seed: params.rootSeed,
    op_seed: params.opSeed,
    cert_seq: params.certSeq,
    audience: params.audience ?? AUDIENCE,
    timestamp: params.timestamp,
    ids: params.ids,
  });
  return base64Decode(res.request_b64);
}

export async function signFetchSignedV3(params: {
  rootSeed: number;
  opSeed: number;
  certSeq: number;
  audience?: string;
  timestamp: number;
  afterSequence?: number;
  limit?: number;
  maxBytes?: number;
  ackUpToSequence?: number;
}): Promise<Uint8Array> {
  const res = await pqcCall<{ request_b64: string }>({
    action: "sign_fetch_signed_v3",
    root_seed: params.rootSeed,
    op_seed: params.opSeed,
    cert_seq: params.certSeq,
    audience: params.audience ?? AUDIENCE,
    timestamp: params.timestamp,
    after_sequence: params.afterSequence ?? 0,
    limit: params.limit ?? 10,
    max_bytes: params.maxBytes ?? 0,
    ack_up_to_sequence: params.ackUpToSequence ?? 0,
  });
  return base64Decode(res.request_b64);
}

export async function signAckMessagesV3(params: {
  rootSeed: number;
  opSeed: number;
  certSeq: number;
  audience?: string;
  timestamp: number;
  upToSequence: number;
}): Promise<Uint8Array> {
  const res = await pqcCall<{ request_b64: string }>({
    action: "sign_ack_messages_v3",
    root_seed: params.rootSeed,
    op_seed: params.opSeed,
    cert_seq: params.certSeq,
    audience: params.audience ?? AUDIENCE,
    timestamp: params.timestamp,
    up_to_sequence: params.upToSequence,
  });
  return base64Decode(res.request_b64);
}

export async function signRegisterWriteTokenV3(params: {
  rootSeed: number;
  opSeed: number;
  certSeq: number;
  audience?: string;
  timestamp: number;
  peerSlotId: Uint8Array;
  tokenHash: Uint8Array;
  grantVersion: number;
  pinActive?: boolean;
}): Promise<Uint8Array> {
  const res = await pqcCall<{ request_b64: string }>({
    action: "sign_register_write_token_v3",
    root_seed: params.rootSeed,
    op_seed: params.opSeed,
    cert_seq: params.certSeq,
    audience: params.audience ?? AUDIENCE,
    timestamp: params.timestamp,
    peer_slot_id_hex: hex(params.peerSlotId),
    token_hash_hex: hex(params.tokenHash),
    grant_version: params.grantVersion,
    pin_active: params.pinActive ?? true,
  });
  return base64Decode(res.request_b64);
}

export async function signRevokeWriteTokenV3(params: {
  rootSeed: number;
  opSeed: number;
  certSeq: number;
  audience?: string;
  timestamp: number;
  peerSlotId: Uint8Array;
  tokenHash?: Uint8Array;
  minGrantVersion: number;
  targetThroughVersion?: number;
}): Promise<Uint8Array> {
  const res = await pqcCall<{ request_b64: string }>({
    action: "sign_revoke_write_token_v3",
    root_seed: params.rootSeed,
    op_seed: params.opSeed,
    cert_seq: params.certSeq,
    audience: params.audience ?? AUDIENCE,
    timestamp: params.timestamp,
    peer_slot_id_hex: hex(params.peerSlotId),
    token_hash_hex: params.tokenHash ? hex(params.tokenHash) : undefined,
    min_grant_version: params.minGrantVersion,
    target_through_version: params.targetThroughVersion,
  });
  return base64Decode(res.request_b64);
}

export async function buildInitialV3(params: {
  senderRootSeed: number;
  recipientAccountIdHex: string;
  manifestDigestHex: string;
  spkIdHex: string;
  opkIdHex?: string;
  seedByte?: number;
  padContentBytes?: number;
}): Promise<{
  initialBytes: Uint8Array;
  request: Uint8Array;
  handshakeIdHex: string;
  rawByteLen: number;
}> {
  const res = await pqcCall<{
    initial_b64: string;
    request_b64: string;
    handshake_id_hex: string;
    raw_byte_len: number;
  }>({
    action: "build_initial_v3",
    sender_root_seed: params.senderRootSeed,
    recipient_account_id_hex: params.recipientAccountIdHex,
    manifest_digest_hex: params.manifestDigestHex,
    spk_id_hex: params.spkIdHex,
    opk_id_hex: params.opkIdHex,
    seed_byte: params.seedByte ?? 0x33,
    pad_content_bytes: params.padContentBytes ?? 0,
  });
  return {
    initialBytes: base64Decode(res.initial_b64),
    request: base64Decode(res.request_b64),
    handshakeIdHex: res.handshake_id_hex,
    rawByteLen: res.raw_byte_len,
  };
}

export async function signSubscribeV3(params: {
  rootSeed?: number;
  accountIdHex?: string;
  notifyKey: Uint8Array;
  notifyKeyGen: number;
  audience?: string;
  timestamp: number;
  nonce?: Uint8Array;
}): Promise<{
  headerValue: string;
  subBytes: Uint8Array;
  nonceHex: string;
  macHex: string;
}> {
  const res = await pqcCall<{
    header_value: string;
    sub_b64: string;
    nonce_hex: string;
    mac_hex: string;
  }>({
    action: "sign_subscribe_v3",
    root_seed: params.rootSeed,
    account_id_hex: params.accountIdHex,
    notify_key_hex: hex(params.notifyKey),
    notify_key_gen: params.notifyKeyGen,
    audience: params.audience ?? AUDIENCE,
    timestamp: params.timestamp,
    nonce_hex: params.nonce ? hex(params.nonce) : undefined,
  });
  return {
    headerValue: res.header_value,
    subBytes: base64Decode(res.sub_b64),
    nonceHex: res.nonce_hex,
    macHex: res.mac_hex,
  };
}

export function wsSubprotocolHeaderV3(
  headerValue: string,
  protocolName: "e2ee-notify.v3" | "notify.v3" = "e2ee-notify.v3",
): string {
  return `${protocolName}, ${headerValue}`;
}

export async function verifyClaimedBundleV3(params: {
  responseBytes: Uint8Array;
  pinnedCertB64?: string;
  audience?: string;
  nowMs: number;
  expectedAccountIdHex?: string;
  knownCertSeq?: number;
}): Promise<{
  ok: boolean;
  cert_seq: number;
  revoked_before_seq: number;
  has_cert: boolean;
  generation: number;
  spk_id_hex: string;
  manifest_digest_hex: string;
  has_opk: boolean;
  opk_batch_id: number | null;
  opk_leaf_index: number | null;
  opk_leaf_count: number | null;
  opk_id_hex: string | null;
}> {
  return pqcCall({
    action: "verify_claimed_bundle_v3",
    response_b64: base64Encode(params.responseBytes),
    pinned_cert_b64: params.pinnedCertB64,
    audience: params.audience ?? AUDIENCE,
    now_ms: params.nowMs,
    expected_account_id_hex: params.expectedAccountIdHex,
    known_cert_seq: params.knownCertSeq,
  });
}

export async function verifyManifestV3(params: {
  responseBytes: Uint8Array;
  pinnedCertB64?: string;
  audience?: string;
  nowMs: number;
  expectedAccountIdHex?: string;
  knownCertSeq?: number;
  requestedCertSeq?: number;
}): Promise<{
  ok: boolean;
  cert_seq: number;
  revoked_before_seq: number;
  has_cert: boolean;
  manifest_seq: number;
  generation: number;
  spk_id_hex: string;
  manifest_digest_hex: string;
  requested_cert_seq: number | null;
  requested_superseded_at: number | null;
}> {
  return pqcCall({
    action: "verify_manifest_v3",
    response_b64: base64Encode(params.responseBytes),
    pinned_cert_b64: params.pinnedCertB64,
    audience: params.audience ?? AUDIENCE,
    now_ms: params.nowMs,
    expected_account_id_hex: params.expectedAccountIdHex,
    known_cert_seq: params.knownCertSeq,
    requested_cert_seq: params.requestedCertSeq,
  });
}

// ---------------------------------------------------------------------------
// Unsigned v3 protobuf request encoders & response decoders
// ---------------------------------------------------------------------------

export function encodeGetManifestV3Request(
  accountId: Uint8Array,
  knownCertSeq = 0n,
  requestedCertSeq = 0n,
): Uint8Array {
  return concatBytes(
    pbBytes(1, accountId),
    pbVarint(2, knownCertSeq),
    pbVarint(3, requestedCertSeq),
  );
}

export function encodeClaimBundleV3Request(
  accountId: Uint8Array,
  knownCertSeq = 0n,
): Uint8Array {
  return concatBytes(pbBytes(1, accountId), pbVarint(2, knownCertSeq));
}

export function encodePushV3Request(params: {
  recipient: Uint8Array;
  header: Uint8Array;
  content: Uint8Array;
  writeToken: Uint8Array;
  carriedInitial?: Uint8Array;
  clientMessageId?: Uint8Array;
}): Uint8Array {
  const encryptedMessage = concatBytes(pbBytes(1, params.header), pbBytes(2, params.content));
  return concatBytes(
    pbBytes(1, params.recipient),
    pbBytesAlways(2, encryptedMessage),
    params.carriedInitial ? pbBytes(3, params.carriedInitial) : new Uint8Array(0),
    params.clientMessageId ? pbBytes(4, params.clientMessageId) : new Uint8Array(0),
    pbBytes(5, params.writeToken),
  );
}

export function decodeGetServerInfoV3Response(bytes: Uint8Array): {
  serverId: string;
  protocolVersion: number;
  serverTime: bigint;
} {
  let serverId = "";
  let protocolVersion = 0;
  let serverTime = 0n;
  for (const field of decodePbFields(bytes)) {
    if (field.fieldNumber === 1 && field.bytes) serverId = decodeUtf8(field.bytes);
    if (field.fieldNumber === 2 && field.varint !== undefined) {
      protocolVersion = Number(field.varint);
    }
    if (field.fieldNumber === 3 && field.varint !== undefined) serverTime = field.varint;
  }
  return { serverId, protocolVersion, serverTime };
}

export function decodePublishV3Response(bytes: Uint8Array): {
  notifyKeyGen: bigint;
  certSeq: bigint;
} {
  let notifyKeyGen = 0n;
  let certSeq = 0n;
  for (const field of decodePbFields(bytes)) {
    if (field.fieldNumber === 1 && field.varint !== undefined) notifyKeyGen = field.varint;
    if (field.fieldNumber === 2 && field.varint !== undefined) certSeq = field.varint;
  }
  return { notifyKeyGen, certSeq };
}

export function decodeRefillPrekeysV3Response(bytes: Uint8Array): {
  remainingOpks: number;
  liveBatches: number;
} {
  let remainingOpks = 0;
  let liveBatches = 0;
  for (const field of decodePbFields(bytes)) {
    if (field.fieldNumber === 11 && field.varint !== undefined) remainingOpks = Number(field.varint);
    if (field.fieldNumber === 12 && field.varint !== undefined) liveBatches = Number(field.varint);
  }
  return { remainingOpks, liveBatches };
}

export function decodeSendInitialV3Response(bytes: Uint8Array): {
  id: bigint;
  enqueuedAt: bigint;
} {
  let id = 0n;
  let enqueuedAt = 0n;
  for (const field of decodePbFields(bytes)) {
    if (field.fieldNumber === 1 && field.varint !== undefined) id = field.varint;
    if (field.fieldNumber === 2 && field.varint !== undefined) enqueuedAt = field.varint;
  }
  return { id, enqueuedAt };
}

export interface DecodedInitialMessageV3 {
  id: bigint;
  enqueuedAt: bigint;
  version: number;
  senderAccountId: Uint8Array;
  spkId: Uint8Array;
}

export function decodeListInitialMessagesV3Response(bytes: Uint8Array): {
  messages: DecodedInitialMessageV3[];
  hasMore: boolean;
  requiredBytes: number;
} {
  const messages: DecodedInitialMessageV3[] = [];
  let hasMore = false;
  let requiredBytes = 0;
  for (const field of decodePbFields(bytes)) {
    if (field.fieldNumber === 1 && field.bytes) {
      let id = 0n;
      let enqueuedAt = 0n;
      let version = 0;
      let senderAccountId: Uint8Array = new Uint8Array(0);
      let spkId: Uint8Array = new Uint8Array(0);
      for (const mf of decodePbFields(field.bytes)) {
        if (mf.fieldNumber === 1 && mf.varint !== undefined) id = mf.varint;
        if (mf.fieldNumber === 2 && mf.varint !== undefined) enqueuedAt = mf.varint;
        if (mf.fieldNumber === 3 && mf.bytes) {
          for (const bf of decodePbFields(mf.bytes)) {
            if (bf.fieldNumber === 3 && bf.varint !== undefined) version = Number(bf.varint);
            if (bf.fieldNumber === 4 && bf.bytes) senderAccountId = bf.bytes;
            if (bf.fieldNumber === 6 && bf.bytes) spkId = bf.bytes;
          }
        }
      }
      messages.push({ id, enqueuedAt, version, senderAccountId, spkId });
    } else if (field.fieldNumber === 2 && field.varint !== undefined) {
      hasMore = field.varint !== 0n;
    } else if (field.fieldNumber === 3 && field.varint !== undefined) {
      requiredBytes = Number(field.varint);
    }
  }
  return { messages, hasMore, requiredBytes };
}

export function decodeAckInitialMessagesV3Response(bytes: Uint8Array): number {
  for (const field of decodePbFields(bytes)) {
    if (field.fieldNumber === 1 && field.varint !== undefined) return Number(field.varint);
  }
  return 0;
}

export function decodePushV3Response(bytes: Uint8Array): bigint {
  for (const field of decodePbFields(bytes)) {
    if (field.fieldNumber === 1 && field.varint !== undefined) return field.varint;
  }
  return 0n;
}

export interface DecodedEnvelopeV3 {
  sequence: bigint;
  tokenHash: Uint8Array;
  header?: Uint8Array;
  content?: Uint8Array;
  carriedInitial?: DecodedInitialMessageV3;
}

export function decodeFetchSignedV3Response(bytes: Uint8Array): {
  messages: DecodedEnvelopeV3[];
  hasMore: boolean;
} {
  const messages: DecodedEnvelopeV3[] = [];
  let hasMore = false;
  for (const field of decodePbFields(bytes)) {
    if (field.fieldNumber === 1 && field.bytes) {
      let sequence = 0n;
      let tokenHash: Uint8Array = new Uint8Array(0);
      let header: Uint8Array | undefined;
      let content: Uint8Array | undefined;
      let enqueuedAt = 0n;
      let carriedInitial: DecodedInitialMessageV3 | undefined;
      for (const ef of decodePbFields(field.bytes)) {
        if (ef.fieldNumber === 1 && ef.varint !== undefined) sequence = ef.varint;
        if (ef.fieldNumber === 2 && ef.bytes) tokenHash = ef.bytes;
        if (ef.fieldNumber === 3 && ef.bytes) {
          for (const mf of decodePbFields(ef.bytes)) {
            if (mf.fieldNumber === 1 && mf.bytes) header = mf.bytes;
            if (mf.fieldNumber === 2 && mf.bytes) content = mf.bytes;
          }
        }
        if (ef.fieldNumber === 5 && ef.varint !== undefined) enqueuedAt = ef.varint;
        if (ef.fieldNumber === 4 && ef.bytes) {
          let id = 0n;
          let enqueuedAt = 0n;
          let version = 0;
          let senderAccountId: Uint8Array = new Uint8Array(0);
          let spkId: Uint8Array = new Uint8Array(0);
          for (const imf of decodePbFields(ef.bytes)) {
            if (imf.fieldNumber === 1 && imf.varint !== undefined) id = imf.varint;
            if (imf.fieldNumber === 2 && imf.varint !== undefined) enqueuedAt = imf.varint;
            if (imf.fieldNumber === 3 && imf.varint !== undefined) version = Number(imf.varint);
            if (imf.fieldNumber === 4 && imf.bytes) senderAccountId = imf.bytes;
            if (imf.fieldNumber === 6 && imf.bytes) spkId = imf.bytes;
          }
          carriedInitial = { id, enqueuedAt, version, senderAccountId, spkId };
        }
      }
      if (carriedInitial) carriedInitial.enqueuedAt = enqueuedAt;
      messages.push({ sequence, tokenHash, header, content, carriedInitial });
    } else if (field.fieldNumber === 2 && field.varint !== undefined) {
      hasMore = field.varint !== 0n;
    }
  }
  return { messages, hasMore };
}

export function decodeAckMessagesV3Response(bytes: Uint8Array): bigint {
  for (const field of decodePbFields(bytes)) {
    if (field.fieldNumber === 1 && field.varint !== undefined) return field.varint;
  }
  return 0n;
}

export function decodeRevokeWriteTokenV3Response(bytes: Uint8Array): number {
  for (const field of decodePbFields(bytes)) {
    if (field.fieldNumber === 1 && field.varint !== undefined) return Number(field.varint);
  }
  return 0;
}

export function decodeNotificationV3(bytes: Uint8Array): {
  message?: boolean;
  initialMessage?: boolean;
  notifyKeyRotated?: bigint;
} {
  for (const field of decodePbFields(bytes)) {
    if (field.fieldNumber === 1 && field.varint !== undefined) {
      return { message: field.varint !== 0n };
    }
    if (field.fieldNumber === 2 && field.varint !== undefined) {
      return { initialMessage: field.varint !== 0n };
    }
    if (field.fieldNumber === 3 && field.varint !== undefined) {
      return { notifyKeyRotated: field.varint };
    }
  }
  return {};
}

/**
 * Decodes `handshake.v3.ErrorDetail` from Connect JSON error `details[0].value` (standard unpadded
 * base64 protobuf): `1 = CERT_EXPIRED`, `2 = STALE_CERT_SEQ`, `3 = CERT_EQUIVOCATION`.
 */
export function decodeErrorDetailReason(json: {
  details?: { type: string; value: string }[];
}): number | null {
  const detail = json.details?.find((d) => d.type === "handshake.v3.ErrorDetail");
  if (!detail) return null;
  const padded = detail.value + "=".repeat((4 - (detail.value.length % 4)) % 4);
  const raw = base64Decode(padded);
  for (const field of decodePbFields(raw)) {
    if (field.fieldNumber === 1 && field.varint !== undefined) {
      return Number(field.varint);
    }
  }
  return 0;
}

// ---------------------------------------------------------------------------
// `attachment.v1` protobuf codecs (unchanged)
// ---------------------------------------------------------------------------

export function encodeStartUploadRequest(chunks: number, deleteHash: Uint8Array): Uint8Array {
  return concatBytes(pbVarint(2, chunks), pbBytes(6, deleteHash));
}

export function decodeStartUploadResponse(bytes: Uint8Array): {
  id: Uint8Array;
  uploadToken: Uint8Array;
  expires: bigint;
} {
  let id: Uint8Array = new Uint8Array(0);
  let uploadToken: Uint8Array = new Uint8Array(0);
  let expires = 0n;
  for (const field of decodePbFields(bytes)) {
    if (field.fieldNumber === 1 && field.bytes) id = field.bytes;
    if (field.fieldNumber === 2 && field.bytes) uploadToken = field.bytes;
    if (field.fieldNumber === 3 && field.varint !== undefined) expires = field.varint;
  }
  return { id, uploadToken, expires };
}

export function encodePutChunkRequest(
  id: Uint8Array,
  uploadToken: Uint8Array,
  index: number,
  data: Uint8Array,
): Uint8Array {
  return concatBytes(
    pbBytes(1, id),
    pbBytes(2, uploadToken),
    pbVarint(3, index),
    pbBytes(4, data),
  );
}

export function encodeGetChunkRequest(id: Uint8Array, index: number): Uint8Array {
  return concatBytes(pbBytes(1, id), pbVarint(2, index));
}

export function decodeGetChunkResponse(bytes: Uint8Array): {
  data: Uint8Array;
  uploaded: boolean;
} {
  let data: Uint8Array = new Uint8Array(0);
  let uploaded = false;
  for (const field of decodePbFields(bytes)) {
    if (field.fieldNumber === 1 && field.bytes) data = field.bytes;
    if (field.fieldNumber === 2 && field.varint !== undefined) uploaded = field.varint !== 0n;
  }
  return { data, uploaded };
}

export function encodeDeleteAttachmentRequest(
  id: Uint8Array,
  token: Uint8Array,
  onlyIfIncomplete = false,
): Uint8Array {
  return onlyIfIncomplete
    ? concatBytes(pbBytes(1, id), pbBytes(2, token), pbVarint(3, 1n))
    : concatBytes(pbBytes(1, id), pbBytes(2, token));
}

// ---------------------------------------------------------------------------
// HTTP & Connect helpers against the Worker under test
// ---------------------------------------------------------------------------

export async function signInCookie(
  password = env.PASSWORD,
  clientIp = "198.51.100.1",
): Promise<string> {
  const res = await exports.default.fetch(`${ORIGIN}/auth/password`, {
    method: "POST",
    headers: {
      "Sec-Fetch-Site": "same-origin",
      "CF-Connecting-IP": clientIp,
    },
    body: password,
  });
  if (res.status !== 200) {
    throw new Error(`sign-in failed with ${res.status}: ${await res.text()}`);
  }
  const setCookie = res.headers.get("set-cookie");
  if (!setCookie) throw new Error("missing set-cookie header");
  return setCookie.split(";")[0];
}

export async function connectPost(
  path: string,
  body: Uint8Array | ReadableStream<Uint8Array>,
  cookie?: string,
  fetcher: { fetch: typeof exports.default.fetch } = exports.default,
  extraHeaders?: Record<string, string>,
): Promise<Response> {
  const headers = new Headers({
    "content-type": "application/proto",
    "connect-protocol-version": "1",
  });
  if (cookie) headers.set("cookie", cookie);
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) headers.set(k, v);
  }
  return fetcher.fetch(`${ORIGIN}${path}`, {
    method: "POST",
    headers,
    body,
  });
}
