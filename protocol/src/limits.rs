//! The single source of the v3 wire size budgets: every route's `max_body` (§6.1 of the
//! Pure-PQC v3 specification), the message size caps the servers enforce, and the WebSocket
//! `/notifications` subscription header caps (§6.2).
//!
//! Front Workers reject a request body above its route's `max_body` before reading it (see
//! `connect::ProcedureV3::max_body` with the `connect` feature); the servers check the same caps
//! again, so a misconfigured front end cannot let a larger body through.

/// One kibibyte.
pub const KIB: usize = 1024;
/// One mebibyte.
pub const MIB: usize = 1024 * KIB;

/// `handshake.v3/GetServerInfoV3`: an empty request.
pub const GET_SERVER_INFO_V3_MAX_BODY: usize = KIB;
/// `handshake.v3/GetManifestV3`: `(account_id[32], known_cert_seq, requested_cert_seq)`.
pub const GET_MANIFEST_V3_MAX_BODY: usize = 4 * KIB;
/// The signed active-key owner read.
pub const GET_OWN_STATE_V3_MAX_BODY: usize = 12 * KIB;
/// `handshake.v3/ClaimBundleV3`: `(account_id[32], known_cert_seq)`.
pub const CLAIM_BUNDLE_V3_MAX_BODY: usize = 4 * KIB;
/// `handshake.v3/ListInitialMessagesV3`: 4,627-byte `ML-DSA-87` signature, cursor and
/// `max_bytes`.
pub const LIST_INITIAL_MESSAGES_V3_MAX_BODY: usize = 12 * KIB;
/// `handshake.v3/AckInitialMessagesV3`: 4,627-byte signature and up to
/// [`MAX_ACK_INITIAL_IDS`] IDs.
pub const ACK_INITIAL_MESSAGES_V3_MAX_BODY: usize = 16 * KIB;
/// `handshake.v3/SendInitialV3`: one initial message of at most [`MAX_INITIAL_MESSAGE_SIZE`].
pub const SEND_INITIAL_V3_MAX_BODY: usize = 32 * KIB;
/// `handshake.v3/PublishV3`: ~52 KB `SLH-DSA-SHA2-256f` certificate, ~105 KB 64-OPK batch and
/// ~10 KB of SPK, manifest and signatures.
pub const PUBLISH_V3_MAX_BODY: usize = 256 * KIB;
/// `handshake.v3/RefillPrekeysV3`: ~105 KB 64-OPK batch, its signature and the request's.
pub const REFILL_PREKEYS_V3_MAX_BODY: usize = 256 * KIB;
/// `mailbox.v3/FetchSignedV3`: 4,627-byte signature, cursor and prefix ACK.
pub const FETCH_SIGNED_V3_MAX_BODY: usize = 12 * KIB;
/// `mailbox.v3/AckMessagesV3`: 4,627-byte signature and sequence.
pub const ACK_MESSAGES_V3_MAX_BODY: usize = 12 * KIB;
/// `mailbox.v3/RegisterWriteTokenV3`: 4,627-byte signature, slot, token hash and version.
pub const REGISTER_WRITE_TOKEN_V3_MAX_BODY: usize = 12 * KIB;
/// `mailbox.v3/RevokeWriteTokenV3`: 4,627-byte signature, slot and floor.
pub const REVOKE_WRITE_TOKEN_V3_MAX_BODY: usize = 12 * KIB;
/// `mailbox.v3/PushV3`: [`MAX_INLINE_MESSAGE_SIZE`] of header and content plus a carried
/// initial message of at most [`MAX_INITIAL_MESSAGE_SIZE`] (88 KiB combined) and framing.
pub const PUSH_V3_MAX_BODY: usize = 96 * KIB;

/// `attachment.v1/StartUpload`: chunk count and 32-byte delete hash.
pub const START_UPLOAD_MAX_BODY: usize = 4 * KIB;
/// `attachment.v1/PutChunk`: up to [`crate::attachment::MAX_CHUNK_SIZE`] (2 MiB) plus ID, token,
/// chunk index, and protobuf framing.
pub const PUT_CHUNK_MAX_BODY: usize = crate::attachment::MAX_CHUNK_SIZE + 4 * KIB;
/// `attachment.v1/GetChunk`: 16-byte ID and chunk index.
pub const GET_CHUNK_MAX_BODY: usize = 4 * KIB;
/// `attachment.v1/DeleteAttachment`: 16-byte ID, 16-byte token, and flag.
pub const DELETE_ATTACHMENT_MAX_BODY: usize = 4 * KIB;

/// Largest encoded `InitialBodyV3`, standalone or carried: 24 KiB.
pub const MAX_INITIAL_MESSAGE_SIZE: usize = 24 * KIB;
/// Largest `header + content` of an inline mailbox message: 64 KiB.
pub const MAX_INLINE_MESSAGE_SIZE: usize = 64 * KIB;
/// Largest encrypted ratchet header: 8 KiB (an `ML-KEM-1024` turn header is ~3.2 KB).
pub const MAX_HEADER_SIZE: usize = 8 * KIB;
/// Minimum non-zero response byte budget of `ListInitialMessagesV3` (covers `has_more` (2 bytes) +
/// `required_bytes` (tag + at most 3-byte varint for a 24 KiB initial message = 4 bytes)).
pub const MIN_LIST_INITIAL_BYTES: usize = 6;
/// Largest response byte budget of `ListInitialMessagesV3`: 1 MiB.
pub const MAX_LIST_INITIAL_BYTES: usize = MIB;
/// Minimum non-zero response byte budget of `FetchSignedV3` (covers `has_more` metadata).
pub const MIN_FETCH_BYTES: usize = 2;
/// Largest response byte budget of `FetchSignedV3`: 1 MiB.
pub const MAX_FETCH_BYTES: usize = MIB;
/// Most inbox IDs in one `AckInitialMessagesV3`.
pub const MAX_ACK_INITIAL_IDS: usize = 100;
/// Most batch re-signatures in one `PublishV3` (every outstanding batch of a generation).
pub const MAX_BATCH_RESIGNATURES: usize = x3dh::MAX_OPK_BATCHES_PER_GENERATION;

/// Largest `Sec-WebSocket-Protocol` subscription header the edge accepts on `/notifications`.
pub const NOTIFICATIONS_MAX_HEADER_BYTES: usize = 2560;
/// Largest decoded `SubscribeRequest` the edge accepts on `/notifications`.
pub const NOTIFICATIONS_MAX_DECODED_BYTES: usize = 1536;

const _: () = {
    assert!(MAX_INLINE_MESSAGE_SIZE + MAX_INITIAL_MESSAGE_SIZE <= 88 * KIB);
    assert!(PUSH_V3_MAX_BODY > MAX_INLINE_MESSAGE_SIZE + MAX_INITIAL_MESSAGE_SIZE);
    assert!(SEND_INITIAL_V3_MAX_BODY > MAX_INITIAL_MESSAGE_SIZE);
    assert!(NOTIFICATIONS_MAX_DECODED_BYTES * 4 / 3 <= NOTIFICATIONS_MAX_HEADER_BYTES);
};

#[cfg(feature = "server")]
const _: () = {
    assert!(MAX_INITIAL_MESSAGE_SIZE == storage::MAX_INITIAL_MESSAGE_SIZE);
    assert!(MAX_INLINE_MESSAGE_SIZE == storage::MAX_INLINE_MESSAGE_SIZE);
    assert!(MAX_HEADER_SIZE == storage::MAX_HEADER_SIZE);
    assert!(MIN_LIST_INITIAL_BYTES == storage::MIN_LIST_INITIAL_BYTES);
    assert!(MAX_LIST_INITIAL_BYTES == storage::MAX_LIST_INITIAL_BYTES);
    assert!(MIN_FETCH_BYTES == storage::MIN_FETCH_BYTES);
};

const _: () = assert!(MAX_HEADER_SIZE == party::MAX_HEADER_SIZE);
