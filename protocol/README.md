The E2EE chat's Pure-PQC v3 wire protocol: the **handshake** service (`proto/handshake_v3.proto`, module [`handshake_v3`]), the sealed-sender-lite unified **mailbox** service (`proto/mailbox_v3.proto`, module [`mailbox_v3`]), sender-blind **notifications** (`proto/notify_v3.proto`, module [`notify_v3`]), the **attachment** service (`proto/attachment.proto`, module [`attachment`]), and encrypted chat **content** (`proto/content.proto`, module [`content`]), with shared authentication helpers ([`auth`]) and single-source route size budgets ([`limits`]).

The **handshake** service authenticates accounts with two-tier NIST Category-5 pure post-quantum identities: a 64-byte `SLH-DSA-SHA2-256f` root identity certifies a rotating 2,592-byte `ML-DSA-87` operational key in a `DelegationCert`, which signs capability manifests, `ML-KEM-1024` signed prekeys, RFC 9162 `SHA-512` Merkle one-time prekey batches (up to 64 keys per signature), and every authenticated HTTP RPC under its own FIPS 204 context string. `GetManifestV3` supports `known_cert_seq` omission and `requested_cert_seq` lookup of unexpired superseded certificates (without ever exposing `notify_key`), `PublishV3` supports graceful rotation with atomic prekey re-signing as well as compromise revocation, and `ListInitialMessagesV3` enforces a 1 MiB response byte budget before marking rows listed.

The **mailbox** service keeps one unified monotonic sequence queue per recipient account without exposing the sender on `PushV3` or `Notification`. Senders authorize pushes with a 32-byte deniable write token (hashed with domain-separated `SHA-512` at the protocol boundary), which the recipient registers or revokes per opaque peer slot (`RegisterWriteTokenV3`, `RevokeWriteTokenV3`). Recipients fetch pages with `FetchSignedV3` (carrying an optional piggybacked monotonic prefix ACK) and acknowledge prefixes explicitly with `AckMessagesV3`. Inline envelopes allow up to 64 KiB of header and content plus a carried `InitialMessageV3` of up to 24 KiB.

**Notifications** let a client learn immediately that a message or initial message arrived without polling: it subscribes 0-RTT over WebSocket `/notifications` using an `HMAC-SHA512`-authenticated `SubscribeRequest` keyed by the private `notify_key` registered on `PublishV3` (rotated with `notify_key_gen` on every publish), and receives sender-blind hints (`Notification`).

The **attachment** service carries files encrypted by their sender under a random key and uploaded in chunks of at most 2 MiB; a message gives the recipients the attachment's ID and key so the server only sees ciphertext. Each attachment uses a random upload token (for uploading chunks) and a key-derived delete token (for deletion by any peer holding the key).

The services run over plain HTTP with the [Connect protocol](https://connectrpc.com/docs/protocol) (module `connect`, enabled by the `connect` feature), carrying typed `handshake.v3.ErrorDetail` reasons so clients distinguish [`ErrorKind::CertExpired`] from [`ErrorKind::StaleCertSeq`]. For each service there is a client trait ([`HandshakeV3`](handshake_v3::HandshakeV3), [`MailboxV3`](mailbox_v3::MailboxV3), [`Attachments`](attachment::Attachments), each with a `?Send` `Local*` variant), and with the `server` feature, the server logic over the `storage` traits.

# Features

- **protox** (default): compile the `.proto` files with [protox](https://crates.io/crates/protox); without it, `protoc` must be installed.
- **serde**: derive `serde::Serialize` and `serde::Deserialize` on the message types.
- **server**: the servers' logic (`handshake_v3::HandshakeV3Server`, `mailbox_v3::MailboxV3Server`, `attachment::AttachmentServer`, `notify_v3::authenticate_subscription`).
- **connect**: Connect clients over any HTTP client, and call handling inside any HTTP server (module `connect`); no I/O of its own, so it builds for `wasm32-unknown-unknown` (browser applications supply a `getrandom` backend such as `wasm_js`, while check-only library builds can use `--cfg getrandom_backend="custom"`).


The initial greeting admits 8,192 application bytes. Its authenticated inner header adds
4,703 bytes, giving a maximum 12,895-byte inner plaintext. The independent 24,576-byte
limit applies to the encoded `InitialBodyV3`, including the KEM fields and encrypted first
message. Inbox delivery adds a relay ID, enqueue time and protobuf framing. Listing charges
these bytes and the encoded `has_more` flag. Mailbox delivery uses the envelope's enqueue time.
