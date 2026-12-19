# About

![The web client: a Pure-PQC v3 chat with read receipts, a file, an image, a voice message, and audio/video calls](image/screenshot.png)

**Cryptographic posture (Pure-PQC v3)**: **NIST Category-5 pure post-quantum cryptography** across the entire application layer and `Cargo.lock`, with zero elliptic-curve or RSA primitives (permanently enforced in CI):

- **Root identity & delegation**: `SLH-DSA-SHA2-256f` (FIPS 205) 64-byte root keys certifying rotating `ML-DSA-87` (FIPS 204) operational signing keys and certified `ML-KEM-1024` deniable identity keys (90-day TTL, silent day-50 renewal, graceful rotation and compromise revocation).
- **Key agreement & continuous ratchet**: Pure-PQC `ML-KEM-1024` (FIPS 203) deniable 1.5-RTT implicit-KEM handshake (zero signatures over handshake transcripts or messages) with RFC 9162 `SHA-512` Merkle one-time prekey batches and an every-turn causal `ML-KEM-1024` Double Ratchet (`ratchetx2 1.0.0`).
- **Symmetric primitives & hashing**: `SHA-512` / `HKDF-SHA512` / `HMAC-SHA512`, `XChaCha20-Poly1305` / `AES-256-GCM`, and `Argon2id`.
- *Scope note*: While `ML-KEM-1024`, `ML-DSA-87`, and `SHA-512` align with NSA CNSA 2.0 Category-5 selections, NSA CNSA 2.0 explicitly excludes `SLH-DSA`, so this suite is described accurately as **NIST Category-5 pure-PQC** (not strict CNSA 2.0). Both root and operational keys reside in the same unlocked browser vault (the two-tier design provides a compact 64-byte hash-based root identity for invite links/QR codes and fast runtime signing, not hardware compartmentalization). Edge TLS and WebPKI certificates remain outside the application layer.

Applications and workers:

- **[E2EE chat Worker](e2ee_chat_worker/README.md)**: the chat server as a Cloudflare Worker, over Connect (`handshake.v3`, `mailbox.v3`, `notify.v3`, `attachment.v1`), storing state in `IdentityV3` / `AttachmentV2` Durable Objects and encrypted attachment chunks in R2, and serving the web client
- **[E2EE chat web client](e2ee_chat_web/README.md)**: the web client, in Leptos: keys, operational delegation certificates, and sessions stay in the browser in a Vault v4 IndexedDB store sealed by a passphrase
- **`e2ee_chat_signer`**: dedicated `O3`-optimized ephemeral `SLH-DSA-SHA2-256f` root-signer Web Worker (`slh_signer`)
- **`e2ee_chat_kdf`**: ephemeral Argon2id passphrase KDF Web Worker (`vault_kdf`)
- **[`e2ee_chat_preview`](e2ee_chat_preview/README.md)**: sandboxed in-browser file preview Web Workers (PDF, audio metadata, regex search, Mermaid diagrams, Markdown/slides, tree-sitter code highlighting)

The TUI chat client, `e2ee_chat_client`, is archived: its last version is at the tag [`archive/e2ee_chat_client`](https://github.com/kingwingfly/ratchetx2/tree/archive/e2ee_chat_client/e2ee_chat_client) (it uses the removed legacy v1 wire protocol; the last v1-compatible Worker and web client are preserved at [`archive/legacy-v1`](https://github.com/kingwingfly/ratchetx2/tree/archive/legacy-v1)).

Libraries; only `ratchetx2` (`1.0.0`) is published on crates.io:

- **[ratchetx2](ratchetx2/README.md)** (`1.0.0`): pure post-quantum `ML-KEM-1024` every-turn causal Double Ratchet
- **`pq_identity`**: two-tier pure-PQC identity (`SLH-DSA-SHA2-256f` root + rotating `ML-DSA-87` operational keys + certified `ML-KEM-1024` deniable identity keys), 90-day delegation certificates, anti-equivocation pinning, and RFC 9162 `SHA-512` Merkle OPK batch trees (replaces the removed `xeddsa` crate)
- **[x3dh](x3dh/README.md)**: Pure-PQC v3 deniable 1.5-RTT implicit-KEM key agreement over `ML-KEM-1024`, `ML-DSA-87`, and Merkle OPK batches, without I/O
- **[party](party/README.md)**: a chat party: `ratchetx2 1.0.0` double ratchet with pre-decapsulation header encryption and the `party.v3` encrypted message format
- **[storage](storage/README.md)**: what the servers store, as traits over typed Pure-PQC v3 records, with an in-memory backend and conformance suites
- **[protocol](protocol/README.md)**: the Pure-PQC v3 handshake, mailbox, notification, and attachment protocol (protobuf), its client traits, the servers' logic, and Connect over any HTTP stack
- **[session](session/README.md)**: the client flow: operational certificate rotation and compromise revocation, prekeys, start or accept sessions, send and receive

All are pure Rust with zero elliptic-curve or RSA dependencies and build for `wasm32-unknown-unknown`, so a client can run in the browser and the servers' logic in e.g. a Cloudflare Worker, over a storage backend of its own, as the web client and the Worker do.
