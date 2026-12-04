Pure post-quantum 1-RTT key agreement (`pqake` / `x3dh` v3), without I/O.

Alice and Bob establish a NIST Category-5 pure-PQC session using `ML-KEM-1024` (FIPS 203),
`ML-DSA-87` (FIPS 204), `SLH-DSA-SHA2-256f` root delegation certificates (FIPS 205, via
[`pq_identity`]), `SHA-512` / `HKDF-SHA512`, and RFC 9162 `SHA-512` Merkle one-time prekey
batches. Zero elliptic-curve or RSA primitives are used.

# Two-Stage Non-Circular Handshake

1. **Stage 1 — Outer Bootstrap (`TH_pre`)**: Alice verifies Bob's [`RawPrekeyBundle`] against the verified manifest (`SPK`
   signature + optional `OPK` RFC 9162 Merkle inclusion proof and batch signature), encapsulates
   to `SPK_B` (and optional `OPK_B`), generates her Turn-1 receiving `ML-KEM-1024` keypair
   `(dk_A1, ek_A1)`, computes `TH_pre` strictly from clear outer fields plus Bob's pinned
   `root_pk_B`, and derives `(RK_0, CK_A1, HK_A1, NHK_B1, WT_A_to_B, WT_B_to_A)` via
   `HKDF-SHA512(salt = TH_pre, ikm = ss_spk || ss_opk)` alongside 128-byte role-ordered
   associated data `AD = account_id_A || account_id_B || TH_pre`.
2. **Stage 2 — Encrypted Sender Authentication (`TH_full`)**: Alice signs
   `TH_full = SHA-512(b"pqake.v3/th-full\0" || TH_pre || u64be(cert_seq_A) || cert_digest_A || SHA-512(user_payload))`
   with her `ML-DSA-87` operational key (`ctx = b"pqake.v3/initiator-auth"`), encodes
   [`InitialInnerPayload`] (`user_payload.len() <= 8192`), and encrypts it as Turn-1 message `#0`
   under `CK_A1` / `HK_A1` / `AD`.
3. **Provisional Responder Flow**: Bob calls [`LocalPrekeys::accept_provisional`], which checks
   cheap bounds and the per-generation SPK-only replay cache (`SHA-512(ct_spk)`, bounded by
   [`MAX_CONFIRMED_PER_GENERATION`]) and decapsulates **without** consuming the OPK or mutating
   replay state. Only after Bob decrypts `first_message`, verifies Alice's `DelegationCert`, and
   verifies Stage-2 sender auth ([`ProvisionalAccept::authenticate`]) does he call
   [`LocalPrekeys::confirm`] to consume the OPK (if used) or record `SHA-512(ct_spk)` (if
   SPK-only).

# Features

- **`prost`**: portable protobuf persistence format for [`LocalPrekeys`] (`package x3dh.v3`) with
  `ZeroizeOnDrop` and secret-redacting `Debug`, compiled with pure-Rust `protox` so `protoc` is
  not required.
- **`prost-protoc`**: same protobuf persistence format compiled using system `protoc` instead of
  `protox`.
- **`protox`**: pure-Rust protobuf compiler backend (implies `prost-protoc`).
- **`serde`**: serialization for handshake structures and [`LocalPrekeys`] (with bounded
  deserialization validation).

On `wasm32-unknown-unknown`, enable `getrandom`'s `wasm_js` feature in the final application.
