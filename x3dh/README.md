Pure post-quantum deniable 1.5-RTT key agreement (`pqake` / `x3dh` v3), without I/O.

Alice and Bob establish a NIST Category-5 pure-PQC session using `ML-KEM-1024` (FIPS 203),
`ML-DSA-87` (FIPS 204, for prekeys/manifests only), `SLH-DSA-SHA2-256f` root delegation
certificates (FIPS 205, via [`pq_identity`]), `SHA-512` / `HKDF-SHA512` / `HMAC-SHA512`, and
RFC 9162 `SHA-512` Merkle one-time prekey batches. Zero elliptic-curve or RSA primitives are
used, and **zero digital signatures** are ever produced over handshake transcripts or messages,
giving full offline deniability to both parties.

# Three-Flight Deniable Implicit-KEM Handshake

1. **Flight 1 — Stage-1 Outer Bootstrap (`TH_pre`)**: Alice verifies Bob's [`RawPrekeyBundle`]
   against the verified manifest (`SPK` signature + optional `OPK` RFC 9162 Merkle inclusion proof
   and batch signature), encapsulates to `SPK_B` (and optional `OPK_B`), generates her Turn-1
   ephemeral `ML-KEM-1024` keypair `(dk_A1, ek_A1)`, computes `TH_pre` strictly from clear outer
   fields plus Bob's pinned `root_pk_B`, and derives Stage-1 bootstrap keys
   `(RK_0, CK_A1, HK_A1, NHK_B1, WT_A_to_B, WT_B_to_A, pre_master_secret)` via
   `HKDF-SHA512(salt = TH_pre, ikm = ss_spk || ss_opk)`. Alice encrypts an **unsigned**
   [`InitialInnerPayload`] (`cert_seq_a`, `cert_digest_a`, `user_payload <= 8192`) as Turn-1
   message `#0` under the Stage-1 bootstrap `Party`.
2. **Flight 2 — Implicit-KEM Challenge (`TH_auth`)**: Bob calls [`LocalPrekeys::accept_provisional`]
   (without consuming any OPK or mutating replay state), decrypts `first_message`, verifies Alice's
   `DelegationCert` (extracting Alice's certified `ik_kem_pk_A`), and calls
   [`ProvisionalAccept::issue_challenge`]. Bob encapsulates `(ct_ik_a, ss_ik_a)` to `ik_kem_pk_A`
   and `(ct_eph, ss_eph)` to `ek_A1`, mints a fresh Turn-2 `(dk_B2, ek_B2)`, computes `TH_auth`,
   derives mutually authenticated Stage-2 keys ([`AuthenticatedAgreement`]) from
   `HKDF-SHA512(salt = TH_auth, ikm = pre_master_secret || ss_eph || ss_ik_a)`, and sends
   [`HandshakeChallenge`] (`confirm_tag_B`) inside the Stage-1 bootstrap `Party` via `WT_B_to_A`.
3. **Flight 3 — Key Confirmation & Commit**: Alice calls [`InitiatorPending::complete_challenge`],
   decapsulating `ct_ik_a` (with `ik_kem_sk_A`) and `ct_eph` (with `dk_A1`, then destroying `dk_A1`),
   verifying `confirm_tag_B` in constant time, and sending [`HandshakeConfirm`] (`confirm_tag_A`)
   encrypted inside the Stage-2 authenticated `Party` via `WT_A_to_B_auth`. Bob decrypts Flight 3,
   verifies `confirm_tag_A` via [`PendingResponderChallenge::verify_confirm`], and only then calls
   [`LocalPrekeys::confirm`] to consume the OPK (if used) or record `SHA-512(ct_spk)` (if SPK-only).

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
