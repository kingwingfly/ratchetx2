# Changelog

All notable changes to the `ratchetx2` crate will be documented in this file.

This project adheres to [Semantic Versioning](https://semver.org).

<!--
Note: In this file, do not use the hard wrap in the middle of a sentence for compatibility with GitHub comment style markdown rendering.
-->

## [Unreleased]

## [1.0.0]

Complete rewrite to a NIST Category-5 **pure post-quantum `ML-KEM-1024` every-turn causal Double Ratchet** (Pure-PQC v3) with zero elliptic-curve dependencies.

### Breaking changes

- Removed all X25519 / ECC code and dependencies (`curve25519-dalek`, `DhPrivateKey`, `DH_KEY_LENGTH`, `DhRootRatchet`, `SharedKeys`, `Ratchet::alice`, `Ratchet::bob`, `step_dh_root`, `step_dh_root_with`, `step_message_ratchet_sender`, `step_message_ratchet_receiver`).
- Removed sidecar `pq::KemRatchet`, `PqSuite`, `KemRatchetConfig`, `ml-kem-768`, `ml-kem-1024`, and `pq` feature flags; FIPS 203 `ML-KEM-1024` (`ml-kem`) is now unconditional.
- Upgraded all hashing, KDF, and MAC primitives from `SHA-256` to **`SHA-512` / `HKDF-SHA512` / `HMAC-SHA512`** with domain-separated `ratchetx2.v3/*` labels (`ratchetx2.v3/ek-id\0`, `ratchetx2.v3/epoch\0`, `ratchetx2.v3/root\0`, `ratchetx2.v3/mk\0`, `ratchetx2.v3/ck\0`).
- Replaced protobuf persistence package `ratchetx2.v1` with `ratchetx2.v3` (`proto/ratchetx2.proto`) and replaced `serde` wire format with validated v3 state (no `Legacy*` compatibility shims).

### Added

- Unified every-turn causal `ML-KEM-1024` [`Ratchet`] initialized directly from Pure-PQC v3 handshake outputs via `Ratchet::init_initiator(rk_0, ck_a1, hk_a1, nhk_b1, local_dk_a1)` and `Ratchet::init_responder(rk_0, ck_a1, hk_a1, nhk_b1, peer_ek_a1)`.
- Strict causal root-step invariant: `RK` advances at most once per turn on the first send after receiving a new unseen `peer_ek` (`pending_kem_step == true`), eliminating root-key forks under simultaneous crossing bursts and repeating cached `(target_ek_id, kem_ct, kem_ek, epoch_id)` on every message of the turn for out-of-order / lost-first-header recovery.
- Pre-decapsulation header key transition: new turns encrypt headers with already-known `NHK_s` (matching the receiver's `NHK_r`) so receivers open transition headers before running `ML-KEM-1024` decapsulation.
- Transactional send and receive APIs (`Ratchet::prepare_send`, `Ratchet::prepare_receive_current`, `Ratchet::prepare_receive_next`, `PendingSend`, `PendingReceive`, `ReceiveCommit`, `SkippedChainKeys`) so callers authenticate content AEAD before committing `RK_next` and dropping old keys, safely handling FIPS 203 ML-KEM implicit rejection.
- Pure `ML-KEM-1024` key types (`KemSeed`, `KemEncapsulationKey`), deterministic identifiers (`ek_id`, `epoch_id`, `initial_epoch_id`), bounded retained receiving seeds (`MAX_RETAINED_DK_SEEDS = 4`), explicit `u32::MAX` counter overflow checks (`RatchetError::CounterOverflow`), full active-epoch metadata pinning, and strict invariant validation on `serde` and `prost` deserialization.

## [0.4.0]

The crate now only contains the double ratchet. `Party` (header encryption), X3DH and XEdDSA moved to separate crates in the repository, which are not published; the transports were replaced by the repository's `protocol` crate.

### Breaking changes

- renamed `Ratchetx2` to `Ratchet`, and its abbreviated methods: `header_key_s`, `header_key_r`, `next_header_key_r`, `step_msgs` and `step_msgr` are now `header_key_sender`, `header_key_receiver`, `next_header_key_receiver`, `step_message_ratchet_sender` and `step_message_ratchet_receiver`
- removed the `party`, `transport`, `x3dh`, `xeddsa` and `server` modules, the `grpc` feature, and the re-exports of `ring`/`aws-lc-rs` (`agreement`, `rand`), `Scalar` and tonic types
- `SharedKeys::alice` and `SharedKeys::bob` are removed: `Ratchet::alice` and `Ratchet::bob` take the `SharedKeys` instead of its three keys
- `Ratchet::bob` takes the new `DhPrivateKey` instead of ring's `EphemeralPrivateKey`
- `Ratchet::alice` and `Ratchet::step_dh_root` return `Result` and fail on an invalid peer public key, leaving the state unchanged, instead of panicking
- `Ratchet::header_key_sender`, `header_key_receiver`, `step_message_ratchet_sender` and `step_message_ratchet_receiver` return `Option`: `None` until the chain is set up by a DH step
- `Ratchet::public_key` returns a `[u8; DH_KEY_LENGTH]` instead of a `Vec<u8>`, like `DhPrivateKey::public_key`
- `Ratchet` is `Clone`

### Added

- the `serde` and `rkyv` features: `Ratchet` and `DhPrivateKey` implement their traits, so a session can be kept between runs
- the `prost` feature: the `proto` module has the ratchet's state as protobuf messages (`proto/ratchetx2.proto`, package `ratchetx2.v1`), zeroized on drop, converting with `proto::Ratchet::from(&ratchet)` and `Ratchet::try_from(&message)`, which fails with the new `error::MalformedState`
- `SharedKeys::from_secret`, deriving the root key and both header keys from a 32-byte shared secret such as X3DH's SK
- `key::KEY_LENGTH` and `key::DH_KEY_LENGTH`, the key lengths, taken from SHA-256's output size and curve25519-dalek's X25519 encoding

### Fixes

- chains no longer start with all-zero header and chain keys
- `Ratchet`'s `Debug` no longer prints keys
- pure-Rust crypto (curve25519-dalek, RustCrypto) instead of ring; builds for `wasm32-unknown-unknown`
