A pure post-quantum (`ML-KEM-1024` + `SHA-512` / `HKDF-SHA512` / `HMAC-SHA512`) every-turn causal
Double Ratchet implementation.

Pure Rust with zero elliptic-curve or C dependencies, so it builds cleanly for
`wasm32-unknown-unknown`.

# Design (v1.0.0 / Pure-PQC v3)

- **Strictly Causal Root Ratchet**: A party advances `RK` **at most once**, on its first outbound
  message after receiving a peer `ML-KEM-1024` encapsulation key distinct from recent peer turns
  (`pending_kem_step == true`). Consecutive messages sent before a newer peer turn arrives step
  only the symmetric sending chain (`HMAC-SHA512`) and repeat the turn's cached
  `(target_ek_id, kem_ct, kem_ek, epoch_id)` in the header. Under arbitrary crossing bursts and
  reordering, `RK_0 -> RK_1 -> RK_2 -> ...` never forks.
- **Pre-Decapsulation Header Encryption**: The sender encrypts a new turn's headers with its
  already-known `NHK_s` (matching the receiver's already-known `NHK_r` from the prior step),
  allowing the receiver to open transition headers before running `ML-KEM-1024` decapsulation.
- **Transactional Receive (ML-KEM Implicit Rejection Safety)**: Because FIPS 203
  `ML-KEM-1024::Decaps` outputs a pseudorandom shared secret on corrupted ciphertexts rather than
  returning an error, `Ratchet::prepare_receive_current` and `Ratchet::prepare_receive_next`
  compute provisional keys on a cloned state. Callers authenticate content AEAD before calling
  `PendingReceive::commit`; dropping a `PendingReceive` leaves the live `Ratchet`
  untouched and zeroizes all provisional secrets.
- **Bounded Retained Receiving Seeds**: Stores only 64-byte FIPS 203 `(d, z)` seeds (never
  expanded decapsulation keys), retaining at most `MAX_RETAINED_DK_SEEDS` (`4`) entries and
  zeroizing older seeds as newer peer turns commit against newer local keys. The ratchet also
  retains the 32 most recently accepted peer EK IDs across restarts. Restoring an older v3
  snapshot seeds this history with the peer IDs still recorded by its chains.

# Features

- **prost**: portable, versioned protobuf persistence format for `Ratchet`, defined in
  `proto/ratchetx2.proto` (package `ratchetx2.v3`), compiled with
  [protox](https://crates.io/crates/protox) so `protoc` is not needed.
- **serde**: serialize a `Ratchet` (and keys) with full invariant validation on deserialization.

# WebAssembly

On `wasm32-unknown-unknown`, randomness comes from [getrandom](https://docs.rs/getrandom), which
needs its JavaScript backend enabled by the final application:

```toml
[target.'cfg(all(target_arch = "wasm32", target_os = "unknown"))'.dependencies]
getrandom = { version = "0.4", features = ["wasm_js"] }
```

# Example

After a pure-PQC handshake derives `(rk_0, ck_a1, hk_a1, nhk_b1)` and Alice's Turn-1 receiving
keypair `(dk_a1, ek_a1)`:

```rust
use ratchetx2::{KemSeed, Ratchet, SkipLimit};

let rk_0 = [0x11; 32];
let ck_a1 = [0x22; 32];
let hk_a1 = [0x33; 32];
let nhk_b1 = [0x44; 32];

let dk_a1 = KemSeed::generate();
let ek_a1 = dk_a1.encapsulation_key();

let mut alice = Ratchet::init_initiator(rk_0.into(), ck_a1.into(), hk_a1.into(), nhk_b1.into(), dk_a1);
let mut bob = Ratchet::init_responder(rk_0.into(), ck_a1.into(), hk_a1.into(), nhk_b1.into(), &ek_a1).unwrap();
assert!(alice.is_paired_with(&bob));

// Turn 1: Alice sends two messages without advancing RK.
let a0 = alice.send().unwrap();
assert!(!a0.did_kem_step());
let recv_a0 = bob.prepare_receive_current(a0.header(), SkipLimit::MAX).unwrap();
assert_eq!(a0.message_key(), recv_a0.message_key());
recv_a0.commit();

// Turn 2: Bob's first send encapsulates to ek_a1 and advances RK_0 -> RK_1.
let b0 = bob.send().unwrap();
assert!(b0.did_kem_step());
assert_eq!(b0.header_key(), alice.next_header_key_receiver().unwrap());
let recv_b0 = alice.prepare_receive_next(b0.header(), SkipLimit::MAX).unwrap();
assert_eq!(b0.message_key(), recv_b0.message_key());
recv_b0.commit();
assert!(alice.is_paired_with(&bob));

// Turn 3: Alice's next send encapsulates to Bob's Turn-2 ek and advances RK_1 -> RK_2.
let a1 = alice.send().unwrap();
assert!(a1.did_kem_step());
assert_eq!(a1.header_key(), bob.next_header_key_receiver().unwrap());
let recv_a1 = bob.prepare_receive_next(a1.header(), SkipLimit::MAX).unwrap();
assert_eq!(a1.message_key(), recv_a1.message_key());
recv_a1.commit();
assert!(alice.is_paired_with(&bob));
```
