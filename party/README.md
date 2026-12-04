Pure post-quantum (`ML-KEM-1024` + `SHA-512` / `HKDF-SHA512` / `HMAC-SHA512` + `AES-256-GCM`)
Double-Ratchet message encryption on top of [ratchetx2](https://crates.io/crates/ratchetx2), with
header encryption and transactional ML-KEM implicit-rejection safety.

A [`Party`](party::Party) encrypts and decrypts messages, manages bounded skipped keys
(`MAX_SKIP = 1024` across `MAX_SKIPPED_CHAINS = 5` epochs indexed by `(epoch_id, message_number)`),
and distinguishes duplicate from evicted messages. It performs no I/O; how
[`EncryptedMessage`](proto::EncryptedMessage)s travel is up to the caller.

The wire format is defined in `proto/party.proto` (package `party.v3`). Encrypted headers are
limited to 8 KiB, session associated data to 4 KiB, and standalone protobuf state to 256 KiB.
When streaming JSON, apply the transport's message size limit to the input reader.
Serde JSON borrows raw header tokens from slice inputs and buffers them for reader inputs.

# Features

- **protox** (default): compile the `.proto` files with [protox](https://crates.io/crates/protox);
  without it, `protoc` must be installed.
- **prost**: portable, versioned protobuf persistence format for a party's state, defined in
  `proto/party_state.proto` (package `party.v3`): convert with `proto::Party::from(&party)` and
  `Party::try_from(&message)`. State messages zeroize on drop.
- **serde**: derive `Serialize`/`Deserialize` on wire messages and persist [`Party`](party::Party)
  in the version-3 format with full invariant validation.

On `wasm32-unknown-unknown`, enable `getrandom`'s `wasm_js` feature in the final application.

# Example

```rust
use party::Party;
use ratchetx2::KemSeed;

let rk_0 = [0x11; 32];
let ck_a1 = [0x22; 32];
let hk_a1 = [0x33; 32];
let nhk_b1 = [0x44; 32];
let ad = [0xAA; 128]; // account_id_A[32] || account_id_B[32] || TH_pre[64]

let dk_a1 = KemSeed::generate();
let ek_a1 = dk_a1.encapsulation_key();

let mut alice = Party::init_initiator(rk_0.into(), ck_a1.into(), hk_a1.into(), nhk_b1.into(), dk_a1, ad).unwrap();
let mut bob = Party::init_responder(rk_0.into(), ck_a1.into(), hk_a1.into(), nhk_b1.into(), &ek_a1, ad).unwrap();

let msg = alice.encrypt(b"hello post-quantum world").unwrap();
assert_eq!(bob.decrypt(&msg).unwrap(), b"hello post-quantum world");

let reply = bob.encrypt(b"hello Alice").unwrap();
assert_eq!(alice.decrypt(&reply).unwrap(), b"hello Alice");
```
