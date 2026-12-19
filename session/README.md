The E2EE chat's Pure-PQC v3 client session engine: NIST Category-5 (`SLH-DSA-SHA2-256f` root + `ML-DSA-87` delegated operational key + certified `ML-KEM-1024` deniable identity key + deniable 1.5-RTT implicit-KEM handshake with RFC 9162 Merkle OPK batches) over [`handshake.v3`](../protocol), then a Pure-PQC double ratchet ([`party`](../party)) over the sealed-sender-lite unified mailbox service (`mailbox.v3`). Zero elliptic-curve or RSA primitives, and zero digital signatures over handshake transcripts or messages.

- [`Client`] is a Pure-PQC v3 identity on a handshake and mailbox relay. It manages journaled [`DelegationCert`] rotation and prekey re-signing ([`Client::prepare_cert_rotation`], [`Client::stage_pending_cert`], [`Client::commit_pending_cert`], [`Client::reconcile_with_server`], [`Client::rotate_cert_with_root`]), publishes SPKs, RFC 9162 OPK batches, and signed `CapabilityManifestV3`s ([`Client::publish_v3`], [`Client::refill_prekeys_v3`]), starts sessions ([`Client::initiate_v3`] / [`Client::prepare_initiate_v3`] or [`Client::claim_ticket`] followed by lock-free [`claim_peer_bundle_v3`] + [`Client::finish_prepare_initiate_v3`]), runs the unified provisional receive & deniable challenge/confirm path ([`Client::list_initial_messages_v3`], [`Client::challenge_listed_v3`], [`Client::challenge_initial_v3`], [`Client::complete_handshake_challenge_v3`], [`Client::complete_inbound_confirm_v3`], [`Client::ack_initial_messages_v3`]), manages directional write-token grants ([`Client::register_write_token_v3`], [`Client::revoke_write_token_v3`]), reads/acknowledges the unified recipient mailbox ([`Client::fetch_mailbox_v3`], [`Client::commit_mailbox_page`], [`Client::ack_mailbox_v3`]), and builds `notify.v3` WebSocket subscriptions ([`Client::subscription_for_audience`]).
- [`Session`] is a conversation with one peer. It encrypts ([`Session::encrypt`], refusing with [`ErrorKind::HandshakePending`] until Flight 2 completes, enforcing `MAX_INLINE_MESSAGE_SIZE` BEFORE advancing the ratchet, and capturing the directional write token onto [`Sealed`]), pushes idempotently ([`Session::push_v3`]), exposes `inbound_token_hashes` for O(1) unified mailbox dispatch ([`Session::inbound_token_hashes`], [`Session::active_inbound_token_hash`]), and decrypts fetched envelopes synchronously ([`Session::decrypt_envelope`]).

Persist [`ClientState`] after preparation and before sending any owner mutation. Its [`PendingMutation`] includes the original operation ID, predecessor, effect digest, and rotation policy. [`Client::resume_mutation`] refreshes the authorization for that effect. [`Client::reconcile_with_server`] queries the active-key owner snapshot for a lost receipt and checks claimable leaf positions against the private inventory. A stale or expired signer discovers the relay certificate through the public manifest. Recovery installs a new generation with an empty batch, then allocates the next batch from the returned receipt.


Both take any client of the [`protocol`] traits, so the same flow runs over Connect, in-process, or a transport of your own. Each session derives directional 32-byte write tokens (`wt_a_to_b`, `wt_b_to_a`) from its `HKDF-SHA512` master secret; the recipient registers `SHA-512("mailbox.v3/write-token\0" || token)` under a rotation-invariant `peer_slot_id` ([`Client::peer_slot_id`]) derived from a private `peer_slot_key` so the relay remains blind to the sender while enforcing human-approved bulk delivery. Signed v3 RPCs (`PublishV3`, `RefillPrekeysV3`, `GetOwnStateV3`, `ListInitialMessagesV3`, `AckInitialMessagesV3`, `FetchSignedV3`, `AckMessagesV3`, `RegisterWriteTokenV3`, `RevokeWriteTokenV3`) are bound to the relay's canonical audience and signed with `ML-DSA-87` (`active_op_key`) using the [`ServerClock`] kept to the server's time ([`Client::with_clock`]). Notification subscriptions use a private per-account `notify_key` (`HMAC-SHA512`) refreshed on each cert rotation.

Alice's Flight-1 `InitialBodyV3` carries her `ML-KEM-1024` ciphertexts and an **unsigned** `InitialInnerPayload` (encrypted as Turn-1 message #0) referencing `cert_seq_a` (no 50 KB inline cert and zero signatures). Bob processes Flight 1 through a unified provisional path (`begin_accept_initial_v3` -> `fetch_and_verify_sender_cert_v3` -> `issue_handshake_challenge_v3`), verifying Alice's `DelegationCert` (extracting her certified `ik_kem_pk_A`) and issuing a Flight-2 `HandshakeChallenge` (`ct_ik_a`, `ct_eph`, `ek_b2`, `confirm_tag_B`) without consuming any OPK yet. Alice decapsulates Flight 2 via `complete_handshake_challenge_v3` and sends Flight 3 (`HandshakeConfirm`) over the Stage-2 mutually authenticated `Party`; Bob verifies `confirm_tag_A` via `complete_inbound_confirm_v3` and only then consumes the OPK / records SPK-only replay and promotes the session.

When a known peer starts a new session, or this client does, [`Session::keep`] keeps the old one with it (along with its `inbound_token_hash` for O(1) routing), only to decrypt messages sent on it: an earlier session never becomes the active sending session again. Of two sessions started simultaneously, both peers deterministically select the one with the lexicographically higher 32-byte `handshake_id`. If the peers keep missing each other, the active session is retired after [`MAX_DIRECTION_CHANGES`] turns ([`Session::needs_new_session`], [`Client::prepare_start_again_v3`]); so does it when explicitly retired ([`Session::retire`]). Until Flight 2 completes, [`Session::pending_initial_request`] retains Alice's Flight-1 `SendInitialV3Request` for crash-safe retries, and Bob deduplicates repeated Flight-1 deliveries via `SHA-512`. [`DecryptedMessage::earlier`] flags messages decrypted on an earlier session.

Files too large for an inline message go as attachments ([`attachment`]): [`Client::start_upload`] starts an `attachment.v1` upload under a new key with a `SHA-256` delete hash derived by [`attachment::delete_token`], chunks are encrypted and uploaded, and either peer can download, decrypt, or delete via [`attachment::delete`].

To verify out of band that no relay swapped a peer's 64-byte `SLH-DSA-SHA2-256f` root public key, peers compare their 60-digit [`safety_number`].

To persist between runs, save [`Client::state`] and [`Session::state`] and restore with [`Client::restore`] and [`Session::restore`]. Use the `prost` feature for the portable `session.v3` protobuf format (or `serde`); all state structs enforce strict invariants on restore (`AD == 128 B` role-ordered validation, bounded collections), redact secrets in `Debug`, and zeroize on drop.

# Features

- **protox** (default): compile `.proto` files with [protox](https://crates.io/crates/protox); without it, `protoc` must be installed.
- **prost**: portable, versioned protobuf persistence format for [`ClientState`] and [`SessionState`], defined in `proto/session.proto` (package `session.v3`), in the `proto` module; zeroized on drop.
- **serde**: serialize [`ClientState`] and [`SessionState`].
- **connect**: Connect clients over any HTTP client, in `protocol::connect`.

On `wasm32-unknown-unknown`, enable `getrandom`'s `wasm_js` feature (or custom backend) in the final application.

# Example

Over Connect, with the `connect` feature:

```rust,no_run
use session::Client;
use session::protocol::connect::{ConnectClient, Post};

/// Posts the calls with the HTTP client of your choice, e.g. reqwest, or `fetch` in a browser.
#[derive(Clone)]
struct Http;

impl Post for Http {
    async fn post(&self, path: &str, body: Vec<u8>) -> session::protocol::Result<(u16, Vec<u8>)> {
        // POST `body` to the server's address and `path`, e.g.
        // https://chat.example.com/mailbox.v3.MailboxService/PushV3, with the headers
        // `Content-Type: application/proto` and `Connect-Protocol-Version: 1`, and return the
        // response's status and body.
#       unimplemented!()
    }
}

# async fn run() -> session::Result<()> {
let audience = "chat.example.com";
let server = ConnectClient::new(Http);
let (mut alice, _alice_root) = Client::generate(server.clone())?;
let (mut bob, _bob_root) = Client::generate(server.clone())?;

// Both prepare v3 prekeys (SPK + RFC 9162 OPK batch) and signed CapabilityManifestV3,
// durably persisting `ClientState` (with its `PendingMutation` journal) BEFORE transmitting,
// then committing via `resume_mutation()` and persisting the committed state.
// (The convenience method `publish_v3()` combines prepare + transmit + commit in memory for
// ephemeral/test clients that do not need crash recovery across the RPC boundary.)
let _prepared_alice_pub = alice.prepare_publish_v3(audience, 16)?;
// Persist `alice.state()` durably before transmitting.
alice.resume_mutation().await?;
// Persist committed `alice.state()`.

let _prepared_bob_pub = bob.prepare_publish_v3(audience, 16)?;
// Persist `bob.state()` durably before transmitting.
bob.resume_mutation().await?;
// Persist committed `bob.state()`.

// Alice prepares the initial session, persists her state + session, pre-registers Bob's reply
// write token on her relay, and then transmits `SendInitialV3`.
let prepared = alice
    .prepare_initiate_v3(audience, &bob.root_pk(), b"Hi Bob", server.clone())
    .await?;
let mut alice_session = prepared.session;
let alice_ver = alice.allocate_grant_version()?;
// Persist `alice.state()` and `alice_session.state()` durably before sending.
alice
    .register_write_token_v3(
        &server,
        audience,
        &bob.account_id(),
        &alice_session.active_inbound_token_hash().unwrap(),
        alice_ver,
        true,
    )
    .await?;
alice.send_prepared_initiate_v3(&prepared.request).await?;

// Bob lists pending initial messages, issues Flight-2 implicit-KEM challenges (persisting
// `bob.state()` BEFORE acknowledging `batch.ack_ids`), registers each authenticated Flight-3
// write-token grant, and pushes Flight 2 to Alice.
let listed = bob.list_initial_messages_v3(audience, 0, 0).await?;
let batch = bob.challenge_listed_v3(audience, &listed).await;
// Persist `bob.state()` durably BEFORE acknowledging!
bob.ack_initial_messages_v3(audience, batch.ack_ids).await?;
let Some((_, challenge)) = batch.challenges.into_iter().next() else {
    return Ok(());
};
bob.register_write_token_v3(
    &server,
    audience,
    &challenge.sender_account_id,
    &challenge.inbound_token_hash,
    challenge.grant_version,
    false,
)
.await?;
use session::protocol::mailbox_v3::LocalMailboxV3 as _;
server.push_v3(challenge.push_request).await?;
bob.mark_inbound_challenge_sent(&challenge.handshake_id);

// Alice fetches Flight 2, completes the challenge, persists state, registers her Stage-2
// authenticated inbound grant, and pushes Flight 3 (`HandshakeConfirm` via `wt_confirm_a_to_b`).
let alice_page = alice.fetch_mailbox_v3(&server, audience, 100, 0).await?;
let mut confirm_sealed = None;
for env in &alice_page.messages {
    if alice_session
        .pending_outbound_token_hash()
        .is_some_and(|h| h.as_slice() == env.token_hash.as_ref())
    {
        let completed = alice.complete_handshake_challenge_v3(&mut alice_session, env)?;
        // Persist `alice.state()`, `alice_session.state()`, and `completed.confirm_sealed`.
        alice
            .register_write_token_v3(
                &server,
                audience,
                &bob.account_id(),
                &completed.new_inbound_token_hash,
                completed.grant_version,
                true,
            )
            .await?;
        confirm_sealed = Some(completed.confirm_sealed);
    }
}
if let Some(last) = alice_page.last_sequence() {
    alice.commit_mailbox_page(last, last)?;
    alice.ack_mailbox_v3(&server, audience).await?;
}
let Some(confirm_sealed) = confirm_sealed else {
    return Ok(());
};
alice_session.push_v3(&confirm_sealed).await?;

// Bob fetches Flight 3, verifies Alice's implicit-KEM confirmation (consuming the OPK and
// promoting the mutually authenticated session), persists state, and once Bob accepts the chat,
// registers Alice's Stage-2 application write token (`wt_a_to_b`)!
let bob_page = bob.fetch_mailbox_v3(&server, audience, 100, 0).await?;
let mut accepted_session = None;
for env in &bob_page.messages {
    if let Some(session::AcceptInitialOutcome::Accepted(accepted)) =
        bob.complete_inbound_confirm_v3(env, server.clone())?
    {
        println!("{}", String::from_utf8_lossy(&accepted.first_message));
        accepted_session = Some(*accepted);
    }
}
if let Some(last) = bob_page.last_sequence() {
    bob.commit_mailbox_page(last, last)?;
    // Persist `bob.state()` and `accepted_session` BEFORE acknowledging.
    bob.ack_mailbox_v3(&server, audience).await?;
}
let Some(accepted) = accepted_session else {
    return Ok(());
};
let mut bob_session = accepted.session;
// After Bob accepts the conversation, register Alice's Stage-2 application write-token grant:
for grant in bob_session.pending_register_grants().to_vec() {
    bob.register_write_token_v3(
        &server,
        audience,
        &alice.account_id(),
        &grant.token_hash,
        grant.grant_version,
        grant.pin_active,
    )
    .await?;
}
bob_session.clear_pending_grants();

// Alice pushes a sealed message; Bob fetches his unified mailbox, decrypts, commits the
// cursor/pending ACK, durably persists content + session + client state, and THEN ACKs.
let question = alice_session.encrypt(b"How are you?")?;
alice_session.push_v3(&question).await?;
let page = bob.fetch_mailbox_v3(&server, audience, 100, 0).await?;
let mut received = Vec::with_capacity(page.messages.len());
for env in &page.messages {
    let decrypted = bob_session.decrypt_envelope(env.message.as_ref().unwrap())?;
    received.push(decrypted.content);
}
if let Some(last) = page.last_sequence() {
    bob.commit_mailbox_page(last, last)?;
    // Persist `received`, `bob_session.state()`, and `bob.state()` (including
    // `pending_mailbox_ack`) atomically BEFORE acknowledging deletion on the server!
    bob.ack_mailbox_v3(&server, audience).await?;
    // Persist `bob.state()` with `pending_mailbox_ack` cleared.
}
for body in received {
    println!("{}", String::from_utf8_lossy(&body));
}
let reply = bob_session.encrypt(b"Hi Alice")?;
bob_session.push_v3(&reply).await?;
# Ok(())
# }
```
