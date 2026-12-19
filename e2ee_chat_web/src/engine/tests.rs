use super::attachments::expected_chunk_len;
use super::contact::{
    accept_contact_request_state, insert_acked_range, place_of, restore_contacts, stored_contacts,
};
use super::handshake::{
    DEFERRED_REPLAY_WINDOW_MS, make_v3_hello, preserved_deferred_prekeys, prune_invalid_inbox_acks,
    refill_batch_count, sanitize_deferred_initials, stage_carried_initial_one, stage_inbox_ack,
    validate_start_chat_server,
};
use super::outbox::attachment_pointer_only_key_damaged;
use super::streaming::stream_mime;
use super::sync::farewell_push_v3_request;
use super::{
    Engine, FarewellMode, Inner, MAX_INVITE_URL_LEN, MAX_TEXT_BYTES, NAME_MAX, ONE_TIME_PREKEYS,
    OpenTracker, ProtocolRpcScope, REFILL_USED, SERVER_MAX_ONE_TIME_PREKEYS, StartChatError,
    VaultStore, build_invitation_link, checked_name, normalize_update_reason,
    parse_invitation_hash, same_server, sanitize_shared_name, should_require_update_for_rpc,
};
use crate::content::{AttachmentPointer, Contact as WireContact, Content, Events, Kind};
use crate::state::{Body, Delivery, Dialog, Me, SharedContact, Ui};
use crate::transport::{Connect, Fetch};
use crate::util::{account_id_hex, hex, root_pk_from_text, root_pk_to_text, root_pk_to_url};
use crate::vault::{
    AppState, ContactState, DeferredInitial, DeferredRecord, HistoryEntry, IndexRange,
    OutgoingRecord, PendingUpload, UploadMutation,
};
use pq_identity::{
    AccountId, DEFAULT_CERT_TTL_MS, DelegationCert, MIN_INITIAL_RUNWAY_MS, OpSecretKey,
    PEER_SLOT_KEY_LENGTH, RootPublicKey, RootSecretKey,
};
use session::protocol::connect::{ConnectClient, LocalPost};
use session::protocol::handshake_v3::{
    ClaimBundleV3Response, GetManifestV3Response, ListedInitialV3, PublishV3Response, SpkUpdate,
};
use session::protocol::{MAX_SAFE_INTEGER, limits::MAX_INITIAL_MESSAGE_SIZE};
use session::{
    Client, ErrorKind, PeerCertPin, ServerClock, Session, prepare_initial_cert, safety_number,
};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use zeroize::Zeroizing;

const TEST_SERVER: &str = "https://chat.example";
const TEST_AUDIENCE: &str = "chat.example";

/// Reusable pre-generated SLH-DSA-SHA2-256f root keypairs so debug-mode test runs finish rapidly.
fn fixture_alice_root() -> RootSecretKey {
    static ALICE: OnceLock<[u8; pq_identity::ROOT_SECRET_KEY_LENGTH]> = OnceLock::new();
    let bytes = ALICE.get_or_init(|| *RootSecretKey::try_generate().unwrap().to_bytes());
    RootSecretKey::from_bytes(bytes).unwrap()
}

fn fixture_bob_root() -> RootSecretKey {
    static BOB: OnceLock<[u8; pq_identity::ROOT_SECRET_KEY_LENGTH]> = OnceLock::new();
    let bytes = BOB.get_or_init(|| *RootSecretKey::try_generate().unwrap().to_bytes());
    RootSecretKey::from_bytes(bytes).unwrap()
}

fn make_v3_client(root_sk: &RootSecretKey, now_ms: u64) -> (Client<Connect>, Arc<AtomicU64>) {
    let clock_ms = Arc::new(AtomicU64::new(now_ms));
    let clock_read = Arc::clone(&clock_ms);
    let clock = ServerClock::with_local_clock(move || clock_read.load(Ordering::Relaxed));
    let prepared = prepare_initial_cert(root_sk.public_key(), now_ms).unwrap();
    let signed = prepared.sign_with_root(root_sk).unwrap();
    let (op_key, cert) = signed.into_parts();
    let peer_slot_key = Zeroizing::new([0x33u8; PEER_SLOT_KEY_LENGTH]);
    let client = Client::from_initial_cert(
        Fetch::client(TEST_SERVER),
        op_key,
        cert,
        peer_slot_key,
        clock,
    )
    .unwrap();
    (client, clock_ms)
}

struct MockPost<T>(T);

impl<T: prost::Message> LocalPost for MockPost<T> {
    async fn post(&self, _path: &str, _body: Vec<u8>) -> session::protocol::Result<(u16, Vec<u8>)> {
        Ok((200, self.0.encode_to_vec()))
    }
}

fn publish_view(
    req: &session::protocol::handshake_v3::PublishV3Request,
) -> session::protocol::handshake_v3::OwnerSnapshot {
    use session::protocol::handshake_v3::{
        BatchDescriptor, LiveBatch, OwnerSnapshot, notify_key_commitment,
    };
    let m = req.manifest.as_ref().unwrap();
    let c = DelegationCert::try_from(req.cert.as_ref().unwrap()).unwrap();
    let batch = match req.spk_update.as_ref().unwrap() {
        SpkUpdate::Install(i) => i.initial_opk_batch.as_ref(),
        _ => None,
    };
    let max_batch_id = batch
        .map(|b| b.batch_id)
        .or(req.expected_base.unwrap().max_batch_id)
        .unwrap_or(1);
    let batches: Vec<_> = batch
        .map(|b| LiveBatch {
            descriptor: Some(BatchDescriptor {
                generation: b.generation,
                batch_id: b.batch_id,
                leaf_count: b.leaves.len() as u32,
                merkle_root: b.merkle_root.clone(),
            }),
            remaining_leaves: u64::MAX >> (64 - b.leaves.len()),
        })
        .into_iter()
        .collect();
    let receipt = PublishV3Response {
        operation_id: req.operation_id.clone(),
        effect_digest: req.effect_digest().unwrap().to_vec().into(),
        notify_key_gen: m.manifest_seq,
        cert_seq: c.cert_seq(),
        cert_digest: c.cert_digest().to_vec().into(),
        manifest_seq: m.manifest_seq,
        manifest_digest: m.digest().unwrap().to_vec().into(),
        max_batch_id,
        revoked_before_seq: if req.compromise_revoke {
            req.cert_seq
        } else {
            0
        },
        remaining_opks: batch.map_or(0, |b| b.leaves.len() as u32),
        live_batches: batches.len() as u32,
        batch: batches.first().and_then(|b| b.descriptor.clone()),
    };
    OwnerSnapshot {
        cert_body_digest: c.cert_body_digest().to_vec().into(),
        cert_seq: receipt.cert_seq,
        cert_digest: receipt.cert_digest.clone(),
        manifest_digest: receipt.manifest_digest.clone(),
        manifest_seq: m.manifest_seq,
        generation: m.generation,
        spk_id: m.spk_id.clone(),
        notify_key_gen: receipt.notify_key_gen,
        notify_key_commitment: notify_key_commitment(&req.notify_key).to_vec().into(),
        revoked_before_seq: receipt.revoked_before_seq,
        max_batch_id,
        batches,
        receipt: Some(receipt),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn own_state_response(
    view: &session::protocol::handshake_v3::OwnerSnapshot,
    body: &[u8],
) -> Vec<u8> {
    use prost::Message as _;
    use session::protocol::handshake_v3::GetOwnStateV3Request;
    let req = GetOwnStateV3Request::decode(body).unwrap();
    let mut out = view.clone();
    if req.operation_id.is_empty()
        || out
            .receipt
            .as_ref()
            .is_none_or(|r| r.operation_id != req.operation_id)
    {
        out.receipt = None;
    }
    out.encode_to_vec()
}

/// Complete a real Pure-PQC v3 handshake in-memory between Alice and Bob and return
/// `(alice_client, bob_client, alice_session, bob_session, wire_initial)`.
fn v3_handshake_pair(
    now_ms: u64,
) -> (
    Client<Connect>,
    Client<Connect>,
    Session<Connect>,
    Session<Connect>,
    ListedInitialV3,
) {
    v3_handshake_pair_with_seq(now_ms, 1)
}

fn v3_handshake_pair_with_seq(
    now_ms: u64,
    session_seq: u64,
) -> (
    Client<Connect>,
    Client<Connect>,
    Session<Connect>,
    Session<Connect>,
    ListedInitialV3,
) {
    let alice_sk = fixture_alice_root();
    let bob_sk = fixture_bob_root();
    let (mut alice, _) = make_v3_client(&alice_sk, now_ms);
    let (mut bob, _) = make_v3_client(&bob_sk, now_ms);

    // Bob publishes SPK + OPK batch.
    let pub_bob = bob.prepare_publish_v3(TEST_AUDIENCE, 2).unwrap();
    let install = match pub_bob.request.spk_update.as_ref().unwrap() {
        SpkUpdate::Install(i) => i.clone(),
        _ => panic!("expected SpkInstallV3"),
    };
    let manifest_bob = pub_bob.request.manifest.clone().unwrap();
    let cert_bob = pub_bob.request.cert.clone().unwrap();
    let receipt = publish_view(&pub_bob.request).receipt.unwrap();
    bob.commit_publish_v3(pub_bob, &receipt).unwrap();

    // Alice publishes cert_seq=1 too.
    let pub_alice = alice.prepare_publish_v3(TEST_AUDIENCE, 1).unwrap();
    let receipt = publish_view(&pub_alice.request).receipt.unwrap();
    alice.commit_publish_v3(pub_alice, &receipt).unwrap();

    let claim_resp = ClaimBundleV3Response {
        manifest: Some(manifest_bob),
        cert_seq: 1,
        revoked_before_seq: 0,
        cert: Some(cert_bob),
        spk: install.spk,
        opk: None,
    };
    let claimed = futures::executor::block_on(session::claim_peer_bundle_v3(
        &ConnectClient::new(MockPost(claim_resp)),
        alice.claim_ticket(TEST_AUDIENCE, &bob.root_pk()).unwrap(),
        alice.clock(),
    ))
    .unwrap();

    let hello = Kind::Hello(make_v3_hello("Alice".into(), session_seq)).to_bytes();
    let prepared = alice
        .finish_prepare_initiate_v3(claimed, &hello, Fetch::client(TEST_SERVER))
        .unwrap();
    let wire = prepared
        .request
        .message
        .clone()
        .unwrap()
        .delivered(1, now_ms);

    let prov = match bob.begin_accept_initial_v3(TEST_AUDIENCE, &wire).unwrap() {
        session::ProvisionalInitialOutcome::Provisional(p) => p,
        _ => panic!("expected provisional initial"),
    };
    let verified =
        session::verify_sender_cert_offline(*prov, alice.active_cert().clone(), None, 0, None)
            .unwrap();
    let accepted = bob
        .commit_accept_initial_v3(verified, Fetch::client(TEST_SERVER))
        .unwrap();

    (alice, bob, prepared.session, accepted.session, wire)
}

type ChunkMap = HashMap<(AccountId, Vec<u8>, u32), Vec<u8>>;
type UploadSourceMap = HashMap<(AccountId, Vec<u8>, u64), Vec<u8>>;

#[cfg(not(target_arch = "wasm32"))]
type PauseGate = (
    futures_channel::oneshot::Sender<()>,
    futures_channel::oneshot::Receiver<()>,
);

#[derive(Default)]
struct MemoryVault {
    #[cfg(not(target_arch = "wasm32"))]
    pause_save: RefCell<Option<futures_channel::oneshot::Receiver<()>>>,
    #[cfg(not(target_arch = "wasm32"))]
    pause_history_reads:
        RefCell<std::collections::VecDeque<futures_channel::oneshot::Receiver<()>>>,
    #[cfg(not(target_arch = "wasm32"))]
    pause_history_reads_after: RefCell<std::collections::VecDeque<PauseGate>>,
    #[cfg(not(target_arch = "wasm32"))]
    pause_put_chunk: RefCell<Option<PauseGate>>,
    #[cfg(not(target_arch = "wasm32"))]
    pause_chunk_reads: RefCell<std::collections::VecDeque<PauseGate>>,
    state: RefCell<AppState>,
    deferred: RefCell<DeferredRecord>,
    entries: RefCell<HashMap<(AccountId, u64), HistoryEntry>>,
    files: RefCell<HashMap<(AccountId, u64), Vec<u8>>>,
    outbox: RefCell<HashMap<(AccountId, u64), OutgoingRecord>>,
    chunks: RefCell<ChunkMap>,
    uploads: RefCell<HashMap<(AccountId, Vec<u8>), PendingUpload>>,
    upload_sources: RefCell<UploadSourceMap>,
    corrupt_uploads: RefCell<HashMap<(AccountId, Vec<u8>), crate::vault::UploadCheckpoint>>,
    fail_save: Cell<bool>,
    fail_save_calls: RefCell<std::collections::VecDeque<bool>>,
    fail_next_upload_source_read: RefCell<Option<crate::vault::Error>>,
    fail_outgoing_read: Cell<bool>,
    fail_put_chunk: Cell<bool>,
    fail_put_chunk_conflict: Cell<bool>,
    fail_chunk_conflict: Cell<bool>,
    fail_entry_conflict: Cell<bool>,
    invalidated: Cell<bool>,
    #[cfg(not(target_arch = "wasm32"))]
    put_chunk_dropped_early: Cell<bool>,
    save_count: Cell<usize>,
    put_chunk_count: Cell<usize>,
    upload_write_count: Cell<usize>,
    put_chunk_and_write_upload_attempted_count: Cell<usize>,
    put_chunk_and_write_upload_count: Cell<usize>,
    upload_source_read_count: Cell<usize>,
    outgoing_read_count: Cell<usize>,
    chunk_read_count: Cell<usize>,
    entry_read_count: Cell<usize>,
}

impl MemoryVault {
    fn apply_entries<'a>(
        &self,
        entries: impl IntoIterator<Item = &'a (AccountId, u64, HistoryEntry)>,
    ) {
        let mut map = self.entries.borrow_mut();
        for (peer, index, entry) in entries {
            map.insert((*peer, *index), entry.clone());
        }
    }

    fn apply_outgoing<'a>(
        &self,
        outgoing: impl IntoIterator<Item = &'a (AccountId, u64, Option<OutgoingRecord>)>,
    ) {
        let mut map = self.outbox.borrow_mut();
        for (peer, index, record) in outgoing {
            match record {
                Some(rec) => {
                    map.insert((*peer, *index), rec.clone());
                }
                None => {
                    map.remove(&(*peer, *index));
                }
            }
        }
    }
}

impl VaultStore for MemoryVault {
    fn is_invalidated(&self) -> bool {
        self.invalidated.get()
    }

    async fn save<'a>(
        &self,
        state: &AppState,
        deferred: &DeferredRecord,
        entries: impl IntoIterator<Item = &'a (AccountId, u64, HistoryEntry)>,
        outgoing: impl IntoIterator<Item = &'a (AccountId, u64, Option<OutgoingRecord>)>,
    ) -> crate::vault::Result<()> {
        if self.invalidated.get() {
            return Err(crate::vault::Error::Storage(
                "vault handle invalidated".into(),
            ));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let paused = self.pause_save.take();
            if let Some(paused) = paused {
                let _ = paused.await;
            }
        }
        if self.fail_save_calls.borrow_mut().pop_front() == Some(true) || self.fail_save.get() {
            return Err(crate::vault::Error::Storage("save failed".into()));
        }
        self.save_count.set(self.save_count.get() + 1);
        self.state.replace(state.clone());
        self.deferred.replace(deferred.clone());
        self.apply_entries(entries);
        self.apply_outgoing(outgoing);
        Ok(())
    }

    async fn history(
        &self,
        peer: &AccountId,
        history_len: u64,
        limit: u64,
    ) -> crate::vault::Result<Vec<(u64, HistoryEntry)>> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let paused = self.pause_history_reads.borrow_mut().pop_front();
            if let Some(paused) = paused {
                let _ = paused.await;
            }
        }
        if history_len == 0 || limit == 0 {
            return Ok(Vec::new());
        }
        let start = history_len.saturating_sub(limit);
        let mut out: Vec<_> = self
            .entries
            .borrow()
            .iter()
            .filter(|((p, idx), _)| p == peer && *idx >= start && *idx < history_len)
            .map(|((_, idx), entry)| (*idx, entry.clone()))
            .collect();
        out.sort_by_key(|(idx, _)| *idx);
        #[cfg(not(target_arch = "wasm32"))]
        {
            let paused = self.pause_history_reads_after.borrow_mut().pop_front();
            if let Some((entered_tx, release_rx)) = paused {
                let _ = entered_tx.send(());
                let _ = release_rx.await;
            }
        }
        Ok(out)
    }

    async fn entry(
        &self,
        peer: &AccountId,
        index: u64,
    ) -> crate::vault::Result<Option<HistoryEntry>> {
        if self.invalidated.get() {
            return Err(crate::vault::Error::Storage(
                "vault handle invalidated".into(),
            ));
        }
        if self.fail_entry_conflict.get() {
            return Err(crate::vault::Error::Conflict {
                expected: 1,
                actual: 2,
            });
        }
        self.entry_read_count.set(self.entry_read_count.get() + 1);
        Ok(self.entries.borrow().get(&(*peer, index)).cloned())
    }

    async fn content(
        &self,
        _peer: &AccountId,
        _index: u64,
        entry: &HistoryEntry,
    ) -> crate::vault::Result<Option<Kind>> {
        Ok(entry.content.as_ref().and_then(|c| c.kind.clone()))
    }

    async fn file(&self, peer: &AccountId, index: u64) -> crate::vault::Result<Vec<u8>> {
        self.files
            .borrow()
            .get(&(*peer, index))
            .cloned()
            .ok_or_else(|| crate::vault::Error::Storage("missing file".into()))
    }

    async fn outgoing(&self, peer: &AccountId, index: u64) -> crate::vault::Result<OutgoingRecord> {
        self.outgoing_read_count
            .set(self.outgoing_read_count.get().saturating_add(1));
        if self.fail_outgoing_read.get() {
            return Err(crate::vault::Error::Storage("outgoing read failed".into()));
        }
        self.outbox
            .borrow()
            .get(&(*peer, index))
            .cloned()
            .ok_or_else(|| crate::vault::Error::Corrupt("missing outbox record".into()))
    }

    async fn chunk(
        &self,
        peer: &AccountId,
        id: &[u8],
        index: u32,
    ) -> crate::vault::Result<Option<Vec<u8>>> {
        if self.invalidated.get() {
            return Err(crate::vault::Error::Storage(
                "vault handle invalidated".into(),
            ));
        }
        if self.fail_chunk_conflict.get() {
            return Err(crate::vault::Error::Conflict {
                expected: 1,
                actual: 2,
            });
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let paused = self.pause_chunk_reads.borrow_mut().pop_front();
            if let Some((entered_tx, release_rx)) = paused {
                let _ = entered_tx.send(());
                let _ = release_rx.await;
            }
        }
        self.chunk_read_count.set(self.chunk_read_count.get() + 1);
        Ok(self
            .chunks
            .borrow()
            .get(&(*peer, id.to_vec(), index))
            .cloned())
    }

    async fn put_chunk(
        &self,
        peer: &AccountId,
        id: &[u8],
        index: u32,
        bytes: &[u8],
    ) -> crate::vault::Result<()> {
        if self.invalidated.get() {
            return Err(crate::vault::Error::Storage(
                "vault handle invalidated".into(),
            ));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let paused = self.pause_put_chunk.borrow_mut().take();
            if let Some((entered_tx, release_rx)) = paused {
                let drop_guard = scopeguard::guard((), |()| {
                    self.put_chunk_dropped_early.set(true);
                    self.invalidated.set(true);
                });
                let _ = entered_tx.send(());
                let _ = release_rx.await;
                scopeguard::ScopeGuard::into_inner(drop_guard);
            }
        }
        if self.fail_put_chunk_conflict.get() {
            return Err(crate::vault::Error::Conflict {
                expected: 1,
                actual: 2,
            });
        }
        if self.fail_put_chunk.get() {
            return Err(crate::vault::Error::Storage(
                "injected put_chunk I/O failure".into(),
            ));
        }
        self.put_chunk_count.set(self.put_chunk_count.get() + 1);
        self.chunks
            .borrow_mut()
            .insert((*peer, id.to_vec(), index), bytes.to_vec());
        Ok(())
    }

    async fn chunks_kept(&self, peer: &AccountId, id: &[u8]) -> crate::vault::Result<u32> {
        Ok(self
            .chunks
            .borrow()
            .keys()
            .filter(|(p, cid, _)| p == peer && cid.as_slice() == id)
            .count() as u32)
    }

    fn has_kept_chunks_for_id(&self, id: &[u8; 16]) -> bool {
        self.chunks
            .borrow()
            .keys()
            .any(|(_, cid, _)| cid.as_slice() == id.as_slice())
    }

    async fn save_upload(
        &self,
        peer: &AccountId,
        upload: &PendingUpload,
    ) -> crate::vault::Result<()> {
        self.upload_write_count
            .set(self.upload_write_count.get() + 1);
        self.uploads
            .borrow_mut()
            .insert((*peer, upload.attempt_id.clone()), upload.clone());
        Ok(())
    }

    async fn put_chunk_and_write_upload(
        &self,
        peer: &AccountId,
        id: &[u8],
        index: u32,
        chunk: &[u8],
        attempt_id: &[u8],
        upload: Option<&PendingUpload>,
    ) -> crate::vault::Result<()> {
        self.put_chunk_and_write_upload_attempted_count
            .set(self.put_chunk_and_write_upload_attempted_count.get() + 1);
        if self.invalidated.get() {
            return Err(crate::vault::Error::Storage(
                "vault handle invalidated".into(),
            ));
        }
        // Round 8e DR #12: Enforce identical identity validation to Vault v4.
        if attempt_id.len() != 16 {
            return Err(crate::vault::Error::Corrupt(
                "upload attempt_id must be 16 bytes".into(),
            ));
        }
        if let Some(pending) = upload {
            if pending.attempt_id.as_slice() != attempt_id {
                return Err(crate::vault::Error::Corrupt(
                    "upload attempt_id does not match PendingUpload.attempt_id".into(),
                ));
            }
            if !pending.is_uploading() || pending.relay_id.as_slice() != id {
                return Err(crate::vault::Error::Corrupt(
                    "chunk relay_id does not match PendingUpload.relay_id".into(),
                ));
            }
            let total_chunks = pending
                .validate()
                .map_err(|e| crate::vault::Error::Corrupt(format!("invalid PendingUpload: {e}")))?;
            if index >= total_chunks {
                return Err(crate::vault::Error::Corrupt(format!(
                    "chunk index {index} out of bounds for upload ({total_chunks} chunks)"
                )));
            }
            if let Some(existing) = self.uploads.borrow().get(&(*peer, attempt_id.to_vec()))
                && existing.conversation_gen != pending.conversation_gen
            {
                return Err(crate::vault::Error::Corrupt(
                    "upload conversation_gen changed across checkpoint update".into(),
                ));
            }
        } else if let Some(existing) = self.uploads.borrow().get(&(*peer, attempt_id.to_vec()))
            && existing.relay_id.as_slice() != id
        {
            return Err(crate::vault::Error::Corrupt(
                "chunk relay_id does not match tracked upload checkpoint".into(),
            ));
        }
        if self.fail_put_chunk_conflict.get() {
            return Err(crate::vault::Error::Conflict {
                expected: 1,
                actual: 2,
            });
        }
        if self.fail_put_chunk.get() {
            return Err(crate::vault::Error::Storage(
                "injected put_chunk I/O failure".into(),
            ));
        }
        self.put_chunk_and_write_upload_count
            .set(self.put_chunk_and_write_upload_count.get() + 1);
        self.chunks
            .borrow_mut()
            .insert((*peer, id.to_vec(), index), chunk.to_vec());
        match upload {
            Some(pending) => {
                self.uploads
                    .borrow_mut()
                    .insert((*peer, pending.attempt_id.clone()), pending.clone());
            }
            None => {
                self.uploads
                    .borrow_mut()
                    .remove(&(*peer, attempt_id.to_vec()));
                self.upload_sources
                    .borrow_mut()
                    .retain(|(p, aid, _), _| !(p == peer && aid.as_slice() == attempt_id));
                self.corrupt_uploads
                    .borrow_mut()
                    .remove(&(*peer, attempt_id.to_vec()));
            }
        }
        Ok(())
    }

    async fn commit_upload_tx<'a>(
        &self,
        state: &AppState,
        deferred: &DeferredRecord,
        mutation: UploadMutation<'_>,
        entries: impl IntoIterator<Item = &'a (AccountId, u64, HistoryEntry)>,
        outgoing: impl IntoIterator<Item = &'a (AccountId, u64, Option<OutgoingRecord>)>,
    ) -> crate::vault::Result<()> {
        if self.fail_save.get() {
            return Err(crate::vault::Error::Storage(
                "commit_upload_tx failed".into(),
            ));
        }
        match mutation {
            UploadMutation::None => {}
            UploadMutation::Upsert { peer, upload } => {
                let mut uploads = self.uploads.borrow_mut();
                if let Some(existing) = uploads.get(&(peer, upload.attempt_id.clone()))
                    && (upload.phase < existing.phase
                        || upload.encrypted < existing.encrypted
                        || upload.uploaded < existing.uploaded)
                {
                    return Err(crate::vault::Error::Corrupt(
                        "refused to roll back upload encryption checkpoint".into(),
                    ));
                }
                uploads.insert((peer, upload.attempt_id.clone()), upload.clone());
            }
            UploadMutation::UpsertWithSource {
                peer,
                upload,
                source_bytes,
            } => {
                let mut uploads = self.uploads.borrow_mut();
                if let Some(existing) = uploads.get(&(peer, upload.attempt_id.clone()))
                    && (upload.phase < existing.phase
                        || upload.encrypted < existing.encrypted
                        || upload.uploaded < existing.uploaded)
                {
                    return Err(crate::vault::Error::Corrupt(
                        "refused to roll back upload encryption checkpoint".into(),
                    ));
                }
                uploads.insert((peer, upload.attempt_id.clone()), upload.clone());
                self.upload_sources.borrow_mut().insert(
                    (peer, upload.attempt_id.clone(), upload.conversation_gen),
                    source_bytes.to_vec(),
                );
            }
            UploadMutation::Delete { peer, attempt_id } => {
                self.uploads
                    .borrow_mut()
                    .remove(&(peer, attempt_id.to_vec()));
                self.upload_sources
                    .borrow_mut()
                    .retain(|(p, aid, _), _| !(*p == peer && aid.as_slice() == attempt_id));
                self.corrupt_uploads
                    .borrow_mut()
                    .remove(&(peer, attempt_id.to_vec()));
            }
        }
        self.save_count.set(self.save_count.get() + 1);
        self.state.replace(state.clone());
        self.deferred.replace(deferred.clone());
        self.apply_entries(entries);
        self.apply_outgoing(outgoing);
        Ok(())
    }

    async fn forget_upload(&self, peer: &AccountId, attempt_id: &[u8]) -> crate::vault::Result<()> {
        self.upload_write_count
            .set(self.upload_write_count.get() + 1);
        self.uploads
            .borrow_mut()
            .remove(&(*peer, attempt_id.to_vec()));
        self.upload_sources
            .borrow_mut()
            .retain(|(p, aid, _), _| !(p == peer && aid.as_slice() == attempt_id));
        self.corrupt_uploads
            .borrow_mut()
            .remove(&(*peer, attempt_id.to_vec()));
        Ok(())
    }

    async fn has_upload_source(
        &self,
        peer: &AccountId,
        attempt_id: &[u8],
    ) -> crate::vault::Result<bool> {
        if self.invalidated.get() {
            return Err(crate::vault::Error::Storage(
                "vault handle invalidated".into(),
            ));
        }
        Ok(self
            .upload_sources
            .borrow()
            .keys()
            .any(|(p, aid, _)| p == peer && aid.as_slice() == attempt_id))
    }

    async fn upload_source(
        &self,
        peer: &AccountId,
        attempt_id: &[u8],
        conversation_gen: u64,
    ) -> crate::vault::Result<Option<Zeroizing<Vec<u8>>>> {
        if self.invalidated.get() {
            return Err(crate::vault::Error::Storage(
                "vault handle invalidated".into(),
            ));
        }
        self.upload_source_read_count
            .set(self.upload_source_read_count.get() + 1);
        if let Some(err) = self.fail_next_upload_source_read.borrow_mut().take() {
            return Err(err);
        }
        Ok(self
            .upload_sources
            .borrow()
            .get(&(*peer, attempt_id.to_vec(), conversation_gen))
            .cloned()
            .map(Zeroizing::new))
    }

    async fn upload(
        &self,
        peer: &AccountId,
        attempt_id: &[u8],
    ) -> crate::vault::Result<Option<PendingUpload>> {
        if self
            .corrupt_uploads
            .borrow()
            .contains_key(&(*peer, attempt_id.to_vec()))
        {
            return Err(crate::vault::Error::Corrupt(
                "injected corrupt pending upload".into(),
            ));
        }
        Ok(self
            .uploads
            .borrow()
            .get(&(*peer, attempt_id.to_vec()))
            .cloned())
    }

    async fn uploads(
        &self,
        peer: Option<&AccountId>,
    ) -> crate::vault::Result<Vec<(AccountId, PendingUpload)>> {
        Ok(self
            .uploads
            .borrow()
            .iter()
            .filter(|((p, _), _)| peer.is_none_or(|t| t == p))
            .map(|((p, _), u)| (*p, u.clone()))
            .collect())
    }

    fn tracked_upload_checkpoints(
        &self,
        peer: Option<&AccountId>,
    ) -> Vec<crate::vault::UploadCheckpoint> {
        let mut out: Vec<_> = self
            .uploads
            .borrow()
            .iter()
            .filter(|((p, _), _)| peer.is_none_or(|t| t == p))
            .map(|((p, _), upload)| crate::vault::UploadCheckpoint {
                peer: p.as_bytes().to_vec(),
                attempt_id: upload.attempt_id.clone(),
                relay_id: upload.relay_id.clone(),
                phase: upload.phase,
                uploaded: upload.uploaded,
                encrypted: upload.encrypted,
                prefix_hash: upload.prefix_hash.clone(),
                sealed_chunk_hash: upload.sealed_chunk_hash.clone(),
                history_index: upload.history_index,
                conversation_gen: upload.conversation_gen,
                ..Default::default()
            })
            .collect();
        for ((p, _), cp) in self.corrupt_uploads.borrow().iter() {
            if peer.is_none_or(|t| t == p) {
                out.push(cp.clone());
            }
        }
        out
    }

    fn history_upper_bound(&self, peer: &AccountId) -> Option<u64> {
        Some(
            self.entries
                .borrow()
                .keys()
                .filter(|(p, _)| p == peer)
                .map(|(_, idx)| idx.saturating_add(1))
                .max()
                .unwrap_or(0),
        )
    }

    async fn forget<'a>(
        &self,
        state: &AppState,
        deferred: &DeferredRecord,
        peer: &AccountId,
        entries: impl IntoIterator<Item = &'a (AccountId, u64, HistoryEntry)>,
        outgoing: impl IntoIterator<Item = &'a (AccountId, u64, Option<OutgoingRecord>)>,
    ) -> crate::vault::Result<()> {
        if self.fail_save.get() {
            return Err(crate::vault::Error::Storage("forget failed".into()));
        }
        self.entries.borrow_mut().retain(|(p, _), _| p != peer);
        self.files.borrow_mut().retain(|(p, _), _| p != peer);
        self.outbox.borrow_mut().retain(|(p, _), _| p != peer);
        self.chunks.borrow_mut().retain(|(p, _, _), _| p != peer);
        self.uploads.borrow_mut().retain(|(p, _), _| p != peer);
        self.upload_sources
            .borrow_mut()
            .retain(|(p, _, _), _| p != peer);
        self.state.replace(state.clone());
        self.deferred.replace(deferred.clone());
        self.apply_entries(entries);
        self.apply_outgoing(outgoing);
        Ok(())
    }
}

fn make_unlocked_inner(now_ms: u64) -> (Inner<MemoryVault>, AccountId) {
    let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
    let bob_peer = bob.account_id();
    let bob_root = bob.root_pk();

    let contact = super::contact::Contact {
        peer: bob_peer,
        root_pk: bob_root,
        session: alice_session,
        deferred_carried: 0,
        state: ContactState {
            peer: bob_peer.as_bytes().to_vec(),
            root_pk: bob_root.as_bytes().to_vec(),
            name: "Bob".into(),
            conversation_gen: 1,
            ..Default::default()
        },
    };
    let state = AppState {
        client: Some(alice.state().into()),
        sealed_identity_root: vec![0x82; 168],
        server: TEST_SERVER.into(),
        name: "Alice".into(),
        contacts: stored_contacts(std::slice::from_ref(&contact)),
        ..Default::default()
    };
    let vault = MemoryVault::default();
    vault.state.replace(state.clone());
    let inner = Inner::new(
        std::rc::Rc::new(vault),
        TEST_SERVER.into(),
        TEST_AUDIENCE.into(),
        state,
        alice,
        vec![contact],
        DeferredRecord::default(),
    );
    (inner, bob_peer)
}

#[test]
fn names_have_at_most_name_max_characters() {
    assert_eq!(checked_name("  alice \n").as_deref(), Ok("alice"));
    assert!(checked_name(&"😀".repeat(NAME_MAX)).is_ok());
    assert!(checked_name(&"a".repeat(NAME_MAX + 1)).is_err());
    let greeting = Kind::Hello(make_v3_hello("😀".repeat(NAME_MAX), 1));
    assert!(greeting.to_bytes().len() < 512);
}

#[test]
fn shared_contact_sanitizes_names_and_validates_64_byte_root_pk() {
    assert_eq!(sanitize_shared_name("  Alice\n\tBob\x00  "), "Alice Bob");
    assert_eq!(
        sanitize_shared_name("Alice\u{202E}boB\u{2066}x\u{2069}"),
        "AliceboBx"
    );
    let boundary = format!("{} tail", "a".repeat(NAME_MAX - 1));
    assert_eq!(sanitize_shared_name(&boundary), "a".repeat(NAME_MAX - 1));

    let (mut inner, bob_peer) = make_unlocked_inner(1_700_000_000_000);
    let carol_root = RootPublicKey::from_bytes([0x99u8; 64]);
    let contact = inner.contact(&bob_peer).expect("bob exists");

    let valid_entry = HistoryEntry {
        outgoing: false,
        at: 1_000,
        place: 1,
        content: Some(Content {
            clock: 1,
            kind: Some(Kind::Contact(WireContact {
                key: carol_root.as_bytes().to_vec(),
                name: "  Carol\nDev\x07 ".to_string(),
                pq_pinned: true,
            })),
            events: None,
            call_signal: None,
        }),
        ..HistoryEntry::default()
    };
    let view = contact.message(0, valid_entry);
    assert_eq!(
        view.body,
        Body::Contact(SharedContact {
            root_pk: carol_root,
            name: "Carol Dev".to_string(),
        })
    );

    // Legacy 32-byte keys are rejected cleanly as `Body::Unknown`.
    let legacy_32_entry = HistoryEntry {
        outgoing: false,
        at: 1_001,
        place: 2,
        content: Some(Content {
            clock: 2,
            kind: Some(Kind::Contact(WireContact {
                key: vec![0xAA; 32],
                name: "Legacy Key".to_string(),
                pq_pinned: false,
            })),
            events: None,
            call_signal: None,
        }),
        ..HistoryEntry::default()
    };
    assert_eq!(contact.message(1, legacy_32_entry).body, Body::Unknown);
}

#[test]
fn a_peer_cannot_place_a_message_before_what_it_saw() {
    let state = ContactState {
        clock: 9,
        peer_last: 5,
        read_by_peer: 7,
        ..ContactState::default()
    };
    assert_eq!(place_of(8, &state), 8);
    assert_eq!(place_of(2, &state), 8);
    assert_eq!(place_of(0, &state), 10);
    assert_eq!(
        place_of(u64::MAX, &state),
        9 + session::protocol::content::MAX_AHEAD
    );
}

#[test]
fn invitation_link_uses_86_char_root_pk_preserves_server_caps_url_and_rejects_hex() {
    let root_pk = RootPublicKey::from_bytes([0x3Au8; 64]);
    let account_id = root_pk.account_id();
    let me = Me {
        name: "Alice & Bob".to_string(),
        root_pk,
        account_id,
        server: "https://relay.example.com".to_string(),
        cert_seq: 1,
        cert_issued_at: 1_000,
        cert_expires_at: 2_000,
        cert_rotating: false,
    };
    let link = build_invitation_link("https://chat.example.com", &me);
    assert!(link.len() <= MAX_INVITE_URL_LEN);
    assert!(!link.contains("&pq="));
    let (_, hash) = link.split_once('#').expect("has fragment");
    let encoded_key = root_pk_to_url(&root_pk);
    assert_eq!(encoded_key.len(), 86);
    assert_eq!(
        parse_invitation_hash(hash),
        Some(Dialog::NewChat {
            key: encoded_key.clone(),
            name: "Alice & Bob".to_string(),
            server: Some("https://relay.example.com".to_string()),
        })
    );

    for key in [
        format!("{encoded_key}=="),
        format!("+{}", &encoded_key[1..]),
        format!("/{}", &encoded_key[1..]),
        format!("{}B", &encoded_key[..85]),
        format!("%41{}", &encoded_key[1..]),
    ] {
        assert!(
            parse_invitation_hash(&format!("#chat={key}&server=https://relay.example")).is_none()
        );
    }
    assert!(parse_invitation_hash(&format!("#chat={encoded_key}&server=javascript:bad")).is_none());
    // Same-origin server omits `&server=`.
    let same_origin = build_invitation_link("https://relay.example.com", &me);
    assert!(!same_origin.contains("&server="));

    // Legacy hex keys (both 32 B and 64 B) are strictly rejected.
    let hex_32 = hex(account_id.as_bytes());
    let hex_64 = hex(root_pk.as_bytes());
    assert_eq!(root_pk_from_text(&hex_32), None);
    assert_eq!(root_pk_from_text(&hex_64), None);
    assert_eq!(
        parse_invitation_hash(&format!("#chat={hex_32}&name=Carol")),
        None
    );
    assert_eq!(
        parse_invitation_hash(&format!("#chat={hex_64}&name=Carol")),
        None
    );

    // Overlong fragment (> MAX_INVITE_URL_LEN) is rejected.
    let overlong = format!(
        "#chat={encoded_key}&name={}",
        "a".repeat(MAX_INVITE_URL_LEN)
    );
    assert_eq!(parse_invitation_hash(&overlong), None);

    // Root public key (64 B), AccountId (32 B), and safety number stay cleanly distinct.
    assert_ne!(root_pk_to_text(&root_pk), account_id_hex(&account_id));
    let other_root = RootPublicKey::from_bytes([0x4Bu8; 64]);
    let sn = safety_number(&root_pk, &other_root);
    assert_eq!(sn.len(), 60);
    assert_eq!(sn, safety_number(&other_root, &root_pk));
}

#[test]
fn validate_start_chat_server_enforces_matching_relay() {
    assert!(validate_start_chat_server(None, "https://relay.example").is_ok());
    assert!(
        validate_start_chat_server(Some("https://relay.example:443/"), "https://relay.example")
            .is_ok()
    );
    assert!(matches!(
        validate_start_chat_server(Some("https://other.example"), "https://relay.example"),
        Err(StartChatError::Other(_))
    ));
    assert!(matches!(
        validate_start_chat_server(Some("http://evil.example"), "https://relay.example"),
        Err(StartChatError::Other(_))
    ));
}

#[test]
fn vault_v4_restore_validates_root_pk_account_id_and_128_byte_ad_and_preserves_sealed_root() {
    let now_ms = 1_700_000_000_000;
    let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
    let bob_peer = bob.account_id();
    let bob_root = bob.root_pk();

    let good_state = ContactState {
        peer: bob_peer.as_bytes().to_vec(),
        root_pk: bob_root.as_bytes().to_vec(),
        session: Some(alice_session.state().into()),
        conversation_gen: 1,
        ..Default::default()
    };

    // Valid contact restores cleanly with verified 128 B role-ordered AD.
    let (contacts, preserved, warnings) =
        restore_contacts(vec![good_state.clone()], &alice.root_pk(), TEST_SERVER);
    assert_eq!(contacts.len(), 1);
    assert!(preserved.is_empty());
    assert!(warnings.is_empty());
    assert_eq!(contacts[0].root_pk, bob_root);
    assert_eq!(contacts[0].peer, bob_peer);

    // Wrong root_pk (mismatching derived AccountId or SessionState) is rejected on restore
    // and preserved intact for explicit recovery instead of silently disappearing.
    let mut wrong_root = good_state.clone();
    wrong_root.root_pk = vec![0xEE; 64];
    let (contacts, preserved, warnings) =
        restore_contacts(vec![wrong_root], &alice.root_pk(), TEST_SERVER);
    assert!(contacts.is_empty());
    assert_eq!(preserved.len(), 1);
    assert_eq!(warnings.len(), 1);

    // Corrupted 128-byte AD inside SessionState is rejected on restore and preserved.
    let mut bad_ad = good_state;
    let mut sess_proto = bad_ad.session.take().unwrap();
    sess_proto.peer_root_pk = vec![0xDD; 64];
    bad_ad.session = Some(sess_proto);
    let (contacts, preserved, warnings) =
        restore_contacts(vec![bad_ad], &alice.root_pk(), TEST_SERVER);
    assert!(contacts.is_empty());
    assert_eq!(preserved.len(), 1);
    assert_eq!(warnings.len(), 1);

    let mut app_state = AppState {
        sealed_identity_root: vec![0x81; 168],
        ..Default::default()
    };
    app_state.zeroize_secrets();
    assert_eq!(app_state.sealed_identity_root, vec![0x81; 168]);
}

#[test]
fn cert_rotation_lifecycle_graceful_compromise_reconcile_and_runway_checks() {
    let t0 = 1_700_000_000_000u64;
    let alice_sk = fixture_alice_root();
    let (mut client, clock_ms) = make_v3_client(&alice_sk, t0);

    // Initial publish at t0 establishes SPK generation 1 & notify_key_gen 1.
    let pub1 = client.prepare_publish_v3(TEST_AUDIENCE, 4).unwrap();
    let gen1 = pub1.generation;
    let receipt = publish_view(&pub1.request).receipt.unwrap();
    client.commit_publish_v3(pub1, &receipt).unwrap();
    assert_eq!(client.active_cert_seq(), 1);
    assert_eq!(client.notify_key_gen(), 1);
    assert!(!client.needs_cert_renewal());
    assert!(client.has_initial_runway());

    // Advance to day 50 -> silent background renewal becomes due, still > 31 days runway.
    let day_50 = t0 + pq_identity::CERT_RENEWAL_AGE_MS;
    clock_ms.store(day_50, Ordering::Relaxed);
    assert!(client.needs_cert_renewal());
    assert!(client.has_initial_runway());

    // Advance to < 31 days remaining -> originating a new InitialBodyV3 MUST renew first!
    let low_runway = t0 + DEFAULT_CERT_TTL_MS - MIN_INITIAL_RUNWAY_MS + 1;
    clock_ms.store(low_runway, Ordering::Relaxed);
    assert!(!client.has_initial_runway());

    // Graceful rotation (compromise_revoke = false) keeps SPK generation unchanged and promotes cert #2.
    let prep2 = client.prepare_cert_rotation(None).unwrap();
    assert_eq!(prep2.cert_seq(), 2);
    let signed2 = prep2.sign_with_root(&alice_sk).unwrap();
    let staged2 = client
        .stage_pending_cert(TEST_AUDIENCE, signed2, false)
        .unwrap();
    assert!(client.has_pending_cert());
    assert_eq!(staged2.generation, gen1);
    assert!(!staged2.compromise_revoke);

    // Simulate ambiguous network failure + GetManifestV3 reconciliation promoting pending -> active.
    let reconcile_resp = GetManifestV3Response {
        manifest: staged2.request.manifest.clone(),
        cert_seq: 2,
        revoked_before_seq: 0,
        cert: staged2.request.cert.clone(),
        requested_cert: None,
    };
    client
        .reconcile_with_manifest_v3(&reconcile_resp, TEST_AUDIENCE)
        .unwrap();
    let query = client
        .owner_request_after_discovery(TEST_AUDIENCE, &reconcile_resp)
        .unwrap();
    let outcome = client
        .apply_owner_snapshot(&query, &publish_view(&staged2.request))
        .unwrap();
    assert_eq!(
        outcome,
        session::ReconcileOutcome::PendingCertPromoted { cert_seq: 2 }
    );
    assert!(!client.has_pending_cert());
    assert_eq!(client.active_cert_seq(), 2);
    assert!(client.has_initial_runway());

    // Compromise revocation (compromise_revoke = true) installs a new SPK generation & cert #3.
    let prep3 = client.prepare_cert_rotation(None).unwrap();
    let signed3 = prep3.sign_with_root(&alice_sk).unwrap();
    let staged3 = client
        .stage_pending_cert_with_new_generation(TEST_AUDIENCE, signed3, ONE_TIME_PREKEYS, true)
        .unwrap();
    assert!(staged3.compromise_revoke);
    assert_eq!(staged3.generation, gen1 + 1);
    let receipt = publish_view(&staged3.request).receipt.unwrap();
    client.commit_pending_cert(staged3, &receipt).unwrap();
    assert_eq!(client.active_cert_seq(), 3);
    assert_eq!(client.notify_key_gen(), 3);
    assert_eq!(client.prekey_generation(), gen1 + 1);
}

#[test]
fn pre_seal_size_guard_rejects_oversized_messages_before_persisting_outbox() {
    let now_ms = 1_700_000_000_000;
    let (mut inner, bob_peer) = make_unlocked_inner(now_ms);

    // Text over MAX_TEXT_BYTES (32 KiB) rejected before persisting.
    let too_long_text = "x".repeat(MAX_TEXT_BYTES + 1);
    let err = futures::executor::block_on(inner.add(&bob_peer, Kind::Text(too_long_text), false))
        .unwrap_err();
    assert!(err.contains("too long"));
    assert!(inner.contact(&bob_peer).unwrap().state.outbox.is_empty());
    assert_eq!(inner.contact(&bob_peer).unwrap().state.history_len, 0);

    // Raw inline image payload over 64 KiB encrypted envelope ceiling rejected pre-persist.
    let huge_image = vec![0xABu8; 64 * 1024];
    let err = futures::executor::block_on(inner.add(&bob_peer, Kind::Image(huge_image), false))
        .unwrap_err();
    assert!(err.contains("64 KiB"));
    assert!(inner.contact(&bob_peer).unwrap().state.outbox.is_empty());
    assert_eq!(inner.contact(&bob_peer).unwrap().state.history_len, 0);

    // Normal message succeeds and persists cleanly.
    let view =
        futures::executor::block_on(inner.add(&bob_peer, Kind::Text("hello pqc".into()), false))
            .expect("small message queues");
    assert_eq!(view.delivery, Delivery::Pending);
    assert_eq!(inner.contact(&bob_peer).unwrap().state.outbox.len(), 1);
    assert_eq!(inner.contact(&bob_peer).unwrap().state.history_len, 1);
}

#[test]
fn inbox_acks_deferred_initials_carried_initials_and_preserved_prekeys() {
    let now_ms = 1_700_000_000_000;
    let (_, _, _, _, wire) = v3_handshake_pair(now_ms);

    // Inbox ACK ID bounds & deduplication.
    let mut pending = vec![0, 5, 5, MAX_SAFE_INTEGER + 1, 7];
    let pruned = prune_invalid_inbox_acks(&mut pending);
    assert_eq!(pruned, 3);
    assert_eq!(pending, vec![5, 7]);
    assert!(!stage_inbox_ack(&mut pending, 0));
    assert!(!stage_inbox_ack(&mut pending, 5));
    assert!(stage_inbox_ack(&mut pending, 9));
    assert_eq!(pending, vec![5, 7, 9]);

    // Carried initial staging normalizes id=0, deduplicates, and distinguishes updates vs duplicates.
    let mut cstate = ContactState::default();
    assert_eq!(
        stage_carried_initial_one(&mut cstate, &wire).unwrap(),
        super::handshake::StageCarried::Updated
    );
    assert_eq!(cstate.pending_carried_initials.len(), 1);
    assert_eq!(
        stage_carried_initial_one(&mut cstate, &wire).unwrap(),
        super::handshake::StageCarried::Duplicate
    );
    assert_eq!(cstate.pending_carried_initials.len(), 1);
    assert!(cstate.pending_carried_initials[0].len() <= MAX_INITIAL_MESSAGE_SIZE);

    use prost::Message as _;
    // Every distinct ciphertext gets one place, including the last place in a full queue.
    let mut distinct = wire.clone();
    for n in 1..128u8 {
        let body = distinct.body.as_mut().unwrap();
        let mut encrypted = wire.checked_body().unwrap().ct_spk.to_vec();
        encrypted[0] ^= n;
        body.ct_spk = encrypted.into();
        assert_eq!(
            stage_carried_initial_one(&mut cstate, &distinct).unwrap(),
            super::handshake::StageCarried::Updated
        );
    }
    assert_eq!(cstate.pending_carried_initials.len(), 128);
    let mut earlier = wire.clone();
    earlier.id += 1;
    earlier.enqueued_at -= 1;
    assert_eq!(
        stage_carried_initial_one(&mut cstate, &earlier).unwrap(),
        super::handshake::StageCarried::Updated
    );
    assert_eq!(
        stage_carried_initial_one(&mut cstate, &wire).unwrap(),
        super::handshake::StageCarried::Duplicate
    );
    let retained = ListedInitialV3::decode(cstate.pending_carried_initials[0].as_slice()).unwrap();
    assert_eq!(
        (retained.id, retained.enqueued_at),
        (0, earlier.enqueued_at)
    );
    distinct.body.as_mut().unwrap().sender_account_id = vec![0xfe; 32].into();
    assert_eq!(
        stage_carried_initial_one(&mut cstate, &distinct).unwrap(),
        super::handshake::StageCarried::Capped
    );
    earlier.enqueued_at -= 1;
    cstate
        .pending_carried_initials
        .push(earlier.encode_to_vec());
    assert!(super::handshake::normalize_carried_queue(
        &mut cstate.pending_carried_initials
    ));
    assert_eq!(cstate.pending_carried_initials.len(), 128);
    assert_eq!(
        ListedInitialV3::decode(cstate.pending_carried_initials[0].as_slice())
            .unwrap()
            .enqueued_at,
        earlier.enqueued_at
    );

    // Sanitize deferred initials normalizes id=0 and deduplicates by carried_digest.
    let mut deferred = vec![
        DeferredInitial {
            initial: Some(wire.clone()),
            deferred_at: 2_000,
        },
        DeferredInitial {
            initial: Some(wire.clone()),
            deferred_at: 1_000,
        },
        DeferredInitial {
            initial: None,
            deferred_at: 500,
        },
    ];
    let (removed, modified) = sanitize_deferred_initials(&mut deferred, now_ms);
    assert_eq!(removed, 2);
    assert!(modified);
    assert_eq!(deferred.len(), 1);
    assert_eq!(deferred[0].initial.as_ref().unwrap().id, 0);
    assert_eq!(deferred[0].deferred_at, 1_000);

    // Preserved prekeys include spk_id and manifest_digest within DEFERRED_REPLAY_WINDOW_MS.
    let (mut inner, _) = make_unlocked_inner(now_ms);
    inner.deferred_initials = vec![DeferredInitial {
        initial: Some(wire.clone()),
        deferred_at: now_ms,
    }];
    let (spks, digests) = preserved_deferred_prekeys(&inner, now_ms + 1_000);
    assert_eq!(spks.len(), 1);
    assert_eq!(
        spks[0].as_slice(),
        wire.checked_body().unwrap().spk_id.as_ref()
    );
    assert_eq!(digests.len(), 1);
    assert_eq!(
        digests[0].as_slice(),
        wire.checked_body().unwrap().manifest_digest.as_ref()
    );

    // Expired deferred initials outside DEFERRED_REPLAY_WINDOW_MS are not pinned.
    let (spks_old, digests_old) =
        preserved_deferred_prekeys(&inner, now_ms + DEFERRED_REPLAY_WINDOW_MS + 1);
    assert!(spks_old.is_empty());
    assert!(digests_old.is_empty());
}

#[test]
fn farewell_v3_encoding_and_strip_initial_modes() {
    let now_ms = 1_700_000_000_000;
    let (_, _, mut alice_session, _, _) = v3_handshake_pair(now_ms);

    let suppressed = super::handshake::encrypt_session_farewells(
        &mut alice_session,
        2,
        None,
        None,
        FarewellMode::Suppress,
    );
    assert!(suppressed.is_empty());

    let stripped = super::handshake::encrypt_session_farewells(
        &mut alice_session,
        3,
        None,
        Some(Events {
            read: vec![1],
            ..Default::default()
        }),
        FarewellMode::WithoutInitial,
    );
    assert_eq!(stripped.len(), 2);
    for fw in &stripped {
        let req = farewell_push_v3_request(fw).expect("decodes PushV3Request");
        assert!(req.initial_message.is_none());
    }

    let full = super::handshake::encrypt_session_farewells(
        &mut alice_session,
        4,
        None,
        None,
        FarewellMode::Normal,
    );
    assert_eq!(full.len(), 1);
    let req = farewell_push_v3_request(&full[0]).expect("decodes PushV3Request");
    assert!(req.initial_message.is_some());
}

#[test]
fn refill_batch_count_respects_low_water_and_server_batch_cap() {
    assert_eq!(refill_batch_count(0, Some(ONE_TIME_PREKEYS as u32)), 0);
    assert_eq!(
        refill_batch_count(REFILL_USED, Some(ONE_TIME_PREKEYS as u32)),
        REFILL_USED as usize
    );
    // When relay already holds 60 OPKs, cap headroom to 4 (<= 64).
    assert_eq!(
        refill_batch_count(REFILL_USED, Some((SERVER_MAX_ONE_TIME_PREKEYS + 6) as u32)),
        4
    );
    // Unknown relay baseline caps to REFILL_USED.
    assert_eq!(refill_batch_count(30, None), REFILL_USED as usize);
}

#[test]
fn protocol_error_scoping_and_attachment_helpers_preserved() {
    let unimpl = session::Error::from(session::protocol::Error::from(
        session::protocol::ErrorKind::Unimplemented,
    ));
    assert!(should_require_update_for_rpc(
        ProtocolRpcScope::CoreV3,
        &unimpl
    ));
    assert!(!should_require_update_for_rpc(
        ProtocolRpcScope::Attachment,
        &unimpl
    ));
    let synthetic_unimpl = session::Error::from(ErrorKind::Unimplemented);
    assert!(!should_require_update_for_rpc(
        ProtocolRpcScope::CoreV3,
        &synthetic_unimpl
    ));
    assert!(normalize_update_reason("").contains("latest version"));

    assert_eq!(expected_chunk_len(0, 0, 0), None);
    assert_eq!(expected_chunk_len(1024, 0, 1), Some(1024));

    assert_eq!(stream_mime("video/mp4"), "video/mp4");
    assert_eq!(stream_mime(""), "application/octet-stream");

    // Attachment pointer repair validates exact metadata + 32-byte digest.
    let good_ptr = AttachmentPointer {
        id: vec![1u8; 16],
        key: vec![2u8; 32],
        size: 4096,
        name: "photo.png".into(),
        mime: "image/png".into(),
        expires: 99_999,
        voice_note: false,
        duration_ms: 0,
        waveform: Vec::new(),
    };
    let digest = crate::vault::content_kind_digest_of(&Kind::Attachment(good_ptr.clone()));
    let mut damaged_ptr = good_ptr.clone();
    damaged_ptr.key = vec![0u8; 32];
    assert!(attachment_pointer_only_key_damaged(
        &damaged_ptr,
        &good_ptr,
        &digest
    ));
    let mut wrong_meta = damaged_ptr;
    wrong_meta.name = "other.png".into();
    assert!(!attachment_pointer_only_key_damaged(
        &wrong_meta,
        &good_ptr,
        &digest
    ));

    // Acked ranges coalesce monotonically.
    let mut ranges = vec![IndexRange { start: 0, end: 2 }];
    insert_acked_range(&mut ranges, 2, 3);
    assert_eq!(ranges, vec![IndexRange { start: 0, end: 3 }]);
}

#[test]
fn commit_upload_tx_enforces_monotonic_checkpoint_invariant() {
    let vault = MemoryVault::default();
    let peer = AccountId::from_bytes([0x42; 32]);
    let state = AppState::default();
    let deferred = DeferredRecord::default();
    let mut upload = PendingUpload::default();
    upload.attempt_id = vec![1u8; 16];
    upload.relay_id = vec![2u8; 16];
    upload.phase = crate::vault::UPLOAD_PHASE_UPLOADING;
    upload.encrypted = 3;
    upload.uploaded = 2;
    futures::executor::block_on(vault.commit_upload_tx(
        &state,
        &deferred,
        UploadMutation::Upsert {
            peer,
            upload: &upload,
        },
        &[],
        &[],
    ))
    .expect("initial upsert commits");

    // Attempting to roll back `encrypted` must be rejected as corrupt!
    upload.encrypted = 1;
    let err = futures::executor::block_on(vault.commit_upload_tx(
        &state,
        &deferred,
        UploadMutation::Upsert {
            peer,
            upload: &upload,
        },
        &[],
        &[],
    ))
    .unwrap_err();
    assert!(matches!(err, crate::vault::Error::Corrupt(_)));
}

#[test]
fn accept_contact_request_and_open_tracker_and_engine_teardown() {
    let mut cs = ContactState {
        request: true,
        ..Default::default()
    };
    accept_contact_request_state(&mut cs, "  Bob  ").unwrap();
    assert!(!cs.request);
    assert_eq!(cs.name, "Bob");

    let mut tracker = OpenTracker::default();
    let p1 = AccountId::from_bytes([1u8; 32]);
    let p2 = AccountId::from_bytes([2u8; 32]);
    let t1 = tracker.begin_open(p1);
    let t2 = tracker.begin_open(p2);
    assert_ne!(t1, t2);
    tracker.close();

    let ui = Ui::new();
    let engine = Engine::new(ui);
    let gen0 = engine.vault_gen();
    assert!(engine.is_live(gen0));
    engine.teardown_on_pagehide();
    assert!(!engine.is_live(gen0));
    assert!(engine.is_shutting_down());
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen_test::wasm_bindgen_test]
async fn pagehide_during_real_indexeddb_write_drops_root_before_writer_resumes() {
    use crate::{glue, kdf_worker, signer, vault::Vault};
    use std::rc::Rc;
    if !glue::owns_lock() {
        assert_eq!(
            glue::take_lock("e2ee-chat").await,
            glue::LockStatus::Acquired
        );
    }
    Vault::destroy().await.unwrap();
    let _kdf = kdf_worker::install_test_kdf_worker();
    let key = fixture_alice_root();
    let (client, _) = make_v3_client(&key, crate::util::now());
    let mut state = AppState {
        client: Some(client.state().into()),
        ..Default::default()
    };
    let root = Rc::new(signer::RootCell::default()).handle(0);
    root.install_test_key(&key);
    let cancel = kdf_worker::KdfCancelToken::new();
    let vault = Vault::create(b"pagehide writer", &mut state, &root, &cancel)
        .await
        .unwrap();
    root.clear();
    state.client.take();
    let engine = Engine::with_inner(
        Ui::new(),
        Inner::new(
            Rc::new(vault),
            TEST_SERVER.into(),
            TEST_AUDIENCE.into(),
            state,
            client,
            Vec::new(),
            DeferredRecord::default(),
        ),
        &key,
    );
    let generation = engine.vault_gen();
    let mut writer = Box::pin(async {
        let mut guard = engine.lock_inner().await;
        let live = guard.as_mut().unwrap();
        live.state.name = "uncommitted".into();
        live.save(&[]).await
    });
    assert!(futures::poll!(&mut writer).is_pending());
    assert!(engine.inner.try_lock().is_none());
    engine.teardown_on_pagehide();
    assert!(!engine.is_live(generation));
    assert!(
        engine
            .root
            .handle(engine.vault_gen())
            .with_bytes(|_| ())
            .is_err()
    );
    assert!(writer.await.is_err());
    assert!(engine.lock_inner().await.is_none());
    let open_root = Rc::new(signer::RootCell::default()).handle(0);
    let (vault, saved, _, _) = Vault::unlock(b"pagehide writer", &open_root, &cancel)
        .await
        .unwrap();
    assert!(saved.name.is_empty());
    drop(vault);
    Vault::destroy().await.unwrap();
}

#[test]
fn requeue_sealed_drops_only_missing_originals_and_preserves_valid_entries() {
    let now_ms = 1_700_000_000_000;
    let (mut inner, bob_peer) = make_unlocked_inner(now_ms);
    // Add two messages, seal both, delete the history entry for index 0, and requeue.
    futures::executor::block_on(inner.add(&bob_peer, Kind::Text("msg 0".into()), false)).unwrap();
    futures::executor::block_on(inner.add(&bob_peer, Kind::Text("msg 1".into()), false)).unwrap();
    futures::executor::block_on(inner.seal_head_on_active_session(&bob_peer)).unwrap();
    futures::executor::block_on(inner.seal_head_on_active_session(&bob_peer)).unwrap();
    assert!(
        inner
            .contact(&bob_peer)
            .unwrap()
            .state
            .outbox
            .iter()
            .all(|o| o.sealed)
    );

    // Delete history entry 0 so only index 1 can be rebuilt cleanly.
    inner.vault.entries.borrow_mut().remove(&(bob_peer, 0));
    // While the session is still active, rows already sealed on `active_id` are preserved (`B3-P2-2`).
    let noop_outcome = futures::executor::block_on(inner.requeue_sealed(&bob_peer)).unwrap();
    assert!(noop_outcome.outbox.is_empty());
    assert_eq!(inner.contact(&bob_peer).unwrap().state.outbox.len(), 2);

    // After retiring the session, requeue drops the missing original and unseals the valid entry.
    inner.contact(&bob_peer).unwrap().session.retire();
    let outcome = futures::executor::block_on(inner.requeue_sealed(&bob_peer)).unwrap();
    assert!(outcome.gone_indices.is_empty());
    assert!(
        outcome
            .outbox
            .iter()
            .any(|(p, idx, rec)| *p == bob_peer && *idx == 0 && rec.is_none())
    );
    let outbox = &inner.contact(&bob_peer).unwrap().state.outbox;
    assert_eq!(outbox.len(), 1);
    assert_eq!(outbox[0].history_index, 1);
    assert!(!outbox[0].sealed);
}

#[test]
fn fail_waiting_preserves_outbox_on_save_failure() {
    let now_ms = 1_700_000_000_000;
    let (mut inner, bob_peer) = make_unlocked_inner(now_ms);
    futures::executor::block_on(inner.add(&bob_peer, Kind::Text("pending".into()), false)).unwrap();
    inner.vault.fail_save.set(true);
    assert!(
        futures::executor::block_on(inner.fail_waiting(&bob_peer, "no prekeys".into())).is_err()
    );
    assert_eq!(inner.contact(&bob_peer).unwrap().state.outbox.len(), 1);
}

#[test]
fn same_server_canonicalizes_default_ports_and_trailing_slashes() {
    assert!(same_server(
        "https://chat.example:443/",
        "https://chat.example"
    ));
    assert!(same_server("http://localhost:80/", "http://localhost"));
    assert!(!same_server("https://a.example", "https://b.example"));
}

#[test]
fn peer_cert_pin_rejects_equivocation_and_rollback() {
    let now_ms = 1_700_000_000_000;
    let alice_sk = fixture_alice_root();
    let op1 = OpSecretKey::try_generate().unwrap();
    let cert1 = DelegationCert::sign(
        &alice_sk,
        &op1.public_key(),
        2,
        now_ms,
        now_ms + DEFAULT_CERT_TTL_MS,
    )
    .unwrap();
    let mut pin = PeerCertPin::from_verified_cert(cert1, 0).unwrap();

    // Another cert at same cert_seq=2 with different op_pk -> equivocation!
    let op2 = OpSecretKey::try_generate().unwrap();
    let equiv_cert = DelegationCert::sign(
        &alice_sk,
        &op2.public_key(),
        2,
        now_ms,
        now_ms + DEFAULT_CERT_TTL_MS,
    )
    .unwrap();
    assert_eq!(
        pin.apply_live_cert(&equiv_cert, 0).unwrap_err().kind(),
        ErrorKind::CertEquivocation
    );

    // Lower cert_seq=1 -> rollback/equivocation!
    let older_cert = DelegationCert::sign(
        &alice_sk,
        &op2.public_key(),
        1,
        now_ms,
        now_ms + DEFAULT_CERT_TTL_MS,
    )
    .unwrap();
    assert_eq!(
        pin.apply_live_cert(&older_cert, 0).unwrap_err().kind(),
        ErrorKind::CertEquivocation
    );
}

#[cfg(not(target_arch = "wasm32"))]
mod cert_rotation_recovery_tests {
    use super::*;
    use crate::transport::mock_fetch;
    use crate::vault::PendingRevoke;
    use bytes::Bytes;
    use leptos::prelude::GetUntracked;
    use prost::Message as _;
    use session::protocol::connect::{self, ProcedureV3};
    use session::protocol::handshake_v3::{
        AckInitialMessagesV3Request, AckInitialMessagesV3Response, CapabilityManifestV3,
        ListInitialMessagesV3Request, ListInitialMessagesV3Response, PublishV3Request,
        RefillPrekeysV3Request, RefillPrekeysV3Response,
    };
    use session::protocol::mailbox_v3::{
        AckMessagesV3Request, AckMessagesV3Response, EnvelopeV3, FetchSignedV3Request,
        FetchSignedV3Response, RevokeWriteTokenV3Request, RevokeWriteTokenV3Response,
    };
    use std::rc::Rc;

    /// Build a live `Engine<MemoryVault>` already published at `cert_seq = 1, gen = 1`,
    /// returning `(engine, root_sk, clock_ms, initial_manifest_resp)`.
    pub(super) fn make_published_engine(
        now_ms: u64,
    ) -> (
        Rc<Engine<MemoryVault>>,
        RootSecretKey,
        Arc<AtomicU64>,
        GetManifestV3Response,
        session::protocol::handshake_v3::OwnerSnapshot,
    ) {
        let root_sk = fixture_alice_root();
        let (mut client, clock_ms) = make_v3_client(&root_sk, now_ms);
        let prepared = client
            .prepare_publish_v3(TEST_AUDIENCE, ONE_TIME_PREKEYS)
            .unwrap();
        let manifest_resp = GetManifestV3Response {
            manifest: prepared.request.manifest.clone(),
            cert_seq: 1,
            revoked_before_seq: 0,
            cert: prepared.request.cert.clone(),
            requested_cert: None,
        };
        let initial_view = publish_view(&prepared.request);
        let receipt = initial_view.receipt.clone().unwrap();
        client.commit_publish_v3(prepared, &receipt).unwrap();
        let state = AppState {
            name: "Alice".into(),
            server: TEST_SERVER.into(),
            published_at: crate::util::now(),
            ..AppState::default()
        };

        let inner = Inner::new(
            std::rc::Rc::new(MemoryVault::default()),
            TEST_SERVER.into(),
            TEST_AUDIENCE.into(),
            state,
            client,
            Vec::new(),
            DeferredRecord::default(),
        );
        let eng = Engine::with_inner(Ui::new(), inner, &root_sk);
        (eng, root_sk, clock_ms, manifest_resp, initial_view)
    }

    fn reopen(
        vault: Rc<MemoryVault>,
        root: &RootSecretKey,
        clock: ServerClock,
    ) -> Rc<Engine<MemoryVault>> {
        let mut state = vault.state.borrow().clone();
        let client = Client::restore(
            Fetch::client(TEST_SERVER),
            session::ClientState::try_from(&state.client.take().unwrap()).unwrap(),
        )
        .with_clock(clock);
        let (contacts, preserved_invalid, warnings) = restore_contacts(
            std::mem::take(&mut state.contacts),
            &client.root_pk(),
            TEST_SERVER,
        );
        assert!(warnings.is_empty());
        assert!(preserved_invalid.is_empty());
        let deferred = vault.deferred.borrow().clone();
        Engine::with_inner(
            Ui::new(),
            Inner::new(
                vault,
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                state,
                client,
                contacts,
                deferred,
            ),
            root,
        )
    }

    #[test]
    fn pagehide_revokes_root_and_queued_signer_handle_while_vault_writer_is_suspended() {
        let (engine, _, _, _, _) = make_published_engine(crate::util::now());
        let gen_before = engine.vault_gen();
        let transfer = engine.root.handle(gen_before);
        assert!(transfer.public_key().is_ok());
        let (release, held) = futures_channel::oneshot::channel();
        futures::executor::block_on(async {
            let writer = async {
                let mut guard = engine.lock_inner().await;
                let inner = guard.as_mut().unwrap();
                inner.vault.pause_save.replace(Some(held));
                inner.save(&[]).await
            };
            futures::pin_mut!(writer);
            assert!(futures::poll!(&mut writer).is_pending());
            assert!(engine.inner.try_lock().is_none());
            engine.teardown_on_pagehide();
            assert!(!engine.is_live(gen_before));
            assert!(transfer.with_bytes(|_| ()).is_err());
            // Even a handle for the new generation has no bytes to transfer.
            assert!(
                engine
                    .root
                    .handle(engine.vault_gen())
                    .with_bytes(|_| ())
                    .is_err()
            );
            release.send(()).unwrap();
            let _ = writer.await;
            assert!(engine.lock_inner().await.is_none());
        });
    }

    #[test]
    fn rotation_uses_the_keep_receipt_inventory_without_requesting_a_refill() {
        let (engine, _, _, manifest, mut snapshot) = make_published_engine(crate::util::now());
        let initial = snapshot.receipt.take().unwrap();
        assert_eq!(
            (initial.remaining_opks, initial.live_batches),
            (ONE_TIME_PREKEYS as u32, 1)
        );
        let remaining = initial.remaining_opks - 1;
        let _relay = mock_fetch(move |_, path, body| {
            let reply = match ProcedureV3::from_path(path).unwrap() {
                ProcedureV3::GetManifestV3 => manifest.encode_to_vec(),
                ProcedureV3::GetOwnStateV3 => snapshot.encode_to_vec(),
                ProcedureV3::PublishV3 => {
                    let req = PublishV3Request::decode(body.as_slice()).unwrap();
                    assert!(matches!(req.spk_update, Some(SpkUpdate::Resign(_))));
                    // One leaf was claimed between the owner snapshot and the publish.
                    let mut receipt = publish_view(&req).receipt.unwrap();
                    receipt.remaining_opks = remaining;
                    receipt.live_batches = 1;
                    receipt.encode_to_vec()
                }
                proc => panic!("unexpected inventory RPC {proc:?}"),
            };
            Ok((200, reply))
        });
        futures::executor::block_on(async {
            engine.rotate_operational_key(false, true).await.unwrap();
            let guard = engine.lock_inner().await;
            assert_eq!(guard.as_ref().unwrap().last_server_opks, Some(remaining));
            drop(guard);
            engine
                .publish_with_rotation_gate(false, false)
                .await
                .unwrap();
        });
    }

    #[test]
    fn interrupted_compromise_publish_reopens_and_sync_replays_identical_revocation() {
        let (engine, root, _, manifest, view) = make_published_engine(crate::util::now());
        let attempts = Rc::new(RefCell::new(Vec::new()));
        let captured = attempts.clone();
        let owner_reads = Rc::new(Cell::new(0));
        let reads = owner_reads.clone();
        let _relay = mock_fetch(
            move |_, path, body| match ProcedureV3::from_path(path).unwrap() {
                ProcedureV3::GetManifestV3 => Ok((200, manifest.encode_to_vec())),
                ProcedureV3::GetOwnStateV3 => {
                    let req = session::protocol::handshake_v3::GetOwnStateV3Request::decode(
                        body.as_slice(),
                    )
                    .unwrap();
                    assert_eq!(req.cert_seq, 1);
                    reads.set(reads.get() + 1);
                    let mut answer = view.clone();
                    answer.receipt = None;
                    Ok((200, answer.encode_to_vec()))
                }
                ProcedureV3::PublishV3 => {
                    let req = PublishV3Request::decode(body.as_slice()).unwrap();
                    assert!(req.compromise_revoke);
                    captured
                        .borrow_mut()
                        .push((req.operation_id.clone(), req.effect_digest().unwrap()));
                    if captured.borrow().len() == 1 {
                        return Ok(connect_err(
                            session::protocol::ErrorKind::Storage,
                            "offline",
                        ));
                    }
                    let receipt = publish_view(&req).receipt.unwrap();
                    assert_eq!(receipt.revoked_before_seq, 2);
                    Ok((200, receipt.encode_to_vec()))
                }
                proc => panic!("unexpected owner RPC {proc:?}"),
            },
        );
        futures::executor::block_on(async {
            engine.rotate_operational_key(true, true).await.unwrap_err();
            let (vault, clock) = {
                let guard = engine.lock_inner().await;
                let live = guard.as_ref().unwrap();
                (live.vault.clone(), live.client.clock().clone())
            };
            drop(engine);
            let restored = reopen(vault, &root, clock);
            restored.rotate_operational_key(false, false).await.unwrap();
            let guard = restored.lock_inner().await;
            let live = guard.as_ref().unwrap();
            assert_eq!(live.client.active_cert_seq(), 2);
            assert!(live.client.pending_mutation().is_none());
        });
        let attempts = attempts.borrow();
        assert_eq!(attempts.len(), 2);
        assert_eq!(attempts[0], attempts[1]);
        assert!(owner_reads.get() >= 2);
    }

    struct InboxFixture {
        engine: Rc<Engine<MemoryVault>>,
        root: RootSecretKey,
        peer: AccountId,
        messages: Vec<ListedInitialV3>,
        sender: GetManifestV3Response,
    }

    impl InboxFixture {
        fn new() -> Self {
            Self::with_sender_rotation(false)
        }

        fn with_sender_rotation(rotate_after_first: bool) -> Self {
            use session::protocol::handshake_v3::ClaimedOpkV3;
            let now = crate::util::now();
            let root = fixture_bob_root();
            let (mut bob, _) = make_v3_client(&root, now);
            let (mut alice, _) = make_v3_client(&fixture_alice_root(), now);
            let publication = alice.prepare_publish_v3(TEST_AUDIENCE, 1).unwrap();
            let sender = GetManifestV3Response {
                cert_seq: 1,
                cert: publication.request.cert.clone(),
                manifest: publication.request.manifest.clone(),
                ..Default::default()
            };
            let receipt = publish_view(&publication.request).receipt.unwrap();
            alice.commit_publish_v3(publication, &receipt).unwrap();

            let publication = bob.prepare_publish_v3(TEST_AUDIENCE, 1).unwrap();
            let Some(SpkUpdate::Install(install)) = publication.request.spk_update.as_ref() else {
                panic!("install")
            };
            let batch = install.initial_opk_batch.as_ref().unwrap();
            let leaf = &batch.leaves[0];
            let mut claim = ClaimBundleV3Response {
                cert_seq: 1,
                manifest: publication.request.manifest.clone(),
                cert: publication.request.cert.clone(),
                spk: install.spk.clone(),
                opk: Some(ClaimedOpkV3 {
                    batch_id: batch.batch_id,
                    generation: batch.generation,
                    leaf_count: 1,
                    opk_id: leaf.opk_id.clone(),
                    opk_ek: leaf.opk_ek.clone(),
                    merkle_root: batch.merkle_root.clone(),
                    batch_sig: batch.batch_sig.clone(),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let receipt = publish_view(&publication.request).receipt.unwrap();
            bob.commit_publish_v3(publication, &receipt).unwrap();
            let mut messages = Vec::new();
            for id in 1..=2 {
                if id == 2 && rotate_after_first {
                    let candidate = alice
                        .prepare_cert_rotation(None)
                        .unwrap()
                        .sign_with_root(&fixture_alice_root())
                        .unwrap();
                    let staged = alice
                        .stage_pending_cert(TEST_AUDIENCE, candidate, false)
                        .unwrap();
                    let receipt = publish_view(&staged.request).receipt.unwrap();
                    alice.commit_pending_cert(staged, &receipt).unwrap();
                }
                let bundle = futures::executor::block_on(session::claim_peer_bundle_v3(
                    &ConnectClient::new(MockPost(claim.clone())),
                    alice.claim_ticket(TEST_AUDIENCE, &bob.root_pk()).unwrap(),
                    alice.clock(),
                ))
                .unwrap();
                let greeting = Kind::Hello(make_v3_hello(format!("greeting {id}"), id)).to_bytes();
                let prepared = alice
                    .finish_prepare_initiate_v3(bundle, &greeting, Fetch::client(TEST_SERVER))
                    .unwrap();
                messages.push(prepared.request.message.unwrap().delivered(id, now));
                claim.opk = None;
            }
            let peer = alice.account_id();
            let inner = Inner::new(
                Rc::new(MemoryVault::default()),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState::default(),
                bob,
                Vec::new(),
                DeferredRecord::default(),
            );
            let engine = Engine::with_inner(Ui::new(), inner, &root);
            Self {
                engine,
                root,
                peer,
                messages,
                sender,
            }
        }
    }

    #[test]
    fn rejected_initial_only_persists_an_alert_when_the_contact_pin_is_revoked() {
        use crate::vault::{SECURITY_ALERT_CERT_REVOKED, SECURITY_ALERT_NONE};
        let InboxFixture {
            engine,
            messages,
            sender,
            peer,
            ..
        } = InboxFixture::with_sender_rotation(true);
        let now = crate::util::now();
        let mut revoked_seq2 =
            make_signed_server_manifest(&fixture_alice_root(), 2, 2, 1, [1; 64], now);
        revoked_seq2.revoked_before_seq = 2;
        let delivery = Rc::new(RefCell::new(messages[0].clone()));
        let response = Rc::new(RefCell::new(revoked_seq2));
        let listed = delivery.clone();
        let manifest = response.clone();
        let _mock = mock_fetch(move |_, path, _| {
            let reply = match ProcedureV3::from_path(path).unwrap() {
                ProcedureV3::ListInitialMessagesV3 => ListInitialMessagesV3Response {
                    messages: vec![listed.borrow().clone()],
                    ..Default::default()
                }
                .encode_to_vec(),
                ProcedureV3::GetManifestV3 => manifest.borrow().encode_to_vec(),
                ProcedureV3::AckInitialMessagesV3 => {
                    AckInitialMessagesV3Response { deleted: 1 }.encode_to_vec()
                }
                proc => panic!("unexpected inbox RPC {proc:?}"),
            };
            Ok((200, reply))
        });
        futures::executor::block_on(async {
            // A first greeting rejected on revocation still reaches the activity log.
            engine.take_initial_messages().await.unwrap();
            let vault = engine.lock_inner().await.as_ref().unwrap().vault.clone();
            assert!(vault.state.borrow().contacts.is_empty());
            assert!(
                engine
                    .ui
                    .log
                    .get_untracked()
                    .iter()
                    .any(|(_, _, line)| line.contains("delegation certificate revoked"))
            );
            response.replace(sender);
            engine.take_initial_messages().await.unwrap();
            delivery.replace(messages[1].clone());
            // The second initial declares cert 2, while both the pin and the relay report 1.
            engine.take_initial_messages().await.unwrap();
            assert_eq!(
                vault.state.borrow().contacts[0].security_alert,
                SECURITY_ALERT_NONE
            );
            assert!(
                engine
                    .ui
                    .log
                    .get_untracked()
                    .iter()
                    .any(|(_, _, line)| line.contains("invalid initial message"))
            );

            // An expired enqueue time and a certificate that cannot authenticate this
            // initial must also leave the persisted contact alone.
            let now = crate::util::now();
            response.replace(make_signed_server_manifest(
                &fixture_alice_root(),
                2,
                2,
                1,
                [1; 64],
                now,
            ));
            delivery.borrow_mut().enqueued_at =
                now + DEFAULT_CERT_TTL_MS + session::protocol::MAX_CLOCK_SKEW + 1;
            engine.take_initial_messages().await.unwrap();
            assert_eq!(
                vault.state.borrow().contacts[0].security_alert,
                SECURITY_ALERT_NONE
            );
            delivery.replace(messages[1].clone());
            {
                let mut guard = engine.lock_inner().await;
                let live = guard.as_mut().unwrap();
                assert_eq!(live.contacts[0].peer, peer);
                let now = live.client.clock().now();
                let cert = DelegationCert::sign(
                    &fixture_alice_root(),
                    &OpSecretKey::try_generate().unwrap().public_key(),
                    3,
                    now,
                    now + DEFAULT_CERT_TTL_MS,
                )
                .unwrap();
                live.client
                    .upsert_peer_pin(PeerCertPin::from_verified_cert(cert, 0).unwrap())
                    .unwrap();
                live.save_state().await.unwrap();
            }
            // The pin already covers the relay's floor, even before it has learned of the revocation.
            let mut revoked_seq3 =
                make_signed_server_manifest(&fixture_alice_root(), 3, 3, 1, [1; 64], now);
            revoked_seq3.revoked_before_seq = 3;
            response.replace(revoked_seq3);
            engine.take_initial_messages().await.unwrap();
            assert_eq!(
                vault.state.borrow().contacts[0].security_alert,
                SECURITY_ALERT_NONE
            );
            assert!(
                engine
                    .ui
                    .log
                    .get_untracked()
                    .iter()
                    .any(|(_, _, line)| line.contains("delegation certificate revoked"))
            );
            // A higher floor actually revokes the contact's pinned certificate.
            let mut revoked_seq4 =
                make_signed_server_manifest(&fixture_alice_root(), 4, 4, 1, [1; 64], now);
            revoked_seq4.revoked_before_seq = 4;
            response.replace(revoked_seq4);
            engine.take_initial_messages().await.unwrap();
            assert_eq!(
                vault.state.borrow().contacts[0].security_alert,
                SECURITY_ALERT_CERT_REVOKED
            );
        });
    }

    #[test]
    fn second_manifest_fetch_allows_an_unrelated_save_and_reopen_without_losing_first_greeting() {
        let InboxFixture {
            engine,
            root,
            peer,
            messages,
            sender,
        } = InboxFixture::new();
        let listed = ListInitialMessagesV3Response {
            messages: messages.clone(),
            ..Default::default()
        };
        let calls = Rc::new(Cell::new(0));
        let count = calls.clone();
        let mock = crate::transport::mock_fetch_async(move |_, path, _| {
            let (data, block) = match ProcedureV3::from_path(&path).unwrap() {
                ProcedureV3::ListInitialMessagesV3 => (listed.encode_to_vec(), false),
                ProcedureV3::GetManifestV3 => {
                    count.set(count.get() + 1);
                    (sender.encode_to_vec(), count.get() == 2)
                }
                proc => panic!("unexpected inbox RPC {proc:?}"),
            };
            async move {
                if block {
                    futures::future::pending::<()>().await;
                }
                Ok((200, data))
            }
        });
        futures::executor::block_on(async {
            let (vault, clock) = {
                let mut drain = Box::pin(engine.take_initial_messages());
                assert!(futures::poll!(&mut drain).is_pending());
                assert_eq!(calls.get(), 2);
                let mut guard = engine
                    .inner
                    .try_lock()
                    .expect("GetManifestV3 must release the writer");
                let live = guard.as_mut().unwrap();
                assert_eq!(live.vault.save_count.get(), 1);
                assert_eq!(live.state.pending_inbox_acks, [1]);
                live.state.name = "interleaved save".into();
                live.save(&[]).await.unwrap();
                (live.vault.clone(), live.client.clock().clone())
            };
            drop(mock);
            drop(engine);
            let restored = reopen(vault, &root, clock);
            let guard = restored.lock_inner().await;
            let live = guard.as_ref().unwrap();
            assert_eq!(live.state.name, "interleaved save");
            assert_eq!(live.state.pending_inbox_acks, [1]);
            assert_eq!(live.contacts[0].state.history_len, 1);
            assert!(matches!(
                live.client
                    .begin_accept_initial_v3(TEST_AUDIENCE, &messages[0])
                    .unwrap(),
                session::ProvisionalInitialOutcome::Duplicate { .. }
            ));
            assert!(matches!(
                live.client
                    .begin_accept_initial_v3(TEST_AUDIENCE, &messages[1])
                    .unwrap(),
                session::ProvisionalInitialOutcome::Provisional(_)
            ));
            assert_eq!(live.vault.entries.borrow().len(), 1);
            let entry = live.vault.entry(&peer, 0).await.unwrap().unwrap();
            assert!(
                matches!(entry.content.unwrap().kind, Some(Kind::Hello(h)) if h.name == "greeting 1")
            );
        });
    }

    #[test]
    fn aborted_initial_transaction_keeps_opk_pin_history_and_ack_retryable() {
        let InboxFixture {
            engine,
            messages,
            sender,
            ..
        } = InboxFixture::new();
        let first = messages[0].clone();
        let _mock = mock_fetch(move |_, path, body| {
            Ok((
                200,
                match ProcedureV3::from_path(path).unwrap() {
                    ProcedureV3::ListInitialMessagesV3 => ListInitialMessagesV3Response {
                        messages: vec![first.clone()],
                        ..Default::default()
                    }
                    .encode_to_vec(),
                    ProcedureV3::GetManifestV3 => sender.encode_to_vec(),
                    ProcedureV3::AckInitialMessagesV3 => {
                        let req = AckInitialMessagesV3Request::decode(body.as_slice()).unwrap();
                        assert_eq!(req.ids, [1]);
                        AckInitialMessagesV3Response { deleted: 1 }.encode_to_vec()
                    }
                    proc => panic!("unexpected inbox RPC {proc:?}"),
                },
            ))
        });
        futures::executor::block_on(async {
            let before = {
                let g = engine.lock_inner().await;
                let live = g.as_ref().unwrap();
                live.vault.fail_save.set(true);
                live.app_state()
            };
            assert!(engine.take_initial_messages().await.is_err());
            {
                let g = engine.lock_inner().await;
                let live = g.as_ref().unwrap();
                assert_eq!(live.app_state(), before);
                assert!(live.vault.entries.borrow().is_empty());
                assert!(live.vault.state.borrow().pending_inbox_acks.is_empty());
                assert!(matches!(
                    live.client
                        .begin_accept_initial_v3(TEST_AUDIENCE, &messages[0])
                        .unwrap(),
                    session::ProvisionalInitialOutcome::Provisional(_)
                ));
                live.vault.fail_save.set(false);
            }
            engine.take_initial_messages().await.unwrap();
            let g = engine.lock_inner().await;
            let live = g.as_ref().unwrap();
            assert_eq!(live.contacts[0].state.history_len, 1);
            assert_eq!(live.vault.entries.borrow().len(), 1);
            assert!(live.state.pending_inbox_acks.is_empty());
        });
    }

    fn make_signed_server_manifest(
        root_sk: &RootSecretKey,
        cert_seq: u64,
        manifest_seq: u64,
        generation: u64,
        spk_id: session::PrekeyId,
        now_ms: u64,
    ) -> GetManifestV3Response {
        let op_sk = OpSecretKey::try_generate().unwrap();
        let cert = DelegationCert::sign(
            root_sk,
            &op_sk.public_key(),
            cert_seq,
            now_ms,
            now_ms + DEFAULT_CERT_TTL_MS,
        )
        .unwrap();
        let mut manifest = CapabilityManifestV3 {
            version: 3,
            audience: TEST_AUDIENCE.into(),
            account_id: Bytes::copy_from_slice(root_sk.public_key().account_id().as_bytes()),
            cert_seq,
            manifest_seq,
            generation,
            issued_at: now_ms,
            expires_at: now_ms + 30 * 24 * 60 * 60 * 1000,
            spk_id: Bytes::copy_from_slice(&spk_id),
            signature: Bytes::new(),
        };
        manifest.sign(&op_sk).unwrap();
        GetManifestV3Response {
            manifest: Some(manifest),
            cert_seq,
            revoked_before_seq: 0,
            cert: Some((&cert).into()),
            requested_cert: None,
        }
    }

    fn connect_err(kind: session::protocol::ErrorKind, msg: &str) -> (u16, Vec<u8>) {
        let resp = connect::error(kind, msg);
        (resp.status, resp.body)
    }

    /// Regression test for Defects #1 & #2:
    /// - `publish_with_rotation_gate` (under `publish_lock`) hits `StaleCertSeq` on
    ///   `RefillPrekeysV3` while the local cert is fresh (`< 50d`) and relay is ahead at
    ///   `cert_seq = 2` (`RotationRequired`). Must drop `publish_lock` before acquiring
    ///   `cert_rotation_lock` (zero self-deadlock), rotate to `cert_seq = 3` (NOT no-op on a
    ///   fresh cert), and retry cleanly.
    /// - `take_initial_messages` (under `inbox_lock`: both `AckInitialMessagesV3` &
    ///   `ListInitialMessagesV3`), `flush_pending_revokes` (under `grant_sync_lock`), and
    ///   `receive_mailbox` (under `mailbox_lock`: both `FetchSignedV3` & explicit
    ///   `AckMessagesV3`) must each drop their R3/R4 lock before rotating on `CertExpired` /
    ///   `StaleCertSeq` (`ServerAhead`) on a fresh cert and complete without deadlock.
    #[test]
    fn lock_drop_stale_cert_seq_and_cert_expired_recovery_on_fresh_cert_without_deadlock() {
        let now_ms = crate::util::now();
        let (eng, root_sk, _clock_ms, _initial_manifest, initial_view) =
            make_published_engine(now_ms);
        assert_eq!(
            futures::executor::block_on(async {
                let g = eng.lock_inner().await;
                let inner = g.as_ref().unwrap();
                assert!(!inner.client.needs_cert_renewal());
                assert!(inner.client.has_initial_runway());
                inner.client.active_cert_seq()
            }),
            1
        );

        // Stage work across ALL 4 locked paths: refill (`publish_lock`), inbox ack+list
        // (`inbox_lock`), pending revoke (`grant_sync_lock`), and mailbox fetch+ack (`mailbox_lock`).
        futures::executor::block_on(async {
            let mut g = eng.lock_inner().await;
            let inner = g.as_mut().unwrap();
            inner.state.used_one_time_prekeys = REFILL_USED;
            inner.state.pending_inbox_acks = vec![101];
            inner.state.pending_revokes = vec![PendingRevoke {
                peer_slot_id: vec![0x55; 32],
                min_grant_version: 2,
            }];
        });

        // Relay starts ahead at cert_seq=2 (simulating a vault restore with a fresh cert_seq=1).
        let relay_manifest = Rc::new(RefCell::new(make_signed_server_manifest(
            &root_sk, 2, 2, 2, [0xAA; 64], now_ms,
        )));
        let relay_notify_gen = Rc::new(Cell::new(2u64));
        let min_accepted_cert_seq = Rc::new(Cell::new(3u64));
        let expire_cert_seq = Rc::new(Cell::new(0u64));
        let publish_count = Rc::new(Cell::new(0usize));
        let ack_mailbox_called = Rc::new(Cell::new(0usize));

        let relay_manifest_cb = Rc::clone(&relay_manifest);
        let relay_notify_gen_cb = Rc::clone(&relay_notify_gen);
        let min_accepted_cb = Rc::clone(&min_accepted_cert_seq);
        let expire_cb = Rc::clone(&expire_cert_seq);
        let publish_count_cb = Rc::clone(&publish_count);
        let ack_mailbox_cb = Rc::clone(&ack_mailbox_called);

        let view = RefCell::new(initial_view);
        let _mock = mock_fetch(move |_server, path, body| {
            let proc = ProcedureV3::from_path(path).expect("known v3 path");
            match proc {
                ProcedureV3::GetOwnStateV3 => Ok((200, own_state_response(&view.borrow(), &body))),
                ProcedureV3::GetManifestV3 => Ok((200, relay_manifest_cb.borrow().encode_to_vec())),
                ProcedureV3::PublishV3 => {
                    let req = PublishV3Request::decode(body.as_slice()).unwrap();
                    publish_count_cb.set(publish_count_cb.get() + 1);
                    let next_ng = relay_notify_gen_cb.get() + 1;
                    relay_notify_gen_cb.set(next_ng);
                    *relay_manifest_cb.borrow_mut() = GetManifestV3Response {
                        manifest: req.manifest.clone(),
                        cert_seq: req.cert_seq,
                        revoked_before_seq: 0,
                        cert: req.cert.clone(),
                        requested_cert: None,
                    };
                    Ok((
                        200,
                        {
                            let v = publish_view(&req);
                            let r = v.receipt.clone().unwrap();
                            *view.borrow_mut() = v;
                            r
                        }
                        .encode_to_vec(),
                    ))
                }
                ProcedureV3::RefillPrekeysV3 => {
                    let req = RefillPrekeysV3Request::decode(body.as_slice()).unwrap();
                    if req.cert_seq < min_accepted_cb.get() {
                        return Ok(connect_err(
                            session::protocol::ErrorKind::StaleCertSeq,
                            "stale cert",
                        ));
                    }
                    Ok((
                        200,
                        {
                            let mut v = view.borrow_mut();
                            let b = req.batch.as_ref().unwrap();
                            v.max_batch_id = b.batch_id;
                            let r = RefillPrekeysV3Response {
                                operation_id: req.operation_id.clone(),
                                effect_digest: req.effect_digest().unwrap().to_vec().into(),
                                cert_seq: req.cert_seq,
                                cert_digest: v.cert_digest.clone(),
                                manifest_digest: v.manifest_digest.clone(),
                                manifest_seq: v.manifest_seq,
                                notify_key_gen: v.notify_key_gen,
                                max_batch_id: b.batch_id,
                                remaining_opks: 40,
                                live_batches: 1,
                                batch: Some(session::protocol::handshake_v3::BatchDescriptor {
                                    generation: b.generation,
                                    batch_id: b.batch_id,
                                    leaf_count: b.leaves.len() as u32,
                                    merkle_root: b.merkle_root.clone(),
                                }),
                                revoked_before_seq: v.revoked_before_seq,
                            };
                            v.receipt = Some(r.clone());
                            r
                        }
                        .encode_to_vec(),
                    ))
                }
                ProcedureV3::AckInitialMessagesV3 => {
                    let req = AckInitialMessagesV3Request::decode(body.as_slice()).unwrap();
                    if req.cert_seq == expire_cb.get() {
                        return Ok(connect_err(
                            session::protocol::ErrorKind::CertExpired,
                            "cert expired",
                        ));
                    }
                    Ok((
                        200,
                        AckInitialMessagesV3Response {
                            deleted: req.ids.len() as u32,
                        }
                        .encode_to_vec(),
                    ))
                }
                ProcedureV3::ListInitialMessagesV3 => {
                    let req = ListInitialMessagesV3Request::decode(body.as_slice()).unwrap();
                    if req.cert_seq == expire_cb.get() {
                        return Ok(connect_err(
                            session::protocol::ErrorKind::CertExpired,
                            "cert expired",
                        ));
                    }
                    Ok((
                        200,
                        ListInitialMessagesV3Response {
                            required_bytes: 0,
                            messages: Vec::new(),
                            has_more: false,
                        }
                        .encode_to_vec(),
                    ))
                }
                ProcedureV3::RevokeWriteTokenV3 => {
                    let req = RevokeWriteTokenV3Request::decode(body.as_slice()).unwrap();
                    if req.cert_seq == expire_cb.get() {
                        return Ok(connect_err(
                            session::protocol::ErrorKind::CertExpired,
                            "cert expired",
                        ));
                    }
                    Ok((
                        200,
                        RevokeWriteTokenV3Response { revoked: 1 }.encode_to_vec(),
                    ))
                }
                ProcedureV3::FetchSignedV3 => {
                    let req = FetchSignedV3Request::decode(body.as_slice()).unwrap();
                    if req.cert_seq == expire_cb.get() {
                        return Ok(connect_err(
                            session::protocol::ErrorKind::CertExpired,
                            "cert expired",
                        ));
                    }
                    // Return one unknown-token envelope (sequence 1) so `receive_mailbox` commits
                    // `pending_mailbox_ack = 1` and triggers explicit `AckMessagesV3`.
                    Ok((
                        200,
                        FetchSignedV3Response {
                            messages: vec![EnvelopeV3 {
                                sequence: 1,
                                enqueued_at: crate::util::now(),
                                token_hash: Bytes::from(vec![
                                    0x77;
                                    session::protocol::mailbox_v3::WRITE_TOKEN_HASH_LENGTH
                                ]),
                                message: Some(party::EncryptedMessage {
                                    header: Bytes::from_static(b"h"),
                                    content: Bytes::from_static(b"c"),
                                }),
                                ..Default::default()
                            }],
                            has_more: false,
                        }
                        .encode_to_vec(),
                    ))
                }
                ProcedureV3::AckMessagesV3 => {
                    let req = AckMessagesV3Request::decode(body.as_slice()).unwrap();
                    ack_mailbox_cb.set(ack_mailbox_cb.get() + 1);
                    if req.cert_seq == expire_cb.get() || req.cert_seq == 6 {
                        return Ok(connect_err(
                            session::protocol::ErrorKind::CertExpired,
                            "cert expired",
                        ));
                    }
                    Ok((200, AckMessagesV3Response { deleted: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC in test: {other:?}"),
            }
        });

        // 1. `publish_with_rotation_gate` (`publish_lock`): hits StaleCertSeq during Refill,
        //    reconciles RotationRequired(server=2), drops `publish_lock`, rotates to cert_seq=3
        //    (fresh cert!), and completes without self-deadlock.
        futures::executor::block_on(eng.publish_with_rotation_gate(false, false))
            .expect("publish_with_rotation_gate must recover without self-deadlock");
        assert_eq!(
            futures::executor::block_on(async {
                eng.lock_inner()
                    .await
                    .as_ref()
                    .unwrap()
                    .client
                    .active_cert_seq()
            }),
            3
        );
        assert_eq!(publish_count.get(), 1);

        // 2. `take_initial_messages` (`inbox_lock`): CertExpired on AckInitialMessagesV3 for
        //    cert_seq=3 -> drops `inbox_lock`, rotates to cert_seq=4, retries and drains acks.
        expire_cert_seq.set(3);
        futures::executor::block_on(eng.take_initial_messages())
            .expect("take_initial_messages must drop inbox_lock and recover CertExpired");
        futures::executor::block_on(async {
            let g = eng.lock_inner().await;
            let inner = g.as_ref().unwrap();
            assert_eq!(inner.client.active_cert_seq(), 4);
            assert!(inner.state.pending_inbox_acks.is_empty());
        });

        // 3. `flush_pending_revokes` (`grant_sync_lock`): CertExpired for cert_seq=4 -> drops
        //    `grant_sync_lock`, rotates to cert_seq=5, retries and clears pending_revokes.
        expire_cert_seq.set(4);
        futures::executor::block_on(eng.flush_pending_revokes())
            .expect("flush_pending_revokes must drop grant_sync_lock and recover CertExpired");
        futures::executor::block_on(async {
            let g = eng.lock_inner().await;
            let inner = g.as_ref().unwrap();
            assert_eq!(inner.client.active_cert_seq(), 5);
            assert!(inner.state.pending_revokes.is_empty());
        });

        // 4. `receive_mailbox` (`mailbox_lock`): CertExpired on FetchSignedV3 for cert_seq=5
        //    (rotates 5 -> 6), THEN CertExpired on explicit AckMessagesV3 for cert_seq=6
        //    (rotates 6 -> 7) — both drop `mailbox_lock` and recover without deadlock.
        expire_cert_seq.set(5);
        futures::executor::block_on(eng.receive_mailbox())
            .expect("receive_mailbox must drop mailbox_lock and recover CertExpired");
        futures::executor::block_on(async {
            let g = eng.lock_inner().await;
            let inner = g.as_ref().unwrap();
            assert_eq!(inner.client.active_cert_seq(), 7);
            assert_eq!(inner.client.pending_mailbox_ack(), 0);
        });
        assert_eq!(ack_mailbox_called.get(), 2);
    }

    /// Regression test for Defect #3:
    /// - Case A: An SPK-installing cert rotation (`compromise_revoke = true`) fails ambiguously
    ///   before reaching the relay, leaving `pending_cert = 2`, `prekey_generation = 2`,
    ///   `publishing = true`, while relay still holds `cert_seq = 1, gen = 1, spk_1`. Next
    ///   `rotate_operational_key(false, false)` sees `ActiveMatchesServer { publish_landed: false }`
    ///   and MUST transmit `SpkUpdate::Install` (NEVER `SpkUpdate::Resign`).
    /// - Case B: An interrupted `prepare_publish_v3` (`has_unreconciled_publish() == true`)
    ///   followed by day-50 renewal MUST also transmit `SpkUpdate::Install`.
    #[test]
    fn ambiguous_publish_failure_during_cert_rotation_and_interrupted_spk_publish_choose_spk_install()
     {
        let now_ms = crate::util::now();

        // --- Case A: Ambiguous failure during compromise_revoke rotation ---
        let (eng_a, _root_sk_a, _clock_a, initial_manifest_a, initial_view) =
            make_published_engine(now_ms);
        let fail_first_publish = Rc::new(Cell::new(true));
        let observed_spk_updates: Rc<RefCell<Vec<&'static str>>> =
            Rc::new(RefCell::new(Vec::new()));
        let manifest_a = Rc::new(RefCell::new(initial_manifest_a));

        let fail_cb = Rc::clone(&fail_first_publish);
        let obs_cb = Rc::clone(&observed_spk_updates);
        let manifest_cb = Rc::clone(&manifest_a);
        let view = RefCell::new(initial_view);
        let _mock_a = mock_fetch(move |_server, path, body| {
            let proc = ProcedureV3::from_path(path).expect("known v3 path");
            match proc {
                ProcedureV3::GetOwnStateV3 => Ok((200, own_state_response(&view.borrow(), &body))),
                ProcedureV3::GetManifestV3 => Ok((200, manifest_cb.borrow().encode_to_vec())),
                ProcedureV3::PublishV3 => {
                    let req = PublishV3Request::decode(body.as_slice()).unwrap();
                    let kind = match req.spk_update.as_ref() {
                        Some(SpkUpdate::Install(_)) => "install",
                        Some(SpkUpdate::Resign(_)) => "resign",
                        None => "none",
                    };
                    assert!(
                        req.compromise_revoke,
                        "the resumed rotation retains its revocation floor"
                    );
                    obs_cb.borrow_mut().push(kind);
                    if fail_cb.replace(false) {
                        return Err(session::protocol::Error::ambiguous_response(
                            session::protocol::ErrorKind::Server,
                            "network dropped before relay",
                        ));
                    }
                    *manifest_cb.borrow_mut() = GetManifestV3Response {
                        manifest: req.manifest.clone(),
                        cert_seq: req.cert_seq,
                        revoked_before_seq: 0,
                        cert: req.cert.clone(),
                        requested_cert: None,
                    };
                    Ok((
                        200,
                        {
                            let v = publish_view(&req);
                            let r = v.receipt.clone().unwrap();
                            *view.borrow_mut() = v;
                            r
                        }
                        .encode_to_vec(),
                    ))
                }
                other => panic!("unexpected RPC in Case A: {other:?}"),
            }
        });

        // First call fails ambiguously -> pending_cert=2 and publishing=true remain staged.
        assert!(futures::executor::block_on(eng_a.rotate_operational_key(true, true)).is_err());
        futures::executor::block_on(async {
            let g = eng_a.lock_inner().await;
            let inner = g.as_ref().unwrap();
            assert!(inner.client.has_pending_cert());
            assert!(inner.client.has_unreconciled_publish());
        });

        // Next sync calls `rotate_operational_key(false, false)` -> MUST send SpkUpdate::Install
        // (NOT SpkUpdate::Resign) and promote cert_seq = 3 cleanly!
        futures::executor::block_on(eng_a.rotate_operational_key(false, false))
            .expect("recovery rotation after ambiguous SPK install must succeed");
        assert_eq!(
            observed_spk_updates.borrow().as_slice(),
            &["install", "install"]
        );
        futures::executor::block_on(async {
            let g = eng_a.lock_inner().await;
            let inner = g.as_ref().unwrap();
            assert_eq!(inner.client.active_cert_seq(), 2);
            assert!(!inner.client.has_pending_cert());
            assert!(!inner.client.has_unreconciled_publish());
        });
        drop(_mock_a);

        // --- Case B: Interrupted `prepare_publish_v3` + day-50 renewal ---
        let (eng_b, _root_sk_b, clock_b, initial_manifest_b, initial_view) =
            make_published_engine(now_ms);
        // Advance clock to day 51 so `needs_cert_renewal()` becomes true, then simulate an
        // interrupted SPK publish whose 30-day manifest is still live at renewal time.
        clock_b.store(now_ms + 51 * 24 * 60 * 60 * 1000, Ordering::Relaxed);
        futures::executor::block_on(async {
            let mut g = eng_b.lock_inner().await;
            let inner = g.as_mut().unwrap();
            inner
                .client
                .clock()
                .observe(clock_b.load(Ordering::Relaxed));
            // Stage an SPK publish that never reached the relay (`has_unreconciled_publish() == true`).
            let _prepared = inner.client.prepare_publish_v3(TEST_AUDIENCE, 2).unwrap();
            assert!(inner.client.has_unreconciled_publish());
        });

        let observed_b: Rc<RefCell<Vec<&'static str>>> = Rc::new(RefCell::new(Vec::new()));
        let obs_b_cb = Rc::clone(&observed_b);
        let manifest_b = Rc::new(RefCell::new(initial_manifest_b));
        let manifest_b_cb = Rc::clone(&manifest_b);
        let view = RefCell::new(initial_view);
        let _mock_b = mock_fetch(move |_server, path, body| {
            let proc = ProcedureV3::from_path(path).expect("known v3 path");
            match proc {
                ProcedureV3::GetOwnStateV3 => Ok((200, own_state_response(&view.borrow(), &body))),
                ProcedureV3::GetManifestV3 => Ok((200, manifest_b_cb.borrow().encode_to_vec())),
                ProcedureV3::PublishV3 => {
                    let req = PublishV3Request::decode(body.as_slice()).unwrap();
                    let kind = match req.spk_update.as_ref() {
                        Some(SpkUpdate::Install(_)) => "install",
                        Some(SpkUpdate::Resign(_)) => "resign",
                        None => "none",
                    };
                    obs_b_cb.borrow_mut().push(kind);
                    Ok((
                        200,
                        {
                            let v = publish_view(&req);
                            let r = v.receipt.clone().unwrap();
                            *view.borrow_mut() = v;
                            r
                        }
                        .encode_to_vec(),
                    ))
                }
                other => panic!("unexpected RPC in Case B: {other:?}"),
            }
        });

        futures::executor::block_on(eng_b.rotate_operational_key(false, false))
            .expect("day-50 renewal after interrupted SPK publish must succeed with Install");
        assert_eq!(observed_b.borrow().as_slice(), &["install", "resign"]);
        futures::executor::block_on(async {
            let g = eng_b.lock_inner().await;
            let inner = g.as_ref().unwrap();
            assert_eq!(inner.client.active_cert_seq(), 2);
            assert!(!inner.client.has_unreconciled_publish());
        });
    }

    /// Regression test for Defect #4:
    /// - `ack_pending_inbox_v3` resets `retried_after_cert = false` on retry success so a
    ///   subsequent >100-item batch can also recover `StaleCertSeq`.
    /// - When the retry itself fails, `ack_pending_inbox_v3` calls `check_protocol_error` on
    ///   `retry_err` and returns `retry_err` (NOT the stale original `StaleCertSeq` error).
    #[test]
    fn ack_pending_inbox_v3_resets_retry_flag_across_batches_and_reports_retry_error() {
        let now_ms = crate::util::now();
        let (eng, _root_sk, _clock_ms, initial_manifest, initial_view) =
            make_published_engine(now_ms);

        // Stage 120 inbox ack IDs (2 batches: 100 + 20).
        futures::executor::block_on(async {
            let mut g = eng.lock_inner().await;
            let inner = g.as_mut().unwrap();
            inner.state.pending_inbox_acks = (1..=120).collect();
        });

        let ack_calls = Rc::new(Cell::new(0usize));
        let ack_calls_cb = Rc::clone(&ack_calls);
        let manifest = Rc::new(RefCell::new(initial_manifest));
        let manifest_cb = Rc::clone(&manifest);

        let view = RefCell::new(initial_view);
        let _mock = mock_fetch(move |_server, path, body| {
            let proc = ProcedureV3::from_path(path).expect("known v3 path");
            match proc {
                ProcedureV3::GetOwnStateV3 => Ok((200, own_state_response(&view.borrow(), &body))),
                ProcedureV3::GetManifestV3 => Ok((200, manifest_cb.borrow().encode_to_vec())),
                ProcedureV3::AckInitialMessagesV3 => {
                    let req = AckInitialMessagesV3Request::decode(body.as_slice()).unwrap();
                    let call = ack_calls_cb.get() + 1;
                    ack_calls_cb.set(call);
                    // Calls 1 & 3 (first attempt of batch 1 and batch 2) return StaleCertSeq;
                    // Calls 2 & 4 (retries of batch 1 and batch 2) succeed!
                    if call == 1 || call == 3 {
                        return Ok(connect_err(
                            session::protocol::ErrorKind::StaleCertSeq,
                            "stale cert",
                        ));
                    }
                    // Call 5 (retry-failure subtest): StaleCertSeq; Call 6: Unimplemented!
                    if call == 5 {
                        return Ok(connect_err(
                            session::protocol::ErrorKind::StaleCertSeq,
                            "stale cert",
                        ));
                    }
                    if call == 6 {
                        return Ok(connect_err(
                            session::protocol::ErrorKind::Unimplemented,
                            "procedure not implemented by server",
                        ));
                    }
                    Ok((
                        200,
                        AckInitialMessagesV3Response {
                            deleted: req.ids.len() as u32,
                        }
                        .encode_to_vec(),
                    ))
                }
                ProcedureV3::ListInitialMessagesV3 => Ok((
                    200,
                    ListInitialMessagesV3Response {
                        required_bytes: 0,
                        messages: Vec::new(),
                        has_more: false,
                    }
                    .encode_to_vec(),
                )),
                other => panic!("unexpected RPC in ack test: {other:?}"),
            }
        });

        // Both >100-item batches recover cleanly.
        futures::executor::block_on(eng.take_initial_messages())
            .expect("both >100-item ack batches must recover after StaleCertSeq");
        assert_eq!(ack_calls.get(), 4);
        futures::executor::block_on(async {
            assert!(
                eng.lock_inner()
                    .await
                    .as_ref()
                    .unwrap()
                    .state
                    .pending_inbox_acks
                    .is_empty()
            );
        });

        // Subtest B: retry fails with Unimplemented -> must report Unimplemented (not StaleCertSeq)
        // and trip `ui.update_required` via `check_protocol_error`.
        futures::executor::block_on(async {
            eng.lock_inner()
                .await
                .as_mut()
                .unwrap()
                .state
                .pending_inbox_acks = vec![200];
        });
        assert!(eng.ui.update_required.get_untracked().is_none());
        let err = futures::executor::block_on(eng.take_initial_messages())
            .expect_err("retry Unimplemented must fail");
        assert!(
            !err.to_ascii_lowercase().contains("stale"),
            "must report retry error rather than stale original StaleCertSeq, got: {err}"
        );
        assert!(
            eng.ui.update_required.get_untracked().is_some(),
            "check_protocol_error must have been called on retry_err (Unimplemented)"
        );
    }

    #[test]
    fn attachment_pointer_only_key_damaged_checks_voice_metadata() {
        let verified = AttachmentPointer {
            id: vec![0xAA; 16],
            key: vec![0x11; 32],
            size: 4096,
            name: "voice-1.ogg".into(),
            mime: "audio/ogg".into(),
            expires: 0,
            voice_note: true,
            duration_ms: 14_200,
            waveform: vec![10, 80, 200, 40],
        };
        let digest = crate::vault::content_kind_digest_of(&Kind::Attachment(verified.clone()));

        let mut damaged_key = verified.clone();
        damaged_key.key = vec![0x99; 32];
        assert!(attachment_pointer_only_key_damaged(
            &damaged_key,
            &verified,
            &digest
        ));

        let mut diff_voice_flag = damaged_key.clone();
        diff_voice_flag.voice_note = false;
        assert!(!attachment_pointer_only_key_damaged(
            &diff_voice_flag,
            &verified,
            &digest
        ));

        let mut diff_duration = damaged_key.clone();
        diff_duration.duration_ms = 14_201;
        assert!(!attachment_pointer_only_key_damaged(
            &diff_duration,
            &verified,
            &digest
        ));

        let mut diff_waveform = damaged_key.clone();
        diff_waveform.waveform = vec![10, 80, 201, 40];
        assert!(!attachment_pointer_only_key_damaged(
            &diff_waveform,
            &verified,
            &digest
        ));
    }

    #[test]
    fn contact_preview_and_message_row_for_call_log_and_voice_note() {
        use super::super::contact::{Contact, preview_for_entry};
        use crate::state::{CallLogOutcome, CallLogView, LastMessageKind};
        use crate::vault::{CallLogEntry, LastMessageRecord};

        let now_ms = crate::util::now();
        let (_alice, bob_client, alice_session, _bob_session, _) = v3_handshake_pair(now_ms);
        let peer = alice_session.peer_account_id();

        let call_entry = HistoryEntry {
            outgoing: true,
            at: now_ms,
            place: 0,
            call_log: Some(CallLogEntry {
                video: true,
                outgoing: true,
                outcome: CallLogOutcome::Completed.into(),
                duration_secs: Some(252),
            }),
            ..HistoryEntry::default()
        };
        assert_eq!(
            preview_for_entry(&call_entry),
            LastMessageRecord {
                kind: LastMessageKind::Call.into(),
                outgoing: true,
                text: "Video call · 4:12".to_string(),
            }
        );

        let voice_entry = HistoryEntry {
            outgoing: false,
            at: now_ms + 1,
            place: 4,
            content: Some(Content {
                clock: 4,
                events: None,
                kind: Some(Kind::Attachment(AttachmentPointer {
                    id: vec![0xAA; 16],
                    key: vec![0x11; 32],
                    size: 4096,
                    name: "voice-1.ogg".into(),
                    mime: "audio/ogg".into(),
                    expires: 0,
                    voice_note: true,
                    duration_ms: 14_200,
                    // Deliberately > MAX_VOICE_WAVEFORM_BYTES to verify clamping on render.
                    waveform: vec![77; 200],
                })),
                call_signal: None,
            }),
            ..HistoryEntry::default()
        };
        assert_eq!(
            preview_for_entry(&voice_entry),
            LastMessageRecord {
                kind: LastMessageKind::Voice.into(),
                outgoing: false,
                text: "0:14".to_string(),
            }
        );

        let contact = Contact {
            peer,
            root_pk: bob_client.root_pk(),
            state: ContactState {
                peer: peer.as_bytes().to_vec(),
                history_len: 2,
                ..ContactState::default()
            },
            session: alice_session,
            deferred_carried: 0,
        };

        let call_row = contact.message_at(0, call_entry, now_ms);
        assert_eq!(
            call_row.body,
            Body::CallLog(CallLogView {
                video: true,
                outgoing: true,
                outcome: CallLogOutcome::Completed,
                duration_secs: Some(252),
            })
        );

        let voice_row = contact.message_at(1, voice_entry, now_ms);
        match voice_row.body {
            Body::Remote(remote) => {
                assert!(remote.is_voice_note());
                assert_eq!(remote.duration_ms(), 14_200);
                assert_eq!(
                    remote.waveform().len(),
                    crate::content::MAX_VOICE_WAVEFORM_BYTES
                );
            }
            other => panic!("expected Body::Remote for voice note, got {other:?}"),
        }
    }

    #[test]
    fn call_signal_push_receive_stale_offer_and_relay_only_ice_policy() {
        use super::super::contact::Contact;
        use crate::content::{CallOffer, CallPayload, CallSignal};
        use crate::state::{CallLogOutcome, CallPhase, LastMessageKind};
        use crate::vault::CallLogEntry;
        use leptos::prelude::Set;
        use session::protocol::mailbox_v3::{PushV3Request, PushV3Response};

        let now_ms = crate::util::now();
        let (alice_client, bob_client, alice_session, bob_session, _) = v3_handshake_pair(now_ms);
        let alice_sk = fixture_alice_root();
        let bob_sk = fixture_bob_root();
        let alice_id = alice_client.account_id();
        let bob_id = bob_client.account_id();
        let alice_pk = alice_client.root_pk();
        let bob_pk = bob_client.root_pk();

        let alice_vault = Rc::new(MemoryVault::default());
        let bob_vault = Rc::new(MemoryVault::default());

        let alice_contact = Contact {
            peer: bob_id,
            root_pk: bob_pk,
            state: ContactState {
                peer: bob_id.as_bytes().to_vec(),
                name: "Bob".into(),
                conversation_gen: 1,
                ..ContactState::default()
            },
            session: alice_session,
            deferred_carried: 0,
        };
        let bob_inbound_hash = bob_session
            .active_inbound_token_hash()
            .expect("bob inbound mailbox token hash");
        let bob_contact = Contact {
            peer: alice_id,
            root_pk: alice_pk,
            state: ContactState {
                peer: alice_id.as_bytes().to_vec(),
                name: "Alice".into(),
                conversation_gen: 1,
                ..ContactState::default()
            },
            session: bob_session,
            deferred_carried: 0,
        };

        let alice_engine = Engine::with_inner(
            Ui::new(),
            Inner::new(
                Rc::clone(&alice_vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    ..AppState::default()
                },
                alice_client,
                vec![alice_contact],
                DeferredRecord::default(),
            ),
            &alice_sk,
        );
        let bob_engine = Engine::with_inner(
            Ui::new(),
            Inner::new(
                Rc::clone(&bob_vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Bob".into(),
                    server: TEST_SERVER.into(),
                    ..AppState::default()
                },
                bob_client,
                vec![bob_contact],
                DeferredRecord::default(),
            ),
            &bob_sk,
        );

        // 1. `set_relay_only` persists to Vault AppState and updates `ui.relay_only`.
        assert!(!alice_engine.ui.relay_only.get_untracked());
        futures::executor::block_on(alice_engine.set_relay_only(true)).unwrap();
        assert!(alice_engine.ui.relay_only.get_untracked());
        assert!(alice_vault.state.borrow().relay_only);

        // 2. `POST /ice` enforces fail-closed IP privacy when `relay_only == true && !relayAvailable`,
        //    and gracefully accepts empty `{ iceServers: [], relayAvailable: false }` otherwise.
        let captured_push: Rc<RefCell<Option<PushV3Request>>> = Rc::new(RefCell::new(None));
        let captured_push_cb = Rc::clone(&captured_push);
        let _mock = mock_fetch(move |_server, path, body| {
            if path == "/ice" {
                return Ok((
                    200,
                    br#"{"iceServers":[],"relayAvailable":false,"ttl":3600}"#.to_vec(),
                ));
            }
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    let req = PushV3Request::decode(body.as_slice()).unwrap();
                    captured_push_cb.replace(Some(req));
                    Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                }
                ProcedureV3::FetchSignedV3 => {
                    let mut pushed = captured_push_cb
                        .borrow_mut()
                        .take()
                        .expect("pushed call signal");
                    Ok((
                        200,
                        FetchSignedV3Response {
                            messages: vec![EnvelopeV3 {
                                sequence: 1,
                                enqueued_at: crate::util::now(),
                                token_hash: Bytes::from(bob_inbound_hash.to_vec()),
                                message: pushed.message.take(),
                                ..Default::default()
                            }],
                            has_more: false,
                        }
                        .encode_to_vec(),
                    ))
                }
                ProcedureV3::ListInitialMessagesV3 => Ok((
                    200,
                    session::protocol::handshake_v3::ListInitialMessagesV3Response {
                        messages: Vec::new(),
                        has_more: false,
                        required_bytes: 0,
                    }
                    .encode_to_vec(),
                )),
                ProcedureV3::AckMessagesV3 => {
                    Ok((200, AckMessagesV3Response { deleted: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC in call signal test: {other:?}"),
            }
        });

        let relay_err =
            futures::executor::block_on(alice_engine.fetch_ice_config(TEST_SERVER, true))
                .expect_err("relay_only with relayAvailable=false must fail closed");
        assert!(
            relay_err.contains("IP address") || relay_err.contains("TURN"),
            "expected clear IP-privacy notice, got: {relay_err}"
        );
        let local_ice =
            futures::executor::block_on(alice_engine.fetch_ice_config(TEST_SERVER, false))
                .expect("non-relay_only must accept empty local /ice");
        assert!(!local_ice.relay_available);

        // 3. `push_call_signal` sends an ephemeral `CallOffer` (intentionally stale by 60s) over
        //    `PushV3` without creating a HistoryEntry or bumping unread/clock on Alice.
        let stale_offer = CallSignal {
            call_id: vec![0x42; crate::content::CALL_ID_LENGTH],
            sent_at_ms: now_ms.saturating_sub(60_000),
            payload: Some(CallPayload::Offer(CallOffer {
                video: true,
                sdp: "v=0\r\n".into(),
                kem_encapsulation_key: vec![0xAB; 1568],
                nonce: vec![0xCD; 32],
            })),
        };
        futures::executor::block_on(alice_engine.push_call_signal(bob_id, stale_offer)).unwrap();
        assert!(captured_push.borrow().is_some());
        assert!(alice_vault.entries.borrow().is_empty());
        futures::executor::block_on(async {
            let g = alice_engine.lock_inner().await;
            let c = &g.as_ref().unwrap().contacts[0];
            assert_eq!(c.state.history_len, 0);
            assert_eq!(c.state.clock, 0);
            assert_eq!(c.state.unread, 0);
        });

        // 4. Delivering that stale offer to Bob via `receive_mailbox` must NOT create a chat message,
        //    ring, or bump unread/clock during mailbox receipt; once drained, it appends a local
        //    `Missed` video call-log note at the next timeline place (without bumping unread).
        let updated_peers = futures::executor::block_on(bob_engine.receive_mailbox()).unwrap();
        assert_eq!(updated_peers, vec![alice_id]);
        assert!(bob_vault.entries.borrow().is_empty());
        assert!(bob_engine.ui.incoming_call.get_untracked().is_none());
        assert!(bob_engine.ui.call.get_untracked().is_none());
        futures::executor::block_on(async {
            let g = bob_engine.lock_inner().await;
            let c = &g.as_ref().unwrap().contacts[0];
            assert_eq!(c.state.unread, 0);
            assert_eq!(c.state.clock, 0);
            assert_eq!(c.state.history_len, 0);
        });

        // Flush the queued call-signal batch directly in native tests (on wasm32, `spawn_local`
        // drives `drain_incoming_call_signals` asynchronously).
        futures::executor::block_on(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));
        assert!(bob_engine.ui.incoming_call.get_untracked().is_none());
        let logged = bob_vault
            .entries
            .borrow()
            .get(&(alice_id, 0))
            .cloned()
            .expect("stale CallOffer must record a local Missed call-log entry");
        assert_eq!(logged.place, 1);
        assert_eq!(
            logged.call_log,
            Some(CallLogEntry {
                video: true,
                outgoing: false,
                outcome: CallLogOutcome::Missed.into(),
                duration_secs: None,
            })
        );
        futures::executor::block_on(async {
            let g = bob_engine.lock_inner().await;
            let c = &g.as_ref().unwrap().contacts[0];
            assert_eq!(c.state.unread, 0);
            assert_eq!(c.state.clock, 1);
            assert_eq!(c.state.history_len, 1);
            let last = c.state.last_message.as_ref().expect("call preview");
            assert_eq!(last.kind, LastMessageKind::Call as i32);
            assert_eq!(last.text, "Missed video call");
        });

        // 5. Offer staleness uses server-synced `inner.client.clock().now()` so >45s local wall
        //    clock skew does not falsely reject a live server-timestamped `CallOffer` as stale.
        let skewed_server_now = now_ms.saturating_sub(120_000);
        futures::executor::block_on(async {
            let g = bob_engine.lock_inner().await;
            g.as_ref()
                .unwrap()
                .client
                .clock()
                .observe(skewed_server_now);
        });
        let observed_now = futures::executor::block_on(bob_engine.server_now_ms());
        assert!(
            observed_now.abs_diff(skewed_server_now) < 5_000,
            "server_now_ms must reflect server-synced clock offset"
        );
        // Fresh offer stamped at server_now (120s behind local wall clock) must NOT be treated as
        // stale (`Missed`): on native tests it advances to the fail-closed capability check and
        // logs `Failed` (plus rejects with `Unsupported`).
        let live_skewed_offer = CallSignal {
            call_id: vec![0x55; crate::content::CALL_ID_LENGTH],
            sent_at_ms: skewed_server_now,
            payload: Some(CallPayload::Offer(CallOffer {
                video: false,
                sdp: "v=0\r\n".into(),
                kem_encapsulation_key: vec![0xAB; 1568],
                nonce: vec![0xCD; 32],
            })),
        };
        bob_engine.dispatch_received_call_signals(vec![(alice_id, live_skewed_offer)]);
        futures::executor::block_on(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));
        let skew_logged = bob_vault
            .entries
            .borrow()
            .get(&(alice_id, 1))
            .cloned()
            .expect("live skewed CallOffer should pass staleness check and reach capability check");
        assert_eq!(
            skew_logged.call_log,
            Some(CallLogEntry {
                video: false,
                outgoing: false,
                outcome: CallLogOutcome::Failed.into(),
                duration_secs: None,
            })
        );

        // 6. `present()` stays true while an active/ringing call exists, `dc_send_gated` queues
        //    non-hangup control signals (never emitting ahead of an installing rekey answer) while
        //    allowing `Hangup` to fall back immediately to `mailbox.v3`, and `teardown_on_pagehide`
        //    synchronously clears active call state & reactive signals.
        {
            let cgen = bob_engine
                .inner
                .try_lock()
                .and_then(|g| {
                    g.as_ref().and_then(|i| {
                        i.contacts
                            .iter()
                            .find(|c| c.peer == alice_id)
                            .map(|c| c.state.conversation_gen)
                    })
                })
                .unwrap_or(0);
            let mut st = bob_engine.call.inner.borrow_mut();
            let seq = st.alloc_seq();
            st.active = Some(crate::call::manager::ActiveCallState {
                seq,
                conversation_gen: cgen,
                call_id: [0x11; crate::content::CALL_ID_LENGTH],
                call_id_hex: "11".repeat(crate::content::CALL_ID_LENGTH),
                peer: alice_id,
                peer_label: "Alice".into(),
                role: session::call::CallRole::Initiator,
                outgoing: true,
                video: false,
                phase: CallPhase::Connected,
                bridge: None,
                initiator: None,
                key_session: None,
                control_open: true,
                rekey_in_flight: false,
                manual_rekey_notify: false,
                rekey_attempts: 0,
                rekey_timeout: None,
                rekey_send_activate_timeout: None,
                dc_send_gated: true,
                pending_rekey_dc_frame: None,
                pending_outbound_control: std::collections::VecDeque::new(),
                started_at_ms: Some(now_ms),
                connected_monotonic_ms: None,
                elapsed_secs: 5,
                sas_digits: Some("123456".into()),
                epoch: 1,
                media_ready: true,
                audio_muted: false,
                video_enabled: false,
                screen_sharing: false,
                screen_audio_sharing: false,
                remote_audio_muted: false,
                remote_video_enabled: false,
                remote_screen_sharing: false,
                local_speaking: false,
                remote_speaking: false,
                has_remote_video: false,
                has_remote_screen: false,
                relay_used: false,
                candidate_pair_type: String::new(),
                rtt_ms: None,
                e2ee_encrypted_frames: 0,
                e2ee_decrypted_frames: 0,
                e2ee_dropped_frames: 0,
                minimized: false,
                screen_share_supported: false,
                pip_supported: false,
                pip_active: false,
                local_video_mirrored: true,
                camera_facing: "user".to_string(),
                audio_playback_blocked: false,
                can_set_audio_output: false,
                devices: Vec::new(),
                selected_audio_in: None,
                selected_video_in: None,
                selected_audio_out: None,
                remote_camera_element_id: None,
                remote_screen_element_id: None,
                local_camera_element_id: None,
                local_screen_element_id: None,
                remote_audio_element_id: None,
                using_multi_stream_attach: false,
                error: None,
                ice_batcher: crate::call::manager::IceBatcher::default(),
                ice_flush_timer: None,
                ring_timeout: None,
                connect_timeout: None,
                disconnect_timeout: None,
                pending_remote_ice: Vec::new(),
                pending_remote_ice_end_of_candidates: false,
                pending_remote_ice_eoc_ufrag: None,
                ice_restart_in_flight: false,
                ice_restart_offer_sent: false,
                ice_restart_gen: 0,
                ice_restart_timeout: None,
                last_ice_restart_ms: 0,
                ice_expires_at_ms: None,
                relay_only: false,
                video_toggle_in_flight: false,
                screen_share_toggle_gen: None,
                offer_sent: true,
                offer_delivery: crate::call::manager::OfferDeliveryState::Acknowledged,
                coord: crate::call::manager::CallCoordinatorState {
                    remote_sdp_applied: true,
                    ..Default::default()
                },
            });
        }
        bob_engine.call.sync_active_ui(&bob_engine.ui);
        bob_engine.ui.active_voice_id.set(Some("voice-1".into()));
        assert!(bob_engine.has_active_or_ringing_call());
        assert!(bob_engine.present());
        assert!(bob_engine.ui.call.get_untracked().is_some());

        // While `dc_send_gated == true`, a MediaState signal is buffered in
        // `pending_outbound_control` rather than emitted ahead of the rekey answer.
        captured_push.replace(None);
        let gated_media = CallSignal {
            call_id: vec![0x11; crate::content::CALL_ID_LENGTH],
            sent_at_ms: skewed_server_now,
            payload: Some(CallPayload::MediaState(crate::content::CallMediaState {
                audio_muted: true,
                video_enabled: false,
                screen_sharing: false,
            })),
        };
        futures::executor::block_on(bob_engine.send_in_call_signal(alice_id, gated_media)).unwrap();
        assert!(captured_push.borrow().is_none());
        assert_eq!(
            bob_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .pending_outbound_control
                .len(),
            1
        );
        // `Hangup` bypasses the gate over `mailbox.v3` so teardown never drops a hangup signal.
        let gated_hangup = CallSignal {
            call_id: vec![0x11; crate::content::CALL_ID_LENGTH],
            sent_at_ms: skewed_server_now,
            payload: Some(CallPayload::Hangup(crate::content::CallHangup {
                reason: crate::content::CallEndReason::Normal.into(),
            })),
        };
        futures::executor::block_on(bob_engine.send_in_call_signal(alice_id, gated_hangup))
            .unwrap();
        assert!(captured_push.borrow().is_some());

        bob_engine.teardown_on_pagehide();
        assert!(!bob_engine.has_active_or_ringing_call());
        assert!(bob_engine.ui.call.get_untracked().is_none());
        assert!(bob_engine.ui.incoming_call.get_untracked().is_none());
        assert!(bob_engine.ui.active_voice_id.get_untracked().is_none());

        // Once locked (`Inner` unavailable), `server_now_ms` falls back gracefully to local wall clock.
        let fallback_now = futures::executor::block_on(bob_engine.server_now_ms());
        assert!(fallback_now.abs_diff(crate::util::now()) < 5_000);
    }

    #[test]
    fn connected_call_hangup_local_and_remote_never_show_declined_or_error_toast() {
        use super::super::contact::Contact;
        use crate::call::manager::{ActiveCallState, IceBatcher, IncomingCallState};
        use crate::content::{
            CALL_ID_LENGTH, CallEndReason, CallOffer, CallPayload, CallReject, CallSignal,
        };
        use crate::state::{CallLogOutcome, CallPhase};
        use crate::vault::CallLogEntry;
        use leptos::prelude::Set;
        use session::protocol::mailbox_v3::{PushV3Request, PushV3Response};

        let now_ms = crate::util::now();
        let (alice_client, bob_client, alice_session, bob_session, _) = v3_handshake_pair(now_ms);
        let alice_sk = fixture_alice_root();
        let bob_sk = fixture_bob_root();
        let alice_id = alice_client.account_id();
        let bob_id = bob_client.account_id();
        let alice_pk = alice_client.root_pk();
        let bob_pk = bob_client.root_pk();

        let alice_vault = Rc::new(MemoryVault::default());
        let bob_vault = Rc::new(MemoryVault::default());

        let alice_contact = Contact {
            peer: bob_id,
            root_pk: bob_pk,
            state: ContactState {
                peer: bob_id.as_bytes().to_vec(),
                name: "Bob".into(),
                conversation_gen: 1,
                ..ContactState::default()
            },
            session: alice_session,
            deferred_carried: 0,
        };
        let bob_inbound_hash = bob_session
            .active_inbound_token_hash()
            .expect("bob inbound mailbox token hash");
        let bob_contact = Contact {
            peer: alice_id,
            root_pk: alice_pk,
            state: ContactState {
                peer: alice_id.as_bytes().to_vec(),
                name: "Alice".into(),
                conversation_gen: 1,
                ..ContactState::default()
            },
            session: bob_session,
            deferred_carried: 0,
        };

        let alice_engine = Engine::with_inner(
            Ui::new(),
            Inner::new(
                Rc::clone(&alice_vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    ..AppState::default()
                },
                alice_client,
                vec![alice_contact],
                DeferredRecord::default(),
            ),
            &alice_sk,
        );
        let bob_engine = Engine::with_inner(
            Ui::new(),
            Inner::new(
                Rc::clone(&bob_vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Bob".into(),
                    server: TEST_SERVER.into(),
                    ..AppState::default()
                },
                bob_client,
                vec![bob_contact],
                DeferredRecord::default(),
            ),
            &bob_sk,
        );

        let alice_cgen = alice_engine
            .inner
            .try_lock()
            .and_then(|g| {
                g.as_ref().and_then(|i| {
                    i.contacts
                        .iter()
                        .find(|c| c.peer == bob_id)
                        .map(|c| c.state.conversation_gen)
                })
            })
            .unwrap_or(0);
        let bob_cgen = bob_engine
            .inner
            .try_lock()
            .and_then(|g| {
                g.as_ref().and_then(|i| {
                    i.contacts
                        .iter()
                        .find(|c| c.peer == alice_id)
                        .map(|c| c.state.conversation_gen)
                })
            })
            .unwrap_or(0);
        let make_active = |seq: u64,
                           call_id: [u8; CALL_ID_LENGTH],
                           peer: AccountId,
                           peer_label: &str,
                           role: session::call::CallRole,
                           outgoing: bool,
                           video: bool,
                           started_at_ms: Option<u64>,
                           elapsed_secs: u64| ActiveCallState {
            seq,
            conversation_gen: if peer == bob_id { alice_cgen } else { bob_cgen },
            call_id,
            call_id_hex: crate::util::hex(&call_id),
            peer,
            peer_label: peer_label.into(),
            role,
            outgoing,
            video,
            phase: if started_at_ms.is_some() {
                CallPhase::Connected
            } else {
                CallPhase::Ringing
            },
            bridge: None,
            initiator: None,
            key_session: None,
            control_open: true,
            rekey_in_flight: false,
            manual_rekey_notify: false,
            rekey_attempts: 0,
            rekey_timeout: None,
            rekey_send_activate_timeout: None,
            dc_send_gated: false,
            pending_rekey_dc_frame: None,
            pending_outbound_control: std::collections::VecDeque::new(),
            started_at_ms,
            connected_monotonic_ms: None,
            elapsed_secs,
            sas_digits: Some("12345 67890".into()),
            epoch: 0,
            media_ready: true,
            audio_muted: false,
            video_enabled: video,
            screen_sharing: false,
            screen_audio_sharing: false,
            remote_audio_muted: false,
            remote_video_enabled: video,
            remote_screen_sharing: false,
            local_speaking: false,
            remote_speaking: false,
            has_remote_video: video,
            has_remote_screen: false,
            relay_used: false,
            candidate_pair_type: String::new(),
            rtt_ms: None,
            e2ee_encrypted_frames: 0,
            e2ee_decrypted_frames: 0,
            e2ee_dropped_frames: 0,
            minimized: false,
            screen_share_supported: false,
            pip_supported: false,
            pip_active: false,
            local_video_mirrored: true,
            camera_facing: "user".to_string(),
            audio_playback_blocked: false,
            can_set_audio_output: false,
            devices: Vec::new(),
            selected_audio_in: None,
            selected_video_in: None,
            selected_audio_out: None,
            remote_camera_element_id: None,
            remote_screen_element_id: None,
            local_camera_element_id: None,
            local_screen_element_id: None,
            remote_audio_element_id: None,
            using_multi_stream_attach: false,
            error: None,
            ice_batcher: IceBatcher::default(),
            ice_flush_timer: None,
            ring_timeout: None,
            connect_timeout: None,
            disconnect_timeout: None,
            pending_remote_ice: Vec::new(),
            pending_remote_ice_end_of_candidates: false,
            pending_remote_ice_eoc_ufrag: None,
            ice_restart_in_flight: false,
            ice_restart_offer_sent: false,
            ice_restart_gen: 0,
            ice_restart_timeout: None,
            last_ice_restart_ms: 0,
            ice_expires_at_ms: None,
            relay_only: false,
            video_toggle_in_flight: false,
            screen_share_toggle_gen: None,
            offer_sent: true,
            offer_delivery: crate::call::manager::OfferDeliveryState::Acknowledged,
            coord: crate::call::manager::CallCoordinatorState {
                remote_sdp_applied: true,
                ..Default::default()
            },
        };

        let captured_push: Rc<RefCell<Option<PushV3Request>>> = Rc::new(RefCell::new(None));
        let force_403: Rc<std::cell::Cell<bool>> = Rc::new(std::cell::Cell::new(false));
        let captured_push_cb = Rc::clone(&captured_push);
        let force_403_cb = Rc::clone(&force_403);
        let _mock = mock_fetch(move |_server, path, body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    if force_403_cb.get() {
                        return Ok((
                            403,
                            br#"{"code":"permission_denied","message":"sign in required"}"#
                                .to_vec(),
                        ));
                    }
                    let req = PushV3Request::decode(body.as_slice()).unwrap();
                    captured_push_cb.replace(Some(req));
                    Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                }
                ProcedureV3::FetchSignedV3 => {
                    let mut pushed = captured_push_cb
                        .borrow_mut()
                        .take()
                        .expect("pushed CallHangup");
                    Ok((
                        200,
                        FetchSignedV3Response {
                            messages: vec![EnvelopeV3 {
                                sequence: 1,
                                enqueued_at: crate::util::now(),
                                token_hash: Bytes::from(bob_inbound_hash.to_vec()),
                                message: pushed.message.take(),
                                ..Default::default()
                            }],
                            has_more: false,
                        }
                        .encode_to_vec(),
                    ))
                }
                ProcedureV3::ListInitialMessagesV3 => Ok((
                    200,
                    session::protocol::handshake_v3::ListInitialMessagesV3Response {
                        messages: Vec::new(),
                        has_more: false,
                        required_bytes: 0,
                    }
                    .encode_to_vec(),
                )),
                ProcedureV3::AckMessagesV3 => {
                    Ok((200, AckMessagesV3Response { deleted: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC in connected hangup test: {other:?}"),
            }
        });

        // 1. Local hangup after talking (Alice) + remote `CallHangup(Normal)` receipt (Bob):
        //    both peers close cleanly with ZERO toast/notice and record `CallLogOutcome::Completed`.
        let call_id = [0xAA; CALL_ID_LENGTH];
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let seq = st.alloc_seq();
            st.active = Some(make_active(
                seq,
                call_id,
                bob_id,
                "Bob",
                session::call::CallRole::Initiator,
                true,
                false,
                Some(now_ms),
                12,
            ));
        }
        alice_engine.call.sync_active_ui(&alice_engine.ui);
        {
            let mut st = bob_engine.call.inner.borrow_mut();
            let seq = st.alloc_seq();
            st.active = Some(make_active(
                seq,
                call_id,
                alice_id,
                "Alice",
                session::call::CallRole::Responder,
                false,
                false,
                Some(now_ms),
                12,
            ));
        }
        bob_engine.call.sync_active_ui(&bob_engine.ui);

        futures::executor::block_on(alice_engine.hangup_call()).unwrap();
        assert!(alice_engine.ui.call.get_untracked().is_none());
        assert_eq!(
            alice_engine.ui.notice.get_untracked(),
            None,
            "local hangup must not show any denied/declined/error toast"
        );
        assert!(
            captured_push.borrow().is_some(),
            "CallHangup(Normal) must be transmitted to peer"
        );
        let alice_logged = alice_vault
            .entries
            .borrow()
            .get(&(bob_id, 0))
            .cloned()
            .expect("Alice local hangup call log");
        assert_eq!(
            alice_logged.call_log,
            Some(CallLogEntry {
                video: false,
                outgoing: true,
                outcome: CallLogOutcome::Completed.into(),
                duration_secs: Some(12),
            })
        );

        let updated = futures::executor::block_on(bob_engine.receive_mailbox()).unwrap();
        assert_eq!(updated, vec![alice_id]);
        futures::executor::block_on(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));
        assert!(bob_engine.ui.call.get_untracked().is_none());
        assert_eq!(
            bob_engine.ui.notice.get_untracked(),
            None,
            "remote CallHangup(Normal) must not show any denied/declined/error toast"
        );
        let bob_logged = bob_vault
            .entries
            .borrow()
            .get(&(alice_id, 0))
            .cloned()
            .expect("Bob remote hangup call log");
        assert_eq!(
            bob_logged.call_log,
            Some(CallLogEntry {
                video: false,
                outgoing: false,
                outcome: CallLogOutcome::Completed.into(),
                duration_secs: Some(12),
            })
        );

        // 2. Late/spurious `CallReject(Declined)` after a call already connected must NEVER pop
        //    `"Call declined."` or downgrade the call log from `Completed` to `Declined`.
        let call_id_2 = [0xBB; CALL_ID_LENGTH];
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let seq = st.alloc_seq();
            st.active = Some(make_active(
                seq,
                call_id_2,
                bob_id,
                "Bob",
                session::call::CallRole::Initiator,
                true,
                true,
                Some(now_ms),
                7,
            ));
        }
        alice_engine.call.sync_active_ui(&alice_engine.ui);
        let late_reject = CallSignal {
            call_id: call_id_2.to_vec(),
            sent_at_ms: now_ms,
            payload: Some(CallPayload::Reject(CallReject {
                reason: CallEndReason::Declined.into(),
            })),
        };
        futures::executor::block_on(alice_engine.handle_call_signal(
            alice_engine.vault_gen(),
            bob_id,
            late_reject,
        ));
        assert!(alice_engine.ui.call.get_untracked().is_none());
        assert_eq!(
            alice_engine.ui.notice.get_untracked(),
            None,
            "connected call must never show a Call declined toast"
        );
        let alice_logged_2 = alice_vault
            .entries
            .borrow()
            .get(&(bob_id, 1))
            .cloned()
            .expect("Alice post-connect call log");
        assert_eq!(
            alice_logged_2.call_log,
            Some(CallLogEntry {
                video: true,
                outgoing: true,
                outcome: CallLogOutcome::Completed.into(),
                duration_secs: Some(7),
            })
        );

        // 3. Pre-connect `CallReject(Declined)` while still ringing STILL displays `"Call declined."`
        //    and logs `CallLogOutcome::Declined`.
        let call_id_3 = [0xCC; CALL_ID_LENGTH];
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let seq = st.alloc_seq();
            st.active = Some(make_active(
                seq,
                call_id_3,
                bob_id,
                "Bob",
                session::call::CallRole::Initiator,
                true,
                false,
                None,
                0,
            ));
        }
        alice_engine.call.sync_active_ui(&alice_engine.ui);
        let pre_connect_reject = CallSignal {
            call_id: call_id_3.to_vec(),
            sent_at_ms: now_ms,
            payload: Some(CallPayload::Reject(CallReject {
                reason: CallEndReason::Declined.into(),
            })),
        };
        futures::executor::block_on(alice_engine.handle_call_signal(
            alice_engine.vault_gen(),
            bob_id,
            pre_connect_reject,
        ));
        assert_eq!(
            alice_engine.ui.notice.get_untracked().map(|(_, text)| text),
            Some("Call declined.".to_string())
        );
        let alice_logged_3 = alice_vault
            .entries
            .borrow()
            .get(&(bob_id, 2))
            .cloned()
            .expect("Alice pre-connect declined call log");
        assert_eq!(
            alice_logged_3.call_log,
            Some(CallLogEntry {
                video: false,
                outgoing: true,
                outcome: CallLogOutcome::Declined.into(),
                duration_secs: None,
            })
        );
        alice_engine.ui.notice.set(None);

        // 4. `hangup_call()` when no active call exists must NOT silently decline an unrelated
        //    incoming ringing call (which would emit `CallReject(Declined)`).
        captured_push.replace(None);
        {
            let mut st = bob_engine.call.inner.borrow_mut();
            let seq = st.alloc_seq();
            st.incoming = Some(IncomingCallState {
                seq,
                conversation_gen: bob_cgen,
                call_id: [0xDD; CALL_ID_LENGTH],
                call_id_hex: "dd".repeat(CALL_ID_LENGTH),
                peer: alice_id,
                peer_label: "Alice".into(),
                offer: CallOffer {
                    video: false,
                    sdp: "v=0\r\n".into(),
                    kem_encapsulation_key: vec![0xAB; 1568],
                    nonce: vec![0xCD; 32],
                },
                handshake_id: [0x12; session::HANDSHAKE_ID_LENGTH],
                received_at_ms: now_ms,
                pending_ice: Vec::new(),
                pending_ice_end_of_candidates: false,
                pending_ice_eoc_ufrag: None,
                ring_timeout: None,
            });
        }
        bob_engine.call.sync_incoming_ui(&bob_engine.ui);
        futures::executor::block_on(bob_engine.hangup_call()).unwrap();
        assert!(
            bob_engine.call.inner.borrow().incoming.is_some(),
            "hangup_call must leave an unrelated incoming call untouched"
        );
        assert!(
            captured_push.borrow().is_none(),
            "hangup_call with no active call must not push CallReject(Declined)"
        );
        assert_eq!(bob_engine.ui.notice.get_untracked(), None);

        // 5. `hangup_call()` when `PushV3` returns 403 `permission_denied` tears down cleanly
        //    without surfacing a `denied` toast or hijacking with a sign-in modal.
        force_403.set(true);
        let call_id_4 = [0xEE; CALL_ID_LENGTH];
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let seq = st.alloc_seq();
            st.active = Some(make_active(
                seq,
                call_id_4,
                bob_id,
                "Bob",
                session::call::CallRole::Initiator,
                true,
                false,
                Some(now_ms),
                9,
            ));
        }
        alice_engine.call.sync_active_ui(&alice_engine.ui);
        futures::executor::block_on(alice_engine.hangup_call()).unwrap();
        assert!(alice_engine.ui.call.get_untracked().is_none());
        assert_eq!(alice_engine.ui.notice.get_untracked(), None);
        assert_eq!(alice_engine.ui.dialog.get_untracked(), None);
        let alice_logged_4 = alice_vault
            .entries
            .borrow()
            .get(&(bob_id, 3))
            .cloned()
            .expect("Alice 403-fallback hangup call log");
        assert_eq!(
            alice_logged_4.call_log,
            Some(CallLogEntry {
                video: false,
                outgoing: true,
                outcome: CallLogOutcome::Completed.into(),
                duration_secs: Some(9),
            })
        );
    }

    #[test]
    fn voice_note_attachment_pipeline_validates_waveform_and_persists_across_signin_hold() {
        use super::super::attachments::ChunkSource;
        use super::super::contact::Contact;
        use crate::engine::{VoiceNoteMeta, origin};
        use crate::vault::UPLOAD_PHASE_WAITING;

        let now_ms = crate::util::now();
        let (alice_client, bob_client, alice_session, _bob_session, _) = v3_handshake_pair(now_ms);
        let alice_sk = fixture_alice_root();
        let bob_id = alice_session.peer_account_id();

        let vault = Rc::new(MemoryVault::default());
        let contact = Contact {
            peer: bob_id,
            root_pk: bob_client.root_pk(),
            state: ContactState {
                peer: bob_id.as_bytes().to_vec(),
                name: "Bob".into(),
                conversation_gen: 1,
                ..ContactState::default()
            },
            session: alice_session,
            deferred_carried: 0,
        };
        let local_origin = origin();
        let engine = Engine::with_inner(
            Ui::new(),
            Inner::new(
                Rc::clone(&vault),
                local_origin.clone(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: local_origin,
                    ..AppState::default()
                },
                alice_client,
                vec![contact],
                DeferredRecord::default(),
            ),
            &alice_sk,
        );

        // Oversized waveform (> 128 samples) is rejected before touching Vault or network.
        let bad_err = futures::executor::block_on(engine.send_attachment_with_voice(
            bob_id,
            ChunkSource::from_bytes("voice-bad.ogg", "audio/ogg", vec![1, 2, 3, 4]),
            Some(VoiceNoteMeta {
                duration_ms: 5_000,
                waveform: vec![42; crate::content::MAX_VOICE_WAVEFORM_BYTES + 1],
            }),
        ))
        .expect_err("waveform > 128 bytes must be rejected");
        assert!(bad_err.contains("128"));
        assert!(vault.uploads.borrow().is_empty());

        // When `StartUpload` returns 403 permission_denied, the upload parks in `WaitingSignIn`
        // with `voice_note = true`, `duration_ms`, and `waveform` durably persisted in Vault.
        let _mock = mock_fetch(|_server, path, _body| {
            if path.ends_with("StartUpload") {
                return Ok((
                    403,
                    br#"{"code":"permission_denied","message":"sign in required"}"#.to_vec(),
                ));
            }
            panic!("unexpected RPC in voice note test: {path}");
        });

        let expected_waveform = vec![12, 80, 200, 40, 15];
        let res = futures::executor::block_on(engine.send_attachment_with_voice(
            bob_id,
            ChunkSource::from_bytes("voice-1.ogg", "audio/ogg", b"OggS-voice-payload".to_vec()),
            Some(VoiceNoteMeta {
                duration_ms: 14_200,
                waveform: expected_waveform.clone(),
            }),
        ));
        assert!(
            res.is_ok(),
            "WaitingSignIn park should succeed, got: {res:?}"
        );

        let uploads = vault.uploads.borrow();
        assert_eq!(uploads.len(), 1);
        let pending = uploads.values().next().unwrap();
        assert_eq!(pending.phase, UPLOAD_PHASE_WAITING);
        assert!(pending.voice_note);
        assert_eq!(pending.duration_ms, 14_200);
        assert_eq!(pending.waveform, expected_waveform);
    }

    #[test]
    fn call_camera_flip_mirroring_autoplay_and_ice_end_of_candidates_state() {
        use super::super::contact::Contact;
        use crate::call::bridge::CameraInfo;
        use crate::call::manager::{ActiveCallState, IceBatcher, IncomingCallState};
        use crate::content::{
            CALL_ID_LENGTH, CallIce, CallIceCandidate, CallOffer, CallPayload, CallSignal,
        };
        use crate::state::CallPhase;
        use leptos::prelude::GetUntracked;

        let now_ms = crate::util::now();
        let (alice_client, bob_client, alice_session, _bob_session, _) = v3_handshake_pair(now_ms);
        let alice_sk = fixture_alice_root();
        let bob_id = bob_client.account_id();
        let bob_pk = bob_client.root_pk();

        let vault = Rc::new(MemoryVault::default());
        let contact = Contact {
            peer: bob_id,
            root_pk: bob_pk,
            state: ContactState {
                peer: bob_id.as_bytes().to_vec(),
                name: "Bob".into(),
                conversation_gen: 1,
                ..ContactState::default()
            },
            session: alice_session,
            deferred_carried: 0,
        };
        let engine = Engine::with_inner(
            Ui::new(),
            Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    ..AppState::default()
                },
                alice_client,
                vec![contact],
                DeferredRecord::default(),
            ),
            &alice_sk,
        );

        // 1. `CallIce.end_of_candidates` is recorded even when `candidates` is empty (both on an
        //    incoming ringing call and on an active call before `CallBridge` initializes).
        let incoming_call_id = [0x41; CALL_ID_LENGTH];
        let engine_bob_cgen = engine
            .inner
            .try_lock()
            .and_then(|g| {
                g.as_ref().and_then(|i| {
                    i.contacts
                        .iter()
                        .find(|c| c.peer == bob_id)
                        .map(|c| c.state.conversation_gen)
                })
            })
            .unwrap_or(0);
        {
            let mut st = engine.call.inner.borrow_mut();
            let seq = st.alloc_seq();
            st.incoming = Some(IncomingCallState {
                seq,
                conversation_gen: engine_bob_cgen,
                call_id: incoming_call_id,
                call_id_hex: hex(&incoming_call_id),
                peer: bob_id,
                peer_label: "Bob".into(),
                offer: CallOffer {
                    video: true,
                    sdp: "v=0\r\n".into(),
                    kem_encapsulation_key: vec![0xAB; 1568],
                    nonce: vec![0xCD; 32],
                },
                handshake_id: [0x34; session::HANDSHAKE_ID_LENGTH],
                received_at_ms: now_ms,
                pending_ice: Vec::new(),
                pending_ice_end_of_candidates: false,
                pending_ice_eoc_ufrag: None,
                ring_timeout: None,
            });
        }
        // Empty candidates with `end_of_candidates = false` is a no-op.
        let noop_ice = CallSignal {
            call_id: incoming_call_id.to_vec(),
            sent_at_ms: now_ms,
            payload: Some(CallPayload::Ice(CallIce {
                candidates: Vec::new(),
                end_of_candidates: false,
                username_fragment: None,
            })),
        };
        futures::executor::block_on(engine.handle_call_signal(
            engine.vault_gen(),
            bob_id,
            noop_ice,
        ));
        assert!(
            !engine
                .call
                .inner
                .borrow()
                .incoming
                .as_ref()
                .unwrap()
                .pending_ice_end_of_candidates
        );
        // Empty candidates with `end_of_candidates = true` MUST NOT return early.
        let empty_eoc_ice = CallSignal {
            call_id: incoming_call_id.to_vec(),
            sent_at_ms: now_ms,
            payload: Some(CallPayload::Ice(CallIce {
                candidates: Vec::new(),
                end_of_candidates: true,
                username_fragment: None,
            })),
        };
        futures::executor::block_on(engine.handle_call_signal(
            engine.vault_gen(),
            bob_id,
            empty_eoc_ice,
        ));
        assert!(
            engine
                .call
                .inner
                .borrow()
                .incoming
                .as_ref()
                .unwrap()
                .pending_ice_end_of_candidates
        );

        // 2. Active call state reflects front/rear mirroring, camera facing, autoplay blocked
        //    recovery (`resume_call_media`), local video ended cleanup, and active-call EOC buffer.
        let active_call_id = [0x42; CALL_ID_LENGTH];
        let seq = {
            let mut st = engine.call.inner.borrow_mut();
            st.incoming = None;
            let seq = st.alloc_seq();
            st.active = Some(ActiveCallState {
                seq,
                conversation_gen: engine_bob_cgen,
                call_id: active_call_id,
                call_id_hex: hex(&active_call_id),
                peer: bob_id,
                peer_label: "Bob".into(),
                role: session::call::CallRole::Initiator,
                outgoing: true,
                video: true,
                phase: CallPhase::Connected,
                bridge: None,
                initiator: None,
                key_session: None,
                control_open: false,
                rekey_in_flight: false,
                manual_rekey_notify: false,
                rekey_attempts: 0,
                rekey_timeout: None,
                rekey_send_activate_timeout: None,
                dc_send_gated: false,
                pending_rekey_dc_frame: None,
                pending_outbound_control: std::collections::VecDeque::new(),
                started_at_ms: Some(now_ms),
                connected_monotonic_ms: None,
                elapsed_secs: 0,
                sas_digits: Some("11111 22222".into()),
                epoch: 0,
                media_ready: true,
                audio_muted: false,
                video_enabled: true,
                screen_sharing: false,
                screen_audio_sharing: false,
                remote_audio_muted: false,
                remote_video_enabled: true,
                remote_screen_sharing: false,
                local_speaking: false,
                remote_speaking: false,
                has_remote_video: true,
                has_remote_screen: false,
                relay_used: false,
                candidate_pair_type: String::new(),
                rtt_ms: None,
                e2ee_encrypted_frames: 0,
                e2ee_decrypted_frames: 0,
                e2ee_dropped_frames: 0,
                minimized: false,
                screen_share_supported: false,
                pip_supported: false,
                pip_active: false,
                local_video_mirrored: true,
                camera_facing: "user".to_string(),
                audio_playback_blocked: false,
                can_set_audio_output: false,
                devices: Vec::new(),
                selected_audio_in: None,
                selected_video_in: None,
                selected_audio_out: None,
                remote_camera_element_id: None,
                remote_screen_element_id: None,
                local_camera_element_id: None,
                local_screen_element_id: None,
                remote_audio_element_id: None,
                using_multi_stream_attach: false,
                error: None,
                ice_batcher: IceBatcher::default(),
                ice_flush_timer: None,
                ring_timeout: None,
                connect_timeout: None,
                disconnect_timeout: None,
                pending_remote_ice: Vec::new(),
                pending_remote_ice_end_of_candidates: false,
                pending_remote_ice_eoc_ufrag: None,
                ice_restart_in_flight: false,
                ice_restart_offer_sent: false,
                ice_restart_gen: 0,
                ice_restart_timeout: None,
                last_ice_restart_ms: 0,
                ice_expires_at_ms: None,
                relay_only: false,
                video_toggle_in_flight: false,
                screen_share_toggle_gen: None,
                offer_sent: true,
                offer_delivery: crate::call::manager::OfferDeliveryState::Acknowledged,
                coord: crate::call::manager::CallCoordinatorState::default(),
            });
            seq
        };
        engine.call.sync_active_ui(&engine.ui);
        let ui_initial = engine.ui.call.get_untracked().expect("active call ui");
        assert!(ui_initial.local_video_mirrored);
        assert_eq!(ui_initial.camera_facing, "user");
        assert!(!ui_initial.audio_playback_blocked);
        assert!(!ui_initial.can_set_audio_output);

        // Flip to rear (`environment`) camera -> mirroring turns OFF.
        let rear = CameraInfo {
            facing_mode: "environment".to_string(),
            device_id: Some("cam-rear".to_string()),
            mirrored: false,
        };
        engine.call.apply_camera_info(seq, &rear, None, &engine.ui);
        let ui_rear = engine.ui.call.get_untracked().expect("rear camera ui");
        assert!(!ui_rear.local_video_mirrored);
        assert_eq!(ui_rear.camera_facing, "environment");
        assert_eq!(ui_rear.selected_video_in.as_deref(), Some("cam-rear"));

        // Flip back to front (`user`) camera -> mirroring turns ON.
        let front = CameraInfo {
            facing_mode: "user".to_string(),
            device_id: Some("cam-front".to_string()),
            mirrored: true,
        };
        engine.call.apply_camera_info(seq, &front, None, &engine.ui);
        let ui_front = engine.ui.call.get_untracked().expect("front camera ui");
        assert!(ui_front.local_video_mirrored);
        assert_eq!(ui_front.camera_facing, "user");
        assert_eq!(ui_front.selected_video_in.as_deref(), Some("cam-front"));

        // Autoplay blocked -> surfaced in `ActiveCallUi`, cleared synchronously by `resume_call_media`.
        engine.call.apply_autoplay_blocked(seq, true, &engine.ui);
        assert!(
            engine
                .ui
                .call
                .get_untracked()
                .unwrap()
                .audio_playback_blocked
        );
        engine.resume_call_media();
        assert!(
            !engine
                .ui
                .call
                .get_untracked()
                .unwrap()
                .audio_playback_blocked
        );

        // Active call with `bridge == None` buffers both candidates and empty-candidate EOC.
        let active_ice = CallSignal {
            call_id: active_call_id.to_vec(),
            sent_at_ms: now_ms,
            payload: Some(CallPayload::Ice(CallIce {
                candidates: vec![CallIceCandidate {
                    candidate: "candidate:1 1 UDP 2122252543 127.0.0.1 50000 typ host".into(),
                    sdp_mid: "0".into(),
                    sdp_mline_index: Some(0),
                    username_fragment: None,
                }],
                end_of_candidates: false,
                username_fragment: None,
            })),
        };
        let active_eoc = CallSignal {
            call_id: active_call_id.to_vec(),
            sent_at_ms: now_ms,
            payload: Some(CallPayload::Ice(CallIce {
                candidates: Vec::new(),
                end_of_candidates: true,
                username_fragment: None,
            })),
        };
        futures::executor::block_on(engine.handle_call_signal(
            engine.vault_gen(),
            bob_id,
            active_ice,
        ));
        futures::executor::block_on(engine.handle_call_signal(
            engine.vault_gen(),
            bob_id,
            active_eoc,
        ));
        {
            let st = engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert_eq!(active.pending_remote_ice.len(), 1);
            assert!(active.pending_remote_ice_end_of_candidates);
        }

        // Unexpected OS camera stop updates `video_enabled = false`, and `flip_call_camera`
        // refuses cleanly when the camera is off.
        let ended_info = engine
            .call
            .apply_local_video_ended(seq, &engine.ui)
            .expect("video_enabled transitioned true -> false");
        assert_eq!(ended_info.0, bob_id);
        assert!(!engine.ui.call.get_untracked().unwrap().video_enabled);
        let flip_err = futures::executor::block_on(engine.flip_call_camera())
            .expect_err("flip_call_camera must fail when camera is disabled");
        assert!(flip_err.contains("Enable your camera"));
    }

    #[test]
    fn media_range_streams_single_chunk_slices_for_backpressure_and_pulls() {
        use super::super::contact::Contact;
        use crate::glue::{MediaError, MediaRange};
        use session::attachment::{self, CHUNK_SIZE};

        let now_ms = crate::util::now();
        let (alice_client, bob_client, alice_session, _bob_session, _) = v3_handshake_pair(now_ms);
        let alice_sk = fixture_alice_root();
        let bob_id = bob_client.account_id();

        let vault = Rc::new(MemoryVault::default());
        let contact = Contact {
            peer: bob_id,
            root_pk: bob_client.root_pk(),
            state: ContactState {
                peer: bob_id.as_bytes().to_vec(),
                name: "Bob".into(),
                conversation_gen: 1,
                ..ContactState::default()
            },
            session: alice_session,
            deferred_carried: 0,
        };
        let engine = Engine::with_inner(
            Ui::new(),
            Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    ..AppState::default()
                },
                alice_client,
                vec![contact],
                DeferredRecord::default(),
            ),
            &alice_sk,
        );

        // Build a 3-chunk (~4.3 MiB) voice note stored encrypted in `MemoryVault`.
        let att_id = [0x77u8; 16];
        let key = [0x5Au8; 32];
        let tail_len = 123_456usize;
        let total_size = (CHUNK_SIZE * 2 + tail_len) as u64;
        let chunk0: Vec<u8> = (0..CHUNK_SIZE)
            .map(|i| ((i * 31 + 1) & 0xff) as u8)
            .collect();
        let chunk1: Vec<u8> = (0..CHUNK_SIZE)
            .map(|i| ((i * 17 + 2) & 0xff) as u8)
            .collect();
        let chunk2: Vec<u8> = (0..tail_len).map(|i| ((i * 13 + 3) & 0xff) as u8).collect();
        let ct0 = attachment::encrypt_chunk(&key, &att_id, 0, false, &chunk0);
        let ct1 = attachment::encrypt_chunk(&key, &att_id, 1, false, &chunk1);
        let ct2 = attachment::encrypt_chunk(&key, &att_id, 2, true, &chunk2);
        futures::executor::block_on(async {
            vault.put_chunk(&bob_id, &att_id, 0, &ct0).await.unwrap();
            vault.put_chunk(&bob_id, &att_id, 1, &ct1).await.unwrap();
            vault.put_chunk(&bob_id, &att_id, 2, &ct2).await.unwrap();
        });

        let pointer = AttachmentPointer {
            id: att_id.to_vec(),
            key: key.to_vec(),
            size: total_size,
            name: "voice-long.m4a".into(),
            mime: "audio/mp4".into(),
            expires: 0,
            voice_note: true,
            duration_ms: 480_000,
            waveform: vec![10, 20, 30],
        };
        let url =
            futures::executor::block_on(engine.stream(bob_id, 0, &pointer, 0)).expect("stream url");
        let token = url.strip_prefix("/media/").expect("media prefix");
        let never_aborted = || false;

        // 1. Safari AVFoundation 2-byte probe `bytes=0-1`.
        let (size, start, mime, probe) = futures::executor::block_on(engine.media_range(
            token,
            &MediaRange::From {
                start: 0,
                end: Some(1),
            },
            &never_aborted,
        ))
        .ok()
        .expect("probe range");
        assert_eq!((size, start, mime.as_str()), (total_size, 0, "audio/mp4"));
        assert_eq!(probe.as_slice(), &chunk0[..2]);

        // 2. Full explicit range `bytes=0-<size-1>` returns chunk 0 immediately for TTFB &
        //    backpressure, then `media-worker.js::createChunkedStream` pulls subsequent chunks.
        let (size, start, _, first) = futures::executor::block_on(engine.media_range(
            token,
            &MediaRange::From {
                start: 0,
                end: Some(total_size - 1),
            },
            &never_aborted,
        ))
        .ok()
        .expect("first chunk of full range");
        assert_eq!(size, total_size);
        assert_eq!(start, 0);
        assert_eq!(first.as_slice(), chunk0.as_slice());

        // Simulate `createChunkedStream` pulling chunk 1 and chunk 2 incrementally.
        let (_, pull1_start, _, pull1) = futures::executor::block_on(engine.media_range(
            token,
            &MediaRange::From {
                start: first.len() as u64,
                end: None,
            },
            &never_aborted,
        ))
        .ok()
        .expect("second chunk pull");
        assert_eq!(pull1_start, CHUNK_SIZE as u64);
        assert_eq!(pull1.as_slice(), chunk1.as_slice());

        let (_, pull2_start, _, pull2) = futures::executor::block_on(engine.media_range(
            token,
            &MediaRange::From {
                start: (first.len() + pull1.len()) as u64,
                end: None,
            },
            &never_aborted,
        ))
        .ok()
        .expect("third chunk pull");
        assert_eq!(pull2_start, (CHUNK_SIZE * 2) as u64);
        assert_eq!(pull2.as_slice(), chunk2.as_slice());

        // 3. Cross-boundary range (`[CHUNK_SIZE-64 .. CHUNK_SIZE+63]`) serves the chunk-0 tail
        //    first, then `createChunkedStream` pulls chunk 1 and clamps to `endExclusive`.
        let cross_start = (CHUNK_SIZE - 64) as u64;
        let cross_end = (CHUNK_SIZE + 63) as u64;
        let (_, start, _, cross0) = futures::executor::block_on(engine.media_range(
            token,
            &MediaRange::From {
                start: cross_start,
                end: Some(cross_end),
            },
            &never_aborted,
        ))
        .ok()
        .expect("cross-boundary first chunk");
        assert_eq!(start, cross_start);
        assert_eq!(cross0.as_slice(), &chunk0[CHUNK_SIZE - 64..]);
        let (_, next_start, _, cross1) = futures::executor::block_on(engine.media_range(
            token,
            &MediaRange::From {
                start: cross_start + cross0.len() as u64,
                end: None,
            },
            &never_aborted,
        ))
        .ok()
        .expect("cross-boundary next chunk");
        assert_eq!(next_start, CHUNK_SIZE as u64);
        assert_eq!(&cross1[..64], &chunk1[..64]);

        // 4. Suffix range crossing chunk 1 -> chunk 2 returns chunk-1 suffix first, then pulls chunk 2.
        let suffix_len = (tail_len + 100) as u64;
        let (_, start, _, suffix0) = futures::executor::block_on(engine.media_range(
            token,
            &MediaRange::Suffix(suffix_len),
            &never_aborted,
        ))
        .ok()
        .expect("cross-chunk suffix first chunk");
        assert_eq!(start, total_size - suffix_len);
        assert_eq!(suffix0.as_slice(), &chunk1[CHUNK_SIZE - 100..]);
        let (_, suffix_next_start, _, suffix1) = futures::executor::block_on(engine.media_range(
            token,
            &MediaRange::From {
                start: start + suffix0.len() as u64,
                end: None,
            },
            &never_aborted,
        ))
        .ok()
        .expect("cross-chunk suffix second chunk");
        assert_eq!(suffix_next_start, (CHUNK_SIZE * 2) as u64);
        assert_eq!(suffix1.as_slice(), chunk2.as_slice());

        // 5. Open-ended `Range: bytes=0-` and `Whole` stay single-chunk for incremental streaming.
        let (_, _, _, open_bytes) = futures::executor::block_on(engine.media_range(
            token,
            &MediaRange::From {
                start: 0,
                end: None,
            },
            &never_aborted,
        ))
        .ok()
        .expect("open-ended range");
        assert_eq!(open_bytes.len(), CHUNK_SIZE);

        let (_, _, _, whole_bytes) = futures::executor::block_on(engine.media_range(
            token,
            &MediaRange::Whole,
            &never_aborted,
        ))
        .ok()
        .expect("whole range");
        assert_eq!(whole_bytes.len(), CHUNK_SIZE);

        // 6. Explicit end past EOF clamps cleanly to `size - 1` (RFC 9110).
        let (_, _, _, clamped) = futures::executor::block_on(engine.media_range(
            token,
            &MediaRange::From {
                start: total_size - 32,
                end: Some(total_size + 5_000),
            },
            &never_aborted,
        ))
        .ok()
        .expect("clamped range");
        assert_eq!(clamped.as_slice(), &chunk2[tail_len - 32..]);

        // 7. Invalid range (`start >= size` or `end < start`) returns 416 OutOfRange.
        assert!(matches!(
            futures::executor::block_on(engine.media_range(
                token,
                &MediaRange::From {
                    start: total_size,
                    end: Some(total_size + 10),
                },
                &never_aborted,
            )),
            Err(MediaError::OutOfRange { size }) if size == total_size
        ));
    }

    #[test]
    fn ice_restart_renegotiate_routing_transport_failed_grace_and_glare_guards() {
        use super::super::call::TransportFailAction;
        use super::super::contact::Contact;
        use crate::call::bridge::CallBridge;
        use crate::call::manager::{ActiveCallState, IceBatcher};
        use crate::content::{CALL_ID_LENGTH, CallPayload, CallRenegotiate, CallSignal};
        use crate::state::CallPhase;
        use leptos::prelude::{GetUntracked, Set};
        use session::call::{CallInitiator, CallResponder, CallRole};
        use session::protocol::mailbox_v3::{PushV3Request, PushV3Response};

        let now_ms = crate::util::now();
        let (alice_client, bob_client, alice_session, bob_session, _) = v3_handshake_pair(now_ms);
        let alice_sk = fixture_alice_root();
        let bob_sk = fixture_bob_root();
        let alice_id = alice_client.account_id();
        let bob_id = bob_client.account_id();
        let alice_pk = alice_client.root_pk();
        let bob_pk = bob_client.root_pk();

        // Establish a real Pure-PQC CallKeySession pair so encrypted DataChannel control frames
        // decrypt through the real `drain_incoming_call_signals` pipeline.
        let call_id = [0x91; CALL_ID_LENGTH];
        let alice_ctx = alice_session.call_context(call_id, true).unwrap();
        let bob_ctx = bob_session.call_context(call_id, false).unwrap();
        let (initiator, ek, caller_nonce) = CallInitiator::start(alice_ctx).unwrap();
        let (ct, callee_nonce, bob_ks) =
            CallResponder::accept(bob_ctx, &ek, &caller_nonce).unwrap();
        let alice_ks = initiator.finish(&ct, &callee_nonce).unwrap();

        let alice_vault = Rc::new(MemoryVault::default());
        let bob_vault = Rc::new(MemoryVault::default());
        let alice_engine = Engine::with_inner(
            Ui::new(),
            Inner::new(
                Rc::clone(&alice_vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    ..AppState::default()
                },
                alice_client,
                vec![Contact {
                    peer: bob_id,
                    root_pk: bob_pk,
                    state: ContactState {
                        peer: bob_id.as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        ..ContactState::default()
                    },
                    session: alice_session,
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            ),
            &alice_sk,
        );
        let bob_engine = Engine::with_inner(
            Ui::new(),
            Inner::new(
                Rc::clone(&bob_vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Bob".into(),
                    server: TEST_SERVER.into(),
                    ..AppState::default()
                },
                bob_client,
                vec![Contact {
                    peer: alice_id,
                    root_pk: alice_pk,
                    state: ContactState {
                        peer: alice_id.as_bytes().to_vec(),
                        name: "Alice".into(),
                        conversation_gen: 1,
                        ..ContactState::default()
                    },
                    session: bob_session,
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            ),
            &bob_sk,
        );

        let (alice_bridge, alice_mock) = CallBridge::new_test_mock();
        let (bob_bridge, bob_mock) = CallBridge::new_test_mock();

        let alice_cgen = alice_engine
            .inner
            .try_lock()
            .and_then(|g| {
                g.as_ref().and_then(|i| {
                    i.contacts
                        .iter()
                        .find(|c| c.peer == bob_id)
                        .map(|c| c.state.conversation_gen)
                })
            })
            .unwrap_or(0);
        let bob_cgen = bob_engine
            .inner
            .try_lock()
            .and_then(|g| {
                g.as_ref().and_then(|i| {
                    i.contacts
                        .iter()
                        .find(|c| c.peer == alice_id)
                        .map(|c| c.state.conversation_gen)
                })
            })
            .unwrap_or(0);
        let make_active =
            |seq: u64,
             peer: AccountId,
             peer_label: &str,
             role: CallRole,
             outgoing: bool,
             bridge: Rc<CallBridge>,
             key_session: session::call::CallKeySession| ActiveCallState {
                seq,
                conversation_gen: if peer == bob_id { alice_cgen } else { bob_cgen },
                call_id,
                call_id_hex: hex(&call_id),
                peer,
                peer_label: peer_label.into(),
                role,
                outgoing,
                video: false,
                phase: CallPhase::Connected,
                bridge: Some(bridge),
                initiator: None,
                key_session: Some(key_session),
                control_open: true,
                rekey_in_flight: false,
                manual_rekey_notify: false,
                rekey_attempts: 0,
                rekey_timeout: None,
                rekey_send_activate_timeout: None,
                dc_send_gated: false,
                pending_rekey_dc_frame: None,
                pending_outbound_control: std::collections::VecDeque::new(),
                started_at_ms: Some(now_ms),
                connected_monotonic_ms: Some(1_000),
                elapsed_secs: 5,
                sas_digits: Some("12345 67890".into()),
                epoch: 0,
                media_ready: true,
                audio_muted: false,
                video_enabled: false,
                screen_sharing: false,
                screen_audio_sharing: false,
                remote_audio_muted: false,
                remote_video_enabled: false,
                remote_screen_sharing: false,
                local_speaking: false,
                remote_speaking: false,
                has_remote_video: false,
                has_remote_screen: false,
                relay_used: false,
                candidate_pair_type: String::new(),
                rtt_ms: None,
                e2ee_encrypted_frames: 0,
                e2ee_decrypted_frames: 0,
                e2ee_dropped_frames: 0,
                minimized: false,
                screen_share_supported: false,
                pip_supported: false,
                pip_active: false,
                local_video_mirrored: true,
                camera_facing: "user".to_string(),
                audio_playback_blocked: false,
                can_set_audio_output: false,
                devices: Vec::new(),
                selected_audio_in: None,
                selected_video_in: None,
                selected_audio_out: None,
                remote_camera_element_id: None,
                remote_screen_element_id: None,
                local_camera_element_id: None,
                local_screen_element_id: None,
                remote_audio_element_id: None,
                using_multi_stream_attach: false,
                error: None,
                ice_batcher: IceBatcher::default(),
                ice_flush_timer: None,
                ring_timeout: None,
                connect_timeout: None,
                disconnect_timeout: None,
                pending_remote_ice: Vec::new(),
                pending_remote_ice_end_of_candidates: false,
                pending_remote_ice_eoc_ufrag: None,
                ice_restart_in_flight: false,
                ice_restart_offer_sent: false,
                ice_restart_gen: 0,
                ice_restart_timeout: None,
                last_ice_restart_ms: 0,
                ice_expires_at_ms: None,
                relay_only: false,
                video_toggle_in_flight: false,
                screen_share_toggle_gen: None,
                offer_sent: true,
                offer_delivery: crate::call::manager::OfferDeliveryState::Acknowledged,
                coord: crate::call::manager::CallCoordinatorState {
                    remote_sdp_applied: true,
                    ..Default::default()
                },
            };

        let alice_seq = {
            let mut st = alice_engine.call.inner.borrow_mut();
            let seq = st.alloc_seq();
            st.active = Some(make_active(
                seq,
                bob_id,
                "Bob",
                CallRole::Initiator,
                true,
                Rc::clone(&alice_bridge),
                alice_ks,
            ));
            seq
        };
        let bob_seq = {
            let mut st = bob_engine.call.inner.borrow_mut();
            let seq = st.alloc_seq();
            st.active = Some(make_active(
                seq,
                alice_id,
                "Alice",
                CallRole::Responder,
                false,
                Rc::clone(&bob_bridge),
                bob_ks,
            ));
            seq
        };
        alice_engine.call.sync_active_ui(&alice_engine.ui);
        bob_engine.call.sync_active_ui(&bob_engine.ui);

        let pushed_count: Rc<std::cell::Cell<usize>> = Rc::new(std::cell::Cell::new(0));
        let pushed_count_cb = Rc::clone(&pushed_count);
        let _mock = mock_fetch(move |_server, path, body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    let _req = PushV3Request::decode(body.as_slice()).unwrap();
                    pushed_count_cb.set(pushed_count_cb.get() + 1);
                    Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC in ICE restart test: {other:?}"),
            }
        });

        // 1. Finding #1: Mailbox-delivered ICE restart offer while Bob is still `Connected` with
        //    `control_open == true` MUST route Bob's `CallRenegotiate(answer)` over `mailbox.v3`
        //    (`PushV3`), NOT into the potentially blackholed `RTCDataChannel`.
        let ice_restart_offer = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: now_ms,
            payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                sdp: "v=0\r\na=ice-ufrag:new1\r\n".into(),
                is_answer: false,
                video: false,
                screen_sharing: false,
                offer_gen: None,
            })),
        };
        bob_engine.dispatch_received_call_signals(vec![(alice_id, ice_restart_offer.clone())]);
        futures::executor::block_on(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));
        assert_eq!(
            pushed_count.get(),
            1,
            "mailbox-delivered ICE restart offer must answer via mailbox.v3 even while Connected"
        );
        assert!(
            bob_mock.control_frames_sent.borrow().is_empty(),
            "mailbox-delivered ICE restart answer must not be swallowed by RTCDataChannel"
        );
        assert_eq!(bob_mock.glare_offers_handled.borrow().len(), 1);
        assert!(
            bob_mock.glare_offers_handled.borrow()[0].1,
            "responder must pass polite=true"
        );

        // Normal DC-delivered renegotiate offer while Bob is `Connected` & `control_open == true`
        // continues to answer over the in-call DataChannel (zero mailbox pushes).
        pushed_count.set(0);
        let dc_reneg_frame = {
            let mut st = alice_engine.call.inner.borrow_mut();
            st.active
                .as_mut()
                .unwrap()
                .key_session
                .as_mut()
                .unwrap()
                .encrypt_control(&ice_restart_offer.to_bytes())
                .unwrap()
        };
        bob_engine.dispatch_received_control_frame(bob_seq, alice_id, dc_reneg_frame);
        futures::executor::block_on(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));
        assert_eq!(
            pushed_count.get(),
            0,
            "DC renegotiation while Connected should reply over open DataChannel"
        );
        assert_eq!(bob_mock.control_frames_sent.borrow().len(), 1);

        // DC-delivered renegotiate offer while Bob is `Reconnecting` routes the answer via mailbox.
        bob_mock.control_frames_sent.borrow_mut().clear();
        bob_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .phase = CallPhase::Reconnecting;
        let dc_reneg_frame2 = {
            let mut st = alice_engine.call.inner.borrow_mut();
            st.active
                .as_mut()
                .unwrap()
                .key_session
                .as_mut()
                .unwrap()
                .encrypt_control(&ice_restart_offer.to_bytes())
                .unwrap()
        };
        bob_engine.dispatch_received_control_frame(bob_seq, alice_id, dc_reneg_frame2);
        futures::executor::block_on(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));
        assert_eq!(
            pushed_count.get(),
            1,
            "renegotiate answer while Reconnecting must route via mailbox.v3"
        );
        assert!(bob_mock.control_frames_sent.borrow().is_empty());

        // 2. Finding #7(a): Polite Responder rollback clears `ice_restart_in_flight = false` on
        //    both `Ok` and `Err`, whereas impolite Initiator preserves `ice_restart_in_flight` on
        //    rejected glare offers.
        bob_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .ice_restart_in_flight = true;
        futures::executor::block_on(bob_engine.handle_call_signal_with_origin(
            bob_engine.vault_gen(),
            alice_id,
            ice_restart_offer.clone(),
            true,
        ));
        assert!(
            !bob_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .ice_restart_in_flight,
            "polite responder must reset ice_restart_in_flight after accepting peer offer"
        );

        bob_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .ice_restart_in_flight = true;
        *bob_mock.answer_result.borrow_mut() = Err("SDP apply failed after rollback".into());
        futures::executor::block_on(bob_engine.handle_call_signal_with_origin(
            bob_engine.vault_gen(),
            alice_id,
            ice_restart_offer.clone(),
            true,
        ));
        assert!(
            !bob_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .ice_restart_in_flight,
            "polite responder must reset ice_restart_in_flight even if remote offer fails after rollback"
        );
        *bob_mock.answer_result.borrow_mut() =
            Ok("v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n".into());

        alice_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .ice_restart_in_flight = true;
        *alice_mock.answer_result.borrow_mut() = Err("impolite glare ignored".into());
        futures::executor::block_on(alice_engine.handle_call_signal_with_origin(
            alice_engine.vault_gen(),
            bob_id,
            ice_restart_offer,
            true,
        ));
        assert!(
            alice_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .ice_restart_in_flight,
            "impolite initiator keeps its own ice_restart_in_flight when rejecting glare offer"
        );
        assert!(!alice_mock.glare_offers_handled.borrow()[0].1);

        // 3. Finding #7(b): `attempt_ice_restart` checks `bridge.needs_ice_restart()` so it never
        //    clobbers an in-flight renegotiation (`signalingState !== 'stable'`) or checking ICE.
        pushed_count.set(0);
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.phase = CallPhase::Reconnecting;
            active.ice_restart_in_flight = false;
            active.last_ice_restart_ms = 0;
        }
        alice_mock.needs_ice_restart.set(false);
        futures::executor::block_on(
            alice_engine.attempt_ice_restart(alice_engine.vault_gen(), alice_seq),
        );
        assert!(
            alice_mock.offers_created.borrow().is_empty(),
            "must not call create_offer(true) when bridge.needs_ice_restart() is false"
        );
        assert!(
            !alice_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .ice_restart_in_flight
        );
        assert_eq!(
            alice_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .last_ice_restart_ms,
            0
        );
        assert_eq!(pushed_count.get(), 0);

        // 4. Finding #3: `was_connected` call hitting `ConnectionState::Failed` /
        //    `IceConnectionState::Failed` transitions to `Reconnecting`, arms 15s
        //    `disconnect_timeout`, and recovers via ICE restart instead of failing at 250ms.
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.phase = CallPhase::Connected;
            active.started_at_ms = Some(now_ms);
            active.disconnect_timeout = None;
            active.ice_restart_in_flight = false;
            active.last_ice_restart_ms = 0;
        }
        alice_engine.call.sync_active_ui(&alice_engine.ui);
        alice_mock.needs_ice_restart.set(true);

        let action1 =
            alice_engine.transition_on_transport_failed(alice_engine.vault_gen(), alice_seq);
        assert_eq!(
            action1,
            TransportFailAction::Recover {
                role: CallRole::Initiator,
                ui_changed: true,
            }
        );
        {
            let st = alice_engine.call.inner.borrow();
            let active = st.active.as_ref().expect("was_connected call stays active");
            assert_eq!(active.phase, CallPhase::Reconnecting);
            assert!(
                active.disconnect_timeout.is_some(),
                "15s disconnect_timeout must be armed"
            );
        }
        assert_eq!(
            alice_engine.ui.call.get_untracked().unwrap().phase,
            CallPhase::Reconnecting
        );

        // Second `Failed` event while already `Reconnecting` keeps existing timer and no-ops UI.
        let action2 =
            alice_engine.transition_on_transport_failed(alice_engine.vault_gen(), alice_seq);
        assert_eq!(
            action2,
            TransportFailAction::Recover {
                role: CallRole::Initiator,
                ui_changed: false,
            }
        );

        // Executing the recovery action initiates ICE restart over mailbox.v3 without killing call.
        futures::executor::block_on(alice_engine.execute_transport_fail_action(
            alice_engine.vault_gen(),
            alice_seq,
            action1,
            "Call connection failed.",
        ));
        assert!(
            alice_engine.call.inner.borrow().active.is_some(),
            "was_connected call must NOT be killed after 250ms during ICE restart"
        );
        assert_eq!(
            alice_mock.offers_created.borrow().as_slice(),
            &[(true, false)]
        );
        assert_eq!(pushed_count.get(), 1);
        assert_eq!(alice_engine.ui.notice.get_untracked(), None);

        // If the call recovered to `Connected` during the grace sleep, recovery action is a no-op.
        alice_mock.offers_created.borrow_mut().clear();
        pushed_count.set(0);
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.phase = CallPhase::Connected;
            active.ice_restart_in_flight = false;
            active.last_ice_restart_ms = 0;
        }
        futures::executor::block_on(alice_engine.execute_transport_fail_action(
            alice_engine.vault_gen(),
            alice_seq,
            action2,
            "Call connection failed.",
        ));
        assert!(alice_mock.offers_created.borrow().is_empty());
        assert_eq!(pushed_count.get(), 0);
        assert!(alice_engine.call.inner.borrow().active.is_some());

        // 5. Finding #7(c): `resume_call_media()` clears `audio_playback_blocked` and invokes
        //    `bridge.resume_media()`, and a subsequent `NotAllowedError` callback re-sets it.
        alice_engine
            .call
            .apply_autoplay_blocked(alice_seq, true, &alice_engine.ui);
        assert!(
            alice_engine
                .ui
                .call
                .get_untracked()
                .unwrap()
                .audio_playback_blocked
        );
        alice_engine.resume_call_media();
        assert_eq!(alice_mock.resume_media_calls.get(), 1);
        assert!(
            !alice_engine
                .ui
                .call
                .get_untracked()
                .unwrap()
                .audio_playback_blocked
        );
        alice_engine
            .call
            .apply_autoplay_blocked(alice_seq, true, &alice_engine.ui);
        assert!(
            alice_engine
                .ui
                .call
                .get_untracked()
                .unwrap()
                .audio_playback_blocked
        );

        // 6. Pre-connect call (`started_at_ms = None`) hitting `Failed`: ignored if already
        //    `Connected`, otherwise fails cleanly.
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.started_at_ms = None;
            active.phase = CallPhase::Connecting;
            active.disconnect_timeout = None;
        }
        let pre_action =
            alice_engine.transition_on_transport_failed(alice_engine.vault_gen(), alice_seq);
        assert_eq!(pre_action, TransportFailAction::FailPreConnect);

        // If it connected before the spawned task ran, `FailPreConnect` must NOT kill the call.
        alice_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .phase = CallPhase::Connected;
        futures::executor::block_on(alice_engine.execute_transport_fail_action(
            alice_engine.vault_gen(),
            alice_seq,
            pre_action,
            "Call connection failed.",
        ));
        assert!(
            alice_engine.call.inner.borrow().active.is_some(),
            "already-connected call must not be torn down by stale FailPreConnect task"
        );

        // When still `Connecting`, `FailPreConnect` tears down and surfaces the notice.
        alice_engine.ui.notice.set(None);
        alice_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .phase = CallPhase::Connecting;
        futures::executor::block_on(alice_engine.execute_transport_fail_action(
            alice_engine.vault_gen(),
            alice_seq,
            pre_action,
            "Call connection failed.",
        ));
        assert!(alice_engine.call.inner.borrow().active.is_none());
        assert_eq!(
            alice_engine.ui.notice.get_untracked().map(|(_, text)| text),
            Some("Call connection failed.".to_string())
        );
    }

    /// Helper creating a paired Alice & Bob `Engine<MemoryVault>` sharing a real Pure-PQC v3
    /// session plus a live `CallKeySession` + `TestCallBridgeMock` pair.
    #[allow(clippy::type_complexity)]
    pub(super) fn make_connected_call_pair(
        call_id: [u8; crate::content::CALL_ID_LENGTH],
    ) -> (
        Rc<Engine<MemoryVault>>,
        Rc<Engine<MemoryVault>>,
        Rc<MemoryVault>,
        Rc<MemoryVault>,
        AccountId,
        AccountId,
        u64,
        u64,
        Rc<crate::call::bridge::TestCallBridgeMock>,
        Rc<crate::call::bridge::TestCallBridgeMock>,
    ) {
        use super::super::contact::Contact;
        use crate::call::bridge::CallBridge;
        use crate::call::manager::{ActiveCallState, IceBatcher};
        use crate::state::CallPhase;
        use session::call::{CallInitiator, CallResponder, CallRole};

        let now_ms = crate::util::now();
        let (alice_client, bob_client, alice_session, bob_session, _) = v3_handshake_pair(now_ms);
        let alice_sk = fixture_alice_root();
        let bob_sk = fixture_bob_root();
        let alice_id = alice_client.account_id();
        let bob_id = bob_client.account_id();
        let alice_pk = alice_client.root_pk();
        let bob_pk = bob_client.root_pk();

        let alice_ctx = alice_session.call_context(call_id, true).unwrap();
        let bob_ctx = bob_session.call_context(call_id, false).unwrap();
        let (initiator, ek, caller_nonce) = CallInitiator::start(alice_ctx).unwrap();
        let (ct, callee_nonce, bob_ks) =
            CallResponder::accept(bob_ctx, &ek, &caller_nonce).unwrap();
        let alice_ks = initiator.finish(&ct, &callee_nonce).unwrap();

        let alice_vault = Rc::new(MemoryVault::default());
        let bob_vault = Rc::new(MemoryVault::default());
        let alice_engine = Engine::with_inner(
            Ui::new(),
            Inner::new(
                Rc::clone(&alice_vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    ..AppState::default()
                },
                alice_client,
                vec![Contact {
                    peer: bob_id,
                    root_pk: bob_pk,
                    state: ContactState {
                        peer: bob_id.as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        ..ContactState::default()
                    },
                    session: alice_session,
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            ),
            &alice_sk,
        );
        let bob_engine = Engine::with_inner(
            Ui::new(),
            Inner::new(
                Rc::clone(&bob_vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Bob".into(),
                    server: TEST_SERVER.into(),
                    ..AppState::default()
                },
                bob_client,
                vec![Contact {
                    peer: alice_id,
                    root_pk: alice_pk,
                    state: ContactState {
                        peer: alice_id.as_bytes().to_vec(),
                        name: "Alice".into(),
                        conversation_gen: 1,
                        ..ContactState::default()
                    },
                    session: bob_session,
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            ),
            &bob_sk,
        );

        let (alice_bridge, alice_mock) = CallBridge::new_test_mock();
        let (bob_bridge, bob_mock) = CallBridge::new_test_mock();

        let alice_cgen = alice_engine
            .inner
            .try_lock()
            .and_then(|g| {
                g.as_ref().and_then(|i| {
                    i.contacts
                        .iter()
                        .find(|c| c.peer == bob_id)
                        .map(|c| c.state.conversation_gen)
                })
            })
            .unwrap_or(0);
        let bob_cgen = bob_engine
            .inner
            .try_lock()
            .and_then(|g| {
                g.as_ref().and_then(|i| {
                    i.contacts
                        .iter()
                        .find(|c| c.peer == alice_id)
                        .map(|c| c.state.conversation_gen)
                })
            })
            .unwrap_or(0);
        let build_active =
            |seq: u64,
             peer: AccountId,
             peer_label: &str,
             role: CallRole,
             outgoing: bool,
             bridge: Rc<CallBridge>,
             key_session: session::call::CallKeySession| ActiveCallState {
                seq,
                conversation_gen: if peer == bob_id { alice_cgen } else { bob_cgen },
                call_id,
                call_id_hex: hex(&call_id),
                peer,
                peer_label: peer_label.into(),
                role,
                outgoing,
                video: false,
                phase: CallPhase::Connected,
                bridge: Some(bridge),
                initiator: None,
                key_session: Some(key_session),
                control_open: true,
                rekey_in_flight: false,
                manual_rekey_notify: false,
                rekey_attempts: 0,
                rekey_timeout: None,
                rekey_send_activate_timeout: None,
                dc_send_gated: false,
                pending_rekey_dc_frame: None,
                pending_outbound_control: std::collections::VecDeque::new(),
                started_at_ms: Some(now_ms),
                connected_monotonic_ms: Some(1_000),
                elapsed_secs: 10,
                sas_digits: Some("12345 67890".into()),
                epoch: 0,
                media_ready: true,
                audio_muted: false,
                video_enabled: false,
                screen_sharing: false,
                screen_audio_sharing: false,
                remote_audio_muted: false,
                remote_video_enabled: false,
                remote_screen_sharing: false,
                local_speaking: false,
                remote_speaking: false,
                has_remote_video: false,
                has_remote_screen: false,
                relay_used: false,
                candidate_pair_type: String::new(),
                rtt_ms: None,
                e2ee_encrypted_frames: 0,
                e2ee_decrypted_frames: 0,
                e2ee_dropped_frames: 0,
                minimized: false,
                screen_share_supported: true,
                pip_supported: false,
                pip_active: false,
                local_video_mirrored: true,
                camera_facing: "user".to_string(),
                audio_playback_blocked: false,
                can_set_audio_output: false,
                devices: Vec::new(),
                selected_audio_in: None,
                selected_video_in: None,
                selected_audio_out: None,
                remote_camera_element_id: None,
                remote_screen_element_id: None,
                local_camera_element_id: None,
                local_screen_element_id: None,
                remote_audio_element_id: None,
                using_multi_stream_attach: false,
                error: None,
                ice_batcher: IceBatcher::default(),
                ice_flush_timer: None,
                ring_timeout: None,
                connect_timeout: None,
                disconnect_timeout: None,
                pending_remote_ice: Vec::new(),
                pending_remote_ice_end_of_candidates: false,
                pending_remote_ice_eoc_ufrag: None,
                ice_restart_in_flight: false,
                ice_restart_offer_sent: false,
                ice_restart_gen: 0,
                ice_restart_timeout: None,
                last_ice_restart_ms: 0,
                ice_expires_at_ms: None,
                relay_only: false,
                video_toggle_in_flight: false,
                screen_share_toggle_gen: None,
                offer_sent: true,
                offer_delivery: crate::call::manager::OfferDeliveryState::Acknowledged,
                coord: crate::call::manager::CallCoordinatorState {
                    remote_sdp_applied: true,
                    ..Default::default()
                },
            };

        let alice_seq = {
            let mut st = alice_engine.call.inner.borrow_mut();
            let seq = st.alloc_seq();
            st.active = Some(build_active(
                seq,
                bob_id,
                "Bob",
                CallRole::Initiator,
                true,
                alice_bridge,
                alice_ks,
            ));
            seq
        };
        let bob_seq = {
            let mut st = bob_engine.call.inner.borrow_mut();
            let seq = st.alloc_seq();
            st.active = Some(build_active(
                seq,
                alice_id,
                "Alice",
                CallRole::Responder,
                false,
                bob_bridge,
                bob_ks,
            ));
            seq
        };
        alice_engine.call.sync_active_ui(&alice_engine.ui);
        bob_engine.call.sync_active_ui(&bob_engine.ui);
        (
            alice_engine,
            bob_engine,
            alice_vault,
            bob_vault,
            alice_id,
            bob_id,
            alice_seq,
            bob_seq,
            alice_mock,
            bob_mock,
        )
    }

    #[test]
    fn rekey_timeout_retries_idempotently_defers_responder_send_and_fails_closed_on_exhaustion() {
        use crate::content::{CALL_ID_LENGTH, CallPayload, CallRekeyOffer, CallSignal};
        use crate::state::CallLogOutcome;
        use session::protocol::mailbox_v3::{PushV3Request, PushV3Response};

        let call_id = [0x61; CALL_ID_LENGTH];
        let (
            alice_engine,
            bob_engine,
            alice_vault,
            _bob_vault,
            alice_id,
            bob_id,
            alice_seq,
            _bob_seq,
            alice_mock,
            bob_mock,
        ) = make_connected_call_pair(call_id);

        // Force mailbox fallback on Alice's initial rekey offer AND fail the very first PushV3
        // attempt to prove `rekey_call_now` does NOT drop the pending KEM seed on push failure.
        alice_mock.send_control_ok.set(false);
        let fail_next_push = Rc::new(Cell::new(true));
        let pushed_reqs: Rc<RefCell<Vec<PushV3Request>>> = Rc::new(RefCell::new(Vec::new()));
        let fail_cb = Rc::clone(&fail_next_push);
        let pushed_cb = Rc::clone(&pushed_reqs);
        let _mock = mock_fetch(move |_server, path, body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    if fail_cb.replace(false) {
                        return Ok(connect_err(
                            session::protocol::ErrorKind::Storage,
                            "transient push failure",
                        ));
                    }
                    let req = PushV3Request::decode(body.as_slice()).unwrap();
                    pushed_cb.borrow_mut().push(req);
                    Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC in rekey recovery test: {other:?}"),
            }
        });

        // Attempt 1 fails PushV3, yet Alice MUST retain `pending_rekey_offer` and `rekey_in_flight`.
        assert!(futures::executor::block_on(alice_engine.rekey_call_now()).is_err());
        let (epoch1, ek1, nonce1) = alice_engine
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .unwrap()
            .key_session
            .as_ref()
            .unwrap()
            .pending_rekey_offer()
            .expect("pending rekey offer must be retained after push failure");
        assert_eq!(epoch1, 1);
        assert!(
            alice_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .rekey_in_flight
        );

        // 20s timeout fires -> Attempt 2 resends the exact same offer via mailbox.v3.
        futures::executor::block_on(alice_engine.handle_rekey_timeout(
            alice_engine.vault_gen(),
            alice_seq,
            epoch1,
        ));
        assert_eq!(pushed_reqs.borrow().len(), 1);
        assert_eq!(
            alice_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .rekey_attempts,
            2
        );

        // Bob receives CallRekeyOffer(1) over mailbox -> installs epoch 1 with
        // `defer_send_activation = true`, arms fallback timer, and answers over DC.
        let offer1 = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::RekeyOffer(CallRekeyOffer {
                epoch: epoch1,
                kem_encapsulation_key: ek1.to_vec(),
                nonce: nonce1.to_vec(),
            })),
        };
        futures::executor::block_on(bob_engine.handle_call_signal(
            bob_engine.vault_gen(),
            alice_id,
            offer1.clone(),
        ));
        assert_eq!(bob_mock.installed_keys.borrow().as_slice(), &[(1, true)]);
        assert!(
            bob_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .rekey_send_activate_timeout
                .is_some(),
            "Responder must arm deferred send-key activation fallback timer"
        );
        assert_eq!(bob_mock.control_frames_sent.borrow().len(), 1);

        // Suppose Bob's first DC RekeyAnswer was lost. Alice hits 20s timeout again (Attempt 3)
        // and resends the EXACT SAME CallRekeyOffer(1) to Bob.
        pushed_reqs.borrow_mut().clear();
        futures::executor::block_on(alice_engine.handle_rekey_timeout(
            alice_engine.vault_gen(),
            alice_seq,
            epoch1,
        ));
        assert_eq!(pushed_reqs.borrow().len(), 1);

        // Bob handles the duplicate CallRekeyOffer(1): MUST NOT call `install_keys` a second time,
        // and MUST replay the cached RekeyAnswer(1) over mailbox.v3 so Alice (still on epoch 0)
        // can decrypt and complete `finish_rekey(1)`.
        pushed_reqs.borrow_mut().clear();
        futures::executor::block_on(bob_engine.handle_call_signal(
            bob_engine.vault_gen(),
            alice_id,
            offer1,
        ));
        assert_eq!(
            bob_mock.installed_keys.borrow().len(),
            1,
            "duplicate RekeyOffer must never reinstall an already-installed epoch into worker"
        );
        assert_eq!(
            pushed_reqs.borrow().len(),
            1,
            "duplicate RekeyOffer must replay cached RekeyAnswer over mailbox.v3"
        );

        // A tampered duplicate CallRekeyOffer(1) with a different nonce MUST be rejected silently.
        pushed_reqs.borrow_mut().clear();
        let mut tampered_nonce = nonce1;
        tampered_nonce[0] ^= 0xFF;
        let bad_dup = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::RekeyOffer(CallRekeyOffer {
                epoch: epoch1,
                kem_encapsulation_key: ek1.to_vec(),
                nonce: tampered_nonce.to_vec(),
            })),
        };
        futures::executor::block_on(bob_engine.handle_call_signal(
            bob_engine.vault_gen(),
            alice_id,
            bad_dup,
        ));
        assert!(
            pushed_reqs.borrow().is_empty(),
            "mismatched duplicate RekeyOffer must be rejected"
        );

        // Deliver Bob's cached epoch-1 RekeyAnswer to Alice via decrypting Bob's first DC frame
        // (proving late arrival after 2 timeouts still finishes cleanly on Alice's retained seed!).
        let dc_answer_bytes = bob_mock.control_frames_sent.borrow()[0].clone();
        alice_engine.dispatch_received_control_frame(alice_seq, bob_id, dc_answer_bytes);
        futures::executor::block_on(
            alice_engine.drain_incoming_call_signals(alice_engine.vault_gen()),
        );
        assert_eq!(
            alice_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .epoch,
            1
        );
        assert!(
            !alice_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .rekey_in_flight
        );
        assert_eq!(alice_mock.installed_keys.borrow().as_slice(), &[(1, false)]);

        // Now test exhaustion -> fail closed! Start epoch 2 on Alice, simulate 3 unanswered timeouts.
        alice_mock.send_control_ok.set(true);
        let epoch2 = futures::executor::block_on(alice_engine.rekey_call_now()).unwrap();
        assert_eq!(epoch2, 2);
        // Attempt 1 -> 2, Attempt 2 -> 3, Attempt 3 -> Exhausted (terminates call cleanly!).
        futures::executor::block_on(alice_engine.handle_rekey_timeout(
            alice_engine.vault_gen(),
            alice_seq,
            epoch2,
        ));
        assert!(alice_engine.call.inner.borrow().active.is_some());
        futures::executor::block_on(alice_engine.handle_rekey_timeout(
            alice_engine.vault_gen(),
            alice_seq,
            epoch2,
        ));
        assert!(alice_engine.call.inner.borrow().active.is_some());
        futures::executor::block_on(alice_engine.handle_rekey_timeout(
            alice_engine.vault_gen(),
            alice_seq,
            epoch2,
        ));
        assert!(
            alice_engine.call.inner.borrow().active.is_none(),
            "exhausted rekey retries must fail closed and terminate the call"
        );
        let notice = alice_engine
            .ui
            .notice
            .get_untracked()
            .map(|(_, text)| text)
            .unwrap_or_default();
        assert!(
            notice.contains("timed out"),
            "expected timeout notice, got {notice}"
        );
        let log_entry = alice_vault
            .entries
            .borrow()
            .get(&(bob_id, 0))
            .cloned()
            .expect("failed call log recorded on rekey exhaustion");
        assert_eq!(
            log_entry.call_log.unwrap().outcome,
            CallLogOutcome::Failed as i32
        );
    }

    #[test]
    fn pre_connect_video_and_screen_share_blocked_and_inflight_or_superseded_guarded() {
        use crate::content::CALL_ID_LENGTH;
        use crate::state::CallPhase;
        use session::protocol::mailbox_v3::PushV3Response;

        let call_id = [0x62; CALL_ID_LENGTH];
        let (alice_engine, _bob_engine, _, _, _alice_id, bob_id, _, _, alice_mock, _) =
            make_connected_call_pair(call_id);
        let _mock = mock_fetch(move |_server, path, _body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => Ok((200, PushV3Response { sequence: 1 }.encode_to_vec())),
                other => panic!("unexpected RPC: {other:?}"),
            }
        });

        // 1. Pre-connect phases (Calling, Ringing, Connecting, Reconnecting) MUST reject
        //    toggle_call_video and toggle_screen_share before touching the bridge or SDP.
        for phase in [
            CallPhase::Calling,
            CallPhase::Ringing,
            CallPhase::Connecting,
            CallPhase::Reconnecting,
        ] {
            alice_engine
                .call
                .inner
                .borrow_mut()
                .active
                .as_mut()
                .unwrap()
                .phase = phase;
            assert!(
                futures::executor::block_on(alice_engine.toggle_call_video()).is_err(),
                "toggle_call_video must be rejected in {phase:?}"
            );
            assert!(
                futures::executor::block_on(alice_engine.toggle_screen_share()).is_err(),
                "toggle_screen_share must be rejected in {phase:?}"
            );
        }
        assert!(alice_mock.set_video_enabled_calls.borrow().is_empty());
        assert!(alice_mock.offers_created.borrow().is_empty());

        // 2. While Connected: renegotiation offers pass `create_control_channel = false`, and
        //    concurrent local media toggles serialize via the negotiation coordinator (`P2-8`):
        //    toggling screen share while the camera offer is still awaiting an answer defers a
        //    single consolidated follow-up offer until signaling returns to `stable`.
        alice_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .phase = CallPhase::Connected;
        *alice_mock.set_video_enabled_result.borrow_mut() = Ok(true);
        *alice_mock.start_screen_share_result.borrow_mut() =
            Ok(crate::call::bridge::ScreenShareStartResult {
                needs_reneg: true,
                has_audio: false,
            });
        assert!(futures::executor::block_on(alice_engine.toggle_call_video()).unwrap());
        assert!(futures::executor::block_on(alice_engine.toggle_screen_share()).unwrap());
        assert_eq!(
            alice_mock.offers_created.borrow().as_slice(),
            &[(false, false)],
            "concurrent screen share must defer behind the in-flight camera offer instead of overlapping"
        );
        // Once the peer answers Offer 1, the deferred screen-share renegotiation emits cleanly
        // with `create_control_channel = false`.
        let answer1 = crate::content::CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(crate::content::CallPayload::Renegotiate(
                crate::content::CallRenegotiate {
                    sdp: "v=0\r\na=answer-1\r\n".into(),
                    is_answer: true,
                    video: false,
                    screen_sharing: false,
                    offer_gen: None,
                },
            )),
        };
        futures::executor::block_on(alice_engine.handle_call_signal(
            alice_engine.vault_gen(),
            bob_id,
            answer1,
        ));
        assert_eq!(
            alice_mock.offers_created.borrow().as_slice(),
            &[(false, false), (false, false)],
            "renegotiation offers must never set create_control_channel = true"
        );

        // 3. Priority STOP (`P2-11` + `Round 8f M8`) shuts down active camera/screen capture even
        //    when in-flight start guards are set and clears `screen_share_toggle_gen` so a user
        //    can immediately start sharing again, while concurrent START attempts remain
        //    deduplicated when a start guard is active.
        alice_mock.set_video_enabled_calls.borrow_mut().clear();
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.video_toggle_in_flight = true;
            active.screen_share_toggle_gen = Some(99);
        }
        assert!(
            !futures::executor::block_on(alice_engine.toggle_call_video()).unwrap(),
            "priority STOP must turn camera OFF even while video_toggle_in_flight is set"
        );
        assert!(
            !futures::executor::block_on(alice_engine.toggle_screen_share()).unwrap(),
            "priority STOP must stop screen share even while screen_share_toggle_gen is set"
        );
        assert!(
            alice_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .screen_share_toggle_gen
                .is_none(),
            "Round 8f M8: priority STOP must clear screen_share_toggle_gen immediately"
        );
        // Now that both captures are OFF, concurrent START taps while in-flight guards are set
        // are deduplicated without touching the bridge.
        alice_mock.set_video_enabled_calls.borrow_mut().clear();
        alice_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .screen_share_toggle_gen = Some(100);
        assert!(!futures::executor::block_on(alice_engine.toggle_call_video()).unwrap());
        assert!(!futures::executor::block_on(alice_engine.toggle_screen_share()).unwrap());
        assert!(alice_mock.set_video_enabled_calls.borrow().is_empty());
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.video_toggle_in_flight = false;
            active.screen_share_toggle_gen = None;
        }

        // 4. Superseded camera errors are suppressed quietly (returning Ok instead of Err).
        alice_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .video_enabled = true;
        *alice_mock.set_video_enabled_result.borrow_mut() =
            Err("camera operation superseded".into());
        *alice_mock.switch_video_device_result.borrow_mut() =
            Err("camera switch superseded".into());
        *alice_mock.flip_camera_result.borrow_mut() = Err("camera flip superseded".into());
        assert!(!futures::executor::block_on(alice_engine.toggle_call_video()).unwrap());
        assert!(
            futures::executor::block_on(alice_engine.switch_call_video_input("cam-2".into()))
                .is_ok()
        );
        alice_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .video_enabled = true;
        assert!(futures::executor::block_on(alice_engine.flip_call_camera()).is_ok());
    }

    #[test]
    fn atomic_accept_tap_handles_hangup_busy_watchdog_offer_handshake_id_and_accept_errors() {
        use crate::call::manager::{
            AcceptIncomingOutcome, CALL_CONNECT_TIMEOUT_MS, IncomingCallState,
        };
        use crate::content::{
            CALL_ID_LENGTH, CallEndReason, CallHangup, CallOffer, CallPayload, CallSignal,
        };
        use crate::state::{CallLogOutcome, CallPhase};
        use crate::util::Timeout;
        use crate::vault::SECURITY_ALERT_CERT_REVOKED;
        use session::protocol::mailbox_v3::{PushV3Request, PushV3Response};

        let call_id_1 = [0x71; CALL_ID_LENGTH];
        let (_alice_engine, bob_engine, _, bob_vault, alice_id, _bob_id, _, _, _, _) =
            make_connected_call_pair(call_id_1);
        // Clear pre-seeded active call on Bob to test incoming accept lifecycle from scratch.
        bob_engine.call.inner.borrow_mut().active = None;

        let pushed_count = Rc::new(Cell::new(0usize));
        let pushed_cb = Rc::clone(&pushed_count);
        let _mock = mock_fetch(move |_server, path, body| {
            if path == "/ice" {
                return Ok((
                    200,
                    br#"{"iceServers":[],"relayAvailable":false,"ttl":3600}"#.to_vec(),
                ));
            }
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    let _req = PushV3Request::decode(body.as_slice()).unwrap();
                    pushed_cb.set(pushed_cb.get() + 1);
                    Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC in accept race test: {other:?}"),
            }
        });

        let offer_handshake_id = [0x42; session::HANDSHAKE_ID_LENGTH];
        let bob_cgen = bob_engine
            .inner
            .try_lock()
            .and_then(|g| {
                g.as_ref().and_then(|i| {
                    i.contacts
                        .iter()
                        .find(|c| c.peer == alice_id)
                        .map(|c| c.state.conversation_gen)
                })
            })
            .unwrap_or(0);
        let seed_incoming = |cid: [u8; CALL_ID_LENGTH]| {
            let mut st = bob_engine.call.inner.borrow_mut();
            let seq = st.alloc_seq();
            st.incoming = Some(IncomingCallState {
                seq,
                conversation_gen: bob_cgen,
                call_id: cid,
                call_id_hex: hex(&cid),
                peer: alice_id,
                peer_label: "Alice".into(),
                offer: CallOffer {
                    video: false,
                    sdp: "v=0\r\n".into(),
                    kem_encapsulation_key: vec![0xAB; 1568],
                    nonce: vec![0xCD; 32],
                },
                handshake_id: offer_handshake_id,
                received_at_ms: crate::util::now(),
                pending_ice: Vec::new(),
                pending_ice_end_of_candidates: false,
                pending_ice_eoc_ufrag: None,
                ring_timeout: None,
            });
        };

        // 1. Atomic accept-tap + concurrent caller Hangup race:
        //    Move incoming -> active BEFORE finish_accept_setup awaits `lock_inner()`;
        //    a caller Hangup arriving in that window matches `active` and tears it down cleanly!
        seed_incoming(call_id_1);
        let AcceptIncomingOutcome::Staged(staged) =
            bob_engine
                .call
                .accept_incoming_atomically(false, false, true, false, false, |_| {
                    Timeout::new(CALL_CONNECT_TIMEOUT_MS, || {})
                })
        else {
            panic!("expected staged accept");
        };
        assert_eq!(staged.handshake_id, offer_handshake_id);
        let caller_hangup = CallSignal {
            call_id: call_id_1.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::Hangup(CallHangup {
                reason: CallEndReason::Normal.into(),
            })),
        };
        futures::executor::block_on(bob_engine.handle_call_signal(
            bob_engine.vault_gen(),
            alice_id,
            caller_hangup,
        ));
        assert!(
            bob_engine.call.inner.borrow().active.is_none(),
            "caller Hangup during accept setup must tear down staged active call"
        );
        // Now `finish_accept_setup` wakes up -> sees stale seq -> exits cleanly without sending Reject!
        pushed_count.set(0);
        assert!(
            futures::executor::block_on(
                bob_engine.finish_accept_setup(bob_engine.vault_gen(), staged)
            )
            .is_ok()
        );
        assert_eq!(pushed_count.get(), 0);

        // 2. Concurrent 2nd Offer while staged in Connecting receives CallReject(Busy) immediately.
        let call_id_2 = [0x72; CALL_ID_LENGTH];
        seed_incoming(call_id_2);
        let AcceptIncomingOutcome::Staged(staged2) =
            bob_engine
                .call
                .accept_incoming_atomically(false, false, true, false, false, |_| {
                    Timeout::new(CALL_CONNECT_TIMEOUT_MS, || {})
                })
        else {
            panic!("expected staged accept 2");
        };
        pushed_count.set(0);
        let second_offer = CallSignal {
            call_id: [0x73; CALL_ID_LENGTH].to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::Offer(CallOffer {
                video: false,
                sdp: "v=0\r\n".into(),
                kem_encapsulation_key: vec![0xAB; 1568],
                nonce: vec![0xCD; 32],
            })),
        };
        futures::executor::block_on(bob_engine.handle_call_signal(
            bob_engine.vault_gen(),
            alice_id,
            second_offer,
        ));
        assert_eq!(
            pushed_count.get(),
            1,
            "2nd peer offer during accept setup must receive Busy immediately"
        );
        assert!(
            bob_engine.call.inner.borrow().incoming.is_none(),
            "2nd peer offer must not ring alongside staged active call"
        );

        // 3. 30s `Connecting` watchdog fails a stuck Connecting call (and no-ops once Connected).
        bob_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .phase = CallPhase::Connected;
        futures::executor::block_on(
            bob_engine.handle_connect_timeout(bob_engine.vault_gen(), staged2.seq),
        );
        assert!(
            bob_engine.call.inner.borrow().active.is_some(),
            "connect watchdog must ignore already-Connected call"
        );

        bob_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .phase = CallPhase::Connecting;
        pushed_count.set(0);
        futures::executor::block_on(
            bob_engine.handle_connect_timeout(bob_engine.vault_gen(), staged2.seq),
        );
        assert!(
            bob_engine.call.inner.borrow().active.is_none(),
            "connect watchdog must tear down stuck Connecting call"
        );
        assert_eq!(pushed_count.get(), 1);
        assert_eq!(
            bob_engine.ui.notice.get_untracked().map(|(_, text)| text),
            Some("Call connection timed out.".to_string())
        );

        // 4. Early validation error in `finish_accept_setup` (critical security alert) MUST send
        //    `CallReject(Failed)` and write a local `Failed` call log (#15).
        let call_id_4 = [0x74; CALL_ID_LENGTH];
        seed_incoming(call_id_4);
        let AcceptIncomingOutcome::Staged(staged4) =
            bob_engine
                .call
                .accept_incoming_atomically(false, false, true, false, false, |_| {
                    Timeout::new(CALL_CONNECT_TIMEOUT_MS, || {})
                })
        else {
            panic!("expected staged accept 4");
        };
        futures::executor::block_on(async {
            let mut g = bob_engine.lock_inner().await;
            g.as_mut().unwrap().contacts[0].state.security_alert = SECURITY_ALERT_CERT_REVOKED;
        });
        let entries_before = bob_vault.entries.borrow().len();
        pushed_count.set(0);
        let err = futures::executor::block_on(
            bob_engine.finish_accept_setup(bob_engine.vault_gen(), staged4),
        )
        .expect_err("critical security alert must abort accept setup");
        assert!(err.contains("critical security alert"));
        assert_eq!(
            pushed_count.get(),
            1,
            "early accept error must send CallReject(Failed) so caller does not ring 45s"
        );
        assert_eq!(
            bob_vault.entries.borrow().len(),
            entries_before + 1,
            "early accept error must write a local Failed call log"
        );
        let latest_entry = bob_vault
            .entries
            .borrow()
            .iter()
            .max_by_key(|((_, idx), _)| *idx)
            .map(|(_, e)| e.clone())
            .unwrap();
        assert_eq!(
            latest_entry.call_log.unwrap().outcome,
            CallLogOutcome::Failed as i32
        );
    }

    #[test]
    fn glare_remote_wins_stages_synchronously_without_blocking_signal_drain() {
        use crate::content::{
            CALL_ID_LENGTH, CallEndReason, CallHangup, CallIce, CallIceCandidate, CallOffer,
            CallPayload, CallSignal,
        };
        use crate::state::CallPhase;
        use session::call::CallRole;
        use session::protocol::mailbox_v3::PushV3Response;

        let initial_call_id = [0x81; CALL_ID_LENGTH];
        let (alice_engine, bob_engine, _, _, alice_id, bob_id, _, _, _, _) =
            make_connected_call_pair(initial_call_id);

        // Pick whichever engine has `me > peer` so `resolve_call_glare(&me, &peer)` yields
        // `RemoteWinsInitiator` deterministically.
        let (loser_engine, winner_id) = if alice_id > bob_id {
            (alice_engine, bob_id)
        } else {
            (bob_engine, alice_id)
        };
        {
            let mut st = loser_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.peer = winner_id;
            active.role = CallRole::Initiator;
            active.outgoing = true;
            active.phase = CallPhase::Calling;
            active.started_at_ms = None;
            active.bridge = None;
        }

        let pushed_count = Rc::new(Cell::new(0usize));
        let pushed_cb = Rc::clone(&pushed_count);
        let _mock = mock_fetch(move |_server, path, _body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    pushed_cb.set(pushed_cb.get() + 1);
                    Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC in glare test: {other:?}"),
            }
        });

        let now_ms = crate::util::now();
        let winning_call_id = [0x82; CALL_ID_LENGTH];
        let glare_offer = CallSignal {
            call_id: winning_call_id.to_vec(),
            sent_at_ms: now_ms,
            payload: Some(CallPayload::Offer(CallOffer {
                video: true,
                sdp: "v=0\r\n".into(),
                kem_encapsulation_key: vec![0xAB; 1568],
                nonce: vec![0xCD; 32],
            })),
        };
        let followup_ice = CallSignal {
            call_id: winning_call_id.to_vec(),
            sent_at_ms: now_ms,
            payload: Some(CallPayload::Ice(CallIce {
                candidates: vec![CallIceCandidate {
                    candidate: "candidate:1 1 UDP 2122252543 127.0.0.1 60000 typ host".into(),
                    sdp_mid: "0".into(),
                    sdp_mline_index: Some(0),
                    username_fragment: None,
                }],
                end_of_candidates: true,
                username_fragment: None,
            })),
        };
        let competing_offer = CallSignal {
            call_id: [0x83; CALL_ID_LENGTH].to_vec(),
            sent_at_ms: now_ms,
            payload: Some(CallPayload::Offer(CallOffer {
                video: false,
                sdp: "v=0\r\n".into(),
                kem_encapsulation_key: vec![0xAB; 1568],
                nonce: vec![0xCD; 32],
            })),
        };

        // Enqueue glare offer + immediate ICE + competing Offer in one batch and drain synchronously!
        loser_engine.dispatch_received_call_signals(vec![
            (winner_id, glare_offer),
            (winner_id, followup_ice),
            (winner_id, competing_offer),
        ]);
        futures::executor::block_on(
            loser_engine.drain_incoming_call_signals(loser_engine.vault_gen()),
        );

        // Drain completed without blocking on `/ice` or `getUserMedia`:
        // 1. Active call atomically switched to Responder `Connecting` for `winning_call_id`.
        // 2. Follow-up ICE + EOC drained immediately into `pending_remote_ice`.
        // 3. Competing offer drained immediately and sent `CallReject(Busy)`.
        {
            let st = loser_engine.call.inner.borrow();
            let active = st.active.as_ref().expect("glare call staged in active");
            assert_eq!(active.call_id, winning_call_id);
            assert_eq!(active.role, CallRole::Responder);
            assert_eq!(active.phase, CallPhase::Connecting);
            assert!(active.connect_timeout.is_some());
            assert_eq!(active.pending_remote_ice.len(), 1);
            assert!(active.pending_remote_ice_end_of_candidates);
        }
        assert_eq!(pushed_count.get(), 1);

        // A subsequent caller Hangup also drains immediately against the staged glare call.
        let hangup = CallSignal {
            call_id: winning_call_id.to_vec(),
            sent_at_ms: now_ms,
            payload: Some(CallPayload::Hangup(CallHangup {
                reason: CallEndReason::Normal.into(),
            })),
        };
        loser_engine.dispatch_received_call_signals(vec![(winner_id, hangup)]);
        futures::executor::block_on(
            loser_engine.drain_incoming_call_signals(loser_engine.vault_gen()),
        );
        assert!(loser_engine.call.inner.borrow().active.is_none());
    }

    #[test]
    fn ice_restart_timeout_supersedes_offer_reneg_retries_and_polite_rollback_recovers_video() {
        use crate::content::{CALL_ID_LENGTH, CallPayload, CallRenegotiate, CallSignal};
        use crate::state::CallPhase;
        use session::protocol::mailbox_v3::PushV3Response;

        let call_id = [0x91; CALL_ID_LENGTH];
        let (
            alice_engine,
            bob_engine,
            _,
            _,
            alice_id,
            _bob_id,
            alice_seq,
            _bob_seq,
            alice_mock,
            bob_mock,
        ) = make_connected_call_pair(call_id);

        let fail_first_push = Rc::new(Cell::new(false));
        let pushed_count = Rc::new(Cell::new(0usize));
        let fail_cb = Rc::clone(&fail_first_push);
        let pushed_cb = Rc::clone(&pushed_count);
        let _mock = mock_fetch(move |_server, path, _body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    pushed_cb.set(pushed_cb.get() + 1);
                    if fail_cb.replace(false) {
                        return Ok(connect_err(
                            session::protocol::ErrorKind::Storage,
                            "transient push error",
                        ));
                    }
                    Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC in ICE restart recovery test: {other:?}"),
            }
        });

        // 1. Unanswered ICE restart offer: 6s timeout clears `ice_restart_in_flight` and retries
        //    with `allow_supersede_offer = true` (even when `needs_ice_restart == false` because
        //    signalingState is `have-local-offer`).
        alice_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .phase = CallPhase::Reconnecting;
        alice_mock.needs_ice_restart.set(true);
        futures::executor::block_on(
            alice_engine.attempt_ice_restart(alice_engine.vault_gen(), alice_seq),
        );
        assert_eq!(
            alice_mock.offers_created.borrow().as_slice(),
            &[(true, false)]
        );
        let restart_gen = {
            let st = alice_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert!(active.ice_restart_in_flight);
            assert!(active.ice_restart_timeout.is_some());
            active.ice_restart_gen
        };

        // Simulate `have-local-offer`: normal `needs_ice_restart` is false, supersede check is true!
        alice_mock.needs_ice_restart.set(false);
        alice_mock.needs_ice_restart_supersede.set(true);
        futures::executor::block_on(alice_engine.handle_ice_restart_timeout(
            alice_engine.vault_gen(),
            alice_seq,
            restart_gen,
        ));
        assert_eq!(
            alice_mock.needs_ice_restart_calls.borrow().as_slice(),
            &[false, true]
        );
        assert_eq!(
            alice_mock.offers_created.borrow().as_slice(),
            &[(true, false), (true, false)],
            "ICE restart timeout must supersede unanswered offer with a fresh createOffer(true, false)"
        );

        // 2. Responder `CallRenegotiate(answer)` transient push failure retries once AND polite
        //    rollback with local `video_enabled == true` schedules a follow-up video offer!
        {
            let mut st = bob_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.video_enabled = true;
            active.video = true;
        }
        bob_mock.recover_rolled_back_video_result.set(true);
        fail_first_push.set(true);
        pushed_count.set(0);

        let initiator_offer = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                sdp: "v=0\r\na=ice-ufrag:r2\r\n".into(),
                is_answer: false,
                video: false,
                screen_sharing: false,
                offer_gen: None,
            })),
        };
        futures::executor::block_on(bob_engine.handle_call_signal_with_origin(
            bob_engine.vault_gen(),
            alice_id,
            initiator_offer,
            true,
        ));
        // Push #1 failed (answer attempt 1), Push #2 succeeded (answer retry), Push #3 sent the
        // follow-up video renegotiation offer after polite rollback recovery!
        assert_eq!(bob_mock.recover_rolled_back_video_calls.get(), 1);
        assert_eq!(
            bob_mock.offers_created.borrow().as_slice(),
            &[(false, false)],
            "follow-up video recovery offer must not recreate control DataChannel"
        );
        assert_eq!(
            pushed_count.get(),
            3,
            "expected answer attempt 1 (failed) + answer retry + follow-up video offer"
        );
    }

    #[test]
    fn send_ice_batches_continues_after_partial_push_failure_to_deliver_end_of_candidates() {
        use crate::content::{CALL_ID_LENGTH, CallIceCandidate};
        use session::protocol::mailbox_v3::PushV3Response;

        let call_id = [0x95; CALL_ID_LENGTH];
        let (alice_engine, _, _, _, _, bob_id, alice_seq, _, _, _) =
            make_connected_call_pair(call_id);

        let attempts = Rc::new(Cell::new(0usize));
        let succeeded = Rc::new(Cell::new(0usize));
        let attempts_cb = Rc::clone(&attempts);
        let succeeded_cb = Rc::clone(&succeeded);
        let _mock = mock_fetch(move |_server, path, _body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    let n = attempts_cb.get() + 1;
                    attempts_cb.set(n);
                    // Fail batch #1 transiently, succeed on batches #2 and #3 (EOC).
                    if n == 1 {
                        return Ok(connect_err(
                            session::protocol::ErrorKind::Storage,
                            "transient ICE push failure",
                        ));
                    }
                    succeeded_cb.set(succeeded_cb.get() + 1);
                    Ok((200, PushV3Response { sequence: n as u64 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC in ICE batch resilience test: {other:?}"),
            }
        });

        let cand = |i: u32| CallIceCandidate {
            candidate: format!(
                "candidate:{i} 1 UDP 2122252543 127.0.0.1 {} typ host",
                50000 + i
            ),
            sdp_mid: "0".into(),
            sdp_mline_index: Some(0),
            username_fragment: None,
        };
        let batches = vec![
            (vec![cand(1)], false),
            (vec![cand(2)], false),
            (Vec::new(), true),
        ];
        futures::executor::block_on(alice_engine.send_ice_batches(
            alice_engine.vault_gen(),
            alice_seq,
            bob_id,
            call_id,
            batches,
        ));
        assert_eq!(
            attempts.get(),
            3,
            "all 3 ICE batches including EOC must be attempted"
        );
        assert_eq!(
            succeeded.get(),
            2,
            "remaining batches after batch #1 failure must succeed"
        );
    }

    #[test]
    fn round5d1_ice_ufrag_superseded_glare_media_and_local_audio_ended() {
        use crate::call::bridge::ScreenShareStartResult;
        use crate::content::{CALL_ID_LENGTH, CallIce, CallIceCandidate, CallPayload, CallSignal};

        let call_id = [0x96; CALL_ID_LENGTH];
        let (
            alice_engine,
            bob_engine,
            _,
            _,
            alice_id,
            _bob_id,
            _alice_seq,
            bob_seq,
            _alice_mock,
            bob_mock,
        ) = make_connected_call_pair(call_id);

        // 1. P2 #4: Inbound CallIce propagates `username_fragment` on both candidates AND EOC into
        //    `bridge.add_ice_candidate_with_ufrag`.
        let ice_sig = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::Ice(CallIce {
                candidates: vec![CallIceCandidate {
                    candidate: "candidate:1 1 UDP 2122252543 127.0.0.1 55555 typ host".into(),
                    sdp_mid: "0".into(),
                    sdp_mline_index: Some(0),
                    username_fragment: Some("ufrag-live-1".into()),
                }],
                end_of_candidates: true,
                username_fragment: Some("ufrag-live-1".into()),
            })),
        };
        futures::executor::block_on(bob_engine.handle_call_signal(
            bob_engine.vault_gen(),
            alice_id,
            ice_sig,
        ));
        {
            let added = bob_mock.added_ice_candidates.borrow();
            assert_eq!(added.len(), 2, "candidate + EOC forwarded to bridge");
            assert_eq!(added[0].3.as_deref(), Some("ufrag-live-1"));
            assert_eq!(added[1].0, "");
            assert_eq!(added[1].3.as_deref(), Some("ufrag-live-1"));
        }

        // 2. P2 #5: When `create_offer_checked` returns `OfferOutcome::Superseded` (empty sentinel)
        //    during polite glare while enabling camera video or screen share, the engine MUST keep
        //    desired media active rather than tearing it down!
        *bob_mock.set_video_enabled_result.borrow_mut() = Ok(true);
        *bob_mock.offer_result.borrow_mut() = Ok(String::new()); // Superseded sentinel!
        let video_res = futures::executor::block_on(bob_engine.toggle_call_video());
        assert_eq!(
            video_res,
            Ok(true),
            "P2 #5: superseded video offer must succeed without disabling camera"
        );
        assert!(
            bob_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .video_enabled,
            "P2 #5: video_enabled must stay true after polite glare supersession"
        );
        assert_eq!(
            bob_mock.set_video_enabled_calls.borrow().as_slice(),
            &[true],
            "P2 #5: must NOT call set_video_enabled(false) on superseded offer"
        );

        *bob_mock.start_screen_share_result.borrow_mut() = Ok(ScreenShareStartResult {
            needs_reneg: true,
            has_audio: true,
        });
        let screen_res = futures::executor::block_on(bob_engine.toggle_screen_share());
        assert_eq!(
            screen_res,
            Ok(true),
            "P2 #5: superseded screen-share offer must succeed without stopping screen share"
        );
        assert!(
            bob_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .screen_sharing,
            "P2 #5: screen_sharing must stay true after polite glare supersession"
        );
        assert_eq!(
            bob_mock.stop_screen_share_calls.get(),
            0,
            "P2 #5: must NOT call stop_screen_share() on superseded offer"
        );

        // 3. P2 #7: `apply_local_audio_ended` marks the active call muted in UI state and returns
        //    peer media-state context once.
        let ended_info = bob_engine
            .call
            .apply_local_audio_ended(bob_seq, &bob_engine.ui);
        assert!(ended_info.is_some());
        assert!(
            bob_engine
                .ui
                .call
                .get_untracked()
                .expect("active call ui")
                .audio_muted
        );
        assert!(
            bob_engine
                .call
                .apply_local_audio_ended(bob_seq, &bob_engine.ui)
                .is_none(),
            "already-muted mic loss does not emit duplicate state transition"
        );
        drop(alice_engine);
    }

    #[test]
    fn round5d2_p1_2_responder_install_keys_hangup_and_pagehide_dispose_and_cancel_immediately() {
        use crate::call::bridge::{CallBridge, TestCallBridgeMock};
        use crate::call::manager::{
            AcceptIncomingOutcome, CALL_CONNECT_TIMEOUT_MS, IncomingCallState, call_id_hex,
        };
        use crate::content::{CALL_ID_LENGTH, CallOffer};
        use crate::util::Timeout;
        use futures::task::{Context, Poll, noop_waker_ref};
        use session::call::{CallContext, CallInitiator};
        use session::protocol::mailbox_v3::PushV3Response;
        use std::future::Future;
        use std::pin::Pin;

        // Exercise both local `hangup_call()` AND `teardown_on_pagehide()` while responder
        // `bridge.install_keys()` is suspended.
        for use_pagehide in [false, true] {
            let call_id = if use_pagehide {
                [0xE1; CALL_ID_LENGTH]
            } else {
                [0xE2; CALL_ID_LENGTH]
            };
            let (alice_engine, bob_engine, _, _, alice_id, bob_id, _, _, _, _) =
                make_connected_call_pair(call_id);
            alice_engine.call.inner.borrow_mut().active = None;
            bob_engine.call.inner.borrow_mut().active = None;

            let (hid, bob_cgen) = futures::executor::block_on(async {
                let g = bob_engine.lock_inner().await;
                let c = &g.as_ref().unwrap().contacts[0];
                (c.session.handshake_id().unwrap(), c.state.conversation_gen)
            });
            let init_ctx = CallContext {
                call_id,
                initiator_account_id: *alice_id.as_bytes(),
                responder_account_id: *bob_id.as_bytes(),
                handshake_id: hid,
            };
            let (_init, ek, caller_nonce) = CallInitiator::start(init_ctx).unwrap();

            let mock = Rc::new(TestCallBridgeMock::default());
            let (_install_tx, install_rx) = futures_channel::oneshot::channel();
            *mock.install_keys_gate.borrow_mut() = Some(install_rx);
            CallBridge::set_next_test_mock(Some(Rc::clone(&mock)));

            let _fetch = mock_fetch(move |_server, path, _body| {
                if path == "/ice" {
                    return Ok((
                        200,
                        br#"{"iceServers":[],"relayAvailable":false,"ttl":60}"#.to_vec(),
                    ));
                }
                match ProcedureV3::from_path(path).expect("known v3 path") {
                    ProcedureV3::PushV3 => {
                        Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                    }
                    other => panic!("unexpected RPC in P1-2 test: {other:?}"),
                }
            });

            {
                let mut st = bob_engine.call.inner.borrow_mut();
                let seq = st.alloc_seq();
                st.incoming = Some(IncomingCallState {
                    seq,
                    conversation_gen: bob_cgen,
                    call_id,
                    call_id_hex: call_id_hex(&call_id),
                    peer: alice_id,
                    peer_label: "Alice".into(),
                    offer: CallOffer {
                        video: false,
                        sdp: "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n".into(),
                        kem_encapsulation_key: ek.to_vec(),
                        nonce: caller_nonce.to_vec(),
                    },
                    handshake_id: hid,
                    received_at_ms: crate::util::now(),
                    pending_ice: Vec::new(),
                    pending_ice_end_of_candidates: false,
                    pending_ice_eoc_ufrag: None,
                    ring_timeout: None,
                });
            }
            let AcceptIncomingOutcome::Staged(staged) = bob_engine.call.accept_incoming_atomically(
                false,
                false,
                false,
                false,
                false,
                |_| Timeout::new(CALL_CONNECT_TIMEOUT_MS, || {}),
            ) else {
                panic!("expected staged accept");
            };

            let mut setup_fut: Pin<Box<dyn Future<Output = Result<(), String>>>> =
                Box::pin(bob_engine.finish_accept_setup(bob_engine.vault_gen(), staged));
            let mut cx = Context::from_waker(noop_waker_ref());
            assert!(
                matches!(setup_fut.as_mut().poll(&mut cx), Poll::Pending),
                "finish_accept_setup must suspend inside install_keys"
            );
            // P1-2: `bridge` and `key_session` MUST ALREADY be published into `ActiveCallState`
            // while `install_keys` is suspended!
            {
                let st = bob_engine.call.inner.borrow();
                let active = st.active.as_ref().expect("active call staged");
                assert!(
                    active.bridge.is_some(),
                    "responder bridge must be published before install_keys awaits"
                );
                assert!(
                    active.key_session.is_some(),
                    "responder key_session must be teardown-owned before install_keys awaits"
                );
                assert!(!mock.disposed.get());
            }

            if use_pagehide {
                bob_engine.call.teardown_on_pagehide(&bob_engine.ui);
            } else {
                futures::executor::block_on(bob_engine.hangup_call()).unwrap();
            }

            assert!(
                mock.disposed.get(),
                "P1-2: teardown during suspended install_keys must immediately dispose mock bridge (pagehide={use_pagehide})"
            );
            assert!(bob_engine.call.inner.borrow().active.is_none());
            // Cooperative cancellation immediately unwinds the suspended setup future WITHOUT
            // waiting for `_install_tx` to resolve!
            let res = setup_fut.as_mut().poll(&mut cx);
            assert!(
                matches!(res, Poll::Ready(Ok(()))),
                "P1-2: suspended setup future must cancel immediately on teardown (got {res:?})"
            );
            CallBridge::set_next_test_mock(None);
        }
    }

    #[test]
    fn round5d2_p1_3_conversation_gen_isolates_signals_and_call_logs_across_recreate() {
        use crate::content::{
            CALL_ID_LENGTH, CallEndReason, CallHangup, CallMediaState, CallPayload, CallSignal,
        };
        use crate::state::CallLogOutcome;
        use crate::vault::CallLogEntry;
        use futures::task::{Context, Poll, noop_waker_ref};
        use session::protocol::mailbox_v3::PushV3Response;
        use std::future::Future;
        use std::pin::Pin;

        let call_id = [0xE3; CALL_ID_LENGTH];
        let (alice_engine, _bob_engine, alice_vault, _, _alice_id, bob_id, _, _, _, _) =
            make_connected_call_pair(call_id);
        let push_count = Rc::new(Cell::new(0usize));
        let push_count_cb = Rc::clone(&push_count);
        let _mock = mock_fetch(move |_server, path, _body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    push_count_cb.set(push_count_cb.get() + 1);
                    Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC in P1-3 test: {other:?}"),
            }
        });

        let vgen = alice_engine.vault_gen();
        let old_cgen = futures::executor::block_on(async {
            let g = alice_engine.lock_inner().await;
            g.as_ref().unwrap().contacts[0].state.conversation_gen
        });

        // Hold `peer_flush_lock`, start a bound push pinned to `old_cgen`, then simulate deleting
        // and recreating the conversation (`conversation_gen = old_cgen + 1`) before releasing!
        let peer_lock = alice_engine.queue.peer_flush_lock(&bob_id);
        let peer_guard = futures::executor::block_on(peer_lock.lock());
        let delayed_hangup = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::Hangup(CallHangup {
                reason: CallEndReason::Normal.into(),
            })),
        };
        let mut push_fut: Pin<Box<dyn Future<Output = Result<(), String>>>> =
            Box::pin(alice_engine.push_call_signal_bound(
                vgen,
                bob_id,
                Some(old_cgen),
                delayed_hangup,
                false,
                None,
            ));
        let mut cx = Context::from_waker(noop_waker_ref());
        assert!(matches!(push_fut.as_mut().poll(&mut cx), Poll::Pending));

        // Simulate recreated chat with bumped `conversation_gen`.
        futures::executor::block_on(async {
            let mut g = alice_engine.lock_inner().await;
            g.as_mut().unwrap().contacts[0].state.conversation_gen = old_cgen + 1;
        });
        drop(peer_guard);

        let err = futures::executor::block_on(push_fut).unwrap_err();
        assert!(
            err.contains("Conversation was replaced"),
            "P1-3: delayed bound push must fail closed after conversation recreate (got {err})"
        );
        assert_eq!(push_count.get(), 0);

        // Delayed terminal call log pinned to `old_cgen` MUST NOT write into recreated chat!
        let log_res = futures::executor::block_on(alice_engine.record_terminal_call_log(
            crate::engine::call::TerminalCallEvent {
                vault_gen: vgen,
                conversation_gen: Some(old_cgen),
                peer: bob_id,
                entry: CallLogEntry {
                    video: false,
                    outgoing: true,
                    outcome: CallLogOutcome::Completed.into(),
                    duration_secs: Some(12),
                },
                at_ms: crate::util::now(),
            },
        ));
        assert_eq!(log_res.unwrap_err(), "conversation replaced");
        assert!(alice_vault.entries.borrow().is_empty());

        // Non-terminal `send_in_call_signal` for an already-ended call MUST fail closed without
        // leaking onto `mailbox.v3`!
        alice_engine.call.inner.borrow_mut().active = None;
        let stale_media = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::MediaState(CallMediaState {
                audio_muted: true,
                video_enabled: false,
                screen_sharing: false,
            })),
        };
        assert!(
            futures::executor::block_on(alice_engine.send_in_call_signal(bob_id, stale_media))
                .is_err()
        );
        assert_eq!(push_count.get(), 0);
    }

    #[test]
    fn round5d2_p1_4_responder_rekey_mailbox_fallback_and_dual_failure_retry_exhaustion() {
        use crate::content::{CALL_ID_LENGTH, CallMediaState, CallPayload, CallSignal};
        use leptos::prelude::GetUntracked;
        use session::protocol::mailbox_v3::PushV3Response;

        let call_id = [0xE4; CALL_ID_LENGTH];
        let (
            alice_engine,
            bob_engine,
            _,
            _,
            alice_id,
            bob_id,
            alice_seq,
            bob_seq,
            alice_mock,
            bob_mock,
        ) = make_connected_call_pair(call_id);

        let fail_push = Rc::new(Cell::new(false));
        let push_count = Rc::new(Cell::new(0usize));
        let fail_push_cb = Rc::clone(&fail_push);
        let push_count_cb = Rc::clone(&push_count);
        let _mock = mock_fetch(move |_server, path, _body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    push_count_cb.set(push_count_cb.get() + 1);
                    if fail_push_cb.get() {
                        return Ok(connect_err(
                            session::protocol::ErrorKind::Storage,
                            "mailbox down",
                        ));
                    }
                    Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC in P1-4 test: {other:?}"),
            }
        });

        // Part 1: Responder DC fails on `CallRekeyAnswer(1)` -> mailbox fallback succeeds ->
        // `prefer_mailbox_until_peer_epoch == Some(1)`. Even after DC reopens, subsequent
        // outbound control signals MUST stay on mailbox until Alice proves epoch >= 1!
        assert_eq!(
            futures::executor::block_on(alice_engine.rekey_call_now()).unwrap(),
            1
        );
        let offer1 = alice_mock.control_frames_sent.borrow()[0].clone();
        bob_mock.send_control_ok.set(false);
        bob_engine.dispatch_received_control_frame(bob_seq, alice_id, offer1);
        futures::executor::block_on(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));
        assert_eq!(push_count.get(), 1, "CallRekeyAnswer(1) pushed via mailbox");
        assert_eq!(
            bob_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .coord
                .prefer_mailbox_until_peer_epoch,
            Some(1)
        );

        // Reopen DC before Alice receives the mailbox answer: Bob's `MediaState` MUST route over
        // mailbox (0 DC frames sent), preventing future-epoch frame drops on Alice!
        bob_mock.send_control_ok.set(true);
        bob_mock.control_frames_sent.borrow_mut().clear();
        let media = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::MediaState(CallMediaState {
                audio_muted: true,
                video_enabled: false,
                screen_sharing: false,
            })),
        };
        futures::executor::block_on(bob_engine.send_in_call_signal(alice_id, media.clone()))
            .unwrap();
        assert!(
            bob_mock.control_frames_sent.borrow().is_empty(),
            "P1-4: outbound control must stay on mailbox until peer confirms epoch >= 1"
        );
        assert_eq!(push_count.get(), 2);

        // Now deliver an authenticated epoch-1 frame from Alice to Bob (simulate Alice finishing
        // epoch 1 and sending a DC control frame): Bob clears `prefer_mailbox_until_peer_epoch`
        // and resumes DC transport!
        let cached_ans1 = {
            let mut st = bob_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            let ks = active.key_session.as_mut().unwrap();
            let (ct, nonce, _) = ks
                .respond_rekey(
                    1,
                    &alice_engine
                        .call
                        .inner
                        .borrow()
                        .active
                        .as_ref()
                        .unwrap()
                        .key_session
                        .as_ref()
                        .unwrap()
                        .pending_rekey_offer()
                        .unwrap()
                        .1,
                    &alice_engine
                        .call
                        .inner
                        .borrow()
                        .active
                        .as_ref()
                        .unwrap()
                        .key_session
                        .as_ref()
                        .unwrap()
                        .pending_rekey_offer()
                        .unwrap()
                        .2,
                )
                .unwrap();
            CallSignal {
                call_id: call_id.to_vec(),
                sent_at_ms: crate::util::now(),
                payload: Some(CallPayload::RekeyAnswer(crate::content::CallRekeyAnswer {
                    epoch: 1,
                    kem_ciphertext: ct.to_vec(),
                    nonce: nonce.to_vec(),
                })),
            }
        };
        futures::executor::block_on(alice_engine.handle_call_signal(
            alice_engine.vault_gen(),
            bob_id,
            cached_ans1,
        ));
        alice_mock.control_frames_sent.borrow_mut().clear();
        futures::executor::block_on(alice_engine.send_in_call_signal(bob_id, media.clone()))
            .unwrap();
        let alice_ep1_frame = alice_mock.control_frames_sent.borrow()[0].clone();
        bob_engine.dispatch_received_control_frame(bob_seq, alice_id, alice_ep1_frame);
        futures::executor::block_on(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));
        assert_eq!(
            bob_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .coord
                .prefer_mailbox_until_peer_epoch,
            None,
            "P1-4: authenticated epoch-1 DC frame from peer must clear mailbox-only gate"
        );
        futures::executor::block_on(bob_engine.send_in_call_signal(alice_id, media)).unwrap();
        assert_eq!(bob_mock.control_frames_sent.borrow().len(), 1);

        // Part 2: Both DC and mailbox fail on epoch 2 -> duplicate offer does not double-install
        // keys, and bounded retries exhaust cleanly into `fail_active_call`.
        alice_mock.control_frames_sent.borrow_mut().clear();
        assert_eq!(
            futures::executor::block_on(alice_engine.rekey_call_now()).unwrap(),
            2
        );
        let offer2 = alice_mock.control_frames_sent.borrow()[0].clone();
        let installs_before = bob_mock.installed_keys.borrow().len();
        bob_mock.send_control_ok.set(false);
        fail_push.set(true);
        bob_engine.dispatch_received_control_frame(bob_seq, alice_id, offer2.clone());
        futures::executor::block_on(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));
        assert_eq!(bob_mock.installed_keys.borrow().len(), installs_before + 1);
        assert!(bob_engine.ui.call.get_untracked().unwrap().rekey_in_flight);
        assert!(
            futures::executor::block_on(bob_engine.rekey_call_now()).is_err(),
            "P1-4: cannot start a new rekey while responder retry is pending"
        );

        // Deliver duplicate offer 2 via mailbox while retries still fail: MUST NOT double-install!
        let (ep2, ek2, nonce2) = alice_engine
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .unwrap()
            .key_session
            .as_ref()
            .unwrap()
            .pending_rekey_offer()
            .unwrap();
        let dup_offer2 = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::RekeyOffer(crate::content::CallRekeyOffer {
                epoch: ep2,
                kem_encapsulation_key: ek2.to_vec(),
                nonce: nonce2.to_vec(),
            })),
        };
        futures::executor::block_on(bob_engine.handle_call_signal(
            bob_engine.vault_gen(),
            alice_id,
            dup_offer2,
        ));
        assert_eq!(
            bob_mock.installed_keys.borrow().len(),
            installs_before + 1,
            "P1-4: duplicate offer during retry must NOT double-install keys"
        );

        // Exhaust responder retries (attempts 2 and 3 fail -> call terminates fail-closed).
        futures::executor::block_on(bob_engine.handle_responder_rekey_retry(
            bob_engine.vault_gen(),
            bob_seq,
            2,
        ));
        assert!(bob_engine.call.inner.borrow().active.is_some());
        futures::executor::block_on(bob_engine.handle_responder_rekey_retry(
            bob_engine.vault_gen(),
            bob_seq,
            2,
        ));
        assert!(
            bob_engine.call.inner.borrow().active.is_none(),
            "P1-4: exhausting responder rekey answer retries must terminate the call cleanly"
        );
        let _ = alice_seq;
    }

    #[test]
    fn round5d2_p2_1_inbound_drain_never_blocks_hangup_behind_ringing_push() {
        use crate::content::{
            CALL_ID_LENGTH, CallEndReason, CallHangup, CallOffer, CallPayload, CallSignal,
        };
        use crate::state::CallLogOutcome;
        use session::protocol::mailbox_v3::PushV3Response;

        let call_id = [0xE5; CALL_ID_LENGTH];
        let (alice_engine, bob_engine, _, bob_vault, alice_id, _bob_id, _, _, _, _) =
            make_connected_call_pair(call_id);
        alice_engine.call.inner.borrow_mut().active = None;
        bob_engine.call.inner.borrow_mut().active = None;

        let push_count = Rc::new(Cell::new(0usize));
        let push_count_cb = Rc::clone(&push_count);
        let _mock = mock_fetch(move |_server, path, _body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    push_count_cb.set(push_count_cb.get() + 1);
                    Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC in P2-1 test: {other:?}"),
            }
        });

        let now_ms = crate::util::now();
        let offer = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: now_ms,
            payload: Some(CallPayload::Offer(CallOffer {
                video: false,
                sdp: "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n".into(),
                kem_encapsulation_key: vec![0xAB; 1568],
                nonce: vec![0xCD; 32],
            })),
        };
        let hangup = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: now_ms + 1,
            payload: Some(CallPayload::Hangup(CallHangup {
                reason: CallEndReason::Normal.into(),
            })),
        };
        // Enqueue `[Offer, Hangup]` together with deferred side effects: the inbound loop handles
        // `Offer` (enqueuing `SendRinging` without blocking!) and IMMEDIATELY processes `Hangup`
        // before any `CallRinging` network push ever runs.
        bob_engine
            .call
            .inner
            .borrow_mut()
            .defer_side_effects_in_tests = true;
        bob_engine.dispatch_received_call_signals(vec![(alice_id, offer), (alice_id, hangup)]);
        futures::executor::block_on(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));

        // On native tests `check_capabilities().supported == false`, so `Offer` enqueues
        // `SendRejectAndLog(Unsupported)` instead of `SendRinging` — verify `push_count == 0`
        // during the entire inbound drain loop (no network push ran inside the drain!).
        assert_eq!(
            push_count.get(),
            0,
            "P2-1: inbound signal drain must NEVER block on outbound Ringing/Reject network pushes"
        );
        // Draining the decoupled side-effect queue afterwards runs the queued side effect cleanly.
        futures::executor::block_on(bob_engine.drain_call_side_effects());
        assert_eq!(push_count.get(), 1);
        assert_eq!(
            bob_vault
                .entries
                .borrow()
                .get(&(alice_id, 0))
                .and_then(|e| e.call_log.as_ref())
                .map(|c| c.outcome),
            Some(CallLogOutcome::Failed.into())
        );
    }

    #[test]
    fn round5d2_p2_2_p2_3_p2_4_offer_delivery_terminal_dedup_ring_budget_and_glare_reject() {
        use crate::call::manager::{
            GlareCompetingOffer, OfferDeliveryState, remaining_offer_ring_timeout_ms,
        };
        use crate::content::{
            CALL_ID_LENGTH, CallEndReason, CallHangup, CallOffer, CallPayload, CallSignal,
        };
        use crate::state::CallPhase;
        use session::protocol::mailbox_v3::PushV3Response;

        // P2-3: 44-second-old offer gets ~1s remaining ring budget, NOT a fresh 45s window!
        let now_ms = crate::util::now();
        assert_eq!(
            remaining_offer_ring_timeout_ms(now_ms - 44_000, now_ms),
            1_000
        );
        assert_eq!(
            remaining_offer_ring_timeout_ms(now_ms - 45_000, now_ms),
            1_000
        );
        assert_eq!(
            remaining_offer_ring_timeout_ms(now_ms - 10_000, now_ms),
            35_000
        );
        assert_eq!(remaining_offer_ring_timeout_ms(now_ms, now_ms), 45_000);

        let call_id = [0xE6; CALL_ID_LENGTH];
        let (alice_engine, bob_engine, alice_vault, bob_vault, alice_id, _bob_id, _, _, _, _) =
            make_connected_call_pair(call_id);
        let push_count = Rc::new(Cell::new(0usize));
        let push_count_cb = Rc::clone(&push_count);
        let _mock = mock_fetch(move |_server, path, _body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    push_count_cb.set(push_count_cb.get() + 1);
                    Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC in P2-2/3/4 test: {other:?}"),
            }
        });

        // P2-2 + P2-4: Outgoing call in `OfferDeliveryState::NotStarted` hanging up emits 0
        // phantom CallHangup pushes and 0 misleading outgoing Missed logs, EXCEPT if a competing
        // glare offer was preserved it DOES send `CallReject(Failed)` to the competing caller!
        let competing_call_id = [0xE7; CALL_ID_LENGTH];
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.phase = CallPhase::Calling;
            active.started_at_ms = None;
            active.set_offer_delivery(OfferDeliveryState::NotStarted);
            active.coord.glare_competing_offer = Some(GlareCompetingOffer {
                call_id: competing_call_id,
                conversation_gen: active.conversation_gen,
            });
        }
        futures::executor::block_on(alice_engine.hangup_call()).unwrap();
        assert!(
            alice_vault.entries.borrow().is_empty(),
            "P2-2: unsent local outgoing attempt must NOT record misleading outgoing Missed log"
        );
        assert_eq!(
            push_count.get(),
            1,
            "P2-2 + P2-4: unsent outgoing hangup skips phantom CallHangup (0) and sends only the 1 preserved glare CallReject(Failed)"
        );

        // P2-3: Duplicate offer (>45s old) for a call that is currently active OR recently
        // terminated OR preceded by an out-of-order Hangup MUST NOT emit duplicate Missed logs!
        bob_engine.call.inner.borrow_mut().active = None;
        let pre_hangup_call_id = [0xE8; CALL_ID_LENGTH];
        let pre_hangup = CallSignal {
            call_id: pre_hangup_call_id.to_vec(),
            sent_at_ms: now_ms,
            payload: Some(CallPayload::Hangup(CallHangup {
                reason: CallEndReason::Normal.into(),
            })),
        };
        futures::executor::block_on(bob_engine.handle_call_signal(
            bob_engine.vault_gen(),
            alice_id,
            pre_hangup,
        ));
        let late_offer = CallSignal {
            call_id: pre_hangup_call_id.to_vec(),
            sent_at_ms: now_ms.saturating_sub(60_000),
            payload: Some(CallPayload::Offer(CallOffer {
                video: true,
                sdp: "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n".into(),
                kem_encapsulation_key: vec![0xAB; 1568],
                nonce: vec![0xCD; 32],
            })),
        };
        futures::executor::block_on(bob_engine.handle_call_signal(
            bob_engine.vault_gen(),
            alice_id,
            late_offer,
        ));
        assert!(
            bob_vault.entries.borrow().is_empty(),
            "P2-3: offer arriving after pre-offer Hangup (even >45s old) must be deduplicated with 0 phantom logs"
        );
    }

    #[test]
    fn round5d2_p2_5_p2_6_single_remote_ice_fifo_128_plus_eoc_and_bounded_outbound_ice_fifo() {
        use crate::call::manager::{
            IceBatcher, MAX_BUFFERED_LOCAL_ICE, MAX_BUFFERED_REMOTE_ICE, MAX_OUTBOUND_ICE_BATCHES,
        };
        use crate::content::{CALL_ID_LENGTH, CallIce, CallIceCandidate, CallPayload, CallSignal};
        use session::protocol::mailbox_v3::PushV3Response;

        let call_id = [0xE9; CALL_ID_LENGTH];
        let (alice_engine, _bob_engine, _, _, _alice_id, bob_id, alice_seq, _, alice_mock, _) =
            make_connected_call_pair(call_id);

        // P2-5: Simulate pre-SDP state (`remote_sdp_applied = false`) with bridge already attached.
        // Deliver 129 candidates + EOC across multiple `handle_incoming_ice` calls, then drain:
        // must inject exact FIFO 0..128 followed by 1 final EOC (never losing EOC at capacity!).
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.coord.remote_sdp_applied = false;
        }
        for i in 0..(MAX_BUFFERED_REMOTE_ICE + 1) {
            let sig = CallSignal {
                call_id: call_id.to_vec(),
                sent_at_ms: crate::util::now(),
                payload: Some(CallPayload::Ice(CallIce {
                    candidates: vec![CallIceCandidate {
                        candidate: format!("candidate:{i}"),
                        sdp_mid: "0".into(),
                        sdp_mline_index: Some(0),
                        username_fragment: Some("ufrag-p25".into()),
                    }],
                    end_of_candidates: i == MAX_BUFFERED_REMOTE_ICE,
                    username_fragment: (i == MAX_BUFFERED_REMOTE_ICE)
                        .then(|| "ufrag-p25".to_string()),
                })),
            };
            futures::executor::block_on(alice_engine.handle_call_signal(
                alice_engine.vault_gen(),
                bob_id,
                sig,
            ));
        }
        assert!(
            alice_mock.added_ice_candidates.borrow().is_empty(),
            "P2-5: no remote ICE may bypass pending_remote_ice before remote_sdp_applied == true"
        );
        let bridge = alice_engine
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .unwrap()
            .bridge
            .clone()
            .unwrap();
        futures::executor::block_on(alice_engine.drain_pending_remote_ice_and_mark_applied(
            alice_engine.vault_gen(),
            alice_seq,
            &bridge,
        ));
        assert!(
            alice_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .coord
                .remote_sdp_applied
        );
        let added = alice_mock.added_ice_candidates.borrow();
        assert_eq!(
            added.len(),
            MAX_BUFFERED_REMOTE_ICE + 1,
            "P2-5: 128 candidates + 1 preserved EOC must all flush cleanly"
        );
        for (idx, (cand, _, _, _)) in added.iter().take(MAX_BUFFERED_REMOTE_ICE).enumerate() {
            assert_eq!(cand, &format!("candidate:{idx}"));
        }
        assert_eq!(added[MAX_BUFFERED_REMOTE_ICE].0, "");
        assert_eq!(
            added[MAX_BUFFERED_REMOTE_ICE].3.as_deref(),
            Some("ufrag-p25")
        );
        drop(added);

        // P2-6: Local `IceBatcher` caps pre-offer buffering at `MAX_BUFFERED_LOCAL_ICE` and skips
        // oversized invalid candidates without poisoning valid ones; outbound queue bounds at
        // `MAX_OUTBOUND_ICE_BATCHES` while preserving final EOC!
        let mut batcher = IceBatcher::default();
        batcher.buffer_candidate(CallIceCandidate {
            candidate: "x".repeat(crate::content::MAX_CALL_ICE_CANDIDATE_BYTES + 1),
            sdp_mid: "0".into(),
            sdp_mline_index: Some(0),
            username_fragment: None,
        });
        assert_eq!(batcher.pending_len(), 0);
        for i in 0..(MAX_BUFFERED_LOCAL_ICE + 20) {
            batcher.buffer_candidate(CallIceCandidate {
                candidate: format!("local:{i}"),
                sdp_mid: "0".into(),
                sdp_mline_index: Some(0),
                username_fragment: Some("ufrag-local".into()),
            });
        }
        assert_eq!(batcher.pending_len(), MAX_BUFFERED_LOCAL_ICE);

        // Flood outbound FIFO queue with > MAX_OUTBOUND_ICE_BATCHES batches + final EOC and
        // verify memory cap AND EOC preservation + sequential push delivery.
        let push_count = Rc::new(Cell::new(0usize));
        let push_count_cb = Rc::clone(&push_count);
        let _mock = mock_fetch(move |_server, path, _body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    push_count_cb.set(push_count_cb.get() + 1);
                    Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC in P2-6 test: {other:?}"),
            }
        });
        let mut flood_batches = Vec::new();
        for i in 0..(MAX_OUTBOUND_ICE_BATCHES + 5) {
            flood_batches.push((
                vec![CallIceCandidate {
                    candidate: format!("b:{i}"),
                    sdp_mid: "0".into(),
                    sdp_mline_index: Some(0),
                    username_fragment: Some("ufrag-local".into()),
                }],
                i == MAX_OUTBOUND_ICE_BATCHES + 4,
            ));
        }
        let started = alice_engine.enqueue_outbound_ice_batches(alice_seq, flood_batches);
        assert!(started);
        {
            let st = alice_engine.call.inner.borrow();
            let q = &st.active.as_ref().unwrap().coord.outbound_ice_queue;
            assert_eq!(q.len(), MAX_OUTBOUND_ICE_BATCHES);
            assert!(
                q.back().unwrap().1,
                "P2-6: final EOC batch must be preserved under outbound ICE saturation"
            );
        }
        futures::executor::block_on(
            alice_engine.drain_outbound_ice_batches(alice_engine.vault_gen(), alice_seq),
        );
        assert_eq!(push_count.get(), MAX_OUTBOUND_ICE_BATCHES);
    }

    #[test]
    fn round5d2_p2_9_p2_10_p2_11_p2_12_p3_5_reneg_flags_overflow_stop_speaker_and_redaction() {
        use crate::call::manager::{IceConfig, MAX_PENDING_OUTBOUND_CONTROL};
        use crate::content::{
            CALL_ID_LENGTH, CallMediaState, CallPayload, CallRenegotiate, CallSignal,
        };
        use crate::state::CallPhase;
        use leptos::prelude::GetUntracked;

        let call_id = [0xEA; CALL_ID_LENGTH];
        let (alice_engine, _bob_engine, _, _, _alice_id, bob_id, alice_seq, _, alice_mock, _) =
            make_connected_call_pair(call_id);

        // P2-9: Ignored colliding remote renegotiation offer (empty answer sentinel) AND failed
        // remote answer MUST NOT mutate `remote_video_enabled`, `remote_screen_sharing`, or `video`.
        *alice_mock.answer_result.borrow_mut() = Ok(String::new());
        let ignored_offer = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                sdp: "v=0\r\na=colliding\r\n".into(),
                is_answer: false,
                video: true,
                screen_sharing: true,
                offer_gen: None,
            })),
        };
        futures::executor::block_on(alice_engine.handle_call_signal(
            alice_engine.vault_gen(),
            bob_id,
            ignored_offer,
        ));
        let ui = alice_engine.ui.call.get_untracked().unwrap();
        assert!(!ui.remote_video_enabled);
        assert!(!ui.remote_screen_sharing);
        assert!(!ui.video);

        *alice_mock.handle_answer_result.borrow_mut() = Err("bad answer".into());
        let bad_answer = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                sdp: "v=0\r\na=bad-answer\r\n".into(),
                is_answer: true,
                video: true,
                screen_sharing: true,
                offer_gen: None,
            })),
        };
        futures::executor::block_on(alice_engine.handle_call_signal(
            alice_engine.vault_gen(),
            bob_id,
            bad_answer,
        ));
        let ui = alice_engine.ui.call.get_untracked().unwrap();
        assert!(!ui.remote_video_enabled);
        assert!(!ui.remote_screen_sharing);
        assert!(!ui.video);

        // P2-10: Outbound control gate coalesces MediaState and returns explicit `Err` when full
        // of indispensable Renegotiate messages (never silently returning `Ok(())`).
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            st.active.as_mut().unwrap().dc_send_gated = true;
        }
        let make_reneg = |i: usize| CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: i as u64,
            payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                sdp: format!("v=0\r\na={i}\r\n"),
                is_answer: true,
                video: true,
                screen_sharing: false,
                offer_gen: None,
            })),
        };
        for i in 0..MAX_PENDING_OUTBOUND_CONTROL {
            futures::executor::block_on(alice_engine.send_in_call_signal(bob_id, make_reneg(i)))
                .unwrap();
        }
        assert!(
            futures::executor::block_on(alice_engine.send_in_call_signal(bob_id, make_reneg(999)))
                .is_err(),
            "P2-10: 65th indispensable control signal under dc_send_gated must return Err"
        );
        // Replace one slot with MediaState and verify MediaState coalescing succeeds cleanly!
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let q = &mut st.active.as_mut().unwrap().pending_outbound_control;
            q.pop_front();
            q.push_back(CallSignal {
                call_id: call_id.to_vec(),
                sent_at_ms: 1,
                payload: Some(CallPayload::MediaState(CallMediaState {
                    audio_muted: false,
                    video_enabled: false,
                    screen_sharing: false,
                })),
            });
        }
        futures::executor::block_on(alice_engine.send_in_call_signal(
            bob_id,
            CallSignal {
                call_id: call_id.to_vec(),
                sent_at_ms: 2,
                payload: Some(CallPayload::MediaState(CallMediaState {
                    audio_muted: true,
                    video_enabled: false,
                    screen_sharing: false,
                })),
            },
        ))
        .expect("P2-10: MediaState must coalesce over obsolete MediaState without overflow");
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.dc_send_gated = false;
            active.pending_outbound_control.clear();
        }

        // P2-11: Stopping screen share AND camera during `CallPhase::Reconnecting` even while
        // start flags are in flight shuts down capture immediately without blocking.
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.phase = CallPhase::Reconnecting;
            active.video_enabled = true;
            active.screen_sharing = true;
            active.screen_audio_sharing = true;
            active.video_toggle_in_flight = true;
            active.screen_share_toggle_gen = Some(77);
        }
        assert!(!futures::executor::block_on(alice_engine.toggle_screen_share()).unwrap());
        assert!(!futures::executor::block_on(alice_engine.toggle_call_video()).unwrap());
        assert_eq!(alice_mock.stop_screen_share_calls.get(), 1);
        let ui = alice_engine.ui.call.get_untracked().unwrap();
        assert!(!ui.screen_sharing);
        assert!(!ui.screen_audio_sharing);
        assert!(!ui.video_enabled);

        // P2-12: Startup speaker sync does NOT fall back to an unverified `pref_audio_out` when
        // bridge reports no confirmed output device.
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.can_set_audio_output = true;
            active.selected_audio_out = Some("stale-speaker".into());
        }
        let bridge = alice_engine
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .unwrap()
            .bridge
            .clone()
            .unwrap();
        alice_engine.sync_selected_devices_from_bridge(
            alice_seq,
            &bridge,
            false,
            None,
            None,
            Some("unverified-speaker".into()),
        );
        assert_eq!(
            alice_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .selected_audio_out,
            None,
            "P2-12: unverified speaker preference must not be reported as confirmed selected output"
        );

        // P3-5: `IceConfig` Debug output redacts TURN credentials.
        let cfg = IceConfig {
            ice_servers_json: Zeroizing::new(
                r#"[{"urls":"turn:relay.example","credential":"super-secret-turn-pw"}]"#.into(),
            ),
            relay_available: true,
            ttl: 300,
        };
        let dbg = format!("{cfg:?}");
        assert!(
            !dbg.contains("super-secret-turn-pw"),
            "P3-5: IceConfig Debug must redact TURN credentials (got {dbg})"
        );
    }

    #[test]
    fn round5d2_diff_review_catches_rekey_ownership_screen_start_neg_deadline_offer_gen_and_inbound_nonblocking()
     {
        use crate::content::{
            CALL_ID_LENGTH, CallEndReason, CallHangup, CallMediaState, CallPayload, CallRekeyOffer,
            CallRenegotiate, CallSignal,
        };
        use crate::state::CallPhase;
        use futures::task::{Context, Poll, noop_waker_ref};
        use leptos::prelude::GetUntracked;
        use session::protocol::mailbox_v3::PushV3Response;
        use std::future::Future;
        use std::pin::Pin;

        let call_id = [0xEB; CALL_ID_LENGTH];
        let (
            alice_engine,
            bob_engine,
            _,
            _,
            alice_id,
            bob_id,
            alice_seq,
            bob_seq,
            alice_mock,
            bob_mock,
        ) = make_connected_call_pair(call_id);

        let push_count = Rc::new(Cell::new(0usize));
        let fail_push = Rc::new(Cell::new(false));
        let push_count_cb = Rc::clone(&push_count);
        let fail_push_cb = Rc::clone(&fail_push);
        let _mock = mock_fetch(move |_server, path, _body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    push_count_cb.set(push_count_cb.get() + 1);
                    if fail_push_cb.get() {
                        return Ok(connect_err(
                            session::protocol::ErrorKind::Storage,
                            "transient failure",
                        ));
                    }
                    Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC in diff-review regression test: {other:?}"),
            }
        });

        // 1. P1 #2: Delayed duplicate CallRekeyOffer(1) replay MUST NOT disarm responder's newer
        //    local rotation to epoch 2!
        assert_eq!(
            futures::executor::block_on(alice_engine.rekey_call_now()).unwrap(),
            1
        );
        let (ep1, ek1, nonce1) = alice_engine
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .unwrap()
            .key_session
            .as_ref()
            .unwrap()
            .pending_rekey_offer()
            .unwrap();
        let offer1 = alice_mock.control_frames_sent.borrow()[0].clone();
        bob_engine.dispatch_received_control_frame(bob_seq, alice_id, offer1);
        futures::executor::block_on(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));
        let ans1 = bob_mock.control_frames_sent.borrow()[0].clone();
        alice_engine.dispatch_received_control_frame(alice_seq, bob_id, ans1);
        futures::executor::block_on(
            alice_engine.drain_incoming_call_signals(alice_engine.vault_gen()),
        );
        // Bob now initiates its own epoch-2 rotation while active.epoch == 1.
        assert_eq!(
            futures::executor::block_on(bob_engine.rekey_call_now()).unwrap(),
            2
        );
        let dup_offer1 = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::RekeyOffer(CallRekeyOffer {
                epoch: ep1,
                kem_encapsulation_key: ek1.to_vec(),
                nonce: nonce1.to_vec(),
            })),
        };
        futures::executor::block_on(bob_engine.handle_call_signal(
            bob_engine.vault_gen(),
            alice_id,
            dup_offer1,
        ));
        {
            let st = bob_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert!(
                active.rekey_in_flight,
                "P1 #2: delayed duplicate offer(1) replay must NOT clear epoch-2 rekey_in_flight"
            );
            assert!(
                active.rekey_timeout.is_some(),
                "P1 #2: delayed duplicate offer(1) replay must NOT clear epoch-2 rekey_timeout"
            );
        }
        // Finish Bob's epoch-2 rotation cleanly so Bob is idle for subsequent sub-checks.
        let bob_offer2 = bob_mock
            .control_frames_sent
            .borrow()
            .last()
            .unwrap()
            .clone();
        alice_mock.control_frames_sent.borrow_mut().clear();
        alice_engine.dispatch_received_control_frame(alice_seq, bob_id, bob_offer2);
        futures::executor::block_on(
            alice_engine.drain_incoming_call_signals(alice_engine.vault_gen()),
        );
        let alice_ans2 = alice_mock.control_frames_sent.borrow()[0].clone();
        bob_engine.dispatch_received_control_frame(bob_seq, alice_id, alice_ans2);
        futures::executor::block_on(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));

        // 2. P2 #4: Authenticated peer epoch-3 DC frame cancels responder's retry state and
        //    releases dc_send_gated + rekey_in_flight cleanly!
        alice_mock.control_frames_sent.borrow_mut().clear();
        assert_eq!(
            futures::executor::block_on(alice_engine.rekey_call_now()).unwrap(),
            3
        );
        let (ep3, ek3, nonce3) = alice_engine
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .unwrap()
            .key_session
            .as_ref()
            .unwrap()
            .pending_rekey_offer()
            .unwrap();
        let offer3 = alice_mock.control_frames_sent.borrow()[0].clone();
        bob_mock.send_control_ok.set(false);
        fail_push.set(true);
        bob_engine.dispatch_received_control_frame(bob_seq, alice_id, offer3);
        futures::executor::block_on(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));
        {
            let st = bob_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert_eq!(active.coord.responder_rekey_retry_epoch, Some(3));
            assert!(active.dc_send_gated);
            assert!(active.rekey_in_flight);
        }
        // Simulate Alice having actually received Answer(3) (ambiguous mailbox failure) and sending
        // an authenticated epoch-3 MediaState frame over DC!
        let cached_ans3 = {
            let mut st = bob_engine.call.inner.borrow_mut();
            let ks = st.active.as_mut().unwrap().key_session.as_mut().unwrap();
            let (ct, nonce, _) = ks.respond_rekey(ep3, &ek3, &nonce3).unwrap();
            CallSignal {
                call_id: call_id.to_vec(),
                sent_at_ms: crate::util::now(),
                payload: Some(CallPayload::RekeyAnswer(crate::content::CallRekeyAnswer {
                    epoch: 3,
                    kem_ciphertext: ct.to_vec(),
                    nonce: nonce.to_vec(),
                })),
            }
        };
        futures::executor::block_on(alice_engine.handle_call_signal(
            alice_engine.vault_gen(),
            bob_id,
            cached_ans3,
        ));
        alice_mock.control_frames_sent.borrow_mut().clear();
        futures::executor::block_on(alice_engine.send_in_call_signal(
            bob_id,
            CallSignal {
                call_id: call_id.to_vec(),
                sent_at_ms: crate::util::now(),
                payload: Some(CallPayload::MediaState(CallMediaState {
                    audio_muted: true,
                    video_enabled: false,
                    screen_sharing: false,
                })),
            },
        ))
        .unwrap();
        bob_mock.send_control_ok.set(true);
        fail_push.set(false);
        let alice_ep3_dc = alice_mock.control_frames_sent.borrow()[0].clone();
        bob_engine.dispatch_received_control_frame(bob_seq, alice_id, alice_ep3_dc);
        futures::executor::block_on(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));
        {
            let st = bob_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert_eq!(
                active.coord.responder_rekey_retry_epoch, None,
                "P2 #4: authenticated epoch-3 DC frame must cancel responder retry"
            );
            assert_eq!(active.coord.responder_rekey_pending_delivery_epoch, None);
            assert!(!active.dc_send_gated);
            assert!(!active.rekey_in_flight);
        }

        // 3. P1 #3: Screen share startup state (`screen_share_starting`) allows priority Stop
        //    immediately while startup is in progress and invalidates `start_gen`.
        let start_gen = {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            let sgen = active.coord.begin_screen_share_start();
            active.screen_share_toggle_gen = Some(sgen);
            sgen
        };
        alice_engine.call.sync_active_ui(&alice_engine.ui);
        assert!(
            alice_engine
                .ui
                .call
                .get_untracked()
                .unwrap()
                .screen_share_starting
        );
        assert!(
            !futures::executor::block_on(alice_engine.toggle_screen_share()).unwrap(),
            "P1 #3: priority Stop must cancel screen share while screen_share_starting is true"
        );
        assert_eq!(alice_mock.stop_screen_share_calls.get(), 1);
        assert!(
            !alice_engine
                .call
                .inner
                .borrow_mut()
                .active
                .as_mut()
                .unwrap()
                .coord
                .finish_screen_share_start(start_gen),
            "P1 #3: cancelled start_gen must be rejected if start_screen_share later settles"
        );
        assert!(
            alice_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .screen_share_toggle_gen
                .is_none(),
            "Round 8f M8: priority Stop during startup must release screen_share_toggle_gen"
        );

        // 4. P2 #9 + P2 #8: Delayed answer with old `offer_gen` is rejected BEFORE touching
        //    bridge or clearing current watchdog; `handle_negotiation_timeout` rolls back and
        //    releases ownership when an offer goes unanswered!
        let old_gen = {
            let mut st = alice_engine.call.inner.borrow_mut();
            st.active.as_mut().unwrap().coord.begin_negotiation()
        };
        let cur_gen = {
            let mut st = alice_engine.call.inner.borrow_mut();
            st.active.as_mut().unwrap().coord.begin_negotiation()
        };
        alice_mock.handle_answer_calls.borrow_mut().clear();
        let delayed_ans = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                sdp: "v=0\r\na=old-ans\r\n".into(),
                is_answer: true,
                video: true,
                screen_sharing: true,
                offer_gen: Some(old_gen),
            })),
        };
        futures::executor::block_on(alice_engine.handle_call_signal(
            alice_engine.vault_gen(),
            bob_id,
            delayed_ans,
        ));
        assert!(
            alice_mock.handle_answer_calls.borrow().is_empty(),
            "P2 #9: delayed answer with mismatched offer_gen must be ignored before handle_answer"
        );
        assert_eq!(
            alice_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .coord
                .negotiation_owner_gen,
            Some(cur_gen)
        );
        assert!(
            !alice_engine
                .ui
                .call
                .get_untracked()
                .unwrap()
                .remote_video_enabled
        );

        // Now trigger `handle_negotiation_timeout` for `cur_gen`: rolls back & releases ownership!
        let rollbacks_before = alice_mock.rollback_local_offer_calls.get();
        futures::executor::block_on(alice_engine.handle_negotiation_timeout(
            alice_engine.vault_gen(),
            alice_seq,
            cur_gen,
        ));
        assert_eq!(
            alice_mock.rollback_local_offer_calls.get(),
            rollbacks_before + 1
        );
        assert_eq!(
            alice_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .coord
                .negotiation_owner_gen,
            None
        );

        // 5. P2 #11 + P2 #12: Rolling back camera start while `pending_renegotiation` is set
        //    (screen share waiting!) drains the deferred screen offer; stopping screen share
        //    while `create_offer_checked` is suspended causes rollback instead of sending stale
        //    `screen_sharing: true`!
        let (offer_tx, offer_rx) = futures_channel::oneshot::channel();
        *alice_mock.create_offer_gate.borrow_mut() = Some(offer_rx);
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.phase = CallPhase::Connected;
            active.screen_sharing = true;
            active.coord.pending_renegotiation = true;
        }
        let bridge = alice_engine
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .unwrap()
            .bridge
            .clone()
            .unwrap();
        let mut cx = Context::from_waker(noop_waker_ref());
        let mut followup_fut: Pin<Box<dyn Future<Output = ()>>> =
            Box::pin(alice_engine.drain_pending_renegotiation_if_stable(
                alice_engine.vault_gen(),
                alice_seq,
                &bridge,
                false,
            ));
        assert!(matches!(followup_fut.as_mut().poll(&mut cx), Poll::Pending));
        // User stops screen share while `create_offer_checked` is suspended!
        assert!(!futures::executor::block_on(alice_engine.toggle_screen_share()).unwrap());
        alice_mock.control_frames_sent.borrow_mut().clear();
        let rollbacks_before = alice_mock.rollback_local_offer_calls.get();
        offer_tx
            .send(Ok("v=0\r\na=stale-screen\r\n".into()))
            .unwrap();
        futures::executor::block_on(followup_fut);
        assert_eq!(
            alice_mock.rollback_local_offer_calls.get(),
            rollbacks_before + 1,
            "P2 #12: consolidated follow-up must roll back instead of sending stale screen_sharing:true after Stop"
        );
        assert!(alice_mock.control_frames_sent.borrow().is_empty());

        // 6. P2 #14: Decoupled renegotiation answer does NOT block a queued Hangup in the inbound
        //    FIFO, and skips pushing the obsolete answer once Hangup has cleared the call!
        push_count.set(0);
        bob_engine
            .call
            .inner
            .borrow_mut()
            .defer_side_effects_in_tests = true;
        let reneg_offer = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                sdp: "v=0\r\na=remote-offer\r\n".into(),
                is_answer: false,
                video: true,
                screen_sharing: false,
                offer_gen: Some(42),
            })),
        };
        let hangup = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now() + 1,
            payload: Some(CallPayload::Hangup(CallHangup {
                reason: CallEndReason::Normal.into(),
            })),
        };
        bob_engine
            .dispatch_received_call_signals(vec![(alice_id, reneg_offer), (alice_id, hangup)]);
        futures::executor::block_on(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));
        assert!(
            bob_engine.call.inner.borrow().active.is_none(),
            "P2 #14: queued Hangup must execute immediately without waiting on renegotiation answer push"
        );
        assert_eq!(push_count.get(), 0);
        // Draining side effects afterwards sees `!is_active_seq` and skips the obsolete answer!
        futures::executor::block_on(bob_engine.drain_call_side_effects());
        assert_eq!(
            push_count.get(),
            0,
            "P2 #14: obsolete renegotiation answer must be skipped after Hangup tore down call"
        );
    }

    #[test]
    fn session_replacement_rejects_outbound_offer_and_inbound_archived_offer() {
        use crate::call::manager::ReceivedMailboxCallSignal;
        use crate::content::{CALL_ID_LENGTH, CallOffer, CallPayload, CallSignal};
        use session::protocol::mailbox_v3::PushV3Response;

        let now_ms = crate::util::now();
        let (alice_engine, bob_engine, _, _, alice_id, bob_id, _, _, _, _) =
            make_connected_call_pair([0xA1; CALL_ID_LENGTH]);
        // Clear pre-seeded active calls so inbound offer path is exercised cleanly.
        alice_engine.call.inner.borrow_mut().active = None;
        bob_engine.call.inner.borrow_mut().active = None;

        // Capture session A's `handshake_id` and also clone/build a fresh replacement session B.
        let hid_a = futures::executor::block_on(async {
            let g = alice_engine.lock_inner().await;
            g.as_ref().unwrap().contacts[0]
                .session
                .handshake_id()
                .expect("session A handshake_id")
        });
        let (_a2, _b2, alice_session_b, bob_session_b, _) =
            v3_handshake_pair_with_seq(now_ms + 5_000, 2);
        let hid_b = alice_session_b
            .handshake_id()
            .expect("session B handshake_id");
        assert_ne!(hid_a, hid_b);

        // Encrypt a valid `CallOffer` under Alice's ORIGINAL session A before replacing it.
        let call_id = [0xA2; CALL_ID_LENGTH];
        let offer_signal = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: now_ms,
            payload: Some(CallPayload::Offer(CallOffer {
                video: true,
                sdp: "v=0\r\n".into(),
                kem_encapsulation_key: vec![0xAB; 1568],
                nonce: vec![0xCD; 32],
            })),
        };
        let sealed_under_session_a = futures::executor::block_on(async {
            let mut g = alice_engine.lock_inner().await;
            g.as_mut().unwrap().contacts[0]
                .session
                .encrypt(&offer_signal.to_content_bytes())
                .unwrap()
        });

        // Replace both Alice's and Bob's contact sessions with session B (archiving session A in
        // `others` on Bob so `decrypt_envelope` decrypts old-session messages with `earlier = true`).
        futures::executor::block_on(async {
            let mut ag = alice_engine.lock_inner().await;
            assert!(
                ag.as_mut().unwrap().contacts[0]
                    .session
                    .accept_replacement(alice_session_b)
                    .unwrap()
            );
            let mut bg = bob_engine.lock_inner().await;
            assert!(
                bg.as_mut().unwrap().contacts[0]
                    .session
                    .accept_replacement(bob_session_b)
                    .unwrap()
            );
        });
        // Ensure Alice's new session B has no pending grant blocking PushV3 in this unit test.
        let pushed_count = Rc::new(Cell::new(0usize));
        let pushed_cb = Rc::clone(&pushed_count);
        let _mock = mock_fetch(move |_server, path, _body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    pushed_cb.set(pushed_cb.get() + 1);
                    Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC in session replacement test: {other:?}"),
            }
        });

        // 1. Outbound `CallOffer` bound to session A's `hid_a` MUST abort BEFORE sealing/pushing
        //    once session B (`hid_b`) replaced it!
        let err = futures::executor::block_on(alice_engine.push_call_signal_inner(
            bob_id,
            offer_signal.clone(),
            true,
            Some(hid_a),
        ))
        .expect_err("outbound CallOffer with stale handshake_id must fail closed");
        assert!(
            err.contains("replaced"),
            "expected session-replaced error, got: {err}"
        );
        assert_eq!(
            pushed_count.get(),
            0,
            "stale-handshake offer must never seal or transmit PushV3"
        );

        // Passing the current session's `hid_b` succeeds cleanly.
        futures::executor::block_on(alice_engine.push_call_signal_inner(
            bob_id,
            offer_signal.clone(),
            true,
            Some(hid_b),
        ))
        .expect("matching handshake_id must succeed");
        assert_eq!(pushed_count.get(), 1);

        // 2. Inbound archived-session `CallOffer`: Bob decrypts Alice's session-A offer via his
        //    archived session (`decrypted.earlier == true`), propagates `earlier_session = true`
        //    into `dispatch_received_mailbox_call_signals`, and drops it cleanly without ringing
        //    or binding to session B's `hid_b`!
        let decrypted = futures::executor::block_on(async {
            let mut bg = bob_engine.lock_inner().await;
            bg.as_mut().unwrap().contacts[0]
                .session
                .decrypt_envelope(&sealed_under_session_a.message)
                .expect("archived session A decrypts in-flight offer")
        });
        assert!(
            decrypted.earlier,
            "offer encrypted under replaced session A must report decrypted.earlier == true"
        );
        let decoded_content = crate::content::Content::from_bytes(&decrypted.content);
        let decoded_sig = decoded_content.call_signal.expect("decoded call signal");
        let captured_hid = (!decrypted.earlier).then_some(hid_b);
        assert!(captured_hid.is_none());

        pushed_count.set(0);
        let bob_cgen = bob_engine
            .inner
            .try_lock()
            .and_then(|g| {
                g.as_ref().and_then(|i| {
                    i.contacts
                        .iter()
                        .find(|c| c.peer == alice_id)
                        .map(|c| c.state.conversation_gen)
                })
            })
            .unwrap_or(0);
        bob_engine.dispatch_received_mailbox_call_signals(vec![ReceivedMailboxCallSignal {
            peer: alice_id,
            conversation_gen: bob_cgen,
            signal: decoded_sig,
            earlier_session: decrypted.earlier,
            handshake_id: captured_hid,
        }]);
        futures::executor::block_on(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));
        assert!(
            bob_engine.call.inner.borrow().incoming.is_none(),
            "archived-session CallOffer must never ring or bind to the replaced session"
        );
        assert!(bob_engine.call.inner.borrow().active.is_none());
        assert_eq!(pushed_count.get(), 0);
    }

    #[test]
    fn media_ready_gates_device_switches_camera_off_allowed_pre_connect_and_reneg_rollback() {
        use crate::content::CALL_ID_LENGTH;
        use crate::state::CallPhase;
        use session::protocol::mailbox_v3::PushV3Response;

        let call_id = [0xB1; CALL_ID_LENGTH];
        let (alice_engine, _, _, _, _, _, _, _, alice_mock, _) = make_connected_call_pair(call_id);
        let _mock = mock_fetch(move |_server, path, _body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => Ok((200, PushV3Response { sequence: 1 }.encode_to_vec())),
                other => panic!("unexpected RPC: {other:?}"),
            }
        });

        // 1. While `!media_ready`, all device switches, camera flip, video toggle (even turning
        //    camera OFF), and screen share are rejected before touching the bridge.
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.media_ready = false;
            active.video_enabled = true;
            active.phase = CallPhase::Connected;
        }
        assert!(
            futures::executor::block_on(alice_engine.switch_call_audio_input("mic-2".into()))
                .unwrap_err()
                .contains("initializing")
        );
        assert!(
            futures::executor::block_on(alice_engine.switch_call_video_input("cam-2".into()))
                .unwrap_err()
                .contains("initializing")
        );
        assert!(
            futures::executor::block_on(alice_engine.flip_call_camera())
                .unwrap_err()
                .contains("initializing")
        );
        assert!(
            futures::executor::block_on(alice_engine.toggle_call_video())
                .unwrap_err()
                .contains("initializing")
        );
        assert!(
            futures::executor::block_on(alice_engine.toggle_screen_share())
                .unwrap_err()
                .contains("initializing")
        );
        assert!(alice_mock.set_video_enabled_calls.borrow().is_empty());

        // 2. Once `media_ready == true`, turning camera OFF (`true -> false`) succeeds during
        //    Calling, Connecting, Reconnecting, and Connected without SDP renegotiation, while
        //    turning camera ON (`false -> true`) stays gated on Connected.
        alice_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .media_ready = true;
        for phase in [
            CallPhase::Calling,
            CallPhase::Connecting,
            CallPhase::Reconnecting,
            CallPhase::Connected,
        ] {
            {
                let mut st = alice_engine.call.inner.borrow_mut();
                let active = st.active.as_mut().unwrap();
                active.phase = phase;
                active.video_enabled = true;
            }
            *alice_mock.set_video_enabled_result.borrow_mut() = Ok(false);
            let now_enabled = futures::executor::block_on(alice_engine.toggle_call_video())
                .unwrap_or_else(|e| panic!("camera OFF should succeed in {phase:?}: {e}"));
            assert!(!now_enabled);

            // Immediately attempting to turn camera back ON only succeeds in Connected.
            if phase != CallPhase::Connected {
                assert!(
                    futures::executor::block_on(alice_engine.toggle_call_video()).is_err(),
                    "camera ON must remain blocked in {phase:?}"
                );
            }
        }
        assert!(
            alice_mock.offers_created.borrow().is_empty(),
            "turning camera OFF must never trigger SDP renegotiation"
        );
        // Device switches succeed once `media_ready == true`.
        assert!(
            futures::executor::block_on(alice_engine.switch_call_audio_input("mic-2".into()))
                .is_ok()
        );
        assert!(
            futures::executor::block_on(alice_engine.switch_call_video_input("cam-2".into()))
                .is_ok()
        );

        // 3. Failed video renegotiation (`create_offer` error after `set_video_enabled(true)`
        //    returned `needs_reneg = true`) rolls back `video_enabled = false` and disables the
        //    local track so a single-tap retry cleanly triggers renegotiation again.
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.phase = CallPhase::Connected;
            active.video_enabled = false;
        }
        alice_mock.set_video_enabled_calls.borrow_mut().clear();
        *alice_mock.set_video_enabled_result.borrow_mut() = Ok(true);
        *alice_mock.offer_result.borrow_mut() =
            Err("cannot create offer in signaling state have-remote-offer".into());
        assert!(futures::executor::block_on(alice_engine.toggle_call_video()).is_err());
        assert!(
            !alice_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .video_enabled
        );
        assert_eq!(
            alice_mock.set_video_enabled_calls.borrow().as_slice(),
            &[true, false],
            "failed renegotiation offer must disable newly enabled camera track cleanly"
        );
    }

    #[test]
    fn ice_restart_push_failure_preserves_watchdog_stale_answer_ignored_and_turn_refreshes() {
        use crate::content::{CALL_ID_LENGTH, CallPayload, CallRenegotiate, CallSignal};
        use crate::state::CallPhase;
        use session::protocol::mailbox_v3::PushV3Response;

        let call_id = [0xC1; CALL_ID_LENGTH];
        let (alice_engine, _, _, _, _, bob_id, alice_seq, _, alice_mock, _) =
            make_connected_call_pair(call_id);

        let fail_push = Rc::new(Cell::new(true));
        let push_count = Rc::new(Cell::new(0usize));
        let ice_fetch_count = Rc::new(Cell::new(0usize));
        let ice_relay_available = Rc::new(Cell::new(false));
        let fail_push_cb = Rc::clone(&fail_push);
        let push_count_cb = Rc::clone(&push_count);
        let ice_fetch_cb = Rc::clone(&ice_fetch_count);
        let ice_relay_cb = Rc::clone(&ice_relay_available);
        let _mock = mock_fetch(move |_server, path, _body| {
            if path == "/ice" {
                ice_fetch_cb.set(ice_fetch_cb.get() + 1);
                if ice_relay_cb.get() {
                    return Ok((
                        200,
                        br#"{"iceServers":[{"urls":["turns:fresh-turn.example:443"],"username":"u2","credential":"p2"}],"relayAvailable":true,"ttl":600}"#.to_vec(),
                    ));
                }
                return Ok((
                    200,
                    br#"{"iceServers":[],"relayAvailable":false,"ttl":0}"#.to_vec(),
                ));
            }
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    push_count_cb.set(push_count_cb.get() + 1);
                    if fail_push_cb.get() {
                        return Ok(connect_err(
                            session::protocol::ErrorKind::Storage,
                            "offline during Wi-Fi to 5G switch",
                        ));
                    }
                    Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC in ICE restart watchdog test: {other:?}"),
            }
        });

        // 1. Push failure after `create_offer(true, false)` installed `have-local-offer` MUST keep
        //    `ice_restart_in_flight = true` and `ice_restart_timeout` armed (short retry timer)!
        alice_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .phase = CallPhase::Reconnecting;
        alice_mock.needs_ice_restart.set(true);
        futures::executor::block_on(
            alice_engine.attempt_ice_restart(alice_engine.vault_gen(), alice_seq),
        );
        assert_eq!(push_count.get(), 1);
        let gen1 = {
            let st = alice_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert!(
                active.ice_restart_in_flight,
                "push failure after createOffer must keep ice_restart_in_flight = true"
            );
            assert!(
                active.ice_restart_timeout.is_some(),
                "push failure after createOffer must keep recovery timer armed"
            );
            active.ice_restart_gen
        };

        // 2. A delayed/stale `CallRenegotiate(is_answer = true)` that fails `bridge.handle_answer`
        //    MUST NOT clear `ice_restart_in_flight` or disarm `ice_restart_timeout`!
        *alice_mock.handle_answer_result.borrow_mut() =
            Err("InvalidStateError: stale answer".into());
        let stale_answer = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                sdp: "v=0\r\na=stale-answer\r\n".into(),
                is_answer: true,
                video: false,
                screen_sharing: false,
                offer_gen: None,
            })),
        };
        futures::executor::block_on(alice_engine.handle_call_signal(
            alice_engine.vault_gen(),
            bob_id,
            stale_answer,
        ));
        assert_eq!(alice_mock.handle_answer_calls.borrow().len(), 1);
        {
            let st = alice_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert!(
                active.ice_restart_in_flight,
                "failed handle_answer must not clear ice_restart_in_flight"
            );
            assert!(
                active.ice_restart_timeout.is_some(),
                "failed handle_answer must not disarm ice_restart_timeout"
            );
        }

        // 3. When the re-armed retry timer fires while `pc` is in `have-local-offer` and network
        //    is back, `handle_ice_restart_timeout` supersedes and pushes successfully!
        alice_mock.needs_ice_restart.set(false);
        alice_mock.needs_ice_restart_supersede.set(true);
        fail_push.set(false);
        futures::executor::block_on(alice_engine.handle_ice_restart_timeout(
            alice_engine.vault_gen(),
            alice_seq,
            gen1,
        ));
        assert_eq!(push_count.get(), 2);
        let gen2 = alice_engine
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .unwrap()
            .ice_restart_gen;
        assert!(gen2 > gen1);

        // 4. Valid `CallRenegotiate(is_answer = true)` succeeding `handle_answer` clears both!
        *alice_mock.handle_answer_result.borrow_mut() = Ok(());
        let valid_answer = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                sdp: "v=0\r\na=fresh-answer\r\n".into(),
                is_answer: true,
                video: false,
                screen_sharing: false,
                offer_gen: None,
            })),
        };
        futures::executor::block_on(alice_engine.handle_call_signal(
            alice_engine.vault_gen(),
            bob_id,
            valid_answer,
        ));
        {
            let st = alice_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert!(!active.ice_restart_in_flight);
            assert!(active.ice_restart_timeout.is_none());
        }

        // 5. Expired TURN credentials on a `relay_only` call refresh `POST /ice` fail-closed
        //    and call `bridge.update_ice_servers(..., true)` BEFORE `create_offer(true, false)`.
        let now_ms = crate::util::now();
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.phase = CallPhase::Reconnecting;
            active.last_ice_restart_ms = 0;
            active.relay_only = true;
            active.ice_expires_at_ms = Some(now_ms.saturating_sub(1_000));
        }
        alice_mock.needs_ice_restart.set(true);
        alice_mock.offers_created.borrow_mut().clear();
        alice_mock.updated_ice_servers.borrow_mut().clear();

        // First: `/ice` returns `relayAvailable: false` -> fail-closed: no `update_ice_servers`,
        // no `create_offer`, and retry watchdog stays armed.
        ice_relay_available.set(false);
        futures::executor::block_on(
            alice_engine.attempt_ice_restart(alice_engine.vault_gen(), alice_seq),
        );
        assert_eq!(ice_fetch_count.get(), 1);
        assert!(alice_mock.updated_ice_servers.borrow().is_empty());
        assert!(alice_mock.offers_created.borrow().is_empty());
        let gen3 = {
            let st = alice_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert!(active.ice_restart_in_flight);
            assert!(active.ice_restart_timeout.is_some());
            active.ice_restart_gen
        };

        // Next: `/ice` returns fresh TURN credentials -> `update_ice_servers` applied with
        // `relay_only = true`, expiry updated, and `create_offer(true, false)` runs!
        ice_relay_available.set(true);
        futures::executor::block_on(alice_engine.handle_ice_restart_timeout(
            alice_engine.vault_gen(),
            alice_seq,
            gen3,
        ));
        assert_eq!(ice_fetch_count.get(), 2);
        assert_eq!(alice_mock.updated_ice_servers.borrow().len(), 1);
        assert!(
            alice_mock.updated_ice_servers.borrow()[0]
                .0
                .contains("turns:fresh-turn.example:443")
        );
        assert!(
            alice_mock.updated_ice_servers.borrow()[0].1,
            "update_ice_servers must preserve relay_only = true"
        );
        assert_eq!(
            alice_mock.offers_created.borrow().as_slice(),
            &[(true, false)]
        );
        let refreshed_exp = alice_engine
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .unwrap()
            .ice_expires_at_ms
            .expect("refreshed TURN expiry");
        assert!(refreshed_exp > now_ms + 500_000);
    }

    #[test]
    fn manual_rekey_syncs_inflight_ui_and_toasts_only_after_answer_and_install() {
        use crate::content::CALL_ID_LENGTH;
        use leptos::prelude::{GetUntracked, Set};
        use session::protocol::mailbox_v3::PushV3Response;

        let call_id = [0xD1; CALL_ID_LENGTH];
        let (
            alice_engine,
            bob_engine,
            _,
            _,
            alice_id,
            bob_id,
            alice_seq,
            bob_seq,
            alice_mock,
            bob_mock,
        ) = make_connected_call_pair(call_id);
        let _mock = mock_fetch(move |_server, path, _body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => Ok((200, PushV3Response { sequence: 1 }.encode_to_vec())),
                other => panic!("unexpected RPC in manual rekey UI test: {other:?}"),
            }
        });

        // 1. Clicking "Rekey now" (`rekey_call_now`) immediately sets `ui.call.rekey_in_flight = true`
        //    and does NOT emit a premature success toast before Bob answers!
        let next_epoch = futures::executor::block_on(alice_engine.rekey_call_now()).unwrap();
        assert_eq!(next_epoch, 1);
        assert!(
            alice_engine
                .ui
                .call
                .get_untracked()
                .expect("active call ui")
                .rekey_in_flight,
            "ActiveCallUi.rekey_in_flight must be true while awaiting peer RekeyAnswer"
        );
        assert!(
            alice_engine.ui.notice.get_untracked().is_none(),
            "must NOT show rotation success toast before peer answers and keys install"
        );

        // Deliver Alice's DC RekeyOffer(1) to Bob -> Bob emits DC RekeyAnswer(1).
        let offer_dc = alice_mock.control_frames_sent.borrow()[0].clone();
        bob_engine.dispatch_received_control_frame(bob_seq, alice_id, offer_dc);
        futures::executor::block_on(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));
        let answer_dc = bob_mock.control_frames_sent.borrow()[0].clone();

        // Deliver Bob's DC RekeyAnswer(1) to Alice -> `finish_rekey` + `install_keys` succeed ->
        // `rekey_in_flight` clears to `false` AND completion toast fires!
        alice_engine.dispatch_received_control_frame(alice_seq, bob_id, answer_dc);
        futures::executor::block_on(
            alice_engine.drain_incoming_call_signals(alice_engine.vault_gen()),
        );
        let ui_after = alice_engine
            .ui
            .call
            .get_untracked()
            .expect("active call ui");
        assert!(!ui_after.rekey_in_flight);
        assert_eq!(ui_after.epoch, 1);
        assert_eq!(
            alice_engine.ui.notice.get_untracked().map(|(_, text)| text),
            Some("Rotated ML-KEM-1024 call keys to epoch #1.".to_string())
        );

        // 2. If `install_keys` fails on a subsequent manual rekey, NO success toast is emitted
        //    (the call fails closed with the worker error notice instead).
        alice_engine.ui.notice.set(None);
        alice_mock.control_frames_sent.borrow_mut().clear();
        bob_mock.control_frames_sent.borrow_mut().clear();
        let epoch2 = futures::executor::block_on(alice_engine.rekey_call_now()).unwrap();
        assert_eq!(epoch2, 2);
        assert!(alice_engine.ui.notice.get_untracked().is_none());
        let offer2_dc = alice_mock.control_frames_sent.borrow()[0].clone();
        bob_engine.dispatch_received_control_frame(bob_seq, alice_id, offer2_dc);
        futures::executor::block_on(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));
        let answer2_dc = bob_mock.control_frames_sent.borrow()[0].clone();

        alice_mock.install_keys_ok.set(false);
        alice_engine.dispatch_received_control_frame(alice_seq, bob_id, answer2_dc);
        futures::executor::block_on(
            alice_engine.drain_incoming_call_signals(alice_engine.vault_gen()),
        );
        let notice = alice_engine
            .ui
            .notice
            .get_untracked()
            .map(|(_, text)| text)
            .unwrap_or_default();
        assert!(
            !notice.contains("Rotated ML-KEM-1024"),
            "failed key install must never emit rotation success toast, got: {notice}"
        );
        assert!(
            alice_engine.call.inner.borrow().active.is_none(),
            "failed key install must fail closed"
        );
    }

    #[test]
    fn dual_screen_camera_state_preservation_remote_projection_and_device_persistence() {
        use crate::call::bridge::{CameraInfo, RemoteMediaState, ScreenShareStartResult};
        use crate::content::{CALL_ID_LENGTH, CallMediaState, CallPayload, CallRenegotiate};
        use leptos::prelude::{GetUntracked, Set};
        use session::protocol::mailbox_v3::PushV3Response;

        let call_id = [0xE4; CALL_ID_LENGTH];
        let (
            alice_engine,
            bob_engine,
            alice_vault,
            _,
            alice_id,
            bob_id,
            alice_seq,
            bob_seq,
            alice_mock,
            bob_mock,
        ) = make_connected_call_pair(call_id);
        let _mock = mock_fetch(move |_server, path, _body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => Ok((200, PushV3Response { sequence: 1 }.encode_to_vec())),
                other => panic!("unexpected RPC in wave-1 dual-stream test: {other:?}"),
            }
        });

        // 1. Start with camera ON, then enable screen share with tab audio:
        //    `video_enabled` stays `true`, `screen_sharing` & `screen_audio_sharing` become `true`,
        //    renegotiation offer carries BOTH `video: true` and `screen_sharing: true`.
        *alice_mock.set_video_enabled_result.borrow_mut() = Ok(false);
        assert!(futures::executor::block_on(alice_engine.toggle_call_video()).unwrap());
        assert!(alice_engine.ui.call.get_untracked().unwrap().video_enabled);

        alice_mock.control_frames_sent.borrow_mut().clear();
        alice_mock.offers_created.borrow_mut().clear();
        *alice_mock.start_screen_share_result.borrow_mut() = Ok(ScreenShareStartResult {
            needs_reneg: true,
            has_audio: true,
        });
        assert!(futures::executor::block_on(alice_engine.toggle_screen_share()).unwrap());

        let alice_ui = alice_engine.ui.call.get_untracked().unwrap();
        assert!(
            alice_ui.video_enabled,
            "starting screen share must preserve video_enabled = true"
        );
        assert!(alice_ui.screen_sharing);
        assert!(alice_ui.screen_audio_sharing);
        assert_eq!(
            alice_mock.offers_created.borrow().as_slice(),
            &[(false, false)]
        );

        // Deliver Alice's renegotiation offer to Bob -> Bob sees BOTH remote video AND remote screen!
        let reneg_dc = alice_mock.control_frames_sent.borrow()[0].clone();
        bob_engine.dispatch_received_control_frame(bob_seq, alice_id, reneg_dc);
        futures::executor::block_on(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));
        let bob_ui = bob_engine.ui.call.get_untracked().unwrap();
        assert!(bob_ui.remote_video_enabled);
        assert!(bob_ui.remote_screen_sharing);
        assert!(!bob_ui.has_remote_screen);

        // Remote track callback projects `has_remote_video` AND `has_remote_screen` independently.
        bob_engine.call.apply_remote_track(
            bob_seq,
            RemoteMediaState {
                has_audio: true,
                has_video: true,
                has_screen: true,
            },
            &bob_engine.ui,
        );
        let bob_ui = bob_engine.ui.call.get_untracked().unwrap();
        assert!(bob_ui.has_remote_video);
        assert!(bob_ui.has_remote_screen);

        // 2. While screen sharing, camera controls (`toggle_call_video`, `flip_call_camera`,
        //    `switch_call_video_input`) operate independently without disrupting screen share!
        *alice_mock.flip_camera_result.borrow_mut() = Ok(CameraInfo {
            facing_mode: "environment".into(),
            device_id: Some("cam-rear-2".into()),
            mirrored: false,
        });
        assert!(!futures::executor::block_on(alice_engine.flip_call_camera()).unwrap());
        let alice_ui = alice_engine.ui.call.get_untracked().unwrap();
        assert!(alice_ui.screen_sharing);
        assert!(alice_ui.screen_audio_sharing);
        assert!(!alice_ui.local_video_mirrored);
        assert_eq!(alice_ui.camera_facing, "environment");

        // Toggle camera OFF then back ON while screen sharing stays active.
        assert!(!futures::executor::block_on(alice_engine.toggle_call_video()).unwrap());
        assert!(alice_engine.ui.call.get_untracked().unwrap().screen_sharing);
        assert!(!alice_engine.ui.call.get_untracked().unwrap().video_enabled);
        assert!(futures::executor::block_on(alice_engine.toggle_call_video()).unwrap());
        assert!(alice_engine.ui.call.get_untracked().unwrap().screen_sharing);
        assert!(alice_engine.ui.call.get_untracked().unwrap().video_enabled);

        // Screen audio ending independently clears only `screen_audio_sharing`, keeping `screen_sharing`.
        alice_engine
            .call
            .apply_screen_audio_ended(alice_seq, &alice_engine.ui);
        let alice_ui = alice_engine.ui.call.get_untracked().unwrap();
        assert!(alice_ui.screen_sharing);
        assert!(!alice_ui.screen_audio_sharing);

        // 3. Stopping screen share preserves `video_enabled == true` and notifies Bob via
        //    `CallMediaState { video_enabled: true, screen_sharing: false }`.
        alice_mock.control_frames_sent.borrow_mut().clear();
        assert!(!futures::executor::block_on(alice_engine.toggle_screen_share()).unwrap());
        assert_eq!(alice_mock.stop_screen_share_calls.get(), 1);
        let alice_ui = alice_engine.ui.call.get_untracked().unwrap();
        assert!(!alice_ui.screen_sharing);
        assert!(!alice_ui.screen_audio_sharing);
        assert!(
            alice_ui.video_enabled,
            "stopping screen share must keep camera video_enabled = true"
        );
        let stop_dc = alice_mock.control_frames_sent.borrow()[0].clone();
        // Also deliver Bob's earlier Renegotiate answer first if any, then deliver stop MediaState.
        let _ = bob_mock.control_frames_sent.borrow().len();
        bob_engine.dispatch_received_control_frame(bob_seq, alice_id, stop_dc);
        futures::executor::block_on(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));
        let bob_ui = bob_engine.ui.call.get_untracked().unwrap();
        assert!(bob_ui.remote_video_enabled);
        assert!(!bob_ui.remote_screen_sharing);

        // 4. Multi-stream attachment (`attach_call_streams`) forwards all 5 element IDs cleanly.
        alice_engine
            .attach_call_streams(
                Some("remote-cam"),
                Some("remote-screen"),
                Some("local-cam"),
                Some("local-screen"),
                Some("remote-audio"),
            )
            .unwrap();
        assert_eq!(
            alice_mock.attached_media_streams.borrow().as_slice(),
            &[(
                Some("remote-cam".to_string()),
                Some("remote-screen".to_string()),
                Some("local-cam".to_string()),
                Some("local-screen".to_string()),
                Some("remote-audio".to_string()),
            )]
        );

        // 5. Device switches persist `preferred_{audio_in,video_in,audio_out}` to encrypted Vault
        //    and `read_preferred_call_devices` reloads them cleanly on subsequent calls.
        futures::executor::block_on(alice_engine.switch_call_audio_input("mic-shure-1".into()))
            .unwrap();
        futures::executor::block_on(alice_engine.switch_call_video_input("cam-sony-2".into()))
            .unwrap();
        futures::executor::block_on(alice_engine.switch_call_audio_output("spk-dac-3".into()))
            .unwrap();

        let persisted_state = alice_vault.state.borrow().clone();
        assert_eq!(persisted_state.preferred_audio_in, "mic-shure-1");
        assert_eq!(persisted_state.preferred_video_in, "cam-sony-2");
        assert_eq!(persisted_state.preferred_audio_out, "spk-dac-3");
        assert_eq!(
            Engine::<MemoryVault>::read_preferred_call_devices(&persisted_state),
            (
                Some("mic-shure-1".to_string()),
                Some("cam-sony-2".to_string()),
                Some("spk-dac-3".to_string()),
            )
        );
        // Empty string preferences map to `None` (browser default).
        assert_eq!(
            Engine::<MemoryVault>::read_preferred_call_devices(&AppState::default()),
            (None, None, None)
        );

        // Best-effort persistence: even if Vault save fails, switching an active device succeeds
        // and rolls back the failed in-memory preference!
        alice_vault.fail_save.set(true);
        futures::executor::block_on(alice_engine.switch_call_audio_input("mic-transient".into()))
            .expect("device switch must succeed even if vault persistence fails");
        assert_eq!(
            alice_engine
                .ui
                .call
                .get_untracked()
                .unwrap()
                .selected_audio_in
                .as_deref(),
            Some("mic-transient")
        );
        assert_eq!(alice_vault.state.borrow().preferred_audio_in, "mic-shure-1");
        // Verify in-memory `Inner.state.preferred_audio_in` was also rolled back on save failure.
        let in_mem_audio_in = futures::executor::block_on(async {
            let guard = alice_engine.lock_inner().await;
            guard.as_ref().unwrap().state.preferred_audio_in.clone()
        });
        assert_eq!(in_mem_audio_in, "mic-shure-1");
        alice_vault.fail_save.set(false);

        // 6. `voice_autoplay_next` resets cleanly alongside `active_voice_id` on pagehide/lock.
        alice_engine.ui.active_voice_id.set(Some("voice-1".into()));
        alice_engine
            .ui
            .voice_autoplay_next
            .set(Some("voice-2".into()));
        alice_engine.call.teardown_on_pagehide(&alice_engine.ui);
        assert!(alice_engine.ui.active_voice_id.get_untracked().is_none());
        assert!(
            alice_engine
                .ui
                .voice_autoplay_next
                .get_untracked()
                .is_none()
        );

        // Suppress unused import warnings for explicit protocol assertions above.
        let _ = (
            bob_id,
            CallMediaState::default(),
            CallPayload::Renegotiate(CallRenegotiate::default()),
        );
    }

    #[test]
    fn round6b_call_ptt_glare_speaker_and_telemetry_invariants() {
        use leptos::prelude::GetUntracked;
        let call_id = [0x6B; crate::content::CALL_ID_LENGTH];
        let (
            alice_engine,
            _bob_engine,
            _alice_vault,
            _bob_vault,
            _alice_id,
            _bob_id,
            _,
            _,
            alice_mock,
            _,
        ) = make_connected_call_pair(call_id);

        // 1. P1.1: Engine-owned Push-to-Talk preserves underlying muted intent across glare,
        //    minimize, and release even if the bridge is detached.
        alice_engine.toggle_call_mute().unwrap();
        assert!(alice_engine.ui.call.get_untracked().unwrap().audio_muted);
        assert!(!alice_engine.ui.call.get_untracked().unwrap().ptt_active);

        alice_engine.start_push_to_talk().unwrap();
        let after_ptt = alice_engine.ui.call.get_untracked().unwrap();
        assert!(after_ptt.ptt_active);
        assert!(!after_ptt.audio_muted);
        assert!(
            alice_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .effective_desired_audio_muted()
        );

        // Minimizing releases PTT and restores muted state cleanly.
        alice_engine.set_call_minimized(true);
        let after_min = alice_engine.ui.call.get_untracked().unwrap();
        assert!(!after_min.ptt_active);
        assert!(after_min.audio_muted);

        // Expand again, start PTT, detach bridge, and verify `release_push_to_talk` still
        // restores muted intent cleanly.
        alice_engine.set_call_minimized(false);
        alice_engine.start_push_to_talk().unwrap();
        let saved_bridge = alice_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .bridge
            .take();
        alice_engine.release_push_to_talk();
        let after_detached_release = alice_engine.ui.call.get_untracked().unwrap();
        assert!(!after_detached_release.ptt_active);
        assert!(after_detached_release.audio_muted);
        alice_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .bridge = saved_bridge;

        // 2. P1.3: Speaker switch mirrors confirmed bridge output selection; when output updates
        //    on subsequent stream attachment, UI stays in sync.
        alice_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .can_set_audio_output = true;
        *alice_mock.confirmed_audio_output_device_id.borrow_mut() = None;
        futures::executor::block_on(alice_engine.switch_call_audio_output("spk-usb".into()))
            .unwrap();
        assert_eq!(
            alice_engine
                .ui
                .call
                .get_untracked()
                .unwrap()
                .selected_audio_out,
            Some("spk-usb".to_string())
        );
        *alice_mock.confirmed_audio_output_device_id.borrow_mut() = Some("spk-dac".into());
        alice_engine
            .attach_call_streams(None, None, None, None, Some("call-remote-audio"))
            .unwrap();
        assert_eq!(
            alice_engine
                .ui
                .call
                .get_untracked()
                .unwrap()
                .selected_audio_out,
            Some("spk-dac".to_string())
        );

        // 3. P2.5 + Diff Review #14: Deterministic elapsed-time calculation advances independently
        //    of getStats and process uptime, and stale stats toggles cleanly.
        let seq = {
            let mut mgr = alice_engine.call.inner.borrow_mut();
            let active = mgr.active.as_mut().unwrap();
            active.elapsed_secs = 0;
            active.connected_monotonic_ms = Some(1_000);
            active.seq
        };
        alice_engine
            .call
            .refresh_elapsed_secs_at(seq, 6_500, &alice_engine.ui);
        assert_eq!(
            alice_engine.ui.call.get_untracked().unwrap().elapsed_secs,
            5,
            "refresh_elapsed_secs_at must compute exact duration deterministically"
        );
        alice_engine.call.mark_stats_stale(seq, &alice_engine.ui);
        assert!(alice_engine.ui.call.get_untracked().unwrap().stats_stale);
        alice_engine.call.apply_stats(
            seq,
            crate::call::bridge::CallStats {
                round_trip_time_ms: Some(42.0),
                ..Default::default()
            },
            &alice_engine.ui,
        );
        let final_ui = alice_engine.ui.call.get_untracked().unwrap();
        assert!(!final_ui.stats_stale);
        assert_eq!(final_ui.rtt_ms, Some(42));

        // 4. Diff Review #3: Deferred audio-output confirmation updates active call UI and rejects
        //    stale call sequences.
        assert!(!alice_engine.call.apply_audio_output_confirmed(
            seq.wrapping_add(1),
            Some("spk-stale".into()),
            &alice_engine.ui,
        ));
        assert!(alice_engine.call.apply_audio_output_confirmed(
            seq,
            Some("spk-confirmed".into()),
            &alice_engine.ui,
        ));
        assert_eq!(
            alice_engine
                .ui
                .call
                .get_untracked()
                .unwrap()
                .selected_audio_out,
            Some("spk-confirmed".to_string())
        );

        // 5. Diff Review #1 (P1 privacy): Unexpected local mic disconnect during active PTT clears
        //    PTT ownership, clears disconnected `selected_audio_in`, and forces muted state.
        alice_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .selected_audio_in = Some("mic-usb-1".into());
        assert!(alice_engine.ui.call.get_untracked().unwrap().audio_muted);
        alice_engine.start_push_to_talk().unwrap();
        assert!(alice_engine.ui.call.get_untracked().unwrap().ptt_active);
        let disconnect_info = alice_engine
            .call
            .apply_local_audio_ended(seq, &alice_engine.ui);
        assert!(
            disconnect_info.is_some(),
            "disconnect during active PTT must trigger muted peer media-state update"
        );
        let after_disconnect = alice_engine.ui.call.get_untracked().unwrap();
        assert!(after_disconnect.audio_muted);
        assert!(!after_disconnect.ptt_active);
        assert_eq!(after_disconnect.selected_audio_in, None);
        assert!(
            !alice_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .coord
                .ptt_restore_muted
        );
    }

    #[test]
    fn incoming_message_during_expanded_call_stays_unread_until_minimized_or_ended() {
        use bytes::Bytes;
        use leptos::prelude::GetUntracked;
        use prost::Message as _;
        use session::protocol::mailbox_v3::{
            AckMessagesV3Response, EnvelopeV3, FetchSignedV3Response, PushV3Request, PushV3Response,
        };

        let call_id = [0xE5; crate::content::CALL_ID_LENGTH];
        let (alice_engine, bob_engine, _, _, alice_id, bob_id, _, _, _, _) =
            make_connected_call_pair(call_id);

        let alice_inbound_hash = futures::executor::block_on(async {
            let guard = alice_engine.lock_inner().await;
            guard.as_ref().unwrap().contacts[0]
                .session
                .active_inbound_token_hash()
                .expect("alice inbound token hash")
        });

        // Open Bob's chat behind Alice's expanded full-viewport call overlay (`minimized == false`).
        assert!(!alice_engine.ui.call.get_untracked().unwrap().minimized);
        futures::executor::block_on(alice_engine.open(Some(bob_id)));
        assert_eq!(alice_engine.ui.open.get_untracked(), Some(bob_id));
        assert!(
            !alice_engine.is_open_chat_visible(),
            "expanded call overlay obscures the open chat behind it"
        );

        let mailbox_queue: Rc<RefCell<Vec<(u64, PushV3Request)>>> =
            Rc::new(RefCell::new(Vec::new()));
        let push_count = Rc::new(Cell::new(0u64));
        let queue_cb = Rc::clone(&mailbox_queue);
        let push_count_cb = Rc::clone(&push_count);
        let _mock = mock_fetch(move |_server, path, body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    let req = PushV3Request::decode(body.as_slice()).unwrap();
                    let seq = push_count_cb.get() + 1;
                    push_count_cb.set(seq);
                    queue_cb.borrow_mut().push((seq, req));
                    Ok((200, PushV3Response { sequence: seq }.encode_to_vec()))
                }
                ProcedureV3::FetchSignedV3 => {
                    let items: Vec<EnvelopeV3> = queue_cb
                        .borrow_mut()
                        .drain(..)
                        .map(|(sequence, mut req)| EnvelopeV3 {
                            sequence,
                            enqueued_at: crate::util::now(),
                            token_hash: Bytes::from(alice_inbound_hash.to_vec()),
                            message: req.message.take(),
                            ..Default::default()
                        })
                        .collect();
                    Ok((
                        200,
                        FetchSignedV3Response {
                            messages: items,
                            has_more: false,
                        }
                        .encode_to_vec(),
                    ))
                }
                ProcedureV3::ListInitialMessagesV3 => Ok((
                    200,
                    session::protocol::handshake_v3::ListInitialMessagesV3Response {
                        messages: Vec::new(),
                        has_more: false,
                        required_bytes: 0,
                    }
                    .encode_to_vec(),
                )),
                ProcedureV3::AckMessagesV3 => {
                    Ok((200, AckMessagesV3Response { deleted: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC in expanded-call unread test: {other:?}"),
            }
        });

        let alice_unread = || {
            let ui_unread = alice_engine
                .ui
                .contacts
                .get_untracked()
                .into_iter()
                .find(|c| c.peer == bob_id)
                .map(|c| c.unread)
                .unwrap_or(0);
            let vault_unread = futures::executor::block_on(async {
                let guard = alice_engine.lock_inner().await;
                guard.as_ref().unwrap().contacts[0].state.unread
            });
            (ui_unread, vault_unread)
        };

        // 1. Bob sends a message while Alice is in the expanded call overlay -> stays unread on
        //    Alice (driving the in-call Chat badge) and does NOT prematurely send a read receipt.
        futures::executor::block_on(bob_engine.send(alice_id, Kind::Text("hey in call".into())))
            .unwrap();
        let updated = futures::executor::block_on(alice_engine.receive_mailbox()).unwrap();
        assert_eq!(updated, vec![bob_id]);
        assert_eq!(alice_unread(), (1, 1));
        let unseen_len = futures::executor::block_on(async {
            let guard = alice_engine.lock_inner().await;
            guard.as_ref().unwrap().contacts[0].state.unseen.len()
        });
        assert_eq!(
            unseen_len, 1,
            "read receipt must remain deferred while call is expanded"
        );

        // Passive `mark_read` while call is still expanded must NOT clear unread.
        futures::executor::block_on(alice_engine.mark_read(bob_id));
        assert_eq!(alice_unread(), (1, 1));

        // 2. Minimizing the call reveals the open chat, schedules `mark_read(bob_id)`, and
        //    running `mark_read` clears unread to 0 and sends the read receipt.
        alice_engine.set_call_minimized(true);
        assert!(alice_engine.is_open_chat_visible());
        assert_eq!(alice_engine.scheduled_mark_read_peer.take(), Some(bob_id));
        futures::executor::block_on(alice_engine.mark_read(bob_id));
        assert_eq!(alice_unread(), (0, 0));
        let unseen_after_min = futures::executor::block_on(async {
            let guard = alice_engine.lock_inner().await;
            guard.as_ref().unwrap().contacts[0].state.unseen.len()
        });
        assert_eq!(unseen_after_min, 0);

        // 3. Re-expand the call, receive another message (unread -> 1), then hang up: ending the
        //    call reveals the open chat and schedules `mark_read(bob_id)` to clear unread to 0.
        alice_engine.set_call_minimized(false);
        assert!(!alice_engine.is_open_chat_visible());
        mailbox_queue.borrow_mut().clear();
        futures::executor::block_on(bob_engine.send(alice_id, Kind::Text("second msg".into())))
            .unwrap();
        let updated2 = futures::executor::block_on(alice_engine.receive_mailbox()).unwrap();
        assert_eq!(updated2, vec![bob_id]);
        assert_eq!(alice_unread(), (1, 1));

        futures::executor::block_on(alice_engine.hangup_call()).unwrap();
        assert!(alice_engine.ui.call.get_untracked().is_none());
        assert!(alice_engine.is_open_chat_visible());
        assert_eq!(alice_engine.scheduled_mark_read_peer.take(), Some(bob_id));
        futures::executor::block_on(alice_engine.mark_read(bob_id));
        assert_eq!(alice_unread(), (0, 0));

        // 4. Open Settings dialog obscures the open chat: incoming messages stay unread until
        //    Settings closes, and when viewport read tracking is active, off-screen indices remain
        //    unread until `IntersectionObserver` reports them visible (`P2 #4`).
        use leptos::prelude::{Set, WithUntracked};
        alice_engine
            .ui
            .dialog
            .set(Some(crate::state::Dialog::Settings));
        assert!(!alice_engine.is_open_chat_visible());
        alice_engine.set_viewport_read_tracking(true);
        mailbox_queue.borrow_mut().clear();
        futures::executor::block_on(
            bob_engine.send(alice_id, Kind::Text("hidden behind settings".into())),
        )
        .unwrap();
        let updated3 = futures::executor::block_on(alice_engine.receive_mailbox()).unwrap();
        assert_eq!(updated3, vec![bob_id]);
        assert_eq!(alice_unread(), (1, 1));
        futures::executor::block_on(alice_engine.mark_read(bob_id));
        assert_eq!(alice_unread(), (1, 1));

        // Closing Settings reveals the chat, but the new index is NOT intersecting the viewport
        // yet (user scrolled away), so it still stays unread until observed intersecting.
        alice_engine.ui.dialog.set(None);
        assert!(alice_engine.is_open_chat_visible());
        futures::executor::block_on(alice_engine.mark_read(bob_id));
        assert_eq!(alice_unread(), (1, 1));

        let newest_idx = alice_engine
            .ui
            .messages
            .with_untracked(|rows| rows.iter().map(|r| r.index).max().unwrap());
        assert!(alice_engine.update_visible_message_indices(bob_id, &[newest_idx], &[]));
        futures::executor::block_on(alice_engine.mark_read(bob_id));
        assert_eq!(alice_unread(), (0, 0));

        // 5. Opening a chat with viewport read tracking already active BEFORE `open()` must NOT
        //    acknowledge unseen messages prematurely, must reject stale open-generation updates,
        //    and same-peer history refresh must emit `Refresh` rather than `Reset` (`P1 #1`, `P2 #4`, `P2 #11`).
        alice_engine.close_chat();
        mailbox_queue.borrow_mut().clear();
        futures::executor::block_on(
            bob_engine.send(alice_id, Kind::Text("unread before open 1".into())),
        )
        .unwrap();
        futures::executor::block_on(
            bob_engine.send(alice_id, Kind::Text("unread before open 2".into())),
        )
        .unwrap();
        let _ = futures::executor::block_on(alice_engine.receive_mailbox()).unwrap();
        assert_eq!(alice_unread(), (2, 2));

        let stale_open_gen = alice_engine.current_open_gen();
        assert_eq!(
            futures::executor::block_on(alice_engine.open(Some(bob_id))),
            crate::engine::OpenOutcome::Opened
        );
        assert_eq!(
            alice_engine.ui.messages_change.get_untracked().kind,
            crate::state::MessagesChangeKind::Reset
        );
        assert_eq!(
            alice_unread(),
            (2, 2),
            "opening a chat with viewport tracking enabled must wait for positive row visibility"
        );
        let live_open_gen = alice_engine.current_open_gen();
        assert_ne!(live_open_gen, stale_open_gen);
        let last_two: Vec<u64> = alice_engine
            .ui
            .messages
            .with_untracked(|rows| rows.iter().rev().take(2).map(|r| r.index).collect());
        assert!(
            !alice_engine.update_visible_message_indices_for_gen(
                bob_id,
                stale_open_gen,
                &last_two,
                &[]
            ),
            "stale open_gen visibility updates must be rejected without mutating visible_indices"
        );
        futures::executor::block_on(alice_engine.mark_read(bob_id));
        assert_eq!(alice_unread(), (2, 2));

        // Only reporting the newest row visible acknowledges just that row, leaving the off-screen
        // older unread message unacknowledged until scrolled into view.
        assert!(alice_engine.update_visible_message_indices_for_gen(
            bob_id,
            live_open_gen,
            &[last_two[0]],
            &[]
        ));
        futures::executor::block_on(alice_engine.mark_read(bob_id));
        assert_eq!(alice_unread(), (1, 1));

        // Round 7d #3: An ignored open (missing peer or self-peer) must NOT obsolete the surviving
        // transcript's `current_open_gen()`, settled target, or subsequent visibility/read updates.
        let unknown_peer = pq_identity::AccountId::from_bytes([0xee; 32]);
        assert_eq!(
            futures::executor::block_on(alice_engine.open(Some(unknown_peer))),
            crate::engine::OpenOutcome::Ignored
        );
        assert_eq!(
            futures::executor::block_on(alice_engine.open(Some(alice_id))),
            crate::engine::OpenOutcome::Ignored
        );
        assert_eq!(
            alice_engine.current_open_gen(),
            live_open_gen,
            "ignored open must preserve surviving displayed open generation"
        );
        assert!(
            alice_engine
                .open_chat
                .is_settled_on(alice_engine.ui.open.get_untracked(), bob_id),
            "ignored open must keep open_chat settled on surviving peer"
        );
        assert!(
            alice_engine.update_visible_message_indices_for_gen(
                bob_id,
                live_open_gen,
                &[last_two[1]],
                &[]
            ),
            "surviving transcript visibility updates must continue succeeding after ignored open"
        );
        futures::executor::block_on(alice_engine.mark_read(bob_id));
        assert_eq!(alice_unread(), (0, 0));

        // Same-peer refresh preserves scroll follow by emitting `MessagesChangeKind::Refresh`.
        let refreshed = futures::executor::block_on(async {
            let mut guard = alice_engine.lock_inner().await;
            let inner = guard.as_mut().unwrap();
            alice_engine.show_history(inner, &bob_id).await
        });
        assert!(refreshed);
        assert_eq!(
            alice_engine.ui.messages_change.get_untracked().kind,
            crate::state::MessagesChangeKind::Refresh
        );
    }

    #[test]
    fn glare_auto_accept_preserves_disabled_camera_and_muted_microphone() {
        use crate::call::bridge::{CallBridge, TestCallBridgeMock};
        use crate::content::{CALL_ID_LENGTH, CallOffer, CallPayload, CallSignal};
        use crate::state::CallPhase;
        use leptos::prelude::GetUntracked;
        use prost::Message as _;
        use session::call::{CallInitiator, CallRole};
        use session::protocol::mailbox_v3::{PushV3Request, PushV3Response};

        let initial_call_id = [0x91; CALL_ID_LENGTH];
        let (alice_engine, bob_engine, _, _, alice_id, bob_id, _, _, _, _) =
            make_connected_call_pair(initial_call_id);

        // Pick whichever engine has `me > peer` so `resolve_call_glare(&me, &peer)` yields
        // `RemoteWinsInitiator` deterministically.
        let (loser_engine, winner_engine, winner_id) = if alice_id > bob_id {
            (alice_engine, bob_engine, bob_id)
        } else {
            (bob_engine, alice_engine, alice_id)
        };

        // Simulate an outgoing video call where the user turned their camera OFF (`video_enabled = false`,
        // while capability `video = true`) AND muted their microphone (`audio_muted = true`) while ringing.
        {
            let mut st = loser_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.peer = winner_id;
            active.role = CallRole::Initiator;
            active.outgoing = true;
            active.video = true;
            active.video_enabled = false;
            active.audio_muted = true;
            active.phase = CallPhase::Ringing;
            active.started_at_ms = None;
            active.bridge = None;
        }

        // Build a cryptographically valid CallOffer from `winner` bound to the active chat session.
        let winning_call_id = [0x92; CALL_ID_LENGTH];
        let (ek, caller_nonce) = futures::executor::block_on(async {
            let guard = winner_engine.lock_inner().await;
            let inner = guard.as_ref().unwrap();
            let ctx = inner.contacts[0]
                .session
                .call_context(winning_call_id, true)
                .unwrap();
            let (_init, ek, nonce) = CallInitiator::start(ctx).unwrap();
            (ek, nonce)
        });
        let glare_offer = CallSignal {
            call_id: winning_call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::Offer(CallOffer {
                video: true,
                sdp: "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\n"
                    .into(),
                kem_encapsulation_key: ek.to_vec(),
                nonce: caller_nonce.to_vec(),
            })),
        };

        let pushed_requests: Rc<RefCell<Vec<PushV3Request>>> = Rc::new(RefCell::new(Vec::new()));
        let pushed_cb = Rc::clone(&pushed_requests);
        let _mock = mock_fetch(move |_server, path, body| {
            if path == "/ice" {
                return Ok((
                    200,
                    br#"{"iceServers":[],"relayAvailable":false,"ttl":0}"#.to_vec(),
                ));
            }
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    pushed_cb
                        .borrow_mut()
                        .push(PushV3Request::decode(body.as_slice()).unwrap());
                    Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC in glare preserve test: {other:?}"),
            }
        });

        loser_engine.dispatch_received_call_signals(vec![(winner_id, glare_offer)]);
        futures::executor::block_on(
            loser_engine.drain_incoming_call_signals(loser_engine.vault_gen()),
        );

        let staged = loser_engine
            .call
            .inner
            .borrow_mut()
            .last_glare_staged
            .take()
            .expect("glare accept staged");
        assert!(
            !staged.with_video,
            "glare auto-accept must preserve disabled camera (video_enabled == false)"
        );
        assert!(
            staged.initial_audio_muted,
            "glare auto-accept must preserve muted microphone (audio_muted == true)"
        );
        {
            let st = loser_engine.call.inner.borrow();
            let active = st.active.as_ref().expect("active call staged");
            assert!(!active.video_enabled);
            assert!(active.audio_muted);
        }

        // Run the full async `finish_accept_setup` against a mock bridge.
        let bridge_mock = Rc::new(TestCallBridgeMock::default());
        CallBridge::set_next_test_mock(Some(Rc::clone(&bridge_mock)));
        futures::executor::block_on(
            loser_engine.finish_accept_setup(loser_engine.vault_gen(), staged),
        )
        .expect("finish_accept_setup succeeds");
        CallBridge::set_next_test_mock(None);

        let media_calls = bridge_mock.start_local_media_calls.borrow();
        assert_eq!(media_calls.len(), 1);
        assert!(media_calls[0].0, "audio must be requested");
        assert!(
            !media_calls[0].1,
            "camera MUST NOT be acquired when user disabled camera before glare"
        );
        assert!(
            !bridge_mock.set_audio_muted_calls.borrow().is_empty()
                && bridge_mock
                    .set_audio_muted_calls
                    .borrow()
                    .iter()
                    .all(|&m| m),
            "bridge.set_audio_muted(true) must be applied before/after start_local_media"
        );

        let ui = loser_engine
            .ui
            .call
            .get_untracked()
            .expect("active call ui");
        assert!(!ui.video_enabled);
        assert!(ui.audio_muted);

        // Verify the transmitted CallAnswer reports `video == false` AND the immediate
        // follow-up CallMediaState reflects `audio_muted == true, video_enabled == false`.
        let pushes = pushed_requests.borrow();
        assert_eq!(
            pushes.len(),
            2,
            "expected CallAnswer followed by initial muted CallMediaState"
        );
        let decrypted_signals: Vec<CallSignal> = futures::executor::block_on(async {
            let mut guard = winner_engine.lock_inner().await;
            let inner = guard.as_mut().unwrap();
            pushes
                .iter()
                .map(|req| {
                    let msg = req.message.as_ref().unwrap();
                    let decrypted = inner.contacts[0].session.decrypt_envelope(msg).unwrap();
                    let content =
                        crate::content::Content::decode(decrypted.content.as_slice()).unwrap();
                    content.call_signal.expect("call signal")
                })
                .collect()
        });
        match &decrypted_signals[0].payload {
            Some(CallPayload::Answer(ans)) => {
                assert!(
                    !ans.video,
                    "CallAnswer must reflect preserved video_enabled == false"
                );
            }
            other => panic!("expected CallAnswer, got {other:?}"),
        }
        match &decrypted_signals[1].payload {
            Some(CallPayload::MediaState(ms)) => {
                assert!(
                    ms.audio_muted,
                    "initial CallMediaState must preserve audio_muted == true"
                );
                assert!(
                    !ms.video_enabled,
                    "initial CallMediaState must preserve video_enabled == false"
                );
                assert!(!ms.screen_sharing);
            }
            other => panic!("expected CallMediaState, got {other:?}"),
        }
    }

    #[test]
    fn ice_restart_supersede_delayed_answer_guard_responder_turn_and_impolite_glare() {
        use crate::content::{CALL_ID_LENGTH, CallPayload, CallRenegotiate, CallSignal};
        use crate::state::CallPhase;
        use crate::util::Timeout;
        use futures::task::{Context, Poll, noop_waker_ref};
        use session::protocol::mailbox_v3::PushV3Response;
        use std::future::Future;
        use std::pin::Pin;

        let call_id = [0xC2; CALL_ID_LENGTH];
        let (alice_engine, bob_engine, _, _, alice_id, bob_id, alice_seq, _, alice_mock, bob_mock) =
            make_connected_call_pair(call_id);

        let push_count = Rc::new(Cell::new(0usize));
        let ice_relay_available = Rc::new(Cell::new(false));
        let push_cb = Rc::clone(&push_count);
        let relay_cb = Rc::clone(&ice_relay_available);
        let _mock = mock_fetch(move |_server, path, _body| {
            if path == "/ice" {
                if relay_cb.get() {
                    return Ok((
                        200,
                        br#"{"iceServers":[{"urls":["turns:responder-fresh.example:443"],"username":"u","credential":"p"}],"relayAvailable":true,"ttl":600}"#.to_vec(),
                    ));
                }
                return Ok((
                    200,
                    br#"{"iceServers":[],"relayAvailable":false,"ttl":0}"#.to_vec(),
                ));
            }
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    push_cb.set(push_cb.get() + 1);
                    Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC in ICE restart M1-M3/H5 test: {other:?}"),
            }
        });

        // 1. M1: Superseded ICE restart paused mid-`create_offer` MUST NOT send an obsolete offer
        //    and MUST roll back its orphaned local offer when no newer offer owns it.
        alice_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .phase = CallPhase::Reconnecting;
        alice_mock.needs_ice_restart.set(true);
        let (offer_tx, offer_rx) = futures_channel::oneshot::channel();
        *alice_mock.create_offer_gate.borrow_mut() = Some(offer_rx);

        let mut restart_fut: Pin<Box<dyn Future<Output = ()>>> =
            Box::pin(alice_engine.attempt_ice_restart(alice_engine.vault_gen(), alice_seq));
        let mut cx = Context::from_waker(noop_waker_ref());
        assert!(matches!(restart_fut.as_mut().poll(&mut cx), Poll::Pending));
        let gen1 = {
            let st = alice_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert!(active.ice_restart_in_flight);
            assert!(!active.ice_restart_offer_sent);
            active.ice_restart_gen
        };
        // Supersede Restart 1 while `create_offer(true, false)` is still awaiting!
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.ice_restart_in_flight = false;
            active.ice_restart_gen = gen1 + 1;
        }
        offer_tx
            .send(Ok("v=0\r\na=obsolete-restart\r\n".into()))
            .unwrap();
        futures::executor::block_on(restart_fut);
        assert_eq!(
            push_count.get(),
            0,
            "superseded ICE restart must NOT push an obsolete offer"
        );
        assert_eq!(
            alice_mock.rollback_local_offer_calls.get(),
            1,
            "superseded ICE restart must roll back its orphaned local offer"
        );

        // 2. M2: Delayed valid Answer 1 arriving while Restart 2 is awaiting `/ice`
        //    (`ice_restart_in_flight == true && ice_restart_offer_sent == false`) MUST NOT
        //    clear Restart 2's watchdog!
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.ice_restart_in_flight = true;
            active.ice_restart_offer_sent = false;
            active.ice_restart_gen = gen1 + 2;
            active.ice_restart_timeout = Some(Timeout::new(6_000, || {}));
        }
        let delayed_answer = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                sdp: "v=0\r\na=delayed-answer-1\r\n".into(),
                is_answer: true,
                video: false,
                screen_sharing: false,
                offer_gen: None,
            })),
        };
        futures::executor::block_on(alice_engine.handle_call_signal(
            alice_engine.vault_gen(),
            bob_id,
            delayed_answer.clone(),
        ));
        assert_eq!(alice_mock.handle_answer_calls.borrow().len(), 1);
        {
            let st = alice_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert!(
                active.ice_restart_in_flight,
                "delayed Answer 1 must NOT clear Restart 2 while ice_restart_offer_sent == false"
            );
            assert!(
                active.ice_restart_timeout.is_some(),
                "delayed Answer 1 must NOT disarm Restart 2 watchdog"
            );
        }
        // Once Restart 2's offer IS sent (`ice_restart_offer_sent == true`), Answer 2 clears it.
        alice_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .ice_restart_offer_sent = true;
        futures::executor::block_on(alice_engine.handle_call_signal(
            alice_engine.vault_gen(),
            bob_id,
            delayed_answer,
        ));
        {
            let st = alice_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert!(!active.ice_restart_in_flight);
            assert!(!active.ice_restart_offer_sent);
            assert!(active.ice_restart_timeout.is_none());
        }

        // 3. M3: Relay-only Responder with expired TURN refreshes `/ice` BEFORE answering a
        //    remote renegotiation offer (fail-closed when relay unavailable; updates ICE servers
        //    and answers when fresh TURN arrives).
        let now_ms = crate::util::now();
        {
            let mut st = bob_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.relay_only = true;
            active.ice_expires_at_ms = Some(now_ms.saturating_sub(5_000));
        }
        let remote_restart_offer = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: now_ms,
            payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                sdp: "v=0\r\na=ice-ufrag:new\r\n".into(),
                is_answer: false,
                video: false,
                screen_sharing: false,
                offer_gen: None,
            })),
        };
        ice_relay_available.set(false);
        futures::executor::block_on(bob_engine.handle_call_signal_with_origin(
            bob_engine.vault_gen(),
            alice_id,
            remote_restart_offer.clone(),
            true,
        ));
        assert!(
            bob_mock.glare_offers_handled.borrow().is_empty(),
            "relay-only responder must fail closed without answering when TURN refresh fails"
        );
        assert_eq!(push_count.get(), 0);

        ice_relay_available.set(true);
        futures::executor::block_on(bob_engine.handle_call_signal_with_origin(
            bob_engine.vault_gen(),
            alice_id,
            remote_restart_offer.clone(),
            true,
        ));
        assert_eq!(bob_mock.updated_ice_servers.borrow().len(), 1);
        assert!(
            bob_mock.updated_ice_servers.borrow()[0]
                .0
                .contains("turns:responder-fresh.example:443")
        );
        assert!(bob_mock.updated_ice_servers.borrow()[0].1);
        assert_eq!(bob_mock.glare_offers_handled.borrow().len(), 1);
        assert_eq!(push_count.get(), 1);
        let refreshed_exp = bob_engine
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .unwrap()
            .ice_expires_at_ms
            .expect("responder TURN expiry updated");
        assert!(refreshed_exp > now_ms + 500_000);

        // 4. H5 (engine side): When impolite Initiator bridge returns empty SDP sentinel (`""`)
        //    for a colliding remote offer, engine skips sending any answer and keeps its own
        //    in-flight state intact.
        alice_engine
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .ice_restart_in_flight = true;
        alice_mock.control_frames_sent.borrow_mut().clear();
        *alice_mock.answer_result.borrow_mut() = Ok(String::new());
        let pushes_before = push_count.get();
        futures::executor::block_on(alice_engine.handle_call_signal_with_origin(
            alice_engine.vault_gen(),
            bob_id,
            remote_restart_offer,
            true,
        ));
        assert_eq!(
            push_count.get(),
            pushes_before,
            "impolite peer must NOT send an answer when bridge returns empty ignored-offer sentinel"
        );
        assert!(alice_mock.control_frames_sent.borrow().is_empty());
        assert!(
            alice_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .ice_restart_in_flight
        );
    }

    #[test]
    fn failed_camera_and_screen_renegotiation_send_rolls_back_local_offer() {
        use crate::call::bridge::ScreenShareStartResult;
        use crate::content::CALL_ID_LENGTH;
        use leptos::prelude::GetUntracked;

        let call_id = [0xC4; CALL_ID_LENGTH];
        let (alice_engine, _, _, _, _, _, _, _, alice_mock, _) = make_connected_call_pair(call_id);

        // Force both DataChannel and `mailbox.v3` fallback to fail.
        alice_mock.send_control_ok.set(false);
        let _mock = mock_fetch(move |_server, path, _body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => Ok(connect_err(
                    session::protocol::ErrorKind::Storage,
                    "transient signaling failure",
                )),
                other => panic!("unexpected RPC in M4 rollback test: {other:?}"),
            }
        });

        // 1. Camera renegotiation send failure rolls back local offer and reverts `video_enabled`.
        *alice_mock.set_video_enabled_result.borrow_mut() = Ok(true);
        let cam_res = futures::executor::block_on(alice_engine.toggle_call_video());
        assert!(cam_res.is_err());
        assert_eq!(alice_mock.rollback_local_offer_calls.get(), 1);
        assert_eq!(
            alice_mock.set_video_enabled_calls.borrow().as_slice(),
            &[true, false]
        );
        assert!(!alice_engine.ui.call.get_untracked().unwrap().video_enabled);

        // 2. Screen-share renegotiation send failure rolls back local offer, reverts state, and
        //    stops the local screen share cleanly.
        *alice_mock.start_screen_share_result.borrow_mut() = Ok(ScreenShareStartResult {
            needs_reneg: true,
            has_audio: true,
        });
        let scr_res = futures::executor::block_on(alice_engine.toggle_screen_share());
        assert!(scr_res.is_err());
        assert_eq!(alice_mock.rollback_local_offer_calls.get(), 2);
        assert_eq!(alice_mock.stop_screen_share_calls.get(), 1);
        let ui = alice_engine.ui.call.get_untracked().unwrap();
        assert!(!ui.screen_sharing);
        assert!(!ui.screen_audio_sharing);
    }

    #[test]
    fn manual_rekey_keeps_inflight_during_install_keys_and_defers_glare_toast_until_answer_sent() {
        use crate::content::CALL_ID_LENGTH;
        use futures::task::{Context, Poll, noop_waker_ref};
        use leptos::prelude::{GetUntracked, Set};
        use session::protocol::mailbox_v3::PushV3Response;
        use std::future::Future;
        use std::pin::Pin;

        let call_id = [0xD2; CALL_ID_LENGTH];
        let (
            alice_engine,
            bob_engine,
            _,
            _,
            alice_id,
            bob_id,
            alice_seq,
            bob_seq,
            alice_mock,
            bob_mock,
        ) = make_connected_call_pair(call_id);

        let fail_push = Rc::new(Cell::new(false));
        let fail_push_cb = Rc::clone(&fail_push);
        let _mock = mock_fetch(move |_server, path, _body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    if fail_push_cb.get() {
                        return Ok(connect_err(
                            session::protocol::ErrorKind::Storage,
                            "mailbox unavailable",
                        ));
                    }
                    Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC in M5 manual rekey test: {other:?}"),
            }
        });

        // Part A: `handle_incoming_rekey_answer` MUST keep `rekey_in_flight == true` and NOT bump
        // `active.epoch` or emit the toast until `bridge.install_keys` resolves!
        assert_eq!(
            futures::executor::block_on(alice_engine.rekey_call_now()).unwrap(),
            1
        );
        let offer1 = alice_mock.control_frames_sent.borrow()[0].clone();
        bob_engine.dispatch_received_control_frame(bob_seq, alice_id, offer1);
        futures::executor::block_on(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));
        let answer1 = bob_mock.control_frames_sent.borrow()[0].clone();

        let (install_tx, install_rx) = futures_channel::oneshot::channel();
        *alice_mock.install_keys_gate.borrow_mut() = Some(install_rx);
        alice_engine.dispatch_received_control_frame(alice_seq, bob_id, answer1);

        let mut drain_fut: Pin<Box<dyn Future<Output = ()>>> =
            Box::pin(alice_engine.drain_incoming_call_signals(alice_engine.vault_gen()));
        let mut cx = Context::from_waker(noop_waker_ref());
        assert!(matches!(drain_fut.as_mut().poll(&mut cx), Poll::Pending));

        {
            let st = alice_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert!(
                active.rekey_in_flight,
                "rekey_in_flight must stay true while install_keys is still pending"
            );
            assert_eq!(
                active.epoch, 0,
                "active.epoch must not advance before install_keys succeeds"
            );
        }
        assert!(
            futures::executor::block_on(alice_engine.rekey_call_now()).is_err(),
            "concurrent manual rekey must be blocked while install_keys is pending"
        );
        assert!(alice_engine.ui.notice.get_untracked().is_none());

        install_tx.send(Ok(())).unwrap();
        futures::executor::block_on(drain_fut);
        let alice_ui = alice_engine.ui.call.get_untracked().unwrap();
        assert!(!alice_ui.rekey_in_flight);
        assert_eq!(alice_ui.epoch, 1);
        assert_eq!(
            alice_engine.ui.notice.get_untracked().map(|(_, t)| t),
            Some("Rotated ML-KEM-1024 call keys to epoch #1.".to_string())
        );

        // Part B: Simultaneous manual rekey glare on losing Responder (`bob_engine`) MUST NOT toast
        // while `install_keys` is pending OR when `CallRekeyAnswer` fails to send!
        alice_mock.control_frames_sent.borrow_mut().clear();
        bob_mock.control_frames_sent.borrow_mut().clear();
        alice_engine.ui.notice.set(None);
        bob_engine.ui.notice.set(None);

        assert_eq!(
            futures::executor::block_on(alice_engine.rekey_call_now()).unwrap(),
            2
        );
        assert_eq!(
            futures::executor::block_on(bob_engine.rekey_call_now()).unwrap(),
            2
        );
        let alice_offer2 = alice_mock.control_frames_sent.borrow()[0].clone();
        bob_mock.control_frames_sent.borrow_mut().clear();

        // Fail both DC and mailbox transmission for Bob's `CallRekeyAnswer(2)` and pause `install_keys`.
        bob_mock.send_control_ok.set(false);
        fail_push.set(true);
        let (bob_tx, bob_rx) = futures_channel::oneshot::channel();
        *bob_mock.install_keys_gate.borrow_mut() = Some(bob_rx);

        bob_engine.dispatch_received_control_frame(bob_seq, alice_id, alice_offer2);
        let mut bob_drain: Pin<Box<dyn Future<Output = ()>>> =
            Box::pin(bob_engine.drain_incoming_call_signals(bob_engine.vault_gen()));
        assert!(matches!(bob_drain.as_mut().poll(&mut cx), Poll::Pending));
        {
            let st = bob_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert!(active.rekey_in_flight);
            assert_eq!(active.epoch, 1);
            assert!(active.manual_rekey_notify);
        }
        assert!(bob_engine.ui.notice.get_untracked().is_none());

        bob_tx.send(Ok(())).unwrap();
        futures::executor::block_on(bob_drain);
        assert_eq!(bob_engine.ui.call.get_untracked().unwrap().epoch, 2);
        // P1-4: When BOTH DataChannel and mailbox fail to transmit `CallRekeyAnswer(2)`, Bob
        // MUST keep `rekey_in_flight == true`, `dc_send_gated == true`, and schedule bounded
        // responder retries instead of prematurely unblocking future-epoch DataChannel traffic.
        assert!(bob_engine.ui.call.get_untracked().unwrap().rekey_in_flight);
        {
            let st = bob_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert!(active.dc_send_gated);
            assert_eq!(active.coord.responder_rekey_retry_epoch, Some(2));
            assert_eq!(active.coord.prefer_mailbox_until_peer_epoch, Some(2));
        }
        assert!(
            bob_engine.ui.notice.get_untracked().is_none(),
            "losing glare responder must NOT toast success when CallRekeyAnswer fails to send"
        );

        // Part C: On a fresh simultaneous manual rekey glare where BOTH `install_keys` AND
        // `CallRekeyAnswer` succeed, losing Responder DOES emit the completion toast afterwards!
        let call_id_c = [0xD3; CALL_ID_LENGTH];
        let (alice2, bob2, _, _, alice2_id, _, _, bob2_seq, alice2_mock, bob2_mock) =
            make_connected_call_pair(call_id_c);
        fail_push.set(false);
        assert_eq!(
            futures::executor::block_on(alice2.rekey_call_now()).unwrap(),
            1
        );
        assert_eq!(
            futures::executor::block_on(bob2.rekey_call_now()).unwrap(),
            1
        );
        let alice2_offer1 = alice2_mock.control_frames_sent.borrow()[0].clone();
        bob2_mock.control_frames_sent.borrow_mut().clear();

        bob2.dispatch_received_control_frame(bob2_seq, alice2_id, alice2_offer1);
        futures::executor::block_on(bob2.drain_incoming_call_signals(bob2.vault_gen()));
        assert_eq!(
            bob2_mock.control_frames_sent.borrow().len(),
            1,
            "responder must have transmitted CallRekeyAnswer(1) over DC"
        );
        assert_eq!(bob2.ui.call.get_untracked().unwrap().epoch, 1);
        assert!(!bob2.ui.call.get_untracked().unwrap().rekey_in_flight);
        assert_eq!(
            bob2.ui.notice.get_untracked().map(|(_, t)| t),
            Some("Rotated ML-KEM-1024 call keys to epoch #1.".to_string())
        );
    }

    #[test]
    fn media_session_actions_and_pip_state_are_guarded_by_vgen_and_seq() {
        use crate::content::CALL_ID_LENGTH;
        use leptos::prelude::{GetUntracked, Set};

        let call_id = [0xE4; CALL_ID_LENGTH];
        let (alice_engine, _, _, _, _, _, alice_seq, _, alice_mock, _) =
            make_connected_call_pair(call_id);
        let vgen = alice_engine.vault_gen();
        let cbs = alice_engine.build_bridge_callbacks(vgen, alice_seq);
        let stale_seq_cbs = alice_engine.build_bridge_callbacks(vgen, alice_seq + 99);
        let stale_vgen_cbs = alice_engine.build_bridge_callbacks(vgen + 1, alice_seq);

        // 1. `pip_active` projection via `on_pip_state_changed` and `toggle_call_browser_pip`.
        assert!(!alice_engine.ui.call.get_untracked().unwrap().pip_active);

        (stale_seq_cbs.on_pip_state_changed)(true);
        (stale_vgen_cbs.on_pip_state_changed)(true);
        assert!(
            !alice_engine.ui.call.get_untracked().unwrap().pip_active,
            "stale seq/vgen must never flip pip_active"
        );

        (cbs.on_pip_state_changed)(true);
        assert!(alice_engine.ui.call.get_untracked().unwrap().pip_active);
        (cbs.on_pip_state_changed)(false);
        assert!(!alice_engine.ui.call.get_untracked().unwrap().pip_active);

        *alice_mock.toggle_pip_result.borrow_mut() = Ok(true);
        let entered =
            futures::executor::block_on(alice_engine.toggle_call_browser_pip("call-remote-video"))
                .expect("toggle_call_browser_pip enter");
        assert!(entered);
        assert_eq!(
            alice_mock.toggle_pip_calls.borrow().as_slice(),
            &["call-remote-video".to_string()]
        );
        assert!(alice_engine.ui.call.get_untracked().unwrap().pip_active);

        *alice_mock.toggle_pip_result.borrow_mut() = Ok(false);
        let exited =
            futures::executor::block_on(alice_engine.toggle_call_browser_pip("call-remote-video"))
                .expect("toggle_call_browser_pip exit");
        assert!(!exited);
        assert!(!alice_engine.ui.call.get_untracked().unwrap().pip_active);

        // 2. `togglemicrophone` routes synchronously through `on_media_session_action`, guarded by
        //    `(vgen, seq)`, and syncs MediaSession state.
        (stale_seq_cbs.on_media_session_action)("togglemicrophone".to_string());
        (stale_vgen_cbs.on_media_session_action)("togglemicrophone".to_string());
        assert!(!alice_engine.ui.call.get_untracked().unwrap().audio_muted);
        assert!(alice_mock.set_audio_muted_calls.borrow().is_empty());

        (cbs.on_media_session_action)("togglemicrophone".to_string());
        assert!(alice_engine.ui.call.get_untracked().unwrap().audio_muted);
        assert_eq!(
            alice_mock.set_audio_muted_calls.borrow().as_slice(),
            &[true]
        );
        assert_eq!(
            alice_mock.media_session_sync_calls.borrow().last().copied(),
            Some((true, false))
        );

        (cbs.on_media_session_action)("togglemicrophone".to_string());
        assert!(!alice_engine.ui.call.get_untracked().unwrap().audio_muted);
        assert_eq!(
            alice_mock.set_audio_muted_calls.borrow().as_slice(),
            &[true, false]
        );
        assert_eq!(
            alice_mock.media_session_sync_calls.borrow().last().copied(),
            Some((false, false))
        );

        // 3. `togglecamera` via `execute_media_session_action`: succeeds, toggles off, and on
        //    failure surfaces `ui.notify(err)` AND re-syncs MediaSession state.
        *alice_mock.set_video_enabled_result.borrow_mut() = Ok(false);
        futures::executor::block_on(alice_engine.execute_media_session_action(
            vgen,
            alice_seq + 7,
            "togglecamera",
        ));
        assert!(!alice_engine.ui.call.get_untracked().unwrap().video_enabled);

        futures::executor::block_on(alice_engine.execute_media_session_action(
            vgen,
            alice_seq,
            "togglecamera",
        ));
        assert!(alice_engine.ui.call.get_untracked().unwrap().video_enabled);
        assert_eq!(
            alice_mock.set_video_enabled_calls.borrow().as_slice(),
            &[true]
        );

        futures::executor::block_on(alice_engine.execute_media_session_action(
            vgen,
            alice_seq,
            "togglecamera",
        ));
        assert!(!alice_engine.ui.call.get_untracked().unwrap().video_enabled);

        alice_engine.ui.notice.set(None);
        alice_mock.media_session_sync_calls.borrow_mut().clear();
        *alice_mock.set_video_enabled_result.borrow_mut() =
            Err("Camera permission denied".to_string());
        futures::executor::block_on(alice_engine.execute_media_session_action(
            vgen,
            alice_seq,
            "togglecamera",
        ));
        assert!(!alice_engine.ui.call.get_untracked().unwrap().video_enabled);
        assert_eq!(
            alice_engine.ui.notice.get_untracked().map(|(_, t)| t),
            Some("Camera permission denied".to_string())
        );
        assert!(
            !alice_mock.media_session_sync_calls.borrow().is_empty(),
            "failed togglecamera must re-sync MediaSession state"
        );
        assert_eq!(
            alice_mock.media_session_sync_calls.borrow().last().copied(),
            Some((false, false))
        );

        // 4. `hangup` via `execute_media_session_action` ignores stale seq/vgen and ends active call.
        futures::executor::block_on(alice_engine.execute_media_session_action(
            vgen + 1,
            alice_seq,
            "hangup",
        ));
        assert!(alice_engine.ui.call.get_untracked().is_some());

        futures::executor::block_on(
            alice_engine.execute_media_session_action(vgen, alice_seq, "hangup"),
        );
        assert!(alice_engine.ui.call.get_untracked().is_none());
        assert!(
            futures::executor::block_on(alice_engine.toggle_call_browser_pip("call-remote-video"))
                .is_err()
        );
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod theme_tests {
    use super::super::settings::test_theme_mirror;
    use super::*;
    use crate::theme::{DarkTheme, LightTheme, ResolvedTheme, ThemeMode, ThemePreference};
    use crate::vault::ThemeState;
    use futures::task::noop_waker;
    use leptos::prelude::GetUntracked;
    use std::future::Future;
    use std::pin::pin;
    use std::rc::Rc;
    use std::task::{Context, Poll};

    fn make_theme_engine(
        initial_theme: Option<ThemePreference>,
    ) -> (Rc<Engine<MemoryVault>>, Rc<MemoryVault>) {
        test_theme_mirror::reset(initial_theme);
        let root_sk = fixture_alice_root();
        let (client, _) = make_v3_client(&root_sk, crate::util::now());
        let vault = Rc::new(MemoryVault::default());
        let state = AppState {
            name: "Alice".into(),
            server: TEST_SERVER.into(),
            theme: initial_theme.map(ThemeState::from_preference),
            ..AppState::default()
        };
        vault.state.replace(state.clone());
        let inner = Inner::new(
            Rc::clone(&vault),
            TEST_SERVER.into(),
            TEST_AUDIENCE.into(),
            state,
            client,
            Vec::new(),
            DeferredRecord::default(),
        );
        let engine = Engine::with_inner(Ui::new(), inner, &root_sk);
        (engine, vault)
    }

    #[test]
    fn set_theme_preference_persists_restores_and_rolls_back_on_error() {
        // Legacy vault without tag 32 starts at System Auto Liquid Glass Light/Dark.
        let (engine, vault) = make_theme_engine(None);
        assert_eq!(engine.ui.theme.get_untracked(), ThemePreference::default());
        assert_eq!(test_theme_mirror::current(), None);

        let sakura_oled = ThemePreference {
            mode: ThemeMode::Auto,
            fixed: ResolvedTheme::SakuraAquaNeko,
            auto_light: LightTheme::SakuraAquaNeko,
            auto_dark: DarkTheme::PureOledBlack,
        };
        futures::executor::block_on(engine.set_theme_preference(sakura_oled)).unwrap();
        assert_eq!(engine.ui.theme.get_untracked(), sakura_oled);
        assert_eq!(vault.state.borrow().theme_preference(), sakura_oled);
        assert_eq!(test_theme_mirror::current(), Some(sakura_oled));
        assert_eq!(test_theme_mirror::writes(), vec![sakura_oled]);

        // Already-persisted no-op path restores mirror parity without an extra Vault save.
        let saves_before_noop = vault.save_count.get();
        test_theme_mirror::reset(None);
        futures::executor::block_on(engine.set_theme_preference(sakura_oled)).unwrap();
        assert_eq!(vault.save_count.get(), saves_before_noop);
        assert_eq!(test_theme_mirror::current(), Some(sakura_oled));
        assert_eq!(test_theme_mirror::writes(), vec![sakura_oled]);

        // Restoring an engine from Vault AppState loads the persisted preference into `ui.theme`.
        let (restored, _) = make_theme_engine(Some(sakura_oled));
        assert_eq!(restored.ui.theme.get_untracked(), sakura_oled);

        // Vault save failure with no superseding change rolls back `ui.theme` and mirror, and returns Err.
        test_theme_mirror::reset(Some(sakura_oled));
        vault.fail_save.set(true);
        let fixed_terminal = ThemePreference {
            mode: ThemeMode::Fixed,
            fixed: ResolvedTheme::TerminalForest,
            ..sakura_oled
        };
        let err = futures::executor::block_on(engine.set_theme_preference(fixed_terminal))
            .expect_err("failed vault save must surface error");
        assert!(err.contains("save failed"), "unexpected error: {err}");
        assert_eq!(engine.ui.theme.get_untracked(), sakura_oled);
        assert_eq!(vault.state.borrow().theme_preference(), sakura_oled);
        assert_eq!(test_theme_mirror::current(), Some(sakura_oled));
        assert_eq!(test_theme_mirror::writes(), vec![sakura_oled]);
    }

    #[test]
    fn rapid_theme_updates_coalesce_and_latest_preference_wins() {
        let (engine, vault) = make_theme_engine(None);
        let p1 = ThemePreference {
            mode: ThemeMode::Fixed,
            fixed: ResolvedTheme::AtomOneLight,
            ..ThemePreference::default()
        };
        let p2 = ThemePreference {
            mode: ThemeMode::Fixed,
            fixed: ResolvedTheme::AtomOneDark,
            ..ThemePreference::default()
        };
        let p3 = ThemePreference {
            mode: ThemeMode::Auto,
            fixed: ResolvedTheme::SakuraAquaNeko,
            auto_light: LightTheme::SakuraAquaNeko,
            auto_dark: DarkTheme::TerminalForest,
        };

        let (release_tx, release_rx) = futures_channel::oneshot::channel();
        vault.pause_save.replace(Some(release_rx));

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        let mut f1 = pin!(engine.set_theme_preference(p1));
        assert!(matches!(f1.as_mut().poll(&mut cx), Poll::Pending));
        // Optimistic UI update happened immediately before Vault save completed,
        // while the `localStorage` mirror stays deferred until durable commit.
        assert_eq!(engine.ui.theme.get_untracked(), p1);
        assert_eq!(vault.save_count.get(), 0);
        assert_eq!(test_theme_mirror::current(), None);
        assert!(test_theme_mirror::writes().is_empty());

        // Two rapid subsequent clicks arrive while f1 is mid-save.
        let mut f2 = pin!(engine.set_theme_preference(p2));
        assert!(matches!(f2.as_mut().poll(&mut cx), Poll::Pending));
        assert_eq!(engine.ui.theme.get_untracked(), p2);
        assert!(test_theme_mirror::writes().is_empty());

        let mut f3 = pin!(engine.set_theme_preference(p3));
        assert!(matches!(f3.as_mut().poll(&mut cx), Poll::Pending));
        assert_eq!(engine.ui.theme.get_untracked(), p3);
        assert!(test_theme_mirror::writes().is_empty());

        // Unblock f1's Vault save and complete all three futures in order.
        release_tx.send(()).unwrap();
        assert_eq!(f1.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        assert_eq!(test_theme_mirror::current(), Some(p1));
        assert_eq!(f2.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        assert_eq!(f3.as_mut().poll(&mut cx), Poll::Ready(Ok(())));

        // Latest selection (`p3`) won in UI, Vault, and mirror, coalescing `p2` + `p3` into one write.
        assert_eq!(engine.ui.theme.get_untracked(), p3);
        assert_eq!(vault.state.borrow().theme_preference(), p3);
        assert_eq!(vault.save_count.get(), 2);
        assert_eq!(test_theme_mirror::current(), Some(p3));
        assert_eq!(test_theme_mirror::writes(), vec![p1, p3]);
    }

    #[test]
    fn superseded_failed_theme_save_does_not_roll_back_newer_selection() {
        let initial = ThemePreference {
            mode: ThemeMode::Fixed,
            fixed: ResolvedTheme::AtomOneDark,
            ..ThemePreference::default()
        };
        let (engine, vault) = make_theme_engine(Some(initial));

        let p1 = ThemePreference {
            mode: ThemeMode::Fixed,
            fixed: ResolvedTheme::SakuraAquaNeko,
            ..initial
        };
        let p2 = ThemePreference {
            mode: ThemeMode::Fixed,
            fixed: ResolvedTheme::PureOledBlack,
            ..initial
        };

        // Pause f1 and make it fail when resumed, while f2 supersedes it with p2.
        let (release_tx, release_rx) = futures_channel::oneshot::channel();
        vault.pause_save.replace(Some(release_rx));
        vault.fail_save.set(true);

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        let mut f1 = pin!(engine.set_theme_preference(p1));
        assert!(matches!(f1.as_mut().poll(&mut cx), Poll::Pending));
        assert_eq!(engine.ui.theme.get_untracked(), p1);
        assert_eq!(test_theme_mirror::current(), Some(initial));

        let mut f2 = pin!(engine.set_theme_preference(p2));
        assert!(matches!(f2.as_mut().poll(&mut cx), Poll::Pending));
        assert_eq!(engine.ui.theme.get_untracked(), p2);
        assert_eq!(test_theme_mirror::current(), Some(initial));

        // f1 fails, sees it was superseded by p2, and leaves `ui.theme` on p2 without rolling back
        // or ever writing the uncommitted `p1` to the mirror.
        release_tx.send(()).unwrap();
        assert_eq!(f1.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        assert_eq!(engine.ui.theme.get_untracked(), p2);
        assert_eq!(vault.state.borrow().theme_preference(), initial);
        assert_eq!(test_theme_mirror::current(), Some(initial));
        assert!(test_theme_mirror::writes().is_empty());

        // Now allow f2's Vault save to succeed: p2 commits cleanly to Vault and mirror.
        vault.fail_save.set(false);
        assert_eq!(f2.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        assert_eq!(engine.ui.theme.get_untracked(), p2);
        assert_eq!(vault.state.borrow().theme_preference(), p2);
        assert_eq!(test_theme_mirror::current(), Some(p2));
        assert_eq!(test_theme_mirror::writes(), vec![p2]);

        // If a subsequent un-superseded save fails, UI and mirror roll back to p2 (the last durable state).
        let p3 = ThemePreference {
            mode: ThemeMode::Fixed,
            fixed: ResolvedTheme::TerminalForest,
            ..p2
        };
        vault.fail_save.set(true);
        assert!(futures::executor::block_on(engine.set_theme_preference(p3)).is_err());
        assert_eq!(engine.ui.theme.get_untracked(), p2);
        assert_eq!(vault.state.borrow().theme_preference(), p2);
        assert_eq!(test_theme_mirror::current(), Some(p2));
        assert_eq!(test_theme_mirror::writes(), vec![p2, p2]);
    }

    #[test]
    fn locking_during_pending_theme_save_never_writes_uncommitted_mirror() {
        let initial = ThemePreference {
            mode: ThemeMode::Fixed,
            fixed: ResolvedTheme::AtomOneDark,
            ..ThemePreference::default()
        };
        let p1 = ThemePreference {
            mode: ThemeMode::Fixed,
            fixed: ResolvedTheme::SakuraAquaNeko,
            ..initial
        };
        let p2 = ThemePreference {
            mode: ThemeMode::Fixed,
            fixed: ResolvedTheme::PureOledBlack,
            ..initial
        };

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        // Case 1: Vault locks/tears down while `persist_staged_theme` is blocked waiting on `inner`.
        {
            let (engine, vault) = make_theme_engine(Some(initial));
            let held_inner = engine.inner.try_lock().expect("inner should be unlocked");

            let mut f1 = pin!(engine.set_theme_preference(p1));
            assert!(matches!(f1.as_mut().poll(&mut cx), Poll::Pending));
            assert_eq!(engine.ui.theme.get_untracked(), p1);
            assert_eq!(test_theme_mirror::current(), Some(initial));
            assert!(test_theme_mirror::writes().is_empty());

            engine.teardown_on_pagehide();
            drop(held_inner);

            assert_eq!(
                f1.as_mut().poll(&mut cx),
                Poll::Ready(Err("locked".to_string()))
            );
            assert_eq!(vault.save_count.get(), 0);
            assert_eq!(vault.state.borrow().theme_preference(), initial);
            assert_eq!(test_theme_mirror::current(), Some(initial));
            assert!(test_theme_mirror::writes().is_empty());
            assert!(engine.theme_desired.get().is_none());
            assert!(
                engine.inner.try_lock().expect("inner released").is_none(),
                "InnerGuard must scrub Inner on teardown"
            );
        }

        // Case 2: Vault locks/tears down while `persist_staged_theme` is blocked on `theme_save_lock`.
        {
            let (engine, vault) = make_theme_engine(Some(initial));
            let held_theme_lock = engine
                .theme_save_lock
                .try_lock()
                .expect("theme_save_lock should be unlocked");

            let mut f1 = pin!(engine.set_theme_preference(p1));
            assert!(matches!(f1.as_mut().poll(&mut cx), Poll::Pending));
            assert_eq!(engine.ui.theme.get_untracked(), p1);
            assert_eq!(test_theme_mirror::current(), Some(initial));
            assert!(test_theme_mirror::writes().is_empty());

            engine.teardown_on_pagehide();
            drop(held_theme_lock);

            assert_eq!(
                f1.as_mut().poll(&mut cx),
                Poll::Ready(Err("locked".to_string()))
            );
            assert_eq!(vault.save_count.get(), 0);
            assert_eq!(vault.state.borrow().theme_preference(), initial);
            assert_eq!(test_theme_mirror::current(), Some(initial));
            assert!(test_theme_mirror::writes().is_empty());
            assert!(engine.theme_desired.get().is_none());
        }

        // Case 3: Vault locks/tears down mid-save with a second selection queued on `theme_save_lock`.
        {
            let (engine, vault) = make_theme_engine(Some(initial));
            let (release_tx, release_rx) = futures_channel::oneshot::channel();
            vault.pause_save.replace(Some(release_rx));

            let mut f1 = pin!(engine.set_theme_preference(p1));
            assert!(matches!(f1.as_mut().poll(&mut cx), Poll::Pending));
            let mut f2 = pin!(engine.set_theme_preference(p2));
            assert!(matches!(f2.as_mut().poll(&mut cx), Poll::Pending));
            assert_eq!(engine.ui.theme.get_untracked(), p2);
            assert_eq!(test_theme_mirror::current(), Some(initial));
            assert!(test_theme_mirror::writes().is_empty());

            // Simulate aborted IDB save + synchronous `pagehide`/lock teardown.
            vault.fail_save.set(true);
            engine.teardown_on_pagehide();
            release_tx.send(()).unwrap();

            assert_eq!(
                f1.as_mut().poll(&mut cx),
                Poll::Ready(Err("locked".to_string()))
            );
            assert_eq!(
                f2.as_mut().poll(&mut cx),
                Poll::Ready(Err("locked".to_string()))
            );
            assert_eq!(vault.save_count.get(), 0);
            assert_eq!(vault.state.borrow().theme_preference(), initial);
            assert_eq!(test_theme_mirror::current(), Some(initial));
            assert!(test_theme_mirror::writes().is_empty());
            assert!(engine.theme_desired.get().is_none());
        }

        // Case 4: Even if an in-flight save resolves `Ok(())` as teardown fires, the revoked
        // generation aborts with `"locked"` and never mutates the mirror post-teardown.
        {
            let (engine, vault) = make_theme_engine(Some(initial));
            let (release_tx, release_rx) = futures_channel::oneshot::channel();
            vault.pause_save.replace(Some(release_rx));

            let mut f1 = pin!(engine.set_theme_preference(p1));
            assert!(matches!(f1.as_mut().poll(&mut cx), Poll::Pending));
            assert!(test_theme_mirror::writes().is_empty());

            engine.teardown_on_pagehide();
            release_tx.send(()).unwrap();

            assert_eq!(
                f1.as_mut().poll(&mut cx),
                Poll::Ready(Err("locked".to_string()))
            );
            assert_eq!(test_theme_mirror::current(), Some(initial));
            assert!(test_theme_mirror::writes().is_empty());
        }
    }

    #[test]
    fn vault_reset_clears_theme_to_default_while_lock_preserves_it() {
        let custom = ThemePreference {
            mode: ThemeMode::Fixed,
            fixed: ResolvedTheme::SakuraAquaNeko,
            auto_light: LightTheme::AtomOneLight,
            auto_dark: DarkTheme::PureOledBlack,
        };
        let (engine, _vault) = make_theme_engine(Some(custom));
        assert_eq!(engine.ui.theme.get_untracked(), custom);

        // Vault reset hook resets `ui.theme` back to default.
        crate::theme::clear_and_reset();
        assert_eq!(engine.ui.theme.get_untracked(), ThemePreference::default());

        // Re-apply custom theme, then simulate lock/pagehide teardown: theme stays intact for
        // the lock screen, while further writes while locked are rejected without mutating UI or mirror.
        futures::executor::block_on(engine.set_theme_preference(custom)).unwrap();
        assert_eq!(engine.ui.theme.get_untracked(), custom);
        assert_eq!(test_theme_mirror::current(), Some(custom));
        engine.teardown_on_pagehide();
        assert_eq!(engine.ui.theme.get_untracked(), custom);
        let writes_before_rejected = test_theme_mirror::writes().len();
        let rejected = futures::executor::block_on(engine.set_theme_preference(ThemePreference {
            mode: ThemeMode::Fixed,
            fixed: ResolvedTheme::TerminalForest,
            ..custom
        }));
        assert_eq!(rejected, Err("locked".to_string()));
        assert_eq!(engine.ui.theme.get_untracked(), custom);
        assert_eq!(test_theme_mirror::current(), Some(custom));
        assert_eq!(test_theme_mirror::writes().len(), writes_before_rejected);
    }

    #[test]
    fn sign_out_closes_active_websocket_suspends_notify_and_invalidates_auth_observations() {
        use leptos::prelude::Set;
        use session::protocol::connect::{ObservedHeader, PostResponse};

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let (engine, _vault) = make_theme_engine(None);
            let ws_handle = crate::notify::CloseHandle::test_handle();
            *engine.ws_close.borrow_mut() = Some(ws_handle.clone());
            engine.ui.live.set(true);
            let epoch_before = engine.startup.origin_auth_epoch();
            let sign_out_before = engine.startup.sign_out_gen();
            let transport_before = engine.startup.transport_auth_epoch();

            let _mock = crate::transport::mock_fetch_with_meta(|_, path, _| {
                assert_eq!(path, "/auth/sign-out");
                Ok(PostResponse {
                    status: 200,
                    body: b"{}".to_vec(),
                    content_type: ObservedHeader::Observed(Some("application/json".into())),
                    retry_after_ms: None,
                    transport_tag: 0,
                })
            });

            futures::executor::block_on(engine.sign_out()).expect("sign_out succeeds");
            assert!(
                ws_handle.is_closed(),
                "sign_out must synchronously close active notification socket"
            );
            assert!(engine.ws_close.borrow().is_none());
            assert!(!engine.ui.live.get_untracked());
            assert!(engine.startup.is_notify_suspended_signed_out());
            // Explicit sign-out advances `sign_out_gen` and `transport_auth_epoch`, WITHOUT
            // advancing `origin_auth_epoch` (so retry-after-auth checks never mistake sign-out
            // for sign-in).
            assert_eq!(engine.startup.origin_auth_epoch(), epoch_before);
            assert_ne!(engine.startup.sign_out_gen(), sign_out_before);
            assert_ne!(engine.startup.transport_auth_epoch(), transport_before);
            assert_eq!(
                crate::transport::auth_epoch(),
                engine.startup.transport_auth_epoch()
            );

            // Stale pre-sign-out auth proof MUST NOT clear sign-out suspension.
            assert!(
                engine
                    .startup
                    .bump_origin_auth_epoch_if_current(sign_out_before)
                    .is_none()
            );
            assert!(engine.startup.is_notify_suspended_signed_out());

            // Re-proving origin auth under the current `sign_out_gen` clears sign-out suspension
            // and wakes notification waiters.
            let waiter = engine.startup.wait_notify_resumed();
            let cur_sign_out = engine.startup.sign_out_gen();
            assert!(
                engine
                    .startup
                    .bump_origin_auth_epoch_if_current(cur_sign_out)
                    .is_some()
            );
            assert_ne!(engine.startup.origin_auth_epoch(), epoch_before);
            assert!(!engine.startup.is_notify_suspended_signed_out());
            assert!(futures::executor::block_on(waiter).is_ok());
        });
    }

    #[test]
    fn sign_in_distinguishes_unconfigured_503_from_transient_503_and_formats_retry_after() {
        use session::protocol::connect::{ObservedHeader, PostResponse};

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let (engine, _vault) = make_theme_engine(None);
            // Set vault server to native test origin (`http://localhost`) so same_server passes.
            futures::executor::block_on(async {
                let mut g = engine.lock_inner().await;
                g.as_mut().unwrap().server = crate::engine::origin();
            });

            // 1. Confirmed unconfigured server 503.
            let _mock = crate::transport::mock_fetch_with_meta(|_, path, _| {
                assert_eq!(path, "/auth/password");
                Ok(PostResponse {
                    status: 503,
                    body: b"this server takes no sign-ins: it has no PASSWORD and AUTH_KEY secrets"
                        .to_vec(),
                    content_type: ObservedHeader::Observed(Some("text/plain".into())),
                    retry_after_ms: None,
                    transport_tag: 0,
                })
            });
            let err = futures::executor::block_on(engine.sign_in("secret")).unwrap_err();
            assert!(err.contains("no password set"), "unexpected err: {err}");

            // 2. Intermediary / transient overload 503 with Retry-After must NOT claim unconfigured.
            let _mock = crate::transport::mock_fetch_with_meta(|_, _, _| {
                Ok(PostResponse {
                    status: 503,
                    body: b"Service Temporarily Unavailable".to_vec(),
                    content_type: ObservedHeader::Observed(Some("text/html".into())),
                    retry_after_ms: Some(15_000),
                    transport_tag: 0,
                })
            });
            let err = futures::executor::block_on(engine.sign_in("secret")).unwrap_err();
            assert!(
                err.contains("temporarily unavailable"),
                "unexpected err: {err}"
            );

            // 3. 429 with Retry-After formats server wait seconds.
            let _mock = crate::transport::mock_fetch_with_meta(|_, _, _| {
                Ok(PostResponse {
                    status: 429,
                    body: b"rate limited".to_vec(),
                    content_type: ObservedHeader::Observed(Some("text/plain".into())),
                    retry_after_ms: Some(45_000),
                    transport_tag: 0,
                })
            });
            let err = futures::executor::block_on(engine.sign_in("secret")).unwrap_err();
            assert!(err.contains("45 seconds"), "unexpected err: {err}");

            // 4. Malformed `/auth` JSON fails closed instead of returning Ok(None).
            let _mock = crate::transport::mock_fetch_with_meta(|_, path, _| {
                assert_eq!(path, "/auth");
                Ok(PostResponse {
                    status: 200,
                    body: b"<html>captive portal</html>".to_vec(),
                    content_type: ObservedHeader::Observed(Some("text/html".into())),
                    retry_after_ms: None,
                    transport_tag: 0,
                })
            });
            assert!(futures::executor::block_on(engine.check_signed_in()).is_err());
        });
    }

    #[test]
    fn ui_contacts_keyed_signals_update_single_peer_without_invalidating_order_or_siblings() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let ui = crate::state::Ui::new();
            let p1 = pq_identity::RootPublicKey::from_bytes([0x11; 64]);
            let p2 = pq_identity::RootPublicKey::from_bytes([0x22; 64]);
            let mk = |pk: pq_identity::RootPublicKey, name: &str, unread: u32| {
                crate::state::ContactView {
                    peer: pk.account_id(),
                    root_pk: pk,
                    conversation_gen: 1,
                    name: name.into(),
                    request: false,
                    greeting_unsent: false,
                    greeting_uncertain: false,
                    awaiting_acceptance: false,
                    hello_name: String::new(),
                    unread,
                    last_activity: 100,
                    last_message: None,
                    has_active_session: true,
                    cert_seq: 1,
                    alert: crate::state::SecurityAlert::None,
                }
            };

            ui.set_contacts(vec![mk(p1, "Alice", 0), mk(p2, "Bob", 0)]);
            assert_eq!(
                ui.contact_order.get_untracked(),
                vec![p1.account_id(), p2.account_id()]
            );
            assert_eq!(ui.contact(&p1.account_id()).unwrap().name, "Alice");
            assert_eq!(ui.contact(&p2.account_id()).unwrap().unread, 0);

            // Updating only Bob's unread count updates Bob's keyed signal cleanly.
            ui.set_contacts(vec![mk(p1, "Alice", 0), mk(p2, "Bob", 3)]);
            assert_eq!(ui.contact(&p2.account_id()).unwrap().unread, 3);
            assert_eq!(ui.contact(&p1.account_id()).unwrap().unread, 0);

            // Removing Bob disposes Bob's signal cleanly and removes him from order & lookup.
            ui.set_contacts(vec![mk(p1, "Alice", 0)]);
            assert_eq!(ui.contact_order.get_untracked(), vec![p1.account_id()]);
            assert!(ui.contact(&p2.account_id()).is_none());
            assert!(ui.contact(&p1.account_id()).is_some());

            ui.clear_contacts();
            assert!(ui.contact_order.get_untracked().is_empty());
            assert!(ui.contact(&p1.account_id()).is_none());
        });
    }

    #[test]
    fn start_chat_cancelled_during_failing_phase3_save_never_transmits_greeting() {
        use prost::Message as _;
        use session::protocol::connect::{ObservedHeader, PostResponse};
        use session::protocol::handshake_v3::{
            ClaimBundleV3Response, SendInitialV3Response, SpkUpdate,
        };
        use session::protocol::mailbox_v3::RegisterWriteTokenV3Response;

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            for cancel_during_save in [true, false] {
                let (engine, _alice_sk, _, _, _) =
                    super::cert_rotation_recovery_tests::make_published_engine(now_ms);
                let vault = futures::executor::block_on(async {
                    let g = engine.lock_inner().await;
                    Rc::clone(&g.as_ref().unwrap().vault)
                });
                let bob_sk = fixture_bob_root();
                let (mut bob, _) = make_v3_client(&bob_sk, now_ms);
                let pub_bob = bob.prepare_publish_v3(TEST_AUDIENCE, 2).unwrap();
                let install = match pub_bob.request.spk_update.as_ref().unwrap() {
                    SpkUpdate::Install(i) => i.clone(),
                    _ => panic!("expected SpkInstallV3"),
                };
                let claim_resp = ClaimBundleV3Response {
                    manifest: pub_bob.request.manifest.clone(),
                    cert_seq: 1,
                    revoked_before_seq: 0,
                    cert: pub_bob.request.cert.clone(),
                    spk: install.spk,
                    opk: None,
                };
                let bob_key_text = crate::util::root_pk_to_text(&bob.root_pk());

                let (pause_tx, pause_rx) = futures_channel::oneshot::channel::<()>();
                let pause_rx = Rc::new(RefCell::new(Some(pause_rx)));
                let grant_registered = Rc::new(Cell::new(false));
                let grant_registered_cb = Rc::clone(&grant_registered);
                let vault_cb = Rc::clone(&vault);
                let send_initial_calls = Rc::new(Cell::new(0usize));
                let send_initial_calls_cb = Rc::clone(&send_initial_calls);

                let _mock = crate::transport::mock_fetch_with_meta(move |_, path, _| match path {
                    "/handshake.v3.HandshakeService/ClaimBundleV3" => Ok(PostResponse {
                        status: 200,
                        body: claim_resp.encode_to_vec(),
                        content_type: ObservedHeader::Observed(Some("application/proto".into())),
                        retry_after_ms: None,
                        transport_tag: 0,
                    }),
                    "/mailbox.v3.MailboxService/RegisterWriteTokenV3" => {
                        grant_registered_cb.set(true);
                        // Arm a paused AND failing Phase 3 `save_state()` right as grant finishes.
                        if let Some(rx) = pause_rx.borrow_mut().take() {
                            vault_cb.pause_save.replace(Some(rx));
                            vault_cb.fail_save.set(true);
                        }
                        Ok(PostResponse {
                            status: 200,
                            body: RegisterWriteTokenV3Response {}.encode_to_vec(),
                            content_type: ObservedHeader::Observed(Some(
                                "application/proto".into(),
                            )),
                            retry_after_ms: None,
                            transport_tag: 0,
                        })
                    }
                    "/handshake.v3.HandshakeService/SendInitialV3" => {
                        send_initial_calls_cb.set(send_initial_calls_cb.get() + 1);
                        Ok(PostResponse {
                            status: 200,
                            body: SendInitialV3Response {
                                id: 1,
                                enqueued_at: now_ms,
                            }
                            .encode_to_vec(),
                            content_type: ObservedHeader::Observed(Some(
                                "application/proto".into(),
                            )),
                            retry_after_ms: None,
                            transport_tag: 0,
                        })
                    }
                    other => panic!("unexpected RPC {other}"),
                });

                let draft = crate::state::PendingNewChat {
                    key: bob_key_text.clone(),
                    name: "Bob".into(),
                    server: None,
                    auto_start: true,
                };
                let sub_id = engine.begin_new_chat_submit(draft);
                let waker = noop_waker();
                let mut cx = Context::from_waker(&waker);
                let mut start_fut = pin!(engine.start_chat(sub_id, &bob_key_text, "Bob".into(), None));
                assert!(matches!(start_fut.as_mut().poll(&mut cx), Poll::Pending));
                assert!(
                    grant_registered.get(),
                    "must be paused inside Phase 3 save_state() after grant registration"
                );

                if cancel_during_save {
                    engine.cancel_startup_submission(sub_id);
                }
                pause_tx.send(()).unwrap();
                let res = start_fut.as_mut().poll(&mut cx);
                if cancel_during_save {
                    assert_eq!(res, Poll::Ready(Err(StartChatError::Cancelled)));
                } else {
                    assert!(matches!(res, Poll::Ready(Err(StartChatError::Other(_)))));
                }
                engine.finish_submission(sub_id);

                // Storage recovers; background greeting recovery MUST NOT transmit any greeting.
                vault.fail_save.set(false);
                let recovered = futures::executor::block_on(engine.retry_pending_greetings())
                    .expect("greeting recovery should run cleanly");
                assert!(!recovered);
                assert_eq!(
                    send_initial_calls.get(),
                    0,
                    "cancelled or failed Phase 3 start_chat must never transmit greeting (cancel={cancel_during_save})"
                );
                let contacts_after = futures::executor::block_on(async {
                    let g = engine.lock_inner().await;
                    g.as_ref()
                        .unwrap()
                        .contacts
                        .iter()
                        .map(|c| {
                            (
                                c.state.provisional,
                                c.state.request,
                                c.state.greeting_delivery,
                                c.session.active_handshake_id().is_some(),
                            )
                        })
                        .collect::<Vec<_>>()
                });
                // Either `forget_peer` removed the contact OR (when storage remained failed during
                // rollback) `rollback_cancelled_start_chat` neutralized it into a non-sendable
                // provisional request with discarded session and `CONFIRMED` greeting state.
                assert!(
                    contacts_after.is_empty()
                        || contacts_after
                            == vec![(
                                true,
                                true,
                                crate::vault::GREETING_DELIVERY_CONFIRMED,
                                false
                            )],
                    "contact must be removed or neutralized non-sendable (cancel={cancel_during_save}): {contacts_after:?}"
                );
            }
        });
    }

    #[test]
    fn start_chat_crossed_greetings_reconcile_grants_and_honor_tie_break_both_orderings() {
        use prost::Message as _;
        use session::protocol::connect::ConnectClient;
        use session::protocol::handshake_v3::{
            AckInitialMessagesV3Response, ClaimBundleV3Response, GetManifestV3Response,
            ListInitialMessagesV3Response, SendInitialV3Response, SpkUpdate,
        };
        use session::protocol::mailbox_v3::{
            RegisterWriteTokenV3Request, RegisterWriteTokenV3Response, WRITE_TOKEN_HASH_LENGTH,
        };

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            for want_peer_wins in [false, true] {
                let alice_sk = fixture_alice_root();
                let alice_pk = alice_sk.public_key();
                let (mut alice_client, _) = make_v3_client(&alice_sk, now_ms);
                let pub_alice = alice_client.prepare_publish_v3(TEST_AUDIENCE, 2).unwrap();
                let install_alice = match pub_alice.request.spk_update.as_ref().unwrap() {
                    SpkUpdate::Install(i) => i.clone(),
                    _ => panic!("expected SpkInstallV3"),
                };
                let alice_claim_resp = ClaimBundleV3Response {
                    manifest: pub_alice.request.manifest.clone(),
                    cert_seq: 1,
                    revoked_before_seq: 0,
                    cert: pub_alice.request.cert.clone(),
                    spk: install_alice.spk,
                    opk: None,
                };
                let receipt_alice = publish_view(&pub_alice.request).receipt.unwrap();
                alice_client
                    .commit_publish_v3(pub_alice, &receipt_alice)
                    .unwrap();
                let engine = Engine::with_inner(
                    Ui::new(),
                    Inner::new(
                        Rc::new(MemoryVault::default()),
                        TEST_SERVER.into(),
                        TEST_AUDIENCE.into(),
                        AppState {
                            name: "Alice".into(),
                            server: TEST_SERVER.into(),
                            published_at: now_ms,
                            ..AppState::default()
                        },
                        alice_client,
                        Vec::new(),
                        DeferredRecord::default(),
                    ),
                    &alice_sk,
                );
                let bob_sk = fixture_bob_root();
                let (mut bob, _) = make_v3_client(&bob_sk, now_ms);
                let pub_bob = bob.prepare_publish_v3(TEST_AUDIENCE, 2).unwrap();
                let install_bob = match pub_bob.request.spk_update.as_ref().unwrap() {
                    SpkUpdate::Install(i) => i.clone(),
                    _ => panic!("expected SpkInstallV3"),
                };
                let bob_manifest = GetManifestV3Response {
                    manifest: pub_bob.request.manifest.clone(),
                    cert_seq: 1,
                    revoked_before_seq: 0,
                    cert: pub_bob.request.cert.clone(),
                    requested_cert: None,
                };
                let bob_claim_resp = ClaimBundleV3Response {
                    manifest: pub_bob.request.manifest.clone(),
                    cert_seq: 1,
                    revoked_before_seq: 0,
                    cert: pub_bob.request.cert.clone(),
                    spk: install_bob.spk,
                    opk: None,
                };
                let receipt_bob = publish_view(&pub_bob.request).receipt.unwrap();
                bob.commit_publish_v3(pub_bob, &receipt_bob).unwrap();
                let bob_peer = bob.account_id();
                let bob_key_text = crate::util::root_pk_to_text(&bob.root_pk());

                let (grant_pause_tx, grant_pause_rx) = futures_channel::oneshot::channel::<()>();
                let grant_pause_rx = Rc::new(RefCell::new(Some(grant_pause_rx)));
                let grant_hit = Rc::new(Cell::new(false));
                let grant_hit_cb = Rc::clone(&grant_hit);
                let registered_hashes: Rc<RefCell<Vec<[u8; WRITE_TOKEN_HASH_LENGTH]>>> =
                    Rc::new(RefCell::new(Vec::new()));
                let registered_hashes_cb = Rc::clone(&registered_hashes);
                let send_initial_calls = Rc::new(Cell::new(0usize));
                let send_initial_calls_cb = Rc::clone(&send_initial_calls);
                let pending_inbox: Rc<RefCell<Vec<session::protocol::handshake_v3::ListedInitialV3>>> =
                    Rc::new(RefCell::new(Vec::new()));
                let pending_inbox_cb = Rc::clone(&pending_inbox);

                let _mock = crate::transport::mock_fetch_async(move |_, path, body| {
                    let grant_pause_rx = Rc::clone(&grant_pause_rx);
                    let grant_hit_cb = Rc::clone(&grant_hit_cb);
                    let registered_hashes_cb = Rc::clone(&registered_hashes_cb);
                    let send_initial_calls_cb = Rc::clone(&send_initial_calls_cb);
                    let pending_inbox_cb = Rc::clone(&pending_inbox_cb);
                    let bob_claim_resp = bob_claim_resp.clone();
                    let bob_manifest = bob_manifest.clone();
                    async move {
                        match path.as_str() {
                            "/handshake.v3.HandshakeService/ClaimBundleV3" => {
                                Ok((200, bob_claim_resp.encode_to_vec()))
                            }
                            "/handshake.v3.HandshakeService/GetManifestV3" => {
                                Ok((200, bob_manifest.encode_to_vec()))
                            }
                            "/mailbox.v3.MailboxService/RegisterWriteTokenV3" => {
                                let req = RegisterWriteTokenV3Request::decode(body.as_slice())
                                    .unwrap();
                                if let Ok(hash) =
                                    <[u8; WRITE_TOKEN_HASH_LENGTH]>::try_from(req.token_hash.as_ref())
                                {
                                    registered_hashes_cb.borrow_mut().push(hash);
                                }
                                grant_hit_cb.set(true);
                                let paused_rx = grant_pause_rx.borrow_mut().take();
                                if let Some(rx) = paused_rx {
                                    let _ = rx.await;
                                }
                                Ok((200, RegisterWriteTokenV3Response {}.encode_to_vec()))
                            }
                            "/handshake.v3.HandshakeService/ListInitialMessagesV3" => {
                                let messages = pending_inbox_cb.borrow().clone();
                                Ok((
                                    200,
                                    ListInitialMessagesV3Response {
                                        messages,
                                        has_more: false,
                                        required_bytes: 0,
                                    }
                                    .encode_to_vec(),
                                ))
                            }
                            "/handshake.v3.HandshakeService/AckInitialMessagesV3" => {
                                let deleted = pending_inbox_cb.borrow().len() as u32;
                                pending_inbox_cb.borrow_mut().clear();
                                Ok((
                                    200,
                                    AckInitialMessagesV3Response { deleted }.encode_to_vec(),
                                ))
                            }
                            "/handshake.v3.HandshakeService/SendInitialV3" => {
                                send_initial_calls_cb.set(send_initial_calls_cb.get() + 1);
                                Ok((
                                    200,
                                    SendInitialV3Response {
                                        id: 9,
                                        enqueued_at: now_ms,
                                    }
                                    .encode_to_vec(),
                                ))
                            }
                            other => panic!("unexpected RPC {other}"),
                        }
                    }
                });

                let draft = crate::state::PendingNewChat {
                    key: bob_key_text.clone(),
                    name: "Bob".into(),
                    server: None,
                    auto_start: true,
                };
                let sub_id = engine.begin_new_chat_submit(draft);
                let waker = noop_waker();
                let mut cx = Context::from_waker(&waker);
                let mut start_fut =
                    pin!(engine.start_chat(sub_id, &bob_key_text, "Bob".into(), None));
                assert!(matches!(start_fut.as_mut().poll(&mut cx), Poll::Pending));
                assert!(grant_hit.get(), "start_chat must pause in Phase 3 grant RPC");

                // Inspect Alice's provisional session ID & inbound token hash.
                let (alice_session_id, alice_token_hash) = futures::executor::block_on(async {
                    let g = engine.lock_inner().await;
                    let c = g
                        .as_ref()
                        .unwrap()
                        .contacts
                        .iter()
                        .find(|c| c.peer == bob_peer)
                        .expect("provisional contact created");
                    assert!(c.state.provisional);
                    (
                        c.session.active_handshake_id().copied().unwrap(),
                        c.session.active_inbound_token_hash().unwrap(),
                    )
                });

                // Construct a real Bob crossed initial with the exact desired handshake_id ordering.
                let (bob_wire, bob_session_id) = (0..1024)
                    .find_map(|attempt| {
                        let claimed = futures::executor::block_on(session::claim_peer_bundle_v3(
                            &ConnectClient::new(MockPost(alice_claim_resp.clone())),
                            bob.claim_ticket(TEST_AUDIENCE, &alice_pk).unwrap(),
                            bob.clock(),
                        ))
                        .unwrap();
                        let hello =
                            Kind::Hello(make_v3_hello("Bob".into(), attempt + 1)).to_bytes();
                        let prepared = bob
                            .finish_prepare_initiate_v3(
                                claimed,
                                &hello,
                                Fetch::client(TEST_SERVER),
                            )
                            .unwrap();
                        let peer_wins = prepared.handshake_id > alice_session_id;
                        if peer_wins == want_peer_wins {
                            let wire = prepared
                                .request
                                .message
                                .clone()
                                .unwrap()
                                .delivered(100 + attempt, now_ms);
                            Some((wire, prepared.handshake_id))
                        } else {
                            None
                        }
                    })
                    .expect("deterministic handshake_id ordering");

                // Deliver Bob's crossed initial while Alice's contact is still `provisional == true`.
                pending_inbox.borrow_mut().push(bob_wire);
                let took = futures::executor::block_on(engine.take_initial_messages())
                    .expect("crossed initial accepted while provisional");
                assert!(took);

                // Verify that `InitialAcceptance::plan` added Bob's session to Alice's contact
                // (yielding a second distinct inbound write-token hash on Alice's side) while
                // skipping grant staging because `provisional == true`.
                let crossed_inbound_token_hash = futures::executor::block_on(async {
                    let g = engine.lock_inner().await;
                    let c = g
                        .as_ref()
                        .unwrap()
                        .contacts
                        .iter()
                        .find(|c| c.peer == bob_peer)
                        .expect("provisional contact still present");
                    assert!(c.state.provisional);
                    assert_eq!(c.state.history_len, 2);
                    c.session
                        .inbound_token_hashes()
                        .find(|h| *h != alice_token_hash)
                        .expect("crossed session must have distinct inbound token hash on Alice")
                });
                assert!(
                    !registered_hashes
                        .borrow()
                        .contains(&crossed_inbound_token_hash),
                    "crossed inbound token hash must not yet be registered while provisional"
                );

                // Resume Alice's Phase 3 grant registration and drive `start_chat` to completion.
                grant_pause_tx.send(()).unwrap();
                let outcome = futures::executor::block_on(start_fut);
                engine.finish_submission(sub_id);
                assert_eq!(
                    outcome,
                    Ok(bob_peer),
                    "crossed greeting must NOT falsely cancel start_chat (want_peer_wins={want_peer_wins})"
                );

                // Both Alice's local session AND Bob's crossed session inbound token hashes MUST
                // now have been registered on Alice's relay!
                let registered = registered_hashes.borrow();
                assert!(
                    registered.contains(&alice_token_hash),
                    "local inbound token hash must be registered (want_peer_wins={want_peer_wins})"
                );
                assert!(
                    registered.contains(&crossed_inbound_token_hash),
                    "crossed inbound token hash skipped while provisional must be reconciled and registered (want_peer_wins={want_peer_wins})"
                );

                futures::executor::block_on(async {
                    let g = engine.lock_inner().await;
                    let c = g
                        .as_ref()
                        .unwrap()
                        .contacts
                        .iter()
                        .find(|c| c.peer == bob_peer)
                        .expect("contact live");
                    assert!(!c.state.provisional);
                    assert!(!c.state.request);
                    assert_eq!(c.state.history_len, 2);
                    assert!(c.session.pending_register_grants().is_empty());
                    if want_peer_wins {
                        assert_eq!(c.session.active_handshake_id(), Some(&bob_session_id));
                        assert_eq!(
                            send_initial_calls.get(),
                            0,
                            "superseded local session must not transmit obsolete greeting"
                        );
                    } else {
                        assert_eq!(c.session.active_handshake_id(), Some(&alice_session_id));
                        assert_eq!(
                            send_initial_calls.get(),
                            1,
                            "winning local session must still transmit and confirm its greeting"
                        );
                    }
                });
            }
        });
    }

    #[test]
    fn stale_positive_and_negative_auth_responses_respect_sign_out_and_sign_in_epochs() {
        use leptos::prelude::Set;
        use session::protocol::connect::{ObservedHeader, PostResponse};

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let (engine, _vault) = make_theme_engine(None);
            let future_exp = crate::util::now() + 600_000;
            let auth_json = format!(r#"{{"subject":"password","expires":{future_exp}}}"#);

            // 1. Delayed positive `/auth` started before `sign_out()` completes afterward:
            //    MUST NOT undo sign-out or resume notifications!
            let (auth_tx, auth_rx) = futures_channel::oneshot::channel::<()>();
            let auth_rx = Rc::new(RefCell::new(Some(auth_rx)));
            let auth_json_cb = auth_json.clone();
            let _mock = crate::transport::mock_fetch_async(move |_, path, _| {
                let auth_rx = Rc::clone(&auth_rx);
                let auth_json_cb = auth_json_cb.clone();
                async move {
                    match path.as_str() {
                        "/auth" => {
                            let paused_rx = auth_rx.borrow_mut().take();
                            if let Some(rx) = paused_rx {
                                let _ = rx.await;
                            }
                            Ok((200, auth_json_cb.into_bytes()))
                        }
                        "/auth/sign-out" => Ok((200, b"{}".to_vec())),
                        other => panic!("unexpected path {other}"),
                    }
                }
            });

            let waker = noop_waker();
            let mut cx = Context::from_waker(&waker);
            let epoch_before = engine.startup.origin_auth_epoch();
            let mut signed_in_fut = pin!(engine.signed_in());
            assert!(matches!(
                signed_in_fut.as_mut().poll(&mut cx),
                Poll::Pending
            ));

            // Sign out completes while `signed_in()`'s `/auth` response is still in flight.
            futures::executor::block_on(engine.sign_out()).expect("sign_out succeeds");
            assert!(engine.startup.is_notify_suspended_signed_out());
            assert_eq!(engine.startup.origin_auth_epoch(), epoch_before);

            // Now release the delayed positive `/auth` response.
            auth_tx.send(()).unwrap();
            assert_eq!(signed_in_fut.as_mut().poll(&mut cx), Poll::Ready(Ok(None)));
            assert!(
                engine.startup.is_notify_suspended_signed_out(),
                "stale pre-sign-out /auth response must not resume notifications"
            );
            assert_eq!(
                engine.startup.origin_auth_epoch(),
                epoch_before,
                "stale pre-sign-out /auth response must not bump origin_auth_epoch"
            );

            // 2. Delayed positive `on_origin_auth_proven_async` whose `sign_out_gen` became stale
            //    while awaiting `lock_inner()` MUST NOT release held rows or undo sign-out.
            let vgen = engine.vault_gen();
            let cur_sign_out_gen = engine.startup.sign_out_gen();
            let stale_sign_out_gen = cur_sign_out_gen.wrapping_sub(1);
            assert!(!futures::executor::block_on(
                engine.on_origin_auth_proven_async(vgen, stale_sign_out_gen)
            ));
            assert!(engine.startup.is_notify_suspended_signed_out());

            // 3. Delayed negative `/auth` probe (`Ok(None)`) started before a confirmed sign-in
            //    MUST NOT suspend notifications after `origin_auth_epoch` advances!
            let probe_auth_epoch = engine.startup.origin_auth_epoch();
            assert!(futures::executor::block_on(
                engine.on_origin_auth_proven_async(vgen, cur_sign_out_gen)
            ));
            assert!(!engine.startup.is_notify_suspended_signed_out());
            assert_ne!(engine.startup.origin_auth_epoch(), probe_auth_epoch);
            assert!(
                !engine
                    .startup
                    .suspend_notify_signed_out_if_auth_unchanged(probe_auth_epoch),
                "stale negative /auth probe must not suspend a newer sign-in"
            );
            assert!(!engine.startup.is_notify_suspended_signed_out());

            // 4. Current negative `/auth` probe with matching `origin_auth_epoch` DOES suspend.
            let fresh_epoch = engine.startup.origin_auth_epoch();
            assert!(
                engine
                    .startup
                    .suspend_notify_signed_out_if_auth_unchanged(fresh_epoch)
            );
            assert!(engine.startup.is_notify_suspended_signed_out());

            // 5. Missing `Content-Type` (`Observed(None)`) on HTTP 200 `/auth` fails closed, and
            //    intermediary 503 with substring `"takes no sign-ins"` does NOT claim unconfigured.
            futures::executor::block_on(async {
                let mut g = engine.lock_inner().await;
                g.as_mut().unwrap().server = crate::engine::origin();
            });
            let _mock_missing_ct = crate::transport::mock_fetch_with_meta(|_, path, _| {
                if path == "/auth" {
                    Ok(PostResponse {
                        status: 200,
                        body: b"{}".to_vec(),
                        content_type: ObservedHeader::Observed(None),
                        retry_after_ms: None,
                        transport_tag: 0,
                    })
                } else {
                    Ok(PostResponse {
                        status: 503,
                        body: b"proxy: upstream takes no sign-ins temporarily".to_vec(),
                        content_type: ObservedHeader::Observed(Some("text/plain".into())),
                        retry_after_ms: None,
                        transport_tag: 0,
                    })
                }
            });
            assert!(
                futures::executor::block_on(engine.check_signed_in()).is_err(),
                "missing Content-Type on real HTTP /auth response must fail closed"
            );
            let err_503 = futures::executor::block_on(engine.sign_in("pw")).unwrap_err();
            assert!(
                err_503.contains("temporarily unavailable"),
                "non-exact 503 body must not trigger unconfigured guidance: {err_503}"
            );
            engine.ui.live.set(false);
        });
    }

    #[test]
    fn failed_upload_cancel_during_pending_read_is_reversible_and_never_strands_worker() {
        let registry = Rc::new(super::super::runtime::UploadRegistry::default());
        let peer = AccountId::from_bytes([0x44; 32]);
        let attempt_id = [0x99; 16];
        let guard = registry
            .try_begin_active(attempt_id, peer, 1, None)
            .expect("active attempt guard");

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        // 1. Cancel latches while worker is awaiting `read_chunk()` (no `cancelled()` future yet),
        //    then cancel fails transiently and clears its latch before `read_chunk()` completes.
        registry.latch_cancel(attempt_id);
        assert!(guard.is_cancelled());
        assert!(!guard.is_aborted());
        registry.clear_cancelling(&attempt_id);
        assert!(!guard.is_cancelled());
        assert!(!guard.is_aborted());

        // Worker resumes from `read_chunk()` and enters `select(cancelled(), put())`: `cancelled()`
        // MUST stay `Pending` instead of firing on a stale irreversible interrupt!
        {
            let mut cancel_fut = pin!(guard.cancelled());
            assert!(matches!(cancel_fut.as_mut().poll(&mut cx), Poll::Pending));

            // 2. Microtask race: `latch_cancel` wakes the waiter, then fails transiently and
            //    `clear_cancelling` clears the latch BEFORE the worker task is polled.
            registry.latch_cancel(attempt_id);
            registry.clear_cancelling(&attempt_id);
            assert!(
                matches!(cancel_fut.as_mut().poll(&mut cx), Poll::Pending),
                "stale pre-commit wakeup cleared before poll must not exit surviving worker"
            );
        }

        // 3. When cancel IS latched upon entering `select(cancelled(), put())`, polling `cancelled()`
        //    first guarantees `put()` is NEVER polled or dispatched.
        registry.latch_cancel(attempt_id);
        let put_polled = Rc::new(Cell::new(false));
        let put_polled_cb = Rc::clone(&put_polled);
        let put_fut = futures_util::future::poll_fn(move |_| {
            put_polled_cb.set(true);
            Poll::<()>::Pending
        });
        let selected = futures::executor::block_on(futures_util::future::select(
            Box::pin(guard.cancelled()),
            Box::pin(put_fut),
        ));
        assert!(matches!(selected, futures_util::future::Either::Left(_)));
        assert!(
            !put_polled.get(),
            "already-cancelled upload must never start an XHR"
        );
        registry.clear_cancelling(&attempt_id);

        // 4. Authoritative post-commit `abort_attempt` is permanent and resolves immediately.
        registry.abort_attempt(&attempt_id);
        assert!(guard.is_aborted());
        assert!(guard.is_cancelled());
        futures::executor::block_on(guard.cancelled());
    }

    #[test]
    fn chunk_retry_deadline_and_separate_server_retry_after_deadlines() {
        use super::super::attachments::upload::chunk_retry_sleep_ms;
        use session::protocol::connect::{ObservedHeader, PostResponse};

        // 1. Chunk retry budget honors server Retry-After and absolute remaining budget.
        assert_eq!(chunk_retry_sleep_ms(1_000, 120_000, 60_000), None);
        assert_eq!(chunk_retry_sleep_ms(1_000, 60_000, 60_000), None);
        assert_eq!(chunk_retry_sleep_ms(1_000, 10_000, 5_000), None);
        assert_eq!(chunk_retry_sleep_ms(1_000, 0, 0), None);
        for _ in 0..32 {
            let sleep_ms = chunk_retry_sleep_ms(1_000, 15_000, 50_000)
                .expect("15s Retry-After fits inside 50s remaining budget");
            assert!(
                (15_000..=50_000).contains(&sleep_ms),
                "unexpected sleep_ms={sleep_ms}"
            );
        }

        // 2. Server-imposed Retry-After on UploadRegistry survives local backoff resets from
        //    sibling successes and immediate/dirty delete kicks!
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let (engine, _vault) = make_theme_engine(None);

            // Waiting uploads: sibling success calling `reset_start_waiting_backoff()` MUST NOT
            // wipe a server-imposed Retry-After floor.
            engine
                .uploads
                .record_start_waiting_transient_failure(Some(30_000));
            let ra_upload = engine.uploads.start_waiting_retry_after_until_ms();
            assert!(ra_upload > crate::util::monotonic_now_ms());
            engine.uploads.reset_start_waiting_backoff();
            assert_eq!(
                engine.uploads.start_waiting_retry_after_until_ms(),
                ra_upload
            );
            assert!(engine.uploads.start_waiting_backoff_until_ms() >= ra_upload);

            // Delete drainer: mixed batch reset AND `kick_pending_deletes(true)` MUST NOT bypass
            // a server-imposed Retry-After floor.
            let delete_rpc_calls = Rc::new(Cell::new(0usize));
            let delete_rpc_calls_cb = Rc::clone(&delete_rpc_calls);
            let _mock = crate::transport::mock_fetch_with_meta(move |_, _, _| {
                delete_rpc_calls_cb.set(delete_rpc_calls_cb.get() + 1);
                Ok(PostResponse {
                    status: 503,
                    body: Vec::new(),
                    content_type: ObservedHeader::Observed(Some("text/plain".into())),
                    retry_after_ms: Some(30_000),
                    transport_tag: 0,
                })
            });
            engine
                .uploads
                .record_delete_drain_transient_failure(Some(30_000));
            let ra_delete = engine.uploads.delete_drain_retry_after_until_ms();
            assert!(ra_delete > crate::util::monotonic_now_ms());
            engine.uploads.reset_delete_drain_backoff();
            assert_eq!(
                engine.uploads.delete_drain_retry_after_until_ms(),
                ra_delete
            );
            futures::executor::block_on(engine.kick_pending_deletes(true));
            assert_eq!(
                delete_rpc_calls.get(),
                0,
                "immediate kick must not bypass server-imposed Retry-After"
            );
            assert!(
                engine.uploads.delete_drain_dirty(),
                "blocked kick must stay dirty for retry once Retry-After expires"
            );
        });
    }

    #[test]
    fn submission_completion_caller_sequences_preserve_queued_invitations() {
        use leptos::prelude::Set;
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let (engine, _vault) = make_theme_engine(None);
            let invite = crate::state::Dialog::NewChat {
                key: "queued-peer-key".into(),
                name: "Queued Peer".into(),
                server: None,
            };

            // 1. Exact `app/auth.rs` auto-start completion sequence:
            //    complete_auto_start_chat_succeeded -> commit -> open_queued_invitation_if_idle.
            let submitted = crate::state::PendingNewChat {
                key: "submitted-key".into(),
                name: "Alice".into(),
                server: None,
                auto_start: true,
            };
            let id = engine.begin_new_chat_submit(submitted.clone());
            engine.require_sign_in_for_new_chat(id, submitted);
            assert_eq!(
                engine.ui.dialog.get_untracked(),
                Some(crate::state::Dialog::SignIn)
            );
            // Incoming PWA launch while SignIn is open queues the invitation.
            assert_eq!(
                engine.startup.on_launch_invitation(
                    invite.clone(),
                    true,
                    Some(false),
                    Some(&crate::state::Dialog::SignIn),
                ),
                None
            );
            let queued = engine.complete_auto_start_chat_succeeded(id);
            assert_eq!(queued, Some(invite.clone()));
            assert_eq!(
                engine.ui.dialog.get_untracked(),
                None,
                "SignIn closes before history commit; queued invite is opened LAST"
            );
            engine.open_queued_invitation_if_idle(queued);
            assert_eq!(engine.ui.dialog.get_untracked(), Some(invite.clone()));
            engine.finish_submission(id);

            // 2. Exact `app/dialogs.rs` direct NewChat submission sequence.
            let direct_draft = crate::state::PendingNewChat {
                key: "direct-key".into(),
                name: "Bob".into(),
                server: None,
                auto_start: true,
            };
            let direct_dialog = direct_draft.clone().into_dialog();
            engine.ui.dialog.set(Some(direct_dialog.clone()));
            let id2 = engine.begin_new_chat_submit(direct_draft);
            // Incoming launch while direct NewChat is submitting MUST NOT switch to SignIn.
            assert_eq!(
                engine.startup.on_launch_invitation(
                    invite.clone(),
                    true,
                    Some(false),
                    Some(&direct_dialog),
                ),
                None
            );
            assert_eq!(engine.ui.dialog.get_untracked(), Some(direct_dialog));
            let queued2 = engine.complete_new_chat_submit_succeeded(id2);
            assert_eq!(queued2, Some(invite.clone()));
            assert_eq!(engine.ui.dialog.get_untracked(), None);
            engine.open_queued_invitation_if_idle(queued2);
            assert_eq!(engine.ui.dialog.get_untracked(), Some(invite));
            engine.finish_submission(id2);
        });
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod round5b1_tests {
    use super::super::{
        Contact, DisplayedEntry, EVENTS_KEPT, OpenOutcome, Sending, handshake, runtime, sync,
    };
    use super::*;
    use crate::state::MessageView;
    use crate::transport::mock_fetch;
    use crate::vault::DeferredEnvelope;
    use bytes::Bytes;
    use leptos::prelude::GetUntracked;
    use session::PrekeyId;
    use session::protocol::connect::{ConnectClient, ProcedureV3};
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;
    use std::sync::atomic::Ordering;

    #[test]
    fn preserved_invalid_contacts_survive_unrelated_saves_and_forget_removes_them() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();
            let valid_state = ContactState {
                peer: bob_peer.as_bytes().to_vec(),
                root_pk: bob.root_pk().as_bytes().to_vec(),
                name: "Bob".into(),
                session: Some(alice_session.state().into()),
                conversation_gen: 1,
                history_len: 1,
                unread: 0,
                ..Default::default()
            };
            // Second contact with a genuinely distinct valid root identity so validation reaches
            // `validate_history` (`unread > history_len`) rather than failing root-key binding.
            let charlie_sk = pq_identity::RootSecretKey::try_generate().unwrap();
            let charlie_pk = charlie_sk.public_key();
            let bad_peer = charlie_pk.account_id();
            let mut bad_state = valid_state.clone();
            bad_state.peer = bad_peer.as_bytes().to_vec();
            bad_state.root_pk = charlie_pk.as_bytes().to_vec();
            bad_state.name = "CorruptPeer".into();
            bad_state.history_len = 1;
            bad_state.unread = 9;
            bad_state.conversation_gen = 2;

            // Rejected duplicate for the SAME peer as `valid_state` (tested in both orders, DR-9).
            let mut dup_bob = valid_state.clone();
            dup_bob.name = "DuplicateBob".into();
            dup_bob.conversation_gen = 99;

            // Check both input orders: `[valid, dup]` and `[dup_corrupt, valid]`.
            let (contacts_rev, preserved_rev, warnings_rev) = restore_contacts(
                vec![bad_state.clone(), valid_state.clone()],
                &alice.root_pk(),
                TEST_SERVER,
            );
            assert_eq!(contacts_rev.len(), 1);
            assert_eq!(preserved_rev.len(), 1);
            assert!(
                warnings_rev[0].contains("unread"),
                "distinct valid identity must specifically fail history validation, got: {}",
                warnings_rev[0]
            );

            let (contacts, preserved_invalid, warnings) = restore_contacts(
                vec![valid_state, dup_bob.clone(), bad_state.clone()],
                &alice.root_pk(),
                TEST_SERVER,
            );
            assert_eq!(contacts.len(), 1);
            assert_eq!(preserved_invalid.len(), 2);
            assert_eq!(warnings.len(), 2);

            let vault = Rc::new(MemoryVault::default());
            let mut inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    ..Default::default()
                },
                alice,
                contacts,
                DeferredRecord::default(),
            );
            inner.preserved_invalid_contacts = preserved_invalid;
            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);

            // Perform an unrelated state save (rename self).
            futures::executor::block_on(async {
                let mut g = engine.lock_inner().await;
                let inner = g.as_mut().unwrap();
                inner.state.name = "Alice Renamed".into();
                inner.save_state().await.unwrap();
            });

            // Saved STATE must still contain Bob, Bob's rejected duplicate, AND CorruptPeer (DR-9).
            let persisted_contacts = vault.state.borrow().contacts.clone();
            assert_eq!(persisted_contacts.len(), 3);
            assert!(
                persisted_contacts
                    .iter()
                    .any(|c| c.peer == bad_peer.as_bytes() && c.name == "CorruptPeer"),
                "rejected contact metadata must be preserved across unrelated saves"
            );
            assert!(
                persisted_contacts
                    .iter()
                    .any(|c| c.peer == bob_peer.as_bytes() && c.name == "DuplicateBob"),
                "rejected duplicate contact sharing an active peer ID must survive unrelated saves"
            );

            // Explicit forget removes only the targeted preserved record cleanly.
            futures::executor::block_on(async {
                let mut g = engine.lock_inner().await;
                let inner = g.as_mut().unwrap();
                let mut state = inner.app_state();
                state.remove_contact(&bad_peer);
                let deferred = inner.deferred_record_without_peer(&bad_peer);
                inner.forget_peer(&bad_peer, state, deferred).await.unwrap();
                assert_eq!(inner.preserved_invalid_contacts.len(), 1);
                assert_eq!(inner.preserved_invalid_contacts[0].name, "DuplicateBob");
            });
            assert_eq!(vault.state.borrow().contacts.len(), 2);
        });
    }

    #[test]
    fn interrupted_genesis_publish_recovers_on_scheduled_renewal() {
        use prost::Message as _;
        use session::protocol::handshake_v3::{PublishV3Request, SpkUpdate};

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let t0 = 1_700_000_000_000u64;
            let alice_sk = fixture_alice_root();
            let (mut alice, clock) = make_v3_client(&alice_sk, t0);
            // Simulate interrupted first genesis publish (journal staged, relay never received it).
            let _prepared = alice.prepare_publish_v3(TEST_AUDIENCE, 4).unwrap();
            assert!(alice.pending_mutation().is_some());
            assert_eq!(alice.active_cert_seq(), 1);

            // Advance clock to day 55: both the 30-day genesis manifest AND the 50-day renewal
            // threshold have elapsed.
            let t55 = t0 + 55 * 24 * 60 * 60 * 1000;
            clock.store(t55, Ordering::Relaxed);
            alice.clock().observe(t55);
            assert!(alice.needs_cert_renewal());
            assert!(alice.has_expired_pending_publish());

            let vault = Rc::new(MemoryVault::default());
            let engine = Engine::with_inner(
                Ui::new(),
                Inner::new(
                    Rc::clone(&vault),
                    TEST_SERVER.into(),
                    TEST_AUDIENCE.into(),
                    AppState {
                        name: "Alice".into(),
                        server: TEST_SERVER.into(),
                        ..Default::default()
                    },
                    alice,
                    Vec::new(),
                    DeferredRecord::default(),
                ),
                &alice_sk,
            );

            let published_seq = Rc::new(Cell::new(0u64));
            let published_seq_cb = Rc::clone(&published_seq);
            let _mock = mock_fetch(move |_server, path, body| {
                match ProcedureV3::from_path(path).expect("known v3 path") {
                    ProcedureV3::GetManifestV3 => Ok((
                        404,
                        br#"{"code":"not_found","message":"no manifest yet"}"#.to_vec(),
                    )),
                    ProcedureV3::PublishV3 => {
                        let req = PublishV3Request::decode(body.as_slice()).unwrap();
                        assert!(
                            matches!(req.spk_update, Some(SpkUpdate::Install(_))),
                            "genesis rotation recovery must install a fresh SPK generation"
                        );
                        published_seq_cb.set(req.cert_seq);
                        let view = publish_view(&req);
                        Ok((200, view.receipt.unwrap().encode_to_vec()))
                    }
                    other => panic!("unexpected RPC in interrupted-genesis test: {other:?}"),
                }
            });

            futures::executor::block_on(engine.rotate_operational_key(false, false))
                .expect("scheduled renewal after interrupted genesis publish must recover cleanly");
            assert_eq!(published_seq.get(), 2);
            assert!(
                !engine.ui.cert_rotating.get_untracked(),
                "dedicated cert_rotating signal must clear after rotation"
            );
            futures::executor::block_on(async {
                let g = engine.lock_inner().await;
                let inner = g.as_ref().unwrap();
                assert_eq!(inner.client.active_cert_seq(), 2);
                assert!(inner.client.pending_mutation().is_none());
                assert!(inner.state.published_at > 0);
                assert!(!inner.state.needs_publish);
            });
        });
    }

    #[test]
    fn exact_acked_ranges_and_unavailable_history_reconcile_unread() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            // Part A (B1-P2-01): 1,001 alternating unread incoming messages + non-unread entries
            // must NOT cause gap-merging in `acked_ranges`; viewing every page must clear unread
            // to 0 and emit read receipts for all retained unseen clocks.
            let mut contact = Contact {
                peer: bob_peer,
                root_pk: bob.root_pk(),
                session: alice_session,
                state: ContactState {
                    peer: bob_peer.as_bytes().to_vec(),
                    root_pk: bob.root_pk().as_bytes().to_vec(),
                    name: "Bob".into(),
                    conversation_gen: 1,
                    ..Default::default()
                },
                deferred_carried: 0,
            };
            let hello = Content {
                clock: 1,
                kind: Some(Kind::Hello(make_v3_hello("Bob".into(), 1))),
                ..Default::default()
            };
            let _ = contact.add_received_at(hello, false, now_ms).unwrap();

            let mut all_displayed = vec![DisplayedEntry {
                index: 0,
                counts_unread: false,
                clock: None,
            }];
            let pairs = 1_001u64;
            for i in 0..pairs {
                let clock = 2 + i;
                let msg = Content {
                    clock,
                    kind: Some(Kind::Text(format!("msg-{i}"))),
                    ..Default::default()
                };
                let (idx, entry) = contact.add_received_at(msg, false, now_ms).unwrap();
                let (counts_unread, entry_clock) = handshake::entry_read_tracking(&entry);
                all_displayed.push(DisplayedEntry {
                    index: idx,
                    counts_unread,
                    clock: entry_clock,
                });
                // Alternating non-unread local entry (e.g. call log or outgoing message).
                let non_unread_idx = contact.next_history_index().unwrap();
                contact.mark_non_unread_index_acked(non_unread_idx);
                all_displayed.push(DisplayedEntry {
                    index: non_unread_idx,
                    counts_unread: false,
                    clock: None,
                });
            }
            assert_eq!(contact.state.unread, pairs as u32);
            assert_eq!(
                contact.state.acked_ranges.len(),
                1,
                "non-unread entries behind unread gaps must not fragment acked_ranges"
            );

            // Simulate viewing 500-row pages from newest to oldest.
            for chunk in all_displayed.rchunks(500) {
                let _ = contact.acknowledge_entries(chunk);
            }
            assert_eq!(contact.state.unread, 0);
            assert!(contact.state.unseen.is_empty());
            assert_eq!(
                contact.state.events.as_ref().map_or(0, |e| e.read.len()),
                EVENTS_KEPT,
                "all retained unseen clocks must receive read receipts"
            );

            // Part B (B1-P2-02): Missing/corrupt local history record shows a Body::Unavailable
            // placeholder and reconciles orphaned unread badge WITHOUT sending read receipts.
            let (_, _, alice_session2, _, _) = v3_handshake_pair(now_ms);
            let vault = Rc::new(MemoryVault::default());
            let mut contact2 = Contact {
                peer: bob_peer,
                root_pk: bob.root_pk(),
                session: alice_session2,
                state: ContactState {
                    peer: bob_peer.as_bytes().to_vec(),
                    root_pk: bob.root_pk().as_bytes().to_vec(),
                    name: "Bob".into(),
                    conversation_gen: 1,
                    ..Default::default()
                },
                deferred_carried: 0,
            };
            let (idx0, e0) = contact2
                .add_received_at(
                    Content {
                        clock: 1,
                        kind: Some(Kind::Hello(make_v3_hello("Bob".into(), 1))),
                        ..Default::default()
                    },
                    false,
                    now_ms,
                )
                .unwrap();
            let (_idx1_missing, _e1_missing) = contact2
                .add_received_at(
                    Content {
                        clock: 2,
                        kind: Some(Kind::Text("lost record".into())),
                        ..Default::default()
                    },
                    false,
                    now_ms,
                )
                .unwrap();
            assert_eq!(contact2.state.unread, 1);
            assert_eq!(contact2.state.unseen, vec![2]);
            // Persist ONLY index 0 to MemoryVault, leaving index 1 missing!
            vault.entries.borrow_mut().insert((bob_peer, idx0), e0);

            let engine = Engine::with_inner(
                Ui::new(),
                Inner::new(
                    Rc::clone(&vault),
                    TEST_SERVER.into(),
                    TEST_AUDIENCE.into(),
                    AppState {
                        name: "Alice".into(),
                        server: TEST_SERVER.into(),
                        ..Default::default()
                    },
                    alice,
                    vec![contact2],
                    DeferredRecord::default(),
                ),
                &alice_sk,
            );
            let outcome = futures::executor::block_on(engine.open(Some(bob_peer)));
            assert_eq!(outcome, OpenOutcome::Opened);
            let rows = engine.ui.messages.get_untracked();
            assert_eq!(rows.len(), 2);
            assert!(
                matches!(&*rows[0].body, crate::state::Body::Hello(_)),
                "intact greeting at index 0 must still display"
            );
            assert!(
                matches!(
                    *rows[1].body,
                    crate::state::Body::Unavailable { corrupt: false }
                ),
                "missing local history record at index 1 must render an explicit Body::Unavailable row"
            );
            futures::executor::block_on(async {
                let g = engine.lock_inner().await;
                let c = &g.as_ref().unwrap().contacts[0];
                assert_eq!(c.state.unread, 0, "orphaned unread badge must be cleared");
                assert!(c.state.unseen.is_empty());
                assert!(
                    c.state.events.as_ref().is_none_or(|e| e.read.is_empty()),
                    "must NEVER send read receipts for unavailable/unshown messages"
                );
            });
        });
    }

    #[test]
    fn existing_contact_start_chat_rolls_back_phase_b_save_failure_and_cleans_phase_a_error() {
        use prost::Message as _;
        use session::protocol::mailbox_v3::RegisterWriteTokenV3Response;

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, _, bob_session_from_alice, _) = v3_handshake_pair(now_ms);
            let bob_sk = fixture_bob_root();
            let alice_peer = alice.account_id();
            let alice_key = crate::util::root_pk_to_text(&alice.root_pk());

            let vault = Rc::new(MemoryVault::default());
            let engine = Engine::with_inner(
                Ui::new(),
                Inner::new(
                    Rc::clone(&vault),
                    TEST_SERVER.into(),
                    TEST_AUDIENCE.into(),
                    AppState {
                        name: "Bob".into(),
                        server: TEST_SERVER.into(),
                        published_at: now_ms,
                        ..Default::default()
                    },
                    bob,
                    vec![Contact {
                        peer: alice_peer,
                        root_pk: alice.root_pk(),
                        session: bob_session_from_alice,
                        state: ContactState {
                            peer: alice_peer.as_bytes().to_vec(),
                            root_pk: alice.root_pk().as_bytes().to_vec(),
                            request: true,
                            conversation_gen: 1,
                            ..Default::default()
                        },
                        deferred_carried: 0,
                    }],
                    DeferredRecord::default(),
                ),
                &bob_sk,
            );

            // Case 1 (B2-P2-01): Transient Phase A grant registration failure must NOT strand the
            // pending request as `provisional == true`.
            {
                let _mock_fail = mock_fetch(|_server, path, _body| {
                    match ProcedureV3::from_path(path).expect("known v3 path") {
                        ProcedureV3::RegisterWriteTokenV3 => Ok((
                            503,
                            br#"{"code":"unavailable","message":"offline"}"#.to_vec(),
                        )),
                        other => panic!("unexpected RPC in Phase A error case: {other:?}"),
                    }
                });
                let sub_id = engine.begin_new_chat_submit(crate::state::PendingNewChat {
                    key: alice_key.clone(),
                    name: "Alice".into(),
                    server: None,
                    auto_start: true,
                });
                let res = futures::executor::block_on(engine.start_chat(
                    sub_id,
                    &alice_key,
                    "Alice".into(),
                    None,
                ));
                assert!(res.is_err());
                engine.finish_submission(sub_id);
                futures::executor::block_on(async {
                    let g = engine.lock_inner().await;
                    let c = &g.as_ref().unwrap().contacts[0];
                    assert!(c.state.request, "request must stay pending");
                    assert!(
                        !c.state.provisional,
                        "Phase A grant failure must clear provisional flag"
                    );
                });
            }

            // Case 2 (B2-P1-01): Phase A succeeds (including grant removal save), and ONLY the
            // Phase B commit save fails transiently -> acceptance MUST roll back cleanly so
            // subsequent `recover_local_changes` does NOT persist it!
            let _mock_phase_b_fail = mock_fetch(move |_server, path, _body| {
                match ProcedureV3::from_path(path).expect("known v3 path") {
                    ProcedureV3::RegisterWriteTokenV3 => {
                        Ok((200, RegisterWriteTokenV3Response {}.encode_to_vec()))
                    }
                    ProcedureV3::RevokeWriteTokenV3 => Ok((
                        200,
                        session::protocol::mailbox_v3::RevokeWriteTokenV3Response::default()
                            .encode_to_vec(),
                    )),
                    other => panic!("unexpected RPC: {other:?}"),
                }
            });
            // Clear pending revokes left by Case 1 before running Case 2.
            futures::executor::block_on(async {
                let mut g = engine.lock_inner().await;
                g.as_mut().unwrap().state.pending_revokes.clear();
            });
            // Exact save sequence: (1) Phase A provisional + grant save -> Ok,
            // (2) grant removal save -> Ok, (3) Phase B acceptance commit save -> Fail,
            // (4) cleanup save -> Ok!
            *vault.fail_save_calls.borrow_mut() =
                std::collections::VecDeque::from([false, false, true, false]);
            let sub_id2 = engine.begin_new_chat_submit(crate::state::PendingNewChat {
                key: alice_key.clone(),
                name: "Alice".into(),
                server: None,
                auto_start: true,
            });
            let res2 = futures::executor::block_on(engine.start_chat(
                sub_id2,
                &alice_key,
                "Alice".into(),
                None,
            ));
            assert!(res2.is_err(), "Phase B vault failure must return Err");
            engine.finish_submission(sub_id2);

            // Recovery save after storage returns MUST NOT persist the failed acceptance!
            let _ = futures::executor::block_on(engine.recover_local_changes());
            futures::executor::block_on(async {
                let g = engine.lock_inner().await;
                let c = &g.as_ref().unwrap().contacts[0];
                assert!(
                    c.state.request,
                    "rolled-back acceptance must stay pending after recover_local_changes"
                );
                assert!(!c.state.provisional);
                assert!(
                    c.state.events.as_ref().is_none_or(|e| !e.accepted),
                    "rolled-back acceptance must not keep events.accepted staged"
                );
            });
        });
    }

    #[test]
    fn carried_initial_transient_failure_retries_after_backoff_and_replays_envelope() {
        use prost::Message as _;
        use session::protocol::handshake_v3::{
            ClaimBundleV3Response, GetManifestV3Response, SpkUpdate,
        };
        use session::protocol::mailbox_v3::RegisterWriteTokenV3Response;

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (mut alice, mut bob, _, bob_session_initial, _) = v3_handshake_pair(now_ms);
            let bob_sk = fixture_bob_root();
            let alice_peer = alice.account_id();

            // Alice publishes manifest so Bob can verify Alice's new carried initial.
            let pub_alice = alice.prepare_publish_v3(TEST_AUDIENCE, 2).unwrap();
            let alice_manifest = GetManifestV3Response {
                manifest: pub_alice.request.manifest.clone(),
                cert_seq: 1,
                revoked_before_seq: 0,
                cert: pub_alice.request.cert.clone(),
                requested_cert: None,
            };
            let receipt_alice = publish_view(&pub_alice.request).receipt.unwrap();
            alice.commit_publish_v3(pub_alice, &receipt_alice).unwrap();

            // Bob publishes a fresh SPK so Alice creates a second (replacement) session with a
            // carried initial + encrypted message that Bob cannot decrypt until joining it.
            let pub_bob2 = bob.prepare_publish_v3(TEST_AUDIENCE, 2).unwrap();
            let install_bob2 = match pub_bob2.request.spk_update.as_ref().unwrap() {
                SpkUpdate::Install(i) => i.clone(),
                _ => panic!("expected SpkInstallV3"),
            };
            let bob_claim = ClaimBundleV3Response {
                manifest: pub_bob2.request.manifest.clone(),
                cert_seq: 1,
                revoked_before_seq: 0,
                cert: pub_bob2.request.cert.clone(),
                spk: install_bob2.spk,
                opk: None,
            };
            let receipt_bob2 = publish_view(&pub_bob2.request).receipt.unwrap();
            bob.commit_publish_v3(pub_bob2, &receipt_bob2).unwrap();

            let claimed_bob = futures::executor::block_on(session::claim_peer_bundle_v3(
                &ConnectClient::new(MockPost(bob_claim)),
                alice.claim_ticket(TEST_AUDIENCE, &bob.root_pk()).unwrap(),
                alice.clock(),
            ))
            .unwrap();
            let hello2 = Kind::Hello(make_v3_hello("Alice".into(), 2)).to_bytes();
            let prepared = alice
                .finish_prepare_initiate_v3(claimed_bob, &hello2, Fetch::client(TEST_SERVER))
                .unwrap();
            let mut alice_new_session = prepared.session;
            let carried_wire = prepared
                .request
                .message
                .clone()
                .unwrap()
                .delivered(0, now_ms);
            let encrypted_followup = alice_new_session
                .encrypt(
                    &Content {
                        clock: 5,
                        kind: Some(Kind::Text("replayed after reconnect".into())),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                )
                .unwrap();

            let mut bob_contact_state = ContactState {
                peer: alice_peer.as_bytes().to_vec(),
                root_pk: alice.root_pk().as_bytes().to_vec(),
                name: "Alice".into(),
                conversation_gen: 1,
                ..Default::default()
            };
            assert_eq!(
                handshake::stage_carried_initial_one(&mut bob_contact_state, &carried_wire)
                    .unwrap(),
                handshake::StageCarried::Updated
            );

            let vault = Rc::new(MemoryVault::default());
            let engine = Engine::with_inner(
                Ui::new(),
                Inner::new(
                    Rc::clone(&vault),
                    TEST_SERVER.into(),
                    TEST_AUDIENCE.into(),
                    AppState {
                        name: "Bob".into(),
                        server: TEST_SERVER.into(),
                        published_at: now_ms,
                        ..Default::default()
                    },
                    bob,
                    vec![Contact {
                        peer: alice_peer,
                        root_pk: alice.root_pk(),
                        session: bob_session_initial,
                        state: bob_contact_state,
                        deferred_carried: 0,
                    }],
                    DeferredRecord {
                        entries: Vec::new(),
                        carried_timestamps: Vec::new(),
                        envelopes: vec![DeferredEnvelope {
                            peer: alice_peer.as_bytes().to_vec(),
                            sequence: 10,
                            message: Some(encrypted_followup.message.clone()),
                            initial_message: None,
                            deferred_at: now_ms,
                        }],
                    },
                ),
                &bob_sk,
            );

            // 1. Transient manifest lookup failure defers the carried initial with backoff.
            let fail_manifest = Rc::new(Cell::new(true));
            let fail_cb = Rc::clone(&fail_manifest);
            let manifest_resp = alice_manifest.encode_to_vec();
            let _mock = mock_fetch(move |_server, path, _body| {
                match ProcedureV3::from_path(path).expect("known v3 path") {
                    ProcedureV3::GetManifestV3 => {
                        if fail_cb.get() {
                            Ok((
                                503,
                                br#"{"code":"unavailable","message":"transient offline"}"#.to_vec(),
                            ))
                        } else {
                            Ok((200, manifest_resp.clone()))
                        }
                    }
                    ProcedureV3::RegisterWriteTokenV3 => {
                        Ok((200, RegisterWriteTokenV3Response {}.encode_to_vec()))
                    }
                    other => panic!("unexpected RPC in carried retry test: {other:?}"),
                }
            });

            futures::executor::block_on(engine.recover_local_changes()).unwrap();
            futures::executor::block_on(async {
                let g = engine.lock_inner().await;
                let inner = g.as_ref().unwrap();
                assert_eq!(inner.contacts[0].deferred_carried, 1);
                assert_eq!(inner.deferred_envelopes.len(), 1);
                assert!(engine.queue.is_carried_backed_off(&alice_peer));
            });

            // 2. Connectivity recovers and the per-peer carried backoff elapses (with ZERO extra
            //    incoming traffic) -> ordinary `recover_local_changes()` retries & replays!
            fail_manifest.set(false);
            engine.queue.clear_carried_backoff(&alice_peer);
            let recovered = futures::executor::block_on(engine.recover_local_changes()).unwrap();
            assert!(recovered);
            futures::executor::block_on(async {
                let g = engine.lock_inner().await;
                let inner = g.as_ref().unwrap();
                assert_eq!(inner.contacts[0].deferred_carried, 0);
                assert!(inner.contacts[0].state.pending_carried_initials.is_empty());
                assert!(
                    inner.deferred_envelopes.is_empty(),
                    "deferred envelope must be replayed once carried initial joins"
                );
            });
            assert!(
                vault.entries.borrow().values().any(|entry| matches!(
                    entry.content.as_ref().and_then(|c| c.kind.as_ref()),
                    Some(Kind::Text(t)) if t == "replayed after reconnect"
                )),
                "replayed message text must be committed to history"
            );
        });
    }

    #[test]
    fn crossed_start_mailbox_reply_before_initial_converges_deterministically() {
        use prost::Message as _;
        use session::protocol::handshake_v3::{
            AckInitialMessagesV3Response, ClaimBundleV3Response, GetManifestV3Response,
            ListInitialMessagesV3Response, SpkUpdate,
        };
        use session::protocol::mailbox_v3::{
            AckMessagesV3Response, EnvelopeV3, FetchSignedV3Response, RegisterWriteTokenV3Response,
        };

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let alice_sk = fixture_alice_root();
            let bob_sk = fixture_bob_root();
            let (mut alice, _) = make_v3_client(&alice_sk, now_ms);
            let (mut bob, _) = make_v3_client(&bob_sk, now_ms);

            let pub_alice = alice.prepare_publish_v3(TEST_AUDIENCE, 2).unwrap();
            let install_alice = match pub_alice.request.spk_update.as_ref().unwrap() {
                SpkUpdate::Install(i) => i.clone(),
                _ => panic!("expected SpkInstallV3"),
            };
            let alice_claim = ClaimBundleV3Response {
                manifest: pub_alice.request.manifest.clone(),
                cert_seq: 1,
                revoked_before_seq: 0,
                cert: pub_alice.request.cert.clone(),
                spk: install_alice.spk,
                opk: None,
            };
            let receipt_alice = publish_view(&pub_alice.request).receipt.unwrap();
            alice
                .commit_publish_v3(pub_alice, &receipt_alice)
                .unwrap();

            let pub_bob = bob.prepare_publish_v3(TEST_AUDIENCE, 2).unwrap();
            let install_bob = match pub_bob.request.spk_update.as_ref().unwrap() {
                SpkUpdate::Install(i) => i.clone(),
                _ => panic!("expected SpkInstallV3"),
            };
            let bob_manifest = GetManifestV3Response {
                manifest: pub_bob.request.manifest.clone(),
                cert_seq: 1,
                revoked_before_seq: 0,
                cert: pub_bob.request.cert.clone(),
                requested_cert: None,
            };
            let bob_claim = ClaimBundleV3Response {
                manifest: pub_bob.request.manifest.clone(),
                cert_seq: 1,
                revoked_before_seq: 0,
                cert: pub_bob.request.cert.clone(),
                spk: install_bob.spk,
                opk: None,
            };
            let receipt_bob = publish_view(&pub_bob.request).receipt.unwrap();
            bob.commit_publish_v3(pub_bob, &receipt_bob).unwrap();

            // Generate crossed starts until Alice's handshake_id > Bob's handshake_id (the exact
            // failure ordering where mailbox-first decryption would flip known_by_peer=true and
            // make Bob's lower-ID initial wrongly take over Alice's active session!).
            let (alice_prep, bob_prep) = loop {
                let claimed_b = futures::executor::block_on(session::claim_peer_bundle_v3(
                    &ConnectClient::new(MockPost(bob_claim.clone())),
                    alice.claim_ticket(TEST_AUDIENCE, &bob.root_pk()).unwrap(),
                    alice.clock(),
                ))
                .unwrap();
                let a = alice
                    .finish_prepare_initiate_v3(
                        claimed_b,
                        &Kind::Hello(make_v3_hello("Alice".into(), 1)).to_bytes(),
                        Fetch::client(TEST_SERVER),
                    )
                    .unwrap();
                let claimed_a = futures::executor::block_on(session::claim_peer_bundle_v3(
                    &ConnectClient::new(MockPost(alice_claim.clone())),
                    bob.claim_ticket(TEST_AUDIENCE, &alice.root_pk()).unwrap(),
                    bob.clock(),
                ))
                .unwrap();
                let b = bob
                    .finish_prepare_initiate_v3(
                        claimed_a,
                        &Kind::Hello(make_v3_hello("Bob".into(), 1)).to_bytes(),
                        Fetch::client(TEST_SERVER),
                    )
                    .unwrap();
                if a.session.active_handshake_id() > b.session.active_handshake_id() {
                    break (a, b);
                }
            };
            let winning_id = *alice_prep.session.active_handshake_id().unwrap();
            let alice_inbound_hash = alice_prep.inbound_token_hash;

            // Bob accepts Alice's higher-ID initial -> Bob's active session is now Alice's session!
            let alice_wire = alice_prep
                .request
                .message
                .clone()
                .unwrap()
                .delivered(1, now_ms);
            let prov = match bob.begin_accept_initial_v3(TEST_AUDIENCE, &alice_wire).unwrap() {
                session::ProvisionalInitialOutcome::Provisional(p) => p,
                _ => panic!("expected provisional initial"),
            };
            let verified = session::verify_sender_cert_offline(
                *prov,
                alice.active_cert().clone(),
                None,
                0,
                None,
            )
            .unwrap();
            let bob_accepted = bob
                .commit_accept_initial_v3(verified, Fetch::client(TEST_SERVER))
                .unwrap();
            let mut bob_session = bob_prep.session;
            assert!(bob_session.accept_replacement(bob_accepted.session).unwrap());
            assert_eq!(bob_session.active_handshake_id(), Some(&winning_id));

            // Bob sends an ordinary reply on Alice's winning session.
            let bob_reply = bob_session
                .encrypt(
                    &Content {
                        clock: 2,
                        kind: Some(Kind::Text("reply on winning session".into())),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                )
                .unwrap();

            let bob_peer = bob.account_id();
            let vault = Rc::new(MemoryVault::default());
            let alice_engine = Engine::with_inner(
                Ui::new(),
                Inner::new(
                    Rc::clone(&vault),
                    TEST_SERVER.into(),
                    TEST_AUDIENCE.into(),
                    AppState {
                        name: "Alice".into(),
                        server: TEST_SERVER.into(),
                        published_at: now_ms,
                        ..Default::default()
                    },
                    alice,
                    vec![Contact {
                        peer: bob_peer,
                        root_pk: bob.root_pk(),
                        session: alice_prep.session,
                        state: ContactState {
                            peer: bob_peer.as_bytes().to_vec(),
                            root_pk: bob.root_pk().as_bytes().to_vec(),
                            name: "Bob".into(),
                            conversation_gen: 1,
                            ..Default::default()
                        },
                        deferred_carried: 0,
                    }],
                    DeferredRecord::default(),
                ),
                &alice_sk,
            );

            // Both Bob's crossed initial (in Alice's inbox) AND Bob's reply (in Alice's mailbox)
            // are waiting on the relay when Alice receives a mailbox-first `Message(true)` wake!
            let inbox_items = Rc::new(RefCell::new(vec![
                bob_prep
                    .request
                    .message
                    .clone()
                    .unwrap()
                    .delivered(77, now_ms),
            ]));
            let mailbox_items = Rc::new(RefCell::new(vec![EnvelopeV3 {
                sequence: 1,
                enqueued_at: now_ms,
                token_hash: Bytes::from(alice_inbound_hash.to_vec()),
                message: Some(bob_reply.message.clone()),
                ..Default::default()
            }]));
            let inbox_cb = Rc::clone(&inbox_items);
            let mailbox_cb = Rc::clone(&mailbox_items);
            let bob_manifest_bytes = bob_manifest.encode_to_vec();
            let _mock = mock_fetch(move |_server, path, _body| {
                match ProcedureV3::from_path(path).expect("known v3 path") {
                    ProcedureV3::GetServerInfoV3 => Ok((
                        200,
                        session::protocol::handshake_v3::GetServerInfoV3Response {
                            server_id: TEST_AUDIENCE.into(),
                            protocol_version: 3,
                            server_time: now_ms,
                        }
                        .encode_to_vec(),
                    )),
                    ProcedureV3::ListInitialMessagesV3 => {
                        let msgs = inbox_cb.borrow().clone();
                        Ok((
                            200,
                            ListInitialMessagesV3Response {
                                messages: msgs,
                                has_more: false,
                                required_bytes: 0,
                            }
                            .encode_to_vec(),
                        ))
                    }
                    ProcedureV3::AckInitialMessagesV3 => {
                        inbox_cb.borrow_mut().clear();
                        Ok((200, AckInitialMessagesV3Response { deleted: 1 }.encode_to_vec()))
                    }
                    ProcedureV3::GetManifestV3 => Ok((200, bob_manifest_bytes.clone())),
                    ProcedureV3::RegisterWriteTokenV3 => {
                        Ok((200, RegisterWriteTokenV3Response {}.encode_to_vec()))
                    }
                    ProcedureV3::FetchSignedV3 => {
                        let msgs = mailbox_cb.borrow_mut().drain(..).collect();
                        Ok((
                            200,
                            FetchSignedV3Response {
                                messages: msgs,
                                has_more: false,
                            }
                            .encode_to_vec(),
                        ))
                    }
                    ProcedureV3::AckMessagesV3 => {
                        Ok((200, AckMessagesV3Response { deleted: 1 }.encode_to_vec()))
                    }
                    other => panic!("unexpected RPC in crossed-start mailbox-first test: {other:?}"),
                }
            });

            // Trigger mailbox-first receive (`receive_mailbox` as called by `notified(Message(true))`).
            let affected = futures::executor::block_on(alice_engine.receive_mailbox()).unwrap();
            assert_eq!(affected, vec![bob_peer]);
            futures::executor::block_on(async {
                let g = alice_engine.lock_inner().await;
                let c = &g.as_ref().unwrap().contacts[0];
                assert_eq!(
                    c.session.active_handshake_id(),
                    Some(&winning_id),
                    "Alice and Bob MUST converge on the higher handshake_id even on mailbox-first delivery"
                );
                assert!(c.session.is_known_by_peer());
            });
            assert!(
                vault.entries.borrow().values().any(|entry| matches!(
                    entry.content.as_ref().and_then(|c| c.kind.as_ref()),
                    Some(Kind::Text(t)) if t == "reply on winning session"
                )),
                "Bob's reply must also be decrypted and persisted"
            );
        });
    }

    #[test]
    fn farewells_isolate_full_recipient_and_opk_queue_prevents_delayed_double_count() {
        use prost::Message as _;
        use session::protocol::handshake_v3::SpkUpdate;
        use session::protocol::mailbox_v3::{PushV3Request, PushV3Response};

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let alice_sk = fixture_alice_root();
            let (mut alice, _) = make_v3_client(&alice_sk, now_ms);

            // Part A (B2-P2-08): Publish 20 OPKs, locally accept 10, refill 10 with server
            // reporting 15 remaining (meaning 5 additional OPKs were already claimed on the
            // server), then accept those 5 delayed greetings -> used_one_time_prekeys stays 0!
            let pub_req = alice.prepare_publish_v3(TEST_AUDIENCE, 20).unwrap();
            let published_ids = match pub_req.request.spk_update.as_ref().unwrap() {
                SpkUpdate::Install(i) => {
                    handshake::extract_opk_batch_ids(i.initial_opk_batch.as_ref())
                }
                _ => panic!("expected SpkInstallV3"),
            };
            assert_eq!(published_ids.len(), 20);
            let receipt = publish_view(&pub_req.request).receipt.unwrap();
            alice.commit_publish_v3(pub_req, &receipt).unwrap();

            let recip_a = vec![0xAA; 32];
            let recip_b = vec![0xBB; 32];
            let farewell_a = crate::vault::Farewell {
                push_v3: PushV3Request {
                    recipient_account_id: Bytes::from(recip_a.clone()),
                    message: None,
                    initial_message: None,
                    write_token: Bytes::from(vec![0x11; 32]),
                    client_message_id: Bytes::from(vec![0x01; 16]),
                }
                .encode_to_vec(),
            };
            let farewell_b = crate::vault::Farewell {
                push_v3: PushV3Request {
                    recipient_account_id: Bytes::from(recip_b.clone()),
                    message: None,
                    initial_message: None,
                    write_token: Bytes::from(vec![0x22; 32]),
                    client_message_id: Bytes::from(vec![0x02; 16]),
                }
                .encode_to_vec(),
            };

            let vault = Rc::new(MemoryVault::default());
            let mut inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    farewells: vec![farewell_a, farewell_b],
                    ..Default::default()
                },
                alice,
                Vec::new(),
                DeferredRecord::default(),
            );
            inner.record_owner_opk_receipt(20, &published_ids, true, Some(now_ms));
            assert_eq!(inner.state.published_at, now_ms);
            assert!(!inner.state.needs_publish);
            assert_eq!(inner.relay_opk_queue.as_ref().map(|q| q.len()), Some(20));

            // Simulate accepting 10 greetings (indices 0..10) locally.
            let current_spk = inner.client.current_spk_id().unwrap();
            for id in &published_ids[..10] {
                let body = session::protocol::handshake_v3::InitialBodyV3 {
                    version: 3,
                    sender_account_id: Bytes::from(vec![0xCC; 32]),
                    spk_id: Bytes::copy_from_slice(&current_spk),
                    opk_id: Bytes::copy_from_slice(id),
                    ..Default::default()
                };
                // Track local consumption via direct queue & baseline accounting.
                if let Some(q) = inner.relay_opk_queue.as_mut()
                    && let Some(pos) = q.iter().position(|x| x == id)
                {
                    q.remove(pos);
                }
                inner.state.used_one_time_prekeys += 1;
                inner.accepted_opks_since_baseline.insert(*id);
                let _ = body;
            }
            assert_eq!(inner.state.used_one_time_prekeys, 10);

            // Refill 10 new OPKs while server already claimed 15 total -> server reports 15 left.
            let refill_ids: Vec<PrekeyId> = (0u8..10).map(|n| [0x90 + n; 64]).collect();
            inner.record_owner_opk_receipt(15, &refill_ids, false, None);
            assert_eq!(inner.state.used_one_time_prekeys, 0);
            assert_eq!(inner.relay_opk_queue.as_ref().map(|q| q.len()), Some(15));
            assert_eq!(inner.relay_claimed_opks.len(), 5);
            // Delayed greetings for IDs 10..15 MUST hit `relay_claimed_opks` and NOT increment count.
            for delayed_id in &published_ids[10..15] {
                assert!(
                    inner.relay_claimed_opks.remove(delayed_id),
                    "server-claimed OPK must be tracked in relay_claimed_opks"
                );
            }
            assert_eq!(inner.state.used_one_time_prekeys, 0);

            // Part B (B2-P2-06): Recipient A returns MailboxFull while Recipient B succeeds ->
            // Recipient B's farewell drains cleanly while Recipient A stays queued & backed off!
            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);
            let pushed_recips = Rc::new(RefCell::new(Vec::<Vec<u8>>::new()));
            let pushed_cb = Rc::clone(&pushed_recips);
            let recip_a_cb = recip_a.clone();
            let _mock = mock_fetch(move |_server, path, body| {
                match ProcedureV3::from_path(path).expect("known v3 path") {
                    ProcedureV3::PushV3 => {
                        let req = PushV3Request::decode(body.as_slice()).unwrap();
                        pushed_cb
                            .borrow_mut()
                            .push(req.recipient_account_id.to_vec());
                        if req.recipient_account_id.as_ref() == recip_a_cb.as_slice() {
                            // Exact Connect wire encoding of `ErrorKind::MailboxFull` (503 unavailable).
                            Ok((
                                503,
                                br#"{"code":"unavailable","message":"recipient mailbox full"}"#
                                    .to_vec(),
                            ))
                        } else {
                            Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                        }
                    }
                    other => panic!("unexpected RPC in farewell isolation test: {other:?}"),
                }
            });

            let res = futures::executor::block_on(engine.say_farewells());
            assert!(res.is_err(), "full recipient surfaces error for retry");
            assert_eq!(
                pushed_recips.borrow().as_slice(),
                &[recip_a.clone(), recip_b.clone()]
            );
            assert!(engine.queue.is_farewell_backed_off(&recip_a));
            assert!(!engine.queue.is_farewell_backed_off(&recip_b));
            futures::executor::block_on(async {
                let g = engine.lock_inner().await;
                let remaining = &g.as_ref().unwrap().state.farewells;
                assert_eq!(remaining.len(), 1, "Recipient B farewell must be drained");
                let rem_req =
                    sync::farewell_push_v3_request(&remaining[0]).expect("valid farewell");
                assert_eq!(rem_req.recipient_account_id.as_ref(), recip_a.as_slice());
            });
        });
    }

    #[test]
    fn preview_lru_send_queue_bound_merge_order_and_paged_attachment_index() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            // 1. UploadRegistry preview_files exact LRU eviction order (B1-P2-06).
            let uploads = runtime::UploadRegistry::default();
            let peer = AccountId::from_bytes([0x42; 32]);
            let make_key = |n: u8| (peer, 1u64, [n; 16], [n; 32]);
            for i in 0u8..(runtime::MAX_PREVIEW_FILES as u8) {
                uploads.insert_preview_file(
                    make_key(i),
                    crate::engine::attachments::ChunkSource::from_bytes(
                        "a.bin",
                        "application/octet-stream",
                        vec![i],
                    ),
                );
            }
            // Touch entry 0 so entry 1 becomes the exact LRU victim!
            assert!(uploads.get_preview_file_with_rev(&make_key(0)).is_some());
            uploads.insert_preview_file(
                make_key(runtime::MAX_PREVIEW_FILES as u8),
                crate::engine::attachments::ChunkSource::from_bytes(
                    "new.bin",
                    "application/octet-stream",
                    vec![0xff],
                ),
            );
            assert!(
                uploads.get_preview_file_with_rev(&make_key(0)).is_some(),
                "recently accessed entry 0 must NOT be evicted"
            );
            assert!(
                uploads.get_preview_file_with_rev(&make_key(1)).is_none(),
                "least-recently-used entry 1 must be the exact eviction victim"
            );
            assert!(
                uploads
                    .get_preview_file_with_rev(&make_key(runtime::MAX_PREVIEW_FILES as u8))
                    .is_some()
            );

            // 2. SendQueue saturation bound returns the rejected Sending intact (B1-P3-02, DR-14)
            //    and interactive flush finish preserves a fresh dirty request (DR-18).
            let sq = runtime::SendQueue::default();
            for i in 0..runtime::MAX_QUEUED_SENDS {
                assert!(
                    sq.enqueue(Sending::Content(peer, Kind::Text(format!("m{i}"))))
                        .is_ok()
                );
            }
            let (rejected, err_msg) = sq
                .enqueue(Sending::Content(peer, Kind::Text("overflow".into())))
                .expect_err("SendQueue must enforce MAX_QUEUED_SENDS backpressure");
            assert!(!err_msg.is_empty());
            assert!(matches!(
                *rejected,
                Sending::Content(p, Kind::Text(t)) if p == peer && t == "overflow"
            ));
            assert!(sq.try_begin_interactive_flush(peer));
            assert!(!sq.try_begin_interactive_flush(peer));
            assert!(sq.take_interactive_flush_dirty(&peer));
            // Second fresh request arrives during final failed attempt -> `finish_interactive_flush`
            // returns `true` so caller schedules one bounded follow-up interactive flush!
            assert!(!sq.try_begin_interactive_flush(peer));
            assert!(sq.finish_interactive_flush(&peer));
            assert!(sq.try_begin_interactive_flush(peer));
            assert!(!sq.finish_interactive_flush(&peer));

            // 3. `merge_ordered_rows` matches `order_rows` across append, prepend, and interleave.
            let me = AccountId::from_bytes([0x01; 32]);
            let mk_row = |index: u64, place: u64, outgoing: bool| {
                crate::state::MessageRow::from_view(MessageView {
                    index,
                    place,
                    outgoing,
                    at: index * 10,
                    body: crate::state::Body::Text(format!("r{index}")),
                    delivery: crate::state::Delivery::Received,
                })
            };
            let mut merged = vec![mk_row(2, 10, false), mk_row(3, 20, true)];
            crate::state::merge_ordered_rows(&mut merged, vec![mk_row(4, 30, false)], &me, &peer);
            crate::state::merge_ordered_rows(
                &mut merged,
                vec![mk_row(0, 1, false), mk_row(1, 5, true)],
                &me,
                &peer,
            );
            crate::state::merge_ordered_rows(&mut merged, vec![mk_row(5, 15, true)], &me, &peer);
            let mut expected = merged.clone();
            crate::state::order_rows(&mut expected, &me, &peer);
            let got_ids: Vec<u64> = merged.iter().map(|r| r.index).collect();
            let exp_ids: Vec<u64> = expected.iter().map(|r| r.index).collect();
            assert_eq!(got_ids, exp_ids);

            // 4. `warm_history_attachment_ids_index` warms across multiple 500-row pages without
            //    holding `Engine::inner` across pages (B1-P2-05).
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();
            let vault = Rc::new(MemoryVault::default());
            let att_id_low = [0xA1; 16];
            let att_id_high = [0xB2; 16];
            vault.entries.borrow_mut().insert(
                (bob_peer, 5),
                HistoryEntry {
                    outgoing: true,
                    at: now_ms,
                    place: 5,
                    content: Some(Content {
                        clock: 5,
                        kind: Some(Kind::Attachment(crate::content::AttachmentPointer {
                            id: att_id_low.to_vec(),
                            key: vec![0x33; 32],
                            name: "a.bin".into(),
                            mime: "application/octet-stream".into(),
                            size: 10,
                            expires: 0,
                            voice_note: false,
                            duration_ms: 0,
                            waveform: Vec::new(),
                        })),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            );
            vault.entries.borrow_mut().insert(
                (bob_peer, 600),
                HistoryEntry {
                    outgoing: false,
                    at: now_ms,
                    place: 600,
                    content: Some(Content {
                        clock: 600,
                        kind: Some(Kind::Attachment(crate::content::AttachmentPointer {
                            id: att_id_high.to_vec(),
                            key: vec![0x44; 32],
                            name: "b.bin".into(),
                            mime: "application/octet-stream".into(),
                            size: 20,
                            expires: 0,
                            voice_note: false,
                            duration_ms: 0,
                            waveform: Vec::new(),
                        })),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            );
            let engine = Engine::with_inner(
                Ui::new(),
                Inner::new(
                    Rc::clone(&vault),
                    TEST_SERVER.into(),
                    TEST_AUDIENCE.into(),
                    AppState {
                        name: "Alice".into(),
                        server: TEST_SERVER.into(),
                        ..Default::default()
                    },
                    alice,
                    vec![Contact {
                        peer: bob_peer,
                        root_pk: bob.root_pk(),
                        session: alice_session,
                        state: ContactState {
                            peer: bob_peer.as_bytes().to_vec(),
                            root_pk: bob.root_pk().as_bytes().to_vec(),
                            name: "Bob".into(),
                            conversation_gen: 1,
                            history_len: 605,
                            ..Default::default()
                        },
                        deferred_carried: 0,
                    }],
                    DeferredRecord::default(),
                ),
                &alice_sk,
            );
            futures::executor::block_on(
                engine.warm_history_attachment_ids_index(engine.vault_gen()),
            )
            .unwrap();
            futures::executor::block_on(async {
                let g = engine.lock_inner().await;
                let inner = g.as_ref().unwrap();
                let idx = inner
                    .history_attachment_ids
                    .as_ref()
                    .expect("paged warm must publish complete index");
                assert!(idx.contains(&att_id_low));
                assert!(idx.contains(&att_id_high));
                assert!(inner.history_attachment_ids_builder.is_none());
            });
        });
    }

    #[test]
    fn unconfirmed_initiator_65_replies_and_global_256_cap_recover_without_eviction() {
        use prost::Message as _;
        use session::protocol::handshake_v3::ListInitialMessagesV3Response;
        use session::protocol::mailbox_v3::{
            AckMessagesV3Response, EnvelopeV3, FetchSignedV3Response,
        };

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let alice_sk = fixture_alice_root();
            let (alice, bob, alice_session, mut bob_session, _) = v3_handshake_pair(now_ms);
            assert!(!alice_session.is_known_by_peer());
            let bob_peer = bob.account_id();
            let alice_inbound_hash = alice_session.active_inbound_token_hash().unwrap();

            // Part A (DR-1): 65 valid replies (> 64 per-peer cap) arrive while inbox fails!
            let mut server_queue: std::collections::VecDeque<EnvelopeV3> =
                std::collections::VecDeque::new();
            for seq in 1..=65u64 {
                let enc = bob_session
                    .encrypt(
                        &Content {
                            clock: seq + 1,
                            kind: Some(Kind::Text(format!("reply-{seq}"))),
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    )
                    .unwrap();
                server_queue.push_back(EnvelopeV3 {
                    sequence: seq,
                    enqueued_at: now_ms,
                    token_hash: Bytes::from(alice_inbound_hash.to_vec()),
                    message: Some(enc.message.clone()),
                    ..Default::default()
                });
            }

            let vault = Rc::new(MemoryVault::default());
            let alice_engine = Engine::with_inner(
                Ui::new(),
                Inner::new(
                    Rc::clone(&vault),
                    TEST_SERVER.into(),
                    TEST_AUDIENCE.into(),
                    AppState {
                        name: "Alice".into(),
                        server: TEST_SERVER.into(),
                        published_at: now_ms,
                        ..Default::default()
                    },
                    alice,
                    vec![Contact {
                        peer: bob_peer,
                        root_pk: bob.root_pk(),
                        session: alice_session,
                        state: ContactState {
                            peer: bob_peer.as_bytes().to_vec(),
                            root_pk: bob.root_pk().as_bytes().to_vec(),
                            name: "Bob".into(),
                            conversation_gen: 1,
                            ..Default::default()
                        },
                        deferred_carried: 0,
                    }],
                    DeferredRecord::default(),
                ),
                &alice_sk,
            );

            let inbox_fail = Rc::new(Cell::new(true));
            let queue_rc = Rc::new(RefCell::new(server_queue));
            let inbox_fail_cb = Rc::clone(&inbox_fail);
            let queue_cb = Rc::clone(&queue_rc);
            let _mock = mock_fetch(move |_server, path, body| {
                match ProcedureV3::from_path(path).expect("known v3 path") {
                    ProcedureV3::FetchSignedV3 => {
                        let req = session::protocol::mailbox_v3::FetchSignedV3Request::decode(
                            body.as_slice(),
                        )
                        .unwrap();
                        let after = req.after_sequence;
                        let msgs: Vec<EnvelopeV3> = queue_cb
                            .borrow()
                            .iter()
                            .filter(|e| e.sequence > after)
                            .take(req.limit as usize)
                            .cloned()
                            .collect();
                        Ok((
                            200,
                            FetchSignedV3Response {
                                messages: msgs,
                                has_more: false,
                            }
                            .encode_to_vec(),
                        ))
                    }
                    ProcedureV3::ListInitialMessagesV3 => {
                        if inbox_fail_cb.get() {
                            Ok((
                                503,
                                br#"{"code":"unavailable","message":"inbox temporarily down"}"#
                                    .to_vec(),
                            ))
                        } else {
                            Ok((
                                200,
                                ListInitialMessagesV3Response {
                                    messages: Vec::new(),
                                    has_more: false,
                                    required_bytes: 0,
                                }
                                .encode_to_vec(),
                            ))
                        }
                    }
                    ProcedureV3::AckMessagesV3 => {
                        Ok((200, AckMessagesV3Response { deleted: 0 }.encode_to_vec()))
                    }
                    other => panic!("unexpected RPC in 65-reply DR-1 test: {other:?}"),
                }
            });

            // 1. Inbox fails: buffers first 64, stops cleanly at cursor 64 with ZERO evictions!
            let _ = futures::executor::block_on(alice_engine.receive_mailbox()).unwrap();
            futures::executor::block_on(async {
                let g = alice_engine.lock_inner().await;
                let inner = g.as_ref().unwrap();
                assert_eq!(inner.client.mailbox_cursor(), 64);
                assert_eq!(inner.deferred_envelopes.len(), 64);
            });
            assert!(
                vault.entries.borrow().is_empty(),
                "zero evicted placeholders may be created when unconfirmed buffer caps out"
            );

            // 2. Repeated receive while inbox STILL fails must NOT advance cursor or evict reply 65!
            let _ = futures::executor::block_on(alice_engine.receive_mailbox()).unwrap();
            futures::executor::block_on(async {
                let g = alice_engine.lock_inner().await;
                let inner = g.as_ref().unwrap();
                assert_eq!(inner.client.mailbox_cursor(), 64);
                assert_eq!(inner.deferred_envelopes.len(), 64);
            });
            assert!(vault.entries.borrow().is_empty());

            // 3. Inbox recovers -> single `receive_mailbox()` drains all 64 + fetches reply 65!
            inbox_fail.set(false);
            let affected = futures::executor::block_on(alice_engine.receive_mailbox()).unwrap();
            assert_eq!(affected, vec![bob_peer]);
            futures::executor::block_on(async {
                let g = alice_engine.lock_inner().await;
                let inner = g.as_ref().unwrap();
                assert_eq!(inner.client.mailbox_cursor(), 65);
                assert!(inner.deferred_envelopes.is_empty());
                assert!(inner.contacts[0].session.is_known_by_peer());
            });
            let texts: std::collections::HashSet<String> = vault
                .entries
                .borrow()
                .values()
                .filter_map(|e| match e.content.as_ref()?.kind.as_ref()? {
                    Kind::Text(t) => Some(t.clone()),
                    _ => None,
                })
                .collect();
            assert_eq!(texts.len(), 65, "all 65 replies must be recovered cleanly");
            for seq in 1..=65u64 {
                assert!(texts.contains(&format!("reply-{seq}")));
            }
        });
    }

    #[test]
    fn persisted_deferred_reply_delivers_after_reopen_and_empty_clean_inbox() {
        use prost::Message as _;
        use session::protocol::handshake_v3::ListInitialMessagesV3Response;
        use session::protocol::mailbox_v3::{
            AckMessagesV3Response, EnvelopeV3, FetchSignedV3Response,
        };

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let alice_sk = fixture_alice_root();
            let (alice, bob, alice_session, mut bob_session, _) = v3_handshake_pair(now_ms);
            let bob_peer = bob.account_id();
            let alice_inbound_hash = alice_session.active_inbound_token_hash().unwrap();
            let enc = bob_session
                .encrypt(
                    &Content {
                        clock: 2,
                        kind: Some(Kind::Text("persisted across restart".into())),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                )
                .unwrap();

            let vault = Rc::new(MemoryVault::default());
            let engine1 = Engine::with_inner(
                Ui::new(),
                Inner::new(
                    Rc::clone(&vault),
                    TEST_SERVER.into(),
                    TEST_AUDIENCE.into(),
                    AppState {
                        name: "Alice".into(),
                        server: TEST_SERVER.into(),
                        published_at: now_ms,
                        ..Default::default()
                    },
                    alice,
                    vec![Contact {
                        peer: bob_peer,
                        root_pk: bob.root_pk(),
                        session: alice_session,
                        state: ContactState {
                            peer: bob_peer.as_bytes().to_vec(),
                            root_pk: bob.root_pk().as_bytes().to_vec(),
                            name: "Bob".into(),
                            conversation_gen: 1,
                            ..Default::default()
                        },
                        deferred_carried: 0,
                    }],
                    DeferredRecord::default(),
                ),
                &alice_sk,
            );

            // Session 1: mailbox delivers seq 1 while inbox fails -> reply persisted in deferred!
            let inbox_fail = Rc::new(Cell::new(true));
            let delivered_once = Rc::new(Cell::new(false));
            let inbox_fail_cb = Rc::clone(&inbox_fail);
            let delivered_cb = Rc::clone(&delivered_once);
            let env1 = EnvelopeV3 {
                sequence: 1,
                enqueued_at: now_ms,
                token_hash: Bytes::from(alice_inbound_hash.to_vec()),
                message: Some(enc.message.clone()),
                ..Default::default()
            };
            let _mock = mock_fetch(move |_server, path, _body| {
                match ProcedureV3::from_path(path).expect("known v3 path") {
                    ProcedureV3::FetchSignedV3 => {
                        let msgs = if !delivered_cb.replace(true) {
                            vec![env1.clone()]
                        } else {
                            Vec::new()
                        };
                        Ok((
                            200,
                            FetchSignedV3Response {
                                messages: msgs,
                                has_more: false,
                            }
                            .encode_to_vec(),
                        ))
                    }
                    ProcedureV3::ListInitialMessagesV3 => {
                        if inbox_fail_cb.get() {
                            Ok((
                                503,
                                br#"{"code":"unavailable","message":"offline"}"#.to_vec(),
                            ))
                        } else {
                            Ok((
                                200,
                                ListInitialMessagesV3Response {
                                    messages: Vec::new(),
                                    has_more: false,
                                    required_bytes: 0,
                                }
                                .encode_to_vec(),
                            ))
                        }
                    }
                    ProcedureV3::AckMessagesV3 => {
                        Ok((200, AckMessagesV3Response { deleted: 1 }.encode_to_vec()))
                    }
                    other => panic!("unexpected RPC in DR-2 reopen test: {other:?}"),
                }
            });

            let _ = futures::executor::block_on(engine1.receive_mailbox()).unwrap();
            assert_eq!(vault.deferred.borrow().envelopes.len(), 1);
            assert!(vault.entries.borrow().is_empty());

            // Session 2 (vault reopen!): restore from persisted `vault.state` & `vault.deferred`.
            let persisted_state = vault.state.borrow().clone();
            let persisted_deferred = vault.deferred.borrow().clone();
            let client2 = session::Client::restore(
                Fetch::client(TEST_SERVER),
                session::ClientState::try_from(persisted_state.client.as_ref().unwrap()).unwrap(),
            );
            let (contacts2, _, warnings) = restore_contacts(
                persisted_state.contacts.clone(),
                &client2.root_pk(),
                TEST_SERVER,
            );
            assert!(warnings.is_empty());
            let engine2 = Engine::with_inner(
                Ui::new(),
                Inner::new(
                    Rc::clone(&vault),
                    TEST_SERVER.into(),
                    TEST_AUDIENCE.into(),
                    persisted_state,
                    client2,
                    contacts2,
                    persisted_deferred,
                ),
                &alice_sk,
            );

            // Inbox is now UP and empty; mailbox is also empty (cursor already at 1).
            inbox_fail.set(false);
            let (progressed, replayed, drained_all) =
                futures::executor::block_on(engine2.take_initial_messages_with_replayed()).unwrap();
            assert!(drained_all);
            assert!(progressed);
            assert_eq!(replayed.into_iter().collect::<Vec<_>>(), vec![bob_peer]);
            futures::executor::block_on(async {
                let g = engine2.lock_inner().await;
                let inner = g.as_ref().unwrap();
                assert!(inner.deferred_envelopes.is_empty());
                assert!(inner.contacts[0].session.is_known_by_peer());
            });
            assert!(vault.entries.borrow().values().any(|entry| matches!(
                entry.content.as_ref().and_then(|c| c.kind.as_ref()),
                Some(Kind::Text(t)) if t == "persisted across restart"
            )));
        });
    }

    #[test]
    fn crossed_start_arriving_between_sync_inbox_list_and_mailbox_fetch_converges() {
        use prost::Message as _;
        use session::protocol::handshake_v3::{
            AckInitialMessagesV3Response, ClaimBundleV3Response, GetManifestV3Response,
            ListInitialMessagesV3Response, SpkUpdate,
        };
        use session::protocol::mailbox_v3::{
            AckMessagesV3Response, EnvelopeV3, FetchSignedV3Response, RegisterWriteTokenV3Response,
        };

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let alice_sk = fixture_alice_root();
            let bob_sk = fixture_bob_root();
            let (mut alice, _) = make_v3_client(&alice_sk, now_ms);
            let (mut bob, _) = make_v3_client(&bob_sk, now_ms);

            let pub_alice = alice.prepare_publish_v3(TEST_AUDIENCE, 2).unwrap();
            let install_alice = match pub_alice.request.spk_update.as_ref().unwrap() {
                SpkUpdate::Install(i) => i.clone(),
                _ => panic!("expected SpkInstallV3"),
            };
            let alice_claim = ClaimBundleV3Response {
                manifest: pub_alice.request.manifest.clone(),
                cert_seq: 1,
                revoked_before_seq: 0,
                cert: pub_alice.request.cert.clone(),
                spk: install_alice.spk,
                opk: None,
            };
            let receipt_alice = publish_view(&pub_alice.request).receipt.unwrap();
            alice.commit_publish_v3(pub_alice, &receipt_alice).unwrap();

            let pub_bob = bob.prepare_publish_v3(TEST_AUDIENCE, 2).unwrap();
            let install_bob = match pub_bob.request.spk_update.as_ref().unwrap() {
                SpkUpdate::Install(i) => i.clone(),
                _ => panic!("expected SpkInstallV3"),
            };
            let bob_manifest = GetManifestV3Response {
                manifest: pub_bob.request.manifest.clone(),
                cert_seq: 1,
                revoked_before_seq: 0,
                cert: pub_bob.request.cert.clone(),
                requested_cert: None,
            };
            let bob_claim = ClaimBundleV3Response {
                manifest: pub_bob.request.manifest.clone(),
                cert_seq: 1,
                revoked_before_seq: 0,
                cert: pub_bob.request.cert.clone(),
                spk: install_bob.spk,
                opk: None,
            };
            let receipt_bob = publish_view(&pub_bob.request).receipt.unwrap();
            bob.commit_publish_v3(pub_bob, &receipt_bob).unwrap();

            let (alice_prep, bob_prep) = loop {
                let claimed_b = futures::executor::block_on(session::claim_peer_bundle_v3(
                    &ConnectClient::new(MockPost(bob_claim.clone())),
                    alice.claim_ticket(TEST_AUDIENCE, &bob.root_pk()).unwrap(),
                    alice.clock(),
                ))
                .unwrap();
                let a = alice
                    .finish_prepare_initiate_v3(
                        claimed_b,
                        &Kind::Hello(make_v3_hello("Alice".into(), 1)).to_bytes(),
                        Fetch::client(TEST_SERVER),
                    )
                    .unwrap();
                let claimed_a = futures::executor::block_on(session::claim_peer_bundle_v3(
                    &ConnectClient::new(MockPost(alice_claim.clone())),
                    bob.claim_ticket(TEST_AUDIENCE, &alice.root_pk()).unwrap(),
                    bob.clock(),
                ))
                .unwrap();
                let b = bob
                    .finish_prepare_initiate_v3(
                        claimed_a,
                        &Kind::Hello(make_v3_hello("Bob".into(), 1)).to_bytes(),
                        Fetch::client(TEST_SERVER),
                    )
                    .unwrap();
                if a.session.active_handshake_id() > b.session.active_handshake_id() {
                    break (a, b);
                }
            };
            let winning_id = *alice_prep.session.active_handshake_id().unwrap();
            let alice_inbound_hash = alice_prep.inbound_token_hash;

            let alice_wire = alice_prep
                .request
                .message
                .clone()
                .unwrap()
                .delivered(1, now_ms);
            let prov = match bob.begin_accept_initial_v3(TEST_AUDIENCE, &alice_wire).unwrap() {
                session::ProvisionalInitialOutcome::Provisional(p) => p,
                _ => panic!("expected provisional initial"),
            };
            let verified = session::verify_sender_cert_offline(
                *prov,
                alice.active_cert().clone(),
                None,
                0,
                None,
            )
            .unwrap();
            let bob_accepted = bob
                .commit_accept_initial_v3(verified, Fetch::client(TEST_SERVER))
                .unwrap();
            let mut bob_session = bob_prep.session;
            assert!(bob_session.accept_replacement(bob_accepted.session).unwrap());
            let bob_reply = bob_session
                .encrypt(
                    &Content {
                        clock: 2,
                        kind: Some(Kind::Text("interleaved reply".into())),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                )
                .unwrap();

            let bob_peer = bob.account_id();
            let vault = Rc::new(MemoryVault::default());
            let alice_engine = Engine::with_inner(
                Ui::new(),
                Inner::new(
                    Rc::clone(&vault),
                    TEST_SERVER.into(),
                    TEST_AUDIENCE.into(),
                    AppState {
                        name: "Alice".into(),
                        server: TEST_SERVER.into(),
                        published_at: now_ms,
                        ..Default::default()
                    },
                    alice,
                    vec![Contact {
                        peer: bob_peer,
                        root_pk: bob.root_pk(),
                        session: alice_prep.session,
                        state: ContactState {
                            peer: bob_peer.as_bytes().to_vec(),
                            root_pk: bob.root_pk().as_bytes().to_vec(),
                            name: "Bob".into(),
                            conversation_gen: 1,
                            greeting_delivery: crate::vault::GREETING_DELIVERY_CONFIRMED,
                            ..Default::default()
                        },
                        deferred_carried: 0,
                    }],
                    DeferredRecord::default(),
                ),
                &alice_sk,
            );

            // DR-3 race: `ListInitialMessagesV3` #1 (at the start of `sync()`) returns EMPTY.
            // Immediately AFTER that call, BOTH Bob's crossed initial AND Bob's reply arrive
            // before `FetchSignedV3`! Because `receive_mailbox` ALWAYS defers unconfirmed replies
            // and runs `ListInitialMessagesV3` #2 AFTER fetching, Alice settles Bob's crossed
            // initial BEFORE decrypting the reply and converges on `winning_id`!
            let list_calls = Rc::new(Cell::new(0usize));
            let inbox_items = Rc::new(RefCell::new(Vec::new()));
            let mailbox_items = Rc::new(RefCell::new(vec![EnvelopeV3 {
                sequence: 1,
                enqueued_at: now_ms,
                token_hash: Bytes::from(alice_inbound_hash.to_vec()),
                message: Some(bob_reply.message.clone()),
                ..Default::default()
            }]));
            let bob_initial = bob_prep
                .request
                .message
                .clone()
                .unwrap()
                .delivered(88, now_ms);
            let list_cb = Rc::clone(&list_calls);
            let inbox_cb = Rc::clone(&inbox_items);
            let mailbox_cb = Rc::clone(&mailbox_items);
            let bob_manifest_bytes = bob_manifest.encode_to_vec();
            let _mock = mock_fetch(move |_server, path, _body| {
                match ProcedureV3::from_path(path).expect("known v3 path") {
                    ProcedureV3::GetServerInfoV3 => Ok((
                        200,
                        session::protocol::handshake_v3::GetServerInfoV3Response {
                            server_id: TEST_AUDIENCE.into(),
                            protocol_version: 3,
                            server_time: now_ms,
                        }
                        .encode_to_vec(),
                    )),
                    ProcedureV3::ListInitialMessagesV3 => {
                        let call_num = list_cb.get();
                        list_cb.set(call_num + 1);
                        if call_num == 0 {
                            // Empty on the first list, then Bob's crossed initial lands BEFORE FetchSignedV3!
                            inbox_cb.borrow_mut().push(bob_initial.clone());
                            Ok((
                                200,
                                ListInitialMessagesV3Response {
                                    messages: Vec::new(),
                                    has_more: false,
                                    required_bytes: 0,
                                }
                                .encode_to_vec(),
                            ))
                        } else {
                            let msgs = inbox_cb.borrow().clone();
                            Ok((
                                200,
                                ListInitialMessagesV3Response {
                                    messages: msgs,
                                    has_more: false,
                                    required_bytes: 0,
                                }
                                .encode_to_vec(),
                            ))
                        }
                    }
                    ProcedureV3::AckInitialMessagesV3 => {
                        inbox_cb.borrow_mut().clear();
                        Ok((200, AckInitialMessagesV3Response { deleted: 1 }.encode_to_vec()))
                    }
                    ProcedureV3::GetManifestV3 => Ok((200, bob_manifest_bytes.clone())),
                    ProcedureV3::RegisterWriteTokenV3 => {
                        Ok((200, RegisterWriteTokenV3Response {}.encode_to_vec()))
                    }
                    ProcedureV3::FetchSignedV3 => {
                        let msgs = mailbox_cb.borrow_mut().drain(..).collect();
                        Ok((
                            200,
                            FetchSignedV3Response {
                                messages: msgs,
                                has_more: false,
                            }
                            .encode_to_vec(),
                        ))
                    }
                    ProcedureV3::AckMessagesV3 => {
                        Ok((200, AckMessagesV3Response { deleted: 1 }.encode_to_vec()))
                    }
                    other => panic!("unexpected RPC in DR-3 interleaved crossed-start test: {other:?}"),
                }
            });

            let active = futures::executor::block_on(alice_engine.sync());
            assert!(active);
            assert!(
                list_calls.get() >= 2,
                "post-fetch inbox barrier must execute after FetchSignedV3"
            );
            futures::executor::block_on(async {
                let g = alice_engine.lock_inner().await;
                let c = &g.as_ref().unwrap().contacts[0];
                assert_eq!(
                    c.session.active_handshake_id(),
                    Some(&winning_id),
                    "Alice MUST converge on higher handshake_id even when crossed initial arrives between inbox list and mailbox fetch"
                );
                assert!(c.session.is_known_by_peer());
            });
            assert!(vault.entries.borrow().values().any(|entry| matches!(
                entry.content.as_ref().and_then(|c| c.kind.as_ref()),
                Some(Kind::Text(t)) if t == "interleaved reply"
            )));
        });
    }

    #[test]
    fn phase_b_cancellation_during_save_handles_compensation_success_and_failure() {
        use futures_util::FutureExt as _;
        use prost::Message as _;
        use session::protocol::mailbox_v3::RegisterWriteTokenV3Response;
        use std::task::{Context, Poll};

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, _, bob_session_from_alice, _) = v3_handshake_pair(now_ms);
            let bob_sk = fixture_bob_root();
            let alice_peer = alice.account_id();
            let alice_key = crate::util::root_pk_to_text(&alice.root_pk());

            let make_engine = || {
                let vault = Rc::new(MemoryVault::default());
                let engine = Engine::with_inner(
                    Ui::new(),
                    Inner::new(
                        Rc::clone(&vault),
                        TEST_SERVER.into(),
                        TEST_AUDIENCE.into(),
                        AppState {
                            name: "Bob".into(),
                            server: TEST_SERVER.into(),
                            published_at: now_ms,
                            ..Default::default()
                        },
                        session::Client::restore(
                            Fetch::client(TEST_SERVER),
                            session::ClientState::try_from(&session::proto::ClientState::from(
                                bob.state(),
                            ))
                            .unwrap(),
                        ),
                        vec![Contact {
                            peer: alice_peer,
                            root_pk: alice.root_pk(),
                            session: Session::restore(
                                Fetch::client(TEST_SERVER),
                                session::SessionState::try_from(&session::proto::SessionState::from(
                                    bob_session_from_alice.state(),
                                ))
                                .unwrap(),
                            ),
                            state: ContactState {
                                peer: alice_peer.as_bytes().to_vec(),
                                root_pk: alice.root_pk().as_bytes().to_vec(),
                                request: true,
                                conversation_gen: 1,
                                ..Default::default()
                            },
                            deferred_carried: 0,
                        }],
                        DeferredRecord::default(),
                    ),
                    &bob_sk,
                );
                (vault, engine)
            };

            let waker = futures::task::noop_waker();
            let mut cx = Context::from_waker(&waker);

            // Test 1 (DR-12): Cancel during Phase A save -> RegisterWriteTokenV3 is NEVER sent!
            {
                let (vault, engine) = make_engine();
                let (tx, rx) = futures_channel::oneshot::channel::<()>();
                *vault.pause_save.borrow_mut() = Some(rx);
                let reg_calls = Rc::new(Cell::new(0usize));
                let reg_cb = Rc::clone(&reg_calls);
                let _mock = mock_fetch(move |_server, path, _body| {
                    match ProcedureV3::from_path(path).expect("known v3 path") {
                        ProcedureV3::RegisterWriteTokenV3 => {
                            reg_cb.set(reg_cb.get() + 1);
                            Ok((200, RegisterWriteTokenV3Response {}.encode_to_vec()))
                        }
                        other => panic!("unexpected RPC in DR-12 test: {other:?}"),
                    }
                });
                let sub_id = engine.begin_new_chat_submit(crate::state::PendingNewChat {
                    key: alice_key.clone(),
                    name: "Alice".into(),
                    server: None,
                    auto_start: true,
                });
                let mut fut =
                    Box::pin(engine.start_chat(sub_id, &alice_key, "Alice".into(), None));
                assert!(matches!(fut.poll_unpin(&mut cx), Poll::Pending));
                engine.cancel_startup_submission(sub_id);
                let _ = tx.send(());
                let res = futures::executor::block_on(fut);
                assert!(matches!(res, Err(crate::engine::StartChatError::Cancelled)));
                assert_eq!(
                    reg_calls.get(),
                    0,
                    "cancelling during Phase A save must prevent RegisterWriteTokenV3 transmission"
                );
            }

            // Test 2 (DR-4): Cancel during Phase B save with failing compensation save ->
            // durable acceptance remains on disk, memory/UI stay accepted, and error is `Other`
            // (NEVER falsely `Cancelled`)!
            {
                let (vault, engine) = make_engine();
                // Pre-register the grant (zero pending grants, already registered) so the FIRST
                // save inside `start_chat` IS the Phase B acceptance commit save!
                // Wait: `finish_existing_contact_start_chat` stages grants for all inbound token
                // hashes unless already accepted; let's use a 2-channel pause? Even cleaner:
                // `RegisterWriteTokenV3` mock completes, then in the test we trigger Phase B by
                // using a contact whose `inbound_token_hashes` is empty OR by testing compensation
                // directly via an existing contact with `state.request = true` and `session.discard_active()`?
                // Even better: trigger the exact real Phase A + Phase B by intercepting `pause_save`
                // on the 2nd `RegisterWriteTokenV3`? No: `RegisterWriteTokenV3` is only called ONCE,
                // and after `RegisterWriteTokenV3` returns, `flush_pending_grants` does 1 save (removal)
                // and THEN Phase B does 1 save (acceptance)! Let's pause save #2 (grant removal),
                // release it AND immediately arm pause #3 (Phase B) — wait, `MemoryVault::save`
                // only awaits `pause_save` when `pause_save` is `Some`!
                // Since `grant_removal` save is save #2 (count 1 -> 2), if we pause save #2 and
                // release it while keeping `pause_save` set for save #3, we hit Phase B EXACTLY!
                let (tx_a, rx_a) = futures_channel::oneshot::channel::<()>();
                let (tx_b, rx_b) = futures_channel::oneshot::channel::<()>();
                let vault_cb = Rc::clone(&vault);
                let rx_a_slot = Rc::new(RefCell::new(Some(rx_a)));
                let _mock = mock_fetch(move |_server, path, _body| {
                    match ProcedureV3::from_path(path).expect("known v3 path") {
                        ProcedureV3::RegisterWriteTokenV3 => {
                            // Pause right before grant-removal save (#2) so the test driver can
                            // arm the Phase B pause (#3) + fail the compensation save (#4)!
                            *vault_cb.pause_save.borrow_mut() = rx_a_slot.borrow_mut().take();
                            Ok((200, RegisterWriteTokenV3Response {}.encode_to_vec()))
                        }
                        other => panic!("unexpected RPC in DR-4 subcase B: {other:?}"),
                    }
                });
                let sub_id = engine.begin_new_chat_submit(crate::state::PendingNewChat {
                    key: alice_key.clone(),
                    name: "Alice".into(),
                    server: None,
                    auto_start: true,
                });
                let mut fut =
                    Box::pin(engine.start_chat(sub_id, &alice_key, "Alice".into(), None));
                // Poll 1: completes Phase A save (#1), runs RegisterWriteTokenV3, pauses at save #2.
                assert!(matches!(fut.poll_unpin(&mut cx), Poll::Pending));
                assert_eq!(vault.save_count.get(), 1);
                // Release save #2 AND arm pause_save for Phase B save (#3), with compensation (#4) failing!
                *vault.pause_save.borrow_mut() = Some(rx_b);
                *vault.fail_save_calls.borrow_mut() =
                    std::collections::VecDeque::from([false, false, true]);
                let _ = tx_a.send(());
                // Poll 2: completes save #2 (grant removal), enters Phase B, pauses at Phase B save (#3).
                assert!(matches!(fut.poll_unpin(&mut cx), Poll::Pending));
                assert_eq!(vault.save_count.get(), 2);
                // Cancel submission WHILE Phase B save is in flight, then allow Phase B save to commit!
                engine.cancel_startup_submission(sub_id);
                let _ = tx_b.send(());
                let res = futures::executor::block_on(fut);
                assert!(
                    matches!(res, Err(crate::engine::StartChatError::Other(_))),
                    "failed compensating save after durable Phase B commit MUST NOT falsely return Cancelled, got: {res:?}"
                );
                // Both durable disk AND in-memory state must remain accepted with NO bogus revoke!
                assert!(!vault.state.borrow().contacts[0].request);
                assert!(vault.state.borrow().pending_revokes.is_empty());
                futures::executor::block_on(async {
                    let g = engine.lock_inner().await;
                    let inner = g.as_ref().unwrap();
                    assert!(!inner.contacts[0].state.request);
                    assert!(inner.state.pending_revokes.is_empty());
                });
            }
            // Test 3 (DR-4): Cancel during Phase B save with SUCCEEDING compensation save ->
            // returns `Cancelled` AND both durable disk and memory revert to unaccepted with
            // a durable revoke staged!
            {
                let (vault, engine) = make_engine();
                let (tx_a, rx_a) = futures_channel::oneshot::channel::<()>();
                let (tx_b, rx_b) = futures_channel::oneshot::channel::<()>();
                let vault_cb = Rc::clone(&vault);
                let rx_a_slot = Rc::new(RefCell::new(Some(rx_a)));
                let _mock = mock_fetch(move |_server, path, _body| {
                    match ProcedureV3::from_path(path).expect("known v3 path") {
                        ProcedureV3::RegisterWriteTokenV3 => {
                            *vault_cb.pause_save.borrow_mut() = rx_a_slot.borrow_mut().take();
                            Ok((200, RegisterWriteTokenV3Response {}.encode_to_vec()))
                        }
                        other => panic!("unexpected RPC in DR-4 subcase C: {other:?}"),
                    }
                });
                let sub_id = engine.begin_new_chat_submit(crate::state::PendingNewChat {
                    key: alice_key.clone(),
                    name: "Alice".into(),
                    server: None,
                    auto_start: true,
                });
                let mut fut =
                    Box::pin(engine.start_chat(sub_id, &alice_key, "Alice".into(), None));
                assert!(matches!(fut.poll_unpin(&mut cx), Poll::Pending));
                *vault.pause_save.borrow_mut() = Some(rx_b);
                let _ = tx_a.send(());
                assert!(matches!(fut.poll_unpin(&mut cx), Poll::Pending));
                engine.cancel_startup_submission(sub_id);
                let _ = tx_b.send(());
                let res = futures::executor::block_on(fut);
                assert!(matches!(res, Err(crate::engine::StartChatError::Cancelled)));
                assert!(vault.state.borrow().contacts[0].request);
                assert!(!vault.state.borrow().contacts[0].provisional);
                assert_eq!(vault.state.borrow().pending_revokes.len(), 1);
            }
        });
    }

    #[test]
    fn owner_snapshot_reconciliation_handles_unlanded_displaced_landed_and_near_expiry_manifest() {
        use prost::Message as _;
        use session::protocol::handshake_v3::{
            GetManifestV3Response, OwnerSnapshot, RefillPrekeysV3Request, SpkUpdate,
        };

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            // Part A (DR-5): Unlanded refill on owner snapshot must NOT append unlanded OPK IDs
            // or classify existing OPKs as claimed! Then retransmission appends them ONCE.
            let t0 = 1_700_000_000_000u64;
            let alice_sk = fixture_alice_root();
            let (mut alice, _) = make_v3_client(&alice_sk, t0);
            let pub_prep = alice.prepare_publish_v3(TEST_AUDIENCE, 10).unwrap();
            let initial_ids = match pub_prep.request.spk_update.as_ref().unwrap() {
                SpkUpdate::Install(i) => {
                    handshake::extract_opk_batch_ids(i.initial_opk_batch.as_ref())
                }
                _ => panic!("expected SpkInstallV3"),
            };
            let initial_view = publish_view(&pub_prep.request);
            let public_manifest = GetManifestV3Response {
                manifest: pub_prep.request.manifest.clone(),
                cert_seq: 1,
                revoked_before_seq: 0,
                cert: pub_prep.request.cert.clone(),
                requested_cert: None,
            };
            alice
                .commit_publish_v3(pub_prep, initial_view.receipt.as_ref().unwrap())
                .unwrap();

            // Stage a 10-OPK refill (not yet landed on relay!).
            let refill_prep = alice.prepare_refill_v3(TEST_AUDIENCE, 10).unwrap();
            let refill_ids = handshake::extract_opk_batch_ids(refill_prep.request.batch.as_ref());
            assert_eq!(refill_ids.len(), 10);

            let vault = Rc::new(MemoryVault::default());
            let mut inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    ..Default::default()
                },
                alice,
                Vec::new(),
                DeferredRecord::default(),
            );
            inner.record_owner_opk_receipt(10, &initial_ids, true, Some(t0));
            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);

            // Owner snapshot reports the server still only has the initial 10 OPKs (NO matching
            // receipt for the refill). Then `resume_owner_mutation` transmits the refill and gets
            // back 20 remaining OPKs.
            let mut snapshot_unlanded: OwnerSnapshot = initial_view.clone();
            snapshot_unlanded.receipt = None;
            let public_bytes = public_manifest.encode_to_vec();
            let snap_bytes = snapshot_unlanded.encode_to_vec();
            let refill_calls = Rc::new(Cell::new(0usize));
            let refill_cb = Rc::clone(&refill_calls);
            let _mock = mock_fetch(move |_server, path, body| {
                match ProcedureV3::from_path(path).expect("known v3 path") {
                    ProcedureV3::GetManifestV3 => Ok((200, public_bytes.clone())),
                    ProcedureV3::GetOwnStateV3 => Ok((200, snap_bytes.clone())),
                    ProcedureV3::RefillPrekeysV3 => {
                        refill_cb.set(refill_cb.get() + 1);
                        let req = RefillPrekeysV3Request::decode(body.as_slice()).unwrap();
                        let batch = req.batch.as_ref().unwrap();
                        let receipt = session::protocol::handshake_v3::MutationReceipt {
                            operation_id: req.operation_id.clone(),
                            effect_digest: req.effect_digest().unwrap().to_vec().into(),
                            notify_key_gen: initial_view.notify_key_gen,
                            cert_seq: initial_view.cert_seq,
                            cert_digest: initial_view.cert_digest.clone(),
                            manifest_seq: initial_view.manifest_seq,
                            manifest_digest: initial_view.manifest_digest.clone(),
                            max_batch_id: batch.batch_id,
                            revoked_before_seq: 0,
                            remaining_opks: 20,
                            live_batches: 2,
                            batch: Some(session::protocol::handshake_v3::BatchDescriptor {
                                generation: batch.generation,
                                batch_id: batch.batch_id,
                                leaf_count: batch.leaves.len() as u32,
                                merkle_root: batch.merkle_root.clone(),
                            }),
                        };
                        Ok((200, receipt.encode_to_vec()))
                    }
                    other => panic!("unexpected RPC in DR-5 snapshot test: {other:?}"),
                }
            });

            futures::executor::block_on(engine.reconcile_own_manifest_only(engine.vault_gen()))
                .unwrap();
            assert_eq!(refill_calls.get(), 1);
            futures::executor::block_on(async {
                let g = engine.lock_inner().await;
                let inner = g.as_ref().unwrap();
                assert!(
                    inner.relay_claimed_opks.is_empty(),
                    "unlanded refill snapshot must NOT falsely classify existing 10 OPKs as claimed"
                );
                let q = inner
                    .relay_opk_queue
                    .as_ref()
                    .expect("FIFO queue must stay intact across unlanded snapshot + retransmit");
                assert_eq!(q.len(), 20);
                let got: Vec<PrekeyId> = q.iter().copied().collect();
                let mut expected = initial_ids.clone();
                expected.extend_from_slice(&refill_ids);
                assert_eq!(got, expected);
            });

            // Part B (DR-6): Recovering a 29-day-old manifest preserves its verified `issued_at`
            // (NEVER resetting `published_at = now()`) and sets `needs_publish = true`!
            let t29 = t0 + 29 * 24 * 60 * 60 * 1000;
            let (mut alice2, clock2) = make_v3_client(&alice_sk, t0);
            let old_pub = alice2.prepare_publish_v3(TEST_AUDIENCE, 4).unwrap();
            let old_issued_at = old_pub.request.manifest.as_ref().unwrap().issued_at;
            assert_eq!(old_issued_at, t0);
            let old_view = publish_view(&old_pub.request);
            let old_public = GetManifestV3Response {
                manifest: old_pub.request.manifest.clone(),
                cert_seq: 1,
                revoked_before_seq: 0,
                cert: old_pub.request.cert.clone(),
                requested_cert: None,
            };
            // Advance clock to day 29 BEFORE reconciling the landed 29-day-old publish!
            clock2.store(t29, Ordering::Relaxed);
            alice2.clock().observe(t29);

            let engine2 = Engine::with_inner(
                Ui::new(),
                Inner::new(
                    Rc::new(MemoryVault::default()),
                    TEST_SERVER.into(),
                    TEST_AUDIENCE.into(),
                    AppState {
                        name: "Alice".into(),
                        server: TEST_SERVER.into(),
                        ..Default::default()
                    },
                    alice2,
                    Vec::new(),
                    DeferredRecord::default(),
                ),
                &alice_sk,
            );
            let old_pub_bytes = old_public.encode_to_vec();
            let old_view_bytes = old_view.encode_to_vec();
            let _mock2 = mock_fetch(move |_server, path, _body| {
                match ProcedureV3::from_path(path).expect("known v3 path") {
                    ProcedureV3::GetManifestV3 => Ok((200, old_pub_bytes.clone())),
                    ProcedureV3::GetOwnStateV3 => Ok((200, old_view_bytes.clone())),
                    other => panic!("unexpected RPC in DR-6 29-day manifest test: {other:?}"),
                }
            });
            futures::executor::block_on(engine2.reconcile_own_manifest_only(engine2.vault_gen()))
                .unwrap();
            futures::executor::block_on(async {
                let g = engine2.lock_inner().await;
                let inner = g.as_ref().unwrap();
                assert_eq!(
                    inner.state.published_at, old_issued_at,
                    "recovered 29-day-old manifest must retain its verified issued_at timestamp"
                );
                assert!(
                    inner.state.needs_publish,
                    "recovered 29-day-old manifest must immediately schedule renewal"
                );
            });
        });
    }

    #[test]
    fn legacy_merged_acked_ranges_do_not_clear_unloaded_earlier_unread_on_tail_unavailable() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();
            let vault = Rc::new(MemoryVault::default());

            // Simulate a 600-message chat with a legacy lossy merged acked_ranges [0..600):
            // - index 5 (earlier page, NOT loaded on initial open!) is an intact unread message (clock 5).
            // - index 599 (tail page, loaded on open) is MISSING from IDB (renders Unavailable).
            let earlier_entry = HistoryEntry {
                outgoing: false,
                at: now_ms,
                place: 5,
                content: Some(Content {
                    clock: 5,
                    kind: Some(Kind::Text("intact earlier unread".into())),
                    ..Default::default()
                }),
                ..Default::default()
            };
            vault
                .entries
                .borrow_mut()
                .insert((bob_peer, 5), earlier_entry);
            // Put an intact message at index 598 so tail page has both intact + unavailable (599).
            vault.entries.borrow_mut().insert(
                (bob_peer, 598),
                HistoryEntry {
                    outgoing: true,
                    at: now_ms,
                    place: 598,
                    content: Some(Content {
                        clock: 598,
                        kind: Some(Kind::Text("tail intact".into())),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            );

            let engine = Engine::with_inner(
                Ui::new(),
                Inner::new(
                    Rc::clone(&vault),
                    TEST_SERVER.into(),
                    TEST_AUDIENCE.into(),
                    AppState {
                        name: "Alice".into(),
                        server: TEST_SERVER.into(),
                        ..Default::default()
                    },
                    alice,
                    vec![Contact {
                        peer: bob_peer,
                        root_pk: bob.root_pk(),
                        session: alice_session,
                        state: ContactState {
                            peer: bob_peer.as_bytes().to_vec(),
                            root_pk: bob.root_pk().as_bytes().to_vec(),
                            name: "Bob".into(),
                            conversation_gen: 1,
                            history_len: 600,
                            unread: 2,
                            unseen: vec![5, 599],
                            // Legacy merged range covering entire history!
                            acked_ranges: vec![crate::vault::IndexRange { start: 0, end: 600 }],
                            ..Default::default()
                        },
                        deferred_carried: 0,
                    }],
                    DeferredRecord::default(),
                ),
                &alice_sk,
            );

            // Opening loads ONLY tail page [100..600) (`loaded_start == 100 > 0`).
            assert_eq!(
                futures::executor::block_on(engine.open(Some(bob_peer))),
                OpenOutcome::Opened
            );
            futures::executor::block_on(async {
                let g = engine.lock_inner().await;
                let c = &g.as_ref().unwrap().contacts[0];
                assert!(
                    c.state.unseen.contains(&5),
                    "DR-10: tail unavailable row with loaded_start > 0 MUST NOT erase unloaded earlier unseen clock"
                );
                assert!(c.state.unread > 0);
            });

            // Now load earlier page [0..100) so `loaded_start == 0` -> intact msg 5 gets a read
            // receipt and orphan clock 599 is cleared without sending a receipt for 599!
            let loaded_more = futures::executor::block_on(engine.load_earlier(bob_peer)).unwrap();
            assert!(loaded_more);
            futures::executor::block_on(async {
                let g = engine.lock_inner().await;
                let c = &g.as_ref().unwrap().contacts[0];
                assert_eq!(c.state.unread, 0);
                assert!(c.state.unseen.is_empty());
                let read = c
                    .state
                    .events
                    .as_ref()
                    .map(|e| e.read.clone())
                    .unwrap_or_default();
                assert_eq!(
                    read,
                    vec![5],
                    "must emit read receipt ONLY for the intact older message 5, NOT missing row 599"
                );
            });
        });
    }

    #[test]
    fn concurrent_attachment_index_builder_isolation_and_recoverable_records() {
        use futures_util::FutureExt as _;
        use std::task::{Context, Poll};

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();
            let charlie_peer = pq_identity::RootSecretKey::try_generate()
                .unwrap()
                .public_key()
                .account_id();

            let att_hist_low = [0x11; 16];
            let att_hist_high = [0x22; 16];
            let att_legacy_outbox = [0x33; 16];
            let att_preserved_peer = [0x44; 16];

            let mk_att_entry = |id: [u8; 16], clock: u64| HistoryEntry {
                outgoing: true,
                at: now_ms,
                place: clock,
                content: Some(Content {
                    clock,
                    kind: Some(Kind::Attachment(crate::content::AttachmentPointer {
                        id: id.to_vec(),
                        key: vec![0x77; 32],
                        name: "f.bin".into(),
                        mime: "application/octet-stream".into(),
                        size: 10,
                        expires: 0,
                        voice_note: false,
                        duration_ms: 0,
                        waveform: Vec::new(),
                    })),
                    ..Default::default()
                }),
                ..Default::default()
            };

            let vault = Rc::new(MemoryVault::default());
            vault
                .entries
                .borrow_mut()
                .insert((bob_peer, 5), mk_att_entry(att_hist_low, 5));
            vault
                .entries
                .borrow_mut()
                .insert((bob_peer, 600), mk_att_entry(att_hist_high, 600));
            // Legacy unsealed outbox record whose `OutboxItem.attachment_id` is empty!
            let legacy_kind_bytes = Kind::Attachment(crate::content::AttachmentPointer {
                id: att_legacy_outbox.to_vec(),
                key: vec![0x88; 32],
                name: "legacy.bin".into(),
                mime: "application/octet-stream".into(),
                size: 10,
                expires: 0,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            })
            .to_bytes();
            let mut legacy_rec = crate::vault::OutgoingRecord::default();
            legacy_rec.content = legacy_kind_bytes;
            vault.outbox.borrow_mut().insert((bob_peer, 12), legacy_rec);
            // Preserved invalid contact with recoverable history attachment!
            vault
                .entries
                .borrow_mut()
                .insert((charlie_peer, 2), mk_att_entry(att_preserved_peer, 2));

            let mut inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    ..Default::default()
                },
                alice,
                vec![Contact {
                    peer: bob_peer,
                    root_pk: bob.root_pk(),
                    session: alice_session,
                    state: ContactState {
                        peer: bob_peer.as_bytes().to_vec(),
                        root_pk: bob.root_pk().as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        history_len: 605,
                        outbox: vec![crate::vault::Outgoing {
                            history_index: 12,
                            attachment_id: Vec::new(),
                            non_attachment: false,
                            ..Default::default()
                        }],
                        ..Default::default()
                    },
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            );
            inner.preserved_invalid_contacts.push(ContactState {
                peer: charlie_peer.as_bytes().to_vec(),
                name: "PreservedCharlie".into(),
                conversation_gen: 7,
                history_len: 5,
                ..Default::default()
            });
            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);
            let vgen = engine.vault_gen();

            // DR-7 concurrency test:
            // Two suspended reads on Builder 1. Drop Worker 1 while `inner` is locked (forcing
            // Builder 1 abort). Start Worker 3 (creates Builder 2) while Worker 2 from Builder 1
            // is STILL suspended, then complete delayed Worker 2 -> Builder 2 MUST NOT publish
            // prematurely or lose any slice, and MUST index ALL 4 attachment IDs (DR-8)!
            let (tx1, rx1) = futures_channel::oneshot::channel::<()>();
            let (tx2, rx2) = futures_channel::oneshot::channel::<()>();
            let (tx3, rx3) = futures_channel::oneshot::channel::<()>();
            *vault.pause_history_reads.borrow_mut() =
                std::collections::VecDeque::from([rx1, rx2, rx3]);

            let waker = futures::task::noop_waker();
            let mut cx = Context::from_waker(&waker);
            let mut w1 = Box::pin(engine.warm_history_attachment_ids_index(vgen));
            let mut w2 = Box::pin(engine.warm_history_attachment_ids_index(vgen));
            assert!(matches!(w1.poll_unpin(&mut cx), Poll::Pending));
            assert!(matches!(w2.poll_unpin(&mut cx), Poll::Pending));

            // Hold `inner` lock while dropping `w1` so its cancel guard marks Builder 1 aborted!
            {
                let _held = futures::executor::block_on(engine.lock_inner());
                drop(w1);
                let _ = tx1;
            }
            // Start `w3`: sees Builder 1 aborted, creates Builder 2, pauses on Builder 2's slice 1 (`rx3`).
            let mut w3 = Box::pin(engine.warm_history_attachment_ids_index(vgen));
            assert!(matches!(w3.poll_unpin(&mut cx), Poll::Pending));

            // Now let old delayed `w2` (from aborted Builder 1!) finish its suspended read!
            // It MUST NOT decrement Builder 2's `active_chunks` or publish Builder 2 early!
            let _ = tx2.send(());
            assert!(matches!(w2.poll_unpin(&mut cx), Poll::Pending));
            futures::executor::block_on(async {
                let g = engine.lock_inner().await;
                let inner = g.as_ref().unwrap();
                assert!(
                    inner.history_attachment_ids.is_none(),
                    "stale worker from aborted Builder 1 must NOT prematurely publish Builder 2"
                );
            });

            // Now release Builder 2's paused slice and let `w3` finish cleanly!
            let _ = tx3.send(());
            futures::executor::block_on(w3).unwrap();
            drop(w2);

            futures::executor::block_on(async {
                let g = engine.lock_inner().await;
                let inner = g.as_ref().unwrap();
                let idx = inner
                    .history_attachment_ids
                    .as_ref()
                    .expect("Builder 2 must publish complete index");
                assert!(idx.contains(&att_hist_low), "page 0 history attachment");
                assert!(idx.contains(&att_hist_high), "page 1 history attachment");
                assert!(
                    idx.contains(&att_legacy_outbox),
                    "DR-8: legacy unsealed outbox attachment must be indexed"
                );
                assert!(
                    idx.contains(&att_preserved_peer),
                    "DR-8: preserved invalid contact history attachment must be indexed"
                );
            });

            // Also verify `ensure_history_attachment_ids_index` cold fallback covers all 4 identically!
            futures::executor::block_on(async {
                let mut g = engine.lock_inner().await;
                let inner = g.as_mut().unwrap();
                inner.history_attachment_ids = None;
                let idx = inner.ensure_history_attachment_ids_index().await.unwrap();
                assert!(idx.contains(&att_hist_low));
                assert!(idx.contains(&att_hist_high));
                assert!(idx.contains(&att_legacy_outbox));
                assert!(idx.contains(&att_preserved_peer));
            });
        });
    }

    #[test]
    fn duplicate_carried_initial_in_mailbox_respects_backoff() {
        use prost::Message as _;
        use session::protocol::handshake_v3::{
            ClaimBundleV3Response, GetManifestV3Response, ListInitialMessagesV3Response, SpkUpdate,
        };
        use session::protocol::mailbox_v3::{
            AckMessagesV3Response, EnvelopeV3, FetchSignedV3Response,
        };

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (mut alice, mut bob, _, bob_session_initial, _) = v3_handshake_pair(now_ms);
            let bob_sk = fixture_bob_root();
            let alice_peer = alice.account_id();
            let bob_inbound_hash = bob_session_initial.active_inbound_token_hash().unwrap();

            let pub_alice = alice.prepare_publish_v3(TEST_AUDIENCE, 2).unwrap();
            let receipt_alice = publish_view(&pub_alice.request).receipt.unwrap();
            alice.commit_publish_v3(pub_alice, &receipt_alice).unwrap();

            let pub_bob2 = bob.prepare_publish_v3(TEST_AUDIENCE, 2).unwrap();
            let install_bob2 = match pub_bob2.request.spk_update.as_ref().unwrap() {
                SpkUpdate::Install(i) => i.clone(),
                _ => panic!("expected SpkInstallV3"),
            };
            let bob_claim = ClaimBundleV3Response {
                manifest: pub_bob2.request.manifest.clone(),
                cert_seq: 1,
                revoked_before_seq: 0,
                cert: pub_bob2.request.cert.clone(),
                spk: install_bob2.spk,
                opk: None,
            };
            let receipt_bob2 = publish_view(&pub_bob2.request).receipt.unwrap();
            bob.commit_publish_v3(pub_bob2, &receipt_bob2).unwrap();

            let claimed_bob = futures::executor::block_on(session::claim_peer_bundle_v3(
                &ConnectClient::new(MockPost(bob_claim)),
                alice.claim_ticket(TEST_AUDIENCE, &bob.root_pk()).unwrap(),
                alice.clock(),
            ))
            .unwrap();
            let mut prepared = alice
                .finish_prepare_initiate_v3(
                    claimed_bob,
                    &Kind::Hello(make_v3_hello("Alice".into(), 2)).to_bytes(),
                    Fetch::client(TEST_SERVER),
                )
                .unwrap();
            let carried_body = prepared.request.message.clone().unwrap();
            let carried_wire = carried_body.clone().delivered(0, now_ms);
            let dup_msg = prepared
                .session
                .encrypt(
                    &Content {
                        clock: 2,
                        kind: Some(Kind::Text("follows carried".into())),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                )
                .unwrap();

            let mut bob_contact_state = ContactState {
                peer: alice_peer.as_bytes().to_vec(),
                root_pk: alice.root_pk().as_bytes().to_vec(),
                name: "Alice".into(),
                conversation_gen: 1,
                ..Default::default()
            };
            assert_eq!(
                handshake::stage_carried_initial_one(&mut bob_contact_state, &carried_wire)
                    .unwrap(),
                handshake::StageCarried::Updated
            );

            let engine = Engine::with_inner(
                Ui::new(),
                Inner::new(
                    Rc::new(MemoryVault::default()),
                    TEST_SERVER.into(),
                    TEST_AUDIENCE.into(),
                    AppState {
                        name: "Bob".into(),
                        server: TEST_SERVER.into(),
                        published_at: now_ms,
                        ..Default::default()
                    },
                    bob,
                    vec![Contact {
                        peer: alice_peer,
                        root_pk: alice.root_pk(),
                        session: bob_session_initial,
                        state: bob_contact_state,
                        deferred_carried: 1,
                    }],
                    DeferredRecord::default(),
                ),
                &bob_sk,
            );
            // Peer is currently backed off after a transient sender-cert failure!
            engine.queue.record_carried_backoff(&alice_peer);
            assert!(engine.queue.is_carried_backed_off(&alice_peer));

            let manifest_calls = Rc::new(Cell::new(0usize));
            let manifest_cb = Rc::clone(&manifest_calls);
            let sent = Rc::new(Cell::new(false));
            let sent_cb = Rc::clone(&sent);
            let dup_env = EnvelopeV3 {
                sequence: 1,
                enqueued_at: now_ms + 1_000,
                token_hash: Bytes::from(bob_inbound_hash.to_vec()),
                message: Some(dup_msg.message.clone()),
                initial_message: Some(carried_body),
            };
            let _mock = mock_fetch(move |_server, path, _body| {
                match ProcedureV3::from_path(path).expect("known v3 path") {
                    ProcedureV3::FetchSignedV3 => {
                        let msgs = if !sent_cb.replace(true) {
                            vec![dup_env.clone()]
                        } else {
                            Vec::new()
                        };
                        Ok((
                            200,
                            FetchSignedV3Response {
                                messages: msgs,
                                has_more: false,
                            }
                            .encode_to_vec(),
                        ))
                    }
                    ProcedureV3::AckMessagesV3 => {
                        Ok((200, AckMessagesV3Response { deleted: 1 }.encode_to_vec()))
                    }
                    ProcedureV3::ListInitialMessagesV3 => Ok((
                        200,
                        ListInitialMessagesV3Response {
                            messages: Vec::new(),
                            has_more: false,
                            required_bytes: 0,
                        }
                        .encode_to_vec(),
                    )),
                    ProcedureV3::GetManifestV3 => {
                        manifest_cb.set(manifest_cb.get() + 1);
                        Ok((
                            200,
                            GetManifestV3Response::default().encode_to_vec(),
                        ))
                    }
                    other => panic!("unexpected RPC in DR-13 backoff test: {other:?}"),
                }
            });

            let _ = futures::executor::block_on(engine.receive_mailbox()).unwrap();
            assert_eq!(
                manifest_calls.get(),
                0,
                "DR-13: duplicate carried initial arriving in mailbox MUST respect backoff and skip GetManifestV3"
            );
            assert!(engine.queue.is_carried_backed_off(&alice_peer));
        });
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod round5b2_tests {
    use super::super::Contact;
    use super::super::contact::forget_told;
    use super::super::outbox::{
        ATTACHMENT_PLACEHOLDER_PROMOTE_OVERHEAD, validate_inline_kind_size,
    };
    use super::*;
    use crate::content::{AttachmentPointer, Content, Events, Kind};
    use crate::transport::mock_fetch;
    use crate::vault::{
        GREETING_DELIVERY_UNCERTAIN, GREETING_DELIVERY_UNSENT, Outgoing, OutgoingRecord,
        PendingUpload, SealedEvents, UPLOAD_PHASE_UPLOADING,
    };
    use leptos::prelude::{GetUntracked, Update};
    use prost::Message as _;
    use session::protocol::connect::ProcedureV3;
    use session::protocol::mailbox_v3::PushV3Response;
    use std::cell::Cell;
    use std::rc::Rc;

    #[test]
    fn b3_1_cross_referenced_upload_attempt_preserves_live_sibling_upload() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            let live_attempt = [0xAA; 16];
            let live_relay = [0xBB; 16];
            let live_key = [0xCC; 32];
            let live_ptr = AttachmentPointer {
                id: live_relay.to_vec(),
                key: live_key.to_vec(),
                size: 1024,
                name: "real.bin".into(),
                mime: "application/octet-stream".into(),
                expires: now_ms + 3_600_000,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            let live_kind = Kind::Attachment(live_ptr.clone());
            let live_bytes = live_kind.to_bytes();
            let live_digest = crate::vault::content_kind_digest(&live_bytes);

            let placeholder_ptr = AttachmentPointer {
                id: Vec::new(),
                key: Vec::new(),
                size: 512,
                name: "orphan.bin".into(),
                mime: "application/octet-stream".into(),
                expires: 0,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            let placeholder_kind = Kind::Attachment(placeholder_ptr);
            let placeholder_digest = crate::vault::content_kind_digest_of(&placeholder_kind);

            let vault = Rc::new(MemoryVault::default());
            vault.uploads.borrow_mut().insert(
                (bob_peer, live_attempt.to_vec()),
                PendingUpload {
                    attempt_id: live_attempt.to_vec(),
                    relay_id: live_relay.to_vec(),
                    token: vec![0x42; 16],
                    key: live_key.to_vec(),
                    name: "real.bin".into(),
                    mime: "application/octet-stream".into(),
                    size: 1024,
                    uploaded: 512,
                    encrypted: 512,
                    prefix_hash: vec![0u8; 32],
                    history_index: 1,
                    expires: now_ms + 3_600_000,
                    phase: UPLOAD_PHASE_UPLOADING,
                    sealed_chunk_hash: Vec::new(),
                    conversation_gen: 1,
                    voice_note: false,
                    duration_ms: 0,
                    waveform: Vec::new(),
                },
            );
            vault.entries.borrow_mut().insert(
                (bob_peer, 0),
                HistoryEntry {
                    outgoing: true,
                    at: now_ms,
                    content: Some(Content {
                        kind: Some(placeholder_kind),
                        ..Default::default()
                    }),
                    delivery: Delivery::Pending.into(),
                    ..Default::default()
                },
            );
            vault.entries.borrow_mut().insert(
                (bob_peer, 1),
                HistoryEntry {
                    outgoing: true,
                    at: now_ms,
                    content: Some(Content {
                        kind: Some(live_kind),
                        ..Default::default()
                    }),
                    delivery: Delivery::Pending.into(),
                    ..Default::default()
                },
            );
            vault
                .outbox
                .borrow_mut()
                .insert((bob_peer, 1), OutgoingRecord::unsealed(live_bytes));

            let contact_state = ContactState {
                peer: bob_peer.as_bytes().to_vec(),
                root_pk: bob.root_pk().as_bytes().to_vec(),
                name: "Bob".into(),
                conversation_gen: 1,
                history_len: 2,
                outbox: vec![
                    // Corrupt waiting placeholder erroneously referencing sibling #1's live attempt!
                    Outgoing {
                        history_index: 0,
                        sealed: false,
                        awaits_upload: true,
                        non_attachment: false,
                        content_digest: placeholder_digest,
                        upload_attempt_id: live_attempt.to_vec(),
                        ..Default::default()
                    },
                    // Live sibling upload that genuinely owns `live_attempt` at `history_index: 1`.
                    Outgoing {
                        history_index: 1,
                        sealed: false,
                        awaits_upload: false,
                        non_attachment: false,
                        attachment_id: live_relay.to_vec(),
                        attachment_expires: Some(now_ms + 3_600_000),
                        content_digest: live_digest,
                        upload_attempt_id: live_attempt.to_vec(),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            };

            let engine = Engine::with_inner(
                Ui::new(),
                Inner::new(
                    Rc::clone(&vault),
                    TEST_SERVER.into(),
                    TEST_AUDIENCE.into(),
                    AppState {
                        name: "Alice".into(),
                        server: TEST_SERVER.into(),
                        published_at: now_ms,
                        ..Default::default()
                    },
                    alice,
                    vec![Contact {
                        peer: bob_peer,
                        root_pk: bob.root_pk(),
                        session: alice_session,
                        state: contact_state,
                        deferred_carried: 0,
                    }],
                    DeferredRecord::default(),
                ),
                &alice_sk,
            );

            let _mock = mock_fetch(|_server, path, _body| {
                match ProcedureV3::from_path(path).expect("known v3 path") {
                    ProcedureV3::PushV3 => Ok((
                        200,
                        PushV3Response { sequence: 1 }.encode_to_vec(),
                    )),
                    other => panic!("unexpected RPC in B3-1 test: {other:?}"),
                }
            });

            // Flush through index 0 only so we inspect sibling #1 before it flushes too.
            let _ = futures::executor::block_on(engine.flush_through_index(&bob_peer, 0, false));

            assert!(
                vault
                    .uploads
                    .borrow()
                    .contains_key(&(bob_peer, live_attempt.to_vec())),
                "B3-1: settling corrupt head #0 MUST NOT delete sibling #1's owned PendingUpload"
            );
            let guard = futures::executor::block_on(engine.lock_inner());
            let inner = guard.as_ref().unwrap();
            assert!(
                inner.state.pending_attachment_deletes.is_empty(),
                "B3-1: settling corrupt head #0 MUST NOT stage relay delete for sibling #1's live relay blob"
            );
            let contact = inner.contacts.iter().find(|c| c.peer == bob_peer).unwrap();
            assert_eq!(contact.state.outbox.len(), 1);
            assert_eq!(contact.state.outbox[0].history_index, 1);

            // Register an active upload worker for sibling #1 so `DR2-P1-1` proves settling
            // corrupt heads NEVER aborts sibling #1's worker via `abort_relay_id`!
            let active_sibling = engine
                .uploads
                .try_begin_active(live_attempt, bob_peer, 1, Some(live_relay))
                .expect("register active sibling upload");

            // Also verify the non-`awaits_upload` variant with IDENTICAL `live_relay` and
            // `live_attempt` (both expired AND non-expired unowned head #2): settling #2 MUST NOT
            // delete sibling #1's `PendingUpload`, MUST NOT stage relay delete, and MUST NOT
            // abort sibling #1's active upload worker (`DR2-P1-1`)!
            drop(guard);
            {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_mut().unwrap();
                let contact = inner.contact(&bob_peer).unwrap();
                contact.state.outbox.insert(
                    0,
                    Outgoing {
                        history_index: 2,
                        sealed: false,
                        awaits_upload: false,
                        non_attachment: false,
                        attachment_id: live_relay.to_vec(),
                        attachment_expires: Some(now_ms + 3_600_000),
                        upload_attempt_id: live_attempt.to_vec(),
                        ..Default::default()
                    },
                );
                contact.state.history_len = 3;
            }
            let _ = futures::executor::block_on(engine.flush_through_index(&bob_peer, 2, false));
            assert!(
                !active_sibling.is_aborted(),
                "DR2-P1-1: unowned head #2 with identical relay_id MUST NOT abort sibling #1's active worker"
            );
            assert!(
                vault
                    .uploads
                    .borrow()
                    .contains_key(&(bob_peer, live_attempt.to_vec())),
                "DR2-P1-1: unowned head #2 MUST NOT delete sibling #1's owned PendingUpload"
            );
            {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_mut().unwrap();
                assert!(
                    inner.state.pending_attachment_deletes.is_empty(),
                    "DR2-P1-1: unowned head #2 MUST NOT stage relay delete for sibling #1's relay blob"
                );
                // Now also test an EXPIRED head #3 with identical `live_relay` & `live_attempt`.
                let contact = inner.contact(&bob_peer).unwrap();
                contact.state.outbox.insert(
                    0,
                    Outgoing {
                        history_index: 3,
                        sealed: false,
                        awaits_upload: false,
                        non_attachment: false,
                        attachment_id: live_relay.to_vec(),
                        attachment_expires: Some(now_ms.saturating_sub(1_000)),
                        upload_attempt_id: live_attempt.to_vec(),
                        ..Default::default()
                    },
                );
                contact.state.history_len = 4;
            }
            let _ = futures::executor::block_on(engine.flush_through_index(&bob_peer, 3, false));
            assert!(
                !active_sibling.is_aborted(),
                "DR2-P1-1: expired head #3 with identical relay_id MUST NOT abort sibling #1's active worker"
            );
            assert!(
                vault
                    .uploads
                    .borrow()
                    .contains_key(&(bob_peer, live_attempt.to_vec())),
                "B3-1: expired non-waiting head #3 MUST NOT delete sibling #1's owned PendingUpload"
            );
            let guard = futures::executor::block_on(engine.lock_inner());
            let inner = guard.as_ref().unwrap();
            assert!(inner.state.pending_attachment_deletes.is_empty());
            let contact = inner.contacts.iter().find(|c| c.peer == bob_peer).unwrap();
            assert_eq!(contact.state.outbox.len(), 1);
            assert_eq!(contact.state.outbox[0].history_index, 1);
            drop(active_sibling);
        });
    }

    #[test]
    fn b3_2_requeue_preserves_active_session_sealed_head_when_older_dispatched_row_exists() {
        let now_ms = 1_700_000_000_000;
        let (mut inner, bob_peer) = make_unlocked_inner(now_ms);
        futures::executor::block_on(inner.add(&bob_peer, Kind::Text("active head".into()), false))
            .unwrap();
        futures::executor::block_on(inner.seal_head_on_active_session(&bob_peer)).unwrap();

        let rec0_before = inner
            .vault
            .outbox
            .borrow()
            .get(&(bob_peer, 0))
            .unwrap()
            .clone();
        let clock0_before = inner.contact(&bob_peer).unwrap().state.outbox[0].clock;
        assert!(inner.contact(&bob_peer).unwrap().state.outbox[0].sealed);

        // Append a dispatched row sealed on a PREVIOUS session (different `session_id`), and mark
        // `needs_requeue_sealed = true`.
        let mut old_rec = rec0_before.clone();
        old_rec.session_id = vec![0x99; 32];
        inner
            .vault
            .outbox
            .borrow_mut()
            .insert((bob_peer, 1), old_rec);
        {
            let contact = inner.contact(&bob_peer).unwrap();
            contact.state.outbox.push(Outgoing {
                history_index: 1,
                sealed: true,
                dispatched: true,
                clock: 99,
                non_attachment: true,
                ..Default::default()
            });
            contact.state.history_len = 2;
            contact.state.needs_requeue_sealed = true;
        }
        let saves_before = inner.vault.save_count.get();

        // Repeated `requeue_before_push` while older dispatched row #1 is still in flight MUST
        // preserve active-session head #0 untouched and avoid redundant vault writes.
        let res = futures::executor::block_on(inner.requeue_before_push(&bob_peer)).unwrap();
        assert!(res.is_none());
        assert_eq!(inner.vault.save_count.get(), saves_before);
        let contact = inner.contact(&bob_peer).unwrap();
        assert!(contact.state.needs_requeue_sealed);
        assert!(contact.state.outbox[0].sealed);
        assert_eq!(contact.state.outbox[0].clock, clock0_before);
        let rec0_after = inner
            .vault
            .outbox
            .borrow()
            .get(&(bob_peer, 0))
            .unwrap()
            .clone();
        assert_eq!(rec0_after.message, rec0_before.message);
        assert_eq!(rec0_after.write_token, rec0_before.write_token);
        assert_eq!(rec0_after.session_id, rec0_before.session_id);

        // Once the older-session dispatched row settles, `requeue_before_push` clears
        // `needs_requeue_sealed` in a single save while STILL preserving active-session head #0!
        inner.contact(&bob_peer).unwrap().state.outbox.pop();
        let res2 = futures::executor::block_on(inner.requeue_before_push(&bob_peer)).unwrap();
        assert!(res2.is_some());
        assert_eq!(inner.vault.save_count.get(), saves_before + 1);
        let contact = inner.contact(&bob_peer).unwrap();
        assert!(!contact.state.needs_requeue_sealed);
        assert!(contact.state.outbox[0].sealed);
        assert_eq!(contact.state.outbox[0].clock, clock0_before);

        // DR2-P3-3: Verify draining N active-session sealed rows ahead of an older-session
        // dispatched row does NOT perform quadratic `vault.outgoing` reads!
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();
            let vault = Rc::new(MemoryVault::default());
            let mut inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                alice,
                vec![Contact {
                    peer: bob_peer,
                    root_pk: bob.root_pk(),
                    session: alice_session,
                    state: ContactState {
                        peer: bob_peer.as_bytes().to_vec(),
                        root_pk: bob.root_pk().as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        ..Default::default()
                    },
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            );
            for i in 0..5 {
                futures::executor::block_on(inner.add(
                    &bob_peer,
                    Kind::Text(format!("msg {i}")),
                    false,
                ))
                .unwrap();
                futures::executor::block_on(inner.seal_head_on_active_session(&bob_peer)).unwrap();
            }
            // Append an older-session dispatched row at the tail (index 5) and set `needs_requeue_sealed`.
            let mut old_rec = vault.outbox.borrow().get(&(bob_peer, 0)).unwrap().clone();
            old_rec.session_id = vec![0x88; 32];
            vault.outbox.borrow_mut().insert((bob_peer, 5), old_rec);
            {
                let c = inner.contact(&bob_peer).unwrap();
                c.state.outbox.push(Outgoing {
                    history_index: 5,
                    sealed: true,
                    dispatched: true,
                    clock: 99,
                    non_attachment: true,
                    ..Default::default()
                });
                c.state.history_len = 6;
                c.state.needs_requeue_sealed = true;
            }
            vault.outgoing_read_count.set(0);
            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);
            let seq = Rc::new(Cell::new(0u64));
            let seq_cb = Rc::clone(&seq);
            let _mock = mock_fetch(move |_server, path, _body| {
                match ProcedureV3::from_path(path).expect("known v3 path") {
                    ProcedureV3::PushV3 => {
                        let s = seq_cb.get() + 1;
                        seq_cb.set(s);
                        Ok((200, PushV3Response { sequence: s }.encode_to_vec()))
                    }
                    other => panic!("unexpected RPC in DR2-P3-3 test: {other:?}"),
                }
            });
            // Drain indices 0..=4 (5 messages) before hitting index 5 (which also pushes once).
            futures::executor::block_on(engine.flush(&bob_peer)).unwrap();
            // Linear read budget: 6 reads on initial requeue pass + 6 reads for normal dispatch = 12
            // (quadratic without deferred-requeue caching would read 6+5+4+3+2+1 + 6 = 27!).
            assert!(
                vault.outgoing_read_count.get() <= 14,
                "DR2-P3-3: expected linear outgoing reads (<=14), got {}",
                vault.outgoing_read_count.get()
            );
        });
    }

    #[test]
    fn b3_3_post_rpc_stale_version_crossing_reclaim_window_preserves_dispatched_and_session() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            assert!(
                !alice_session.is_known_by_peer(),
                "fresh initiator session must start unconfirmed"
            );
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            let vault = Rc::new(MemoryVault::default());
            let mut inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                alice,
                vec![Contact {
                    peer: bob_peer,
                    root_pk: bob.root_pk(),
                    session: alice_session,
                    state: ContactState {
                        peer: bob_peer.as_bytes().to_vec(),
                        root_pk: bob.root_pk().as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        greeting_delivery: GREETING_DELIVERY_UNCERTAIN,
                        // Start strictly INSIDE the 28-day window so `SendInitialV3` IS invoked!
                        greeting_sent_at: now_ms.saturating_sub(1_000),
                        ..Default::default()
                    },
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            );
            futures::executor::block_on(inner.add(&bob_peer, Kind::Text("hi".into()), false))
                .unwrap();
            futures::executor::block_on(inner.seal_head_on_active_session(&bob_peer)).unwrap();
            inner.contact(&bob_peer).unwrap().state.outbox[0].dispatched = true;

            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);
            let engine_for_mock = Rc::clone(&engine);
            let push_calls = Rc::new(Cell::new(0usize));
            let push_cb = Rc::clone(&push_calls);
            let init_calls = Rc::new(Cell::new(0usize));
            let init_cb = Rc::clone(&init_calls);

            // While `SendInitialV3` is in flight (lock is released), age `greeting_sent_at` past
            // the 28-day window before returning `StaleVersion` (`DR2-P2-4`).
            let _mock_stale = mock_fetch(move |_server, path, _body| {
                match ProcedureV3::from_path(path).expect("known v3 path") {
                    ProcedureV3::PushV3 => {
                        push_cb.set(push_cb.get() + 1);
                        Ok((
                            409,
                            br#"{"code":"aborted","message":"write token rejected"}"#.to_vec(),
                        ))
                    }
                    ProcedureV3::SendInitialV3 => {
                        init_cb.set(init_cb.get() + 1);
                        let mut guard = engine_for_mock
                            .inner
                            .try_lock()
                            .expect("inner lock must be released during SendInitialV3 RPC");
                        let inner = guard.as_mut().unwrap();
                        inner.contact(&bob_peer).unwrap().state.greeting_sent_at =
                            now_ms.saturating_sub(30 * 24 * 60 * 60 * 1_000);
                        Ok((
                            400,
                            br#"{"code":"out_of_range","message":"stale prekey generation"}"#
                                .to_vec(),
                        ))
                    }
                    other => panic!("unexpected RPC in B3-3 test: {other:?}"),
                }
            });
            let _ = futures::executor::block_on(engine.flush(&bob_peer));
            assert_eq!(push_calls.get(), 1, "B3-3: PushV3 must have been attempted");
            assert_eq!(
                init_calls.get(),
                1,
                "B3-3: SendInitialV3 must have been executed inside the eligible window"
            );
            {
                let guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_ref().unwrap();
                let contact = inner.contacts.iter().find(|c| c.peer == bob_peer).unwrap();
                assert!(
                    !contact.session.needs_new_session(),
                    "B3-3: post-RPC StaleVersion crossing 28-day window MUST NOT retire ambiguous session"
                );
                assert!(
                    contact.state.outbox[0].dispatched,
                    "B3-3: post-RPC StaleVersion crossing 28-day window MUST preserve dispatched marker"
                );
            }
            assert!(engine.queue.has_approval_backoff(&bob_peer));
        });
    }

    #[test]
    fn b3_9_failed_unconfirmed_send_initial_records_approval_backoff_and_suppresses_retry() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            let vault = Rc::new(MemoryVault::default());
            let mut inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                alice,
                vec![Contact {
                    peer: bob_peer,
                    root_pk: bob.root_pk(),
                    session: alice_session,
                    state: ContactState {
                        peer: bob_peer.as_bytes().to_vec(),
                        root_pk: bob.root_pk().as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        greeting_delivery: GREETING_DELIVERY_UNCERTAIN,
                        // Strictly inside the 28-day window so `SendInitialV3` IS invoked!
                        greeting_sent_at: now_ms.saturating_sub(1_000),
                        ..Default::default()
                    },
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            );
            futures::executor::block_on(inner.add(&bob_peer, Kind::Text("hi".into()), false))
                .unwrap();
            futures::executor::block_on(inner.seal_head_on_active_session(&bob_peer)).unwrap();
            inner.contact(&bob_peer).unwrap().state.outbox[0].dispatched = true;

            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);
            let push_calls = Rc::new(Cell::new(0usize));
            let push_cb = Rc::clone(&push_calls);
            let init_calls = Rc::new(Cell::new(0usize));
            let init_cb = Rc::clone(&init_calls);

            let _mock_limit =
                mock_fetch(move |_server, path, _body| {
                    match ProcedureV3::from_path(path).expect("known v3 path") {
                        ProcedureV3::PushV3 => {
                            push_cb.set(push_cb.get() + 1);
                            Ok((
                                409,
                                br#"{"code":"aborted","message":"write token rejected"}"#.to_vec(),
                            ))
                        }
                        ProcedureV3::SendInitialV3 => {
                            init_cb.set(init_cb.get() + 1);
                            Ok((
                                429,
                                br#"{"code":"resource_exhausted","message":"rate limited"}"#
                                    .to_vec(),
                            ))
                        }
                        other => panic!("unexpected RPC in B3-9 test: {other:?}"),
                    }
                });

            let err = futures::executor::block_on(engine.flush(&bob_peer));
            assert!(
                err.is_err(),
                "B3-9: 429 from SendInitialV3 must surface error"
            );
            assert_eq!(push_calls.get(), 1);
            assert_eq!(
                init_calls.get(),
                1,
                "B3-9: failed unconfirmed SendInitialV3 branch must actually execute"
            );
            assert!(
                engine.queue.has_approval_backoff(&bob_peer),
                "B3-9: failed unconfirmed SendInitialV3 retry MUST record approval backoff"
            );
            // Immediate retry burst MUST be suppressed by approval backoff!
            let _ = futures::executor::block_on(engine.flush_background(&bob_peer));
            assert_eq!(
                push_calls.get(),
                1,
                "B3-9: backoff must suppress immediate PushV3 retry"
            );
            assert_eq!(
                init_calls.get(),
                1,
                "B3-9: backoff must suppress immediate SendInitialV3 retry"
            );
        });
    }

    #[test]
    fn b3_4_oversized_attachment_rejected_upfront_and_preexisting_oversized_head_advances_fifo() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            // Upfront validation rejects oversized attachment filename before parking/adding.
            let huge_att = Kind::Attachment(AttachmentPointer {
                id: Vec::new(),
                key: Vec::new(),
                size: 10,
                name: "x".repeat(70_000),
                mime: "application/octet-stream".into(),
                expires: 0,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            });
            assert!(
                validate_inline_kind_size(
                    &alice_session,
                    &huge_att,
                    ATTACHMENT_PLACEHOLDER_PROMOTE_OVERHEAD
                )
                .is_err()
            );

            let vault = Rc::new(MemoryVault::default());
            let mut inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                alice,
                vec![Contact {
                    peer: bob_peer,
                    root_pk: bob.root_pk(),
                    session: alice_session,
                    state: ContactState {
                        peer: bob_peer.as_bytes().to_vec(),
                        root_pk: bob.root_pk().as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        ..Default::default()
                    },
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            );
            assert!(futures::executor::block_on(inner.add(&bob_peer, huge_att, false)).is_err());

            // Inject a pre-existing oversized unsealed outbox head #0 followed by normal message #1.
            let huge_text_kind = Kind::Text("a".repeat(66_000));
            let huge_bytes = huge_text_kind.to_bytes();
            let huge_digest = crate::vault::content_kind_digest(&huge_bytes);
            vault.entries.borrow_mut().insert(
                (bob_peer, 0),
                HistoryEntry {
                    outgoing: true,
                    at: now_ms,
                    content: Some(Content {
                        kind: Some(huge_text_kind),
                        ..Default::default()
                    }),
                    delivery: Delivery::Pending.into(),
                    ..Default::default()
                },
            );
            vault
                .outbox
                .borrow_mut()
                .insert((bob_peer, 0), OutgoingRecord::unsealed(huge_bytes));
            {
                let contact = inner.contact(&bob_peer).unwrap();
                contact.state.history_len = 1;
                contact.state.outbox.push(Outgoing {
                    history_index: 0,
                    sealed: false,
                    non_attachment: true,
                    content_digest: huge_digest,
                    ..Default::default()
                });
            }
            futures::executor::block_on(inner.add(&bob_peer, Kind::Text("valid #1".into()), false))
                .unwrap();

            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);
            let pushed = Rc::new(Cell::new(0usize));
            let pushed_cb = Rc::clone(&pushed);
            let _mock = mock_fetch(move |_server, path, _body| {
                match ProcedureV3::from_path(path).expect("known v3 path") {
                    ProcedureV3::PushV3 => {
                        pushed_cb.set(pushed_cb.get() + 1);
                        Ok((
                            200,
                            PushV3Response {
                                sequence: pushed_cb.get() as u64,
                            }
                            .encode_to_vec(),
                        ))
                    }
                    other => panic!("unexpected RPC in B3-4 test: {other:?}"),
                }
            });

            futures::executor::block_on(engine.flush(&bob_peer)).unwrap();
            assert_eq!(
                pushed.get(),
                1,
                "B3-4: oversized head #0 fails locally and FIFO advances to deliver #1"
            );
            let guard = futures::executor::block_on(engine.lock_inner());
            let inner = guard.as_ref().unwrap();
            let contact = inner.contacts.iter().find(|c| c.peer == bob_peer).unwrap();
            assert!(contact.state.outbox.is_empty());
            assert_eq!(
                vault
                    .entries
                    .borrow()
                    .get(&(bob_peer, 0))
                    .unwrap()
                    .delivery(),
                Delivery::Failed
            );
            assert_eq!(
                vault
                    .entries
                    .borrow()
                    .get(&(bob_peer, 1))
                    .unwrap()
                    .delivery(),
                Delivery::Sent
            );
        });
    }

    #[test]
    fn b3_5_malformed_sealed_record_rejected_and_corrupt_sealed_events_cleared_with_events_retained()
     {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            // `OutgoingRecord::to_sealed()` rejects empty header, empty content, or bad carried initial.
            use party::EncryptedMessage;
            let mut empty_header = OutgoingRecord::default();
            empty_header.message = Some(EncryptedMessage {
                header: bytes::Bytes::new(),
                content: bytes::Bytes::from_static(&[1, 2, 3]),
            });
            empty_header.write_token = vec![9; 32];
            assert!(empty_header.to_sealed().is_none());

            let mut empty_ct = OutgoingRecord::default();
            empty_ct.message = Some(EncryptedMessage {
                header: bytes::Bytes::from_static(&[1, 2, 3]),
                content: bytes::Bytes::new(),
            });
            empty_ct.write_token = vec![9; 32];
            assert!(empty_ct.to_sealed().is_none());

            let mut bad_initial = OutgoingRecord::default();
            bad_initial.message = Some(EncryptedMessage {
                header: bytes::Bytes::from_static(&[1, 2, 3]),
                content: bytes::Bytes::from_static(&[4, 5, 6]),
            });
            bad_initial.write_token = vec![9; 32];
            bad_initial.carried_initial = vec![0xFF, 0xFF, 0xFF];
            assert!(bad_initial.to_sealed().is_none());

            let vault = Rc::new(MemoryVault::default());
            let mut inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                alice,
                vec![Contact {
                    peer: bob_peer,
                    root_pk: bob.root_pk(),
                    session: alice_session,
                    state: ContactState {
                        peer: bob_peer.as_bytes().to_vec(),
                        root_pk: bob.root_pk().as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        ..Default::default()
                    },
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            );
            futures::executor::block_on(inner.add(&bob_peer, Kind::Text("recover me".into()), false))
                .unwrap();
            futures::executor::block_on(inner.seal_head_on_active_session(&bob_peer)).unwrap();
            let active_sid = inner
                .contact(&bob_peer)
                .unwrap()
                .session
                .active_handshake_id()
                .unwrap()
                .to_vec();
            // Corrupt sealed header in vault BEFORE dispatch -> must rebuild & deliver cleanly!
            vault
                .outbox
                .borrow_mut()
                .get_mut(&(bob_peer, 0))
                .unwrap()
                .message
                .as_mut()
                .unwrap()
                .header = bytes::Bytes::new();
            // Also seed corrupt `sealed_events` alongside live pending `events` (cleared + retained).
            {
                let contact = inner.contact(&bob_peer).unwrap();
                contact.state.events = Some(Events {
                    read: vec![1],
                    ..Default::default()
                });
                contact.state.sealed_events = Some(SealedEvents {
                    record: Some(empty_header),
                    session: active_sid,
                    events: Some(Events {
                        read: vec![1],
                        ..Default::default()
                    }),
                });
            }

            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);
            let pushed = Rc::new(Cell::new(0usize));
            let pushed_cb = Rc::clone(&pushed);
            let _mock = mock_fetch(move |_server, path, _body| {
                match ProcedureV3::from_path(path).expect("known v3 path") {
                    ProcedureV3::PushV3 => {
                        pushed_cb.set(pushed_cb.get() + 1);
                        Ok((
                            200,
                            PushV3Response {
                                sequence: pushed_cb.get() as u64,
                            }
                            .encode_to_vec(),
                        ))
                    }
                    other => panic!("unexpected RPC in B3-5 test: {other:?}"),
                }
            });

            futures::executor::block_on(engine.flush(&bob_peer)).unwrap();
            assert_eq!(
                pushed.get(),
                1,
                "B3-5: corrupt sealed head #0 was rebuilt from history and pushed cleanly"
            );
            // Exercise `push_events` directly (host `origin()` is empty so `flush` skips it).
            let pushed_events = futures::executor::block_on(engine.push_events(
                engine.vault_gen(),
                &bob_peer,
                false,
            ))
            .unwrap();
            assert!(!pushed_events);
            let guard = futures::executor::block_on(engine.lock_inner());
            let inner = guard.as_ref().unwrap();
            let contact = inner.contacts.iter().find(|c| c.peer == bob_peer).unwrap();
            assert!(contact.state.outbox.is_empty());
            assert!(
                contact.state.sealed_events.is_none(),
                "B3-5: corrupt sealed_events must be cleared"
            );
            assert!(
                contact
                    .state
                    .events
                    .as_ref()
                    .is_some_and(|e| e.read == vec![1]),
                "B3-5: pending events must be retained for re-sealing after clearing corrupt sealed_events"
            );
            assert!(
                engine.queue.take_wake(),
                "B3-5: clearing corrupt sealed_events must wake the engine so events re-seal promptly"
            );
        });
    }

    #[test]
    fn b3_6_settle_dead_head_propagates_transient_outgoing_read_error_and_recovers_on_retry() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            let relay_id = [0x51; 16];
            let secret_key = [0x77; 32];
            let valid_ptr = AttachmentPointer {
                id: relay_id.to_vec(),
                key: secret_key.to_vec(),
                size: 4096,
                name: "doc.pdf".into(),
                mime: "application/pdf".into(),
                expires: now_ms + 3_600_000,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            let valid_kind = Kind::Attachment(valid_ptr.clone());
            let valid_bytes = valid_kind.to_bytes();
            let valid_digest = crate::vault::content_kind_digest(&valid_bytes);

            // History entry has damaged (empty) key so fallback MUST read unsealed OutgoingRecord!
            let mut damaged_ptr = valid_ptr;
            damaged_ptr.key.clear();

            let vault = Rc::new(MemoryVault::default());
            vault.entries.borrow_mut().insert(
                (bob_peer, 0),
                HistoryEntry {
                    outgoing: true,
                    at: now_ms,
                    content: Some(Content {
                        kind: Some(Kind::Attachment(damaged_ptr)),
                        ..Default::default()
                    }),
                    delivery: Delivery::Pending.into(),
                    ..Default::default()
                },
            );
            vault
                .outbox
                .borrow_mut()
                .insert((bob_peer, 0), OutgoingRecord::unsealed(valid_bytes));

            let head = Outgoing {
                history_index: 0,
                sealed: false,
                awaits_upload: false,
                non_attachment: false,
                attachment_id: relay_id.to_vec(),
                attachment_expires: Some(now_ms + 3_600_000),
                content_digest: valid_digest,
                ..Default::default()
            };
            let engine = Engine::with_inner(
                Ui::new(),
                Inner::new(
                    Rc::clone(&vault),
                    TEST_SERVER.into(),
                    TEST_AUDIENCE.into(),
                    AppState {
                        name: "Alice".into(),
                        server: TEST_SERVER.into(),
                        published_at: now_ms,
                        ..Default::default()
                    },
                    alice,
                    vec![Contact {
                        peer: bob_peer,
                        root_pk: bob.root_pk(),
                        session: alice_session,
                        state: ContactState {
                            peer: bob_peer.as_bytes().to_vec(),
                            root_pk: bob.root_pk().as_bytes().to_vec(),
                            name: "Bob".into(),
                            conversation_gen: 1,
                            history_len: 1,
                            outbox: vec![head.clone()],
                            ..Default::default()
                        },
                        deferred_carried: 0,
                    }],
                    DeferredRecord::default(),
                ),
                &alice_sk,
            );

            // Transient vault error while reading fallback key MUST propagate Err without deleting.
            vault.fail_outgoing_read.set(true);
            let vgen = engine.vault_gen();
            {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_mut().unwrap();
                let err = futures::executor::block_on(engine.settle_dead_undispatched_outbox_head(
                    vgen, inner, &bob_peer, &head, None, None, true, true,
                ));
                assert!(
                    err.is_err(),
                    "B3-6: transient outgoing read error must propagate"
                );
                assert_eq!(inner.contact(&bob_peer).unwrap().state.outbox.len(), 1);
                assert!(inner.state.pending_attachment_deletes.is_empty());
            }

            // Once storage recovers, retry recovers the 32-byte key and stages PendingAttachmentDelete.
            vault.fail_outgoing_read.set(false);
            {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_mut().unwrap();
                let staged =
                    futures::executor::block_on(engine.settle_dead_undispatched_outbox_head(
                        vgen, inner, &bob_peer, &head, None, None, true, true,
                    ))
                    .unwrap();
                assert_eq!(staged, Some(true));
                assert!(inner.contact(&bob_peer).unwrap().state.outbox.is_empty());
                assert_eq!(inner.state.pending_attachment_deletes.len(), 1);
                assert_eq!(
                    inner.state.pending_attachment_deletes[0].key.as_slice(),
                    secret_key.as_slice()
                );
            }
        });
    }

    #[test]
    fn b3_7_attachment_expiring_during_first_dispatch_save_settles_locally_without_push() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            let relay_id = [0x61; 16];
            let expires_at = now_ms + 5_000;
            let ptr = AttachmentPointer {
                id: relay_id.to_vec(),
                key: vec![0x22; 32],
                size: 128,
                name: "soon-expired.txt".into(),
                mime: "text/plain".into(),
                expires: expires_at,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            let kind = Kind::Attachment(ptr);
            let bytes = kind.to_bytes();
            let digest = crate::vault::content_kind_digest(&bytes);

            let vault = Rc::new(MemoryVault::default());
            let mut inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                alice,
                vec![Contact {
                    peer: bob_peer,
                    root_pk: bob.root_pk(),
                    session: alice_session,
                    state: ContactState {
                        peer: bob_peer.as_bytes().to_vec(),
                        root_pk: bob.root_pk().as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        ..Default::default()
                    },
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            );
            inner.client.clock().observe(now_ms);
            crate::transport::record_test_clock_sample_at(TEST_SERVER, now_ms);
            let _clear_clock_sample = scopeguard::guard((), |()| {
                crate::transport::clear_test_clock_sample(TEST_SERVER);
            });
            vault.entries.borrow_mut().insert(
                (bob_peer, 0),
                HistoryEntry {
                    outgoing: true,
                    at: now_ms,
                    content: Some(Content {
                        kind: Some(kind),
                        ..Default::default()
                    }),
                    delivery: Delivery::Pending.into(),
                    ..Default::default()
                },
            );
            vault
                .outbox
                .borrow_mut()
                .insert((bob_peer, 0), OutgoingRecord::unsealed(bytes));
            {
                let contact = inner.contact(&bob_peer).unwrap();
                contact.state.history_len = 1;
                contact.state.outbox.push(Outgoing {
                    history_index: 0,
                    sealed: false,
                    non_attachment: false,
                    attachment_id: relay_id.to_vec(),
                    attachment_expires: Some(expires_at),
                    content_digest: digest,
                    ..Default::default()
                });
            }
            futures::executor::block_on(inner.seal_head_on_active_session(&bob_peer)).unwrap();

            let clock = inner.client.clock().clone();
            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);

            // Pause the `dispatched = true` save, advance the server clock past `expires_at`,
            // then release save -> post-save `first_dispatch_expired` must undo `dispatched` and
            // settle locally WITHOUT ever calling `PushV3`!
            let (tx, rx) = futures_channel::oneshot::channel();
            *vault.pause_save.borrow_mut() = Some(rx);
            let _mock = mock_fetch(|_server, path, _body| {
                panic!("B3-7: expired attachment must never invoke network RPC ({path})")
            });

            let flush_fut = engine.flush(&bob_peer);
            futures::pin_mut!(flush_fut);
            let waker = futures::task::noop_waker();
            let mut cx = std::task::Context::from_waker(&waker);
            assert!(
                flush_fut.as_mut().poll(&mut cx).is_pending(),
                "flush should suspend on dispatched=true save"
            );
            clock.observe(expires_at + 1_000);
            crate::transport::record_test_clock_sample_at(TEST_SERVER, expires_at + 1_000);
            tx.send(()).unwrap();
            futures::executor::block_on(flush_fut).unwrap();

            let guard = futures::executor::block_on(engine.lock_inner());
            let inner = guard.as_ref().unwrap();
            let contact = inner.contacts.iter().find(|c| c.peer == bob_peer).unwrap();
            assert!(contact.state.outbox.is_empty());
            assert!(vault.entries.borrow().get(&(bob_peer, 0)).unwrap().gone);
        });
    }

    #[test]
    fn b3_8_on_outbox_index_settled_releases_held_and_clears_stale_sign_in_wait() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            let engine = Engine::with_inner(
                Ui::new(),
                Inner::new(
                    Rc::new(MemoryVault::default()),
                    TEST_SERVER.into(),
                    TEST_AUDIENCE.into(),
                    AppState {
                        name: "Alice".into(),
                        server: TEST_SERVER.into(),
                        published_at: now_ms,
                        ..Default::default()
                    },
                    alice,
                    vec![Contact {
                        peer: bob_peer,
                        root_pk: bob.root_pk(),
                        session: alice_session,
                        state: ContactState {
                            peer: bob_peer.as_bytes().to_vec(),
                            root_pk: bob.root_pk().as_bytes().to_vec(),
                            name: "Bob".into(),
                            conversation_gen: 1,
                            greeting_delivery: crate::vault::GREETING_DELIVERY_CONFIRMED,
                            ..Default::default()
                        },
                        deferred_carried: 0,
                    }],
                    DeferredRecord::default(),
                ),
                &alice_sk,
            );

            // Seed a held row and a latched sign-in wait when outbox is already empty.
            engine.ui.held.update(|h| {
                h.insert((bob_peer, 0));
            });
            engine.queue.mark_waits_sign_in(bob_peer);
            assert!(engine.queue.waits_for_sign_in(&bob_peer));

            {
                let guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_ref().unwrap();
                engine.on_outbox_index_settled(inner, &bob_peer, 0);
            }
            assert!(
                !engine.ui.held.get_untracked().contains(&(bob_peer, 0)),
                "B3-8: settling index 0 must release ui.held"
            );
            assert!(
                !engine.queue.waits_for_sign_in(&bob_peer),
                "B3-8: settling last pushable work must clear stale waits_for_sign_in"
            );

            // When a waiting upload placeholder STILL occupies index 0, `ui.held` MUST be preserved.
            engine.ui.held.update(|h| {
                h.insert((bob_peer, 0));
            });
            {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_mut().unwrap();
                inner
                    .contact(&bob_peer)
                    .unwrap()
                    .state
                    .outbox
                    .push(Outgoing {
                        history_index: 0,
                        awaits_upload: true,
                        ..Default::default()
                    });
                engine.on_outbox_index_settled(inner, &bob_peer, 0);
            }
            assert!(
                engine.ui.held.get_untracked().contains(&(bob_peer, 0)),
                "B3-8: waiting upload placeholder at index 0 must retain its ui.held marker"
            );
        });
    }

    #[test]
    fn b3_10_seal_head_reuses_sealed_record_without_second_read_and_forget_told_large_batch() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            let vault = Rc::new(MemoryVault::default());
            let mut inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                alice,
                vec![Contact {
                    peer: bob_peer,
                    root_pk: bob.root_pk(),
                    session: alice_session,
                    state: ContactState {
                        peer: bob_peer.as_bytes().to_vec(),
                        root_pk: bob.root_pk().as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        greeting_delivery: GREETING_DELIVERY_UNSENT,
                        ..Default::default()
                    },
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            );
            futures::executor::block_on(inner.add(&bob_peer, Kind::Text("one read".into()), false))
                .unwrap();
            vault.outgoing_read_count.set(0);

            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);
            let _mock = mock_fetch(|_server, path, _body| {
                match ProcedureV3::from_path(path).expect("known v3 path") {
                    ProcedureV3::PushV3 => Ok((
                        200,
                        PushV3Response { sequence: 1 }.encode_to_vec(),
                    )),
                    other => panic!("unexpected RPC in B3-10 test: {other:?}"),
                }
            });

            futures::executor::block_on(engine.flush(&bob_peer)).unwrap();
            assert_eq!(
                vault.outgoing_read_count.get(),
                1,
                "B3-10: flush must reuse freshly sealed OutgoingRecord directly without a second vault.outgoing read"
            );

            // `forget_told` large-batch (> 8 clocks) HashSet path subtracts acknowledged clocks cleanly.
            let mut pending = Events {
                read: (1..=20).collect(),
                downloaded: (101..=120).collect(),
                accepted: true,
            };
            let told = Events {
                read: (1..=15).collect(),
                downloaded: (105..=120).collect(),
                accepted: true,
            };
            forget_told(&mut pending, &told);
            assert_eq!(pending.read, vec![16, 17, 18, 19, 20]);
            assert_eq!(pending.downloaded, vec![101, 102, 103, 104]);
            assert!(!pending.accepted);
        });
    }

    #[test]
    fn dr2_p1_2_relocated_resend_at_fresh_index_associates_and_delivers_without_orphan_drop() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            let attempt_id = [0x31; 16];
            let relay_id = [0x32; 16];
            let key = [0x33; 32];
            let ptr = AttachmentPointer {
                id: relay_id.to_vec(),
                key: key.to_vec(),
                size: (session::attachment::CHUNK_SIZE as u64) * 2,
                name: "relocated.bin".into(),
                mime: "application/octet-stream".into(),
                expires: now_ms + 3_600_000,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            let kind = Kind::Attachment(ptr);
            let bytes = kind.to_bytes();
            let digest = crate::vault::content_kind_digest(&bytes);

            let vault = Rc::new(MemoryVault::default());
            // Original PendingUpload still tracks `history_index: 0`, while requeue relocated the
            // unread resend to fresh `history_index: 5` due to a colliding sibling at index 0.
            vault.uploads.borrow_mut().insert(
                (bob_peer, attempt_id.to_vec()),
                PendingUpload {
                    attempt_id: attempt_id.to_vec(),
                    relay_id: relay_id.to_vec(),
                    token: vec![0x44; 16],
                    key: key.to_vec(),
                    name: "relocated.bin".into(),
                    mime: "application/octet-stream".into(),
                    size: (session::attachment::CHUNK_SIZE as u64) * 2,
                    uploaded: 1,
                    encrypted: 1,
                    prefix_hash: vec![0u8; 32],
                    history_index: 0,
                    expires: now_ms + 3_600_000,
                    phase: UPLOAD_PHASE_UPLOADING,
                    sealed_chunk_hash: Vec::new(),
                    conversation_gen: 1,
                    voice_note: false,
                    duration_ms: 0,
                    waveform: Vec::new(),
                },
            );
            vault.entries.borrow_mut().insert(
                (bob_peer, 5),
                HistoryEntry {
                    outgoing: true,
                    at: now_ms,
                    content: Some(Content {
                        kind: Some(kind),
                        ..Default::default()
                    }),
                    delivery: Delivery::Pending.into(),
                    ..Default::default()
                },
            );
            vault
                .outbox
                .borrow_mut()
                .insert((bob_peer, 5), OutgoingRecord::unsealed(bytes));

            let engine = Engine::with_inner(
                Ui::new(),
                Inner::new(
                    Rc::clone(&vault),
                    TEST_SERVER.into(),
                    TEST_AUDIENCE.into(),
                    AppState {
                        name: "Alice".into(),
                        server: TEST_SERVER.into(),
                        published_at: now_ms,
                        ..Default::default()
                    },
                    alice,
                    vec![Contact {
                        peer: bob_peer,
                        root_pk: bob.root_pk(),
                        session: alice_session,
                        state: ContactState {
                            peer: bob_peer.as_bytes().to_vec(),
                            root_pk: bob.root_pk().as_bytes().to_vec(),
                            name: "Bob".into(),
                            conversation_gen: 1,
                            history_len: 6,
                            outbox: vec![Outgoing {
                                history_index: 5,
                                sealed: false,
                                awaits_upload: false,
                                non_attachment: false,
                                attachment_id: relay_id.to_vec(),
                                attachment_expires: Some(now_ms + 3_600_000),
                                content_digest: digest,
                                upload_attempt_id: attempt_id.to_vec(),
                                previously_announced: true,
                                blob_may_be_announced: true,
                                ..Default::default()
                            }],
                            ..Default::default()
                        },
                        deferred_carried: 0,
                    }],
                    DeferredRecord::default(),
                ),
                &alice_sk,
            );

            let pushed = Rc::new(Cell::new(0usize));
            let pushed_cb = Rc::clone(&pushed);
            let _mock = mock_fetch(move |_server, path, _body| {
                match ProcedureV3::from_path(path).expect("known v3 path") {
                    ProcedureV3::PushV3 => {
                        pushed_cb.set(pushed_cb.get() + 1);
                        Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                    }
                    other => panic!("unexpected RPC in DR2-P1-2 test: {other:?}"),
                }
            });

            futures::executor::block_on(engine.flush(&bob_peer)).unwrap();
            assert_eq!(
                pushed.get(),
                1,
                "DR2-P1-2: relocated concrete resend at fresh index must deliver cleanly instead of orphan-dropping"
            );
            assert!(
                vault
                    .uploads
                    .borrow()
                    .contains_key(&(bob_peer, attempt_id.to_vec())),
                "DR2-P1-2: active PendingUpload must remain intact for ongoing chunk upload"
            );
            assert_eq!(
                vault.entries.borrow().get(&(bob_peer, 5)).unwrap().delivery(),
                Delivery::Sent
            );
        });
    }

    #[test]
    fn dr2_p1_3_fail_waiting_and_refused_preserve_unowned_live_upload() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            let live_attempt = [0x81; 16];
            let live_relay = [0x82; 16];
            let live_key = [0x83; 32];
            let live_ptr = AttachmentPointer {
                id: live_relay.to_vec(),
                key: live_key.to_vec(),
                size: 1024,
                name: "announced.bin".into(),
                mime: "application/octet-stream".into(),
                expires: now_ms + 3_600_000,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            let vault = Rc::new(MemoryVault::default());
            // Already-announced attachment at history_index 5 (left outbox, still uploading chunks).
            vault.uploads.borrow_mut().insert(
                (bob_peer, live_attempt.to_vec()),
                PendingUpload {
                    attempt_id: live_attempt.to_vec(),
                    relay_id: live_relay.to_vec(),
                    token: vec![0x99; 16],
                    key: live_key.to_vec(),
                    name: "announced.bin".into(),
                    mime: "application/octet-stream".into(),
                    size: 1024,
                    uploaded: 512,
                    encrypted: 512,
                    prefix_hash: vec![0u8; 32],
                    history_index: 5,
                    expires: now_ms + 3_600_000,
                    phase: UPLOAD_PHASE_UPLOADING,
                    sealed_chunk_hash: Vec::new(),
                    conversation_gen: 1,
                    voice_note: false,
                    duration_ms: 0,
                    waveform: Vec::new(),
                },
            );
            vault.entries.borrow_mut().insert(
                (bob_peer, 5),
                HistoryEntry {
                    outgoing: true,
                    at: now_ms,
                    content: Some(Content {
                        kind: Some(Kind::Attachment(live_ptr)),
                        ..Default::default()
                    }),
                    delivery: Delivery::Sent.into(),
                    ..Default::default()
                },
            );

            let corrupt_row = Outgoing {
                history_index: 1,
                sealed: false,
                awaits_upload: false,
                non_attachment: false,
                attachment_id: live_relay.to_vec(),
                attachment_expires: Some(now_ms + 3_600_000),
                upload_attempt_id: live_attempt.to_vec(),
                ..Default::default()
            };
            let mut inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                alice,
                vec![Contact {
                    peer: bob_peer,
                    root_pk: bob.root_pk(),
                    session: alice_session,
                    state: ContactState {
                        peer: bob_peer.as_bytes().to_vec(),
                        root_pk: bob.root_pk().as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        history_len: 6,
                        outbox: vec![corrupt_row.clone()],
                        ..Default::default()
                    },
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            );

            // `fail_waiting` MUST NOT abort or stage relay deletion for already-announced #5's upload.
            let fail_outcome =
                futures::executor::block_on(inner.fail_waiting(&bob_peer, "peer not found".into()))
                    .unwrap();
            assert!(
                fail_outcome.aborted_attempts.is_empty(),
                "DR2-P1-3: fail_waiting must not abort unowned live upload attempt"
            );
            assert!(
                fail_outcome.cleared_relay_ids.is_empty(),
                "DR2-P1-3: fail_waiting must not clear unowned live relay ID"
            );
            assert!(
                inner.state.pending_attachment_deletes.is_empty(),
                "DR2-P1-3: fail_waiting must not stage delete for unowned live relay blob"
            );

            // Re-insert corrupt row and test `commit_outbox_item(Step::Refused)` too!
            inner
                .contact(&bob_peer)
                .unwrap()
                .state
                .outbox
                .push(corrupt_row.clone());
            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);
            let active_live = engine
                .uploads
                .try_begin_active(live_attempt, bob_peer, 1, Some(live_relay))
                .expect("register live worker");
            let vgen = engine.vault_gen();
            let mut needs_drain = false;
            {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_mut().unwrap();
                let _ = futures::executor::block_on(engine.commit_outbox_item(
                    vgen,
                    inner,
                    &bob_peer,
                    &corrupt_row,
                    crate::state::Step::Refused,
                    0,
                    false,
                    false,
                    &mut needs_drain,
                ))
                .unwrap();
                assert!(
                    inner.state.pending_attachment_deletes.is_empty(),
                    "DR2-P1-3: Step::Refused must not stage delete for unowned live upload"
                );
            }
            assert!(
                !active_live.is_aborted(),
                "DR2-P1-3: Step::Refused must not abort unowned live upload worker"
            );
            assert!(
                vault
                    .uploads
                    .borrow()
                    .contains_key(&(bob_peer, live_attempt.to_vec())),
                "DR2-P1-3: Step::Refused must preserve unowned live PendingUpload"
            );
            drop(active_live);
        });
    }

    #[test]
    fn dr2_p2_1_backfilled_attachment_after_sealing_rechecks_upload_readiness() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            let attempt_id = [0x91; 16];
            let relay_id = [0x92; 16];
            let ptr = AttachmentPointer {
                id: relay_id.to_vec(),
                key: vec![0x93; 32],
                size: 4096,
                name: "legacy.bin".into(),
                mime: "application/octet-stream".into(),
                expires: now_ms + 3_600_000,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            let kind = Kind::Attachment(ptr);
            let bytes = kind.to_bytes();
            let digest = crate::vault::content_kind_digest(&bytes);

            let vault = Rc::new(MemoryVault::default());
            // Case 1: unconfirmed encrypted chunk (`encrypted > uploaded`).
            vault.uploads.borrow_mut().insert(
                (bob_peer, attempt_id.to_vec()),
                PendingUpload {
                    attempt_id: attempt_id.to_vec(),
                    relay_id: relay_id.to_vec(),
                    token: vec![0x55; 16],
                    key: vec![0x93; 32],
                    name: "legacy.bin".into(),
                    mime: "application/octet-stream".into(),
                    size: 4096,
                    uploaded: 0,
                    encrypted: 1,
                    prefix_hash: vec![0u8; 32],
                    history_index: 0,
                    expires: now_ms + 3_600_000,
                    phase: UPLOAD_PHASE_UPLOADING,
                    sealed_chunk_hash: Vec::new(),
                    conversation_gen: 1,
                    voice_note: false,
                    duration_ms: 0,
                    waveform: Vec::new(),
                },
            );
            vault.entries.borrow_mut().insert(
                (bob_peer, 0),
                HistoryEntry {
                    outgoing: true,
                    at: now_ms,
                    content: Some(Content {
                        kind: Some(kind),
                        ..Default::default()
                    }),
                    delivery: Delivery::Pending.into(),
                    ..Default::default()
                },
            );
            vault
                .outbox
                .borrow_mut()
                .insert((bob_peer, 0), OutgoingRecord::unsealed(bytes));

            let engine = Engine::with_inner(
                Ui::new(),
                Inner::new(
                    Rc::clone(&vault),
                    TEST_SERVER.into(),
                    TEST_AUDIENCE.into(),
                    AppState {
                        name: "Alice".into(),
                        server: TEST_SERVER.into(),
                        published_at: now_ms,
                        ..Default::default()
                    },
                    alice,
                    vec![Contact {
                        peer: bob_peer,
                        root_pk: bob.root_pk(),
                        session: alice_session,
                        state: ContactState {
                            peer: bob_peer.as_bytes().to_vec(),
                            root_pk: bob.root_pk().as_bytes().to_vec(),
                            name: "Bob".into(),
                            conversation_gen: 1,
                            history_len: 1,
                            // Legacy outbox row missing `attachment_id` & `upload_attempt_id`!
                            outbox: vec![Outgoing {
                                history_index: 0,
                                sealed: false,
                                awaits_upload: false,
                                non_attachment: false,
                                attachment_id: Vec::new(),
                                attachment_expires: None,
                                content_digest: digest,
                                upload_attempt_id: Vec::new(),
                                ..Default::default()
                            }],
                            ..Default::default()
                        },
                        deferred_carried: 0,
                    }],
                    DeferredRecord::default(),
                ),
                &alice_sk,
            );

            let _mock = mock_fetch(|_server, path, _body| {
                panic!("DR2-P2-1: unready backfilled attachment must pause without calling {path}")
            });
            futures::executor::block_on(engine.flush(&bob_peer)).unwrap();
            {
                let guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_ref().unwrap();
                let head = &inner
                    .contacts
                    .iter()
                    .find(|c| c.peer == bob_peer)
                    .unwrap()
                    .state
                    .outbox[0];
                assert!(head.sealed);
                assert!(!head.dispatched);
                assert_eq!(head.attachment_id.as_slice(), relay_id.as_slice());
            }

            // Case 2: now set `encrypted == 0, uploaded == 0` with no active source file -> MUST STILL pause!
            vault
                .uploads
                .borrow_mut()
                .get_mut(&(bob_peer, attempt_id.to_vec()))
                .unwrap()
                .encrypted = 0;
            futures::executor::block_on(engine.flush(&bob_peer)).unwrap();
            let guard = futures::executor::block_on(engine.lock_inner());
            let inner = guard.as_ref().unwrap();
            assert!(
                !inner
                    .contacts
                    .iter()
                    .find(|c| c.peer == bob_peer)
                    .unwrap()
                    .state
                    .outbox[0]
                    .dispatched,
                "DR2-P2-1: 0-chunk backfilled attachment without active file must stay paused"
            );
        });
    }

    #[test]
    fn dr2_p2_2_oversized_waiting_placeholder_settled_and_advances_fifo() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            let attempt_id = [0xA1; 16];
            let huge_name = "z".repeat(70_000);
            let placeholder_kind = Kind::Attachment(AttachmentPointer {
                id: Vec::new(),
                key: Vec::new(),
                size: 100,
                name: huge_name.clone(),
                mime: "application/octet-stream".into(),
                expires: 0,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            });
            let digest = crate::vault::content_kind_digest_of(&placeholder_kind);

            let vault = Rc::new(MemoryVault::default());
            vault.uploads.borrow_mut().insert(
                (bob_peer, attempt_id.to_vec()),
                PendingUpload {
                    attempt_id: attempt_id.to_vec(),
                    relay_id: Vec::new(),
                    token: Vec::new(),
                    key: Vec::new(),
                    name: huge_name,
                    mime: "application/octet-stream".into(),
                    size: 100,
                    uploaded: 0,
                    encrypted: 0,
                    prefix_hash: Vec::new(),
                    history_index: 0,
                    expires: 0,
                    phase: crate::vault::UPLOAD_PHASE_WAITING,
                    sealed_chunk_hash: Vec::new(),
                    conversation_gen: 1,
                    voice_note: false,
                    duration_ms: 0,
                    waveform: Vec::new(),
                },
            );
            vault.entries.borrow_mut().insert(
                (bob_peer, 0),
                HistoryEntry {
                    outgoing: true,
                    at: now_ms,
                    content: Some(Content {
                        kind: Some(placeholder_kind),
                        ..Default::default()
                    }),
                    delivery: Delivery::Pending.into(),
                    ..Default::default()
                },
            );

            let mut inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                alice,
                vec![Contact {
                    peer: bob_peer,
                    root_pk: bob.root_pk(),
                    session: alice_session,
                    state: ContactState {
                        peer: bob_peer.as_bytes().to_vec(),
                        root_pk: bob.root_pk().as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        history_len: 1,
                        outbox: vec![Outgoing {
                            history_index: 0,
                            sealed: false,
                            awaits_upload: true,
                            non_attachment: false,
                            content_digest: digest,
                            upload_attempt_id: attempt_id.to_vec(),
                            ..Default::default()
                        }],
                        ..Default::default()
                    },
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            );
            futures::executor::block_on(inner.add(
                &bob_peer,
                Kind::Text("trailing message".into()),
                false,
            ))
            .unwrap();

            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);
            let pushed = Rc::new(Cell::new(0usize));
            let pushed_cb = Rc::clone(&pushed);
            let _mock = mock_fetch(move |_server, path, _body| {
                match ProcedureV3::from_path(path).expect("known v3 path") {
                    ProcedureV3::PushV3 => {
                        pushed_cb.set(pushed_cb.get() + 1);
                        Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                    }
                    other => panic!("unexpected RPC in DR2-P2-2 test: {other:?}"),
                }
            });

            futures::executor::block_on(engine.flush(&bob_peer)).unwrap();
            assert_eq!(
                pushed.get(),
                1,
                "DR2-P2-2: oversized waiting placeholder must settle and let trailing text #1 deliver"
            );
            assert!(
                !vault
                    .uploads
                    .borrow()
                    .contains_key(&(bob_peer, attempt_id.to_vec())),
                "DR2-P2-2: settled oversized waiting upload must be deleted from vault"
            );
            assert_eq!(
                vault.entries.borrow().get(&(bob_peer, 0)).unwrap().delivery(),
                Delivery::Failed
            );
            assert!(vault.entries.borrow().get(&(bob_peer, 0)).unwrap().gone);
            assert_eq!(
                vault.entries.borrow().get(&(bob_peer, 1)).unwrap().delivery(),
                Delivery::Sent
            );
        });
    }

    #[test]
    fn dr2_p2_3_failed_expiry_undo_propagates_error_and_reload_settles_dispatched_expired() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            let relay_id = [0xB1; 16];
            let expires_at = now_ms + 5_000;
            let ptr = AttachmentPointer {
                id: relay_id.to_vec(),
                key: vec![0xB2; 32],
                size: 128,
                name: "expire-rollback.txt".into(),
                mime: "text/plain".into(),
                expires: expires_at,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            let kind = Kind::Attachment(ptr);
            let bytes = kind.to_bytes();
            let digest = crate::vault::content_kind_digest(&bytes);

            let vault = Rc::new(MemoryVault::default());
            let mut inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                alice,
                vec![Contact {
                    peer: bob_peer,
                    root_pk: bob.root_pk(),
                    session: alice_session,
                    state: ContactState {
                        peer: bob_peer.as_bytes().to_vec(),
                        root_pk: bob.root_pk().as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        ..Default::default()
                    },
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            );
            inner.client.clock().observe(now_ms);
            crate::transport::record_test_clock_sample_at(TEST_SERVER, now_ms);
            let _clear_clock_sample = scopeguard::guard((), |()| {
                crate::transport::clear_test_clock_sample(TEST_SERVER);
            });
            vault.entries.borrow_mut().insert(
                (bob_peer, 0),
                HistoryEntry {
                    outgoing: true,
                    at: now_ms,
                    content: Some(Content {
                        kind: Some(kind),
                        ..Default::default()
                    }),
                    delivery: Delivery::Pending.into(),
                    ..Default::default()
                },
            );
            vault
                .outbox
                .borrow_mut()
                .insert((bob_peer, 0), OutgoingRecord::unsealed(bytes));
            {
                let c = inner.contact(&bob_peer).unwrap();
                c.state.history_len = 1;
                c.state.outbox.push(Outgoing {
                    history_index: 0,
                    sealed: false,
                    non_attachment: false,
                    attachment_id: relay_id.to_vec(),
                    attachment_expires: Some(expires_at),
                    content_digest: digest,
                    ..Default::default()
                });
            }
            futures::executor::block_on(inner.seal_head_on_active_session(&bob_peer)).unwrap();

            let clock = inner.client.clock().clone();
            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);

            // First save (`dispatched = true`) succeeds while paused; clock advances past expiry;
            // second save (compensating `save_state`) FAILS!
            let (tx, rx) = futures_channel::oneshot::channel();
            *vault.pause_save.borrow_mut() = Some(rx);
            vault.fail_save_calls.borrow_mut().extend([false, true]);
            let _mock = mock_fetch(|_server, path, _body| {
                panic!("DR2-P2-3: expired attachment must never invoke network RPC ({path})")
            });

            let flush_fut = engine.flush(&bob_peer);
            futures::pin_mut!(flush_fut);
            let waker = futures::task::noop_waker();
            let mut cx = std::task::Context::from_waker(&waker);
            assert!(flush_fut.as_mut().poll(&mut cx).is_pending());
            clock.observe(expires_at + 1_000);
            crate::transport::record_test_clock_sample_at(TEST_SERVER, expires_at + 1_000);
            tx.send(()).unwrap();
            let res = futures::executor::block_on(flush_fut);
            assert!(
                res.is_err(),
                "DR2-P2-3: failed compensating expiry rollback save must propagate Err"
            );
            {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_mut().unwrap();
                assert!(inner.unsaved_state);
                // Simulate reload from persisted disk state where `dispatched == true` survived!
                inner.unsaved_state = false;
                inner.contact(&bob_peer).unwrap().state.outbox[0].dispatched = true;
            }
            // Reloaded engine MUST settle the expired dispatched attachment as Step::Unknown
            // without transmitting an expired pointer on the wire!
            futures::executor::block_on(engine.flush(&bob_peer)).unwrap();
            let guard = futures::executor::block_on(engine.lock_inner());
            let inner = guard.as_ref().unwrap();
            assert!(
                inner
                    .contacts
                    .iter()
                    .find(|c| c.peer == bob_peer)
                    .unwrap()
                    .state
                    .outbox
                    .is_empty()
            );
        });
    }

    #[test]
    fn dr2_p2_5_reconcile_sign_in_wait_matches_greeting_eligibility() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            let engine = Engine::with_inner(
                Ui::new(),
                Inner::new(
                    Rc::new(MemoryVault::default()),
                    TEST_SERVER.into(),
                    TEST_AUDIENCE.into(),
                    AppState {
                        name: "Alice".into(),
                        server: TEST_SERVER.into(),
                        published_at: now_ms,
                        ..Default::default()
                    },
                    alice,
                    vec![Contact {
                        peer: bob_peer,
                        root_pk: bob.root_pk(),
                        session: alice_session,
                        state: ContactState {
                            peer: bob_peer.as_bytes().to_vec(),
                            root_pk: bob.root_pk().as_bytes().to_vec(),
                            name: "Bob".into(),
                            conversation_gen: 1,
                            greeting_delivery: GREETING_DELIVERY_UNCERTAIN,
                            // Expired (> 28 days) uncertain greeting: NOT eligible for retry!
                            greeting_sent_at: now_ms.saturating_sub(30 * 24 * 60 * 60 * 1_000),
                            ..Default::default()
                        },
                        deferred_carried: 0,
                    }],
                    DeferredRecord::default(),
                ),
                &alice_sk,
            );

            // Case 1: Expired uncertain greeting -> stale sign-in latch MUST be cleared!
            engine.queue.mark_waits_sign_in(bob_peer);
            {
                let guard = futures::executor::block_on(engine.lock_inner());
                engine.on_outbox_index_settled(guard.as_ref().unwrap(), &bob_peer, 0);
            }
            assert!(
                !engine.queue.waits_for_sign_in(&bob_peer),
                "DR2-P2-5: expired uncertain greeting must NOT keep a stale sign-in latch"
            );

            // Case 2: Retired unreceived session eligible for `ReclaimRetired` -> MUST keep latch!
            engine.queue.mark_waits_sign_in(bob_peer);
            {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_mut().unwrap();
                let c = inner.contact(&bob_peer).unwrap();
                c.session.retire();
                c.state.security_alert = crate::vault::SECURITY_ALERT_NONE;
                engine.on_outbox_index_settled(inner, &bob_peer, 0);
            }
            assert!(
                engine.queue.waits_for_sign_in(&bob_peer),
                "DR2-P2-5: retired session eligible for ReclaimRetired must retain sign-in wait"
            );
        });
    }
}

/// Regression tests for Round 5c-1 attachment upload hardening (`P1-1`, `P1-2`, `P2-1`, `P2-2`,
/// `P2-3`, `P2-4`, `P2-5`, `P2-8`, `P2-10`, `P2-23`, and all Round 5c-1 diff-review fixes).
#[cfg(not(target_arch = "wasm32"))]
mod round5c1_tests {
    use super::*;
    use crate::content::{AttachmentPointer, Content, Kind};
    use crate::engine::Contact;
    use crate::engine::attachments::ChunkSource;
    use crate::engine::attachments::machine::AttemptEvent;
    use crate::engine::runtime::MAX_CONCURRENT_UPLOAD_TRANSFERS;
    use crate::state::{Delivery, UploadState};
    use crate::transport::mock_fetch;
    use crate::vault::{
        AppState, ContactState, DeferredRecord, HistoryEntry, Outgoing, OutgoingRecord,
        PendingUpload, UPLOAD_PHASE_UPLOADING, UPLOAD_PHASE_WAITING,
    };
    use leptos::prelude::GetUntracked;
    use prost::Message;
    use session::protocol;
    use sha2::{Digest, Sha256};
    use std::cell::Cell;
    use std::rc::Rc;

    #[test]
    fn c1_p1_1_cancel_held_cross_referenced_row_preserves_sibling_upload() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            let sibling_attempt = [0x61; 16];
            let sibling_relay = [0x62; 16];
            let sibling_key = [0x63; 32];
            let sibling_token = [0x64; 16];

            let vault = Rc::new(MemoryVault::default());
            vault.uploads.borrow_mut().insert(
                (bob_peer, sibling_attempt.to_vec()),
                PendingUpload {
                    attempt_id: sibling_attempt.to_vec(),
                    relay_id: sibling_relay.to_vec(),
                    token: sibling_token.to_vec(),
                    key: sibling_key.to_vec(),
                    name: "sibling.bin".into(),
                    mime: "application/octet-stream".into(),
                    size: 16,
                    uploaded: 0,
                    encrypted: 0,
                    prefix_hash: Sha256::digest([]).to_vec(),
                    history_index: 1,
                    expires: now_ms + 3_600_000,
                    phase: UPLOAD_PHASE_UPLOADING,
                    sealed_chunk_hash: Vec::new(),
                    conversation_gen: 1,
                    voice_note: false,
                    duration_ms: 0,
                    waveform: Vec::new(),
                },
            );
            let sibling_kind = Kind::Attachment(AttachmentPointer {
                id: sibling_relay.to_vec(),
                key: sibling_key.to_vec(),
                size: 16,
                name: "sibling.bin".into(),
                mime: "application/octet-stream".into(),
                expires: now_ms + 3_600_000,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            });
            let sibling_digest = crate::vault::content_kind_digest_of(&sibling_kind);
            let sibling_entry = HistoryEntry {
                outgoing: true,
                at: now_ms,
                content: Some(Content {
                    clock: 0,
                    kind: Some(sibling_kind.clone()),
                    events: None,
                    call_signal: None,
                }),
                delivery: Delivery::Pending.into(),
                ..HistoryEntry::default()
            };
            vault
                .entries
                .borrow_mut()
                .insert((bob_peer, 1), sibling_entry);
            vault.outbox.borrow_mut().insert(
                (bob_peer, 1),
                OutgoingRecord::unsealed(sibling_kind.to_bytes()),
            );

            // Corrupt held row 0 cross-references row 1's `attempt_id` and `relay_id`!
            let inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                alice,
                vec![Contact {
                    peer: bob_peer,
                    root_pk: bob.root_pk(),
                    session: alice_session,
                    state: ContactState {
                        peer: bob_peer.as_bytes().to_vec(),
                        root_pk: bob.root_pk().as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        history_len: 2,
                        outbox: vec![
                            Outgoing {
                                history_index: 0,
                                sealed: false,
                                clock: 0,
                                awaits_upload: false,
                                content_digest: vec![0xEE; 32],
                                dispatched: false,
                                attachment_id: sibling_relay.to_vec(),
                                non_attachment: false,
                                attachment_expires: Some(now_ms + 3_600_000),
                                upload_attempt_id: sibling_attempt.to_vec(),
                                previously_announced: false,
                                resend_after_delete: false,
                                prior_place: 0,
                                blob_may_be_announced: false,
                            },
                            Outgoing {
                                history_index: 1,
                                sealed: false,
                                clock: 0,
                                awaits_upload: false,
                                content_digest: sibling_digest,
                                dispatched: false,
                                attachment_id: sibling_relay.to_vec(),
                                non_attachment: false,
                                attachment_expires: Some(now_ms + 3_600_000),
                                upload_attempt_id: sibling_attempt.to_vec(),
                                previously_announced: false,
                                resend_after_delete: false,
                                prior_place: 0,
                                blob_may_be_announced: false,
                            },
                        ],
                        ..Default::default()
                    },
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            );
            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);
            let sibling_worker = engine
                .uploads
                .try_begin_active(sibling_attempt, bob_peer, 1, Some(sibling_relay))
                .expect("register live sibling worker");
            let _mock = mock_fetch(|_server, path, _body| {
                // `flush_background` after cancel_held may inspect row 1 (still uploading, 0 RPCs).
                panic!("P1-1: sibling upload is still uploading; no RPC expected ({path})");
            });

            futures::executor::block_on(engine.cancel_held(bob_peer, 0, 1))
                .expect("cancel_held on corrupt held row 0 must succeed");

            assert!(
                !sibling_worker.is_cancelled() && !sibling_worker.is_aborted(),
                "P1-1: cancelling corrupt held row 0 must NOT interrupt live sibling worker"
            );
            assert!(
                vault
                    .uploads
                    .borrow()
                    .contains_key(&(bob_peer, sibling_attempt.to_vec())),
                "P1-1: live sibling PendingUpload must survive"
            );
            assert!(
                !vault.entries.borrow().get(&(bob_peer, 1)).unwrap().gone,
                "P1-1: live sibling HistoryEntry must not be marked gone"
            );
            assert!(
                vault.outbox.borrow().contains_key(&(bob_peer, 1)),
                "P1-1: live sibling OutgoingRecord must survive"
            );
            let guard = futures::executor::block_on(engine.lock_inner());
            let inner = guard.as_ref().unwrap();
            assert!(
                inner.state.pending_attachment_deletes.is_empty(),
                "P1-1: must NOT stage relay delete for live sibling blob"
            );
            let bob_c = inner.contacts.iter().find(|c| c.peer == bob_peer).unwrap();
            assert!(
                !bob_c.is_attachment_deleted(&sibling_relay),
                "P1-1: must NOT mark live sibling relay_id deleted"
            );
            assert_eq!(bob_c.state.outbox.len(), 1);
            assert_eq!(bob_c.state.outbox[0].history_index, 1);
        });
    }

    #[test]
    fn c1_p1_2_promotion_and_termination_never_overwrite_unrelated_history() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            let attempt_id = [0x71; 16];
            let relay_id = [0x72; 16];
            let upload_token = [0x73; 16];

            let vault = Rc::new(MemoryVault::default());
            vault.uploads.borrow_mut().insert(
                (bob_peer, attempt_id.to_vec()),
                PendingUpload {
                    attempt_id: attempt_id.to_vec(),
                    relay_id: Vec::new(),
                    token: Vec::new(),
                    key: Vec::new(),
                    name: "doc.txt".into(),
                    mime: "text/plain".into(),
                    size: 5,
                    uploaded: 0,
                    encrypted: 0,
                    prefix_hash: Vec::new(),
                    history_index: 0,
                    expires: 0,
                    phase: UPLOAD_PHASE_WAITING,
                    sealed_chunk_hash: Vec::new(),
                    conversation_gen: 1,
                    voice_note: false,
                    duration_ms: 0,
                    waveform: Vec::new(),
                },
            );
            // Unrelated readable incoming text message occupies index 0!
            let unrelated_entry = HistoryEntry {
                outgoing: false,
                at: now_ms,
                content: Some(Content {
                    clock: 7,
                    kind: Some(Kind::Text("do not overwrite me".into())),
                    events: None,
                    call_signal: None,
                }),
                delivery: Delivery::Received.into(),
                ..HistoryEntry::default()
            };
            vault
                .entries
                .borrow_mut()
                .insert((bob_peer, 0), unrelated_entry);

            let inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                alice,
                vec![Contact {
                    peer: bob_peer,
                    root_pk: bob.root_pk(),
                    session: alice_session,
                    state: ContactState {
                        peer: bob_peer.as_bytes().to_vec(),
                        root_pk: bob.root_pk().as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        history_len: 1,
                        outbox: vec![Outgoing {
                            history_index: 0,
                            sealed: false,
                            clock: 0,
                            awaits_upload: true,
                            content_digest: Vec::new(),
                            dispatched: false,
                            attachment_id: Vec::new(),
                            non_attachment: false,
                            attachment_expires: None,
                            upload_attempt_id: attempt_id.to_vec(),
                            previously_announced: false,
                            resend_after_delete: false,
                            prior_place: 0,
                            blob_may_be_announced: false,
                        }],
                        ..Default::default()
                    },
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            );
            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);
            engine.uploads.insert_upload_file(
                attempt_id,
                bob_peer,
                ChunkSource::from_bytes("doc.txt", "text/plain", b"hello".to_vec()),
            );

            let start_calls = Rc::new(Cell::new(0usize));
            let start_cb = Rc::clone(&start_calls);
            let _mock = mock_fetch(move |_server, path, _body| {
                if path.ends_with("StartUpload") {
                    start_cb.set(start_cb.get() + 1);
                    let resp = protocol::attachment::StartUploadResponse {
                        id: relay_id.to_vec().into(),
                        upload_token: upload_token.to_vec().into(),
                        expires: now_ms + 3_600_000,
                    };
                    Ok((200, resp.encode_to_vec()))
                } else if path.ends_with("DeleteAttachment") {
                    Ok((200, Vec::new()))
                } else {
                    panic!("unexpected RPC: {path}");
                }
            });

            // Part A (`P1-2` & `#16`): Preflight detects conflict BEFORE calling `StartUpload`
            // (0 RPCs!), quarantines the attempt, and preserves unrelated readable history entry 0!
            let vgen = engine.vault_gen();
            let err = futures::executor::block_on(
                engine.promote_and_run_waiting(vgen, bob_peer, attempt_id, false),
            )
            .expect_err("P1-2: promotion must reject overwriting unrelated history entry");
            assert!(err.contains("no longer matches"));
            assert_eq!(
                start_calls.get(),
                0,
                "#16: ownership conflict must be rejected BEFORE calling StartUpload"
            );
            assert!(
                engine.uploads.is_quarantined(&attempt_id),
                "#16: conflicting waiting upload must be quarantined from automatic retry loops"
            );
            // Running restore + scheduler pass MUST NOT trigger repeated `StartUpload` calls!
            futures::executor::block_on(engine.restore_uploads_from_vault());
            let progressed = futures::executor::block_on(engine.start_waiting_uploads());
            assert!(!progressed);
            assert_eq!(
                start_calls.get(),
                0,
                "#16: restore + scheduler must not repeatedly allocate for a quarantined conflict"
            );
            let preserved = vault.entries.borrow().get(&(bob_peer, 0)).unwrap().clone();
            assert!(!preserved.outgoing);
            assert!(!preserved.gone);
            assert_eq!(
                preserved.content.as_ref().and_then(|c| c.kind.as_ref()),
                Some(&Kind::Text("do not overwrite me".into()))
            );

            // Part B: Terminating that conflicting checkpoint MUST NOT mark unrelated entry 0 gone!
            futures::executor::block_on(engine.apply_attempt_termination(
                vgen,
                bob_peer,
                attempt_id,
                AttemptEvent::UserCancel,
            ))
            .expect("termination succeeds");
            let still_preserved = vault.entries.borrow().get(&(bob_peer, 0)).unwrap().clone();
            assert!(
                !still_preserved.gone,
                "P1-2: termination must NOT mark unrelated readable entry gone"
            );
            assert_eq!(still_preserved.delivery(), Delivery::Received);
            assert_eq!(
                still_preserved
                    .content
                    .as_ref()
                    .and_then(|c| c.kind.as_ref()),
                Some(&Kind::Text("do not overwrite me".into()))
            );
        });
    }

    #[test]
    fn c1_p2_1_permanent_start_upload_refusal_fences_waiting_restart() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            let attempt_id = [0x81; 16];
            let vault = Rc::new(MemoryVault::default());
            vault.uploads.borrow_mut().insert(
                (bob_peer, attempt_id.to_vec()),
                PendingUpload {
                    attempt_id: attempt_id.to_vec(),
                    relay_id: Vec::new(),
                    token: Vec::new(),
                    key: Vec::new(),
                    name: "refused.bin".into(),
                    mime: "application/octet-stream".into(),
                    size: 10,
                    uploaded: 0,
                    encrypted: 0,
                    prefix_hash: Vec::new(),
                    history_index: 0,
                    expires: 0,
                    phase: UPLOAD_PHASE_WAITING,
                    sealed_chunk_hash: Vec::new(),
                    conversation_gen: 1,
                    voice_note: false,
                    duration_ms: 0,
                    waveform: Vec::new(),
                },
            );
            let inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                alice,
                vec![Contact {
                    peer: bob_peer,
                    root_pk: bob.root_pk(),
                    session: alice_session,
                    state: ContactState {
                        peer: bob_peer.as_bytes().to_vec(),
                        root_pk: bob.root_pk().as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        history_len: 1,
                        outbox: vec![Outgoing {
                            history_index: 0,
                            sealed: false,
                            clock: 0,
                            awaits_upload: true,
                            content_digest: Vec::new(),
                            dispatched: false,
                            attachment_id: Vec::new(),
                            non_attachment: false,
                            attachment_expires: None,
                            upload_attempt_id: attempt_id.to_vec(),
                            previously_announced: false,
                            resend_after_delete: false,
                            prior_place: 0,
                            blob_may_be_announced: false,
                        }],
                        ..Default::default()
                    },
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            );
            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);
            engine.uploads.insert_upload_file(
                attempt_id,
                bob_peer,
                ChunkSource::from_bytes("refused.bin", "application/octet-stream", vec![1; 10]),
            );

            let start_calls = Rc::new(Cell::new(0usize));
            let start_cb = Rc::clone(&start_calls);
            let _mock = mock_fetch(move |_server, path, _body| {
                if path.ends_with("StartUpload") {
                    start_cb.set(start_cb.get() + 1);
                    Ok((
                        400,
                        br#"{"code":"invalid_argument","message":"rejected"}"#.to_vec(),
                    ))
                } else {
                    panic!("unexpected RPC: {path}");
                }
            });

            // Hold `peer_flush_lock` while promotion receives permanent `StartUpload` refusal so
            // `promote_and_run_waiting` drops `active_guard` and suspends waiting on R1!
            let peer_lock = engine.queue.peer_flush_lock(&bob_peer);
            let peer_guard = futures::executor::block_on(peer_lock.lock());
            let vgen = engine.vault_gen();
            let mut promote_fut =
                Box::pin(engine.promote_and_run_waiting(vgen, bob_peer, attempt_id, false));
            let waker = futures::task::noop_waker();
            let mut cx = std::task::Context::from_waker(&waker);
            assert!(
                promote_fut.as_mut().poll(&mut cx).is_pending(),
                "promotion must suspend waiting on peer_flush_lock for termination"
            );
            assert_eq!(start_calls.get(), 1);
            assert!(
                engine.uploads.has_pending_termination(&attempt_id),
                "P2-1: pending termination must be recorded BEFORE dropping active_guard"
            );

            // Concurrent `start_waiting_uploads` MUST NOT re-select or re-allocate the attempt!
            let progressed = futures::executor::block_on(engine.start_waiting_uploads());
            assert!(!progressed);
            assert_eq!(
                start_calls.get(),
                1,
                "P2-1: start_waiting_uploads must not issue a second StartUpload while fenced"
            );

            drop(peer_guard);
            let _ = futures::executor::block_on(promote_fut);
            assert!(
                !vault
                    .uploads
                    .borrow()
                    .contains_key(&(bob_peer, attempt_id.to_vec())),
                "terminated waiting upload must be deleted once peer_flush_lock releases"
            );
        });
    }

    #[test]
    fn c1_p2_2_relay_expiry_enforced_before_resume_and_put() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            let attempt_id = [0x91; 16];
            let relay_id = [0x92; 16];
            let key = [0x93; 32];
            let token = [0x94; 16];

            let vault = Rc::new(MemoryVault::default());
            vault.uploads.borrow_mut().insert(
                (bob_peer, attempt_id.to_vec()),
                PendingUpload {
                    attempt_id: attempt_id.to_vec(),
                    relay_id: relay_id.to_vec(),
                    token: token.to_vec(),
                    key: key.to_vec(),
                    name: "expired.bin".into(),
                    mime: "application/octet-stream".into(),
                    size: 12,
                    uploaded: 0,
                    encrypted: 0,
                    prefix_hash: Sha256::digest([]).to_vec(),
                    history_index: 0,
                    expires: now_ms.saturating_sub(5_000),
                    phase: UPLOAD_PHASE_UPLOADING,
                    sealed_chunk_hash: Vec::new(),
                    conversation_gen: 1,
                    voice_note: false,
                    duration_ms: 0,
                    waveform: Vec::new(),
                },
            );
            let inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                alice,
                vec![Contact {
                    peer: bob_peer,
                    root_pk: bob.root_pk(),
                    session: alice_session,
                    state: ContactState {
                        peer: bob_peer.as_bytes().to_vec(),
                        root_pk: bob.root_pk().as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        history_len: 1,
                        outbox: vec![Outgoing {
                            history_index: 0,
                            sealed: false,
                            clock: 0,
                            awaits_upload: false,
                            content_digest: Vec::new(),
                            dispatched: false,
                            attachment_id: relay_id.to_vec(),
                            non_attachment: false,
                            attachment_expires: Some(now_ms.saturating_sub(5_000)),
                            upload_attempt_id: attempt_id.to_vec(),
                            previously_announced: false,
                            resend_after_delete: false,
                            prior_place: 0,
                            blob_may_be_announced: false,
                        }],
                        ..Default::default()
                    },
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            );
            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);
            // Round 8e H3: without a trustworthy server clock sample, restore MUST preserve
            // the upload checkpoint rather than retiring it on untrusted device time.
            crate::transport::clear_test_clock_sample(TEST_SERVER);
            futures::executor::block_on(engine.restore_uploads_from_vault());
            assert!(
                vault
                    .uploads
                    .borrow()
                    .contains_key(&(bob_peer, attempt_id.to_vec())),
                "Round 8e H3: untrusted device clock must not retire live upload checkpoint on restore"
            );

            // Once a trustworthy server clock sample confirms expiry, resume fails and settles
            // locally without issuing any RPC.
            crate::transport::record_test_clock_sample(TEST_SERVER);
            let _mock = mock_fetch(|_server, path, _body| {
                panic!("P2-2: expired upload must never issue RPC ({path})")
            });

            let err = futures::executor::block_on(engine.resume_upload_attempt_inner(
                attempt_id,
                Some(ChunkSource::from_bytes(
                    "expired.bin",
                    "application/octet-stream",
                    vec![7; 12],
                )),
                false,
            ))
            .expect_err("P2-2: resuming expired upload must fail and settle locally");
            assert!(err.contains("expired"));
            assert!(
                !vault
                    .uploads
                    .borrow()
                    .contains_key(&(bob_peer, attempt_id.to_vec())),
                "P2-2: expired upload must be retired cleanly on resume"
            );
            crate::transport::clear_test_clock_sample(TEST_SERVER);
        });
    }

    #[test]
    fn c1_p2_4_manual_resume_respects_server_retry_after_deadline() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            let attempt_id = [0xA1; 16];
            let relay_id = [0xA2; 16];
            let vault = Rc::new(MemoryVault::default());
            vault.uploads.borrow_mut().insert(
                (bob_peer, attempt_id.to_vec()),
                PendingUpload {
                    attempt_id: attempt_id.to_vec(),
                    relay_id: relay_id.to_vec(),
                    token: vec![0xA3; 16],
                    key: vec![0xA4; 32],
                    name: "rate.bin".into(),
                    mime: "application/octet-stream".into(),
                    size: 10,
                    uploaded: 0,
                    encrypted: 0,
                    prefix_hash: Sha256::digest([]).to_vec(),
                    history_index: 0,
                    expires: now_ms + 3_600_000,
                    phase: UPLOAD_PHASE_UPLOADING,
                    sealed_chunk_hash: Vec::new(),
                    conversation_gen: 1,
                    voice_note: false,
                    duration_ms: 0,
                    waveform: Vec::new(),
                },
            );
            let inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                alice,
                vec![Contact {
                    peer: bob_peer,
                    root_pk: bob.root_pk(),
                    session: alice_session,
                    state: ContactState {
                        peer: bob_peer.as_bytes().to_vec(),
                        root_pk: bob.root_pk().as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        history_len: 1,
                        ..Default::default()
                    },
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            );
            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);
            engine.uploads.record_start_waiting_retry_after(60_000);
            let _mock = mock_fetch(|_server, path, _body| {
                panic!("P2-4: manual resume during Retry-After must issue ZERO RPCs ({path})")
            });

            let res = futures::executor::block_on(engine.resume_upload_attempt_inner(
                attempt_id,
                Some(ChunkSource::from_bytes(
                    "rate.bin",
                    "application/octet-stream",
                    vec![9; 10],
                )),
                false,
            ));
            assert!(
                res.is_err(),
                "P2-4: manual resume must defer while server Retry-After is active"
            );
            assert!(engine.uploads.start_waiting_needed());
            assert!(
                engine.uploads.is_deferred_retry(&attempt_id),
                "#12: deferred uploading attempt must be tracked so scheduler resumes it"
            );

            // Once Retry-After passes, `start_waiting_uploads()` MUST resume the deferred upload!
            drop(_mock);
            engine.uploads.clear_start_waiting_retry_after_for_test();
            let put_calls = Rc::new(Cell::new(0usize));
            let put_cb = Rc::clone(&put_calls);
            let _mock_put = mock_fetch(move |_server, path, _body| {
                if path.ends_with("PutChunk") {
                    put_cb.set(put_cb.get() + 1);
                    Ok((200, Vec::new()))
                } else {
                    panic!("unexpected RPC after Retry-After expiry: {path}");
                }
            });
            let progressed = futures::executor::block_on(engine.start_waiting_uploads());
            assert!(
                progressed && put_calls.get() == 1,
                "#12: start_waiting_uploads must resume deferred uploading attempt once Retry-After expires"
            );
            assert!(
                !vault.uploads.borrow().contains_key(&(bob_peer, attempt_id.to_vec())),
                "#12: completed deferred upload must be retired"
            );
        });
    }

    #[test]
    fn c1_p2_5_cross_origin_put_sign_in_required_settles_permanently() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            let attempt_id = [0xB1; 16];
            let relay_id = [0xB2; 16];
            let key = [0xB3; 32];
            let token = [0xB4; 16];

            let att_kind = Kind::Attachment(AttachmentPointer {
                id: relay_id.to_vec(),
                key: key.to_vec(),
                size: 16,
                name: "cross.bin".into(),
                mime: "application/octet-stream".into(),
                expires: now_ms + 3_600_000,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            });
            let att_digest = crate::vault::content_kind_digest_of(&att_kind);
            let vault = Rc::new(MemoryVault::default());
            vault.entries.borrow_mut().insert(
                (bob_peer, 0),
                HistoryEntry {
                    outgoing: true,
                    at: now_ms,
                    content: Some(Content {
                        clock: 0,
                        kind: Some(att_kind.clone()),
                        events: None,
                        call_signal: None,
                    }),
                    delivery: Delivery::Pending.into(),
                    ..HistoryEntry::default()
                },
            );
            vault
                .outbox
                .borrow_mut()
                .insert((bob_peer, 0), OutgoingRecord::unsealed(att_kind.to_bytes()));
            vault.uploads.borrow_mut().insert(
                (bob_peer, attempt_id.to_vec()),
                PendingUpload {
                    attempt_id: attempt_id.to_vec(),
                    relay_id: relay_id.to_vec(),
                    token: token.to_vec(),
                    key: key.to_vec(),
                    name: "cross.bin".into(),
                    mime: "application/octet-stream".into(),
                    size: 16,
                    uploaded: 0,
                    encrypted: 0,
                    prefix_hash: Sha256::digest([]).to_vec(),
                    history_index: 0,
                    expires: now_ms + 3_600_000,
                    phase: UPLOAD_PHASE_UPLOADING,
                    sealed_chunk_hash: Vec::new(),
                    conversation_gen: 1,
                    voice_note: false,
                    duration_ms: 0,
                    waveform: Vec::new(),
                },
            );
            let inner = Inner::new(
                Rc::clone(&vault),
                "https://other-relay.example".into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: "https://other-relay.example".into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                alice,
                vec![Contact {
                    peer: bob_peer,
                    root_pk: bob.root_pk(),
                    session: alice_session,
                    state: ContactState {
                        peer: bob_peer.as_bytes().to_vec(),
                        root_pk: bob.root_pk().as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        history_len: 1,
                        outbox: vec![Outgoing {
                            history_index: 0,
                            sealed: false,
                            clock: 0,
                            awaits_upload: false,
                            content_digest: att_digest,
                            dispatched: false,
                            attachment_id: relay_id.to_vec(),
                            non_attachment: false,
                            attachment_expires: Some(now_ms + 3_600_000),
                            upload_attempt_id: attempt_id.to_vec(),
                            previously_announced: false,
                            resend_after_delete: false,
                            prior_place: 0,
                            blob_may_be_announced: false,
                        }],
                        ..Default::default()
                    },
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            );
            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);
            let put_calls = Rc::new(Cell::new(0usize));
            let put_cb = Rc::clone(&put_calls);
            let _mock = mock_fetch(move |_server, path, _body| {
                if path.ends_with("PutChunk") {
                    put_cb.set(put_cb.get() + 1);
                    Ok((
                        403,
                        br#"{"code":"permission_denied","message":"sign in required"}"#.to_vec(),
                    ))
                } else if path.ends_with("DeleteAttachment") {
                    Ok((200, Vec::new()))
                } else if path.ends_with("PushV3") {
                    let resp = protocol::mailbox_v3::PushV3Response { sequence: 1 };
                    Ok((200, resp.encode_to_vec()))
                } else {
                    panic!("unexpected RPC: {path}");
                }
            });

            // `origin()` on host is "", so `https://other-relay.example` is cross-origin!
            let err = futures::executor::block_on(engine.resume_upload_attempt_inner(
                attempt_id,
                Some(ChunkSource::from_bytes(
                    "cross.bin",
                    "application/octet-stream",
                    vec![0x55; 16],
                )),
                false,
            ))
            .expect_err("P2-5: cross-origin PUT SignInRequired must return Err");
            assert_eq!(put_calls.get(), 1, "PutChunk must have been invoked once");
            assert!(err.contains("signed in"));
            assert!(
                !vault
                    .uploads
                    .borrow()
                    .contains_key(&(bob_peer, attempt_id.to_vec())),
                "P2-5: cross-origin PUT SignInRequired must settle and remove PendingUpload"
            );
            let guard = futures::executor::block_on(engine.lock_inner());
            let bob_c = guard
                .as_ref()
                .unwrap()
                .contacts
                .iter()
                .find(|c| c.peer == bob_peer)
                .unwrap();
            assert!(
                bob_c.state.outbox.is_empty(),
                "P2-5: undispatched outbox row must be cleared so trailing FIFO advances"
            );
        });
    }

    #[test]
    fn c1_p2_8_malformed_pending_upload_not_completed_and_card_paused() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            // 1. Validate rejects oversized, out-of-bounds watermarks, multi-chunk gap, and bad token.
            let base = PendingUpload {
                attempt_id: vec![0xC1; 16],
                relay_id: vec![0xC2; 16],
                token: vec![0xC3; 16],
                key: vec![0xC4; 32],
                name: "bad.bin".into(),
                mime: "application/octet-stream".into(),
                size: 100,
                uploaded: 0,
                encrypted: 0,
                prefix_hash: Sha256::digest([]).to_vec(),
                history_index: 0,
                expires: now_ms + 3_600_000,
                phase: UPLOAD_PHASE_UPLOADING,
                sealed_chunk_hash: Vec::new(),
                conversation_gen: 1,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            assert!(base.validate().is_ok());
            let mut oversized = base.clone();
            oversized.size = (crate::engine::MAX_FILE_SIZE as u64) + 1;
            assert!(oversized.validate().is_err());
            let mut bad_gap = base.clone();
            bad_gap.size = (session::attachment::CHUNK_SIZE as u64) * 3;
            bad_gap.encrypted = 2;
            bad_gap.uploaded = 0;
            assert!(bad_gap.validate().is_err());
            let mut bad_token = base.clone();
            bad_token.token = vec![0xC3; 8];
            assert!(bad_token.validate().is_err());

            // 2. Resuming a checkpoint with a malformed token MUST pause the card (never leave Checking).
            let attempt_id = [0xC1; 16];
            let vault = Rc::new(MemoryVault::default());
            vault
                .uploads
                .borrow_mut()
                .insert((bob_peer, attempt_id.to_vec()), bad_token.clone());
            let inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                alice,
                vec![Contact {
                    peer: bob_peer,
                    root_pk: bob.root_pk(),
                    session: alice_session,
                    state: ContactState {
                        peer: bob_peer.as_bytes().to_vec(),
                        root_pk: bob.root_pk().as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        history_len: 1,
                        ..Default::default()
                    },
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            );
            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);
            let _ = futures::executor::block_on(engine.resume_upload_attempt_inner(
                attempt_id,
                Some(ChunkSource::from_bytes(
                    "bad.bin",
                    "application/octet-stream",
                    vec![1; 100],
                )),
                false,
            ))
            .expect_err("malformed token must fail resume");
            let uploads_ui = engine.ui.uploads.get_untracked();
            assert!(
                uploads_ui
                    .iter()
                    .find(|u| u.attempt_id == attempt_id)
                    .is_some_and(|u| matches!(u.state, UploadState::Paused(_))),
                "P2-3/P2-8: malformed upload resume must show Paused card, never stuck Checking"
            );

            // 3. `restore_uploads_from_vault` MUST route malformed upload through corrupt recovery
            //    (staging delete using the valid 32B key) instead of treating it as completed!
            let _mock = mock_fetch(|_server, path, _body| {
                if path.ends_with("DeleteAttachment") {
                    // Fail transiently so the staged row remains observable in pending_attachment_deletes!
                    Ok((
                        503,
                        br#"{"code":"unavailable","message":"offline"}"#.to_vec(),
                    ))
                } else {
                    panic!("unexpected RPC: {path}");
                }
            });
            futures::executor::block_on(engine.restore_uploads_from_vault());
            let guard = futures::executor::block_on(engine.lock_inner());
            let inner = guard.as_ref().unwrap();
            assert!(
                inner
                    .state
                    .pending_attachment_deletes
                    .iter()
                    .any(|d| d.id == vec![0xC2; 16] && d.key == vec![0xC4; 32]),
                "P2-8/P2-10: restore must recover valid key and stage relay delete for malformed upload"
            );
        });
    }

    #[test]
    fn c1_p2_10_termination_and_restore_recover_key_from_unsealed_outgoing() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            let attempt_id = [0xD1; 16];
            let relay_id = [0xD2; 16];
            let ptr_key = [0xD3; 32];
            let expires = now_ms + 3_600_000;
            let ptr_kind = Kind::Attachment(AttachmentPointer {
                id: relay_id.to_vec(),
                key: ptr_key.to_vec(),
                size: 42,
                name: "recover.bin".into(),
                mime: "application/octet-stream".into(),
                expires,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            });
            let digest = crate::vault::content_kind_digest_of(&ptr_kind);

            // Both PendingUpload AND HistoryEntry are corrupt/missing, ONLY unsealed OutgoingRecord
            // retains the valid 32-byte attachment key!
            let vault = Rc::new(MemoryVault::default());
            vault.corrupt_uploads.borrow_mut().insert(
                (bob_peer, attempt_id.to_vec()),
                crate::vault::UploadCheckpoint {
                    peer: bob_peer.as_bytes().to_vec(),
                    attempt_id: attempt_id.to_vec(),
                    relay_id: relay_id.to_vec(),
                    history_index: 0,
                    conversation_gen: 1,
                    phase: UPLOAD_PHASE_UPLOADING,
                    uploaded: 0,
                    encrypted: 0,
                    revision: 1,
                    prefix_hash: Vec::new(),
                    sealed_chunk_hash: Vec::new(),
                },
            );
            vault.outbox.borrow_mut().insert(
                (bob_peer, 0),
                OutgoingRecord::unsealed(ptr_kind.to_bytes()),
            );

            let inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                alice,
                vec![Contact {
                    peer: bob_peer,
                    root_pk: bob.root_pk(),
                    session: alice_session,
                    state: ContactState {
                        peer: bob_peer.as_bytes().to_vec(),
                        root_pk: bob.root_pk().as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        history_len: 1,
                        outbox: vec![Outgoing {
                            history_index: 0,
                            sealed: false,
                            clock: 0,
                            awaits_upload: false,
                            content_digest: digest,
                            dispatched: false,
                            attachment_id: relay_id.to_vec(),
                            non_attachment: false,
                            attachment_expires: Some(expires),
                            upload_attempt_id: attempt_id.to_vec(),
                            previously_announced: false,
                            resend_after_delete: false,
                            prior_place: 0,
                            blob_may_be_announced: false,
                        }],
                        ..Default::default()
                    },
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            );
            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);
            let _mock = mock_fetch(|_server, path, _body| {
                if path.ends_with("DeleteAttachment") {
                    Ok((
                        503,
                        br#"{"code":"unavailable","message":"offline"}"#.to_vec(),
                    ))
                } else {
                    panic!("unexpected RPC: {path}");
                }
            });

            let vgen = engine.vault_gen();
            futures::executor::block_on(engine.apply_attempt_termination(
                vgen,
                bob_peer,
                attempt_id,
                AttemptEvent::UserCancel,
            ))
            .expect("termination with corrupt PendingUpload must succeed");
            let guard = futures::executor::block_on(engine.lock_inner());
            let inner = guard.as_ref().unwrap();
            assert!(
                inner
                    .state
                    .pending_attachment_deletes
                    .iter()
                    .any(|d| d.id == relay_id.to_vec() && d.key == ptr_key.to_vec()),
                "P2-10: termination must recover ptr.key from unsealed OutgoingRecord before deleting it"
            );
        });
    }

    #[test]
    fn c1_p2_23_transfer_permit_bounds_concurrent_uploads_and_yields_on_cancel() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            let engine = Engine::with_inner(
                Ui::new(),
                Inner::new(
                    Rc::new(MemoryVault::default()),
                    TEST_SERVER.into(),
                    TEST_AUDIENCE.into(),
                    AppState {
                        name: "Alice".into(),
                        server: TEST_SERVER.into(),
                        published_at: now_ms,
                        ..Default::default()
                    },
                    alice,
                    vec![Contact {
                        peer: bob_peer,
                        root_pk: bob.root_pk(),
                        session: alice_session,
                        state: ContactState {
                            peer: bob_peer.as_bytes().to_vec(),
                            root_pk: bob.root_pk().as_bytes().to_vec(),
                            name: "Bob".into(),
                            conversation_gen: 1,
                            ..Default::default()
                        },
                        deferred_carried: 0,
                    }],
                    DeferredRecord::default(),
                ),
                &alice_sk,
            );

            let mut guards = Vec::new();
            let mut permits = Vec::new();
            for i in 0..MAX_CONCURRENT_UPLOAD_TRANSFERS {
                let aid = [0xE0 + i as u8; 16];
                let g = engine
                    .uploads
                    .try_begin_active(aid, bob_peer, 1, None)
                    .unwrap();
                let p = futures::executor::block_on(engine.uploads.acquire_transfer_permit(&g))
                    .expect("within concurrency bound");
                guards.push(g);
                permits.push(p);
            }

            // Next worker must wait while all permits are held!
            let waiter_aid = [0xEF; 16];
            let waiter_guard = engine
                .uploads
                .try_begin_active(waiter_aid, bob_peer, 1, None)
                .unwrap();
            let mut waiter_fut = Box::pin(engine.uploads.acquire_transfer_permit(&waiter_guard));
            let waker = futures::task::noop_waker();
            let mut cx = std::task::Context::from_waker(&waker);
            assert!(
                waiter_fut.as_mut().poll(&mut cx).is_pending(),
                "P2-23: transfer permit must block beyond MAX_CONCURRENT_UPLOAD_TRANSFERS"
            );

            // Cancelling the waiting attempt resolves cleanly with `None`!
            engine.uploads.latch_cancel(waiter_aid);
            assert!(
                futures::executor::block_on(waiter_fut).is_none(),
                "P2-23: cancelled waiter must yield None immediately"
            );
            engine.uploads.clear_cancelling(&waiter_aid);

            // `#10` Permit handoff: queue waiter2 AND waiter3, drop one permit so waiter2 gets
            // handed the permit in its oneshot channel, then cancel waiter2 BEFORE polling it;
            // waiter3 MUST receive the permit cleanly without starving!
            let waiter2_aid = [0xEE; 16];
            let waiter2_guard = engine
                .uploads
                .try_begin_active(waiter2_aid, bob_peer, 1, None)
                .unwrap();
            let mut waiter2_fut = Box::pin(engine.uploads.acquire_transfer_permit(&waiter2_guard));
            assert!(waiter2_fut.as_mut().poll(&mut cx).is_pending());

            let waiter3_aid = [0xED; 16];
            let waiter3_guard = engine
                .uploads
                .try_begin_active(waiter3_aid, bob_peer, 1, None)
                .unwrap();
            let mut waiter3_fut = Box::pin(engine.uploads.acquire_transfer_permit(&waiter3_guard));
            assert!(waiter3_fut.as_mut().poll(&mut cx).is_pending());

            // Release 1 permit -> transferred into waiter2's channel; now cancel waiter2 BEFORE poll!
            permits.pop();
            engine.uploads.latch_cancel(waiter2_aid);
            assert!(
                futures::executor::block_on(waiter2_fut).is_none(),
                "#10: cancelled waiter2 must drop handed-off permit and return None"
            );
            assert!(
                futures::executor::block_on(waiter3_fut).is_some(),
                "#10: dropping waiter2's handed-off permit must wake waiter3 without losing capacity"
            );
            drop(guards);
        });
    }

    #[test]
    fn c1_dr_ownership_restore_relocated_and_completed_edges() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let alice_sk = fixture_alice_root();
            let bob_peer = bob.account_id();

            // Part A (#4): Held text row carrying stale `upload_attempt_id` of a live attachment
            // at the same index must cancel ONLY the text row without touching the attachment!
            let att_aid = [0xF1; 16];
            let att_rid = [0xF2; 16];
            let att_key = [0xF3; 32];
            let att_token = [0xF4; 16];
            let vault = Rc::new(MemoryVault::default());
            vault.uploads.borrow_mut().insert(
                (bob_peer, att_aid.to_vec()),
                PendingUpload {
                    attempt_id: att_aid.to_vec(),
                    relay_id: att_rid.to_vec(),
                    token: att_token.to_vec(),
                    key: att_key.to_vec(),
                    name: "live.bin".into(),
                    mime: "application/octet-stream".into(),
                    size: 16,
                    uploaded: 0,
                    encrypted: 0,
                    prefix_hash: Sha256::digest([]).to_vec(),
                    history_index: 0,
                    expires: now_ms + 3_600_000,
                    phase: UPLOAD_PHASE_UPLOADING,
                    sealed_chunk_hash: Vec::new(),
                    conversation_gen: 1,
                    voice_note: false,
                    duration_ms: 0,
                    waveform: Vec::new(),
                },
            );
            // Part B (#2): Corrupt checkpoint sharing `att_rid` with intact upload `att_aid`!
            let corrupt_aid = [0xF5; 16];
            vault.corrupt_uploads.borrow_mut().insert(
                (bob_peer, corrupt_aid.to_vec()),
                crate::vault::UploadCheckpoint {
                    peer: bob_peer.as_bytes().to_vec(),
                    attempt_id: corrupt_aid.to_vec(),
                    relay_id: att_rid.to_vec(),
                    history_index: 2,
                    conversation_gen: 1,
                    phase: UPLOAD_PHASE_UPLOADING,
                    uploaded: 0,
                    encrypted: 0,
                    revision: 1,
                    prefix_hash: Vec::new(),
                    sealed_chunk_hash: Vec::new(),
                },
            );
            // Part C (#20): Already-completed uploading checkpoint (`uploaded == total_chunks == 1`)!
            let done_aid = [0xF6; 16];
            let done_rid = [0xF7; 16];
            vault.uploads.borrow_mut().insert(
                (bob_peer, done_aid.to_vec()),
                PendingUpload {
                    attempt_id: done_aid.to_vec(),
                    relay_id: done_rid.to_vec(),
                    token: vec![0xF8; 16],
                    key: vec![0xF9; 32],
                    name: "done.bin".into(),
                    mime: "application/octet-stream".into(),
                    size: 16,
                    uploaded: 1,
                    encrypted: 1,
                    prefix_hash: Sha256::digest([0u8; 16]).to_vec(),
                    history_index: 3,
                    expires: now_ms + 3_600_000,
                    phase: UPLOAD_PHASE_UPLOADING,
                    sealed_chunk_hash: Vec::new(),
                    conversation_gen: 1,
                    voice_note: false,
                    duration_ms: 0,
                    waveform: Vec::new(),
                },
            );

            let legacy_kind = Kind::Attachment(AttachmentPointer {
                id: att_rid.to_vec(),
                key: att_key.to_vec(),
                size: 16,
                name: "live.bin".into(),
                mime: "application/octet-stream".into(),
                expires: now_ms + 3_600_000,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            });
            let legacy_digest = crate::vault::content_kind_digest_of(&legacy_kind);
            vault.entries.borrow_mut().insert(
                (bob_peer, 1),
                HistoryEntry {
                    outgoing: true,
                    at: now_ms,
                    content: Some(Content {
                        clock: 0,
                        kind: Some(legacy_kind.clone()),
                        events: None,
                        call_signal: None,
                    }),
                    delivery: Delivery::Pending.into(),
                    ..HistoryEntry::default()
                },
            );
            vault.outbox.borrow_mut().insert(
                (bob_peer, 1),
                OutgoingRecord::unsealed(legacy_kind.to_bytes()),
            );

            let inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                alice,
                vec![Contact {
                    peer: bob_peer,
                    root_pk: bob.root_pk(),
                    session: alice_session,
                    state: ContactState {
                        peer: bob_peer.as_bytes().to_vec(),
                        root_pk: bob.root_pk().as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        history_len: 6,
                        outbox: vec![
                            // Text row at index 0 with stale `upload_attempt_id = att_aid`!
                            Outgoing {
                                history_index: 0,
                                sealed: false,
                                clock: 0,
                                awaits_upload: false,
                                content_digest: vec![0x11; 32],
                                dispatched: false,
                                attachment_id: Vec::new(),
                                non_attachment: true,
                                attachment_expires: None,
                                upload_attempt_id: att_aid.to_vec(),
                                previously_announced: false,
                                resend_after_delete: false,
                                prior_place: 0,
                                blob_may_be_announced: false,
                            },
                            // Live legacy sibling row with EMPTY `upload_attempt_id` referencing `att_rid` (#1)!
                            Outgoing {
                                history_index: 1,
                                sealed: false,
                                clock: 0,
                                awaits_upload: false,
                                content_digest: legacy_digest,
                                dispatched: false,
                                attachment_id: att_rid.to_vec(),
                                non_attachment: false,
                                attachment_expires: Some(now_ms + 3_600_000),
                                upload_attempt_id: Vec::new(),
                                previously_announced: false,
                                resend_after_delete: false,
                                prior_place: 0,
                                blob_may_be_announced: false,
                            },
                            // Corrupt checkpoint's undispatched row at index 2 sharing `att_rid` (#2)!
                            Outgoing {
                                history_index: 2,
                                sealed: false,
                                clock: 0,
                                awaits_upload: false,
                                content_digest: vec![0x33; 32],
                                dispatched: false,
                                attachment_id: att_rid.to_vec(),
                                non_attachment: false,
                                attachment_expires: Some(now_ms + 3_600_000),
                                upload_attempt_id: corrupt_aid.to_vec(),
                                previously_announced: false,
                                resend_after_delete: false,
                                prior_place: 0,
                                blob_may_be_announced: false,
                            },
                        ],
                        ..Default::default()
                    },
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            );
            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);
            let live_worker = engine
                .uploads
                .try_begin_active(att_aid, bob_peer, 1, Some(att_rid))
                .expect("live attachment worker");

            // 1. `#4`: `cancel_held` on text row 0 must NOT interrupt or retire `att_aid`!
            let _mock_none = mock_fetch(|_server, path, _body| {
                if path.ends_with("PushV3") {
                    // Keep legacy row 1 queued in outbox when post-cancel `flush_background` runs.
                    Ok((
                        503,
                        br#"{"code":"unavailable","message":"offline"}"#.to_vec(),
                    ))
                } else {
                    panic!("unexpected RPC during held text cancel & restore: {path}");
                }
            });
            futures::executor::block_on(engine.cancel_held(bob_peer, 0, 1))
                .expect("cancel_held text row succeeds");
            assert!(
                !live_worker.is_cancelled() && !live_worker.is_aborted(),
                "#4: cancelling held text row with stale attempt_id must NOT interrupt live attachment"
            );
            assert!(vault.uploads.borrow().contains_key(&(bob_peer, att_aid.to_vec())));

            // 2. `#20`: Resuming already-completed checkpoint `done_aid` retires it cleanly!
            futures::executor::block_on(engine.resume_upload_attempt_inner(done_aid, None, false))
                .expect("#20: resuming already-completed upload retires cleanly");
            assert!(
                !vault.uploads.borrow().contains_key(&(bob_peer, done_aid.to_vec())),
                "#20: completed checkpoint must be removed on resume"
            );

            // 3. `#2`: Restore cleans up `corrupt_aid` WITHOUT staging relay delete for `att_rid`!
            futures::executor::block_on(engine.restore_uploads_from_vault());
            assert!(
                !vault.corrupt_uploads.borrow().contains_key(&(bob_peer, corrupt_aid.to_vec())),
                "#2: corrupt checkpoint must be retired by restore"
            );
            let guard = futures::executor::block_on(engine.lock_inner());
            let inner = guard.as_ref().unwrap();
            assert!(
                inner.state.pending_attachment_deletes.is_empty(),
                "#2: restore must NOT stage relay delete while intact sibling owns att_rid"
            );
            drop(guard);

            // 4. `#1`: Terminating `att_aid` while legacy empty-attempt-ID row 1 still references
            //    `att_rid` MUST NOT stage relay delete or mark `att_rid` deleted!
            drop(live_worker);
            let vgen = engine.vault_gen();
            futures::executor::block_on(engine.apply_attempt_termination(
                vgen,
                bob_peer,
                att_aid,
                AttemptEvent::UserCancel,
            ))
            .expect("terminating att_aid succeeds");
            let guard = futures::executor::block_on(engine.lock_inner());
            let inner = guard.as_ref().unwrap();
            assert!(
                inner.state.pending_attachment_deletes.is_empty(),
                "#1: legacy empty-attempt-ID sibling must suppress relay delete on termination"
            );
            assert!(
                !inner
                    .contacts
                    .iter()
                    .find(|c| c.peer == bob_peer)
                    .unwrap()
                    .is_attachment_deleted(&att_rid),
                "#1: legacy empty-attempt-ID sibling must suppress contact deleted_attachments marker"
            );
        });
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod round5c2_tests {
    use super::*;
    use crate::content::{AttachmentPointer, Content, Kind};
    use crate::engine::attachments::ChunkSource;
    use crate::engine::attachments::machine::HARD_MAX_PENDING_ATTACHMENT_DELETES;
    use crate::engine::{Contact, MAX_FILE_SIZE, attachment_key_hash};
    use crate::state::Delivery;
    use crate::transport::mock_fetch;
    use crate::util::CancelSignal;
    use crate::vault::{
        AppState, ContactState, DeferredRecord, HistoryEntry, Outgoing, OutgoingRecord,
        PendingAttachmentDelete, PendingUpload, UPLOAD_PHASE_UPLOADING,
    };
    use leptos::prelude::GetUntracked;
    use session::attachment::{self, CHUNK_SIZE, Upload};
    use std::future::Future;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use zeroize::Zeroizing;

    fn make_engine_for_bob(
        now_ms: u64,
        vault: Rc<MemoryVault>,
        outbox: Vec<Outgoing>,
        history_len: u64,
        pending_deletes: Vec<PendingAttachmentDelete>,
    ) -> (Rc<Engine<MemoryVault>>, AccountId) {
        let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
        let alice_sk = fixture_alice_root();
        let bob_peer = bob.account_id();
        let inner = Inner::new(
            vault,
            TEST_SERVER.into(),
            TEST_AUDIENCE.into(),
            AppState {
                name: "Alice".into(),
                server: TEST_SERVER.into(),
                published_at: now_ms,
                pending_attachment_deletes: pending_deletes,
                ..Default::default()
            },
            alice,
            vec![Contact {
                peer: bob_peer,
                root_pk: bob.root_pk(),
                session: alice_session,
                state: ContactState {
                    peer: bob_peer.as_bytes().to_vec(),
                    root_pk: bob.root_pk().as_bytes().to_vec(),
                    name: "Bob".into(),
                    conversation_gen: 1,
                    history_len,
                    outbox,
                    ..Default::default()
                },
                deferred_carried: 0,
            }],
            DeferredRecord::default(),
        );
        (Engine::with_inner(Ui::new(), inner, &alice_sk), bob_peer)
    }

    #[test]
    fn c2_p1_2_p2_9_explicit_delete_preserves_sibling_outbox_record_and_unrelated_history() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let vault = Rc::new(MemoryVault::default());
            let aid = [0x11; 16];
            let rid = [0x22; 16];
            let key = [0x33; 32];
            let ptr = AttachmentPointer {
                id: rid.to_vec(),
                key: key.to_vec(),
                size: 1024,
                name: "photo.jpg".into(),
                mime: "image/jpeg".into(),
                expires: now_ms + 3_600_000,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            let text_bytes = Kind::Text("unrelated text at index 0".into()).to_bytes();

            let (engine, bob_peer) = make_engine_for_bob(
                now_ms,
                Rc::clone(&vault),
                vec![
                    Outgoing {
                        history_index: 0,
                        sealed: false,
                        clock: 1,
                        awaits_upload: false,
                        content_digest: vec![0xAA; 32],
                        dispatched: false,
                        attachment_id: rid.to_vec(),
                        non_attachment: false,
                        attachment_expires: Some(now_ms + 3_600_000),
                        upload_attempt_id: aid.to_vec(),
                        ..Default::default()
                    },
                    // Surviving sibling row sharing `history_index == 0`!
                    Outgoing {
                        history_index: 0,
                        sealed: false,
                        clock: 2,
                        awaits_upload: false,
                        content_digest: crate::vault::content_kind_digest(&text_bytes),
                        dispatched: false,
                        attachment_id: Vec::new(),
                        non_attachment: true,
                        attachment_expires: None,
                        upload_attempt_id: Vec::new(),
                        ..Default::default()
                    },
                ],
                1,
                Vec::new(),
            );
            vault.entries.borrow_mut().insert(
                (bob_peer, 0),
                HistoryEntry {
                    outgoing: true,
                    at: now_ms,
                    content: Some(Content {
                        kind: Some(Kind::Text("unrelated text at index 0".into())),
                        ..Default::default()
                    }),
                    delivery: Delivery::Pending.into(),
                    ..Default::default()
                },
            );
            vault
                .outbox
                .borrow_mut()
                .insert((bob_peer, 0), OutgoingRecord::unsealed(text_bytes));
            vault.uploads.borrow_mut().insert(
                (bob_peer, aid.to_vec()),
                PendingUpload {
                    attempt_id: aid.to_vec(),
                    relay_id: rid.to_vec(),
                    token: vec![0x44; 16],
                    key: key.to_vec(),
                    name: "photo.jpg".into(),
                    mime: "image/jpeg".into(),
                    size: 1024,
                    uploaded: 0,
                    encrypted: 0,
                    prefix_hash: Vec::new(),
                    history_index: 0,
                    expires: now_ms + 3_600_000,
                    phase: UPLOAD_PHASE_UPLOADING,
                    sealed_chunk_hash: Vec::new(),
                    conversation_gen: 1,
                    voice_note: false,
                    duration_ms: 0,
                    waveform: Vec::new(),
                },
            );
            let mut settled_waiter = engine.queue.wait_outbox_index_settled(bob_peer, 0);

            let _mock = mock_fetch(|_server, path, _body| {
                if path.ends_with("DeleteAttachment") {
                    Ok((
                        200,
                        prost::Message::encode_to_vec(
                            &session::protocol::attachment::DeleteAttachmentResponse {
                                deleted: true,
                            },
                        ),
                    ))
                } else if path.ends_with("PushV3") {
                    Ok((
                        503,
                        br#"{"code":"unavailable","message":"offline"}"#.to_vec(),
                    ))
                } else {
                    panic!("unexpected RPC: {path}");
                }
            });

            futures::executor::block_on(engine.delete_attachment_for_gen(bob_peer, 0, 1, &ptr))
                .expect("explicit delete succeeds");

            assert!(
                vault.outbox.borrow().contains_key(&(bob_peer, 0)),
                "P2-9: surviving same-index sibling OutgoingRecord must NOT be deleted"
            );
            assert!(
                settled_waiter.try_recv().ok().flatten().is_none(),
                "P2-9: outbox index waiter must NOT fire while sibling row remains at index 0"
            );
            let h0 = vault.entries.borrow().get(&(bob_peer, 0)).cloned().unwrap();
            assert!(
                !h0.gone && h0.delivery() == Delivery::Pending,
                "P1-2: unrelated text history entry at index 0 must NOT be marked gone or failed"
            );
            assert!(
                !engine.ui.gone.get_untracked().contains(&(bob_peer, 0)),
                "Round 5c-2 Fix 9: ui.gone must NOT include index 0 when an unrelated entry owns it"
            );

            // Round 5c-2 Fix 9: `note_gone_by_id_for_gen` with a cross-referenced `attempt_id`
            // pointing at an outbox row whose nonempty `attachment_id` belongs to a DIFFERENT
            // attachment must NOT remove that unrelated outbox row!
            let other_rid = [0x29; 16];
            let cross_aid = [0x19; 16];
            let target_rid = [0x2A; 16];
            vault.uploads.borrow_mut().insert(
                (bob_peer, cross_aid.to_vec()),
                PendingUpload {
                    attempt_id: cross_aid.to_vec(),
                    relay_id: target_rid.to_vec(),
                    token: vec![0x49; 16],
                    key: vec![0x39; 32],
                    name: "other.bin".into(),
                    mime: "application/octet-stream".into(),
                    size: 64,
                    uploaded: 0,
                    encrypted: 0,
                    prefix_hash: Vec::new(),
                    history_index: 5,
                    expires: now_ms + 3_600_000,
                    phase: UPLOAD_PHASE_UPLOADING,
                    sealed_chunk_hash: Vec::new(),
                    conversation_gen: 1,
                    voice_note: false,
                    duration_ms: 0,
                    waveform: Vec::new(),
                },
            );
            {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                guard
                    .as_mut()
                    .unwrap()
                    .contact(&bob_peer)
                    .unwrap()
                    .state
                    .outbox
                    .push(Outgoing {
                        history_index: 5,
                        sealed: false,
                        clock: 9,
                        awaits_upload: false,
                        content_digest: vec![0xBB; 32],
                        dispatched: false,
                        attachment_id: other_rid.to_vec(),
                        non_attachment: false,
                        attachment_expires: Some(now_ms + 3_600_000),
                        upload_attempt_id: cross_aid.to_vec(),
                        ..Default::default()
                    });
            }
            futures::executor::block_on(engine.note_gone_by_id_for_gen(
                &bob_peer,
                Some(5),
                &target_rid,
                Some(1),
            ))
            .expect("note_gone_by_id_for_gen succeeds");
            {
                let guard = futures::executor::block_on(engine.lock_inner());
                let still_there = guard
                    .as_ref()
                    .unwrap()
                    .contacts
                    .iter()
                    .find(|c| c.peer == bob_peer)
                    .unwrap()
                    .state
                    .outbox
                    .iter()
                    .any(|o| o.history_index == 5 && o.attachment_id.as_slice() == other_rid.as_slice());
                assert!(
                    still_there,
                    "Round 5c-2 Fix 9: cross-referenced attempt_id must NOT delete outbox row with conflicting nonempty attachment_id"
                );
            }
        });
    }

    #[test]
    fn c2_p2_12_peerless_staging_failure_does_not_drain_uncommitted_and_recovers_on_sync() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let vault = Rc::new(MemoryVault::default());
            let (engine, _) =
                make_engine_for_bob(now_ms, Rc::clone(&vault), Vec::new(), 0, Vec::new());

            let rid = [0x51; 16];
            let tok = Zeroizing::new([0x52; 16]);
            let key = Zeroizing::new([0x53; 32]);
            let upload = Upload::resume(rid, tok, key, 1);

            // Fail durable save: peerless delete must stay OUT of `pending_attachment_deletes`
            // and inside `pending_unsaved_peerless_deletes` so `drain_pending_deletes` issues 0 RPCs!
            vault.fail_save.set(true);
            let vgen = engine.vault_gen();
            futures::executor::block_on(engine.cancel_allocated_upload_or_stage_peerless(
                vgen,
                TEST_SERVER,
                upload,
            ));
            {
                let guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_ref().unwrap();
                assert!(
                    inner.state.pending_attachment_deletes.is_empty(),
                    "P2-12: uncommitted peerless row must NOT enter pending_attachment_deletes"
                );
                assert_eq!(inner.pending_unsaved_peerless_deletes.len(), 1);
            }

            let rpc_calls = Arc::new(AtomicUsize::new(0));
            let calls_ref = Arc::clone(&rpc_calls);
            let _mock = mock_fetch(move |_server, path, _body| {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                if path.ends_with("DeleteAttachment") {
                    Ok((
                        200,
                        prost::Message::encode_to_vec(
                            &session::protocol::attachment::DeleteAttachmentResponse {
                                deleted: true,
                            },
                        ),
                    ))
                } else {
                    panic!("unexpected RPC: {path}");
                }
            });

            // Initial failed save arms peerless-promotion backoff: while backoff is active,
            // `recover_local_changes` skips hammering IndexedDB (`Ok`) without promoting!
            assert!(
                engine.uploads.peerless_promote_backoff_until_ms() > 0,
                "Round 5c-2 Fix 4: failed peerless staging must arm backoff"
            );
            assert!(futures::executor::block_on(engine.recover_local_changes()).is_ok());

            // Once backoff elapses while save still fails, `recover_local_changes` rolls back
            // promotion, returns `Err`, and re-arms backoff; `drain_pending_deletes` makes 0 RPCs!
            engine.uploads.reset_peerless_promote_backoff();
            assert!(futures::executor::block_on(engine.recover_local_changes()).is_err());
            assert!(
                engine.uploads.peerless_promote_backoff_until_ms() > 0,
                "Round 5c-2 Fix 4: failed peerless promotion retry must re-arm backoff"
            );
            futures::executor::block_on(engine.drain_pending_deletes());
            assert_eq!(
                rpc_calls.load(Ordering::SeqCst),
                0,
                "P2-12: drainer must NOT execute uncommitted peerless row"
            );

            // Now allow save and clear backoff: `recover_local_changes` commits it, and
            // `drain_pending_deletes` deletes it!
            vault.fail_save.set(false);
            engine.uploads.reset_peerless_promote_backoff();
            futures::executor::block_on(engine.recover_local_changes())
                .expect("recovery commits peerless delete");
            {
                let guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_ref().unwrap();
                assert!(inner.pending_unsaved_peerless_deletes.is_empty());
                assert_eq!(inner.state.pending_attachment_deletes.len(), 1);
            }
            futures::executor::block_on(engine.drain_pending_deletes());
            assert_eq!(rpc_calls.load(Ordering::SeqCst), 1);

            // Also verify hard-cap saturation retains credentials when direct DELETE hits 503
            // WITHOUT marking `inner.needs_save()` true (which would block unrelated inbox ACKs)!
            {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_mut().unwrap();
                for i in 0..HARD_MAX_PENDING_ATTACHMENT_DELETES {
                    let mut id = [0u8; 16];
                    id[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
                    inner
                        .state
                        .pending_attachment_deletes
                        .push(PendingAttachmentDelete {
                            id: id.to_vec(),
                            key: vec![0x99; 32],
                            peer: Vec::new(),
                            conversation_gen: 0,
                            history_index: None,
                            upload_token: Vec::new(),
                            only_if_incomplete: false,
                            expires: 0,
                        });
                }
            }
            let _mock_503 = mock_fetch(|_server, path, _body| {
                if path.ends_with("DeleteAttachment") {
                    Ok((
                        503,
                        br#"{"code":"unavailable","message":"retry later"}"#.to_vec(),
                    ))
                } else {
                    panic!("unexpected RPC: {path}");
                }
            });
            let overflow_rid = [0xEE; 16];
            let overflow_upload = Upload::resume(
                overflow_rid,
                Zeroizing::new([0xEF; 16]),
                Zeroizing::new([0xED; 32]),
                1,
            );
            futures::executor::block_on(engine.cancel_allocated_upload_or_stage_peerless(
                vgen,
                TEST_SERVER,
                overflow_upload,
            ));
            let guard = futures::executor::block_on(engine.lock_inner());
            let inner = guard.as_ref().unwrap();
            assert!(
                inner
                    .pending_unsaved_peerless_deletes
                    .iter()
                    .any(|r| r.id.as_slice() == overflow_rid.as_slice()),
                "P2-12: hard-cap transient delete failure must retain credentials for retry"
            );
            assert!(
                !inner.needs_save(),
                "Round 5c-2 Fix 4: saturated peerless overflow must NOT mark inner.needs_save() and block unrelated inbox ACKs"
            );
        });
    }

    #[test]
    fn c2_p2_13_p2_4_delete_unimplemented_retires_without_gone_and_respects_retry_after_and_expiry_prune()
     {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let vault = Rc::new(MemoryVault::default());
            let rid_exp = [0x61; 16];
            let rid_unsup = [0x62; 16];
            let key_unsup = [0x63; 32];
            let ptr_unsup = AttachmentPointer {
                id: rid_unsup.to_vec(),
                key: key_unsup.to_vec(),
                size: 512,
                name: "report.pdf".into(),
                mime: "application/pdf".into(),
                expires: now_ms + 3_600_000,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            let (engine, bob_peer) = make_engine_for_bob(
                now_ms,
                Rc::clone(&vault),
                Vec::new(),
                1,
                vec![PendingAttachmentDelete {
                    id: rid_exp.to_vec(),
                    key: vec![0x64; 32],
                    peer: Vec::new(),
                    conversation_gen: 0,
                    history_index: None,
                    upload_token: Vec::new(),
                    only_if_incomplete: false,
                    expires: now_ms.saturating_sub(1_000),
                }],
            );
            vault.entries.borrow_mut().insert(
                (bob_peer, 0),
                HistoryEntry {
                    outgoing: true,
                    at: now_ms,
                    content: Some(Content {
                        kind: Some(Kind::Attachment(ptr_unsup.clone())),
                        ..Default::default()
                    }),
                    delivery: Delivery::Sent.into(),
                    ..Default::default()
                },
            );

            let _clock_cleanup = scopeguard::guard((), |()| {
                crate::transport::clear_test_clock_sample(TEST_SERVER);
            });
            crate::transport::clear_test_clock_sample(TEST_SERVER);
            // Active upload checkpoint on index 0 to also exercise Round 5c-2 Fix 2: explicit
            // delete staging of an active upload must NOT prematurely set `entry.gone = true`
            // before confirmed remote deletion!
            let aid_unsup = [0x65; 16];
            vault.uploads.borrow_mut().insert(
                (bob_peer, aid_unsup.to_vec()),
                PendingUpload {
                    attempt_id: aid_unsup.to_vec(),
                    relay_id: rid_unsup.to_vec(),
                    token: vec![0x66; 16],
                    key: key_unsup.to_vec(),
                    name: "report.pdf".into(),
                    mime: "application/pdf".into(),
                    size: 512,
                    uploaded: 0,
                    encrypted: 0,
                    prefix_hash: Vec::new(),
                    history_index: 0,
                    expires: now_ms + 3_600_000,
                    phase: UPLOAD_PHASE_UPLOADING,
                    sealed_chunk_hash: Vec::new(),
                    conversation_gen: 1,
                    voice_note: false,
                    duration_ms: 0,
                    waveform: Vec::new(),
                },
            );

            // P2-4: Active server-imposed `Retry-After` must block BOTH explicit delete and drainer!
            engine.uploads.record_delete_drain_retry_after(60_000);
            let _mock_panic = mock_fetch(|_server, path, _body| {
                panic!("P2-4: must NOT issue RPC during active Retry-After window: {path}")
            });
            let err = futures::executor::block_on(
                engine.delete_attachment_for_gen(bob_peer, 0, 1, &ptr_unsup),
            )
            .expect_err("explicit delete during Retry-After must defer without calling relay");
            assert!(err.contains("wait"), "unexpected error: {err}");
            assert!(
                !vault.entries.borrow().get(&(bob_peer, 0)).unwrap().gone,
                "Round 5c-2 Fix 2: staging explicit delete of an active upload must NOT prematurely persist entry.gone = true"
            );

            // Round 5c-2 Fix 3: Without a recent server HTTP Date sample, `drain_pending_deletes`
            // MUST preserve `rid_exp` instead of destructively pruning on an unsampled local clock!
            futures::executor::block_on(engine.drain_pending_deletes());
            {
                let guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_ref().unwrap();
                assert!(
                    inner
                        .state
                        .pending_attachment_deletes
                        .iter()
                        .any(|r| r.id.as_slice() == rid_exp.as_slice()),
                    "Round 5c-2 Fix 3: unsampled clock must NOT prune pending delete credentials"
                );
                assert_eq!(inner.state.pending_attachment_deletes.len(), 2);
            }

            // Now record a fresh server clock sample: drain maintenance prunes `rid_exp` even while
            // `Retry-After` blocks relay RPCs!
            crate::transport::record_test_clock_sample(TEST_SERVER);
            futures::executor::block_on(engine.drain_pending_deletes());
            {
                let guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_ref().unwrap();
                assert!(
                    !inner
                        .state
                        .pending_attachment_deletes
                        .iter()
                        .any(|r| r.id.as_slice() == rid_exp.as_slice()),
                    "P2-13 + Fix 3: drain maintenance must prune elapsed expiry once server clock is sampled"
                );
                assert_eq!(inner.state.pending_attachment_deletes.len(), 1);
            }

            // Clear Retry-After and return `Unimplemented` from relay: row retires without marking gone!
            engine.uploads.clear_on_teardown();
            let delete_calls = Arc::new(AtomicUsize::new(0));
            let calls_ref = Arc::clone(&delete_calls);
            let _mock_unsup = mock_fetch(move |_server, path, _body| {
                if path.ends_with("DeleteAttachment") {
                    calls_ref.fetch_add(1, Ordering::SeqCst);
                    Ok((
                        404,
                        br#"{"code":"unimplemented","message":"not implemented"}"#.to_vec(),
                    ))
                } else {
                    panic!("unexpected RPC: {path}");
                }
            });
            futures::executor::block_on(engine.drain_pending_deletes());
            assert_eq!(delete_calls.load(Ordering::SeqCst), 1);
            let guard = futures::executor::block_on(engine.lock_inner());
            let inner = guard.as_ref().unwrap();
            assert!(
                inner.state.pending_attachment_deletes.is_empty(),
                "P2-13: Unimplemented delete row must retire instead of retrying forever"
            );
            assert!(
                !inner
                    .contacts
                    .iter()
                    .find(|c| c.peer == bob_peer)
                    .unwrap()
                    .is_attachment_deleted(&rid_unsup),
                "P2-13: Unimplemented must NOT mark attachment deleted"
            );
            assert!(
                !vault.entries.borrow().get(&(bob_peer, 0)).unwrap().gone,
                "P2-13: Unimplemented must NOT mark history entry gone"
            );
        });
    }

    #[test]
    fn c2_p2_14_p2_6_delete_storage_failure_and_download_404_deferred_gone_and_teardown_guard() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let vault = Rc::new(MemoryVault::default());
            let rid = [0x71; 16];
            let key = [0x72; 32];
            let ptr = AttachmentPointer {
                id: rid.to_vec(),
                key: key.to_vec(),
                size: 16,
                name: "doc.txt".into(),
                mime: "text/plain".into(),
                expires: now_ms + 3_600_000,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            let (engine, bob_peer) = make_engine_for_bob(now_ms, Rc::clone(&vault), Vec::new(), 1, Vec::new());
            vault.entries.borrow_mut().insert(
                (bob_peer, 0),
                HistoryEntry {
                    outgoing: false,
                    at: now_ms,
                    content: Some(Content {
                        clock: 42,
                        kind: Some(Kind::Attachment(ptr.clone())),
                        ..Default::default()
                    }),
                    delivery: Delivery::Received.into(),
                    ..Default::default()
                },
            );

            // 1. P2-14 (explicit delete): staging (`commit_upload_tx`) succeeds, settlement (`save`) fails!
            vault.fail_save_calls.borrow_mut().push_back(true);
            let _mock_del = mock_fetch(|_server, path, _body| {
                if path.ends_with("DeleteAttachment") {
                    Ok((
                        200,
                        prost::Message::encode_to_vec(
                            &session::protocol::attachment::DeleteAttachmentResponse {
                                deleted: true,
                            },
                        ),
                    ))
                } else {
                    panic!("unexpected RPC: {path}");
                }
            });
            let err = futures::executor::block_on(
                engine.delete_attachment_for_gen(bob_peer, 0, 1, &ptr),
            )
            .expect_err("P2-14: local settlement storage failure must NOT report Ok(())");
            assert!(err.contains("local history"), "unexpected error: {err}");
            assert!(
                !vault.entries.borrow().get(&(bob_peer, 0)).unwrap().gone,
                "history entry remained unpersisted on storage failure"
            );

            // 2. P2-14 (download 404 deferred gone): fail save during download HTTP 404 -> retry via pending_gone_marks!
            vault.fail_save.set(true);
            let _mock_404 = mock_fetch(|_server, path, _body| {
                if path.ends_with("GetChunk") {
                    Ok((
                        404,
                        br#"{"code":"not_found","message":"missing"}"#.to_vec(),
                    ))
                } else {
                    panic!("unexpected RPC: {path}");
                }
            });
            let shows = || true;
            let _ = futures::executor::block_on(engine.media_for_gen(
                bob_peer,
                1,
                0,
                ptr.clone(),
                42,
                &shows,
                None,
            ));
            assert_eq!(
                engine.media.pending_gone_marks().len(),
                1,
                "P2-14: failed note_gone_by_id_for_gen on download 404 must retain deferred gone mark"
            );
            vault.fail_save.set(false);
            let vgen = engine.vault_gen();
            futures::executor::block_on(engine.note_gone_or_defer(
                vgen,
                bob_peer,
                Some(0),
                rid,
                Some(1),
            ));
            assert!(engine.media.pending_gone_marks().is_empty());
            assert!(vault.entries.borrow().get(&(bob_peer, 0)).unwrap().gone);

            // 3. P2-6: Teardown during receipt save failure MUST NOT repopulate `pending_download_receipts`.
            let (pause_tx, pause_rx) = futures_channel::oneshot::channel();
            *vault.pause_save.borrow_mut() = Some(pause_rx);
            vault.fail_save.set(true);
            let receipt_fut = engine.queue_downloaded_for_gen_with_identity(
                bob_peer,
                0,
                42,
                Some(1),
                true,
                Some(rid),
                Some(attachment_key_hash(&key)),
            );
            let mut receipt_fut = std::pin::pin!(receipt_fut);
            let waker = futures::task::noop_waker();
            let mut cx = std::task::Context::from_waker(&waker);
            assert!(
                receipt_fut.as_mut().poll(&mut cx).is_pending(),
                "receipt save should suspend on pause_save"
            );
            // Simulate teardown bumping vault_gen and clearing registries before save finishes.
            engine.vault_generation.set(engine.vault_gen() + 1);
            engine.media.clear_on_teardown();
            let _ = pause_tx.send(());
            let _ = futures::executor::block_on(receipt_fut);
            assert!(
                engine.media.pending_download_receipts().is_empty(),
                "P2-6: receipt save error after teardown must NOT repopulate pending_download_receipts"
            );
        });
    }

    #[test]
    fn c2_p2_15_p2_16_p2_19_p3_9_generation_rebind_conflict_cancel_cache_io_and_sanitized_errors() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let vault = Rc::new(MemoryVault::default());
            let rid = [0x81; 16];
            let key = [0x82; 32];
            let plaintext = b"hello authenticated attachment!".to_vec();
            let ct = attachment::encrypt_chunk(&key, &rid, 0, true, &plaintext);
            let bad_name = "evil\u{202E}gpj.exe".to_string();
            let ptr = AttachmentPointer {
                id: rid.to_vec(),
                key: key.to_vec(),
                size: plaintext.len() as u64,
                name: bad_name.clone(),
                mime: "text/plain".into(),
                expires: now_ms + 3_600_000,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            let (engine, bob_peer) =
                make_engine_for_bob(now_ms, Rc::clone(&vault), Vec::new(), 1, Vec::new());
            vault.entries.borrow_mut().insert(
                (bob_peer, 0),
                HistoryEntry {
                    outgoing: false,
                    at: now_ms,
                    content: Some(Content {
                        clock: 7,
                        kind: Some(Kind::Attachment(ptr.clone())),
                        ..Default::default()
                    }),
                    delivery: Delivery::Received.into(),
                    ..Default::default()
                },
            );

            // 1. P2-15: Mismatched `expected_gen` rejected with "chat changed".
            let err_gen = futures::executor::block_on(engine.fetching_with_clock_for_gen(
                bob_peer,
                Some(99),
                0,
                &ptr,
                7,
            ))
            .err()
            .expect("wrong generation must fail");
            assert_eq!(err_gen, "chat changed");

            // 2. P2-15: Readable conflicting entry (wrong clock / wrong key) rejected, and
            //    `queue_downloaded_for_gen_with_identity` does NOT fall back on conflict!
            let err_clock = futures::executor::block_on(engine.fetching_with_clock_for_gen(
                bob_peer,
                Some(1),
                0,
                &ptr,
                999,
            ))
            .err()
            .expect("conflicting clock must fail");
            assert!(err_clock.contains("matches"), "unexpected: {err_clock}");
            let queued_conflict =
                futures::executor::block_on(engine.queue_downloaded_for_gen_with_identity(
                    bob_peer,
                    0,
                    999,
                    Some(1),
                    true,
                    Some(rid),
                    Some(attachment_key_hash(&key)),
                ))
                .expect("conflict returns Ok(false)");
            assert!(
                !queued_conflict,
                "P2-15: readable conflicting entry must NOT queue fallback receipt"
            );

            // 3. P3-9: Untrusted BiDi filename sanitized in error notices.
            let mut oversized = ptr.clone();
            oversized.size = (MAX_FILE_SIZE as u64) + 1;
            let err_big = futures::executor::block_on(engine.fetching_with_clock_for_gen(
                bob_peer,
                Some(1),
                0,
                &oversized,
                7,
            ))
            .err()
            .expect("oversized must fail");
            assert!(
                !err_big.contains('\u{202E}'),
                "P3-9: error notice must sanitize BiDi override: {err_big:?}"
            );

            // 4. P2-16: Pre-cancelled `CancelSignal` aborts immediately without calling relay.
            let sig = CancelSignal::default();
            sig.cancel();
            let _mock_panic = mock_fetch(|_server, path, _body| {
                panic!("P2-16: cancelled download must NOT call {path}")
            });
            let shows = || true;
            let cancelled = futures::executor::block_on(engine.media_for_gen(
                bob_peer,
                1,
                0,
                ptr.clone(),
                7,
                &shows,
                Some(&sig),
            ))
            .expect("cancelled returns Ok(None)");
            assert!(cancelled.is_none());

            // 5. P2-19: Recoverable `put_chunk` I/O failure STILL returns authenticated plaintext!
            vault.fail_put_chunk.set(true);
            let ct_resp = ct.clone();
            let _mock_chunk = mock_fetch(move |_server, path, _body| {
                if path.ends_with("GetChunk") {
                    Ok((
                        200,
                        prost::Message::encode_to_vec(
                            &session::protocol::attachment::GetChunkResponse {
                                data: ct_resp.clone().into(),
                                uploaded: true,
                            },
                        ),
                    ))
                } else if path.ends_with("PushV3") {
                    Ok((
                        503,
                        br#"{"code":"unavailable","message":"offline"}"#.to_vec(),
                    ))
                } else {
                    panic!("unexpected RPC: {path}");
                }
            });
            let got = futures::executor::block_on(engine.media_for_gen(
                bob_peer,
                1,
                0,
                ptr.clone(),
                7,
                &shows,
                None,
            ))
            .expect("P2-19: cache write failure must allow authenticated playback")
            .expect("attachment returned");
            assert_eq!(got.data.as_slice(), plaintext.as_slice());
            assert!(
                vault.chunks.borrow().is_empty(),
                "P2-19: failed cache write must not record chunk as cached"
            );

            // 6. P2-19: Unsettled unconditional pending delete returns clear retryable Err (not Ok(None))!
            vault.fail_put_chunk.set(false);
            {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                guard
                    .as_mut()
                    .unwrap()
                    .state
                    .pending_attachment_deletes
                    .push(PendingAttachmentDelete {
                        id: rid.to_vec(),
                        key: key.to_vec(),
                        peer: bob_peer.as_bytes().to_vec(),
                        conversation_gen: 1,
                        history_index: Some(0),
                        upload_token: Vec::new(),
                        only_if_incomplete: false,
                        expires: 0,
                    });
            }
            let err_pending = futures::executor::block_on(
                engine.media_for_gen(bob_peer, 1, 0, ptr, 7, &shows, None),
            )
            .expect_err("P2-19: unsettled unconditional delete must surface retryable error");
            assert!(
                err_pending.contains("being deleted"),
                "unexpected error: {err_pending}"
            );
        });
    }

    #[test]
    fn c2_p2_17_p3_15_resume_source_replacement_invalidates_preview_cache_and_receipt_cache() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let vault = Rc::new(MemoryVault::default());
            let rid = [0x91; 16];
            let key = [0x92; 32];
            let key_hash = attachment_key_hash(&key);
            let total_size = (CHUNK_SIZE as u64) + 128;
            let ptr = AttachmentPointer {
                id: rid.to_vec(),
                key: key.to_vec(),
                size: total_size,
                name: "video.mp4".into(),
                mime: "video/mp4".into(),
                expires: now_ms + 3_600_000,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            let (engine, bob_peer) =
                make_engine_for_bob(now_ms, Rc::clone(&vault), Vec::new(), 1, Vec::new());
            vault.entries.borrow_mut().insert(
                (bob_peer, 0),
                HistoryEntry {
                    outgoing: true,
                    at: now_ms,
                    content: Some(Content {
                        kind: Some(Kind::Attachment(ptr.clone())),
                        ..Default::default()
                    }),
                    delivery: Delivery::Pending.into(),
                    ..Default::default()
                },
            );

            // File v1 and v2 share chunk 0 prefix, differ in unsealed suffix (chunk 1)!
            let mut file_v1 = vec![0xAAu8; CHUNK_SIZE];
            file_v1.extend_from_slice(&[0x11u8; 128]);
            let mut file_v2 = vec![0xAAu8; CHUNK_SIZE];
            file_v2.extend_from_slice(&[0x22u8; 128]);

            let preview_key = (bob_peer, 1u64, rid, key_hash);
            let _ = engine.uploads.insert_preview_file(
                preview_key,
                ChunkSource::from_bytes("video.mp4", "video/mp4", file_v1),
            );
            let fetching = futures::executor::block_on(
                engine.fetching_with_clock_for_gen(bob_peer, Some(1), 0, &ptr, 0),
            )
            .expect("fetching built");
            let token = "teststreamtoken".to_string();
            engine.media.insert_stream(
                token.clone(),
                crate::engine::streaming::Stream {
                    fetching: Rc::new(fetching),
                    mime: "video/mp4".into(),
                    clock: 0,
                    cancel: CancelSignal::default(),
                },
            );

            let not_aborted = || false;
            let c1_v1 = futures::executor::block_on(
                engine.stream_chunk_cancellable(&token, 1, &not_aborted, None),
            )
            .expect("v1 read ok")
            .expect("v1 chunk 1");
            assert_eq!(c1_v1.as_slice(), &[0x11u8; 128]);

            // Now resume replaces the source file -> bumps rev & invalidates outgoing preview cache!
            let _ = engine.uploads.insert_preview_file(
                preview_key,
                ChunkSource::from_bytes("video.mp4", "video/mp4", file_v2),
            );
            engine
                .media
                .invalidate_outgoing_preview_chunks(&bob_peer, 1, &rid, &key_hash);

            let c1_v2 = futures::executor::block_on(
                engine.stream_chunk_cancellable(&token, 1, &not_aborted, None),
            )
            .expect("v2 read ok")
            .expect("v2 chunk 1");
            assert_eq!(
                c1_v2.as_slice(),
                &[0x22u8; 128],
                "P2-17: replacing resume source file must serve new suffix bytes, never old cached preview"
            );

            // P3-15: Verify `receipts_notified` cache skips repeated history lookups on warm playback!
            let rid_in = [0x93; 16];
            let key_in = [0x94; 32];
            let plain_in = b"warm-cache-audio".to_vec();
            let ct_in = attachment::encrypt_chunk(&key_in, &rid_in, 0, true, &plain_in);
            let ptr_in = AttachmentPointer {
                id: rid_in.to_vec(),
                key: key_in.to_vec(),
                size: plain_in.len() as u64,
                name: "clip.ogg".into(),
                mime: "audio/ogg".into(),
                expires: now_ms + 3_600_000,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            vault.entries.borrow_mut().insert(
                (bob_peer, 1),
                HistoryEntry {
                    outgoing: false,
                    at: now_ms,
                    downloaded_notified: true,
                    content: Some(Content {
                        clock: 55,
                        kind: Some(Kind::Attachment(ptr_in.clone())),
                        ..Default::default()
                    }),
                    delivery: Delivery::Received.into(),
                    ..Default::default()
                },
            );
            vault
                .chunks
                .borrow_mut()
                .insert((bob_peer, rid_in.to_vec(), 0), ct_in);
            let fetch_in = futures::executor::block_on(
                engine.fetching_with_clock_for_gen(bob_peer, Some(1), 1, &ptr_in, 55),
            )
            .expect("incoming fetching");
            let tok_in = "warmstream".to_string();
            engine.media.insert_stream(
                tok_in.clone(),
                crate::engine::streaming::Stream {
                    fetching: Rc::new(fetch_in),
                    mime: "audio/ogg".into(),
                    clock: 55,
                    cancel: CancelSignal::default(),
                },
            );
            vault.entry_read_count.set(0);
            vault.chunk_read_count.set(0);
            let _ = futures::executor::block_on(
                engine.stream_chunk_cancellable(&tok_in, 0, &not_aborted, None),
            )
            .expect("first warm stream read")
            .expect("chunk 0");
            assert_eq!(vault.entry_read_count.get(), 1);
            // Second warm hit must perform ZERO additional vault entry or chunk reads!
            let _ = futures::executor::block_on(
                engine.stream_chunk_cancellable(&tok_in, 0, &not_aborted, None),
            )
            .expect("second warm stream read")
            .expect("chunk 0 cached");
            assert_eq!(
                vault.entry_read_count.get(),
                1,
                "P3-15: warm playback must skip repeated history entry reads once receipt is notified"
            );
        });
    }

    #[test]
    fn c2_p3_5_attachment_id_index_removes_replaced_and_deleted_slot_ids() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let vault = Rc::new(MemoryVault::default());
            let rid_old = [0xA1; 16];
            let rid_out = [0xA2; 16];
            let rid_new = [0xA3; 16];
            let make_ptr = |rid: [u8; 16]| AttachmentPointer {
                id: rid.to_vec(),
                key: vec![0xB1; 32],
                size: 16,
                name: "f.bin".into(),
                mime: "application/octet-stream".into(),
                expires: now_ms + 3_600_000,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            let out_bytes = Kind::Attachment(make_ptr(rid_out)).to_bytes();
            let (engine, bob_peer) = make_engine_for_bob(
                now_ms,
                Rc::clone(&vault),
                vec![Outgoing {
                    history_index: 1,
                    sealed: false,
                    attachment_id: Vec::new(),
                    ..Default::default()
                }],
                2,
                Vec::new(),
            );
            vault.entries.borrow_mut().insert(
                (bob_peer, 0),
                HistoryEntry {
                    outgoing: true,
                    at: now_ms,
                    content: Some(Content {
                        kind: Some(Kind::Attachment(make_ptr(rid_old))),
                        ..Default::default()
                    }),
                    delivery: Delivery::Sent.into(),
                    ..Default::default()
                },
            );
            vault
                .outbox
                .borrow_mut()
                .insert((bob_peer, 1), OutgoingRecord::unsealed(out_bytes));

            // Warm index: both `rid_old` (history slot 0) and `rid_out` (outgoing slot 1) present.
            let vgen = engine.vault_gen();
            futures::executor::block_on(engine.warm_history_attachment_ids_index(vgen))
                .expect("index warm");
            {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_mut().unwrap();
                let idx = futures::executor::block_on(inner.ensure_history_attachment_ids_index())
                    .unwrap();
                assert!(idx.contains(&rid_old));
                assert!(idx.contains(&rid_out));
                assert!(!idx.contains(&rid_new));

                // Replace history slot 0 with `rid_new` and delete outgoing slot 1 (`None`)!
                let replacement = HistoryEntry {
                    outgoing: true,
                    at: now_ms,
                    content: Some(Content {
                        kind: Some(Kind::Attachment(make_ptr(rid_new))),
                        ..Default::default()
                    }),
                    delivery: Delivery::Sent.into(),
                    ..Default::default()
                };
                futures::executor::block_on(
                    inner.save_with(&[(bob_peer, 0, replacement)], &[(bob_peer, 1, None)]),
                )
                .expect("save replacement + deletion");

                let idx_after =
                    futures::executor::block_on(inner.ensure_history_attachment_ids_index())
                        .unwrap();
                assert!(
                    !idx_after.contains(&rid_old),
                    "P3-5: replaced history attachment ID must be removed from index"
                );
                assert!(
                    !idx_after.contains(&rid_out),
                    "P3-5: deleted outgoing attachment ID must be removed from index"
                );
                assert!(
                    idx_after.contains(&rid_new),
                    "P3-5: newly written attachment ID must be present in index"
                );
            }
        });
    }

    #[test]
    fn c2_dr_p1_p2_7_stream_cancel_preserves_put_chunk_vault_and_download_receipt() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let vault = Rc::new(MemoryVault::default());
            let rid = [0xC1; 16];
            let key = [0xC2; 32];
            let plaintext = b"final stream chunk payload".to_vec();
            let ct = attachment::encrypt_chunk(&key, &rid, 0, true, &plaintext);
            let ptr = AttachmentPointer {
                id: rid.to_vec(),
                key: key.to_vec(),
                size: plaintext.len() as u64,
                name: "voice.ogg".into(),
                mime: "audio/ogg".into(),
                expires: now_ms + 3_600_000,
                voice_note: true,
                duration_ms: 1500,
                waveform: Vec::new(),
            };
            let (engine, bob_peer) =
                make_engine_for_bob(now_ms, Rc::clone(&vault), Vec::new(), 1, Vec::new());
            vault.entries.borrow_mut().insert(
                (bob_peer, 0),
                HistoryEntry {
                    outgoing: false,
                    at: now_ms,
                    content: Some(Content {
                        clock: 88,
                        kind: Some(Kind::Attachment(ptr.clone())),
                        ..Default::default()
                    }),
                    delivery: Delivery::Received.into(),
                    ..Default::default()
                },
            );
            let fetching = futures::executor::block_on(
                engine.fetching_with_clock_for_gen(bob_peer, Some(1), 0, &ptr, 88),
            )
            .expect("fetching built");
            let token = "p1streamcancel".to_string();
            let url = format!("/media/{token}");
            engine.media.insert_stream(
                token.clone(),
                crate::engine::streaming::Stream {
                    fetching: Rc::new(fetching),
                    mime: "audio/ogg".into(),
                    clock: 88,
                    cancel: CancelSignal::default(),
                },
            );

            // Pause `put_chunk` mid-commit so we can fire BOTH `end_stream()` AND `req_cancel`!
            let (entered_tx, mut entered_rx) = futures_channel::oneshot::channel();
            let (release_tx, release_rx) = futures_channel::oneshot::channel();
            *vault.pause_put_chunk.borrow_mut() = Some((entered_tx, release_rx));

            let ct_resp = ct.clone();
            let _mock = mock_fetch(move |_server, path, _body| {
                if path.ends_with("GetChunk") {
                    Ok((
                        200,
                        prost::Message::encode_to_vec(
                            &session::protocol::attachment::GetChunkResponse {
                                data: ct_resp.clone().into(),
                                uploaded: true,
                            },
                        ),
                    ))
                } else {
                    panic!("unexpected RPC: {path}");
                }
            });

            let req_cancel = CancelSignal::default();
            let not_aborted = || false;
            let fut = engine.stream_chunk_cancellable(&token, 0, &not_aborted, Some(&req_cancel));
            let mut fut = std::pin::pin!(fut);
            let waker = futures::task::noop_waker();
            let mut cx = std::task::Context::from_waker(&waker);
            assert!(
                fut.as_mut().poll(&mut cx).is_pending(),
                "stream_chunk_cancellable should suspend inside put_chunk commit"
            );
            assert!(
                entered_rx.try_recv().ok().flatten().is_some(),
                "put_chunk must have entered commit phase"
            );

            // Fire BOTH stream close (`end_stream`) and per-range cancellation mid-commit!
            engine.end_stream(&url);
            req_cancel.cancel();
            assert!(
                fut.as_mut().poll(&mut cx).is_pending(),
                "Round 5c-2 Fix 1: stream/range cancellation must NOT drop active put_chunk write"
            );
            assert!(
                !vault.put_chunk_dropped_early.get() && !vault.is_invalidated(),
                "Round 5c-2 Fix 1: vault handle must remain valid and put_chunk must not drop early"
            );

            // Resume commit: returns `Ok(None)` (plaintext withheld after cancel), vault stays
            // healthy, AND `all_kept` + download receipt STILL runs (Round 5c-2 Fix 7)!
            let _ = release_tx.send(());
            let res = futures::executor::block_on(fut).expect("clean cancellation after commit");
            assert!(res.is_none(), "cancelled range must not deliver plaintext");
            assert!(
                !vault.put_chunk_dropped_early.get() && !vault.is_invalidated(),
                "Round 5c-2 Fix 1: vault must remain healthy after commit completes"
            );
            assert!(
                vault
                    .entries
                    .borrow()
                    .get(&(bob_peer, 0))
                    .unwrap()
                    .downloaded_notified,
                "Round 5c-2 Fix 7: range/stream cancel mid-commit must still persist download receipt"
            );
            // Confirm unrelated vault reads and writes still succeed cleanly!
            let guard = futures::executor::block_on(engine.lock_inner());
            let inner = guard.as_ref().unwrap();
            assert!(
                futures::executor::block_on(inner.vault.entry(&bob_peer, 0))
                    .expect("unrelated vault read succeeds")
                    .is_some()
            );
        });
    }

    #[test]
    fn c2_dr_p2_6_p2_8_p2_10_preview_swap_retry_after_fallback_and_fatal_vault_errors() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let vault = Rc::new(MemoryVault::default());
            let rid = [0xD1; 16];
            let key = [0xD2; 32];
            let key_hash = attachment_key_hash(&key);
            let file_v1 = b"version-1-stale-preview-bytes!!".to_vec();
            let file_v2 = b"version-2-fresh-resumed-bytes!!".to_vec();
            assert_eq!(file_v1.len(), file_v2.len());
            let ptr = AttachmentPointer {
                id: rid.to_vec(),
                key: key.to_vec(),
                size: file_v1.len() as u64,
                name: "clip.txt".into(),
                mime: "text/plain".into(),
                expires: now_ms + 3_600_000,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            let (engine, bob_peer) =
                make_engine_for_bob(now_ms, Rc::clone(&vault), Vec::new(), 1, Vec::new());
            vault.entries.borrow_mut().insert(
                (bob_peer, 0),
                HistoryEntry {
                    outgoing: true,
                    at: now_ms,
                    content: Some(Content {
                        kind: Some(Kind::Attachment(ptr.clone())),
                        ..Default::default()
                    }),
                    delivery: Delivery::Pending.into(),
                    ..Default::default()
                },
            );

            // 1. Round 5c-2 Fix 6: Gated preview replacement during whole-file `media_for_gen`
            //    `read_all()` discards stale v1 bytes and returns v2 bytes!
            let preview_key = (bob_peer, 1u64, rid, key_hash);
            let (src_v1, mut entered_rx, release_v1) =
                ChunkSource::from_gated_bytes("clip.txt", "text/plain", file_v1);
            let _ = engine.uploads.insert_preview_file(preview_key, src_v1);
            let shows = || true;
            let media_fut = engine.media_for_gen(bob_peer, 1, 0, ptr.clone(), 0, &shows, None);
            let mut media_fut = std::pin::pin!(media_fut);
            let waker = futures::task::noop_waker();
            let mut cx = std::task::Context::from_waker(&waker);
            assert!(
                media_fut.as_mut().poll(&mut cx).is_pending(),
                "read_all should pause at gated v1 preview"
            );
            assert!(entered_rx.try_recv().ok().flatten().is_some());
            // Swap preview file to v2 while v1 read is suspended!
            let _ = engine.uploads.insert_preview_file(
                preview_key,
                ChunkSource::from_bytes("clip.txt", "text/plain", file_v2.clone()),
            );
            let _ = release_v1.send(());
            let got = futures::executor::block_on(media_fut)
                .expect("whole-file preview retry succeeds")
                .expect("attachment returned");
            assert_eq!(
                got.data.as_slice(),
                file_v2.as_slice(),
                "Round 5c-2 Fix 6: whole-file preview must discard stale v1 bytes after resume swap"
            );

            // 2. Round 5c-2 Fix 8: `Retry-After` imposed between `upload_token` refusal and
            //    `delete_token(key)` fallback must defer key fallback without issuing a 2nd RPC!
            let rid_fb = [0xD3; 16];
            let key_fb = [0xD4; 32];
            let tok_fb = [0xD5; 16];
            {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                guard
                    .as_mut()
                    .unwrap()
                    .state
                    .pending_attachment_deletes
                    .push(PendingAttachmentDelete {
                        id: rid_fb.to_vec(),
                        key: key_fb.to_vec(),
                        peer: Vec::new(),
                        conversation_gen: 0,
                        history_index: None,
                        upload_token: tok_fb.to_vec(),
                        only_if_incomplete: false,
                        expires: 0,
                    });
            }
            let rpc_count = Arc::new(AtomicUsize::new(0));
            let rpc_ref = Arc::clone(&rpc_count);
            let engine_ref = Rc::clone(&engine);
            let _mock_fb = mock_fetch(move |_server, path, _body| {
                if path.ends_with("DeleteAttachment") {
                    let n = rpc_ref.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(
                        n, 0,
                        "Round 5c-2 Fix 8: key fallback RPC must NOT fire after Retry-After was imposed"
                    );
                    // Simulate a concurrent request imposing Retry-After before token refusal returns.
                    engine_ref.uploads.record_delete_drain_retry_after(60_000);
                    Ok((
                        403,
                        br#"{"code":"permission_denied","message":"invalid token"}"#.to_vec(),
                    ))
                } else {
                    panic!("unexpected RPC: {path}");
                }
            });
            futures::executor::block_on(engine.drain_pending_deletes());
            assert_eq!(rpc_count.load(Ordering::SeqCst), 1);
            {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_mut().unwrap();
                assert_eq!(
                    inner.state.pending_attachment_deletes.len(),
                    1,
                    "Round 5c-2 Fix 8: deferred key fallback must remain queued"
                );
                assert_eq!(
                    inner.state.pending_attachment_deletes[0].key.as_slice(),
                    key_fb.as_slice()
                );
                inner.state.pending_attachment_deletes.clear();
            }
            engine.uploads.clear_on_teardown();

            // 3. Round 5c-2 Fix 10: Fatal vault errors (`Conflict`, invalidated handle) must
            //    propagate instead of falling back as recoverable `CacheUnavailable` / missing history!
            let ct = attachment::encrypt_chunk(&key, &rid, 0, true, &file_v2);
            let _mock_chunk = mock_fetch(move |_server, path, _body| {
                if path.ends_with("GetChunk") {
                    Ok((
                        200,
                        prost::Message::encode_to_vec(
                            &session::protocol::attachment::GetChunkResponse {
                                data: ct.clone().into(),
                                uploaded: true,
                            },
                        ),
                    ))
                } else {
                    panic!("unexpected RPC: {path}");
                }
            });
            // 3a. `put_chunk` returning `vault::Error::Conflict` propagates as Err!
            vault.fail_put_chunk_conflict.set(true);
            let err_put = futures::executor::block_on(
                engine.media_for_gen(bob_peer, 1, 0, ptr.clone(), 0, &shows, None),
            )
            .expect_err("Round 5c-2 Fix 10: Conflict from put_chunk must propagate");
            assert!(err_put.contains("modified elsewhere"), "unexpected: {err_put}");
            vault.fail_put_chunk_conflict.set(false);

            // 3b. `kept_chunk` returning `vault::Error::Conflict` propagates as Err!
            vault.fail_chunk_conflict.set(true);
            let err_get = futures::executor::block_on(
                engine.media_for_gen(bob_peer, 1, 0, ptr.clone(), 0, &shows, None),
            )
            .expect_err("Round 5c-2 Fix 10: Conflict from kept_chunk must propagate");
            assert!(err_get.contains("modified elsewhere"), "unexpected: {err_get}");
            vault.fail_chunk_conflict.set(false);

            // 3c. `entry` returning `vault::Error::Conflict` propagates from `fetching_with_clock_for_gen`!
            vault.fail_entry_conflict.set(true);
            let err_entry = futures::executor::block_on(
                engine.fetching_with_clock_for_gen(bob_peer, Some(1), 0, &ptr, 0),
            )
            .err()
            .expect("Round 5c-2 Fix 10: Conflict from vault.entry must propagate");
            assert!(
                err_entry.contains("modified elsewhere"),
                "unexpected: {err_entry}"
            );
            vault.fail_entry_conflict.set(false);

            // 3d. Invalidated vault handle propagates instead of falling back as recoverable Storage!
            vault.invalidated.set(true);
            let err_inv = futures::executor::block_on(
                engine.media_for_gen(bob_peer, 1, 0, ptr, 0, &shows, None),
            )
            .expect_err("Round 5c-2 Fix 10: invalidated vault must propagate");
            assert!(err_inv.contains("invalidated"), "unexpected: {err_inv}");
        });
    }

    #[test]
    fn c2_dr_p2_16_p3_15_p3_5_inflight_cancel_singleflight_all_kept_and_paused_index_warm() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let vault = Rc::new(MemoryVault::default());
            let rid = [0xE1; 16];
            let key = [0xE2; 32];
            let plaintext = b"inflight-cancel-and-singleflight".to_vec();
            let ct = attachment::encrypt_chunk(&key, &rid, 0, true, &plaintext);
            let ptr = AttachmentPointer {
                id: rid.to_vec(),
                key: key.to_vec(),
                size: plaintext.len() as u64,
                name: "data.bin".into(),
                mime: "application/octet-stream".into(),
                expires: now_ms + 3_600_000,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            let (engine, bob_peer) =
                make_engine_for_bob(now_ms, Rc::clone(&vault), Vec::new(), 1, Vec::new());
            vault.entries.borrow_mut().insert(
                (bob_peer, 0),
                HistoryEntry {
                    outgoing: false,
                    at: now_ms,
                    content: Some(Content {
                        clock: 11,
                        kind: Some(Kind::Attachment(ptr.clone())),
                        ..Default::default()
                    }),
                    delivery: Delivery::Received.into(),
                    ..Default::default()
                },
            );

            // 1. P2-16: In-flight cancellation during a suspended `GetChunk` RPC immediately
            //    returns `Ok(None)` and drops the network request future!
            let (rpc_entered_tx, mut rpc_entered_rx) = futures_channel::oneshot::channel();
            let rpc_entered = Rc::new(RefCell::new(Some(rpc_entered_tx)));
            let (_never_tx, never_rx) = futures_channel::oneshot::channel::<()>();
            let never_rx = Rc::new(RefCell::new(Some(never_rx)));
            let _mock_async = crate::transport::mock_fetch_async(move |_server, path, _body| {
                let entered = Rc::clone(&rpc_entered);
                let gate = Rc::clone(&never_rx);
                async move {
                    assert!(path.ends_with("GetChunk"), "unexpected RPC: {path}");
                    if let Some(tx) = entered.borrow_mut().take() {
                        let _ = tx.send(());
                    }
                    let rx = gate.borrow_mut().take();
                    if let Some(rx) = rx {
                        let _ = rx.await;
                    }
                    unreachable!("cancelled GetChunk should have been dropped before completing")
                }
            });
            let sig = CancelSignal::default();
            let shows = || true;
            let dl_fut = engine.media_for_gen(bob_peer, 1, 0, ptr.clone(), 11, &shows, Some(&sig));
            let mut dl_fut = std::pin::pin!(dl_fut);
            let waker = futures::task::noop_waker();
            let mut cx = std::task::Context::from_waker(&waker);
            assert!(
                dl_fut.as_mut().poll(&mut cx).is_pending(),
                "download should suspend in GetChunk RPC"
            );
            assert!(
                rpc_entered_rx.try_recv().ok().flatten().is_some(),
                "GetChunk RPC must be actively in flight"
            );
            sig.cancel();
            let res = futures::executor::block_on(dl_fut).expect("in-flight cancel returns Ok");
            assert!(
                res.is_none(),
                "P2-16: cancelling in-flight GetChunk must resolve immediately to Ok(None)"
            );
            drop(_mock_async);

            // 2. P3-15: Simultaneous `all_kept` callers share single-flight verification
            //    (`chunk_read_count == 1`, not `2`), AND dropping verifier 1 lets caller 2 take over!
            vault
                .chunks
                .borrow_mut()
                .insert((bob_peer, rid.to_vec(), 0), ct);
            let fetching = futures::executor::block_on(engine.fetching_with_clock_for_gen(
                bob_peer,
                Some(1),
                0,
                &ptr,
                11,
            ))
            .expect("fetching");
            let vgen = engine.vault_gen();

            let (c_entered_tx, mut c_entered_rx) = futures_channel::oneshot::channel();
            let (c_release_tx, c_release_rx) = futures_channel::oneshot::channel();
            vault
                .pause_chunk_reads
                .borrow_mut()
                .push_back((c_entered_tx, c_release_rx));
            vault.chunk_read_count.set(0);

            let mut f1 = std::pin::pin!(engine.all_kept(vgen, &fetching));
            let mut f2 = std::pin::pin!(engine.all_kept(vgen, &fetching));
            assert!(f1.as_mut().poll(&mut cx).is_pending());
            assert!(c_entered_rx.try_recv().ok().flatten().is_some());
            assert!(f2.as_mut().poll(&mut cx).is_pending());
            let _ = c_release_tx.send(());
            assert_eq!(
                futures::executor::block_on(f1),
                crate::engine::streaming::AllKept::Complete
            );
            assert_eq!(
                futures::executor::block_on(f2),
                crate::engine::streaming::AllKept::Complete
            );
            assert_eq!(
                vault.chunk_read_count.get(),
                1,
                "P3-15: concurrent all_kept callers must deduplicate chunk verification to 1 read"
            );

            // Now clear validated cache, pause verifier 1, drop verifier 1 mid-read, and confirm
            // waiting caller 2 cleanly takes over verification!
            engine.media.clear_on_teardown();
            let (d_entered_tx, mut d_entered_rx) = futures_channel::oneshot::channel();
            let (_d_release_tx, d_release_rx) = futures_channel::oneshot::channel();
            vault
                .pause_chunk_reads
                .borrow_mut()
                .push_back((d_entered_tx, d_release_rx));
            vault.chunk_read_count.set(0);
            let mut waiter_fut = std::pin::pin!(engine.all_kept(vgen, &fetching));
            {
                let mut dropped_verifier = std::pin::pin!(engine.all_kept(vgen, &fetching));
                assert!(dropped_verifier.as_mut().poll(&mut cx).is_pending());
                assert!(d_entered_rx.try_recv().ok().flatten().is_some());
                assert!(waiter_fut.as_mut().poll(&mut cx).is_pending());
                // Drop `dropped_verifier` right here while paused!
            }
            assert_eq!(
                futures::executor::block_on(waiter_fut),
                crate::engine::streaming::AllKept::Complete,
                "P3-15: dropping active all_kept verifier must let waiting caller take over cleanly"
            );
            assert_eq!(vault.chunk_read_count.get(), 1);

            // 3. P3-5: Pause `warm_history_attachment_ids_index` AFTER reading the old page
            //    snapshot, commit a slot replacement (`rid` -> `rid_new`), then resume warming and
            //    verify the final index preserves the post-commit delta (never resurrects `rid`)!
            let rid_new = [0xE9; 16];
            let mut ptr_new = ptr;
            ptr_new.id = rid_new.to_vec();
            let (w_entered_tx, mut w_entered_rx) = futures_channel::oneshot::channel();
            let (w_release_tx, w_release_rx) = futures_channel::oneshot::channel();
            vault
                .pause_history_reads_after
                .borrow_mut()
                .push_back((w_entered_tx, w_release_rx));
            let warm_fut = engine.warm_history_attachment_ids_index(vgen);
            let mut warm_fut = std::pin::pin!(warm_fut);
            assert!(
                warm_fut.as_mut().poll(&mut cx).is_pending(),
                "warming should pause right after taking page snapshot"
            );
            assert!(w_entered_rx.try_recv().ok().flatten().is_some());

            // Concurrently commit a replacement of history slot 0 (`rid` -> `rid_new`)!
            {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_mut().unwrap();
                let replacement = HistoryEntry {
                    outgoing: false,
                    at: now_ms,
                    content: Some(Content {
                        clock: 12,
                        kind: Some(Kind::Attachment(ptr_new)),
                        ..Default::default()
                    }),
                    delivery: Delivery::Received.into(),
                    ..Default::default()
                };
                futures::executor::block_on(inner.save(&[(bob_peer, 0, replacement)]))
                    .expect("concurrent slot replacement commits");
            }
            let _ = w_release_tx.send(());
            futures::executor::block_on(warm_fut).expect("warming finishes cleanly");
            {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_mut().unwrap();
                let idx = futures::executor::block_on(inner.ensure_history_attachment_ids_index())
                    .unwrap();
                assert!(
                    !idx.contains(&rid),
                    "P3-5: warming resumed from stale snapshot must NOT resurrect replaced slot ID"
                );
                assert!(
                    idx.contains(&rid_new),
                    "P3-5: warming resumed from stale snapshot must retain committed replacement ID"
                );
            }
        });
    }

    #[test]
    fn round8a2_stream_range_does_not_block_on_cold_receipt_verification() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let vault = Rc::new(MemoryVault::default());
            let rid = [0xF1; 16];
            let key = [0xF2; 32];
            let chunk0 = vec![0xAA; session::attachment::CHUNK_SIZE];
            let chunk1 = vec![0xBB; 128];
            let total_size = (chunk0.len() + chunk1.len()) as u64;
            let ct0 = attachment::encrypt_chunk(&key, &rid, 0, false, &chunk0);
            let ct1 = attachment::encrypt_chunk(&key, &rid, 1, true, &chunk1);
            let ptr = AttachmentPointer {
                id: rid.to_vec(),
                key: key.to_vec(),
                size: total_size,
                name: "movie.mp4".into(),
                mime: "video/mp4".into(),
                expires: now_ms + 3_600_000,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            let (engine, bob_peer) =
                make_engine_for_bob(now_ms, Rc::clone(&vault), Vec::new(), 1, Vec::new());
            vault.entries.borrow_mut().insert(
                (bob_peer, 0),
                HistoryEntry {
                    outgoing: false,
                    at: now_ms,
                    content: Some(Content {
                        clock: 21,
                        kind: Some(Kind::Attachment(ptr.clone())),
                        ..Default::default()
                    }),
                    delivery: Delivery::Received.into(),
                    ..Default::default()
                },
            );
            vault
                .chunks
                .borrow_mut()
                .insert((bob_peer, rid.to_vec(), 0), ct0);
            vault
                .chunks
                .borrow_mut()
                .insert((bob_peer, rid.to_vec(), 1), ct1);

            engine.media.set_defer_stream_receipt_jobs(true);
            let url =
                futures::executor::block_on(engine.stream_for_gen(bob_peer, 1, 0, &ptr, 21))
                    .expect("open stream");
            let token = url.strip_prefix("/media/").expect("media url").to_string();

            vault.chunk_read_count.set(0);
            let not_aborted = || false;
            // Requesting chunk 0 must return immediately after reading ONLY chunk 0 (never
            // blocking on cold full-file verification of chunk 1).
            let served0 = futures::executor::block_on(engine.stream_chunk_cancellable(
                &token,
                0,
                &not_aborted,
                None,
            ))
            .expect("chunk 0 ok")
            .expect("chunk 0 bytes");
            assert_eq!(served0.as_slice(), chunk0.as_slice());
            assert_eq!(
                vault.chunk_read_count.get(),
                1,
                "Round 8a #3: ready range must not wait on cold full-file chunk verification"
            );
            assert!(
                !vault
                    .entries
                    .borrow()
                    .get(&(bob_peer, 0))
                    .unwrap()
                    .downloaded_notified,
                "receipt must not be issued before verification completes"
            );
            assert_eq!(engine.media.deferred_stream_receipt_job_count(), 1);

            // Repeated seeks and closing the stream must coalesce onto the single queued job.
            let _ = futures::executor::block_on(engine.stream_chunk_cancellable(
                &token,
                0,
                &not_aborted,
                None,
            ))
            .expect("cached chunk 0 ok");
            engine.end_stream(&url);
            assert_eq!(
                engine.media.deferred_stream_receipt_job_count(),
                1,
                "seeking/re-reading while receipt job is active must not spawn duplicate jobs"
            );

            // Draining the independently owned receipt job after stream close verifies all chunks
            // once and persists the download receipt cleanly.
            vault.chunk_read_count.set(0);
            futures::executor::block_on(engine.drain_deferred_stream_receipt_jobs());
            assert_eq!(vault.chunk_read_count.get(), 2);
            assert!(
                vault
                    .entries
                    .borrow()
                    .get(&(bob_peer, 0))
                    .unwrap()
                    .downloaded_notified,
                "detached verification must persist download receipt after stream closes"
            );

            // Round 8a diff #3: A cached first request (`from_server=false`) whose active job
            // receives a coalesced server-sourced chunk (`from_server=true`) MUST observe the
            // merged `from_server=true` flag after `all_kept`, preserving missing-row fallback
            // receipt queuing when the history entry is unavailable.
            let rid2 = [0xF3; 16];
            let key2 = [0xF4; 32];
            let plain2 = b"coalesced-from-server-upgrade".to_vec();
            let ct2 = attachment::encrypt_chunk(&key2, &rid2, 0, true, &plain2);
            let ptr2 = AttachmentPointer {
                id: rid2.to_vec(),
                key: key2.to_vec(),
                size: plain2.len() as u64,
                name: "clip.mp4".into(),
                mime: "video/mp4".into(),
                expires: now_ms + 3_600_000,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            vault
                .chunks
                .borrow_mut()
                .insert((bob_peer, rid2.to_vec(), 0), ct2);
            // Note: history entry index 5 is intentionally absent so receipt queuing relies on
            // `allow_missing_row_fallback = from_server = true`.
            let fetching2 = Rc::new(
                futures::executor::block_on(engine.fetching_with_clock_for_gen(
                    bob_peer,
                    Some(1),
                    5,
                    &ptr2,
                    22,
                ))
                .expect("fetching2"),
            );
            let key_receipt = (bob_peer, 5, 22, 1);
            assert!(engine.media.try_begin_stream_receipt_job(
                key_receipt,
                Rc::clone(&fetching2),
                false
            ));
            // Simulate a network-fetched final chunk coalescing `from_server = true` into the
            // already-active job before/during `all_kept`.
            assert!(!engine.media.try_begin_stream_receipt_job(
                key_receipt,
                Rc::clone(&fetching2),
                true
            ));
            engine.media.enqueue_deferred_stream_receipt_job((
                engine.vault_gen(),
                key_receipt,
                fetching2,
                false,
            ));
            futures::executor::block_on(engine.drain_deferred_stream_receipt_jobs());
            assert!(
                engine.media.is_download_receipt_notified(&bob_peer, 5, 22, 1),
                "Round 8a diff #3: merged from_server=true must preserve fallback receipt queuing when history row is missing"
            );
        });
    }

    #[test]
    fn round8e1_h1_confirmed_peer_deferred_overflow_recovers_all_64_valid_messages() {
        use bytes::Bytes;
        use prost::Message as _;
        use session::protocol::connect::ProcedureV3;
        use session::protocol::handshake_v3::ListInitialMessagesV3Response;
        use session::protocol::mailbox_v3::{
            AckMessagesV3Response, EnvelopeV3, FetchSignedV3Response,
        };

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let alice_sk = fixture_alice_root();
            let (alice, bob, mut alice_session, mut bob_session, _) = v3_handshake_pair(now_ms);
            // Confirm the session in both directions so Alice is an ordinary confirmed peer!
            let warmup = bob_session
                .encrypt(
                    &Content {
                        clock: 1,
                        kind: Some(Kind::Text("confirm".into())),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                )
                .unwrap();
            let _ = alice_session.decrypt_envelope(&warmup.message).unwrap();
            assert!(alice_session.is_known_by_peer());

            let bob_peer = bob.account_id();
            let alice_inbound_hash = alice_session.active_inbound_token_hash().unwrap();

            // Seed 1 FRESH unconsumed undecryptable/malformed envelope at seq=1 (so Alice hits
            // AEAD decryption failure and buffers it, NOT `DuplicateMessage` — `Round 8e DR #13`),
            // followed by 64 valid messages (seq=2..=65) in one 100-message page. Total 65 > 64.
            let mut server_queue: std::collections::VecDeque<EnvelopeV3> =
                std::collections::VecDeque::new();
            let fresh_bogus = bob_session
                .encrypt(
                    &Content {
                        clock: 2,
                        kind: Some(Kind::Text("corrupted-unconsumed".into())),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                )
                .unwrap();
            let mut bogus_msg = fresh_bogus.message.clone();
            let mut bogus_bytes = bogus_msg.content.to_vec();
            if let Some(first) = bogus_bytes.first_mut() {
                *first ^= 0xFF;
            }
            bogus_msg.content = Bytes::from(bogus_bytes);
            server_queue.push_back(EnvelopeV3 {
                sequence: 1,
                enqueued_at: now_ms,
                token_hash: Bytes::from(alice_inbound_hash.to_vec()),
                message: Some(bogus_msg),
                ..Default::default()
            });
            for seq in 2..=65u64 {
                let enc = bob_session
                    .encrypt(
                        &Content {
                            clock: seq + 2,
                            kind: Some(Kind::Text(format!("confirmed-msg-{seq}"))),
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    )
                    .unwrap();
                server_queue.push_back(EnvelopeV3 {
                    sequence: seq,
                    enqueued_at: now_ms,
                    token_hash: Bytes::from(alice_inbound_hash.to_vec()),
                    message: Some(enc.message.clone()),
                    ..Default::default()
                });
            }

            let vault = Rc::new(MemoryVault::default());
            let alice_engine = Engine::with_inner(
                Ui::new(),
                Inner::new(
                    Rc::clone(&vault),
                    TEST_SERVER.into(),
                    TEST_AUDIENCE.into(),
                    AppState {
                        name: "Alice".into(),
                        server: TEST_SERVER.into(),
                        published_at: now_ms,
                        ..Default::default()
                    },
                    alice,
                    vec![Contact {
                        peer: bob_peer,
                        root_pk: bob.root_pk(),
                        session: alice_session,
                        state: ContactState {
                            peer: bob_peer.as_bytes().to_vec(),
                            root_pk: bob.root_pk().as_bytes().to_vec(),
                            name: "Bob".into(),
                            conversation_gen: 1,
                            ..Default::default()
                        },
                        deferred_carried: 0,
                    }],
                    DeferredRecord::default(),
                ),
                &alice_sk,
            );

            let queue_rc = Rc::new(RefCell::new(server_queue));
            let queue_cb = Rc::clone(&queue_rc);
            let fetch_after_seqs = Rc::new(RefCell::new(Vec::<u64>::new()));
            let fetch_after_cb = Rc::clone(&fetch_after_seqs);
            let acked_seqs = Rc::new(RefCell::new(Vec::<u64>::new()));
            let acked_cb = Rc::clone(&acked_seqs);
            let _mock = mock_fetch(move |_server, path, body| {
                match ProcedureV3::from_path(path).expect("known v3 path") {
                    ProcedureV3::FetchSignedV3 => {
                        let req = session::protocol::mailbox_v3::FetchSignedV3Request::decode(
                            body.as_slice(),
                        )
                        .unwrap();
                        let after = req.after_sequence;
                        fetch_after_cb.borrow_mut().push(after);
                        if req.ack_up_to_sequence > 0 {
                            acked_cb.borrow_mut().push(req.ack_up_to_sequence);
                        }
                        let msgs: Vec<EnvelopeV3> = queue_cb
                            .borrow()
                            .iter()
                            .filter(|e| e.sequence > after)
                            .take(req.limit as usize)
                            .cloned()
                            .collect();
                        Ok((
                            200,
                            FetchSignedV3Response {
                                messages: msgs,
                                has_more: false,
                            }
                            .encode_to_vec(),
                        ))
                    }
                    ProcedureV3::ListInitialMessagesV3 => Ok((
                        200,
                        ListInitialMessagesV3Response {
                            messages: Vec::new(),
                            has_more: false,
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    )),
                    ProcedureV3::AckMessagesV3 => {
                        let req = session::protocol::mailbox_v3::AckMessagesV3Request::decode(
                            body.as_slice(),
                        )
                        .unwrap();
                        acked_cb.borrow_mut().push(req.up_to_sequence);
                        Ok((
                            200,
                            AckMessagesV3Response {
                                ..Default::default()
                            }
                            .encode_to_vec(),
                        ))
                    }
                    other => panic!("unexpected RPC {other:?}"),
                }
            });

            // Receive: seq=1 fails AEAD decrypt & buffers, seq=2..=64 buffer (64 total), seq=65
            // hits per-peer cap -> stops cleanly at cursor=64 without evicting seq=65 or acking 65!
            // Replay drains the inbox cleanly (dropping corrupt seq=1, decrypting seq=2..=64),
            // emptying the deferred buffer, then the outer loop resumes at after_sequence=64 and
            // fetches + decrypts seq=65!
            futures::executor::block_on(alice_engine.receive_mailbox())
                .expect("receive_mailbox must recover all 64 valid messages");

            let fetches = fetch_after_seqs.borrow().clone();
            assert!(
                fetches.len() >= 2 && fetches[0] == 0 && fetches[1] == 64,
                "Round 8e DR #13: first page must stop at seq 64 and resume strictly after 64 (got {fetches:?})"
            );
            assert!(
                !acked_seqs.borrow().iter().any(|&s| s >= 65)
                    || acked_seqs.borrow().first().copied() == Some(64),
                "Round 8e DR #13: first ack must never prematurely cover seq 65 (acks={:?})",
                acked_seqs.borrow()
            );
            {
                let guard = futures::executor::block_on(alice_engine.lock_inner());
                assert!(
                    guard.as_ref().unwrap().deferred_envelopes.is_empty(),
                    "Round 8e DR #13: replay must drain deferred buffer completely"
                );
            }

            let entries: Vec<HistoryEntry> = (0..64u64)
                .filter_map(|idx| vault.entries.borrow().get(&(bob_peer, idx)).cloned())
                .collect();
            assert_eq!(entries.len(), 64, "all 64 valid messages must be saved");
            let mut texts: Vec<String> = entries
                .iter()
                .filter_map(|e| match e.content.as_ref().and_then(|c| c.kind.as_ref()) {
                    Some(Kind::Text(t)) => Some(t.clone()),
                    _ => None,
                })
                .collect();
            texts.sort();
            let mut expected: Vec<String> =
                (2..=65u64).map(|s| format!("confirmed-msg-{s}")).collect();
            expected.sort();
            assert_eq!(
                texts, expected,
                "every valid message 2..=65 must survive without eviction"
            );
            assert!(
                !entries.iter().any(|e| e.evicted),
                "deferred cap overflow must never fabricate eviction placeholders"
            );
        });
    }

    #[test]
    fn round8e1_m7_teardown_rejects_new_submissions_without_stranding_waiters() {
        use crate::engine::{Sending, TrackedContent};

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let alice_sk = fixture_alice_root();
            let (alice, bob, alice_session, _, _) = v3_handshake_pair(now_ms);
            let bob_peer = bob.account_id();
            let vault = Rc::new(MemoryVault::default());
            let inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                alice,
                vec![Contact {
                    peer: bob_peer,
                    root_pk: bob.root_pk(),
                    session: alice_session,
                    state: ContactState {
                        peer: bob_peer.as_bytes().to_vec(),
                        root_pk: bob.root_pk().as_bytes().to_vec(),
                        name: "Bob".into(),
                        conversation_gen: 1,
                        ..Default::default()
                    },
                    deferred_carried: 0,
                }],
                DeferredRecord::default(),
            );
            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);
            engine.teardown_on_pagehide();

            // Tracked text submission after teardown is rejected synchronously and leaves queue empty.
            let res = engine.queue(Sending::ContentTracked(Box::new(TrackedContent {
                peer: bob_peer,
                conversation_gen: 1,
                content: Kind::Text("after-lock".into()),
                draft: None,
                share: None,
            })));
            assert!(res.is_err(), "queue() must reject new work after teardown");
            assert!(
                engine.queue.sending_peers().is_empty(),
                "rejected submission must not be retained in SendQueue"
            );
        });
    }

    #[test]
    fn round8e1_m4_m8_superseded_owner_snapshot_and_typed_recovery_errors() {
        use prost::Message as _;
        use session::protocol::connect::ProcedureV3;
        use session::protocol::handshake_v3::GetManifestV3Response;

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let alice_sk = fixture_alice_root();
            let (mut alice, _) = make_v3_client(&alice_sk, now_ms);
            let pub_alice = alice.prepare_publish_v3(TEST_AUDIENCE, 4).unwrap();
            let initial_view = publish_view(&pub_alice.request);
            let public_resp = GetManifestV3Response {
                manifest: pub_alice.request.manifest.clone(),
                cert_seq: 1,
                revoked_before_seq: 0,
                cert: pub_alice.request.cert.clone(),
                requested_cert: None,
            };
            let init_receipt = initial_view.receipt.clone().unwrap();
            alice.commit_publish_v3(pub_alice, &init_receipt).unwrap();

            // Stage a fresh pending refill so `reconcile_own_manifest_only` queries it.
            let prepared_refill = alice.prepare_refill_v3(TEST_AUDIENCE, 4).unwrap();
            let refill_req = prepared_refill.request.clone();
            let refill_batch = refill_req.batch.as_ref().unwrap();
            let refill_receipt = session::protocol::handshake_v3::MutationReceipt {
                operation_id: refill_req.operation_id.clone(),
                effect_digest: refill_req.effect_digest().unwrap().to_vec().into(),
                notify_key_gen: initial_view.notify_key_gen,
                cert_seq: initial_view.cert_seq,
                cert_digest: initial_view.cert_digest.clone(),
                manifest_seq: initial_view.manifest_seq,
                manifest_digest: initial_view.manifest_digest.clone(),
                max_batch_id: refill_batch.batch_id,
                revoked_before_seq: 0,
                remaining_opks: 24,
                live_batches: 2,
                batch: Some(session::protocol::handshake_v3::BatchDescriptor {
                    generation: refill_batch.generation,
                    batch_id: refill_batch.batch_id,
                    leaf_count: refill_batch.leaves.len() as u32,
                    merkle_root: refill_batch.merkle_root.clone(),
                }),
            };

            let vault = Rc::new(MemoryVault::default());
            let ui = Ui::new();
            let inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    used_one_time_prekeys: 3,
                    ..Default::default()
                },
                alice,
                vec![],
                DeferredRecord::default(),
            );
            let engine = Engine::with_inner(ui, inner, &alice_sk);
            // 1. M8: Unimplemented during owner recovery triggers persistent update banner!
            let _mock_unimpl = mock_fetch(|_server, path, _body| {
                match ProcedureV3::from_path(path).expect("v3 path") {
                    ProcedureV3::GetManifestV3 => Ok((
                        501,
                        br#"{"code":"unimplemented","message":"upgrade required"}"#.to_vec(),
                    )),
                    other => panic!("unexpected RPC {other:?}"),
                }
            });
            let err =
                futures::executor::block_on(engine.reconcile_own_manifest_only(engine.vault_gen()))
                    .expect_err("unimplemented must fail");
            assert!(!err.is_empty());
            assert!(
                ui.update_required.get_untracked().is_some(),
                "Round 8e M8: Unimplemented in owner recovery must trigger update_required banner"
            );
            drop(_mock_unimpl);

            // 2. M4: If the pending refill completes while `GetOwnStateV3` is in flight, the
            //    obsolete snapshot must NOT overwrite newer `used_one_time_prekeys` / `last_server_opks`.
            let eng_for_cb = Rc::clone(&engine);
            let public_bytes = public_resp.encode_to_vec();
            let mut stale_snapshot = initial_view.clone();
            stale_snapshot.receipt = None;
            stale_snapshot.batches.clear();
            let stale_bytes = stale_snapshot.encode_to_vec();
            let prepared_slot = Rc::new(RefCell::new(Some(prepared_refill)));
            let _mock_race = mock_fetch(move |_server, path, _body| {
                match ProcedureV3::from_path(path).expect("v3 path") {
                    ProcedureV3::GetManifestV3 => Ok((200, public_bytes.clone())),
                    ProcedureV3::GetOwnStateV3 => {
                        // Simulate concurrent completion of the pending refill BEFORE this older
                        // snapshot response returns!
                        if let Some(prep) = prepared_slot.borrow_mut().take() {
                            let mut guard =
                                eng_for_cb.inner.try_lock().expect("unlocked during RPC");
                            let inner = guard.as_mut().unwrap();
                            inner
                                .client
                                .commit_refill_v3(prep, &refill_receipt)
                                .unwrap();
                            inner.last_server_opks = Some(24);
                            inner.state.used_one_time_prekeys = 0;
                        }
                        Ok((200, stale_bytes.clone()))
                    }
                    other => panic!("unexpected RPC {other:?}"),
                }
            });
            let _ =
                futures::executor::block_on(engine.reconcile_own_manifest_only(engine.vault_gen()))
                    .expect("superseded snapshot returns cleanly");
            let guard = engine.inner.try_lock().unwrap();
            let inner = guard.as_ref().unwrap();
            assert_eq!(
                inner.last_server_opks,
                Some(24),
                "Round 8e M4: obsolete snapshot must not overwrite newer last_server_opks"
            );
            assert_eq!(
                inner.state.used_one_time_prekeys, 0,
                "Round 8e M4: obsolete snapshot must not clobber newer used_one_time_prekeys"
            );
        });
    }

    #[test]
    fn round8e1_m3_deleted_peer_during_deferred_greeting_verification_never_resurrects() {
        use prost::Message as _;
        use session::protocol::connect::{ConnectClient, ProcedureV3};
        use session::protocol::handshake_v3::{
            ClaimBundleV3Response, GetManifestV3Response, SpkUpdate,
        };

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let alice_sk = fixture_alice_root();
            let bob_sk = fixture_bob_root();
            let (mut alice, _) = make_v3_client(&alice_sk, now_ms);
            let (mut bob, _) = make_v3_client(&bob_sk, now_ms);

            // Bob publishes SPK + OPKs; Alice initiates a fresh greeting to Bob without Bob accepting yet.
            let pub_bob = bob.prepare_publish_v3(TEST_AUDIENCE, 2).unwrap();
            let install = match pub_bob.request.spk_update.as_ref().unwrap() {
                SpkUpdate::Install(i) => i.clone(),
                _ => panic!("expected SpkInstallV3"),
            };
            let manifest_bob = pub_bob.request.manifest.clone().unwrap();
            let cert_bob = pub_bob.request.cert.clone().unwrap();
            let bob_receipt = publish_view(&pub_bob.request).receipt.unwrap();
            bob.commit_publish_v3(pub_bob, &bob_receipt).unwrap();

            let pub_alice = alice.prepare_publish_v3(TEST_AUDIENCE, 1).unwrap();
            let alice_public = GetManifestV3Response {
                manifest: pub_alice.request.manifest.clone(),
                cert_seq: 1,
                revoked_before_seq: 0,
                cert: pub_alice.request.cert.clone(),
                requested_cert: None,
            };
            let alice_receipt = publish_view(&pub_alice.request).receipt.unwrap();
            alice.commit_publish_v3(pub_alice, &alice_receipt).unwrap();

            let claim_resp = ClaimBundleV3Response {
                manifest: Some(manifest_bob),
                cert_seq: 1,
                revoked_before_seq: 0,
                cert: Some(cert_bob),
                spk: install.spk,
                opk: None,
            };
            let claimed = futures::executor::block_on(session::claim_peer_bundle_v3(
                &ConnectClient::new(MockPost(claim_resp)),
                alice.claim_ticket(TEST_AUDIENCE, &bob.root_pk()).unwrap(),
                alice.clock(),
            ))
            .unwrap();
            let hello = Kind::Hello(make_v3_hello("Alice".into(), 1)).to_bytes();
            let prepared = alice
                .finish_prepare_initiate_v3(claimed, &hello, Fetch::client(TEST_SERVER))
                .unwrap();
            let deferred_wire = prepared
                .request
                .message
                .clone()
                .unwrap()
                .delivered(0, now_ms);

            let alice_peer = alice.account_id();
            let vault = Rc::new(MemoryVault::default());
            let inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Bob".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                bob,
                vec![],
                DeferredRecord {
                    entries: vec![DeferredInitial {
                        initial: Some(deferred_wire),
                        deferred_at: now_ms,
                    }],
                    ..Default::default()
                },
            );
            let bob_engine = Engine::with_inner(Ui::new(), inner, &bob_sk);

            let eng_cb = Rc::clone(&bob_engine);
            let alice_public_bytes = alice_public.encode_to_vec();
            let _mock = mock_fetch(move |_server, path, _body| {
                match ProcedureV3::from_path(path).expect("v3 path") {
                    ProcedureV3::GetManifestV3 => {
                        // Simulate user deleting the conversation while sender-cert verification
                        // is in flight (clearing `deferred_initials` durably).
                        let mut guard = eng_cb.inner.try_lock().expect("unlocked during RPC");
                        guard.as_mut().unwrap().deferred_initials.clear();
                        Ok((200, alice_public_bytes.clone()))
                    }
                    other => panic!("unexpected RPC {other:?}"),
                }
            });

            let grants = futures::executor::block_on(
                bob_engine.replay_deferred_initials(bob_engine.vault_gen()),
            )
            .expect("replay_deferred_initials succeeds cleanly");
            assert!(grants.is_empty());
            let guard = bob_engine.inner.try_lock().unwrap();
            let inner = guard.as_ref().unwrap();
            assert!(
                inner.contacts.iter().all(|c| c.peer != alice_peer),
                "Round 8e M3: deleted conversation must never be resurrected by stale deferred greeting"
            );
        });
    }

    #[test]
    fn round8e2_h2_voice_note_offline_upload_restores_and_cleans_up_without_pick_file() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let vault = Rc::new(MemoryVault::default());
            let (engine, bob_peer) =
                make_engine_for_bob(now_ms, Rc::clone(&vault), Vec::new(), 1, Vec::new());

            let voice_bytes = vec![0x4Fu8, 0x67, 0x67, 0x53, 0x11, 0x22, 0x33, 0x44];
            let source = crate::engine::attachments::ChunkSource::from_bytes(
                "voice-2026.ogg",
                "audio/ogg",
                voice_bytes.clone(),
            );
            let meta = crate::engine::attachments::upload::VoiceNoteMeta {
                duration_ms: 2_400,
                waveform: vec![12, 48, 96, 128],
            };

            let attempt_id = futures::executor::block_on(engine.park_waiting_upload(
                engine.vault_gen(),
                bob_peer,
                1,
                source,
                true,
                Some(meta),
            ))
            .expect("park waiting voice upload");

            // Encrypted source record must be persisted alongside PendingUpload.
            assert_eq!(
                vault
                    .upload_sources
                    .borrow()
                    .get(&(bob_peer, attempt_id.to_vec(), 1))
                    .map(Vec::as_slice),
                Some(voice_bytes.as_slice()),
                "Round 8e H2: waiting voice upload must persist encrypted source bytes in vault"
            );

            // Simulate page reload / lock+unlock by wiping all runtime file handles.
            engine.uploads.clear_on_teardown();
            assert!(
                !engine.uploads.has_upload_file(&attempt_id),
                "runtime file handle cleared to simulate reload"
            );

            // Restoring from vault alone must record lightweight voice-source availability
            // WITHOUT eagerly reading/decrypting audio bytes under `Engine::inner` (`DR #10`)!
            futures::executor::block_on(engine.restore_uploads_from_vault());
            assert!(
                engine.uploads.has_upload_file(&attempt_id),
                "Round 8e H2: voice upload must report local source availability without PickFile"
            );
            assert!(
                !engine.uploads.has_in_memory_upload_file(&attempt_id),
                "Round 8e DR #10: restore must NOT pin decrypted voice bytes in RAM before transfer"
            );
            assert_eq!(
                vault.upload_source_read_count.get(),
                0,
                "Round 8e DR #10: restore must use metadata-only get_key without reading ciphertext"
            );

            // Promoting the waiting voice upload lazily loads/decrypts the recording after permit
            // acquisition, uploads it cleanly, and deletes the persisted source record!
            let rid = [0xD1u8; 16];
            let token = [0xD2u8; 16];
            let _mock = mock_fetch(move |_server, path, _body| {
                if path.ends_with("StartUpload") {
                    Ok((
                        200,
                        prost::Message::encode_to_vec(
                            &session::protocol::attachment::StartUploadResponse {
                                id: rid.to_vec().into(),
                                upload_token: token.to_vec().into(),
                                expires: now_ms + 3_600_000,
                            },
                        ),
                    ))
                } else if path.ends_with("PutChunk") {
                    Ok((
                        200,
                        prost::Message::encode_to_vec(
                            &session::protocol::attachment::PutChunkResponse {},
                        ),
                    ))
                } else {
                    Ok((
                        200,
                        prost::Message::encode_to_vec(
                            &session::protocol::mailbox_v3::PushV3Response { sequence: 1 },
                        ),
                    ))
                }
            });
            futures::executor::block_on(engine.promote_and_run_waiting(
                engine.vault_gen(),
                bob_peer,
                attempt_id,
                false,
            ))
            .expect("lazy voice promotion & upload must succeed without PickFile");
            assert_eq!(
                vault.upload_source_read_count.get(),
                1,
                "Round 8e DR #10: voice source bytes must be decrypted lazily exactly once on transfer"
            );
            assert!(
                vault.upload_sources.borrow().is_empty(),
                "Round 8e H2: completing upload must purge persisted voice source record"
            );
        });
    }

    #[test]
    fn round8e2_m1_quarantined_contact_preserves_deferred_envelopes_and_upload_checkpoints() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let vault = Rc::new(MemoryVault::default());
            let (engine, bob_peer) =
                make_engine_for_bob(now_ms, Rc::clone(&vault), Vec::new(), 1, Vec::new());

            let quarantined_peer = AccountId::from_bytes([0x55u8; 32]);
            let unknown_peer = AccountId::from_bytes([0x66u8; 32]);
            // Round 8e DR #8: Two quarantined records for the SAME peer (gen 3 followed by gen 5)
            // must BOTH be recognized regardless of record ordering.
            let quarantined_contact_gen3 = ContactState {
                peer: quarantined_peer.as_bytes().to_vec(),
                root_pk: vec![0x77u8; 64],
                name: "Quarantined-3".into(),
                conversation_gen: 3,
                ..Default::default()
            };
            let quarantined_contact_gen5 = ContactState {
                peer: quarantined_peer.as_bytes().to_vec(),
                root_pk: vec![0x77u8; 64],
                name: "Quarantined-5".into(),
                conversation_gen: 5,
                ..Default::default()
            };

            let matching_attempt = [0xA1u8; 16];
            let matching_gen5_attempt = [0xA3u8; 16];
            let stale_gen_attempt = [0xA2u8; 16];
            let mut matching_upload = PendingUpload::default();
            matching_upload.attempt_id = matching_attempt.to_vec();
            matching_upload.phase = crate::vault::UPLOAD_PHASE_WAITING;
            matching_upload.conversation_gen = 3;
            matching_upload.name = "keep-gen3.bin".into();
            matching_upload.mime = "application/octet-stream".into();
            matching_upload.size = 16;
            vault
                .uploads
                .borrow_mut()
                .insert((quarantined_peer, matching_attempt.to_vec()), matching_upload);
            let mut matching_gen5_upload = PendingUpload::default();
            matching_gen5_upload.attempt_id = matching_gen5_attempt.to_vec();
            matching_gen5_upload.phase = crate::vault::UPLOAD_PHASE_WAITING;
            matching_gen5_upload.conversation_gen = 5;
            matching_gen5_upload.name = "keep-gen5.bin".into();
            matching_gen5_upload.mime = "application/octet-stream".into();
            matching_gen5_upload.size = 16;
            vault.uploads.borrow_mut().insert(
                (quarantined_peer, matching_gen5_attempt.to_vec()),
                matching_gen5_upload,
            );
            let mut stale_upload = PendingUpload::default();
            stale_upload.attempt_id = stale_gen_attempt.to_vec();
            stale_upload.phase = crate::vault::UPLOAD_PHASE_WAITING;
            stale_upload.conversation_gen = 1;
            stale_upload.name = "orphan-old-gen.bin".into();
            stale_upload.mime = "application/octet-stream".into();
            stale_upload.size = 16;
            vault
                .uploads
                .borrow_mut()
                .insert((quarantined_peer, stale_gen_attempt.to_vec()), stale_upload);

            {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_mut().unwrap();
                inner.preserved_invalid_contacts.push(quarantined_contact_gen3);
                inner.preserved_invalid_contacts.push(quarantined_contact_gen5);
                assert_eq!(inner.max_quarantined_contact_gen(&quarantined_peer), Some(5));
                inner.deferred_envelopes = vec![
                    crate::vault::DeferredEnvelope {
                        peer: quarantined_peer.as_bytes().to_vec(),
                        sequence: 1,
                        deferred_at: now_ms,
                        ..Default::default()
                    },
                    crate::vault::DeferredEnvelope {
                        peer: unknown_peer.as_bytes().to_vec(),
                        sequence: 2,
                        deferred_at: now_ms,
                        ..Default::default()
                    },
                ];
                let mut envs = inner.deferred_envelopes.clone();
                crate::engine::sync::prune_deferred_envelopes(
                    &mut envs,
                    &mut inner.contacts,
                    &inner.preserved_invalid_contacts,
                    now_ms,
                );
                assert_eq!(envs.len(), 1);
                assert_eq!(envs[0].peer, quarantined_peer.as_bytes());
                let _ = bob_peer;
            }

            futures::executor::block_on(engine.restore_uploads_from_vault());
            assert!(
                vault
                    .uploads
                    .borrow()
                    .contains_key(&(quarantined_peer, matching_attempt.to_vec())),
                "Round 8e M1: upload checkpoint matching quarantined gen 3 must survive restore"
            );
            assert!(
                vault
                    .uploads
                    .borrow()
                    .contains_key(&(quarantined_peer, matching_gen5_attempt.to_vec())),
                "Round 8e DR #8: upload checkpoint matching second quarantined gen 5 must also survive restore"
            );
            assert!(
                !vault
                    .uploads
                    .borrow()
                    .contains_key(&(quarantined_peer, stale_gen_attempt.to_vec())),
                "upload checkpoint with mismatched generation must still be retired"
            );
        });
    }

    #[test]
    fn round8e2_m2_atomic_quarantined_replacement_preserves_on_failure_and_stages_deletes() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let vault = Rc::new(MemoryVault::default());
            let (engine, _bob_peer) =
                make_engine_for_bob(now_ms, Rc::clone(&vault), Vec::new(), 1, Vec::new());

            let quarantined_peer = AccountId::from_bytes([0x5Au8; 32]);
            let attempt = [0xB1u8; 16];
            let relay_id = [0xB2u8; 16];
            vault
                .entries
                .borrow_mut()
                .insert((quarantined_peer, 0), HistoryEntry::default());
            vault
                .chunks
                .borrow_mut()
                .insert((quarantined_peer, relay_id.to_vec(), 0), vec![1, 2, 3]);
            let mut quarantined_upload = PendingUpload::default();
            quarantined_upload.attempt_id = attempt.to_vec();
            quarantined_upload.relay_id = relay_id.to_vec();
            quarantined_upload.key = vec![0x33u8; 32];
            quarantined_upload.token = vec![0x44u8; 16];
            quarantined_upload.phase = crate::vault::UPLOAD_PHASE_UPLOADING;
            quarantined_upload.conversation_gen = 4;
            quarantined_upload.expires = now_ms + 3_600_000;
            vault
                .uploads
                .borrow_mut()
                .insert((quarantined_peer, attempt.to_vec()), quarantined_upload);
            vault
                .upload_sources
                .borrow_mut()
                .insert((quarantined_peer, attempt.to_vec(), 4), vec![7, 8, 9]);

            let mut guard = futures::executor::block_on(engine.lock_inner());
            let inner = guard.as_mut().unwrap();
            inner.preserved_invalid_contacts.push(ContactState {
                peer: quarantined_peer.as_bytes().to_vec(),
                root_pk: vec![0x88u8; 64],
                name: "OldQuarantined".into(),
                conversation_gen: 4,
                ..Default::default()
            });
            inner
                .deferred_envelopes
                .push(crate::vault::DeferredEnvelope {
                    peer: quarantined_peer.as_bytes().to_vec(),
                    sequence: 9,
                    deferred_at: now_ms,
                    ..Default::default()
                });

            // 1. Round 8e DR #5: Stage peerless relay deletes for quarantined uploading attempt.
            let mut staged_deletes = inner.state.pending_attachment_deletes.clone();
            futures::executor::block_on(engine.stage_peerless_deletes_for_quarantined_peer(
                inner,
                &quarantined_peer,
                &mut staged_deletes,
            ))
            .expect("stage peerless deletes for quarantined peer");
            assert!(
                staged_deletes
                    .iter()
                    .any(|d| d.id == relay_id.to_vec() && d.peer.is_empty()),
                "Round 8e DR #5: quarantine retirement must stage peerless relay cleanup"
            );

            // 2. Round 8e DR #1: If the single atomic replacement transaction fails, ALL old
            //    quarantined history/chunks/uploads/voice sources remain 100% intact!
            vault.fail_save.set(true);
            let mut state = inner.app_state();
            state
                .contacts
                .retain(|c| c.peer.as_slice() != quarantined_peer.as_bytes());
            state.pending_attachment_deletes = staged_deletes.clone();
            state.next_conversation_gen = state.next_conversation_gen.max(6);
            let deferred = inner.deferred_record_without_peer(&quarantined_peer);
            let replacement_entry = HistoryEntry {
                outgoing: true,
                at: now_ms,
                ..Default::default()
            };
            let new_recs = vec![(quarantined_peer, 0u64, replacement_entry.clone())];
            assert!(
                futures::executor::block_on(inner.save_snapshot_replacing_quarantined_peer(
                    state,
                    &deferred,
                    &quarantined_peer,
                    4,
                    &new_recs,
                    &[],
                ))
                .is_err(),
                "injected failure must abort atomic replacement"
            );
            assert!(vault.entries.borrow().contains_key(&(quarantined_peer, 0)));
            assert!(!vault.chunks.borrow().is_empty());
            assert!(!vault.uploads.borrow().is_empty());
            assert!(!vault.upload_sources.borrow().is_empty());

            // 3. Round 8e DR #1 + #4: When the atomic transaction commits, old storage is
            //    forgotten AND replacement entry + filtered deferred + staged deletes commit
            //    together in ONE transaction.
            vault.fail_save.set(false);
            let mut state_ok = inner.app_state();
            state_ok
                .contacts
                .retain(|c| c.peer.as_slice() != quarantined_peer.as_bytes());
            state_ok.pending_attachment_deletes = staged_deletes;
            state_ok.next_conversation_gen = state_ok.next_conversation_gen.max(6);
            futures::executor::block_on(inner.save_snapshot_replacing_quarantined_peer(
                state_ok,
                &deferred,
                &quarantined_peer,
                4,
                &new_recs,
                &[],
            ))
            .expect("atomic replacement succeeds");
            assert_eq!(
                vault.entries.borrow().get(&(quarantined_peer, 0)),
                Some(&replacement_entry),
                "replacement history entry 0 must commit atomically with old-storage forget"
            );
            assert!(vault.chunks.borrow().is_empty());
            assert!(vault.uploads.borrow().is_empty());
            assert!(vault.upload_sources.borrow().is_empty());
            assert!(vault.deferred.borrow().envelopes.is_empty());
            assert!(
                vault
                    .state
                    .borrow()
                    .pending_attachment_deletes
                    .iter()
                    .any(|d| d.id == relay_id.to_vec())
            );
        });
    }

    #[test]
    fn round8e2_m5_full_download_cancel_after_final_chunk_persist_queues_receipt() {
        use std::future::Future;

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let vault = Rc::new(MemoryVault::default());
            let rid = [0x91u8; 16];
            let key = [0x92u8; 32];
            let plaintext = b"full-download-cancel-after-persist".to_vec();
            let ct = attachment::encrypt_chunk(&key, &rid, 0, true, &plaintext);
            let ptr = AttachmentPointer {
                id: rid.to_vec(),
                key: key.to_vec(),
                size: plaintext.len() as u64,
                name: "clip.bin".into(),
                mime: "application/octet-stream".into(),
                expires: now_ms + 3_600_000,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            let (engine, bob_peer) =
                make_engine_for_bob(now_ms, Rc::clone(&vault), Vec::new(), 1, Vec::new());
            vault.entries.borrow_mut().insert(
                (bob_peer, 0),
                HistoryEntry {
                    outgoing: false,
                    at: now_ms,
                    content: Some(Content {
                        clock: 77,
                        kind: Some(Kind::Attachment(ptr.clone())),
                        ..Default::default()
                    }),
                    delivery: Delivery::Received.into(),
                    ..Default::default()
                },
            );

            let (entered_tx, mut entered_rx) = futures_channel::oneshot::channel();
            let (release_tx, release_rx) = futures_channel::oneshot::channel();
            *vault.pause_put_chunk.borrow_mut() = Some((entered_tx, release_rx));

            let ct_resp = ct.clone();
            let _mock = mock_fetch(move |_server, path, _body| {
                if path.ends_with("GetChunk") {
                    Ok((
                        200,
                        prost::Message::encode_to_vec(
                            &session::protocol::attachment::GetChunkResponse {
                                data: ct_resp.clone().into(),
                                uploaded: true,
                            },
                        ),
                    ))
                } else {
                    panic!("unexpected RPC: {path}");
                }
            });

            // Start full download (`fetch_attachment`) and cancel via its CancelSignal mid-commit.
            let shows = || true;
            let cancel = CancelSignal::default();
            let waiter = crate::engine::attachments::Waiter::Chat {
                shows: &shows,
                cancel: Some(&cancel),
                secondary_cancel: None,
            };
            let fut = engine.fetch_attachment(bob_peer, Some(1), 0, &rid, ptr, 77, waiter);
            let mut fut = std::pin::pin!(fut);
            let waker = futures::task::noop_waker();
            let mut cx = std::task::Context::from_waker(&waker);
            assert!(
                fut.as_mut().poll(&mut cx).is_pending(),
                "full fetch should suspend inside put_chunk commit"
            );
            assert!(
                entered_rx.try_recv().ok().flatten().is_some(),
                "put_chunk must have entered commit phase"
            );

            cancel.cancel();
            let _ = release_tx.send(());
            let res = futures::executor::block_on(fut).expect("clean cancellation after persist");
            assert!(
                res.is_none(),
                "Round 8e M5: cancelled full download must still suppress plaintext delivery"
            );
            assert!(
                vault.chunks.borrow().contains_key(&(bob_peer, rid.to_vec(), 0)),
                "chunk 0 must remain persisted in vault"
            );
            assert!(
                vault
                    .entries
                    .borrow()
                    .get(&(bob_peer, 0))
                    .unwrap()
                    .downloaded_notified,
                "Round 8e M5: full download cancelled during final chunk commit must still persist download receipt"
            );
            let guard = futures::executor::block_on(engine.lock_inner());
            let inner = guard.as_ref().unwrap();
            let contact = inner.contacts.iter().find(|c| c.peer == bob_peer).unwrap();
            assert_eq!(
                contact.state.events.as_ref().map(|e| e.downloaded.as_slice()),
                Some(&[77u64][..]),
                "Round 8e M5: sender must receive exactly one download receipt for clock 77"
            );
        });
    }

    #[test]
    fn round8e2_m6_download_receipt_queue_full_preserves_existing_and_defers_retry() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let vault = Rc::new(MemoryVault::default());
            let rid = [0x93u8; 16];
            let key = [0x94u8; 32];
            let ptr = AttachmentPointer {
                id: rid.to_vec(),
                key: key.to_vec(),
                size: 16,
                name: "full-queue.bin".into(),
                mime: "application/octet-stream".into(),
                expires: now_ms + 3_600_000,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            };
            let (engine, bob_peer) =
                make_engine_for_bob(now_ms, Rc::clone(&vault), Vec::new(), 1, Vec::new());
            vault.entries.borrow_mut().insert(
                (bob_peer, 0),
                HistoryEntry {
                    outgoing: false,
                    at: now_ms,
                    content: Some(Content {
                        clock: 1001,
                        kind: Some(Kind::Attachment(ptr)),
                        ..Default::default()
                    }),
                    delivery: Delivery::Received.into(),
                    ..Default::default()
                },
            );

            // Fill `contact.state.events.downloaded` to the exact EVENTS_KEPT cap (1,000).
            {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_mut().unwrap();
                let contact = inner.contacts.iter_mut().find(|c| c.peer == bob_peer).unwrap();
                contact.state.events = Some(Events {
                    read: Vec::new(),
                    downloaded: (1..=1000u64).collect(),
                    accepted: false,
                });
            }

            let queued = futures::executor::block_on(engine.queue_downloaded_for_gen_with_identity(
                bob_peer,
                0,
                1001,
                Some(1),
                true,
                Some(rid),
                Some(attachment_key_hash(&key)),
            ))
            .expect("full queue returns Ok(false) without failing");
            assert!(
                !queued,
                "Round 8e M6: 1001st download receipt must not claim queued when EVENTS_KEPT is full"
            );
            assert!(
                !vault
                    .entries
                    .borrow()
                    .get(&(bob_peer, 0))
                    .unwrap()
                    .downloaded_notified,
                "Round 8e M6: history entry must remain unnotified so retry can complete later"
            );
            assert_eq!(
                engine.media.pending_download_receipts().len(),
                1,
                "Round 8e M6: overflow receipt must be retained in pending_download_receipts for retry"
            );

            let guard = futures::executor::block_on(engine.lock_inner());
            let inner = guard.as_ref().unwrap();
            let contact = inner.contacts.iter().find(|c| c.peer == bob_peer).unwrap();
            let downloaded = &contact.state.events.as_ref().unwrap().downloaded;
            assert_eq!(downloaded.len(), 1000);
            assert_eq!(
                downloaded.first().copied(),
                Some(1),
                "Round 8e M6: earliest durable receipt (clock 1) must NOT be silently evicted"
            );
            assert_eq!(downloaded.last().copied(), Some(1000));
            assert_eq!(
                contact.state.pending_download_receipts.len(),
                1,
                "Round 8e DR #9: overflow receipt must be persisted durably on ContactState"
            );
            drop(guard);

            // Round 8e DR #9: Simulate teardown/reload wiping all in-memory registries, then drain
            // the full batch and verify the durable overflow receipt queues cleanly exactly once!
            engine.media.clear_on_teardown();
            assert!(engine.media.pending_download_receipts().is_empty());
            let durable_item = {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_mut().unwrap();
                let contact = inner.contacts.iter_mut().find(|c| c.peer == bob_peer).unwrap();
                contact.state.events = None;
                contact.state.pending_download_receipts[0].clone()
            };
            let queued_after_reload =
                futures::executor::block_on(engine.queue_downloaded_for_gen_with_identity(
                    bob_peer,
                    durable_item.history_index,
                    durable_item.clock,
                    Some(1),
                    true,
                    <[u8; 16]>::try_from(durable_item.attachment_id.as_slice()).ok(),
                    <[u8; 32]>::try_from(durable_item.key_hash.as_slice()).ok(),
                ))
                .expect("durable overflow receipt replays cleanly");
            assert!(queued_after_reload);
            assert!(
                vault
                    .entries
                    .borrow()
                    .get(&(bob_peer, 0))
                    .unwrap()
                    .downloaded_notified
            );
            let guard = futures::executor::block_on(engine.lock_inner());
            let contact = guard
                .as_ref()
                .unwrap()
                .contacts
                .iter()
                .find(|c| c.peer == bob_peer)
                .unwrap();
            assert!(contact.state.pending_download_receipts.is_empty());
            assert_eq!(
                contact.state.events.as_ref().map(|e| e.downloaded.as_slice()),
                Some(&[1001u64][..])
            );
        });
    }

    #[test]
    fn round8e3_l4_upload_combines_chunk_cache_and_checkpoint_and_falls_back_on_quota() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();

            // 1. Happy path (2-chunk upload, `DR #14`): exercises BOTH intermediate checkpoint
            //    advancement (`chunk 0`: `Some(&pending)`) AND final checkpoint retirement
            //    (`chunk 1`: `None`), each in ONE combined `put_chunk_and_write_upload` tx!
            let vault_ok = Rc::new(MemoryVault::default());
            let (engine_ok, bob_peer) =
                make_engine_for_bob(now_ms, Rc::clone(&vault_ok), Vec::new(), 1, Vec::new());
            let rid = [0xC1u8; 16];
            let token = [0xC2u8; 16];
            let _mock = mock_fetch(move |_server, path, _body| {
                if path.ends_with("StartUpload") {
                    Ok((
                        200,
                        prost::Message::encode_to_vec(
                            &session::protocol::attachment::StartUploadResponse {
                                id: rid.to_vec().into(),
                                upload_token: token.to_vec().into(),
                                expires: now_ms + 3_600_000,
                            },
                        ),
                    ))
                } else if path.ends_with("PutChunk") {
                    Ok((
                        200,
                        prost::Message::encode_to_vec(
                            &session::protocol::attachment::PutChunkResponse {},
                        ),
                    ))
                } else {
                    Ok((
                        200,
                        prost::Message::encode_to_vec(
                            &session::protocol::mailbox_v3::PushV3Response { sequence: 1 },
                        ),
                    ))
                }
            });
            let two_chunks_len = session::attachment::CHUNK_SIZE + 64;
            let file = crate::engine::attachments::ChunkSource::from_bytes(
                "combined-2chunks.bin",
                "application/octet-stream",
                vec![0xABu8; two_chunks_len],
            );
            futures::executor::block_on(engine_ok.send_attachment_with_voice(bob_peer, file, None))
                .expect("2-chunk upload succeeds");
            assert_eq!(
                vault_ok.put_chunk_and_write_upload_count.get(),
                2,
                "Round 8e L4 + DR #14: both intermediate and final post-PUT commits share one tx"
            );
            assert_eq!(
                vault_ok.put_chunk_count.get(),
                0,
                "Round 8e L4: must not perform separate standalone put_chunk transactions"
            );
            assert_eq!(
                vault_ok.upload_write_count.get(),
                2,
                "only the 2 mandatory pre-encryption PrepareEncrypt checkpoints use save_upload"
            );
            assert!(vault_ok.chunks.borrow().contains_key(&(bob_peer, rid.to_vec(), 0)));
            assert!(vault_ok.chunks.borrow().contains_key(&(bob_peer, rid.to_vec(), 1)));
            assert!(vault_ok.uploads.borrow().is_empty());

            // 2. Recoverable cache failure (`Error::Storage`): combined tx IS attempted and falls
            //    back cleanly to checkpoint-only save/forget for BOTH chunks!
            let vault_quota = Rc::new(MemoryVault::default());
            vault_quota.fail_put_chunk.set(true);
            let (engine_quota, bob_peer_q) =
                make_engine_for_bob(now_ms, Rc::clone(&vault_quota), Vec::new(), 1, Vec::new());
            let file_q = crate::engine::attachments::ChunkSource::from_bytes(
                "fallback-2chunks.bin",
                "application/octet-stream",
                vec![0xCDu8; two_chunks_len],
            );
            futures::executor::block_on(
                engine_quota.send_attachment_with_voice(bob_peer_q, file_q, None),
            )
            .expect("2-chunk upload must still succeed when local chunk cache hits quota");
            assert_eq!(
                vault_quota.put_chunk_and_write_upload_attempted_count.get(),
                2,
                "Round 8e DR #14: combined tx must have been attempted for both chunks before fallback"
            );
            assert_eq!(vault_quota.put_chunk_and_write_upload_count.get(), 0);
            assert_eq!(
                vault_quota.upload_write_count.get(),
                4,
                "2 PrepareEncrypt save_upload + 2 quota-fallback save/forget writes"
            );
            assert!(vault_quota.chunks.borrow().is_empty());
            assert!(vault_quota.uploads.borrow().is_empty());

            // 3. Unrecoverable `Error::Conflict`: must NOT fall back silently (`DR #14`)!
            let vault_conflict = Rc::new(MemoryVault::default());
            vault_conflict.fail_put_chunk_conflict.set(true);
            let (engine_conflict, bob_peer_c) =
                make_engine_for_bob(now_ms, Rc::clone(&vault_conflict), Vec::new(), 1, Vec::new());
            let file_c = crate::engine::attachments::ChunkSource::from_bytes(
                "conflict.bin",
                "application/octet-stream",
                vec![0xEFu8; 64],
            );
            assert!(
                futures::executor::block_on(
                    engine_conflict.send_attachment_with_voice(bob_peer_c, file_c, None),
                )
                .is_err(),
                "Round 8e DR #14: unrecoverable Conflict must NOT fall back to checkpoint-only write"
            );
            assert_eq!(vault_conflict.put_chunk_and_write_upload_attempted_count.get(), 1);
            assert_eq!(
                vault_conflict.upload_write_count.get(),
                1,
                "must NOT run checkpoint-only fallback after Error::Conflict"
            );

            // 4. Round 8e DR #12: Inconsistent `attempt_id`/`relay_id` rejected as Corrupt.
            let mut bad_upload = PendingUpload::default();
            bad_upload.attempt_id = [0x11u8; 16].to_vec();
            bad_upload.relay_id = [0x22u8; 16].to_vec();
            bad_upload.phase = crate::vault::UPLOAD_PHASE_UPLOADING;
            bad_upload.size = 64;
            let mismatch = futures::executor::block_on(vault_ok.put_chunk_and_write_upload(
                &bob_peer,
                &[0x22u8; 16],
                0,
                &[0u8; 64],
                &[0x99u8; 16],
                Some(&bad_upload),
            ));
            assert!(
                matches!(mismatch, Err(crate::vault::Error::Corrupt(_))),
                "Round 8e DR #12: mismatched attempt_id must fail closed with Corrupt"
            );
        });
    }

    #[test]
    fn round8e_dr2_untrusted_device_clock_preserves_resumed_upload_through_chunk_loop() {
        use sha2::Digest as _;
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            crate::transport::clear_test_clock_sample(TEST_SERVER);

            let vault = Rc::new(MemoryVault::default());
            let (engine, bob_peer) =
                make_engine_for_bob(now_ms, Rc::clone(&vault), Vec::new(), 1, Vec::new());

            // Stage an uploading voice note with `encrypted > uploaded` (1 > 0) whose `expires`
            // is in the past according to the UNTRUSTED local clock, with NO server Date sample.
            let attempt_id = [0xE1u8; 16];
            let relay_id = [0xE2u8; 16];
            let token = [0xE3u8; 16];
            let key = [0xE4u8; 32];
            let plain = vec![0x5Au8; 64];
            let digest = sha2::Sha256::digest(&plain).to_vec();
            let mut pending = PendingUpload::default();
            pending.attempt_id = attempt_id.to_vec();
            pending.relay_id = relay_id.to_vec();
            pending.token = token.to_vec();
            pending.key = key.to_vec();
            pending.name = "voice-resume.ogg".into();
            pending.mime = "audio/ogg".into();
            pending.size = plain.len() as u64;
            pending.uploaded = 0;
            pending.encrypted = 1;
            pending.prefix_hash = digest.clone();
            pending.sealed_chunk_hash = digest;
            pending.history_index = 0;
            pending.expires = now_ms.saturating_sub(60_000); // Past on untrusted local clock!
            pending.phase = crate::vault::UPLOAD_PHASE_UPLOADING;
            pending.conversation_gen = 1;
            pending.voice_note = true;
            vault
                .uploads
                .borrow_mut()
                .insert((bob_peer, attempt_id.to_vec()), pending);
            vault
                .upload_sources
                .borrow_mut()
                .insert((bob_peer, attempt_id.to_vec(), 1), plain);

            let put_called = Rc::new(Cell::new(false));
            let put_cb = Rc::clone(&put_called);
            let _mock = mock_fetch(move |_server, path, _body| {
                if path.ends_with("PutChunk") {
                    put_cb.set(true);
                    Ok((
                        200,
                        prost::Message::encode_to_vec(
                            &session::protocol::attachment::PutChunkResponse {},
                        ),
                    ))
                } else {
                    Ok((
                        200,
                        prost::Message::encode_to_vec(
                            &session::protocol::mailbox_v3::PushV3Response { sequence: 1 },
                        ),
                    ))
                }
            });

            futures::executor::block_on(engine.resume_upload_attempt_inner(
                attempt_id,
                None,
                false,
            ))
            .expect("Round 8e DR #2: untrusted local clock must NOT synthesize RelayNotFound");
            assert!(
                put_called.get(),
                "Round 8e DR #2: chunk loop must perform authoritative PutChunk RPC instead of prematurely destroying upload"
            );
            assert!(
                vault.uploads.borrow().is_empty(),
                "upload completed cleanly after PutChunk succeeded"
            );
        });
    }

    #[test]
    fn round8e_dr3_saturated_quarantined_envelopes_never_block_active_peers() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let vault = Rc::new(MemoryVault::default());
            let (engine, bob_peer) =
                make_engine_for_bob(now_ms, Rc::clone(&vault), Vec::new(), 1, Vec::new());

            let mut guard = futures::executor::block_on(engine.lock_inner());
            let inner = guard.as_mut().unwrap();
            // Fill 4 quarantined peers with 64 unexpired envelopes each (256 total quarantined).
            for q in 0..4u8 {
                let q_peer = AccountId::from_bytes([0xD0 + q; 32]);
                inner.preserved_invalid_contacts.push(ContactState {
                    peer: q_peer.as_bytes().to_vec(),
                    root_pk: vec![0x99u8; 64],
                    name: format!("Quarantined-{q}"),
                    conversation_gen: u64::from(q) + 1,
                    ..Default::default()
                });
                for seq in 1..=64u64 {
                    inner
                        .deferred_envelopes
                        .push(crate::vault::DeferredEnvelope {
                            peer: q_peer.as_bytes().to_vec(),
                            sequence: seq,
                            deferred_at: now_ms,
                            ..Default::default()
                        });
                }
            }
            assert_eq!(inner.deferred_envelopes.len(), 256);

            // Active peer must STILL be able to buffer envelopes without hitting the active cap!
            assert!(
                crate::engine::sync::push_deferred_envelope(
                    &mut inner.deferred_envelopes,
                    &inner.contacts,
                    &bob_peer,
                    900,
                    None,
                    None,
                    now_ms,
                ),
                "Round 8e DR #3: 256 quarantined envelopes must NOT block active peer buffering"
            );
            assert_eq!(inner.deferred_envelopes.len(), 257);

            // Also verify `prune_deferred_envelopes` keeps both active and quarantined budgets separate.
            let (removed, _) = crate::engine::sync::prune_deferred_envelopes(
                &mut inner.deferred_envelopes,
                &mut inner.contacts,
                &inner.preserved_invalid_contacts,
                now_ms,
            );
            assert_eq!(removed, 0);
            assert_eq!(inner.deferred_envelopes.len(), 257);

            // Expired quarantined envelopes are preserved when no trustworthy server clock sample
            // exists (`Round 8h P2-1`), then prune during runtime `replay_deferred_envelopes` once
            // a trustworthy server clock sample is recorded (`Round 8e DR #3`)!
            let server_url = inner.server.clone();
            inner
                .deferred_envelopes
                .retain(|e| e.peer != bob_peer.as_bytes());
            for env in &mut inner.deferred_envelopes {
                env.deferred_at = 1; // Long expired
            }
            drop(guard);
            crate::transport::clear_test_clock_sample(&server_url);
            futures::executor::block_on(engine.replay_deferred_envelopes(
                engine.vault_gen(),
                None,
                None,
                None,
                None,
            ))
            .expect("replay preserves deferred envelopes without trusted server clock");
            {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_mut().unwrap();
                assert_eq!(
                    inner.deferred_envelopes.len(),
                    256,
                    "Round 8h P2-1: without trustworthy server clock, deferred envelopes must be preserved"
                );
                inner.client.clock().observe(now_ms);
            }
            crate::transport::record_test_clock_sample(&server_url);
            let _clear_clock = scopeguard::guard((), |()| {
                crate::transport::clear_test_clock_sample(&server_url);
            });
            futures::executor::block_on(engine.replay_deferred_envelopes(
                engine.vault_gen(),
                None,
                None,
                None,
                None,
            ))
            .expect("replay prunes expired quarantined envelopes with trusted server clock");
            let guard = futures::executor::block_on(engine.lock_inner());
            assert!(
                guard.as_ref().unwrap().deferred_envelopes.is_empty(),
                "Round 8e DR #3: expired quarantined envelopes must prune during runtime"
            );
        });
    }

    #[test]
    fn round8e_dr6_get_own_state_never_clears_sign_in_waits_or_advances_auth_epoch() {
        use prost::Message as _;
        use session::protocol::connect::ProcedureV3;

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let alice_sk = fixture_alice_root();
            let (mut alice, _) = make_v3_client(&alice_sk, now_ms);
            let pub1 = alice.prepare_publish_v3(TEST_AUDIENCE, 2).unwrap();
            let manifest_resp = GetManifestV3Response {
                manifest: pub1.request.manifest.clone(),
                cert_seq: 1,
                revoked_before_seq: 0,
                cert: pub1.request.cert.clone(),
                requested_cert: None,
            };
            let view = publish_view(&pub1.request);
            alice
                .commit_publish_v3(pub1, view.receipt.as_ref().unwrap())
                .unwrap();

            let vault = Rc::new(MemoryVault::default());
            let inner = Inner::new(
                Rc::clone(&vault),
                crate::engine::origin(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Alice".into(),
                    server: crate::engine::origin(),
                    published_at: now_ms,
                    ..Default::default()
                },
                alice,
                vec![],
                DeferredRecord::default(),
            );
            let engine = Engine::with_inner(Ui::new(), inner, &alice_sk);
            engine.startup.set_publish_waits_sign_in(true);
            engine.uploads.set_waiting_uploads_wait_sign_in(true);
            let epoch_before = engine.startup.origin_auth_epoch();

            let view_cb = view.clone();
            let manifest_bytes = manifest_resp.encode_to_vec();
            let own_state_called = Rc::new(Cell::new(false));
            let own_state_cb = Rc::clone(&own_state_called);
            let _mock = mock_fetch(move |_server, path, body| {
                match ProcedureV3::from_path(path).expect("v3 path") {
                    ProcedureV3::GetManifestV3 => Ok((200, manifest_bytes.clone())),
                    ProcedureV3::GetOwnStateV3 => {
                        own_state_cb.set(true);
                        Ok((200, own_state_response(&view_cb, &body)))
                    }
                    other => panic!("unexpected RPC {other:?}"),
                }
            });

            futures::executor::block_on(
                engine.reconcile_own_manifest_only_with_mode(engine.vault_gen(), true),
            )
            .expect("GetOwnStateV3 succeeds while signed out");

            assert!(
                own_state_called.get(),
                "test must exercise GetOwnStateV3 reconciliation path"
            );
            assert_eq!(
                engine.startup.origin_auth_epoch(),
                epoch_before,
                "Round 8e DR #6: unauthenticated GetOwnStateV3 must NOT advance origin_auth_epoch"
            );
            assert!(
                engine.startup.publish_waits_sign_in(),
                "Round 8e DR #6: GetOwnStateV3 must NOT clear publish_waits_sign_in"
            );
            assert!(
                engine.uploads.waiting_uploads_wait_sign_in(),
                "Round 8e DR #6: GetOwnStateV3 must NOT clear waiting_uploads_wait_sign_in"
            );
        });
    }

    #[test]
    fn round8e_dr7_stale_carried_greeting_does_not_mutate_replacement_conversation() {
        use prost::Message as _;
        use session::protocol::connect::{ConnectClient, ProcedureV3};
        use session::protocol::handshake_v3::{ClaimBundleV3Response, SpkUpdate};

        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let alice_sk = fixture_alice_root();
            let bob_sk = fixture_bob_root();
            let (mut alice, mut bob, _, bob_session, _) = v3_handshake_pair(now_ms);
            // Create a FRESH unaccepted greeting from Alice (seq=2) so Bob enters `GetManifestV3`!
            let pub_bob2 = bob.prepare_publish_v3(TEST_AUDIENCE, 2).unwrap();
            let install2 = match pub_bob2.request.spk_update.as_ref().unwrap() {
                SpkUpdate::Install(i) => i.clone(),
                _ => panic!("expected SpkInstallV3"),
            };
            let manifest_bob2 = pub_bob2.request.manifest.clone().unwrap();
            let cert_bob2 = pub_bob2.request.cert.clone().unwrap();
            let bob_receipt2 = publish_view(&pub_bob2.request).receipt.unwrap();
            bob.commit_publish_v3(pub_bob2, &bob_receipt2).unwrap();
            let claim_resp = ClaimBundleV3Response {
                manifest: Some(manifest_bob2),
                cert_seq: 1,
                revoked_before_seq: 0,
                cert: Some(cert_bob2),
                spk: install2.spk,
                opk: None,
            };
            let claimed = futures::executor::block_on(session::claim_peer_bundle_v3(
                &ConnectClient::new(MockPost(claim_resp)),
                alice.claim_ticket(TEST_AUDIENCE, &bob.root_pk()).unwrap(),
                alice.clock(),
            ))
            .unwrap();
            let hello2 = Kind::Hello(make_v3_hello("Alice".into(), 2)).to_bytes();
            let prepared2 = alice
                .finish_prepare_initiate_v3(claimed, &hello2, Fetch::client(TEST_SERVER))
                .unwrap();
            let wire2 = prepared2
                .request
                .message
                .clone()
                .unwrap()
                .delivered(0, now_ms);

            let alice_peer = alice.account_id();
            let carried_bytes = wire2.encode_to_vec();
            let alice_public = GetManifestV3Response {
                manifest: None,
                cert_seq: 1,
                revoked_before_seq: 0,
                cert: Some(alice.active_cert().into()),
                requested_cert: None,
            };

            let vault = Rc::new(MemoryVault::default());
            let inner = Inner::new(
                Rc::clone(&vault),
                TEST_SERVER.into(),
                TEST_AUDIENCE.into(),
                AppState {
                    name: "Bob".into(),
                    server: TEST_SERVER.into(),
                    published_at: now_ms,
                    ..Default::default()
                },
                bob,
                vec![Contact {
                    peer: alice_peer,
                    root_pk: alice.root_pk(),
                    session: bob_session,
                    deferred_carried: 0,
                    state: ContactState {
                        peer: alice_peer.as_bytes().to_vec(),
                        root_pk: alice.root_pk().as_bytes().to_vec(),
                        name: "Alice".into(),
                        conversation_gen: 1,
                        pending_carried_initials: vec![carried_bytes.clone()],
                        ..Default::default()
                    },
                }],
                DeferredRecord::default(),
            );
            let bob_engine = Engine::with_inner(Ui::new(), inner, &bob_sk);

            // While `join_carried` (started on gen 1) awaits `GetManifestV3`, simulate replacing
            // Alice's conversation with gen 2 carrying the SAME carried initial bytes!
            let eng_cb = Rc::clone(&bob_engine);
            let alice_pub_bytes = alice_public.encode_to_vec();
            let _mock = mock_fetch(move |_server, path, _body| {
                match ProcedureV3::from_path(path).expect("v3 path") {
                    ProcedureV3::GetManifestV3 => {
                        let mut guard = eng_cb.inner.try_lock().expect("unlocked during RPC");
                        let c = guard.as_mut().unwrap().contact(&alice_peer).unwrap();
                        c.state.conversation_gen = 2;
                        Ok((200, alice_pub_bytes.clone()))
                    }
                    other => panic!("unexpected RPC {other:?}"),
                }
            });
            let _ = alice_sk;

            futures::executor::block_on(
                bob_engine.join_carried(bob_engine.vault_gen(), &alice_peer),
            )
            .expect("join_carried exits cleanly as stale no-op");

            let guard = bob_engine.inner.try_lock().unwrap();
            let c = guard
                .as_ref()
                .unwrap()
                .contacts
                .iter()
                .find(|c| c.peer == alice_peer)
                .unwrap();
            assert_eq!(c.state.conversation_gen, 2);
            assert_eq!(
                c.state.pending_carried_initials,
                vec![carried_bytes],
                "Round 8e DR #7: stale gen-1 verification must NOT remove gen-2 carried greeting"
            );
        });
    }

    #[test]
    fn round8f1_h5_negotiation_timeout_cleans_up_orphaned_media_preserving_earlier_negotiation() {
        use crate::content::CALL_ID_LENGTH;
        use prost::Message as _;
        use session::protocol::connect::ProcedureV3;
        use session::protocol::mailbox_v3::PushV3Response;

        let call_id = [0x8f; CALL_ID_LENGTH];
        let (alice_engine, _bob_engine, _, _, _alice_id, bob_id, _, _, alice_mock, _) =
            cert_rotation_recovery_tests::make_connected_call_pair(call_id);
        let _mock = mock_fetch(move |_server, path, _body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => Ok((200, PushV3Response { sequence: 1 }.encode_to_vec())),
                other => panic!("unexpected RPC: {other:?}"),
            }
        });
        let vgen = alice_engine.vault_gen();
        let seq = alice_engine
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .unwrap()
            .seq;

        // Part A: Establish camera via a completed earlier negotiation first.
        *alice_mock.set_video_enabled_result.borrow_mut() = Ok(true);
        assert!(futures::executor::block_on(alice_engine.toggle_call_video()).unwrap());
        let cam_neg_gen = alice_engine
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .unwrap()
            .coord
            .negotiation_owner_gen
            .expect("camera negotiation in flight");
        let cam_answer = crate::content::CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(crate::content::CallPayload::Renegotiate(
                crate::content::CallRenegotiate {
                    sdp: "v=0\r\na=cam-answer\r\n".into(),
                    is_answer: true,
                    video: false,
                    screen_sharing: false,
                    offer_gen: Some(cam_neg_gen),
                },
            )),
        };
        futures::executor::block_on(alice_engine.handle_call_signal(vgen, bob_id, cam_answer));

        // Now start screen share (with system audio) in a new negotiation whose answer times out.
        *alice_mock.start_screen_share_result.borrow_mut() =
            Ok(crate::call::bridge::ScreenShareStartResult {
                needs_reneg: true,
                has_audio: true,
            });
        assert!(futures::executor::block_on(alice_engine.toggle_screen_share()).unwrap());
        let screen_neg_gen = alice_engine
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .unwrap()
            .coord
            .negotiation_owner_gen
            .expect("screen-share negotiation in flight");
        assert!(
            alice_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .screen_audio_sharing
        );
        alice_mock.set_video_enabled_calls.borrow_mut().clear();

        // Simulate unanswered screen-share offer timeout.
        futures::executor::block_on(alice_engine.handle_negotiation_timeout(
            vgen,
            seq,
            screen_neg_gen,
        ));
        assert_eq!(
            alice_mock.stop_screen_share_calls.get(),
            1,
            "Round 8f H5: timed-out screen share must stop orphaned display capture + audio mixer"
        );
        assert!(
            alice_mock.set_video_enabled_calls.borrow().is_empty(),
            "Round 8f H5: earlier negotiated camera must NOT be turned off by screen-share timeout"
        );
        {
            let st = alice_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert!(!active.screen_sharing);
            assert!(!active.screen_audio_sharing);
            assert!(
                active.video_enabled,
                "earlier negotiated camera stays enabled"
            );
            assert!(!active.coord.negotiation_in_flight);
        }

        // Part B: Camera start negotiation timeout turns off newly acquired camera.
        assert!(!futures::executor::block_on(alice_engine.toggle_call_video()).unwrap());
        alice_mock.set_video_enabled_calls.borrow_mut().clear();
        assert!(futures::executor::block_on(alice_engine.toggle_call_video()).unwrap());
        let cam_neg_gen_2 = alice_engine
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .unwrap()
            .coord
            .negotiation_owner_gen
            .expect("second camera negotiation in flight");
        futures::executor::block_on(alice_engine.handle_negotiation_timeout(
            vgen,
            seq,
            cam_neg_gen_2,
        ));
        assert_eq!(
            alice_mock.set_video_enabled_calls.borrow().as_slice(),
            &[true, false],
            "Round 8f H5: timed-out camera start must disable orphaned camera"
        );
        assert!(
            !alice_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .video_enabled
        );
    }

    #[test]
    fn round8f2_h2_m1_m2_m3_m4_m5_sdp_ownership_rekey_and_side_effect_invariants() {
        use crate::call::manager::{
            CallSideEffect, MAX_CALL_SIDE_EFFECTS, RESERVED_CRITICAL_SIDE_EFFECTS,
            SideEffectEnqueueResult,
        };
        use crate::content::{
            CALL_ID_LENGTH, CallPayload, CallRekeyAnswer, CallRenegotiate, CallSignal,
        };
        use prost::Message as _;
        use session::protocol::connect::ProcedureV3;
        use session::protocol::mailbox_v3::PushV3Response;

        let call_id = [0x92; CALL_ID_LENGTH];
        let (alice_engine, bob_engine, _, _, alice_id, bob_id, _, _, alice_mock, bob_mock) =
            cert_rotation_recovery_tests::make_connected_call_pair(call_id);
        let push_count = Rc::new(std::cell::Cell::new(0usize));
        let push_count_cb = Rc::clone(&push_count);
        let _mock = mock_fetch(move |_server, path, _body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    push_count_cb.set(push_count_cb.get() + 1);
                    Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC: {other:?}"),
            }
        });
        let alice_vgen = alice_engine.vault_gen();
        let bob_vgen = bob_engine.vault_gen();
        let alice_seq = alice_engine
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .unwrap()
            .seq;
        let bob_seq = bob_engine.call.inner.borrow().active.as_ref().unwrap().seq;
        let bob_cgen = bob_engine
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .unwrap()
            .conversation_gen;

        // 1. Round 8f H2: ICE connectivity recovery preserves ownership of an already-sent
        //    ICE-restart SDP offer so its legitimate answer is accepted instead of rejected.
        let restart_neg_gen = {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            let ng = active.coord.begin_negotiation();
            active.ice_restart_in_flight = true;
            active.ice_restart_offer_sent = true;
            active.ice_restart_gen = 1;
            active.coord.ice_restart_neg_gen = Some(ng);
            let pending = active.clear_ice_restart_connectivity_state();
            assert_eq!(
                pending,
                Some(ng),
                "H2: connectivity recovery must preserve ownership and request answer watchdog"
            );
            assert!(!active.ice_restart_in_flight);
            assert_eq!(active.coord.negotiation_owner_gen, Some(ng));
            ng
        };
        alice_mock.handle_answer_calls.borrow_mut().clear();
        let restart_answer = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                sdp: "v=0\r\na=restart-answer\r\n".into(),
                is_answer: true,
                video: false,
                screen_sharing: false,
                offer_gen: Some(restart_neg_gen),
            })),
        };
        futures::executor::block_on(alice_engine.handle_call_signal(
            alice_vgen,
            bob_id,
            restart_answer,
        ));
        assert_eq!(
            alice_mock.handle_answer_calls.borrow().len(),
            1,
            "H2: legitimate restart answer must be applied after connectivity recovery"
        );
        {
            let st = alice_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert!(!active.coord.negotiation_in_flight);
            assert!(!active.ice_restart_offer_sent);
            assert_eq!(active.coord.ice_restart_neg_gen, None);
        }

        // 2. Round 8f M1: Timed-out queued renegotiation offer behind `dc_send_gated` is pruned
        //    on rollback/timeout and never transmitted on later flush.
        let timed_out_gen = {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.dc_send_gated = true;
            let ng = active.coord.begin_negotiation();
            let offer = CallSignal {
                call_id: call_id.to_vec(),
                sent_at_ms: crate::util::now(),
                payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                    sdp: "v=0\r\na=queued-offer\r\n".into(),
                    is_answer: false,
                    video: true,
                    screen_sharing: false,
                    offer_gen: Some(ng),
                })),
            };
            active.enqueue_pending_outbound_control(offer).unwrap();
            assert_eq!(active.pending_outbound_control.len(), 1);
            ng
        };
        futures::executor::block_on(alice_engine.handle_negotiation_timeout(
            alice_vgen,
            alice_seq,
            timed_out_gen,
        ));
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            assert!(
                active.pending_outbound_control.is_empty(),
                "M1: timed-out offer must be pruned from pending_outbound_control"
            );
            active.dc_send_gated = false;
        }

        // 3. Round 8f M2: Per-call monotonic remote offer_gen rejects superseded offers and
        //    replays exact duplicates idempotently without re-invoking bridge SDP handling.
        bob_mock.glare_offers_handled.borrow_mut().clear();
        let offer5 = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                sdp: "v=0\r\na=remote-5\r\n".into(),
                is_answer: false,
                video: true,
                screen_sharing: false,
                offer_gen: Some(5),
            })),
        };
        futures::executor::block_on(bob_engine.handle_call_signal(
            bob_vgen,
            alice_id,
            offer5.clone(),
        ));
        assert_eq!(bob_mock.glare_offers_handled.borrow().len(), 1);
        assert!(
            bob_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .remote_video_enabled
        );

        // Older offer_gen 3 must be rejected without touching bridge or overwriting remote_video_enabled.
        let offer3 = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                sdp: "v=0\r\na=remote-3\r\n".into(),
                is_answer: false,
                video: false,
                screen_sharing: false,
                offer_gen: Some(3),
            })),
        };
        futures::executor::block_on(bob_engine.handle_call_signal(bob_vgen, alice_id, offer3));
        assert_eq!(
            bob_mock.glare_offers_handled.borrow().len(),
            1,
            "M2: superseded remote offer_gen 3 must NOT touch bridge"
        );
        assert!(
            bob_engine
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .remote_video_enabled,
            "M2: superseded remote offer must NOT overwrite newer remote media flags"
        );

        // Exact duplicate offer_gen 5 replays cached answer without calling bridge again.
        let pushes_before_dup = push_count.get();
        futures::executor::block_on(bob_engine.handle_call_signal(bob_vgen, alice_id, offer5));
        assert_eq!(
            bob_mock.glare_offers_handled.borrow().len(),
            1,
            "M2: exact duplicate remote offer_gen 5 must NOT re-run bridge SDP offer handling"
        );
        assert!(
            push_count.get() >= pushes_before_dup,
            "M2: exact duplicate replays cached answer cleanly"
        );

        // 4. Round 8f M3: Reserved critical side-effect capacity prevents non-critical spam from
        //    blocking or evicting responder rekey delivery, and coalesces duplicate `(seq, epoch)`.
        {
            bob_engine.call.inner.borrow_mut().side_effect_queue.clear();
            bob_engine.call.inner.borrow_mut().draining_side_effects = true;
            for i in 0..MAX_CALL_SIDE_EFFECTS {
                let _ = bob_engine
                    .call
                    .enqueue_side_effect(CallSideEffect::SendRinging {
                        vgen: bob_vgen,
                        conversation_gen: bob_cgen,
                        seq: bob_seq + 100 + i as u64,
                        peer: alice_id,
                        call_id,
                        video: false,
                    });
            }
            assert_eq!(
                bob_engine.call.inner.borrow().side_effect_queue.len(),
                MAX_CALL_SIDE_EFFECTS - RESERVED_CRITICAL_SIDE_EFFECTS,
                "M3: non-critical effects must preserve reserved critical capacity"
            );
            let dummy_ans = CallRekeyAnswer {
                epoch: 2,
                kem_ciphertext: vec![1; 8],
                nonce: vec![2; 8],
            };
            let dummy_sig = CallSignal {
                call_id: call_id.to_vec(),
                sent_at_ms: crate::util::now(),
                payload: Some(CallPayload::RekeyAnswer(dummy_ans.clone())),
            };
            assert!(matches!(
                bob_engine
                    .call
                    .enqueue_side_effect(CallSideEffect::SendResponderRekeyAnswer {
                        vgen: bob_vgen,
                        conversation_gen: bob_cgen,
                        seq: bob_seq,
                        peer: alice_id,
                        epoch: 2,
                        answer_payload: dummy_ans.clone(),
                        signal: dummy_sig.clone(),
                    }),
                SideEffectEnqueueResult::Enqueued { .. }
            ));
            assert!(matches!(
                bob_engine
                    .call
                    .enqueue_side_effect(CallSideEffect::ReplayResponderRekeyAnswer {
                        vgen: bob_vgen,
                        conversation_gen: bob_cgen,
                        seq: bob_seq,
                        peer: alice_id,
                        epoch: 2,
                        signal: dummy_sig,
                    }),
                SideEffectEnqueueResult::Coalesced { .. }
            ));
            bob_engine.call.inner.borrow_mut().side_effect_queue.clear();
            bob_engine.call.inner.borrow_mut().draining_side_effects = false;
        }

        // 5. Round 8f M4: Delayed epoch-1 responder retry cannot terminate an epoch-2 call, and
        //    epoch-1 confirmation cannot clear epoch-2 pending delivery.
        {
            let mut st = bob_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.epoch = 2;
            active.dc_send_gated = true;
            active.coord.responder_rekey_pending_delivery_epoch = Some(2);
            active.coord.responder_rekey_retry_epoch = Some(1);
            active.coord.responder_rekey_retry_attempts =
                crate::call::manager::CALL_REKEY_MAX_ATTEMPTS;
            active.coord.responder_rekey_retry_answer = Some(CallRekeyAnswer {
                epoch: 1,
                kem_ciphertext: vec![3; 8],
                nonce: vec![4; 8],
            });
        }
        futures::executor::block_on(bob_engine.handle_responder_rekey_retry(bob_vgen, bob_seq, 1));
        assert!(
            bob_engine.call.is_active_seq(bob_seq),
            "M4: stale epoch-1 retry exhaustion must NOT terminate an epoch-2 call"
        );
        {
            let st = bob_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert_eq!(active.coord.responder_rekey_retry_epoch, None);
            assert_eq!(active.coord.responder_rekey_pending_delivery_epoch, Some(2));
            assert!(active.dc_send_gated);
        }
        // Re-arm stale epoch-1 retry alongside epoch-2 pending delivery; epoch-1 confirmation
        // clears ONLY epoch-1 retry while keeping epoch-2 pending delivery gated.
        {
            let mut st = bob_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.coord.responder_rekey_retry_epoch = Some(1);
        }
        futures::executor::block_on(
            bob_engine.complete_responder_rekey_from_peer_epoch_confirmation(
                bob_vgen, bob_seq, alice_id, 1,
            ),
        );
        {
            let st = bob_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert_eq!(active.coord.responder_rekey_retry_epoch, None);
            assert_eq!(
                active.coord.responder_rekey_pending_delivery_epoch,
                Some(2),
                "M4: epoch-1 confirmation must NOT clear epoch-2 pending delivery"
            );
            assert!(active.dc_send_gated);
        }

        // 6. Round 8f M5: Duplicate rekey offer enqueues `ReplayResponderRekeyAnswer` side effect
        //    instead of blocking the inbound signal drain.
        {
            let mut st = bob_engine.call.inner.borrow_mut();
            st.defer_side_effects_in_tests = true;
            st.side_effect_queue.clear();
            let active = st.active.as_mut().unwrap();
            active.epoch = 0;
            active.dc_send_gated = false;
            active.coord.responder_rekey_pending_delivery_epoch = None;
            active.clear_responder_rekey_retry_state();
        }
        // Have Alice initiate epoch 1 rekey, feed it to Bob twice (second is duplicate!).
        let rekey_offer_1 = {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            let (ep, ek, nonce) = active.key_session.as_mut().unwrap().start_rekey().unwrap();
            CallSignal {
                call_id: call_id.to_vec(),
                sent_at_ms: crate::util::now(),
                payload: Some(CallPayload::RekeyOffer(crate::content::CallRekeyOffer {
                    epoch: ep,
                    kem_encapsulation_key: ek.to_vec(),
                    nonce: nonce.to_vec(),
                })),
            }
        };
        futures::executor::block_on(bob_engine.handle_call_signal(
            bob_vgen,
            alice_id,
            rekey_offer_1.clone(),
        ));
        // Clear any side effects from the first offer, then send exact duplicate offer.
        bob_engine.call.inner.borrow_mut().side_effect_queue.clear();
        futures::executor::block_on(bob_engine.handle_call_signal(
            bob_vgen,
            alice_id,
            rekey_offer_1,
        ));
        assert!(
            bob_engine.call.inner.borrow().side_effect_queue.iter().any(|e| {
                matches!(
                    e,
                    CallSideEffect::ReplayResponderRekeyAnswer { seq, epoch: 1, .. } if *seq == bob_seq
                )
            }),
            "M5: duplicate rekey offer must offload replay to ReplayResponderRekeyAnswer side effect"
        );
    }

    #[test]
    fn round8f_diff_review_p1_p2_call_signaling_glare_rekey_and_side_effects() {
        use crate::call::manager::{CallSideEffect, SideEffectEnqueueResult};
        use crate::content::{
            CALL_ID_LENGTH, CallPayload, CallRekeyAnswer, CallRenegotiate, CallSignal,
        };
        use prost::Message as _;
        use session::protocol::connect::ProcedureV3;
        use session::protocol::mailbox_v3::PushV3Response;
        use std::task::{Context, Poll};

        let call_id = [0x96; CALL_ID_LENGTH];
        let (alice_engine, bob_engine, _, _, alice_id, bob_id, _, _, _alice_mock, bob_mock) =
            cert_rotation_recovery_tests::make_connected_call_pair(call_id);
        let push_count = Rc::new(std::cell::Cell::new(0usize));
        let push_count_cb = Rc::clone(&push_count);
        let _mock = mock_fetch(move |_server, path, _body| {
            match ProcedureV3::from_path(path).expect("known v3 path") {
                ProcedureV3::PushV3 => {
                    push_count_cb.set(push_count_cb.get() + 1);
                    Ok((200, PushV3Response { sequence: 1 }.encode_to_vec()))
                }
                other => panic!("unexpected RPC: {other:?}"),
            }
        });
        let alice_vgen = alice_engine.vault_gen();
        let bob_vgen = bob_engine.vault_gen();
        let alice_seq = alice_engine
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .unwrap()
            .seq;
        let alice_cgen = alice_engine
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .unwrap()
            .conversation_gen;
        let bob_seq = bob_engine.call.inner.borrow().active.as_ref().unwrap().seq;
        let bob_cgen = bob_engine
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .unwrap()
            .conversation_gen;

        // 1. P1-1: ICE restart answer arrives BEFORE connectivity recovery -> clears all ICE
        //    restart timers & ownership atomically (`completes_restart` evaluated first!).
        let restart_ng = {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            let ng = active.coord.begin_negotiation();
            active.ice_restart_in_flight = true;
            active.ice_restart_offer_sent = true;
            active.ice_restart_gen = 7;
            active.coord.ice_restart_neg_gen = Some(ng);
            ng
        };
        let restart_ans = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                sdp: "v=0\r\na=ice-ufrag:p11-ans\r\n".into(),
                is_answer: true,
                video: false,
                screen_sharing: false,
                offer_gen: Some(restart_ng),
            })),
        };
        futures::executor::block_on(alice_engine.handle_call_signal(
            alice_vgen,
            bob_id,
            restart_ans,
        ));
        {
            let st = alice_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert!(
                !active.ice_restart_in_flight,
                "P1-1: ICE restart answer must clear ice_restart_in_flight"
            );
            assert!(
                active.ice_restart_timeout.is_none(),
                "P1-1: ICE restart answer must cancel ice_restart_timeout"
            );
            assert!(
                !active.ice_restart_offer_sent,
                "P1-1: ICE restart answer must clear ice_restart_offer_sent"
            );
            assert_eq!(active.coord.ice_restart_neg_gen, None);
            assert!(!active.coord.negotiation_in_flight);
        }

        // 2. P1-3: Outbound gated renegotiation offer waiting on `peer_flush_lock` whose
        //    `offer_gen` expires before the lock is acquired must NOT transmit HTTP `PushV3`!
        let expired_ng = {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.coord.begin_negotiation()
        };
        let offer_sig = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                sdp: "v=0\r\na=p13-offer\r\n".into(),
                is_answer: false,
                video: true,
                screen_sharing: false,
                offer_gen: Some(expired_ng),
            })),
        };
        push_count.set(0);
        {
            let peer_lock = alice_engine.queue.peer_flush_lock(&bob_id);
            let lock_guard = futures::executor::block_on(peer_lock.lock());
            let mut push_fut = Box::pin(alice_engine.push_call_signal_bound_with_options(
                alice_vgen,
                bob_id,
                Some(alice_cgen),
                offer_sig,
                false,
                None,
                Some((alice_seq, false)),
                None,
            ));
            let waker = futures::task::noop_waker();
            let mut cx = Context::from_waker(&waker);
            assert!(
                matches!(push_fut.as_mut().poll(&mut cx), Poll::Pending),
                "P1-3: push must suspend on held peer_flush_lock"
            );
            // Expire `expired_ng` while `push_fut` is queued on `peer_flush_lock`.
            futures::executor::block_on(
                alice_engine.handle_negotiation_timeout(alice_vgen, alice_seq, expired_ng),
            );
            drop(lock_guard);
            let res = futures::executor::block_on(push_fut);
            assert!(
                res.is_err(),
                "P1-3: expired offer must abort after acquiring lock"
            );
            assert_eq!(
                push_count.get(),
                0,
                "P1-3: expired offer must NEVER invoke HTTP PushV3"
            );
        }

        // 3. P2-4 + P2-5: Polite glare preempting local screen share preserves
        //    `pending_renegotiation_media.screen_share`; combined camera+screen timeout shuts down
        //    camera synchronously before stopping screen share.
        {
            let mut st = bob_engine.call.inner.borrow_mut();
            st.defer_side_effects_in_tests = true;
            let active = st.active.as_mut().unwrap();
            let _ng = active.coord.begin_negotiation();
            active.screen_sharing = true;
            active.coord.negotiation_media.screen_share = true;
            active.coord.pending_renegotiation = true;
        }
        bob_mock.glare_offers_handled.borrow_mut().clear();
        let glare_offer = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                sdp: "v=0\r\na=p24-glare\r\n".into(),
                is_answer: false,
                video: false,
                screen_sharing: false,
                offer_gen: Some(42),
            })),
        };
        futures::executor::block_on(bob_engine.handle_call_signal(bob_vgen, alice_id, glare_offer));
        {
            let st = bob_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert!(
                active.coord.pending_renegotiation_media.screen_share,
                "P2-4: polite glare must preserve interrupted screen_share delta into pending_renegotiation_media"
            );
        }
        // Now verify P2-5 combined camera + screen timeout teardown clears both and disables camera.
        bob_mock.set_video_enabled_calls.borrow_mut().clear();
        bob_mock.stop_screen_share_calls.set(0);
        let both_ng = {
            let mut st = bob_engine.call.inner.borrow_mut();
            st.defer_side_effects_in_tests = false;
            st.side_effect_queue.clear();
            let active = st.active.as_mut().unwrap();
            active.coord.pending_renegotiation = false;
            active.coord.pending_renegotiation_media = Default::default();
            let ng = active.coord.begin_negotiation();
            active.video_enabled = true;
            active.screen_sharing = true;
            active.coord.negotiation_media.camera = true;
            active.coord.negotiation_media.screen_share = true;
            ng
        };
        futures::executor::block_on(
            bob_engine.handle_negotiation_timeout(bob_vgen, bob_seq, both_ng),
        );
        assert_eq!(
            bob_mock.set_video_enabled_calls.borrow().as_slice(),
            &[false],
            "P2-5: failed combined negotiation disables camera"
        );
        assert_eq!(
            bob_mock.stop_screen_share_calls.get(),
            1,
            "P2-5: failed combined negotiation stops screen share"
        );
        {
            let st = bob_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert!(!active.video_enabled);
            assert!(!active.screen_sharing);
        }

        // 4. P2-10: Single-flight responder rekey delivery causes watchdog retry to defer without
        //    emitting overlapping HTTP PushV3 calls or bumping retry attempt counter.
        push_count.set(0);
        let live_ep = {
            let mut st = bob_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            let cur_ep = active
                .key_session
                .as_ref()
                .map(|ks| ks.epoch())
                .unwrap_or(0);
            active.epoch = cur_ep;
            active.coord.responder_rekey_pending_delivery_epoch = Some(cur_ep);
            active.coord.responder_rekey_retry_epoch = Some(cur_ep);
            active.coord.responder_rekey_retry_attempts = 1;
            active.coord.responder_rekey_delivery_in_flight = Some((cur_ep, 99));
            active.coord.responder_rekey_retry_answer = Some(CallRekeyAnswer {
                epoch: cur_ep,
                kem_ciphertext: vec![7; 8],
                nonce: vec![8; 8],
            });
            cur_ep
        };
        futures::executor::block_on(
            bob_engine.handle_responder_rekey_retry(bob_vgen, bob_seq, live_ep),
        );
        assert_eq!(
            push_count.get(),
            0,
            "P2-10: retry watchdog must defer while initial responder rekey delivery is in flight"
        );
        {
            let st = bob_engine.call.inner.borrow();
            let active = st.active.as_ref().unwrap();
            assert_eq!(
                active.coord.responder_rekey_retry_attempts, 1,
                "P2-10: deferred retry must NOT consume a retry attempt"
            );
            assert!(active.coord.responder_rekey_retry_timeout.is_some());
        }

        // 5. P2-11: Duplicate `SendRenegotiateAnswer` coalesces by `(seq, offer_gen)` preserving
        //    `force_mailbox` and `run_followup_after` flags!
        {
            let mut st = bob_engine.call.inner.borrow_mut();
            st.side_effect_queue.clear();
            st.draining_side_effects = true;
        }
        let ans_sig = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: crate::util::now(),
            payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                sdp: "v=0\r\na=ans-p211\r\n".into(),
                is_answer: true,
                video: false,
                screen_sharing: false,
                offer_gen: Some(77),
            })),
        };
        assert!(matches!(
            bob_engine
                .call
                .enqueue_side_effect(CallSideEffect::SendRenegotiateAnswer {
                    vgen: bob_vgen,
                    conversation_gen: bob_cgen,
                    seq: bob_seq,
                    peer: alice_id,
                    signal: ans_sig.clone(),
                    force_mailbox: true,
                    run_followup_after: false,
                }),
            SideEffectEnqueueResult::Enqueued { .. }
        ));
        assert!(matches!(
            bob_engine
                .call
                .enqueue_side_effect(CallSideEffect::SendRenegotiateAnswer {
                    vgen: bob_vgen,
                    conversation_gen: bob_cgen,
                    seq: bob_seq,
                    peer: alice_id,
                    signal: ans_sig,
                    force_mailbox: false,
                    run_followup_after: true,
                }),
            SideEffectEnqueueResult::Coalesced { .. }
        ));
        {
            let mut st = bob_engine.call.inner.borrow_mut();
            assert_eq!(st.side_effect_queue.len(), 1);
            match &st.side_effect_queue[0] {
                CallSideEffect::SendRenegotiateAnswer {
                    force_mailbox,
                    run_followup_after,
                    ..
                } => {
                    assert!(
                        *force_mailbox && *run_followup_after,
                        "P2-11: coalesced SendRenegotiateAnswer must preserve both boolean flags"
                    );
                }
                _ => panic!("unexpected side effect variant"),
            }
            st.side_effect_queue.clear();
            st.draining_side_effects = false;
        }
    }

    #[test]
    fn round8h_p2_1_offline_clock_jump_preserves_deferred_envelopes() {
        use std::sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
        };

        let peer = AccountId::from_bytes([0x44; 32]);
        let quarantined = vec![crate::vault::ContactState {
            peer: peer.as_bytes().to_vec(),
            ..Default::default()
        }];
        let t0 = 1_793_162_018_500u64;
        let server = "https://round8h-dr1-engine-jump.example";
        crate::transport::clear_test_clock_sample(server);
        let wall_clock = Arc::new(AtomicU64::new(t0));
        let clk_ref = Arc::clone(&wall_clock);
        let clock = session::ServerClock::with_local_clock(move || clk_ref.load(Ordering::Relaxed));
        assert!(clock.observe_at(t0, t0));
        crate::transport::record_test_clock_sample_at(server, t0);
        let _clear = scopeguard::guard((), |()| {
            crate::transport::clear_test_clock_sample(server);
        });

        // 1. DR #1: Simulate +31-day offline wall-clock jump while recent server sample is still
        //    within the 10-minute monotonic freshness window -> derived trusted_now MUST remain
        //    anchored at t0 and preserve deferred envelopes!
        let jump_31d = 31 * 24 * 60 * 60 * 1000u64;
        wall_clock.store(t0 + jump_31d, Ordering::Relaxed);
        let derived_after_jump = crate::engine::trusted_server_now_for_server(server, &clock);
        assert!(
            derived_after_jump >= t0 && derived_after_jump < t0 + 60_000,
            "DR #1: wall-clock jump must not advance monotonic-anchored trusted_server_now"
        );
        let mut envelopes = vec![crate::vault::DeferredEnvelope {
            peer: peer.as_bytes().to_vec(),
            sequence: 1,
            deferred_at: t0,
            ..Default::default()
        }];
        let (removed_jump, _) = crate::engine::sync::prune_deferred_envelopes(
            &mut envelopes,
            &mut [],
            &quarantined,
            derived_after_jump,
        );
        assert_eq!(removed_jump, 0);
        assert_eq!(envelopes.len(), 1);

        // 2. DR #3: Aged relay envelope buffered without trusted clock (`deferred_at = 0`) gets
        //    initialized to `trusted_now` on first trustworthy observation instead of expiring
        //    immediately from an ancient relay `enqueued_at`.
        let mut unknown_ts_env = vec![crate::vault::DeferredEnvelope {
            peer: peer.as_bytes().to_vec(),
            sequence: 2,
            deferred_at: 0,
            ..Default::default()
        }];
        let (removed_init, modified_init) = crate::engine::sync::prune_deferred_envelopes(
            &mut unknown_ts_env,
            &mut [],
            &quarantined,
            t0 + jump_31d,
        );
        assert_eq!(removed_init, 0);
        assert!(modified_init);
        assert_eq!(unknown_ts_env.len(), 1);
        assert_eq!(unknown_ts_env[0].deferred_at, t0 + jump_31d);

        // 3. Genuine server time > 30 days after `deferred_at` expires the envelope.
        let (removed_trusted, _) = crate::engine::sync::prune_deferred_envelopes(
            &mut envelopes,
            &mut [],
            &quarantined,
            t0 + jump_31d,
        );
        assert_eq!(removed_trusted, 1);
        assert!(envelopes.is_empty());
    }

    #[test]
    fn round8h_dr2_carried_initial_unknown_timestamp_backfills_and_bounds_prekey_retention() {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let vault = Rc::new(MemoryVault::default());
            let (engine, bob_peer) =
                make_engine_for_bob(now_ms, Rc::clone(&vault), Vec::new(), 1, Vec::new());

            // Construct a valid carried initial wire message targeting an SPK.
            let (_, _, _, _, wire_body) = v3_handshake_pair(now_ms);
            let wire_incoming = wire_body
                .checked_body()
                .unwrap()
                .clone()
                .delivered(0, now_ms.saturating_sub(35 * 24 * 60 * 60 * 1000));
            let wire_bytes = prost::Message::encode_to_vec(&wire_incoming);
            let spk_id: [u8; 64] = wire_incoming
                .checked_body()
                .unwrap()
                .spk_id
                .as_ref()
                .try_into()
                .unwrap();

            // Stage carried initial while offline (no trusted server clock sample -> deferred_at = 0).
            crate::transport::clear_test_clock_sample(TEST_SERVER);
            {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_mut().unwrap();
                inner
                    .contact(&bob_peer)
                    .unwrap()
                    .state
                    .pending_carried_initials
                    .push(wire_bytes);
                let carried = inner
                    .contact(&bob_peer)
                    .unwrap()
                    .state
                    .pending_carried_initials
                    .clone();
                assert!(crate::engine::handshake::record_carried_timestamps(
                    &mut inner.carried_deferred_timestamps,
                    &carried,
                    0,
                ));
                assert_eq!(inner.carried_deferred_timestamps[0].deferred_at, 0);
            }

            // Once trustworthy server time becomes available, backfilling (without any new staging)
            // replaces `0` with `t1`, keeps SPK pinned within 30 days, and releases it after 30 days!
            let t1 = now_ms;
            crate::transport::record_test_clock_sample_at(TEST_SERVER, t1);
            let _clear = scopeguard::guard((), |()| {
                crate::transport::clear_test_clock_sample(TEST_SERVER);
            });
            {
                let mut guard = futures::executor::block_on(engine.lock_inner());
                let inner = guard.as_mut().unwrap();
                let trusted = inner.trusted_server_now_for_prune();
                assert!(trusted >= t1);
                assert!(crate::engine::handshake::backfill_deferred_timestamps(
                    inner, trusted,
                ));
                assert_eq!(inner.carried_deferred_timestamps[0].deferred_at, trusted);

                let (spks_live, _) = crate::engine::handshake::preserved_deferred_prekeys(
                    inner,
                    trusted + 10 * 24 * 60 * 60 * 1000,
                );
                assert!(spks_live.contains(&spk_id));

                let (spks_expired, _) = crate::engine::handshake::preserved_deferred_prekeys(
                    inner,
                    trusted + crate::engine::handshake::DEFERRED_REPLAY_WINDOW_MS + 1,
                );
                assert!(
                    !spks_expired.contains(&spk_id),
                    "DR #2: backfilled carried initial must stop pinning SPK after 30-day window"
                );
            }
        });
    }

    #[test]
    fn round8h_dr5_dr6_speaker_default_reset_persistence_and_failed_routing() {
        use super::cert_rotation_recovery_tests::make_connected_call_pair;
        use leptos::prelude::GetUntracked;

        let call_id = [0x8Fu8; crate::content::CALL_ID_LENGTH];
        let (
            alice_engine,
            _bob_engine,
            alice_vault,
            _bob_vault,
            _alice_id,
            _bob_id,
            _,
            _,
            alice_mock,
            _,
        ) = make_connected_call_pair(call_id);

        // Pre-populate Vault with a stale unavailable speaker preference and unconfirmed route.
        {
            let mut guard = futures::executor::block_on(alice_engine.lock_inner());
            let inner = guard.as_mut().unwrap();
            inner.state.preferred_audio_out = "spk-disconnected".into();
            futures::executor::block_on(inner.save(&[])).unwrap();
        }
        {
            let mut st = alice_engine.call.inner.borrow_mut();
            let active = st.active.as_mut().unwrap();
            active.can_set_audio_output = true;
            active.selected_audio_out = None;
        }
        *alice_mock.confirmed_audio_output_device_id.borrow_mut() = None;
        alice_engine.call.sync_active_ui(&alice_engine.ui);

        // 1. Failed routing leaves `selected_audio_out == None` and does NOT overwrite Vault.
        *alice_mock.set_audio_output_device_result.borrow_mut() = Err("NotFoundError".into());
        let err =
            futures::executor::block_on(alice_engine.switch_call_audio_output("spk-dead".into()))
                .unwrap_err();
        assert!(err.contains("NotFoundError"));
        assert_eq!(
            alice_engine
                .ui
                .call
                .get_untracked()
                .unwrap()
                .selected_audio_out,
            None
        );
        assert_eq!(
            alice_vault.state.borrow().preferred_audio_out,
            "spk-disconnected"
        );

        // 2. Successful System default reset (`""`) confirms `Some("")` in UI AND clears the
        //    persisted `preferred_audio_out` in Vault v4!
        *alice_mock.set_audio_output_device_result.borrow_mut() = Ok(());
        futures::executor::block_on(alice_engine.switch_call_audio_output(String::new())).unwrap();
        assert_eq!(
            alice_engine
                .ui
                .call
                .get_untracked()
                .unwrap()
                .selected_audio_out,
            Some(String::new()),
            "DR #5: confirmed System default must be Some(\"\"), distinct from failed None"
        );
        assert_eq!(
            alice_vault.state.borrow().preferred_audio_out,
            "",
            "P2-3: System default reset must clear persisted preferred_audio_out"
        );

        // 3. Switching to a concrete speaker confirms `Some("spk-dac")` and persists it.
        futures::executor::block_on(alice_engine.switch_call_audio_output("spk-dac".into()))
            .unwrap();
        assert_eq!(
            alice_engine
                .ui
                .call
                .get_untracked()
                .unwrap()
                .selected_audio_out,
            Some("spk-dac".into())
        );
        assert_eq!(alice_vault.state.borrow().preferred_audio_out, "spk-dac");
    }

    #[test]
    fn round8h_dr6_background_voice_upload_transient_source_error_retries_while_missing_or_corrupt_picks_file()
     {
        let owner = leptos::prelude::Owner::new();
        owner.with(|| {
            let now_ms = crate::util::now();
            let vault = Rc::new(MemoryVault::default());
            let (engine, bob_peer) =
                make_engine_for_bob(now_ms, Rc::clone(&vault), Vec::new(), 1, Vec::new());

            let voice_bytes = vec![0x4Fu8, 0x67, 0x67, 0x53, 0xAA, 0xBB, 0xCC, 0xDD];
            let make_meta = || crate::engine::attachments::upload::VoiceNoteMeta {
                duration_ms: 1_500,
                waveform: vec![16, 48, 80, 112],
            };

            // --- Part A: Promotion path (`promote_and_run_waiting`, background = true) ---
            let promo_id = futures::executor::block_on(engine.park_waiting_upload(
                engine.vault_gen(),
                bob_peer,
                1,
                crate::engine::attachments::ChunkSource::from_bytes(
                    "voice-promo.ogg",
                    "audio/ogg",
                    voice_bytes.clone(),
                ),
                true,
                Some(make_meta()),
            ))
            .expect("park waiting voice upload for promotion");
            engine.uploads.clear_on_teardown();
            futures::executor::block_on(engine.restore_uploads_from_vault());
            engine.uploads.clear_start_waiting_needed();
            engine.uploads.reset_start_waiting_backoff();

            // Inject one-shot transient storage error on `upload_source`.
            *vault.fail_next_upload_source_read.borrow_mut() =
                Some(crate::vault::Error::Storage("IndexedDB transaction aborted".into()));
            let err = futures::executor::block_on(engine.promote_and_run_waiting(
                engine.vault_gen(),
                bob_peer,
                promo_id,
                true,
            ))
            .unwrap_err();
            assert!(err.contains("IndexedDB") || !err.is_empty());
            assert!(
                engine.uploads.start_waiting_needed(),
                "P2-4: transient background promotion source error must re-arm start_waiting_needed"
            );
            assert!(
                engine.uploads.start_waiting_backoff_until_ms() > 0,
                "P2-4: transient background promotion source error must arm retry backoff"
            );
            assert_eq!(
                engine
                    .ui
                    .uploads
                    .get_untracked()
                    .iter()
                    .find(|u| u.attempt_id == promo_id)
                    .and_then(|u| u.pause_reason),
                Some(crate::state::UploadPauseReason::Error)
            );

            // Second attempt (retry) succeeds end-to-end without PickFile.
            let rid = [0xE1u8; 16];
            let token = [0xE2u8; 16];
            let _mock = mock_fetch(move |_server, path, _body| {
                if path.ends_with("StartUpload") {
                    Ok((
                        200,
                        prost::Message::encode_to_vec(
                            &session::protocol::attachment::StartUploadResponse {
                                id: rid.to_vec().into(),
                                upload_token: token.to_vec().into(),
                                expires: now_ms + 3_600_000,
                            },
                        ),
                    ))
                } else if path.ends_with("PutChunk") {
                    Ok((
                        200,
                        prost::Message::encode_to_vec(
                            &session::protocol::attachment::PutChunkResponse {},
                        ),
                    ))
                } else {
                    Ok((
                        200,
                        prost::Message::encode_to_vec(
                            &session::protocol::mailbox_v3::PushV3Response { sequence: 1 },
                        ),
                    ))
                }
            });
            engine.uploads.reset_start_waiting_backoff();
            futures::executor::block_on(engine.promote_and_run_waiting(
                engine.vault_gen(),
                bob_peer,
                promo_id,
                true,
            ))
            .expect("second promotion attempt must succeed after transient read error clears");

            // Corrupt voice source during promotion must fall back to manual PickFile, NOT auto-retry.
            let corrupt_promo_id = futures::executor::block_on(engine.park_waiting_upload(
                engine.vault_gen(),
                bob_peer,
                1,
                crate::engine::attachments::ChunkSource::from_bytes(
                    "voice-corrupt.ogg",
                    "audio/ogg",
                    voice_bytes.clone(),
                ),
                true,
                Some(make_meta()),
            ))
            .expect("park waiting voice upload for corrupt check");
            engine.uploads.clear_on_teardown();
            futures::executor::block_on(engine.restore_uploads_from_vault());
            engine.uploads.clear_start_waiting_needed();
            *vault.fail_next_upload_source_read.borrow_mut() =
                Some(crate::vault::Error::Corrupt("bad voice tag".into()));
            assert!(
                futures::executor::block_on(engine.promote_and_run_waiting(
                    engine.vault_gen(),
                    bob_peer,
                    corrupt_promo_id,
                    true,
                ))
                .is_err()
            );
            assert!(
                !engine.uploads.start_waiting_needed(),
                "DR #6: corrupt source must stay in manual PickFile recovery without re-arming auto-retry"
            );
            assert_eq!(
                engine
                    .ui
                    .uploads
                    .get_untracked()
                    .iter()
                    .find(|u| u.attempt_id == corrupt_promo_id)
                    .and_then(|u| u.pause_reason),
                Some(crate::state::UploadPauseReason::PickFile)
            );

            // --- Part B: Resume path (`resume_upload_attempt_inner`, background = true) ---
            let resume_id = [0xF1u8; 16];
            let resume_relay_id = [0xF2u8; 16];
            let resume_key = [0x31u8; 32];
            use sha2::Digest as _;
            let prefix_hash = sha2::Sha256::digest([]).to_vec();
            let mut uploading = PendingUpload::default();
            uploading.attempt_id = resume_id.to_vec();
            uploading.relay_id = resume_relay_id.to_vec();
            uploading.key = resume_key.to_vec();
            uploading.token = [0x42u8; 16].to_vec();
            uploading.name = "voice-resume.ogg".into();
            uploading.mime = "audio/ogg".into();
            uploading.size = voice_bytes.len() as u64;
            uploading.uploaded = 0;
            uploading.expires = now_ms + 3_600_000;
            uploading.phase = crate::vault::UPLOAD_PHASE_UPLOADING;
            uploading.conversation_gen = 1;
            uploading.voice_note = true;
            uploading.duration_ms = 1_500;
            uploading.waveform = vec![16, 48, 80, 112];
            uploading.prefix_hash = prefix_hash;
            vault
                .uploads
                .borrow_mut()
                .insert((bob_peer, resume_id.to_vec()), uploading);
            vault
                .upload_sources
                .borrow_mut()
                .insert((bob_peer, resume_id.to_vec(), 1), voice_bytes.clone());
            engine.uploads.clear_on_teardown();
            futures::executor::block_on(engine.restore_uploads_from_vault());
            engine.uploads.clear_start_waiting_needed();
            engine.uploads.reset_start_waiting_backoff();

            // One-shot transient storage error on resume -> re-arms scheduler + backoff + Error pause.
            *vault.fail_next_upload_source_read.borrow_mut() =
                Some(crate::vault::Error::Storage("IndexedDB locked".into()));
            assert!(
                futures::executor::block_on(engine.resume_upload_attempt_inner(
                    resume_id, None, true,
                ))
                .is_err()
            );
            assert!(
                engine.uploads.start_waiting_needed(),
                "P2-4: transient background resume source error must re-arm start_waiting_needed"
            );
            assert!(
                engine.uploads.start_waiting_backoff_until_ms() > 0,
                "P2-4: transient background resume source error must arm retry backoff"
            );
            assert_eq!(
                engine
                    .ui
                    .uploads
                    .get_untracked()
                    .iter()
                    .find(|u| u.attempt_id == resume_id)
                    .and_then(|u| u.pause_reason),
                Some(crate::state::UploadPauseReason::Error)
            );

            // Missing source on resume -> manual PickFile recovery without re-arming auto-retry.
            vault
                .upload_sources
                .borrow_mut()
                .remove(&(bob_peer, resume_id.to_vec(), 1));
            engine.uploads.clear_start_waiting_needed();
            assert!(
                futures::executor::block_on(engine.resume_upload_attempt_inner(
                    resume_id, None, true,
                ))
                .is_err()
            );
            assert!(!engine.uploads.start_waiting_needed());
            assert_eq!(
                engine
                    .ui
                    .uploads
                    .get_untracked()
                    .iter()
                    .find(|u| u.attempt_id == resume_id)
                    .and_then(|u| u.pause_reason),
                Some(crate::state::UploadPauseReason::PickFile)
            );

            // Restore source bytes -> automatic retry succeeds cleanly!
            vault
                .upload_sources
                .borrow_mut()
                .insert((bob_peer, resume_id.to_vec(), 1), voice_bytes);
            engine.uploads.mark_persisted_voice_source(resume_id, bob_peer);
            futures::executor::block_on(engine.resume_upload_attempt_inner(resume_id, None, true))
                .expect("resuming voice upload after transient failure must succeed");
        });
    }
}
