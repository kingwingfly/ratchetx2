#![cfg(all(feature = "connect", feature = "server"))]

use protocol::handshake_v3::{OwnerBase, new_operation_id};
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};

use bytes::Bytes;
use party::{EncryptedMessage, Party};
use pq_identity::{
    AccountId, CERT_DIGEST_LENGTH, DEFAULT_CERT_TTL_MS, DelegationCert as IdentityCert,
    IkKemSecretKey, OpSecretKey, RootSecretKey, SUPERSEDED_CERT_RETENTION_MS,
};
use prost::Message as _;
use protocol::{
    Clock, ErrorKind, MAX_CLOCK_SKEW, NormalizedAudience, PROTOCOL_VERSION,
    auth::{AuthContext, CertVerifyCache, MemoryCertVerifyCache},
    connect::{CONTENT_TYPE, ConnectClient, LocalPost, ProcedureV3, handle_v3},
    handshake_v3::{
        AckInitialMessagesV3Request, CapabilityManifestV3, ClaimBundleV3Request,
        GetManifestV3Request, GetServerInfoV3Request, HandshakeV3Server, InitialBodyV3,
        ListInitialMessagesV3Request, LocalHandshakeV3, PublishV3Request, RefillPrekeysV3Request,
        SendInitialV3Request, SpkInstallV3, SpkUpdate,
    },
    limits::{MAX_INITIAL_MESSAGE_SIZE, MAX_INLINE_MESSAGE_SIZE},
    mailbox_v3::{
        AckMessagesV3Request, FetchSignedV3Request, LocalMailboxV3, MailboxV3Server,
        PEER_SLOT_ID_LENGTH, PushV3Request, RegisterWriteTokenV3Request, RevokeWriteTokenV3Request,
        WRITE_TOKEN_LENGTH, hash_write_token,
    },
    notify_v3::{SubscribeRequest, authenticate_subscription},
};
use storage::{HandshakeStoreV3, MailboxStoreV3, MemoryStore, NotifyStoreV3, WS_REPLAY_CAPACITY};
use x3dh::{InitialInnerPayload, LocalPrekeys};

const BASE_TIME: u64 = 1_700_000_000_000;
const SERVER_ID: &str = "relay.v3.test";

fn audience() -> NormalizedAudience {
    NormalizedAudience::parse("https://relay.v3.test:443/").unwrap()
}

/// Shared `MemoryStore` wrapper implementing the v3 `Local*` storage traits.
#[derive(Clone)]
struct SharedStore(Arc<MemoryStore>);

impl SharedStore {
    fn new() -> Self {
        Self(Arc::new(MemoryStore::default()))
    }
}

impl storage::LocalHandshakeStoreV3 for SharedStore {
    async fn publish_v3(
        &self,
        record: storage::PublishV3Record,
        now_ms: u64,
    ) -> storage::Result<storage::PublishV3Status> {
        HandshakeStoreV3::publish_v3(&*self.0, record, now_ms).await
    }

    async fn refill_prekeys_v3(
        &self,
        record: storage::RefillPrekeysV3Record,
        now_ms: u64,
    ) -> storage::Result<storage::RefillV3Status> {
        HandshakeStoreV3::refill_prekeys_v3(&*self.0, record, now_ms).await
    }

    async fn get_own_state_v3(
        &self,
        account_id: &AccountId,
        cert_seq: u64,
        operation_id: Option<[u8; 16]>,
    ) -> storage::Result<storage::owner::OwnerSnapshot> {
        HandshakeStoreV3::get_own_state_v3(&*self.0, account_id, cert_seq, operation_id).await
    }
    async fn get_identity_cert(
        &self,
        account_id: &AccountId,
    ) -> storage::Result<Option<storage::IdentityCertRecord>> {
        HandshakeStoreV3::get_identity_cert(&*self.0, account_id).await
    }

    async fn get_manifest_v3(
        &self,
        account_id: &AccountId,
        known_cert_seq: Option<u64>,
        requested_cert_seq: Option<u64>,
        now_ms: u64,
    ) -> storage::Result<Option<storage::ManifestV3View>> {
        HandshakeStoreV3::get_manifest_v3(
            &*self.0,
            account_id,
            known_cert_seq,
            requested_cert_seq,
            now_ms,
        )
        .await
    }

    async fn claim_bundle_v3(
        &self,
        account_id: &AccountId,
        known_cert_seq: Option<u64>,
        now_ms: u64,
    ) -> storage::Result<Option<storage::ClaimedBundleV3>> {
        HandshakeStoreV3::claim_bundle_v3(&*self.0, account_id, known_cert_seq, now_ms).await
    }

    async fn store_initial_v3(
        &self,
        initial_message: storage::StoredInitialMessageV3,
        limit: usize,
        now_ms: u64,
    ) -> storage::Result<storage::InitialDispositionV3> {
        HandshakeStoreV3::store_initial_v3(&*self.0, initial_message, limit, now_ms).await
    }

    async fn list_initial_messages_v3(
        &self,
        account_id: &AccountId,
        after_id: u64,
        max_bytes: usize,
        now_ms: u64,
    ) -> storage::Result<storage::InitialMessagePageV3> {
        HandshakeStoreV3::list_initial_messages_v3(
            &*self.0, account_id, after_id, max_bytes, now_ms,
        )
        .await
    }

    async fn ack_initial_messages_v3(
        &self,
        account_id: &AccountId,
        ids: &[u64],
        now_ms: u64,
    ) -> storage::Result<usize> {
        HandshakeStoreV3::ack_initial_messages_v3(&*self.0, account_id, ids, now_ms).await
    }

    async fn handshake_snapshot_v3(
        &self,
        account_id: &AccountId,
        now_ms: u64,
    ) -> storage::Result<storage::HandshakeSnapshotV3> {
        HandshakeStoreV3::handshake_snapshot_v3(&*self.0, account_id, now_ms).await
    }
}

impl storage::LocalMailboxStoreV3 for SharedStore {
    async fn push_v3(
        &self,
        recipient: &AccountId,
        token_hash: &storage::WriteTokenHash,
        header: Bytes,
        content: Bytes,
        carried_initial: Option<Bytes>,
        client_message_id: Option<[u8; 16]>,
        now_ms: u64,
    ) -> storage::Result<u64> {
        MailboxStoreV3::push_v3(
            &*self.0,
            recipient,
            token_hash,
            header,
            content,
            carried_initial,
            client_message_id,
            now_ms,
        )
        .await
    }

    async fn fetch_signed_v3(
        &self,
        recipient: &AccountId,
        after_sequence: u64,
        limit: u32,
        max_size: usize,
        ack_up_to_sequence: u64,
    ) -> storage::Result<storage::MailboxPageV3> {
        MailboxStoreV3::fetch_signed_v3(
            &*self.0,
            recipient,
            after_sequence,
            limit,
            max_size,
            ack_up_to_sequence,
        )
        .await
    }

    async fn ack_messages_v3(
        &self,
        recipient: &AccountId,
        up_to_sequence: u64,
    ) -> storage::Result<u64> {
        MailboxStoreV3::ack_messages_v3(&*self.0, recipient, up_to_sequence).await
    }

    async fn register_write_token_v3(
        &self,
        record: storage::RegisterWriteTokenV3Record,
        now_ms: u64,
    ) -> storage::Result<()> {
        MailboxStoreV3::register_write_token_v3(&*self.0, record, now_ms).await
    }

    async fn revoke_write_token_v3(
        &self,
        record: storage::RevokeWriteTokenV3Record,
        now_ms: u64,
    ) -> storage::Result<u32> {
        MailboxStoreV3::revoke_write_token_v3(&*self.0, record, now_ms).await
    }
}

impl storage::LocalNotifyStoreV3 for SharedStore {
    async fn get_notify_auth(
        &self,
        account_id: &AccountId,
    ) -> storage::Result<Option<storage::NotifyAuthRecord>> {
        NotifyStoreV3::get_notify_auth(&*self.0, account_id).await
    }

    async fn check_and_record_ws_nonce(
        &self,
        account_id: &AccountId,
        replay_key: &storage::WsReplayKey,
        timestamp: u64,
        skew_ms: u64,
        now_ms: u64,
    ) -> storage::Result<storage::WsNonceOutcome> {
        NotifyStoreV3::check_and_record_ws_nonce(
            &*self.0, account_id, replay_key, timestamp, skew_ms, now_ms,
        )
        .await
    }
}

struct InProcessV3 {
    handshake: HandshakeV3Server<SharedStore>,
    mailbox: MailboxV3Server<SharedStore>,
}

impl LocalPost for InProcessV3 {
    async fn post(&self, path: &str, body: Vec<u8>) -> protocol::Result<(u16, Vec<u8>)> {
        let Some(procedure) = ProcedureV3::from_path(path) else {
            return Ok((404, b"no such procedure".to_vec()));
        };
        let resp = handle_v3(
            &self.handshake,
            &self.mailbox,
            procedure,
            Some(CONTENT_TYPE),
            Bytes::from(body),
        )
        .await;
        Ok((resp.status, resp.body))
    }
}

/// Counting wrapper around `MemoryCertVerifyCache` to verify idempotent retry cache hits and
/// cheap-check short-circuiting.
#[derive(Debug, Default)]
struct CountingCache {
    inner: MemoryCertVerifyCache,
    hits: AtomicUsize,
    inserts: AtomicUsize,
}

impl CertVerifyCache for CountingCache {
    fn contains(&self, cert_digest: &[u8; CERT_DIGEST_LENGTH]) -> bool {
        let found = self.inner.contains(cert_digest);
        if found {
            self.hits.fetch_add(1, Ordering::Relaxed);
        }
        found
    }

    fn insert(&self, cert_digest: [u8; CERT_DIGEST_LENGTH]) {
        self.inserts.fetch_add(1, Ordering::Relaxed);
        self.inner.insert(cert_digest);
    }
}

struct TestAccount {
    root_sk: RootSecretKey,
    account_id: AccountId,
    op1: OpSecretKey,
    ik1: IkKemSecretKey,
    cert1: IdentityCert,
    op2: OpSecretKey,
    cert2: IdentityCert,
    cert2_equivocation: IdentityCert,
    op3: OpSecretKey,
    cert3: IdentityCert,
}

fn build_account(seed: u8) -> TestAccount {
    let root_sk = RootSecretKey::from_seeds(&[seed; 32], &[seed ^ 0x55; 32], &[seed ^ 0xAA; 32]);
    let account_id = root_sk.account_id();
    let op1 = OpSecretKey::from_seed(&[seed.wrapping_add(1); 32]);
    let op2 = OpSecretKey::from_seed(&[seed.wrapping_add(2); 32]);
    let op3 = OpSecretKey::from_seed(&[seed.wrapping_add(3); 32]);
    let ik1 = IkKemSecretKey::from_seed(&[seed.wrapping_add(11); 64]);
    let ik2 = IkKemSecretKey::from_seed(&[seed.wrapping_add(12); 64]);
    let ik3 = IkKemSecretKey::from_seed(&[seed.wrapping_add(13); 64]);
    let cert1 = IdentityCert::sign_with_opt_rand(
        &root_sk,
        &op1.public_key(),
        &ik1.public_key(),
        1,
        BASE_TIME,
        BASE_TIME + DEFAULT_CERT_TTL_MS,
        None,
    )
    .unwrap();
    let cert2 = IdentityCert::sign_with_opt_rand(
        &root_sk,
        &op2.public_key(),
        &ik2.public_key(),
        2,
        BASE_TIME,
        BASE_TIME + DEFAULT_CERT_TTL_MS,
        None,
    )
    .unwrap();
    // Same cert_seq = 2, different expires_at -> full-field equivocation!
    let cert2_equivocation = IdentityCert::sign_with_opt_rand(
        &root_sk,
        &op2.public_key(),
        &ik2.public_key(),
        2,
        BASE_TIME,
        BASE_TIME + DEFAULT_CERT_TTL_MS - 1_000,
        None,
    )
    .unwrap();
    let cert3 = IdentityCert::sign_with_opt_rand(
        &root_sk,
        &op3.public_key(),
        &ik3.public_key(),
        3,
        BASE_TIME,
        BASE_TIME + DEFAULT_CERT_TTL_MS,
        None,
    )
    .unwrap();
    TestAccount {
        root_sk,
        account_id,
        op1,
        ik1,
        cert1,
        op2,
        cert2,
        cert2_equivocation,
        op3,
        cert3,
    }
}

fn alice() -> &'static TestAccount {
    static ALICE: OnceLock<TestAccount> = OnceLock::new();
    ALICE.get_or_init(|| build_account(0x10))
}

fn bob() -> &'static TestAccount {
    static BOB: OnceLock<TestAccount> = OnceLock::new();
    BOB.get_or_init(|| build_account(0x20))
}

fn make_manifest(
    account_id: AccountId,
    op_sk: &OpSecretKey,
    cert_seq: u64,
    manifest_seq: u64,
    generation: u64,
    spk_id: &[u8; 64],
    now: u64,
) -> CapabilityManifestV3 {
    let mut manifest = CapabilityManifestV3 {
        version: PROTOCOL_VERSION,
        audience: SERVER_ID.into(),
        account_id: Bytes::copy_from_slice(account_id.as_bytes()),
        cert_seq,
        manifest_seq,
        generation,
        issued_at: now,
        expires_at: now + DEFAULT_CERT_TTL_MS,
        spk_id: Bytes::copy_from_slice(spk_id),
        signature: Bytes::new(),
    };
    manifest.sign(op_sk).unwrap();
    manifest
}

struct TestRig {
    clock_ms: Arc<AtomicU64>,
    store: SharedStore,
    cache: Arc<CountingCache>,
    client: ConnectClient<InProcessV3>,
}

impl TestRig {
    fn new() -> Self {
        let clock_ms = Arc::new(AtomicU64::new(BASE_TIME));
        let c = Arc::clone(&clock_ms);
        let clock = Clock::new(move || c.load(Ordering::Relaxed));
        let store = SharedStore::new();
        let cache = Arc::new(CountingCache::default());
        let gate = protocol::auth::AccountGate::new();
        let handshake = HandshakeV3Server::builder(store.clone())
            .server_id(audience())
            .clock(clock.clone())
            .cert_cache(cache.clone() as Arc<dyn CertVerifyCache>)
            .gate(gate.clone())
            .build();
        let mailbox = MailboxV3Server::builder(store.clone())
            .server_id(audience())
            .clock(clock)
            .gate(gate)
            .build();
        let client = ConnectClient::new(InProcessV3 { handshake, mailbox });
        Self {
            clock_ms,
            store,
            cache,
            client,
        }
    }

    fn set_now(&self, ms: u64) {
        self.clock_ms.store(ms, Ordering::Relaxed);
    }
}

#[tokio::test]
async fn full_inventory_rotation_fits_the_publish_wire_budget() {
    let rig = TestRig::new();
    let bob = bob();
    let mut keys = LocalPrekeys::new();
    let published = keys.generate(&bob.account_id, &bob.op1, 1).unwrap();
    let manifest = |signer, seq| {
        make_manifest(
            bob.account_id,
            signer,
            seq,
            seq,
            published.spk.generation,
            &published.spk.spk_id,
            BASE_TIME,
        )
    };
    let genesis = PublishV3Request::sign(
        &bob.op1,
        &audience(),
        BASE_TIME,
        &bob.cert1,
        manifest(&bob.op1, 1),
        SpkUpdate::Install((&published).into()),
        false,
        &[1; 32],
        new_operation_id().unwrap(),
        OwnerBase::genesis(),
    )
    .unwrap();
    let installed = rig.client.publish_v3(genesis).await.unwrap();
    assert_eq!((installed.remaining_opks, installed.live_batches), (1, 1));
    let batch = installed.batch.unwrap();
    assert_eq!(
        batch.merkle_root.as_ref(),
        published.opk_batch.as_ref().unwrap().merkle_root
    );

    let auth = AuthContext::new(&audience(), bob.account_id, 1, BASE_TIME);
    for _ in 1..protocol::limits::MAX_BATCH_RESIGNATURES {
        let batch = keys.add_opk_batch(&bob.account_id, &bob.op1, 1).unwrap();
        let request = RefillPrekeysV3Request::sign(
            &bob.op1,
            &auth,
            (&batch).into(),
            new_operation_id().unwrap(),
            OwnerBase::active(1, 1, batch.batch_id - 1),
        )
        .unwrap();
        rig.client.refill_prekeys_v3(request).await.unwrap();
    }
    let rotation = keys
        .resign_for_rotation(&bob.account_id, &bob.op1.public_key(), &bob.op2)
        .unwrap();
    assert_eq!(rotation.opk_batches.len(), 16);
    let request = PublishV3Request::sign(
        &bob.op2,
        &audience(),
        BASE_TIME,
        &bob.cert2,
        manifest(&bob.op2, 2),
        SpkUpdate::Resign((&rotation).into()),
        false,
        &[2; 32],
        new_operation_id().unwrap(),
        OwnerBase::active(1, 1, 16),
    )
    .unwrap();
    assert!(request.encoded_len() <= ProcedureV3::PublishV3.max_body());
    let reply = rig.client.publish_v3(request).await.unwrap();
    assert_eq!(reply.cert_seq, 2);
    assert_eq!(reply.cert_digest.as_ref(), bob.cert2.cert_digest());
    assert_eq!(
        (reply.remaining_opks, reply.live_batches, reply.batch),
        (16, 16, None)
    );

    let empty = keys.generate(&bob.account_id, &bob.op2, 0).unwrap();
    let request = PublishV3Request::sign(
        &bob.op2,
        &audience(),
        BASE_TIME,
        &bob.cert2,
        make_manifest(
            bob.account_id,
            &bob.op2,
            2,
            3,
            empty.spk.generation,
            &empty.spk.spk_id,
            BASE_TIME,
        ),
        SpkUpdate::Install((&empty).into()),
        false,
        &[3; 32],
        new_operation_id().unwrap(),
        OwnerBase::active(2, 2, 16),
    )
    .unwrap();
    let reply = rig.client.publish_v3(request).await.unwrap();
    assert_eq!(
        (reply.remaining_opks, reply.live_batches, reply.batch),
        (0, 0, None)
    );
}

#[tokio::test]
async fn publish_graceful_rotation_resign_revocation_manifest_lookup_and_cert_cache() {
    let rig = TestRig::new();
    let bob = bob();

    let info = rig
        .client
        .get_server_info_v3(GetServerInfoV3Request {})
        .await
        .unwrap();
    assert_eq!(info.server_id, SERVER_ID);
    assert_eq!(info.protocol_version, 3);
    assert_eq!(info.server_time, BASE_TIME);

    // 1. Initial publish (cert_seq = 1, gen = 1, batch 1 with 2 OPKs).
    let mut prekeys = LocalPrekeys::new();
    let gen1 = prekeys.generate(&bob.account_id, &bob.op1, 2).unwrap();
    let manifest1 = make_manifest(
        bob.account_id,
        &bob.op1,
        1,
        1,
        gen1.spk.generation,
        &gen1.spk.spk_id,
        BASE_TIME,
    );
    let nk1 = [0xA1; 32];
    let resp1 = rig
        .client
        .publish_v3(
            PublishV3Request::sign(
                &bob.op1,
                &audience(),
                BASE_TIME,
                &bob.cert1,
                manifest1.clone(),
                SpkUpdate::Install((&gen1).into()),
                false,
                &nk1,
                new_operation_id().unwrap(),
                OwnerBase::genesis(),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.notify_key_gen, 1);
    assert_eq!(resp1.cert_seq, 1);
    assert_eq!(rig.cache.inserts.load(Ordering::Relaxed), 1);

    // 2. RefillPrekeysV3 adds batch 2 to generation 1.
    let batch2 = prekeys.add_opk_batch(&bob.account_id, &bob.op1, 2).unwrap();
    let refill = rig
        .client
        .refill_prekeys_v3(
            RefillPrekeysV3Request::sign(
                &bob.op1,
                &AuthContext::new(&audience(), bob.account_id, 1, BASE_TIME),
                (&batch2).into(),
                new_operation_id().unwrap(),
                OwnerBase::active(1, 1, 1),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(refill.remaining_opks, 4);
    assert_eq!(refill.live_batches, 2);

    // 3. GetManifestV3 omits active cert when known_cert_seq == 1, includes when 0, and never
    //    exposes notify_key anywhere in the wire encoding.
    let view_full = rig
        .client
        .get_manifest_v3(GetManifestV3Request {
            account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
            known_cert_seq: 0,
            requested_cert_seq: 0,
        })
        .await
        .unwrap();
    assert_eq!(view_full.cert_seq, 1);
    assert_eq!(view_full.revoked_before_seq, 0);
    assert!(view_full.cert.is_some());
    assert!(view_full.requested_cert.is_none());
    let encoded_view = view_full.encode_to_vec();
    assert!(!encoded_view.windows(32).any(|w| w == nk1));

    let view_known = rig
        .client
        .get_manifest_v3(GetManifestV3Request {
            account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
            known_cert_seq: 1,
            requested_cert_seq: 0,
        })
        .await
        .unwrap();
    assert_eq!(view_known.cert_seq, 1);
    assert!(view_known.cert.is_none());

    // 4. Compromise revoke without advancing cert_seq is rejected.
    let resign1 = prekeys
        .resign_for_rotation(&bob.account_id, &bob.op1.public_key(), &bob.op1)
        .unwrap();
    let bad_revoke = rig
        .client
        .publish_v3(
            PublishV3Request::sign(
                &bob.op1,
                &audience(),
                BASE_TIME,
                &bob.cert1,
                make_manifest(
                    bob.account_id,
                    &bob.op1,
                    1,
                    2,
                    gen1.spk.generation,
                    &gen1.spk.spk_id,
                    BASE_TIME,
                ),
                SpkUpdate::Resign((&resign1).into()),
                true,
                &[0xA2; 32],
                new_operation_id().unwrap(),
                OwnerBase::active(1, 1, 2),
            )
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_revoke.kind(), ErrorKind::Malformed);

    // 5. Graceful rotation (cert_seq = 2, compromise_revoke = false) MUST re-sign every live OPK
    //    batch; missing batch 2 is rejected (and cert2 is cached on retry!).
    let rotation_time = BASE_TIME + 10_000;
    rig.set_now(rotation_time);
    let mut partial_resign = prekeys
        .resign_for_rotation(&bob.account_id, &bob.op1.public_key(), &bob.op2)
        .unwrap();
    partial_resign.opk_batches.pop();
    let missing_batch = rig
        .client
        .publish_v3(
            PublishV3Request::sign(
                &bob.op2,
                &audience(),
                rotation_time,
                &bob.cert2,
                make_manifest(
                    bob.account_id,
                    &bob.op2,
                    2,
                    2,
                    gen1.spk.generation,
                    &gen1.spk.spk_id,
                    rotation_time,
                ),
                SpkUpdate::Resign((&partial_resign).into()),
                false,
                &[0xA2; 32],
                new_operation_id().unwrap(),
                OwnerBase::active(1, 1, 2),
            )
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(missing_batch.kind(), ErrorKind::Malformed);
    assert_eq!(rig.cache.inserts.load(Ordering::Relaxed), 2);

    // Complete graceful rotation hits the verified cert digest cache (zero re-SLH-DSA verify!).
    let full_resign = prekeys
        .resign_for_rotation(&bob.account_id, &bob.op1.public_key(), &bob.op2)
        .unwrap();
    let resp2 = rig
        .client
        .publish_v3(
            PublishV3Request::sign(
                &bob.op2,
                &audience(),
                rotation_time,
                &bob.cert2,
                make_manifest(
                    bob.account_id,
                    &bob.op2,
                    2,
                    2,
                    gen1.spk.generation,
                    &gen1.spk.spk_id,
                    rotation_time,
                ),
                SpkUpdate::Resign((&full_resign).into()),
                false,
                &[0xA2; 32],
                new_operation_id().unwrap(),
                OwnerBase::active(1, 1, 2),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.notify_key_gen, 2);
    assert_eq!(resp2.cert_seq, 2);
    assert_eq!(rig.cache.hits.load(Ordering::Relaxed), 1);

    // ClaimBundleV3 returns bundle signed under new cert2 (including re-signed OPK batch proof!).
    let claimed = rig
        .client
        .claim_bundle_v3(ClaimBundleV3Request {
            account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
            known_cert_seq: 1,
        })
        .await
        .unwrap();
    assert_eq!(claimed.cert_seq, 2);
    assert!(claimed.cert.is_some());
    assert!(claimed.opk.is_some());
    let active_cert = claimed.active_cert().unwrap().unwrap();
    assert_eq!(active_cert, bob.cert2);
    let verified_bundle = claimed
        .verify_bundle(&live_cert(&active_cert, rotation_time), SERVER_ID)
        .unwrap();
    assert!(verified_bundle.raw().opk.is_some());

    // ClaimBundleV3 with known_cert_seq = 2 omits the 52 KB cert.
    let claimed_known = rig
        .client
        .claim_bundle_v3(ClaimBundleV3Request {
            account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
            known_cert_seq: 2,
        })
        .await
        .unwrap();
    assert!(claimed_known.cert.is_none());
    claimed_known
        .verify_bundle(&live_cert(&bob.cert2, rotation_time), SERVER_ID)
        .unwrap();

    // GetManifestV3(known_cert_seq = 2, requested_cert_seq = 1) omits active cert and returns
    // superseded cert 1 with `superseded_at == rotation_time`.
    let sup_view = rig
        .client
        .get_manifest_v3(GetManifestV3Request {
            account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
            known_cert_seq: 2,
            requested_cert_seq: 1,
        })
        .await
        .unwrap();
    assert!(sup_view.cert.is_none());
    let (req_cert, superseded_at) = sup_view.requested().unwrap().unwrap();
    assert_eq!(req_cert, bob.cert1);
    assert_eq!(superseded_at, Some(rotation_time));

    // 6. Cert rollback (cert1) and same-seq equivocation (cert2_equivocation) fail with typed
    //    CertEquivocation over Connect (BEFORE SLH-DSA verify -> no new cache inserts!).
    let inserts_before = rig.cache.inserts.load(Ordering::Relaxed);
    let rollback_err = rig
        .client
        .publish_v3(
            PublishV3Request::sign(
                &bob.op1,
                &audience(),
                rotation_time,
                &bob.cert1,
                make_manifest(
                    bob.account_id,
                    &bob.op1,
                    1,
                    3,
                    gen1.spk.generation,
                    &gen1.spk.spk_id,
                    rotation_time,
                ),
                SpkUpdate::Resign((&resign1).into()),
                false,
                &[0xA3; 32],
                new_operation_id().unwrap(),
                OwnerBase::active(2, 2, 2),
            )
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(rollback_err.kind(), ErrorKind::CertEquivocation);
    assert!(rollback_err.is_server_refusal());

    let equiv_err = rig
        .client
        .publish_v3(
            PublishV3Request::sign(
                &bob.op2,
                &audience(),
                rotation_time,
                &bob.cert2_equivocation,
                make_manifest(
                    bob.account_id,
                    &bob.op2,
                    2,
                    3,
                    gen1.spk.generation,
                    &gen1.spk.spk_id,
                    rotation_time,
                ),
                SpkUpdate::Resign((&full_resign).into()),
                false,
                &[0xA3; 32],
                new_operation_id().unwrap(),
                OwnerBase::active(2, 2, 2),
            )
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(equiv_err.kind(), ErrorKind::CertEquivocation);
    assert_eq!(rig.cache.inserts.load(Ordering::Relaxed), inserts_before);

    // 7. StaleCertSeq when signing a routine RPC under superseded cert_seq = 1.
    let stale_err = rig
        .client
        .list_initial_messages_v3(
            ListInitialMessagesV3Request::sign(
                &bob.op1,
                &AuthContext::new(&audience(), bob.account_id, 1, rotation_time),
                0,
                0,
            )
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(stale_err.kind(), ErrorKind::StaleCertSeq);
    assert!(stale_err.needs_resign());
    assert!(!stale_err.needs_cert_renewal());

    // Re-signing with active cert_seq = 2 succeeds.
    let listed = rig
        .client
        .list_initial_messages_v3(
            ListInitialMessagesV3Request::sign(
                &bob.op2,
                &AuthContext::new(&audience(), bob.account_id, 2, rotation_time),
                0,
                0,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert!(listed.messages.is_empty());

    // 8. Compromise revocation (cert_seq = 3, compromise_revoke = true) raises
    //    `revoked_before_seq = 3` and drops all superseded certs immediately.
    let revoke_time = rotation_time + 5_000;
    rig.set_now(revoke_time);
    let resign3 = prekeys
        .resign_for_rotation(&bob.account_id, &bob.op1.public_key(), &bob.op3)
        .unwrap();
    let resp3 = rig
        .client
        .publish_v3(
            PublishV3Request::sign(
                &bob.op3,
                &audience(),
                revoke_time,
                &bob.cert3,
                make_manifest(
                    bob.account_id,
                    &bob.op3,
                    3,
                    3,
                    gen1.spk.generation,
                    &gen1.spk.spk_id,
                    revoke_time,
                ),
                SpkUpdate::Resign((&resign3).into()),
                true,
                &[0xA4; 32],
                new_operation_id().unwrap(),
                OwnerBase::active(2, 2, 2),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp3.notify_key_gen, 3);
    assert_eq!(resp3.cert_seq, 3);

    for old_seq in [1, 2] {
        let view = rig
            .client
            .get_manifest_v3(GetManifestV3Request {
                account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
                known_cert_seq: 3,
                requested_cert_seq: old_seq,
            })
            .await
            .unwrap();
        assert_eq!(view.revoked_before_seq, 3);
        assert!(view.requested_cert.is_none());
    }

    // 9. Advance clock past cert3 expiry -> routine RPC returns CertExpired over Connect, and
    //    re-submitting cached cert3 STILL fails with CertExpired (freshness always rechecked!).
    let expired_time = bob.cert3.expires_at() + MAX_CLOCK_SKEW;
    rig.set_now(expired_time);
    let expired_rpc = rig
        .client
        .fetch_signed_v3(
            FetchSignedV3Request::sign(
                &bob.op3,
                &AuthContext::new(&audience(), bob.account_id, 3, expired_time),
                0,
                10,
                0,
                0,
            )
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(expired_rpc.kind(), ErrorKind::CertExpired);
    assert!(expired_rpc.needs_cert_renewal());
    assert!(!expired_rpc.needs_resign());

    // Even though cert3 is in `rig.cache`, freshness runs before cache lookup!
    let expired_publish = rig
        .client
        .publish_v3(
            PublishV3Request::sign(
                &bob.op3,
                &audience(),
                expired_time,
                &bob.cert3,
                make_manifest(
                    bob.account_id,
                    &bob.op3,
                    3,
                    4,
                    gen1.spk.generation,
                    &gen1.spk.spk_id,
                    expired_time,
                ),
                SpkUpdate::Resign((&resign3).into()),
                false,
                &[0xA5; 32],
                new_operation_id().unwrap(),
                OwnerBase::active(3, 3, 2),
            )
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(expired_publish.kind(), ErrorKind::CertExpired);
}

#[tokio::test]
async fn superseded_cert_expires_after_35_day_retention() {
    let rig = TestRig::new();
    let bob = bob();
    let mut prekeys = LocalPrekeys::new();
    let gen1 = prekeys.generate(&bob.account_id, &bob.op1, 1).unwrap();
    rig.client
        .publish_v3(
            PublishV3Request::sign(
                &bob.op1,
                &audience(),
                BASE_TIME,
                &bob.cert1,
                make_manifest(
                    bob.account_id,
                    &bob.op1,
                    1,
                    1,
                    gen1.spk.generation,
                    &gen1.spk.spk_id,
                    BASE_TIME,
                ),
                SpkUpdate::Install((&gen1).into()),
                false,
                &[0xB1; 32],
                new_operation_id().unwrap(),
                OwnerBase::genesis(),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    let rot_time = BASE_TIME + 1_000;
    rig.set_now(rot_time);
    let resign = prekeys
        .resign_for_rotation(&bob.account_id, &bob.op1.public_key(), &bob.op2)
        .unwrap();
    rig.client
        .publish_v3(
            PublishV3Request::sign(
                &bob.op2,
                &audience(),
                rot_time,
                &bob.cert2,
                make_manifest(
                    bob.account_id,
                    &bob.op2,
                    2,
                    2,
                    gen1.spk.generation,
                    &gen1.spk.spk_id,
                    rot_time,
                ),
                SpkUpdate::Resign((&resign).into()),
                false,
                &[0xB2; 32],
                new_operation_id().unwrap(),
                OwnerBase::active(1, 1, 1),
            )
            .unwrap(),
        )
        .await
        .unwrap();

    // Still present right before 35 days.
    rig.set_now(rot_time + SUPERSEDED_CERT_RETENTION_MS - 1);
    let before = rig
        .client
        .get_manifest_v3(GetManifestV3Request {
            account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
            known_cert_seq: 2,
            requested_cert_seq: 1,
        })
        .await
        .unwrap();
    assert!(before.requested_cert.is_some());

    // Gone at 35 days.
    rig.set_now(rot_time + SUPERSEDED_CERT_RETENTION_MS);
    let after = rig
        .client
        .get_manifest_v3(GetManifestV3Request {
            account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
            known_cert_seq: 2,
            requested_cert_seq: 1,
        })
        .await
        .unwrap();
    assert!(after.requested_cert.is_none());
}

#[tokio::test]
async fn real_x3dh_initial_delivery_byte_budgeted_listing_and_cert_by_reference() {
    let rig = TestRig::new();
    let alice = alice();
    let bob = bob();

    // Publish both Alice and Bob.
    let mut alice_prekeys = LocalPrekeys::new();
    let a_gen = alice_prekeys
        .generate(&alice.account_id, &alice.op1, 1)
        .unwrap();
    rig.client
        .publish_v3(
            PublishV3Request::sign(
                &alice.op1,
                &audience(),
                BASE_TIME,
                &alice.cert1,
                make_manifest(
                    alice.account_id,
                    &alice.op1,
                    1,
                    1,
                    a_gen.spk.generation,
                    &a_gen.spk.spk_id,
                    BASE_TIME,
                ),
                SpkUpdate::Install((&a_gen).into()),
                false,
                &[0xC1; 32],
                new_operation_id().unwrap(),
                OwnerBase::genesis(),
            )
            .unwrap(),
        )
        .await
        .unwrap();

    let mut bob_prekeys = LocalPrekeys::new();
    let b_gen = bob_prekeys.generate(&bob.account_id, &bob.op1, 3).unwrap();
    rig.client
        .publish_v3(
            PublishV3Request::sign(
                &bob.op1,
                &audience(),
                BASE_TIME,
                &bob.cert1,
                make_manifest(
                    bob.account_id,
                    &bob.op1,
                    1,
                    1,
                    b_gen.spk.generation,
                    &b_gen.spk.spk_id,
                    BASE_TIME,
                ),
                SpkUpdate::Install((&b_gen).into()),
                false,
                &[0xC2; 32],
                new_operation_id().unwrap(),
                OwnerBase::genesis(),
            )
            .unwrap(),
        )
        .await
        .unwrap();

    // Alice claims Bob's bundle and sends 3 real x3dh v3 initial messages (~11 KB each).
    let mut sent_ids = Vec::new();
    let mut first_entry_len = 0usize;
    let mut alice_boot0 = None;
    for i in 0..3u8 {
        let claimed = rig
            .client
            .claim_bundle_v3(ClaimBundleV3Request {
                account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
                known_cert_seq: if i == 0 { 0 } else { 1 },
            })
            .await
            .unwrap();
        let bundle = claimed
            .verify_bundle(&live_cert(&bob.cert1, BASE_TIME), SERVER_ID)
            .unwrap();
        let payload = vec![0x40 + i; 512];
        let init = bundle
            .initiate(&alice.cert1, &bob.root_sk.public_key(), SERVER_ID, &payload)
            .unwrap();
        let mut alice_party = Party::init_initiator(
            (*init.agreement.rk_0).into(),
            (*init.agreement.ck_a1).into(),
            (*init.agreement.hk_a1).into(),
            (*init.agreement.nhk_b1).into(),
            (*init.local_dk_a1_seed).into(),
            init.agreement.associated_data,
        )
        .unwrap();
        let first_msg = alice_party
            .encrypt(&init.inner_payload.encode().unwrap())
            .unwrap();
        if i == 0 {
            alice_boot0 = Some((alice_party, init.pending));
        }
        let wire_initial = InitialBodyV3::new(&init.message, first_msg);
        // Verify zero 50 KB cert inline: fits comfortably inside 24 KiB MAX_INITIAL_MESSAGE_SIZE!
        assert!(wire_initial.encoded_len() < 15_000);
        if i == 0 {
            first_entry_len = wire_initial.encoded_len();
        }
        let sent = rig
            .client
            .send_initial_v3(SendInitialV3Request {
                recipient_account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
                message: Some(wire_initial),
            })
            .await
            .unwrap();
        assert_eq!(sent.enqueued_at, BASE_TIME);
        sent_ids.push(sent.id);
    }

    // Alice rotates gracefully to cert2 AFTER sending her initials; Bob can still verify
    // Alice's in-flight initials via GetManifestV3(requested_cert_seq = 1)!
    let rot_time = BASE_TIME + 5_000;
    rig.set_now(rot_time);
    let a_resign = alice_prekeys
        .resign_for_rotation(&alice.account_id, &alice.op1.public_key(), &alice.op2)
        .unwrap();
    rig.client
        .publish_v3(
            PublishV3Request::sign(
                &alice.op2,
                &audience(),
                rot_time,
                &alice.cert2,
                make_manifest(
                    alice.account_id,
                    &alice.op2,
                    2,
                    2,
                    a_gen.spk.generation,
                    &a_gen.spk.spk_id,
                    rot_time,
                ),
                SpkUpdate::Resign((&a_resign).into()),
                false,
                &[0xC3; 32],
                new_operation_id().unwrap(),
                OwnerBase::active(1, 1, 1),
            )
            .unwrap(),
        )
        .await
        .unwrap();

    // Bob lists initials with a tight byte budget (~1.5 messages) -> paginates 1 per page with
    // `has_more = true`, then `has_more = false` on the last page!
    let budget = (first_entry_len + 500) as u32;
    let mut after_id = 0u64;
    let mut received = Vec::new();
    loop {
        let page = rig
            .client
            .list_initial_messages_v3(
                ListInitialMessagesV3Request::sign(
                    &bob.op1,
                    &AuthContext::new(&audience(), bob.account_id, 1, rot_time),
                    after_id,
                    budget,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(page.messages.len(), 1);
        after_id = page.messages[0].id;
        received.extend(page.messages);
        if !page.has_more {
            break;
        }
    }
    assert_eq!(received.len(), 3);
    assert_eq!(received.iter().map(|m| m.id).collect::<Vec<_>>(), sent_ids);

    // Bob accepts initial #0 end-to-end, fetching Alice's superseded cert1 by reference!
    let msg0 = received[0].checked_body().unwrap();
    let x3dh_init = x3dh::InitialMessage::try_from(msg0).unwrap();
    let prov = bob_prekeys
        .accept_provisional(&bob.root_sk.public_key(), SERVER_ID, &x3dh_init)
        .unwrap();
    let mut bob_party = Party::init_responder(
        (*prov.agreement().rk_0).into(),
        (*prov.agreement().ck_a1).into(),
        (*prov.agreement().hk_a1).into(),
        (*prov.agreement().nhk_b1).into(),
        prov.peer_ek_a1().as_slice(),
        prov.agreement().associated_data,
    )
    .unwrap();
    let inner_bytes = bob_party
        .decrypt(msg0.first_message.as_ref().unwrap())
        .unwrap();
    let inner = InitialInnerPayload::decode(&inner_bytes).unwrap();
    assert_eq!(inner.cert_seq_a, 1);
    assert_eq!(inner.user_payload, vec![0x40; 512]);

    // Fetch Alice's cert_seq 1 via GetManifestV3 and verify against enqueued_at & superseded_at!
    let alice_view = rig
        .client
        .get_manifest_v3(GetManifestV3Request {
            account_id: msg0.sender_account_id.clone(),
            known_cert_seq: 0,
            requested_cert_seq: inner.cert_seq_a,
        })
        .await
        .unwrap();
    let (cert_a, sup_at) = alice_view.requested().unwrap().unwrap();
    let evidence = x3dh::CertAtEnqueue::verify(
        &cert_a,
        &alice.account_id,
        Some(&alice.root_sk.public_key()),
        None,
        received[0].enqueued_at,
        alice_view.revoked_before_seq,
        sup_at,
    )
    .unwrap();
    let bob_ch = prov.issue_challenge(inner, &evidence).unwrap();
    let flight2_wire = bob_party.encrypt(&bob_ch.challenge.encode()).unwrap();
    let mut bob_auth_party = Party::init_initiator(
        (*bob_ch.agreement.rk_0).into(),
        (*bob_ch.agreement.ck_b1).into(),
        (*bob_ch.agreement.hk_b1).into(),
        (*bob_ch.agreement.nhk_a2).into(),
        (*bob_ch.local_dk_b2_seed).into(),
        bob_ch.agreement.associated_data,
    )
    .unwrap();
    let (mut alice_boot_party, alice_pending) = alice_boot0.unwrap();
    let ch_bytes = alice_boot_party.decrypt(&flight2_wire).unwrap();
    let decoded_ch = x3dh::HandshakeChallenge::decode(&ch_bytes).unwrap();
    let alice_done = alice_pending
        .complete_challenge(&alice.ik1, &decoded_ch)
        .unwrap();
    let mut alice_auth_party = Party::init_responder(
        (*alice_done.agreement.rk_0).into(),
        (*alice_done.agreement.ck_b1).into(),
        (*alice_done.agreement.hk_b1).into(),
        (*alice_done.agreement.nhk_a2).into(),
        alice_done.peer_ek_b2.as_slice(),
        alice_done.agreement.associated_data,
    )
    .unwrap();
    let flight3_wire = alice_auth_party
        .encrypt(&alice_done.confirm.encode())
        .unwrap();
    let cf_bytes = bob_auth_party.decrypt(&flight3_wire).unwrap();
    let decoded_cf = x3dh::HandshakeConfirm::decode(&cf_bytes).unwrap();
    let accepted = bob_ch.pending.verify_confirm(&decoded_cf).unwrap();
    bob_prekeys.confirm(accepted).unwrap();

    // Ack all 3 initial messages.
    let acked = rig
        .client
        .ack_initial_messages_v3(
            AckInitialMessagesV3Request::sign(
                &bob.op1,
                &AuthContext::new(&audience(), bob.account_id, 1, rot_time),
                sent_ids,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(acked.deleted, 3);

    // Oversized initial (> 24 KiB) is rejected.
    let mut huge = msg0.clone();
    huge.first_message.as_mut().unwrap().content = Bytes::from(vec![0; MAX_INITIAL_MESSAGE_SIZE]);
    let err = rig
        .client
        .send_initial_v3(SendInitialV3Request {
            recipient_account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
            message: Some(huge),
        })
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::LimitExceeded);
}

#[tokio::test]
async fn mailbox_push_carried_initial_fetch_prefix_ack_and_write_token_revocation() {
    let rig = TestRig::new();
    let bob = bob();

    let mut prekeys = LocalPrekeys::new();
    let gen1 = prekeys.generate(&bob.account_id, &bob.op1, 1).unwrap();
    rig.client
        .publish_v3(
            PublishV3Request::sign(
                &bob.op1,
                &audience(),
                BASE_TIME,
                &bob.cert1,
                make_manifest(
                    bob.account_id,
                    &bob.op1,
                    1,
                    1,
                    gen1.spk.generation,
                    &gen1.spk.spk_id,
                    BASE_TIME,
                ),
                SpkUpdate::Install((&gen1).into()),
                false,
                &[0xD1; 32],
                new_operation_id().unwrap(),
                OwnerBase::genesis(),
            )
            .unwrap(),
        )
        .await
        .unwrap();

    let token = [0x42; WRITE_TOKEN_LENGTH];
    let token_hash = hash_write_token(&token);
    let slot = [0x99; PEER_SLOT_ID_LENGTH];

    // Unauthorized PushV3 fails with WriteTokenRejected over Connect (409 "aborted").
    let unauth = rig
        .client
        .push_v3(PushV3Request {
            recipient_account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
            message: Some(EncryptedMessage {
                header: Bytes::from_static(b"hdr"),
                content: Bytes::from_static(b"body"),
            }),
            initial_message: None,
            client_message_id: Bytes::from_static(&[1; 16]),
            write_token: Bytes::copy_from_slice(&token),
        })
        .await
        .unwrap_err();
    assert_eq!(unauth.kind(), ErrorKind::WriteTokenRejected);
    assert!(unauth.is_server_refusal());

    // Register write token.
    rig.client
        .register_write_token_v3(
            RegisterWriteTokenV3Request::sign(
                &bob.op1,
                &AuthContext::new(&audience(), bob.account_id, 1, BASE_TIME),
                &slot,
                &token_hash,
                1,
                true,
            )
            .unwrap(),
        )
        .await
        .unwrap();

    // PushV3 carrying BOTH a large inline message (~60 KiB <= 64 KiB) AND a carried
    // InitialBodyV3 (~12 KiB <= 24 KiB; combined ~72 KiB fits cleanly inside 96 KiB max_body!).
    let carried = InitialBodyV3 {
        version: PROTOCOL_VERSION,
        sender_account_id: Bytes::copy_from_slice(alice().account_id.as_bytes()),
        manifest_digest: Bytes::from_static(&[2; 64]),
        spk_id: Bytes::copy_from_slice(&gen1.spk.spk_id),
        ct_spk: Bytes::from(vec![3; 1568]),
        opk_id: Bytes::new(),
        ct_opk: Bytes::new(),
        ek_a1: Bytes::from(vec![4; 1568]),
        first_message: Some(EncryptedMessage {
            header: Bytes::from(vec![5; 3200]),
            content: Bytes::from(vec![6; 5000]),
        }),
    };
    let carried_digest = carried.carried_digest();
    let pushed1 = rig
        .client
        .push_v3(PushV3Request {
            recipient_account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
            message: Some(EncryptedMessage {
                header: Bytes::from(vec![0x11; 3200]),
                content: Bytes::from(vec![0x22; MAX_INLINE_MESSAGE_SIZE - 4000]),
            }),
            initial_message: Some(carried),
            client_message_id: Bytes::from_static(&[7; 16]),
            write_token: Bytes::copy_from_slice(&token),
        })
        .await
        .unwrap();
    assert_eq!(pushed1.sequence, 1);

    // Idempotent retry with same client_message_id returns sequence 1 without duplicating.
    let pushed1_dup = rig
        .client
        .push_v3(PushV3Request {
            recipient_account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
            message: Some(EncryptedMessage {
                header: Bytes::from_static(b"h"),
                content: Bytes::from_static(b"c"),
            }),
            initial_message: None,
            client_message_id: Bytes::from_static(&[7; 16]),
            write_token: Bytes::copy_from_slice(&token),
        })
        .await
        .unwrap();
    assert_eq!(pushed1_dup.sequence, 1);

    // Push a second message.
    let pushed2 = rig
        .client
        .push_v3(PushV3Request {
            recipient_account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
            message: Some(EncryptedMessage {
                header: Bytes::from_static(b"hdr2"),
                content: Bytes::from_static(b"body2"),
            }),
            initial_message: None,
            client_message_id: Bytes::from_static(&[8; 16]),
            write_token: Bytes::copy_from_slice(&token),
        })
        .await
        .unwrap();
    assert_eq!(pushed2.sequence, 2);

    // FetchSignedV3 returns both messages; carried initial carries relay-assigned enqueued_at!
    let page1 = rig
        .client
        .fetch_signed_v3(
            FetchSignedV3Request::sign(
                &bob.op1,
                &AuthContext::new(&audience(), bob.account_id, 1, BASE_TIME),
                0,
                10,
                0,
                0,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page1.messages.len(), 2);
    assert!(!page1.has_more);
    assert_eq!(page1.messages[0].token_hash.as_ref(), &token_hash);
    let got_carried = page1.messages[0].initial_message.as_ref().unwrap();
    assert_eq!(page1.messages[0].enqueued_at, BASE_TIME);
    assert_eq!(got_carried.carried_digest(), carried_digest);

    // Piggybacked prefix ACK on FetchSignedV3 atomically deletes sequence <= 1 before reading.
    let page2 = rig
        .client
        .fetch_signed_v3(
            FetchSignedV3Request::sign(
                &bob.op1,
                &AuthContext::new(&audience(), bob.account_id, 1, BASE_TIME),
                0,
                10,
                0,
                1,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page2.messages.len(), 1);
    assert_eq!(page2.messages[0].sequence, 2);

    // Explicit AckMessagesV3 deletes sequence 2.
    let acked = rig
        .client
        .ack_messages_v3(
            AckMessagesV3Request::sign(
                &bob.op1,
                &AuthContext::new(&audience(), bob.account_id, 1, BASE_TIME),
                2,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(acked.deleted, 1);

    // RevokeWriteTokenV3 revokes token and raises floor to 5.
    let rev = rig
        .client
        .revoke_write_token_v3(
            RevokeWriteTokenV3Request::sign(
                &bob.op1,
                &AuthContext::new(&audience(), bob.account_id, 1, BASE_TIME),
                &slot,
                None,
                5,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rev.revoked, 1);

    // Re-registering with version <= 5 fails with StaleVersion; pushing with revoked token fails.
    let stale_ver = rig
        .client
        .register_write_token_v3(
            RegisterWriteTokenV3Request::sign(
                &bob.op1,
                &AuthContext::new(&audience(), bob.account_id, 1, BASE_TIME),
                &slot,
                &token_hash,
                5,
                true,
            )
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(stale_ver.kind(), ErrorKind::StaleVersion);

    let rejected_after_revoke = rig
        .client
        .push_v3(PushV3Request {
            recipient_account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
            message: Some(EncryptedMessage {
                header: Bytes::from_static(b"hdr3"),
                content: Bytes::from_static(b"body3"),
            }),
            initial_message: None,
            client_message_id: Bytes::from_static(&[9; 16]),
            write_token: Bytes::copy_from_slice(&token),
        })
        .await
        .unwrap_err();
    assert_eq!(rejected_after_revoke.kind(), ErrorKind::WriteTokenRejected);
}

#[tokio::test]
async fn notify_v3_auth_replay_rotation_and_capacity_enforcement() {
    let rig = TestRig::new();
    let bob = bob();
    let aud = audience();

    // Unknown account rejected with InvalidSignature (401) without allocating replay state.
    let unknown_req =
        SubscribeRequest::sign(&[0x55; 32], 1, &bob.account_id, &aud, BASE_TIME).unwrap();
    assert_eq!(
        authenticate_subscription(&rig.store, &unknown_req, &aud, BASE_TIME)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidSignature
    );

    // Publish with notify_key #1 (notify_key_gen = 1).
    let mut prekeys = LocalPrekeys::new();
    let gen1 = prekeys.generate(&bob.account_id, &bob.op1, 1).unwrap();
    let nk1 = [0xE1; 32];
    rig.client
        .publish_v3(
            PublishV3Request::sign(
                &bob.op1,
                &aud,
                BASE_TIME,
                &bob.cert1,
                make_manifest(
                    bob.account_id,
                    &bob.op1,
                    1,
                    1,
                    gen1.spk.generation,
                    &gen1.spk.spk_id,
                    BASE_TIME,
                ),
                SpkUpdate::Install((&gen1).into()),
                false,
                &nk1,
                new_operation_id().unwrap(),
                OwnerBase::genesis(),
            )
            .unwrap(),
        )
        .await
        .unwrap();

    // Valid future-dated subscription within clock skew succeeds once, then replay is rejected
    // through `timestamp + MAX_CLOCK_SKEW`!
    let future_ts = BASE_TIME + 60_000;
    let req =
        SubscribeRequest::sign_with_nonce(&nk1, 1, &bob.account_id, &aud, future_ts, [0x77; 16])
            .unwrap();
    let sub = authenticate_subscription(&rig.store, &req, &aud, BASE_TIME)
        .await
        .unwrap();
    assert_eq!(sub.account_id, bob.account_id);
    assert_eq!(sub.notify_key_gen, 1);

    // Immediate replay rejected.
    assert_eq!(
        authenticate_subscription(&rig.store, &req, &aud, BASE_TIME)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidSignature
    );
    // Still rejected at `future_ts + MAX_CLOCK_SKEW` (entry lives through `timestamp + skew`).
    assert_eq!(
        authenticate_subscription(&rig.store, &req, &aud, future_ts + MAX_CLOCK_SKEW)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidSignature
    );

    // Rotating PublishV3 installs nk2 at notify_key_gen = 2 -> old nk1/gen1 immediately rejected.
    let nk2 = [0xE2; 32];
    let gen2 = prekeys.generate(&bob.account_id, &bob.op1, 1).unwrap();
    let pub2 = rig
        .client
        .publish_v3(
            PublishV3Request::sign(
                &bob.op1,
                &aud,
                BASE_TIME,
                &bob.cert1,
                make_manifest(
                    bob.account_id,
                    &bob.op1,
                    1,
                    2,
                    gen2.spk.generation,
                    &gen2.spk.spk_id,
                    BASE_TIME,
                ),
                SpkUpdate::Install(SpkInstallV3::from(&gen2)),
                false,
                &nk2,
                new_operation_id().unwrap(),
                OwnerBase::active(1, 1, 1),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pub2.notify_key_gen, 2);

    let stale_nk1 = SubscribeRequest::sign(&nk1, 1, &bob.account_id, &aud, BASE_TIME).unwrap();
    assert_eq!(
        authenticate_subscription(&rig.store, &stale_nk1, &aud, BASE_TIME)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidSignature
    );
    let fresh_nk2 = SubscribeRequest::sign(&nk2, 2, &bob.account_id, &aud, BASE_TIME).unwrap();
    let sub2 = authenticate_subscription(&rig.store, &fresh_nk2, &aud, BASE_TIME)
        .await
        .unwrap();
    assert_eq!(sub2.notify_key_gen, 2);

    // Capacity overflow (256 live replay entries -> 257th rejected with LimitExceeded without
    // evicting live entries). We already have 2 live entries recorded above.
    for i in 2..WS_REPLAY_CAPACITY {
        let mut nonce = [0u8; 16];
        nonce[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let r = SubscribeRequest::sign_with_nonce(&nk2, 2, &bob.account_id, &aud, BASE_TIME, nonce)
            .unwrap();
        authenticate_subscription(&rig.store, &r, &aud, BASE_TIME)
            .await
            .unwrap();
    }
    let overflow =
        SubscribeRequest::sign_with_nonce(&nk2, 2, &bob.account_id, &aud, BASE_TIME, [0xFF; 16])
            .unwrap();
    assert_eq!(
        authenticate_subscription(&rig.store, &overflow, &aud, BASE_TIME)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::LimitExceeded
    );
    // Original live entry (`fresh_nk2`) was NOT evicted and is still rejected as a replay!
    assert_eq!(
        authenticate_subscription(&rig.store, &fresh_nk2, &aud, BASE_TIME)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidSignature
    );
}

#[tokio::test]
async fn publish_runs_cheap_and_mldsa_checks_before_slh_dsa_and_push_enforces_exact_caps() {
    let rig = TestRig::new();
    let bob = bob();
    let aud = audience();
    let mut prekeys = LocalPrekeys::new();
    let gen1 = prekeys.generate(&bob.account_id, &bob.op1, 2).unwrap();

    // Helper: cert with all-zero bogus SLH-DSA signature (49,856 bytes).
    let bogus_sig = vec![0u8; pq_identity::ROOT_SIGNATURE_LENGTH];

    // 1. Expired cert with bogus SLH-DSA sig -> CertExpired (cheap check ran before SLH-DSA!).
    let expired_bogus_cert = IdentityCert::from_raw_parts(
        PROTOCOL_VERSION,
        bob.root_sk.public_key().as_bytes(),
        bob.op1.public_key().as_bytes(),
        bob.cert1.ik_kem_pk_bytes(),
        1,
        BASE_TIME - DEFAULT_CERT_TTL_MS - MAX_CLOCK_SKEW - 1_000,
        BASE_TIME - MAX_CLOCK_SKEW - 1_000,
        &bogus_sig,
    )
    .unwrap();
    let err = rig
        .client
        .publish_v3(
            PublishV3Request::sign(
                &bob.op1,
                &aud,
                BASE_TIME,
                &expired_bogus_cert,
                make_manifest(
                    bob.account_id,
                    &bob.op1,
                    1,
                    1,
                    gen1.spk.generation,
                    &gen1.spk.spk_id,
                    BASE_TIME,
                ),
                SpkUpdate::Install((&gen1).into()),
                false,
                &[0xF1; 32],
                new_operation_id().unwrap(),
                OwnerBase::genesis(),
            )
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::CertExpired);
    assert_eq!(rig.cache.inserts.load(Ordering::Relaxed), 0);

    // 2. AccountId mismatch with bogus SLH-DSA sig -> Malformed (cheap check ran before SLH-DSA!).
    let live_bogus_cert = IdentityCert::from_raw_parts(
        PROTOCOL_VERSION,
        bob.root_sk.public_key().as_bytes(),
        bob.op1.public_key().as_bytes(),
        bob.cert1.ik_kem_pk_bytes(),
        1,
        BASE_TIME,
        BASE_TIME + DEFAULT_CERT_TTL_MS,
        &bogus_sig,
    )
    .unwrap();
    let mut wrong_acct_req = PublishV3Request::sign(
        &bob.op1,
        &aud,
        BASE_TIME,
        &live_bogus_cert,
        make_manifest(
            bob.account_id,
            &bob.op1,
            1,
            1,
            gen1.spk.generation,
            &gen1.spk.spk_id,
            BASE_TIME,
        ),
        SpkUpdate::Install((&gen1).into()),
        false,
        &[0xF2; 32],
        new_operation_id().unwrap(),
        OwnerBase::genesis(),
    )
    .unwrap();
    wrong_acct_req.account_id = Bytes::copy_from_slice(alice().account_id.as_bytes());
    let err = rig.client.publish_v3(wrong_acct_req).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Malformed);
    assert_eq!(rig.cache.inserts.load(Ordering::Relaxed), 0);

    // 3. Valid cheap checks & ML-DSA sigs, bogus SLH-DSA sig -> InvalidSignature, never cached.
    let err = rig
        .client
        .publish_v3(
            PublishV3Request::sign(
                &bob.op1,
                &aud,
                BASE_TIME,
                &live_bogus_cert,
                make_manifest(
                    bob.account_id,
                    &bob.op1,
                    1,
                    1,
                    gen1.spk.generation,
                    &gen1.spk.spk_id,
                    BASE_TIME,
                ),
                SpkUpdate::Install((&gen1).into()),
                false,
                &[0xF3; 32],
                new_operation_id().unwrap(),
                OwnerBase::genesis(),
            )
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidSignature);
    assert_eq!(rig.cache.inserts.load(Ordering::Relaxed), 0);

    // 4. Valid cert, tampered SPK sig -> rejected BEFORE SLH-DSA verify (cache inserts stay 0!).
    let mut bad_gen = gen1.clone();
    let mut spk_sig = bad_gen.spk.signature.to_vec();
    spk_sig[0] ^= 1;
    bad_gen.spk.signature = pq_identity::OpSignature::from_slice(&spk_sig).unwrap();
    let err = rig
        .client
        .publish_v3(
            PublishV3Request::sign(
                &bob.op1,
                &aud,
                BASE_TIME,
                &bob.cert1,
                make_manifest(
                    bob.account_id,
                    &bob.op1,
                    1,
                    1,
                    gen1.spk.generation,
                    &gen1.spk.spk_id,
                    BASE_TIME,
                ),
                SpkUpdate::Install((&bad_gen).into()),
                false,
                &[0xF4; 32],
                new_operation_id().unwrap(),
                OwnerBase::genesis(),
            )
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidSignature);
    assert_eq!(rig.cache.inserts.load(Ordering::Relaxed), 0);

    // 5. Publish validly, register write token, and verify exact PushV3 size caps:
    //    64 KiB inline + ~20 KiB carried initial <= 88 KiB succeeds, while > 64 KiB inline fails.
    rig.client
        .publish_v3(
            PublishV3Request::sign(
                &bob.op1,
                &aud,
                BASE_TIME,
                &bob.cert1,
                make_manifest(
                    bob.account_id,
                    &bob.op1,
                    1,
                    1,
                    gen1.spk.generation,
                    &gen1.spk.spk_id,
                    BASE_TIME,
                ),
                SpkUpdate::Install((&gen1).into()),
                false,
                &[0xF5; 32],
                new_operation_id().unwrap(),
                OwnerBase::genesis(),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    let token = [0x33; WRITE_TOKEN_LENGTH];
    let token_hash = hash_write_token(&token);
    rig.client
        .register_write_token_v3(
            RegisterWriteTokenV3Request::sign(
                &bob.op1,
                &AuthContext::new(&aud, bob.account_id, 1, BASE_TIME),
                &[0x77; PEER_SLOT_ID_LENGTH],
                &token_hash,
                1,
                true,
            )
            .unwrap(),
        )
        .await
        .unwrap();

    // Exact 64 KiB header+content + ~20 KiB carried initial succeeds!
    let carried_ok = InitialBodyV3 {
        version: PROTOCOL_VERSION,
        sender_account_id: Bytes::copy_from_slice(alice().account_id.as_bytes()),
        manifest_digest: Bytes::from_static(&[2; 64]),
        spk_id: Bytes::copy_from_slice(&gen1.spk.spk_id),
        ct_spk: Bytes::from(vec![3; 1568]),
        opk_id: Bytes::new(),
        ct_opk: Bytes::new(),
        ek_a1: Bytes::from(vec![4; 1568]),
        first_message: Some(EncryptedMessage {
            header: Bytes::from(vec![5; 3200]),
            content: Bytes::from(vec![6; 12_000]),
        }),
    };
    assert!(carried_ok.encoded_len() <= MAX_INITIAL_MESSAGE_SIZE);
    let seq = rig
        .client
        .push_v3(PushV3Request {
            recipient_account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
            message: Some(EncryptedMessage {
                header: Bytes::from(vec![1; 4096]),
                content: Bytes::from(vec![2; MAX_INLINE_MESSAGE_SIZE - 4096]),
            }),
            initial_message: Some(carried_ok.clone()),
            client_message_id: Bytes::from_static(&[1; 16]),
            write_token: Bytes::copy_from_slice(&token),
        })
        .await
        .unwrap();
    assert_eq!(seq.sequence, 1);

    // 64 KiB + 1 byte inline message fails with LimitExceeded.
    let too_big_inline = rig
        .client
        .push_v3(PushV3Request {
            recipient_account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
            message: Some(EncryptedMessage {
                header: Bytes::from(vec![1; 4096]),
                content: Bytes::from(vec![2; MAX_INLINE_MESSAGE_SIZE - 4095]),
            }),
            initial_message: None,
            client_message_id: Bytes::from_static(&[2; 16]),
            write_token: Bytes::copy_from_slice(&token),
        })
        .await
        .unwrap_err();
    assert_eq!(too_big_inline.kind(), ErrorKind::LimitExceeded);

    // Carried initial with an invalid version fails with Malformed.
    let mut stamped = carried_ok;
    stamped.version = 2;
    let bad_carried = rig
        .client
        .push_v3(PushV3Request {
            recipient_account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
            message: Some(EncryptedMessage {
                header: Bytes::from_static(b"h"),
                content: Bytes::from_static(b"c"),
            }),
            initial_message: Some(stamped),
            client_message_id: Bytes::from_static(&[3; 16]),
            write_token: Bytes::copy_from_slice(&token),
        })
        .await
        .unwrap_err();
    assert_eq!(bad_carried.kind(), ErrorKind::Malformed);
}

fn live_cert(
    cert: &pq_identity::DelegationCert,
    now: u64,
) -> pq_identity::manifest::VerifiedLiveCert {
    pq_identity::manifest::VerifiedLiveCert::verify(
        cert,
        &cert.root_pk(),
        &cert.account_id(),
        None,
        now,
    )
    .unwrap()
}

#[tokio::test]
async fn owner_retries_recover_receipts_across_partial_and_exhausted_batches() {
    use protocol::handshake_v3::{GetOwnStateV3Request, notify_key_commitment};
    let rig = TestRig::new();
    let bob = bob();
    let mut keys = LocalPrekeys::new();
    let spk = keys.generate(&bob.account_id, &bob.op1, 0).unwrap();
    let m = make_manifest(
        bob.account_id,
        &bob.op1,
        1,
        1,
        1,
        &spk.spk.spk_id,
        BASE_TIME,
    );
    let id = new_operation_id().unwrap();
    let publish = |time, key| {
        PublishV3Request::sign(
            &bob.op1,
            &audience(),
            time,
            &bob.cert1,
            m.clone(),
            SpkUpdate::Install((&spk).into()),
            false,
            &key,
            id,
            OwnerBase::genesis(),
        )
        .unwrap()
    };
    let receipt = rig
        .client
        .publish_v3(publish(BASE_TIME, [4; 32]))
        .await
        .unwrap();
    assert_eq!(
        receipt,
        rig.client
            .publish_v3(publish(BASE_TIME + 1, [4; 32]))
            .await
            .unwrap()
    );
    assert_eq!(
        rig.client
            .publish_v3(publish(BASE_TIME, [5; 32]))
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::Malformed
    );
    let batch = keys.add_opk_batch(&bob.account_id, &bob.op1, 2).unwrap();
    let base = OwnerBase::active(1, 1, 0);
    let id = new_operation_id().unwrap();
    let auth = |seq, time| AuthContext::new(&audience(), bob.account_id, seq, time);
    let refill = |time, id| {
        RefillPrekeysV3Request::sign(&bob.op1, &auth(1, time), (&batch).into(), id, base).unwrap()
    };
    let stored = rig
        .client
        .refill_prekeys_v3(refill(BASE_TIME, id))
        .await
        .unwrap();
    for mask in [3, 2, 0] {
        let read = GetOwnStateV3Request::sign(&bob.op1, &auth(1, BASE_TIME), Some(id)).unwrap();
        let view = rig.client.get_own_state_v3(read).await.unwrap();
        assert_eq!(view.receipt.as_ref(), Some(&stored));
        assert_eq!(view.batches.first().map_or(0, |b| b.remaining_leaves), mask);
        assert_eq!(view.max_batch_id, 1);
        assert_eq!(
            view.notify_key_commitment.as_ref(),
            notify_key_commitment(&[4; 32])
        );
        assert_eq!(
            rig.client
                .refill_prekeys_v3(refill(BASE_TIME + 1, id))
                .await
                .unwrap(),
            stored
        );
        if mask != 0 {
            rig.client
                .claim_bundle_v3(ClaimBundleV3Request {
                    account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
                    known_cert_seq: 1,
                })
                .await
                .unwrap();
        }
    }
    assert_eq!(
        rig.client
            .refill_prekeys_v3(refill(BASE_TIME, new_operation_id().unwrap()))
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::StaleVersion
    );
    let candidate_read = GetOwnStateV3Request::sign(&bob.op2, &auth(1, BASE_TIME), None).unwrap();
    assert_eq!(
        rig.client
            .get_own_state_v3(candidate_read)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidSignature
    );
    let expired = bob.cert1.expires_at() + MAX_CLOCK_SKEW;
    rig.set_now(expired);
    for (seq, reason) in [(2, ErrorKind::StaleCertSeq), (1, ErrorKind::CertExpired)] {
        let read = GetOwnStateV3Request::sign(&bob.op1, &auth(seq, expired), None).unwrap();
        assert_eq!(
            rig.client.get_own_state_v3(read).await.unwrap_err().kind(),
            reason
        );
    }
}

#[tokio::test]
async fn mailbox_rejects_empty_envelopes_enforces_exact_pagination_and_surfaces_corrupt_carried_initial()
 {
    use protocol::mailbox_v3::FetchSignedV3Response;

    let rig = TestRig::new();
    let bob = build_account(0x61);
    let mut keys = LocalPrekeys::new();
    let published = keys.generate(&bob.account_id, &bob.op1, 0).unwrap();
    let manifest = make_manifest(
        bob.account_id,
        &bob.op1,
        1,
        1,
        published.spk.generation,
        &published.spk.spk_id,
        BASE_TIME,
    );
    rig.client
        .publish_v3(
            PublishV3Request::sign(
                &bob.op1,
                &audience(),
                BASE_TIME,
                &bob.cert1,
                manifest,
                SpkUpdate::Install((&published).into()),
                false,
                &[0x61; 32],
                new_operation_id().unwrap(),
                OwnerBase::genesis(),
            )
            .unwrap(),
        )
        .await
        .unwrap();

    let auth = AuthContext::new(&audience(), bob.account_id, 1, BASE_TIME);
    let slot = [0xAA; 32];
    let token = [0x55; WRITE_TOKEN_LENGTH];
    let token_hash = hash_write_token(&token);
    rig.client
        .register_write_token_v3(
            RegisterWriteTokenV3Request::sign(&bob.op1, &auth, &slot, &token_hash, 1, true)
                .unwrap(),
        )
        .await
        .unwrap();

    // 1. Structurally empty EncryptedMessage (empty header or empty content) rejected with Malformed.
    for (header, content) in [
        (Bytes::new(), Bytes::new()),
        (Bytes::from_static(b"hdr"), Bytes::new()),
        (Bytes::new(), Bytes::from_static(b"body")),
    ] {
        let err = rig
            .client
            .push_v3(PushV3Request {
                recipient_account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
                message: Some(EncryptedMessage { header, content }),
                initial_message: None,
                client_message_id: Bytes::new(),
                write_token: Bytes::copy_from_slice(&token),
            })
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Malformed);
    }

    // 2. Push two valid envelopes and test exact-fit, 1-byte-short, first-entry-too-large, and
    //    impossible budget (`max_bytes = 1`) rejected before piggybacked ACK runs.
    let push1 = rig
        .client
        .push_v3(PushV3Request {
            recipient_account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
            message: Some(EncryptedMessage {
                header: Bytes::from_static(b"header-1"),
                content: Bytes::from_static(b"payload-1"),
            }),
            initial_message: None,
            client_message_id: Bytes::new(),
            write_token: Bytes::copy_from_slice(&token),
        })
        .await
        .unwrap();
    let push2 = rig
        .client
        .push_v3(PushV3Request {
            recipient_account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
            message: Some(EncryptedMessage {
                header: Bytes::from_static(b"header-2"),
                content: Bytes::from_static(b"payload-2"),
            }),
            initial_message: None,
            client_message_id: Bytes::new(),
            write_token: Bytes::copy_from_slice(&token),
        })
        .await
        .unwrap();
    assert_eq!((push1.sequence, push2.sequence), (1, 2));

    let full = rig
        .client
        .fetch_signed_v3(FetchSignedV3Request::sign(&bob.op1, &auth, 0, 10, 0, 0).unwrap())
        .await
        .unwrap();
    assert_eq!(full.messages.len(), 2);
    let one_with_has_more = FetchSignedV3Response {
        messages: vec![full.messages[0].clone()],
        has_more: true,
    }
    .encoded_len() as u32;

    // Impossible budget (1 byte < MIN_FETCH_BYTES) fails BEFORE piggybacked ACK runs!
    assert_eq!(
        rig.client
            .fetch_signed_v3(FetchSignedV3Request::sign(&bob.op1, &auth, 0, 10, 1, 1).unwrap())
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::Malformed
    );
    // Exact fit returns 1 message with encoded_len == budget (proving message 1 was NOT ACKed).
    let exact = rig
        .client
        .fetch_signed_v3(
            FetchSignedV3Request::sign(&bob.op1, &auth, 0, 10, one_with_has_more, 0).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exact.messages.len(), 1);
    assert_eq!(exact.messages[0].sequence, 1);
    assert!(exact.has_more);
    assert_eq!(exact.encoded_len(), one_with_has_more as usize);

    // 1 byte short returns empty + has_more (encoded_len == 2 <= budget, never exceeding budget).
    let short = rig
        .client
        .fetch_signed_v3(
            FetchSignedV3Request::sign(&bob.op1, &auth, 0, 10, one_with_has_more - 1, 0).unwrap(),
        )
        .await
        .unwrap();
    assert!(short.messages.is_empty());
    assert!(short.has_more);
    assert!(short.encoded_len() <= (one_with_has_more - 1) as usize);

    // 3. Corrupt row #3 does NOT invalidate a valid prefix `[1, 2]` (returned with has_more=true);
    //    once row #3 reaches the front (`after_sequence = 2`), Storage error surfaces.
    storage::MailboxStoreV3::push_v3(
        &*rig.store.0,
        &bob.account_id,
        &token_hash,
        Bytes::from_static(b"hdr-bad"),
        Bytes::from_static(b"body-bad"),
        Some(Bytes::from_static(b"not-a-valid-initial-proto")),
        None,
        BASE_TIME,
    )
    .await
    .unwrap();
    let valid_prefix = rig
        .client
        .fetch_signed_v3(FetchSignedV3Request::sign(&bob.op1, &auth, 0, 10, 0, 0).unwrap())
        .await
        .unwrap();
    assert_eq!(valid_prefix.messages.len(), 2);
    assert_eq!(
        (
            valid_prefix.messages[0].sequence,
            valid_prefix.messages[1].sequence
        ),
        (1, 2)
    );
    assert!(valid_prefix.has_more);
    let corrupt_err = rig
        .client
        .fetch_signed_v3(FetchSignedV3Request::sign(&bob.op1, &auth, 2, 10, 0, 0).unwrap())
        .await
        .unwrap_err();
    assert_eq!(corrupt_err.kind(), ErrorKind::Server);

    // 4. Tight `max_fetch_bytes` rejects pushes whose framed envelope exceeds `max_fetch_bytes`
    //    so a misconfigured server can never accept permanently unfetchable messages.
    let tight_limits = protocol::mailbox_v3::MailboxV3Limits {
        max_fetch_bytes: 64 * 1024,
        ..Default::default()
    };
    assert!(tight_limits.min_fetch_bytes_for_limits() > 64 * 1024);
    let tight_mailbox = MailboxV3Server::builder(rig.store.clone())
        .server_id(audience())
        .clock(Clock::new(|| BASE_TIME))
        .limits(tight_limits)
        .build();
    let too_wide = tight_mailbox
        .push_v3(PushV3Request {
            recipient_account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
            message: Some(EncryptedMessage {
                header: Bytes::from(vec![0x11; 1024]),
                content: Bytes::from(vec![0x22; 63 * 1024]),
            }),
            initial_message: None,
            client_message_id: Bytes::new(),
            write_token: Bytes::copy_from_slice(&token),
        })
        .await
        .unwrap_err();
    assert_eq!(too_wide.kind(), ErrorKind::LimitExceeded);

    // 5. `list_initial_messages_v3` exact minimum budget boundary: 5 rejected, 6 accepted
    //    (matching prost's `encoded_len()` for `has_more` + 3-byte `required_bytes` varint).
    let alice = build_account(0x63);
    let big_initial = InitialBodyV3 {
        version: PROTOCOL_VERSION,
        sender_account_id: Bytes::copy_from_slice(alice.account_id.as_bytes()),
        manifest_digest: Bytes::from_static(&[0x7A; 64]),
        spk_id: Bytes::copy_from_slice(&published.spk.spk_id),
        ct_spk: Bytes::from(vec![0xAA; pq_identity::ML_KEM_1024_EK_LENGTH]),
        opk_id: Bytes::new(),
        ct_opk: Bytes::new(),
        ek_a1: Bytes::from(vec![0xBB; pq_identity::ML_KEM_1024_EK_LENGTH]),
        first_message: Some(EncryptedMessage {
            header: Bytes::from(vec![0xCC; 256]),
            content: Bytes::from(vec![0xDD; 20_000]),
        }),
    };
    assert!(big_initial.encoded_len() <= MAX_INITIAL_MESSAGE_SIZE);
    rig.client
        .send_initial_v3(SendInitialV3Request {
            recipient_account_id: Bytes::copy_from_slice(bob.account_id.as_bytes()),
            message: Some(big_initial),
        })
        .await
        .unwrap();
    assert_eq!(
        rig.client
            .list_initial_messages_v3(
                ListInitialMessagesV3Request::sign(&bob.op1, &auth, 0, 5).unwrap()
            )
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::Malformed
    );
    let six_byte_page = rig
        .client
        .list_initial_messages_v3(
            ListInitialMessagesV3Request::sign(&bob.op1, &auth, 0, 6).unwrap(),
        )
        .await
        .unwrap();
    assert!(six_byte_page.messages.is_empty());
    assert!(six_byte_page.has_more);
    assert!(six_byte_page.required_bytes > 16_384);
    assert_eq!(six_byte_page.encoded_len(), 6);
}

#[tokio::test]
async fn account_gate_serializes_auth_through_commit_and_register_resamples_clock() {
    use protocol::auth::AccountGate;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::task::{Context, Poll, Waker};

    #[derive(Default)]
    struct OneShotSignal(Mutex<(bool, Option<Waker>)>);

    impl OneShotSignal {
        fn notify(&self) {
            let waker = {
                let mut guard = self.0.lock().unwrap();
                guard.0 = true;
                guard.1.take()
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        }

        async fn wait(&self) {
            struct Wait<'a>(&'a OneShotSignal);
            impl Future for Wait<'_> {
                type Output = ();
                fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                    let mut guard = self.0.0.lock().unwrap();
                    if guard.0 {
                        Poll::Ready(())
                    } else {
                        guard.1 = Some(cx.waker().clone());
                        Poll::Pending
                    }
                }
            }
            Wait(self).await;
        }
    }

    struct YieldingStore {
        inner: SharedStore,
        clock: Arc<AtomicU64>,
        advance_on_auth_lookup: Arc<AtomicU64>,
        pause_after_cert_lookup: Arc<OneShotSignal>,
        resume_after_cert_lookup: Arc<OneShotSignal>,
        arm_pause: Arc<std::sync::atomic::AtomicBool>,
    }

    impl storage::LocalHandshakeStoreV3 for YieldingStore {
        async fn publish_v3(
            &self,
            record: storage::PublishV3Record,
            now_ms: u64,
        ) -> storage::Result<storage::PublishV3Status> {
            storage::LocalHandshakeStoreV3::publish_v3(&self.inner, record, now_ms).await
        }
        async fn refill_prekeys_v3(
            &self,
            record: storage::RefillPrekeysV3Record,
            now_ms: u64,
        ) -> storage::Result<storage::RefillV3Status> {
            storage::LocalHandshakeStoreV3::refill_prekeys_v3(&self.inner, record, now_ms).await
        }
        async fn get_own_state_v3(
            &self,
            account_id: &AccountId,
            cert_seq: u64,
            operation_id: Option<[u8; 16]>,
        ) -> storage::Result<storage::owner::OwnerSnapshot> {
            storage::LocalHandshakeStoreV3::get_own_state_v3(
                &self.inner,
                account_id,
                cert_seq,
                operation_id,
            )
            .await
        }
        async fn get_identity_cert(
            &self,
            account_id: &AccountId,
        ) -> storage::Result<Option<storage::IdentityCertRecord>> {
            let res =
                storage::LocalHandshakeStoreV3::get_identity_cert(&self.inner, account_id).await?;
            let advance = self.advance_on_auth_lookup.swap(0, Ordering::SeqCst);
            if advance > 0 {
                self.clock.fetch_add(advance, Ordering::SeqCst);
            }
            if self.arm_pause.swap(false, Ordering::SeqCst) {
                self.pause_after_cert_lookup.notify();
                self.resume_after_cert_lookup.wait().await;
            }
            Ok(res)
        }
        async fn get_manifest_v3(
            &self,
            account_id: &AccountId,
            known_cert_seq: Option<u64>,
            requested_cert_seq: Option<u64>,
            now_ms: u64,
        ) -> storage::Result<Option<storage::ManifestV3View>> {
            storage::LocalHandshakeStoreV3::get_manifest_v3(
                &self.inner,
                account_id,
                known_cert_seq,
                requested_cert_seq,
                now_ms,
            )
            .await
        }
        async fn claim_bundle_v3(
            &self,
            account_id: &AccountId,
            known_cert_seq: Option<u64>,
            now_ms: u64,
        ) -> storage::Result<Option<storage::ClaimedBundleV3>> {
            storage::LocalHandshakeStoreV3::claim_bundle_v3(
                &self.inner,
                account_id,
                known_cert_seq,
                now_ms,
            )
            .await
        }
        async fn store_initial_v3(
            &self,
            initial_message: storage::StoredInitialMessageV3,
            limit: usize,
            now_ms: u64,
        ) -> storage::Result<storage::InitialDispositionV3> {
            storage::LocalHandshakeStoreV3::store_initial_v3(
                &self.inner,
                initial_message,
                limit,
                now_ms,
            )
            .await
        }
        async fn list_initial_messages_v3(
            &self,
            account_id: &AccountId,
            after_id: u64,
            max_bytes: usize,
            now_ms: u64,
        ) -> storage::Result<storage::InitialMessagePageV3> {
            storage::LocalHandshakeStoreV3::list_initial_messages_v3(
                &self.inner,
                account_id,
                after_id,
                max_bytes,
                now_ms,
            )
            .await
        }
        async fn ack_initial_messages_v3(
            &self,
            account_id: &AccountId,
            ids: &[u64],
            now_ms: u64,
        ) -> storage::Result<usize> {
            storage::LocalHandshakeStoreV3::ack_initial_messages_v3(
                &self.inner,
                account_id,
                ids,
                now_ms,
            )
            .await
        }
        async fn handshake_snapshot_v3(
            &self,
            account_id: &AccountId,
            now_ms: u64,
        ) -> storage::Result<storage::HandshakeSnapshotV3> {
            storage::LocalHandshakeStoreV3::handshake_snapshot_v3(&self.inner, account_id, now_ms)
                .await
        }
    }

    impl storage::LocalMailboxStoreV3 for YieldingStore {
        async fn push_v3(
            &self,
            recipient: &AccountId,
            token_hash: &storage::WriteTokenHash,
            header: Bytes,
            content: Bytes,
            carried_initial: Option<Bytes>,
            client_message_id: Option<[u8; 16]>,
            now_ms: u64,
        ) -> storage::Result<u64> {
            storage::LocalMailboxStoreV3::push_v3(
                &self.inner,
                recipient,
                token_hash,
                header,
                content,
                carried_initial,
                client_message_id,
                now_ms,
            )
            .await
        }
        async fn fetch_signed_v3(
            &self,
            recipient: &AccountId,
            after_sequence: u64,
            limit: u32,
            max_size: usize,
            ack_up_to_sequence: u64,
        ) -> storage::Result<storage::MailboxPageV3> {
            storage::LocalMailboxStoreV3::fetch_signed_v3(
                &self.inner,
                recipient,
                after_sequence,
                limit,
                max_size,
                ack_up_to_sequence,
            )
            .await
        }
        async fn ack_messages_v3(
            &self,
            recipient: &AccountId,
            up_to_sequence: u64,
        ) -> storage::Result<u64> {
            storage::LocalMailboxStoreV3::ack_messages_v3(&self.inner, recipient, up_to_sequence)
                .await
        }
        async fn register_write_token_v3(
            &self,
            record: storage::RegisterWriteTokenV3Record,
            now_ms: u64,
        ) -> storage::Result<()> {
            storage::LocalMailboxStoreV3::register_write_token_v3(&self.inner, record, now_ms).await
        }
        async fn revoke_write_token_v3(
            &self,
            record: storage::RevokeWriteTokenV3Record,
            now_ms: u64,
        ) -> storage::Result<u32> {
            storage::LocalMailboxStoreV3::revoke_write_token_v3(&self.inner, record, now_ms).await
        }
    }

    let inner = SharedStore::new();
    let clock_val = Arc::new(AtomicU64::new(BASE_TIME));
    let advance_on_auth = Arc::new(AtomicU64::new(0));
    let paused = Arc::new(OneShotSignal::default());
    let resume = Arc::new(OneShotSignal::default());
    let arm_pause = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gate = AccountGate::new();

    let mk_clock = {
        let c = Arc::clone(&clock_val);
        move || {
            let c = Arc::clone(&c);
            Clock::new(move || c.load(Ordering::SeqCst))
        }
    };
    let handshake = Arc::new(
        HandshakeV3Server::builder(YieldingStore {
            inner: inner.clone(),
            clock: Arc::clone(&clock_val),
            advance_on_auth_lookup: Arc::clone(&advance_on_auth),
            pause_after_cert_lookup: Arc::clone(&paused),
            resume_after_cert_lookup: Arc::clone(&resume),
            arm_pause: Arc::clone(&arm_pause),
        })
        .server_id(audience())
        .clock(mk_clock())
        .gate(gate.clone())
        .build(),
    );
    let mailbox = Arc::new(
        MailboxV3Server::builder(YieldingStore {
            inner: inner.clone(),
            clock: Arc::clone(&clock_val),
            advance_on_auth_lookup: Arc::clone(&advance_on_auth),
            pause_after_cert_lookup: Arc::clone(&paused),
            resume_after_cert_lookup: Arc::clone(&resume),
            arm_pause: Arc::clone(&arm_pause),
        })
        .server_id(audience())
        .clock(mk_clock())
        .gate(gate.clone())
        .build(),
    );

    let bob = build_account(0x71);
    let mut keys = LocalPrekeys::new();
    let pub1 = keys.generate(&bob.account_id, &bob.op1, 0).unwrap();
    let m1 = make_manifest(
        bob.account_id,
        &bob.op1,
        1,
        1,
        pub1.spk.generation,
        &pub1.spk.spk_id,
        BASE_TIME,
    );
    handshake
        .publish_v3(
            PublishV3Request::sign(
                &bob.op1,
                &audience(),
                BASE_TIME,
                &bob.cert1,
                m1,
                SpkUpdate::Install((&pub1).into()),
                false,
                &[0x71; 32],
                new_operation_id().unwrap(),
                OwnerBase::genesis(),
            )
            .unwrap(),
        )
        .await
        .unwrap();

    // 1. RegisterWriteTokenV3 resamples clock after auth lookup: advancing clock past skew
    //    during `get_identity_cert` causes commit-time freshness check to reject with StaleTimestamp.
    let stale_req = RegisterWriteTokenV3Request::sign(
        &bob.op1,
        &AuthContext::new(&audience(), bob.account_id, 1, BASE_TIME),
        &[0x11; 32],
        &hash_write_token(&[0x22; 32]),
        1,
        true,
    )
    .unwrap();
    advance_on_auth.store(MAX_CLOCK_SKEW + 1, Ordering::SeqCst);
    let err = mailbox
        .register_write_token_v3(stale_req)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::StaleTimestamp);
    clock_val.store(BASE_TIME, Ordering::SeqCst);

    // 2. Shared AccountGate prevents a compromise-revocation PublishV3 from committing between
    //    `fetch_signed_v3`'s cert lookup and its store operation.
    arm_pause.store(true, Ordering::SeqCst);
    let fetch_req = FetchSignedV3Request::sign(
        &bob.op1,
        &AuthContext::new(&audience(), bob.account_id, 1, BASE_TIME),
        0,
        10,
        0,
        0,
    )
    .unwrap();
    let mb = Arc::clone(&mailbox);
    let fetch_task = tokio::spawn(async move { mb.fetch_signed_v3(fetch_req).await });
    paused.wait().await;

    // Launch compromise-revocation PublishV3 rotating to cert2 while fetch_signed_v3 is paused
    // mid-auth; publish MUST wait for fetch_signed_v3 to finish before committing cert2.
    let pub2 = keys.generate(&bob.account_id, &bob.op2, 0).unwrap();
    let m2 = make_manifest(
        bob.account_id,
        &bob.op2,
        2,
        2,
        pub2.spk.generation,
        &pub2.spk.spk_id,
        BASE_TIME,
    );
    let pub2_req = PublishV3Request::sign(
        &bob.op2,
        &audience(),
        BASE_TIME,
        &bob.cert2,
        m2,
        SpkUpdate::Install((&pub2).into()),
        true,
        &[0x72; 32],
        new_operation_id().unwrap(),
        OwnerBase::active(1, 1, 0),
    )
    .unwrap();
    let hs = Arc::clone(&handshake);
    let pub_task = tokio::spawn(async move { hs.publish_v3(pub2_req).await });
    tokio::task::yield_now().await;
    // Publish has NOT committed cert2 yet because `fetch_signed_v3` still holds the account gate.
    assert_eq!(
        storage::HandshakeStoreV3::get_identity_cert(&*inner.0, &bob.account_id)
            .await
            .unwrap()
            .unwrap()
            .cert_seq,
        1
    );
    resume.notify();
    assert!(fetch_task.await.unwrap().is_ok());
    assert!(pub_task.await.unwrap().is_ok());
    // Now cert2 is active, and retrying the superseded cert1 request is rejected with StaleCertSeq.
    let stale_fetch = FetchSignedV3Request::sign(
        &bob.op1,
        &AuthContext::new(&audience(), bob.account_id, 1, BASE_TIME),
        0,
        10,
        0,
        0,
    )
    .unwrap();
    assert_eq!(
        mailbox
            .fetch_signed_v3(stale_fetch)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::StaleCertSeq
    );

    // 3. `authenticate_subscription_serialized` rejects a stale key after rotation, samples the
    //    clock *after* acquiring the AccountGate, and `authenticate_subscription` rejects a
    //    subscription if notify_key_gen rotates between `get_notify_auth` and nonce recording.
    let sub_req =
        SubscribeRequest::sign(&[0x71; 32], 1, &bob.account_id, &audience(), BASE_TIME).unwrap();
    let sub_clock = mk_clock();
    assert_eq!(
        protocol::notify_v3::authenticate_subscription_serialized(
            &inner,
            &gate,
            &sub_req,
            &audience(),
            &sub_clock,
        )
        .await
        .unwrap_err()
        .kind(),
        ErrorKind::InvalidSignature
    );

    // Hold the AccountGate while advancing the clock past MAX_CLOCK_SKEW, proving
    // `authenticate_subscription_serialized` samples the post-wait clock (not a pre-wait timestamp).
    let fresh_sub_req =
        SubscribeRequest::sign(&[0x72; 32], 2, &bob.account_id, &audience(), BASE_TIME).unwrap();
    let pause2 = Arc::new(OneShotSignal::default());
    let resume2 = Arc::new(OneShotSignal::default());
    let arm2 = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let blocking_mb = Arc::new(
        MailboxV3Server::builder(YieldingStore {
            inner: inner.clone(),
            clock: Arc::clone(&clock_val),
            advance_on_auth_lookup: Arc::new(AtomicU64::new(0)),
            pause_after_cert_lookup: Arc::clone(&pause2),
            resume_after_cert_lookup: Arc::clone(&resume2),
            arm_pause: Arc::clone(&arm2),
        })
        .server_id(audience())
        .clock(mk_clock())
        .gate(gate.clone())
        .build(),
    );
    let hold_req = FetchSignedV3Request::sign(
        &bob.op2,
        &AuthContext::new(&audience(), bob.account_id, 2, BASE_TIME),
        0,
        10,
        0,
        0,
    )
    .unwrap();
    let holder = tokio::spawn({
        let mb = Arc::clone(&blocking_mb);
        async move { mb.fetch_signed_v3(hold_req).await }
    });
    pause2.wait().await;
    let sub_task = tokio::spawn({
        let st = inner.clone();
        let g = gate.clone();
        let c = mk_clock();
        async move {
            protocol::notify_v3::authenticate_subscription_serialized(
                &st,
                &g,
                &fresh_sub_req,
                &audience(),
                &c,
            )
            .await
        }
    });
    tokio::task::yield_now().await;
    clock_val.store(BASE_TIME + MAX_CLOCK_SKEW + 1, Ordering::SeqCst);
    resume2.notify();
    assert!(holder.await.unwrap().is_ok());
    assert_eq!(
        sub_task.await.unwrap().unwrap_err().kind(),
        ErrorKind::StaleTimestamp
    );
    clock_val.store(BASE_TIME, Ordering::SeqCst);

    struct RotatingNotifyStore {
        key_gen: AtomicU64,
    }
    impl storage::LocalNotifyStoreV3 for RotatingNotifyStore {
        async fn get_notify_auth(
            &self,
            _account_id: &AccountId,
        ) -> storage::Result<Option<storage::NotifyAuthRecord>> {
            let key_gen = self.key_gen.load(Ordering::SeqCst);
            Ok(Some(storage::NotifyAuthRecord {
                notify_key: [0x71; 32],
                notify_key_gen: key_gen,
            }))
        }
        async fn check_and_record_ws_nonce(
            &self,
            _account_id: &AccountId,
            _replay_key: &storage::WsReplayKey,
            _timestamp: u64,
            _skew_ms: u64,
            _now_ms: u64,
        ) -> storage::Result<storage::WsNonceOutcome> {
            // Simulate concurrent rotation bumping notify_key_gen mid-handshake.
            self.key_gen.fetch_add(1, Ordering::SeqCst);
            Ok(storage::WsNonceOutcome::Accepted)
        }
    }
    let rotating = RotatingNotifyStore {
        key_gen: AtomicU64::new(1),
    };
    assert_eq!(
        authenticate_subscription(&rotating, &sub_req, &audience(), BASE_TIME)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidSignature
    );
}
