#![allow(dead_code)]

use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicU64, Ordering},
};

use bytes::Bytes;
use protocol::{
    Clock,
    attachment::{
        AttachmentServer, DeleteAttachmentRequest, DeleteAttachmentResponse, GetChunkRequest,
        GetChunkResponse, LocalAttachments, PutChunkRequest, PutChunkResponse, StartUploadRequest,
        StartUploadResponse,
    },
    handshake_v3::{
        AckInitialMessagesV3Request, AckInitialMessagesV3Response, ClaimBundleV3Request,
        ClaimBundleV3Response, GetManifestV3Request, GetManifestV3Response, GetServerInfoV3Request,
        GetServerInfoV3Response, HandshakeV3Server, ListInitialMessagesV3Request,
        ListInitialMessagesV3Response, LocalHandshakeV3, PublishV3Request, PublishV3Response,
        RefillPrekeysV3Request, RefillPrekeysV3Response, SendInitialV3Request,
        SendInitialV3Response,
    },
    mailbox_v3::{
        AckMessagesV3Request, AckMessagesV3Response, EnvelopeV3, FetchSignedV3Request,
        FetchSignedV3Response, LocalMailboxV3, MailboxV3Server, PushV3Request, PushV3Response,
        RegisterWriteTokenV3Request, RegisterWriteTokenV3Response, RevokeWriteTokenV3Request,
        RevokeWriteTokenV3Response,
    },
};
use session::{AccountId, Client, RootSecretKey, ServerClock, Session};
use storage::{AttachmentStore, HandshakeStoreV3, MailboxStoreV3, MemoryStore, NotifyStoreV3};

pub const AUDIENCE: &str = "chat.example.com";
pub const BASE_TIME_MS: u64 = 1_750_000_000_000;
pub const DAY_MS: u64 = 24 * 60 * 60 * 1000;
pub const MINUTE_MS: u64 = 60 * 1000;

#[derive(Clone, Debug)]
pub struct SharedStore(pub Arc<MemoryStore>);

impl SharedStore {
    pub fn new() -> Self {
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

impl storage::LocalAttachmentStore for SharedStore {
    async fn add_attachment(&self, attachment: storage::StoredAttachment) -> storage::Result<bool> {
        AttachmentStore::add_attachment(&*self.0, attachment).await
    }

    async fn attachment(
        &self,
        id: &storage::AttachmentId,
    ) -> storage::Result<Option<storage::StoredAttachment>> {
        AttachmentStore::attachment(&*self.0, id).await
    }

    async fn put_chunk(
        &self,
        id: &storage::AttachmentId,
        index: u32,
        data: Bytes,
    ) -> storage::Result<()> {
        AttachmentStore::put_chunk(&*self.0, id, index, data).await
    }

    async fn chunk(
        &self,
        id: &storage::AttachmentId,
        index: u32,
    ) -> storage::Result<Option<Bytes>> {
        AttachmentStore::chunk(&*self.0, id, index).await
    }

    async fn delete_attachment(&self, id: &storage::AttachmentId) -> storage::Result<()> {
        AttachmentStore::delete_attachment(&*self.0, id).await
    }

    async fn delete_attachment_if_incomplete(
        &self,
        id: &storage::AttachmentId,
    ) -> storage::Result<bool> {
        AttachmentStore::delete_attachment_if_incomplete(&*self.0, id).await
    }
}

#[derive(Clone, Debug)]
pub struct TestHandshake(Arc<HandshakeV3Server<SharedStore>>);

impl LocalHandshakeV3 for TestHandshake {
    async fn get_server_info_v3(
        &self,
        request: GetServerInfoV3Request,
    ) -> protocol::Result<GetServerInfoV3Response> {
        self.0.get_server_info_v3(request).await
    }

    async fn publish_v3(&self, request: PublishV3Request) -> protocol::Result<PublishV3Response> {
        self.0.publish_v3(request).await
    }

    async fn refill_prekeys_v3(
        &self,
        request: RefillPrekeysV3Request,
    ) -> protocol::Result<RefillPrekeysV3Response> {
        self.0.refill_prekeys_v3(request).await
    }

    async fn claim_bundle_v3(
        &self,
        request: ClaimBundleV3Request,
    ) -> protocol::Result<ClaimBundleV3Response> {
        self.0.claim_bundle_v3(request).await
    }

    async fn get_own_state_v3(
        &self,
        request: protocol::handshake_v3::GetOwnStateV3Request,
    ) -> protocol::Result<protocol::handshake_v3::OwnerSnapshot> {
        self.0.get_own_state_v3(request).await
    }
    async fn get_manifest_v3(
        &self,
        request: GetManifestV3Request,
    ) -> protocol::Result<GetManifestV3Response> {
        self.0.get_manifest_v3(request).await
    }

    async fn send_initial_v3(
        &self,
        request: SendInitialV3Request,
    ) -> protocol::Result<SendInitialV3Response> {
        self.0.send_initial_v3(request).await
    }

    async fn list_initial_messages_v3(
        &self,
        request: ListInitialMessagesV3Request,
    ) -> protocol::Result<ListInitialMessagesV3Response> {
        self.0.list_initial_messages_v3(request).await
    }

    async fn ack_initial_messages_v3(
        &self,
        request: AckInitialMessagesV3Request,
    ) -> protocol::Result<AckInitialMessagesV3Response> {
        self.0.ack_initial_messages_v3(request).await
    }
}

#[derive(Clone, Debug)]
pub struct TestMailbox(Arc<MailboxV3Server<SharedStore>>);

impl LocalMailboxV3 for TestMailbox {
    async fn push_v3(&self, request: PushV3Request) -> protocol::Result<PushV3Response> {
        self.0.push_v3(request).await
    }

    async fn fetch_signed_v3(
        &self,
        request: FetchSignedV3Request,
    ) -> protocol::Result<FetchSignedV3Response> {
        self.0.fetch_signed_v3(request).await
    }

    async fn ack_messages_v3(
        &self,
        request: AckMessagesV3Request,
    ) -> protocol::Result<AckMessagesV3Response> {
        self.0.ack_messages_v3(request).await
    }

    async fn register_write_token_v3(
        &self,
        request: RegisterWriteTokenV3Request,
    ) -> protocol::Result<RegisterWriteTokenV3Response> {
        self.0.register_write_token_v3(request).await
    }

    async fn revoke_write_token_v3(
        &self,
        request: RevokeWriteTokenV3Request,
    ) -> protocol::Result<RevokeWriteTokenV3Response> {
        self.0.revoke_write_token_v3(request).await
    }
}

#[derive(Clone, Debug)]
pub struct TestAttachments(Arc<AttachmentServer<SharedStore>>);

impl LocalAttachments for TestAttachments {
    async fn start_upload(
        &self,
        request: StartUploadRequest,
    ) -> protocol::Result<StartUploadResponse> {
        self.0.start_upload(request).await
    }

    async fn put_chunk(&self, request: PutChunkRequest) -> protocol::Result<PutChunkResponse> {
        self.0.put_chunk(request).await
    }

    async fn get_chunk(&self, request: GetChunkRequest) -> protocol::Result<GetChunkResponse> {
        self.0.get_chunk(request).await
    }

    async fn delete_attachment(
        &self,
        request: DeleteAttachmentRequest,
    ) -> protocol::Result<DeleteAttachmentResponse> {
        self.0.delete_attachment(request).await
    }
}

pub type TestClient = Client<TestHandshake>;
pub type TestSession = Session<TestMailbox>;

pub fn alice_root() -> &'static RootSecretKey {
    static ROOT: OnceLock<RootSecretKey> = OnceLock::new();
    ROOT.get_or_init(|| RootSecretKey::try_generate().expect("alice root key"))
}

pub fn bob_root() -> &'static RootSecretKey {
    static ROOT: OnceLock<RootSecretKey> = OnceLock::new();
    ROOT.get_or_init(|| RootSecretKey::try_generate().expect("bob root key"))
}

pub fn carol_root() -> &'static RootSecretKey {
    static ROOT: OnceLock<RootSecretKey> = OnceLock::new();
    ROOT.get_or_init(|| RootSecretKey::try_generate().expect("carol root key"))
}

pub fn dave_root() -> &'static RootSecretKey {
    static ROOT: OnceLock<RootSecretKey> = OnceLock::new();
    ROOT.get_or_init(|| RootSecretKey::try_generate().expect("dave root key"))
}

#[derive(Clone)]
pub struct TestClock {
    now_ms: Arc<AtomicU64>,
}

impl TestClock {
    pub fn new(start_ms: u64) -> Self {
        Self {
            now_ms: Arc::new(AtomicU64::new(start_ms)),
        }
    }

    pub fn now(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }

    pub fn set(&self, ms: u64) {
        self.now_ms.store(ms, Ordering::SeqCst);
    }

    pub fn advance(&self, delta_ms: u64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }

    pub fn protocol_clock(&self) -> Clock {
        let now = Arc::clone(&self.now_ms);
        Clock::new(move || now.load(Ordering::SeqCst))
    }

    pub fn server_clock(&self) -> ServerClock {
        let now = Arc::clone(&self.now_ms);
        ServerClock::with_local_clock(move || now.load(Ordering::SeqCst))
    }
}

pub struct TestEnv {
    pub store: SharedStore,
    pub handshake: TestHandshake,
    pub mailbox: TestMailbox,
    pub attachments: TestAttachments,
    pub clock: TestClock,
}

impl TestEnv {
    pub fn new() -> Self {
        let clock = TestClock::new(BASE_TIME_MS);
        let store = SharedStore::new();
        let handshake = TestHandshake(Arc::new(
            HandshakeV3Server::builder(store.clone())
                .server_id(protocol::NormalizedAudience::parse(AUDIENCE).unwrap())
                .clock(clock.protocol_clock())
                .build(),
        ));
        let mailbox = TestMailbox(Arc::new(
            MailboxV3Server::builder(store.clone())
                .server_id(protocol::NormalizedAudience::parse(AUDIENCE).unwrap())
                .clock(clock.protocol_clock())
                .build(),
        ));
        let attachments = TestAttachments(Arc::new(AttachmentServer::new(store.clone())));
        Self {
            store,
            handshake,
            mailbox,
            attachments,
            clock,
        }
    }

    pub fn client_from_root(&self, root_sk: &RootSecretKey) -> TestClient {
        let client =
            Client::from_root_key(self.handshake.clone(), root_sk, self.clock.server_clock())
                .expect("client from root");
        client.clock().observe(self.clock.now());
        client
    }

    pub async fn published_client(&self, root_sk: &RootSecretKey, opk_count: usize) -> TestClient {
        let mut client = self.client_from_root(root_sk);
        client
            .publish_v3(AUDIENCE, opk_count)
            .await
            .expect("publish_v3");
        client
    }

    pub async fn register_session_grant(
        &self,
        client: &mut TestClient,
        peer_account_id: &AccountId,
        session: &TestSession,
    ) {
        let hash = session
            .active_inbound_token_hash()
            .expect("active inbound token hash");
        let ver = client.allocate_grant_version().expect("grant version");
        client
            .register_write_token_v3(&self.mailbox, AUDIENCE, peer_account_id, &hash, ver, true)
            .await
            .expect("register_write_token_v3");
    }

    /// Execute Flights 2 & 3 on an already-prepared Bob `PreparedChallengeV3` and Alice's pending
    /// initiator `Session`: Bob registers `inbound_token_hash` & pushes Flight 2 -> Alice fetches
    /// Flight 2, completes challenge, registers `wt_b_to_a_auth` & pushes Flight 3 -> Bob fetches
    /// Flight 3 and completes confirm -> returns Bob's `AcceptedInitial`.
    pub async fn finish_challenge_and_confirm(
        &self,
        alice: &mut TestClient,
        alice_session: &mut TestSession,
        bob: &mut TestClient,
        challenge: session::PreparedChallengeV3,
    ) -> session::AcceptedInitial<TestMailbox> {
        use protocol::mailbox_v3::LocalMailboxV3 as _;
        bob.register_write_token_v3(
            &self.mailbox,
            AUDIENCE,
            &challenge.sender_account_id,
            &challenge.inbound_token_hash,
            challenge.grant_version,
            false,
        )
        .await
        .expect("bob register flight-3 grant");
        self.mailbox
            .push_v3(challenge.push_request.clone())
            .await
            .expect("bob push flight 2");
        bob.mark_inbound_challenge_sent(&challenge.handshake_id);

        // Alice fetches Flight 2, completes challenge, registers authenticated grant, pushes Flight 3.
        let alice_envelopes = self.fetch_all_and_ack(alice).await;
        let flight2 = alice_envelopes
            .iter()
            .find(|e| {
                alice_session
                    .pending_outbound_token_hash()
                    .is_some_and(|h| h.as_slice() == e.token_hash.as_ref())
            })
            .expect("alice received flight 2");
        let completed = alice
            .complete_handshake_challenge_v3(alice_session, flight2)
            .expect("alice complete_handshake_challenge_v3");
        alice
            .register_write_token_v3(
                &self.mailbox,
                AUDIENCE,
                &bob.account_id(),
                &completed.new_inbound_token_hash,
                completed.grant_version,
                true,
            )
            .await
            .expect("alice register authenticated grant");
        alice_session
            .remove_pending_grant(&completed.new_inbound_token_hash, completed.grant_version);
        alice_session
            .push_v3(&completed.confirm_sealed)
            .await
            .expect("alice push flight 3");

        // Bob fetches Flight 3 and commits the authenticated session + OPK consumption!
        let bob_envelopes = self.fetch_all_and_ack(bob).await;
        let flight3 = bob_envelopes
            .iter()
            .find(|e| bob.matches_pending_inbound_token_hash(&e.token_hash))
            .expect("bob received flight 3");
        let outcome = bob
            .complete_inbound_confirm_v3(flight3, self.mailbox.clone())
            .expect("bob complete_inbound_confirm_v3")
            .expect("matched pending inbound");
        let accepted = match outcome {
            session::AcceptInitialOutcome::Accepted(acc) => *acc,
            session::AcceptInitialOutcome::Duplicate { .. } => panic!("unexpected duplicate"),
        };
        for grant in accepted.session.pending_register_grants().to_vec() {
            bob.register_write_token_v3(
                &self.mailbox,
                AUDIENCE,
                &alice.account_id(),
                &grant.token_hash,
                grant.grant_version,
                grant.pin_active,
            )
            .await
            .expect("bob pin authenticated grant");
        }
        accepted
    }

    pub async fn establish_session(
        &self,
        alice: &mut TestClient,
        bob: &mut TestClient,
        first_msg: &[u8],
    ) -> (TestSession, TestSession, Vec<u8>) {
        let prepared = alice
            .prepare_initiate_v3(AUDIENCE, &bob.root_pk(), first_msg, self.mailbox.clone())
            .await
            .expect("prepare_initiate_v3");
        let mut alice_session = prepared.session;
        self.register_session_grant(alice, &bob.account_id(), &alice_session)
            .await;
        alice
            .send_prepared_initiate_v3(&prepared.request)
            .await
            .expect("send_prepared_initiate_v3");

        let listed = bob
            .list_initial_messages_v3(AUDIENCE, 0, 0)
            .await
            .expect("list_initial_messages_v3");
        let batch = bob.challenge_listed_v3(AUDIENCE, &listed).await;
        assert!(
            batch.transient_errors.is_empty(),
            "unexpected transient errors: {:?}",
            batch.transient_errors
        );
        assert!(
            batch.rejected.is_empty(),
            "unexpected rejections: {:?}",
            batch.rejected
        );
        bob.ack_initial_messages_v3(AUDIENCE, batch.ack_ids)
            .await
            .expect("ack_initial_messages_v3");

        let (_, challenge) = batch
            .challenges
            .into_iter()
            .next()
            .expect("one challenged initial");
        let mut accepted = self
            .finish_challenge_and_confirm(alice, &mut alice_session, bob, challenge)
            .await;
        accepted.session.clear_pending_grants();

        (alice_session, accepted.session, accepted.first_message)
    }

    pub async fn fetch_all_and_ack(&self, client: &mut TestClient) -> Vec<EnvelopeV3> {
        let mut all = Vec::new();
        loop {
            let page = client
                .fetch_mailbox_v3(&self.mailbox, AUDIENCE, 100, 0)
                .await
                .expect("fetch_mailbox_v3");
            if let Some(last) = page.last_sequence() {
                client
                    .commit_mailbox_page(last, last)
                    .expect("commit_mailbox_page");
            }
            all.extend(page.messages);
            if !page.has_more {
                break;
            }
        }
        client
            .ack_mailbox_v3(&self.mailbox, AUDIENCE)
            .await
            .expect("ack_mailbox_v3");
        all
    }

    pub async fn send_and_receive(
        &self,
        sender_session: &mut TestSession,
        receiver: &mut TestClient,
        receiver_session: &mut TestSession,
        plaintext: &[u8],
    ) -> session::DecryptedMessage {
        let sealed = sender_session.encrypt(plaintext).expect("encrypt");
        sender_session.push_v3(&sealed).await.expect("push_v3");
        let envelopes = self.fetch_all_and_ack(receiver).await;
        assert_eq!(envelopes.len(), 1, "expected 1 envelope");
        receiver_session
            .decrypt_envelope(envelopes[0].message.as_ref().expect("message"))
            .expect("decrypt_envelope")
    }
}
