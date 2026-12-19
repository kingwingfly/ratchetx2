use super::*;
use crate::objects::sql::Blob;
use futures_util::FutureExt;
use pq_identity::BatchDescriptor;
use serde::Deserialize;
use storage::{
    HandshakeStoreV3, MailboxStoreV3, MemoryStore, RegisterWriteTokenV3Record,
    RevokeWriteTokenV3Record, memory::TransitionSnapshot,
};

const NOW: u64 = 1_760_000_000_000;

struct Trace {
    sqlite: TestIdentity,
    memory: MemoryStore,
    root: RootPublicKey,
    spk: StoredSpkV3,
}

#[derive(Deserialize)]
struct BatchRow {
    generation: u64,
    batch_id: u64,
    leaf_count: u32,
    merkle_root: Blob,
    batch_sig: Blob,
    leaf_hashes: Blob,
}
#[derive(Deserialize)]
struct LeafRow {
    batch_id: u64,
    leaf_index: u32,
    opk_id: Blob,
    kem_fingerprint: Blob,
}
#[derive(Deserialize)]
struct GrantRow {
    peer_slot_id: Blob,
    token_hash: Blob,
    grant_version: u64,
    pinned: u64,
}
#[derive(Deserialize)]
struct FloorRow {
    peer_slot_id: Blob,
    token_hash: Blob,
    floor: u64,
}
#[derive(Deserialize)]
struct InitialRow {
    id: u64,
    enqueued_at: u64,
    payload_hash: Blob,
    listed: u64,
}

fn array<const N: usize>(bytes: Blob) -> [u8; N] {
    bytes.as_ref().try_into().unwrap()
}

impl Trace {
    fn new(days: u64) -> Self {
        Self {
            sqlite: TestIdentity::new(days * storage::MS_PER_DAY),
            memory: MemoryStore::default(),
            root: test_root_pk(7),
            spk: test_spk(1, 1, 2),
        }
    }

    fn state(&self) -> TransitionSnapshot {
        let sql = &self.sqlite.sql;
        let mut snap = TransitionSnapshot::default();
        if !self.sqlite.store().has_tables().unwrap() {
            return snap;
        }
        if let Some(m) = sql
            .query_opt::<ManifestRow>("SELECT * FROM manifest", vec![])
            .unwrap()
        {
            let retained: RetainedSpkRow = sql
                .query_one("SELECT spk_id, prev_spk_id FROM manifest", vec![])
                .unwrap();
            let prev = retained.prev_spk_id.map(array);
            snap.spk = Some((m.into_manifest_and_spk().unwrap().1, prev));
        }
        for b in sql
            .query::<BatchRow>(
                "SELECT * FROM opk_batches WHERE batch_sig IS NOT NULL ORDER BY batch_id",
                vec![],
            )
            .unwrap()
        {
            snap.batches.push((
                BatchDescriptor {
                    generation: b.generation,
                    batch_id: b.batch_id,
                    leaf_count: b.leaf_count,
                    merkle_root: array(b.merkle_root),
                },
                OpSignature::from_slice(&b.batch_sig).unwrap(),
                b.leaf_hashes.as_chunks::<64>().0.to_vec(),
            ));
        }
        snap.exhausted = sql
            .query::<OpkBatchRootRow>(
                "SELECT * FROM opk_batches WHERE batch_sig IS NULL ORDER BY batch_id",
                vec![],
            )
            .unwrap()
            .into_iter()
            .map(|r| r.descriptor().unwrap())
            .collect();
        for l in sql
            .query::<LeafRow>(
                "SELECT * FROM opk_leaves ORDER BY batch_id,leaf_index",
                vec![],
            )
            .unwrap()
        {
            snap.leaves.push((
                l.batch_id,
                l.leaf_index,
                array(l.opk_id),
                array(l.kem_fingerprint),
            ));
        }
        snap.claims = sql
            .query::<ClaimTimestampRow>(
                "SELECT claimed_at FROM claim_timestamps ORDER BY claimed_at",
                vec![],
            )
            .unwrap()
            .into_iter()
            .map(|r| r.claimed_at)
            .collect();
        // Compare active enforcement floors (matching `MemoryStore::transition_snapshot`),
        // excluding capture-only rows retained below or equal to the slot floor for retry safety.
        for f in sql
            .query::<FloorRow>(
                "SELECT peer_slot_id, token_hash, floor FROM revoked_token_floors \
                 WHERE token_hash = x'' \
                    OR floor > coalesce( \
                         (SELECT s.floor FROM revoked_token_floors s \
                          WHERE s.peer_slot_id = revoked_token_floors.peer_slot_id \
                            AND s.token_hash = x''), \
                         0 \
                       ) \
                 ORDER BY peer_slot_id, token_hash",
                vec![],
            )
            .unwrap()
        {
            snap.floors.push((
                array(f.peer_slot_id),
                (!f.token_hash.is_empty()).then(|| array(f.token_hash)),
                f.floor,
            ));
        }
        for g in sql.query::<GrantRow>(
            "SELECT w.peer_slot_id, w.token_hash, w.grant_version, \
                 coalesce(w.token_hash = p.active_token_hash, 0) AS pinned \
             FROM write_tokens w JOIN peer_grants p USING(peer_slot_id) ORDER BY w.peer_slot_id, w.token_hash",
            vec![],
        ).unwrap() {
            snap.grants.push((array(g.peer_slot_id), array(g.token_hash), g.grant_version, g.pinned != 0));
        }
        for i in sql
            .query::<InitialRow>(
                "SELECT id,enqueued_at,payload_hash,listed FROM inbox_v3 ORDER BY id",
                vec![],
            )
            .unwrap()
        {
            snap.inbox
                .push((i.id, i.enqueued_at, array(i.payload_hash), i.listed != 0));
        }
        snap
    }

    fn compare<T: std::fmt::Debug + PartialEq>(
        &self,
        memory: StorageResult<T>,
        sqlite: StorageResult<T>,
        now: u64,
    ) -> Result<T, StorageErrorKind> {
        let m = memory.map_err(|e| e.kind());
        assert_eq!(m, sqlite.map_err(|e| e.kind()));
        let id = self.root.account_id();
        let store = self.sqlite.store();
        assert_eq!(
            self.memory
                .get_identity_cert(&id)
                .now_or_never()
                .unwrap()
                .unwrap(),
            store.get_identity_cert().unwrap()
        );
        assert_eq!(
            self.memory
                .handshake_snapshot_v3(&id, now)
                .now_or_never()
                .unwrap()
                .unwrap(),
            store.handshake_snapshot_v3(now).unwrap()
        );
        for seq in 1..=3 {
            assert_eq!(
                self.memory
                    .get_manifest_v3(&id, None, Some(seq), now)
                    .now_or_never()
                    .unwrap()
                    .unwrap(),
                store.get_manifest_v3(None, Some(seq), now).unwrap()
            );
        }
        assert_eq!(self.memory.transition_snapshot(&id), self.state());
        m
    }

    fn publish(&self, mut record: PublishV3Record) -> PublishV3Status {
        if let Some(c) = self.sqlite.store().get_identity_cert().unwrap() {
            let m = self
                .sqlite
                .store()
                .get_manifest_v3(None, None, NOW)
                .unwrap()
                .unwrap()
                .manifest;
            record.mutation =
                storage::testing::test_mutation(c.cert_seq, m.manifest_seq, c.max_batch_id);
        }
        let now = record.timestamp;
        self.compare(
            self.memory
                .publish_v3(record.clone(), now)
                .now_or_never()
                .unwrap(),
            self.sqlite.store().publish_v3(record, now),
            now,
        )
        .unwrap()
    }

    fn genesis(&self, batch: Option<OpkBatchInputV3>) -> PublishV3Record {
        let cert = test_cert(self.root, 3, 1, NOW, NOW + DEFAULT_CERT_TTL_MS);
        PublishV3Record {
            mutation: storage::testing::test_mutation(0, 0, 0),
            cert,
            manifest: test_manifest(self.root.account_id(), 1, 1, &self.spk, NOW, 4),
            spk_update: SpkPublishV3::Install {
                spk: self.spk.clone(),
                initial_opk_batch: batch,
            },
            compromise_revoke: false,
            notify_key: [1; 32].into(),
            timestamp: NOW,
        }
    }

    fn refill(&self, batch: OpkBatchInputV3, cert_seq: u64) -> RefillV3Status {
        let snapshot = self
            .sqlite
            .store()
            .get_own_state_v3(
                self.sqlite
                    .store()
                    .get_identity_cert()
                    .unwrap()
                    .unwrap()
                    .cert_seq,
                None,
            )
            .unwrap();
        let r = RefillPrekeysV3Record {
            mutation: storage::testing::test_mutation(
                cert_seq,
                snapshot.manifest_seq,
                snapshot.max_batch_id,
            ),
            account_id: self.root.account_id(),
            cert_seq,
            batch,
            max_live_opks: usize::MAX,
            timestamp: NOW,
        };
        self.compare(
            self.memory
                .refill_prekeys_v3(r.clone(), NOW)
                .now_or_never()
                .unwrap(),
            self.sqlite.store().refill_prekeys_v3(r, NOW),
            NOW,
        )
        .unwrap()
    }

    fn claim(&self, now: u64) -> Result<bool, StorageErrorKind> {
        let id = self.root.account_id();
        self.compare(
            self.memory
                .claim_bundle_v3(&id, None, now)
                .now_or_never()
                .unwrap(),
            self.sqlite.store().claim_bundle_v3(id, None, now),
            now,
        )
        .map(|b| b.unwrap().opk.is_some())
    }

    fn register(&self, hash: u8, version: u64, now: u64) -> Result<(), StorageErrorKind> {
        let r = RegisterWriteTokenV3Record {
            recipient: self.root.account_id(),
            peer_slot_id: [9; 32],
            token_hash: [hash; 64],
            grant_version: version,
            pin_active: true,
            timestamp: now,
        };
        self.compare(
            self.memory
                .register_write_token_v3(r.clone(), now)
                .now_or_never()
                .unwrap(),
            self.sqlite.store().register_write_token_v3(&r, now),
            now,
        )
    }

    fn revoke(&self, hash: Option<u8>, floor: u64, now: u64) -> u32 {
        self.revoke_bound(hash, floor, None, now).unwrap()
    }

    fn revoke_bound(
        &self,
        hash: Option<u8>,
        floor: u64,
        through: Option<u64>,
        now: u64,
    ) -> Result<u32, StorageErrorKind> {
        let r = RevokeWriteTokenV3Record {
            recipient: self.root.account_id(),
            peer_slot_id: [9; 32],
            token_hash: hash.map(|h| [h; 64]),
            min_grant_version: floor,
            target_through_version: through,
        };
        self.compare(
            self.memory
                .revoke_write_token_v3(r.clone(), now)
                .now_or_never()
                .unwrap(),
            self.sqlite.store().revoke_write_token_v3(&r, now),
            now,
        )
    }
}

#[test]
fn publish_receipts_count_only_live_batches_and_unclaimed_leaves() {
    let t = Trace::new(30);
    let batch = test_opk_batch(1, 1, 2, 3, 4);
    let mut r = t.genesis(Some(batch.clone()));
    let PublishV3Status::Stored(installed) = t.publish(r.clone()) else {
        panic!("install")
    };
    assert_eq!((installed.remaining_opks, installed.live_batches), (2, 1));
    assert_eq!(
        installed.batch,
        Some(
            BatchDescriptor {
                generation: 1,
                batch_id: 1,
                leaf_count: 2,
                merkle_root: batch.merkle_root
            }
            .into()
        )
    );
    assert!(matches!(
        t.refill(test_opk_batch(2, 1, 3, 5, 6), 1),
        RefillV3Status::Stored(_)
    ));
    for _ in 0..3 {
        assert_eq!(t.claim(NOW), Ok(true));
    }
    r.manifest.manifest_seq = 2;
    r.notify_key = [2; 32].into();
    r.spk_update = SpkPublishV3::KeepAndResign {
        spk_sig: test_op_sig(7),
        batch_resignatures: vec![],
    };
    let PublishV3Status::Stored(kept) = t.publish(r.clone()) else {
        panic!("keep")
    };
    assert_eq!(
        (kept.remaining_opks, kept.live_batches, kept.batch),
        (2, 1, None)
    );

    let spk = test_spk(2, 8, 9);
    r.manifest = test_manifest(t.root.account_id(), 1, 3, &spk, NOW, 4);
    r.notify_key = [3; 32].into();
    r.spk_update = SpkPublishV3::Install {
        spk,
        initial_opk_batch: None,
    };
    let PublishV3Status::Stored(empty) = t.publish(r) else {
        panic!("empty install")
    };
    assert_eq!(
        (empty.remaining_opks, empty.live_batches, empty.batch),
        (0, 0, None)
    );
}

#[test]
fn publish_refill_interleaving_and_first_certificate_are_atomic() {
    let t = Trace::new(30);
    let batch = test_opk_batch(1, 1, 3, 3, 4);
    let mut r = t.genesis(Some(batch.clone()));
    let canonical = r.cert.cert_digest();
    r.manifest.manifest_seq = MAX_SAFE_INTEGER;
    assert_eq!(t.publish(r.clone()), PublishV3Status::StaleManifestSeq);
    assert!(!t.sqlite.store().has_tables().unwrap());
    r.manifest.manifest_seq = 1;
    assert!(
        matches!(t.publish(r.clone()), PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 1 && receipt.cert_digest.as_ref() == canonical)
    );
    let descriptor = OpkBatchResignV3 {
        generation: 1,
        batch_id: 1,
        leaf_count: 3,
        merkle_root: batch.merkle_root,
        batch_sig: test_op_sig(5),
    };
    r.spk_update = SpkPublishV3::KeepAndResign {
        spk_sig: test_op_sig(5),
        batch_resignatures: vec![descriptor.clone()],
    };
    r.notify_key = [2; 32].into();
    r.manifest.manifest_seq = 2;
    let body = r.cert.cert_body_bytes();
    let alternate = pq_identity::DelegationCertBody::from_body_bytes(body.as_slice()).unwrap();
    r.cert = DelegationCert::from_body_and_signature(
        alternate,
        pq_identity::RootSignature::from_slice(&vec![0x12; ROOT_SIGNATURE_LENGTH]).unwrap(),
    );
    assert_ne!(canonical, r.cert.cert_digest());
    assert!(
        matches!(t.publish(r.clone()), PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 2 && receipt.cert_digest.as_ref() == canonical)
    );
    r.cert = test_cert(t.root, 9, 1, NOW, NOW + DEFAULT_CERT_TTL_MS);
    r.manifest.manifest_seq = 3;
    assert_eq!(t.publish(r.clone()), PublishV3Status::CertEquivocation);
    r.cert = test_cert(t.root, 9, 2, NOW, NOW + DEFAULT_CERT_TTL_MS);
    r.manifest.cert_seq = 2;
    r.compromise_revoke = true;
    assert_eq!(t.publish(r.clone()), PublishV3Status::ReusedNotifyKey);
    r.notify_key = [3; 32].into();
    r.manifest.manifest_seq = MAX_SAFE_INTEGER;
    assert_eq!(t.publish(r.clone()), PublishV3Status::StaleManifestSeq);
    r.manifest.manifest_seq = 3;
    let mut bad = r.clone();
    if let SpkPublishV3::KeepAndResign {
        batch_resignatures, ..
    } = &mut bad.spk_update
    {
        batch_resignatures[0].leaf_count = 2;
    }
    assert_eq!(t.publish(bad), PublishV3Status::BatchResignMismatch);
    assert!(matches!(
        t.publish(r),
        PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 3
    ));
    let refill = test_opk_batch(2, 1, 1, 5, 6);
    assert_eq!(t.refill(refill.clone(), 1), RefillV3Status::StaleCertSeq);
    assert!(matches!(t.refill(refill, 2), RefillV3Status::Stored(_)));
}

#[test]
fn resignatures_for_exhausted_batches_match_the_original_descriptor() {
    let t = Trace::new(30);
    let batch = test_opk_batch(1, 1, 1, 7, 1);
    let mut r = t.genesis(Some(batch.clone()));
    t.publish(r.clone());
    assert_eq!(t.claim(NOW), Ok(true));
    assert_eq!(t.claim(NOW), Ok(false));
    assert_eq!(t.state().claims, vec![NOW]);
    r.cert = test_cert(t.root, 5, 2, NOW, NOW + DEFAULT_CERT_TTL_MS);
    r.manifest.cert_seq = 2;
    r.manifest.manifest_seq = 2;
    r.notify_key = [2; 32].into();
    let resign = |merkle_root| SpkPublishV3::KeepAndResign {
        spk_sig: test_op_sig(2),
        batch_resignatures: vec![OpkBatchResignV3 {
            generation: 1,
            batch_id: 1,
            leaf_count: 1,
            merkle_root,
            batch_sig: test_op_sig(3),
        }],
    };
    r.spk_update = resign([0; 64]);
    assert_eq!(t.publish(r.clone()), PublishV3Status::BatchResignMismatch);
    r.spk_update = resign(batch.merkle_root);
    assert!(matches!(t.publish(r), PublishV3Status::Stored(_)));
}

#[test]
fn rolling_claims_expiry_and_inventory_limits() {
    let t = Trace::new(30);
    let hour = storage::OPK_CLAIM_BUDGET_WINDOW_MS;
    let mut r = t.genesis(Some(test_opk_batch(1, 1, 64, 1, 2)));
    r.manifest.expires_at = NOW + 2 * hour;
    assert!(matches!(t.publish(r.clone()), PublishV3Status::Stored(_)));
    let mut alias = test_opk_batch(2, 1, 1, 3, 4);
    alias.leaves[0].opk_ek = t.spk.spk_ek.clone();
    alias.leaves[0].opk_id = opk_id(&t.spk.spk_ek).unwrap();
    alias.merkle_root = OpkMerkleTree::from_opk_eks(&[&t.spk.spk_ek])
        .unwrap()
        .root();
    assert_eq!(t.refill(alias, 1), RefillV3Status::DuplicatePrekey);
    for id in 2..=16 {
        assert!(
            matches!(t.refill(test_opk_batch(id, 1, 64, 7, 8), 1), RefillV3Status::Stored(receipt) if receipt.remaining_opks == id as u32 * 64 && receipt.live_batches == id as u32)
        );
    }
    assert_eq!(
        t.refill(test_opk_batch(17, 1, 1, 9, 10), 1),
        RefillV3Status::LimitExceeded
    );
    let mut oversize = test_opk_batch(17, 1, 64, 9, 10);
    oversize.leaves.push(oversize.leaves[0].clone());
    assert_eq!(t.refill(oversize, 1), RefillV3Status::InvalidBatch);
    assert_eq!(t.claim(NOW), Ok(true));
    for _ in 0..31 {
        assert_eq!(t.claim(NOW + hour - 1), Ok(true));
    }
    assert_eq!(t.claim(NOW + hour), Ok(true));
    assert_eq!(t.claim(NOW + hour), Ok(false));
    assert_eq!(
        t.claim(NOW + 2 * hour),
        Err(StorageErrorKind::PeerManifestExpired)
    );
    assert_eq!(
        t.claim(NOW + DEFAULT_CERT_TTL_MS + storage::MAX_CLOCK_SKEW_MS),
        Err(StorageErrorKind::PeerCertExpired)
    );
    assert_eq!(t.state().claims.len(), 32);
}

#[test]
fn targeted_revocation_survives_a_fresh_retry_and_slot_compaction() {
    let t = Trace::new(30);
    t.publish(t.genesis(None));
    assert_eq!(t.register(1, 12, NOW), Ok(()));
    assert_eq!(t.register(2, 8, NOW), Ok(()));
    assert_eq!(t.revoke(Some(1), 3, NOW), 1);
    assert_eq!(t.revoke(Some(1), 3, NOW + 1), 0);
    assert_eq!(
        t.register(1, 12, NOW + 1),
        Err(StorageErrorKind::StaleVersion)
    );
    // A second target can advance its own floor while the slot floor stays at 3.
    assert_eq!(t.revoke(Some(2), 3, NOW + 1), 1);
    assert_eq!(
        t.register(2, 8, NOW + 1),
        Err(StorageErrorKind::StaleVersion)
    );
    assert_eq!(t.register(2, 9, NOW + 1), Ok(()));
    assert_eq!(t.register(3, 4, NOW + 1), Ok(()));
    assert_eq!(t.register(1, 13, NOW + 1), Ok(()));
    assert_eq!(t.revoke(Some(1), 3, NOW + 1), 0);
    assert_eq!(t.revoke_bound(Some(1), 3, Some(12), NOW + 1), Ok(0));
    assert_eq!(
        t.revoke_bound(None, 3, Some(12), NOW + 1),
        Err(StorageErrorKind::InvalidArgument)
    );
    assert_eq!(t.revoke_bound(Some(1), 3, Some(13), NOW + 1), Ok(1));
    assert_eq!(t.revoke(None, 13, NOW + 2), 2);
    assert_eq!(
        t.register(1, 12, NOW + storage::MS_PER_DAY),
        Err(StorageErrorKind::StaleVersion)
    );
    assert_eq!(t.state().floors.len(), 1);
}

#[test]
fn inbox_deadline_count_list_and_sweep_use_thirty_days() {
    for days in [7, 60] {
        let t = Trace::new(days);
        t.publish(t.genesis(None));
        let id = t.root.account_id();
        let initial = test_initial(test_root_pk(8).account_id(), id, t.spk.spk_id, 1, 10);
        t.compare(
            t.memory
                .store_initial_v3(initial.clone(), 10, NOW)
                .now_or_never()
                .unwrap(),
            t.sqlite
                .store()
                .store_initial_v3(initial, 10, NOW)
                .map(|(v, _)| v),
            NOW,
        )
        .unwrap();
        let deadline = NOW + storage::INBOX_TTL_MS;
        assert_eq!(
            t.sqlite.store().compute_earliest_deadline(None).unwrap(),
            Some(deadline)
        );
        for now in [deadline - 1, deadline] {
            let memory = t
                .memory
                .handshake_snapshot_v3(&id, now)
                .now_or_never()
                .unwrap()
                .unwrap();
            let sqlite = t.sqlite.store().handshake_snapshot_v3(now).unwrap();
            assert_eq!(memory, sqlite);
            assert_eq!(memory.pending_initial_messages, usize::from(now < deadline));
            let m = t
                .memory
                .list_initial_messages_v3(&id, 0, 100000, now)
                .now_or_never()
                .unwrap();
            let s = t
                .sqlite
                .store()
                .list_initial_messages_v3(id, 0, 100000, now);
            let page = t.compare(m, s, now).unwrap();
            assert_eq!(page.messages.len(), usize::from(now < deadline));
        }
        // Exercise alarm cleanup independently on a second unread initial.
        let later = NOW + storage::INBOX_TTL_MS;
        let unread = test_initial(test_root_pk(8).account_id(), id, t.spk.spk_id, 2, 10);
        t.compare(
            t.memory
                .store_initial_v3(unread.clone(), 10, later)
                .now_or_never()
                .unwrap(),
            t.sqlite
                .store()
                .store_initial_v3(unread, 10, later)
                .map(|(v, _)| v),
            later,
        )
        .unwrap();
        t.sqlite
            .store()
            .expire_messages_and_initials(later + storage::INBOX_TTL_MS - 1)
            .unwrap();
        assert_eq!(t.state().inbox.len(), 1);
        t.sqlite
            .store()
            .expire_messages_and_initials(later + storage::INBOX_TTL_MS)
            .unwrap();
        assert!(t.state().inbox.is_empty());
        assert!(
            t.sqlite
                .store()
                .compute_earliest_deadline(None)
                .unwrap()
                .is_none()
        );
    }
}

fn install_legacy_receipts(sql: &impl SqlExec, receipts: &[storage::owner::MutationReceipt]) {
    use prost::Message;
    sql.exec_batch(
        "DROP TABLE active_cert_receipt;
        DROP TABLE mutation_receipts;
        CREATE TABLE mutation_receipts (operation_id BLOB PRIMARY KEY, receipt BLOB NOT NULL);",
    )
    .unwrap();
    for receipt in receipts {
        sql.exec(
            "INSERT INTO mutation_receipts VALUES (?,?)",
            params![receipt.operation_id.as_ref(), receipt.encode_to_vec()].unwrap(),
        )
        .unwrap();
    }
}

#[test]
fn cold_v7_receipt_migration_survives_rolled_back_compromise_publish() {
    let t = Trace::new(30);
    let mut r = t.genesis(None);
    let PublishV3Status::Stored(genesis) = t.publish(r.clone()) else {
        panic!("genesis")
    };
    let genesis_id = r.mutation.operation_id;
    // Recreate the original v7 receipt table on disk, then fail halfway through
    // an otherwise valid rotation after it has updated identity_cert.
    install_legacy_receipts(&t.sqlite.sql, std::slice::from_ref(genesis.as_ref()));
    t.sqlite
        .sql
        .exec_batch(
            "CREATE TRIGGER fail_rotation BEFORE UPDATE ON manifest
        BEGIN SELECT RAISE(ABORT,'test rollback'); END;",
        )
        .unwrap();
    r.mutation = storage::testing::test_mutation(1, 1, 0);
    r.compromise_revoke = true;
    r.cert = test_cert(t.root, 7, 2, NOW, NOW + DEFAULT_CERT_TTL_MS);
    r.manifest.cert_seq = 2;
    r.manifest.manifest_seq = 2;
    r.spk_update = SpkPublishV3::KeepAndResign {
        spk_sig: test_op_sig(7),
        batch_resignatures: vec![],
    };
    r.notify_key = [2; 32].into();
    let cache = crate::objects::identity::SchemaCache::default();
    let cold = t.sqlite.store_with_cache(&cache);
    assert!(cold.publish_v3(r.clone(), NOW).is_err());
    assert!(cache.schema_ready.get());
    assert_eq!(
        cold.get_own_state_v3(1, Some(genesis_id))
            .unwrap()
            .receipt
            .as_ref(),
        Some(genesis.as_ref())
    );
    assert!(
        cold.get_own_state_v3(1, Some(r.mutation.operation_id))
            .unwrap()
            .receipt
            .is_none()
    );
    t.sqlite
        .sql
        .exec_batch("DROP TRIGGER fail_rotation")
        .unwrap();
    assert!(
        matches!(cold.publish_v3(r, NOW).unwrap(), PublishV3Status::Stored(receipt) if receipt.revoked_before_seq == 2)
    );
}

#[test]
fn failed_cleanup_alarm_leaves_rotation_retryable() {
    let t = Trace::new(30);
    let mut r = t.genesis(None);
    t.publish(r.clone());
    r.mutation = storage::testing::test_mutation(1, 1, 0);
    r.cert = test_cert(t.root, 7, 2, NOW, NOW + DEFAULT_CERT_TTL_MS);
    r.manifest.manifest_seq = 2;
    r.manifest.cert_seq = 2;
    r.notify_key = [2; 32].into();
    r.spk_update = SpkPublishV3::KeepAndResign {
        spk_sig: test_op_sig(7),
        batch_resignatures: vec![],
    };
    let store = t.sqlite.store();
    let err = store
        .publish_after_arming(r.clone(), NOW, |at| async move {
            assert_eq!(at, NOW + SUPERSEDED_CERT_RETENTION_MS);
            Err(StorageErrorKind::Unavailable.into())
        })
        .now_or_never()
        .unwrap()
        .unwrap_err();
    assert_eq!(err.kind(), StorageErrorKind::Unavailable);
    assert_eq!(
        t.memory.transition_snapshot(&t.root.account_id()),
        t.state()
    );
    assert_eq!(store.get_identity_cert().unwrap().unwrap().cert_seq, 1);
    let result = store
        .publish_after_arming(r.clone(), NOW, |_| async { Ok(()) })
        .now_or_never()
        .unwrap();
    let status = t
        .compare(
            t.memory.publish_v3(r, NOW).now_or_never().unwrap(),
            result,
            NOW,
        )
        .unwrap();
    let PublishV3Status::Stored(receipt) = status else {
        panic!("expected rotated receipt, got {status:?}");
    };
    assert_eq!(receipt.cert_seq, 2);
    assert_eq!(receipt.notify_key_gen, 2);
    let active = store.get_identity_cert().unwrap().unwrap();
    assert_eq!(active.cert_seq, 2);
    assert_eq!(active.notify_key_gen, 2);
    let view = store
        .get_manifest_v3(Some(2), Some(1), NOW)
        .unwrap()
        .unwrap();
    let archived = view.requested_cert.expect("cert 1 must be archived");
    assert_eq!(archived.cert.cert_seq(), 1);
    assert_eq!(archived.superseded_at, Some(NOW));
}

#[test]
fn receipt_window_preserves_active_cert_activation_and_recent_retries() {
    use storage::owner::MAX_MUTATION_RECEIPTS;
    let t = Trace::new(30);
    let mut r = t.genesis(None);
    let PublishV3Status::Stored(genesis) = t.publish(r.clone()) else {
        panic!("genesis")
    };
    r.cert = test_cert(t.root, 7, 2, NOW, NOW + DEFAULT_CERT_TTL_MS);
    r.manifest.cert_seq = 2;
    r.spk_update = SpkPublishV3::KeepAndResign {
        spk_sig: test_op_sig(7),
        batch_resignatures: vec![],
    };
    let mut receipts = vec![*genesis];
    for seq in 2..=(MAX_MUTATION_RECEIPTS + 3) {
        r.manifest.manifest_seq = seq as u64;
        r.notify_key = [seq as u8; 32].into();
        let PublishV3Status::Stored(receipt) = t.publish(r.clone()) else {
            panic!("publish {seq}")
        };
        receipts.push(*receipt);
    }
    let refill = RefillPrekeysV3Record {
        mutation: storage::testing::test_mutation(2, r.manifest.manifest_seq, 0),
        account_id: t.root.account_id(),
        cert_seq: 2,
        batch: test_opk_batch(1, 1, 1, 5, 6),
        max_live_opks: 64,
        timestamp: NOW,
    };
    let apply_refill = || {
        t.compare(
            t.memory
                .refill_prekeys_v3(refill.clone(), NOW)
                .now_or_never()
                .unwrap(),
            t.sqlite.store().refill_prekeys_v3(refill.clone(), NOW),
            NOW,
        )
        .unwrap()
    };
    let RefillV3Status::Stored(last) = apply_refill() else {
        panic!("refill")
    };
    assert_eq!(apply_refill(), RefillV3Status::Stored(last.clone()));
    receipts.push(*last);

    let cache = crate::objects::identity::SchemaCache::default();
    let cold = t.sqlite.store_with_cache(&cache);
    let lookup = |cert_seq, receipt: &storage::owner::MutationReceipt| {
        let id = Some(receipt.operation_id.as_ref().try_into().unwrap());
        let memory = t
            .memory
            .get_own_state_v3(&t.root.account_id(), cert_seq, id)
            .now_or_never()
            .unwrap()
            .unwrap();
        assert_eq!(memory, cold.get_own_state_v3(cert_seq, id).unwrap());
        memory.receipt
    };
    let assert_window = || {
        for (i, receipt) in receipts.iter().enumerate() {
            let retained = i == 1 || i >= receipts.len() - MAX_MUTATION_RECEIPTS;
            assert_eq!(lookup(2, receipt).as_ref(), retained.then_some(receipt));
        }
        let count: CountRow = t
            .sqlite
            .sql
            .query_one("SELECT count(*) AS count FROM mutation_receipts", vec![])
            .unwrap();
        assert_eq!(count.count as usize, MAX_MUTATION_RECEIPTS);
    };
    assert_window();
    install_legacy_receipts(&t.sqlite.sql, &receipts);
    cache.schema_ready.set(false);
    assert_window();

    let spk = test_spk(2, 9, 10);
    r.cert = test_cert(t.root, 8, 3, NOW, NOW + DEFAULT_CERT_TTL_MS);
    r.manifest = test_manifest(
        t.root.account_id(),
        3,
        r.manifest.manifest_seq + 1,
        &spk,
        NOW,
        9,
    );
    r.spk_update = SpkPublishV3::Install {
        spk,
        initial_opk_batch: None,
    };
    r.notify_key = [9; 32].into();
    let PublishV3Status::Stored(next) = t.publish(r) else {
        panic!("rotation")
    };
    assert!(lookup(3, &receipts[1]).is_none());
    assert_eq!(lookup(3, &next).as_ref(), Some(next.as_ref()));
}

#[test]
fn owner_snapshot_and_receipt_survive_every_claim_and_a_cold_store() {
    let t = Trace::new(30);
    t.publish(t.genesis(None));
    let id = t.root.account_id();
    let stamp = storage::testing::test_mutation(1, 1, 0);
    let record = RefillPrekeysV3Record {
        mutation: stamp.clone(),
        cert_seq: 1,
        account_id: id,
        batch: test_opk_batch(1, 1, 2, 3, 4),
        max_live_opks: 64,
        timestamp: NOW,
    };
    let apply = |r: RefillPrekeysV3Record| {
        t.compare(
            t.memory
                .refill_prekeys_v3(r.clone(), NOW)
                .now_or_never()
                .unwrap(),
            t.sqlite.store().refill_prekeys_v3(r, NOW),
            NOW,
        )
    };
    let receipt = apply(record.clone()).unwrap();
    let mut displaced = record.clone();
    displaced.mutation = storage::testing::test_mutation(1, 1, 0);
    displaced.batch = test_opk_batch(2, 1, 2, 5, 6);
    displaced.max_live_opks = 2;
    assert_eq!(apply(displaced).unwrap(), RefillV3Status::StaleBatchId);
    for mask in [3, 2, 0] {
        let view = t
            .compare(
                t.memory
                    .get_own_state_v3(&id, 1, Some(stamp.operation_id))
                    .now_or_never()
                    .unwrap(),
                t.sqlite
                    .store()
                    .get_own_state_v3(1, Some(stamp.operation_id)),
                NOW,
            )
            .unwrap();
        assert_eq!(view.batches.first().map_or(0, |b| b.remaining_leaves), mask);
        assert_eq!(
            receipt,
            RefillV3Status::Stored(Box::new(view.receipt.unwrap()))
        );
        assert_eq!(apply(record.clone()).unwrap(), receipt);
        if mask > 0 {
            t.claim(NOW).unwrap();
        }
    }
    let mut conflict = record;
    conflict.mutation.effect_digest[0] ^= 1;
    assert_eq!(apply(conflict), Err(StorageErrorKind::InvalidArgument));
}
