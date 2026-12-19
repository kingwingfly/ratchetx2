#![doc = include_str!("../README.md")]
#![deny(
    missing_docs,
    rustdoc::broken_intra_doc_links,
    elided_lifetimes_in_paths
)]

pub mod attachment;
pub mod call;
mod clock;
mod envelope;
pub mod error;
mod grants;
mod owner;
mod peer_session;
mod pins;
#[cfg(feature = "prost")]
pub mod proto;
pub use owner::*;
pub mod rotation;
mod safety;
#[cfg(feature = "serde")]
mod serde_helpers;
pub mod v3;

#[cfg(test)]
extern crate self as session;
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod test_env;

use core::fmt;
use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;
pub use clock::{DEFAULT_MAX_TRUSTED_DRIFT_MS, ServerClock, parse_http_date_millis};
pub use envelope::{DecryptedMessage, Sealed};
#[allow(unused_imports)]
pub(crate) use envelope::{WriteToken, checked_initial_hello, extract_hello, zeroize_bytes};
pub use error::{Error, ErrorKind, Result};
pub use grants::PendingGrant;
use hmac::{Hmac, KeyInit, Mac};
pub(crate) use peer_session::Active;
pub use peer_session::{CompletedChallengeV3, Role, Session, SessionState};
pub use pins::PeerCertPin;
pub use pq_identity::{
    self, AccountId, CERT_BODY_DIGEST_LENGTH, CERT_BODY_LENGTH, CERT_DIGEST_LENGTH,
    CERT_RENEWAL_AGE_MS, DEFAULT_CERT_TTL_MS, DelegationCert, DelegationCertBody,
    IK_KEM_PUBLIC_KEY_LENGTH, IK_KEM_SECRET_KEY_SEED_LENGTH, IkKemPublicKey, IkKemSecretKey,
    MIN_INITIAL_RUNWAY_MS, OpPublicKey, OpSecretKey, PEER_SLOT_KEY_LENGTH, ROOT_PUBLIC_KEY_LENGTH,
    RootPublicKey, RootSecretKey, RootSignature, derive_peer_slot_key,
};
pub use protocol::{self, NormalizedAudience, normalize_audience};
use protocol::{
    MAX_SAFE_INTEGER,
    attachment::{LocalAttachments, StartUploadRequest},
    handshake_v3::NOTIFY_KEY_LENGTH,
    mailbox_v3::PEER_SLOT_ID_LENGTH,
    notify_v3::SubscribeRequest,
};
pub use rotation::*;
pub use safety::safety_number;
use sha2::Sha512;
use subtle::ConstantTimeEq;
pub use v3::*;
pub use x3dh::{HANDSHAKE_ID_LENGTH, LocalPrekeys, MANIFEST_DIGEST_LENGTH, PrekeyId};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Default validity lifetime for a signed `CapabilityManifestV3`: 30 days in milliseconds.
pub const DEFAULT_MANIFEST_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Request at most the default mailbox fetch limit per page when `limit == 0`.
pub(crate) const MAX_RECEIVE_PAGE: u32 = 100;

/// Maximum number of rolling non-preserved locally signed `CapabilityManifestV3` digests retained
/// in [`ClientState`].
pub const MAX_RECENT_MANIFEST_DIGESTS: usize = 16;

/// Hard upper bound on `recent_manifest_digests` retained in steady state.
pub const MAX_RETAINED_MANIFEST_DIGESTS: usize = 144;

/// Maximum manifest digests stored transiently while a publish is in flight.
pub const MAX_STORED_MANIFEST_DIGESTS: usize = MAX_RETAINED_MANIFEST_DIGESTS + 1;

/// Maximum unconfirmed staged digests bound to still-retained SPKs kept past
/// [`MAX_RECENT_MANIFEST_DIGESTS`].
const MAX_UNCONFIRMED_RETAINED_SPK_DIGESTS: usize = 4;

/// Maximum pending write-token registrations retained per session (matches relay per-peer grant
/// cap).
pub const MAX_PENDING_REGISTER_GRANTS: usize = 4;

/// Maximum per-peer certificate pins retained in [`ClientState`].
pub const MAX_PEER_PINS: usize = 4_096;

/// Maximum committed inbound `InitialBodyV3::carried_digest` entries retained for deduplicating
/// carried mailbox initials and post-persist/pre-ack inbox crash replays.
pub const MAX_PROCESSED_INITIAL_DIGESTS: usize = 256;

/// Maximum gracefully superseded `ML-KEM-1024` identity keys retained until certificate expiry
/// so in-flight Flight-2 challenges referencing a superseded `cert_seq` can still complete.
pub const MAX_RETAINED_IK_KEM_KEYS: usize = 8;

/// Maximum responder-side pending deniable handshakes awaiting Flight-3 confirmation.
pub const MAX_PENDING_INBOUND_HANDSHAKES: usize = 64;

/// Maximum responder-side pending deniable handshakes retained concurrently per peer (`3`, so 3
/// ephemeral Flight-3 confirmation grants + 1 pinned active grant never exceed the relay's 4-grant
/// per-peer cap).
pub const MAX_PENDING_INBOUND_PER_PEER: usize = 3;

/// Maximum lifetime of an unconfirmed responder-side pending deniable handshake (35 days).
pub const PENDING_INBOUND_TTL_MS: u64 = 35 * 24 * 60 * 60 * 1000;

/// Number of earlier sessions with a peer that a [`Session`] keeps, only to decrypt messages sent
/// on them; see [`Session::keep`].
pub const KEPT_SESSIONS: usize = 3;

/// How many times the peers may turn between one sending on its active session and the other's
/// message decrypting only on an earlier one before the active session is retired.
pub const MAX_DIRECTION_CHANGES: u32 = 5;

/// Domain-separation prefix for opaque per-peer mailbox slot IDs (`HMAC-SHA512`).
const PEER_SLOT_DOMAIN: &[u8] = b"session.v3/peer-slot\0";

/// Domain-separation prefix for deterministic 16-byte `PushV3` client idempotency IDs (`SHA-512`).
pub(crate) const CLIENT_MESSAGE_ID_DOMAIN: &[u8] = b"session.v3/client-message-id\0";

/// Framing overhead added by `party::Party::encrypt`: `nonce[32] + GCM tag[16] + HMAC-SHA512[64]`.
pub(crate) const PARTY_AEAD_OVERHEAD: usize = 32 + 16 + 64;

/// A signed manifest and the only SPK it authorizes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ManifestBinding {
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::bytes_64"))]
    digest: [u8; MANIFEST_DIGEST_LENGTH],
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::bytes_64"))]
    spk_id: PrekeyId,
    status: ManifestStatus,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
enum ManifestStatus {
    Staged,
    Confirmed,
}

pub(crate) type EvictedManifestDigest = (usize, ManifestBinding);
pub(crate) type DisplacedProtectedBatches = ([u8; 16], Vec<(u64, u64)>);

/// Lock-free attachment upload initiation (equivalent to [`Client::start_upload`] without
/// borrowing [`Client`]).
pub async fn start_upload_with(
    attachments: &impl LocalAttachments,
    size: u64,
) -> Result<attachment::Upload> {
    let chunks = u32::try_from(attachment::chunk_count(size))
        .map_err(|_| Error::from(ErrorKind::LimitExceeded))?;
    let key = attachment::try_generate_key()?;
    let response = attachments
        .start_upload(StartUploadRequest {
            chunks,
            delete_hash: Bytes::copy_from_slice(&attachment::delete_hash(&key)),
        })
        .await?;
    Ok(attachment::Upload::new(
        protocol::fixed(&response.id)?,
        Zeroizing::new(protocol::fixed(&response.upload_token)?),
        key,
        chunks,
        (response.expires != 0).then_some(response.expires),
    ))
}

/// Generate a fresh 32-byte random `peer_slot_key`.
fn generate_peer_slot_key() -> Result<Zeroizing<[u8; PEER_SLOT_KEY_LENGTH]>> {
    let mut key = Zeroizing::new([0u8; PEER_SLOT_KEY_LENGTH]);
    getrandom::fill(key.as_mut_slice())
        .map_err(|e| Error::new(ErrorKind::RandomnessUnavailable, e))?;
    Ok(key)
}

// -------------------------------------------------------------------------------------------------
// Client and ClientState.

/// A Pure-PQC v3 client identity on a handshake and mailbox relay.
///
/// Holds `{active, pending}` `ML-DSA-87` operational keys & `SLH-DSA-SHA2-256f` delegation
/// certificates, a stable `peer_slot_key`, a private `notify_key`, `ML-KEM-1024` local prekeys,
/// per-peer certificate pins, and unified mailbox watermarks.
///
/// Use [`Client::generate`] / [`Client::from_root_key`] for native/tests,
/// [`Client::from_initial_cert`] when root signing happens off-thread in the browser `slh_signer`
/// Web Worker, or [`Client::restore`] to resume from persisted [`ClientState`].
pub struct Client<H> {
    live_batch_ids: Option<(protocol::handshake_v3::OwnerBase, Vec<u64>)>,
    /// Tracks an already-committed empty-install cert rotation `(receipt, compromise_revoke)`
    /// whose follow-up OPK refill has not yet completed, so retrying `rotate_cert_with_root`
    /// resumes the refill without minting another certificate.
    pub(crate) pending_post_rotation_refill:
        Option<(protocol::handshake_v3::PublishV3Response, bool)>,
    /// Protects `(generation, batch_id)` references belonging to a previous pending owner mutation
    /// temporarily displaced into `PreparedCertPublishV3.displaced_mutation` during recovery
    /// staging (`(recovery_operation_id, batches)`), so cancelling the staged recovery publish
    /// before send can never restore a journal pointing at an exhausted/pruned OPK batch.
    pub(crate) displaced_protected_batches: Option<DisplacedProtectedBatches>,
    pub(crate) handshake: H,
    pub(crate) state: ClientState,
    pub(crate) root_pk: RootPublicKey,
    pub(crate) account_id: AccountId,
    pub(crate) clock: ServerClock,
}

impl<H: fmt::Debug> fmt::Debug for Client<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("handshake", &self.handshake)
            .field("account_id", &self.account_id)
            .field("state", &self.state)
            .field("clock", &self.clock)
            .finish()
    }
}

/// Gracefully superseded `ML-KEM-1024` identity key retained until certificate expiry (wiped on
/// compromise revocation).
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub(crate) struct RetainedIkKemKey {
    pub(crate) cert_seq: u64,
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::ik_kem_secret_key"))]
    pub(crate) key: IkKemSecretKey,
    pub(crate) expires_at: u64,
}

impl ZeroizeOnDrop for RetainedIkKemKey {}

impl fmt::Debug for RetainedIkKemKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetainedIkKemKey")
            .field("cert_seq", &self.cert_seq)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Persisted Pure-PQC v3 client state.
///
/// Zeroizes all secret material (`active_op_key`, `active_ik_kem_key`, `retained_ik_kem_keys`,
/// `pending_inbound_handshakes`, `peer_slot_key`, `notify_key`, and `prekeys`) on drop; [`Debug`]
/// redacts every secret key.
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(try_from = "RawClientState")
)]
pub struct ClientState {
    pub(crate) root_pk: RootPublicKey,
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::op_secret_key"))]
    pub(crate) active_op_key: OpSecretKey,
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::ik_kem_secret_key"))]
    pub(crate) active_ik_kem_key: IkKemSecretKey,
    pub(crate) active_cert: DelegationCert,
    pub(crate) pending_mutation: Option<PendingMutation>,
    pub(crate) relay_cert_seq: u64,
    pub(crate) max_batch_id: Option<u64>,
    /// Stable private 32-byte peer-slot key (NEVER derived from rotating `op_sk`).
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::zeroizing_32"))]
    pub(crate) peer_slot_key: Zeroizing<[u8; PEER_SLOT_KEY_LENGTH]>,
    /// Active private 32-byte `notify_key` for `notify.v3` WebSocket `HMAC-SHA512` auth.
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::zeroizing_32"))]
    pub(crate) notify_key: Zeroizing<[u8; NOTIFY_KEY_LENGTH]>,
    /// Monotonic generation of `notify_key` confirmed by the relay (`0` before first publish).
    pub(crate) notify_key_gen: u64,
    /// Bob's local `ML-KEM-1024` prekey generations and RFC 9162 OPK batches.
    pub(crate) prekeys: LocalPrekeys,
    pub(crate) last_timestamp: u64,
    /// Strictly increasing `CapabilityManifestV3.manifest_seq`.
    pub(crate) manifest_seq: u64,
    /// Strictly increasing SPK `generation` counter (decoupled from `cert_seq`).
    pub(crate) prekey_generation: u64,
    manifest_bindings: Vec<ManifestBinding>,
    /// Unified mailbox high-water sequence number last committed locally.
    pub(crate) mailbox_cursor: u64,
    /// Unified mailbox sequence number committed locally awaiting server prefix ACK (`0` if none).
    pub(crate) pending_mailbox_ack: u64,
    /// Identity-wide monotonic write-token grant version counter (starts at `1`).
    pub(crate) next_grant_version: u64,
    /// Per-peer root key pins, anti-rollback pins, and cached verified certificates.
    #[cfg_attr(feature = "serde", serde(serialize_with = "serialize_peer_pins"))]
    pub(crate) peer_pins: BTreeMap<AccountId, PeerCertPin>,
    /// Bounded FIFO of `SHA-512` `InitialBodyV3::carried_digest` values for committed inbound
    /// initial messages (standalone inbox and carried mailbox initials alike).
    #[cfg_attr(
        feature = "serde",
        serde(serialize_with = "serialize_processed_initial_digests")
    )]
    pub(crate) processed_initial_digests: VecDeque<[u8; 64]>,
    /// Gracefully superseded `ML-KEM-1024` identity keys retained until expiry (at most 8).
    pub(crate) retained_ik_kem_keys: Vec<RetainedIkKemKey>,
    /// Responder-side pending deniable handshakes awaiting Flight-3 confirmation (at most 64).
    pub(crate) pending_inbound_handshakes: Vec<PendingInboundHandshake>,
}

impl ZeroizeOnDrop for ClientState {}

impl fmt::Debug for ClientState {
    /// Redacts `active_op_key`, `pending_op_key`, `peer_slot_key`, `notify_key`, and
    /// `pending_notify_key`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientState")
            .field("root_pk", &self.root_pk)
            .field("active_cert", &self.active_cert)
            .field("has_pending_cert", &self.pending_cert().is_some())
            .field("notify_key_gen", &self.notify_key_gen)
            .field(
                "has_pending_notify_key",
                &self
                    .pending_mutation
                    .as_ref()
                    .is_some_and(|p| p.publish().is_some()),
            )
            .field("prekeys", &self.prekeys)
            .field("last_timestamp", &self.last_timestamp)
            .field("pending_mutation", &self.pending_mutation.is_some())
            .field("manifest_seq", &self.manifest_seq)
            .field("prekey_generation", &self.prekey_generation)
            .field("recent_manifest_digests", &self.manifest_bindings.len())
            .field("mailbox_cursor", &self.mailbox_cursor)
            .field("pending_mailbox_ack", &self.pending_mailbox_ack)
            .field("next_grant_version", &self.next_grant_version)
            .field("peer_pins", &self.peer_pins.len())
            .field(
                "processed_initial_digests",
                &self.processed_initial_digests.len(),
            )
            .finish_non_exhaustive()
    }
}

impl ClientState {
    /// Construct a fresh [`ClientState`] from a verified initial
    /// `(active_op_key, active_ik_kem_key, active_cert)` tuple and a stable private `peer_slot_key`
    /// (derived at vault creation via [`pq_identity::derive_peer_slot_key`] or generated from CSPRNG).
    pub fn from_initial_cert(
        active_op_key: OpSecretKey,
        active_ik_kem_key: IkKemSecretKey,
        active_cert: DelegationCert,
        peer_slot_key: Zeroizing<[u8; PEER_SLOT_KEY_LENGTH]>,
    ) -> Result<Self> {
        active_cert.validate_cheap(None, None)?;
        if active_cert.op_pk_bytes() != active_op_key.public_key().as_bytes()
            || active_cert.ik_kem_pk_bytes() != active_ik_kem_key.public_key().as_bytes()
        {
            return Err(ErrorKind::InvalidKeys.into());
        }
        let root_pk = active_cert.root_pk();
        let state = Self {
            root_pk,
            active_op_key,
            active_ik_kem_key,
            active_cert,
            pending_mutation: None,
            relay_cert_seq: 0,
            max_batch_id: None,
            peer_slot_key,
            notify_key: Zeroizing::new([0u8; NOTIFY_KEY_LENGTH]),
            notify_key_gen: 0,

            prekeys: LocalPrekeys::new(),
            last_timestamp: 0,

            manifest_seq: 0,
            prekey_generation: 0,
            manifest_bindings: Vec::new(),
            mailbox_cursor: 0,
            pending_mailbox_ack: 0,
            next_grant_version: 1,
            peer_pins: BTreeMap::new(),
            processed_initial_digests: VecDeque::new(),
            retained_ik_kem_keys: Vec::new(),
            pending_inbound_handshakes: Vec::new(),
        };
        state.validate()?;
        Ok(state)
    }

    pub(crate) fn retain_superseded_ik_kem_key(
        &mut self,
        cert_seq: u64,
        key: IkKemSecretKey,
        expires_at: u64,
    ) {
        self.retained_ik_kem_keys.retain(|k| k.cert_seq != cert_seq);
        self.retained_ik_kem_keys.push(RetainedIkKemKey {
            cert_seq,
            key,
            expires_at,
        });
        while self.retained_ik_kem_keys.len() > MAX_RETAINED_IK_KEM_KEYS {
            self.retained_ik_kem_keys.remove(0);
        }
    }

    /// Account's 64-byte `SLH-DSA-SHA2-256f` root public key.
    #[must_use]
    pub const fn root_pk(&self) -> RootPublicKey {
        self.root_pk
    }

    /// Account's 32-byte [`AccountId`] routing handle.
    #[must_use]
    pub fn account_id(&self) -> AccountId {
        self.root_pk.account_id()
    }

    /// Currently active [`DelegationCert`].
    #[must_use]
    pub fn active_cert(&self) -> &DelegationCert {
        &self.active_cert
    }

    /// Pending [`DelegationCert`] staged during an in-flight rotation, if any.
    #[must_use]
    pub fn pending_cert(&self) -> Option<&DelegationCert> {
        self.pending_mutation
            .as_ref()
            .and_then(PendingMutation::candidate)
            .map(|c| &c.cert)
    }

    /// Highest `cert_seq` present locally across `{active_cert, pending_cert}`.
    #[must_use]
    pub fn highest_local_cert_seq(&self) -> u64 {
        self.active_cert
            .cert_seq()
            .max(self.pending_cert().map_or(0, DelegationCert::cert_seq))
    }

    /// Confirmed generation counter of `notify_key` (`0` before first `PublishV3` commits).
    #[must_use]
    pub const fn notify_key_gen(&self) -> u64 {
        self.notify_key_gen
    }

    /// Unified mailbox high-water sequence number last committed locally.
    #[must_use]
    pub const fn mailbox_cursor(&self) -> u64 {
        self.mailbox_cursor
    }

    /// Unified mailbox sequence number committed locally and awaiting server prefix ACK (`0` if
    /// none).
    #[must_use]
    pub const fn pending_mailbox_ack(&self) -> u64 {
        self.pending_mailbox_ack
    }

    /// Next identity-wide monotonic write-token grant version (`>= 1`).
    #[must_use]
    pub fn next_grant_version(&self) -> u64 {
        self.next_grant_version.max(1)
    }

    /// Read-only map of pinned peer root keys, anti-rollback state, and cached certificates.
    #[must_use]
    pub fn peer_pins(&self) -> &BTreeMap<AccountId, PeerCertPin> {
        &self.peer_pins
    }

    /// Opaque 32-byte per-peer mailbox slot identifier sent to the relay so the relay stays blind
    /// to `peer_account_id`:
    /// `HMAC-SHA512(peer_slot_key, b"session.v3/peer-slot\0" || peer_account_id)[..32]`.
    ///
    /// Because `peer_slot_key` is stable and NEVER derived from the rotating operational key
    /// `op_sk`, certificate rotations never orphan existing write-token grants.
    #[must_use]
    pub fn peer_slot_id(&self, peer_account_id: &AccountId) -> [u8; PEER_SLOT_ID_LENGTH] {
        let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(self.peer_slot_key.as_slice())
            .expect("HMAC accepts keys of any length");
        mac.update(PEER_SLOT_DOMAIN);
        mac.update(peer_account_id.as_bytes());
        let full = mac.finalize().into_bytes();
        let mut out = [0u8; PEER_SLOT_ID_LENGTH];
        out.copy_from_slice(&full[..PEER_SLOT_ID_LENGTH]);
        out
    }

    pub(crate) fn is_initial_processed(&self, digest: &[u8; 64]) -> bool {
        self.processed_initial_digests
            .iter()
            .any(|d| bool::from(d.as_slice().ct_eq(digest.as_slice())))
    }

    pub(crate) fn record_processed_initial_digest(&mut self, digest: [u8; 64]) {
        if self.is_initial_processed(&digest) {
            return;
        }
        while self.processed_initial_digests.len() >= MAX_PROCESSED_INITIAL_DIGESTS {
            self.processed_initial_digests.pop_front();
        }
        self.processed_initial_digests.push_back(digest);
    }

    pub(crate) fn prepare_peer_pin_upsert(
        &self,
        pin: PeerCertPin,
    ) -> Result<(AccountId, PeerCertPin)> {
        let id = pin.account_id();
        if let Some(existing) = self.peer_pins.get(&id) {
            let mut merged = existing.clone();
            merged.merge_from_owned(pin)?;
            return Ok((id, merged));
        }
        pin.validate()?;
        if self.peer_pins.len() >= MAX_PEER_PINS {
            return Err(ErrorKind::LimitExceeded.into());
        }
        Ok((id, pin))
    }

    pub(crate) fn install_validated_peer_pin(&mut self, id: AccountId, pin: PeerCertPin) {
        self.peer_pins.insert(id, pin);
    }

    pub(crate) fn upsert_peer_pin(&mut self, pin: PeerCertPin) -> Result<()> {
        let id = pin.account_id();
        if let Some(existing) = self.peer_pins.get_mut(&id) {
            return existing.merge_from_owned(pin);
        }
        pin.validate()?;
        if self.peer_pins.len() >= MAX_PEER_PINS {
            return Err(ErrorKind::LimitExceeded.into());
        }
        self.peer_pins.insert(id, pin);
        Ok(())
    }

    fn pending_manifest_digest(&self) -> Option<[u8; 64]> {
        self.pending_mutation
            .as_ref()
            .and_then(PendingMutation::publish)
            .and_then(|r| r.manifest.as_ref())
            .and_then(|m| m.digest().ok())
    }

    /// Whether a publish can preserve the supplied in-flight messages' manifest references.
    pub fn has_spare_manifest_digest_slot(&self, preserve: &[[u8; 64]]) -> bool {
        let pending = self.pending_manifest_digest();
        self.manifest_bindings
            .iter()
            .filter(|b| preserve.contains(&b.digest) || Some(b.digest) == pending)
            .count()
            < MAX_RETAINED_MANIFEST_DIGESTS
    }
    fn eviction_index(&self, preserve: &[[u8; 64]], hard: bool) -> Option<usize> {
        let pending = self.pending_manifest_digest();
        let bindings = &self.manifest_bindings[..self.manifest_bindings.len().saturating_sub(1)];
        let unconfirmed = bindings
            .iter()
            .filter(|b| {
                b.status == ManifestStatus::Staged && self.prekeys.contains_spk_id(&b.spk_id)
            })
            .count();
        bindings
            .iter()
            .enumerate()
            .filter(|(_, b)| !preserve.contains(&b.digest) && Some(b.digest) != pending)
            .filter_map(|(i, b)| {
                let retained = self.prekeys.contains_spk_id(&b.spk_id);
                let priority = match (retained, b.status) {
                    (false, ManifestStatus::Staged) => 0,
                    (false, ManifestStatus::Confirmed) => 1,
                    (true, ManifestStatus::Staged)
                        if hard || unconfirmed >= MAX_UNCONFIRMED_RETAINED_SPK_DIGESTS =>
                    {
                        2
                    }
                    _ if hard => 3,
                    _ => return None,
                };
                Some((priority, i))
            })
            .min()
            .map(|(_, i)| i)
    }
    fn stage_manifest_digest(
        &mut self,
        digest: [u8; 64],
        spk_id: PrekeyId,
        preserve: &[[u8; 64]],
    ) -> Vec<EvictedManifestDigest> {
        if self.manifest_bindings.iter().any(|b| b.digest == digest) {
            return Vec::new();
        }
        self.manifest_bindings.push(ManifestBinding {
            digest,
            spk_id,
            status: ManifestStatus::Staged,
        });
        if self.manifest_bindings.len() > MAX_STORED_MANIFEST_DIGESTS {
            let pending = self.pending_manifest_digest();
            let i = self.eviction_index(preserve, true).unwrap_or_else(|| {
                self.manifest_bindings
                    .iter()
                    .position(|b| Some(b.digest) != pending)
                    .unwrap_or(0)
            });
            return vec![(i, self.manifest_bindings.remove(i))];
        }
        Vec::new()
    }
    fn record_confirmed_manifest_digest(&mut self, digest: [u8; 64], spk_id: PrekeyId) {
        self.stage_manifest_digest(digest, spk_id, &[]);
        if let Some(binding) = self
            .manifest_bindings
            .iter_mut()
            .find(|b| b.digest == digest)
        {
            binding.status = ManifestStatus::Confirmed;
        }
    }
    fn prune_manifest_digests_preserving(&mut self, preserve: &[[u8; 64]]) {
        let pending = self.pending_manifest_digest();
        while self
            .manifest_bindings
            .iter()
            .filter(|b| !preserve.contains(&b.digest) && Some(b.digest) != pending)
            .count()
            > MAX_RECENT_MANIFEST_DIGESTS
            || self.manifest_bindings.len() > MAX_RETAINED_MANIFEST_DIGESTS
        {
            let Some(i) = self.eviction_index(
                preserve,
                self.manifest_bindings.len() > MAX_RETAINED_MANIFEST_DIGESTS,
            ) else {
                break;
            };
            self.manifest_bindings.remove(i);
        }
    }
    fn rollback_manifest_digest(&mut self, added: [u8; 64], evicted: &[EvictedManifestDigest]) {
        self.manifest_bindings
            .retain(|b| b.digest != added || b.status == ManifestStatus::Confirmed);
        for &(i, b) in evicted.iter().rev() {
            self.manifest_bindings
                .insert(i.min(self.manifest_bindings.len()), b);
        }
    }

    /// Strictly validate every invariant of [`ClientState`] (called on construction and
    /// deserialization via both `serde` and `prost`).
    pub fn validate(&self) -> Result<()> {
        let account_id = self.root_pk.account_id();
        self.active_cert
            .validate_cheap(Some(&account_id), Some(&self.root_pk))
            .map_err(|_| Error::from(ErrorKind::MalformedState))?;
        if self.active_cert.op_pk_bytes() != self.active_op_key.public_key().as_bytes()
            || self.active_cert.ik_kem_pk_bytes() != self.active_ik_kem_key.public_key().as_bytes()
        {
            return Err(ErrorKind::MalformedState.into());
        }
        if !self.prekeys.all_generations_belong_to(&account_id) {
            return Err(ErrorKind::MalformedState.into());
        }
        if let Some(p) = &self.pending_mutation {
            p.validate_for_state(self, true)?;
        }
        if self.relay_cert_seq > MAX_SAFE_INTEGER
            || self.max_batch_id.is_some_and(|b| b > MAX_SAFE_INTEGER)
            || self
                .max_batch_id
                .is_some_and(|b| b < MAX_SAFE_INTEGER && self.prekeys.next_batch_id() <= b)
        {
            return Err(ErrorKind::MalformedState.into());
        }
        if self.last_timestamp > MAX_SAFE_INTEGER
            || self.manifest_seq > MAX_SAFE_INTEGER
            || self.prekey_generation > MAX_SAFE_INTEGER
            || self.notify_key_gen > MAX_SAFE_INTEGER
            || self.mailbox_cursor > MAX_SAFE_INTEGER
            || self.pending_mailbox_ack > MAX_SAFE_INTEGER
            || self.pending_mailbox_ack > self.mailbox_cursor
            || self.next_grant_version == 0
            || self.next_grant_version > MAX_SAFE_INTEGER
            || self.manifest_bindings.len() > MAX_STORED_MANIFEST_DIGESTS
            || self.manifest_bindings.iter().enumerate().any(|(i, b)| {
                self.manifest_bindings[..i]
                    .iter()
                    .any(|p| p.digest == b.digest)
            })
            || (self.manifest_seq > 0
                && self.relay_cert_seq == self.active_cert.cert_seq()
                && self.max_batch_id.is_some()
                && self.manifest_bindings.is_empty())
            || self.peer_pins.len() > MAX_PEER_PINS
            || self.processed_initial_digests.len() > MAX_PROCESSED_INITIAL_DIGESTS
        {
            return Err(ErrorKind::MalformedState.into());
        }
        for (key_id, pin) in &self.peer_pins {
            pin.validate()?;
            if pin.account_id() != *key_id {
                return Err(ErrorKind::MalformedState.into());
            }
        }
        for (idx, digest) in self.processed_initial_digests.iter().enumerate() {
            if self
                .processed_initial_digests
                .iter()
                .take(idx)
                .any(|prev| prev == digest)
            {
                return Err(ErrorKind::MalformedState.into());
            }
        }
        if self.retained_ik_kem_keys.len() > MAX_RETAINED_IK_KEM_KEYS
            || self.pending_inbound_handshakes.len() > MAX_PENDING_INBOUND_HANDSHAKES
        {
            return Err(ErrorKind::MalformedState.into());
        }
        for (idx, entry) in self.retained_ik_kem_keys.iter().enumerate() {
            if entry.cert_seq == 0
                || entry.cert_seq >= self.active_cert.cert_seq()
                || entry.expires_at == 0
                || entry.expires_at > MAX_SAFE_INTEGER
                || self.retained_ik_kem_keys[..idx]
                    .iter()
                    .any(|prev| prev.cert_seq == entry.cert_seq)
            {
                return Err(ErrorKind::MalformedState.into());
            }
        }
        for (idx, pending) in self.pending_inbound_handshakes.iter().enumerate() {
            pending.validate(&account_id)?;
            if self.pending_inbound_handshakes[..idx].iter().any(|prev| {
                prev.handshake_id == pending.handshake_id
                    || prev.initial_digest == pending.initial_digest
                    || prev.inbound_token_hash == pending.inbound_token_hash
                    || prev.confirm_token_hash == pending.confirm_token_hash
            }) {
                return Err(ErrorKind::MalformedState.into());
            }
        }
        Ok(())
    }
}

#[cfg(feature = "serde")]
fn serialize_peer_pins<S: serde::Serializer>(
    map: &BTreeMap<AccountId, PeerCertPin>,
    serializer: S,
) -> core::result::Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq as _;
    let mut seq = serializer.serialize_seq(Some(map.len()))?;
    for pin in map.values() {
        seq.serialize_element(pin)?;
    }
    seq.end()
}

#[cfg(feature = "serde")]
fn serialize_processed_initial_digests<S: serde::Serializer>(
    queue: &VecDeque<[u8; 64]>,
    serializer: S,
) -> core::result::Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq as _;
    let mut seq = serializer.serialize_seq(Some(queue.len()))?;
    for &digest in queue {
        seq.serialize_element(&serde_helpers::Bytes64Wrap(digest))?;
    }
    seq.end()
}

#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
#[serde(rename = "ClientState")]
struct RawClientState {
    root_pk: RootPublicKey,
    #[serde(with = "serde_helpers::op_secret_key")]
    active_op_key: OpSecretKey,
    #[serde(with = "serde_helpers::ik_kem_secret_key")]
    active_ik_kem_key: IkKemSecretKey,
    active_cert: DelegationCert,
    pending_mutation: Option<PendingMutation>,
    #[serde(default)]
    relay_cert_seq: u64,
    max_batch_id: Option<u64>,
    #[serde(with = "serde_helpers::zeroizing_32")]
    peer_slot_key: Zeroizing<[u8; PEER_SLOT_KEY_LENGTH]>,
    #[serde(with = "serde_helpers::zeroizing_32")]
    notify_key: Zeroizing<[u8; NOTIFY_KEY_LENGTH]>,
    notify_key_gen: u64,
    prekeys: LocalPrekeys,
    last_timestamp: u64,
    manifest_seq: u64,
    prekey_generation: u64,
    #[serde(
        deserialize_with = "serde_helpers::deserialize_bounded_vec::<_, _, MAX_STORED_MANIFEST_DIGESTS>"
    )]
    manifest_bindings: Vec<ManifestBinding>,
    mailbox_cursor: u64,
    pending_mailbox_ack: u64,
    next_grant_version: u64,
    #[serde(deserialize_with = "serde_helpers::deserialize_bounded_vec::<_, _, MAX_PEER_PINS>")]
    peer_pins: Vec<PeerCertPin>,
    #[serde(
        deserialize_with = "serde_helpers::deserialize_bounded_vec_bytes_64::<_, MAX_PROCESSED_INITIAL_DIGESTS>"
    )]
    processed_initial_digests: Vec<[u8; 64]>,
    #[serde(
        default,
        deserialize_with = "serde_helpers::deserialize_bounded_vec::<_, _, MAX_RETAINED_IK_KEM_KEYS>"
    )]
    retained_ik_kem_keys: Vec<RetainedIkKemKey>,
    #[serde(
        default,
        deserialize_with = "serde_helpers::deserialize_bounded_vec::<_, _, MAX_PENDING_INBOUND_HANDSHAKES>"
    )]
    pending_inbound_handshakes: Vec<PendingInboundHandshake>,
}

/// Legacy states persisted before `relay_cert_seq` existed left it `0` even when `manifest_seq > 0`.
/// Shared between both `serde` and `prost` restoration so both codecs enforce identical migration semantics.
#[cfg(any(feature = "serde", feature = "prost"))]
fn normalize_legacy_relay_cert_seq(
    relay_cert_seq: u64,
    manifest_seq: u64,
    active_cert_seq: u64,
) -> u64 {
    if relay_cert_seq == 0 && manifest_seq != 0 {
        active_cert_seq
    } else {
        relay_cert_seq
    }
}

#[cfg(feature = "serde")]
impl TryFrom<RawClientState> for ClientState {
    type Error = Error;

    fn try_from(raw: RawClientState) -> Result<Self> {
        let mut peer_pins = BTreeMap::new();
        for pin in raw.peer_pins {
            let id = pin.account_id();
            if peer_pins.insert(id, pin).is_some() {
                return Err(ErrorKind::MalformedState.into());
            }
        }
        let relay_cert_seq = normalize_legacy_relay_cert_seq(
            raw.relay_cert_seq,
            raw.manifest_seq,
            raw.active_cert.cert_seq(),
        );
        let state = Self {
            root_pk: raw.root_pk,
            active_op_key: raw.active_op_key,
            active_ik_kem_key: raw.active_ik_kem_key,
            active_cert: raw.active_cert,
            pending_mutation: raw.pending_mutation,
            relay_cert_seq,
            max_batch_id: raw.max_batch_id,
            peer_slot_key: raw.peer_slot_key,
            notify_key: raw.notify_key,
            notify_key_gen: raw.notify_key_gen,
            prekeys: raw.prekeys,
            last_timestamp: raw.last_timestamp,
            manifest_seq: raw.manifest_seq,
            prekey_generation: raw.prekey_generation,
            manifest_bindings: raw.manifest_bindings,
            mailbox_cursor: raw.mailbox_cursor,
            pending_mailbox_ack: raw.pending_mailbox_ack,
            next_grant_version: raw.next_grant_version,
            peer_pins,
            processed_initial_digests: raw.processed_initial_digests.into(),
            retained_ik_kem_keys: raw.retained_ik_kem_keys,
            pending_inbound_handshakes: raw.pending_inbound_handshakes,
        };
        state.validate()?;
        Ok(state)
    }
}

#[cfg(feature = "prost")]
impl From<&ClientState> for proto::ClientState {
    fn from(state: &ClientState) -> Self {
        Self {
            root_pk: state.root_pk.as_bytes().to_vec(),
            active_op_key_seed: state.active_op_key.to_seed().to_vec(),
            active_ik_kem_seed: state.active_ik_kem_key.to_seed().to_vec(),
            active_cert: Some((&state.active_cert).into()),
            pending_mutation: state.pending_mutation.as_ref().map(Into::into),
            relay_cert_seq: state.relay_cert_seq,
            max_batch_id: state.max_batch_id,
            peer_slot_key: state.peer_slot_key.to_vec(),
            notify_key: state.notify_key.to_vec(),
            notify_key_gen: state.notify_key_gen,
            prekeys: Some((&state.prekeys).into()),
            last_timestamp: state.last_timestamp,
            manifest_seq: state.manifest_seq,
            prekey_generation: state.prekey_generation,
            manifest_bindings: state
                .manifest_bindings
                .iter()
                .map(|b| proto::ManifestBinding {
                    digest: b.digest.to_vec(),
                    spk_id: b.spk_id.to_vec(),
                    confirmed: b.status == ManifestStatus::Confirmed,
                })
                .collect(),
            mailbox_cursor: state.mailbox_cursor,
            pending_mailbox_ack: state.pending_mailbox_ack,
            next_grant_version: state.next_grant_version.max(1),
            peer_pins: state.peer_pins.values().map(Into::into).collect(),
            processed_initial_digests: state
                .processed_initial_digests
                .iter()
                .map(|d| d.to_vec())
                .collect(),
            retained_ik_kem_keys: state
                .retained_ik_kem_keys
                .iter()
                .map(|k| proto::RetainedIkKemKey {
                    cert_seq: k.cert_seq,
                    seed: k.key.to_seed().to_vec(),
                    expires_at: k.expires_at,
                })
                .collect(),
            pending_inbound_handshakes: state
                .pending_inbound_handshakes
                .iter()
                .map(Into::into)
                .collect(),
        }
    }
}

#[cfg(feature = "prost")]
impl TryFrom<&proto::ClientState> for ClientState {
    type Error = Error;

    fn try_from(state: &proto::ClientState) -> Result<Self> {
        if state.manifest_bindings.len() > MAX_STORED_MANIFEST_DIGESTS
            || state.peer_pins.len() > MAX_PEER_PINS
            || state.processed_initial_digests.len() > MAX_PROCESSED_INITIAL_DIGESTS
            || state.retained_ik_kem_keys.len() > MAX_RETAINED_IK_KEM_KEYS
            || state.pending_inbound_handshakes.len() > MAX_PENDING_INBOUND_HANDSHAKES
        {
            return Err(ErrorKind::MalformedState.into());
        }
        let root_pk = RootPublicKey::from_slice(&state.root_pk)
            .map_err(|_| Error::from(ErrorKind::MalformedState))?;
        let active_op_key = OpSecretKey::from_seed_slice(&state.active_op_key_seed)
            .map_err(|_| Error::from(ErrorKind::MalformedState))?;
        let active_ik_kem_key = IkKemSecretKey::from_seed_slice(&state.active_ik_kem_seed)
            .map_err(|_| Error::from(ErrorKind::MalformedState))?;
        let active_cert = DelegationCert::try_from(
            state
                .active_cert
                .as_ref()
                .ok_or(ErrorKind::MalformedState)?,
        )?;
        let pending_mutation = state
            .pending_mutation
            .as_ref()
            .map(PendingMutation::try_from)
            .transpose()?;
        let peer_slot_key = Zeroizing::new(
            <[u8; PEER_SLOT_KEY_LENGTH]>::try_from(state.peer_slot_key.as_slice())
                .map_err(|_| Error::from(ErrorKind::MalformedState))?,
        );
        let notify_key = Zeroizing::new(
            <[u8; NOTIFY_KEY_LENGTH]>::try_from(state.notify_key.as_slice())
                .map_err(|_| Error::from(ErrorKind::MalformedState))?,
        );
        let prekeys =
            LocalPrekeys::try_from(state.prekeys.as_ref().ok_or(ErrorKind::MalformedState)?)?;
        let manifest_bindings = state
            .manifest_bindings
            .iter()
            .map(|b| {
                Ok(ManifestBinding {
                    digest: b
                        .digest
                        .as_slice()
                        .try_into()
                        .map_err(|_| ErrorKind::MalformedState)?,
                    spk_id: b
                        .spk_id
                        .as_slice()
                        .try_into()
                        .map_err(|_| ErrorKind::MalformedState)?,
                    status: if b.confirmed {
                        ManifestStatus::Confirmed
                    } else {
                        ManifestStatus::Staged
                    },
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut peer_pins = BTreeMap::new();
        for raw_pin in &state.peer_pins {
            let pin = PeerCertPin::try_from(raw_pin)?;
            let id = pin.account_id();
            if peer_pins.insert(id, pin).is_some() {
                return Err(ErrorKind::MalformedState.into());
            }
        }
        let mut processed_initial_digests =
            VecDeque::with_capacity(state.processed_initial_digests.len());
        for raw in &state.processed_initial_digests {
            let d = <[u8; 64]>::try_from(raw.as_slice())
                .map_err(|_| Error::from(ErrorKind::MalformedState))?;
            processed_initial_digests.push_back(d);
        }
        let retained_ik_kem_keys = state
            .retained_ik_kem_keys
            .iter()
            .map(|k| {
                Ok(RetainedIkKemKey {
                    cert_seq: k.cert_seq,
                    key: IkKemSecretKey::from_seed_slice(&k.seed)
                        .map_err(|_| Error::from(ErrorKind::MalformedState))?,
                    expires_at: k.expires_at,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let pending_inbound_handshakes = state
            .pending_inbound_handshakes
            .iter()
            .map(PendingInboundHandshake::try_from)
            .collect::<Result<Vec<_>>>()?;

        let relay_cert_seq = normalize_legacy_relay_cert_seq(
            state.relay_cert_seq,
            state.manifest_seq,
            active_cert.cert_seq(),
        );
        let restored = Self {
            root_pk,
            active_op_key,
            active_ik_kem_key,
            active_cert,
            pending_mutation,
            relay_cert_seq,
            max_batch_id: state.max_batch_id,
            peer_slot_key,
            notify_key,
            notify_key_gen: state.notify_key_gen,
            prekeys,
            last_timestamp: state.last_timestamp,
            manifest_seq: state.manifest_seq,
            prekey_generation: state.prekey_generation,
            manifest_bindings,
            mailbox_cursor: state.mailbox_cursor,
            pending_mailbox_ack: state.pending_mailbox_ack,
            next_grant_version: state.next_grant_version,
            peer_pins,
            processed_initial_digests,
            retained_ik_kem_keys,
            pending_inbound_handshakes,
        };
        restored.validate()?;
        Ok(restored)
    }
}

impl<H> Client<H> {
    /// Generate a brand-new `SLH-DSA-SHA2-256f` root key, initial `ML-DSA-87` operational key,
    /// initial `ML-KEM-1024` deniable identity key, `DelegationCert` (`cert_seq = 1`, 90-day TTL),
    /// and stable `peer_slot_key`, returning `(Client, RootSecretKey)`.
    ///
    /// Suitable for native apps and tests; browser callers should sign in the ephemeral
    /// `slh_signer` Web Worker and construct via [`Client::from_initial_cert`].
    pub fn generate(handshake: H) -> Result<(Self, RootSecretKey)> {
        Self::generate_with_clock(handshake, ServerClock::default())
    }

    /// Like [`Client::generate`], stamping `cert_seq = 1` from `clock`.
    pub fn generate_with_clock(handshake: H, clock: ServerClock) -> Result<(Self, RootSecretKey)> {
        let root_sk = RootSecretKey::try_generate()?;
        let client = Self::from_root_key(handshake, &root_sk, clock)?;
        Ok((client, root_sk))
    }

    /// Construct a fresh [`Client`] from an existing `SLH-DSA-SHA2-256f` `root_sk` by signing an
    /// initial `cert_seq = 1` delegation certificate at `clock.now()`.
    pub fn from_root_key(
        handshake: H,
        root_sk: &RootSecretKey,
        clock: ServerClock,
    ) -> Result<Self> {
        let issued_at = clock.now();
        let prepared = prepare_initial_cert(root_sk.public_key(), issued_at)?;
        let signed = prepared.sign_with_root(root_sk)?;
        let (op_key, ik_kem_key, cert) = signed.into_parts();
        let peer_slot_key = generate_peer_slot_key()?;
        Self::from_initial_cert(handshake, op_key, ik_kem_key, cert, peer_slot_key, clock)
    }

    /// Construct a fresh [`Client`] from an externally signed initial
    /// `(active_op_key, active_ik_kem_key, active_cert)` tuple (e.g. produced by the browser
    /// `slh_signer` Web Worker) and a stable private `peer_slot_key`.
    pub fn from_initial_cert(
        handshake: H,
        active_op_key: OpSecretKey,
        active_ik_kem_key: IkKemSecretKey,
        active_cert: DelegationCert,
        peer_slot_key: Zeroizing<[u8; PEER_SLOT_KEY_LENGTH]>,
        clock: ServerClock,
    ) -> Result<Self> {
        let state = ClientState::from_initial_cert(
            active_op_key,
            active_ik_kem_key,
            active_cert,
            peer_slot_key,
        )?;
        Ok(Self::restore(handshake, state).with_clock(clock))
    }

    /// Look up the local `ML-KEM-1024` deniable identity key matching `cert_seq` (active cert or
    /// any retained unexpired gracefully-superseded cert).
    #[must_use]
    pub fn ik_kem_key_for_cert_seq(&self, cert_seq: u64) -> Option<&IkKemSecretKey> {
        if self.state.active_cert.cert_seq() == cert_seq {
            return Some(&self.state.active_ik_kem_key);
        }
        let now_ms = self.clock.now();
        self.state
            .retained_ik_kem_keys
            .iter()
            .find(|k| {
                k.cert_seq == cert_seq
                    && (now_ms == 0
                        || now_ms <= k.expires_at.saturating_add(protocol::MAX_CLOCK_SKEW))
            })
            .map(|k| &k.key)
    }

    /// Prune gracefully superseded `ML-KEM-1024` identity keys whose certificate expiry plus
    /// [`protocol::MAX_CLOCK_SKEW`] has elapsed at `now_ms`.
    pub fn prune_expired_retained_ik_kem_keys(&mut self, now_ms: u64) -> usize {
        if now_ms == 0 {
            return 0;
        }
        let before = self.state.retained_ik_kem_keys.len();
        self.state
            .retained_ik_kem_keys
            .retain(|k| now_ms <= k.expires_at.saturating_add(protocol::MAX_CLOCK_SKEW));
        before - self.state.retained_ik_kem_keys.len()
    }

    /// Restore a [`Client`] over `handshake` from a saved [`ClientState`].
    pub fn restore(handshake: H, state: ClientState) -> Self {
        let root_pk = state.root_pk;
        let account_id = root_pk.account_id();
        Self {
            handshake,
            live_batch_ids: None,
            pending_post_rotation_refill: None,
            displaced_protected_batches: None,
            state,
            root_pk,
            account_id,
            clock: ServerClock::default(),
        }
    }

    pub(crate) fn record_displaced_batches(&mut self, displaced: &Option<PendingMutation>) {
        self.displaced_protected_batches = displaced.as_ref().and_then(|prev| {
            let batches = prev.referenced_opk_batches();
            if batches.is_empty() {
                None
            } else {
                self.state
                    .pending_mutation
                    .as_ref()
                    .map(|curr| (curr.operation_id, batches))
            }
        });
    }

    pub(crate) fn is_opk_batch_protected(&self, generation: u64, batch_id: u64) -> bool {
        if self
            .state
            .pending_mutation
            .as_ref()
            .is_some_and(|p| p.references_opk_batch(generation, batch_id))
        {
            return true;
        }
        self.displaced_protected_batches
            .as_ref()
            .is_some_and(|(recovery_op_id, batches)| {
                self.state
                    .pending_mutation
                    .as_ref()
                    .is_some_and(|p| p.operation_id == *recovery_op_id)
                    && batches.contains(&(generation, batch_id))
            })
    }

    /// This client's 64-byte `SLH-DSA-SHA2-256f` root public key (carried in invite links & QR
    /// codes).
    #[must_use]
    pub const fn root_pk(&self) -> RootPublicKey {
        self.root_pk
    }

    /// This client's 32-byte [`AccountId`] routing handle (`SHA-512("ratchetx2.account.v3\0" || root_pk)[..32]`).
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// Active signed [`DelegationCert`].
    #[must_use]
    pub fn active_cert(&self) -> &DelegationCert {
        &self.state.active_cert
    }

    /// Sequence number of the active [`DelegationCert`].
    #[must_use]
    pub const fn active_cert_seq(&self) -> u64 {
        self.state.active_cert.cert_seq()
    }

    /// Pending [`DelegationCert`] staged during an in-flight rotation, if any.
    #[must_use]
    pub fn pending_cert(&self) -> Option<&DelegationCert> {
        self.state.pending_cert()
    }

    /// Whether a certificate rotation is currently staged in `{pending_op_key, pending_cert}`.
    #[must_use]
    pub fn has_pending_cert(&self) -> bool {
        self.state.pending_cert().is_some()
    }

    /// Confirmed `notify_key_gen` (`0` before first `PublishV3` commits).
    #[must_use]
    pub const fn notify_key_gen(&self) -> u64 {
        self.state.notify_key_gen
    }

    /// Persisted [`ClientState`] to save between runs.
    #[must_use]
    pub fn state(&self) -> &ClientState {
        &self.state
    }

    /// Attach a shared [`ServerClock`] kept in sync with relay responses.
    pub fn with_clock(mut self, clock: ServerClock) -> Self {
        self.clock = clock;
        self
    }

    /// Borrow the client's [`ServerClock`].
    #[must_use]
    pub fn clock(&self) -> &ServerClock {
        &self.clock
    }

    /// Monotonic `CapabilityManifestV3.manifest_seq` last prepared/published.
    #[must_use]
    pub fn manifest_seq(&self) -> u64 {
        self.state
            .pending_mutation
            .as_ref()
            .and_then(PendingMutation::publish)
            .and_then(|p| p.manifest.as_ref())
            .map_or(self.state.manifest_seq, |m| m.manifest_seq)
    }

    /// Monotonic SPK `generation` last prepared/published (independent of `cert_seq`).
    #[must_use]
    pub fn prekey_generation(&self) -> u64 {
        self.state
            .pending_mutation
            .as_ref()
            .and_then(PendingMutation::publish)
            .and_then(|p| p.manifest.as_ref())
            .map_or(self.state.prekey_generation, |m| m.generation)
    }

    /// Whether an SPK-installing `PublishV3` awaits confirmation or reconciliation.
    #[must_use]
    pub fn has_unreconciled_publish(&self) -> bool {
        self.state
            .pending_mutation
            .as_ref()
            .and_then(PendingMutation::publish)
            .is_some()
    }

    /// Active (latest) local `spk_id`, if any prekey generation exists.
    #[must_use]
    pub fn current_spk_id(&self) -> Option<PrekeyId> {
        self.state.prekeys.current_spk_id()
    }

    /// Number of remaining unused OPKs in the active generation.
    #[must_use]
    pub fn current_opk_count(&self) -> usize {
        self.state.prekeys.current_opk_count()
    }

    /// Number of outstanding RFC 9162 OPK batches in the active generation.
    #[must_use]
    pub fn current_opk_batch_count(&self) -> usize {
        self.state.prekeys.current_opk_batch_count()
    }

    /// Synchronize the local monotonic OPK `batch_id` allocator floor with `relay_max_batch_id`.
    ///
    /// Note: this updates only the local `batch_id` allocator in [`LocalPrekeys`], leaving the
    /// signed predecessor watermark (`max_batch_id`) unchanged. For authoritative synchronization
    /// after a vault restore or competing writer, call [`Client::reconcile_with_server`] or
    /// [`Client::apply_owner_snapshot`].
    pub fn sync_batch_id_floor(&mut self, relay_max_batch_id: u64) -> Result<()> {
        Ok(self
            .state
            .prekeys
            .advance_batch_id_floor(relay_max_batch_id)?)
    }

    /// Look up a pinned peer's [`PeerCertPin`] by [`AccountId`].
    #[must_use]
    pub fn peer_pin(&self, account_id: &AccountId) -> Option<&PeerCertPin> {
        self.state.peer_pins.get(account_id)
    }

    /// Pin a peer's 64-byte `SLH-DSA-SHA2-256f` [`RootPublicKey`] (e.g. from an invite link or
    /// QR code) before contacting the relay.
    pub fn pin_peer_root_pk(&mut self, root_pk: RootPublicKey) -> Result<&PeerCertPin> {
        let id = root_pk.account_id();
        self.state
            .upsert_peer_pin(PeerCertPin::from_root_pk(root_pk))?;
        Ok(self
            .state
            .peer_pins
            .get(&id)
            .expect("peer pin just inserted"))
    }

    /// Monotonically insert or merge a validated [`PeerCertPin`].
    pub fn upsert_peer_pin(&mut self, pin: PeerCertPin) -> Result<()> {
        self.state.upsert_peer_pin(pin)
    }

    /// Opaque 32-byte per-peer mailbox slot identifier derived from the stable `peer_slot_key`.
    #[must_use]
    pub fn peer_slot_id(&self, peer_account_id: &AccountId) -> [u8; PEER_SLOT_ID_LENGTH] {
        self.state.peer_slot_id(peer_account_id)
    }

    /// Unified mailbox high-water sequence number last committed locally.
    #[must_use]
    pub const fn mailbox_cursor(&self) -> u64 {
        self.state.mailbox_cursor
    }

    /// Unified mailbox sequence number committed locally awaiting server prefix ACK (`0` if none).
    #[must_use]
    pub const fn pending_mailbox_ack(&self) -> u64 {
        self.state.pending_mailbox_ack
    }

    /// Next identity-wide monotonic write-token grant version (`>= 1`), without advancing it.
    #[must_use]
    pub fn next_grant_version(&self) -> u64 {
        self.state.next_grant_version()
    }

    /// Validate and return the next strictly positive identity-wide monotonic grant version
    /// without mutating state.
    pub fn peek_grant_version(&self) -> Result<u64> {
        let version = self.state.next_grant_version.max(1);
        version
            .checked_add(1)
            .filter(|&n| n <= MAX_SAFE_INTEGER)
            .ok_or(ErrorKind::CounterExhausted)?;
        Ok(version)
    }

    /// Commit a grant version previously validated via [`peek_grant_version`](Self::peek_grant_version).
    pub(crate) fn commit_grant_version(&mut self, allocated: u64) {
        let next = allocated.saturating_add(1);
        if next > self.state.next_grant_version {
            self.state.next_grant_version = next;
        }
    }

    /// Allocate and advance the next strictly positive identity-wide monotonic grant version.
    pub fn allocate_grant_version(&mut self) -> Result<u64> {
        let version = self.peek_grant_version()?;
        self.commit_grant_version(version);
        Ok(version)
    }

    /// Merge caller-supplied SPK preservation IDs with every unexpired pending inbound handshake's
    /// `prekey_spk_id` after pruning expired pending inbounds at `now_ms`.
    pub(crate) fn effective_preserve_spk_ids_at(
        &mut self,
        now_ms: u64,
        caller_preserve: &[PrekeyId],
    ) -> Vec<PrekeyId> {
        let _ = self.prune_expired_pending_inbounds(now_ms);
        let mut merged = caller_preserve.to_vec();
        for spk_id in self.pending_inbound_spk_ids() {
            if !merged.contains(&spk_id) {
                merged.push(spk_id);
            }
        }
        merged
    }

    /// Merge caller-supplied SPK preservation IDs with every unexpired pending inbound handshake's
    /// `prekey_spk_id` using the client clock.
    pub(crate) fn effective_preserve_spk_ids(
        &mut self,
        caller_preserve: &[PrekeyId],
    ) -> Vec<PrekeyId> {
        let now_ms = self.clock.now().min(MAX_SAFE_INTEGER);
        self.effective_preserve_spk_ids_at(now_ms, caller_preserve)
    }

    /// Advance `mailbox_cursor` and `pending_mailbox_ack` monotonically after durably processing
    /// a fetched mailbox page.
    pub fn commit_mailbox_page(&mut self, last_seq: u64, acked_through: u64) -> Result<()> {
        if last_seq > MAX_SAFE_INTEGER || acked_through > MAX_SAFE_INTEGER {
            return Err(ErrorKind::InvalidArgument.into());
        }
        let new_cursor = self.state.mailbox_cursor.max(last_seq);
        if acked_through > new_cursor {
            return Err(ErrorKind::InvalidArgument.into());
        }
        self.state.mailbox_cursor = new_cursor;
        self.state.pending_mailbox_ack = self.state.pending_mailbox_ack.max(acked_through);
        Ok(())
    }

    /// Clear `pending_mailbox_ack` once the server has confirmed deletion up to `acked_up_to`.
    pub fn clear_pending_mailbox_ack(&mut self, acked_up_to: u64) {
        if self.state.pending_mailbox_ack <= acked_up_to {
            self.state.pending_mailbox_ack = 0;
        }
    }

    /// Start uploading an attachment of `size` bytes (`attachment.v1` — unchanged symmetric flow).
    pub async fn start_upload(
        &self,
        attachments: &impl LocalAttachments,
        size: u64,
    ) -> Result<attachment::Upload> {
        start_upload_with(attachments, size).await
    }

    /// Build a `notify.v3` [`SubscribeRequest`] authenticated with `HMAC-SHA512` under this
    /// client's private `notify_key` and `notify_key_gen` for `audience`.
    ///
    /// Fails with [`ErrorKind::Protocol`] if `notify_key_gen == 0` (no confirmed `PublishV3` yet).
    pub fn subscription_for_audience(&self, audience: &str) -> Result<SubscribeRequest> {
        self.subscription_for_canonical_audience(&owner::audience(audience)?)
    }

    /// Build a `notify.v3` [`SubscribeRequest`] for an already-normalized [`NormalizedAudience`].
    pub fn subscription_for_canonical_audience(
        &self,
        audience: &NormalizedAudience,
    ) -> Result<SubscribeRequest> {
        if self.state.notify_key_gen == 0 {
            return Err(ErrorKind::Protocol.into());
        }
        let timestamp = self.current_timestamp()?;
        Ok(SubscribeRequest::sign(
            &self.state.notify_key,
            self.state.notify_key_gen,
            &self.account_id,
            audience,
            timestamp,
        )?)
    }

    /// Milliseconds since the Unix epoch by the server's [clock](Self::clock), bounded by
    /// `1..=MAX_SAFE_INTEGER` without advancing `last_timestamp`.
    pub(crate) fn current_timestamp(&self) -> Result<u64> {
        let now = self.clock.now();
        if now == 0 || now > MAX_SAFE_INTEGER {
            return Err(ErrorKind::Protocol.into());
        }
        Ok(now)
    }

    /// Milliseconds since the Unix epoch from [`ServerClock::trusted_clock_pair`], respecting
    /// monotonicity against `last_timestamp` (unless `last_timestamp` lies beyond `MAX_CLOCK_SKEW`
    /// ahead) without mutating `last_timestamp`.
    pub(crate) fn trusted_timestamp(&self) -> Result<u64> {
        let (_local, server) = self.clock.trusted_clock_pair()?;
        let ts = if self.state.last_timestamp.saturating_add(1)
            > server.saturating_add(protocol::MAX_CLOCK_SKEW)
        {
            server
        } else {
            server.max(self.state.last_timestamp.saturating_add(1))
        };
        if ts == 0 || ts > MAX_SAFE_INTEGER {
            return Err(ErrorKind::Protocol.into());
        }
        Ok(ts)
    }

    /// Strictly increasing timestamp by the server's clock, advancing `last_timestamp`.
    pub(crate) fn next_timestamp(&mut self) -> Result<u64> {
        let now = self.clock.now();
        let next = if self.state.last_timestamp.saturating_add(1)
            > now.saturating_add(protocol::MAX_CLOCK_SKEW)
        {
            now
        } else {
            now.max(self.state.last_timestamp.saturating_add(1))
        };
        if next == 0 || next > MAX_SAFE_INTEGER {
            return Err(ErrorKind::Protocol.into());
        }
        self.state.last_timestamp = next;
        Ok(next)
    }
}

/// Milliseconds since the Unix epoch, by this device's clock.
fn now() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(MAX_SAFE_INTEGER)
        })
}

const _: () = {
    const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<ClientState>();
    assert_zeroize_on_drop::<SessionState>();
    assert_zeroize_on_drop::<Sealed>();
    assert_zeroize_on_drop::<PreparedCertRotation>();
    assert_zeroize_on_drop::<SignedCertRotation>();
    assert_zeroize_on_drop::<PreparedCertPublishV3>();
    assert_zeroize_on_drop::<PreparedPublishV3>();
    assert_zeroize_on_drop::<ProvisionalInboundInitial>();
};
