#![doc = include_str!("../README.md")]
#![deny(
    missing_docs,
    rustdoc::broken_intra_doc_links,
    elided_lifetimes_in_paths
)]

pub mod attachment;
mod clock;
pub mod error;
#[cfg(feature = "prost")]
pub mod proto;
pub mod rotation;
mod safety;
#[cfg(feature = "serde")]
mod serde_helpers;
pub mod v3;

use core::fmt;
use core::mem;
use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;
pub use clock::{DEFAULT_MAX_TRUSTED_DRIFT_MS, ServerClock};
pub use error::{Error, ErrorKind, Result};
use hmac::{Hmac, KeyInit, Mac};
use party::{EncryptedMessage, Party};
pub use pq_identity::{
    self, AccountId, CERT_BODY_DIGEST_LENGTH, CERT_BODY_LENGTH, CERT_DIGEST_LENGTH,
    CERT_RENEWAL_AGE_MS, DEFAULT_CERT_TTL_MS, DelegationCert, DelegationCertBody,
    MIN_INITIAL_RUNWAY_MS, OpPublicKey, OpSecretKey, PEER_SLOT_KEY_LENGTH, ROOT_PUBLIC_KEY_LENGTH,
    RootPublicKey, RootSecretKey, RootSignature, derive_peer_slot_key,
};
use prost::Message as _;
pub use protocol::{self, NormalizedAudience, normalize_audience};
use protocol::{
    MAX_SAFE_INTEGER,
    attachment::{LocalAttachments, StartUploadRequest},
    content::{Content, Hello, Kind as ContentKind},
    handshake_v3::{InitialMessageV3, NOTIFY_KEY_LENGTH, SendInitialV3Request},
    limits::{MAX_HEADER_SIZE, MAX_INITIAL_MESSAGE_SIZE, MAX_INLINE_MESSAGE_SIZE},
    mailbox_v3::{
        CLIENT_MESSAGE_ID_LENGTH, PEER_SLOT_ID_LENGTH, PushV3Request, WRITE_TOKEN_HASH_LENGTH,
        WRITE_TOKEN_LENGTH, decode_carried_initial,
    },
    notify_v3::SubscribeRequest,
};
pub use rotation::*;
pub use safety::safety_number;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
pub use v3::*;
pub use x3dh::{HANDSHAKE_ID_LENGTH, LocalPrekeys, MANIFEST_DIGEST_LENGTH, PrekeyId};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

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

/// Maximum committed inbound `InitialMessageV3::carried_digest` entries retained for deduplicating
/// carried mailbox initials and post-persist/pre-ack inbox crash replays.
pub const MAX_PROCESSED_INITIAL_DIGESTS: usize = 256;

/// Number of earlier sessions with a peer that a [`Session`] keeps, only to decrypt messages sent
/// on them; see [`Session::keep`].
pub const KEPT_SESSIONS: usize = 3;

/// How many times the peers may turn between one sending on its active session and the other's
/// message decrypting only on an earlier one before the active session is retired.
pub const MAX_DIRECTION_CHANGES: u32 = 5;

/// Domain-separation prefix for opaque per-peer mailbox slot IDs (`HMAC-SHA512`).
const PEER_SLOT_DOMAIN: &[u8] = b"session.v3/peer-slot\0";

/// Domain-separation prefix for deterministic 16-byte `PushV3` client idempotency IDs (`SHA-512`).
const CLIENT_MESSAGE_ID_DOMAIN: &[u8] = b"session.v3/client-message-id\0";

/// Framing overhead added by `party::Party::encrypt`: `nonce[32] + GCM tag[16] + HMAC-SHA512[64]`.
const PARTY_AEAD_OVERHEAD: usize = 32 + 16 + 64;

/// Saved FIFO slot, digest, and optional `(spk_id, confirmed)` binding evicted while staging a
/// manifest digest so rollback restores exact prior state.
pub(crate) type EvictedManifestDigest = (
    usize,
    [u8; MANIFEST_DIGEST_LENGTH],
    Option<(PrekeyId, bool)>,
);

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

/// Zeroizes the backing buffer of `bytes` in place when uniquely owned; static or shared handles
/// are detached without panicking.
pub(crate) fn zeroize_bytes(bytes: &mut Bytes) {
    let owned = mem::take(bytes);
    if let Ok(mut buf) = owned.try_into_mut() {
        Zeroize::zeroize(buf.as_mut());
    }
}

/// Extract a [`Hello`] greeting from decrypted or outgoing content bytes, if present.
pub(crate) fn extract_hello(content: &[u8]) -> Option<Hello> {
    match Content::decode(content).ok()?.kind {
        Some(ContentKind::Hello(hello)) => Some(hello),
        _ => None,
    }
}

/// Read a greeting only after authentication, before confirming the claimed prekeys.
pub(crate) fn checked_initial_hello(content: &[u8]) -> Result<Option<Hello>> {
    let hello = extract_hello(content);
    if hello
        .as_ref()
        .is_some_and(|h| h.session_seq > MAX_SAFE_INTEGER)
    {
        return Err(ErrorKind::InvalidInitialMessage.into());
    }
    Ok(hello)
}

/// Generate a fresh 32-byte random `peer_slot_key`.
fn generate_peer_slot_key() -> Result<Zeroizing<[u8; PEER_SLOT_KEY_LENGTH]>> {
    let mut key = Zeroizing::new([0u8; PEER_SLOT_KEY_LENGTH]);
    getrandom::fill(key.as_mut_slice()).map_err(|_| ErrorKind::Protocol)?;
    Ok(key)
}

// -------------------------------------------------------------------------------------------------
// Per-peer certificate & manifest pin.

/// Per-peer root key pin, full-field delegation-certificate anti-rollback/anti-equivocation pin,
/// manifest anti-rollback pin, and optional cached verified [`DelegationCert`].
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(try_from = "RawPeerCertPin")
)]
pub struct PeerCertPin {
    /// Pinned 64-byte `SLH-DSA-SHA2-256f` root public key.
    pub root_pk: RootPublicKey,
    /// Highest verified `DelegationCert.cert_seq` observed for this peer (`0` if only `root_pk`
    /// has been pinned, e.g. from an invite link before contacting the relay).
    pub highest_cert_seq: u64,
    /// `SHA-512(cert_body_bytes)` (64 bytes) of the certificate pinned at `highest_cert_seq`
    /// (`None` iff `highest_cert_seq == 0`).
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::opt_bytes_64"))]
    pub cert_body_digest: Option<[u8; CERT_BODY_DIGEST_LENGTH]>,
    /// Cached verified `DelegationCert` at `highest_cert_seq`, enabling `known_cert_seq` skip on
    /// `ClaimBundleV3` and `GetManifestV3`.
    pub cached_cert: Option<DelegationCert>,
    /// Highest verified `CapabilityManifestV3.manifest_seq` observed for this peer (`0` if none).
    pub highest_manifest_seq: u64,
    /// 64-byte `SHA-512` digest of the manifest at `highest_manifest_seq` (`None` iff `0`).
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::opt_bytes_64"))]
    pub manifest_digest: Option<[u8; MANIFEST_DIGEST_LENGTH]>,
    /// Monotonic compromise-revocation floor observed for this peer (`0` if none).
    pub revoked_before_seq: u64,
}

impl fmt::Debug for PeerCertPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerCertPin")
            .field("root_pk", &self.root_pk)
            .field("highest_cert_seq", &self.highest_cert_seq)
            .field("has_cached_cert", &self.cached_cert.is_some())
            .field("highest_manifest_seq", &self.highest_manifest_seq)
            .field("revoked_before_seq", &self.revoked_before_seq)
            .finish_non_exhaustive()
    }
}

impl PeerCertPin {
    /// Pin a peer's 64-byte `SLH-DSA-SHA2-256f` root public key before any certificate has been
    /// fetched from the relay (e.g. from an out-of-band invite link or QR code).
    #[must_use]
    pub const fn from_root_pk(root_pk: RootPublicKey) -> Self {
        Self {
            root_pk,
            highest_cert_seq: 0,
            cert_body_digest: None,
            cached_cert: None,
            highest_manifest_seq: 0,
            manifest_digest: None,
            revoked_before_seq: 0,
        }
    }

    /// Construct a pin from an already-verified [`DelegationCert`] and observed revocation floor.
    pub fn from_verified_cert(cert: DelegationCert, revoked_before_seq: u64) -> Result<Self> {
        cert.validate_cheap(None, None)?;
        if revoked_before_seq > MAX_SAFE_INTEGER {
            return Err(ErrorKind::InvalidArgument.into());
        }
        Ok(Self {
            root_pk: cert.root_pk(),
            highest_cert_seq: cert.cert_seq(),
            cert_body_digest: Some(cert.cert_body_digest()),
            cached_cert: Some(cert),
            highest_manifest_seq: 0,
            manifest_digest: None,
            revoked_before_seq,
        })
    }

    /// Derived 32-byte [`AccountId`] for this peer.
    #[must_use]
    pub fn account_id(&self) -> AccountId {
        self.root_pk.account_id()
    }

    /// `known_cert_seq` safe to send in `ClaimBundleV3` / `GetManifestV3` (`0` unless `cached_cert`
    /// is populated and matches `highest_cert_seq`).
    #[must_use]
    pub fn known_cert_seq(&self) -> u64 {
        match &self.cached_cert {
            Some(cert) if self.highest_cert_seq > 0 && cert.cert_seq() == self.highest_cert_seq => {
                self.highest_cert_seq
            }
            _ => 0,
        }
    }

    /// Convert to a `pq_identity::CertPin` if at least one certificate has been verified and
    /// pinned (`highest_cert_seq > 0`).
    #[must_use]
    pub fn as_pq_cert_pin(&self) -> Option<pq_identity::CertPin> {
        let digest = self.cert_body_digest?;
        if self.highest_cert_seq == 0 {
            return None;
        }
        pq_identity::CertPin::new(self.root_pk, self.highest_cert_seq, digest).ok()
    }

    /// Validate all structural invariants of this pin.
    pub fn validate(&self) -> Result<()> {
        if self.highest_cert_seq > MAX_SAFE_INTEGER
            || self.highest_manifest_seq > MAX_SAFE_INTEGER
            || self.revoked_before_seq > MAX_SAFE_INTEGER
        {
            return Err(ErrorKind::MalformedState.into());
        }
        if self.highest_cert_seq == 0 {
            if self.cert_body_digest.is_some() || self.cached_cert.is_some() {
                return Err(ErrorKind::MalformedState.into());
            }
        } else {
            let Some(digest) = self.cert_body_digest else {
                return Err(ErrorKind::MalformedState.into());
            };
            if let Some(cert) = &self.cached_cert {
                cert.validate_cheap(Some(&self.account_id()), Some(&self.root_pk))
                    .map_err(|_| Error::from(ErrorKind::MalformedState))?;
                if cert.cert_seq() != self.highest_cert_seq
                    || !bool::from(cert.cert_body_digest().as_slice().ct_eq(digest.as_slice()))
                {
                    return Err(ErrorKind::MalformedState.into());
                }
            }
        }
        if (self.highest_manifest_seq == 0) != self.manifest_digest.is_none() {
            return Err(ErrorKind::MalformedState.into());
        }
        Ok(())
    }

    /// Enforce manifest anti-rollback and anti-equivocation, updating `highest_manifest_seq` and
    /// `manifest_digest` monotonically on success.
    pub fn check_and_pin_manifest(
        &mut self,
        manifest_seq: u64,
        digest: [u8; MANIFEST_DIGEST_LENGTH],
    ) -> Result<()> {
        if manifest_seq == 0 || manifest_seq > MAX_SAFE_INTEGER {
            return Err(ErrorKind::DowngradeDetected.into());
        }
        if manifest_seq < self.highest_manifest_seq {
            return Err(ErrorKind::DowngradeDetected.into());
        }
        if manifest_seq == self.highest_manifest_seq
            && self
                .manifest_digest
                .is_some_and(|pinned| !bool::from(pinned.as_slice().ct_eq(digest.as_slice())))
        {
            return Err(ErrorKind::DowngradeDetected.into());
        }
        self.highest_manifest_seq = manifest_seq;
        self.manifest_digest = Some(digest);
        Ok(())
    }

    /// Apply a verified live `DelegationCert` monotonically onto `self`, checking `root_pk`,
    /// revocation floor, anti-rollback, and full-field anti-equivocation. Returns `true` if
    /// `highest_cert_seq` advanced.
    pub fn apply_live_cert(
        &mut self,
        cert: &DelegationCert,
        revoked_before_seq: u64,
    ) -> Result<bool> {
        if cert.root_pk() != self.root_pk {
            return Err(ErrorKind::UnexpectedPeer.into());
        }
        if revoked_before_seq > MAX_SAFE_INTEGER {
            return Err(ErrorKind::InvalidResponse.into());
        }
        let effective_revoked = self.revoked_before_seq.max(revoked_before_seq);
        if cert.cert_seq() < effective_revoked {
            return Err(ErrorKind::CertRevoked.into());
        }
        if let Some(pq_pin) = self.as_pq_cert_pin() {
            pq_pin.check_live(cert)?;
        }
        self.revoked_before_seq = effective_revoked;
        if cert.cert_seq() > self.highest_cert_seq {
            self.highest_cert_seq = cert.cert_seq();
            self.cert_body_digest = Some(cert.cert_body_digest());
            self.cached_cert = Some(cert.clone());
            Ok(true)
        } else {
            if self.cached_cert.is_none() {
                self.cached_cert = Some(cert.clone());
            }
            Ok(false)
        }
    }

    /// Monotonically merge another validated [`PeerCertPin`] for the same peer into `self`,
    /// rejecting root-key mismatch or equal-sequence equivocation without mutating `self`.
    pub fn merge_from(&mut self, other: &PeerCertPin) -> Result<()> {
        other.validate()?;
        if self.root_pk != other.root_pk {
            return Err(ErrorKind::UnexpectedPeer.into());
        }
        if self.highest_cert_seq > 0
            && other.highest_cert_seq == self.highest_cert_seq
            && let (Some(a), Some(b)) = (self.cert_body_digest, other.cert_body_digest)
            && !bool::from(a.as_slice().ct_eq(b.as_slice()))
        {
            return Err(ErrorKind::CertEquivocation.into());
        }
        if self.highest_manifest_seq > 0
            && other.highest_manifest_seq == self.highest_manifest_seq
            && let (Some(a), Some(b)) = (self.manifest_digest, other.manifest_digest)
            && !bool::from(a.as_slice().ct_eq(b.as_slice()))
        {
            return Err(ErrorKind::DowngradeDetected.into());
        }

        self.revoked_before_seq = self.revoked_before_seq.max(other.revoked_before_seq);
        if other.highest_cert_seq > self.highest_cert_seq {
            self.highest_cert_seq = other.highest_cert_seq;
            self.cert_body_digest = other.cert_body_digest;
            self.cached_cert = other.cached_cert.clone();
        } else if other.highest_cert_seq == self.highest_cert_seq && self.cached_cert.is_none() {
            self.cached_cert = other.cached_cert.clone();
        }
        if other.highest_manifest_seq > self.highest_manifest_seq {
            self.highest_manifest_seq = other.highest_manifest_seq;
            self.manifest_digest = other.manifest_digest;
        }
        Ok(())
    }
}

#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
#[serde(rename = "PeerCertPin")]
struct RawPeerCertPin {
    root_pk: RootPublicKey,
    highest_cert_seq: u64,
    #[serde(with = "serde_helpers::opt_bytes_64")]
    cert_body_digest: Option<[u8; CERT_BODY_DIGEST_LENGTH]>,
    cached_cert: Option<DelegationCert>,
    highest_manifest_seq: u64,
    #[serde(with = "serde_helpers::opt_bytes_64")]
    manifest_digest: Option<[u8; MANIFEST_DIGEST_LENGTH]>,
    revoked_before_seq: u64,
}

#[cfg(feature = "serde")]
impl TryFrom<RawPeerCertPin> for PeerCertPin {
    type Error = Error;

    fn try_from(raw: RawPeerCertPin) -> Result<Self> {
        let pin = Self {
            root_pk: raw.root_pk,
            highest_cert_seq: raw.highest_cert_seq,
            cert_body_digest: raw.cert_body_digest,
            cached_cert: raw.cached_cert,
            highest_manifest_seq: raw.highest_manifest_seq,
            manifest_digest: raw.manifest_digest,
            revoked_before_seq: raw.revoked_before_seq,
        };
        pin.validate()?;
        Ok(pin)
    }
}

// -------------------------------------------------------------------------------------------------
// Pending write-token grants (64-byte SHA-512 hashes).

/// A write-token grant staged on a [`Session`] waiting to be registered on the recipient's
/// mailbox server via [`Client::register_write_token_v3`].
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PendingGrant {
    /// `SHA-512("mailbox.v3/write-token\0" || wt_peer_to_me)` (64 bytes).
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::bytes_64"))]
    pub token_hash: [u8; WRITE_TOKEN_HASH_LENGTH],
    /// Strictly positive monotonic identity-wide grant version (`1..=MAX_SAFE_INTEGER`) allocated
    /// from [`Client::allocate_grant_version`].
    pub grant_version: u64,
    /// Whether to pin this token as the peer's active (never-evicted) grant on the relay.
    pub pin_active: bool,
}

impl fmt::Debug for PendingGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingGrant")
            .field("token_hash_prefix", &&self.token_hash[..8])
            .field("grant_version", &self.grant_version)
            .field("pin_active", &self.pin_active)
            .finish()
    }
}

/// Merge `incoming` pending grants into `existing`, deduplicating by `token_hash`, preserving
/// `active_hash`, capping at [`MAX_PENDING_REGISTER_GRANTS`], and sorting ascending by
/// `(grant_version, token_hash)`.
fn merge_pending_grants(
    existing: &mut Vec<PendingGrant>,
    incoming: Vec<PendingGrant>,
    active_hash: Option<[u8; WRITE_TOKEN_HASH_LENGTH]>,
) {
    let mut merged = Vec::with_capacity(existing.len().saturating_add(incoming.len()));
    for grant in existing.drain(..).chain(incoming) {
        if let Some(prev) = merged
            .iter_mut()
            .find(|g: &&mut PendingGrant| g.token_hash == grant.token_hash)
        {
            if grant.grant_version > prev.grant_version {
                *prev = grant;
            } else if grant.grant_version == prev.grant_version {
                prev.pin_active |= grant.pin_active;
            }
        } else {
            merged.push(grant);
        }
    }
    if let Some(active) = active_hash {
        for grant in &mut merged {
            if grant.token_hash != active {
                grant.pin_active = false;
            }
        }
    }
    while merged.len() > MAX_PENDING_REGISTER_GRANTS {
        if let Some((evict_idx, _)) = merged.iter().enumerate().min_by_key(|(_, g)| {
            (
                active_hash == Some(g.token_hash),
                g.pin_active,
                g.grant_version,
            )
        }) {
            merged.remove(evict_idx);
        } else {
            break;
        }
    }
    merged.sort_unstable_by_key(|g| (g.grant_version, g.token_hash));
    *existing = merged;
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

/// Persisted Pure-PQC v3 client state.
///
/// Zeroizes all secret material (`active_op_key`, `pending_op_key`, `peer_slot_key`, `notify_key`,
/// `pending_notify_key`, and `prekeys`) on drop; [`Debug`] redacts every secret key.
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(try_from = "RawClientState")
)]
pub struct ClientState {
    pub(crate) root_pk: RootPublicKey,
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::op_secret_key"))]
    pub(crate) active_op_key: OpSecretKey,
    pub(crate) active_cert: DelegationCert,
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::opt_op_secret_key"))]
    pub(crate) pending_op_key: Option<OpSecretKey>,
    pub(crate) pending_cert: Option<DelegationCert>,
    /// Stable private 32-byte peer-slot key (NEVER derived from rotating `op_sk`).
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::zeroizing_32"))]
    pub(crate) peer_slot_key: Zeroizing<[u8; PEER_SLOT_KEY_LENGTH]>,
    /// Active private 32-byte `notify_key` for `notify.v3` WebSocket `HMAC-SHA512` auth.
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::zeroizing_32"))]
    pub(crate) notify_key: Zeroizing<[u8; NOTIFY_KEY_LENGTH]>,
    /// Monotonic generation of `notify_key` confirmed by the relay (`0` before first publish).
    pub(crate) notify_key_gen: u64,
    /// Staged fresh `notify_key` awaiting `PublishV3` confirmation or reconciliation.
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::opt_zeroizing_32"))]
    pub(crate) pending_notify_key: Option<Zeroizing<[u8; NOTIFY_KEY_LENGTH]>>,
    /// Bob's local `ML-KEM-1024` prekey generations and RFC 9162 OPK batches.
    pub(crate) prekeys: LocalPrekeys,
    pub(crate) last_timestamp: u64,
    /// Whether an SPK-installing `PublishV3` is in flight / unreconciled.
    pub(crate) publishing: bool,
    /// Strictly increasing `CapabilityManifestV3.manifest_seq`.
    pub(crate) manifest_seq: u64,
    /// Strictly increasing SPK `generation` counter (decoupled from `cert_seq`).
    pub(crate) prekey_generation: u64,
    /// 64-byte `SHA-512` digests of recent locally signed `CapabilityManifestV3`s.
    #[cfg_attr(
        feature = "serde",
        serde(serialize_with = "serde_helpers::serialize_vec_bytes_64")
    )]
    pub(crate) recent_manifest_digests: Vec<[u8; MANIFEST_DIGEST_LENGTH]>,
    /// 64-byte `SHA-512` digests of manifests confirmed stored on the relay.
    #[cfg_attr(
        feature = "serde",
        serde(serialize_with = "serde_helpers::serialize_vec_bytes_64")
    )]
    pub(crate) confirmed_manifest_digests: Vec<[u8; MANIFEST_DIGEST_LENGTH]>,
    /// Mapping from retained manifest digest to `(spk_id, confirmed)`.
    #[cfg_attr(
        feature = "serde",
        serde(serialize_with = "serialize_manifest_digest_spks")
    )]
    pub(crate) manifest_digest_spks: BTreeMap<[u8; MANIFEST_DIGEST_LENGTH], (PrekeyId, bool)>,
    /// Unified mailbox high-water sequence number last committed locally.
    pub(crate) mailbox_cursor: u64,
    /// Unified mailbox sequence number committed locally awaiting server prefix ACK (`0` if none).
    pub(crate) pending_mailbox_ack: u64,
    /// Identity-wide monotonic write-token grant version counter (starts at `1`).
    pub(crate) next_grant_version: u64,
    /// Per-peer root key pins, anti-rollback pins, and cached verified certificates.
    #[cfg_attr(feature = "serde", serde(serialize_with = "serialize_peer_pins"))]
    pub(crate) peer_pins: BTreeMap<AccountId, PeerCertPin>,
    /// Bounded FIFO of `SHA-512` `InitialMessageV3::carried_digest` values for committed inbound
    /// initial messages (standalone inbox and carried mailbox initials alike).
    #[cfg_attr(
        feature = "serde",
        serde(serialize_with = "serialize_processed_initial_digests")
    )]
    pub(crate) processed_initial_digests: VecDeque<[u8; 64]>,
}

impl ZeroizeOnDrop for ClientState {}

impl fmt::Debug for ClientState {
    /// Redacts `active_op_key`, `pending_op_key`, `peer_slot_key`, `notify_key`, and
    /// `pending_notify_key`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientState")
            .field("root_pk", &self.root_pk)
            .field("active_cert", &self.active_cert)
            .field("has_pending_cert", &self.pending_cert.is_some())
            .field("notify_key_gen", &self.notify_key_gen)
            .field("has_pending_notify_key", &self.pending_notify_key.is_some())
            .field("prekeys", &self.prekeys)
            .field("last_timestamp", &self.last_timestamp)
            .field("publishing", &self.publishing)
            .field("manifest_seq", &self.manifest_seq)
            .field("prekey_generation", &self.prekey_generation)
            .field(
                "recent_manifest_digests",
                &self.recent_manifest_digests.len(),
            )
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
    /// Construct a fresh [`ClientState`] from a verified initial `(active_op_key, active_cert)`
    /// pair and a stable private `peer_slot_key` (derived at vault creation via
    /// [`pq_identity::derive_peer_slot_key`] or generated from CSPRNG).
    pub fn from_initial_cert(
        active_op_key: OpSecretKey,
        active_cert: DelegationCert,
        peer_slot_key: Zeroizing<[u8; PEER_SLOT_KEY_LENGTH]>,
    ) -> Result<Self> {
        active_cert.validate_cheap(None, None)?;
        if active_cert.op_pk_bytes() != active_op_key.public_key().as_bytes() {
            return Err(ErrorKind::InvalidKeys.into());
        }
        let root_pk = active_cert.root_pk();
        let state = Self {
            root_pk,
            active_op_key,
            active_cert,
            pending_op_key: None,
            pending_cert: None,
            peer_slot_key,
            notify_key: Zeroizing::new([0u8; NOTIFY_KEY_LENGTH]),
            notify_key_gen: 0,
            pending_notify_key: None,
            prekeys: LocalPrekeys::new(),
            last_timestamp: 0,
            publishing: false,
            manifest_seq: 0,
            prekey_generation: 0,
            recent_manifest_digests: Vec::new(),
            confirmed_manifest_digests: Vec::new(),
            manifest_digest_spks: BTreeMap::new(),
            mailbox_cursor: 0,
            pending_mailbox_ack: 0,
            next_grant_version: 1,
            peer_pins: BTreeMap::new(),
            processed_initial_digests: VecDeque::new(),
        };
        state.validate()?;
        Ok(state)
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
        self.pending_cert.as_ref()
    }

    /// Highest `cert_seq` present locally across `{active_cert, pending_cert}`.
    #[must_use]
    pub fn highest_local_cert_seq(&self) -> u64 {
        self.active_cert.cert_seq().max(
            self.pending_cert
                .as_ref()
                .map_or(0, DelegationCert::cert_seq),
        )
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

    pub(crate) fn upsert_peer_pin(&mut self, pin: PeerCertPin) -> Result<()> {
        pin.validate()?;
        let id = pin.account_id();
        if let Some(existing) = self.peer_pins.get_mut(&id) {
            existing.merge_from(&pin)?;
            return Ok(());
        }
        if self.peer_pins.len() >= MAX_PEER_PINS {
            return Err(ErrorKind::LimitExceeded.into());
        }
        self.peer_pins.insert(id, pin);
        Ok(())
    }

    fn is_digest_for_retained_spk(&self, digest: &[u8; MANIFEST_DIGEST_LENGTH]) -> bool {
        self.manifest_digest_spks
            .get(digest)
            .is_some_and(|&(spk_id, confirmed)| confirmed && self.prekeys.contains_spk_id(&spk_id))
    }

    fn is_unconfirmed_digest_for_retained_spk(
        &self,
        digest: &[u8; MANIFEST_DIGEST_LENGTH],
    ) -> bool {
        self.manifest_digest_spks
            .get(digest)
            .is_some_and(|&(spk_id, confirmed)| !confirmed && self.prekeys.contains_spk_id(&spk_id))
    }

    /// Whether recording another manifest digest can fit within [`MAX_RETAINED_MANIFEST_DIGESTS`]
    /// without evicting any digest listed in `preserve`.
    #[must_use]
    pub fn has_spare_manifest_digest_slot(
        &self,
        preserve: &[[u8; MANIFEST_DIGEST_LENGTH]],
    ) -> bool {
        let preserved_in_recent = self
            .recent_manifest_digests
            .iter()
            .filter(|d| preserve.contains(d))
            .count();
        preserved_in_recent < MAX_RETAINED_MANIFEST_DIGESTS
    }

    pub(crate) fn record_confirmed_manifest_digest(
        &mut self,
        digest: [u8; MANIFEST_DIGEST_LENGTH],
        spk_id: Option<PrekeyId>,
    ) {
        if let Some(pos) = self
            .confirmed_manifest_digests
            .iter()
            .position(|d| *d == digest)
        {
            self.confirmed_manifest_digests.remove(pos);
        }
        self.confirmed_manifest_digests.push(digest);
        while self.confirmed_manifest_digests.len() > MAX_RECENT_MANIFEST_DIGESTS {
            self.confirmed_manifest_digests.remove(0);
        }
        if let Some(spk) = spk_id {
            self.manifest_digest_spks.insert(digest, (spk, true));
        } else if let Some(entry) = self.manifest_digest_spks.get_mut(&digest) {
            entry.1 = true;
        }
        if !self.recent_manifest_digests.contains(&digest) {
            self.recent_manifest_digests.push(digest);
            while self.recent_manifest_digests.len() > MAX_STORED_MANIFEST_DIGESTS {
                let evict_idx = self.evict_excess_manifest_digest_idx(&[]);
                let removed = self.recent_manifest_digests.remove(evict_idx);
                self.manifest_digest_spks.remove(&removed);
            }
        }
    }

    fn evict_excess_manifest_digest_idx(&self, preserve: &[[u8; MANIFEST_DIGEST_LENGTH]]) -> usize {
        let candidate_end = self.recent_manifest_digests.len().saturating_sub(1);
        let candidates = &self.recent_manifest_digests[..candidate_end];
        candidates
            .iter()
            .position(|d| {
                !preserve.contains(d)
                    && !self.is_digest_for_retained_spk(d)
                    && !self.is_unconfirmed_digest_for_retained_spk(d)
                    && !self.confirmed_manifest_digests.contains(d)
            })
            .or_else(|| {
                candidates.iter().position(|d| {
                    !preserve.contains(d)
                        && !self.is_digest_for_retained_spk(d)
                        && !self.is_unconfirmed_digest_for_retained_spk(d)
                })
            })
            .or_else(|| {
                candidates.iter().position(|d| {
                    !preserve.contains(d) && self.is_unconfirmed_digest_for_retained_spk(d)
                })
            })
            .or_else(|| {
                candidates.iter().position(|d| {
                    !preserve.contains(d) && !self.confirmed_manifest_digests.contains(d)
                })
            })
            .or_else(|| candidates.iter().position(|d| !preserve.contains(d)))
            .unwrap_or(0)
    }

    pub(crate) fn stage_manifest_digest(
        &mut self,
        digest: [u8; MANIFEST_DIGEST_LENGTH],
        spk_id: Option<PrekeyId>,
        preserve: &[[u8; MANIFEST_DIGEST_LENGTH]],
    ) -> Vec<EvictedManifestDigest> {
        if let Some(pos) = self
            .recent_manifest_digests
            .iter()
            .position(|d| *d == digest)
        {
            self.recent_manifest_digests.remove(pos);
        }
        self.recent_manifest_digests.push(digest);
        if let Some(spk) = spk_id {
            self.manifest_digest_spks
                .entry(digest)
                .or_insert((spk, false));
        }
        let mut evicted = Vec::new();
        while self.recent_manifest_digests.len() > MAX_STORED_MANIFEST_DIGESTS {
            let evict_idx = self.evict_excess_manifest_digest_idx(preserve);
            let removed = self.recent_manifest_digests.remove(evict_idx);
            let removed_spk = self.manifest_digest_spks.remove(&removed);
            evicted.push((evict_idx, removed, removed_spk));
        }
        evicted
    }

    pub(crate) fn prune_manifest_digests_preserving(
        &mut self,
        preserve: &[[u8; MANIFEST_DIGEST_LENGTH]],
    ) {
        loop {
            let candidate_end = self.recent_manifest_digests.len().saturating_sub(1);
            let non_preserved_count = self
                .recent_manifest_digests
                .iter()
                .filter(|d| !preserve.contains(d))
                .count();
            if non_preserved_count <= MAX_RECENT_MANIFEST_DIGESTS {
                break;
            }
            let unconfirmed_spk_count = self
                .recent_manifest_digests
                .iter()
                .filter(|d| !preserve.contains(d) && self.is_unconfirmed_digest_for_retained_spk(d))
                .count();
            let Some(evict_idx) = self.recent_manifest_digests[..candidate_end]
                .iter()
                .position(|d| {
                    !preserve.contains(d)
                        && !self.is_digest_for_retained_spk(d)
                        && !self.is_unconfirmed_digest_for_retained_spk(d)
                        && !self.confirmed_manifest_digests.contains(d)
                })
                .or_else(|| {
                    self.recent_manifest_digests[..candidate_end]
                        .iter()
                        .position(|d| {
                            !preserve.contains(d)
                                && !self.is_digest_for_retained_spk(d)
                                && !self.is_unconfirmed_digest_for_retained_spk(d)
                        })
                })
                .or_else(|| {
                    (unconfirmed_spk_count > MAX_UNCONFIRMED_RETAINED_SPK_DIGESTS).then(|| {
                        self.recent_manifest_digests[..candidate_end]
                            .iter()
                            .position(|d| {
                                !preserve.contains(d)
                                    && self.is_unconfirmed_digest_for_retained_spk(d)
                            })
                    })?
                })
            else {
                break;
            };
            let removed = self.recent_manifest_digests.remove(evict_idx);
            self.manifest_digest_spks.remove(&removed);
        }
        while self.recent_manifest_digests.len() > MAX_RETAINED_MANIFEST_DIGESTS {
            let evict_idx = self.evict_excess_manifest_digest_idx(preserve);
            let removed = self.recent_manifest_digests.remove(evict_idx);
            self.manifest_digest_spks.remove(&removed);
        }
    }

    pub(crate) fn rollback_manifest_digest(
        &mut self,
        added: [u8; MANIFEST_DIGEST_LENGTH],
        evicted: &[EvictedManifestDigest],
    ) {
        if self.recent_manifest_digests.last() == Some(&added) {
            self.recent_manifest_digests.pop();
            if !self.recent_manifest_digests.contains(&added) {
                self.manifest_digest_spks.remove(&added);
            }
        }
        for &(pos, restored, restored_spk) in evicted.iter().rev() {
            if self.recent_manifest_digests.len() < MAX_STORED_MANIFEST_DIGESTS
                && !self.recent_manifest_digests.contains(&restored)
            {
                let idx = pos.min(self.recent_manifest_digests.len());
                self.recent_manifest_digests.insert(idx, restored);
                if let Some(spk_entry) = restored_spk {
                    self.manifest_digest_spks.insert(restored, spk_entry);
                }
            }
        }
    }

    /// Strictly validate every invariant of [`ClientState`] (called on construction and
    /// deserialization via both `serde` and `prost`).
    pub fn validate(&self) -> Result<()> {
        let account_id = self.root_pk.account_id();
        self.active_cert
            .validate_cheap(Some(&account_id), Some(&self.root_pk))
            .map_err(|_| Error::from(ErrorKind::MalformedState))?;
        if self.active_cert.op_pk_bytes() != self.active_op_key.public_key().as_bytes() {
            return Err(ErrorKind::MalformedState.into());
        }
        if self.pending_op_key.is_some() != self.pending_cert.is_some() {
            return Err(ErrorKind::MalformedState.into());
        }
        if let (Some(pending_key), Some(pending_cert)) = (&self.pending_op_key, &self.pending_cert)
        {
            pending_cert
                .validate_cheap(Some(&account_id), Some(&self.root_pk))
                .map_err(|_| Error::from(ErrorKind::MalformedState))?;
            if pending_cert.op_pk_bytes() != pending_key.public_key().as_bytes()
                || pending_cert.cert_seq() <= self.active_cert.cert_seq()
            {
                return Err(ErrorKind::MalformedState.into());
            }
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
            || self.recent_manifest_digests.len() > MAX_STORED_MANIFEST_DIGESTS
            || self.confirmed_manifest_digests.len() > MAX_RECENT_MANIFEST_DIGESTS
            || self.manifest_digest_spks.len() > MAX_STORED_MANIFEST_DIGESTS
            || self
                .manifest_digest_spks
                .keys()
                .any(|d| !self.recent_manifest_digests.contains(d))
            || (self.manifest_seq > 0 && self.recent_manifest_digests.is_empty())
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
        Ok(())
    }
}

#[cfg(feature = "serde")]
#[derive(serde::Serialize, serde::Deserialize)]
struct ManifestDigestSpkWire {
    #[serde(with = "serde_helpers::bytes_64")]
    digest: [u8; MANIFEST_DIGEST_LENGTH],
    #[serde(with = "serde_helpers::bytes_64")]
    spk_id: PrekeyId,
    confirmed: bool,
}

#[cfg(feature = "serde")]
fn serialize_manifest_digest_spks<S: serde::Serializer>(
    map: &BTreeMap<[u8; MANIFEST_DIGEST_LENGTH], (PrekeyId, bool)>,
    serializer: S,
) -> core::result::Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq as _;
    let mut seq = serializer.serialize_seq(Some(map.len()))?;
    for (&digest, &(spk_id, confirmed)) in map {
        seq.serialize_element(&ManifestDigestSpkWire {
            digest,
            spk_id,
            confirmed,
        })?;
    }
    seq.end()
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
    active_cert: DelegationCert,
    #[serde(with = "serde_helpers::opt_op_secret_key")]
    pending_op_key: Option<OpSecretKey>,
    pending_cert: Option<DelegationCert>,
    #[serde(with = "serde_helpers::zeroizing_32")]
    peer_slot_key: Zeroizing<[u8; PEER_SLOT_KEY_LENGTH]>,
    #[serde(with = "serde_helpers::zeroizing_32")]
    notify_key: Zeroizing<[u8; NOTIFY_KEY_LENGTH]>,
    notify_key_gen: u64,
    #[serde(with = "serde_helpers::opt_zeroizing_32")]
    pending_notify_key: Option<Zeroizing<[u8; NOTIFY_KEY_LENGTH]>>,
    prekeys: LocalPrekeys,
    last_timestamp: u64,
    publishing: bool,
    manifest_seq: u64,
    prekey_generation: u64,
    #[serde(
        deserialize_with = "serde_helpers::deserialize_bounded_vec_bytes_64::<_, MAX_STORED_MANIFEST_DIGESTS>"
    )]
    recent_manifest_digests: Vec<[u8; MANIFEST_DIGEST_LENGTH]>,
    #[serde(
        deserialize_with = "serde_helpers::deserialize_bounded_vec_bytes_64::<_, MAX_RECENT_MANIFEST_DIGESTS>"
    )]
    confirmed_manifest_digests: Vec<[u8; MANIFEST_DIGEST_LENGTH]>,
    #[serde(
        deserialize_with = "serde_helpers::deserialize_bounded_vec::<_, _, MAX_STORED_MANIFEST_DIGESTS>"
    )]
    manifest_digest_spks: Vec<ManifestDigestSpkWire>,
    mailbox_cursor: u64,
    pending_mailbox_ack: u64,
    next_grant_version: u64,
    #[serde(deserialize_with = "serde_helpers::deserialize_bounded_vec::<_, _, MAX_PEER_PINS>")]
    peer_pins: Vec<PeerCertPin>,
    #[serde(
        deserialize_with = "serde_helpers::deserialize_bounded_vec_bytes_64::<_, MAX_PROCESSED_INITIAL_DIGESTS>"
    )]
    processed_initial_digests: Vec<[u8; 64]>,
}

#[cfg(feature = "serde")]
impl TryFrom<RawClientState> for ClientState {
    type Error = Error;

    fn try_from(raw: RawClientState) -> Result<Self> {
        let mut manifest_digest_spks = BTreeMap::new();
        for entry in raw.manifest_digest_spks {
            if manifest_digest_spks
                .insert(entry.digest, (entry.spk_id, entry.confirmed))
                .is_some()
            {
                return Err(ErrorKind::MalformedState.into());
            }
        }
        let mut peer_pins = BTreeMap::new();
        for pin in raw.peer_pins {
            let id = pin.account_id();
            if peer_pins.insert(id, pin).is_some() {
                return Err(ErrorKind::MalformedState.into());
            }
        }
        let state = Self {
            root_pk: raw.root_pk,
            active_op_key: raw.active_op_key,
            active_cert: raw.active_cert,
            pending_op_key: raw.pending_op_key,
            pending_cert: raw.pending_cert,
            peer_slot_key: raw.peer_slot_key,
            notify_key: raw.notify_key,
            notify_key_gen: raw.notify_key_gen,
            pending_notify_key: raw.pending_notify_key,
            prekeys: raw.prekeys,
            last_timestamp: raw.last_timestamp,
            publishing: raw.publishing,
            manifest_seq: raw.manifest_seq,
            prekey_generation: raw.prekey_generation,
            recent_manifest_digests: raw.recent_manifest_digests,
            confirmed_manifest_digests: raw.confirmed_manifest_digests,
            manifest_digest_spks,
            mailbox_cursor: raw.mailbox_cursor,
            pending_mailbox_ack: raw.pending_mailbox_ack,
            next_grant_version: raw.next_grant_version,
            peer_pins,
            processed_initial_digests: raw.processed_initial_digests.into(),
        };
        state.validate()?;
        Ok(state)
    }
}

#[cfg(feature = "prost")]
impl From<&DelegationCert> for proto::DelegationCert {
    fn from(cert: &DelegationCert) -> Self {
        Self {
            version: cert.version(),
            root_pk: cert.root_pk().as_bytes().to_vec(),
            op_pk: cert.op_pk_bytes().as_slice().to_vec(),
            cert_seq: cert.cert_seq(),
            issued_at: cert.issued_at(),
            expires_at: cert.expires_at(),
            signature: cert.signature().to_vec(),
        }
    }
}

#[cfg(feature = "prost")]
impl TryFrom<&proto::DelegationCert> for DelegationCert {
    type Error = Error;

    fn try_from(cert: &proto::DelegationCert) -> Result<Self> {
        let parsed = Self::from_raw_parts(
            cert.version,
            &cert.root_pk,
            &cert.op_pk,
            cert.cert_seq,
            cert.issued_at,
            cert.expires_at,
            &cert.signature,
        )
        .map_err(|_| Error::from(ErrorKind::MalformedState))?;
        parsed
            .validate_cheap(None, None)
            .map_err(|_| Error::from(ErrorKind::MalformedState))?;
        Ok(parsed)
    }
}

#[cfg(feature = "prost")]
impl From<&PeerCertPin> for proto::PeerCertPin {
    fn from(pin: &PeerCertPin) -> Self {
        Self {
            root_pk: pin.root_pk.as_bytes().to_vec(),
            highest_cert_seq: pin.highest_cert_seq,
            cert_body_digest: pin.cert_body_digest.map_or_else(Vec::new, |d| d.to_vec()),
            cached_cert: pin.cached_cert.as_ref().map(Into::into),
            highest_manifest_seq: pin.highest_manifest_seq,
            manifest_digest: pin.manifest_digest.map_or_else(Vec::new, |d| d.to_vec()),
            revoked_before_seq: pin.revoked_before_seq,
        }
    }
}

#[cfg(feature = "prost")]
impl TryFrom<&proto::PeerCertPin> for PeerCertPin {
    type Error = Error;

    fn try_from(pin: &proto::PeerCertPin) -> Result<Self> {
        let root_pk = RootPublicKey::from_slice(&pin.root_pk)
            .map_err(|_| Error::from(ErrorKind::MalformedState))?;
        let cert_body_digest = if pin.cert_body_digest.is_empty() {
            None
        } else {
            Some(
                <[u8; CERT_BODY_DIGEST_LENGTH]>::try_from(pin.cert_body_digest.as_slice())
                    .map_err(|_| Error::from(ErrorKind::MalformedState))?,
            )
        };
        let cached_cert = pin
            .cached_cert
            .as_ref()
            .map(DelegationCert::try_from)
            .transpose()?;
        let manifest_digest = if pin.manifest_digest.is_empty() {
            None
        } else {
            Some(
                <[u8; MANIFEST_DIGEST_LENGTH]>::try_from(pin.manifest_digest.as_slice())
                    .map_err(|_| Error::from(ErrorKind::MalformedState))?,
            )
        };
        let restored = Self {
            root_pk,
            highest_cert_seq: pin.highest_cert_seq,
            cert_body_digest,
            cached_cert,
            highest_manifest_seq: pin.highest_manifest_seq,
            manifest_digest,
            revoked_before_seq: pin.revoked_before_seq,
        };
        restored.validate()?;
        Ok(restored)
    }
}

#[cfg(feature = "prost")]
impl From<&ClientState> for proto::ClientState {
    fn from(state: &ClientState) -> Self {
        Self {
            root_pk: state.root_pk.as_bytes().to_vec(),
            active_op_key_seed: state.active_op_key.to_seed().to_vec(),
            active_cert: Some((&state.active_cert).into()),
            pending_op_key_seed: state
                .pending_op_key
                .as_ref()
                .map_or_else(Vec::new, |k| k.to_seed().to_vec()),
            pending_cert: state.pending_cert.as_ref().map(Into::into),
            peer_slot_key: state.peer_slot_key.to_vec(),
            notify_key: state.notify_key.to_vec(),
            notify_key_gen: state.notify_key_gen,
            pending_notify_key: state
                .pending_notify_key
                .as_ref()
                .map_or_else(Vec::new, |k| k.to_vec()),
            prekeys: Some((&state.prekeys).into()),
            last_timestamp: state.last_timestamp,
            publishing: state.publishing,
            manifest_seq: state.manifest_seq,
            prekey_generation: state.prekey_generation,
            recent_manifest_digests: state
                .recent_manifest_digests
                .iter()
                .map(|d| d.to_vec())
                .collect(),
            confirmed_manifest_digests: state
                .confirmed_manifest_digests
                .iter()
                .map(|d| d.to_vec())
                .collect(),
            manifest_digest_spks: state
                .manifest_digest_spks
                .iter()
                .map(|(digest, &(spk_id, confirmed))| proto::ManifestDigestSpk {
                    digest: digest.to_vec(),
                    spk_id: spk_id.to_vec(),
                    confirmed,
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
        }
    }
}

#[cfg(feature = "prost")]
impl TryFrom<&proto::ClientState> for ClientState {
    type Error = Error;

    fn try_from(state: &proto::ClientState) -> Result<Self> {
        if state.recent_manifest_digests.len() > MAX_STORED_MANIFEST_DIGESTS
            || state.confirmed_manifest_digests.len() > MAX_RECENT_MANIFEST_DIGESTS
            || state.manifest_digest_spks.len() > MAX_STORED_MANIFEST_DIGESTS
            || state.peer_pins.len() > MAX_PEER_PINS
            || state.processed_initial_digests.len() > MAX_PROCESSED_INITIAL_DIGESTS
        {
            return Err(ErrorKind::MalformedState.into());
        }
        let root_pk = RootPublicKey::from_slice(&state.root_pk)
            .map_err(|_| Error::from(ErrorKind::MalformedState))?;
        let active_op_key = OpSecretKey::from_seed_slice(&state.active_op_key_seed)
            .map_err(|_| Error::from(ErrorKind::MalformedState))?;
        let active_cert = DelegationCert::try_from(
            state
                .active_cert
                .as_ref()
                .ok_or(ErrorKind::MalformedState)?,
        )?;
        let pending_op_key = if state.pending_op_key_seed.is_empty() {
            None
        } else {
            Some(
                OpSecretKey::from_seed_slice(&state.pending_op_key_seed)
                    .map_err(|_| Error::from(ErrorKind::MalformedState))?,
            )
        };
        let pending_cert = state
            .pending_cert
            .as_ref()
            .map(DelegationCert::try_from)
            .transpose()?;
        let peer_slot_key = Zeroizing::new(
            <[u8; PEER_SLOT_KEY_LENGTH]>::try_from(state.peer_slot_key.as_slice())
                .map_err(|_| Error::from(ErrorKind::MalformedState))?,
        );
        let notify_key = Zeroizing::new(
            <[u8; NOTIFY_KEY_LENGTH]>::try_from(state.notify_key.as_slice())
                .map_err(|_| Error::from(ErrorKind::MalformedState))?,
        );
        let pending_notify_key = if state.pending_notify_key.is_empty() {
            None
        } else {
            Some(Zeroizing::new(
                <[u8; NOTIFY_KEY_LENGTH]>::try_from(state.pending_notify_key.as_slice())
                    .map_err(|_| Error::from(ErrorKind::MalformedState))?,
            ))
        };
        let prekeys = state
            .prekeys
            .as_ref()
            .map(LocalPrekeys::try_from)
            .transpose()?
            .unwrap_or_default();
        let recent_manifest_digests = state
            .recent_manifest_digests
            .iter()
            .map(|d| {
                <[u8; MANIFEST_DIGEST_LENGTH]>::try_from(d.as_slice())
                    .map_err(|_| Error::from(ErrorKind::MalformedState))
            })
            .collect::<Result<Vec<_>>>()?;
        let confirmed_manifest_digests = state
            .confirmed_manifest_digests
            .iter()
            .map(|d| {
                <[u8; MANIFEST_DIGEST_LENGTH]>::try_from(d.as_slice())
                    .map_err(|_| Error::from(ErrorKind::MalformedState))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut manifest_digest_spks = BTreeMap::new();
        for entry in &state.manifest_digest_spks {
            let digest = <[u8; MANIFEST_DIGEST_LENGTH]>::try_from(entry.digest.as_slice())
                .map_err(|_| Error::from(ErrorKind::MalformedState))?;
            let spk_id = PrekeyId::try_from(entry.spk_id.as_slice())
                .map_err(|_| Error::from(ErrorKind::MalformedState))?;
            if manifest_digest_spks
                .insert(digest, (spk_id, entry.confirmed))
                .is_some()
            {
                return Err(ErrorKind::MalformedState.into());
            }
        }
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

        let restored = Self {
            root_pk,
            active_op_key,
            active_cert,
            pending_op_key,
            pending_cert,
            peer_slot_key,
            notify_key,
            notify_key_gen: state.notify_key_gen,
            pending_notify_key,
            prekeys,
            last_timestamp: state.last_timestamp,
            publishing: state.publishing,
            manifest_seq: state.manifest_seq,
            prekey_generation: state.prekey_generation,
            recent_manifest_digests,
            confirmed_manifest_digests,
            manifest_digest_spks,
            mailbox_cursor: state.mailbox_cursor,
            pending_mailbox_ack: state.pending_mailbox_ack,
            next_grant_version: state.next_grant_version,
            peer_pins,
            processed_initial_digests,
        };
        restored.validate()?;
        Ok(restored)
    }
}

impl<H> Client<H> {
    /// Generate a brand-new `SLH-DSA-SHA2-256f` root key, initial `ML-DSA-87` operational key,
    /// `DelegationCert` (`cert_seq = 1`, 90-day TTL), and stable `peer_slot_key`, returning
    /// `(Client, RootSecretKey)`.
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
        let (op_key, cert) = signed.into_parts();
        let peer_slot_key = generate_peer_slot_key()?;
        Self::from_initial_cert(handshake, op_key, cert, peer_slot_key, clock)
    }

    /// Construct a fresh [`Client`] from an externally signed initial `(active_op_key, active_cert)`
    /// pair (e.g. produced by the browser `slh_signer` Web Worker) and a stable private
    /// `peer_slot_key`.
    pub fn from_initial_cert(
        handshake: H,
        active_op_key: OpSecretKey,
        active_cert: DelegationCert,
        peer_slot_key: Zeroizing<[u8; PEER_SLOT_KEY_LENGTH]>,
        clock: ServerClock,
    ) -> Result<Self> {
        let state = ClientState::from_initial_cert(active_op_key, active_cert, peer_slot_key)?;
        Ok(Self::restore(handshake, state).with_clock(clock))
    }

    /// Restore a [`Client`] over `handshake` from a saved [`ClientState`].
    pub fn restore(handshake: H, state: ClientState) -> Self {
        let root_pk = state.root_pk;
        let account_id = root_pk.account_id();
        Self {
            handshake,
            state,
            root_pk,
            account_id,
            clock: ServerClock::default(),
        }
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
        self.state.pending_cert.as_ref()
    }

    /// Whether a certificate rotation is currently staged in `{pending_op_key, pending_cert}`.
    #[must_use]
    pub fn has_pending_cert(&self) -> bool {
        self.state.pending_cert.is_some()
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
    pub const fn manifest_seq(&self) -> u64 {
        self.state.manifest_seq
    }

    /// Monotonic SPK `generation` last prepared/published (independent of `cert_seq`).
    #[must_use]
    pub const fn prekey_generation(&self) -> u64 {
        self.state.prekey_generation
    }

    /// Whether an SPK-installing `PublishV3` awaits confirmation or reconciliation.
    #[must_use]
    pub const fn has_unreconciled_publish(&self) -> bool {
        self.state.publishing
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

    /// Synchronize the local monotonic OPK `batch_id` floor with the relay's `max_batch_id`
    /// watermark (preventing `StaleBatchId` rejections after a vault restore).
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
            .ok_or(ErrorKind::Protocol)?;
        Ok(version)
    }

    /// Allocate and advance the next strictly positive identity-wide monotonic grant version.
    pub fn allocate_grant_version(&mut self) -> Result<u64> {
        let version = self.state.next_grant_version.max(1);
        let next = version
            .checked_add(1)
            .filter(|&n| n <= MAX_SAFE_INTEGER)
            .ok_or(ErrorKind::Protocol)?;
        self.state.next_grant_version = next;
        Ok(version)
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
        self.subscription_for_canonical_audience(&NormalizedAudience::parse(audience)?)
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

// -------------------------------------------------------------------------------------------------
// Sealed message, DecryptedMessage, Session, and SessionState.

/// A message encrypted for the peer by [`Session::encrypt`], bound to the sealing session's
/// directional deniable write token and optional carried `InitialMessageV3` (`<= 24 KiB`).
///
/// Enforces `header + content <= MAX_INLINE_MESSAGE_SIZE` (64 KiB) and carried initial
/// `<= MAX_INITIAL_MESSAGE_SIZE` (24 KiB) strictly BEFORE sealing/persisting.
/// Its [`Debug`] redacts `write_token` and ciphertext bytes; its [`Drop`] zeroizes `write_token`
/// and uniquely owned carried initial bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Sealed {
    /// The encrypted Double Ratchet message (`header <= 8 KiB`, `header + content <= 64 KiB`).
    pub message: EncryptedMessage,
    /// Directional deniable 32-byte write token captured from the sealing session at encrypt time.
    pub write_token: Zeroizing<[u8; WRITE_TOKEN_LENGTH]>,
    /// Encoded carried [`InitialMessageV3`] (`<= 24 KiB`) captured while `!known_by_peer`, or
    /// `None` once the peer is known to have the session.
    pub initial_message: Option<Bytes>,
}

impl Drop for Sealed {
    fn drop(&mut self) {
        Zeroize::zeroize(&mut *self.write_token);
        if let Some(mut carried) = self.initial_message.take() {
            zeroize_bytes(&mut carried);
        }
    }
}

impl ZeroizeOnDrop for Sealed {}

impl fmt::Debug for Sealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sealed")
            .field("header_len", &self.message.header.len())
            .field("content_len", &self.message.content.len())
            .field("has_initial_message", &self.initial_message.is_some())
            .finish_non_exhaustive()
    }
}

impl Sealed {
    /// Deterministic 16-byte client idempotency identifier derived from an encrypted message
    /// (`SHA-512("session.v3/client-message-id\0" || len(header) || header || len(content) || content)[..16]`).
    #[must_use]
    pub fn client_message_id_for(message: &EncryptedMessage) -> [u8; CLIENT_MESSAGE_ID_LENGTH] {
        let mut hasher = Sha512::new();
        hasher.update(CLIENT_MESSAGE_ID_DOMAIN);
        hasher.update((message.header.len() as u64).to_be_bytes());
        hasher.update(&message.header);
        hasher.update((message.content.len() as u64).to_be_bytes());
        hasher.update(&message.content);
        let digest = hasher.finalize();
        let mut id = [0u8; CLIENT_MESSAGE_ID_LENGTH];
        id.copy_from_slice(&digest[..CLIENT_MESSAGE_ID_LENGTH]);
        id
    }

    /// Deterministic 16-byte client idempotency identifier for this sealed message.
    #[must_use]
    pub fn client_message_id(&self) -> [u8; CLIENT_MESSAGE_ID_LENGTH] {
        Self::client_message_id_for(&self.message)
    }

    /// Validate that this sealed envelope fits within `PushV3` limits:
    /// `header <= MAX_HEADER_SIZE` (8 KiB), `header + content <= MAX_INLINE_MESSAGE_SIZE` (64 KiB),
    /// and optional carried initial `<= MAX_INITIAL_MESSAGE_SIZE` (24 KiB).
    pub fn validate_push_v3_limits(&self) -> Result<()> {
        if self.message.header.len() > MAX_HEADER_SIZE
            || self
                .message
                .header
                .len()
                .saturating_add(self.message.content.len())
                > MAX_INLINE_MESSAGE_SIZE
        {
            return Err(ErrorKind::LimitExceeded.into());
        }
        if let Some(carried) = &self.initial_message
            && carried.len() > MAX_INITIAL_MESSAGE_SIZE
        {
            return Err(ErrorKind::LimitExceeded.into());
        }
        Ok(())
    }

    /// Build a sealed-sender-lite [`PushV3Request`] strictly from this [`Sealed`] envelope and
    /// `recipient_account_id`, using [`Self::client_message_id`].
    #[must_use]
    pub fn push_v3_request(&self, recipient_account_id: &AccountId) -> PushV3Request {
        self.push_v3_request_with_id(recipient_account_id, Some(self.client_message_id()))
    }

    /// Build a sealed-sender-lite [`PushV3Request`] strictly from this [`Sealed`] envelope and
    /// `recipient_account_id` with an explicit optional 16-byte `client_message_id`.
    #[must_use]
    pub fn push_v3_request_with_id(
        &self,
        recipient_account_id: &AccountId,
        client_message_id: Option<[u8; CLIENT_MESSAGE_ID_LENGTH]>,
    ) -> PushV3Request {
        let initial_message = self
            .initial_message
            .as_deref()
            .and_then(decode_carried_initial);
        PushV3Request {
            recipient_account_id: Bytes::copy_from_slice(recipient_account_id.as_bytes()),
            message: Some(self.message.clone()),
            initial_message,
            client_message_id: client_message_id
                .map_or_else(Bytes::new, |id| Bytes::copy_from_slice(&id)),
            write_token: protocol::zeroizing_bytes(self.write_token.as_slice().to_vec()),
        }
    }
}

/// A message decrypted synchronously by [`Session::decrypt_envelope`].
///
/// Its [`Debug`] implementation redacts decrypted `content` plaintext bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct DecryptedMessage {
    /// Decrypted plaintext content.
    pub content: Vec<u8>,
    /// Whether the message decrypted on an earlier archived session [kept](Session::keep) rather
    /// than the active one.
    pub earlier: bool,
}

impl fmt::Debug for DecryptedMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedMessage")
            .field("content_len", &self.content.len())
            .field("earlier", &self.earlier)
            .finish()
    }
}

/// A Pure-PQC v3 conversation with one peer: encrypts and decrypts over the every-turn causal
/// `ML-KEM-1024` Double Ratchet ([`Party`]) and pushes sealed messages through `mailbox.v3`.
#[derive(Debug)]
pub struct Session<M> {
    pub(crate) mailbox: M,
    pub(crate) state: SessionState,
}

/// Persisted state of a Pure-PQC v3 [`Session`] with one peer.
///
/// Zeroizes all ratchet keys and outgoing write tokens on drop; [`Debug`] redacts all secrets.
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(try_from = "RawSessionState")
)]
pub struct SessionState {
    pub(crate) active: Option<Active>,
    pub(crate) others: Vec<Earlier>,
    pub(crate) me_root_pk: RootPublicKey,
    pub(crate) peer_root_pk: RootPublicKey,
    pub(crate) last: LastAction,
    pub(crate) direction_changes: u32,
    pub(crate) next_session_seq: u64,
    pub(crate) peer_session_seq: u64,
    pub(crate) pending_register_grants: Vec<PendingGrant>,
}

impl ZeroizeOnDrop for SessionState {}

impl fmt::Debug for SessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionState")
            .field("active", &self.active)
            .field("others", &self.others)
            .field("me_root_pk", &self.me_root_pk)
            .field("peer_root_pk", &self.peer_root_pk)
            .field("last", &self.last)
            .field("direction_changes", &self.direction_changes)
            .field("next_session_seq", &self.next_session_seq)
            .field("peer_session_seq", &self.peer_session_seq)
            .field(
                "pending_register_grants",
                &self.pending_register_grants.len(),
            )
            .finish()
    }
}

/// Active sending/receiving session inside [`SessionState`].
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub(crate) struct Active {
    pub(crate) party: Party,
    /// Deterministic 32-byte `handshake_id` shared by both peers (used for tie-breaking).
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::bytes_32"))]
    pub(crate) id: [u8; HANDSHAKE_ID_LENGTH],
    /// Whether the peer is known to have this session (peer initiated it or answered on it).
    pub(crate) known_by_peer: bool,
    /// Whether `me` initiated this session (enforces strict role-ordered 128-byte AD validation).
    pub(crate) initiated_by_me: bool,
    /// Encoded `InitialMessageV3` carried until `known_by_peer` (`<= 24 KiB`; empty once known).
    #[cfg_attr(
        feature = "serde",
        serde(
            deserialize_with = "serde_helpers::deserialize_bounded_bytes::<_, MAX_INITIAL_MESSAGE_SIZE>"
        )
    )]
    pub(crate) initial_message: Vec<u8>,
    /// Directional 32-byte outgoing write token (`WT_A_to_B` if initiator, `WT_B_to_A` if responder).
    pub(crate) send_write_token: WriteToken,
    /// 64-byte `SHA-512` hash of the peer's directional write token (`hash(WT_B_to_A)` if
    /// initiator, `hash(WT_A_to_B)` if responder) for O(1) mailbox dispatch.
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::bytes_64"))]
    pub(crate) inbound_token_hash: [u8; WRITE_TOKEN_HASH_LENGTH],
    /// Peer's `Hello.session_seq` that created this session (`0` if locally initiated or unset).
    pub(crate) peer_session_seq: u64,
}

impl ZeroizeOnDrop for Active {}

impl fmt::Debug for Active {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Active")
            .field("party", &self.party)
            .field("handshake_id_prefix", &&self.id[..8])
            .field("known_by_peer", &self.known_by_peer)
            .field("initiated_by_me", &self.initiated_by_me)
            .field("initial_message_len", &self.initial_message.len())
            .field("peer_session_seq", &self.peer_session_seq)
            .finish_non_exhaustive()
    }
}

/// An earlier archived session inside [`SessionState`], which only decrypts.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub(crate) struct Earlier {
    pub(crate) party: Party,
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::bytes_64"))]
    pub(crate) inbound_token_hash: [u8; WRITE_TOKEN_HASH_LENGTH],
}

impl ZeroizeOnDrop for Earlier {}

impl fmt::Debug for Earlier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Earlier")
            .field("party", &self.party)
            .field("inbound_token_hash_prefix", &&self.inbound_token_hash[..8])
            .finish_non_exhaustive()
    }
}

impl From<Active> for Earlier {
    fn from(active: Active) -> Self {
        Self {
            party: active.party,
            inbound_token_hash: active.inbound_token_hash,
        }
    }
}

/// A directional deniable 32-byte write-capability token from `x3dh` v3 (`WT_A_to_B` or
/// `WT_B_to_A`), zeroized on drop and redacted in [`Debug`].
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub(crate) struct WriteToken(
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::bytes_32"))]
    pub(crate)  [u8; WRITE_TOKEN_LENGTH],
);

impl WriteToken {
    pub(crate) fn as_zeroizing(&self) -> Zeroizing<[u8; WRITE_TOKEN_LENGTH]> {
        Zeroizing::new(self.0)
    }
}

impl fmt::Debug for WriteToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WriteToken(..)")
    }
}

/// What was done last on a [`SessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub(crate) enum LastAction {
    None,
    Sent,
    ReceivedActive,
    ReceivedEarlier,
}

/// Validate strict 128-byte role-ordered session associated data:
/// `AD = account_id_initiator[32] || account_id_responder[32] || TH_pre[64]`.
///
/// - When `initiated_by_me == Some(true)`: requires `AD[0..32] == me_id && AD[32..64] == peer_id`.
/// - When `initiated_by_me == Some(false)`: requires `AD[0..32] == peer_id && AD[32..64] == me_id`.
/// - When `initiated_by_me == None` (archived earlier session): requires exact role-ordered pair
///   `(me_id, peer_id)` or `(peer_id, me_id)`.
fn check_v3_party_ad(
    ad: &[u8],
    me_id: &AccountId,
    peer_id: &AccountId,
    initiated_by_me: Option<bool>,
) -> Result<()> {
    if ad.len() != x3dh::ASSOCIATED_DATA_LENGTH {
        return Err(ErrorKind::MalformedState.into());
    }
    let (init_bytes, resp_bytes) = (&ad[..32], &ad[32..64]);
    let me_is_init = bool::from(init_bytes.ct_eq(me_id.as_bytes()))
        && bool::from(resp_bytes.ct_eq(peer_id.as_bytes()));
    let peer_is_init = bool::from(init_bytes.ct_eq(peer_id.as_bytes()))
        && bool::from(resp_bytes.ct_eq(me_id.as_bytes()));
    let valid = match initiated_by_me {
        Some(true) => me_is_init,
        Some(false) => peer_is_init,
        None => me_is_init || peer_is_init,
    };
    if !valid {
        return Err(ErrorKind::MalformedState.into());
    }
    Ok(())
}

impl SessionState {
    /// This client's 64-byte root public key.
    #[must_use]
    pub const fn me_root_pk(&self) -> &RootPublicKey {
        &self.me_root_pk
    }

    /// The peer's 64-byte root public key.
    #[must_use]
    pub const fn peer_root_pk(&self) -> &RootPublicKey {
        &self.peer_root_pk
    }

    /// This client's 32-byte [`AccountId`].
    #[must_use]
    pub fn me_account_id(&self) -> AccountId {
        self.me_root_pk.account_id()
    }

    /// The peer's 32-byte [`AccountId`].
    #[must_use]
    pub fn peer_account_id(&self) -> AccountId {
        self.peer_root_pk.account_id()
    }

    /// 64-byte `SHA-512` inbound write-token hash of the active session, if any.
    #[must_use]
    pub fn active_inbound_token_hash(&self) -> Option<[u8; WRITE_TOKEN_HASH_LENGTH]> {
        self.active.as_ref().map(|active| active.inbound_token_hash)
    }

    /// All inbound write-token hashes (`SHA-512`) across the active and kept earlier sessions for
    /// O(1) unified mailbox dispatch.
    pub fn inbound_token_hashes(&self) -> impl Iterator<Item = [u8; WRITE_TOKEN_HASH_LENGTH]> + '_ {
        self.active
            .iter()
            .map(|active| active.inbound_token_hash)
            .chain(self.others.iter().map(|earlier| earlier.inbound_token_hash))
    }

    /// Inbound write-token hashes of all kept earlier (archived) sessions.
    pub fn earlier_inbound_token_hashes(
        &self,
    ) -> impl Iterator<Item = [u8; WRITE_TOKEN_HASH_LENGTH]> + '_ {
        self.others.iter().map(|earlier| earlier.inbound_token_hash)
    }

    /// Queued write-token registrations awaiting relay confirmation.
    #[must_use]
    pub fn pending_register_grants(&self) -> &[PendingGrant] {
        &self.pending_register_grants
    }

    /// Strictly validate bounded collections, integer limits, pending grants, carried initial
    /// binding, and 128-byte role-ordered AD on every `Party`.
    pub fn validate(&self) -> Result<()> {
        let me_id = self.me_root_pk.account_id();
        let peer_id = self.peer_root_pk.account_id();

        if self.others.len() > KEPT_SESSIONS
            || self.pending_register_grants.len() > MAX_PENDING_REGISTER_GRANTS
            || self.next_session_seq > MAX_SAFE_INTEGER
            || self.peer_session_seq > MAX_SAFE_INTEGER
        {
            return Err(ErrorKind::MalformedState.into());
        }
        for (idx, grant) in self.pending_register_grants.iter().enumerate() {
            if grant.grant_version == 0 || grant.grant_version > MAX_SAFE_INTEGER {
                return Err(ErrorKind::MalformedState.into());
            }
            if self.pending_register_grants[..idx]
                .iter()
                .any(|prev| prev.token_hash == grant.token_hash)
            {
                return Err(ErrorKind::MalformedState.into());
            }
        }
        for earlier in &self.others {
            check_v3_party_ad(earlier.party.associated_data(), &me_id, &peer_id, None)?;
        }
        if let Some(active) = &self.active {
            if active.id == [0u8; HANDSHAKE_ID_LENGTH]
                || active.peer_session_seq > MAX_SAFE_INTEGER
                || active.initial_message.len() > MAX_INITIAL_MESSAGE_SIZE
            {
                return Err(ErrorKind::MalformedState.into());
            }
            if !active.initiated_by_me
                && (!active.known_by_peer || !active.initial_message.is_empty())
            {
                return Err(ErrorKind::MalformedState.into());
            }
            if active.known_by_peer && !active.initial_message.is_empty() {
                return Err(ErrorKind::MalformedState.into());
            }
            check_v3_party_ad(
                active.party.associated_data(),
                &me_id,
                &peer_id,
                Some(active.initiated_by_me),
            )?;
            if !active.initial_message.is_empty() {
                let decoded = InitialMessageV3::decode(active.initial_message.as_slice())
                    .map_err(|_| Error::from(ErrorKind::MalformedState))?;
                decoded
                    .validate()
                    .map_err(|_| Error::from(ErrorKind::MalformedState))?;
                let sender_id = protocol::account_id(&decoded.sender_account_id)
                    .map_err(|_| Error::from(ErrorKind::MalformedState))?;
                let decoded_hid = decoded
                    .handshake_id()
                    .map_err(|_| Error::from(ErrorKind::MalformedState))?;
                if sender_id != me_id || decoded_hid != active.id {
                    return Err(ErrorKind::MalformedState.into());
                }
            }
        }
        Ok(())
    }

    fn archive(&mut self, earlier: Earlier) {
        self.others.insert(0, earlier);
        self.others.truncate(KEPT_SESSIONS);
    }

    fn received_earlier(&mut self) {
        if self.last == LastAction::Sent {
            self.direction_changes = self.direction_changes.saturating_add(1);
        }
        self.last = LastAction::ReceivedEarlier;
        if self.direction_changes > MAX_DIRECTION_CHANGES {
            if let Some(active) = self.active.take() {
                self.archive(active.into());
            }
            self.direction_changes = 0;
        }
    }
}

#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
#[serde(rename = "SessionState")]
struct RawSessionState {
    active: Option<Active>,
    #[serde(deserialize_with = "serde_helpers::deserialize_bounded_vec::<_, _, KEPT_SESSIONS>")]
    others: Vec<Earlier>,
    me_root_pk: RootPublicKey,
    peer_root_pk: RootPublicKey,
    last: LastAction,
    direction_changes: u32,
    next_session_seq: u64,
    peer_session_seq: u64,
    #[serde(
        deserialize_with = "serde_helpers::deserialize_bounded_vec::<_, _, MAX_PENDING_REGISTER_GRANTS>"
    )]
    pending_register_grants: Vec<PendingGrant>,
}

#[cfg(feature = "serde")]
impl TryFrom<RawSessionState> for SessionState {
    type Error = Error;

    fn try_from(raw: RawSessionState) -> Result<Self> {
        let state = Self {
            active: raw.active,
            others: raw.others,
            me_root_pk: raw.me_root_pk,
            peer_root_pk: raw.peer_root_pk,
            last: raw.last,
            direction_changes: raw.direction_changes,
            next_session_seq: raw.next_session_seq,
            peer_session_seq: raw.peer_session_seq,
            pending_register_grants: raw.pending_register_grants,
        };
        state.validate()?;
        Ok(state)
    }
}

#[cfg(feature = "prost")]
impl From<&PendingGrant> for proto::PendingGrant {
    fn from(grant: &PendingGrant) -> Self {
        Self {
            token_hash: grant.token_hash.to_vec(),
            grant_version: grant.grant_version,
            pin_active: grant.pin_active,
        }
    }
}

#[cfg(feature = "prost")]
impl TryFrom<&proto::PendingGrant> for PendingGrant {
    type Error = Error;

    fn try_from(grant: &proto::PendingGrant) -> Result<Self> {
        let token_hash: [u8; WRITE_TOKEN_HASH_LENGTH] = grant
            .token_hash
            .as_slice()
            .try_into()
            .map_err(|_| Error::from(ErrorKind::MalformedState))?;
        if grant.grant_version == 0 || grant.grant_version > MAX_SAFE_INTEGER {
            return Err(ErrorKind::MalformedState.into());
        }
        Ok(Self {
            token_hash,
            grant_version: grant.grant_version,
            pin_active: grant.pin_active,
        })
    }
}

#[cfg(feature = "prost")]
impl From<&SessionState> for proto::SessionState {
    fn from(state: &SessionState) -> Self {
        Self {
            party: state.active.as_ref().map(|active| (&active.party).into()),
            handshake_id: state
                .active
                .as_ref()
                .map(|active| active.id.to_vec())
                .unwrap_or_default(),
            known_by_peer: state
                .active
                .as_ref()
                .is_some_and(|active| active.known_by_peer),
            initiated_by_me: state
                .active
                .as_ref()
                .is_some_and(|active| active.initiated_by_me),
            initial_message: state
                .active
                .as_ref()
                .map(|active| active.initial_message.clone())
                .unwrap_or_default(),
            others: state
                .others
                .iter()
                .map(|earlier| proto::EarlierSession {
                    party: Some((&earlier.party).into()),
                    inbound_token_hash: earlier.inbound_token_hash.to_vec(),
                })
                .collect(),
            me_root_pk: state.me_root_pk.as_bytes().to_vec(),
            peer_root_pk: state.peer_root_pk.as_bytes().to_vec(),
            last: match state.last {
                LastAction::None => proto::LastAction::Unspecified,
                LastAction::Sent => proto::LastAction::Sent,
                LastAction::ReceivedActive => proto::LastAction::ReceivedActive,
                LastAction::ReceivedEarlier => proto::LastAction::ReceivedEarlier,
            }
            .into(),
            direction_changes: state.direction_changes,
            next_session_seq: state.next_session_seq,
            peer_session_seq: state.peer_session_seq,
            active_peer_session_seq: state
                .active
                .as_ref()
                .map_or(0, |active| active.peer_session_seq),
            send_write_token: state
                .active
                .as_ref()
                .map(|active| active.send_write_token.0.to_vec())
                .unwrap_or_default(),
            inbound_token_hash: state
                .active
                .as_ref()
                .map(|active| active.inbound_token_hash.to_vec())
                .unwrap_or_default(),
            pending_register_grants: state
                .pending_register_grants
                .iter()
                .map(proto::PendingGrant::from)
                .collect(),
        }
    }
}

#[cfg(feature = "prost")]
impl TryFrom<&proto::SessionState> for SessionState {
    type Error = Error;

    fn try_from(state: &proto::SessionState) -> Result<Self> {
        fn fixed_arr<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
            bytes
                .try_into()
                .map_err(|_| ErrorKind::MalformedState.into())
        }

        if state.others.len() > KEPT_SESSIONS
            || state.pending_register_grants.len() > MAX_PENDING_REGISTER_GRANTS
        {
            return Err(ErrorKind::MalformedState.into());
        }

        let me_root_pk = RootPublicKey::from_slice(&state.me_root_pk)
            .map_err(|_| Error::from(ErrorKind::MalformedState))?;
        let peer_root_pk = RootPublicKey::from_slice(&state.peer_root_pk)
            .map_err(|_| Error::from(ErrorKind::MalformedState))?;
        let me_id = me_root_pk.account_id();
        let peer_id = peer_root_pk.account_id();

        let active = match &state.party {
            Some(proto_party) => {
                check_v3_party_ad(
                    &proto_party.associated_data,
                    &me_id,
                    &peer_id,
                    Some(state.initiated_by_me),
                )?;
                Some(Active {
                    party: Party::try_from(proto_party)?,
                    id: fixed_arr(&state.handshake_id)?,
                    known_by_peer: state.known_by_peer,
                    initiated_by_me: state.initiated_by_me,
                    initial_message: state.initial_message.clone(),
                    send_write_token: WriteToken(fixed_arr(&state.send_write_token)?),
                    inbound_token_hash: fixed_arr(&state.inbound_token_hash)?,
                    peer_session_seq: state.active_peer_session_seq,
                })
            }
            None => {
                if !state.handshake_id.is_empty()
                    || !state.send_write_token.is_empty()
                    || !state.inbound_token_hash.is_empty()
                    || state.known_by_peer
                    || state.initiated_by_me
                    || !state.initial_message.is_empty()
                    || state.active_peer_session_seq != 0
                {
                    return Err(ErrorKind::MalformedState.into());
                }
                None
            }
        };

        let last = match proto::LastAction::try_from(state.last) {
            Ok(proto::LastAction::Unspecified) => LastAction::None,
            Ok(proto::LastAction::Sent) => LastAction::Sent,
            Ok(proto::LastAction::ReceivedActive) => LastAction::ReceivedActive,
            Ok(proto::LastAction::ReceivedEarlier) => LastAction::ReceivedEarlier,
            Err(_) => return Err(ErrorKind::MalformedState.into()),
        };

        let pending_register_grants = state
            .pending_register_grants
            .iter()
            .map(PendingGrant::try_from)
            .collect::<Result<Vec<_>>>()?;

        let others = state
            .others
            .iter()
            .map(|earlier| {
                let proto_party = earlier.party.as_ref().ok_or(ErrorKind::MalformedState)?;
                check_v3_party_ad(&proto_party.associated_data, &me_id, &peer_id, None)?;
                Ok(Earlier {
                    party: Party::try_from(proto_party)?,
                    inbound_token_hash: fixed_arr(&earlier.inbound_token_hash)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;

        let restored = Self {
            active,
            others,
            me_root_pk,
            peer_root_pk,
            last,
            direction_changes: state.direction_changes,
            next_session_seq: state.next_session_seq,
            peer_session_seq: state.peer_session_seq,
            pending_register_grants,
        };
        restored.validate()?;
        Ok(restored)
    }
}

fn proto_u32_field_len(value: u32) -> usize {
    if value == 0 {
        0
    } else {
        1 + prost::encoding::encoded_len_varint(u64::from(value))
    }
}

/// Predict the exact encrypted `party.v3.Header` length of the next message sent by `party`
/// BEFORE mutating the ratchet so oversized messages fail with [`ErrorKind::LimitExceeded`]
/// without advancing the sending chain counter.
fn predict_next_encrypted_header_len(party: &Party) -> usize {
    let ratchet = party.ratchet();
    let has_kem_ct = ratchet.pending_kem_step() || ratchet.receiving_epoch_id().is_some();
    let (prev_chain_len, msg_num) = if ratchet.pending_kem_step() {
        (ratchet.sending_message_number().unwrap_or(0), 0)
    } else {
        (
            ratchet.previous_chain_length(),
            ratchet.sending_message_number().unwrap_or(0),
        )
    };
    let mut proto_len = (1 + 2 + ratchetx2::KEM_EK_LENGTH) + (1 + 1 + ratchetx2::EPOCH_ID_LENGTH);
    if has_kem_ct {
        proto_len += (1 + 1 + ratchetx2::EK_ID_LENGTH) + (1 + 2 + ratchetx2::KEM_CT_LENGTH);
    }
    proto_len += proto_u32_field_len(prev_chain_len);
    proto_len += proto_u32_field_len(msg_num);
    proto_len + PARTY_AEAD_OVERHEAD
}

impl<M> Session<M> {
    pub(crate) fn new(
        mailbox: M,
        active: Active,
        me_root_pk: RootPublicKey,
        peer_root_pk: RootPublicKey,
    ) -> Self {
        let last = if active.known_by_peer {
            LastAction::ReceivedActive
        } else {
            LastAction::None
        };
        Self::restore(
            mailbox,
            SessionState {
                active: Some(active),
                others: Vec::new(),
                me_root_pk,
                peer_root_pk,
                last,
                direction_changes: 0,
                next_session_seq: 0,
                peer_session_seq: 0,
                pending_register_grants: Vec::new(),
            },
        )
    }

    /// Restore a [`Session`] over `mailbox` from a saved [`SessionState`].
    pub fn restore(mailbox: M, state: SessionState) -> Self {
        Self { mailbox, state }
    }

    /// Persisted [`SessionState`] to save after every encrypt or decrypt.
    #[must_use]
    pub fn state(&self) -> &SessionState {
        &self.state
    }

    /// This client's 64-byte root public key.
    #[must_use]
    pub const fn me_root_pk(&self) -> &RootPublicKey {
        &self.state.me_root_pk
    }

    /// The peer's 64-byte root public key.
    #[must_use]
    pub const fn peer_root_pk(&self) -> &RootPublicKey {
        &self.state.peer_root_pk
    }

    /// This client's 32-byte [`AccountId`].
    #[must_use]
    pub fn me_account_id(&self) -> AccountId {
        self.state.me_account_id()
    }

    /// The peer's 32-byte [`AccountId`].
    #[must_use]
    pub fn peer_account_id(&self) -> AccountId {
        self.state.peer_account_id()
    }

    /// Whether this session has no active party to send on (`start_again_v3` required).
    #[must_use]
    pub fn needs_new_session(&self) -> bool {
        self.state.active.is_none()
    }

    /// Deterministic 32-byte `handshake_id` of the active session, if any.
    #[must_use]
    pub fn active_handshake_id(&self) -> Option<&[u8; HANDSHAKE_ID_LENGTH]> {
        self.state.active.as_ref().map(|active| &active.id)
    }

    /// Whether the peer is known to have the active session.
    #[must_use]
    pub fn is_known_by_peer(&self) -> bool {
        self.state
            .active
            .as_ref()
            .is_some_and(|active| active.known_by_peer)
    }

    /// Maximum plaintext byte length that can be sealed by the next [`Session::encrypt`] call
    /// while staying within [`MAX_INLINE_MESSAGE_SIZE`] (64 KiB), or `None` if retired.
    #[must_use]
    pub fn max_inline_plaintext_len(&self) -> Option<usize> {
        let active = self.state.active.as_ref()?;
        let header_len = predict_next_encrypted_header_len(&active.party);
        MAX_INLINE_MESSAGE_SIZE.checked_sub(header_len.saturating_add(PARTY_AEAD_OVERHEAD))
    }

    /// Build a wire [`SendInitialV3Request`] for the active session's carried `initial_message`,
    /// if any (used to retry an unconfirmed initial greeting).
    #[must_use]
    pub fn pending_initial_request(&self) -> Option<SendInitialV3Request> {
        let raw = &self.state.active.as_ref()?.initial_message;
        if raw.is_empty() {
            return None;
        }
        let wire = decode_carried_initial(raw)?;
        Some(SendInitialV3Request {
            recipient_account_id: Bytes::copy_from_slice(self.peer_account_id().as_bytes()),
            message: Some(wire),
        })
    }

    /// 64-byte `SHA-512` inbound write-token hash of the active session, if any.
    #[must_use]
    pub fn active_inbound_token_hash(&self) -> Option<[u8; WRITE_TOKEN_HASH_LENGTH]> {
        self.state.active_inbound_token_hash()
    }

    /// All inbound write-token hashes (`SHA-512`) across active and kept earlier sessions.
    pub fn inbound_token_hashes(&self) -> impl Iterator<Item = [u8; WRITE_TOKEN_HASH_LENGTH]> + '_ {
        self.state.inbound_token_hashes()
    }

    /// Inbound write-token hashes of all kept earlier (archived) sessions.
    pub fn earlier_inbound_token_hashes(
        &self,
    ) -> impl Iterator<Item = [u8; WRITE_TOKEN_HASH_LENGTH]> + '_ {
        self.state.earlier_inbound_token_hashes()
    }

    /// Queued write-token registrations awaiting relay confirmation.
    #[must_use]
    pub fn pending_register_grants(&self) -> &[PendingGrant] {
        &self.state.pending_register_grants
    }

    /// Whether the active session's inbound write token still has a pending registration.
    #[must_use]
    pub fn has_pending_active_grant(&self) -> bool {
        self.active_inbound_token_hash().is_some_and(|active_hash| {
            self.state
                .pending_register_grants
                .iter()
                .any(|g| g.token_hash == active_hash)
        })
    }

    /// Stage a write-token grant registration on this session, deduplicating by `token_hash` and
    /// capping at [`MAX_PENDING_REGISTER_GRANTS`] while preserving the active hash.
    pub fn queue_pending_grant(&mut self, grant: PendingGrant) -> Result<()> {
        if grant.grant_version == 0 || grant.grant_version > MAX_SAFE_INTEGER {
            return Err(ErrorKind::InvalidArgument.into());
        }
        let active_hash = self.active_inbound_token_hash();
        merge_pending_grants(
            &mut self.state.pending_register_grants,
            vec![grant],
            active_hash,
        );
        Ok(())
    }

    /// Remove any staged pending grant matching `token_hash` with `grant_version <= confirmed_version`.
    pub fn remove_pending_grant(
        &mut self,
        token_hash: &[u8; WRITE_TOKEN_HASH_LENGTH],
        confirmed_version: u64,
    ) -> bool {
        let before = self.state.pending_register_grants.len();
        self.state
            .pending_register_grants
            .retain(|g| !(g.token_hash == *token_hash && g.grant_version <= confirmed_version));
        self.state.pending_register_grants.len() != before
    }

    /// Drop all staged pending write-token registrations on this session.
    pub fn clear_pending_grants(&mut self) {
        self.state.pending_register_grants.clear();
    }

    /// Next outgoing monotonic `Hello.session_seq` for this peer (`>= 1`).
    #[must_use]
    pub fn next_session_seq(&self) -> u64 {
        self.state.next_session_seq.max(1)
    }

    /// Allocate and advance the next outgoing `Hello.session_seq`.
    pub fn allocate_session_seq(&mut self) -> u64 {
        let seq = self.next_session_seq();
        self.state.next_session_seq = seq.saturating_add(1).min(MAX_SAFE_INTEGER);
        seq
    }

    /// Highest `Hello.session_seq` observed from this peer.
    #[must_use]
    pub const fn peer_session_seq(&self) -> u64 {
        self.state.peer_session_seq
    }

    /// `Hello.session_seq` carried by the active peer-initiated session (`0` if none or unset).
    #[must_use]
    pub fn active_peer_session_seq(&self) -> u64 {
        self.state
            .active
            .as_ref()
            .map_or(0, |active| active.peer_session_seq)
    }

    /// Build a Pure-PQC v3 [`Hello`] greeting for starting a new session with this peer,
    /// allocating the next monotonic outgoing `session_seq`.
    pub fn make_hello(&mut self, name: impl Into<String>) -> Hello {
        let session_seq = self.allocate_session_seq();
        Hello {
            name: name.into(),
            pq_capable: true,
            max_version: protocol::PROTOCOL_VERSION,
            session_seq,
            offered_suites: vec![protocol::PROTOCOL_VERSION],
            pq_ratchet_capable: true,
        }
    }

    /// Validate a peer's decrypted [`Hello`] monotonic `session_seq`, returning `true` if fresh
    /// (updating `peer_session_seq`) or `false` if stale / out-of-range.
    pub fn check_peer_hello(&mut self, hello: &Hello) -> bool {
        if hello.session_seq > MAX_SAFE_INTEGER {
            return false;
        }
        let is_own_initial = (1..=MAX_SAFE_INTEGER).contains(&hello.session_seq)
            && self.state.peer_session_seq == hello.session_seq
            && self.state.active.as_ref().is_some_and(|active| {
                !active.initiated_by_me && active.peer_session_seq == hello.session_seq
            });
        if self.state.peer_session_seq > 0 {
            let stale = hello.session_seq == 0
                || if is_own_initial {
                    hello.session_seq < self.state.peer_session_seq
                } else {
                    hello.session_seq <= self.state.peer_session_seq
                };
            if stale {
                return false;
            }
        }
        if hello.session_seq > self.state.peer_session_seq {
            self.state.peer_session_seq = hello.session_seq;
        }
        true
    }

    /// Retire the active session (archiving it into earlier decrypt-only sessions).
    pub fn retire(&mut self) {
        if let Some(active) = self.state.active.take() {
            self.state.archive(active.into());
        }
        self.state.last = LastAction::None;
        self.state.direction_changes = 0;
    }

    /// Discard the active session without archiving it.
    pub fn discard_active(&mut self) {
        self.state.active = None;
        self.state.last = LastAction::None;
        self.state.direction_changes = 0;
    }

    /// Keep `older`, the chat with the same peer so far, with this newly started/accepted session.
    ///
    /// On crossed simultaneous starts, both peers deterministically pick the session with the
    /// lexicographically greater 32-byte `handshake_id`, archiving the loser into earlier
    /// decrypt-only sessions (up to [`KEPT_SESSIONS`]).
    pub fn keep(&mut self, older: Session<M>) -> Result<()> {
        if older.state.me_root_pk != self.state.me_root_pk
            || older.state.peer_root_pk != self.state.peer_root_pk
        {
            return Err(ErrorKind::UnexpectedPeer.into());
        }
        let new = mem::replace(&mut self.state, older.state);
        self.merge_incoming_state(new).map(|_| ())
    }

    /// Merge an incoming newly accepted or locally initiated session into `self` without swapping
    /// first.
    ///
    /// Returns `Ok(true)` if `incoming` became the active session, `Ok(false)` if `incoming` was
    /// archived as an earlier session (e.g. lost a crossed-start tie-break on `handshake_id`), or
    /// `Err(ErrorKind::StaleSession)` if its `Hello.session_seq` rolled back.
    pub fn accept_replacement(&mut self, incoming: Session<M>) -> Result<bool> {
        if incoming.state.me_root_pk != self.state.me_root_pk
            || incoming.state.peer_root_pk != self.state.peer_root_pk
        {
            return Err(ErrorKind::UnexpectedPeer.into());
        }
        self.merge_incoming_state(incoming.state)
    }

    fn merge_incoming_state(&mut self, mut new: SessionState) -> Result<bool> {
        if new.peer_session_seq > MAX_SAFE_INTEGER
            || new
                .active
                .as_ref()
                .is_some_and(|a| a.peer_session_seq > MAX_SAFE_INTEGER)
        {
            return Err(ErrorKind::InvalidInitialMessage.into());
        }
        let state = &mut self.state;
        if let Some(active) = &new.active
            && !active.initiated_by_me
        {
            let high_water = state.peer_session_seq;
            let incoming_seq = active.peer_session_seq;
            if high_water > 0 && (incoming_seq == 0 || incoming_seq <= high_water) {
                return Err(ErrorKind::StaleSession.into());
            }
        }

        state.next_session_seq = state.next_session_seq.max(new.next_session_seq);
        state.peer_session_seq = state.peer_session_seq.max(new.peer_session_seq);
        for earlier in mem::take(&mut new.others).into_iter().rev() {
            state.archive(earlier);
        }

        let incoming_grants = mem::take(&mut new.pending_register_grants);
        let took_over = if let Some(active) = new.active.take() {
            let started_here = active.initiated_by_me;
            if !started_here && active.peer_session_seq > state.peer_session_seq {
                state.peer_session_seq = active.peer_session_seq;
            }
            // Crossed-start tie-breaking using deterministic 32-byte `handshake_id`:
            // if both peers initiated concurrently before hearing from the other, both pick the
            // higher `handshake_id`.
            let takes_over = started_here
                || state
                    .active
                    .as_ref()
                    .is_none_or(|current| current.known_by_peer || active.id > current.id);
            if takes_over {
                if let Some(current) = state.active.replace(active) {
                    state.archive(current.into());
                }
                state.last = if started_here {
                    LastAction::None
                } else {
                    LastAction::ReceivedActive
                };
                state.direction_changes = 0;
                true
            } else {
                state.archive(active.into());
                state.received_earlier();
                false
            }
        } else {
            false
        };

        let active_hash = state.active.as_ref().map(|a| a.inbound_token_hash);
        merge_pending_grants(
            &mut state.pending_register_grants,
            incoming_grants,
            active_hash,
        );
        Ok(took_over)
    }

    /// Synchronously decrypt a fetched [`EncryptedMessage`] using the active session or any kept
    /// earlier session.
    ///
    /// On active-session decryption, marks `known_by_peer = true` and clears any carried
    /// `initial_message`.
    pub fn decrypt_envelope(&mut self, message: &EncryptedMessage) -> Result<DecryptedMessage> {
        let state = &mut self.state;
        let mut error = None;
        let mut duplicate = None;
        let mut evicted = None;
        if let Some(active) = &mut state.active {
            match active.party.decrypt(message) {
                Ok(content) => {
                    active.known_by_peer = true;
                    active.initial_message.clear();
                    state.last = LastAction::ReceivedActive;
                    return Ok(DecryptedMessage {
                        content,
                        earlier: false,
                    });
                }
                Err(e) if e.kind() == party::error::ErrorKind::DuplicateMessage => {
                    duplicate = Some(e);
                }
                Err(e) if e.kind() == party::error::ErrorKind::EvictedMessage => {
                    evicted = Some(e);
                }
                Err(e) => error = Some(e),
            }
        }
        for earlier in &mut state.others {
            if duplicate.is_some() || evicted.is_some() {
                break;
            }
            match earlier.party.decrypt(message) {
                Ok(content) => {
                    state.received_earlier();
                    return Ok(DecryptedMessage {
                        content,
                        earlier: true,
                    });
                }
                Err(e) if e.kind() == party::error::ErrorKind::DuplicateMessage => {
                    duplicate = Some(e);
                }
                Err(e) if e.kind() == party::error::ErrorKind::EvictedMessage => {
                    evicted = Some(e);
                }
                Err(_) => {}
            }
        }
        match duplicate.or(evicted).or(error) {
            Some(error) => Err(error.into()),
            None => Err(ErrorKind::Undecryptable.into()),
        }
    }

    /// Encrypt `content` on the active session, enforcing `MAX_INLINE_MESSAGE_SIZE` (64 KiB) and
    /// `<= 24 KiB` carried initial limits **strictly BEFORE** advancing the Double Ratchet state.
    ///
    /// Captures the sealing session's directional `send_write_token` and optional carried
    /// `initial_message` onto [`Sealed`] so subsequent pushes stay bound to the sealing session.
    pub fn encrypt(&mut self, content: &[u8]) -> Result<Sealed> {
        let state = &mut self.state;
        let active = state.active.as_mut().ok_or(ErrorKind::NoSession)?;

        // Enforce carried initial and inline message size budgets BEFORE mutating `active.party`!
        if active.initial_message.len() > MAX_INITIAL_MESSAGE_SIZE {
            return Err(ErrorKind::LimitExceeded.into());
        }
        let predicted_header_len = predict_next_encrypted_header_len(&active.party);
        let predicted_content_len = content
            .len()
            .checked_add(PARTY_AEAD_OVERHEAD)
            .ok_or(ErrorKind::LimitExceeded)?;
        if predicted_header_len > MAX_HEADER_SIZE
            || predicted_header_len.saturating_add(predicted_content_len) > MAX_INLINE_MESSAGE_SIZE
        {
            return Err(ErrorKind::LimitExceeded.into());
        }

        let message = active.party.encrypt(content)?;
        debug_assert_eq!(message.header.len(), predicted_header_len);
        debug_assert_eq!(message.content.len(), predicted_content_len);

        let write_token = active.send_write_token.as_zeroizing();
        let initial_message = (!active.initial_message.is_empty())
            .then(|| Bytes::copy_from_slice(&active.initial_message));
        if state.last == LastAction::ReceivedEarlier {
            state.direction_changes = state.direction_changes.saturating_add(1);
        }
        state.last = LastAction::Sent;
        Ok(Sealed {
            message,
            write_token,
            initial_message,
        })
    }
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
