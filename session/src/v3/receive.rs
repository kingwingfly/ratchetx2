//! Unified provisional initial receive path (Step 1 decrypt -> Step 2 sender cert verification ->
//! Step 3 atomic commit) shared by standalone inbox deliveries and mailbox-carried initials.

use core::fmt;

use bytes::Bytes;
use party::Party;
use pq_identity::{AccountId, DelegationCert, RootPublicKey};
use protocol::{
    MAX_CLOCK_SKEW, MAX_SAFE_INTEGER,
    handshake_v3::{GetManifestV3Request, InitialBodyV3, ListedInitialV3, LocalHandshakeV3},
    mailbox_v3::{EnvelopeV3, WRITE_TOKEN_HASH_LENGTH, hash_write_token},
};
use subtle::ConstantTimeEq;
use x3dh::{HANDSHAKE_ID_LENGTH, InitialInnerPayload, ProvisionalAccept};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    Active, Client, PeerCertPin, ServerClock, Session, WriteToken, checked_initial_hello,
    error::{Error, ErrorKind, Result},
};

use super::peer::map_peer_cert_error;

/// Result of [`Client::begin_accept_initial_v3`] (Step 1 of unified provisional initial receive).
#[derive(Debug)]
pub enum ProvisionalInitialOutcome {
    /// This exact `InitialBodyV3` (`carried_digest`) was already committed previously (e.g.
    /// delivered both via standalone inbox and via one or more carried `PushV3` envelopes, or
    /// replayed after a post-persist/pre-ack crash).
    Duplicate {
        /// 64-byte `SHA-512` digest of the normalized initial message (`InitialBodyV3::carried_digest`).
        initial_digest: [u8; 64],
    },
    /// Outer bounds, SPK-only replay check, `ML-KEM-1024` decapsulation, and `first_message` AEAD
    /// all passed without consuming any OPK or mutating [`ClientState`](crate::ClientState).
    /// Proceed to [`fetch_and_verify_sender_cert_v3`] (or [`verify_sender_cert_offline`]) and
    /// commit via [`Client::commit_accept_initial_v3`].
    Provisional(Box<ProvisionalInboundInitial>),
}

/// Provisional responder-side session state held between Step 1
/// ([`Client::begin_accept_initial_v3`]) and Step 3 ([`Client::commit_accept_initial_v3`]).
///
/// Zeroizes all derived handshake and ratchet secrets on drop; [`Debug`] redacts secrets and
/// plaintext payload bytes.
pub struct ProvisionalInboundInitial {
    pub(crate) provisional: ProvisionalAccept,
    pub(crate) party: Party,
    pub(crate) inner: InitialInnerPayload,
    pub(crate) enqueued_at: u64,
    pub(crate) inbox_id: u64,
    pub(crate) initial_digest: [u8; 64],
    pub(crate) audience: String,
    pub(crate) incoming_session_seq: u64,
}

impl ZeroizeOnDrop for ProvisionalInboundInitial {}

impl fmt::Debug for ProvisionalInboundInitial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProvisionalInboundInitial")
            .field("sender_account_id", &self.provisional.sender_account_id())
            .field("cert_seq_a", &self.inner.cert_seq_a)
            .field("enqueued_at", &self.enqueued_at)
            .field("inbox_id", &self.inbox_id)
            .field("uses_opk", &self.provisional.uses_opk())
            .finish_non_exhaustive()
    }
}

impl ProvisionalInboundInitial {
    /// Sender's declared 32-byte [`AccountId`] (authenticated only after Step 2 succeeds).
    #[must_use]
    pub const fn sender_account_id(&self) -> AccountId {
        self.provisional.sender_account_id()
    }

    /// Sender's declared `DelegationCert` sequence number from `InitialInnerPayload`.
    #[must_use]
    pub const fn cert_seq_a(&self) -> u64 {
        self.inner.cert_seq_a
    }

    /// Sender's declared 64-byte `DelegationCert::cert_digest` from `InitialInnerPayload`.
    #[must_use]
    pub const fn cert_digest_a(&self) -> &[u8; pq_identity::CERT_DIGEST_LENGTH] {
        &self.inner.cert_digest_a
    }

    /// Relay-assigned enqueue timestamp (ms since Unix epoch) used for certificate freshness and
    /// `superseded_at` checks.
    #[must_use]
    pub const fn enqueued_at(&self) -> u64 {
        self.enqueued_at
    }

    /// Relay-assigned inbox ID (`0` when carried inside a mailbox envelope).
    #[must_use]
    pub const fn inbox_id(&self) -> u64 {
        self.inbox_id
    }

    /// Canonical 64-byte `SHA-512` deduplication digest (`InitialBodyV3::carried_digest`).
    #[must_use]
    pub const fn initial_digest(&self) -> &[u8; 64] {
        &self.initial_digest
    }

    /// Deterministic 32-byte `handshake_id`.
    #[must_use]
    pub const fn handshake_id(&self) -> &[u8; HANDSHAKE_ID_LENGTH] {
        &self.provisional.agreement().handshake_id
    }

    /// Canonical relay audience bound into `TH_pre`.
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }
}

/// Verified sender [`DelegationCert`] and updated [`PeerCertPin`] produced by Step 2
/// ([`fetch_and_verify_sender_cert_v3`] or [`verify_sender_cert_offline`]) after all 6 §5.2
/// checks have passed.
#[derive(Debug)]
pub struct VerifiedInboundInitial {
    accepted: x3dh::AuthenticatedAccept,
    cert: DelegationCert,
    updated_pin: PeerCertPin,
    revoked_before_seq: u64,
    superseded_at: Option<u64>,
    cert_skipped_from_cache: bool,
    enqueued_at: u64,
    initial_digest: [u8; 64],
    party: Party,
    incoming_session_seq: u64,
}

impl VerifiedInboundInitial {
    pub(crate) fn accepted(&self) -> &x3dh::AuthenticatedAccept {
        &self.accepted
    }

    /// Monotone pin computed after sender authentication.
    pub fn updated_pin(&self) -> &PeerCertPin {
        &self.updated_pin
    }
    /// Effective revocation floor observed while verifying this initial.
    pub fn revoked_before_seq(&self) -> u64 {
        self.revoked_before_seq
    }
}

/// Committed result of accepting an `InitialBodyV3` via [`Client::commit_accept_initial_v3`] /
/// [`Client::accept_initial_v3`].
///
/// Its [`Debug`] implementation redacts `first_message` plaintext bytes.
pub struct AcceptedInitial<M> {
    /// Newly established pure-PQC v3 session (merge into existing chat with
    /// [`Session::accept_replacement`] or [`Session::keep`]).
    pub session: Session<M>,
    /// Decrypted and Stage-2 authenticated `user_payload` carried inside Turn-1 message `#0`.
    pub first_message: Vec<u8>,
    /// Authenticated 64-byte `SLH-DSA-SHA2-256f` root public key of the sender.
    pub sender_root_pk: RootPublicKey,
    /// Authenticated 32-byte [`AccountId`] of the sender.
    pub sender_account_id: AccountId,
    /// `cert_seq` of the sender's verified delegation certificate.
    pub cert_seq: u64,
    /// Deterministic 32-byte `handshake_id`.
    pub handshake_id: [u8; HANDSHAKE_ID_LENGTH],
    /// `SHA-512("mailbox.v3/write-token\0" || WT_A_to_B)` to register on our mailbox relay to
    /// authorize the sender's subsequent pushes.
    pub inbound_token_hash: [u8; WRITE_TOKEN_HASH_LENGTH],
    /// 64-byte `SHA-512` deduplication digest of the accepted initial message.
    pub initial_digest: [u8; 64],
    /// Whether the relay skipped sending the 50 KB `DelegationCert` via `known_cert_seq`.
    pub cert_skipped_from_cache: bool,
}

impl<M: fmt::Debug> fmt::Debug for AcceptedInitial<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptedInitial")
            .field("session", &self.session)
            .field("first_message_len", &self.first_message.len())
            .field("sender_account_id", &self.sender_account_id)
            .field("cert_seq", &self.cert_seq)
            .field("cert_skipped_from_cache", &self.cert_skipped_from_cache)
            .finish_non_exhaustive()
    }
}

/// Outcome of unified [`Client::accept_initial_v3`] / [`Client::accept_carried_initial_v3`].
#[derive(Debug)]
pub enum AcceptInitialOutcome<M> {
    /// Initial message passed all 6 §5.2 checks and was committed atomically.
    Accepted(Box<AcceptedInitial<M>>),
    /// Exact duplicate of an already-committed initial message (`SHA-512` dedup hit).
    Duplicate {
        /// 64-byte `SHA-512` digest of the duplicate initial message.
        initial_digest: [u8; 64],
    },
}

enum ResolvedCert<'a> {
    Owned(DelegationCert),
    Borrowed(&'a DelegationCert),
}

impl ResolvedCert<'_> {
    fn as_ref(&self) -> &DelegationCert {
        match self {
            Self::Owned(cert) => cert,
            Self::Borrowed(cert) => cert,
        }
    }

    fn into_owned(self) -> DelegationCert {
        match self {
            Self::Owned(cert) => cert,
            Self::Borrowed(cert) => cert.clone(),
        }
    }
}

/// Core 6-check §5.2 sender certificate & Stage-2 signature verifier shared by both
/// [`fetch_and_verify_sender_cert_v3`] and [`verify_sender_cert_offline`].
///
/// Runs all cheap structural, digest, revocation, superseded-cutoff, enqueue-freshness, and
/// pin anti-equivocation checks strictly BEFORE any expensive `SLH-DSA-SHA2-256f` verification
/// (both for `cert_a` and for any newer `unverified_newer_active_cert` returned alongside a
/// superseded `cert_a`), avoiding ~50 KiB pin/cert clones on rejection paths.
#[allow(clippy::too_many_arguments)]
fn verify_sender_cert_core(
    provisional: ProvisionalInboundInitial,
    cert_a: ResolvedCert<'_>,
    existing_pin: Option<&PeerCertPin>,
    unverified_newer_active_cert: Option<DelegationCert>,
    revoked_before_seq: u64,
    superseded_at: Option<u64>,
    cert_skipped_from_cache: bool,
) -> Result<VerifiedInboundInitial> {
    let expected_account_id = provisional.sender_account_id();
    let expected_root_pk = existing_pin.map(|p| p.root_pk);
    let effective_revoked = existing_pin
        .map_or(0, |p| p.revoked_before_seq)
        .max(revoked_before_seq);
    let cert_a_ref = cert_a.as_ref();

    // Check 1: AccountId(cert_A.root_pk) == sender_account_id (and matches pinned root_pk_A).
    cert_a_ref
        .validate_cheap(Some(&expected_account_id), expected_root_pk.as_ref())
        .map_err(map_peer_cert_error)?;
    if cert_a_ref.cert_seq() != provisional.cert_seq_a() {
        return Err(ErrorKind::InvalidInitialMessage.into());
    }
    if let Some(ref newer) = unverified_newer_active_cert
        && newer.root_pk() != cert_a_ref.root_pk()
    {
        return Err(ErrorKind::CertEquivocation.into());
    }

    // Check 2: cert_A.cert_digest() == InitialInnerPayload.cert_digest_a (constant-time).
    let actual_digest = cert_a_ref.cert_digest();
    if !bool::from(
        actual_digest
            .as_slice()
            .ct_eq(provisional.cert_digest_a().as_slice()),
    ) {
        return Err(ErrorKind::InvalidInitialMessage.into());
    }

    let pq_pin = existing_pin.and_then(PeerCertPin::as_pq_cert_pin);
    let evidence = match x3dh::CertAtEnqueue::verify(
        cert_a_ref,
        &expected_account_id,
        expected_root_pk.as_ref(),
        pq_pin.as_ref(),
        provisional.enqueued_at,
        effective_revoked,
        superseded_at,
    ) {
        Ok(evidence) => evidence,
        Err(e @ (pq_identity::Error::CertExpired | pq_identity::Error::CertNotYetValid)) => {
            // Expiry can become a persistent contact alert. Authenticate the sender and
            // its signing key before reporting it, even though the initial is rejected.
            provisional
                .inner
                .verify(
                    &provisional.provisional.agreement().transcript_hash_pre,
                    cert_a_ref,
                )
                .map_err(|e| Error::new(ErrorKind::InvalidInitialMessage, e))?;
            cert_a_ref.verify_signature()?;
            return Err(map_peer_cert_error(e));
        }
        Err(pq_identity::Error::CertRevoked) => {
            return Err(Error::revoked_initial(effective_revoked));
        }
        Err(e) => return Err(map_peer_cert_error(e)),
    };
    let accepted = provisional
        .provisional
        .authenticate(provisional.inner, &evidence)
        .map_err(|e| Error::new(ErrorKind::InvalidInitialMessage, e))?;

    // Compute updated PeerCertPin strictly AFTER all 6 checks passed (never downgrading pin,
    // and avoiding cloning `existing_pin.cached_cert` when a newer cert replaces it!).
    let cert_a_owned = cert_a.into_owned();
    let mut updated_pin = match existing_pin {
        Some(pin) => {
            let mut updated = PeerCertPin {
                root_pk: pin.root_pk,
                highest_cert_seq: pin.highest_cert_seq,
                cert_body_digest: pin.cert_body_digest,
                cached_cert: None,
                highest_manifest_seq: pin.highest_manifest_seq,
                manifest_digest: pin.manifest_digest,
                revoked_before_seq: pin.revoked_before_seq.max(effective_revoked),
            };
            let newer_will_replace = unverified_newer_active_cert
                .as_ref()
                .is_some_and(|n| n.cert_seq() > updated.highest_cert_seq);
            if cert_a_owned.cert_seq() > updated.highest_cert_seq {
                updated.highest_cert_seq = cert_a_owned.cert_seq();
                updated.cert_body_digest = Some(cert_a_owned.cert_body_digest());
                if !newer_will_replace {
                    updated.cached_cert = Some(cert_a_owned.clone());
                }
            } else if !newer_will_replace {
                updated.cached_cert = pin.cached_cert.clone();
            }
            updated
        }
        None => {
            let mut pin = PeerCertPin::from_root_pk(cert_a_owned.root_pk());
            pin.revoked_before_seq = effective_revoked;
            pin.highest_cert_seq = cert_a_owned.cert_seq();
            pin.cert_body_digest = Some(cert_a_owned.cert_body_digest());
            if unverified_newer_active_cert.is_none() {
                pin.cached_cert = Some(cert_a_owned.clone());
            }
            pin
        }
    };
    if let Some(newer) = unverified_newer_active_cert {
        // Verify the newer active certificate's SLH-DSA signature only after all cheap checks and
        // `cert_a` verification succeeded, then advance the pin monotonically.
        newer.verify_signature()?;
        updated_pin.apply_live_cert(&newer, effective_revoked)?;
    }

    Ok(VerifiedInboundInitial {
        accepted,
        enqueued_at: provisional.enqueued_at,
        party: provisional.party,
        initial_digest: provisional.initial_digest,
        incoming_session_seq: provisional.incoming_session_seq,
        cert: cert_a_owned,
        updated_pin,
        revoked_before_seq: effective_revoked,
        superseded_at,
        cert_skipped_from_cache,
    })
}

/// Offline / direct Step 2 verifier running all 6 §5.2 checks against a caller-supplied
/// `sender_cert`, optional `existing_pin`, `revoked_before_seq`, and `superseded_at`.
pub fn verify_sender_cert_offline(
    provisional: ProvisionalInboundInitial,
    sender_cert: DelegationCert,
    existing_pin: Option<&PeerCertPin>,
    revoked_before_seq: u64,
    superseded_at: Option<u64>,
) -> Result<VerifiedInboundInitial> {
    if let Some(pin) = existing_pin
        && pin.account_id() != provisional.sender_account_id()
    {
        return Err(ErrorKind::UnexpectedPeer.into());
    }
    verify_sender_cert_core(
        provisional,
        ResolvedCert::Owned(sender_cert),
        existing_pin,
        None,
        revoked_before_seq,
        superseded_at,
        false,
    )
}

/// Lock-free Step 2 of Bob's unified provisional receive (§5.2): resolve Alice's `DelegationCert`
/// from Bob's local pin cache and `GetManifestV3` (checking `revoked_before_seq` and
/// `superseded_at` while honoring `known_cert_seq` to skip 50 KB cert downloads when cached),
/// then execute all 6 §5.2 checks without mutating [`ClientState`](crate::ClientState).
pub async fn fetch_and_verify_sender_cert_v3(
    handshake: &impl LocalHandshakeV3,
    provisional: ProvisionalInboundInitial,
    existing_pin: Option<&PeerCertPin>,
    clock: &ServerClock,
) -> Result<VerifiedInboundInitial> {
    let sender_account_id = provisional.sender_account_id();
    let cert_seq_a = provisional.cert_seq_a();
    if let Some(pin) = existing_pin {
        if pin.account_id() != sender_account_id {
            return Err(ErrorKind::UnexpectedPeer.into());
        }
        if cert_seq_a < pin.revoked_before_seq {
            return Err(Error::revoked_initial(pin.revoked_before_seq));
        }
    }

    let cached_seq = existing_pin.map_or(0, PeerCertPin::known_cert_seq);
    let cache_matches_seq = cached_seq != 0 && cached_seq == cert_seq_a;

    // When our cache already holds `cert_seq_a`, pass `requested_cert_seq = 0` so the relay
    // omits the 50 KB cert in the common non-rotated case while still reporting `cert_seq` and
    // `revoked_before_seq`.
    let resp = handshake
        .get_manifest_v3(GetManifestV3Request {
            account_id: Bytes::copy_from_slice(sender_account_id.as_bytes()),
            known_cert_seq: cached_seq,
            requested_cert_seq: if cache_matches_seq { 0 } else { cert_seq_a },
        })
        .await?;

    if resp.cert_seq == 0
        || resp.cert_seq > MAX_SAFE_INTEGER
        || resp.revoked_before_seq > resp.cert_seq
    {
        return Err(ErrorKind::InvalidResponse.into());
    }
    if existing_pin.is_some_and(|pin| resp.cert_seq < pin.highest_cert_seq) {
        return Err(ErrorKind::CertEquivocation.into());
    }
    if cert_seq_a < resp.revoked_before_seq {
        return Err(Error::revoked_initial(resp.revoked_before_seq));
    }
    if resp.cert_seq < cert_seq_a {
        return Err(ErrorKind::InvalidInitialMessage.into());
    }

    // Validate clock health without imposing live-expiry on an older enqueued cert (checked at
    // `enqueued_at` inside `verify_sender_cert_core`).
    let _ = clock.trusted_clock_pair()?;

    // Run ONLY cheap structural & pin checks on any returned `active_cert` here; defer expensive
    // `SLH-DSA-SHA2-256f` verification until AFTER `cert_a`'s cheap Checks 1, 2, 4, and 5 pass.
    let active_cert_opt = resp
        .active_cert()
        .map_err(|e| Error::new(ErrorKind::InvalidResponse, e))?;
    if let Some(ref active_cert) = active_cert_opt {
        if active_cert.cert_seq() != resp.cert_seq {
            return Err(ErrorKind::InvalidResponse.into());
        }
        let expected_root = existing_pin.map(|p| p.root_pk);
        active_cert
            .validate_cheap(Some(&sender_account_id), expected_root.as_ref())
            .map_err(map_peer_cert_error)?;
        if let Some(pq_pin) = existing_pin.and_then(PeerCertPin::as_pq_cert_pin) {
            pq_pin
                .check_live(active_cert)
                .map_err(map_peer_cert_error)?;
        }
    }

    // Resolve `(cert_a, unverified_newer_active_cert, effective_revoked, superseded_at,
    // cert_skipped_from_cache)`.
    let (
        cert_a,
        unverified_newer_active_cert,
        effective_revoked,
        superseded_at,
        cert_skipped_from_cache,
    ) = if resp.cert_seq == cert_seq_a {
        if let Some(active_cert) = active_cert_opt {
            if let Some((_, Some(_))) = resp
                .requested()
                .map_err(|e| Error::new(ErrorKind::InvalidResponse, e))?
            {
                return Err(ErrorKind::InvalidResponse.into());
            }
            (
                ResolvedCert::Owned(active_cert),
                None,
                resp.revoked_before_seq,
                None,
                false,
            )
        } else if resp.cert.is_none() && cache_matches_seq {
            if let Some((_, Some(_))) = resp
                .requested()
                .map_err(|e| Error::new(ErrorKind::InvalidResponse, e))?
            {
                return Err(ErrorKind::InvalidResponse.into());
            }
            let cached = existing_pin
                .and_then(|p| p.cached_cert.as_ref())
                .filter(|c| c.cert_seq() == cert_seq_a)
                .ok_or(ErrorKind::InvalidResponse)?;
            (
                ResolvedCert::Borrowed(cached),
                None,
                resp.revoked_before_seq,
                None,
                true,
            )
        } else if let Some((req_cert, sup_at)) = resp
            .requested()
            .map_err(|e| Error::new(ErrorKind::InvalidResponse, e))?
        {
            if sup_at.is_some() {
                return Err(ErrorKind::InvalidResponse.into());
            }
            (
                ResolvedCert::Owned(req_cert),
                None,
                resp.revoked_before_seq,
                None,
                false,
            )
        } else {
            return Err(ErrorKind::InvalidResponse.into());
        }
    } else {
        // `cert_seq_a < resp.cert_seq`: Alice rotated since sending this initial!
        let mut effective_revoked = resp.revoked_before_seq;
        let mut latest_active_cert = active_cert_opt;
        let requested = if let Some(found) = resp
            .requested()
            .map_err(|e| Error::new(ErrorKind::InvalidResponse, e))?
        {
            Some(found)
        } else if cache_matches_seq {
            // We passed `requested_cert_seq = 0` on the first call assuming no rotation;
            // now fetch the superseded record's `superseded_at` (skipping active cert with
            // `known_cert_seq = resp.cert_seq`).
            let follow_up = handshake
                .get_manifest_v3(GetManifestV3Request {
                    account_id: Bytes::copy_from_slice(sender_account_id.as_bytes()),
                    known_cert_seq: resp.cert_seq,
                    requested_cert_seq: cert_seq_a,
                })
                .await?;
            if follow_up.cert_seq == 0
                || follow_up.cert_seq > MAX_SAFE_INTEGER
                || follow_up.revoked_before_seq > follow_up.cert_seq
            {
                return Err(ErrorKind::InvalidResponse.into());
            }
            if existing_pin.is_some_and(|p| follow_up.cert_seq < p.highest_cert_seq) {
                return Err(ErrorKind::CertEquivocation.into());
            }
            if follow_up.cert_seq < resp.cert_seq {
                return Err(ErrorKind::InvalidResponse.into());
            }
            effective_revoked = effective_revoked.max(follow_up.revoked_before_seq);
            if cert_seq_a < effective_revoked {
                return Err(Error::revoked_initial(effective_revoked));
            }
            if let Some(follow_active) = follow_up
                .active_cert()
                .map_err(|e| Error::new(ErrorKind::InvalidResponse, e))?
            {
                if follow_active.cert_seq() != follow_up.cert_seq {
                    return Err(ErrorKind::InvalidResponse.into());
                }
                let expected_root = existing_pin.map(|p| p.root_pk);
                follow_active
                    .validate_cheap(Some(&sender_account_id), expected_root.as_ref())
                    .map_err(map_peer_cert_error)?;
                if let Some(pq_pin) = existing_pin.and_then(PeerCertPin::as_pq_cert_pin) {
                    pq_pin
                        .check_live(&follow_active)
                        .map_err(map_peer_cert_error)?;
                }
                if let Some(ref prev_active) = latest_active_cert {
                    if follow_active.root_pk() != prev_active.root_pk() {
                        return Err(ErrorKind::CertEquivocation.into());
                    }
                    if follow_active.cert_seq() == prev_active.cert_seq()
                        && !bool::from(
                            follow_active
                                .cert_body_digest()
                                .as_slice()
                                .ct_eq(prev_active.cert_body_digest().as_slice()),
                        )
                    {
                        return Err(ErrorKind::CertEquivocation.into());
                    }
                }
                if follow_up.cert_seq > resp.cert_seq || latest_active_cert.is_none() {
                    latest_active_cert = Some(follow_active);
                }
            } else if follow_up.cert_seq > resp.cert_seq {
                return Err(ErrorKind::InvalidResponse.into());
            }
            follow_up
                .requested()
                .map_err(|e| Error::new(ErrorKind::InvalidResponse, e))?
        } else {
            None
        };

        let Some((req_cert, sup_at)) = requested else {
            return Err(ErrorKind::CertSuperseded.into());
        };
        let Some(sup_ts) = sup_at else {
            return Err(ErrorKind::CertSuperseded.into());
        };
        (
            ResolvedCert::Owned(req_cert),
            latest_active_cert,
            effective_revoked,
            Some(sup_ts),
            false,
        )
    };

    verify_sender_cert_core(
        provisional,
        cert_a,
        existing_pin,
        unverified_newer_active_cert,
        effective_revoked,
        superseded_at,
        cert_skipped_from_cache,
    )
}

impl<H> Client<H> {
    /// Step 1 of Bob's unified provisional receive path (works identically for standalone inbox
    /// `InitialBodyV3` AND mailbox-carried `EnvelopeV3.initial_message`):
    ///
    /// - Validates cheap bounds and checks `SHA-512` `carried_digest` deduplication.
    /// - Runs `LocalPrekeys::accept_provisional` (OPK UNCONSUMED, SPK-only replay checked but NOT
    ///   recorded yet!), initializes `Party::init_responder`, decrypts `first_message`, decodes
    ///   `InitialInnerPayload`, and verifies `manifest_digest` belongs to a locally published
    ///   manifest.
    /// - Performs **ZERO** mutations to `self`.
    pub fn begin_accept_initial_v3(
        &self,
        audience: &str,
        delivery: &ListedInitialV3,
    ) -> Result<ProvisionalInitialOutcome> {
        let body = delivery.checked_body()?;
        let digest = body.carried_digest();
        self.begin_accept_initial_v3_validated(audience, delivery, body, digest)
    }

    pub(super) fn begin_accept_initial_v3_validated(
        &self,
        audience: &str,
        delivery: &ListedInitialV3,
        wire_initial: &InitialBodyV3,
        initial_digest: [u8; 64],
    ) -> Result<ProvisionalInitialOutcome> {
        let norm_audience = crate::owner::audience(audience)?;
        if self.state.is_initial_processed(&initial_digest) {
            return Ok(ProvisionalInitialOutcome::Duplicate { initial_digest });
        }

        let x3dh_initial = x3dh::InitialMessage::try_from(wire_initial)
            .map_err(|e| Error::new(ErrorKind::InvalidInitialMessage, e))?;
        let first_message = wire_initial
            .first_message
            .as_ref()
            .ok_or(ErrorKind::InvalidInitialMessage)?;

        let provisional = self.state.prekeys.accept_provisional(
            &self.root_pk,
            norm_audience.as_str(),
            &x3dh_initial,
        )?;

        let mut party = Party::init_responder(
            (*provisional.agreement().rk_0).into(),
            (*provisional.agreement().ck_a1).into(),
            (*provisional.agreement().hk_a1).into(),
            (*provisional.agreement().nhk_b1).into(),
            provisional.peer_ek_a1().as_slice(),
            provisional.agreement().associated_data,
        )
        .map_err(|e| Error::new(ErrorKind::InvalidInitialMessage, e))?;

        let inner_bytes = Zeroizing::new(
            party
                .decrypt(first_message)
                .map_err(|e| Error::new(ErrorKind::InvalidInitialMessage, e))?,
        );
        let inner = InitialInnerPayload::decode(&inner_bytes)
            .map_err(|e| Error::new(ErrorKind::InvalidInitialMessage, e))?;

        if !self
            .state
            .manifest_bindings
            .iter()
            .any(|b| b.digest == x3dh_initial.manifest_digest && b.spk_id == x3dh_initial.spk_id)
        {
            return Err(ErrorKind::DowngradeDetected.into());
        }

        let incoming_session_seq =
            checked_initial_hello(&inner.user_payload)?.map_or(0, |h| h.session_seq);

        Ok(ProvisionalInitialOutcome::Provisional(Box::new(
            ProvisionalInboundInitial {
                provisional,
                party,
                inner,
                enqueued_at: delivery.enqueued_at,
                inbox_id: delivery.id,
                initial_digest,
                audience: norm_audience.into_string(),
                incoming_session_seq,
            },
        )))
    }

    /// Step 3 of Bob's unified provisional receive path: commit strictly AFTER all 6 §5.2 checks
    /// passed in [`fetch_and_verify_sender_cert_v3`] or [`verify_sender_cert_offline`]:
    ///
    /// - Re-checks against the live pin; if the live pin advanced gracefully while Step 2 ran
    ///   outside locks (leaving `verified` without `superseded_at` while not revoked), returns
    ///   transient [`ErrorKind::StaleVersion`] WITHOUT consuming any OPK so the caller can repeat
    ///   Step 2 against the latest pin. Genuine compromise revocation remains terminal
    ///   [`ErrorKind::CertRevoked`].
    /// - Consumes OPK (if used) or inserts `SHA-512(ct_spk)` into SPK-only replay cache.
    /// - Records `initial_digest` in `processed_initial_digests` for carried/inbox deduplication.
    /// - Persists the sender's monotonically updated [`PeerCertPin`].
    /// - Builds and returns the responder [`Session`] with directional `WT_A_to_B` inbound grant
    ///   hash and `WT_B_to_A` outgoing write token.
    pub fn commit_accept_initial_v3<M>(
        &mut self,
        verified: VerifiedInboundInitial,
        mailbox: M,
    ) -> Result<AcceptedInitial<M>> {
        let sender_account_id = verified.cert.account_id();
        // Defense-in-depth re-check against live pin state (in case a concurrent task updated it
        // while Step 2 ran outside engine locks).
        if let Some(live_pin) = self.state.peer_pins.get(&sender_account_id) {
            if live_pin.root_pk != verified.cert.root_pk() {
                return Err(ErrorKind::UnexpectedPeer.into());
            }
            let effective_revoked = live_pin.revoked_before_seq.max(verified.revoked_before_seq);
            if verified.cert.cert_seq() < effective_revoked {
                return Err(Error::revoked_initial(effective_revoked));
            }
            // If the live pin gracefully rotated ahead of `verified.cert` while Step 2 ran
            // outside locks, `verified` was verified while still active (`superseded_at == None`).
            // Return transient `StaleVersion` without consuming any OPK so verification repeats
            // against the latest pin (which fetches `superseded_at`).
            if verified.superseded_at.is_none()
                && live_pin.highest_cert_seq > verified.cert.cert_seq()
            {
                return Err(ErrorKind::StaleVersion.into());
            }
            if let Some(pq_pin) = live_pin.as_pq_cert_pin() {
                pq_pin
                    .check_for_initial(
                        &verified.cert,
                        verified.enqueued_at,
                        effective_revoked,
                        verified.superseded_at,
                        MAX_CLOCK_SKEW,
                    )
                    .map_err(map_peer_cert_error)?;
            }
        }

        if self.state.is_initial_processed(&verified.initial_digest) {
            return Err(ErrorKind::DuplicateMessage.into());
        }

        // Refuse to exhaust a local OPK batch still referenced by an unrecovered pending owner
        // mutation (`Refill`, `PublishSpk`/`Rotate` `Install`, or `Resign`): returning transient
        // `StaleVersion` lets owner reconciliation commit/clear the journal first so `ClientState`
        // never becomes unrestorable (`Round 8c #1`).
        if let Some((gen_num, batch_id)) = self
            .state
            .prekeys
            .would_exhaust_opk_batch(&verified.accepted)
            && self
                .state
                .pending_mutation
                .as_ref()
                .is_some_and(|p| p.references_opk_batch(gen_num, batch_id))
        {
            return Err(ErrorKind::StaleVersion.into());
        }

        // Validate pin merge & map capacity ONCE before consuming the OPK so a pin conflict or
        // cap refusal never drops prekey state, then install directly after confirmation.
        let (pin_id, merged_pin) = self.state.prepare_peer_pin_upsert(verified.updated_pin)?;

        // Commit OPK consumption / SPK-only replay entry strictly AFTER all checks pass!
        let (agreement, first_message) =
            self.state.prekeys.confirm(verified.accepted)?.into_parts();
        self.state
            .record_processed_initial_digest(verified.initial_digest);
        self.state.install_validated_peer_pin(pin_id, merged_pin);

        // Directional write tokens (Bob is responder):
        // - Bob sends with WT_B_to_A (`wt_b_to_a`)
        // - Alice sends with WT_A_to_B (`wt_a_to_b`), so Bob registers `hash(wt_a_to_b)`
        let send_write_token = WriteToken(*agreement.wt_b_to_a);
        let inbound_token_hash = hash_write_token(&agreement.wt_a_to_b);
        let handshake_id = agreement.handshake_id;
        let sender_root_pk = verified.cert.root_pk();

        let mut session = Session::new(
            mailbox,
            Active {
                party: verified.party,
                id: handshake_id,
                known_by_peer: true,
                role: crate::Role::Responder,
                initial_message: Bytes::new(),
                send_write_token,
                inbound_token_hash,
                peer_session_seq: verified.incoming_session_seq,
            },
            self.root_pk,
            sender_root_pk,
        );
        session.state.peer_session_seq = verified.incoming_session_seq;

        Ok(AcceptedInitial {
            session,
            first_message,
            sender_root_pk,
            sender_account_id,
            cert_seq: verified.cert.cert_seq(),
            handshake_id,
            inbound_token_hash,
            initial_digest: verified.initial_digest,
            cert_skipped_from_cache: verified.cert_skipped_from_cache,
        })
    }
}

impl<H: LocalHandshakeV3> Client<H> {
    /// Unified provisional receive for a single `InitialBodyV3` (standalone inbox OR carried
    /// inside a mailbox envelope): runs Step 1 -> Step 2 (`GetManifestV3` + all 6 §5.2 checks) ->
    /// Step 3 (atomic commit).
    pub async fn accept_initial_v3<M>(
        &mut self,
        audience: &str,
        delivery: &ListedInitialV3,
        mailbox: M,
    ) -> Result<AcceptInitialOutcome<M>> {
        let body = delivery.checked_body()?;
        let digest = body.carried_digest();
        self.accept_initial_v3_validated(audience, delivery, body, digest, mailbox)
            .await
    }

    pub(super) async fn accept_initial_v3_validated<M>(
        &mut self,
        audience: &str,
        delivery: &ListedInitialV3,
        body: &InitialBodyV3,
        digest: [u8; 64],
        mailbox: M,
    ) -> Result<AcceptInitialOutcome<M>> {
        let provisional =
            match self.begin_accept_initial_v3_validated(audience, delivery, body, digest)? {
                ProvisionalInitialOutcome::Duplicate { initial_digest } => {
                    return Ok(AcceptInitialOutcome::Duplicate { initial_digest });
                }
                ProvisionalInitialOutcome::Provisional(p) => *p,
            };
        let verified = {
            let existing_pin = self.state.peer_pins.get(&provisional.sender_account_id());
            fetch_and_verify_sender_cert_v3(&self.handshake, provisional, existing_pin, &self.clock)
                .await?
        };
        let accepted = self.commit_accept_initial_v3(verified, mailbox)?;
        Ok(AcceptInitialOutcome::Accepted(Box::new(accepted)))
    }

    /// Unified provisional receive for an optional carried `InitialBodyV3` attached to a
    /// fetched [`EnvelopeV3`], deduplicating by `SHA-512` (`carried_digest`).
    ///
    /// Returns `Ok(None)` when `envelope.initial_message` is `None`.
    pub async fn accept_carried_initial_v3<M>(
        &mut self,
        audience: &str,
        envelope: &EnvelopeV3,
        mailbox: M,
    ) -> Result<Option<AcceptInitialOutcome<M>>> {
        let Some(carried) = &envelope.initial_message else {
            return Ok(None);
        };
        Ok(Some(
            self.accept_initial_v3(
                audience,
                &carried.clone().delivered(0, envelope.enqueued_at),
                mailbox,
            )
            .await?,
        ))
    }
}

#[cfg(test)]
mod sender_cert_tests {
    use super::*;
    use crate::test_env::{AUDIENCE, TestEnv, alice_root, bob_root};

    #[tokio::test]
    async fn unauthenticated_initial_fields_cannot_report_pin_rollback_or_cert_expiry() {
        let env = TestEnv::new();
        let mut alice = env.published_client(alice_root(), 0).await;
        let mut bob = env.published_client(bob_root(), 1).await;
        alice
            .initiate_v3(AUDIENCE, &bob.root_pk(), b"hello", env.mailbox.clone())
            .await
            .unwrap();
        let listed = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
        let pin = PeerCertPin::from_verified_cert(alice.active_cert().clone(), 0).unwrap();
        bob.upsert_peer_pin(pin.clone()).unwrap();
        let unsigned = || {
            let ProvisionalInitialOutcome::Provisional(mut p) = bob
                .begin_accept_initial_v3(AUDIENCE, &listed.messages[0])
                .unwrap()
            else {
                panic!("expected a provisional initial");
            };
            p.inner.sig_a =
                pq_identity::OpSignature::from_slice(&[0; pq_identity::OP_SIGNATURE_LENGTH])
                    .unwrap();
            *p
        };
        let mut higher = unsigned();
        higher.inner.cert_seq_a += 1;
        let err = fetch_and_verify_sender_cert_v3(&env.handshake, higher, Some(&pin), bob.clock())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInitialMessage);

        let mut expired = unsigned();
        expired.enqueued_at = alice.active_cert().expires_at() + MAX_CLOCK_SKEW + 1;
        let err = fetch_and_verify_sender_cert_v3(&env.handshake, expired, Some(&pin), bob.clock())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInitialMessage);

        let newer = alice
            .prepare_cert_rotation(None)
            .unwrap()
            .sign_with_root(alice_root())
            .unwrap();
        let advanced = PeerCertPin::from_verified_cert(newer.cert().clone(), 0).unwrap();
        let err = fetch_and_verify_sender_cert_v3(
            &env.handshake,
            unsigned(),
            Some(&advanced),
            bob.clock(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CertEquivocation);

        let revoked = PeerCertPin::from_verified_cert(newer.cert().clone(), 2).unwrap();
        let err = fetch_and_verify_sender_cert_v3(
            &env.handshake,
            unsigned(),
            Some(&revoked),
            bob.clock(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CertRevoked);
        assert_eq!(err.initial_revocation_floor(), Some(2));
        assert_eq!(bob.current_opk_count(), 1);
    }
}
