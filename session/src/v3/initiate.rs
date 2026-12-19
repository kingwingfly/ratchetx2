//! Outbound Pure-PQC v3 session initiation (`ClaimBundleV3` + `SendInitialV3`) and rekeying
//! (`start_again`).

use bytes::Bytes;
use party::Party;
use pq_identity::{AccountId, RootPublicKey};
use prost::Message as _;
use protocol::{
    MAX_CLOCK_SKEW, MAX_SAFE_INTEGER, NormalizedAudience,
    handshake_v3::{
        ClaimBundleV3Request, InitialBodyV3, LocalHandshakeV3, SendInitialV3Request,
        SendInitialV3Response,
    },
    mailbox_v3::{WRITE_TOKEN_HASH_LENGTH, hash_write_token},
};
use ratchetx2::KemSeed;
use x3dh::{HANDSHAKE_ID_LENGTH, MAX_USER_PAYLOAD_LEN, VerifiedBundle};
use zeroize::Zeroizing;

use crate::{
    Active, Client, CompletedChallengeV3, MAX_PEER_PINS, PeerCertPin, ServerClock, Session,
    WriteToken,
    error::{Error, ErrorKind, Result},
    extract_hello,
};

use super::peer::{check_manifest_live_bounded, resolve_and_verify_peer_active_cert};

/// Lock-free transmission of a prepared [`SendInitialV3Request`].
pub async fn send_initial_v3_with(
    handshake: &impl LocalHandshakeV3,
    request: &SendInitialV3Request,
) -> Result<SendInitialV3Response> {
    Ok(handshake.send_initial_v3(request.clone()).await?)
}

/// Single-use authorization to claim a bundle after the local certificate runway check.
#[derive(Debug)]
pub struct ClaimTicket {
    cert_expires_at: u64,
    owner: AccountId,
    audience: NormalizedAudience,
    peer: RootPublicKey,
    pin: Option<PeerCertPin>,
}

/// Verified peer prekey bundle returned by lock-free [`claim_peer_bundle_v3`], ready to complete
/// synchronously with [`Client::finish_prepare_initiate_v3`] or
/// [`Client::finish_prepare_start_again_v3`].
#[derive(Debug)]
pub struct ClaimedPeerBundle {
    owner: AccountId,
    /// Verified `x3dh` v3 prekey bundle (`root_pk`, `op_pk`, `generation`, `manifest_digest`,
    /// `SPK_B`, optional RFC 9162-verified `OPK_B`).
    bundle: VerifiedBundle,
    /// Updated per-peer [`PeerCertPin`] (with cached verified `DelegationCert` and manifest pin).
    updated_pin: PeerCertPin,
    /// Canonical normalized relay audience verified against the peer's manifest.
    audience: String,
    /// Expiry timestamp of the peer's verified manifest (rechecked in Phase 2).
    manifest_expires_at: u64,
    /// Expiry timestamp of the peer's verified delegation certificate (rechecked in Phase 2).
    cert_expires_at: u64,
    /// Whether the relay omitted the 50 KB `DelegationCert` because `known_cert_seq` matched.
    pub cert_skipped_from_cache: bool,
}

impl ClaimedPeerBundle {
    /// Verified bundle and its signed public generation.
    pub fn bundle(&self) -> &VerifiedBundle {
        &self.bundle
    }
    /// Verified peer pin produced by the claim.
    pub fn updated_pin(&self) -> &PeerCertPin {
        &self.updated_pin
    }
}

/// Result of [`Client::prepare_initiate_v3`] or [`Client::finish_prepare_initiate_v3`]:
/// persist `session.state()` and `client.state()`, register `inbound_token_hash` (`WT_B_to_A`)
/// on our relay, and then transmit `request` via [`Client::send_prepared_initiate_v3`].
#[derive(Debug)]
pub struct PreparedInitiateV3<M> {
    /// Newly established pure-PQC v3 session (Turn-1 message #0 already consumed by the initial
    /// message; next `Session::encrypt` emits Turn-1 message #1).
    pub session: Session<M>,
    /// `SendInitialV3Request` carrying `InitialBodyV3` (~10–18 KB, NO inline `cert_A`).
    pub request: SendInitialV3Request,
    /// Deterministic 32-byte `handshake_id` for retries, tombstones, and tie-breaking.
    pub handshake_id: [u8; HANDSHAKE_ID_LENGTH],
    /// `SHA-512("mailbox.v3/write-token\0" || WT_B_to_A)` to register on our mailbox relay so the
    /// peer can reply.
    pub inbound_token_hash: [u8; WRITE_TOKEN_HASH_LENGTH],
}

/// Validate an outbound initial message's `user_payload` length and optional `Hello` sequence
/// bounds strictly BEFORE claiming a peer's prekey bundle on the relay.
fn validate_outbound_initial_payload(
    user_payload: &[u8],
) -> Result<Option<protocol::content::Hello>> {
    if user_payload.len() > MAX_USER_PAYLOAD_LEN {
        return Err(ErrorKind::LimitExceeded.into());
    }
    let hello = extract_hello(user_payload);
    if hello
        .as_ref()
        .is_some_and(|h| h.session_seq > MAX_SAFE_INTEGER)
    {
        return Err(ErrorKind::InvalidArgument.into());
    }
    Ok(hello)
}

/// Lock-free Phase 1 of Alice's Pure-PQC v3 session initiation (§5.2):
///
/// 1. Calls `ClaimBundleV3(account_id_B, known_cert_seq_B)`.
/// 2. Verifies `cert_B` against pinned `root_pk_B` (freshness, anti-rollback/anti-equivocation,
///    `!revoked`, `SLH-DSA-SHA2-256f` unless served from verified cache).
/// 3. Verifies `CapabilityManifestV3` (audience, `ML-DSA-87`, anti-rollback/equivocation,
///    freshness), `SPK_B`, and optional `OPK_B` RFC 9162 Merkle proof + batch signature.
///
/// Complete synchronously with [`Client::finish_prepare_initiate_v3`] or
/// [`Client::finish_prepare_start_again_v3`].
pub async fn claim_peer_bundle_v3(
    handshake: &impl LocalHandshakeV3,
    ticket: ClaimTicket,
    clock: &ServerClock,
) -> Result<ClaimedPeerBundle> {
    let ClaimTicket {
        cert_expires_at,
        owner,
        audience: norm_audience,
        peer,
        pin,
    } = ticket;
    let (local, relay) = clock.trusted_clock_pair()?;
    if cert_expires_at.saturating_sub(local.max(relay)) < crate::MIN_INITIAL_RUNWAY_MS {
        return Err(ErrorKind::CertRenewalRequired.into());
    }
    let peer_root_pk = &peer;
    let existing_pin = pin.as_ref();
    if let Some(pin) = existing_pin
        && pin.root_pk != *peer_root_pk
    {
        return Err(ErrorKind::UnexpectedPeer.into());
    }
    let peer_account_id = peer_root_pk.account_id();
    let known_cert_seq = existing_pin.map_or(0, PeerCertPin::known_cert_seq);
    let response = handshake
        .claim_bundle_v3(ClaimBundleV3Request {
            account_id: Bytes::copy_from_slice(peer_account_id.as_bytes()),
            known_cert_seq,
        })
        .await?;
    let cert_skipped_from_cache = response.cert.is_none();
    let (local_now, server_now) = clock.trusted_clock_pair()?;

    let (mut updated_pin, live, cert_b_expires_at) = resolve_and_verify_peer_active_cert(
        peer_root_pk,
        response.cert_seq,
        response.revoked_before_seq,
        response.active_cert()?,
        existing_pin,
        local_now,
        server_now,
    )?;

    let manifest = response
        .manifest
        .as_ref()
        .ok_or(ErrorKind::InvalidResponse)?;
    let manifest_digest = manifest
        .digest()
        .map_err(|e| Error::new(ErrorKind::DowngradeDetected, e))?;
    // Enforce manifest anti-rollback / anti-equivocation BEFORE window checks.
    updated_pin.check_and_pin_manifest(manifest.manifest_seq, manifest_digest)?;
    check_manifest_live_bounded(manifest, local_now, server_now)?;

    let bundle = response
        .verify_bundle(&live, norm_audience.as_str())
        .map_err(|e| match e.kind() {
            protocol::ErrorKind::StaleTimestamp => Error::new(ErrorKind::PeerManifestExpired, e),
            protocol::ErrorKind::InvalidSignature | protocol::ErrorKind::StaleCertSeq => {
                Error::new(ErrorKind::InvalidKeys, e)
            }
            _ => Error::from(e),
        })?;

    Ok(ClaimedPeerBundle {
        owner,
        bundle,
        updated_pin,
        audience: norm_audience.into_string(),
        manifest_expires_at: manifest.expires_at,
        cert_expires_at: cert_b_expires_at,
        cert_skipped_from_cache,
    })
}

impl<H> Client<H> {
    /// Check eligibility before dispatching a consumptive bundle claim.
    ///
    /// Note: when using the split `claim_ticket` -> `claim_peer_bundle_v3` ->
    /// `finish_prepare_initiate_v3` API concurrently for multiple unknown peers near
    /// [`MAX_PEER_PINS`], ticket issuance checks current pin capacity without reserving slots
    /// across outstanding tickets; serialize unknown-peer claims near capacity if strict
    /// single-slot reservation is required.
    pub fn claim_ticket(&self, audience: &str, peer: &RootPublicKey) -> Result<ClaimTicket> {
        let (local, relay) = self.clock.trusted_clock_pair()?;
        if !self.has_initial_runway_at(local) || !self.has_initial_runway_at(relay) {
            return Err(ErrorKind::CertRenewalRequired.into());
        }
        self.active_cert()
            .check_freshness_live(relay, MAX_CLOCK_SKEW)
            .map_err(|_| ErrorKind::CertRenewalRequired)?;
        let audience = crate::owner::audience(audience)?;
        let pin = self.peer_pin(&peer.account_id()).cloned();
        if pin.is_none() && self.state.peer_pins.len() >= MAX_PEER_PINS {
            return Err(ErrorKind::LimitExceeded.into());
        }
        Ok(ClaimTicket {
            cert_expires_at: self.active_cert().expires_at(),
            owner: self.account_id,
            audience,
            peer: *peer,
            pin,
        })
    }

    /// Synchronous Phase 2 of Alice's session initiation:
    ///
    /// - Refuses with [`ErrorKind::CertRenewalRequired`] if Alice's active `DelegationCert` has
    ///   fewer than 31 days of remaining runway.
    /// - Re-checks Bob's manifest and cert expiry against `(local_now, server_now)`.
    /// - Runs `x3dh` v3 (`TH_pre`, `HKDF-SHA512`, 128 B `AD`, `TH_full`, `sig_A`,
    ///   `InitialInnerPayload`), initializes `Party::init_initiator`, encrypts
    ///   `InitialInnerPayload` as Turn-1 message `#0`, builds `InitialBodyV3` (~10–18 KB, NO
    ///   inline `cert_A`), updates Bob's pin, and returns [`PreparedInitiateV3`].
    pub fn finish_prepare_initiate_v3<M>(
        &mut self,
        claimed: ClaimedPeerBundle,
        user_payload: &[u8],
        mailbox: M,
    ) -> Result<PreparedInitiateV3<M>> {
        let (local_now, server_now) = self.clock.trusted_clock_pair()?;

        // Refuse originating a new InitialBodyV3 if < 31 days runway left (§3.3 / §5.2).
        if !self.state.active_cert.has_initial_runway(server_now)
            || !self.state.active_cert.has_initial_runway(local_now)
        {
            return Err(ErrorKind::CertRenewalRequired.into());
        }
        self.state
            .active_cert
            .check_freshness_live(server_now, MAX_CLOCK_SKEW)
            .map_err(|_| Error::from(ErrorKind::CertRenewalRequired))?;

        // Re-check peer cert & manifest haven't expired while awaiting locks.
        if server_now >= claimed.manifest_expires_at || local_now >= claimed.manifest_expires_at {
            return Err(ErrorKind::PeerManifestExpired.into());
        }
        if u128::from(server_now)
            >= u128::from(claimed.cert_expires_at) + u128::from(MAX_CLOCK_SKEW)
            || u128::from(local_now)
                >= u128::from(claimed.cert_expires_at) + u128::from(MAX_CLOCK_SKEW)
        {
            return Err(ErrorKind::PeerCertExpired.into());
        }

        let outbound_hello = validate_outbound_initial_payload(user_payload)?;

        if claimed.owner != self.account_id {
            return Err(ErrorKind::UnexpectedPeer.into());
        }
        let observed = &claimed.updated_pin;
        if let Some(live) = self.peer_pin(&observed.account_id()) {
            if live.root_pk != observed.root_pk {
                return Err(ErrorKind::UnexpectedPeer.into());
            }
            if live.revoked_before_seq > observed.revoked_before_seq
                && observed.highest_cert_seq < live.revoked_before_seq
            {
                return Err(ErrorKind::CertRevoked.into());
            }
            if live.revoked_before_seq > observed.revoked_before_seq
                || live.highest_cert_seq > observed.highest_cert_seq
                || live.highest_manifest_seq > observed.highest_manifest_seq
            {
                return Err(ErrorKind::StaleVersion.into());
            }
            if live.highest_cert_seq == observed.highest_cert_seq
                && live.cert_body_digest != observed.cert_body_digest
            {
                return Err(ErrorKind::CertEquivocation.into());
            }
            if live.highest_manifest_seq == observed.highest_manifest_seq
                && live.manifest_digest != observed.manifest_digest
            {
                return Err(ErrorKind::DowngradeDetected.into());
            }
        } else if self.state.peer_pins.len() >= MAX_PEER_PINS {
            // Recheck pin capacity BEFORE running ML-KEM/ML-DSA handshake initiation and Party
            // encryption (e.g., if a concurrent split claim filled the final pin slot).
            return Err(ErrorKind::LimitExceeded.into());
        }

        let init = claimed.bundle.initiate(
            &self.state.active_cert,
            &claimed.bundle.raw().root_pk,
            &claimed.audience,
            user_payload,
        )?;

        let mut party = Party::init_initiator(
            (*init.agreement.rk_0).into(),
            (*init.agreement.ck_a1).into(),
            (*init.agreement.hk_a1).into(),
            (*init.agreement.nhk_b1).into(),
            KemSeed::from_bytes(*init.local_dk_a1_seed),
            init.agreement.associated_data,
        )?;

        let inner_bytes = Zeroizing::new(init.inner_payload.encode()?);
        let first_message = party.encrypt(&inner_bytes)?;

        let wire_initial = InitialBodyV3::new(&init.message, first_message);
        wire_initial.validate()?;
        let carried_bytes = wire_initial.encode_to_vec();

        // Persist Bob's updated cert/manifest pin monotonically.
        self.state.upsert_peer_pin(claimed.updated_pin)?;

        // Stage-1 directional write tokens:
        // - Bob delivers Flight 2 (`HandshakeChallenge`) using WT_B_to_A (`wt_b_to_a`), so Alice
        //   registers `hash(wt_b_to_a)` before transmitting Flight 1.
        // - Application messages cannot be encrypted until Flight 2 completes and replaces
        //   `send_write_token` / `inbound_token_hash` with the Stage-2 authenticated tokens.
        let send_write_token = WriteToken(*init.agreement.wt_a_to_b);
        let inbound_token_hash = hash_write_token(&init.agreement.wt_b_to_a);
        let handshake_id = init.agreement.handshake_id;
        let peer_root_pk = claimed.bundle.raw().root_pk;
        let peer_account_id = peer_root_pk.account_id();

        let mut session = Session::new(
            mailbox,
            Active {
                party,
                id: handshake_id,
                known_by_peer: false,
                role: crate::Role::Initiator,
                initial_message: protocol::zeroizing_bytes(carried_bytes),
                send_write_token,
                inbound_token_hash,
                peer_session_seq: 0,
                pending_outbound: Some(init.pending),
            },
            self.root_pk,
            peer_root_pk,
        );
        if let Some(hello) = outbound_hello
            && hello.session_seq > 0
        {
            session.state.next_session_seq =
                hello.session_seq.saturating_add(1).min(MAX_SAFE_INTEGER);
        }

        let request = SendInitialV3Request {
            recipient_account_id: Bytes::copy_from_slice(peer_account_id.as_bytes()),
            message: Some(wire_initial),
        };

        Ok(PreparedInitiateV3 {
            session,
            request,
            handshake_id,
            inbound_token_hash,
        })
    }

    /// Synchronous Phase 2 of rekeying (`start_again`): complete `claimed` and merge into
    /// `session` via [`Session::accept_replacement`], returning [`SendInitialV3Request`] to
    /// transmit AFTER persisting `session.state()` and registering the new `inbound_token_hash`.
    pub fn finish_prepare_start_again_v3<M: Clone>(
        &mut self,
        claimed: ClaimedPeerBundle,
        session: &mut Session<M>,
        user_payload: &[u8],
    ) -> Result<SendInitialV3Request> {
        if session.state.me_root_pk != self.root_pk
            || session.state.peer_root_pk != claimed.bundle.raw().root_pk
        {
            return Err(ErrorKind::UnexpectedPeer.into());
        }
        let mailbox = session.mailbox.clone();
        let prepared = self.finish_prepare_initiate_v3(claimed, user_payload, mailbox)?;
        session.accept_replacement(prepared.session)?;
        Ok(prepared.request)
    }

    /// Convenience Stage-3 initiator completion: look up Alice's `IkKemSecretKey` matching
    /// `session.pending_outbound_cert_seq()` (active or retained unexpired superseded cert),
    /// allocate the next monotonic grant version, and complete Bob's Flight-2 challenge on
    /// `session`.
    pub fn complete_handshake_challenge_v3<M>(
        &mut self,
        session: &mut Session<M>,
        envelope: &protocol::mailbox_v3::EnvelopeV3,
    ) -> Result<CompletedChallengeV3> {
        let cert_seq = session
            .pending_outbound_cert_seq()
            .ok_or(ErrorKind::InvalidMessage)?;
        let ik_kem_sk = self
            .ik_kem_key_for_cert_seq(cert_seq)
            .ok_or(ErrorKind::CertRevoked)?
            .clone();
        let next_grant_version = self.peek_grant_version()?;
        let completed =
            session.complete_handshake_challenge_v3(envelope, &ik_kem_sk, next_grant_version)?;
        self.commit_grant_version(next_grant_version);
        Ok(completed)
    }
}

impl<H: LocalHandshakeV3> Client<H> {
    /// Claim `peer_root_pk`'s bundle via [`claim_peer_bundle_v3`] and complete synchronously via
    /// [`Client::finish_prepare_initiate_v3`] WITHOUT sending `SendInitialV3` yet so callers can
    /// persist state and register `WT_B_to_A` first.
    ///
    /// Validates `user_payload` bounds and optional `Hello.session_seq` strictly BEFORE claiming
    /// a bundle from the relay so invalid outbound inputs never consume peer OPKs.
    pub async fn prepare_initiate_v3<M>(
        &mut self,
        audience: &str,
        peer_root_pk: &RootPublicKey,
        user_payload: &[u8],
        mailbox: M,
    ) -> Result<PreparedInitiateV3<M>> {
        validate_outbound_initial_payload(user_payload)?;
        let ticket = self.claim_ticket(audience, peer_root_pk)?;
        let claimed = claim_peer_bundle_v3(&self.handshake, ticket, &self.clock).await?;
        self.finish_prepare_initiate_v3(claimed, user_payload, mailbox)
    }

    /// Transmit a prepared [`SendInitialV3Request`].
    pub async fn send_prepared_initiate_v3(
        &self,
        request: &SendInitialV3Request,
    ) -> Result<SendInitialV3Response> {
        send_initial_v3_with(&self.handshake, request).await
    }

    /// Convenience wrapper: claim bundle, initiate session, and transmit `SendInitialV3`.
    ///
    /// **Crash/retry safety**: if `send_prepared_initiate_v3` fails with an ambiguous transport
    /// error, this wrapper drops the prepared session so blindly retrying `initiate_v3` would
    /// claim another bundle and start a second handshake. Durable applications should use the
    /// crash-safe workflow: [`Client::prepare_initiate_v3`] (or [`Client::claim_ticket`] +
    /// [`claim_peer_bundle_v3`] + [`Client::finish_prepare_initiate_v3`]), persist both
    /// [`Client::state`] and [`Session::state`], register `inbound_token_hash`, call
    /// [`Client::send_prepared_initiate_v3`], and retry after restart via
    /// [`Session::pending_initial_request`].
    #[deprecated(
        note = "transmits Flight 1 before reply-grant registration; use prepare_initiate_v3, register inbound_token_hash, then call send_prepared_initiate_v3"
    )]
    pub async fn initiate_v3<M>(
        &mut self,
        audience: &str,
        peer_root_pk: &RootPublicKey,
        user_payload: &[u8],
        mailbox: M,
    ) -> Result<Session<M>> {
        let prepared = self
            .prepare_initiate_v3(audience, peer_root_pk, user_payload, mailbox)
            .await?;
        self.send_prepared_initiate_v3(&prepared.request).await?;
        Ok(prepared.session)
    }

    /// Prepare starting a new session with `session`'s peer and merge via
    /// [`Session::accept_replacement`], returning [`SendInitialV3Request`] to transmit after
    /// persisting state and registering the new directional write token.
    ///
    /// Validates `user_payload` bounds and optional `Hello.session_seq` strictly BEFORE claiming
    /// a bundle from the relay so invalid outbound inputs never consume peer OPKs.
    pub async fn prepare_start_again_v3<M: Clone>(
        &mut self,
        audience: &str,
        session: &mut Session<M>,
        user_payload: &[u8],
    ) -> Result<SendInitialV3Request> {
        if session.state.me_root_pk != self.root_pk {
            return Err(ErrorKind::UnexpectedPeer.into());
        }
        validate_outbound_initial_payload(user_payload)?;
        let peer_root_pk = session.state.peer_root_pk;
        let ticket = self.claim_ticket(audience, &peer_root_pk)?;
        let claimed = claim_peer_bundle_v3(&self.handshake, ticket, &self.clock).await?;
        self.finish_prepare_start_again_v3(claimed, session, user_payload)
    }

    /// Convenience wrapper: start a new session with `session`'s peer and transmit `SendInitialV3`.
    ///
    /// **Crash/retry safety**: durable callers should prefer [`Client::prepare_start_again_v3`],
    /// persist [`Session::state`] and [`Client::state`], register the new write token, transmit
    /// via [`Client::send_prepared_initiate_v3`], and retry unconfirmed greetings using
    /// [`Session::pending_initial_request`].
    #[deprecated(
        note = "transmits Flight 1 before reply-grant registration; use prepare_start_again_v3, register inbound_token_hash, then call send_prepared_initiate_v3"
    )]
    pub async fn start_again_v3<M: Clone>(
        &mut self,
        audience: &str,
        session: &mut Session<M>,
        user_payload: &[u8],
    ) -> Result<SendInitialV3Response> {
        let request = self
            .prepare_start_again_v3(audience, session, user_payload)
            .await?;
        self.send_prepared_initiate_v3(&request).await
    }
}
