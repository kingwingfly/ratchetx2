//! Server info probing, peer active delegation certificate verification, and non-consuming
//! `GetManifestV3` reads.

use bytes::Bytes;
use pq_identity::{DelegationCert, RootPublicKey};
use protocol::{
    MAX_CLOCK_SKEW, MAX_SAFE_INTEGER, PROTOCOL_VERSION,
    handshake_v3::{
        CapabilityManifestV3, GetManifestV3Request, GetServerInfoV3Request,
        GetServerInfoV3Response, LocalHandshakeV3,
    },
};

use crate::{
    Client, PeerCertPin, ServerClock,
    error::{Error, ErrorKind, Result},
};

/// Lock-free `GetServerInfoV3` probe verifying `server_id == normalize(expected_audience)` and
/// `protocol_version == 3`.
pub async fn check_server_info_v3_with(
    handshake: &impl LocalHandshakeV3,
    expected_audience: &str,
) -> Result<GetServerInfoV3Response> {
    let norm = crate::owner::audience(expected_audience)?;
    let info = handshake
        .get_server_info_v3(GetServerInfoV3Request {})
        .await?;
    if info.server_id != norm.as_str() || info.protocol_version != PROTOCOL_VERSION {
        return Err(ErrorKind::DowngradeDetected.into());
    }
    Ok(info)
}

/// Verified non-consuming peer manifest and updated [`PeerCertPin`] returned by
/// [`get_peer_manifest_v3_with`] / [`Client::get_peer_manifest_v3`].
#[derive(Debug, Clone)]
pub struct VerifiedPeerManifest {
    /// Verified peer [`CapabilityManifestV3`].
    pub manifest: CapabilityManifestV3,
    /// Updated per-peer certificate & manifest pin to persist.
    pub updated_pin: PeerCertPin,
    /// Relay's compromise-revocation floor for the peer.
    pub revoked_before_seq: u64,
    /// Whether the relay omitted the 50 KB `DelegationCert` because `known_cert_seq` matched.
    pub cert_skipped_from_cache: bool,
}

/// Map peer-certificate freshness errors to [`ErrorKind::PeerCertExpired`] so an expired peer
/// certificate never signals local renewal via [`Error::needs_cert_renewal`].
pub(super) fn map_peer_cert_error(err: pq_identity::Error) -> Error {
    match err {
        pq_identity::Error::CertExpired | pq_identity::Error::CertNotYetValid => {
            Error::new(ErrorKind::PeerCertExpired, err)
        }
        other => other.into(),
    }
}

/// Helper: check live peer certificate freshness against bounded `(local_now, server_now)`.
///
/// Validates full live freshness against `server_now` AND refuses expiration against `local_now`
/// so a compromised relay cannot make an expired certificate look fresh while avoiding false
/// `CertNotYetValid` rejections on freshly issued certs when `local_now` lags slightly behind
/// `server_now` within `DEFAULT_MAX_TRUSTED_DRIFT_MS`.
pub(super) fn check_cert_live_bounded(
    cert: &DelegationCert,
    local_now: u64,
    server_now: u64,
) -> Result<()> {
    cert.check_freshness_live(server_now, MAX_CLOCK_SKEW)
        .map_err(map_peer_cert_error)?;
    if u128::from(local_now) >= u128::from(cert.expires_at()) + u128::from(MAX_CLOCK_SKEW) {
        return Err(ErrorKind::PeerCertExpired.into());
    }
    Ok(())
}

/// Helper: check manifest freshness against bounded `(local_now, server_now)`.
pub(super) fn check_manifest_live_bounded(
    manifest: &CapabilityManifestV3,
    local_now: u64,
    server_now: u64,
) -> Result<()> {
    manifest
        .check_window(server_now)
        .map_err(|e| Error::new(ErrorKind::PeerManifestExpired, e))?;
    if manifest.expires_at <= local_now {
        return Err(ErrorKind::PeerManifestExpired.into());
    }
    Ok(())
}

/// Build an updated [`PeerCertPin`] from an optional borrowed pin and a verified live certificate
/// without cloning a ~50 KiB cached certificate unless `existing_pin`'s cached cert is reused.
fn build_updated_pin_for_live_cert(
    peer_root_pk: &RootPublicKey,
    existing_pin: Option<&PeerCertPin>,
    cert: DelegationCert,
    effective_revoked: u64,
) -> PeerCertPin {
    let cert_seq = cert.cert_seq();
    let cert_body_digest = cert.cert_body_digest();
    match existing_pin {
        Some(pin) => PeerCertPin {
            root_pk: pin.root_pk,
            highest_cert_seq: pin.highest_cert_seq.max(cert_seq),
            cert_body_digest: if cert_seq > pin.highest_cert_seq {
                Some(cert_body_digest)
            } else {
                pin.cert_body_digest
            },
            cached_cert: if cert_seq > pin.highest_cert_seq || pin.cached_cert.is_none() {
                Some(cert)
            } else {
                pin.cached_cert.clone()
            },
            highest_manifest_seq: pin.highest_manifest_seq,
            manifest_digest: pin.manifest_digest,
            revoked_before_seq: pin.revoked_before_seq.max(effective_revoked),
        },
        None => PeerCertPin {
            root_pk: *peer_root_pk,
            highest_cert_seq: cert_seq,
            cert_body_digest: Some(cert_body_digest),
            cached_cert: Some(cert),
            highest_manifest_seq: 0,
            manifest_digest: None,
            revoked_before_seq: effective_revoked,
        },
    }
}

/// Resolve and verify an active peer `DelegationCert` returned (or omitted via `known_cert_seq`)
/// by `GetManifestV3` or `ClaimBundleV3`.
pub(super) fn resolve_and_verify_peer_active_cert(
    peer_root_pk: &RootPublicKey,
    response_cert_seq: u64,
    revoked_before_seq: u64,
    wire_cert: Option<DelegationCert>,
    existing_pin: Option<&PeerCertPin>,
    local_now: u64,
    server_now: u64,
) -> Result<(PeerCertPin, pq_identity::manifest::VerifiedLiveCert, u64)> {
    let peer_account_id = peer_root_pk.account_id();
    if response_cert_seq == 0 || response_cert_seq > MAX_SAFE_INTEGER {
        return Err(ErrorKind::InvalidResponse.into());
    }
    if revoked_before_seq > MAX_SAFE_INTEGER {
        return Err(ErrorKind::InvalidResponse.into());
    }
    if let Some(pin) = existing_pin
        && pin.root_pk != *peer_root_pk
    {
        return Err(ErrorKind::UnexpectedPeer.into());
    }
    let effective_revoked = existing_pin
        .map_or(0, |p| p.revoked_before_seq)
        .max(revoked_before_seq);
    if response_cert_seq < effective_revoked {
        return Err(ErrorKind::CertRevoked.into());
    }

    let cert_ref: &DelegationCert = match &wire_cert {
        Some(cert) => {
            if cert.cert_seq() != response_cert_seq {
                return Err(ErrorKind::InvalidResponse.into());
            }
            cert
        }
        None => existing_pin
            .and_then(|p| p.cached_cert.as_ref())
            .filter(|c| c.cert_seq() == response_cert_seq)
            .ok_or(ErrorKind::InvalidResponse)?,
    };

    // 1. Cheap structural + root/account binding checks first.
    cert_ref
        .validate_cheap(Some(&peer_account_id), Some(peer_root_pk))
        .map_err(map_peer_cert_error)?;
    // 2. Anti-rollback / full-field anti-equivocation check BEFORE clock/signature work.
    if let Some(pq_pin) = existing_pin.and_then(PeerCertPin::as_pq_cert_pin) {
        pq_pin.check_live(cert_ref).map_err(map_peer_cert_error)?;
    }
    // 3. Live freshness against bounded local & server clock pair.
    check_cert_live_bounded(cert_ref, local_now, server_now)?;
    let live = pq_identity::manifest::VerifiedLiveCert::verify(
        cert_ref,
        peer_root_pk,
        &peer_account_id,
        None,
        server_now,
    )
    .map_err(map_peer_cert_error)?;
    let cert_expires_at = cert_ref.expires_at();

    let updated_pin = match wire_cert {
        Some(owned_cert) => build_updated_pin_for_live_cert(
            peer_root_pk,
            existing_pin,
            owned_cert,
            effective_revoked,
        ),
        None => {
            let mut pin = existing_pin.expect("cached_cert verified above").clone();
            pin.revoked_before_seq = pin.revoked_before_seq.max(effective_revoked);
            pin
        }
    };
    Ok((updated_pin, live, cert_expires_at))
}

/// Lock-free non-consuming read and verification of a peer's `CapabilityManifestV3` and active
/// `DelegationCert` via `GetManifestV3`, honoring `known_cert_seq` cache skip.
pub async fn get_peer_manifest_v3_with(
    handshake: &impl LocalHandshakeV3,
    audience: &str,
    peer_root_pk: &RootPublicKey,
    existing_pin: Option<&PeerCertPin>,
    clock: &ServerClock,
) -> Result<VerifiedPeerManifest> {
    let norm_audience = crate::owner::audience(audience)?;
    if let Some(pin) = existing_pin
        && pin.root_pk != *peer_root_pk
    {
        return Err(ErrorKind::UnexpectedPeer.into());
    }
    let peer_account_id = peer_root_pk.account_id();
    let known_cert_seq = existing_pin.map_or(0, PeerCertPin::known_cert_seq);
    let response = handshake
        .get_manifest_v3(GetManifestV3Request {
            account_id: Bytes::copy_from_slice(peer_account_id.as_bytes()),
            known_cert_seq,
            requested_cert_seq: 0,
        })
        .await?;
    let cert_skipped_from_cache = response.cert.is_none();
    let (local_now, server_now) = clock.trusted_clock_pair()?;
    let (mut updated_pin, live, _) = resolve_and_verify_peer_active_cert(
        peer_root_pk,
        response.cert_seq,
        response.revoked_before_seq,
        response.active_cert()?,
        existing_pin,
        local_now,
        server_now,
    )?;

    let manifest = response.manifest.ok_or(ErrorKind::InvalidResponse)?;
    manifest
        .verify(live.op_pk(), norm_audience.as_str(), &peer_account_id)
        .map_err(|e| Error::new(ErrorKind::DowngradeDetected, e))?;
    if manifest.cert_seq != live.cert_seq() {
        return Err(ErrorKind::DowngradeDetected.into());
    }
    let digest = manifest
        .digest()
        .map_err(|e| Error::new(ErrorKind::DowngradeDetected, e))?;
    updated_pin.check_and_pin_manifest(manifest.manifest_seq, digest)?;
    check_manifest_live_bounded(&manifest, local_now, server_now)?;

    Ok(VerifiedPeerManifest {
        manifest,
        updated_pin,
        revoked_before_seq: response.revoked_before_seq,
        cert_skipped_from_cache,
    })
}

impl<H: LocalHandshakeV3> Client<H> {
    /// Query `GetServerInfoV3` and verify `server_id` and `protocol_version == 3`.
    pub async fn check_server_info_v3(
        &self,
        expected_audience: &str,
    ) -> Result<GetServerInfoV3Response> {
        check_server_info_v3_with(&self.handshake, expected_audience).await
    }

    /// Non-consuming read and verification of a peer's `CapabilityManifestV3` and active
    /// `DelegationCert`, updating `self`'s per-peer pin cache.
    pub async fn get_peer_manifest_v3(
        &mut self,
        audience: &str,
        peer_root_pk: &RootPublicKey,
    ) -> Result<VerifiedPeerManifest> {
        let verified = {
            let existing = self.state.peer_pins.get(&peer_root_pk.account_id());
            get_peer_manifest_v3_with(
                &self.handshake,
                audience,
                peer_root_pk,
                existing,
                &self.clock,
            )
            .await?
        };
        self.state.upsert_peer_pin(verified.updated_pin.clone())?;
        Ok(verified)
    }
}
