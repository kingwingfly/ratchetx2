//! Per-peer root key pin, delegation-certificate anti-rollback/anti-equivocation pin,
//! manifest anti-rollback pin, and optional cached verified [`DelegationCert`].

use core::fmt;

use pq_identity::{AccountId, CERT_BODY_DIGEST_LENGTH, DelegationCert, RootPublicKey};
use protocol::MAX_SAFE_INTEGER;
use subtle::ConstantTimeEq;
use x3dh::MANIFEST_DIGEST_LENGTH;

#[cfg(feature = "prost")]
use crate::proto;
#[cfg(feature = "serde")]
use crate::serde_helpers;
use crate::{Error, ErrorKind, Result};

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
        self.merge_validated_parts(
            other.root_pk,
            other.highest_cert_seq,
            other.cert_body_digest,
            other.highest_manifest_seq,
            other.manifest_digest,
            other.revoked_before_seq,
            || other.cached_cert.clone(),
        )
    }

    /// Consuming counterpart to [`Self::merge_from`] that validates `other` once and moves its
    /// cached ~50 KiB [`DelegationCert`] without cloning.
    pub(crate) fn merge_from_owned(&mut self, other: PeerCertPin) -> Result<()> {
        other.validate()?;
        let PeerCertPin {
            root_pk,
            highest_cert_seq,
            cert_body_digest,
            cached_cert,
            highest_manifest_seq,
            manifest_digest,
            revoked_before_seq,
        } = other;
        let mut cached_cert = Some(cached_cert);
        self.merge_validated_parts(
            root_pk,
            highest_cert_seq,
            cert_body_digest,
            highest_manifest_seq,
            manifest_digest,
            revoked_before_seq,
            || cached_cert.take().unwrap_or(None),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn merge_validated_parts(
        &mut self,
        root_pk: RootPublicKey,
        highest_cert_seq: u64,
        cert_body_digest: Option<[u8; CERT_BODY_DIGEST_LENGTH]>,
        highest_manifest_seq: u64,
        manifest_digest: Option<[u8; MANIFEST_DIGEST_LENGTH]>,
        revoked_before_seq: u64,
        take_cached_cert: impl FnOnce() -> Option<DelegationCert>,
    ) -> Result<()> {
        if self.root_pk != root_pk {
            return Err(ErrorKind::UnexpectedPeer.into());
        }
        if self.highest_cert_seq > 0
            && highest_cert_seq == self.highest_cert_seq
            && let (Some(a), Some(b)) = (self.cert_body_digest, cert_body_digest)
            && !bool::from(a.as_slice().ct_eq(b.as_slice()))
        {
            return Err(ErrorKind::CertEquivocation.into());
        }
        if self.highest_manifest_seq > 0
            && highest_manifest_seq == self.highest_manifest_seq
            && let (Some(a), Some(b)) = (self.manifest_digest, manifest_digest)
            && !bool::from(a.as_slice().ct_eq(b.as_slice()))
        {
            return Err(ErrorKind::DowngradeDetected.into());
        }

        self.revoked_before_seq = self.revoked_before_seq.max(revoked_before_seq);
        if highest_cert_seq > self.highest_cert_seq {
            self.highest_cert_seq = highest_cert_seq;
            self.cert_body_digest = cert_body_digest;
            self.cached_cert = take_cached_cert();
        } else if highest_cert_seq == self.highest_cert_seq && self.cached_cert.is_none() {
            self.cached_cert = take_cached_cert();
        }
        if highest_manifest_seq > self.highest_manifest_seq {
            self.highest_manifest_seq = highest_manifest_seq;
            self.manifest_digest = manifest_digest;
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

#[cfg(feature = "prost")]
impl From<&DelegationCert> for proto::DelegationCert {
    fn from(cert: &DelegationCert) -> Self {
        Self {
            version: cert.version(),
            root_pk: cert.root_pk().as_bytes().to_vec(),
            op_pk: cert.op_pk_bytes().as_slice().to_vec(),
            ik_kem_pk: cert.ik_kem_pk_bytes().as_slice().to_vec(),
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
            &cert.ik_kem_pk,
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
