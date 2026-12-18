//! Canonical capability manifests and the identity proofs used to verify a prekey bundle.

use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::{
    AccountId, CertPin, DelegationCert, Error, MAX_CLOCK_SKEW_MS, MAX_SAFE_INTEGER,
    OP_SIGNATURE_LENGTH, OpPublicKey, PREKEY_ID_LENGTH, Result, RootPublicKey,
};

/// Operational signature context for v3 capability manifests.
pub const MANIFEST_CONTEXT: &[u8] = b"ratchetx2.manifest.v3";
/// Domain separator for the manifest commitment in the handshake transcript.
pub const MANIFEST_DIGEST_DOMAIN: &[u8] = b"ratchetx2.manifest-digest.v3\0";
/// Maximum encoded length of a relay audience.
pub const MAX_AUDIENCE_LENGTH: usize = 1024;

/// Canonical v3 manifest fields, independent of the transport encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestBody<'a> {
    /// Protocol version (3).
    pub version: u32,
    /// Canonical relay authority.
    pub audience: &'a str,
    /// Account that published this manifest.
    pub account_id: AccountId,
    /// Sequence of the signing certificate.
    pub cert_seq: u64,
    /// Publication sequence.
    pub manifest_seq: u64,
    /// Signed prekey generation.
    pub generation: u64,
    /// Start of the validity interval, in Unix milliseconds.
    pub issued_at: u64,
    /// Exclusive end of the validity interval, in Unix milliseconds.
    pub expires_at: u64,
    /// Signed prekey identifier committed to by the publisher.
    pub spk_id: [u8; PREKEY_ID_LENGTH],
}

impl ManifestBody<'_> {
    /// Validate the protocol version, audience length, safe integers and validity interval.
    pub fn validate(&self) -> Result<()> {
        if self.version != 3
            || self.audience.is_empty()
            || self.audience.len() > MAX_AUDIENCE_LENGTH
            || [
                self.cert_seq,
                self.manifest_seq,
                self.generation,
                self.issued_at,
                self.expires_at,
            ]
            .iter()
            .any(|v| !(1..=MAX_SAFE_INTEGER).contains(v))
            || self.issued_at >= self.expires_at
        {
            return Err(Error::InvalidManifest);
        }
        Ok(())
    }

    /// Encode the length-prefixed audience, fixed-width identifiers and big-endian numeric fields.
    pub fn signing_input(&self) -> Result<Zeroizing<Vec<u8>>> {
        if self.audience.is_empty() || self.audience.len() > MAX_AUDIENCE_LENGTH {
            return Err(Error::InvalidManifest);
        }
        let mut out = Zeroizing::new(Vec::with_capacity(144 + self.audience.len()));
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&(self.audience.len() as u32).to_be_bytes());
        out.extend_from_slice(self.audience.as_bytes());
        out.extend_from_slice(self.account_id.as_bytes());
        for value in [
            self.cert_seq,
            self.manifest_seq,
            self.generation,
            self.issued_at,
            self.expires_at,
        ] {
            out.extend_from_slice(&value.to_be_bytes());
        }
        out.extend_from_slice(&self.spk_id);
        Ok(out)
    }

    /// The exact 64-byte transcript commitment to the signed fields.
    pub fn digest(&self) -> Result<[u8; 64]> {
        if self.audience.is_empty() || self.audience.len() > MAX_AUDIENCE_LENGTH {
            return Err(Error::InvalidManifest);
        }
        let mut hasher = Sha512::new()
            .chain_update(MANIFEST_DIGEST_DOMAIN)
            .chain_update(self.version.to_be_bytes())
            .chain_update((self.audience.len() as u32).to_be_bytes())
            .chain_update(self.audience.as_bytes())
            .chain_update(self.account_id.as_bytes());
        for value in [
            self.cert_seq,
            self.manifest_seq,
            self.generation,
            self.issued_at,
            self.expires_at,
        ] {
            hasher.update(value.to_be_bytes());
        }
        hasher.update(self.spk_id);
        Ok(hasher.finalize().into())
    }

    /// Check the issuance skew allowance and strict expiry at relay time.
    pub fn check_window(&self, now: u64) -> Result<()> {
        if self.issued_at > now.saturating_add(MAX_CLOCK_SKEW_MS) || self.expires_at <= now {
            return Err(Error::ManifestExpired);
        }
        Ok(())
    }
}

/// A capability manifest received from the wire.
pub struct SignedManifest<'a> {
    /// Fields covered by the signature.
    pub body: ManifestBody<'a>,
    /// Encoded ML-DSA-87 signature.
    pub signature: &'a [u8],
}

impl<'a> SignedManifest<'a> {
    /// Check the structure, audience/account bindings and operational signature.
    pub fn verify_signature(
        &self,
        op_pk: &OpPublicKey,
        expected_audience: &str,
        account: &AccountId,
    ) -> Result<()> {
        self.body.validate()?;
        if self.body.audience != expected_audience {
            return Err(Error::ManifestAudienceMismatch);
        }
        if &self.body.account_id != account {
            return Err(Error::AccountIdMismatch);
        }
        if self.signature.len() != OP_SIGNATURE_LENGTH {
            return Err(Error::InvalidSignature);
        }
        op_pk.verify(
            MANIFEST_CONTEXT,
            &self.body.signing_input()?,
            self.signature,
        )
    }

    /// Authenticate this manifest at the same relay time as its live certificate.
    pub fn verify(
        &self,
        cert: &'a VerifiedLiveCert,
        expected_audience: &str,
    ) -> Result<VerifiedManifest<'a>> {
        if self.body.cert_seq != cert.cert_seq {
            return Err(Error::ManifestCertMismatch);
        }
        self.body.check_window(cert.verified_at)?;
        self.verify_signature(&cert.op_pk, expected_audience, &cert.account_id)?;
        Ok(VerifiedManifest {
            cert,
            body: self.body,
            digest: self.body.digest()?,
        })
    }
}

/// Identity and operational key authenticated by a live root-signed certificate.
pub struct VerifiedLiveCert {
    root_pk: RootPublicKey,
    account_id: AccountId,
    op_pk: OpPublicKey,
    cert_seq: u64,
    verified_at: u64,
}

impl VerifiedLiveCert {
    /// Check the SLH signature, expected identity, live validity and optional rollback pin.
    pub fn verify(
        cert: &DelegationCert,
        expected_root: &RootPublicKey,
        expected_account: &AccountId,
        pin: Option<&CertPin>,
        now: u64,
    ) -> Result<Self> {
        cert.verify_live(
            expected_account,
            Some(expected_root),
            pin,
            now,
            MAX_CLOCK_SKEW_MS,
        )?;
        Ok(Self {
            root_pk: *expected_root,
            account_id: *expected_account,
            op_pk: cert.op_public_key(),
            cert_seq: cert.cert_seq(),
            verified_at: now,
        })
    }

    /// The verified root key.
    #[must_use]
    pub fn root_pk(&self) -> &RootPublicKey {
        &self.root_pk
    }
    /// The verified account derived from the root key.
    #[must_use]
    pub fn account_id(&self) -> &AccountId {
        &self.account_id
    }
    /// The certified operational key.
    #[must_use]
    pub fn op_pk(&self) -> &OpPublicKey {
        &self.op_pk
    }
    /// Sequence of the verified certificate.
    #[must_use]
    pub fn cert_seq(&self) -> u64 {
        self.cert_seq
    }
}

/// A signed manifest bound to the live certificate and the expected audience.
pub struct VerifiedManifest<'a> {
    cert: &'a VerifiedLiveCert,
    body: ManifestBody<'a>,
    digest: [u8; 64],
}

impl VerifiedManifest<'_> {
    /// The certificate proof authenticating the manifest's operational key.
    #[must_use]
    pub fn cert(&self) -> &VerifiedLiveCert {
        self.cert
    }
    /// The authenticated audience, generation, SPK ID and publication fields.
    #[must_use]
    pub fn body(&self) -> &ManifestBody<'_> {
        &self.body
    }
    /// The digest to bind into the prekey transcript.
    #[must_use]
    pub fn digest(&self) -> &[u8; 64] {
        &self.digest
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_digest_matches_streaming_signing_input_and_rejects_bad_audience() {
        let body = ManifestBody {
            version: 3,
            audience: "https://chat.example.com",
            account_id: AccountId::from_bytes([0x11; 32]),
            cert_seq: 1,
            manifest_seq: 2,
            generation: 3,
            issued_at: 1_000,
            expires_at: 2_000,
            spk_id: [0x22; PREKEY_ID_LENGTH],
        };
        let signing = body.signing_input().unwrap();
        let expected: [u8; 64] = Sha512::new()
            .chain_update(MANIFEST_DIGEST_DOMAIN)
            .chain_update(signing.as_slice())
            .finalize()
            .into();
        assert_eq!(body.digest().unwrap(), expected);

        let empty = ManifestBody {
            audience: "",
            ..body
        };
        assert_eq!(empty.digest().unwrap_err(), Error::InvalidManifest);

        let oversized_aud = "a".repeat(MAX_AUDIENCE_LENGTH + 1);
        let oversized = ManifestBody {
            audience: &oversized_aud,
            ..body
        };
        assert_eq!(oversized.digest().unwrap_err(), Error::InvalidManifest);
    }
}
