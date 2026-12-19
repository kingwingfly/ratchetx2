//! The v3 pure post-quantum handshake service (`proto/handshake_v3.proto`, package
//! `handshake.v3`): `SLH-DSA-SHA2-256f` delegation certificates binding a rotating `ML-DSA-87`
//! operational key, `ML-DSA-87` signed [`CapabilityManifestV3`]s and `ML-KEM-1024` signed
//! prekeys, RFC 9162 `SHA-512` Merkle one-time prekey batches, atomic bundle claims, and
//! byte-budgeted two-phase non-destructive initial-message delivery.
//!
//! Authenticated requests ([`ListInitialMessagesV3Request`], [`AckInitialMessagesV3Request`],
//! [`PublishV3Request`], [`RefillPrekeysV3Request`]) implement
//! [`SignedRequest`](crate::auth::SignedRequest), each under its own FIPS 204 context string.

use core::fmt;

use bytes::Bytes;
use party::EncryptedMessage;
use pq_identity::{
    AccountId, MAX_OPK_BATCH_SIZE, MERKLE_HASH_LENGTH, ML_KEM_1024_EK_LENGTH, OpPublicKey,
    OpSecretKey, OpSignature, OpkMerkleProof, PREKEY_ID_LENGTH,
};
use prost::Message as _;
use sha2::{Digest, Sha512};
#[cfg(feature = "server")]
use subtle::ConstantTimeEq;
use x3dh::{
    ClaimedOpk, PublishedOpkBatch, PublishedOpkLeaf, PublishedSpk, RawPrekeyBundle, VerifiedBundle,
};
use zeroize::Zeroizing;

use crate::{
    NormalizedAudience, PROTOCOL_VERSION, SigningBuf,
    auth::{AuthContext, impl_signed_request, sign_request},
    check_positive_safe_integer, check_safe_integer,
    error::{Error, ErrorKind, Result},
    fixed,
    limits::{
        MAX_ACK_INITIAL_IDS, MAX_BATCH_RESIGNATURES, MAX_HEADER_SIZE, MAX_INITIAL_MESSAGE_SIZE,
    },
};

#[allow(missing_docs)]
pub(crate) mod proto {
    include!(concat!(env!("OUT_DIR"), "/handshake.v3.rs"));
}

pub use storage::owner::{
    BatchDescriptor, LiveBatch, MutationReceipt, OwnerBase, OwnerSnapshot, notify_key_commitment,
};
/// Committed publish result.
pub type PublishV3Response = MutationReceipt;
/// Committed refill result.
pub type RefillPrekeysV3Response = MutationReceipt;
/// Authenticated owner response.
pub type GetOwnStateV3Response = OwnerSnapshot;
/// Distinct FIPS 204 owner read context.
pub const GET_OWN_STATE_CONTEXT: &[u8] = b"handshake.v3/get-own-state";
pub use proto::{publish_v3_request::SpkUpdate, *};
#[cfg(feature = "server")]
pub(crate) use server::validate_sent_initial;
#[cfg(feature = "server")]
pub use server::{HandshakeV3Limits, HandshakeV3Server};

pub use pq_identity::manifest::{MANIFEST_CONTEXT, MANIFEST_DIGEST_DOMAIN};
use pq_identity::manifest::{ManifestBody, SignedManifest};
/// FIPS 204 context of [`ListInitialMessagesV3Request`] signatures.
pub const LIST_INITIAL_MESSAGES_CONTEXT: &[u8] = b"handshake.v3/list-initial-messages";
/// FIPS 204 context of [`AckInitialMessagesV3Request`] signatures.
pub const ACK_INITIAL_MESSAGES_CONTEXT: &[u8] = b"handshake.v3/ack-initial-messages";
/// FIPS 204 context of [`PublishV3Request`] signatures.
pub const PUBLISH_CONTEXT: &[u8] = b"handshake.v3/publish";
/// FIPS 204 context of [`RefillPrekeysV3Request`] signatures.
pub const REFILL_PREKEYS_CONTEXT: &[u8] = b"handshake.v3/refill-prekeys";
/// Domain separator of [`InitialBodyV3::carried_digest`].
pub const CARRIED_INITIAL_DIGEST_DOMAIN: &[u8] = b"handshake.v3/initial-digest\0";

/// Length of an `ML-KEM-1024` ciphertext.
pub const ML_KEM_1024_CT_LENGTH: usize = x3dh::ML_KEM_1024_CT_LENGTH;
/// Length of a [`CapabilityManifestV3::digest`].
pub const MANIFEST_DIGEST_LENGTH: usize = x3dh::MANIFEST_DIGEST_LENGTH;
/// Length of a private `/notifications` key ([`PublishV3Request::notify_key`]).
pub const NOTIFY_KEY_LENGTH: usize = 32;

/// Client side of the v3 handshake service.
#[trait_variant::make(HandshakeV3: Send)]
pub trait LocalHandshakeV3 {
    /// Discover the relay's audience, protocol version and clock.
    async fn get_server_info_v3(
        &self,
        request: GetServerInfoV3Request,
    ) -> Result<GetServerInfoV3Response>;
    /// Non-consuming read of an account's manifest and certificates.
    async fn get_manifest_v3(&self, request: GetManifestV3Request)
    -> Result<GetManifestV3Response>;
    /// Read a snapshot under the currently active operational key.
    async fn get_own_state_v3(
        &self,
        request: GetOwnStateV3Request,
    ) -> Result<GetOwnStateV3Response>;
    /// Atomically claim an account's prekey bundle.
    async fn claim_bundle_v3(&self, request: ClaimBundleV3Request)
    -> Result<ClaimBundleV3Response>;
    /// Non-destructively list pending initial messages within a byte budget.
    async fn list_initial_messages_v3(
        &self,
        request: ListInitialMessagesV3Request,
    ) -> Result<ListInitialMessagesV3Response>;
    /// Delete acknowledged initial messages by ID.
    async fn ack_initial_messages_v3(
        &self,
        request: AckInitialMessagesV3Request,
    ) -> Result<AckInitialMessagesV3Response>;
    /// Leave an initial message in a recipient's inbox.
    async fn send_initial_v3(&self, request: SendInitialV3Request)
    -> Result<SendInitialV3Response>;
    /// Publish or rotate the delegation certificate, manifest, prekeys and notify key.
    async fn publish_v3(&self, request: PublishV3Request) -> Result<PublishV3Response>;
    /// Append a one-time prekey batch to the active generation.
    async fn refill_prekeys_v3(
        &self,
        request: RefillPrekeysV3Request,
    ) -> Result<RefillPrekeysV3Response>;
}

fn boxed<const N: usize>(bytes: &[u8]) -> Result<Box<[u8; N]>> {
    if bytes.len() != N {
        return Err(ErrorKind::Malformed.into());
    }
    bytes
        .to_vec()
        .into_boxed_slice()
        .try_into()
        .map_err(|_| ErrorKind::Malformed.into())
}

fn op_signature(bytes: &[u8]) -> Result<OpSignature> {
    OpSignature::from_slice(bytes).map_err(|e| Error::new(ErrorKind::Malformed, e))
}

/// Computes the deterministic 32-byte handshake ID
/// `SHA-512("pqake.v3/hid\0" || ct_spk[1568] || has_opk_u8 || ct_opk)[..32]`.
pub fn handshake_id(ct_spk: &[u8], ct_opk: Option<&[u8]>) -> Result<[u8; 32]> {
    let ct_spk: [u8; ML_KEM_1024_CT_LENGTH] = fixed(ct_spk)?;
    let ct_opk: Option<[u8; ML_KEM_1024_CT_LENGTH]> = ct_opk.map(fixed).transpose()?;
    Ok(x3dh::compute_handshake_id(&ct_spk, ct_opk.as_ref()))
}

// ---------------------------------------------------------------------------------------------
// Delegation certificates.

impl From<&pq_identity::DelegationCert> for DelegationCert {
    fn from(cert: &pq_identity::DelegationCert) -> Self {
        Self {
            version: cert.version(),
            root_pk: Bytes::copy_from_slice(cert.root_pk().as_bytes()),
            op_pk: Bytes::copy_from_slice(cert.op_pk_bytes()),
            ik_kem_pk: Bytes::copy_from_slice(cert.ik_kem_pk_bytes()),
            cert_seq: cert.cert_seq(),
            issued_at: cert.issued_at(),
            expires_at: cert.expires_at(),
            signature: Bytes::copy_from_slice(cert.signature().as_slice()),
        }
    }
}

impl TryFrom<&DelegationCert> for pq_identity::DelegationCert {
    type Error = Error;

    /// Checks exact field lengths and intrinsic version, sequence and time bounds.
    /// Verify its identity and signature with
    /// [`verify_delegation_cert_live`](crate::auth::verify_delegation_cert_live) or
    /// [`pq_identity::DelegationCert::verify_for_initial`].
    fn try_from(cert: &DelegationCert) -> Result<Self> {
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
        .map_err(|e| Error::new(ErrorKind::Malformed, e))?;
        parsed.validate_cheap(None, None)?;
        Ok(parsed)
    }
}

// ---------------------------------------------------------------------------------------------
// Capability manifests.

impl<'a> TryFrom<&'a CapabilityManifestV3> for ManifestBody<'a> {
    type Error = Error;

    fn try_from(manifest: &'a CapabilityManifestV3) -> Result<Self> {
        Ok(Self {
            version: manifest.version,
            audience: &manifest.audience,
            account_id: crate::account_id(&manifest.account_id)?,
            cert_seq: manifest.cert_seq,
            manifest_seq: manifest.manifest_seq,
            generation: manifest.generation,
            issued_at: manifest.issued_at,
            expires_at: manifest.expires_at,
            spk_id: fixed(&manifest.spk_id)?,
        })
    }
}

impl<'a> TryFrom<&'a CapabilityManifestV3> for SignedManifest<'a> {
    type Error = Error;

    fn try_from(manifest: &'a CapabilityManifestV3) -> Result<Self> {
        Ok(Self {
            body: manifest.try_into()?,
            signature: &manifest.signature,
        })
    }
}

impl CapabilityManifestV3 {
    /// The canonical signing input (signed under [`MANIFEST_CONTEXT`]):
    ///
    /// `u32be(version) || len_u32be(audience) || audience || account_id[32] || u64be(cert_seq) ||`
    /// `u64be(manifest_seq) || u64be(generation) || u64be(issued_at) || u64be(expires_at) ||`
    /// `spk_id[64]`.
    pub fn signing_input(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(ManifestBody::try_from(self)?.signing_input()?)
    }

    /// The 64-byte manifest digest bound into `TH_pre` and initial messages:
    /// `SHA-512("ratchetx2.manifest-digest.v3\0" || signing_input)`.
    pub fn digest(&self) -> Result<[u8; MANIFEST_DIGEST_LENGTH]> {
        Ok(ManifestBody::try_from(self)?.digest()?)
    }

    /// Signs the manifest's fields with the operational key `signer` (hedged `ML-DSA-87`),
    /// replacing [`signature`](Self::signature).
    pub fn sign(&mut self, signer: &OpSecretKey) -> Result<()> {
        let body = ManifestBody::try_from(&*self)?;
        body.validate()?;
        let input = body.signing_input()?;
        let signature = signer.try_sign(MANIFEST_CONTEXT, &input)?;
        self.signature = Bytes::copy_from_slice(signature.as_slice());
        Ok(())
    }

    /// Verifies the manifest's structure, its binding to `expected_audience` and
    /// `expected_account_id`, and its `ML-DSA-87` signature under the certified operational key
    /// `op_pk`. Does not check the validity window: see [`check_window`](Self::check_window).
    pub fn verify(
        &self,
        op_pk: &OpPublicKey,
        expected_audience: &str,
        expected_account_id: &AccountId,
    ) -> Result<()> {
        let expected = NormalizedAudience::from_authority(expected_audience)?;
        Ok(SignedManifest::try_from(self)?.verify_signature(
            op_pk,
            expected.as_str(),
            expected_account_id,
        )?)
    }

    /// Checks the validity window at `now` (milliseconds since the Unix epoch):
    /// `issued_at <= now + MAX_CLOCK_SKEW` and `expires_at > now`, failing with
    /// [`ErrorKind::StaleTimestamp`] otherwise.
    pub fn check_window(&self, now: u64) -> Result<()> {
        Ok(ManifestBody::try_from(self)?.check_window(now)?)
    }
}

// ---------------------------------------------------------------------------------------------
// Prekeys, in the shapes `x3dh` mints and verifies.

impl From<&PublishedSpk> for SignedPrekeyV3 {
    fn from(spk: &PublishedSpk) -> Self {
        Self {
            generation: spk.generation,
            spk_id: Bytes::copy_from_slice(&spk.spk_id),
            spk_ek: Bytes::copy_from_slice(spk.spk_ek.as_slice()),
            signature: Bytes::copy_from_slice(spk.signature.as_slice()),
        }
    }
}

impl TryFrom<&SignedPrekeyV3> for PublishedSpk {
    type Error = Error;

    /// Checks field lengths only; [`PublishedSpk::verify`] checks the rest.
    fn try_from(spk: &SignedPrekeyV3) -> Result<Self> {
        Ok(Self {
            generation: spk.generation,
            spk_id: fixed(&spk.spk_id)?,
            spk_ek: boxed(&spk.spk_ek)?,
            signature: op_signature(&spk.signature)?,
        })
    }
}

impl From<&PublishedOpkBatch> for OpkBatchV3 {
    fn from(batch: &PublishedOpkBatch) -> Self {
        Self {
            batch_id: batch.batch_id,
            generation: batch.generation,
            merkle_root: Bytes::copy_from_slice(&batch.merkle_root),
            batch_sig: Bytes::copy_from_slice(batch.batch_signature.as_slice()),
            leaves: batch
                .opks
                .iter()
                .map(|leaf| OpkLeafV3 {
                    opk_id: Bytes::copy_from_slice(&leaf.opk_id),
                    opk_ek: Bytes::copy_from_slice(leaf.opk_ek.as_slice()),
                })
                .collect(),
        }
    }
}

impl TryFrom<&OpkBatchV3> for PublishedOpkBatch {
    type Error = Error;

    /// Checks field lengths and the batch size, and computes the RFC 9162 leaf hashes;
    /// [`PublishedOpkBatch::verify`] checks the identifiers, root and signature.
    fn try_from(batch: &OpkBatchV3) -> Result<Self> {
        if batch.leaves.is_empty() || batch.leaves.len() > MAX_OPK_BATCH_SIZE {
            return Err(ErrorKind::Malformed.into());
        }
        let mut opks = Vec::with_capacity(batch.leaves.len());
        let mut leaf_hashes = Vec::with_capacity(batch.leaves.len());
        for (index, leaf) in batch.leaves.iter().enumerate() {
            let leaf_index = u32::try_from(index).map_err(|_| ErrorKind::Malformed)?;
            let opk_id: [u8; PREKEY_ID_LENGTH] = fixed(&leaf.opk_id)?;
            let opk_ek: Box<[u8; ML_KEM_1024_EK_LENGTH]> = boxed(&leaf.opk_ek)?;
            leaf_hashes.push(pq_identity::opk_leaf_hash(
                leaf_index,
                &opk_id,
                opk_ek.as_slice(),
            )?);
            opks.push(PublishedOpkLeaf {
                leaf_index,
                opk_id,
                opk_ek,
            });
        }
        Ok(Self {
            generation: batch.generation,
            batch_id: batch.batch_id,
            leaf_count: u32::try_from(opks.len()).map_err(|_| ErrorKind::Malformed)?,
            merkle_root: fixed(&batch.merkle_root)?,
            leaf_hashes,
            opks,
            batch_signature: op_signature(&batch.batch_sig)?,
        })
    }
}

impl From<&x3dh::ResignedOpkBatch> for OpkBatchResignatureV3 {
    fn from(batch: &x3dh::ResignedOpkBatch) -> Self {
        Self {
            batch_id: batch.batch_id,
            leaf_count: batch.leaf_count,
            merkle_root: Bytes::copy_from_slice(&batch.merkle_root),
            batch_sig: Bytes::copy_from_slice(batch.batch_signature.as_slice()),
        }
    }
}

impl OpkBatchResignatureV3 {
    /// The re-signed batch of signed prekey `generation`, with field lengths checked;
    /// [`x3dh::ResignedOpkBatch::verify`] checks the signature.
    pub fn to_resigned(&self, generation: u64) -> Result<x3dh::ResignedOpkBatch> {
        Ok(x3dh::ResignedOpkBatch {
            generation,
            batch_id: self.batch_id,
            leaf_count: self.leaf_count,
            merkle_root: fixed(&self.merkle_root)?,
            batch_signature: op_signature(&self.batch_sig)?,
        })
    }
}

impl From<&x3dh::PublishedGeneration> for SpkInstallV3 {
    fn from(generation: &x3dh::PublishedGeneration) -> Self {
        Self {
            spk: Some((&generation.spk).into()),
            initial_opk_batch: generation.opk_batch.as_ref().map(Into::into),
        }
    }
}

impl From<&x3dh::RotationResignature> for SpkResignV3 {
    fn from(resignature: &x3dh::RotationResignature) -> Self {
        Self {
            spk_ek: Bytes::copy_from_slice(resignature.spk.spk_ek.as_slice()),
            spk_sig: Bytes::copy_from_slice(resignature.spk.signature.as_slice()),
            batch_resignatures: resignature.opk_batches.iter().map(Into::into).collect(),
        }
    }
}

impl ClaimedOpkV3 {
    /// Construct a wire [`ClaimedOpkV3`] with explicit `generation` and `merkle_root`.
    #[must_use]
    pub fn from_claimed(
        opk: &ClaimedOpk,
        generation: u64,
        merkle_root: &[u8; MERKLE_HASH_LENGTH],
    ) -> Self {
        let mut wire = Self::from(opk);
        wire.generation = generation;
        wire.merkle_root = Bytes::copy_from_slice(merkle_root);
        wire
    }
}

impl From<&ClaimedOpk> for ClaimedOpkV3 {
    /// With `generation` 0 and an empty `merkle_root`, for the caller to populate.
    fn from(opk: &ClaimedOpk) -> Self {
        Self {
            batch_id: opk.batch_id,
            generation: 0,
            leaf_index: opk.proof.leaf_index,
            leaf_count: opk.proof.leaf_count,
            opk_id: Bytes::copy_from_slice(&opk.opk_id),
            opk_ek: Bytes::copy_from_slice(opk.opk_ek.as_slice()),
            merkle_root: Bytes::new(),
            merkle_proof: opk
                .proof
                .siblings
                .iter()
                .map(|sibling| Bytes::copy_from_slice(sibling))
                .collect(),
            batch_sig: Bytes::copy_from_slice(opk.batch_signature.as_slice()),
        }
    }
}

impl TryFrom<&ClaimedOpkV3> for ClaimedOpk {
    type Error = Error;

    /// Checks field lengths only; [`ClaimedOpk::verify`] walks the proof and checks the batch
    /// signature.
    fn try_from(opk: &ClaimedOpkV3) -> Result<Self> {
        if opk.merkle_proof.len() > pq_identity::MAX_OPK_MERKLE_DEPTH {
            return Err(ErrorKind::Malformed.into());
        }
        Ok(Self {
            batch_id: opk.batch_id,
            opk_id: fixed(&opk.opk_id)?,
            opk_ek: boxed(&opk.opk_ek)?,
            proof: OpkMerkleProof {
                leaf_index: opk.leaf_index,
                leaf_count: opk.leaf_count,
                siblings: opk
                    .merkle_proof
                    .iter()
                    .map(|sibling| fixed::<MERKLE_HASH_LENGTH>(sibling))
                    .collect::<Result<_>>()?,
            },
            batch_signature: op_signature(&opk.batch_sig)?,
        })
    }
}

impl ClaimBundleV3Response {
    /// The active certificate the response carries (absent when the caller already knew it),
    /// with field lengths checked.
    pub fn active_cert(&self) -> Result<Option<pq_identity::DelegationCert>> {
        self.cert.as_ref().map(TryInto::try_into).transpose()
    }

    /// Verifies the bundle against `cert`, the recipient's active delegation certificate that
    /// the caller has verified and pinned (from [`active_cert`](Self::active_cert) or its
    /// cache), for `expected_audience` at `now`: the certificate's `cert_seq` and revocation
    /// floor, the manifest's signature, binding and window, and (through
    /// [`RawPrekeyBundle::verify`]) the signed prekey and the claimed one-time prekey's RFC 9162
    /// proof and batch signature. Returns the bundle to initiate with.
    pub fn verify_bundle(
        &self,
        cert: &pq_identity::manifest::VerifiedLiveCert,
        expected_audience: &str,
    ) -> Result<VerifiedBundle> {
        if cert.cert_seq() != self.cert_seq {
            return Err(ErrorKind::StaleCertSeq.into());
        }
        if cert.cert_seq() < self.revoked_before_seq {
            return Err(ErrorKind::InvalidSignature.into());
        }
        let manifest = self.manifest.as_ref().ok_or(ErrorKind::Malformed)?;
        let verified_manifest =
            SignedManifest::try_from(manifest)?.verify(cert, expected_audience)?;
        let spk = PublishedSpk::try_from(self.spk.as_ref().ok_or(ErrorKind::Malformed)?)?;
        let opk = match &self.opk {
            Some(opk) => {
                if opk.generation != manifest.generation
                    || (!opk.merkle_root.is_empty() && opk.merkle_root.len() != MERKLE_HASH_LENGTH)
                {
                    return Err(ErrorKind::Malformed.into());
                }
                Some(ClaimedOpk::try_from(opk)?)
            }
            None => None,
        };
        let bundle = RawPrekeyBundle {
            root_pk: *cert.root_pk(),
            generation: manifest.generation,
            manifest_digest: *verified_manifest.digest(),
            spk,
            opk,
        }
        .verify(&verified_manifest)?;
        if let Some((claimed, root)) = self.opk.as_ref().zip(bundle.opk_root())
            && !claimed.merkle_root.is_empty()
            && claimed.merkle_root.as_ref() != root
        {
            return Err(ErrorKind::InvalidSignature.into());
        }
        Ok(bundle)
    }
}

impl GetManifestV3Response {
    /// The active certificate the response carries (absent when the caller already knew it),
    /// with field lengths checked.
    pub fn active_cert(&self) -> Result<Option<pq_identity::DelegationCert>> {
        self.cert.as_ref().map(TryInto::try_into).transpose()
    }

    /// The explicitly requested certificate and when it was superseded (`None` if active), with
    /// field lengths checked.
    pub fn requested(&self) -> Result<Option<(pq_identity::DelegationCert, Option<u64>)>> {
        self.requested_cert
            .as_ref()
            .map(|requested| {
                let cert = requested.cert.as_ref().ok_or(ErrorKind::Malformed)?;
                Ok((
                    cert.try_into()?,
                    (requested.superseded_at != 0).then_some(requested.superseded_at),
                ))
            })
            .transpose()
    }
}

// ---------------------------------------------------------------------------------------------
// Initial messages.

impl InitialBodyV3 {
    /// The outer initial message of `message` (as `x3dh` initiates it) with its encrypted
    /// `first_message`, ready to send (`id = 0`, `enqueued_at = 0`).
    pub fn new(message: &x3dh::InitialMessage, first_message: EncryptedMessage) -> Self {
        Self {
            version: message.version,
            sender_account_id: Bytes::copy_from_slice(message.sender_account_id.as_bytes()),
            manifest_digest: Bytes::copy_from_slice(&message.manifest_digest),
            spk_id: Bytes::copy_from_slice(&message.spk_id),
            ct_spk: Bytes::copy_from_slice(message.ct_spk.as_slice()),
            opk_id: message
                .opk_id
                .map_or_else(Bytes::new, |id| Bytes::copy_from_slice(&id)),
            ct_opk: message
                .ct_opk
                .as_ref()
                .map_or_else(Bytes::new, |ct| Bytes::copy_from_slice(ct.as_slice())),
            ek_a1: Bytes::copy_from_slice(message.ek_a1.as_slice()),
            first_message: Some(first_message),
        }
    }

    /// Checks the structure: `version == 3`, exact field lengths, `opk_id` and `ct_opk` both
    /// present or both empty, a first message whose header is at most
    /// [`MAX_HEADER_SIZE`], and an encoding of at most [`MAX_INITIAL_MESSAGE_SIZE`]
    /// ([`ErrorKind::LimitExceeded`] if larger).
    pub fn validate(&self) -> Result<()> {
        if self.version != PROTOCOL_VERSION {
            return Err(ErrorKind::Malformed.into());
        }
        crate::account_id(&self.sender_account_id)?;
        let _: [u8; MANIFEST_DIGEST_LENGTH] = fixed(&self.manifest_digest)?;
        let _: [u8; PREKEY_ID_LENGTH] = fixed(&self.spk_id)?;
        let _: [u8; ML_KEM_1024_CT_LENGTH] = fixed(&self.ct_spk)?;
        let _: [u8; ML_KEM_1024_EK_LENGTH] = fixed(&self.ek_a1)?;
        match (self.opk_id.is_empty(), self.ct_opk.is_empty()) {
            (true, true) => {}
            (false, false) => {
                let _: [u8; PREKEY_ID_LENGTH] = fixed(&self.opk_id)?;
                let _: [u8; ML_KEM_1024_CT_LENGTH] = fixed(&self.ct_opk)?;
            }
            _ => return Err(ErrorKind::Malformed.into()),
        }
        let first = self.first_message.as_ref().ok_or(ErrorKind::Malformed)?;
        if first.header.is_empty() || first.content.is_empty() {
            return Err(ErrorKind::Malformed.into());
        }
        if first.header.len() > MAX_HEADER_SIZE || self.encoded_len() > MAX_INITIAL_MESSAGE_SIZE {
            return Err(ErrorKind::LimitExceeded.into());
        }
        Ok(())
    }

    /// The deterministic 32-byte handshake ID of this initial message.
    pub fn handshake_id(&self) -> Result<[u8; 32]> {
        handshake_id(
            &self.ct_spk,
            (!self.ct_opk.is_empty()).then_some(&self.ct_opk[..]),
        )
    }

    /// The 64-byte digest identifying this initial message regardless of the relay-assigned
    /// `id` and `enqueued_at`, for deduplicating carried and standalone deliveries:
    /// `SHA-512("handshake.v3/initial-digest\0" || encoding with id = 0 and enqueued_at = 0)`.
    pub fn carried_digest(&self) -> [u8; 64] {
        Sha512::new()
            .chain_update(CARRIED_INITIAL_DIGEST_DOMAIN)
            .chain_update(self.encode_to_vec())
            .finalize()
            .into()
    }
}

impl ListedInitialV3 {
    /// Checked delivery body and relay stamp.
    pub fn checked_body(&self) -> Result<&InitialBodyV3> {
        check_safe_integer(self.id)?;
        check_positive_safe_integer(self.enqueued_at)?;
        let body = self.body.as_ref().ok_or(ErrorKind::Malformed)?;
        body.validate()?;
        Ok(body)
    }
}
impl InitialBodyV3 {
    /// Attach a trusted relay delivery stamp.
    pub fn delivered(self, id: u64, enqueued_at: u64) -> ListedInitialV3 {
        ListedInitialV3 {
            id,
            enqueued_at,
            body: Some(self),
        }
    }
}

impl TryFrom<&InitialBodyV3> for x3dh::InitialMessage {
    type Error = Error;

    /// Checks field lengths; [`x3dh::InitialMessage::validate`] checks the rest.
    fn try_from(message: &InitialBodyV3) -> Result<Self> {
        let (opk_id, ct_opk) = match (message.opk_id.is_empty(), message.ct_opk.is_empty()) {
            (true, true) => (None, None),
            (false, false) => (Some(fixed(&message.opk_id)?), Some(boxed(&message.ct_opk)?)),
            _ => return Err(ErrorKind::Malformed.into()),
        };
        Ok(Self {
            version: message.version,
            sender_account_id: crate::account_id(&message.sender_account_id)?,
            manifest_digest: fixed(&message.manifest_digest)?,
            spk_id: fixed(&message.spk_id)?,
            ct_spk: boxed(&message.ct_spk)?,
            opk_id,
            ct_opk,
            ek_a1: boxed(&message.ek_a1)?,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Signed requests.

impl_signed_request!(
    ListInitialMessagesV3Request,
    LIST_INITIAL_MESSAGES_CONTEXT,
    |request, out| {
        out.push_u64_be(request.after_id);
        out.push_u32_be(request.max_bytes);
    }
);

impl_signed_request!(
    AckInitialMessagesV3Request,
    ACK_INITIAL_MESSAGES_CONTEXT,
    |request, out| {
        out.push_count_be(request.ids.len())?;
        for &id in &request.ids {
            out.push_u64_be(id);
        }
    }
);

impl_signed_request!(
    GetOwnStateV3Request,
    GET_OWN_STATE_CONTEXT,
    |request, out| {
        if !request.operation_id.is_empty() {
            let _: [u8; 16] = fixed(&request.operation_id)?;
        }
        out.push_len_bytes_be(&request.operation_id)?;
    }
);

impl GetOwnStateV3Request {
    /// Sign an owner read with the active key, optionally querying one operation.
    pub fn sign(
        signer: &OpSecretKey,
        auth: &AuthContext,
        operation_id: Option<[u8; 16]>,
    ) -> Result<Self> {
        let (audience, account_id, cert_seq, timestamp) = auth.fields()?;
        let mut req = Self {
            audience,
            account_id,
            cert_seq,
            timestamp,
            operation_id: operation_id.map_or_else(Bytes::new, |id| Bytes::copy_from_slice(&id)),
            signature: Bytes::new(),
        };
        req.signature = sign_request(&req, signer)?;
        Ok(req)
    }
}

fn effect_prefix(
    kind: &[u8],
    audience: &str,
    account: &[u8],
    cert_seq: u64,
    base: Option<&OwnerBase>,
) -> Result<SigningBuf> {
    let base = base.filter(|b| b.valid()).ok_or(ErrorKind::Malformed)?;
    let mut out = SigningBuf::with_domain(b"handshake.v3/effect-digest\0", 256);
    out.push_len_bytes_be(kind)?;
    out.push_audience_be(audience)?;
    out.push_bytes(&fixed::<32>(account)?);
    out.push_u64_be(cert_seq);
    out.push_u64_be(base.cert_seq);
    out.push_u64_be(base.manifest_seq);
    out.push_u8(u8::from(base.max_batch_id.is_some()));
    if let Some(n) = base.max_batch_id {
        out.push_u64_be(n);
    }
    Ok(out)
}

impl RefillPrekeysV3Request {
    /// SHA-512 commitment independent of the retry timestamp and hedged signatures.
    pub fn effect_digest(&self) -> Result<[u8; 64]> {
        let mut out = effect_prefix(
            REFILL_PREKEYS_CONTEXT,
            &self.audience,
            &self.account_id,
            self.cert_seq,
            self.expected_base.as_ref(),
        )?;
        push_batch_commitment(&mut out, self.batch.as_ref().ok_or(ErrorKind::Malformed)?)?;
        Ok(Sha512::digest(out.as_slice()).into())
    }
}
impl PublishV3Request {
    /// SHA-512 commitment to the publish's semantic effect, reusing precomputed certificate and
    /// manifest digests to avoid repeated 50 KiB certificate conversions.
    pub(crate) fn effect_digest_with_parts(
        &self,
        cert_body_digest: &[u8; pq_identity::CERT_BODY_DIGEST_LENGTH],
        manifest_digest: &[u8; MANIFEST_DIGEST_LENGTH],
    ) -> Result<[u8; 64]> {
        let mut out = effect_prefix(
            PUBLISH_CONTEXT,
            &self.audience,
            &self.account_id,
            self.cert_seq,
            self.expected_base.as_ref(),
        )?;
        out.push_bytes(cert_body_digest);
        out.push_bytes(manifest_digest);
        out.push_u8(u8::from(self.compromise_revoke));
        if self.notify_key.len() != 32 {
            return Err(ErrorKind::Malformed.into());
        }
        out.push_bytes(&notify_key_commitment(&self.notify_key));
        push_spk_effect(self, &mut out)?;
        Ok(Sha512::digest(out.as_slice()).into())
    }

    #[cfg(feature = "server")]
    pub(crate) fn signing_input_with_digests(
        &self,
        cert_digest: &[u8; pq_identity::CERT_DIGEST_LENGTH],
        effect_digest: &[u8; 64],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = crate::auth::auth_prefix(
            &self.audience,
            &self.account_id,
            self.cert_seq,
            self.timestamp,
            256,
        )?;
        out.push_bytes(cert_digest);
        out.push_bytes(&fixed::<16>(&self.operation_id)?);
        out.push_bytes(effect_digest);
        Ok(out.into_vec())
    }

    /// SHA-512 commitment to the publish's semantic effect.
    pub fn effect_digest(&self) -> Result<[u8; 64]> {
        let cert =
            pq_identity::DelegationCert::try_from(self.cert.as_ref().ok_or(ErrorKind::Malformed)?)?;
        let manifest_digest = self
            .manifest
            .as_ref()
            .ok_or(ErrorKind::Malformed)?
            .digest()?;
        self.effect_digest_with_parts(&cert.cert_body_digest(), &manifest_digest)
    }
}

impl_signed_request!(
    RefillPrekeysV3Request,
    REFILL_PREKEYS_CONTEXT,
    |request, out| {
        out.push_bytes(&fixed::<16>(&request.operation_id)?);
        out.push_bytes(&request.effect_digest()?);
    }
);
impl_signed_request!(PublishV3Request, PUBLISH_CONTEXT, |request, out| {
    let cert =
        pq_identity::DelegationCert::try_from(request.cert.as_ref().ok_or(ErrorKind::Malformed)?)?;
    let manifest_digest = request
        .manifest
        .as_ref()
        .ok_or(ErrorKind::Malformed)?
        .digest()?;
    let effect_digest =
        request.effect_digest_with_parts(&cert.cert_body_digest(), &manifest_digest)?;
    out.push_bytes(&cert.cert_digest());
    out.push_bytes(&fixed::<16>(&request.operation_id)?);
    out.push_bytes(&effect_digest);
});
fn push_spk_effect(request: &PublishV3Request, out: &mut SigningBuf) -> Result<()> {
    match request.spk_update.as_ref().ok_or(ErrorKind::Malformed)? {
        SpkUpdate::Install(install) => {
            let spk = install.spk.as_ref().ok_or(ErrorKind::Malformed)?;
            let spk_id: [u8; PREKEY_ID_LENGTH] = fixed(&spk.spk_id)?;
            out.push_u8(1);
            out.push_u64_be(spk.generation);
            out.push_bytes(&spk_id);
            match &install.initial_opk_batch {
                Some(batch) => {
                    out.push_u8(1);
                    push_batch_commitment(out, batch)?;
                }
                None => out.push_u8(0),
            }
        }
        SpkUpdate::Resign(resign) => {
            let spk_id = pq_identity::spk_id(&resign.spk_ek)
                .map_err(|e| Error::new(ErrorKind::Malformed, e))?;
            if resign.batch_resignatures.len() > MAX_BATCH_RESIGNATURES {
                return Err(ErrorKind::LimitExceeded.into());
            }
            out.push_u8(2);
            out.push_bytes(&spk_id);
            out.push_count_be(resign.batch_resignatures.len())?;
            let mut batches: Vec<_> = resign.batch_resignatures.iter().collect();
            batches.sort_unstable_by_key(|b| b.batch_id);
            for batch in batches {
                let merkle_root: [u8; MERKLE_HASH_LENGTH] = fixed(&batch.merkle_root)?;
                out.push_u64_be(batch.batch_id);
                out.push_u32_be(batch.leaf_count);
                out.push_bytes(&merkle_root);
            }
        }
    }
    Ok(())
}

/// Generate an independent random operation ID.
pub fn new_operation_id() -> Result<[u8; 16]> {
    crate::try_random::<16>()
}

/// `u64be(batch_id) || u64be(generation) || u32be(leaf_count) || merkle_root[64]`.
fn push_batch_commitment(out: &mut SigningBuf, batch: &OpkBatchV3) -> Result<()> {
    if batch.leaves.is_empty() || batch.leaves.len() > MAX_OPK_BATCH_SIZE {
        return Err(ErrorKind::Malformed.into());
    }
    let merkle_root: [u8; MERKLE_HASH_LENGTH] = fixed(&batch.merkle_root)?;
    out.push_u64_be(batch.batch_id);
    out.push_u64_be(batch.generation);
    out.push_count_be(batch.leaves.len())?;
    out.push_bytes(&merkle_root);
    Ok(())
}

impl ListInitialMessagesV3Request {
    /// A request listing initial messages after inbox ID `after_id` within `max_bytes` (0 for the
    /// maximum), signed by `signer` as `auth` says.
    pub fn sign(
        signer: &OpSecretKey,
        auth: &AuthContext,
        after_id: u64,
        max_bytes: u32,
    ) -> Result<Self> {
        check_safe_integer(after_id)?;
        let (audience, account_id, cert_seq, timestamp) = auth.fields()?;
        let mut request = Self {
            audience,
            account_id,
            cert_seq,
            timestamp,
            after_id,
            max_bytes,
            signature: Bytes::new(),
        };
        request.signature = sign_request(&request, signer)?;
        Ok(request)
    }
}

impl AckInitialMessagesV3Request {
    /// A request deleting the initial messages `ids`, signed by `signer` as `auth` says.
    pub fn sign(signer: &OpSecretKey, auth: &AuthContext, ids: Vec<u64>) -> Result<Self> {
        if ids.len() > MAX_ACK_INITIAL_IDS {
            return Err(ErrorKind::LimitExceeded.into());
        }
        for &id in &ids {
            check_positive_safe_integer(id)?;
        }
        let (audience, account_id, cert_seq, timestamp) = auth.fields()?;
        let mut request = Self {
            audience,
            account_id,
            cert_seq,
            timestamp,
            ids,
            signature: Bytes::new(),
        };
        request.signature = sign_request(&request, signer)?;
        Ok(request)
    }
}

impl RefillPrekeysV3Request {
    /// A request appending `batch` (as [`x3dh::LocalPrekeys::add_opk_batch`] mints it), signed
    /// by `signer` as `auth` says.
    pub fn sign(
        signer: &OpSecretKey,
        auth: &AuthContext,
        batch: OpkBatchV3,
        operation_id: [u8; 16],
        expected_base: OwnerBase,
    ) -> Result<Self> {
        let (audience, account_id, cert_seq, timestamp) = auth.fields()?;
        let mut request = Self {
            audience,
            account_id,
            cert_seq,
            timestamp,
            operation_id: Bytes::copy_from_slice(&operation_id),
            expected_base: Some(expected_base),
            batch: Some(batch),
            signature: Bytes::new(),
        };
        request.signature = sign_request(&request, signer)?;
        Ok(request)
    }
}

impl PublishV3Request {
    /// A publish of `cert` (whose operational key `signer` is), the signed `manifest`,
    /// `spk_update` and a fresh `notify_key`, for `audience` at `timestamp` (relay clock).
    ///
    /// `compromise_revoke` revokes every earlier certificate, rejecting even in-flight initial
    /// messages, instead of gracefully superseding the previous one.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        signer: &OpSecretKey,
        audience: &NormalizedAudience,
        timestamp: u64,
        cert: &pq_identity::DelegationCert,
        manifest: CapabilityManifestV3,
        spk_update: SpkUpdate,
        compromise_revoke: bool,
        notify_key: &[u8; NOTIFY_KEY_LENGTH],
        operation_id: [u8; 16],
        expected_base: OwnerBase,
    ) -> Result<Self> {
        check_positive_safe_integer(timestamp)?;
        if signer.public_key().as_bytes() != cert.op_pk_bytes() {
            return Err(ErrorKind::Malformed.into());
        }
        let mut request = Self {
            audience: audience.as_str().to_owned(),
            account_id: Bytes::copy_from_slice(cert.account_id().as_bytes()),
            cert_seq: cert.cert_seq(),
            timestamp,
            cert: Some(cert.into()),
            manifest: Some(manifest),
            compromise_revoke,
            notify_key: crate::zeroizing_bytes(notify_key.to_vec()),
            signature: Bytes::new(),
            spk_update: Some(spk_update),
            operation_id: Bytes::copy_from_slice(&operation_id),
            expected_base: Some(expected_base),
        };
        request.signature = sign_request(&request, signer)?;
        Ok(request)
    }
}

impl Drop for PublishV3Request {
    fn drop(&mut self) {
        // Detach sibling `Bytes` handles first so a zero-copy prost decode from an owned buffer
        // leaves `notify_key` uniquely owned and wipes it in place.
        self.audience.clear();
        self.operation_id = Bytes::new();
        self.account_id = Bytes::new();
        self.cert = None;
        self.manifest = None;
        self.spk_update = None;
        self.signature = Bytes::new();
        crate::zeroize_bytes(&mut self.notify_key);
    }
}

impl zeroize::ZeroizeOnDrop for PublishV3Request {}

impl fmt::Debug for PublishV3Request {
    /// Redacts `notify_key`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishV3Request")
            .field("audience", &self.audience)
            .field("account_id", &self.account_id)
            .field("cert_seq", &self.cert_seq)
            .field("timestamp", &self.timestamp)
            .field("has_cert", &self.cert.is_some())
            .field("manifest", &self.manifest)
            .field("compromise_revoke", &self.compromise_revoke)
            .field("notify_key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "server")]
mod server {
    use crate::verify_audience;
    use pq_identity::OP_SIGNATURE_LENGTH;
    use std::collections::HashSet;
    use std::sync::Arc;

    use bon::Builder;
    use storage::{
        ClaimedBundleV3, IdentityCertRecord, LocalHandshakeStoreV3, OpkBatchInputV3,
        OpkBatchResignV3, OpkLeafInputV3, PublishV3Record, PublishV3Status, RefillPrekeysV3Record,
        RefillV3Status, SpkPublishV3, StoredCapabilityManifestV3, StoredInitialMessageV3,
        StoredSpkV3,
    };
    use x3dh::ResignedOpkBatch;

    use super::*;
    use crate::{
        Clock, account_id,
        auth::{
            AccountGate, CertVerifyCache, check_delegation_cert_cheap,
            server::{authenticate, authenticate_record},
        },
        check_recent,
        limits::{MAX_LIST_INITIAL_BYTES, MIN_LIST_INITIAL_BYTES},
    };

    /// Limits of a [`HandshakeV3Server`].
    #[derive(Debug, Clone, Copy)]
    pub struct HandshakeV3Limits {
        /// Most initial messages waiting in one inbox.
        pub max_initial_messages: usize,
        /// Most inbox IDs in one `AckInitialMessagesV3`.
        pub max_ack_ids: usize,
        /// Most live one-time prekeys across an account's batches.
        pub max_live_opks: usize,
        /// Most batch re-signatures in one `PublishV3`.
        pub max_batch_resignatures: usize,
    }

    impl Default for HandshakeV3Limits {
        fn default() -> Self {
            Self {
                max_initial_messages: 100,
                max_ack_ids: MAX_ACK_INITIAL_IDS,
                max_live_opks: x3dh::MAX_ONE_TIME_PER_GENERATION,
                max_batch_resignatures: MAX_BATCH_RESIGNATURES,
            }
        }
    }

    /// The v3 handshake server logic over any [`LocalHandshakeStoreV3`], as the `IdentityV3`
    /// Durable Object runs it: every `SLH-DSA-SHA2-256f` and `ML-DSA-87` verification happens
    /// here, before the store commits.
    #[derive(Debug, Builder)]
    pub struct HandshakeV3Server<S> {
        #[builder(start_fn)]
        store: S,
        /// Canonical relay audience bound into signed requests and manifests.
        server_id: crate::NormalizedAudience,
        /// Per-request and per-account limits.
        #[builder(default)]
        limits: HandshakeV3Limits,
        /// The server clock.
        #[builder(default)]
        clock: Clock,
        /// Optional cache of verified certificate digests, so idempotent `PublishV3` retries
        /// skip the `SLH-DSA-SHA2-256f` verification (freshness is always rechecked).
        cert_cache: Option<Arc<dyn CertVerifyCache>>,
        /// Optional per-account serialization gate shared with `MailboxV3Server` and notification
        /// authentication so credential rotations cannot interleave with authenticated operations.
        #[builder(default)]
        gate: AccountGate,
    }

    impl<S> HandshakeV3Server<S> {
        /// A v3 handshake server over `store` for `server_id`, with default limits, the system
        /// clock, no certificate cache, and its own isolated [`AccountGate`].
        ///
        /// When serving `HandshakeV3Server` and [`MailboxV3Server`](crate::mailbox_v3::MailboxV3Server)
        /// over a shared store, prefer [`AccountGate::v3_servers`] (or pass `.gate(gate.clone())`
        /// to both builders) so rotations serialize with mailbox and notification operations.
        pub fn new(store: S, server_id: crate::NormalizedAudience) -> Self {
            Self::builder(store).server_id(server_id).build()
        }

        /// The store it serves from.
        pub fn store(&self) -> &S {
            &self.store
        }

        /// The per-account serialization gate used by this server.
        pub fn gate(&self) -> &AccountGate {
            &self.gate
        }
    }

    pub(crate) fn manifest_to_storage(
        manifest: &CapabilityManifestV3,
    ) -> Result<StoredCapabilityManifestV3> {
        Ok(StoredCapabilityManifestV3 {
            version: manifest.version,
            audience: manifest.audience.clone(),
            account_id: account_id(&manifest.account_id)?,
            cert_seq: manifest.cert_seq,
            manifest_seq: manifest.manifest_seq,
            generation: manifest.generation,
            issued_at: manifest.issued_at,
            expires_at: manifest.expires_at,
            spk_id: fixed(&manifest.spk_id)?,
            signature: op_signature(&manifest.signature)?,
            manifest_blob: Bytes::from(manifest.encode_to_vec()),
        })
    }

    pub(crate) fn manifest_from_storage(
        manifest: &StoredCapabilityManifestV3,
    ) -> CapabilityManifestV3 {
        CapabilityManifestV3 {
            version: manifest.version,
            audience: manifest.audience.clone(),
            account_id: Bytes::copy_from_slice(manifest.account_id.as_bytes()),
            cert_seq: manifest.cert_seq,
            manifest_seq: manifest.manifest_seq,
            generation: manifest.generation,
            issued_at: manifest.issued_at,
            expires_at: manifest.expires_at,
            spk_id: Bytes::copy_from_slice(&manifest.spk_id),
            signature: Bytes::copy_from_slice(manifest.signature.as_slice()),
        }
    }

    fn spk_from_storage(spk: &StoredSpkV3) -> SignedPrekeyV3 {
        SignedPrekeyV3 {
            generation: spk.generation,
            spk_id: Bytes::copy_from_slice(&spk.spk_id),
            spk_ek: spk.spk_ek.clone(),
            signature: Bytes::copy_from_slice(spk.spk_sig.as_slice()),
        }
    }

    fn bundle_from_storage(bundle: ClaimedBundleV3) -> ClaimBundleV3Response {
        let generation = bundle.manifest.generation;
        ClaimBundleV3Response {
            manifest: Some(manifest_from_storage(&bundle.manifest)),
            cert_seq: bundle.cert_seq,
            revoked_before_seq: bundle.revoked_before_seq,
            cert: bundle.cert.as_ref().map(Into::into),
            spk: Some(spk_from_storage(&bundle.spk)),
            opk: bundle.opk.map(|opk| ClaimedOpkV3 {
                batch_id: opk.batch_id,
                generation,
                leaf_index: opk.merkle_proof.leaf_index,
                leaf_count: opk.merkle_proof.leaf_count,
                opk_id: Bytes::copy_from_slice(&opk.opk_id),
                opk_ek: opk.opk_ek,
                merkle_root: Bytes::copy_from_slice(&opk.merkle_root),
                merkle_proof: opk
                    .merkle_proof
                    .siblings
                    .iter()
                    .map(|sibling| Bytes::copy_from_slice(sibling))
                    .collect(),
                batch_sig: Bytes::copy_from_slice(opk.batch_sig.as_slice()),
            }),
        }
    }

    fn batch_to_storage(batch: PublishedOpkBatch) -> OpkBatchInputV3 {
        OpkBatchInputV3 {
            batch_id: batch.batch_id,
            generation: batch.generation,
            merkle_root: batch.merkle_root,
            batch_sig: batch.batch_signature,
            leaves: batch
                .opks
                .into_iter()
                .map(|leaf| {
                    let ek: Box<[u8]> = leaf.opk_ek;
                    OpkLeafInputV3 {
                        opk_id: leaf.opk_id,
                        opk_ek: Bytes::from(Vec::from(ek)),
                    }
                })
                .collect(),
        }
    }

    /// Validates a client-sent initial message (`id = 0`, `enqueued_at = 0`) for `recipient`.
    pub(crate) fn validate_sent_initial(message: &InitialBodyV3) -> Result<()> {
        message.validate()
    }

    fn stored_initial(
        message: InitialBodyV3,
        recipient: AccountId,
    ) -> Result<StoredInitialMessageV3> {
        validate_sent_initial(&message)?;
        let byte_len =
            u32::try_from(message.encoded_len()).map_err(|_| ErrorKind::LimitExceeded)?;
        let handshake_id = message.handshake_id()?;
        let first = message.first_message.ok_or(ErrorKind::Malformed)?;
        Ok(StoredInitialMessageV3 {
            id: 0,
            enqueued_at: 0,
            version: message.version,
            sender_account_id: account_id(&message.sender_account_id)?,
            recipient_account_id: recipient,
            handshake_id,
            manifest_digest: fixed(&message.manifest_digest)?,
            spk_id: fixed(&message.spk_id)?,
            ct_spk: message.ct_spk,
            opk_id: (!message.opk_id.is_empty())
                .then(|| fixed(&message.opk_id))
                .transpose()?,
            ct_opk: (!message.ct_opk.is_empty()).then_some(message.ct_opk),
            ek_a1: message.ek_a1,
            first_header: first.header.clone(),
            first_content: first.content.clone(),
            byte_len,
        })
    }

    fn initial_from_storage(message: StoredInitialMessageV3) -> ListedInitialV3 {
        InitialBodyV3 {
            version: message.version,
            sender_account_id: Bytes::copy_from_slice(message.sender_account_id.as_bytes()),
            manifest_digest: Bytes::copy_from_slice(&message.manifest_digest),
            spk_id: Bytes::copy_from_slice(&message.spk_id),
            ct_spk: message.ct_spk,
            opk_id: message
                .opk_id
                .map_or_else(Bytes::new, |id| Bytes::copy_from_slice(&id)),
            ct_opk: message.ct_opk.unwrap_or_default(),
            ek_a1: message.ek_a1,
            first_message: Some(EncryptedMessage {
                header: message.first_header,
                content: message.first_content,
            }),
        }
        .delivered(message.id, message.enqueued_at)
    }

    /// Pre-checks a submitted certificate against the stored one before any expensive
    /// verification: same root key, no rollback, no equivocation at the same `cert_seq`.
    /// Returns whether it is the very certificate already stored (and so already verified).
    fn precheck_against_stored(
        cert: &pq_identity::DelegationCert,
        cert_digest: &[u8; pq_identity::CERT_DIGEST_LENGTH],
        stored: Option<&IdentityCertRecord>,
    ) -> Result<bool> {
        let Some(stored) = stored else {
            return Ok(false);
        };
        let pin =
            pq_identity::CertPin::new(stored.root_pk, stored.cert_seq, stored.cert_body_digest)?;
        pin.check_live(cert)?;
        Ok(bool::from(
            stored.cert.cert_digest().as_slice().ct_eq(cert_digest),
        ))
    }

    impl<S> HandshakeV3Server<S> {
        fn verify_spk_update(
            &self,
            update: &SpkUpdate,
            manifest: &CapabilityManifestV3,
            op_pk: &OpPublicKey,
            account_id: &AccountId,
        ) -> Result<SpkPublishV3> {
            let manifest_spk_id: [u8; PREKEY_ID_LENGTH] = fixed(&manifest.spk_id)?;
            match update {
                SpkUpdate::Install(install) => {
                    let spk = install.spk.as_ref().ok_or(ErrorKind::Malformed)?;
                    let spk = PublishedSpk::try_from(spk)?;
                    if spk.generation != manifest.generation
                        || !bool::from(spk.spk_id.as_slice().ct_eq(&manifest_spk_id))
                    {
                        return Err(ErrorKind::Malformed.into());
                    }
                    spk.verify(op_pk, account_id)?;
                    let initial_opk_batch = match &install.initial_opk_batch {
                        Some(batch) => {
                            if batch.leaves.len() > self.limits.max_live_opks {
                                return Err(ErrorKind::LimitExceeded.into());
                            }
                            let batch = PublishedOpkBatch::try_from(batch)?;
                            if batch.generation != manifest.generation {
                                return Err(ErrorKind::Malformed.into());
                            }
                            batch.verify(op_pk, account_id)?;
                            Some(batch_to_storage(batch))
                        }
                        None => None,
                    };
                    let spk_ek: Box<[u8]> = spk.spk_ek;
                    Ok(SpkPublishV3::Install {
                        spk: StoredSpkV3 {
                            generation: spk.generation,
                            spk_id: spk.spk_id,
                            spk_ek: Bytes::from(Vec::from(spk_ek)),
                            spk_sig: spk.signature,
                        },
                        initial_opk_batch,
                    })
                }
                SpkUpdate::Resign(resign) => {
                    if resign.batch_resignatures.len() > self.limits.max_batch_resignatures {
                        return Err(ErrorKind::LimitExceeded.into());
                    }
                    let spk_ek: Box<[u8; ML_KEM_1024_EK_LENGTH]> = boxed(&resign.spk_ek)?;
                    let spk = PublishedSpk {
                        generation: manifest.generation,
                        spk_id: pq_identity::spk_id(spk_ek.as_slice())?,
                        spk_ek,
                        signature: op_signature(&resign.spk_sig)?,
                    };
                    if !bool::from(spk.spk_id.as_slice().ct_eq(&manifest_spk_id)) {
                        return Err(ErrorKind::Malformed.into());
                    }
                    spk.verify(op_pk, account_id)?;
                    let mut seen = HashSet::with_capacity(resign.batch_resignatures.len());
                    let mut batch_resignatures = Vec::with_capacity(seen.capacity());
                    for batch in &resign.batch_resignatures {
                        let resigned: ResignedOpkBatch = batch.to_resigned(manifest.generation)?;
                        if !seen.insert(resigned.batch_id) {
                            return Err(ErrorKind::Malformed.into());
                        }
                        resigned.verify(op_pk, account_id)?;
                        batch_resignatures.push(OpkBatchResignV3 {
                            generation: resigned.generation,
                            leaf_count: resigned.leaf_count,
                            batch_id: resigned.batch_id,
                            merkle_root: resigned.merkle_root,
                            batch_sig: resigned.batch_signature,
                        });
                    }
                    Ok(SpkPublishV3::KeepAndResign {
                        spk_sig: spk.signature,
                        batch_resignatures,
                    })
                }
            }
        }
    }

    impl<S: LocalHandshakeStoreV3> LocalHandshakeV3 for HandshakeV3Server<S> {
        async fn get_server_info_v3(
            &self,
            _request: GetServerInfoV3Request,
        ) -> Result<GetServerInfoV3Response> {
            Ok(GetServerInfoV3Response {
                server_id: self.server_id.as_str().to_owned(),
                protocol_version: PROTOCOL_VERSION,
                server_time: self.clock.now(),
            })
        }

        async fn get_manifest_v3(
            &self,
            request: GetManifestV3Request,
        ) -> Result<GetManifestV3Response> {
            let account_id = account_id(&request.account_id)?;
            check_safe_integer(request.known_cert_seq)?;
            check_safe_integer(request.requested_cert_seq)?;
            let view = self
                .store
                .get_manifest_v3(
                    &account_id,
                    (request.known_cert_seq != 0).then_some(request.known_cert_seq),
                    (request.requested_cert_seq != 0).then_some(request.requested_cert_seq),
                    self.clock.now(),
                )
                .await?
                .ok_or(ErrorKind::NotFound)?;
            Ok(GetManifestV3Response {
                manifest: Some(manifest_from_storage(&view.manifest)),
                cert_seq: view.cert_seq,
                revoked_before_seq: view.revoked_before_seq,
                cert: view.cert.as_ref().map(Into::into),
                requested_cert: view.requested_cert.map(|requested| RequestedCertV3 {
                    cert: Some((&requested.cert).into()),
                    superseded_at: requested.superseded_at.unwrap_or(0),
                }),
            })
        }

        async fn get_own_state_v3(
            &self,
            request: GetOwnStateV3Request,
        ) -> Result<GetOwnStateV3Response> {
            let id = (!request.operation_id.is_empty())
                .then(|| fixed(&request.operation_id))
                .transpose()?;
            let claimed_account = account_id(&request.account_id)?;
            let _guard = self.gate.lock(claimed_account).await;
            let account = authenticate(
                &self.store,
                &request,
                self.server_id.as_str(),
                self.clock.now(),
            )
            .await?;
            Ok(self
                .store
                .get_own_state_v3(&account, request.cert_seq, id)
                .await?)
        }

        async fn claim_bundle_v3(
            &self,
            request: ClaimBundleV3Request,
        ) -> Result<ClaimBundleV3Response> {
            let account_id = account_id(&request.account_id)?;
            check_safe_integer(request.known_cert_seq)?;
            let bundle = self
                .store
                .claim_bundle_v3(
                    &account_id,
                    (request.known_cert_seq != 0).then_some(request.known_cert_seq),
                    self.clock.now(),
                )
                .await?
                .ok_or(ErrorKind::NotFound)?;
            Ok(bundle_from_storage(bundle))
        }

        async fn list_initial_messages_v3(
            &self,
            request: ListInitialMessagesV3Request,
        ) -> Result<ListInitialMessagesV3Response> {
            let max_bytes = match request.max_bytes {
                0 => MAX_LIST_INITIAL_BYTES,
                requested if (requested as usize) < MIN_LIST_INITIAL_BYTES => {
                    return Err(ErrorKind::Malformed.into());
                }
                requested => (requested as usize).min(MAX_LIST_INITIAL_BYTES),
            };
            check_safe_integer(request.after_id)?;
            let claimed_account = account_id(&request.account_id)?;
            let _guard = self.gate.lock(claimed_account).await;
            let now = self.clock.now();
            let account_id =
                authenticate(&self.store, &request, self.server_id.as_str(), now).await?;
            let page = self
                .store
                .list_initial_messages_v3(&account_id, request.after_id, max_bytes, now)
                .await?;
            Ok(ListInitialMessagesV3Response {
                messages: page
                    .messages
                    .into_iter()
                    .map(initial_from_storage)
                    .collect(),
                has_more: page.has_more,
                required_bytes: page.required_bytes,
            })
        }

        async fn ack_initial_messages_v3(
            &self,
            request: AckInitialMessagesV3Request,
        ) -> Result<AckInitialMessagesV3Response> {
            if request.ids.len() > self.limits.max_ack_ids {
                return Err(ErrorKind::LimitExceeded.into());
            }
            for &id in &request.ids {
                check_positive_safe_integer(id)?;
            }
            let claimed_account = account_id(&request.account_id)?;
            let _guard = self.gate.lock(claimed_account).await;
            let now = self.clock.now();
            let account_id =
                authenticate(&self.store, &request, self.server_id.as_str(), now).await?;
            let deleted = self
                .store
                .ack_initial_messages_v3(&account_id, &request.ids, now)
                .await?;
            Ok(AckInitialMessagesV3Response {
                deleted: u32::try_from(deleted).unwrap_or(u32::MAX),
            })
        }

        async fn send_initial_v3(
            &self,
            request: SendInitialV3Request,
        ) -> Result<SendInitialV3Response> {
            let recipient = account_id(&request.recipient_account_id)?;
            let message = request.message.ok_or(ErrorKind::Malformed)?;
            let stored = stored_initial(message, recipient)?;
            match self
                .store
                .store_initial_v3(stored, self.limits.max_initial_messages, self.clock.now())
                .await?
            {
                storage::InitialDispositionV3::Added { id, enqueued_at } => {
                    Ok(SendInitialV3Response { id, enqueued_at })
                }
                storage::InitialDispositionV3::InboxFull => Err(ErrorKind::LimitExceeded.into()),
            }
        }

        async fn publish_v3(&self, request: PublishV3Request) -> Result<PublishV3Response> {
            let now = self.clock.now();
            // Cheap request checks.
            verify_audience(&request.audience, self.server_id.as_str())?;
            let account_id = account_id(&request.account_id)?;
            check_recent(request.timestamp, now)?;
            // Parse the 50 KiB delegation certificate and compute its digests once per request.
            let cert = pq_identity::DelegationCert::try_from(
                request.cert.as_ref().ok_or(ErrorKind::Malformed)?,
            )?;
            let manifest = request.manifest.as_ref().ok_or(ErrorKind::Malformed)?;
            let update = request.spk_update.as_ref().ok_or(ErrorKind::Malformed)?;
            let notify_key: Zeroizing<[u8; NOTIFY_KEY_LENGTH]> =
                Zeroizing::new(fixed(&request.notify_key)?);
            if cert.cert_seq() != request.cert_seq || request.signature.len() != OP_SIGNATURE_LENGTH
            {
                return Err(ErrorKind::Malformed.into());
            }

            // Cheap certificate checks, then the pin against the stored certificate, strictly
            // before any SLH-DSA work.
            check_delegation_cert_cheap(&cert, &account_id, now)?;
            let cert_digest = cert.cert_digest();
            let cert_body_digest = cert.cert_body_digest();
            let stored = self.store.get_identity_cert(&account_id).await?;
            let already_verified = precheck_against_stored(&cert, &cert_digest, stored.as_ref())?;
            drop(stored);

            // Compute manifest digest and effect digest once and reuse them for request signature
            // verification and storage commit.
            let manifest_digest = manifest.digest()?;
            let effect_digest =
                request.effect_digest_with_parts(&cert_body_digest, &manifest_digest)?;
            let op_pk = cert.op_public_key();
            let input = request.signing_input_with_digests(&cert_digest, &effect_digest)?;
            op_pk
                .verify(PUBLISH_CONTEXT, &input, &request.signature)
                .map_err(|e| Error::new(ErrorKind::InvalidSignature, e))?;
            drop(input);
            manifest.verify(&op_pk, self.server_id.as_str(), &account_id)?;
            if manifest.cert_seq != cert.cert_seq() {
                return Err(ErrorKind::Malformed.into());
            }
            let spk_update = self.verify_spk_update(update, manifest, &op_pk, &account_id)?;

            // Finally the delegation certificate's SLH-DSA-SHA2-256f signature, unless this very
            // certificate is already stored or cached as verified.
            if !already_verified {
                let cache = self.cert_cache.as_deref();
                if !cache.is_some_and(|cache| cache.contains(&cert_digest)) {
                    cert.verify_signature()?;
                    if let Some(cache) = cache {
                        cache.insert(cert_digest);
                    }
                }
            }

            let record = PublishV3Record {
                mutation: storage::owner::MutationStamp {
                    operation_id: fixed(&request.operation_id)?,
                    effect_digest,
                    expected_base: request.expected_base.ok_or(ErrorKind::Malformed)?,
                },
                cert,
                manifest: manifest_to_storage(manifest)?,
                spk_update,
                compromise_revoke: request.compromise_revoke,
                notify_key,
                timestamp: request.timestamp,
            };
            drop(request);
            // Serialize commit under the account gate so a credential rotation cannot interleave
            // between another handler's authentication and its storage operation.
            let _guard = self.gate.lock(account_id).await;
            let commit_now = self.clock.now();
            match self.store.publish_v3(record, commit_now).await? {
                PublishV3Status::Stored(receipt) => Ok(*receipt),
                PublishV3Status::CertRollback | PublishV3Status::CertEquivocation => {
                    Err(ErrorKind::CertEquivocation.into())
                }
                PublishV3Status::ManifestExpired => Err(ErrorKind::StaleTimestamp.into()),
                PublishV3Status::CertExpired => Err(ErrorKind::CertExpired.into()),
                PublishV3Status::StaleManifestSeq | PublishV3Status::StaleBatchId => {
                    Err(ErrorKind::StaleVersion.into())
                }
                PublishV3Status::ReusedNotifyKey
                | PublishV3Status::InvalidRevocation
                | PublishV3Status::InvalidSpkTransition
                | PublishV3Status::MissingBatchResign
                | PublishV3Status::BatchResignMismatch
                | PublishV3Status::InvalidOpkBatch => Err(ErrorKind::Malformed.into()),
            }
        }

        async fn refill_prekeys_v3(
            &self,
            request: RefillPrekeysV3Request,
        ) -> Result<RefillPrekeysV3Response> {
            let claimed_account = account_id(&request.account_id)?;
            let _guard = self.gate.lock(claimed_account).await;
            let now = self.clock.now();
            let (account_id, record) =
                authenticate_record(&self.store, &request, self.server_id.as_str(), now).await?;
            let batch =
                PublishedOpkBatch::try_from(request.batch.as_ref().ok_or(ErrorKind::Malformed)?)?;
            batch.verify(&record.op_pk, &account_id)?;
            drop(record);
            let status = self
                .store
                .refill_prekeys_v3(
                    RefillPrekeysV3Record {
                        mutation: storage::owner::MutationStamp {
                            operation_id: fixed(&request.operation_id)?,
                            effect_digest: request.effect_digest()?,
                            expected_base: request.expected_base.ok_or(ErrorKind::Malformed)?,
                        },
                        cert_seq: request.cert_seq,
                        account_id,
                        batch: batch_to_storage(batch),
                        max_live_opks: self.limits.max_live_opks,
                        timestamp: request.timestamp,
                    },
                    now,
                )
                .await?;
            match status {
                RefillV3Status::Stored(receipt) => Ok(*receipt),
                RefillV3Status::StaleCertSeq => Err(ErrorKind::StaleCertSeq.into()),
                RefillV3Status::NotFound => Err(ErrorKind::NotFound.into()),
                RefillV3Status::StaleGeneration | RefillV3Status::StaleBatchId => {
                    Err(ErrorKind::StaleVersion.into())
                }
                RefillV3Status::DuplicatePrekey | RefillV3Status::InvalidBatch => {
                    Err(ErrorKind::Malformed.into())
                }
                RefillV3Status::LimitExceeded => Err(ErrorKind::LimitExceeded.into()),
            }
        }
    }
}

#[cfg(test)]
mod tests;
