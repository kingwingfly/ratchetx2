//! Two-tier `{active, pending}` `DelegationCert` rotation, prekey publishing (`PublishV3`),
//! non-rotating OPK batch refills (`RefillPrekeysV3`), relay reconciliation (`GetManifestV3`),
//! and `StaleCertSeq` re-sign recovery (§3.2–§3.3).
//!
//! # Browser `slh_signer` Web Worker Flow (Zero Engine Locks Across Signing/RPCs)
//!
//! 1. **Prepare** ([`Client::prepare_cert_rotation`]): read-only; generates a fresh `ML-DSA-87`
//!    operational secret key `op_sk_pending` and `ML-KEM-1024` deniable identity key
//!    `ik_kem_sk_pending`, and builds the canonical 4,252-byte `cert_body_bytes` for
//!    `next_cert_seq = max(local_cert_seq, relay_cert_seq, server_cert_seq) + 1`.
//! 2. **Sign** (outside all locks): pass `cert_body_bytes` to the ephemeral `slh_signer` Web
//!    Worker (`slh_sign_cert`) and assemble with [`PreparedCertRotation::finish_with_signature`],
//!    or in native/tests call [`PreparedCertRotation::sign_with_root`].
//! 3. **Stage** ([`Client::stage_pending_cert`]): re-signs the active SPK and every outstanding
//!    OPK batch Merkle root via [`x3dh::LocalPrekeys::resign_for_rotation`] (never incrementing
//!    SPK `generation` and never evicting retained decapsulation keys), mints a fresh private
//!    32-byte `notify_key`, builds `PublishV3Request` (with `compromise_revoke`), and stores
//!    the mode, candidate, request and predecessor in [`crate::PendingMutation`]. Routine RPCs
//!    use the active key. Persist [`Client::state`] before transmitting.
//! 4. **Transmit** ([`transmit_publish_v3_with`] / [`Client::transmit_publish_v3`]) outside locks.
//! 5. **Commit or Reconcile**: call [`Client::commit_pending_cert`] on ACK,
//!    [`Client::cancel_pending_cert_before_send`] before first transmission, or
//!    [`Client::reconcile_with_manifest_v3`] / [`Client::reconcile_with_server`] after an
//!    ambiguous network failure or `StaleCertSeq`.

mod candidate;
mod publish;
mod reconcile;
mod recovery;
mod refill;

pub use candidate::{
    PreparedCertRotation, SignedCertRotation, prepare_cert_rotation_for_root, prepare_initial_cert,
};
pub use publish::{PreparedCertPublishV3, PreparedPublishV3, transmit_publish_v3_with};
pub use reconcile::ReconcileOutcome;
pub use recovery::CompletedCertRotation;
pub use refill::{PreparedRefillV3, transmit_refill_v3_with};

#[cfg(doc)]
use crate::Client;

use protocol::handshake_v3::{NOTIFY_KEY_LENGTH, new_operation_id};
use zeroize::Zeroizing;

use crate::error::{ErrorKind, Result};

/// Generate a fresh 32-byte random `notify_key`.
pub(crate) fn generate_notify_key() -> Result<Zeroizing<[u8; NOTIFY_KEY_LENGTH]>> {
    let mut key = Zeroizing::new([0u8; NOTIFY_KEY_LENGTH]);
    getrandom::fill(key.as_mut_slice())
        .map_err(|e| crate::Error::new(ErrorKind::RandomnessUnavailable, e))?;
    Ok(key)
}

/// Generate a fresh 16-byte random owner mutation `operation_id`.
pub(super) fn generate_operation_id() -> Result<[u8; 16]> {
    new_operation_id().map_err(|e| crate::Error::new(ErrorKind::RandomnessUnavailable, e))
}
