//! The state of a [`Ratchet`](crate::Ratchet) as protobuf messages, generated from
//! `proto/ratchetx2.proto` (package `ratchetx2.v3`), so other languages can read it.
//!
//! Convert with `proto::Ratchet::from(&ratchet)` and `Ratchet::try_from(&message)`. The messages
//! hold the session's secret keys and `ML-KEM-1024` decapsulation seeds, so keep them secret:
//! they are zeroized on drop, and their [`Debug`](fmt::Debug) shows no secret material.

use core::fmt;

use crate::error::MalformedState;

include!(concat!(env!("OUT_DIR"), "/ratchetx2.v3.rs"));

impl fmt::Debug for Ratchet {
    /// Shows metadata only, never keys or seeds.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ratchet")
            .field("pending_kem_step", &self.pending_kem_step)
            .field("has_sending_chain", &self.sending_chain.is_some())
            .field("has_receiving_chain", &self.receiving_chain.is_some())
            .field("retained_dk_seeds", &self.retained_dk_seeds.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for SendingChain {
    /// Shows metadata only, never chain or header keys.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendingChain")
            .field("message_number", &self.message_number)
            .field("previous_chain_length", &self.previous_chain_length)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ReceivingChain {
    /// Shows metadata only, never chain or header keys.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceivingChain")
            .field("message_number", &self.message_number)
            .field("previous_chain_length", &self.previous_chain_length)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for RetainedDkSeed {
    /// Shows no seed bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetainedDkSeed").finish_non_exhaustive()
    }
}

impl fmt::Debug for PeerEncapsulationKey {
    /// Shows length only, never key bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerEncapsulationKey")
            .field("ek_len", &self.ek.len())
            .finish_non_exhaustive()
    }
}

/// Read a fixed-length key/digest/identifier field, which must be exact `N` bytes.
pub(crate) fn key<const N: usize>(bytes: &[u8]) -> Result<[u8; N], MalformedState> {
    bytes.try_into().map_err(|_| MalformedState)
}
