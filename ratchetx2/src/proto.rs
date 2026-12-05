//! The state of a [`Ratchet`](crate::Ratchet) as protobuf messages, generated from
//! `proto/ratchetx2.proto` (package `ratchetx2.v3`), so other languages can read it.
//!
//! Convert with `proto::Ratchet::from(&ratchet)` and `Ratchet::try_from(&message)`. The messages
//! hold the session's secret keys and `ML-KEM-1024` decapsulation seeds, so keep them secret:
//! they are zeroized on drop, and their [`Debug`](fmt::Debug) shows no secret material.

use core::fmt;
use zeroize::Zeroize;

use crate::error::MalformedState;

mod fields {
    include!(concat!(env!("OUT_DIR"), "/ratchetx2.v3.rs"));
}

pub(crate) use fields::Ratchet as RatchetFields;
pub use fields::{PeerEncapsulationKey, ReceivingChain, RetainedDkSeed, SendingChain};

/// Ratchet state with a bounded top-level protobuf decoder.
pub type Ratchet = BoundedState<fields::Ratchet>;

/// Maximum encoded size of a standalone ratchet or party state.
pub const MAX_STATE_BYTES: usize = 256 * 1024;

/// A generated persistence message with a byte budget at its protobuf decode entry points.
#[derive(Clone, Default, Debug, PartialEq, Eq, zeroize::Zeroize)]
pub struct BoundedState<M>(M);

impl<M> BoundedState<M> {
    /// Wrap generated state fields.
    pub fn new(fields: M) -> Self {
        Self(fields)
    }
}

impl<M: zeroize::ZeroizeOnDrop> zeroize::ZeroizeOnDrop for BoundedState<M> {}

impl<M> core::ops::Deref for BoundedState<M> {
    type Target = M;
    fn deref(&self) -> &M {
        &self.0
    }
}

impl<M> core::ops::DerefMut for BoundedState<M> {
    fn deref_mut(&mut self) -> &mut M {
        &mut self.0
    }
}

// prost 0.14 exposes this constructor for custom Message implementations.
#[allow(deprecated)]
impl<M: prost::Message> prost::Message for BoundedState<M> {
    fn encode_raw(&self, buf: &mut impl prost::bytes::BufMut) {
        self.0.encode_raw(buf);
    }
    fn encoded_len(&self) -> usize {
        self.0.encoded_len()
    }
    fn clear(&mut self) {
        self.0.clear();
    }
    fn merge_field(
        &mut self,
        tag: u32,
        wire_type: prost::encoding::WireType,
        buf: &mut impl prost::bytes::Buf,
        ctx: prost::encoding::DecodeContext,
    ) -> Result<(), prost::DecodeError> {
        self.0.merge_field(tag, wire_type, buf, ctx)
    }
    fn merge(&mut self, buf: impl prost::bytes::Buf) -> Result<(), prost::DecodeError> {
        if buf.remaining() > MAX_STATE_BYTES {
            return Err(prost::DecodeError::new("encoded state exceeds 256 KiB"));
        }
        self.0.merge(buf)
    }
    fn merge_length_delimited(
        &mut self,
        mut buf: impl prost::bytes::Buf,
    ) -> Result<(), prost::DecodeError> {
        let len = prost::decode_length_delimiter(&mut buf)?;
        if len > buf.remaining() {
            return Err(prost::DecodeError::new("truncated state"));
        }
        self.merge(buf.take(len))
    }
}

impl fmt::Debug for fields::Ratchet {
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
