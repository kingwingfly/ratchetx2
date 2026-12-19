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
#[derive(Clone, Default, zeroize::Zeroize)]
pub struct BoundedState<M> {
    inner: M,
    decoded_bytes: usize,
}

impl<M> BoundedState<M> {
    /// Wrap generated state fields.
    pub fn new(fields: M) -> Self {
        Self {
            inner: fields,
            decoded_bytes: 0,
        }
    }
}

impl<M: fmt::Debug> fmt::Debug for BoundedState<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("BoundedState").field(&self.inner).finish()
    }
}

impl<M: PartialEq> PartialEq for BoundedState<M> {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl<M: Eq> Eq for BoundedState<M> {}

impl<M: zeroize::ZeroizeOnDrop> zeroize::ZeroizeOnDrop for BoundedState<M> {}

impl<M> core::ops::Deref for BoundedState<M> {
    type Target = M;
    fn deref(&self) -> &M {
        &self.inner
    }
}

impl<M> core::ops::DerefMut for BoundedState<M> {
    fn deref_mut(&mut self) -> &mut M {
        &mut self.inner
    }
}

// prost 0.14 exposes this constructor for custom Message implementations.
#[allow(deprecated)]
impl<M: prost::Message> prost::Message for BoundedState<M> {
    fn encode_raw(&self, buf: &mut impl prost::bytes::BufMut) {
        self.inner.encode_raw(buf);
    }
    fn encoded_len(&self) -> usize {
        self.inner.encoded_len()
    }
    fn clear(&mut self) {
        self.inner.clear();
        self.decoded_bytes = 0;
    }
    fn merge_field(
        &mut self,
        tag: u32,
        wire_type: prost::encoding::WireType,
        buf: &mut impl prost::bytes::Buf,
        ctx: prost::encoding::DecodeContext,
    ) -> Result<(), prost::DecodeError> {
        let prior = if self.decoded_bytes == 0 {
            self.inner.encoded_len()
        } else {
            self.decoded_bytes
        };
        let key_len = prost::encoding::key_len(tag);
        let Some(remaining) = MAX_STATE_BYTES.checked_sub(prior.saturating_add(key_len)) else {
            return Err(prost::DecodeError::new("encoded state exceeds 256 KiB"));
        };
        let before = buf.remaining().min(remaining);
        let mut limited = prost::bytes::Buf::take(&mut *buf, remaining);
        let result = self.inner.merge_field(tag, wire_type, &mut limited, ctx);
        let consumed = before.saturating_sub(prost::bytes::Buf::remaining(&limited));
        self.decoded_bytes = prior.saturating_add(key_len).saturating_add(consumed);
        result
    }
    fn merge(&mut self, mut buf: impl prost::bytes::Buf) -> Result<(), prost::DecodeError> {
        let prior = self.decoded_bytes.max(self.inner.encoded_len());
        let incoming = buf.remaining();
        let Some(total) = prior.checked_add(incoming) else {
            return Err(prost::DecodeError::new("encoded state exceeds 256 KiB"));
        };
        if total > MAX_STATE_BYTES {
            return Err(prost::DecodeError::new("encoded state exceeds 256 KiB"));
        }
        let result = self.inner.merge(&mut buf);
        let consumed = incoming.saturating_sub(buf.remaining());
        self.decoded_bytes = prior.saturating_add(consumed);
        result?;
        if self.inner.encoded_len() > MAX_STATE_BYTES {
            return Err(prost::DecodeError::new("encoded state exceeds 256 KiB"));
        }
        Ok(())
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

#[cfg(test)]
mod tests {
    use prost::Message as _;

    use super::*;

    #[test]
    fn repeated_merge_and_length_delimited_merge_enforce_cumulative_budget() {
        let mut half = Ratchet::default();
        half.retained_dk_seeds
            .extend((0..2000).map(|i| RetainedDkSeed {
                id: vec![(i & 0xff) as u8; 16],
                seed: vec![0xAA; 64],
            }));
        let chunk = half.encode_to_vec();
        assert!(chunk.len() > MAX_STATE_BYTES / 2);
        assert!(chunk.len() <= MAX_STATE_BYTES);

        let mut acc = Ratchet::default();
        acc.merge(chunk.as_slice()).unwrap();
        assert!(acc.merge(chunk.as_slice()).is_err());

        let delimited = half.encode_length_delimited_to_vec();
        let mut acc2 = Ratchet::default();
        acc2.merge_length_delimited(delimited.as_slice()).unwrap();
        assert!(acc2.merge_length_delimited(delimited.as_slice()).is_err());

        // Unknown fields and overwritten singular fields also count toward cumulative wire budget,
        // both across repeated `merge` calls and inside embedded `merge_field` decoding.
        let mut unknown_chunk = Vec::new();
        prost::encoding::bytes::encode(999, &vec![0x55; 150 * 1024], &mut unknown_chunk);
        let mut acc3 = Ratchet::default();
        acc3.merge(unknown_chunk.as_slice()).unwrap();
        assert_eq!(acc3.encoded_len(), 0);
        assert!(acc3.merge(unknown_chunk.as_slice()).is_err());

        let mut singular_chunk = Vec::new();
        prost::encoding::bytes::encode(1, &vec![0x77; 150 * 1024], &mut singular_chunk);
        let mut acc4 = Ratchet::default();
        acc4.merge(singular_chunk.as_slice()).unwrap();
        assert!(acc4.merge(singular_chunk.as_slice()).is_err());

        #[derive(prost::Message)]
        struct Wrapper {
            #[prost(message, optional, tag = "1")]
            ratchet: Option<Ratchet>,
        }
        let mut embedded = Vec::new();
        let mut payload = unknown_chunk.clone();
        payload.extend_from_slice(&unknown_chunk);
        prost::encoding::bytes::encode(1, &payload, &mut embedded);
        assert!(Wrapper::decode(embedded.as_slice()).is_err());

        // `clear()` resets cumulative wire budget.
        acc3.clear();
        acc3.merge(unknown_chunk.as_slice()).unwrap();
    }
}
