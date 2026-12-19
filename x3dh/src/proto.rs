//! [`LocalPrekeys`](crate::LocalPrekeys) as protobuf messages, generated from `proto/x3dh.proto`
//! (package `x3dh.v3`), for portable persistence.
//!
//! Convert with `proto::LocalPrekeys::from(&prekeys)` and `LocalPrekeys::try_from(&message)`.
//! Every message holds or transitively holds secret `ML-KEM-1024` seeds: all generated structs
//! derive `Zeroize` + `ZeroizeOnDrop`, and their manual `Debug` implementations redact all key
//! material.

use core::fmt;

mod fields {
    include!(concat!(env!("OUT_DIR"), "/x3dh.v3.rs"));
}
pub use fields::{Generation, OpkBatch, PrekeySecret};
use prost::{
    Message,
    bytes::{Buf, BufMut},
    encoding::{self, DecodeContext, WireType},
};

/// Eight MiB accommodates three full generations of signed batches and replay digests.
pub const MAX_STATE_BYTES: usize = 8 * 1024 * 1024;

/// Persisted prekey inventory with a bounded protobuf decoder.
#[derive(Default, Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct LocalPrekeys {
    /// Retained generations, oldest first.
    pub generations: Vec<Generation>,
    /// Next OPK batch identifier, or zero when unset.
    pub next_batch_id: u64,
    decoded_bytes: usize,
}

impl LocalPrekeys {
    /// Construct a persisted prekey inventory message from its fields.
    pub fn new(generations: Vec<Generation>, next_batch_id: u64) -> Self {
        Self {
            generations,
            next_batch_id,
            decoded_bytes: 0,
        }
    }
}

impl PartialEq for LocalPrekeys {
    fn eq(&self, other: &Self) -> bool {
        self.generations == other.generations && self.next_batch_id == other.next_batch_id
    }
}

impl Eq for LocalPrekeys {}

#[allow(deprecated)]
impl Message for LocalPrekeys {
    fn encode_raw(&self, buf: &mut impl BufMut) {
        encoding::message::encode_repeated(1, &self.generations, buf);
        if self.next_batch_id != 0 {
            encoding::uint64::encode(2, &self.next_batch_id, buf);
        }
    }
    fn encoded_len(&self) -> usize {
        let generations = encoding::message::encoded_len_repeated(1, &self.generations);
        if self.next_batch_id == 0 {
            generations
        } else {
            generations + encoding::uint64::encoded_len(2, &self.next_batch_id)
        }
    }
    fn clear(&mut self) {
        *self = Self::default();
    }
    fn merge_field(
        &mut self,
        tag: u32,
        wire: WireType,
        buf: &mut impl Buf,
        ctx: DecodeContext,
    ) -> Result<(), prost::DecodeError> {
        // Prost calls merge_field directly for embedded messages. Limit its view of the
        // parent buffer without charging unrelated fields which follow this state.
        if tag == 1 && self.generations.len() >= crate::MAX_STORED_GENERATIONS {
            return Err(prost::DecodeError::new("too many prekey generations"));
        }
        let prior = if self.decoded_bytes == 0 {
            self.encoded_len()
        } else {
            self.decoded_bytes
        };
        let key_len = encoding::key_len(tag);
        let Some(remaining) = MAX_STATE_BYTES.checked_sub(prior.saturating_add(key_len)) else {
            return Err(prost::DecodeError::new("prekey state exceeds 8 MiB"));
        };
        let before = buf.remaining().min(remaining);
        let mut field = buf.take(remaining);
        let result = match tag {
            1 => encoding::message::merge_repeated(wire, &mut self.generations, &mut field, ctx),
            2 => encoding::uint64::merge(wire, &mut self.next_batch_id, &mut field, ctx),
            _ => encoding::skip_field(wire, tag, &mut field, ctx),
        };
        let consumed = before.saturating_sub(field.remaining());
        self.decoded_bytes = prior.saturating_add(key_len).saturating_add(consumed);
        result
    }
    fn merge(&mut self, mut buf: impl Buf) -> Result<(), prost::DecodeError> {
        let prior = self.decoded_bytes.max(self.encoded_len());
        let incoming = buf.remaining();
        let Some(total) = prior.checked_add(incoming) else {
            return Err(prost::DecodeError::new("prekey state exceeds 8 MiB"));
        };
        if total > MAX_STATE_BYTES {
            return Err(prost::DecodeError::new("prekey state exceeds 8 MiB"));
        }
        let ctx = DecodeContext::default();
        while buf.has_remaining() {
            let (tag, wire) = encoding::decode_key(&mut buf)?;
            self.merge_field(tag, wire, &mut buf, ctx.clone())?;
        }
        let consumed = incoming.saturating_sub(buf.remaining());
        self.decoded_bytes = self.decoded_bytes.max(prior.saturating_add(consumed));
        if self.encoded_len() > MAX_STATE_BYTES {
            return Err(prost::DecodeError::new("prekey state exceeds 8 MiB"));
        }
        Ok(())
    }
    fn merge_length_delimited(&mut self, mut buf: impl Buf) -> Result<(), prost::DecodeError> {
        let len = prost::decode_length_delimiter(&mut buf)?;
        if len > buf.remaining() {
            return Err(prost::DecodeError::new("truncated prekey state"));
        }
        self.merge(buf.take(len))
    }
}

impl fmt::Debug for LocalPrekeys {
    /// Redacts all key material.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalPrekeys")
            .field("generations", &self.generations.len())
            .field("next_batch_id", &self.next_batch_id)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Generation {
    /// Redacts all key material.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Generation")
            .field("generation", &self.generation)
            .field("opk_batches", &self.opk_batches.len())
            .field(
                "spk_only_replay_digests",
                &self.spk_only_replay_digests.len(),
            )
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for PrekeySecret {
    /// Redacts all key material and seeds.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrekeySecret").finish_non_exhaustive()
    }
}

impl fmt::Debug for OpkBatch {
    /// Redacts all key material.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpkBatch")
            .field("batch_id", &self.batch_id)
            .field("leaf_count", &self.leaf_count)
            .field("remaining_opks", &self.remaining_opks.len())
            .finish_non_exhaustive()
    }
}
