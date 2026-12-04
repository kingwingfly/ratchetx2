//! [`LocalPrekeys`](crate::LocalPrekeys) as protobuf messages, generated from `proto/x3dh.proto`
//! (package `x3dh.v3`), for portable persistence.
//!
//! Convert with `proto::LocalPrekeys::from(&prekeys)` and `LocalPrekeys::try_from(&message)`.
//! Every message holds or transitively holds secret `ML-KEM-1024` seeds: all generated structs
//! derive `Zeroize` + `ZeroizeOnDrop`, and their manual `Debug` implementations redact all key
//! material.

use core::fmt;

include!(concat!(env!("OUT_DIR"), "/x3dh.v3.rs"));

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
