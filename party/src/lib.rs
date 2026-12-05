#![doc = include_str!("../README.md")]
#![deny(
    missing_docs,
    rustdoc::broken_intra_doc_links,
    elided_lifetimes_in_paths
)]

pub mod error;
mod message;
pub mod party;

/// The wire message format, generated from `proto/party.proto` (package `party.v3`), and with
/// the `prost` feature the party's state, from `proto/party_state.proto`, zeroized on drop.
pub mod proto {
    mod fields {
        include!(concat!(env!("OUT_DIR"), "/party.v3.rs"));
    }

    pub use crate::message::EncryptedMessage;
    pub use fields::Header;
    #[cfg(feature = "prost")]
    pub(crate) use fields::Party as PartyFields;
    #[cfg(feature = "prost")]
    pub use fields::{EvictedRange, MessageKey, SkippedChain};
    #[cfg(feature = "prost")]
    /// Party state with a 256 KiB top-level protobuf decode budget.
    pub type Party = ratchetx2::proto::BoundedState<fields::Party>;

    #[cfg(feature = "prost")]
    mod state {
        use core::fmt;

        use super::fields::{MessageKey, Party, SkippedChain};

        impl fmt::Debug for Party {
            /// Shows metadata only, never keys.
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct("Party")
                    .field("has_ratchet", &self.ratchet.is_some())
                    .field("skipped_chains", &self.skipped_chains.len())
                    .field("associated_data_len", &self.associated_data.len())
                    .finish_non_exhaustive()
            }
        }

        impl fmt::Debug for SkippedChain {
            /// Shows metadata only, never header or message keys.
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct("SkippedChain")
                    .field("message_keys", &self.message_keys.len())
                    .field("age", &self.age)
                    .finish_non_exhaustive()
            }
        }

        impl fmt::Debug for MessageKey {
            /// Shows message number only, never key bytes.
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct("MessageKey")
                    .field("message_number", &self.message_number)
                    .finish_non_exhaustive()
            }
        }
    }
}

pub use party::{
    AssociatedData, MAX_ASSOCIATED_DATA_LEN, MAX_HEADER_SIZE, MAX_SKIP, MAX_SKIPPED_CHAINS, Party,
    SKIP_MAX,
};
pub use proto::EncryptedMessage;
