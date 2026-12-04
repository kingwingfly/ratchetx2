//! Pure post-quantum (`ML-KEM-1024`) every-turn causal Double Ratchet.
//!
//! Additional overview and examples live in [`document`].
#![deny(
    missing_docs,
    rustdoc::broken_intra_doc_links,
    elided_lifetimes_in_paths
)]
#![cfg_attr(docsrs, feature(doc_cfg))]

pub mod document;
pub mod error;
pub mod key;
#[cfg(feature = "prost")]
pub mod proto;
pub mod ratchet;

pub use error::{CryptoError, MalformedState, RatchetError};
pub use key::{
    ChainKey, EK_ID_LENGTH, EPOCH_ID_LENGTH, EkId, EpochId, HeaderKey, KEM_CT_LENGTH,
    KEM_EK_LENGTH, KEM_SEED_LENGTH, KEM_SHARED_SECRET_LENGTH, KEY_LENGTH, KemEncapsulationKey,
    KemSeed, KemSharedSecret, MessageKey, RootKey, ek_id, epoch_id, initial_epoch_id,
};
pub use ratchet::{
    MAX_RECENT_PEER_EK_IDS, MAX_RETAINED_DK_SEEDS, MAX_SKIP, PendingReceive, PendingSend, Ratchet,
    RatchetHeader, ReceiveCommit, SendStep, SkipLimit, SkippedChainKeys,
};
