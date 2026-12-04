//! Error types for the pure ML-KEM-1024 every-turn causal double ratchet.

use thiserror::Error;

/// A cryptographic operation failed, e.g. a malformed ML-KEM-1024 encapsulation key,
/// wrong ciphertext length, or OS RNG failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("crypto error")]
pub struct CryptoError;

/// A persisted ratchet state (`serde` or `prost`) is malformed or violates protocol invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("malformed ratchet state")]
pub struct MalformedState;

/// Errors returned by [`Ratchet`](crate::Ratchet) send/receive operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RatchetError {
    /// A cryptographic operation failed (e.g. malformed ML-KEM key/ciphertext or RNG failure).
    #[error("crypto error")]
    Crypto(#[from] CryptoError),
    /// A `u32` message counter would overflow `u32::MAX`.
    #[error("message counter overflow")]
    CounterOverflow,
    /// Receiving this message would skip more than the caller's allowed maximum.
    #[error("too many skipped messages")]
    TooManySkipped,
    /// The incoming header is malformed, inconsistent with the active epoch, or violates state.
    #[error("invalid ratchet header")]
    InvalidHeader,
    /// The header's message number is strictly behind the current receiving chain cursor.
    #[error("message number already passed on current chain")]
    OutOfOrderMessage,
    /// No active receiving chain is established yet.
    #[error("no active receiving chain")]
    NoReceivingChain,
    /// The ratchet is not expecting a new peer turn (`pending_kem_step == true`).
    #[error("unexpected peer turn transition")]
    UnexpectedTurnTransition,
    /// The header's `target_ek_id` does not match any retained local decapsulation seed.
    #[error("unknown target encapsulation key id")]
    UnknownTargetKey,
}
