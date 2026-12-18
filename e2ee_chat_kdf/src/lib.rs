//! Shared Argon2id KEK derivation with strict parameter bounds for the web client's ephemeral
//! `vault_kdf` Web Worker and native host tests.

use core::fmt;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use zeroize::Zeroizing;

/// Allowed Argon2id memory bounds in KiB (16 MiB ..= 256 MiB).
pub const ARGON2_MEMORY_MIN: u32 = 16 * 1024;
pub const ARGON2_MEMORY_MAX: u32 = 256 * 1024;
/// Default Argon2id memory for new vaults: 64 MiB.
pub const ARGON2_DEFAULT_MEMORY: u32 = 64 * 1024;

/// Allowed Argon2id iteration bounds.
pub const ARGON2_ITERATIONS_MIN: u32 = 1;
pub const ARGON2_ITERATIONS_MAX: u32 = 10;
pub const ARGON2_DEFAULT_ITERATIONS: u32 = 2;

/// Allowed Argon2id parallelism bounds.
pub const ARGON2_PARALLELISM_MIN: u32 = 1;
pub const ARGON2_PARALLELISM_MAX: u32 = 4;
pub const ARGON2_DEFAULT_PARALLELISM: u32 = 1;

/// Allowed Argon2id salt length bounds in bytes.
pub const ARGON2_SALT_MIN: usize = 16;
pub const ARGON2_SALT_MAX: usize = 64;

/// Output KEK length in bytes (256-bit XChaCha20-Poly1305 key).
pub const KEK_LEN: usize = 32;

/// Maximum accepted passphrase length in bytes (1 MiB) to bound memory allocation in the worker.
pub const MAX_PASSPHRASE_BYTES: usize = 1 << 20;

/// Typed errors returned by [`validate_params`] and [`derive_kek`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KdfError {
    /// Passphrase length exceeded [`MAX_PASSPHRASE_BYTES`].
    PassphraseTooLong,
    /// Salt length was outside [`ARGON2_SALT_MIN`]..=[`ARGON2_SALT_MAX`].
    InvalidSaltLength(usize),
    /// Requested memory in KiB was outside [`ARGON2_MEMORY_MIN`]..=[`ARGON2_MEMORY_MAX`].
    InvalidMemoryKib(u32),
    /// Requested iterations were outside [`ARGON2_ITERATIONS_MIN`]..=[`ARGON2_ITERATIONS_MAX`].
    InvalidIterations(u32),
    /// Requested parallelism was outside [`ARGON2_PARALLELISM_MIN`]..=[`ARGON2_PARALLELISM_MAX`].
    InvalidParallelism(u32),
    /// Fallible allocation of the Argon2id working memory matrix failed.
    OutOfMemory,
    /// Underlying Argon2id parameter construction or hashing returned an error.
    DerivationFailed(String),
}

impl KdfError {
    /// Whether this error indicates invalid caller/header parameters rather than runtime failure.
    #[must_use]
    pub const fn is_invalid_params(&self) -> bool {
        matches!(
            self,
            Self::PassphraseTooLong
                | Self::InvalidSaltLength(_)
                | Self::InvalidMemoryKib(_)
                | Self::InvalidIterations(_)
                | Self::InvalidParallelism(_)
        )
    }
}

impl fmt::Display for KdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PassphraseTooLong => write!(f, "passphrase exceeds maximum allowed length"),
            Self::InvalidSaltLength(len) => write!(f, "invalid vault salt length {len}"),
            Self::InvalidMemoryKib(memory_kib) => write!(
                f,
                "Argon2 memory {memory_kib} KiB outside allowed range [{ARGON2_MEMORY_MIN}..={ARGON2_MEMORY_MAX}]"
            ),
            Self::InvalidIterations(iterations) => write!(
                f,
                "Argon2 iterations {iterations} outside allowed range [{ARGON2_ITERATIONS_MIN}..={ARGON2_ITERATIONS_MAX}]"
            ),
            Self::InvalidParallelism(parallelism) => write!(
                f,
                "Argon2 parallelism {parallelism} outside allowed range [{ARGON2_PARALLELISM_MIN}..={ARGON2_PARALLELISM_MAX}]"
            ),
            Self::OutOfMemory => write!(f, "out of memory allocating Argon2 working buffer"),
            Self::DerivationFailed(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for KdfError {}

/// Validate Argon2id KDF parameters BEFORE allocating Argon2id memory.
pub fn validate_params(
    salt_len: usize,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<(), KdfError> {
    if !(ARGON2_SALT_MIN..=ARGON2_SALT_MAX).contains(&salt_len) {
        return Err(KdfError::InvalidSaltLength(salt_len));
    }
    if !(ARGON2_MEMORY_MIN..=ARGON2_MEMORY_MAX).contains(&memory_kib) {
        return Err(KdfError::InvalidMemoryKib(memory_kib));
    }
    if !(ARGON2_ITERATIONS_MIN..=ARGON2_ITERATIONS_MAX).contains(&iterations) {
        return Err(KdfError::InvalidIterations(iterations));
    }
    if !(ARGON2_PARALLELISM_MIN..=ARGON2_PARALLELISM_MAX).contains(&parallelism) {
        return Err(KdfError::InvalidParallelism(parallelism));
    }
    Ok(())
}

/// Derive a temporary 32-byte Argon2id v0x13 KEK from `passphrase` and `salt`, enforcing strict
/// parameter bounds matching `e2ee_chat_web::vault`.
///
/// Note: this function borrows `passphrase` and never copies it into long-lived storage; the
/// caller retains responsibility for wiping the passphrase buffer after use.
pub fn derive_kek(
    passphrase: &[u8],
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<Zeroizing<[u8; KEK_LEN]>, KdfError> {
    if passphrase.len() > MAX_PASSPHRASE_BYTES {
        return Err(KdfError::PassphraseTooLong);
    }
    validate_params(salt.len(), memory_kib, iterations, parallelism)?;
    let params = Params::new(memory_kib, iterations, parallelism, Some(KEK_LEN))
        .map_err(|e| KdfError::DerivationFailed(e.to_string()))?;
    let mut kek = Zeroizing::new([0u8; KEK_LEN]);
    // R45-P3-6: Allocate Argon2's working block matrix in a caller-owned `Zeroizing<Vec<Block>>`
    // fallibly via `try_reserve_exact` and pass it to `hash_password_into_with_memory` so the
    // password-derived working memory (default 64 MiB) is always wiped on drop instead of being
    // deallocated unwiped by `argon2::block::Blocks::drop`.
    let block_count = params.block_count();
    let mut memory = Zeroizing::new(Vec::<Block>::new());
    memory
        .try_reserve_exact(block_count)
        .map_err(|_| KdfError::OutOfMemory)?;
    memory.resize(block_count, Block::new());
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(passphrase, salt, kek.as_mut_slice(), memory.as_mut_slice())
        .map_err(|e| KdfError::DerivationFailed(e.to_string()))?;
    Ok(kek)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_kek_is_deterministic_and_sensitive_to_inputs() {
        let salt_a = [0x11u8; 16];
        let salt_b = [0x22u8; 16];
        let k1 = derive_kek(b"correct horse battery", &salt_a, ARGON2_MEMORY_MIN, 1, 1)
            .expect("valid derivation");
        let k2 = derive_kek(b"correct horse battery", &salt_a, ARGON2_MEMORY_MIN, 1, 1)
            .expect("deterministic derivation");
        assert_eq!(*k1, *k2);
        assert_ne!(*k1, [0u8; KEK_LEN]);

        let k_other_pass =
            derive_kek(b"other passphrase", &salt_a, ARGON2_MEMORY_MIN, 1, 1).expect("other pass");
        assert_ne!(*k1, *k_other_pass);

        let k_other_salt = derive_kek(b"correct horse battery", &salt_b, ARGON2_MEMORY_MIN, 1, 1)
            .expect("other salt");
        assert_ne!(*k1, *k_other_salt);

        let k_other_iter = derive_kek(b"correct horse battery", &salt_a, ARGON2_MEMORY_MIN, 2, 1)
            .expect("other iterations");
        assert_ne!(*k1, *k_other_iter);
    }

    #[test]
    fn derive_kek_enforces_strict_parameter_bounds() {
        let valid_salt = [0xAAu8; 16];

        // Salt length bounds.
        assert_eq!(
            derive_kek(b"pass", &[], ARGON2_MEMORY_MIN, 1, 1).unwrap_err(),
            KdfError::InvalidSaltLength(0)
        );
        assert_eq!(
            derive_kek(b"pass", &[0u8; 15], ARGON2_MEMORY_MIN, 1, 1).unwrap_err(),
            KdfError::InvalidSaltLength(15)
        );
        assert_eq!(
            derive_kek(b"pass", &[0u8; 65], ARGON2_MEMORY_MIN, 1, 1).unwrap_err(),
            KdfError::InvalidSaltLength(65)
        );
        assert!(derive_kek(b"pass", &[0u8; 64], ARGON2_MEMORY_MIN, 1, 1).is_ok());

        // Memory bounds.
        assert_eq!(
            derive_kek(b"pass", &valid_salt, ARGON2_MEMORY_MIN - 1, 1, 1).unwrap_err(),
            KdfError::InvalidMemoryKib(ARGON2_MEMORY_MIN - 1)
        );
        assert_eq!(
            derive_kek(b"pass", &valid_salt, ARGON2_MEMORY_MAX + 1, 1, 1).unwrap_err(),
            KdfError::InvalidMemoryKib(ARGON2_MEMORY_MAX + 1)
        );
        assert_eq!(
            derive_kek(b"pass", &valid_salt, u32::MAX, 1, 1).unwrap_err(),
            KdfError::InvalidMemoryKib(u32::MAX)
        );

        // Iteration bounds.
        assert_eq!(
            derive_kek(b"pass", &valid_salt, ARGON2_MEMORY_MIN, 0, 1).unwrap_err(),
            KdfError::InvalidIterations(0)
        );
        assert_eq!(
            derive_kek(b"pass", &valid_salt, ARGON2_MEMORY_MIN, 11, 1).unwrap_err(),
            KdfError::InvalidIterations(11)
        );

        // Parallelism bounds.
        assert_eq!(
            derive_kek(b"pass", &valid_salt, ARGON2_MEMORY_MIN, 1, 0).unwrap_err(),
            KdfError::InvalidParallelism(0)
        );
        assert_eq!(
            derive_kek(b"pass", &valid_salt, ARGON2_MEMORY_MIN, 1, 5).unwrap_err(),
            KdfError::InvalidParallelism(5)
        );

        // Passphrase upper cap.
        let huge = vec![b'a'; MAX_PASSPHRASE_BYTES + 1];
        assert_eq!(
            derive_kek(&huge, &valid_salt, ARGON2_MEMORY_MIN, 1, 1).unwrap_err(),
            KdfError::PassphraseTooLong
        );
    }

    #[test]
    fn derive_kek_matches_reference_argon2id_across_lanes_and_salt_bounds() {
        for (pass, salt, memory_kib, iterations, parallelism) in [
            (
                b"correct horse battery".as_slice(),
                [0x11u8; ARGON2_SALT_MIN].as_slice(),
                ARGON2_MEMORY_MIN,
                1u32,
                1u32,
            ),
            (
                b"multi-lane-boundary-vector".as_slice(),
                [0x5Au8; ARGON2_SALT_MAX].as_slice(),
                ARGON2_MEMORY_MIN,
                2u32,
                ARGON2_PARALLELISM_MAX,
            ),
        ] {
            let derived = derive_kek(pass, salt, memory_kib, iterations, parallelism)
                .expect("derive_kek must succeed for boundary vectors");
            let params = Params::new(memory_kib, iterations, parallelism, Some(KEK_LEN)).unwrap();
            let mut expected = [0u8; KEK_LEN];
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into(pass, salt, &mut expected)
                .unwrap();
            assert_eq!(*derived, expected);
        }
    }
}
