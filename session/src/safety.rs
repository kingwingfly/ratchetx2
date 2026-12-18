//! Pure-PQC v3 out-of-band safety numbers (60-digit numeric fingerprint).
//!
//! Each side's 30-digit half is derived independently from its full 64-byte `SLH-DSA-SHA2-256f`
//! [`RootPublicKey`] via 5,200 rounds of `SHA-512`, then concatenated in lexicographical order so
//! both peers display the exact same 60 digits if and only if each holds the other's real root
//! public key.

use pq_identity::{ROOT_PUBLIC_KEY_LENGTH, RootPublicKey};
use sha2::{Digest, Sha512};

/// Rounds of SHA-512 per half, matching Signal's stretching cost.
const ITERATIONS: usize = 5200;
/// Fingerprint version (`0x00, 0x03`) for Pure-PQC v3 (`SLH-DSA-SHA2-256f` root keys).
const VERSION: [u8; 2] = [0, 3];
/// Key-type tag byte for 64-byte `SLH-DSA-SHA2-256f` root public keys.
const SLH_DSA_256F_TYPE: u8 = 0x03;
/// Application domain identifier separating these numbers from other apps.
const STABLE_ID: &[u8] = b"ratchetx2.safety.v3";

/// The safety number of the session between `me` and `peer`: 60 decimal digits, identical on both
/// sides if and only if each holds the other's real 64-byte `SLH-DSA-SHA2-256f` [`RootPublicKey`].
/// Compare it out of band, e.g. in person.
#[must_use]
pub fn safety_number(me: &RootPublicKey, peer: &RootPublicKey) -> String {
    let mine = half_digits(me, STABLE_ID);
    let theirs = half_digits(peer, STABLE_ID);
    let (first, second) = if mine < theirs {
        (&mine, &theirs)
    } else {
        (&theirs, &mine)
    };
    let mut out = String::with_capacity(60);
    // SAFETY: `half_digits` writes strictly ASCII decimal digits (`b'0'..=b'9'`).
    out.push_str(core::str::from_utf8(first).expect("ASCII decimal digits"));
    out.push_str(core::str::from_utf8(second).expect("ASCII decimal digits"));
    out
}

/// The 30 ASCII decimal digits of `key`, owned by `stable_id`: six groups of five, each from
/// five bytes of its iterated `SHA-512` hash.
fn half_digits(key: &RootPublicKey, stable_id: &[u8]) -> [u8; 30] {
    let mut serialized = [SLH_DSA_256F_TYPE; 1 + ROOT_PUBLIC_KEY_LENGTH];
    serialized[1..].copy_from_slice(key.as_bytes());
    let mut hash = Sha512::new()
        .chain_update(VERSION)
        .chain_update(serialized)
        .chain_update(stable_id)
        .chain_update(serialized)
        .finalize();
    for _ in 1..ITERATIONS {
        hash = Sha512::new()
            .chain_update(hash)
            .chain_update(serialized)
            .finalize();
    }
    let mut out = [b'0'; 30];
    for (group_idx, chunk) in hash.as_chunks::<5>().0.iter().take(6).enumerate() {
        let number = chunk
            .iter()
            .fold(0u64, |n, byte| (n << 8) | u64::from(*byte));
        let mut rem = (number % 100_000) as u32;
        let base = group_idx * 5;
        for offset in (0..5).rev() {
            out[base + offset] = b'0' + (rem % 10) as u8;
            rem /= 10;
        }
    }
    out
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn both_sides_show_the_same_and_commit_all_64_bytes() {
        let alice = RootPublicKey::from_bytes([1u8; ROOT_PUBLIC_KEY_LENGTH]);
        let bob = RootPublicKey::from_bytes([2u8; ROOT_PUBLIC_KEY_LENGTH]);
        let sn_ab = safety_number(&alice, &bob);
        let sn_ba = safety_number(&bob, &alice);
        assert_eq!(sn_ab, sn_ba);
        assert_eq!(sn_ab.len(), 60);
        assert!(sn_ab.bytes().all(|b| b.is_ascii_digit()));

        // Flipping a bit in the first half or the second half of the 64-byte root key changes it.
        let mut bob_flip_lo = bob.to_bytes();
        bob_flip_lo[0] ^= 1;
        assert_ne!(
            sn_ab,
            safety_number(&alice, &RootPublicKey::from_bytes(bob_flip_lo))
        );

        let mut bob_flip_hi = bob.to_bytes();
        bob_flip_hi[63] ^= 1;
        assert_ne!(
            sn_ab,
            safety_number(&alice, &RootPublicKey::from_bytes(bob_flip_hi))
        );
    }
}
