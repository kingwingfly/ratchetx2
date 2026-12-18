//! Pure `ML-KEM-1024` (FIPS 203) encapsulation/decapsulation helpers.

use ml_kem::{
    DecapsulationKey1024, EncapsulationKey1024,
    kem::{Decapsulate, KeyExport, TryKeyInit},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const _: () = {
    const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<DecapsulationKey1024>();
};

use crate::{
    ErrorKind, ML_KEM_1024_CT_LENGTH, ML_KEM_1024_EK_LENGTH, ML_KEM_1024_SEED_LENGTH,
    ML_KEM_1024_SS_LENGTH, Result,
};

pub(crate) type KemEk = Box<[u8; ML_KEM_1024_EK_LENGTH]>;
pub(crate) type KemCt = Box<[u8; ML_KEM_1024_CT_LENGTH]>;
pub(crate) type KemSeed = Zeroizing<[u8; ML_KEM_1024_SEED_LENGTH]>;
pub(crate) type KemSharedSecret = Zeroizing<[u8; ML_KEM_1024_SS_LENGTH]>;

/// Validate that `ek_bytes` is a 1,568-byte FIPS 203 `ML-KEM-1024` encapsulation key (including
/// coefficient modulus validation).
pub(crate) fn validate_ek(ek_bytes: &[u8]) -> Result<()> {
    if ek_bytes.len() != ML_KEM_1024_EK_LENGTH {
        return Err(ErrorKind::InvalidPublicKey.into());
    }
    EncapsulationKey1024::new_from_slice(ek_bytes)
        .map(|_| ())
        .map_err(|_| ErrorKind::InvalidPublicKey.into())
}

/// Generate a fresh 64-byte FIPS 203 `(d || z)` seed and derive its 1,568-byte encapsulation key.
pub(crate) fn generate_keypair() -> Result<(KemEk, KemSeed)> {
    let mut seed = Zeroizing::new([0u8; ML_KEM_1024_SEED_LENGTH]);
    getrandom::fill(seed.as_mut_slice()).map_err(|_| ErrorKind::Rng)?;
    let ek = derive_ek(&seed);
    Ok((ek, seed))
}

/// Deterministically derive the 1,568-byte `ML-KEM-1024` encapsulation key from a 64-byte seed.
pub(crate) fn derive_ek(seed: &[u8; ML_KEM_1024_SEED_LENGTH]) -> KemEk {
    let seed_arr = Zeroizing::new(ml_kem::Seed::from(*seed));
    let dk = DecapsulationKey1024::from_seed(*seed_arr);
    let ek_bytes = dk.encapsulation_key().to_bytes();
    ek_bytes
        .as_slice()
        .to_vec()
        .into_boxed_slice()
        .try_into()
        .expect("ML-KEM-1024 encapsulation key is 1,568 bytes")
}

/// Deterministic `ML-KEM-1024` encapsulation for FIPS 203 KATs and internal use (callers MUST
/// supply uniformly random `m` in production).
pub(crate) fn encapsulate_deterministic(
    ek_bytes: &[u8],
    m: &[u8; 32],
) -> Result<(KemCt, KemSharedSecret)> {
    if ek_bytes.len() != ML_KEM_1024_EK_LENGTH {
        return Err(ErrorKind::InvalidPublicKey.into());
    }
    let ek =
        EncapsulationKey1024::new_from_slice(ek_bytes).map_err(|_| ErrorKind::InvalidPublicKey)?;
    let m_arr = Zeroizing::new(ml_kem::B32::from(*m));
    let (ct, mut ss) = ek.encapsulate_deterministic(&m_arr);
    let mut out = Zeroizing::new([0u8; ML_KEM_1024_SS_LENGTH]);
    out.copy_from_slice(ss.as_slice());
    ss.zeroize();
    let ct_box: Box<[u8; ML_KEM_1024_CT_LENGTH]> = ct
        .as_slice()
        .to_vec()
        .into_boxed_slice()
        .try_into()
        .expect("ML-KEM-1024 ciphertext is 1,568 bytes");
    Ok((ct_box, out))
}

/// Decapsulate a 1,568-byte `ML-KEM-1024` ciphertext using a 64-byte FIPS 203 `(d || z)` seed.
pub(crate) fn decapsulate(
    seed: &[u8; ML_KEM_1024_SEED_LENGTH],
    ct_bytes: &[u8],
) -> Result<Zeroizing<[u8; ML_KEM_1024_SS_LENGTH]>> {
    if ct_bytes.len() != ML_KEM_1024_CT_LENGTH {
        return Err(ErrorKind::InvalidCiphertext.into());
    }
    let seed_arr = Zeroizing::new(ml_kem::Seed::from(*seed));
    let dk = DecapsulationKey1024::from_seed(*seed_arr);
    let mut ss = dk
        .decapsulate_slice(ct_bytes)
        .map_err(|_| ErrorKind::InvalidCiphertext)?;
    let mut out = Zeroizing::new([0u8; ML_KEM_1024_SS_LENGTH]);
    out.copy_from_slice(ss.as_slice());
    ss.zeroize();
    Ok(out)
}
