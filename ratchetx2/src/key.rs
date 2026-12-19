//! Pure post-quantum (`ML-KEM-1024` + `SHA-512` / `HKDF-SHA512` / `HMAC-SHA512`) key types,
//! identifiers, and KDF primitives.

use core::fmt;

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use ml_kem::{
    B32, Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem1024, Seed, TryKeyInit,
};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;

/// Length of symmetric ratchet keys (`RootKey`, `ChainKey`, `HeaderKey`, `MessageKey`) in bytes.
pub const KEY_LENGTH: usize = 32;
/// Length of a FIPS 203 `ML-KEM-1024` encapsulation key in bytes.
pub const KEM_EK_LENGTH: usize = 1568;
/// Length of a FIPS 203 `ML-KEM-1024` ciphertext in bytes.
pub const KEM_CT_LENGTH: usize = 1568;
/// Length of a FIPS 203 `ML-KEM-1024` `(d, z)` decapsulation seed in bytes.
pub const KEM_SEED_LENGTH: usize = 64;
/// Length of a FIPS 203 `ML-KEM-1024` shared secret in bytes.
pub const KEM_SHARED_SECRET_LENGTH: usize = 32;
/// Length of a truncated `SHA-512` encapsulation key identifier (`ek_id`) in bytes.
pub const EK_ID_LENGTH: usize = 16;
/// Length of a truncated `SHA-512` turn epoch identifier (`epoch_id`) in bytes.
pub const EPOCH_ID_LENGTH: usize = 16;
/// Length of a full `SHA-512` digest in bytes.
pub(crate) const SHA512_LENGTH: usize = 64;

const _: () = assert!(core::mem::size_of::<Seed>() == KEM_SEED_LENGTH);
const _: () = assert!(core::mem::size_of::<B32>() == KEM_SHARED_SECRET_LENGTH);
const _: () = {
    const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<DecapsulationKey<MlKem1024>>();
};

/// Domain separator for [`ek_id`].
pub(crate) const EK_ID_DOMAIN: &[u8] = b"ratchetx2.v3/ek-id\0";
/// Domain separator for [`epoch_id`] and [`initial_epoch_id`].
pub(crate) const EPOCH_ID_DOMAIN: &[u8] = b"ratchetx2.v3/epoch\0";
/// Domain separator for the root-step `HKDF-SHA512` key schedule.
pub(crate) const ROOT_KDF_DOMAIN: &[u8] = b"ratchetx2.v3/root\0";
/// Domain separator for deriving a message key from a symmetric chain key via `HMAC-SHA512`.
pub(crate) const MESSAGE_KEY_DOMAIN: &[u8] = b"ratchetx2.v3/mk\0";
/// Domain separator for advancing a symmetric chain key via `HMAC-SHA512`.
pub(crate) const CHAIN_KEY_DOMAIN: &[u8] = b"ratchetx2.v3/ck\0";

macro_rules! symmetric_key {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Zeroize)]
        pub struct $name(Zeroizing<[u8; KEY_LENGTH]>);

        impl $name {
            /// Borrow the secret bytes for a cryptographic operation.
            #[must_use]
            pub fn as_bytes(&self) -> &[u8; KEY_LENGTH] { &self.0 }
        }

        impl From<[u8; KEY_LENGTH]> for $name {
            fn from(bytes: [u8; KEY_LENGTH]) -> Self { Self(Zeroizing::new(bytes)) }
        }

        impl ZeroizeOnDrop for $name {}

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }

        impl ConstantTimeEq for $name {
            fn ct_eq(&self, rhs: &Self) -> subtle::Choice { self.0.ct_eq(&rhs.0[..]) }
        }

        impl PartialEq for $name {
            fn eq(&self, rhs: &Self) -> bool { self.ct_eq(rhs).into() }
        }

        impl Eq for $name {}

        #[cfg(feature = "serde")]
        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                // Preserve the original fixed-width array encoding, including in postcard.
                self.as_bytes().serialize(s)
            }
        }

        #[cfg(feature = "serde")]
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                serde_helpers::deserialize_symmetric_key(d).map(Self)
            }
        }
    };
}

symmetric_key!(
    /// 32-byte root key (`RK`).
    ///
    /// ```compile_fail,E0277
    /// fn require_copy<T: Copy>() {}
    /// require_copy::<ratchetx2::RootKey>();
    /// ```
    RootKey
);
symmetric_key!(
    /// 32-byte symmetric chain key (`CK`).
    ///
    /// ```compile_fail,E0277
    /// fn require_copy<T: Copy>() {}
    /// require_copy::<ratchetx2::ChainKey>();
    /// ```
    ChainKey
);
symmetric_key!(
    /// 32-byte header encryption key (`HK` / `NHK`).
    ///
    /// ```compile_fail,E0277
    /// fn require_copy<T: Copy>() {}
    /// require_copy::<ratchetx2::HeaderKey>();
    /// ```
    HeaderKey
);
symmetric_key!(
    /// 32-byte per-message encryption key (`MK`).
    ///
    /// ```compile_fail,E0277
    /// fn require_copy<T: Copy>() {}
    /// require_copy::<ratchetx2::MessageKey>();
    /// ```
    MessageKey
);
/// 16-byte deterministic `ML-KEM-1024` encapsulation key identifier.
pub type EkId = [u8; EK_ID_LENGTH];
/// 16-byte deterministic ratchet turn epoch identifier.
pub type EpochId = [u8; EPOCH_ID_LENGTH];
/// Zeroizing 32-byte `ML-KEM-1024` shared secret.
pub type KemSharedSecret = Zeroizing<[u8; KEM_SHARED_SECRET_LENGTH]>;

/// Compute the deterministic 16-byte identifier for a 1,568-byte `ML-KEM-1024` encapsulation key:
/// `SHA-512(b"ratchetx2.v3/ek-id\0" || ek[1568])[..16]`.
#[must_use]
pub fn ek_id(ek: &[u8; KEM_EK_LENGTH]) -> EkId {
    let mut hasher = Sha512::new();
    hasher.update(EK_ID_DOMAIN);
    hasher.update(ek);
    let digest = hasher.finalize();
    let mut id = [0u8; EK_ID_LENGTH];
    id.copy_from_slice(&digest[..EK_ID_LENGTH]);
    id
}

/// Compute the deterministic 16-byte epoch identifier for Turn 2 and later:
/// `SHA-512(b"ratchetx2.v3/epoch\0" || target_ek_id[16] || ct[1568] || sender_ek_id[16])[..16]`.
#[must_use]
pub fn epoch_id(target_ek_id: &EkId, ct: &[u8; KEM_CT_LENGTH], sender_ek_id: &EkId) -> EpochId {
    compute_epoch_id_raw(target_ek_id, ct, sender_ek_id)
}

/// Compute the deterministic 16-byte epoch identifier for Turn 1 (where `target_ek_id` and `kem_ct`
/// are empty):
/// `SHA-512(b"ratchetx2.v3/epoch\0" || sender_ek_id[16])[..16]`.
#[must_use]
pub fn initial_epoch_id(sender_ek_id: &EkId) -> EpochId {
    compute_epoch_id_raw(&[], &[], sender_ek_id)
}

fn compute_epoch_id_raw(target_ek_id: &[u8], ct: &[u8], sender_ek_id: &EkId) -> EpochId {
    let mut hasher = Sha512::new();
    hasher.update(EPOCH_ID_DOMAIN);
    hasher.update(target_ek_id);
    hasher.update(ct);
    hasher.update(sender_ek_id);
    let digest = hasher.finalize();
    let mut id = [0u8; EPOCH_ID_LENGTH];
    id.copy_from_slice(&digest[..EPOCH_ID_LENGTH]);
    id
}

/// Compute the full 64-byte `SHA-512` digest of `data`.
pub(crate) fn sha512_digest(data: &[u8]) -> [u8; SHA512_LENGTH] {
    Sha512::digest(data).into()
}

/// Root-step `HKDF-SHA512`:
/// `(RK_next[32], CK_next[32], NHK_next[32]) = HKDF-SHA512(salt = rk, ikm = ss_kem, info = b"ratchetx2.v3/root\0" || target_ek_id[16] || sender_ek_id[16])`.
pub(crate) fn root_step_kdf(
    rk: &RootKey,
    ss_kem: &[u8; KEM_SHARED_SECRET_LENGTH],
    target_ek_id: &EkId,
    sender_ek_id: &EkId,
) -> (RootKey, ChainKey, HeaderKey) {
    let (mut prk, hkdf) = Hkdf::<Sha512>::extract(Some(rk.as_bytes()), ss_kem.as_slice());
    prk.zeroize();

    let mut okm = Zeroizing::new([0u8; KEY_LENGTH * 3]);
    hkdf.expand_multi_info(
        &[
            ROOT_KDF_DOMAIN,
            target_ek_id.as_slice(),
            sender_ek_id.as_slice(),
        ],
        okm.as_mut_slice(),
    )
    .expect("96 bytes is a valid HKDF-SHA512 output length");

    let mut rk_next = Zeroizing::new([0u8; KEY_LENGTH]);
    let mut ck_next = Zeroizing::new([0u8; KEY_LENGTH]);
    let mut nhk_next = Zeroizing::new([0u8; KEY_LENGTH]);
    rk_next.copy_from_slice(&okm[0..KEY_LENGTH]);
    ck_next.copy_from_slice(&okm[KEY_LENGTH..KEY_LENGTH * 2]);
    nhk_next.copy_from_slice(&okm[KEY_LENGTH * 2..KEY_LENGTH * 3]);
    (RootKey(rk_next), ChainKey(ck_next), HeaderKey(nhk_next))
}

/// Symmetric chain step using `HMAC-SHA512`:
/// - `MK = HMAC-SHA512(ck, b"ratchetx2.v3/mk\0")[..32]`
/// - `CK_next = HMAC-SHA512(ck, b"ratchetx2.v3/ck\0")[..32]`
pub(crate) fn chain_step_kdf(ck: &ChainKey) -> (MessageKey, ChainKey) {
    let mk = hmac_sha512_trunc32(ck.as_bytes(), MESSAGE_KEY_DOMAIN);
    let ck_next = hmac_sha512_trunc32(ck.as_bytes(), CHAIN_KEY_DOMAIN);
    (MessageKey(mk), ChainKey(ck_next))
}

fn hmac_sha512_trunc32(key: &[u8; KEY_LENGTH], data: &[u8]) -> Zeroizing<[u8; KEY_LENGTH]> {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(data);
    let full = Zeroizing::new(<[u8; SHA512_LENGTH]>::from(mac.finalize().into_bytes()));
    let mut out = Zeroizing::new([0u8; KEY_LENGTH]);
    out.copy_from_slice(&full[..KEY_LENGTH]);
    out
}

/// 64-byte FIPS 203 `ML-KEM-1024` `(d, z)` decapsulation seed.
///
/// Zeroized on drop; [`Debug`](fmt::Debug) never reveals seed bytes; equality is constant-time.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct KemSeed([u8; KEM_SEED_LENGTH]);

impl KemSeed {
    /// Generate a random 64-byte `ML-KEM-1024` seed.
    ///
    /// # Panics
    /// Panics if the OS random number generator fails. Use [`Self::try_generate`] to handle
    /// RNG failures explicitly.
    pub fn generate() -> Self {
        Self::try_generate().expect("the system random number generator failed")
    }

    /// Generate a random 64-byte `ML-KEM-1024` seed, returning [`CryptoError`] on OS RNG failure.
    pub fn try_generate() -> Result<Self, CryptoError> {
        let mut seed = Self([0u8; KEM_SEED_LENGTH]);
        getrandom::fill(&mut seed.0).map_err(|_| CryptoError)?;
        Ok(seed)
    }

    /// Construct a seed from raw 64-byte FIPS 203 `(d, z)` bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEM_SEED_LENGTH]) -> Self {
        Self(bytes)
    }

    /// View the raw 64-byte seed.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEM_SEED_LENGTH] {
        &self.0
    }

    /// Deterministically expand this seed to its validated 1,568-byte `ML-KEM-1024` encapsulation
    /// key.
    #[must_use]
    pub fn encapsulation_key(&self) -> KemEncapsulationKey {
        let seed = Zeroizing::new(Seed::from(self.0));
        let dk = DecapsulationKey::<MlKem1024>::from_seed(*seed);
        let ek_bytes = dk.encapsulation_key().to_bytes();
        let out: Box<[u8; KEM_EK_LENGTH]> = ek_bytes
            .as_slice()
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .expect("ML-KEM-1024 encapsulation key is 1,568 bytes");
        KemEncapsulationKey(out)
    }

    /// Compute the 16-byte [`EkId`] of this seed's encapsulation key without allocating a boxed
    /// key copy.
    #[must_use]
    pub fn ek_id(&self) -> EkId {
        let seed = Zeroizing::new(Seed::from(self.0));
        let dk = DecapsulationKey::<MlKem1024>::from_seed(*seed);
        let ek_bytes = dk.encapsulation_key().to_bytes();
        let arr: &[u8; KEM_EK_LENGTH] = ek_bytes
            .as_slice()
            .try_into()
            .expect("ML-KEM-1024 encapsulation key is 1,568 bytes");
        ek_id(arr)
    }

    /// Decapsulate a 1,568-byte `ML-KEM-1024` ciphertext.
    ///
    /// Returns [`CryptoError`] only if `ct.len() != KEM_CT_LENGTH`. Per FIPS 203, a corrupted
    /// ciphertext of the right length yields a pseudorandom shared secret (implicit rejection),
    /// never an error — callers must authenticate content AEAD before trusting the result.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<KemSharedSecret, CryptoError> {
        if ct.len() != KEM_CT_LENGTH {
            return Err(CryptoError);
        }
        let seed = Zeroizing::new(Seed::from(self.0));
        let dk = DecapsulationKey::<MlKem1024>::from_seed(*seed);
        let mut ss = dk.decapsulate_slice(ct).map_err(|_| CryptoError)?;
        let mut out = Zeroizing::new([0u8; KEM_SHARED_SECRET_LENGTH]);
        out.copy_from_slice(ss.as_slice());
        ss.zeroize();
        Ok(out)
    }

    /// Constant-time equality on seed bytes.
    pub(crate) fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl From<[u8; KEM_SEED_LENGTH]> for KemSeed {
    fn from(bytes: [u8; KEM_SEED_LENGTH]) -> Self {
        Self(bytes)
    }
}

impl PartialEq for KemSeed {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for KemSeed {}

impl fmt::Debug for KemSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KemSeed").finish_non_exhaustive()
    }
}

/// Validated 1,568-byte FIPS 203 `ML-KEM-1024` encapsulation key.
///
/// Heap-boxed (`Box<[u8; 1568]>`) to keep stack frames compact on `wasm32-unknown-unknown`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct KemEncapsulationKey(Box<[u8; KEM_EK_LENGTH]>);

impl KemEncapsulationKey {
    /// Validate an encoded `ML-KEM-1024` encapsulation key slice in place without heap allocation.
    pub(crate) fn validate_slice(bytes: &[u8]) -> Result<&[u8; KEM_EK_LENGTH], CryptoError> {
        let arr: &[u8; KEM_EK_LENGTH] = bytes.try_into().map_err(|_| CryptoError)?;
        let _: EncapsulationKey<MlKem1024> =
            EncapsulationKey::<MlKem1024>::new_from_slice(arr).map_err(|_| CryptoError)?;
        Ok(arr)
    }

    /// Validate an encoded `ML-KEM-1024` encapsulation key and return its deterministic 16-byte
    /// [`EkId`] without allocating an owning [`KemEncapsulationKey`].
    pub(crate) fn validate_and_id(bytes: &[u8]) -> Result<EkId, CryptoError> {
        let arr = Self::validate_slice(bytes)?;
        Ok(ek_id(arr))
    }

    /// Parse and validate an encoded `ML-KEM-1024` encapsulation key (exact 1,568 bytes plus
    /// FIPS 203 coefficient modulus check `< 3329`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let arr = Self::validate_slice(bytes)?;
        let boxed: Box<[u8; KEM_EK_LENGTH]> = arr
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .map_err(|_| CryptoError)?;
        Ok(Self(boxed))
    }

    /// Borrow the 1,568-byte encoded encapsulation key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEM_EK_LENGTH] {
        &self.0
    }

    /// Borrow the encoded encapsulation key as a slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Compute the deterministic 16-byte [`EkId`] of this encapsulation key.
    #[must_use]
    pub fn id(&self) -> EkId {
        ek_id(&self.0)
    }

    /// Encapsulate a fresh 32-byte shared secret to this `ML-KEM-1024` encapsulation key,
    /// returning `(ciphertext[1568], shared_secret[32])`.
    pub fn encapsulate(&self) -> Result<(Vec<u8>, KemSharedSecret), CryptoError> {
        encapsulate_ek_bytes(self.0.as_slice())
    }
}

/// Validate `ek_bytes` as a FIPS 203 `ML-KEM-1024` encapsulation key and encapsulate a fresh
/// 32-byte shared secret in a single pass without boxing an intermediate key copy.
pub(crate) fn encapsulate_ek_bytes(
    ek_bytes: &[u8],
) -> Result<(Vec<u8>, KemSharedSecret), CryptoError> {
    if ek_bytes.len() != KEM_EK_LENGTH {
        return Err(CryptoError);
    }
    let ek = EncapsulationKey::<MlKem1024>::new_from_slice(ek_bytes).map_err(|_| CryptoError)?;
    let mut m = Zeroizing::new(B32::default());
    getrandom::fill(m.as_mut_slice()).map_err(|_| CryptoError)?;
    let (ct, mut ss) = ek.encapsulate_deterministic(&m);
    let mut out_ss = Zeroizing::new([0u8; KEM_SHARED_SECRET_LENGTH]);
    out_ss.copy_from_slice(ss.as_slice());
    ss.zeroize();
    let mut out_ct = vec![0u8; KEM_CT_LENGTH];
    out_ct.copy_from_slice(ct.as_slice());
    Ok((out_ct, out_ss))
}

impl AsRef<[u8]> for KemEncapsulationKey {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl fmt::Debug for KemEncapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KemEncapsulationKey")
            .field("id", &self.id())
            .field("len", &KEM_EK_LENGTH)
            .finish()
    }
}

/// Wrapper for a 64-byte `SHA-512` digest with zeroization and `serde` support.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(crate) struct Digest512(pub(crate) [u8; SHA512_LENGTH]);

impl Digest512 {
    pub(crate) fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for Digest512 {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for Digest512 {}

impl fmt::Debug for Digest512 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Digest512").finish_non_exhaustive()
    }
}

#[cfg(feature = "serde")]
pub(crate) mod serde_helpers {
    use core::fmt;
    use std::collections::VecDeque;

    use zeroize::Zeroizing;

    use super::{
        Digest512, KEM_EK_LENGTH, KEM_SEED_LENGTH, KemEncapsulationKey, KemSeed, SHA512_LENGTH,
    };

    pub(super) fn deserialize_symmetric_key<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> Result<Zeroizing<[u8; 32]>, D::Error> {
        struct KeyVisitor;
        impl<'de> serde::de::Visitor<'de> for KeyVisitor {
            type Value = Zeroizing<[u8; 32]>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 32-byte key")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = Zeroizing::new([0; 32]);
                for (i, byte) in out.iter_mut().enumerate() {
                    *byte = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(i, &self))?;
                }
                Ok(out)
            }
        }
        d.deserialize_tuple(32, KeyVisitor)
    }

    impl serde::Serialize for KemEncapsulationKey {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_bytes(self.as_slice())
        }
    }

    impl<'de> serde::Deserialize<'de> for KemEncapsulationKey {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let bytes = deserialize_bounded_bytes::<D, KEM_EK_LENGTH>(deserializer)?;
            Self::from_bytes(&bytes).map_err(|_| serde::de::Error::custom("invalid ML-KEM-1024 ek"))
        }
    }

    impl serde::Serialize for KemSeed {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_bytes(&self.0)
        }
    }

    impl<'de> serde::Deserialize<'de> for KemSeed {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserialize_fixed_bytes::<D, KEM_SEED_LENGTH>(deserializer).map(|b| KemSeed(*b))
        }
    }

    impl serde::Serialize for Digest512 {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_bytes(&self.0)
        }
    }

    impl<'de> serde::Deserialize<'de> for Digest512 {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserialize_fixed_bytes::<D, SHA512_LENGTH>(deserializer).map(|b| Digest512(*b))
        }
    }

    fn deserialize_fixed_bytes<'de, D, const N: usize>(
        deserializer: D,
    ) -> Result<Zeroizing<[u8; N]>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct FixedBytesVisitor<const N: usize>;

        impl<'de, const N: usize> serde::de::Visitor<'de> for FixedBytesVisitor<N> {
            type Value = Zeroizing<[u8; N]>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{N} bytes")
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                let mut out = Zeroizing::new([0u8; N]);
                if v.len() != N {
                    return Err(E::invalid_length(v.len(), &self));
                }
                out.copy_from_slice(v);
                Ok(out)
            }

            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                // Keep `v` populated until `Zeroizing` drops so `Vec::zeroize` wipes `0..len`.
                let v = Zeroizing::new(v);
                self.visit_bytes(v.as_slice())
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut bytes = Zeroizing::new([0u8; N]);
                for (i, slot) in bytes.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(i, &self))?;
                }
                if seq.next_element::<u8>()?.is_some() {
                    return Err(serde::de::Error::invalid_length(N + 1, &self));
                }
                Ok(bytes)
            }
        }

        deserializer.deserialize_bytes(FixedBytesVisitor::<N>)
    }

    pub(crate) fn serialize_bytes_slice<S: serde::Serializer>(
        bytes: &[u8],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub(crate) fn serialize_opt_bytes<S: serde::Serializer>(
        bytes: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(b) => serializer.serialize_some(&BytesRef(b)),
            None => serializer.serialize_none(),
        }
    }

    struct BytesRef<'a>(&'a [u8]);

    impl serde::Serialize for BytesRef<'_> {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_bytes(self.0)
        }
    }

    pub(crate) fn deserialize_bounded_bytes<'de, D, const MAX: usize>(
        deserializer: D,
    ) -> Result<Vec<u8>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct BoundedBytesVisitor<const MAX: usize>;

        impl<'de, const MAX: usize> serde::de::Visitor<'de> for BoundedBytesVisitor<MAX> {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "at most {MAX} bytes")
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
                if v.len() > MAX {
                    return Err(E::invalid_length(v.len(), &self));
                }
                Ok(v.to_vec())
            }

            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
                if v.len() > MAX {
                    return Err(E::invalid_length(v.len(), &self));
                }
                Ok(v)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Vec<u8>, A::Error> {
                let cap = seq.size_hint().unwrap_or(0).min(MAX);
                let mut out = Vec::with_capacity(cap);
                while let Some(byte) = seq.next_element::<u8>()? {
                    if out.len() >= MAX {
                        return Err(serde::de::Error::invalid_length(MAX + 1, &self));
                    }
                    out.push(byte);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_bytes(BoundedBytesVisitor::<MAX>)
    }

    pub(crate) fn deserialize_opt_bounded_bytes<'de, D, const MAX: usize>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct OptVisitor<const MAX: usize>;

        impl<'de, const MAX: usize> serde::de::Visitor<'de> for OptVisitor<MAX> {
            type Value = Option<Vec<u8>>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "optional byte sequence of at most {MAX} bytes")
            }

            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_some<D2: serde::Deserializer<'de>>(
                self,
                deserializer: D2,
            ) -> Result<Self::Value, D2::Error> {
                deserialize_bounded_bytes::<D2, MAX>(deserializer).map(Some)
            }
        }

        deserializer.deserialize_option(OptVisitor::<MAX>)
    }

    pub(crate) fn deserialize_bounded_vecdeque<'de, D, T, const MAX: usize>(
        deserializer: D,
    ) -> Result<VecDeque<T>, D::Error>
    where
        D: serde::Deserializer<'de>,
        T: serde::Deserialize<'de>,
    {
        struct BoundedDequeVisitor<T, const MAX: usize>(core::marker::PhantomData<T>);

        impl<'de, T, const MAX: usize> serde::de::Visitor<'de> for BoundedDequeVisitor<T, MAX>
        where
            T: serde::Deserialize<'de>,
        {
            type Value = VecDeque<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a sequence of at most {MAX} items")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<VecDeque<T>, A::Error> {
                let cap = seq.size_hint().unwrap_or(0).min(MAX);
                let mut out = VecDeque::with_capacity(cap);
                while let Some(item) = seq.next_element::<T>()? {
                    if out.len() >= MAX {
                        return Err(serde::de::Error::invalid_length(MAX + 1, &self));
                    }
                    out.push_back(item);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_seq(BoundedDequeVisitor::<T, MAX>(core::marker::PhantomData))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symmetric_keys_redact_debug_and_wipe_on_drop() {
        fn check(key: impl fmt::Debug + ZeroizeOnDrop) {
            let debug = format!("{key:?}");
            assert!(debug.ends_with("{ .. }"), "{debug}");
        }
        check(RootKey::from([173; 32]));
        check(ChainKey::from([173; 32]));
        check(HeaderKey::from([173; 32]));
        check(MessageKey::from([173; 32]));
    }

    #[test]
    fn ek_id_epoch_id_and_kdf_kats() {
        let seed = KemSeed::from_bytes([0x42u8; KEM_SEED_LENGTH]);
        let ek = seed.encapsulation_key();
        assert_eq!(ek.as_slice().len(), KEM_EK_LENGTH);

        // 1. ek_id KAT: SHA-512(b"ratchetx2.v3/ek-id\0" || ek[1568])[..16]
        let mut h = Sha512::new();
        h.update(b"ratchetx2.v3/ek-id\0");
        h.update(ek.as_slice());
        let expected_ek_id: [u8; 16] = h.finalize()[..16].try_into().unwrap();
        assert_eq!(ek_id(ek.as_bytes()), expected_ek_id);
        assert_eq!(ek.id(), expected_ek_id);
        assert_eq!(seed.ek_id(), expected_ek_id);

        // 2. initial_epoch_id KAT: SHA-512(b"ratchetx2.v3/epoch\0" || sender_ek_id[16])[..16]
        let mut h = Sha512::new();
        h.update(b"ratchetx2.v3/epoch\0");
        h.update(expected_ek_id);
        let expected_init_epoch: [u8; 16] = h.finalize()[..16].try_into().unwrap();
        assert_eq!(initial_epoch_id(&expected_ek_id), expected_init_epoch);

        // 3. Turn >= 2 epoch_id KAT: SHA-512(b"ratchetx2.v3/epoch\0" || target_ek_id[16] || ct[1568] || sender_ek_id[16])[..16]
        let target_id = [0x11u8; EK_ID_LENGTH];
        let ct = [0x22u8; KEM_CT_LENGTH];
        let sender_id = [0x33u8; EK_ID_LENGTH];
        let mut h = Sha512::new();
        h.update(b"ratchetx2.v3/epoch\0");
        h.update(target_id);
        h.update(ct);
        h.update(sender_id);
        let expected_epoch: [u8; 16] = h.finalize()[..16].try_into().unwrap();
        assert_eq!(epoch_id(&target_id, &ct, &sender_id), expected_epoch);
        assert_ne!(expected_epoch, initial_epoch_id(&sender_id));

        // 4. root_step_kdf KAT: HKDF-SHA512(salt = rk, ikm = ss, info = b"ratchetx2.v3/root\0" || target_ek_id || sender_ek_id)
        let rk = [0xA5u8; KEY_LENGTH];
        let ss = [0x5Au8; KEM_SHARED_SECRET_LENGTH];
        let (_, hkdf) = Hkdf::<Sha512>::extract(Some(&rk), &ss);
        let mut info = Vec::new();
        info.extend_from_slice(b"ratchetx2.v3/root\0");
        info.extend_from_slice(&target_id);
        info.extend_from_slice(&sender_id);
        let mut okm = [0u8; 96];
        hkdf.expand(&info, &mut okm).unwrap();
        let (rk_next, ck_next, nhk_next) = root_step_kdf(&rk.into(), &ss, &target_id, &sender_id);
        assert_eq!(*rk_next.as_bytes(), okm[0..32]);
        assert_eq!(*ck_next.as_bytes(), okm[32..64]);
        assert_eq!(*nhk_next.as_bytes(), okm[64..96]);

        // 5. chain_step_kdf KAT: HMAC-SHA512 domain-separated MK & CK_next
        let ck = [0x77u8; KEY_LENGTH];
        let mut mac_mk = Hmac::<Sha512>::new_from_slice(&ck).unwrap();
        mac_mk.update(b"ratchetx2.v3/mk\0");
        let expected_mk: [u8; 32] = mac_mk.finalize().into_bytes()[..32].try_into().unwrap();
        let mut mac_ck = Hmac::<Sha512>::new_from_slice(&ck).unwrap();
        mac_ck.update(b"ratchetx2.v3/ck\0");
        let expected_ck: [u8; 32] = mac_ck.finalize().into_bytes()[..32].try_into().unwrap();
        let (mk, ck_next) = chain_step_kdf(&ck.into());
        assert_eq!(*mk.as_bytes(), expected_mk);
        assert_eq!(*ck_next.as_bytes(), expected_ck);
        assert_ne!(mk.as_bytes(), ck_next.as_bytes());
    }

    #[test]
    fn ml_kem_1024_roundtrip_validation_and_implicit_rejection() {
        let seed = KemSeed::try_generate().unwrap();
        let ek = seed.encapsulation_key();
        assert_eq!(ek.as_slice().len(), KEM_EK_LENGTH);

        let (ct, ss_enc) = ek.encapsulate().unwrap();
        assert_eq!(ct.len(), KEM_CT_LENGTH);
        let ss_dec = seed.decapsulate(&ct).unwrap();
        assert_eq!(*ss_enc, *ss_dec);

        // Corrupted ciphertext of valid length implicitly rejects to a different pseudorandom secret.
        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 0x01;
        let ss_bad = seed.decapsulate(&bad_ct).unwrap();
        assert_ne!(*ss_enc, *ss_bad);

        // Wrong-length ek and ct fail cleanly.
        assert_eq!(
            KemEncapsulationKey::from_bytes(&ek.as_slice()[..KEM_EK_LENGTH - 1]).unwrap_err(),
            CryptoError
        );
        assert_eq!(
            seed.decapsulate(&ct[..KEM_CT_LENGTH - 1]).unwrap_err(),
            CryptoError
        );

        // Non-canonical 12-bit coefficient (>= 3329) fails FIPS 203 check.
        let mut bad_ek = ek.as_slice().to_vec();
        bad_ek[0] = 0xFF;
        bad_ek[1] = 0xFF;
        assert_eq!(
            KemEncapsulationKey::from_bytes(&bad_ek).unwrap_err(),
            CryptoError
        );

        // Debug must not reveal seed bytes.
        let tagged_seed = KemSeed::from_bytes([0xABu8; KEM_SEED_LENGTH]);
        let dbg = format!("{tagged_seed:?}");
        assert!(!dbg.contains("171") && !dbg.contains("ab") && !dbg.contains("AB"));
    }

    #[cfg(feature = "serde")]
    #[test]
    fn kem_seed_and_ek_serde_roundtrip() {
        let seed = KemSeed::generate();
        let ek = seed.encapsulation_key();

        let seed_json = serde_json::to_string(&seed).unwrap();
        let seed_from_json: KemSeed = serde_json::from_str(&seed_json).unwrap();
        assert_eq!(seed, seed_from_json);

        let seed_pc = postcard::to_allocvec(&seed).unwrap();
        let seed_from_pc: KemSeed = postcard::from_bytes(&seed_pc).unwrap();
        assert_eq!(seed, seed_from_pc);

        let ek_json = serde_json::to_string(&ek).unwrap();
        let ek_from_json: KemEncapsulationKey = serde_json::from_str(&ek_json).unwrap();
        assert_eq!(ek, ek_from_json);

        let ek_pc = postcard::to_allocvec(&ek).unwrap();
        let ek_from_pc: KemEncapsulationKey = postcard::from_bytes(&ek_pc).unwrap();
        assert_eq!(ek, ek_from_pc);

        // Reject non-canonical ek in serde.
        let bad_ek = vec![0xFFu8; KEM_EK_LENGTH];
        let bad_json = serde_json::to_string(&bad_ek).unwrap();
        assert!(serde_json::from_str::<KemEncapsulationKey>(&bad_json).is_err());

        // Reject oversized ek in serde.
        let oversized = vec![0u8; KEM_EK_LENGTH + 1];
        let over_json = serde_json::to_string(&oversized).unwrap();
        assert!(serde_json::from_str::<KemEncapsulationKey>(&over_json).is_err());
    }
}
