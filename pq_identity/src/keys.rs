//! Root (`SLH-DSA-SHA2-256f`) and operational (`ML-DSA-87`) keys, signatures, [`AccountId`], and
//! stable private peer-slot secret derivation.

use core::convert::Infallible;
use core::fmt;
use std::sync::Arc;

use getrandom::rand_core::{TryCryptoRng, TryRng};
use hkdf::Hkdf;
use ml_dsa::{KeyInit as _, MlDsa87};
use ml_kem::{
    DecapsulationKey1024, EncapsulationKey1024,
    kem::{Decapsulate, KeyExport, TryKeyInit},
};
use sha2::{Digest, Sha512};
use slh_dsa::Sha2_256f;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{Error, Result};

/// Length in bytes of an `SLH-DSA-SHA2-256f` (FIPS 205) verifying (public) key.
pub const ROOT_PUBLIC_KEY_LENGTH: usize = 64;
/// Length in bytes of an `SLH-DSA-SHA2-256f` (FIPS 205) signing (secret) key.
pub const ROOT_SECRET_KEY_LENGTH: usize = 128;
/// Length in bytes of an `SLH-DSA-SHA2-256f` (FIPS 205) signature.
pub const ROOT_SIGNATURE_LENGTH: usize = 49_856;
/// Length in bytes of the optional hedging randomizer `opt_rand` for `SLH-DSA-SHA2-256f` (`n = 32`).
pub const SLH_RANDOMIZER_LENGTH: usize = 32;

/// Length in bytes of an `ML-DSA-87` (FIPS 204) verifying (public) key.
pub const OP_PUBLIC_KEY_LENGTH: usize = 2_592;
/// Length in bytes of an `ML-DSA-87` (FIPS 204) secret seed.
pub const OP_SECRET_KEY_SEED_LENGTH: usize = 32;
/// Length in bytes of an `ML-DSA-87` (FIPS 204) signature.
pub const OP_SIGNATURE_LENGTH: usize = 4_627;

/// Length in bytes of a certified `ML-KEM-1024` (FIPS 203) identity encapsulation (public) key.
pub const IK_KEM_PUBLIC_KEY_LENGTH: usize = 1_568;
/// Length in bytes of a certified `ML-KEM-1024` (FIPS 203) identity decapsulation seed (`d || z`).
pub const IK_KEM_SECRET_KEY_SEED_LENGTH: usize = 64;
/// Length in bytes of an `ML-KEM-1024` (FIPS 203) identity authentication ciphertext.
pub const IK_KEM_CIPHERTEXT_LENGTH: usize = 1_568;
/// Length in bytes of an `ML-KEM-1024` (FIPS 203) shared secret.
pub const IK_KEM_SHARED_SECRET_LENGTH: usize = 32;

/// Length in bytes of an [`AccountId`] routing handle.
pub const ACCOUNT_ID_LENGTH: usize = 32;
/// Domain separator for deriving [`AccountId`] from a 64-byte [`RootPublicKey`]:
/// `SHA-512(b"ratchetx2.account.v3\0" || root_pk[64])[..32]`.
pub const ACCOUNT_ID_DOMAIN: &[u8] = b"ratchetx2.account.v3\0";

/// Length in bytes of the stable private `peer_slot_key`.
pub const PEER_SLOT_KEY_LENGTH: usize = 32;
/// HKDF-SHA512 `info` label for deriving the stable private `peer_slot_key` at vault creation.
pub const PEER_SLOT_KEY_INFO: &[u8] = b"ratchetx2.v3/peer-slot-key\0";

/// Maximum FIPS 204 / FIPS 205 context string length (`u8::MAX = 255` bytes).
pub const MAX_CONTEXT_LENGTH: usize = 255;

// Compile-time assertions verifying our constants match upstream FIPS 204 / FIPS 205 parameter sets.
const _: () = {
    assert!(core::mem::size_of::<ml_dsa::EncodedVerifyingKey<MlDsa87>>() == OP_PUBLIC_KEY_LENGTH);
    assert!(core::mem::size_of::<ml_dsa::EncodedSignature<MlDsa87>>() == OP_SIGNATURE_LENGTH);
    assert!(core::mem::size_of::<ml_dsa::Seed>() == OP_SECRET_KEY_SEED_LENGTH);
};

/// In-memory pre-filled CSPRNG adapter backed by a [`Zeroizing`] byte buffer.
///
/// Allows fallible entropy collection via [`getrandom::fill`] BEFORE invoking infallible upstream
/// `CryptoRng` APIs (`slh_dsa::SigningKey::new`) and also provides deterministic randomizer
/// injection for FIPS 204/205 KATs.
struct FixedBytesRng<const N: usize> {
    buf: Zeroizing<[u8; N]>,
    offset: usize,
}

impl<const N: usize> FixedBytesRng<N> {
    fn from_zeroizing(buf: Zeroizing<[u8; N]>) -> Self {
        Self { buf, offset: 0 }
    }

    fn from_os_rng() -> Result<Self> {
        let mut buf = Zeroizing::new([0u8; N]);
        getrandom::fill(buf.as_mut_slice()).map_err(|_| Error::Rng)?;
        Ok(Self::from_zeroizing(buf))
    }
}

impl<const N: usize> TryRng for FixedBytesRng<N> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Infallible> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Infallible> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Infallible> {
        let end = self
            .offset
            .checked_add(dst.len())
            .expect("FixedBytesRng offset overflow");
        assert!(
            end <= N,
            "FixedBytesRng exhausted: requested {end} > {N} bytes"
        );
        dst.copy_from_slice(&self.buf[self.offset..end]);
        self.offset = end;
        Ok(())
    }
}

impl<const N: usize> TryCryptoRng for FixedBytesRng<N> {}

/// Compact 32-byte account routing handle derived from a 64-byte [`RootPublicKey`]:
///
/// `AccountId = SHA-512(b"ratchetx2.account.v3\0" || root_pk[64])[..32]`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountId([u8; ACCOUNT_ID_LENGTH]);

impl AccountId {
    /// Derive an [`AccountId`] from a 64-byte [`RootPublicKey`].
    #[must_use]
    pub fn from_root_pk(root_pk: &RootPublicKey) -> Self {
        let digest = Sha512::new()
            .chain_update(ACCOUNT_ID_DOMAIN)
            .chain_update(root_pk.as_bytes())
            .finalize();
        let mut out = [0u8; ACCOUNT_ID_LENGTH];
        out.copy_from_slice(&digest[..ACCOUNT_ID_LENGTH]);
        Self(out)
    }

    /// Construct an [`AccountId`] directly from 32 raw bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; ACCOUNT_ID_LENGTH]) -> Self {
        Self(bytes)
    }

    /// Construct an [`AccountId`] from a byte slice, requiring exact length [`ACCOUNT_ID_LENGTH`].
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let raw: [u8; ACCOUNT_ID_LENGTH] = bytes.try_into().map_err(|_| Error::InvalidAccountId)?;
        Ok(Self(raw))
    }

    /// Borrow the underlying 32 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; ACCOUNT_ID_LENGTH] {
        &self.0
    }

    /// Copy out the underlying 32 bytes.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; ACCOUNT_ID_LENGTH] {
        self.0
    }
}

impl AsRef<[u8]> for AccountId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<[u8; ACCOUNT_ID_LENGTH]> for AccountId {
    fn from(bytes: [u8; ACCOUNT_ID_LENGTH]) -> Self {
        Self(bytes)
    }
}

impl TryFrom<&[u8]> for AccountId {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self> {
        Self::from_slice(bytes)
    }
}

impl fmt::Debug for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccountId(")?;
        for byte in &self.0 {
            write!(f, "{byte:02x}")?;
        }
        write!(f, ")")
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Raw 64-byte FIPS 205 `SLH-DSA-SHA2-256f` root verifying (public) key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RootPublicKey([u8; ROOT_PUBLIC_KEY_LENGTH]);

impl RootPublicKey {
    /// Construct a [`RootPublicKey`] from 64 raw bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; ROOT_PUBLIC_KEY_LENGTH]) -> Self {
        Self(bytes)
    }

    /// Construct a [`RootPublicKey`] from a byte slice, requiring exact length
    /// [`ROOT_PUBLIC_KEY_LENGTH`].
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let raw: [u8; ROOT_PUBLIC_KEY_LENGTH] =
            bytes.try_into().map_err(|_| Error::InvalidRootPublicKey)?;
        Ok(Self(raw))
    }

    /// Borrow the raw 64-byte verifying key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; ROOT_PUBLIC_KEY_LENGTH] {
        &self.0
    }

    /// Copy out the raw 64-byte verifying key.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; ROOT_PUBLIC_KEY_LENGTH] {
        self.0
    }

    /// Derive the 32-byte [`AccountId`] routing handle for this root key.
    #[must_use]
    pub fn account_id(&self) -> AccountId {
        AccountId::from_root_pk(self)
    }

    /// Verify a FIPS 205 `SLH-DSA-SHA2-256f` signature over `msg` with context string `ctx`.
    ///
    /// Context length (`<= 255`) and exact signature length (`49,856` bytes) are checked before
    /// invoking `SLH-DSA` verification.
    pub fn verify(&self, ctx: &[u8], msg: &[u8], signature: &[u8]) -> Result<()> {
        if ctx.len() > MAX_CONTEXT_LENGTH {
            return Err(Error::ContextTooLong);
        }
        if signature.len() != ROOT_SIGNATURE_LENGTH {
            return Err(Error::InvalidSignature);
        }
        let vk = slh_dsa::VerifyingKey::<Sha2_256f>::try_from(self.0.as_slice())
            .map_err(|_| Error::InvalidRootPublicKey)?;
        let sig = slh_dsa::Signature::<Sha2_256f>::try_from(signature)
            .map_err(|_| Error::InvalidSignature)?;
        vk.try_verify_with_context(msg, ctx, &sig)
            .map_err(|_| Error::Signature)
    }
}

impl AsRef<[u8]> for RootPublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<[u8; ROOT_PUBLIC_KEY_LENGTH]> for RootPublicKey {
    fn from(bytes: [u8; ROOT_PUBLIC_KEY_LENGTH]) -> Self {
        Self(bytes)
    }
}

impl TryFrom<&[u8]> for RootPublicKey {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self> {
        Self::from_slice(bytes)
    }
}

impl fmt::Debug for RootPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RootPublicKey(")?;
        for byte in &self.0[..8] {
            write!(f, "{byte:02x}")?;
        }
        write!(f, "...)")
    }
}

/// Heap-shared 49,856-byte FIPS 205 `SLH-DSA-SHA2-256f` signature.
///
/// Storing the signature in an `Arc<[u8; 49_856]>` keeps moves and [`crate::DelegationCert`]
/// values small on the stack (critical on `wasm32-unknown-unknown`'s 1 MiB default stack), makes
/// [`Clone`] O(1) with zero 49,856-byte heap copies on certificate cache hits, and retains exact
/// compile-time length guarantees.
#[derive(Clone, PartialEq, Eq)]
pub struct RootSignature(Arc<[u8; ROOT_SIGNATURE_LENGTH]>);

impl RootSignature {
    /// Construct a [`RootSignature`] from an already heap-boxed 49,856-byte array.
    #[must_use]
    pub fn from_boxed(bytes: Box<[u8; ROOT_SIGNATURE_LENGTH]>) -> Self {
        Self(Arc::from(bytes))
    }

    /// Construct a [`RootSignature`] from a byte slice without placing 49,856 bytes on the stack
    /// or allocating intermediate `Vec`/`Box` copies.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ROOT_SIGNATURE_LENGTH {
            return Err(Error::InvalidSignature);
        }
        let arc: Arc<[u8; ROOT_SIGNATURE_LENGTH]> = Arc::<[u8]>::from(bytes)
            .try_into()
            .map_err(|_| Error::InvalidSignature)?;
        Ok(Self(arc))
    }

    /// Construct a [`RootSignature`] from a heap `Vec<u8>`, requiring exact length
    /// [`ROOT_SIGNATURE_LENGTH`].
    pub fn from_vec(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() != ROOT_SIGNATURE_LENGTH {
            return Err(Error::InvalidSignature);
        }
        let boxed: Box<[u8; ROOT_SIGNATURE_LENGTH]> = bytes
            .into_boxed_slice()
            .try_into()
            .map_err(|_| Error::InvalidSignature)?;
        Ok(Self(Arc::from(boxed)))
    }

    /// Borrow the raw 49,856-byte signature array.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ROOT_SIGNATURE_LENGTH] {
        &self.0
    }

    /// Borrow the signature as a byte slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Return an owned heap-boxed copy of the 49,856-byte signature array without touching the
    /// stack.
    #[must_use]
    pub fn into_boxed_bytes(self) -> Box<[u8; ROOT_SIGNATURE_LENGTH]> {
        self.0
            .as_slice()
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .expect("RootSignature is always ROOT_SIGNATURE_LENGTH bytes")
    }

    /// Copy the signature bytes into a newly allocated `Vec<u8>`.
    #[must_use]
    pub fn to_vec(&self) -> Vec<u8> {
        self.0.as_slice().to_vec()
    }
}

impl AsRef<[u8]> for RootSignature {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl TryFrom<&[u8]> for RootSignature {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self> {
        Self::from_slice(bytes)
    }
}

impl fmt::Debug for RootSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RootSignature([{} bytes])", ROOT_SIGNATURE_LENGTH)
    }
}

/// 128-byte FIPS 205 `SLH-DSA-SHA2-256f` root signing (secret) key with [`ZeroizeOnDrop`].
///
/// The inner [`slh_dsa::SigningKey`] zeroes `sk_seed` and `sk_prf` on drop when compiled with the
/// `zeroize` feature (enabled unconditionally by this crate).
pub struct RootSecretKey {
    inner: slh_dsa::SigningKey<Sha2_256f>,
}

// Compile-time check that the underlying `slh_dsa::SigningKey` implements `ZeroizeOnDrop`.
const _: () = {
    const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<slh_dsa::SigningKey<Sha2_256f>>();
};

impl ZeroizeOnDrop for RootSecretKey {}

impl RootSecretKey {
    /// Generate a fresh `SLH-DSA-SHA2-256f` root keypair from the system CSPRNG.
    ///
    /// # Panics
    ///
    /// Panics if the system CSPRNG fails. Prefer [`try_generate`](Self::try_generate) when RNG
    /// errors must be handled without panicking.
    #[must_use]
    pub fn generate() -> Self {
        Self::try_generate().expect("system CSPRNG failed")
    }

    /// Generate a fresh `SLH-DSA-SHA2-256f` root keypair from the system CSPRNG, returning
    /// [`Error::Rng`] if the OS/WASM RNG fails.
    pub fn try_generate() -> Result<Self> {
        let mut rng = FixedBytesRng::<96>::from_os_rng()?;
        let inner = slh_dsa::SigningKey::<Sha2_256f>::new(&mut rng);
        Ok(Self { inner })
    }

    /// Deterministically derive a root keypair from FIPS 205 seeds `(SK.seed, SK.prf, PK.seed)`.
    ///
    /// Intended for deterministic FIPS 205 KAT testing; production keys MUST come from
    /// [`try_generate`](Self::try_generate).
    #[must_use]
    pub fn from_seeds(sk_seed: &[u8; 32], sk_prf: &[u8; 32], pk_seed: &[u8; 32]) -> Self {
        let mut buf = Zeroizing::new([0u8; 96]);
        buf[..32].copy_from_slice(sk_seed);
        buf[32..64].copy_from_slice(sk_prf);
        buf[64..96].copy_from_slice(pk_seed);
        let mut rng = FixedBytesRng::from_zeroizing(buf);
        let inner = slh_dsa::SigningKey::<Sha2_256f>::new(&mut rng);
        Self { inner }
    }

    /// Deserialize a 128-byte `SLH-DSA-SHA2-256f` secret key (`SK.seed || SK.prf || PK.seed || PK.root`),
    /// recomputing `PK.root` from `(SK.seed, PK.seed)` and verifying constant-time consistency so
    /// corrupted or forged secret-key encodings are rejected immediately.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ROOT_SECRET_KEY_LENGTH {
            return Err(Error::InvalidRootSecretKey);
        }
        let sk_seed: &[u8; 32] = bytes[..32]
            .try_into()
            .map_err(|_| Error::InvalidRootSecretKey)?;
        let sk_prf: &[u8; 32] = bytes[32..64]
            .try_into()
            .map_err(|_| Error::InvalidRootSecretKey)?;
        let pk_seed: &[u8; 32] = bytes[64..96]
            .try_into()
            .map_err(|_| Error::InvalidRootSecretKey)?;
        let expected_pk_root = &bytes[96..128];

        let derived = Self::from_seeds(sk_seed, sk_prf, pk_seed);
        let derived_pk = derived.public_key();
        if !bool::from(derived_pk.as_bytes()[32..64].ct_eq(expected_pk_root)) {
            return Err(Error::InvalidRootSecretKey);
        }
        Ok(derived)
    }

    /// Serialize the 128-byte `SLH-DSA-SHA2-256f` secret key into a [`Zeroizing`] buffer.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; ROOT_SECRET_KEY_LENGTH]> {
        let mut raw = self.inner.to_bytes();
        let mut out = Zeroizing::new([0u8; ROOT_SECRET_KEY_LENGTH]);
        out.copy_from_slice(raw.as_slice());
        raw.zeroize();
        out
    }

    /// Return the corresponding 64-byte [`RootPublicKey`].
    #[must_use]
    pub fn public_key(&self) -> RootPublicKey {
        let vk_bytes = self.inner.as_ref().to_bytes();
        let mut raw = [0u8; ROOT_PUBLIC_KEY_LENGTH];
        raw.copy_from_slice(vk_bytes.as_slice());
        RootPublicKey(raw)
    }

    /// Derive the 32-byte [`AccountId`] routing handle for this root key.
    #[must_use]
    pub fn account_id(&self) -> AccountId {
        self.public_key().account_id()
    }

    /// Sign `msg` with FIPS 205 **hedged** `SLH-DSA-SHA2-256f` using context string `ctx`.
    ///
    /// Fresh 32-byte hedging randomness (`opt_rand`) is drawn from the system CSPRNG on every
    /// call. Context strings longer than 255 bytes are rejected with [`Error::ContextTooLong`].
    pub fn try_sign(&self, ctx: &[u8], msg: &[u8]) -> Result<RootSignature> {
        if ctx.len() > MAX_CONTEXT_LENGTH {
            return Err(Error::ContextTooLong);
        }
        let mut opt_rand = Zeroizing::new([0u8; SLH_RANDOMIZER_LENGTH]);
        getrandom::fill(opt_rand.as_mut_slice()).map_err(|_| Error::Rng)?;
        self.sign_inner(ctx, msg, Some(&opt_rand))
    }

    /// Sign `msg` with FIPS 205 `SLH-DSA-SHA2-256f` using an explicit optional 32-byte randomizer
    /// (`None` selects FIPS 205 deterministic mode).
    ///
    /// Intended for deterministic FIPS 205 KAT testing; production signing MUST use
    /// [`try_sign`](Self::try_sign) (hedged).
    #[cfg(feature = "kat")]
    pub fn sign_with_opt_rand(
        &self,
        ctx: &[u8],
        msg: &[u8],
        opt_rand: Option<&[u8; SLH_RANDOMIZER_LENGTH]>,
    ) -> Result<RootSignature> {
        self.sign_inner(ctx, msg, opt_rand)
    }

    fn sign_inner(
        &self,
        ctx: &[u8],
        msg: &[u8],
        opt_rand: Option<&[u8; SLH_RANDOMIZER_LENGTH]>,
    ) -> Result<RootSignature> {
        if ctx.len() > MAX_CONTEXT_LENGTH {
            return Err(Error::ContextTooLong);
        }
        let sig = self
            .inner
            .try_sign_with_context(msg, ctx, opt_rand.map(|r| r.as_slice()))
            .map_err(|_| Error::SigningFailed)?;
        let encoded = sig.to_bytes();
        RootSignature::from_slice(encoded.as_slice())
    }
}

impl Clone for RootSecretKey {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl PartialEq for RootSecretKey {
    fn eq(&self, other: &Self) -> bool {
        let a = self.to_bytes();
        let b = other.to_bytes();
        bool::from(a.as_slice().ct_eq(b.as_slice()))
    }
}

impl Eq for RootSecretKey {}

impl fmt::Debug for RootSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RootSecretKey").finish_non_exhaustive()
    }
}

/// 2,592-byte FIPS 204 `ML-DSA-87` operational verifying (public) key.
///
/// Caches the expanded [`ml_dsa::VerifyingKey`] (heap-allocated via `ml-dsa/alloc`) so repeated
/// verifications avoid re-expanding the public matrix `Â`.
#[derive(Clone)]
pub struct OpPublicKey {
    raw: Box<[u8; OP_PUBLIC_KEY_LENGTH]>,
    verifying_key: ml_dsa::VerifyingKey<MlDsa87>,
}

impl OpPublicKey {
    /// Construct an [`OpPublicKey`] from a 2,592-byte array.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; OP_PUBLIC_KEY_LENGTH]) -> Self {
        let verifying_key = ml_dsa::VerifyingKey::<MlDsa87>::new_from_slice(bytes.as_slice())
            .expect("2,592-byte slice matches ML-DSA-87 verifying key length");
        let raw: Box<[u8; OP_PUBLIC_KEY_LENGTH]> = bytes
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .expect("2,592-byte slice");
        Self { raw, verifying_key }
    }

    /// Construct an [`OpPublicKey`] from a heap `Vec<u8>`, requiring exact length
    /// [`OP_PUBLIC_KEY_LENGTH`], without copying the key bytes a second time.
    pub fn from_vec(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() != OP_PUBLIC_KEY_LENGTH {
            return Err(Error::InvalidOpPublicKey);
        }
        let verifying_key = ml_dsa::VerifyingKey::<MlDsa87>::new_from_slice(&bytes)
            .map_err(|_| Error::InvalidOpPublicKey)?;
        let raw: Box<[u8; OP_PUBLIC_KEY_LENGTH]> = bytes
            .into_boxed_slice()
            .try_into()
            .map_err(|_| Error::InvalidOpPublicKey)?;
        Ok(Self { raw, verifying_key })
    }

    /// Construct an [`OpPublicKey`] from a byte slice, requiring exact length
    /// [`OP_PUBLIC_KEY_LENGTH`].
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != OP_PUBLIC_KEY_LENGTH {
            return Err(Error::InvalidOpPublicKey);
        }
        Self::from_vec(bytes.to_vec())
    }

    /// Borrow the raw 2,592-byte verifying key array.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; OP_PUBLIC_KEY_LENGTH] {
        &self.raw
    }

    /// Borrow the raw verifying key as a byte slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.raw.as_slice()
    }

    /// Copy the raw 2,592-byte verifying key into a heap-boxed array.
    #[must_use]
    pub fn to_boxed_bytes(&self) -> Box<[u8; OP_PUBLIC_KEY_LENGTH]> {
        self.raw.clone()
    }

    /// Verify a FIPS 204 `ML-DSA-87` signature over `msg` with context string `ctx`.
    ///
    /// Context length (`<= 255`) and exact signature length (`4,627` bytes) are checked before
    /// verifying.
    pub fn verify(&self, ctx: &[u8], msg: &[u8], signature: &[u8]) -> Result<()> {
        if ctx.len() > MAX_CONTEXT_LENGTH {
            return Err(Error::ContextTooLong);
        }
        if signature.len() != OP_SIGNATURE_LENGTH {
            return Err(Error::InvalidSignature);
        }
        let sig = ml_dsa::Signature::<MlDsa87>::try_from(signature)
            .map_err(|_| Error::InvalidSignature)?;
        self.verifying_key
            .verify_with_context(msg, ctx, &sig)
            .then_some(())
            .ok_or(Error::Signature)
    }
}

impl AsRef<[u8]> for OpPublicKey {
    fn as_ref(&self) -> &[u8] {
        self.raw.as_slice()
    }
}

impl TryFrom<&[u8]> for OpPublicKey {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self> {
        Self::from_slice(bytes)
    }
}

impl PartialEq for OpPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for OpPublicKey {}

impl core::hash::Hash for OpPublicKey {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.raw.as_slice().hash(state);
    }
}

impl fmt::Debug for OpPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OpPublicKey([{} bytes])", OP_PUBLIC_KEY_LENGTH)
    }
}

/// Heap-boxed 4,627-byte FIPS 204 `ML-DSA-87` operational signature.
#[derive(Clone, PartialEq, Eq)]
pub struct OpSignature(Box<[u8; OP_SIGNATURE_LENGTH]>);

impl OpSignature {
    /// Construct an [`OpSignature`] from an already heap-boxed 4,627-byte array.
    #[must_use]
    pub fn from_boxed(bytes: Box<[u8; OP_SIGNATURE_LENGTH]>) -> Self {
        Self(bytes)
    }

    /// Construct an [`OpSignature`] from a heap `Vec<u8>`, requiring exact length
    /// [`OP_SIGNATURE_LENGTH`], without copying the signature bytes a second time.
    pub fn from_vec(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() != OP_SIGNATURE_LENGTH {
            return Err(Error::InvalidSignature);
        }
        let boxed: Box<[u8; OP_SIGNATURE_LENGTH]> = bytes
            .into_boxed_slice()
            .try_into()
            .map_err(|_| Error::InvalidSignature)?;
        Ok(Self(boxed))
    }

    /// Construct an [`OpSignature`] from a byte slice, requiring exact length
    /// [`OP_SIGNATURE_LENGTH`].
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != OP_SIGNATURE_LENGTH {
            return Err(Error::InvalidSignature);
        }
        Self::from_vec(bytes.to_vec())
    }

    /// Borrow the raw 4,627-byte signature array.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; OP_SIGNATURE_LENGTH] {
        &self.0
    }

    /// Borrow the signature as a byte slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Copy the signature bytes into a newly allocated `Vec<u8>`.
    #[must_use]
    pub fn to_vec(&self) -> Vec<u8> {
        self.0.as_slice().to_vec()
    }
}

impl AsRef<[u8]> for OpSignature {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl TryFrom<&[u8]> for OpSignature {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self> {
        Self::from_slice(bytes)
    }
}

impl fmt::Debug for OpSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OpSignature([{} bytes])", OP_SIGNATURE_LENGTH)
    }
}

/// 32-byte seed-backed FIPS 204 `ML-DSA-87` operational signing (secret) key with
/// [`ZeroizeOnDrop`].
///
/// The inner [`ml_dsa::SigningKey`] zeroes both the 32-byte seed and every expanded secret
/// polynomial on drop (compiled with `ml-dsa/zeroize` and `ml-dsa/alloc`).
pub struct OpSecretKey {
    inner: ml_dsa::SigningKey<MlDsa87>,
}

const _: () = {
    const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<ml_dsa::SigningKey<MlDsa87>>();
};

impl ZeroizeOnDrop for OpSecretKey {}

impl OpSecretKey {
    /// Generate a fresh `ML-DSA-87` operational keypair from the system CSPRNG.
    ///
    /// # Panics
    ///
    /// Panics if the system CSPRNG fails. Prefer [`try_generate`](Self::try_generate) when RNG
    /// errors must be handled without panicking.
    #[must_use]
    pub fn generate() -> Self {
        Self::try_generate().expect("system CSPRNG failed")
    }

    /// Generate a fresh `ML-DSA-87` operational keypair from the system CSPRNG, returning
    /// [`Error::Rng`] if the OS/WASM RNG fails.
    pub fn try_generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; OP_SECRET_KEY_SEED_LENGTH]);
        getrandom::fill(seed.as_mut_slice()).map_err(|_| Error::Rng)?;
        Ok(Self::from_seed(&seed))
    }

    /// Deterministically derive an `ML-DSA-87` operational keypair from a 32-byte FIPS 204 seed.
    #[must_use]
    pub fn from_seed(seed: &[u8; OP_SECRET_KEY_SEED_LENGTH]) -> Self {
        let inner = ml_dsa::SigningKey::<MlDsa87>::new_from_slice(seed.as_slice())
            .expect("32-byte slice matches ML-DSA-87 seed length");
        Self { inner }
    }

    /// Construct an [`OpSecretKey`] from a 32-byte seed slice.
    pub fn from_seed_slice(bytes: &[u8]) -> Result<Self> {
        let seed: &[u8; OP_SECRET_KEY_SEED_LENGTH] =
            bytes.try_into().map_err(|_| Error::InvalidOpSecretKey)?;
        Ok(Self::from_seed(seed))
    }

    /// Export the canonical 32-byte FIPS 204 seed in a [`Zeroizing`] buffer.
    #[must_use]
    pub fn to_seed(&self) -> Zeroizing<[u8; OP_SECRET_KEY_SEED_LENGTH]> {
        let mut out = Zeroizing::new([0u8; OP_SECRET_KEY_SEED_LENGTH]);
        out.copy_from_slice(self.inner.as_seed().as_slice());
        out
    }

    /// Return the corresponding 2,592-byte [`OpPublicKey`], reusing the precomputed verifying key.
    #[must_use]
    pub fn public_key(&self) -> OpPublicKey {
        let vk: &ml_dsa::VerifyingKey<MlDsa87> = self.inner.as_ref();
        let enc = vk.encode();
        let raw: Box<[u8; OP_PUBLIC_KEY_LENGTH]> = enc
            .as_slice()
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .expect("ML-DSA-87 verifying key encodes to 2,592 bytes");
        OpPublicKey {
            raw,
            verifying_key: vk.clone(),
        }
    }

    /// Sign `msg` with FIPS 204 **hedged (randomized)** `ML-DSA-87` using context string `ctx`.
    ///
    /// Draws a fresh 32-byte randomizer from the system CSPRNG on every invocation. Context strings
    /// longer than 255 bytes are rejected with [`Error::ContextTooLong`].
    pub fn try_sign(&self, ctx: &[u8], msg: &[u8]) -> Result<OpSignature> {
        if ctx.len() > MAX_CONTEXT_LENGTH {
            return Err(Error::ContextTooLong);
        }
        let mut rng = FixedBytesRng::<32>::from_os_rng()?;
        let sig = self
            .inner
            .expanded_key()
            .sign_randomized(msg, ctx, &mut rng)
            .map_err(|_| Error::SigningFailed)?;
        let enc = sig.encode();
        OpSignature::from_slice(enc.as_slice())
    }

    /// Sign `msg` with FIPS 204 `ML-DSA-87` using a caller-supplied 32-byte randomizer (or
    /// FIPS 204 deterministic mode when `rnd` is `None`).
    ///
    /// Intended for deterministic FIPS 204 KAT testing; production signing MUST use
    /// [`try_sign`](Self::try_sign) (hedged).
    #[cfg(feature = "kat")]
    pub fn sign_with_randomizer(
        &self,
        ctx: &[u8],
        msg: &[u8],
        rnd: Option<&[u8; 32]>,
    ) -> Result<OpSignature> {
        if ctx.len() > MAX_CONTEXT_LENGTH {
            return Err(Error::ContextTooLong);
        }
        let sig = match rnd {
            Some(bytes) => {
                let mut rng = FixedBytesRng::from_zeroizing(Zeroizing::new(*bytes));
                self.inner
                    .expanded_key()
                    .sign_randomized(msg, ctx, &mut rng)
                    .map_err(|_| Error::SigningFailed)?
            }
            None => self
                .inner
                .expanded_key()
                .sign_deterministic(msg, ctx)
                .map_err(|_| Error::SigningFailed)?,
        };
        let enc = sig.encode();
        OpSignature::from_slice(enc.as_slice())
    }
}

impl Clone for OpSecretKey {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl PartialEq for OpSecretKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(
            self.inner
                .as_seed()
                .as_slice()
                .ct_eq(other.inner.as_seed().as_slice()),
        )
    }
}

impl Eq for OpSecretKey {}

impl fmt::Debug for OpSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpSecretKey").finish_non_exhaustive()
    }
}

/// Derive the stable private 32-byte `peer_slot_key` once at vault creation via
/// `HKDF-SHA512(salt = None, ikm = vault_identity_secret, info = b"ratchetx2.v3/peer-slot-key\0")`.
///
/// This key MUST NEVER be derived from the rotating operational signing key so certificate rotation
/// never orphans existing write-token grants.
pub fn derive_peer_slot_key(
    vault_identity_secret: &[u8],
) -> Result<Zeroizing<[u8; PEER_SLOT_KEY_LENGTH]>> {
    if vault_identity_secret.is_empty() {
        return Err(Error::EmptySecret);
    }
    let hk = Hkdf::<Sha512>::new(None, vault_identity_secret);
    let mut out = Zeroizing::new([0u8; PEER_SLOT_KEY_LENGTH]);
    hk.expand(PEER_SLOT_KEY_INFO, out.as_mut_slice())
        .expect("32-byte HKDF-SHA512 output is within bounds");
    Ok(out)
}

/// Heap-boxed 1,568-byte `ML-KEM-1024` ciphertext paired with its zeroizing 32-byte shared secret.
pub type IkKemEncapsulation = (
    Box<[u8; IK_KEM_CIPHERTEXT_LENGTH]>,
    Zeroizing<[u8; IK_KEM_SHARED_SECRET_LENGTH]>,
);

/// Certified FIPS 203 `ML-KEM-1024` identity encapsulation (public) key (`1,568` bytes) embedded
/// inside a v3 [`DelegationCert`](crate::DelegationCert) for deniable implicit-KEM initiator
/// authentication.
#[derive(Clone, PartialEq, Eq)]
pub struct IkKemPublicKey(Arc<[u8; IK_KEM_PUBLIC_KEY_LENGTH]>);

impl IkKemPublicKey {
    /// Validate and construct an [`IkKemPublicKey`] from an exact 1,568-byte array, enforcing
    /// FIPS 203 coefficient modulus bounds (`< 3329`).
    pub fn from_bytes(bytes: &[u8; IK_KEM_PUBLIC_KEY_LENGTH]) -> Result<Self> {
        Self::from_slice(bytes.as_slice())
    }

    /// Validate and construct an [`IkKemPublicKey`] from a byte slice.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != IK_KEM_PUBLIC_KEY_LENGTH {
            return Err(Error::InvalidKemPublicKey);
        }
        EncapsulationKey1024::new_from_slice(bytes).map_err(|_| Error::InvalidKemPublicKey)?;
        let arr: Arc<[u8; IK_KEM_PUBLIC_KEY_LENGTH]> = Arc::<[u8]>::from(bytes)
            .try_into()
            .map_err(|_| Error::InvalidKemPublicKey)?;
        Ok(Self(arr))
    }

    /// Construct an [`IkKemPublicKey`] from already-validated owned bytes.
    pub fn from_vec(bytes: Vec<u8>) -> Result<Self> {
        Self::from_slice(&bytes)
    }

    /// Borrow the raw 1,568-byte FIPS 203 encapsulation key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; IK_KEM_PUBLIC_KEY_LENGTH] {
        &self.0
    }

    /// Borrow the raw encapsulation key as a slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Copy the raw 1,568-byte encapsulation key into a boxed array.
    #[must_use]
    pub fn to_boxed_bytes(&self) -> Box<[u8; IK_KEM_PUBLIC_KEY_LENGTH]> {
        Box::new(*self.0)
    }

    /// Encapsulate a fresh 32-byte shared secret to this identity KEM key using OS CSPRNG.
    pub fn encapsulate(&self) -> Result<IkKemEncapsulation> {
        let mut m = Zeroizing::new([0u8; 32]);
        getrandom::fill(m.as_mut_slice()).map_err(|_| Error::Rng)?;
        self.encapsulate_with_m(&m)
    }

    /// Deterministic `ML-KEM-1024` encapsulation for FIPS 203 KATs (production callers MUST use
    /// [`encapsulate`](Self::encapsulate)).
    #[cfg(feature = "kat")]
    pub fn encapsulate_deterministic(&self, m: &[u8; 32]) -> Result<IkKemEncapsulation> {
        self.encapsulate_with_m(m)
    }

    fn encapsulate_with_m(&self, m: &[u8; 32]) -> Result<IkKemEncapsulation> {
        let ek = EncapsulationKey1024::new_from_slice(self.0.as_slice())
            .map_err(|_| Error::InvalidKemPublicKey)?;
        let m_arr = Zeroizing::new(ml_kem::B32::from(*m));
        let (ct, mut ss) = ek.encapsulate_deterministic(&m_arr);
        let mut out = Zeroizing::new([0u8; IK_KEM_SHARED_SECRET_LENGTH]);
        out.copy_from_slice(ss.as_slice());
        ss.zeroize();
        let ct_box: Box<[u8; IK_KEM_CIPHERTEXT_LENGTH]> = ct
            .as_slice()
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .expect("ML-KEM-1024 ciphertext is 1,568 bytes");
        Ok((ct_box, out))
    }
}

impl AsRef<[u8]> for IkKemPublicKey {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl TryFrom<&[u8]> for IkKemPublicKey {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self> {
        Self::from_slice(bytes)
    }
}

impl fmt::Debug for IkKemPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IkKemPublicKey([{} bytes])", IK_KEM_PUBLIC_KEY_LENGTH)
    }
}

/// 64-byte FIPS 203 `(d || z)` seed-backed `ML-KEM-1024` identity decapsulation (secret) key with
/// [`ZeroizeOnDrop`], certified alongside [`OpSecretKey`] in a v3
/// [`DelegationCert`](crate::DelegationCert).
pub struct IkKemSecretKey {
    seed: Zeroizing<[u8; IK_KEM_SECRET_KEY_SEED_LENGTH]>,
    ek: Arc<[u8; IK_KEM_PUBLIC_KEY_LENGTH]>,
}

const _: () = {
    const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<DecapsulationKey1024>();
};

impl ZeroizeOnDrop for IkKemSecretKey {}

impl Clone for IkKemSecretKey {
    fn clone(&self) -> Self {
        Self {
            seed: self.seed.clone(),
            ek: Arc::clone(&self.ek),
        }
    }
}

impl PartialEq for IkKemSecretKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.seed.as_slice().ct_eq(other.seed.as_slice()))
    }
}

impl Eq for IkKemSecretKey {}

impl fmt::Debug for IkKemSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IkKemSecretKey([REDACTED])")
    }
}

impl IkKemSecretKey {
    /// Generate a fresh `ML-KEM-1024` identity keypair from the system CSPRNG.
    ///
    /// # Panics
    ///
    /// Panics if the system CSPRNG fails. Prefer [`try_generate`](Self::try_generate).
    #[must_use]
    pub fn generate() -> Self {
        Self::try_generate().expect("system CSPRNG failed")
    }

    /// Generate a fresh `ML-KEM-1024` identity keypair from the system CSPRNG, returning
    /// [`Error::Rng`] if the OS/WASM RNG fails.
    pub fn try_generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; IK_KEM_SECRET_KEY_SEED_LENGTH]);
        getrandom::fill(seed.as_mut_slice()).map_err(|_| Error::Rng)?;
        Ok(Self::from_seed(&seed))
    }

    /// Deterministically derive an `ML-KEM-1024` identity keypair from a 64-byte FIPS 203 seed.
    #[must_use]
    pub fn from_seed(seed: &[u8; IK_KEM_SECRET_KEY_SEED_LENGTH]) -> Self {
        let seed_arr = Zeroizing::new(ml_kem::Seed::from(*seed));
        let dk = DecapsulationKey1024::from_seed(*seed_arr);
        let ek_bytes = dk.encapsulation_key().to_bytes();
        let ek: Arc<[u8; IK_KEM_PUBLIC_KEY_LENGTH]> = Arc::<[u8]>::from(ek_bytes.as_slice())
            .try_into()
            .expect("ML-KEM-1024 encapsulation key is 1,568 bytes");
        Self {
            seed: Zeroizing::new(*seed),
            ek,
        }
    }

    /// Construct an [`IkKemSecretKey`] from a 64-byte seed slice.
    pub fn from_seed_slice(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; IK_KEM_SECRET_KEY_SEED_LENGTH] =
            bytes.try_into().map_err(|_| Error::InvalidIkKemSecretKey)?;
        Ok(Self::from_seed(&arr))
    }

    /// Export the 64-byte FIPS 203 `(d || z)` seed wrapped in [`Zeroizing`].
    #[must_use]
    pub fn to_seed(&self) -> Zeroizing<[u8; IK_KEM_SECRET_KEY_SEED_LENGTH]> {
        self.seed.clone()
    }

    /// Return the corresponding certified [`IkKemPublicKey`].
    #[must_use]
    pub fn public_key(&self) -> IkKemPublicKey {
        IkKemPublicKey(Arc::clone(&self.ek))
    }

    /// Borrow the raw 1,568-byte encapsulation key bytes.
    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8; IK_KEM_PUBLIC_KEY_LENGTH] {
        &self.ek
    }

    /// Decapsulate a 1,568-byte `ML-KEM-1024` ciphertext using this secret key.
    pub fn decapsulate(
        &self,
        ct_bytes: &[u8],
    ) -> Result<Zeroizing<[u8; IK_KEM_SHARED_SECRET_LENGTH]>> {
        if ct_bytes.len() != IK_KEM_CIPHERTEXT_LENGTH {
            return Err(Error::InvalidKemCiphertext);
        }
        let seed_arr = Zeroizing::new(ml_kem::Seed::from(*self.seed));
        let dk = DecapsulationKey1024::from_seed(*seed_arr);
        let mut ss = dk
            .decapsulate_slice(ct_bytes)
            .map_err(|_| Error::InvalidKemCiphertext)?;
        let mut out = Zeroizing::new([0u8; IK_KEM_SHARED_SECRET_LENGTH]);
        out.copy_from_slice(ss.as_slice());
        ss.zeroize();
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slh_from_seeds_matches_fips205_keygen_internal() {
        let sk_seed = [0x01u8; 32];
        let sk_prf = [0x02u8; 32];
        let pk_seed = [0x03u8; 32];

        let ours = RootSecretKey::from_seeds(&sk_seed, &sk_prf, &pk_seed);
        let upstream =
            slh_dsa::SigningKey::<Sha2_256f>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
        assert_eq!(ours.to_bytes().as_slice(), upstream.to_bytes().as_slice());
        assert_eq!(
            ours.public_key().as_bytes().as_slice(),
            upstream.as_ref().to_bytes().as_slice()
        );
    }

    #[test]
    fn random_keygen_and_roundtrip_work() {
        let root_a = RootSecretKey::try_generate().expect("root keygen a");
        let root_b = RootSecretKey::try_generate().expect("root keygen b");
        assert_ne!(root_a.public_key(), root_b.public_key());
        assert_ne!(root_a.account_id(), root_b.account_id());

        let op_a = OpSecretKey::try_generate().expect("op keygen a");
        let op_b = OpSecretKey::try_generate().expect("op keygen b");
        assert_ne!(op_a.public_key(), op_b.public_key());
        assert_eq!(OpSecretKey::from_seed(&op_a.to_seed()), op_a);
    }
}
