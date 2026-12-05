//! Fixed-length secret storage.

use core::fmt;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// A move-only fixed-length secret that wipes its storage on drop.
pub struct SecretBytes<const N: usize>(Zeroizing<[u8; N]>);

impl<const N: usize> SecretBytes<N> {
    /// Take ownership of an already guarded buffer.
    pub fn new(bytes: Zeroizing<[u8; N]>) -> Self {
        Self(bytes)
    }

    /// Borrow the secret for a cryptographic operation.
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> From<[u8; N]> for SecretBytes<N> {
    fn from(bytes: [u8; N]) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

impl<const N: usize> ZeroizeOnDrop for SecretBytes<N> {}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBytes").finish_non_exhaustive()
    }
}

#[cfg(feature = "serde")]
mod serde_impl {
    use super::*;
    use serde::{
        Deserialize, Deserializer, Serialize, Serializer,
        de::{self, SeqAccess, Visitor},
    };

    impl<const N: usize> Serialize for SecretBytes<N> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_bytes(self.0.as_slice())
        }
    }

    impl<'de, const N: usize> Deserialize<'de> for SecretBytes<N> {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct SecretVisitor<const N: usize>;
            impl<'de, const N: usize> Visitor<'de> for SecretVisitor<N> {
                type Value = SecretBytes<N>;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    write!(f, "exactly {N} secret bytes")
                }
                fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                    if v.len() != N {
                        return Err(E::invalid_length(v.len(), &self));
                    }
                    let mut out = Zeroizing::new([0; N]);
                    out.copy_from_slice(v);
                    Ok(SecretBytes(out))
                }
                fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                    self.visit_bytes(&Zeroizing::new(v))
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let mut out = Zeroizing::new([0; N]);
                    for (i, slot) in out.iter_mut().enumerate() {
                        *slot = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(i, &self))?;
                    }
                    if seq.next_element::<u8>()?.is_some() {
                        return Err(de::Error::invalid_length(N + 1, &self));
                    }
                    Ok(SecretBytes(out))
                }
            }
            if d.is_human_readable() {
                d.deserialize_seq(SecretVisitor)
            } else {
                d.deserialize_bytes(SecretVisitor)
            }
        }
    }
}
