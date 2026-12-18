//! Bounded wire decoding for the encrypted header, including inside other prost messages.

use bytes::{Buf, BufMut, Bytes};
use prost::{
    DecodeError, Message,
    encoding::{self, DecodeContext, WireType},
};

use crate::MAX_HEADER_SIZE;

/// Encrypted ratchet header and message content from `party.v3.EncryptedMessage`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct EncryptedMessage {
    /// Authenticated encrypted header, at most 8 KiB on the wire.
    #[cfg_attr(
        feature = "serde",
        serde(
            serialize_with = "header::serialize",
            deserialize_with = "header::deserialize"
        )
    )]
    pub header: Bytes,
    /// Encrypted content authenticated with the associated data and encrypted header.
    pub content: Bytes,
}

// prost 0.14 exposes this constructor for custom Message implementations.
#[allow(deprecated)]
impl Message for EncryptedMessage {
    fn encode_raw(&self, buf: &mut impl BufMut) {
        if !self.header.is_empty() {
            encoding::bytes::encode(1, &self.header, buf);
        }
        if !self.content.is_empty() {
            encoding::bytes::encode(2, &self.content, buf);
        }
    }

    fn encoded_len(&self) -> usize {
        [(1, &self.header), (2, &self.content)]
            .into_iter()
            .filter(|(_, b)| !b.is_empty())
            .map(|(tag, b)| encoding::bytes::encoded_len(tag, b))
            .sum()
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire_type: WireType,
        buf: &mut impl Buf,
        ctx: DecodeContext,
    ) -> Result<(), DecodeError> {
        match tag {
            1 => {
                encoding::check_wire_type(WireType::LengthDelimited, wire_type)?;
                let len = prost::decode_length_delimiter(&mut *buf)?;
                if len > MAX_HEADER_SIZE {
                    return Err(DecodeError::new("encrypted header exceeds 8 KiB"));
                }
                if len > buf.remaining() {
                    return Err(DecodeError::new("truncated encrypted header"));
                }
                self.header = buf.copy_to_bytes(len);
                Ok(())
            }
            2 => encoding::bytes::merge(wire_type, &mut self.content, buf, ctx),
            _ => encoding::skip_field(wire_type, tag, buf, ctx),
        }
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

#[cfg(feature = "serde")]
mod header {
    use super::*;
    use core::fmt;
    use serde::{
        Deserializer,
        de::{self, DeserializeSeed, SeqAccess, Visitor},
    };

    // A sequence exposes a binary length prefix before a decoder allocates a byte buffer.
    // This is wire-identical to bytes in postcard and to the numeric array in JSON.
    pub(super) fn serialize<S: serde::Serializer>(bytes: &Bytes, s: S) -> Result<S::Ok, S::Error> {
        serde::Serialize::serialize(bytes.as_ref(), s)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Bytes, D::Error> {
        if d.is_human_readable() {
            // serde_json would unescape an invalid string to describe a sequence type error.
            // Its raw token interface lets us reject the token before decoding any characters.
            d.deserialize_newtype_struct("$serde_json::private::RawValue", HeaderVisitor)
        } else {
            d.deserialize_seq(HeaderVisitor)
        }
    }

    struct HeaderVisitor;
    impl<'de> Visitor<'de> for HeaderVisitor {
        type Value = Bytes;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("at most 8192 header bytes")
        }

        fn visit_bytes<E: de::Error>(self, bytes: &[u8]) -> Result<Bytes, E> {
            if bytes.len() > MAX_HEADER_SIZE {
                return Err(E::invalid_length(bytes.len(), &self));
            }
            Ok(Bytes::copy_from_slice(bytes))
        }

        fn visit_byte_buf<E: de::Error>(self, bytes: Vec<u8>) -> Result<Bytes, E> {
            if bytes.len() > MAX_HEADER_SIZE {
                return Err(E::invalid_length(bytes.len(), &self));
            }
            Ok(bytes.into())
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Bytes, A::Error> {
            if let Some(n) = seq.size_hint()
                && n > MAX_HEADER_SIZE
            {
                return Err(de::Error::invalid_length(n, &self));
            }
            let cap = seq.size_hint().unwrap_or(0).min(MAX_HEADER_SIZE);
            let mut bytes = Vec::with_capacity(cap);
            while let Some(byte) = seq.next_element::<u8>()? {
                if bytes.len() >= MAX_HEADER_SIZE {
                    return Err(de::Error::invalid_length(MAX_HEADER_SIZE + 1, &self));
                }
                bytes.push(byte);
            }
            Ok(Bytes::from(bytes))
        }

        fn visit_newtype_struct<D: Deserializer<'de>>(self, d: D) -> Result<Bytes, D::Error> {
            d.deserialize_seq(self)
        }

        fn visit_map<A: de::MapAccess<'de>>(self, mut raw: A) -> Result<Bytes, A::Error> {
            raw.next_key::<de::IgnoredAny>()?
                .ok_or_else(|| de::Error::custom("missing raw header"))?;
            raw.next_value_seed(self)
        }

        fn visit_str<E: de::Error>(self, token: &str) -> Result<Bytes, E> {
            if !token.starts_with('[') || token.contains('"') {
                return Err(E::custom("expected numeric header array"));
            }
            Deserializer::deserialize_seq(&mut serde_json::Deserializer::from_str(token), self)
                .map_err(E::custom)
        }
    }

    impl<'de> DeserializeSeed<'de> for HeaderVisitor {
        type Value = Bytes;
        fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Bytes, D::Error> {
            d.deserialize_str(self)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, PartialEq, Message)]
    struct Envelope {
        #[prost(message, optional, tag = "1")]
        message: Option<EncryptedMessage>,
    }

    #[test]
    fn prost_header_budget_applies_before_copy_and_inside_envelopes() {
        struct NoCopy<'a>(&'a [u8]);
        impl Buf for NoCopy<'_> {
            fn remaining(&self) -> usize {
                self.0.len()
            }
            fn chunk(&self) -> &[u8] {
                self.0
            }
            fn advance(&mut self, n: usize) {
                self.0 = &self.0[n..];
            }
            fn copy_to_bytes(&mut self, _: usize) -> Bytes {
                panic!("oversized header was copied")
            }
        }
        let boundary = EncryptedMessage {
            header: vec![1; MAX_HEADER_SIZE].into(),
            content: vec![2; 16].into(),
        };
        assert_eq!(
            EncryptedMessage::decode(boundary.encode_to_vec().as_slice()).unwrap(),
            boundary
        );
        let too_large = EncryptedMessage {
            header: vec![1; MAX_HEADER_SIZE + 1].into(),
            ..Default::default()
        };
        let mut bytes = too_large.encode_to_vec();
        // A later occurrence of the singular field must not hide an oversized first header.
        bytes.extend_from_slice(&[0x0a, 1, 42]);
        assert!(EncryptedMessage::decode(NoCopy(&bytes)).is_err());
        assert!(
            Envelope::decode(
                Envelope {
                    message: Some(too_large)
                }
                .encode_to_vec()
                .as_slice()
            )
            .is_err()
        );
        assert!(EncryptedMessage::decode(&[0x0a, 2, 42][..]).is_err());
        assert!(EncryptedMessage::decode(&[0x08, 0][..]).is_err());
    }

    #[cfg(feature = "serde")]
    #[test]
    fn serde_header_budget_checks_json_and_postcard_before_materializing_bytes() {
        for n in [0, MAX_HEADER_SIZE, MAX_HEADER_SIZE + 1] {
            let message = EncryptedMessage {
                header: vec![42; n].into(),
                content: Bytes::from_static(b"content"),
            };
            let json = serde_json::to_vec(&message).unwrap();
            let binary = postcard::to_allocvec(&message).unwrap();
            assert_eq!(
                serde_json::from_slice::<EncryptedMessage>(&json).is_ok(),
                n <= MAX_HEADER_SIZE
            );
            assert_eq!(
                postcard::from_bytes::<EncryptedMessage>(&binary).is_ok(),
                n <= MAX_HEADER_SIZE
            );
        }
        // An exact size hint must reject the array without requesting its first byte.
        let unread = std::iter::repeat_with(|| -> u8 { panic!("oversized header was read") })
            .take(MAX_HEADER_SIZE + 1);
        let seq = serde::de::value::SeqDeserializer::<_, serde::de::value::Error>::new(unread);
        assert!(header::deserialize(seq).is_err());
        for token in [
            format!(r#""{}""#, r"\u0041".repeat(16384)),
            r#"[42,"42"]"#.into(),
        ] {
            let json = format!(r#"{{"header":{token},"content":[]}}"#);
            let err = serde_json::from_str::<EncryptedMessage>(&json)
                .unwrap_err()
                .to_string();
            assert!(err.contains("expected numeric header array"));
        }
        assert!(
            serde_json::from_str::<EncryptedMessage>(r#"{"header":[],"content":[],"extra":1}"#)
                .is_err()
        );
    }
}
