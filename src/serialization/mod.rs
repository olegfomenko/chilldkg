//! Serde support for the protocol messages (feature `serde`).
//!
//! The DKG messages ([`ParticipantMsg1`], [`CoordinatorMsg1`],
//! [`ParticipantMsg2`], [`CoordinatorMsg2`]), the [`RecoveryData`] and the
//! signing `PubNonce` implement [`Serialize`](serde::Serialize) and
//! [`Deserialize`](serde::Deserialize).
//!
//! The types here ([`Point`], [`Scalar`], [`Signature`]) are the encodings of
//! their fields, as [`serde_with`] adapters, so they also apply to each
//! element of a sequence. They are public so that types built on top of this
//! crate can encode the same values the same way. A
//! `PartialSignature`, for example, is a bare
//! [`k256::Scalar`]:
//!
//! ```
//! use chilldkg_rs::serialization::serde_with;
//! # #[cfg(feature = "signing")]
//! use chilldkg_rs::sign::PartialSignature;
//! # #[cfg(not(feature = "signing"))]
//! # type PartialSignature = k256::Scalar;
//!
//! #[derive(serde::Serialize, serde::Deserialize)]
//! struct PartialSignatures {
//!     #[serde(with = "serde_with::As::<Vec<(serde_with::Same, chilldkg_rs::serialization::Scalar)>>")]
//!     psigs: Vec<(usize, PartialSignature)>,
//! }
//! ```
//!
//! [`ParticipantMsg1`]: crate::dkg::msg::ParticipantMsg1
//! [`CoordinatorMsg1`]: crate::dkg::msg::CoordinatorMsg1
//! [`ParticipantMsg2`]: crate::dkg::msg::ParticipantMsg2
//! [`CoordinatorMsg2`]: crate::dkg::msg::CoordinatorMsg2
//! [`RecoveryData`]: crate::dkg::msg::RecoveryData
//!
//! # Encoding
//!
//! A message is a struct of its fields, not the reference implementation's
//! concatenated bytes. Each field value, though, is the fixed-size byte string
//! the reference uses for it:
//!
//! - a point is its 33-byte compressed SEC1 encoding. The point at infinity
//!   is never encoded: serializing it is an error, and so is deserializing
//!   the reference's 33 zero bytes for it;
//! - a scalar is 32 bytes, big-endian, and must be below the group order:
//!   it is never reduced;
//! - a Schnorr signature is its 64 bytes.
//!
//! Human-readable formats such as JSON get a lowercase hex string, binary
//! formats such as CBOR a byte string, and deserializing takes only that.
//!
//! # What deserializing checks
//!
//! Only the encoding: the length, that a point is on the curve and not the
//! point at infinity, and that a scalar is below the group order. Whether a
//! value is acceptable in its place, such as vectors of matching lengths, is
//! checked by the state machine that receives it, as for values built any
//! other way. Unknown fields are ignored.
//!
//! Sequences are not bounded: cap the size of what you accept from the network
//! before deserializing it. A message that fails to deserialize is the fault of
//! whoever sent it, just as one the state machine refuses.

use crate::crypto::ec::{
    COMPRESSED_POINT_BYTES_SIZE, EC_SCALAR_BYTES_SIZE, IsIdentity, compress_default,
    decompress_default, parse_scalar_from_bytes,
};
use crate::crypto::schnorr::{SCHNORR_SIG_BYTES_SIZE, SchnorrSignature};
use k256::ProjectivePoint;
use serde::de::{self, Visitor};
use serde::{Deserializer, Serializer, ser};
use serde_with::{DeserializeAs, SerializeAs};
use std::fmt;

/// Re-exported so that `#[serde(with = "chilldkg_rs::serialization::serde_with::As::<…>")]`
/// works without a `serde_with` dependency of your own.
pub use serde_with;

/// Writes `bytes` as lowercase hex in a human-readable format, as a byte
/// string otherwise.
fn serialize_bytes<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    if serializer.is_human_readable() {
        serializer.serialize_str(&hex::encode(bytes))
    } else {
        serializer.serialize_bytes(bytes)
    }
}

/// Reads exactly `N` bytes, then decodes them with `decode`, which returns
/// `None` for bytes that are not a valid `what`.
///
/// A human-readable format must give lowercase hex and a binary one a byte
/// string. A byte string is also taken where a string is asked for: serde
/// buffers a value inside an untagged or internally tagged enum or a
/// `#[serde(flatten)]` struct, and its buffer claims to be human-readable even
/// when it holds a byte string read from a binary format.
fn deserialize_bytes<'de, const N: usize, T, D: Deserializer<'de>>(
    deserializer: D,
    what: &'static str,
    decode: impl FnOnce(&[u8; N]) -> Option<T>,
) -> Result<T, D::Error> {
    struct BytesVisitor<const N: usize>(&'static str);

    impl<const N: usize> Visitor<'_> for BytesVisitor<N> {
        type Value = [u8; N];

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            write!(
                f,
                "a {}: {N} bytes, or {} lowercase hex characters",
                self.0,
                2 * N
            )
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            if v.len() != 2 * N {
                return Err(E::invalid_length(v.len() / 2, &self));
            }
            if v.bytes().any(|c| c.is_ascii_uppercase()) {
                return Err(E::invalid_value(de::Unexpected::Str(v), &self));
            }
            let mut out = [0u8; N];
            hex::decode_to_slice(v, &mut out)
                .map_err(|_| E::invalid_value(de::Unexpected::Str(v), &self))?;
            Ok(out)
        }

        fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
            v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
        }
    }

    let visitor = BytesVisitor::<N>(what);
    let bytes = if deserializer.is_human_readable() {
        deserializer.deserialize_str(visitor)?
    } else {
        deserializer.deserialize_bytes(visitor)?
    };
    decode(&bytes).ok_or_else(|| de::Error::custom(format_args!("invalid {what}")))
}

/// A [`ProjectivePoint`]: 33-byte compressed SEC1. The point at infinity has
/// no encoding: serializing it is an error, as is the reference's all-zero
/// encoding of it when deserializing.
pub struct Point;

impl SerializeAs<ProjectivePoint> for Point {
    fn serialize_as<S: Serializer>(value: &ProjectivePoint, s: S) -> Result<S::Ok, S::Error> {
        if value.is_identity() {
            return Err(ser::Error::custom(
                "the point at infinity cannot be serialized",
            ));
        }
        serialize_bytes(&compress_default(value), s)
    }
}

impl<'de> DeserializeAs<'de, ProjectivePoint> for Point {
    fn deserialize_as<D: Deserializer<'de>>(d: D) -> Result<ProjectivePoint, D::Error> {
        deserialize_bytes::<COMPRESSED_POINT_BYTES_SIZE, _, _>(
            d,
            "compressed secp256k1 point",
            decompress_default,
        )
    }
}

/// A [`k256::Scalar`]: 32 bytes, big-endian, below the group order.
pub struct Scalar;

impl SerializeAs<k256::Scalar> for Scalar {
    fn serialize_as<S: Serializer>(value: &k256::Scalar, s: S) -> Result<S::Ok, S::Error> {
        serialize_bytes(&value.to_bytes(), s)
    }
}

impl<'de> DeserializeAs<'de, k256::Scalar> for Scalar {
    fn deserialize_as<D: Deserializer<'de>>(d: D) -> Result<k256::Scalar, D::Error> {
        deserialize_bytes::<EC_SCALAR_BYTES_SIZE, _, _>(
            d,
            "secp256k1 scalar below the group order",
            |bytes| parse_scalar_from_bytes(*bytes).ok(),
        )
    }
}

/// A [`SchnorrSignature`]: its 64 bytes.
pub struct Signature;

impl SerializeAs<SchnorrSignature> for Signature {
    fn serialize_as<S: Serializer>(value: &SchnorrSignature, s: S) -> Result<S::Ok, S::Error> {
        serialize_bytes(value, s)
    }
}

impl<'de> DeserializeAs<'de, SchnorrSignature> for Signature {
    fn deserialize_as<D: Deserializer<'de>>(d: D) -> Result<SchnorrSignature, D::Error> {
        deserialize_bytes::<SCHNORR_SIG_BYTES_SIZE, _, _>(d, "Schnorr signature", |bytes| {
            Some(*bytes)
        })
    }
}

#[cfg(test)]
mod tests;
