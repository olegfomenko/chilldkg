//! Serde support for the protocol messages (feature `serde`).
//!
//! The DKG messages ([`ParticipantMsg1`], [`CoordinatorMsg1`],
//! [`ParticipantMsg2`], [`CoordinatorMsg2`]), the [`RecoveryData`] and the
//! signing [`PubNonce`] implement [`Serialize`](serde::Serialize) and
//! [`Deserialize`](serde::Deserialize). The types here are the field encodings
//! they use, as [`serde_with`] adapters, so they also apply to every element
//! of a sequence (`#[serde_as(as = "Vec<Point>")]`). They are public so that
//! types built on top of this crate can use the same ones, for example for a
//! [`PartialSignature`](crate::sign::PartialSignature), which is a bare
//! [`k256::Scalar`]: `#[serde_as(as = "chilldkg_rs::serialization::Scalar")]`.
//!
//! [`ParticipantMsg1`]: crate::dkg::msg::ParticipantMsg1
//! [`CoordinatorMsg1`]: crate::dkg::msg::CoordinatorMsg1
//! [`ParticipantMsg2`]: crate::dkg::msg::ParticipantMsg2
//! [`CoordinatorMsg2`]: crate::dkg::msg::CoordinatorMsg2
//! [`RecoveryData`]: crate::dkg::msg::RecoveryData
//! [`PubNonce`]: crate::sign::PubNonce
//!
//! # Encoding
//!
//! Every value is the fixed-size byte string the reference implementation
//! uses:
//!
//! - a point is its 33-byte compressed SEC1 encoding, and the identity is
//!   33 zero bytes (the reference's `to_bytes_compressed_with_infinity`);
//! - a scalar is 32 bytes, big-endian, and must be below the group order:
//!   it is never reduced;
//! - a Schnorr signature is its 64 bytes.
//!
//! Human-readable formats such as JSON get a lowercase hex string, binary
//! formats such as CBOR a byte string.
//!
//! # What deserializing checks
//!
//! Only the encoding: the length, that a point is on the curve, and that a
//! scalar is below the group order. Whether a value is acceptable in its
//! place, such as a non-identity nonce or vectors of matching lengths, is
//! checked by the state machine that receives it, as for values built any
//! other way.

use crate::crypto::ec::{
    COMPRESSED_POINT_BYTES_SIZE, EC_SCALAR_BYTES_SIZE, compress_default, decompress_default,
    parse_scalar_from_bytes,
};
use k256::ProjectivePoint;
use serde::{Deserializer, Serializer, de};
use serde_with::formats::Lowercase;
use serde_with::hex::Hex;
use serde_with::{Bytes, DeserializeAs, IfIsHumanReadable, SerializeAs};

/// A fixed-size byte string, as lowercase hex in a human-readable format and a
/// byte string otherwise.
type Raw = IfIsHumanReadable<Hex<Lowercase>, Bytes>;

/// A [`SchnorrSignature`](crate::crypto::schnorr::SchnorrSignature): its 64
/// bytes.
pub type Signature = Raw;

/// Reads `N` bytes, then decodes them with `decode`, which returns `None` for
/// bytes that are not a valid `what`.
fn decode<'de, const N: usize, T, D: Deserializer<'de>>(
    deserializer: D,
    what: &str,
    decode: impl FnOnce(&[u8; N]) -> Option<T>,
) -> Result<T, D::Error> {
    let bytes: [u8; N] = Raw::deserialize_as(deserializer)?;
    decode(&bytes).ok_or_else(|| de::Error::custom(format_args!("invalid {what}")))
}

/// A [`ProjectivePoint`]: 33-byte compressed SEC1, the identity as zeros.
pub struct Point;

impl SerializeAs<ProjectivePoint> for Point {
    fn serialize_as<S: Serializer>(value: &ProjectivePoint, s: S) -> Result<S::Ok, S::Error> {
        Raw::serialize_as(&compress_default(value), s)
    }
}

impl<'de> DeserializeAs<'de, ProjectivePoint> for Point {
    fn deserialize_as<D: Deserializer<'de>>(d: D) -> Result<ProjectivePoint, D::Error> {
        decode(
            d,
            "compressed secp256k1 point",
            |bytes: &[u8; COMPRESSED_POINT_BYTES_SIZE]| {
                if bytes.iter().all(|b| *b == 0) {
                    return Some(ProjectivePoint::IDENTITY);
                }
                decompress_default(bytes)
            },
        )
    }
}

/// A [`k256::Scalar`]: 32 bytes, big-endian, below the group order.
pub struct Scalar;

impl SerializeAs<k256::Scalar> for Scalar {
    fn serialize_as<S: Serializer>(value: &k256::Scalar, s: S) -> Result<S::Ok, S::Error> {
        Raw::serialize_as(&<[u8; EC_SCALAR_BYTES_SIZE]>::from(value.to_bytes()), s)
    }
}

impl<'de> DeserializeAs<'de, k256::Scalar> for Scalar {
    fn deserialize_as<D: Deserializer<'de>>(d: D) -> Result<k256::Scalar, D::Error> {
        decode(
            d,
            "secp256k1 scalar below the group order",
            |bytes: &[u8; EC_SCALAR_BYTES_SIZE]| parse_scalar_from_bytes(*bytes).ok(),
        )
    }
}

#[cfg(test)]
mod tests;
