//! Checks the serde encoding of every message against the vectors in
//! `tests/vectors/serde.json`.
//!
//! Each vector holds a message as the reference implementation encodes it
//! (`reference`), taken from the BIP-FROST-DKG and BIP-FROST-signing vectors
//! the other tests use, and what serde has to produce for it: the JSON
//! (`json`) and the CBOR, as hex (`cbor`). The message is parsed from the
//! reference bytes, and must serialize to exactly those and parse back from
//! both.
//!
//! The vectors must also be the reference bytes cut into the message's fields,
//! in order: lowercase hex strings in the JSON, byte strings in the CBOR. So
//! they cannot drift from the reference encoding.

use chilldkg_rs::crypto::certeq::CertEQTranscript;
use chilldkg_rs::dkg::msg::{ParticipantMsg2, RecoveryData};
use ciborium::Value as Cbor;
use common::{
    parse_coordinator_msg1, parse_coordinator_msg2, parse_hex_array, parse_participant_msg1,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value as Json;
use std::fmt::Debug;
use std::sync::LazyLock;

pub mod common;

static VECTORS: LazyLock<Json> = LazyLock::new(|| {
    serde_json::from_str(include_str!("vectors/serde.json")).expect("valid vectors file")
});

fn t() -> usize {
    VECTORS["t"].as_u64().unwrap() as usize
}

fn n() -> usize {
    VECTORS["n"].as_u64().unwrap() as usize
}

/// The reference bytes of vector `name`, as hex.
fn reference(name: &str) -> &'static str {
    VECTORS[name]["reference"].as_str().unwrap()
}

/// One field of a message: the size of each of its values, and how many there
/// are, `None` for a single value rather than a sequence.
struct Field {
    name: &'static str,
    size: usize,
    count: Option<usize>,
}

const fn one(name: &'static str, size: usize) -> Field {
    Field {
        name,
        size,
        count: None,
    }
}

const fn many(name: &'static str, size: usize, count: usize) -> Field {
    Field {
        name,
        size,
        count: Some(count),
    }
}

/// `bytes` cut, in order, into `fields`, which must use them up exactly: as
/// JSON with hex strings and as CBOR with byte strings.
fn cut(bytes: &[u8], fields: &[Field]) -> (serde_json::Map<String, Json>, Vec<(Cbor, Cbor)>) {
    let mut offset = 0;
    let mut take = |size: usize| {
        let value = &bytes[offset..offset + size];
        offset += size;
        (
            Json::String(hex::encode(value)),
            Cbor::Bytes(value.to_vec()),
        )
    };

    let mut json = serde_json::Map::new();
    let mut cbor = Vec::new();
    for field in fields {
        let (j, c) = match field.count {
            None => take(field.size),
            Some(count) => {
                let (j, c): (Vec<_>, Vec<_>) = (0..count).map(|_| take(field.size)).unzip();
                (Json::Array(j), Cbor::Array(c))
            }
        };
        json.insert(field.name.to_owned(), j);
        cbor.push((Cbor::Text(field.name.to_owned()), c));
    }
    assert_eq!(offset, bytes.len(), "the fields do not cover the message");

    (json, cbor)
}

/// Checks `message` against vector `name`: it serializes to the vector's JSON
/// and CBOR, and both parse back to it. The vector itself must be the
/// reference bytes cut into the message's fields: `cut_json` and `cut_cbor`.
fn check<T: Serialize + DeserializeOwned + PartialEq + Debug>(
    name: &str,
    message: &T,
    cut_json: Json,
    cut_cbor: Cbor,
) {
    let json = VECTORS[name]["json"].clone();
    let cbor = hex::decode(VECTORS[name]["cbor"].as_str().unwrap()).unwrap();

    assert_eq!(json, cut_json, "the {name} JSON is not its reference bytes");
    let mut cut_cbor_bytes = Vec::new();
    ciborium::into_writer(&cut_cbor, &mut cut_cbor_bytes).unwrap();
    assert_eq!(
        hex::encode(&cbor),
        hex::encode(cut_cbor_bytes),
        "the {name} CBOR is not its reference bytes"
    );

    assert_eq!(
        serde_json::to_value(message).unwrap(),
        json,
        "{name} to JSON"
    );
    assert_eq!(
        &serde_json::from_value::<T>(json).unwrap(),
        message,
        "{name} from JSON"
    );

    let mut serialized = Vec::new();
    ciborium::into_writer(message, &mut serialized).unwrap();
    assert_eq!(
        hex::encode(serialized),
        hex::encode(&cbor),
        "{name} to CBOR"
    );
    assert_eq!(
        &ciborium::from_reader::<T, _>(cbor.as_slice()).unwrap(),
        message,
        "{name} from CBOR"
    );
}

/// [`check`] for a message whose fields are all cut from its reference bytes.
fn check_flat<T: Serialize + DeserializeOwned + PartialEq + Debug>(
    name: &str,
    message: &T,
    fields: &[Field],
) {
    let (json, cbor) = cut(&hex::decode(reference(name)).unwrap(), fields);
    check(name, message, Json::Object(json), Cbor::Map(cbor));
}

#[test]
fn participant_msg1() {
    let message = parse_participant_msg1(reference("participant_msg1"), t(), n()).unwrap();
    check_flat(
        "participant_msg1",
        &message,
        &[
            many("commitment", 33, t()),
            one("pop", 64),
            one("pubnonce", 33),
            many("enc_shares", 32, n()),
        ],
    );
}

#[test]
fn coordinator_msg1() {
    let message = parse_coordinator_msg1(reference("coordinator_msg1"), t(), n()).unwrap();
    check_flat(
        "coordinator_msg1",
        &message,
        &[
            many("coms_to_secrets", 33, n()),
            many("sum_coms_to_nonconst_terms", 33, t() - 1),
            many("pops", 64, n()),
            many("pubnonces", 33, n()),
            many("enc_secshares", 32, n()),
        ],
    );
}

#[test]
fn participant_msg2() {
    let message = ParticipantMsg2 {
        sig: parse_hex_array(reference("participant_msg2")).unwrap(),
    };
    check_flat("participant_msg2", &message, &[one("sig", 64)]);
}

#[test]
fn coordinator_msg2() {
    let message = parse_coordinator_msg2(reference("coordinator_msg2")).unwrap();
    check_flat("coordinator_msg2", &message, &[many("cert", 64, n())]);
}

/// The reference encodes recovery data as the CertEq transcript (`t` as four
/// big-endian bytes, then its points and scalars), then the certificate.
#[test]
fn recovery_data() {
    let (t, n) = (t(), n());
    let bytes = hex::decode(reference("recovery_data")).unwrap();
    let (transcript_bytes, cert_bytes) = bytes.split_at(bytes.len() - 64 * n);
    assert_eq!(transcript_bytes[..4], (t as u32).to_be_bytes());

    let message = RecoveryData {
        transcript: CertEQTranscript::try_from((transcript_bytes, n)).unwrap(),
        cert: cert_bytes
            .chunks(64)
            .map(|sig| sig.try_into().unwrap())
            .collect(),
    };

    let (mut transcript_json, mut transcript_cbor) = cut(
        &transcript_bytes[4..],
        &[
            many("sum_commitment", 33, t),
            many("host_pubkeys", 33, n),
            many("pubnonces", 33, n),
            many("enc_secshares", 32, n),
        ],
    );
    transcript_json.insert("t".into(), Json::from(t));
    transcript_cbor.insert(0, (Cbor::Text("t".into()), Cbor::Integer(t.into())));
    let (mut json, cert_cbor) = cut(cert_bytes, &[many("cert", 64, n)]);
    json.insert("transcript".into(), Json::Object(transcript_json));

    let cbor = Cbor::Map(
        [(Cbor::Text("transcript".into()), Cbor::Map(transcript_cbor))]
            .into_iter()
            .chain(cert_cbor)
            .collect(),
    );

    check("recovery_data", &message, Json::Object(json), cbor);
}

#[cfg(feature = "signing")]
#[test]
fn pubnonce() {
    let message = common::parse_pubnonce_hex(reference("pubnonce")).unwrap();
    check_flat("pubnonce", &message, &[one("R1", 33), one("R2", 33)]);
}
