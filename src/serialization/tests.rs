use crate::dkg::msg::{CoordinatorMsg1, CoordinatorMsg2, ParticipantMsg1, ParticipantMsg2};
use crate::dkg::{Coordinator, Participant};
use ::serde::de::DeserializeOwned;
use ::serde::{Deserialize, Serialize};
use k256::{ProjectivePoint, Scalar};
use rand_core::OsRng;
use std::fmt::Debug;

/// The generator, compressed.
const G_HEX: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
/// The group order, which no scalar may equal or exceed.
const ORDER_HEX: &str = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Point(#[serde(with = "serde_with::As::<super::Point>")] ProjectivePoint);

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Sc(#[serde(with = "serde_with::As::<super::Scalar>")] Scalar);

fn json<T: Serialize>(value: &T) -> serde_json::Value {
    serde_json::to_value(value).unwrap()
}

fn from_json<T: DeserializeOwned>(value: serde_json::Value) -> Result<T, serde_json::Error> {
    serde_json::from_value(value)
}

fn to_cbor<T: Serialize>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).unwrap();
    out
}

/// Round-trips `value` through JSON and CBOR, checks it comes back equal, and
/// returns the JSON copy.
fn round_trip<T: Serialize + DeserializeOwned + PartialEq + Debug>(value: &T) -> T {
    let cbor: T = ciborium::from_reader(to_cbor(value).as_slice()).unwrap();
    assert_eq!(&cbor, value, "CBOR round trip");
    let json: T = from_json(json(value)).unwrap();
    assert_eq!(&json, value, "JSON round trip");
    json
}

#[test]
fn a_point_is_compressed_sec1() {
    assert_eq!(json(&Point(ProjectivePoint::GENERATOR)), G_HEX);
    // A CBOR byte string (major type 2) of 33 bytes, then the same bytes.
    let mut cbor = vec![0x58, 33];
    cbor.extend(hex::decode(G_HEX).unwrap());
    assert_eq!(to_cbor(&Point(ProjectivePoint::GENERATOR)), cbor);

    round_trip(&Point(ProjectivePoint::GENERATOR));
}

#[test]
fn the_point_at_infinity_is_never_encoded() {
    assert!(serde_json::to_value(Point(ProjectivePoint::IDENTITY)).is_err());
    let mut cbor = Vec::new();
    assert!(ciborium::into_writer(&Point(ProjectivePoint::IDENTITY), &mut cbor).is_err());

    // The reference's encoding of it.
    assert!(from_json::<Point>("00".repeat(33).into()).is_err());
    assert!(
        ciborium::from_reader::<Point, _>(to_cbor(&ciborium::Value::Bytes(vec![0; 33])).as_slice())
            .is_err()
    );
}

#[test]
fn a_scalar_is_32_bytes_big_endian() {
    assert_eq!(json(&Sc(Scalar::ONE)), format!("{}01", "00".repeat(31)));
    round_trip(&Sc(-Scalar::ONE));
}

#[test]
fn a_point_off_the_curve_or_of_another_length_is_refused() {
    let refused = [
        // x = 5 is not on secp256k1.
        format!("02{}05", "00".repeat(31)),
        // An x at or above the field prime.
        format!("02{}", "ff".repeat(32)),
        // The uncompressed tag.
        format!("04{}", &G_HEX[2..]),
        // The identity with a stray tag.
        format!("02{}", "00".repeat(32)),
        // Uppercase hex.
        G_HEX.to_uppercase(),
        G_HEX[..64].to_owned(),
        format!("{G_HEX}00"),
        format!("zz{}", &G_HEX[2..]),
    ];

    for encoded in refused {
        assert!(
            from_json::<Point>(serde_json::Value::String(encoded.clone())).is_err(),
            "{encoded} was accepted"
        );
    }
}

#[test]
fn a_scalar_at_or_above_the_order_is_refused_not_reduced() {
    assert!(from_json::<Sc>(ORDER_HEX.into()).is_err());
    assert!(from_json::<Sc>("ff".repeat(32).into()).is_err());
}

#[test]
fn binary_formats_take_a_byte_string_of_the_exact_length() {
    let short = to_cbor(&ciborium::Value::Bytes(hex::decode(&G_HEX[..64]).unwrap()));
    assert!(ciborium::from_reader::<Point, _>(short.as_slice()).is_err());

    // The same bytes as an array of integers.
    let integers = ciborium::Value::Array(
        hex::decode(G_HEX)
            .unwrap()
            .into_iter()
            .map(|b| ciborium::Value::Integer(b.into()))
            .collect(),
    );
    assert!(ciborium::from_reader::<Point, _>(to_cbor(&integers).as_slice()).is_err());
}

#[test]
fn a_wrong_length_says_what_was_expected() {
    let err = from_json::<Point>(G_HEX[..64].into())
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("compressed secp256k1 point: 33 bytes"),
        "unhelpful error: {err}"
    );
}

/// Serde buffers what it reads for an untagged or internally tagged enum or a
/// flattened struct, and its buffer claims to be human-readable even when the
/// format is binary.
#[test]
fn a_message_wrapped_by_the_caller_decodes_from_cbor_and_json() {
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    #[serde(tag = "type")]
    enum Tagged {
        Sig(ParticipantMsg2),
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    #[serde(untagged)]
    enum Untagged {
        Sig(ParticipantMsg2),
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Envelope {
        session: u32,
        #[serde(flatten)]
        msg: ParticipantMsg2,
    }

    let msg = ParticipantMsg2 { sig: [7; 64] };
    round_trip(&Tagged::Sig(msg.clone()));
    round_trip(&Untagged::Sig(msg.clone()));
    round_trip(&Envelope { session: 1, msg });
}

/// Runs a DKG and a 2-of-3 signature with every message sent through serde,
/// as it would be between the participants and the coordinator.
#[test]
fn a_session_survives_serializing_every_message() {
    const N: usize = 3;
    const T: usize = 2;
    let mut rng = OsRng;

    let (host_seckeys, mut participants): (Vec<_>, Vec<_>) =
        (0..N).map(|_| Participant::new(&mut rng)).unzip();
    let host_pubkeys: Vec<_> = host_seckeys
        .iter()
        .map(|s| ProjectivePoint::GENERATOR * s.as_ref())
        .collect();
    let mut coordinator = Coordinator::new(host_pubkeys.clone(), T).unwrap();

    let pmsgs1: Vec<ParticipantMsg1> = participants
        .iter_mut()
        .map(|p| round_trip(&p.step1((host_pubkeys.clone(), T, [7; 32])).unwrap()))
        .collect();
    let cmsg1: CoordinatorMsg1 = round_trip(&coordinator.step1(pmsgs1).unwrap());

    let pmsgs2: Vec<ParticipantMsg2> = participants
        .iter_mut()
        .map(|p| round_trip(&p.step2((cmsg1.clone(), [7; 32])).unwrap()))
        .collect();
    let (cmsg2, output, recovery) = coordinator.step2(pmsgs2).unwrap();
    let cmsg2: CoordinatorMsg2 = round_trip(&cmsg2);
    let recovery = round_trip(&recovery);

    let outputs: Vec<_> = participants
        .iter_mut()
        .map(|p| p.finalize(cmsg2.clone()).unwrap().0)
        .collect();
    for (seckey, dkg_output) in host_seckeys.iter().zip(&outputs) {
        let recovered = Participant::recover(seckey, &recovery).unwrap();
        assert!(recovered == *dkg_output, "recovery data no longer recovers");
    }
    assert_eq!(Coordinator::recover(&recovery).unwrap(), output);

    #[cfg(feature = "signing")]
    sign_with_serialized_messages(&output, &outputs[..T]);
}

#[cfg(feature = "signing")]
fn sign_with_serialized_messages(
    output: &crate::dkg::msg::CoordinatorDKGOutput,
    signer_outputs: &[crate::dkg::msg::DKGOutput],
) {
    use crate::sign::{self, PubNonce, Tweak};

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Psig(
        usize,
        #[serde(with = "serde_with::As::<super::Scalar>")] sign::PartialSignature,
    );

    let msg = [0x42u8; 32].to_vec();
    let tweaks = vec![Tweak::xonly([1; 32])];
    let mut signers: Vec<_> = signer_outputs.iter().map(sign::Signer::new).collect();
    let mut coordinator = sign::Coordinator::new(output);

    let pubnonces: Vec<(usize, PubNonce)> = signers
        .iter_mut()
        .map(|s| round_trip(&s.step1((None, None, [9; 32])).unwrap()))
        .collect();
    let relayed = round_trip(&coordinator.step1(pubnonces).unwrap());

    let psigs: Vec<_> = signers
        .iter_mut()
        .map(|s| {
            let (id, psig) = s
                .finalize((relayed.clone(), msg.clone(), tweaks.clone()))
                .unwrap();
            let Psig(id, psig) = round_trip(&Psig(id, psig));
            (id, psig)
        })
        .collect();
    let signature = coordinator
        .step2((psigs, msg.clone(), tweaks.clone()))
        .unwrap();

    sign::verify(&output.threshold_pubkey, signature, &msg, &tweaks).unwrap();
}
