#![allow(non_snake_case)] // Uppercase identifiers denote curve points.

use crate::chill_dkg_ensure;
use crate::crypto::certeq::{CertEQTranscript, verify_certeq_certificate};
use crate::crypto::ec::{eval_pub_share, has_identity, tap_tweak_no_script};
use crate::crypto::enc::decrypt;
use crate::dkg::errors::{ChillDkgError, Result};
use crate::dkg::msg::RecoveryData;
use crate::dkg::party::transitions::serialize_enc_context;
use crate::dkg::party::{DKGOutput, ParticipantInitialState};
use k256::{ProjectivePoint, Scalar};

/// Recover this participant's DKG output from successful-session recovery data.
pub fn recover(s: &Scalar, recovery_data: &RecoveryData) -> Result<DKGOutput> {
    let transcript = &recovery_data.transcript;
    let n = transcript.host_pubkeys.len();
    let t = transcript.t;

    let idx = ParticipantInitialState { s: *s }
        .validate_session_params(&transcript.host_pubkeys, t)
        .map_err(|err| match err {
            ChillDkgError::HostSeckey(_) => ChillDkgError::HostSeckey(
                "Host secret key does not match any host public key in the recovery data".into(),
            ),
            _ => ChillDkgError::RecoveryData("Invalid session parameters in recovery data".into()),
        })?;

    validate_transcript(transcript)?;

    verify_certeq_certificate(transcript, &recovery_data.cert)
        .map_err(|_| ChillDkgError::RecoveryData("Invalid certificate in recovery data".into()))?;

    let (pubtweak, tweak) = tap_tweak_no_script(&transcript.sum_commitment[0])?;

    let mut sum_commitment_tweaked = transcript.sum_commitment.clone();
    sum_commitment_tweaked[0] += pubtweak;

    let threshold_pubkey = sum_commitment_tweaked[0];

    let pubshares: Vec<ProjectivePoint> = (0..n)
        .map(|idx| eval_pub_share(&sum_commitment_tweaked, idx))
        .collect();

    let enc_context = serialize_enc_context(t, &transcript.host_pubkeys);
    let mut secshare = decrypt(
        s,
        &transcript.pubnonces,
        &enc_context,
        idx,
        &transcript.enc_secshares[idx],
    )?;
    *secshare += tweak.as_ref();

    chill_dkg_ensure!(
        ProjectivePoint::GENERATOR * secshare.as_ref() == pubshares[idx],
        ChillDkgError::RecoveryData("Recovered secret share does not match public share".into()),
    );

    Ok(DKGOutput {
        idx,
        t,
        secshare: *secshare,
        threshold_pubkey,
        pubshares,
    })
}

/// Checks the parts of a recovery transcript the session parameters do not
/// cover: the vector lengths, and that no VSS commitment or public nonce is
/// the identity point.
pub(crate) fn validate_transcript(transcript: &CertEQTranscript) -> Result<()> {
    let n = transcript.host_pubkeys.len();

    chill_dkg_ensure!(
        transcript.sum_commitment.len() == transcript.t
            && transcript.pubnonces.len() == n
            && transcript.enc_secshares.len() == n,
        ChillDkgError::RecoveryData("Invalid transcript lengths in recovery data".into()),
    );

    // The reference decodes an identity VSS commitment. This crate never
    // produces one (see the coordinator's step 1) and does not accept one.
    chill_dkg_ensure!(
        has_identity(transcript.sum_commitment.iter()).is_none(),
        ChillDkgError::RecoveryData("Invalid VSS commitment in recovery data".into()),
    );
    chill_dkg_ensure!(
        has_identity(transcript.pubnonces.iter()).is_none(),
        ChillDkgError::RecoveryData("Invalid public nonce in recovery data".into()),
    );

    Ok(())
}
