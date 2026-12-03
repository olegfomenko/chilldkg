#![allow(non_snake_case)] // Uppercase identifiers denote curve points.

use crate::chill_dkg_ensure;
use crate::crypto::certeq::{CertEQTranscript, verify_certeq_certificate};
use crate::crypto::ec::{eval_pub_share, has_identity, tap_tweak_no_script};
use crate::crypto::errors::CryptoError;
use crate::dkg::coordinator::{
    CoordinatorDKGOutput, CoordinatorInitialState, CoordinatorState, CoordinatorStep1State,
};
use crate::dkg::errors::{ChillDkgError, Result};
use crate::dkg::msg::{
    CoordinatorMsg1, CoordinatorMsg2, ParticipantMsg1, ParticipantMsg2, RecoveryData,
};
use k256::ProjectivePoint;

impl CoordinatorState for CoordinatorInitialState {
    type Message = Vec<ParticipantMsg1>;
    type Next = CoordinatorStep1State;
    type Output = CoordinatorMsg1;

    fn next(self, msgs: Self::Message) -> Result<(Option<Self::Next>, Self::Output)> {
        self.validate_participant_msg1(&msgs)?;

        let coms_to_secrets: Vec<ProjectivePoint> =
            msgs.iter().map(|msg| msg.commitment[0]).collect();

        let sum_commitment: Vec<ProjectivePoint> = (0..self.t)
            .map(|i| msgs.iter().map(|p_msg| p_msg.commitment[i]).sum())
            .collect();

        // Unlike the reference, which encodes the point at infinity, this crate
        // never puts an identity point into a message or the transcript.
        //
        // Every PoP is valid at this point (see `validate_participant_msg1`), so
        // an identity C_0, which also fails here, means no participant is honest.
        if let Some(k) = has_identity(sum_commitment.iter()) {
            return Err(ChillDkgError::UnknownFaultyParticipantOrCoordinator(
                format!(
                    "The sum of the VSS commitments at coefficient {k} is the point at infinity"
                )
                .into(),
            ));
        }

        let pops = msgs.iter().map(|p_msg| p_msg.pop).collect();

        let pubnonces = msgs.iter().map(|p_msg| p_msg.pubnonce).collect();

        let enc_secshares = (0..self.host_pubkeys.len())
            .map(|i| msgs.iter().map(|p_msg| p_msg.enc_shares[i]).sum())
            .collect();

        let coordinator_msg = CoordinatorMsg1 {
            coms_to_secrets,
            sum_coms_to_nonconst_terms: sum_commitment[1..sum_commitment.len()].to_vec(),
            pops,
            pubnonces,
            enc_secshares,
        };

        let (pubtweak, _) = tap_tweak_no_script(&sum_commitment[0])?;
        let mut sum_commitment_tweaked = sum_commitment.clone();
        sum_commitment_tweaked[0] += pubtweak;

        let threshold_pubkey = sum_commitment_tweaked[0];
        let pubshares = (0..self.host_pubkeys.len())
            .map(|i| eval_pub_share(&sum_commitment_tweaked, i))
            .collect();

        let transcript = CertEQTranscript::new(
            self.t,
            sum_commitment,
            self.host_pubkeys.clone(),
            coordinator_msg.pubnonces.clone(),
            coordinator_msg.enc_secshares.clone(),
        );

        let dkg_output = CoordinatorDKGOutput {
            t: self.t,
            threshold_pubkey,
            pubshares,
        };

        let next_stage = CoordinatorStep1State {
            t: self.t,
            host_pubkeys: self.host_pubkeys,
            transcript,
            dkg_output,
        };

        Ok((Some(next_stage), coordinator_msg))
    }
}

impl CoordinatorState for CoordinatorStep1State {
    type Message = Vec<ParticipantMsg2>;
    type Next = Self;
    type Output = (CoordinatorMsg2, CoordinatorDKGOutput, RecoveryData);

    fn next(self, msgs: Self::Message) -> Result<(Option<Self::Next>, Self::Output)> {
        chill_dkg_ensure!(
            msgs.len() == self.host_pubkeys.len(),
            ChillDkgError::Value(
                "Coordinator step 2 received invalid number of participant messages".into()
            ),
        );

        let msg = CoordinatorMsg2 {
            cert: msgs.into_iter().map(|p_msg| p_msg.sig).collect(),
        };

        verify_certeq_certificate(&self.transcript, &msg.cert).map_err(|e| match e {
            CryptoError::InvalidCertificateSignature { index, message } => {
                ChillDkgError::FaultyParticipant {
                    participant: index,
                    message: format!(
                        "Participant has provided an invalid signature for the certificate, error = {message}"
                    )
                        .into(),
                }
            }
            other => other.into(),
        })?;

        let recovery_data = RecoveryData {
            transcript: self.transcript,
            cert: msg.cert.clone(),
        };

        Ok((None, (msg, self.dkg_output, recovery_data)))
    }
}
