#![allow(non_snake_case)] // Uppercase identifiers denote curve points.

use crate::chill_dkg_ensure;
use crate::crypto::ec::has_identity;
use crate::crypto::schnorr::SchnorrSignature;
use crate::crypto::tweak::{Tweak, TweakContext};
use crate::sign::coordinator::verify::{
    aggr_pubnonces, challenge, combine, signing_nonce, validate_signers, verify,
};
use crate::sign::coordinator::{CoordinatorInitialState, CoordinatorState, CoordinatorStep1State};
use crate::sign::errors::{Result, SignError};
use crate::sign::msg::{PartialSignature, PubNonce};
use crate::sign::partial_verify;
use std::collections::BTreeMap;

impl CoordinatorState for CoordinatorInitialState {
    /// The public nonces collected from the chosen signers.
    type Message = Vec<(usize, PubNonce)>;
    type Next = CoordinatorStep1State;
    /// The same list, to relay to every signer.
    type Output = Vec<(usize, PubNonce)>;

    /// Round 1: validates the signing subset and its nonces before anything
    /// is relayed.
    fn next(self, pubnonces: Self::Message) -> Result<(Option<Self::Next>, Self::Output)> {
        let ids: Vec<usize> = pubnonces.iter().map(|(id, _)| *id).collect();
        validate_signers(self.t, &self.pubshares, &self.threshold_pubkey, &ids)?;

        if let Some(k) = has_identity(pubnonces.iter().map(|(_, pubnonce)| pubnonce)) {
            return Err(SignError::InvalidContribution {
                participant: pubnonces[k].0,
                message: "invalid pubnonce".into(),
            });
        }

        let next = CoordinatorStep1State {
            t: self.t,
            pubshares: self.pubshares,
            threshold_pubkey: self.threshold_pubkey,
            pubnonces: pubnonces.clone().into_iter().collect(),
        };

        Ok((Some(next), pubnonces))
    }
}

impl CoordinatorState for CoordinatorStep1State {
    /// The partial signatures, paired with their participant ids, the
    /// message and the tweaks.
    type Message = (Vec<(usize, PartialSignature)>, Vec<u8>, Vec<Tweak>);
    type Next = Self;
    /// The final BIP340 signature.
    type Output = SchnorrSignature;

    /// Round 2: verifies every partial signature against its signer's nonce
    /// and public share (an invalid one is reported as
    /// [`SignError::InvalidContribution`] naming the participant), combines
    /// them and checks the result verifies under the tweaked threshold key.
    fn next(self, msg: Self::Message) -> Result<(Option<Self::Next>, Self::Output)> {
        let (psigs, msg, tweaks) = msg;

        // Collecting into a map would silently keep the last of two entries
        // for the same id; the reference rejects such a list by length.
        chill_dkg_ensure!(
            psigs.len() == self.pubnonces.len(),
            SignError::Value("The psigs and ids lists must have the same length.".into()),
        );

        let psigs: BTreeMap<usize, PartialSignature> = psigs.into_iter().collect();

        // Check that ids are equal
        chill_dkg_ensure!(
            self.pubnonces.keys().eq(psigs.keys()),
            SignError::Value("invalid list of signer ids".into())
        );

        let input: BTreeMap<usize, (PubNonce, PartialSignature)> = self
            .pubnonces
            .into_iter()
            .zip(psigs)
            .map(|((id, nonce), (_, psig))| (id, (nonce, psig)))
            .collect();

        let ids: Vec<usize> = input.keys().cloned().collect();

        let tweak_ctx = TweakContext::new(self.threshold_pubkey).apply_all(&tweaks)?;
        let (b, R) = signing_nonce(
            &ids,
            aggr_pubnonces(input.values().map(|(pubnonce, _)| pubnonce)),
            &tweak_ctx,
            &msg,
        )?;

        let e = challenge(&R, &tweak_ctx, &msg)?;

        for (id, (pubnonce, psig)) in &input {
            partial_verify(
                psig,
                *id,
                pubnonce,
                &self.pubshares[*id],
                &ids,
                &tweak_ctx,
                b,
                &R,
                e,
            )?;
        }

        let sig = combine(input.values().map(|(_, psig)| psig), &tweak_ctx, &R, e);
        verify(&self.threshold_pubkey, sig, &msg, &tweaks)
            .map_err(|_| SignError::Runtime("aggregated signature does not verify".into()))?;

        Ok((None, sig))
    }
}
