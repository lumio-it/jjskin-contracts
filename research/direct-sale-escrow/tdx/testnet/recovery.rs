// The sender supplies only the original public funding arguments and the Steam
// offer number. Recompute and verify the pending statement before a new read.
use super::{
    identity::Identity,
    pending::{Binding, Commitments, Intent, id},
};
use anyhow::{Context, Result, ensure};
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Funding {
    pub intent: Intent,
    pub buyer_steam_id: String,
    pub seller_steam_id: String,
    pub asset_ids: Vec<String>,
    pub started: u64,
    pub observed: u64,
    pub proof: String,
}

impl Funding {
    pub fn restore(self, identity: &Identity, offer: u64) -> Result<Binding> {
        ensure!(self.intent.offer == offer.to_string());
        ensure!((1..=64).contains(&self.asset_ids.len()));
        let committed = Commitments {
            buyer: id(&Value::String(self.buyer_steam_id))?,
            seller: id(&Value::String(self.seller_steam_id))?,
            items: self
                .asset_ids
                .into_iter()
                .map(|s| id(&Value::String(s)))
                .collect::<Result<_>>()?,
        };
        let salt = identity.salt(offer);
        let (bound, digest) =
            self.intent
                .statement(offer, committed, salt, self.started, self.observed)?;
        let mut bytes = [0u8; 65];
        hex::decode_to_slice(
            self.proof.strip_prefix("0x").context("signature")?,
            &mut bytes,
        )?;
        let sig = Signature::from_slice(&bytes[..64])?;
        ensure!(sig.normalize_s().is_none() && matches!(bytes[64], 27 | 28));
        let signer = VerifyingKey::recover_from_prehash(
            &digest,
            &sig,
            RecoveryId::try_from(bytes[64] - 27)?,
        )?;
        ensure!(
            &signer == identity.signer.verifying_key(),
            "wrong pending signature"
        );
        Ok(bound)
    }
}
