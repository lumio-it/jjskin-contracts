//! Shared with the original escrow parser. No app secret or pending signer
//! is needed to reconstruct the EIP-712 order bound by the escrow.
use crate::{
    identity::{Anchor, Machine, signature},
    pending::{Intent, Offer, alias, pair},
    settlement::View,
};
use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Opening {
    pub intent: Intent,
    buyer_steam_id: String,
    seller_steam_id: String,
    asset_ids: Vec<String>,
    expiry: u64,
    started: u64,
    observed: u64,
    order_id: String,
}

pub fn pending_receipt(
    machine: &Machine,
    anchor: Anchor,
    observed: u64,
    intent: &Intent,
    sent: &Value,
    received: &Value,
) -> Result<Value> {
    let raw = pair(sent, received, &intent.offer, observed)?;
    let identity = machine.observe(anchor, &raw)?;
    let started = anchor.timestamp;
    let mut opening = json!({
        "intent": {
            "units": intent.units, "offer": intent.offer, "buyer": intent.buyer, "seller": intent.seller,
            "escrow": intent.escrow, "challenge": intent.challenge, "deadline": intent.deadline,
        },
        "buyerSteamId": raw.buyer.to_string(), "sellerSteamId": raw.seller.to_string(),
        "assetIds": raw.items.iter().map(u64::to_string).collect::<Vec<_>>(),
        "expiry": raw.expiry, "started": started, "observed": observed,
    });
    let (bound, statement) = intent.bind(raw, &identity, started, observed)?;
    opening["orderId"] = json!(format!("0x{}", hex::encode(bound.order)));
    Ok(json!({
        "opening": opening,
        "offerId": alias(&bound.salt, 2, bound.offer).to_string(),
        "buyerSteamId": bound.committed.buyer.to_string(),
        "sellerSteamId": bound.committed.seller.to_string(),
        "assetIds": bound.committed.items.iter().map(u64::to_string).collect::<Vec<_>>(),
        "signature": signature(&identity.signer, &statement)?,
    }))
}

fn number(text: &str) -> Result<u64> {
    let value = text.parse::<u64>()?;
    ensure!(value > 0 && text == value.to_string());
    Ok(value)
}

impl Opening {
    pub fn settle(
        &self,
        machine: &Machine,
        anchor: Anchor,
        observed: u64,
        view: &View,
        status: Option<&Value>,
    ) -> Result<Value> {
        let raw = Offer {
            id: number(&self.intent.offer)?,
            buyer: number(&self.buyer_steam_id)?,
            seller: number(&self.seller_steam_id)?,
            items: self
                .asset_ids
                .iter()
                .map(|s| number(s))
                .collect::<Result<_>>()?,
            expiry: self.expiry,
        };
        let identity = machine.observe(anchor, &raw)?;
        let (bound, _) = self
            .intent
            .bind(raw, &identity, self.started, self.observed)?;
        ensure!(self.order_id == format!("0x{}", hex::encode(bound.order)));
        // The contract requires this order to be funded. Only newly authenticated
        // Steam data determines the outcome, dates, trade and item match.
        let mut receipt = bound.receipt(&identity, view, status, anchor.timestamp, observed)?;
        let reply = receipt.as_object_mut().unwrap();
        reply.remove("salt");
        if let Some(signature) = reply.remove("proof") {
            reply.insert("signature".into(), signature);
        }
        Ok(receipt)
    }
}
