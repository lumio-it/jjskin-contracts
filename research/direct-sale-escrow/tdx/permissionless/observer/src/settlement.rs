//! A final observation needs just one Steam account. The pending pair established
//! both accounts. Steam returns the other account and the direction in each view.
use super::pending::{
    Binding, MAX_READ, STEAM_BASE, Word, alias, empty, id, items, keccak, n, require_untraded,
    time, typed,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

const EVIDENCE: &[u8] = b"SteamEvidence(bytes32 orderId,uint64 offerId,uint64 tradeId,uint64 tradeStartedAt,uint64 requestStartedAt,uint64 observedAt,uint64 protectionEndsAt,uint8 outcome)";

#[derive(Debug, PartialEq)]
pub enum ResultKind {
    Pending,
    Protected,
    Delivered,
    FailedOffer,
    Reversed,
}

pub struct View {
    buyer: bool,
    partner: u64,
    items: Vec<u64>,
    offer_id: u64,
    state: u64,
    pub trade: Option<u64>,
    settlement: Option<u64>,
    expired_at: Option<u64>,
}

pub struct Observation {
    pub kind: ResultKind,
    pub init: u64,
    pub end: u64,
}

impl View {
    pub fn read(data: &Value, offer_id: u64) -> Result<Self> {
        let o = &data["response"]["offer"];
        ensure!(o["tradeofferid"].is_string() && id(&o["tradeofferid"])? == offer_id);
        let buyer = o["is_our_offer"].as_bool().context("offer direction")?;
        let other = id(&o["accountid_other"])?;
        ensure!(other <= u32::MAX as u64);
        let (give, receive) = if buyer {
            ("items_to_receive", "items_to_give")
        } else {
            ("items_to_give", "items_to_receive")
        };
        ensure!(empty(o.get(receive)));
        let state = o["trade_offer_state"].as_u64().context("offer state")?;
        let trade = match state {
            3 => {
                ensure!(o["tradeid"].is_string());
                Some(id(&o["tradeid"])?)
            }
            2 | 5 | 6 | 7 | 10 => {
                require_untraded(o)?;
                None
            }
            _ => bail!("unresolved offer"),
        };
        Ok(Self {
            buyer,
            partner: STEAM_BASE + other,
            items: items(&o[give], trade.is_some())?,
            offer_id,
            state,
            trade,
            expired_at: (state == 5)
                .then(|| time(&o["expiration_time"]))
                .transpose()?,
            settlement: o
                .get("settlement_date")
                .filter(|v| **v != 0)
                .map(time)
                .transpose()?,
        })
    }

    pub fn result(&self, status: Option<&Value>, started: u64) -> Result<Observation> {
        let Some(trade_id) = self.trade else {
            ensure!(status.is_none() && self.expired_at.is_none_or(|expiry| expiry <= started));
            let kind = if self.state == 2 {
                ResultKind::Pending
            } else {
                ResultKind::FailedOffer
            };
            return Ok(Observation {
                kind,
                init: 0,
                end: 0,
            });
        };
        let rows = status.context("no status")?["response"]["trades"]
            .as_array()
            .context("trades")?;
        ensure!(rows.len() == 1);
        let t = &rows[0];
        ensure!(
            t["tradeid"].is_string()
                && id(&t["tradeid"])? == trade_id
                && t["steamid_other"].is_string()
                && id(&t["steamid_other"])? == self.partner
        );
        let (sent, received) = if self.buyer {
            ("assets_received", "assets_given")
        } else {
            ("assets_given", "assets_received")
        };
        ensure!(empty(t.get(received)) && items(&t[sent], false)? == self.items);
        let init = time(&t["time_init"])?;
        ensure!(init <= started);
        match t["status"].as_u64() {
            Some(12) => Ok(Observation {
                kind: ResultKind::Reversed,
                init,
                end: 0,
            }),
            Some(3) => {
                let end = time(&t["time_settlement"])?;
                ensure!(end >= init && self.settlement.is_none_or(|s| s == end));
                let kind = if started >= super::settlement_time(init, end)? {
                    ResultKind::Delivered
                } else {
                    ResultKind::Protected
                };
                Ok(Observation { kind, init, end })
            }
            _ => bail!("unresolved trade"),
        }
    }

    pub fn summary(&self, result: &Observation) -> Value {
        let outcome = match result.kind {
            ResultKind::Pending => "pending",
            ResultKind::Protected => "protected",
            ResultKind::Delivered => "delivered",
            ResultKind::FailedOffer => "failed",
            ResultKind::Reversed => "reversed",
        };
        json!({"outcome":outcome,"items":self.items.len(),"buyerView":self.buyer})
    }
}

impl Binding {
    // A nonterminal observation is useful for scheduling but carries no payment authority.
    pub fn receipt(
        &self,
        identity: &super::Identity,
        view: &View,
        status: Option<&Value>,
        started: u64,
        observed: u64,
    ) -> Result<Value> {
        let (mut result, digest) = self.settlement(view, status, started, observed)?;
        result["salt"] = json!(hex::encode(self.salt));
        result["orderId"] = json!(format!("0x{}", hex::encode(self.order)));
        if let Some(hash) = digest {
            result["proof"] = super::signature(&identity.signer, &hash)?;
        }
        Ok(result)
    }

    pub fn check_view(&self, view: &View) -> Result<()> {
        let other = if view.buyer {
            self.committed.seller
        } else {
            self.committed.buyer
        };
        let mut items: Vec<_> = view
            .items
            .iter()
            .map(|id| alias(&self.salt, 3, *id))
            .collect();
        items.sort_unstable();
        ensure!(
            view.offer_id == self.offer
                && alias(&self.salt, 1, view.partner) == other
                && items == self.committed.items
        );
        Ok(())
    }

    // The contract enforces the actual funding time. This process never accepts
    // a caller-provided boundAt, order hash, outcome or protection deadline as evidence.
    pub fn settlement(
        &self,
        view: &View,
        status: Option<&Value>,
        started: u64,
        observed: u64,
    ) -> Result<(Value, Option<Word>)> {
        self.check_view(view)?;
        ensure!(self.observed <= started && started <= observed && observed - started <= MAX_READ);
        let result = view.result(status, started)?;
        let mut reply = view.summary(&result);
        let code = match result.kind {
            ResultKind::Delivered => 1,
            ResultKind::FailedOffer => 2,
            ResultKind::Reversed => 3,
            ResultKind::Pending => return Ok((reply, None)),
            ResultKind::Protected => {
                reply["recheckAt"] = json!(super::settlement_time(result.init, result.end)?);
                return Ok((reply, None));
            }
        };
        let trade = match view.trade {
            None => 0,
            Some(raw) => {
                ensure!(result.init >= self.observed);
                let public = alias(&self.salt, 4, raw);
                ensure!(public != 0);
                public
            }
        };
        let offer = alias(&self.salt, 2, self.offer);
        let hash = typed(
            self.domain,
            &[
                keccak(EVIDENCE),
                self.order,
                n(offer),
                n(trade),
                n(result.init),
                n(started),
                n(observed),
                n(result.end),
                n(code),
            ],
        );
        reply["orderId"] = json!(format!("0x{}", hex::encode(self.order)));
        reply["evidence"] = json!({
            "offerId":offer.to_string(), "tradeId":trade.to_string(), "tradeStartedAt":result.init,
            "requestStartedAt":started, "observedAt":observed, "protectionEndsAt":result.end, "outcome":code
        });
        Ok((reply, Some(hash)))
    }
}
