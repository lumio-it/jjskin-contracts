//! Bind two matching views of a pending, buyer-created offer to one signed order.
//! Only the private opening contains the original Steam IDs and item IDs.
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tiny_keccak::{Hasher, Keccak};
use tlsn::transcript::{Direction, PartialTranscript};

use super::identity::Identity;
use super::steam_tls::{HOST, decode};

const DOMAIN_TYPE: &[u8] =
    b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";
const ORDER_TYPE: &[u8] = b"Order(address seller,address buyer,uint64 sellerSteamId,uint64 buyerSteamId,uint64 offerId,uint64[] assetIds,uint96 amount,bytes32 nonce,uint64 fundBy)";
const OFFER_TYPE: &[u8] = b"PendingOffer(bytes32 orderId,uint64 offerId,uint64 sellerSteamId,uint64 buyerSteamId,bytes32 sellerItemsHash,bytes32 buyerItemsHash,uint64 requestStartedAt,uint64 observedAt)";

pub(super) const MAX_READ: u64 = 300;
pub(super) const STEAM_BASE: u64 = 76561197960265728;

// Use canonical decimal base units on the wire. The EIP-712 field is uint96.
fn payment_word(units: &str) -> Result<Word> {
    ensure!((1..=29).contains(&units.len()));
    let value = units.parse::<u128>()?;
    ensure!(value > 0 && value < (1u128 << 96) && value.to_string() == units);
    let mut word = [0; 32];
    word[16..].copy_from_slice(&value.to_be_bytes());
    Ok(word)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub units: String,
    pub offer: String,
    pub buyer: String,
    pub seller: String,
    pub escrow: String,
    pub challenge: String,
    pub deadline: u64,
}
pub struct Offer {
    pub id: u64,
    pub buyer: u64,
    pub seller: u64,
    pub items: Vec<u64>,
    pub expiry: u64,
}

pub(super) fn id(v: &Value) -> Result<u64> {
    let n = match v.as_str() {
        Some(s) => {
            let n = s.parse::<u64>()?;
            ensure!(s == n.to_string());
            n
        }
        None => v.as_u64().context("missing id")?,
    };
    ensure!(n > 0);
    Ok(n)
}
pub(super) fn empty(v: Option<&Value>) -> bool {
    v.is_none_or(|a| a.as_array().is_some_and(Vec::is_empty))
}
pub(super) fn items(v: &Value, transferred: bool) -> Result<Vec<u64>> {
    let rows = v.as_array().context("no assets")?;
    ensure!(!rows.is_empty() && rows.len() <= 64);
    let mut ids = Vec::new();
    for row in rows {
        ensure!(row["appid"] == 730 && row["contextid"] == "2" && id(&row["amount"])? == 1);
        ensure!(
            row.get("missing")
                .is_none_or(|v| v == false || (transferred && v == true))
        );
        ids.push(id(&row["assetid"])?);
    }
    ids.sort_unstable();
    ensure!(!ids.windows(2).any(|x| x[0] == x[1]));
    Ok(ids)
}
pub(super) fn time(value: &Value) -> Result<u64> {
    let t = value.as_u64().context("timestamp")?;
    ensure!((1..=u32::MAX as u64).contains(&t));
    Ok(t)
}

// The same untraded offer must be readable at funding and at cancellation.
pub(super) fn require_untraded(offer: &Value) -> Result<()> {
    ensure!(offer.get("tradeid").is_none());
    ensure!(offer.get("settlement_date").is_none_or(|value| value == 0));
    Ok(())
}

pub fn pair(sent: &Value, received: &Value, offer: &str, now: u64) -> Result<Offer> {
    let (a, b) = (&sent["response"]["offer"], &received["response"]["offer"]);
    for (o, side) in [(a, true), (b, false)] {
        ensure!(
            o["tradeofferid"] == offer && o["is_our_offer"] == side && o["trade_offer_state"] == 2
        );
        require_untraded(o)?;
    }
    ensure!(empty(a.get("items_to_give")) && empty(b.get("items_to_receive")));
    let assets = items(&a["items_to_receive"], false)?;
    ensure!(assets == items(&b["items_to_give"], false)?);
    let expiry = time(&a["expiration_time"])?;
    ensure!(expiry > now && time(&b["expiration_time"])? == expiry);
    let (buyer, seller) = (id(&b["accountid_other"])?, id(&a["accountid_other"])?);
    ensure!(buyer != seller && buyer <= u32::MAX as u64 && seller <= u32::MAX as u64);
    Ok(Offer {
        id: id(&a["tradeofferid"])?,
        buyer: STEAM_BASE + buyer,
        seller: STEAM_BASE + seller,
        items: assets,
        expiry,
    })
}
pub enum Query {
    Offer(u64),
    Trade(u64),
}

pub fn read(data: &PartialTranscript, query: Query) -> Result<Value> {
    let (endpoint, parameter) = match query {
        Query::Offer(id) => ("GetTradeOffer/v1/", format!("tradeofferid={id}")),
        Query::Trade(id) => ("GetTradeStatus/v1/", format!("tradeid={id}")),
    };
    let prefix = format!(
        "GET /IEconService/{endpoint}?format=json&get_descriptions=0&{parameter}&access_token="
    );
    let ranges = data.sent_unauthed();
    let mut hidden = ranges.iter();
    let token = hidden.next().context("missing hidden range")?;
    ensure!(hidden.next().is_none() && token.start == prefix.len() && token.len() > 30);
    ensure!(data.received_unauthed().is_empty());
    // TLSN iterates authenticated bytes only. With one hidden token, the
    // verified HTTP suffix starts immediately after the verified prefix.
    let mut request = data.iter(Direction::Sent);
    ensure!(request.by_ref().take(prefix.len()).eq(prefix.bytes()));
    let headers: Vec<_> = request.collect();
    // Hyper may serialize these three headers in a different order.
    let suffix = std::str::from_utf8(&headers)?
        .strip_prefix(" HTTP/1.1\r\n")
        .context("HTTP")?
        .strip_suffix("\r\n\r\n")
        .context("headers")?;
    let mut fields: Vec<_> = suffix.split("\r\n").map(str::to_ascii_lowercase).collect();
    fields.sort();
    ensure!(
        fields
            == [
                "accept-encoding: identity",
                "connection: close",
                &format!("host: {HOST}")
            ]
    );
    let response: Vec<_> = data.iter(Direction::Received).collect();
    decode(&response)
}

pub(super) type Word = [u8; 32];

pub(super) fn keccak(bytes: &[u8]) -> Word {
    let mut out = [0; 32];
    let mut h = Keccak::v256();
    h.update(bytes);
    h.finalize(&mut out);
    out
}
pub(super) fn n(v: u64) -> Word {
    let mut a = [0; 32];
    a[24..].copy_from_slice(&v.to_be_bytes());
    a
}
fn address(s: &str) -> Result<Word> {
    let mut a = [0; 32];
    hex::decode_to_slice(s.strip_prefix("0x").context("address")?, &mut a[12..])?;
    ensure!(a != [0; 32]);
    Ok(a)
}
pub(super) fn typed(domain: Word, fields: &[Word]) -> Word {
    keccak(&[&[25, 1][..], &domain, &keccak(fields.as_flattened())].concat())
}
pub(super) fn alias(salt: &Word, kind: u8, id: u64) -> u64 {
    let h = Sha256::new()
        .chain_update(b"sapphire-steam-test/v1")
        .chain_update(salt)
        .chain_update([kind])
        .chain_update(id.to_be_bytes())
        .finalize();
    u64::from_be_bytes(h[..8].try_into().unwrap())
}
pub struct Commitments {
    pub buyer: u64,
    pub seller: u64,
    pub items: Vec<u64>,
}

pub struct Binding {
    pub committed: Commitments,
    pub offer: u64,
    pub domain: Word,
    pub order: Word,
    pub salt: Word,
    pub observed: u64,
}

impl Intent {
    pub fn bind(
        &self,
        raw: Offer,
        identity: &Identity,
        started: u64,
        end: u64,
    ) -> Result<(Binding, Word)> {
        let salt = identity.salt(raw.id);
        ensure!(self.deadline <= raw.expiry);
        let mut items: Vec<_> = raw
            .items
            .iter()
            .map(|item| alias(&salt, 3, *item))
            .collect();
        items.sort_unstable();
        let committed = Commitments {
            buyer: alias(&salt, 1, raw.buyer),
            seller: alias(&salt, 1, raw.seller),
            items,
        };
        self.statement(raw.id, committed, identity, started, end)
    }

    pub(super) fn statement(
        &self,
        id: u64,
        committed: Commitments,
        identity: &Identity,
        started: u64,
        end: u64,
    ) -> Result<(Binding, Word)> {
        let salt = identity.salt(id);
        ensure!(
            id > 0
                && self.offer == id.to_string()
                && address(&self.buyer)? != address(&self.seller)?
        );
        // bind checks the signed deadline against both Steam responses.
        // Only the observation itself needs to be fresh.
        ensure!(started <= end && end - started <= MAX_READ && end < self.deadline);
        let mut challenge = [0u8; 32];
        hex::decode_to_slice(&self.challenge, &mut challenge)?;
        ensure!(challenge != [0; 32] && salt != [0; 32] && salt != challenge);
        ensure!(
            (1..=64).contains(&committed.items.len())
                && committed.items[0] != 0
                && committed.items.windows(2).all(|pair| pair[0] < pair[1])
        );
        let domain = keccak(
            &[
                keccak(DOMAIN_TYPE),
                keccak(b"CS2 Steam Trade Escrow"),
                keccak(b"3"),
                n(identity.chain_id),
                address(&self.escrow)?,
            ]
            .concat(),
        );
        let (seller, buyer, offer) = (
            n(committed.seller),
            n(committed.buyer),
            n(alias(&salt, 2, id)),
        );
        let assets: Vec<_> = committed.items.iter().copied().map(n).collect();
        ensure!(seller != buyer && [seller, buyer, offer].iter().all(|id| *id != [0; 32]));
        let items_hash = keccak(assets.as_flattened());
        let order = typed(
            domain,
            &[
                keccak(ORDER_TYPE),
                address(&self.seller)?,
                address(&self.buyer)?,
                seller,
                buyer,
                offer,
                items_hash,
                payment_word(&self.units)?,
                challenge,
                n(self.deadline),
            ],
        );
        let statement = typed(
            domain,
            &[
                keccak(OFFER_TYPE),
                order,
                offer,
                seller,
                buyer,
                items_hash,
                keccak(b""),
                n(started),
                n(end),
            ],
        );
        Ok((
            Binding {
                committed,
                offer: id,
                domain,
                order,
                salt,
                observed: end,
            },
            statement,
        ))
    }
}
