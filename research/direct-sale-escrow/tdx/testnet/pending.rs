//! Bind two matching views of a pending, buyer-created offer to one test order.
//! On a public testnet, wallet addresses are disposable and Steam IDs are pseudonyms.
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tiny_keccak::{Hasher, Keccak};
use tlsn::transcript::PartialTranscript;

use super::steam_tls::{HOST, decode};
pub(super) const STEAM_BASE: u64 = 76561197960265728;
const TESTNET: u64 = 23295;
pub const AMOUNT: u64 = 1_000_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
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
pub fn pair(sent: &Value, received: &Value, offer: &str, now: u64) -> Result<Offer> {
    let (a, b) = (&sent["response"]["offer"], &received["response"]["offer"]);
    for (o, side) in [(a, true), (b, false)] {
        ensure!(
            o["tradeofferid"] == offer && o["is_our_offer"] == side && o["trade_offer_state"] == 2
        );
        ensure!(o.get("tradeid").is_none());
    }
    ensure!(empty(a.get("items_to_give")) && empty(b.get("items_to_receive")));
    let assets = items(&a["items_to_receive"], false)?;
    ensure!(assets == items(&b["items_to_give"], false)?);
    let expiry = id(&a["expiration_time"])?;
    ensure!(expiry > now && id(&b["expiration_time"])? == expiry);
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
    let request = data.sent_unsafe();
    let ranges = data.sent_unauthed();
    let mut hidden = ranges.iter();
    let token = hidden.next().context("missing hidden range")?;
    ensure!(hidden.next().is_none() && token.start == prefix.len() && token.len() > 30);
    ensure!(request.starts_with(prefix.as_bytes()) && data.received_unauthed().is_empty());
    // Hyper may serialize these three headers in a different order.
    let suffix = std::str::from_utf8(&request[token.end..])?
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
    decode(data.received_unsafe())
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
    pub fn bind(&self, raw: Offer, salt: Word, started: u64, end: u64) -> Result<(Binding, Word)> {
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
        self.statement(raw.id, committed, salt, started, end)
    }

    pub(super) fn statement(
        &self,
        id: u64,
        committed: Commitments,
        salt: Word,
        started: u64,
        end: u64,
    ) -> Result<(Binding, Word)> {
        ensure!(
            id > 0
                && self.offer == id.to_string()
                && address(&self.buyer)? != address(&self.seller)?
        );
        ensure!(
            started <= end
                && end - started <= 300
                && end < self.deadline
                && self.deadline - started <= 3600
        );
        let mut challenge = [0u8; 32];
        hex::decode_to_slice(&self.challenge, &mut challenge)?;
        ensure!(challenge != [0; 32] && salt != [0; 32] && salt != challenge);
        ensure!(
            (1..=64).contains(&committed.items.len())
                && committed.items[0] != 0
                && committed.items.windows(2).all(|pair| pair[0] < pair[1])
        );
        let domain=keccak(&[
           keccak(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
           keccak(b"CS2 Steam Trade Escrow"),keccak(b"3"),n(TESTNET),address(&self.escrow)?
        ].concat());
        let (seller, buyer, offer) = (
            n(committed.seller),
            n(committed.buyer),
            n(alias(&salt, 2, id)),
        );
        let assets: Vec<_> = committed.items.iter().copied().map(n).collect();
        ensure!(seller != buyer && [seller, buyer, offer].iter().all(|id| *id != [0; 32]));
        let items_hash = keccak(assets.as_flattened());
        let order=typed(domain,&[
          keccak(b"Order(address seller,address buyer,uint64 sellerSteamId,uint64 buyerSteamId,uint64 offerId,uint64[] assetIds,uint96 amount,bytes32 nonce,uint64 fundBy)"),
          address(&self.seller)?,address(&self.buyer)?,seller,buyer,offer,items_hash,n(AMOUNT),challenge,n(self.deadline)
        ]);
        let statement=typed(domain,&[
          keccak(b"PendingOffer(bytes32 orderId,uint64 offerId,uint64 sellerSteamId,uint64 buyerSteamId,bytes32 sellerItemsHash,bytes32 buyerItemsHash,uint64 requestStartedAt,uint64 observedAt)"),
          order,offer,seller,buyer,items_hash,keccak(b""),n(started),n(end)
        ]);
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
