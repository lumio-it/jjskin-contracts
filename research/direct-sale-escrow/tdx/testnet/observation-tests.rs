use super::pending::{Intent, pair};
use serde_json::{Value, json};

pub(super) fn offer(outgoing: bool) -> Value {
    let items = json!([
        {"appid":730, "assetid":"21", "contextid":"2","amount":"1"},
        {"appid":730, "assetid":"19", "contextid":"2","amount":"1"}
    ]);
    let mut body = json!({"tradeofferid":"12","trade_offer_state":2,
        "is_our_offer":outgoing,"accountid_other":if outgoing {42} else {81},
        "expiration_time":10000});
    body[if outgoing {
        "items_to_receive"
    } else {
        "items_to_give"
    }] = items;
    json!({"response":{"offer":body}})
}

#[test]
fn two_views_agree_on_order_independent_assets() {
    let mut other = offer(false);
    other["response"]["offer"]["items_to_give"]
        .as_array_mut()
        .unwrap()
        .reverse();
    let observed = pair(&offer(true), &other, "12", 100).unwrap();
    assert_eq!(observed.items, vec![19, 21]);
    assert_eq!(observed.buyer, 76561197960265809);
    assert_eq!(observed.seller, 76561197960265770);
}

#[test]
fn reject_non_pending_or_different_views() {
    let first = offer(true);
    let second = offer(false);
    assert!(pair(&first, &second, "12", 10000).is_err());
    assert!(pair(&first, &second, "13", 99).is_err());
    for (key, value) in [
        ("trade_offer_state", json!(3)),
        ("tradeid", json!("51")),
        ("expiration_time", json!(9999)),
        ("is_our_offer", json!(true)),
        ("accountid_other", json!(42)),
        ("items_to_receive", json!([{}])),
        ("items_to_give", json!([])),
        ("tradeofferid", json!("13")),
    ] {
        let mut changed = second.clone();
        changed["response"]["offer"][key] = value;
        assert!(pair(&first, &changed, "12", 100).is_err(), "{key}");
    }
    for (key, value) in [
        ("appid", json!(440)),
        ("contextid", json!("1")),
        ("amount", json!(2)),
        ("missing", json!(true)),
        ("assetid", json!("19")),
        ("assetid", json!("7")),
    ] {
        let mut changed = second.clone();
        changed["response"]["offer"]["items_to_give"][0][key] = value;
        assert!(pair(&first, &changed, "12", 100).is_err(), "{key}");
    }
}

#[test]
fn observation_is_bound_to_contract_and_wallets() {
    let sale = || pair(&offer(true), &offer(false), "12", 100).unwrap();
    let mut intent = Intent {
        offer: "12".into(),
        buyer: format!("0x{}", "11".repeat(20)),
        seller: format!("0x{}", "22".repeat(20)),
        escrow: format!("0x{}", "33".repeat(20)),
        challenge: "44".repeat(32),
        deadline: 500,
    };
    let (_, digest) = intent.bind(sale(), [0x55; 32], 100, 103).unwrap();
    assert!(intent.bind(sale(), [0x55; 32], 100, 401).is_err());
    assert!(intent.bind(sale(), [0x55; 32], 102, 101).is_err());
    intent.escrow = format!("0x{}", "99".repeat(20));
    assert_ne!(digest, intent.bind(sale(), [0x55; 32], 100, 103).unwrap().1);
    intent.seller = intent.buyer.clone();
    assert!(intent.bind(sale(), [0x55; 32], 100, 103).is_err());
}
