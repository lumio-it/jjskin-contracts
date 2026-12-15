// Synthetic Steam data only. These fixtures never enter the verifier executable.
use super::{
    Request, SigningKey,
    identity::Identity,
    observation_tests::offer,
    pending::{Binding, Intent, Query, Word, alias, pair},
    recovery::Funding,
    settlement::View,
    signature,
    transcript_tests::{authenticated, offer_record},
    wallet,
};
use serde_json::{Value, json};

const NOW: u64 = 1_900_000_000;
const INIT: u64 = NOW + 60;
// Steam can round settlement up. Use its timestamp even when seven days have elapsed.
const END: u64 = INIT + 7 * 86400 + 3036;
const FINAL: u64 = END + 300;

fn pending(buyer: bool) -> Value {
    let mut value = offer(buyer);
    value["response"]["offer"]["expiration_time"] = json!(NOW + 7200);
    value
}

fn binding() -> (Binding, Word) {
    bind_views(
        pending(true),
        pending(false),
        &Identity::fixture(0x66, 0x55),
    )
}

fn intent() -> Intent {
    Intent {
        offer: "12".into(),
        buyer: format!("0x{}", "11".repeat(20)),
        seller: wallet(&SigningKey::from_slice(&[0x22; 32]).unwrap()),
        escrow: format!("0x{}", "33".repeat(20)),
        challenge: "44".repeat(32),
        deadline: NOW + 900,
    }
}

fn bind_views(sent: Value, received: Value, identity: &Identity) -> (Binding, Word) {
    let sale = pair(&sent, &received, "12", NOW).unwrap();
    intent()
        .bind(sale, identity.salt(12), NOW - 2, NOW)
        .unwrap()
}

fn funding(bound: &Binding, proof: &Value) -> Value {
    let quote = intent();
    json!({
        "intent":{"offer":quote.offer,"buyer":quote.buyer,"seller":quote.seller,"escrow":quote.escrow,
                  "challenge":quote.challenge,"deadline":quote.deadline},
        "buyerSteamId":bound.committed.buyer.to_string(),
        "sellerSteamId":bound.committed.seller.to_string(),
        "assetIds":bound.committed.items.iter().map(u64::to_string).collect::<Vec<_>>(),
        "started":NOW-2,"observed":NOW,"proof":proof
    })
}

fn recover(input: Value, identity: &Identity) -> anyhow::Result<Binding> {
    serde_json::from_value::<Funding>(input)?.restore(identity, 12)
}

#[test]
fn recovery_receipt_binds_the_original_order_challenge_and_new_certificate() {
    let (bound, digest) = binding();
    let identity = Identity::fixture(0x66, 0x55);
    let original = funding(&bound, &signature(&identity.signer, &digest).unwrap());
    let request = json!({"recover":original,"challenge": "a1".repeat(32)});
    let check = |input: Value, cert: Word, app: &Identity| -> anyhow::Result<Value> {
        let Request::Recover(request) = serde_json::from_value(input)? else {
            anyhow::bail!("wrong operation")
        };
        request.receipt(app, cert)
    };
    let cert = [0xb2; 32];
    let receipt = check(request.clone(), cert, &identity).unwrap();
    assert_eq!(
        receipt["orderId"],
        "0x0d07c2db271dc1031b2a162df06aad3272ae82e4541f6b6d5313b9460d458dc7"
    );
    assert_eq!(receipt["challenge"], format!("0x{}", "a1".repeat(32)));
    assert_eq!(
        receipt["certificateSha256"],
        format!("0x{}", "b2".repeat(32))
    );
    assert_eq!(receipt.as_object().unwrap().len(), 4);
    let sig = receipt["recoverySignature"].as_str().unwrap();
    assert_eq!(sig.len(), 132);
    assert_ne!(
        sig,
        check(request.clone(), [0xc3; 32], &identity).unwrap()["recoverySignature"]
    );
    let other = json!({"recover":original,"challenge":"c3".repeat(32)});
    assert_ne!(
        sig,
        check(other, cert, &identity).unwrap()["recoverySignature"]
    );
    for key in [Identity::fixture(0x65, 0x55), Identity::fixture(0x66, 0x54)] {
        assert!(check(request.clone(), cert, &key).is_err());
    }
    for bad in [
        json!({"recover":original,"challenge":"00".repeat(32)}),
        json!({"recover":original,"challenge":"ab"}),
        json!({"recover":original,"challenge":"ab".repeat(32),"outcome":1}),
    ] {
        assert!(check(bad, cert, &identity).is_err());
    }
    let mut altered = request;
    altered["recover"]["intent"]["offer"] = json!("13");
    assert!(check(altered, cert, &identity).is_err());
}

#[test]
fn recovery_rejects_changed_terms_missing_or_wrong_keys_and_wrong_offer() {
    let (bound, statement) = binding();
    let identity = Identity::fixture(0x66, 0x55);
    let original = funding(&bound, &signature(&identity.signer, &statement).unwrap());
    assert_eq!(
        recover(original.clone(), &identity).unwrap().order,
        bound.order
    );
    for other in [Identity::fixture(0x65, 0x55), Identity::fixture(0x66, 0x54)] {
        assert!(recover(original.clone(), &other).is_err());
    }
    for (field, v) in [
        ("observed", json!(NOW + 1)),
        ("started", json!(NOW - 1)),
        ("sellerSteamId", json!("7")),
        ("buyerSteamId", json!("8")),
        ("assetIds", json!(["12"])),
        ("proof", json!("0x00")),
        ("proof", Value::Null),
        ("boundAt", json!(NOW)),
        ("trade", json!({})),
        ("salt", json!("55".repeat(32))),
    ] {
        let mut bad = original.clone();
        bad[field] = v;
        assert!(recover(bad, &identity).is_err(), "{field}");
    }
    for (field, v) in [
        ("offer", json!("13")),
        ("escrow", json!(format!("0x{}", "77".repeat(20)))),
        ("challenge", json!("99".repeat(32))),
        ("buyer", json!(format!("0x{}", "88".repeat(20)))),
        ("deadline", json!(NOW + 100)),
        ("salt", json!("55".repeat(32))),
    ] {
        let mut bad = original.clone();
        bad["intent"][field] = v;
        assert!(recover(bad, &identity).is_err(), "{field}");
    }
}

#[test]
fn fresh_quote_after_restart_keeps_the_offer_commitment_but_changes_the_order() {
    let (before, _) = binding();
    let rebooted = Identity::fixture(0x66, 0x55);
    let mut quote = intent();
    quote.challenge = "aa".repeat(32);
    let sale = pair(&pending(true), &pending(false), "12", NOW).unwrap();
    let (after, _) = quote.bind(sale, rebooted.salt(12), NOW, NOW + 1).unwrap();
    assert_ne!(before.order, after.order);
    assert_eq!(alias(&before.salt, 2, 12), alias(&after.salt, 2, 12));
    assert_ne!(before.salt, rebooted.salt(13));
    assert_eq!(before.committed.items, after.committed.items);
}

fn accepted(buyer: bool) -> (Value, Value) {
    let mut response = pending(buyer);
    let o = &mut response["response"]["offer"];
    o["trade_offer_state"] = json!(3);
    o["tradeid"] = json!("51");
    o["settlement_date"] = json!(END);
    let items = &mut o[if buyer {
        "items_to_receive"
    } else {
        "items_to_give"
    }];
    let mut trade = json!({
        "tradeid":"51",
        "steamid_other":if buyer {"76561197960265770"} else {"76561197960265809"},
        "status":3, "time_init":INIT, "time_settlement":END
    });
    trade[if buyer {
        "assets_received"
    } else {
        "assets_given"
    }] = items.clone();
    items[0]["missing"] = json!(true);
    items.as_array_mut().unwrap().reverse();
    (response, json!({"response":{"trades":[trade]}}))
}

fn cancelled(state: u8) -> Value {
    let mut o = pending(true);
    o["response"]["offer"]["trade_offer_state"] = json!(state);
    o
}

#[test]
fn either_view_alone_produces_the_same_terminal_statement() {
    let (bound, _) = binding();
    let read = |buyer| {
        let (o, s) = accepted(buyer);
        let view = View::read(&o, 12).unwrap();
        bound.settlement(&view, Some(&s), FINAL, FINAL + 1).unwrap()
    };
    let (seller, hash) = read(false);
    let (buyer, other) = read(true);
    assert!(hash.is_some());
    assert_eq!(hash, other);
    assert_eq!(buyer["evidence"], seller["evidence"]);
    assert_eq!(seller["evidence"]["outcome"], 1);
    assert_eq!(seller["evidence"]["tradeStartedAt"], INIT);
    assert_eq!(seller["evidence"]["protectionEndsAt"], END);
    assert_ne!(seller["evidence"]["tradeId"], "51");
}

#[test]
fn reject_pending_and_wait_through_real_deadline_and_margin() {
    let (bound, _) = binding();
    let view = View::read(&pending(false), 12).unwrap();
    let (result, hash) = bound.settlement(&view, None, FINAL, FINAL).unwrap();
    assert_eq!(result["outcome"], "pending");
    assert!(hash.is_none());
    let (o, s) = accepted(false);
    let view = View::read(&o, 12).unwrap();
    for t in [INIT + 7 * 86400 + 300, END, FINAL - 1] {
        let (result, hash) = bound.settlement(&view, Some(&s), t, t + 5).unwrap();
        assert_eq!(result["outcome"], "protected");
        assert!(hash.is_none() && result.get("evidence").is_none());
    }
    assert!(
        bound
            .settlement(&view, Some(&s), FINAL, FINAL + 301)
            .is_err()
    );
    assert!(bound.settlement(&view, Some(&s), FINAL, FINAL - 1).is_err());
}

#[test]
fn never_sign_unconfirmed_or_inconsistent_trade() {
    let (bound, _) = binding();
    let (o, s) = accepted(false);
    let view = View::read(&o, 12).unwrap();
    let ok = |s: Option<&Value>| bound.settlement(&view, s, FINAL, FINAL).is_ok();
    assert!(!ok(None));
    for invalid in [
        json!({}),
        json!({"response":{"trades":[]}}),
        json!({"response":{"trades":[{},{}]}}),
    ] {
        assert!(!ok(Some(&invalid)));
    }
    for (key, value) in [
        ("tradeid", json!("52")),
        ("tradeid", json!(51)),
        ("tradeid", json!("051")),
        ("status", json!(2)),
        ("status", json!(10)),
        ("steamid_other", json!("76561197960265770")),
        ("time_init", json!(NOW - 1)),
        ("time_init", json!(FINAL + 1)),
        ("time_settlement", json!(null)),
        ("time_settlement", json!(INIT + 604799)),
        ("time_settlement", json!(END - 1)),
        ("assets_received", json!([{}])),
        ("assets_given", json!([])),
    ] {
        let mut bad = s.clone();
        bad["response"]["trades"][0][key] = value;
        assert!(!ok(Some(&bad)), "{key}");
    }
    for (k, v) in [
        ("assetid", json!("22")),
        ("amount", json!("2")),
        ("missing", json!(true)),
        ("contextid", json!("6")),
        ("appid", json!(440)),
    ] {
        let mut bad = s.clone();
        bad["response"]["trades"][0]["assets_given"][0][k] = v;
        assert!(!ok(Some(&bad)), "{k}");
    }
}

#[test]
fn final_view_must_still_match_the_original_pending_pair() {
    let (bound, _) = binding();
    let (o, s) = accepted(false);
    for (key, value) in [
        ("tradeofferid", json!("11")),
        ("is_our_offer", json!(true)),
        ("accountid_other", json!(48)),
        ("items_to_receive", json!([{}])),
        ("settlement_date", json!(END + 1)),
    ] {
        let mut bad = o.clone();
        bad["response"]["offer"][key] = value;
        assert!(
            View::read(&bad, 12)
                .and_then(|view| bound.settlement(&view, Some(&s), FINAL, FINAL))
                .is_err(),
            "{key}"
        );
    }
    // Both final reads agree with one another but differ from the pending order.
    let mut changed = o;
    changed["response"]["offer"]["items_to_give"]
        .as_array_mut()
        .unwrap()
        .pop();
    let mut status = s;
    status["response"]["trades"][0]["assets_given"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    let view = View::read(&changed, 12).unwrap();
    assert!(view.result(Some(&status), FINAL).is_ok());
    assert!(
        bound
            .settlement(&view, Some(&status), FINAL, FINAL)
            .is_err()
    );
}

#[test]
fn reversal_uses_status_even_when_offer_is_still_accepted() {
    let (bound, _) = binding();
    let (o, mut s) = accepted(true);
    let view = View::read(&o, 12).unwrap();
    s["response"]["trades"][0]["status"] = json!(12);
    s["response"]["trades"][0]
        .as_object_mut()
        .unwrap()
        .remove("time_settlement");
    let (reply, hash) = bound
        .settlement(&view, Some(&s), INIT + 20, INIT + 22)
        .unwrap();
    assert_eq!(reply["evidence"]["outcome"], 3);
    assert_eq!(reply["evidence"]["protectionEndsAt"], 0);
    assert!(hash.is_some());
}

#[test]
fn only_terminal_offer_failures_are_refundable_without_trade() {
    let (bound, _) = binding();
    for state in [5, 6, 7, 10] {
        let mut data = cancelled(state);
        let view = View::read(&data, 12).unwrap();
        let (reply, hash) = bound.settlement(&view, None, FINAL, FINAL).unwrap();
        assert!(hash.is_some());
        assert_eq!(reply["evidence"]["outcome"], 2);
        assert_eq!(reply["evidence"]["tradeId"], "0");
        data["response"]["offer"]["tradeid"] = json!("51");
        assert!(View::read(&data, 12).is_err());
    }
    for state in [0, 1, 3, 4, 8, 9, 11, 12, 99] {
        assert!(View::read(&cancelled(state), 12).is_err());
    }
}

#[test]
fn do_not_sign_contradictory_expiry_or_cancellation() {
    let (bound, _) = binding();
    let mut expired = cancelled(5);
    let view = View::read(&expired, 12).unwrap();
    assert!(bound.settlement(&view, None, NOW, NOW + 1).is_err());
    expired["response"]["offer"]["expiration_time"] = json!(null);
    assert!(View::read(&expired, 12).is_err());
    let mut canceled = cancelled(6);
    canceled["response"]["offer"]["settlement_date"] = json!(END);
    assert!(View::read(&canceled, 12).is_err());
}

#[test]
fn wire_accepts_no_supplied_settlement_fields() {
    for field in [
        "trade",
        "outcome",
        "orderId",
        "boundAt",
        "proof",
        "time_settlement",
        "status",
    ] {
        let mut message = json!({"action":"settle","offer":"12"});
        message[field] = json!(1);
        assert!(
            serde_json::from_value::<Request>(message).is_err(),
            "{field}"
        );
    }
}

// Deterministic, synthetic test data for Foundry. The key is a public fixture.
// Solidity consumes the same file. A change to either hash or signer must be reviewed.
#[tokio::test]
async fn solidity_vectors() {
    let sent = offer_record(pending(true)).await;
    let received = offer_record(pending(false)).await;
    let initial = Identity::fixture(0x66, 0x55);
    let (bound, pending) = bind_views(sent, received, &initial);
    let key = &initial.signer;
    let mut vectors = json!({
       "verifier":wallet(key),
       "sellerSteamId":bound.committed.seller,
       "buyerSteamId":bound.committed.buyer,
       "assets":bound.committed.items, "offer":alias(&bound.salt,2,12),
       "orderId":format!("0x{}",hex::encode(bound.order)),
       "pending":signature(key,&pending).unwrap(),
    });
    // Discard the initial binding AND signing identity. The only thing crossing
    // the boundary is the same set of arguments visible in fundAndBind.
    let input = funding(&bound, &vectors["pending"]);
    drop(bound);
    drop(initial);
    for outcome in ["delivery", "reversal", "cancelled"] {
        let restarted = Identity::fixture(0x66, 0x55);
        let bound = recover(input.clone(), &restarted).unwrap();
        let key = &restarted.signer;
        let (mut o, mut s) = accepted(outcome != "delivery");
        if outcome == "reversal" {
            s["response"]["trades"][0]["status"] = json!(12);
        }
        if outcome == "cancelled" {
            o = cancelled(6);
        }
        let view = View::read(&offer_record(o).await, 12).unwrap();
        let status = match view.trade {
            Some(id) => {
                let prefix = format!(
                    "GET /IEconService/GetTradeStatus/v1/?format=json&get_descriptions=0&tradeid={id}&access_token="
                );
                Some(authenticated(s, &prefix, Query::Trade(id)).await.unwrap())
            }
            None => None,
        };
        let (mut receipt, hash) = bound
            .settlement(&view, status.as_ref(), FINAL, FINAL + 1)
            .unwrap();
        receipt["proof"] = signature(key, &hash.unwrap()).unwrap();
        vectors[outcome] = receipt;
    }
    let expected: Value =
        serde_json::from_str(include_str!("../../test/settlement-vector.json")).unwrap();
    assert_eq!(vectors, expected);
}
