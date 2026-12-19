use super::{
    identity::{Anchor, Machine},
    observation_tests::offer,
    orders::{Opening, pending_receipt},
    pending::{Intent, Query, Word, keccak},
    settlement::View,
    transcript_tests::{authenticated, offer_record},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn anchor(label: &str) -> Anchor {
    let headers: Value =
        serde_json::from_str(include_str!("../../../../test/tdx-headers.json")).unwrap();
    let bytes = |field: &str| hex::decode(&headers[label][field].as_str().unwrap()[2..]).unwrap();
    let hash = keccak(&bytes("header"));
    assert_eq!(hash.as_slice(), bytes("hash"));
    Anchor {
        policy: None,
        hash,
        timestamp: headers[label]["timestamp"].as_u64().unwrap(),
    }
}

fn intent() -> Intent {
    Intent {
        units: "1000000".into(),
        offer: "12".into(),
        buyer: "0x79f61a96862f673D21B5AB952d5A5511b34D037D".into(),
        seller: "0x2EA58F67b482Ca57C40AD52eA4154aE5968974B4".into(),
        escrow: "0xE29CE052e616B647f974795a0F38c2a16B2A6863".into(),
        challenge: "44".repeat(32),
        deadline: anchor("readA").timestamp + 900,
    }
}

fn pending(buyer: bool) -> Value {
    let mut v = offer(buyer);
    v["response"]["offer"]["expiration_time"] = json!(intent().deadline + 3600);
    v
}

fn accepted(buyer: bool, status: u32, end: u64) -> (Value, Value) {
    let mut response = pending(buyer);
    let o = &mut response["response"]["offer"];
    o["trade_offer_state"] = json!(3);
    o["tradeid"] = json!("51");
    o["settlement_date"] = json!(end);
    let assets = &mut o[if buyer {
        "items_to_receive"
    } else {
        "items_to_give"
    }];
    let mut trade = json!({
        "tradeid":"51", "steamid_other": if buyer {"76561197960265770"} else {"76561197960265809"},
        "status":status, "time_init":anchor("readA").timestamp+60, "time_settlement":end
    });
    trade[if buyer {
        "assets_received"
    } else {
        "assets_given"
    }] = assets.clone();
    assets[0]["missing"] = json!(true);
    assets.as_array_mut().unwrap().reverse();
    (response, json!({"response":{"trades":[trade]}}))
}

fn registration(machine: &Machine, block: &str, certificate: Word) -> Value {
    let challenge = anchor(block);
    let data = machine.report_data(certificate, challenge.hash).unwrap();
    let journal = Sha256::new()
        .chain_update([0x88; 32])
        .chain_update(data)
        .chain_update(challenge.timestamp.to_be_bytes())
        .finalize();
    json!({
        "signer":format!("0x{}",hex::encode(machine.address())),
        "cert":format!("0x{}",hex::encode(certificate)),
        "reportData":format!("0x{}",hex::encode(data)),
        "journalDigest":format!("0x{}",hex::encode(journal)),
        "retire":machine.retirement().unwrap(),
    })
}

#[test]
fn both_views_only_sign_supported_terminal_offer_failures() {
    let start = anchor("readA");
    let read = anchor("readB");
    let receipt = pending_receipt(
        &Machine::fixture(1),
        start,
        start.timestamp + 2,
        &intent(),
        &pending(true),
        &pending(false),
    )
    .unwrap();
    let opening: Opening = serde_json::from_value(receipt["opening"].clone()).unwrap();
    let replacement = Machine::fixture(2);
    for buyer in [true, false] {
        for state in [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 99] {
            let mut data = pending(buyer);
            let offer = &mut data["response"]["offer"];
            offer["trade_offer_state"] = json!(state);
            // State 3 without a linked trade must never be enough to pay.
            let check = |data: &Value| {
                let view = View::read(data, 12)?;
                opening.settle(&replacement, read, read.timestamp + 2, &view, None)
            };
            match state {
                2 => {
                    let result = check(&data).unwrap();
                    assert_eq!(result["outcome"], "pending");
                    assert!(result.get("signature").is_none());
                }
                5 | 6 | 7 | 10 => {
                    let result = check(&data).unwrap();
                    assert_eq!(result["outcome"], "failed");
                    assert!(result["signature"].is_string());
                    assert_eq!(result["evidence"]["tradeId"], "0");
                    if state == 5 {
                        data["response"]["offer"]["expiration_time"] = json!(read.timestamp + 1);
                        assert!(check(&data).is_err());
                    }
                }
                _ => assert!(
                    check(&data).is_err(),
                    "unexpected authority for state {state}"
                ),
            }
        }
    }
}

#[test]
fn settlement_uses_the_steam_timestamp_without_an_extra_wait() {
    let init = anchor("readA").timestamp + 60;
    for end in [init + 3600, init + 10 * 86400] {
        let (offer, mut status) = accepted(false, 3, end);
        let view = View::read(&offer, 12).unwrap();
        let check = |started| {
            let result = view.result(Some(&status), started).unwrap();
            view.summary(&result)["outcome"].clone()
        };
        assert_eq!(check(end - 1), "protected");
        assert_eq!(check(end), "delivered");
        for value in [json!(null), json!(0), json!(init - 1), json!(end + 1)] {
            status["response"]["trades"][0]["time_settlement"] = value;
            assert!(view.result(Some(&status), end).is_err());
        }
    }
    let (offer, status) = accepted(false, 3, init - 1);
    assert!(
        View::read(&offer, 12)
            .unwrap()
            .result(Some(&status), init)
            .is_err()
    );
}

#[test]
fn steam_expiry_bounds_the_quote_independently_of_the_observer() {
    let start = anchor("readA");
    let expiry = start.timestamp + 86400;
    let mut buyer = pending(true);
    let mut seller = pending(false);
    for view in [&mut buyer, &mut seller] {
        view["response"]["offer"]["expiration_time"] = json!(expiry);
    }
    let read = |deadline, elapsed| {
        pending_receipt(
            &Machine::fixture(1),
            start,
            start.timestamp + elapsed,
            &Intent {
                deadline,
                ..intent()
            },
            &buyer,
            &seller,
        )
    };
    let receipt = read(expiry, 2).unwrap();
    assert!(read(expiry + 1, 2).is_err());
    assert!(read(start.timestamp + 2, 2).is_err());
    assert!(read(expiry, 301).is_err());

    // A different observer can still reconstruct this order after the offer expires.
    let opening: Opening = serde_json::from_value(receipt["opening"].clone()).unwrap();
    let later = anchor("readB");
    let (data, status) = accepted(false, 3, later.timestamp);
    let view = View::read(&data, 12).unwrap();
    let result = opening
        .settle(
            &Machine::fixture(2),
            later,
            later.timestamp + 2,
            &view,
            Some(&status),
        )
        .unwrap();
    assert_eq!(result["outcome"], "delivered");
}

#[test]
fn order_identity_survives_restart_and_price_renegotiation() {
    let read = anchor("readA");
    let pending_on = |machine: Machine, intent: &Intent| {
        pending_receipt(
            &machine,
            read,
            read.timestamp + 2,
            intent,
            &pending(true),
            &pending(false),
        )
        .unwrap()
    };
    let first = pending_on(Machine::fixture(1), &intent());
    assert_eq!(
        first["opening"],
        pending_on(Machine::fixture(2), &intent())["opening"]
    );
    let other = Intent {
        challenge: "dd".repeat(32),
        ..intent()
    };
    let revised = pending_on(Machine::fixture(3), &other);
    assert_eq!(first["offerId"], revised["offerId"]);
    assert_ne!(first["opening"]["orderId"], revised["opening"]["orderId"]);
    let read = anchor("readB");
    let (data, status) = accepted(false, 3, read.timestamp);
    let view = View::read(&data, 12).unwrap();
    for field in ["buyerSteamId", "sellerSteamId", "orderId", "assetIds"] {
        let mut changed = first["opening"].clone();
        changed[field] = if field == "assetIds" {
            json!(["12", "13"])
        } else {
            json!("123")
        };
        let bad: Opening = serde_json::from_value(changed).unwrap();
        assert!(
            bad.settle(
                &Machine::fixture(4),
                read,
                read.timestamp + 10,
                &view,
                Some(&status)
            )
            .is_err()
        );
    }
}

#[test]
fn price_is_exact_and_survives_observer_replacement() {
    let start = anchor("readA");
    let read = anchor("readB");
    let quote = |units: &str| {
        pending_receipt(
            &Machine::fixture(1),
            start,
            start.timestamp + 2,
            &Intent {
                units: units.into(),
                ..intent()
            },
            &pending(true),
            &pending(false),
        )
    };
    for invalid in [
        "0",
        "01",
        "+1",
        "1.2",
        "-1",
        "",
        "79228162514264337593543950336",
    ] {
        assert!(quote(invalid).is_err());
    }
    let original = quote("12345678").unwrap();
    // Independent TypeScript EIP-712 encoding of the two-item fixture.
    assert_eq!(
        original["opening"]["orderId"],
        "0xf860ed10ee7bbe60b670bf99e05c44b4b25409cebdc60ad76cf31ef3363373e7"
    );
    assert_eq!(
        quote("79228162514264337593543950335").unwrap()["opening"]["orderId"],
        "0xa84002af7904036532be9140389fab8ccc51b34c040d3da1a0df504b7d3f746c"
    );
    let mut cancelled = pending(true);
    cancelled["response"]["offer"]["trade_offer_state"] = json!(6);
    let view = View::read(&cancelled, 12).unwrap();
    for units in ["1", "12345679", "79228162514264337593543950335"] {
        let changed = quote(units).unwrap();
        assert_eq!(original["offerId"], changed["offerId"]);
        assert_ne!(
            original["opening"]["orderId"],
            changed["opening"]["orderId"]
        );
        let mut modified = original["opening"].clone();
        modified["intent"]["units"] = json!(units);
        let changed: Opening = serde_json::from_value(modified).unwrap();
        assert!(
            changed
                .settle(&Machine::fixture(2), read, read.timestamp + 1, &view, None)
                .is_err()
        );
    }
    let opening: Opening = serde_json::from_value(original["opening"].clone()).unwrap();
    let refund = opening
        .settle(&Machine::fixture(2), read, read.timestamp + 1, &view, None)
        .unwrap();
    assert_eq!(refund["orderId"], original["opening"]["orderId"]);
    assert_eq!(refund["outcome"], "failed");
}

#[test]
fn no_caller_supplied_outcome_or_clock_authority() {
    let ok = json!({"anchor": {"hash":vec![1;32],"timestamp":12}, "action":{"pending":{
        "units":"1000000","offer":"12","buyer":"x","seller":"y","escrow":"z","challenge":"abc","deadline":123
    }}});
    assert!(super::Request::parse(&serde_json::to_vec(&ok).unwrap()).is_err());
    let mut ok = ok;
    ok["anchor"]["policy"] = json!({"version":vec![2;32], "epoch":0});
    assert!(super::Request::parse(&serde_json::to_vec(&ok).unwrap()).is_ok());
    for name in [
        "outcome", "evidence", "observed", "signer", "salt", "status",
    ] {
        let mut bad = ok.clone();
        bad[name] = json!(1);
        assert!(serde_json::from_value::<super::Request>(bad).is_err());
    }
    assert!(Machine::boot([0; 20]).is_err());
    assert!(Machine::fixture(1).report_data([1; 32], [0; 32]).is_err());
}

#[test]
fn r7_request_requires_version_and_initial_epoch_only_for_funding() {
    let vectors: Value =
        serde_json::from_str(include_str!("../../../../test/r7-vectors.json")).unwrap();
    let opening = &vectors["r7"]["funding"]["opening"];
    let parse = |policy: Value, action: Value| {
        let wire =
            json!({"anchor":{"hash":vec![1;32],"timestamp":10,"policy":policy},"action":action});
        super::Request::parse(&serde_json::to_vec(&wire).unwrap())
    };
    let pending = json!({"pending":opening["intent"]});
    for bad in [
        json!(null),
        json!({"version":vec![0;32],"epoch":0}),
        json!({"version":vec![1;31],"epoch":0}),
        json!({"version":vec![1;32],"epoch":1}),
        json!({"version":vec![1;32],"epoch":"0"}),
    ] {
        assert!(parse(bad, pending.clone()).is_err());
    }
    let version = vec![1; 32];
    assert_eq!(
        parse(json!({"version":version, "epoch":0}), pending)
            .unwrap()
            .1,
        12
    );
    let (request, id) = parse(
        json!({"version":version, "epoch":2}),
        json!({"settle":opening}),
    )
    .unwrap();
    assert_eq!(id, 12);
    assert_eq!(request.anchor.policy.unwrap().epoch, 2);
}

// Each suite opens several compute-intensive MPC sessions under a real timeout.
// Run the two suites sequentially without weakening the transcript deadline.
static VECTOR_RUN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn independent_keys_produce_solidity_vectors() {
    let _run = VECTOR_RUN.lock().await;
    let a = Machine::fixture(0xa1);
    let start = anchor("readA");
    let first = pending_receipt(
        &a,
        start,
        start.timestamp + 2,
        &intent(),
        &offer_record(pending(true)).await,
        &offer_record(pending(false)).await,
    )
    .unwrap();
    let mut vectors = json!({"a":registration(&a, "bootA", [0xaa;32]), "funding":first});
    // The private opening is all that survives. No communication or HMAC key from A.
    let portable = serde_json::to_vec(&first["opening"]).unwrap();
    drop(first);
    drop(a);
    let b = Machine::fixture(0xb2);
    let read = anchor("readB");
    vectors["b"] = registration(&b, "bootB", [0xbb; 32]);
    assert_ne!(vectors["a"]["signer"], vectors["b"]["signer"]);
    // A different deployment of B can also qualify at the first checkpoint.
    // No private state from machine A enters this re-quote.
    vectors["overlap"] = registration(&b, "bootA", [0xbb; 32]);
    vectors["requote"] = pending_receipt(
        &b,
        start,
        start.timestamp + 2,
        &Intent {
            challenge: "dd".repeat(32),
            ..intent()
        },
        &offer_record(pending(true)).await,
        &offer_record(pending(false)).await,
    )
    .unwrap();
    assert_eq!(vectors["requote"]["offerId"], vectors["funding"]["offerId"]);
    assert_ne!(
        vectors["requote"]["opening"]["orderId"],
        vectors["funding"]["opening"]["orderId"]
    );
    let end = read.timestamp;
    let (seller, delivery) = accepted(false, 3, end);
    let (buyer, reversal) = accepted(true, 12, end);
    let (protected, waiting) = accepted(false, 3, end + 1);
    let mut cancelled = pending(true);
    cancelled["response"]["offer"]["trade_offer_state"] = json!(6);
    for (name, response, status) in [
        ("delivery", seller, Some(delivery)),
        ("reversal", buyer, Some(reversal)),
        ("cancelled", cancelled, None),
        ("protected", protected, Some(waiting)),
        ("waiting", pending(false), None),
    ] {
        let opening: Opening = serde_json::from_slice(&portable).unwrap();
        let view = View::read(&offer_record(response).await, 12).unwrap();
        let status = match status {
            Some(t) => Some(authenticated(t,
                "GET /IEconService/GetTradeStatus/v1/?format=json&get_descriptions=0&tradeid=51&access_token=",
                Query::Trade(51)).await.unwrap()),
            None => None,
        };
        let result = opening
            .settle(&b, read, read.timestamp + 2, &view, status.as_ref())
            .unwrap();
        assert_eq!(
            result.get("signature").is_none(),
            matches!(name, "waiting" | "protected")
        );
        assert!(result.get("salt").is_none());
        vectors[name] = result;
    }
    let path = "../../../test/tdx-vectors.json";
    if std::env::var("WRITE_TDX_FIXTURES").as_deref() == Ok("1") {
        std::fs::write(
            path,
            format!("{}\n", serde_json::to_string_pretty(&vectors).unwrap()),
        )
        .unwrap();
    }
    let expected: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(expected, vectors);
}

#[tokio::test]
async fn r7_vectors() {
    let _run = VECTOR_RUN.lock().await;
    let mut vectors = json!({});
    let start = anchor("readA");
    let read = anchor("readB");
    let end = read.timestamp;
    let b = Machine::fixture(0xb2);
    // Same Steam aliases and original order, different verifier generations.
    // The guest IDs here are synthetic. The Solidity harness checks the journal.
    let policy = |guest: u8, epoch| {
        Some(super::identity::Policy {
            version: keccak(&[[guest; 32], [0x88; 32]].concat()),
            epoch,
        })
    };
    let mut order = intent();
    order.buyer = "0xC7Ce14E30A43CbCEAAea839691aa889cd5A21e7c".into();
    order.units = "12345678".into();
    let funding = pending_receipt(
        &Machine::fixture(0xa1),
        Anchor {
            policy: policy(0x11, 0),
            ..start
        },
        start.timestamp + 2,
        &order,
        &offer_record(pending(true)).await,
        &offer_record(pending(false)).await,
    )
    .unwrap();
    let opening: Opening = serde_json::from_value(funding["opening"].clone()).unwrap();
    vectors["r7"] = json!({"funding":funding});
    for (name, state) in [
        ("expired", 5),
        ("cancelled", 6),
        ("declined", 7),
        ("guard", 10),
        ("delivery", 3),
        ("reversal", 12),
    ] {
        let (response, status) = if state == 3 || state == 12 {
            let (response, record) = accepted(false, state, end);
            (response, Some(authenticated(record,
                "GET /IEconService/GetTradeStatus/v1/?format=json&get_descriptions=0&tradeid=51&access_token=",
                Query::Trade(51)).await.unwrap()))
        } else {
            let mut response = pending(true);
            response["response"]["offer"]["trade_offer_state"] = json!(state);
            (response, None)
        };
        let view = View::read(&offer_record(response).await, 12).unwrap();
        for (label, guest, epoch) in [
            ("initial", 0x11, 0),
            ("changed", 0x22, 1),
            ("returned", 0x11, 2),
        ] {
            let result = opening
                .settle(
                    &b,
                    Anchor {
                        policy: policy(guest, epoch),
                        ..read
                    },
                    read.timestamp + 2,
                    &view,
                    status.as_ref(),
                )
                .unwrap();
            assert_eq!(
                result["orderId"],
                vectors["r7"]["funding"]["opening"]["orderId"]
            );
            vectors["r7"][name][label] = result["signature"].clone();
            vectors["r7"][name]["evidence"] = result["evidence"].clone();
        }
    }
    let path = "../../../test/r7-vectors.json";
    if std::env::var("WRITE_TDX_FIXTURES").as_deref() == Ok("1") {
        std::fs::write(
            path,
            format!("{}\n", serde_json::to_string_pretty(&vectors).unwrap()),
        )
        .unwrap();
    }
    let expected: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(expected, vectors);
}
