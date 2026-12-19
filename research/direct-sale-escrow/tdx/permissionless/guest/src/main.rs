//! Registration policy for cloud TDX observers. Workload approval remains separate.
#![no_main]
risc0_zkvm::guest::entry!(main);

mod accelerator;
use accelerator::Accelerated;
use dcap_qvl::{
    quote::Report, verify::QuoteVerifier, PckCertFlag, QuoteCollateralV3, QuotePolicy, TcbStatus,
};
use risc0_zkvm::guest::env;
use sha2::{Digest, Sha256};
use std::io::Read;

const LIMIT: usize = 256 * 1024;

fn appraise(input: &[u8]) -> Option<[u8; 104]> {
    if !(13..=LIMIT).contains(&input.len()) {
        return None;
    }
    let time = u64::from_be_bytes(input[..8].try_into().ok()?);
    let size = u32::from_be_bytes(input[8..12].try_into().ok()?) as usize;
    let quote = input[12..].get(..size)?;
    let collateral: QuoteCollateralV3 = serde_json::from_slice(&input[12 + size..]).ok()?;
    let policy = QuotePolicy::strict(time)
        .allow_dynamic_platform(true)
        .allow_smt(true);
    let claims = QuoteVerifier::new_prod()
        .with_config::<Accelerated>()
        .verify_with_policy(quote, collateral, time, &policy)
        .ok()?;
    let Report::TD10(td) = claims.report else {
        return None;
    };
    if claims.header.version != 4
        || claims.platform.pck.cached_keys != PckCertFlag::False
        || claims.tcb.status != TcbStatus::UpToDate
        || !claims.tcb.advisory_ids.is_empty()
        || td.td_attributes[0] & 1 != 0
    {
        return None;
    }

    // DCAP authenticates the entire report. The VM owner ID (MROWNER) varies
    // across C3 instances. Keep its configuration and every boot measurement.
    let measurement = Sha256::new()
        .chain_update(b"JJSKIN/TDX/workload/v2")
        .chain_update(td.td_attributes)
        .chain_update(td.xfam)
        .chain_update(td.mr_td)
        .chain_update(td.mr_config_id)
        .chain_update(td.mr_owner_config)
        .chain_update(td.rt_mr0)
        .chain_update(td.rt_mr1)
        .chain_update(td.rt_mr2)
        .chain_update(td.rt_mr3)
        .finalize();
    let mut journal = [0; 104];
    journal[..32].copy_from_slice(&measurement);
    journal[32..96].copy_from_slice(&td.report_data);
    journal[96..].copy_from_slice(&time.to_be_bytes());
    Some(journal)
}

fn main() {
    let mut input = Vec::new();
    std::io::stdin()
        .take(LIMIT as u64 + 1)
        .read_to_end(&mut input)
        .unwrap();
    match appraise(&input) {
        Some(journal) => env::commit_slice(&journal),
        None => env::exit(1),
    }
}
