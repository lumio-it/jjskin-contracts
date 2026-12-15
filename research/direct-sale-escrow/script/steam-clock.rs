//! Credential-free smoke test for a measured, outbound-only testnet workload.
//! Both MPC roles run here. This proves no trade, identity or entitlement to funds.
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tlsn::webpki::RootCertStore;

mod steam_tls;
use steam_tls::{SUFFIX, authenticate, decode, prove};

fn request(challenge: &str) -> Result<String> {
    ensure!(
        challenge.len() == 64
            && challenge
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    Ok(format!(
        "GET /ISteamWebAPIUtil/GetServerInfo/v1/?format=json&challenge={challenge}{SUFFIX}"
    ))
}

async fn read_clock(challenge: &str) -> Result<u64> {
    let expected = request(challenge)?;
    let roots = RootCertStore::mozilla();
    let (client, server) = tokio::io::duplex(1024 * 1024);
    let (_, (_, transcript)) = tokio::try_join!(
        prove(client, roots.clone(), expected.clone(), expected.len()),
        authenticate(server, roots)
    )?;
    ensure!(transcript.sent_unauthed().is_empty() && transcript.received_unauthed().is_empty());
    ensure!(transcript.sent_unsafe() == expected.as_bytes());
    let reply = decode(transcript.received_unsafe())?;
    let time = reply["servertime"].as_u64().context("missing Steam time")?;
    ensure!(time.abs_diff(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()) <= 90);
    Ok(time)
}

fn receipt(challenge: &str, time: u64) -> Result<String> {
    let hash = Sha256::new()
        .chain_update(b"steam-clock/v1\0")
        .chain_update(request(challenge)?.as_bytes())
        .chain_update(time.to_be_bytes())
        .finalize();
    Ok(format!("{time}-{}", hex::encode(hash)))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let challenge = std::env::var("PROBE_CHALLENGE")?;
    let time = tokio::time::timeout(Duration::from_secs(45), read_clock(&challenge)).await??;
    println!("{}", receipt(&challenge, time)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_endpoint_and_commitment() {
        let challenge = "ab".repeat(32);
        for invalid in [
            "ab".repeat(31),
            "AA".repeat(32),
            format!("{}\r\n", "ab".repeat(31)),
        ] {
            assert!(request(&invalid).is_err());
        }
        let proof = receipt(&challenge, 42).unwrap();
        assert_ne!(proof, receipt(&"cb".repeat(32), 42).unwrap());
        assert_ne!(proof, receipt(&challenge, 43).unwrap());
    }
}
