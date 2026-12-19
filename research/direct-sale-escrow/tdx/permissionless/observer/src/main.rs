//! Dedicated raw-TDX observer. No ROFL secrets, allowlisted clients or JSON outcome API.
mod identity;
mod orders;
#[path = "../../../testnet/pending.rs"]
mod pending;
#[path = "../../../testnet/settlement.rs"]
mod settlement;
#[path = "../../../../script/steam_tls.rs"]
#[allow(dead_code)]
mod steam_tls;

use anyhow::{Context, Result, ensure};
use identity::{Anchor, Identity, Machine, signature};
use orders::{Opening, pending_receipt};
use pending::{Intent, Query, Word};
use rcgen::{CertificateParams, KeyPair};
use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
use serde::Deserialize;
use serde_json::{Value, json};
use settlement::View;
use sha2::{Digest, Sha256};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tlsn::webpki::RootCertStore;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    anchor: Anchor,
    action: Action,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Action {
    Pending(Intent),
    Settle(Opening),
}

impl Request {
    // Reject a missing R7 context before either party starts an MPC session.
    // The registry checks version membership and the escrow checks the epoch.
    fn parse(bytes: &[u8]) -> Result<(Self, u64)> {
        let request: Self = serde_json::from_slice(bytes)?;
        let anchor = request.anchor;
        ensure!(anchor.hash != [0; 32] && anchor.timestamp > 0);
        let policy = anchor.policy.context("R7 policy required")?;
        ensure!(policy.version != [0; 32]);
        let offer = match &request.action {
            Action::Pending(intent) => {
                ensure!(policy.epoch == 0);
                &intent.offer
            }
            Action::Settle(opening) => &opening.intent.offer,
        };
        let id = offer.parse::<u64>()?;
        ensure!(id > 0 && id.to_string() == *offer);
        Ok((request, id))
    }
}

// Ethereum uses the authenticated Steam timestamp for both scheduling and release.
fn settlement_time(_init: u64, end: u64) -> Result<u64> {
    Ok(end)
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

type Channel = TlsStream<TcpStream>;

async fn read(socket: Channel, nonce: &Word, query: Query) -> Result<(Channel, Value)> {
    let (mut socket, data) = steam_tls::authenticate(socket, RootCertStore::mozilla()).await?;
    let answer = pending::read(&data, query)?;
    socket.write_all(nonce).await?;
    socket.flush().await?;
    Ok((socket, answer))
}

async fn session(conn: TcpStream, tls: &TlsAcceptor, machine: &Machine) -> Result<()> {
    conn.set_nodelay(true)?;
    let mut socket = tls.accept(conn).await?;
    let nonce = rand::random::<Word>();
    socket.write_all(&nonce).await?;
    socket.flush().await?;
    let len = usize::from(socket.read_u16().await?);
    ensure!((1..=8192).contains(&len));
    let mut buf = vec![0; len];
    socket.read_exact(&mut buf).await?;
    // Freeze the chain challenge BEFORE constructing a new interactive session.
    // Canonical hash, timestamp, registration and expiry are enforced by Solidity.
    let (Request { anchor, action }, id) = Request::parse(&buf)?;
    let (socket, first) = read(socket, &nonce, Query::Offer(id)).await?;
    let (mut socket, receipt) = match action {
        Action::Pending(intent) => {
            let (socket, second) = read(socket, &nonce, Query::Offer(id)).await?;
            (
                socket,
                pending_receipt(machine, anchor, now()?, &intent, &first, &second)?,
            )
        }
        Action::Settle(opening) => {
            let view = View::read(&first, id)?;
            let (socket, status) = match view.trade {
                Some(trade) => {
                    let (socket, record) = read(socket, &nonce, Query::Trade(trade)).await?;
                    (socket, Some(record))
                }
                None => (socket, None),
            };
            (
                socket,
                opening.settle(machine, anchor, now()?, &view, status.as_ref())?,
            )
        }
    };
    let bytes = serde_json::to_vec(&receipt)?;
    socket.write_u32(bytes.len().try_into()?).await?;
    socket.write_all(&bytes).await?;
    socket.shutdown().await?;
    Ok(())
}

fn argument<const N: usize>(name: &str) -> Result<[u8; N]> {
    let value = std::env::var(name)?;
    let mut bytes = [0; N];
    hex::decode_to_slice(value.strip_prefix("0x").context("expected 0x")?, &mut bytes)?;
    Ok(bytes)
}

#[tokio::main]
async fn main() -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let registry = argument("ETHEREUM_REGISTRY")?;
    let challenge = argument("REGISTRATION_BLOCK_HASH")?;
    let machine = Arc::new(Machine::boot(registry)?);
    let key = KeyPair::generate()?;
    let cert = CertificateParams::new(vec!["offer.invalid".to_owned()])?.self_signed(&key)?;
    let certificate: Word = Sha256::digest(cert.der().as_ref()).into();
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )?;
    let tls = TlsAcceptor::from(Arc::new(config));
    let report = machine.report_data(certificate, challenge)?;
    let quote =
        identity::quote(report).context("TDX quote required before serving Steam observations")?;
    let listener = TcpListener::bind("0.0.0.0:8443").await?;
    let address = format!("0x{}", hex::encode(machine.address()));
    println!(
        "{}",
        json!({
            "signer": address, "registry": format!("0x{}", hex::encode(registry)),
            "certificateSha256": format!("0x{}", hex::encode(certificate)),
            "challenge": format!("0x{}", hex::encode(challenge)),
            "quote": hex::encode(quote),
        })
    );
    let capacity = Arc::new(Semaphore::new(4));
    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            result = listener.accept() => {
                let (conn, _) = result?;
                let Ok(permit) = capacity.clone().try_acquire_owned() else { continue };
                let (tls, machine) = (tls.clone(), Arc::clone(&machine));
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = timeout(Duration::from_secs(300), session(conn, &tls, &machine)).await;
                });
            }
        }
    }
    println!(
        "{}",
        json!({"signer":address, "retire":machine.retirement()?})
    );
    Ok(())
}

#[cfg(test)]
#[path = "../../../testnet/observation-tests.rs"]
mod observation_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
#[path = "../../../testnet/transcript-tests.rs"]
mod transcript_tests;
