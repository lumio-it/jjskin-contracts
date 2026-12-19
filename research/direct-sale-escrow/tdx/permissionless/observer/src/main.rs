//! Dedicated raw-TDX observer. No ROFL secrets, allowlisted clients or JSON outcome API.
mod identity;
mod orders;
mod pending;
mod settlement;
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
    io::{self, AsyncReadExt, AsyncWriteExt},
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

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

type Channel = TlsStream<TcpStream>;

// MPC bytes can end with any prefix of a delimiter. Frame only the
// Observer-to-worker direction so every partial write is forwarded immediately.
// A zero-length frame ends one round, followed by the next round or a receipt.
async fn read(socket: Channel, query: Query, roots: &RootCertStore) -> Result<(Channel, Value)> {
    const MAX_FRAME: usize = 16 * 1024;
    let (reader, mut writer) = io::split(socket);
    let (output, mut frames) = io::duplex(MAX_FRAME);
    let verify = async {
        let (stream, data) =
            steam_tls::authenticate(io::join(reader, output), roots.clone()).await?;
        let (reader, output) = stream.into_inner();
        drop(output);
        Ok::<_, anyhow::Error>((reader, pending::read(&data, query)?))
    };
    let relay = async {
        let mut buf = vec![0u8; MAX_FRAME];
        loop {
            let n = frames.read(&mut buf).await?;
            if n == 0 {
                return Ok::<_, anyhow::Error>(());
            }
            writer.write_u16(n.try_into()?).await?;
            writer.write_all(&buf[..n]).await?;
            writer.flush().await?;
        }
    };
    let ((reader, answer), ()) = tokio::try_join!(verify, relay)?;
    writer.write_u16(0).await?;
    writer.flush().await?;
    Ok((reader.unsplit(writer), answer))
}

async fn session(
    conn: TcpStream,
    tls: &TlsAcceptor,
    machine: &Machine,
    roots: &RootCertStore,
    clock: fn(Anchor) -> Result<u64>,
) -> Result<()> {
    conn.set_nodelay(true)?;
    let mut socket = tls.accept(conn).await?;
    socket.write_all(b"R7TLSN01").await?;
    socket.flush().await?;
    let len = usize::from(socket.read_u16().await?);
    ensure!((1..=8192).contains(&len));
    let mut buf = vec![0; len];
    socket.read_exact(&mut buf).await?;
    // Freeze the chain challenge BEFORE constructing a new interactive session.
    // Canonical hash, timestamp, registration and expiry are enforced by Solidity.
    let (Request { anchor, action }, id) = Request::parse(&buf)?;
    let (socket, first) = read(socket, Query::Offer(id), roots).await?;
    let (mut socket, receipt) = match action {
        Action::Pending(intent) => {
            let (socket, second) = read(socket, Query::Offer(id), roots).await?;
            (
                socket,
                pending_receipt(machine, anchor, clock(anchor)?, &intent, &first, &second)?,
            )
        }
        Action::Settle(opening) => {
            let view = View::read(&first, id)?;
            let (socket, status) = match view.trade {
                Some(trade) => {
                    let (socket, record) = read(socket, Query::Trade(trade), roots).await?;
                    (socket, Some(record))
                }
                None => (socket, None),
            };
            (
                socket,
                opening.settle(machine, anchor, clock(anchor)?, &view, status.as_ref())?,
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

fn ephemeral_tls() -> Result<(TlsAcceptor, Word)> {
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
    Ok((tls, certificate))
}

#[tokio::main]
async fn main() -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let registry = argument("ETHEREUM_REGISTRY")?;
    let challenge = argument("REGISTRATION_BLOCK_HASH")?;
    let machine = Arc::new(Machine::boot(registry)?);
    let (tls, certificate) = ephemeral_tls()?;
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
                    let roots = RootCertStore::mozilla();
                    let run = session(conn, &tls, &machine, &roots, |_| now());
                    let _ = timeout(Duration::from_secs(300), run).await;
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
mod fork_tests;
#[cfg(test)]
mod observation_tests;
#[cfg(test)]
mod test_prover;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod transcript_tests;
