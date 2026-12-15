//! Testnet-only verifier. The ephemeral TLS certificate and signing address
//! are advertised together in a runtime-signed Oasis registration.
mod identity;
mod pending;
mod recovery;
mod settlement;
use identity::Identity;
use pending::Query;
use serde::Deserialize;
use serde_json::Value;
use settlement::View;
#[path = "../../script/steam_tls.rs"]
#[allow(dead_code)]
mod steam_tls;
use anyhow::{Result, ensure};
use k256::ecdsa::{Signature, SigningKey, VerifyingKey, signature::hazmat::PrehashVerifier};
use rcgen::{CertificateParams, KeyPair};
use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tiny_keccak::{Hasher, Keccak};
use tlsn::webpki::RootCertStore;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UnixStream},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
fn wallet(key: &SigningKey) -> String {
    let mut out = [0; 32];
    let mut h = Keccak::v256();
    h.update(&key.verifying_key().to_encoded_point(false).as_bytes()[1..]);
    h.finalize(&mut out);
    format!("0x{}", hex::encode(&out[12..]))
}
async fn publish(metadata: String) -> Result<()> {
    let mut sock = UnixStream::connect("/run/rofl-appd.sock").await?;
    let msg = format!(
        "PUT /rofl/v1/metadata HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
        metadata.len(),
        metadata
    );
    sock.write_all(msg.as_bytes()).await?;
    let mut reply = [0; 10];
    sock.read_exact(&mut reply).await?;
    ensure!(&reply == b"HTTP/1.1 2");
    Ok(())
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Request {
    Recover(recovery::Recovery),
    Observe(Observation),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Observation {
    Pending(pending::Intent),
    Read(Read),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Read {
    offer: String,
    action: Action,
    funding: Option<recovery::Funding>,
}
#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Action {
    Inspect,
    Settle,
}

fn signature(key: &SigningKey, digest: &[u8; 32]) -> Result<Value> {
    let (sig, v) = key.sign_prehash_recoverable(digest)?;
    ensure!(v.to_byte() < 2);
    Ok(json!(format!(
        "0x{}{:02x}",
        hex::encode(sig.to_bytes()),
        27 + v.to_byte()
    )))
}

type Channel = tokio_rustls::server::TlsStream<TcpStream>;
async fn transcript(socket: Channel, nonce: &[u8; 32], query: Query) -> Result<(Channel, Value)> {
    let (mut socket, data) = steam_tls::authenticate(socket, RootCertStore::mozilla()).await?;
    let answer = pending::read(&data, query)?;
    socket.write_all(nonce).await?;
    socket.flush().await?;
    Ok((socket, answer))
}

async fn session(
    conn: TcpStream,
    tls: &TlsAcceptor,
    identity: &Identity,
    client: &VerifyingKey,
    certificate: pending::Word,
) -> Result<()> {
    conn.set_nodelay(true)?;
    let mut socket = tls.accept(conn).await?;
    let nonce = rand::random::<[u8; 32]>();
    socket.write_all(&nonce).await?;
    socket.flush().await?;
    let mut sig = [0; 64];
    socket.read_exact(&mut sig).await?;
    client.verify_prehash(&nonce, &Signature::from_slice(&sig)?)?;
    let len = usize::from(socket.read_u16().await?);
    ensure!((1..=4096).contains(&len));
    let mut buf = vec![0; len];
    socket.read_exact(&mut buf).await?;
    let request: Request = serde_json::from_slice(&buf)?;
    let (mut socket, result) = match request {
        Request::Recover(recovery) => (socket, recovery.receipt(identity, certificate)?),
        Request::Observe(observation) => observe(socket, &nonce, identity, observation).await?,
    };
    let result = serde_json::to_vec(&result)?;
    socket.write_u32(result.len().try_into()?).await?;
    socket.write_all(&result).await?;
    socket.flush().await?;
    socket.shutdown().await?;
    Ok(())
}

async fn observe(
    socket: Channel,
    nonce: &[u8; 32],
    identity: &Identity,
    mut request: Observation,
) -> Result<(Channel, Value)> {
    let key = &identity.signer;
    let offer = match &request {
        Observation::Pending(intent) => &intent.offer,
        Observation::Read(read) => &read.offer,
    };
    let id = offer.parse::<u64>()?;
    ensure!(id > 0 && id.to_string() == *offer);
    // A settlement is stateless. Rebuild the order from authenticated public
    // funding data before spending any time on the new Steam observation.
    let binding = match &mut request {
        Observation::Read(read) => match (read.action, read.funding.take()) {
            (Action::Settle, Some(funding)) => Some(funding.restore(identity, id)?),
            (Action::Inspect, None) => None,
            _ => anyhow::bail!("invalid read"),
        },
        Observation::Pending(_) => None,
    };
    let started = now()?;
    println!("client authenticated");
    let (socket, first) = transcript(socket, nonce, Query::Offer(id)).await?;
    println!("first transcript accepted");
    match request {
        Observation::Pending(intent) => {
            let (socket, second) = transcript(socket, nonce, Query::Offer(id)).await?;
            let observed = now()?;
            let sale = pending::pair(&first, &second, &intent.offer, observed)?;
            let (bound, statement) = intent.bind(sale, identity.salt(id), started, observed)?;
            let result = json!({"orderId":format!("0x{}",hex::encode(bound.order)),
                "salt":hex::encode(bound.salt),"started":started,"observed":observed,"proof":signature(key,&statement)?});
            println!("pending pair signed");
            Ok((socket, result))
        }
        Observation::Read(read) => {
            let view = View::read(&first, id)?;
            let (socket, status) = match view.trade {
                Some(trade) => {
                    let (socket, status) = transcript(socket, nonce, Query::Trade(trade)).await?;
                    (socket, Some(status))
                }
                None => (socket, None),
            };
            let observed = now()?;
            ensure!(observed >= started && observed - started <= 300);
            let response = match read.action {
                // History checks can never produce a payment signature.
                Action::Inspect => {
                    let observation = view.result(status.as_ref(), started)?;
                    view.summary(&observation)
                }
                Action::Settle => {
                    let Some(bound) = binding.as_ref() else {
                        anyhow::bail!("not bound")
                    };
                    let (mut result, digest) =
                        bound.settlement(&view, status.as_ref(), started, observed)?;
                    result["salt"] = json!(hex::encode(bound.salt));
                    result["orderId"] = json!(format!("0x{}", hex::encode(bound.order)));
                    if let Some(hash) = digest {
                        result["proof"] = signature(key, &hash)?;
                    }
                    result
                }
            };
            Ok((socket, response))
        }
    }
}
#[tokio::main]
async fn main() -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let local = cfg!(target_os = "macos");
    let client = VerifyingKey::from_sec1_bytes(&hex::decode(std::env::var("CLIENT_PUB")?)?)?;
    let marker = std::env::var("BUILD_MARKER")?;
    ensure!(hex::decode(&marker)?.len() == 16);
    let socket = if local {
        std::env::var("LOCAL_TEST_APPD_SOCKET")?
    } else {
        "/run/rofl-appd.sock".to_owned()
    };
    let identity = timeout(Duration::from_secs(60), Identity::load(&socket)).await??;
    let kp = KeyPair::generate()?;
    let cert = CertificateParams::new(vec!["offer.invalid".to_string()])?.self_signed(&kp)?;
    let tls = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(kp.serialize_der()).into(),
        )?;
    let certificate: pending::Word = Sha256::digest(cert.der().as_ref()).into();
    let digest = hex::encode(certificate);
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind(if local { "127.0.0.1:0" } else { "0.0.0.0:8443" }).await?;
    let meta = json!({"probe":marker,"verifier":wallet(&identity.signer),"cert":digest});
    if local {
        println!("{} {}", listener.local_addr()?.port(), meta);
    } else {
        timeout(Duration::from_secs(30), publish(meta.to_string())).await??;
        println!("verifier ready");
    }
    loop {
        let (conn, _) = listener.accept().await?;
        let done = timeout(
            Duration::from_secs(330),
            session(conn, &acceptor, &identity, &client, certificate),
        )
        .await;
        if !matches!(done, Ok(Ok(()))) {
            println!("session closed without receipt");
        }
    }
}

#[cfg(test)]
#[path = "observation-tests.rs"]
mod observation_tests;

#[cfg(test)]
#[path = "settlement-tests.rs"]
mod settlement_tests;

#[cfg(test)]
#[path = "transcript-tests.rs"]
mod transcript_tests;
