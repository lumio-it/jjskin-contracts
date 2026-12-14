//! Local TLSNotary peer for the Anvil harness. All inputs are synthetic.
//! The only certificate root is created in memory for this run.
use anyhow::{Context, Result, ensure};
use futures_util::io::{AsyncReadExt, AsyncWriteExt};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tlsn::{
    Session,
    config::{
        prove::ProveConfig, prover::ProverConfig, tls::TlsClientConfig,
        tls_commit::mpc::MpcTlsConfig, verifier::VerifierConfig,
    },
    connection::ServerName,
    transcript::PartialTranscript,
    verifier::VerifierCommitStart,
    webpki::{CertificateDer, RootCertStore},
};
use tokio::{
    io::{self, AsyncBufReadExt, BufReader, DuplexStream},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsAcceptor;
use tokio_util::compat::TokioAsyncReadCompatExt;

const HOST: &str = "steam-fixture.test";
const MAX_SENT: usize = 512;
const MAX_RECV: usize = 4096;
const TOKEN: &str = "fake-lab-credential";

#[derive(Deserialize, Clone, Copy)]
enum Query {
    GetTradeOffer,
    GetTradeStatus,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    query: Query,
    id: String,
    viewer: String,
    body: Value,
}

impl Fixture {
    fn prefix(&self) -> Result<String> {
        ensure!(self.id.parse::<u64>()? > 0 && self.viewer.parse::<u64>()? > 0);
        let (name, field) = match self.query {
            Query::GetTradeOffer => ("GetTradeOffer", "tradeofferid"),
            Query::GetTradeStatus => ("GetTradeStatus", "tradeid"),
        };
        Ok(format!(
            "GET /IEconService/{name}/v1/?{field}={}&access_token=",
            self.id
        ))
    }
}

fn suffix() -> String {
    format!(" HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n")
}

fn certificates() -> Result<(RootCertStore, TlsAcceptor)> {
    let ca_key = KeyPair::generate()?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = params.self_signed(&ca_key)?;
    let key = KeyPair::generate()?;
    let cert = CertificateParams::new(vec![HOST.to_owned()])?.signed_by(&key, &ca, &ca_key)?;
    let server = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )?;
    let roots = RootCertStore {
        roots: vec![CertificateDer(ca.der().to_vec())],
    };
    Ok((roots, TlsAcceptor::from(Arc::new(server))))
}

// The mock authenticates only a test viewer. Real Steam does not supply this header.
fn headers(viewer: &str, length: usize) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Test-Viewer: {viewer}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n"
    )
}

async fn mock(
    socket: DuplexStream,
    acceptor: TlsAcceptor,
    request: String,
    reply: String,
) -> Result<()> {
    let mut tls = acceptor.accept(socket).await?;
    let mut input = vec![0; request.len()];
    io::AsyncReadExt::read_exact(&mut tls, &mut input).await?;
    ensure!(input == request.as_bytes(), "unexpected mock request");
    io::AsyncWriteExt::write_all(&mut tls, reply.as_bytes()).await?;
    io::AsyncWriteExt::shutdown(&mut tls).await?;
    Ok(())
}

async fn prove(
    socket: TcpStream,
    server: DuplexStream,
    roots: RootCertStore,
    request: String,
    start: usize,
) -> Result<()> {
    let mut session = Session::new(socket.compat());
    let prover = session.new_prover(ProverConfig::builder().build()?)?;
    let (driver, handle) = session.split();
    let driver = tokio::spawn(driver);
    let prover = prover
        .commit(
            MpcTlsConfig::builder()
                .max_sent_data(MAX_SENT)
                .max_sent_records(4)
                .max_recv_data(MAX_RECV)
                .max_recv_records_online(6)
                .build()?,
        )
        .await?;
    let config = TlsClientConfig::builder()
        .server_name(ServerName::Dns(HOST.try_into()?))
        .root_store(roots)
        .build()?;
    let (mut connection, future) = prover.connect(config, server.compat())?;
    let task = tokio::spawn(future.into_future());
    connection.write_all(request.as_bytes()).await?;
    connection.close().await?;
    connection.read_to_end(&mut Vec::new()).await?;
    let mut prover = task.await??;
    let transcript = prover.transcript();
    let mut disclosure = ProveConfig::builder(transcript);
    disclosure.server_identity();
    disclosure.reveal_sent(&(0..start))?;
    disclosure.reveal_sent(&(start + TOKEN.len()..transcript.sent().len()))?;
    disclosure.reveal_recv(&(0..transcript.received().len()))?;
    prover.prove(&disclosure.build()?).await?;
    prover.close().await?;
    handle.close();
    driver.await??;
    Ok(())
}

fn decode(response: &[u8], viewer: &str) -> Result<Value> {
    let (head, body) = std::str::from_utf8(response)?
        .split_once("\r\n\r\n")
        .context("HTTP framing")?;
    ensure!(
        format!("{head}\r\n\r\n") == headers(viewer, body.len()),
        "wrong response envelope"
    );
    Ok(serde_json::from_str(body)?)
}

fn disclosed(data: &PartialTranscript, prefix: &str, viewer: &str) -> Result<Value> {
    let gap = prefix.len()..prefix.len() + TOKEN.len();
    ensure!(
        data.sent_unauthed().iter().eq(std::iter::once(gap.clone())),
        "wrong request redaction"
    );
    ensure!(data.received_unauthed().is_empty(), "incomplete response");
    let request = data.sent_unsafe();
    ensure!(
        request.starts_with(prefix.as_bytes())
            && request.get(gap.end..) == Some(suffix().as_bytes()),
        "wrong endpoint"
    );
    let body = decode(data.received_unsafe(), viewer)?;
    Ok(
        json!({"body":body, "hiddenBytes":gap.len(), "responseBytes":data.len_received(), "host":HOST}),
    )
}

// Only this side returns data to the caller. Never reuse the prover's plaintext.
async fn verify(
    socket: TcpStream,
    roots: RootCertStore,
    prefix: &str,
    viewer: &str,
) -> Result<Value> {
    let session = Session::new(socket.compat());
    let (driver, mut handle) = session.split();
    let driver = tokio::spawn(driver);
    let config = VerifierConfig::builder().root_store(roots).build()?;
    let VerifierCommitStart::Mpc(commit) = handle.new_verifier(config)?.commit().await? else {
        anyhow::bail!("expected MPC-TLS")
    };
    ensure!(
        commit.config().max_sent_data() <= MAX_SENT && commit.config().max_recv_data() <= MAX_RECV
    );
    let verifier = commit.accept().await?.run().await?.verify().await?;
    ensure!(verifier.request().server_identity() && verifier.request().reveal().is_some());
    let (out, verifier) = verifier.accept().await?;
    verifier.close().await?;
    handle.close();
    driver.await??;
    ensure!(out.server_name.context("no peer identity")?.to_string() == HOST);
    disclosed(&out.transcript.context("no transcript")?, prefix, viewer)
}

async fn run(fixture: Fixture) -> Result<Value> {
    let prefix = fixture.prefix()?;
    let request = format!("{prefix}{TOKEN}{}", suffix());
    let body = fixture.body.to_string();
    let reply = headers(&fixture.viewer, body.len()) + &body;
    ensure!(request.len() <= MAX_SENT && reply.len() <= MAX_RECV);
    let (roots, acceptor) = certificates()?;
    let (client, server) = io::duplex(16384);
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let prover = TcpStream::connect(listener.local_addr()?).await?;
    let (notary, peer) = listener.accept().await?;
    ensure!(peer == prover.local_addr()?);
    drop(listener);
    prover.set_nodelay(true)?;
    notary.set_nodelay(true)?;
    let ((), (), result) = tokio::try_join!(
        mock(server, acceptor, request.clone(), reply),
        prove(prover, client, roots.clone(), request, prefix.len()),
        verify(notary, roots, &prefix, &fixture.viewer)
    )?;
    Ok(result)
}

// These loopback peers are driven cooperatively on one runtime thread.
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let mut lines = BufReader::new(io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        let fixture: Fixture = serde_json::from_str(&line)?;
        // A stalled peer must not hold the harness open. EX_TEMPFAIL is
        // reserved for the timer, never for failed authentication.
        let Ok(result) = tokio::time::timeout(Duration::from_secs(6), run(fixture)).await else {
            eprintln!("local MPC-TLS session timed out");
            std::process::exit(75);
        };
        let result = result?;
        println!("{result}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn authenticated_response_round_trip() -> Result<()> {
        rustls::crypto::ring::default_provider()
            .install_default()
            .ok();
        let fixture = Fixture {
            query: Query::GetTradeOffer,
            id: "1001".into(),
            viewer: "76561198000100001".into(),
            body: json!({"response":{"offer":{"tradeofferid":"1001","trade_offer_state":2}}}),
        };
        let expected = fixture.body.clone();
        let output = tokio::time::timeout(Duration::from_secs(45), run(fixture)).await??;
        assert_eq!(output["body"], expected);
        assert_eq!(output["hiddenBytes"], TOKEN.len());
        assert!(!output.to_string().contains(TOKEN));
        Ok(())
    }

    #[test]
    fn only_the_test_token_may_be_hidden() {
        use tlsn::{rangeset::set::RangeSet, transcript::Transcript};
        let prefix = "GET /?access_token=";
        let request = format!("{prefix}{TOKEN}{}", suffix());
        let response = headers("123", 2) + "{}";
        let transcript = Transcript::new(request.as_bytes(), response.as_bytes());
        let end = prefix.len() + TOKEN.len();
        let make = |start: usize, length: usize| {
            transcript.to_partial(
                RangeSet::from([0..start, end..request.len()]),
                RangeSet::from(0..length),
            )
        };
        let valid = make(prefix.len(), response.len());
        assert!(disclosed(&valid, prefix, "123").is_ok());
        assert!(disclosed(&valid, "POST /?access_token=", "123").is_err());
        for (start, length) in [
            (prefix.len() - 1, response.len()),
            (end, response.len()),
            (prefix.len(), response.len() - 1),
        ] {
            assert!(disclosed(&make(start, length), prefix, "123").is_err());
        }
    }

    #[test]
    fn binds_body_status_length_and_viewer() {
        let r = headers("123", 2) + "{}";
        assert_eq!(decode(r.as_bytes(), "123").unwrap(), json!({}));
        assert!(decode(r.as_bytes(), "234").is_err());
        assert!(decode(r.replace("200 OK", "403 Forbidden").as_bytes(), "123").is_err());
        assert!(decode((r + "{}").as_bytes(), "123").is_err());
    }
}
