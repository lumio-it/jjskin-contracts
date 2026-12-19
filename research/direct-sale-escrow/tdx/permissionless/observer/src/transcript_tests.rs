// In-memory TLS origin and a fresh test root per read. The production verifier
// always selects Mozilla roots. Only the prover/verifier transport uses loopback.
use super::{
    pending::{self, Query},
    steam_tls::{self, HOST},
    test_prover::{self, SUFFIX},
};
use anyhow::{Result, ensure};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
use serde_json::Value;
use std::{sync::Arc, time::Duration};
use tlsn::webpki::{CertificateDer, RootCertStore};
use tokio::{
    io::{self, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

const OFFER: &str = "GET /IEconService/GetTradeOffer/v1/?format=json&get_descriptions=0&tradeofferid=12&access_token=";
pub(super) async fn offer_record(body: Value) -> Value {
    authenticated(body, OFFER, Query::Offer(12)).await.unwrap()
}

pub(super) struct TestOrigin {
    pub roots: RootCertStore,
    pub(super) tls: TlsAcceptor,
}

impl TestOrigin {
    pub fn new() -> Result<Self> {
        rustls::crypto::ring::default_provider()
            .install_default()
            .ok();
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
        Ok(Self {
            roots,
            tls: TlsAcceptor::from(Arc::new(server)),
        })
    }

    pub async fn prove(&self, prover: TcpStream, body: Value, prefix: &str) -> Result<()> {
        let (client, peer) = io::duplex(16384);
        let request = format!("{prefix}synthetic-credential-for-loopback-only{SUFFIX}");
        let reply = body.to_string();
        let origin = async {
            let mut stream = self.tls.accept(peer).await?;
            let mut buffer = vec![0u8; request.len()];
            stream.read_exact(&mut buffer).await?;
            ensure!(buffer == request.as_bytes());
            stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",reply.len()).as_bytes()).await?;
            stream.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        // Keep both MPC futures off the test thread's stack.
        let prove = Box::pin(test_prover::prove_on(
            prover,
            self.roots.clone(),
            request.clone(),
            prefix.len(),
            client,
        ));
        tokio::try_join!(origin, prove)?;
        Ok(())
    }
}

pub(super) async fn authenticated(body: Value, prefix: &str, query: Query) -> Result<Value> {
    let origin = TestOrigin::new()?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let prover = TcpStream::connect(listener.local_addr()?).await?;
    let (notary, addr) = listener.accept().await?;
    ensure!(addr == prover.local_addr()?);
    prover.set_nodelay(true)?;
    notary.set_nodelay(true)?;
    let prove = origin.prove(prover, body, prefix);
    let verify = Box::pin(steam_tls::authenticate(notary, origin.roots.clone()));
    let (_, (_, transcript)) = timeout(Duration::from_secs(30), async {
        tokio::try_join!(prove, verify)
    })
    .await??;
    pending::read(&transcript, query)
}

#[tokio::test]
async fn authenticated_offer_is_not_a_status_or_another_offer() {
    for query in [Query::Trade(12), Query::Offer(13)] {
        let result = authenticated(serde_json::json!({}), OFFER, query).await;
        assert!(result.is_err());
    }
}

#[test]
fn only_one_hidden_token_and_a_fully_disclosed_reply_are_accepted() {
    use tlsn::transcript::Transcript;

    let request = format!("{OFFER}{}{SUFFIX}", "x".repeat(40));
    let response =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
    let transcript = Transcript::new(request.as_bytes(), response.as_slice());
    let prefix = 0..OFFER.len();
    let suffix = request.len() - SUFFIX.len()..request.len();
    let sent = [prefix.clone(), suffix.clone()];
    let received = 0..response.len();
    let read = |sent, recv| pending::read(&transcript.to_partial(sent, recv), Query::Offer(12));

    assert_eq!(
        read(sent.clone().into(), received.clone().into()).unwrap(),
        serde_json::json!({})
    );
    assert!(read(sent.into(), (1..response.len()).into()).is_err());
    assert!(read((0..request.len()).into(), received.clone().into()).is_err());
    assert!(
        read(
            [1..prefix.end, suffix.clone()].into(),
            received.clone().into()
        )
        .is_err()
    );
    assert!(
        read(
            [prefix, suffix.start + 1..suffix.end].into(),
            received.into()
        )
        .is_err()
    );
}
