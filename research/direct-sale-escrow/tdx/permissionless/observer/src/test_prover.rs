//! Client side of the in-memory Steam origin. Never linked into the Observer.
use super::steam_tls::{Channel, HOST, MAX_RECV, MAX_SENT};
use anyhow::{Result, ensure};
use futures_util::io::{AsyncReadExt, AsyncWriteExt};
use tlsn::{
    Session,
    config::{
        prove::ProveConfig, prover::ProverConfig, tls::TlsClientConfig,
        tls_commit::mpc::MpcTlsConfig,
    },
    connection::ServerName,
    webpki::RootCertStore,
};
use tokio_util::compat::TokioAsyncReadCompatExt;

pub(super) const SUFFIX: &str = " HTTP/1.1\r\nHost: api.steampowered.com\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n";

pub(super) async fn prove_on<S: Channel, T: Channel>(
    socket: S,
    roots: RootCertStore,
    request: String,
    start: usize,
    server: T,
) -> Result<S> {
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

    connection.read_to_end(&mut Vec::new()).await?;

    connection.close().await?;
    let mut prover = task.await??;
    let transcript = prover.transcript();
    let mut disclosure = ProveConfig::builder(transcript);
    disclosure.server_identity();
    ensure!(request.ends_with(SUFFIX) && start < request.len() - SUFFIX.len());
    disclosure.reveal_sent(&(0..start))?;
    disclosure.reveal_sent(&(request.len() - SUFFIX.len()..transcript.sent().len()))?;
    disclosure.reveal_recv(&(0..transcript.received().len()))?;

    prover.prove(&disclosure.build()?).await?;
    prover.close().await?;
    handle.close();
    Ok(driver.await??.into_inner())
}
