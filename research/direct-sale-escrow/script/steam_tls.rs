//! Shared transport. Each caller must check the disclosed request and response.
use anyhow::{Context, Result, ensure};
use futures_util::io::{AsyncReadExt, AsyncWriteExt};
use serde_json::Value;
use tlsn::{
    Session,
    config::{
        prove::ProveConfig, prover::ProverConfig, tls::TlsClientConfig,
        tls_commit::mpc::MpcTlsConfig, verifier::VerifierConfig,
    },
    connection::ServerName,
    transcript::PartialTranscript,
    verifier::VerifierCommitStart,
    webpki::RootCertStore,
};
use tokio::{io, net::TcpStream};
use tokio_util::compat::TokioAsyncReadCompatExt;

pub(super) trait Channel: io::AsyncRead + io::AsyncWrite + Unpin + Send + 'static {}
impl<S: io::AsyncRead + io::AsyncWrite + Unpin + Send + 'static> Channel for S {}

pub(super) const HOST: &str = "api.steampowered.com";
pub(super) const MAX_SENT: usize = 2048;
const MAX_RECV: usize = 8192;
pub(super) const SUFFIX: &str = " HTTP/1.1\r\nHost: api.steampowered.com\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n";

async fn connect_steam() -> Result<TcpStream> {
    // Optional HTTP CONNECT tunnel via an operator's local proxy. TLS and
    // server authentication still terminate in the MPC-TLS session.
    let Ok(raw_port) = std::env::var("STEAM_LOOPBACK_PROXY_PORT") else {
        return Ok(TcpStream::connect((HOST, 443)).await?);
    };
    let port = raw_port.parse::<u16>()?;
    ensure!(port > 0);
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    stream.set_nodelay(true)?;
    io::AsyncWriteExt::write_all(
        &mut stream,
        b"CONNECT api.steampowered.com:443 HTTP/1.1\r\nHost: api.steampowered.com:443\r\n\r\n",
    )
    .await?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        ensure!(head.len() < 4096);
        head.push(io::AsyncReadExt::read_u8(&mut stream).await?);
    }
    ensure!(head.starts_with(b"HTTP/1.1 200 "));
    Ok(stream)
}

pub(super) async fn prove<S: Channel>(
    socket: S,
    roots: RootCertStore,
    request: String,
    start: usize,
) -> Result<S> {
    prove_on(socket, roots, request, start, connect_steam()).await
}

pub(super) async fn prove_on<S: Channel, T: Channel>(
    socket: S,
    roots: RootCertStore,
    request: String,
    start: usize,
    connect: impl Future<Output = Result<T>>,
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

    let server = connect.await?;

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
    if start == request.len() {
        disclosure.reveal_sent(&(0..request.len()))?;
    } else {
        ensure!(request.ends_with(SUFFIX) && start < request.len() - SUFFIX.len());
        disclosure.reveal_sent(&(0..start))?;
        disclosure.reveal_sent(&(request.len() - SUFFIX.len()..transcript.sent().len()))?;
    }
    disclosure.reveal_recv(&(0..transcript.received().len()))?;

    prover.prove(&disclosure.build()?).await?;
    prover.close().await?;
    handle.close();
    Ok(driver.await??.into_inner())
}

pub(super) fn decode(response: &[u8]) -> Result<Value> {
    let (head, body) = std::str::from_utf8(response)?
        .split_once("\r\n\r\n")
        .context("framing")?;
    ensure!(head.starts_with("HTTP/1.1 200 "));
    let mut length = None;
    let mut json = false;
    for line in head.lines().skip(1) {
        let (k, v) = line.split_once(':').context("bad line")?;
        match k.to_ascii_lowercase().as_str() {
            "content-length" => {
                ensure!(length.is_none());
                length = Some(v.trim().parse::<usize>()?);
            }
            "content-type" => {
                ensure!(
                    !json
                        && v.split(';').next().is_some_and(|mime| mime
                            .trim()
                            .eq_ignore_ascii_case("application/json"))
                );
                json = true;
            }
            "content-encoding" | "transfer-encoding" => anyhow::bail!("encoding"),
            _ => {}
        }
    }
    ensure!(json && length == Some(body.len()), "response format");
    Ok(serde_json::from_str(body)?)
}

pub(super) async fn authenticate<S: Channel>(
    socket: S,
    roots: RootCertStore,
) -> Result<(S, PartialTranscript)> {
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
    let socket = driver.await??.into_inner();
    ensure!(out.server_name.context("no peer identity")?.to_string() == HOST);

    Ok((socket, out.transcript.context("no transcript")?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_requires_one_complete_unencoded_json_reply() {
        let headers =
            "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 2";
        let valid = format!("{headers}\r\n\r\n{{}}");
        assert_eq!(decode(valid.as_bytes()).unwrap(), serde_json::json!({}));
        for bad in [
            valid.replace("200", "403"),
            valid.replace("Length: 2", "Length: 1"),
            valid.replace("application/json", "application/jsonp"),
            format!("{headers}\r\nContent-Length: 2\r\n\r\n{{}}"),
            format!("{headers}\r\nTransfer-Encoding: chunked\r\n\r\n{{}}"),
            format!("{headers}\r\nContent-Encoding: gzip\r\n\r\n{{}}"),
            format!("{valid}{valid}"),
        ] {
            assert!(decode(bad.as_bytes()).is_err());
        }
    }
}
