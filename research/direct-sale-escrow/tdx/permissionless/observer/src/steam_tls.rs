//! Authenticate the Steam transcript. pending::read checks disclosure and request identity.
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use tlsn::{
    Session, config::verifier::VerifierConfig, transcript::PartialTranscript,
    verifier::VerifierCommitStart, webpki::RootCertStore,
};
use tokio::io;
use tokio_util::compat::TokioAsyncReadCompatExt;

pub(super) trait Channel: io::AsyncRead + io::AsyncWrite + Unpin + Send + 'static {}
impl<S: io::AsyncRead + io::AsyncWrite + Unpin + Send + 'static> Channel for S {}

pub(super) const HOST: &str = "api.steampowered.com";
pub(super) const MAX_SENT: usize = 2048;
pub(super) const MAX_RECV: usize = 8192;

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
