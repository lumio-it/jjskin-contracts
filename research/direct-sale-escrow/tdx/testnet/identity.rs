// Only the attested app requests these keys. Never accept a key through the
// observation protocol, disk, Compose environment or a random fallback on Linux.
use super::pending::Word;
use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use k256::ecdsa::SigningKey;
use ring::hmac;
use serde::Deserialize;
use tokio::net::UnixStream;
use zeroize::Zeroizing;

const SIGNER: &str = "jjskin/steam/23295/signing/v1";
const ALIASES: &str = "jjskin/steam/23295/offer-aliases/v1";

pub struct Identity {
    pub signer: SigningKey,
    aliases: hmac::Key,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyResponse {
    key: String,
}

async fn derive(socket: &str, id: &str, kind: &str) -> Result<Zeroizing<Word>> {
    let conn = UnixStream::connect(socket).await?;
    let (mut sender, driver) = http1::handshake(TokioIo::new(conn)).await?;
    tokio::spawn(async move {
        let _ = driver.await;
    });
    let request = Request::post("/rofl/v1/keys/generate")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .header("connection", "close")
        .body(Full::new(Bytes::from(serde_json::to_vec(
            &serde_json::json!({"key_id":id,"kind":kind}),
        )?)))?;
    let response = sender.send_request(request).await?;
    ensure!(response.status() == 200, "appd key service unavailable");
    let data = Limited::new(response.into_body(), 1024)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("appd response"))?
        .to_bytes();
    let result: KeyResponse = serde_json::from_slice(&data)
        .ok()
        .context("appd key format")?;
    let text = Zeroizing::new(result.key);
    let mut bytes = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(text.as_bytes(), bytes.as_mut())
        .ok()
        .context("appd key encoding")?;
    ensure!(*bytes != [0; 32], "empty appd key");
    Ok(bytes)
}

impl Identity {
    pub async fn load(socket: &str) -> Result<Self> {
        let signer = derive(socket, SIGNER, "secp256k1").await?;
        let aliases = derive(socket, ALIASES, "raw-256").await?;
        ensure!(*signer != *aliases, "key separation");
        Ok(Self {
            signer: SigningKey::from_slice(signer.as_ref())?,
            aliases: hmac::Key::new(hmac::HMAC_SHA256, aliases.as_ref()),
        })
    }

    // Give the two traders only their offer-specific salt. Re-signing a quote,
    // changing a nonce or rebooting cannot give this offer a second identifier.
    pub fn salt(&self, offer: u64) -> Word {
        hmac::sign(&self.aliases, &offer.to_be_bytes())
            .as_ref()
            .try_into()
            .expect("SHA-256")
    }
}

#[cfg(test)]
impl Identity {
    pub fn fixture(signer: u8, aliases: u8) -> Self {
        Self {
            signer: SigningKey::from_slice(&[signer; 32]).unwrap(),
            aliases: hmac::Key::new(hmac::HMAC_SHA256, &[aliases; 32]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    // Exercise the actual socket protocol without contacting a live key manager.
    async fn load_with(name: &str, responses: &[(u16, &str)]) -> Result<Identity> {
        let path = std::env::temp_dir().join(format!("jjskin-{}-{name}.sock", std::process::id()));
        let listener = UnixListener::bind(&path)?;
        let server = async {
            for ((status, body), (id, kind)) in responses
                .iter()
                .zip([(SIGNER, "secp256k1"), (ALIASES, "raw-256")])
            {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    assert!(stream.read_line(&mut head).await.unwrap() > 0);
                }
                assert!(head.starts_with("POST /rofl/v1/keys/generate HTTP/1.1\r\n"));
                let size = head
                    .lines()
                    .find_map(|s| s.strip_prefix("content-length: "))
                    .unwrap()
                    .parse::<usize>()
                    .unwrap();
                let mut input = vec![0; size];
                stream.read_exact(&mut input).await.unwrap();
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&input).unwrap(),
                    serde_json::json!({"key_id":id, "kind":kind})
                );
                let reply = format!(
                    "HTTP/1.1 {status} Response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        };
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(server, Identity::load(path.to_str().unwrap())).1
        })
        .await;
        std::fs::remove_file(path)?;
        result.expect("appd socket exchange timed out")
    }

    fn key(byte: u8) -> String {
        serde_json::json!({"key":hex::encode([byte;32])}).to_string()
    }

    #[tokio::test]
    async fn appd_reopens_the_same_two_key_domains() {
        let keys = [(200, &*key(0x66)), (200, &*key(0x55))];
        let first = load_with("first", &keys).await.unwrap();
        let next = load_with("next", &keys).await.unwrap();
        assert_eq!(first.signer.verifying_key(), next.signer.verifying_key());
        assert_eq!(first.salt(12), next.salt(12));
        assert_ne!(first.salt(12), next.salt(13));
    }

    #[tokio::test]
    async fn no_signer_fallback_on_bad_appd_response() {
        for body in ["{}", "not json", r#"{"key":"xyz"}"#, &key(0)] {
            assert!(load_with("bad", &[(200, body)]).await.is_err());
        }
        let valid = key(0x66);
        assert!(load_with("down", &[(503, &valid)]).await.is_err());
        assert!(
            load_with("alias", &[(200, &valid), (200, &valid)])
                .await
                .is_err()
        );
        assert!(
            load_with("missing", &[(200, &valid), (404, "")])
                .await
                .is_err()
        );
    }
}
