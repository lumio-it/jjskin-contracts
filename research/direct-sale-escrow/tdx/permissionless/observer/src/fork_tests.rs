//! Test-only sibling processes for the Chromium + Anvil run. No TDX key,
//! public listener, Steam credentials, upstream RPC or arbitrary signing API.
use super::{Machine, argument, ephemeral_tls, session, transcript_tests::TestOrigin};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{io::Write, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

// The fixture driver supplies synthetic origin data over loopback. The verifier
// sees only the MPC-TLS exchange with that origin, through the JS relay.
async fn fixture(socket: &mut TcpStream) -> Result<Value> {
    socket.set_nodelay(true)?;
    let n = usize::from(socket.read_u16().await?);
    ensure!((1..=8192).contains(&n));
    let mut data = vec![0; n];
    socket.read_exact(&mut data).await?;
    Ok(serde_json::from_slice(&data)?)
}

// Only the browser test opens this HTTPS origin. The length-prefixed fixture
// precedes the client hello. Neither the TD nor the prover receives this prefix.
async fn https(mut socket: TcpStream, origin: &TestOrigin) -> Result<()> {
    let body = fixture(&mut socket).await?.to_string();
    let mut stream = origin.tls.accept(socket).await?;
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        ensure!(request.len() < super::steam_tls::MAX_SENT);
        request.push(stream.read_u8().await?);
    }
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}

async fn prove(mut socket: TcpStream, origin: &TestOrigin) -> Result<()> {
    let body = fixture(&mut socket).await?;
    let response = &body["response"];
    let (endpoint, parameter, id) = if let Some(offer) = response.get("offer") {
        ("GetTradeOffer", "tradeofferid", &offer["tradeofferid"])
    } else {
        (
            "GetTradeStatus",
            "tradeid",
            &response["trades"][0]["tradeid"],
        )
    };
    let id = super::pending::id(id)?;
    let prefix = format!(
        "GET /IEconService/{endpoint}/v1/?format=json&get_descriptions=0&{parameter}={id}&access_token="
    );
    origin.prove(socket, body, &prefix).await
}

#[tokio::test]
#[ignore = "run by npm run verify:fork with a disposable registry"]
async fn serve() -> Result<()> {
    let origin = Arc::new(TestOrigin::new()?);
    let machine = Arc::new(Machine::boot(argument("FORK_REGISTRY")?)?);
    let (tls, cert) = ephemeral_tls()?;
    let observer = TcpListener::bind(("127.0.0.1", 0)).await?;
    let prover = TcpListener::bind(("127.0.0.1", 0)).await?;
    let steam = TcpListener::bind(("127.0.0.1", 0)).await?;
    println!(
        "\n{}",
        json!({
            "port": observer.local_addr()?.port(),
            "proverPort": prover.local_addr()?.port(),
            "steamPort": steam.local_addr()?.port(),
            "root": hex::encode(&origin.roots.roots[0].0),
            "cert": format!("0x{}", hex::encode(cert)),
            "signer": format!("0x{}", hex::encode(machine.address())),
            "retirement": machine.retirement()?,
        })
    );
    std::io::stdout().flush()?;
    let deadline = Duration::from_secs(90);
    loop {
        tokio::select! {
            result = observer.accept() => {
                let (conn, _) = result?;
                let (machine, tls, origin) = (machine.clone(), tls.clone(), origin.clone());
                tokio::spawn(async move {
                    // The historical Anvil clock is frozen at each anchor.
                    let run = session(conn, &tls, &machine, &origin.roots, |a| Ok(a.timestamp));
                    timeout(deadline, run).await.unwrap().unwrap();
                });
            }
            result = steam.accept() => {
                let (conn, _) = result?;
                let origin = origin.clone();
                tokio::spawn(async move {
                    timeout(deadline, https(conn, &origin)).await.unwrap().unwrap();
                });
            }
            result = prover.accept() => {
                let (conn, _) = result?;
                let origin = origin.clone();
                tokio::spawn(async move {
                    timeout(deadline, prove(conn, &origin)).await.unwrap().unwrap();
                });
            }
        }
    }
}

// This optional check has no Machine, signer, fixture root or order. It
// validates one public Steam response with the Observer's normal trust store.
#[tokio::test]
#[ignore = "run by npm run verify:steam with Chromium"]
async fn steam_clock() -> Result<()> {
    use tlsn::{transcript::Direction, webpki::RootCertStore};
    let server = TcpListener::bind(("127.0.0.1", 0)).await?;
    println!("\n{}", json!({"port":server.local_addr()?.port()}));
    std::io::stdout().flush()?;
    let (socket, _) = timeout(Duration::from_secs(45), server.accept()).await??;
    socket.set_nodelay(true)?;
    let (_socket, transcript) = timeout(
        Duration::from_secs(90),
        super::steam_tls::authenticate(socket, RootCertStore::mozilla()),
    )
    .await??;
    ensure!(transcript.sent_unauthed().is_empty() && transcript.received_unauthed().is_empty());
    let sent: Vec<_> = transcript.iter(Direction::Sent).collect();
    ensure!(sent.starts_with(b"GET /ISteamWebAPIUtil/GetServerInfo/v1/?format=json HTTP/1.1\r\n"));
    let recv: Vec<_> = transcript.iter(Direction::Received).collect();
    let body = super::steam_tls::decode(&recv)?;
    let time = body["servertime"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("missing server time"))?;
    ensure!(time.abs_diff(super::now()?) <= 120);
    ensure!(super::pending::read(&transcript, super::Query::Offer(1)).is_err());
    println!("{}", json!({"time": time}));
    Ok(())
}
