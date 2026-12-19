//! Test-only sibling processes for the Chromium + Anvil run. No TDX key,
//! public listener, Steam credentials, upstream RPC or arbitrary signing API.
use super::{Machine, argument, ephemeral_tls, session, transcript_tests::TestOrigin};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{io::Write, sync::Arc, time::Duration};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    time::timeout,
};

// The fixture driver supplies synthetic origin data over loopback. The verifier
// sees only the MPC-TLS exchange with that origin, through the JS relay.
async fn prove(mut socket: TcpStream, origin: &TestOrigin) -> Result<()> {
    socket.set_nodelay(true)?;
    let n = usize::from(socket.read_u16().await?);
    ensure!((1..=8192).contains(&n));
    let mut data = vec![0; n];
    socket.read_exact(&mut data).await?;
    let body: Value = serde_json::from_slice(&data)?;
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
    println!(
        "\n{}",
        json!({
            "port": observer.local_addr()?.port(),
            "proverPort": prover.local_addr()?.port(),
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
