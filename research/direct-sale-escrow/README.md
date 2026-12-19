# A Decentralised Solution for CS2 Peer-to-Peer Trading

**R7 · public review only.** This directory contains an Ethereum escrow,
a Chrome extension and a Rust Steam Observer. There is no R7 mainnet
deployment or supported deposit address. Keep real wallets and Steam
accounts out of these tests.

## Who goes first?

Bob wants to buy a skin from Alice. He sends an offer in Steam requesting
the exact items. Alice leaves it pending and signs the price, wallets,
order and verifier version. Bob funds escrow. Alice checks that the right
contract holds the full amount for her wallet before accepting in Steam.

~~~mermaid
sequenceDiagram
    participant B as Bob · buyer
    participant E as Ethereum escrow
    participant S as Steam
    participant O as Observer
    participant A as Alice · seller
    B->>S: Request one bundle
    A-->>B: Signed quote
    B->>O: Prove buyer and seller views via TLSNotary
    O-->>B: Signed pending observation
    B->>E: Deposit USDC for the signed order
    A->>E: Check amount, order and recipient
    alt Offer accepted
        A->>S: Deliver the bundle
        S-->>B: Items under trade protection
        Note over E,S: No unilateral payout while protected
        O-->>E: Submitter relays verified final trade status
        alt Delivered after Steam settlement time
            E->>A: Full payment
        else Reversed
            E->>B: Full refund
        end
    else Cancelled, declined, expired or cancelled by Steam Guard
        O-->>E: Submitter relays verified failure
        E->>B: Full refund
    end
~~~

Steam transfers items. The contract transfers the full payment without a
protocol fee. Ethereum gas, running the Observer and obtaining a proof still
cost resources. Either party or a third party can submit valid evidence.
A block timestamp alone cannot trigger a payout. The extension needs a
working prover for each trader at funding, and one valid Steam view at exit.

## Where to start

| Question | Source |
| --- | --- |
| Which terms did the seller sign? | [Typed messages](src/R7Messages.sol) and [wallet policy](extension/infrastructure/verifier-policy.ts) |
| Who can change an order or receive payment? | [Escrow](src/R7SteamTradeEscrow.sol) and [model](spec/R7.tla) |
| Which program can attest to Steam data? | [Registry](src/VerifierRegistry.sol), [guest](tdx/permissionless/guest/src/main.rs) and [Observer](tdx/permissionless/observer/src/main.rs) |
| How does the client check the evidence? | [Order reconstruction](tdx/permissionless/orders.ts), [chain checks](tdx/permissionless/r7-client.ts) and [wallet](tdx/permissionless/extension/wallet.ts) |
| How do two people see the same order? | [Steam entry](tdx/permissionless/extension/steam.ts), [checkout](tdx/permissionless/extension/review.ts) and [local bridge](tdx/permissionless/extension/bridge.mjs) |

## Evidence and limits

* The [recorded image](tdx/permissionless/boot/r7-image.json) uses TLSNotary
  alpha.15. Two historical Google Cloud TDX registrations can be replayed
  against the Ethereum verifier. See [build and verification](VERIFY.md).
* The Rust tests authenticate synthetic HTTPS responses with MPC-TLS.
  The browser test uses simulated Steam pages, a disposable wallet provider,
  test registration receipts and an Ethereum fork. The standard extension
  build keeps [payments disabled](extension/domain/ethereum.ts).
* The contract supports one buyer-created offer of up to 64 distinct CS2
  assets and a positive uint96 amount in token base units. The browser
  rehearsal intentionally restricts checkout to one item and 1.00 USDC.
* A permissionless registry lets anyone publish a guest ID and workload.
  Both traders must independently review that pair. A replacement node can
  serve the same version. Switching versions on a funded order requires
  both traders' signatures and increments the epoch.
* This design depends on Steam, the selected code, TLS authentication, Intel
  attestation and the pinned RISC Zero verifier. A missing compatible node,
  unsupported API response or unavailable verifier can leave funds locked.
  Both signatures can authorize a joint exit. Neither trader has a unilateral
  timeout exit. Retain the original order details for recovery.

The source is available for review. An independent audit and a live R7 trade
remain outstanding. See [licensing and third-party notices](NOTICE.md).
