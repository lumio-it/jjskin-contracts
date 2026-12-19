# A Decentralised Solution for CS2 Peer-to-Peer Trading

**R7 is open for review.** The Chrome extension, Rust Steam Observer and
Ethereum escrow run together on a local fork. There is no R7 mainnet
deployment or deposit address. [Reproduce the tests](VERIFY.md) without a
Steam account or a funded wallet.

## Who goes first?

Bob wants to buy a skin from Alice. If Alice sends it first, she relies on
Bob to pay. If Bob pays first, he relies on Alice to deliver. A marketplace
can take custody of the payment and arbitrate delivery. Here Bob deposits
the agreed amount into a contract for one specific Steam offer. Alice can
verify the deposit before accepting. Neither trader can redirect the money.

~~~mermaid
sequenceDiagram
    participant B as Bob · buyer
    participant S as Steam
    participant A as Alice · seller
    participant O as Rust Observer
    participant E as Ethereum escrow
    participant R as Any submitter
    B->>S: Request a bundle from Alice
    A-->>B: Sign the order, price and verifier version
    B->>O: Prove the sent offer via TLSNotary
    A->>O: Prove the received offer via TLSNotary
    O-->>B: Sign the matching pending offer
    B->>E: Deposit the exact USDC amount
    A->>E: Check the funded order and recipient
    alt Alice accepts
        A->>S: Deliver the bundle
        S-->>B: Items under trade protection
        Note over O,E: Protected status carries no payout signature
        Note over B,O: Either trader can prove the final Steam status
        O-->>R: Sign the terminal observation
        R->>E: Submit evidence for this order
        alt Delivered at or after Steam settlement
            E->>A: Full payment
        else Reversed
            E->>B: Full refund
        end
    else Cancelled, declined, expired or cancelled by Steam Guard
        O-->>R: Sign the verified failed offer
        R->>E: Submit evidence for this order
        E->>B: Full refund
    end
~~~

Steam transfers the items. The contract takes no protocol fee. Traders can
agree a price anywhere. They still need to check wallets and terms, obtain
evidence and pay for Ethereum transactions. Anyone with valid evidence can
submit it. The contract fixes the recipient. Time passing alone moves no funds.

## What proves delivery?

1. **The extension reconstructs the order.** The [quote](src/R7Messages.sol)
   covers both wallets, Steam account and asset commitments, the offer,
   price, nonce, funding deadline and verifier version. The
   [wallet](tdx/permissionless/extension/wallet.ts) checks the deployment,
   chain state and exact payment before requesting a signature.
2. **TLSNotary authenticates the Steam responses.** The
   [Observer](tdx/permissionless/observer/src/steam_tls.rs) participates in
   MPC-TLS with a prover on each trader's side. It verifies the server name
   and requires the [disclosed request](tdx/permissionless/observer/src/pending.rs)
   to match the endpoint and ID. The prover hides the access-token value.
   The full response, including the Steam JSON, is visible to the Observer.
   Both pending views must agree on direction, participants, expiry and items.
3. **One trader can prove the outcome.** For an accepted offer the
   [Observer](tdx/permissionless/observer/src/settlement.rs) follows the
   trade ID from `GetTradeOffer` to `GetTradeStatus`. It compares the other
   account and exact assets. For delivery it uses `time_settlement` and
   requires a matching nonzero `settlement_date` if supplied. A protected
   trade returns a time to check again. A fresh read starting at or after
   that time can authorize payment. A verified reversal authorizes a refund.
4. **Ethereum verifies who signed.** At boot, a [RISC Zero guest](tdx/permissionless/guest/src/main.rs)
   checks Intel TDX attestation. A Groth16 proof lets the
   [registry](src/VerifierRegistry.sol) enroll an ephemeral key and TLS
   certificate for a measured program. Each Steam read then uses that
   key's signature. The [escrow](src/R7SteamTradeEscrow.sol) checks the
   order, version, epoch and timestamps before transferring USDC once.

## What can change?

Anyone can publish a guest ID and workload measurement. Each trader needs a
reviewed pair from an independent source. The registry admits multiple nodes
for the same version. A replacement can reconstruct an order from its private
opening, so keep the original order details. A different version requires
[both traders' consent](extension/infrastructure/verifier-policy.ts) for that
specific funded order. Migration increments the epoch and requires fresh evidence.

The registry allows 30 minutes for registration, a one-hour key lifetime and
five minutes for a Steam read. These periods run from the relevant Ethereum
block. Steam sets the delivery settlement time. R7 adds no waiting period
after that time.

## What has been tested?

| Path | Evidence | Limit |
| --- | --- | --- |
| Extension → Observer → escrow | Two Chromium profiles, exact approval, 1.00 USDC deposit, cancellation and refund through a replacement node | Local Anvil fork, synthetic Steam origin, test wallets and simulated node registration |
| [Chromium prover](VERIFY.md#use-the-chromium-prover) | 25 beta.1 MPC-TLS reads on the fork and a separate live Steam server-time check with Mozilla roots | Only the clock check contacted Steam. No live offer or Steam account was used |
| Two-item order | 12.345678 USDC, two-party migration, protected status, then alternative refund and seller payout from one snapshot | Contract and Observer integration. The checkout UI is restricted to the one-item refund |
| TDX registration | Two [historical proofs](tdx/evidence/r7-registration.json) verified on a fork, including key rollover | [Measured alpha.15 build](https://github.com/lumio-it/jjskin-contracts/tree/93d3824a75759c11c0761789e635937f8c9e53ad/research/direct-sale-escrow) only |
| Current source | [TLSNotary beta.1](https://github.com/tlsnotary/tlsn/releases/tag/v0.1.0-beta.1) MPC-TLS and [reproducible image](tdx/permissionless/boot/beta-image.json) | Prerelease. New TDX measurements and enrollment are outstanding |

The standard [extension](extension/domain/ethereum.ts) disables payments. The
review build uses a [local bridge](tdx/permissionless/extension/bridge.mjs)
and a test prover. A real checkout needs compatible prover software for both
traders and a way to coordinate between devices. The contract supports
1–64 distinct CS2 assets and a positive uint96 amount. The Observer also
limits each HTTPS response to 8 KiB, so a large offer can exceed its capacity.

Steam availability and API semantics, certificate authorities, the selected
programs, Intel attestation and the pinned RISC Zero verifier remain trust
dependencies. If evidence becomes unavailable, both parties can sign an
agreed payout or refund. Without evidence or agreement, funds can stay
locked indefinitely. [Model checks](spec/R7.tla) cover this limitation.

R7 has no independent audit or live trade result. Contributions and
independent reviews are welcome. See [verification](VERIFY.md) and
[MIT licensing and third-party notices](NOTICE.md).
