# Direct escrow for CS2 Steam offers

Can a seller prove delivery without waiting for the buyer to confirm? Can a buyer prove a cancelled trade without asking the seller for a refund?

The [escrow](src/SteamTradeEscrow.sol) locks a payment against one signed Steam offer with one or more items. Anyone can submit valid settlement evidence and pay gas. The contract pays the wallet fixed at funding. It charges no percentage. The [test adapter](test/SapphireProbe.sol) checks a fixed signer. Hardware verification takes place off chain.

**Research only. Do not deposit real funds.** A replacement node [signed two challenges for an earlier order](tdx/order-recovery.md). The deployed verifier accepted the recovery signatures and rejected both for every settlement outcome tested. The explicit testnet policy passed and strict policy rejected the same quote.

## How a sale would settle

~~~mermaid
sequenceDiagram
    participant B as Buyer
    participant S as Seller
    participant V as TDX verifier
    participant E as Escrow
    B->>V: Prove buyer view of pending Steam offer
    S->>V: Prove matching seller view
    V-->>B: Sign pending evidence for this order
    S-->>B: Sign terms, item list and price
    B->>E: Fund the exact offer
    S->>E: Check locked amount and recipient before accepting
    alt Delivery final after protection and buffer
        S->>V: Prove the offer and the linked trade
        V-->>S: Sign delivery
        S->>E: Submit evidence
        E-->>S: Pay the seller
    else Failed offer or verified reversal
        B->>V: Prove the terminal outcome
        V-->>B: Sign refund evidence
        B->>E: Submit evidence
        E-->>B: Refund the buyer
    end
~~~

A third party can submit either transaction. Neither path requires a new signature from the other trader. A pending or protected trade leaves the deposit locked. If evidence becomes permanently unavailable, the contract has no automatic timeout. Both parties can agree on a resolution.

The [browser proof worker](tdx/testnet/proof-worker.mjs) and [Rust verifier](tdx/testnet/offer-verifier.rs) use TLSNotary to authenticate Steam responses. The worker hides the access token. The verifier sees the full response and checks the host, request, direction, accounts, assets and trade status. It cannot inspect hidden request bytes. The worker must restrict redaction to the credential. Both traders still need to confirm wallet addresses independently.

## Recovering an order

The verifier requests two keys from the ROFL application. One signs order statements. The other derives identifiers for the Steam offer, accounts and assets. A trader supplies the original funding arguments, the private offer number and a new authenticated Steam view. The [recovery code](tdx/testnet/recovery.rs) reconstructs the original commitments and verifies the pending signature before processing a fresh observation. The contract independently checks the funded state.

For a recovery check, a client can instead send a random challenge with the original funding arguments and private offer number. The verifier signs a separate `OrderRecovery` message bound to its TLS certificate. This operation makes no Steam request and says nothing about delivery. A different application or operator cannot automatically recover both keys. The test deployment also pins a client key. Anyone can submit a valid settlement proof, but access to proof generation remains limited.

## What has been demonstrated

| Test | Evidence | Result |
| --- | --- | --- |
| [Old order on a replacement node](tdx/order-recovery.md) | Two signed challenges and read-only calls at the original escrow | Recovery verified. Both refund paths rejected the receipts while 1 fUSDC was locked. The delivery digest also failed verification. |
| [Cross-node recovery](tdx/testnet-policy.md) | Two signed registrations, fresh Intel checks and a pinned TLS handshake | Same registered address on a different node of one provider. No settlement signature requested. |
| [Earlier TDX rental](tdx/README.md) | Signed registrations, Intel quotes and public certificate | Same application signer on a new machine ID at the same node. Strict policy rejected the machine before a trade. |
| [Earlier test deposits](tdx/replay/README.md) | Two Sapphire testnet escrows, each holding 1 fUSDC | A real Steam request stayed pending. Each deposit was refunded by agreement. |
| [Restart while funded](tdx/replay/README.md#restart-with-a-funded-order) | Same lease, fresh runtime and certificate | Each trader separately rechecked the pending order. No terminal signature was issued. |
| [Single-party settlement](test/VerifierSettlement.t.sol) | Synthetic two-item Steam records from [Rust](tdx/testnet/settlement-tests.rs), consumed by Solidity | Delivery paid the seller. Cancellation and reversal refunded the buyer in separate local tests. |

The testnet results do not show a live payout after protection or a unilateral refund on a live order. The Solidity files in this directory carry their own license identifiers. The marketplace checkout and the private Steam account bridge are outside this directory.

## Reproduce the local settlement tests

From this directory, use Rust 1.95.0, Foundry with Solidity 0.8.33 and the pinned dependencies below. These tests require no Steam login, wallet or live machine.

~~~sh
cargo +1.95.0 test --locked --release --manifest-path notary-lab/Cargo.toml --features oasis-testnet --all-targets
mkdir -p lib/forge-std lib/openzeppelin-contracts/contracts
curl -fsSL https://codeload.github.com/foundry-rs/forge-std/tar.gz/1801b0541f4fda118a10798fd3486bb7051c5dd6 |
  tar -xz -C lib/forge-std --strip-components=1
curl -fsSL https://registry.npmjs.org/@openzeppelin/contracts/-/contracts-5.5.0.tgz |
  tar -xz -C lib/openzeppelin-contracts/contracts --strip-components=1
forge test --root . --match-contract VerifierSettlementTest --summary
~~~

The Rust tests regenerate the [signed test vector](test/settlement-vector.json) in memory. Solidity verifies it using a test signer. The browser worker requires a private account bridge and a separate TLSNotary WASM bundle. It is included for protocol review. The public replay checks use neither component.
