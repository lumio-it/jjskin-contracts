# Steam escrow on Sapphire testnet

[Verify recovery signatures](../order-recovery.md) · [Cross-node comparison](../testnet-policy.md) · [Earlier rental](../README.md) · [Review the escrow](../../README.md)

Two runs used a real pending Steam request and separate test contracts. The [second run](#restart-with-a-funded-order) tested recovery with 1 fUSDC in escrow. Both runs ended in a cooperative refund. The item stayed with the seller.

## First deployment

**Sapphire testnet · 14 December 2026 · 1 fUSDC · No cash value**

Two Steam accounts saw the same pending request for one CS2 item. A Chromium extension generated two TLSNotary proofs with a verifier running in an Oasis TDX machine. The buyer deposited one test token. Both test wallets then authorised a refund. The offer stayed pending on Steam throughout the run.

[On-chain record](../evidence/2026-12-14-pair/sapphire.json) · [Hardware evidence](../evidence/2026-12-14-pair/) · [Deployed escrow source](../evidence/2026-12-14-pair/SteamTradeEscrow.sol.txt) · [Test deployment](../../test/SapphireProbe.sol)

| Step | Sapphire block | Buyer | Escrow | Seller |
| --- | ---: | ---: | ---: | ---: |
| [Create the test contracts](https://explorer.oasis.io/testnet/sapphire/tx/0x77219ae560c079efc6fd031210bd34c8477fa20c4b775e8c4db36f09afb6d986) | 20273513 | 1 | 0 | 0 |
| [Approve exactly 1 fUSDC](https://explorer.oasis.io/testnet/sapphire/tx/0x19f20906c7e74b7681aac59cccf65cd695389280bc4f8dcfb76db69b34681888) | 20273549 | 1 | 0 | 0 |
| [Fund and bind the offer](https://explorer.oasis.io/testnet/sapphire/tx/0x24a11d25e264f10505b628d5cdb9064c9e66415b9542b5160eebe4763067ce51) | 20273551 | 0 | 1 | 0 |
| [Refund by agreement](https://explorer.oasis.io/testnet/sapphire/tx/0x50f57131a15979c0d5a49f0d03b6b2ef336e8572f9b71c95d684606e52d4e48b) | 20273553 | 1 | 0 | 0 |

Balances are in fUSDC. The allowance ended at zero. The four transactions used 2,957,352 gas in total, including deployment. The one-hour machine rental cost 5 TEST separately. The escrow charged no fee.

## How the evidence fits together

~~~mermaid
sequenceDiagram
    participant B as Buyer
    participant C as Chromium prover
    participant T as Steam
    participant V as TDX verifier
    participant E as Escrow
    participant S as Seller
    Note over B,S: One pending offer, one item
    C->>V: Match TLS certificate to signed ROFL registration
    loop Buyer view, then seller view
        C->>V: Start MPC-TLS
        C->>T: Authenticated GetTradeOffer
        T-->>C: Offer and item records
        C->>V: Reveal request except token and complete response
    end
    V-->>B: Sign PendingOffer for the exact order
    S-->>B: Sign the price and order
    B->>E: Approve 1 fUSDC and call fundAndBind
    E-->>S: FundedAndBound
    Note over B,S: Steam offer remains pending
    S-->>B: Sign refund
    B->>E: Submit both signatures with release=false
    E-->>B: Return 1 fUSDC
~~~

The [browser worker](../testnet/proof-worker.mjs) ran TLSNotary alpha.15 in a disposable extension build. Both sides ran on the same operator machine. A local bridge supplied each account's access token and forwarded encrypted traffic. The [Rust verifier](../testnet/offer-verifier.rs) received the full responses and the request bytes on either side of the hidden token. Neither the operator's account adapter nor the private responses are part of this archive.

The [validator](../testnet/pending.rs) checks the Steam host, HTTP framing, offer ID, pending state, direction, expiry and matching original CS2 assets. Each response identifies the other account. The two views let the verifier derive both Steam IDs. The hidden credential does not establish control of a payment wallet. Traders still need to confirm the counterparty's wallet independently.

A private random salt maps Steam, offer and asset IDs to one-use 64-bit identifiers for this test. The EIP-712 signatures bind those identifiers to the order, chain, contract, wallets, price and time. This mapping differs from using original IDs in the standard escrow. Changing the salt could give one offer a second identifier. The [new verifier](../testnet/identity.rs) derives an offer-specific salt from the application key. This change applies to new orders only. The receipt above predates the change.

## Restart with a funded order

The [second escrow](../../src/SteamTradeEscrow.sol) adds the signed Steam trade start time to settlement. The new verifier derives aliases from the application key. With a deposit still locked, the operator restarted the same TDX machine using the same application and retained storage.

[Transaction record](../evidence/2026-12-14-restart/sapphire.json) · [First boot](../evidence/2026-12-14-restart/before/) · [Restart command](../evidence/2026-12-14-restart/restart.json) · [Second boot](../evidence/2026-12-14-restart/after/)

| Sapphire round | What changed | Escrow balance |
| ---: | --- | ---: |
| [20275550](https://explorer.oasis.io/testnet/sapphire/tx/c881dcc9bb19c1205bfdff44dc1bfa081260362b87d5da495c6bf77f925976a9) | The first runtime registered its keys and certificate digest. | — |
| [20275558](https://explorer.oasis.io/testnet/sapphire/tx/0x8468cf4525a31eddaf17d4bbe3044ee01bb59ea43f786a999b0be7279feab525) | The buyer deployed a fresh token, signature adapter and escrow. | 0 |
| [20275570](https://explorer.oasis.io/testnet/sapphire/tx/0x604f273d7b99a7e065caa41f89ac3db51de3b25ac8c3a3e9a4c2378b17945885) | The buyer approved exactly 1 fUSDC. | 0 |
| [20275572](https://explorer.oasis.io/testnet/sapphire/tx/0x716c1ad9ce9ca283d6aea4c1df3806caeae523e042e382d396f7a787bb167539) | The escrow accepted both the seller quote and the verifier’s pending statement. | 1 |
| [20275578](https://explorer.oasis.io/testnet/sapphire/tx/8abbdb7234d3602200accb802d943eb16c5debc601eeb055dd034408caaf28af) | The operator requested a restart without wiping storage. | 1 |
| [20275591](https://explorer.oasis.io/testnet/sapphire/tx/865cb5458a0fd108ec7997c36e488f679f5fddf8f85a4d2139c7d659cfaf0e38) | The new runtime registered different attestation and encryption keys and a new certificate. The application signer stayed the same. | 1 |
| [20275652](https://explorer.oasis.io/testnet/sapphire/tx/0x6d6e3cc6e811650b7561da382e8abdc27c18673978fd90923a6a2b3862288990) | Both wallets signed a refund. The buyer recovered 1 fUSDC and the allowance ended at zero. | 0 |

**Public checks.** The two signed attestation heights increased from 35,322,122 to 35,322,166. Both registrations identify the same provider, node, machine, application, build and verifier address. The restart command falls between funding and refund. The four EVM transactions used 3,017,272 gas including deployment. The separate one-hour machine rental cost 5 TEST.

**Operator observations.** Before funding, the verifier matched both Steam views in 43 seconds. After restart, each reader started with the private offer number, deployment details, funding hash, fresh attestation and channel access. Each used one Steam session and had no saved order, original proof file or payment keys. The seller and then the buyer recovered the same order. Both reads returned pending without a settlement signature. A later read rejected the refunded order before contacting Steam. A separate historical offer and its linked trade returned delivered in inspection mode. These private Steam reads cannot be reconstructed from the public transactions.

**Why stale registrations matter.** Both boots appeared in the runtime list at once. By default the checker rejects two registrations for the same build. During a controlled restart, it can verify the previous receipt and exclude only that exact entry. The new receipt must have a later signed height, fresh keys and certificate, and the same application signer. A change of operator, key version, machine or application remains untested.

## Reproduce the public checks

Run from `research/direct-sale-escrow`. These checks use no wallet, Steam account or rented machine. Use Node 24, Python 3.12 or later, uv, curl, Foundry with Solidity 0.8.33 and an internet connection.

~~~sh
uv run --no-project script/test-oasis.py
uv run --no-project script/check-oasis.py --replay tdx/evidence/2026-12-14-pair/registration.json
python3 tdx/replay/check-build.py
npm ci --prefix tdx/replay --ignore-scripts --no-audit --no-fund
node tdx/replay/check.mjs

# Second deployment, including both TDX boots and the restart command
uv run --no-project script/check-oasis.py --replay-restart tdx/evidence/2026-12-14-restart
python3 tdx/replay/check-build.py --restart
node tdx/replay/check.mjs --restart
~~~

1. The offline tests check the recorded deployments and runtime signatures. The hardware replay fetches current Intel collateral and checks the quote, runtime key, provider label, approved measurements, certificate digest and verifier address. The restart check also verifies the command against the pinned hash and checks registration and restart rounds with Oasis Nexus. Later collateral or policy changes can affect replay.
2. The build check downloads a digest-pinned OpenZeppelin 5.2.0 archive into a temporary directory. It checks the source digest, builds the chosen escrow and fixture for Paris, then checks the full creation input including the signer. The first deployment uses the archived Solidity source. The second uses the current source. The local Cancun suite uses OpenZeppelin 5.5.0.
3. The chain check fetches all four transactions and receipts from Sapphire. It reconstructs the signed transactions, recomputes the order ID, checks the seller's quote, the registered verifier's signature and both refund signatures, then reads balances, allowance and escrow state. It relies on the testnet RPC and local pins. It does not independently verify consensus.

Run the optional Rust fixture and parser tests with Rust 1.95.0.

~~~sh
cargo +1.95.0 test --locked --release --manifest-path notary-lab/Cargo.toml --features oasis-testnet --all-targets
~~~

## Screen TDX hosts before renting

Run from the escrow directory with Oasis CLI 0.25.0 on PATH. These checks only read public evidence. They do not rent machines or open a wallet.

~~~sh
uv run --no-project script/check-oasis.py --network mainnet --providers
uv run --no-project script/check-oasis.py --network testnet --providers
~~~

The [scheduler check](../../script/check-oasis.py) compares registered replicas under the pinned scheduler with the nodes advertised by each provider. A missing sample or a different scheduler gives an unknown result. A provider enters the shortlist only when it lists nodes and every listed node passes the selected policy. Strict is the default. The [testnet comparison](../testnet-policy.md) covers the explicit opt-in. Exit code 2 means the completed screen found no such provider. A command or verification error also stops the check. Confirm the actual machine, workload measurements, signing key, certificate and provider binding again after deployment.

On 14 December 2026 the mainnet sample had three rejected nodes and two without matching evidence. Testnet had two rejected nodes and four without matching evidence. All five sampled nodes reported an up-to-date TCB and no advisories. Each reported all three flags below. Scheduler evidence can change and does not establish the configuration of every rental.

| Signed PCK field | Meaning when set | Request for a candidate host |
| --- | --- | --- |
| `dynamic_platform` | The platform supports adding processor packages through the registration service. | Provide a static platform configuration. |
| `cached_keys` | Intel’s registration backend caches encrypted platform root keys. | Request a platform instance that has never enabled key caching. |
| `smt_enabled` | Simultaneous multithreading is enabled. | Disable SMT on the host and verify a fresh quote. |

See the [Intel PCK certificate profile, pp. 12–13](https://api.trustedservices.intel.com/documents/Intel_SGX_PCK_Certificate_CRL_Spec-1.5.pdf#page=13), the [Intel TDX infrastructure guide](https://cc-enabling.trustedservices.intel.com/intel-tdx-enabling-guide/02/infrastructure_setup/) and the [pinned verifier policy](https://github.com/Phala-Network/dcap-qvl/blob/v0.7.1/docs/policy.md). The library rejects each flag set to `True`. It accepts `False` and the defined value `Undefined` for absent Processor CA fields. Our checks also require an up-to-date TCB and an empty advisory list. Clearing local caches or restarting the application cannot change the host certificate.

Intel documents that [key caching cannot be reversed on the same platform instance](https://cc-enabling.trustedservices.intel.com/intel-dcap-mp-ra/print_page/). Switching an already registered instance to indirect registration leaves the flag set. A new VM on that instance will face the same check.

The checker preserves the first library rejection and lists every unacceptable or missing configuration field in `blockingPckFlags`. The per-quote `strictPlatformPassed` result also requires library approval, an explicit null rejection, an up-to-date TCB and an empty advisory list. An empty flag list alone cannot qualify a machine. Every live check stops on failure. A completed live screen exits with code 2 for a policy rejection or an empty shortlist. Read the JSON before interpreting the exit code.

### Request evidence before renting

Give the provider a new 32-byte challenge. Keep a copy and ask for the following.

> Please return a raw Intel TDX v4 quote from the host proposed for our workload. Put the 32 decoded challenge bytes in the final 32 bytes of REPORTDATA. Please confirm how placement on this host can be requested and whether the provider can move the workload to another host. We will verify the quote independently and check the deployed workload again.

The first 32 bytes are application-defined. Check the reply promptly and discard the challenge. Never accept a challenge chosen by the provider.

~~~sh
challenge=$(openssl rand -hex 32)
printf '%s\n' "$challenge"
# Once the provider has returned the requested binary quote
uv run --no-project script/check-tdx.py --host-quote provider.bin --challenge "$challenge"
~~~

The [quote check](../../script/check-tdx.py) rejects an unmatched challenge and exits with code 2 on a verified platform that fails policy. A matching nonce only proves that the quote incorporated the challenge. The tool has no record of earlier challenges and cannot identify a particular rented machine or workload from this probe. ROFL uses its own runtime key binding, so its registrations go through the separate Oasis check.

Live checks require strict policy by default. The [Sapphire testnet policy](../testnet-policy.md) requires a fresh appraisal of both registrations during a handover. Historical diagnostics are confined to replay. A successful replay establishes archive consistency. Read both policy results separately. No command here authorises payment.

## What remains open

- The registration links the verifier key to measured software. The evidence archive contains the measurements and binary digest. It does not independently prove a reproducible Rust binary build or expose the private Steam transcripts.
- Intel reported an up-to-date TCB. Strict policy rejected dynamic platform configuration, cached keys and SMT. The earlier diagnostic profile accepted those settings. The live client defaults to strict policy. Testnet operators can explicitly request a separate appraisal. The Solidity adapter trusts the signer chosen at deployment and performs no on-chain DCAP verification.
- The first deployment needed a retry when the second proof timed out. The [second deployment](../evidence/2026-12-14-restart/before/compose.yaml) used longer connection timeouts. Its initial pair and both later reads completed.
- The first verifier could only sign the pending pair. The second used the [new settlement ABI](../../src/SteamTradeEscrow.sol) and recovered a pending deposit. A funded trade through the protection window still needs a live test. Without final evidence or both signatures, a deposit can remain locked indefinitely.

This is a test record. The addresses above are unsuitable for real deposits.
