# Can a replacement node sign for an earlier Steam order?

**Yes, on Oasis Sapphire testnet.** The replacement signed two different challenges for the original order. The deployed verifier accepted both recovery signatures. Neither signature worked as evidence for paying the seller or refunding the buyer.

The [original deposit](https://explorer.oasis.io/testnet/sapphire/tx/0x716c1ad9ce9ca283d6aea4c1df3806caeae523e042e382d396f7a787bb167539) was 1 fUSDC with no cash value. The two test wallets had already [refunded it by agreement](https://explorer.oasis.io/testnet/sapphire/tx/0x6d6e3cc6e811650b7561da382e8abdc27c18673978fd90923a6a2b3862288990). The recovery run used no Steam session, moved no item and created no payment.

[Receipt A](evidence/2026-12-14-order-recovery/signed-receipt-0.json) · [Receipt B](evidence/2026-12-14-order-recovery/signed-receipt-1.json) · [Contract results](evidence/2026-12-14-order-recovery/contract-check.json) · [TDX evidence](evidence/2026-12-14-order-recovery/attestation.json)

## Why test an order as well as an address?

Two keys matter. The [ROFL application](testnet/identity.rs) uses one key to derive a pseudonym for the private Steam offer number. A second key signs messages. A registration that lists the old signing address tells a trader little about whether a replacement can reconstruct a particular order.

~~~mermaid
sequenceDiagram
    participant C as Client
    participant S as Sapphire RPC
    participant R as Replacement verifier
    participant V as Deployed signature verifier
    participant E as Deployed escrow
    C->>S: Read and verify original funding transaction
    C->>E: Check order ID
    C->>R: Funding arguments, private offer number, fresh challenge
    R->>R: Derive offer pseudonym and verify original PendingOffer
    R-->>C: Sign OrderRecovery with the current TLS certificate hash
    C->>V: Verify recovery digest and signature
    V-->>C: true
    C->>E: Compute the delivery, failure and reversal digests
    C->>V: Verify each digest with the same signature
    V-->>C: false for all three
~~~

The client authenticated the TLS peer with the certificate hash in the signed registration. The [Rust verifier](testnet/recovery.rs) reconstructed the order, checked its original pending signature and returned an [EIP-712](https://eips.ethereum.org/EIPS/eip-712) signature over this type.

~~~solidity
OrderRecovery(bytes32 orderId,bytes32 challenge,bytes32 certificateSha256)
~~~

The domain was `CS2 Steam Trade Escrow`, version `3`, chain `23295`, escrow `0x28573590AB8107920212D8794A4Ef6518a1eF101`. The client generated a new 32-byte challenge for each request and checked the returned order, challenge and certificate. The signature contains no Steam status. It says nothing about the current escrow balance or who should be paid.

## What did the deployed contracts accept?

The [test adapter](../test/SapphireProbe.sol) checks the signer of a supplied digest. The [escrow](../src/SteamTradeEscrow.sol) computes its own digest for each settlement. We queried both contracts with [eth_call](https://ethereum.org/en/developers/docs/apis/json-rpc/#eth_call), including calls at block **20,275,573** when the escrow still held the deposit. The original two-party refund succeeded there in a read-only call.

| Input tested with each recovery signature | Result |
| --- | --- |
| Original recovery digest | Accepted |
| Other challenge, order, certificate, contract or chain | Rejected in all five cases |
| Original pending-offer digest | Rejected. The original funding proof passed. |
| Delivery, failed-offer and reversal digests from the escrow | Rejected in all three cases |
| Failed-offer or reversal settlement while funded | `InvalidEvidence()` · `0xc9779e3c` |
| Replace either party's signature on the original refund | `InvalidSignature()` · `0x8baa579f` |
| Retry failed-offer or reversal settlement after refund | `InvalidState()` · `0xbaf3f0f7` |

The outcome fields were synthetic test inputs. **Delivery was a digest check only.** The order was refunded before the protection period elapsed. A delivery call at that block would have stopped at the time check. No valid post-protection payout or unilateral refund occurred on this order.

## What changed on the host?

| 14 December 2026, UTC | Machine | Observation |
| --- | --- | --- |
| 11:06:04 | `07b2` | The [original verifier](evidence/2026-12-14-restart/before/registration.json) registered before funding. |
| 15:06:49 | `07b5` | The same application obtained a [lease on another node](testnet-policy.md) of the same provider. |
| 15:50:44 to 15:53:18 | `07b5` | An [application update](https://explorer.oasis.io/testnet/sapphire/tx/4929b493e282a5bd09bb900ad8a95e90931ef5ccae3087c6ec57b23d503ba58e) and [deployment](https://explorer.oasis.io/testnet/sapphire/tx/b15f91c5cb900f43483757c52cb5c18677b1c00e3d6e5b8febd80e8266ba827e) enabled recovery on the existing rental. A [new runtime](https://explorer.oasis.io/testnet/sapphire/tx/f5725e708b45879e2e2f418e378c262db9eed185e1152e5cced06d24b4335d2c) registered fresh keys and a new certificate. |
| 15:58:39 and 15:58:40 | `07b5` | The client received both signatures from the replacement endpoint. |

The registered address remained `0x0c75f4a5fdb8d7f22f1acbf32b02ca6218bc7eeb`. Both signed quotes reported an up-to-date TCB. **Strict policy rejected both nodes** because of dynamic platform configuration, cached keys and SMT. Only the explicit Sapphire testnet profile passed. The [hardware report](evidence/2026-12-14-order-recovery/attestation.json) and [TLS greeting](evidence/2026-12-14-order-recovery/tls-observation.json) describe earlier checks. The later application challenges did not enter Intel's quote.

The keys depend on the same ROFL application and key service. The application pins a client key. These results establish continuity under those conditions. The signatures alone cannot prove which machine used a shared key or when it signed. Receipt times are client observations. The adapter performs no on-chain hardware verification. The rental has expired. Independent recovery, service throughout protection and real USDC settlement remain unverified.

## Reproduce

From `research/direct-sale-escrow`, use Node.js, npm, curl and uv. No wallet, Steam login or running machine is needed. The first two commands check the archived registrations and Intel quotes with current collateral. The Node tests check both signatures locally. The last command reads the four original transactions and the deployed contracts from Sapphire testnet. Its JSON should match [contract-check.json](evidence/2026-12-14-order-recovery/contract-check.json).

~~~sh
uv run --no-project script/check-oasis.py --replay tdx/evidence/2026-12-14-restart/before/registration.json
uv run --no-project script/check-oasis.py --replay tdx/evidence/2026-12-14-order-recovery/registration.json
npm ci --prefix tdx/replay --ignore-scripts --no-audit --no-fund
node --test tdx/replay/recovery.test.mjs
node tdx/replay/check.mjs --recovery
~~~

The [offline tests](../script/test-oasis.py) use archived Intel collateral. The [build replay](replay/README.md) independently matches the deployed Solidity creation bytecode and constructor argument. Replay relies on public RPC data for chain state. The private offer number and Steam transcripts stay with the operator.
