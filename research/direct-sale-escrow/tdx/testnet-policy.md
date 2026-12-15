# Can the same verifier move to another Oasis node?

**14 December 2026 · Sapphire testnet · Intel TDX**

Yes for the registered address. After the first lease ended, a different node of the same provider registered `0x0c75f4a5fdb8d7f22f1acbf32b02ca6218bc7eeb`. The runtime attestation key, runtime encryption key and TLS certificate all changed. Both nodes used the same ROFL application and key service.

The [default check](evidence/2026-12-14-cross-node/strict-attestation.json) rejected the new host. An explicit [testnet check](evidence/2026-12-14-cross-node/attestation.json) passed against the same signed quote. The client matched the [certificate](evidence/2026-12-14-cross-node/server.der), received a 32-byte challenge over TLS 1.3 and closed the connection. It sent [zero application bytes](evidence/2026-12-14-cross-node/tls-observation.json). No Steam session, deposit or settlement was involved.

## What changed between runs?

| Observation | Previous lease | Replacement |
| --- | --- | --- |
| Machine ID | `00000000000007b3` | `00000000000007b5` |
| Provider node key, abbreviated | `1owPK3…` | `bOlqho…` |
| Signed attestation height | 35,324,240 | 35,324,685 |
| Sapphire registration round | [20,277,892](https://explorer.oasis.io/testnet/sapphire/tx/6991d87f2f6a704a5344e0e92a097e4943d5928ed857ce50497771ed38be3cf8) | [20,278,103](https://explorer.oasis.io/testnet/sapphire/tx/82acbadbec5832ebdf7cfc217b97cfd21dc7c2db517b86082f8ebf5917b4374f) |
| Registered certificate digest | [8cd68c1e…](evidence/2026-12-14-cross-node/previous/registration.json) | [8d814bcf…](evidence/2026-12-14-cross-node/registration.json) |
| Strict / testnet policy | Reject / pass | Reject / pass |

The old lease ended at 14:55:01 UTC. The [replacement rental](https://explorer.oasis.io/testnet/sapphire/tx/9e36fe6a32c823263ee0dba2b79c76f8dee41f0ed32f827a27311b025eec3e72) started at 15:06:43 UTC and lasted one hour. The account spent 5 TEST on the rental and 0.0122012 TEST on gas. Both amounts are test tokens.

Oasis continued to list the expired registration even after the [machine removal](evidence/2026-12-14-cross-node/previous/removal.json) at round 20,278,207. The client rejected two registrations by default. With the previous signed receipt supplied explicitly, it verified that the two rental periods did not overlap and that the old row matched exactly. It checked the removed instance against Nexus and the Sapphire runtime event. If the event cannot be verified, the check stops. The new node's scheduler supplied the proxy domain. The signed certificate digest authenticated the TLS peer.

## What the testnet policy permits

The [checker](../script/check-tdx.py) starts a second [DCAP appraisal](https://github.com/Phala-Network/dcap-qvl/blob/v0.7.1/docs/policy.md) from the strict profile. The only permissions added by `sapphire-testnet-v1` are dynamic platform configuration, cached platform keys and simultaneous multithreading (SMT). All three were enabled on both nodes. SMT shares processor resources across threads. [Intel's developer guidance](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/best-practices/trusted-domain-security-guidance-for-developers.html) describes the residual side-channel risk. We accepted this risk for an isolated test with no real funds. Keep production keys and private trading data out of this run.

The checker still requires valid signed evidence, verified runtime and provider bindings, current Intel collateral, an up-to-date TCB and zero advisories. A modified report must fail verification. The client checks the pinned build and measurements, active lease, signed verifier address and certificate. It refuses a missing policy result or an unexpected node. The historical diagnostic profile cannot authorise a live connection.

| Scheduler screen | Passed | Rejected | Missing evidence | Candidate providers |
| --- | ---: | ---: | ---: | ---: |
| [Default strict](evidence/2026-12-14-cross-node/strict-providers.json) | 0 | 2 | 4 | 0 |
| [Explicit testnet](evidence/2026-12-14-cross-node/custom-providers.json) | 2 | 0 | 4 | 1 |

The screen selects candidates for a second check of the deployed verifier. A scheduler quote alone cannot qualify an escrow.

## Reproduce the comparison

Run from `research/direct-sale-escrow` with uv and curl. The first command replays the deployments, signed registrations and quotes using current Intel collateral and public Oasis Nexus data. The second runs offline fixtures after dependencies are cached. Neither needs a wallet.

~~~sh
uv run --no-project script/check-oasis.py --replay-lease tdx/evidence/2026-12-14-cross-node
uv run --offline --no-project script/test-oasis.py
~~~

The [recorded comparison](evidence/2026-12-14-cross-node/comparison.json) shows `sameProviderNode: false`, `strictPoliciesPassed: [false, false]`, `testnetPoliciesPassed: [true, true]` and `authorizesEscrowPayment: false`. The TLS greeting and live lease checks are operator observations. Replaying archived quotes cannot establish current availability. RPC and Nexus supply public chain state without local consensus verification.

To screen current listings, install Oasis CLI 0.25.0 and run both commands. A completed screen with no qualifying provider exits with code 2.

~~~sh
uv run --no-project script/check-oasis.py --network testnet --providers
uv run --no-project script/check-oasis.py --network testnet --providers --testnet-policy
~~~

For an active replacement lease, use the new local build pins and the predecessor's final signed receipt. This command reads live state and fails after the new lease expires.

~~~sh
uv run --no-project script/check-oasis.py --network testnet --testnet-policy \
  --probe "$PINS/probe.json" --previous-lease "$PREVIOUS/registration.json"
~~~

Omit `--previous-lease` for a first deployment. Use `--previous-boot` only for a restart of the same lease. Omit `--testnet-policy` to require strict checks. The opt-in is unavailable on mainnet.

## Can the new node sign for an earlier order?

In a [separate run on the replacement machine](order-recovery.md), an updated verifier signed two challenges for an earlier order. The [test adapter](../test/SapphireProbe.sol) accepted both recovery digests and rejected both signatures for settlement. It trusts a fixed signer and checks no hardware evidence on chain. Independent operator recovery, availability throughout Steam trade protection and real USDC settlement remain open.
