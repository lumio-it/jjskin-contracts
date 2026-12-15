# Can a Steam trade verifier survive the loss of its machine?

**14 December 2026 · Oasis Sapphire testnet · Intel TDX**

**Follow-up on another node.** The [cross-node run](testnet-policy.md) recovered the same registered address with new runtime keys. The replacement later [signed two challenges for the original order](order-recovery.md). The endpoint passed the explicit testnet policy and failed the default strict check. The earlier run below stayed on one provider node.

The original lease expired. We started the same Rust verifier on a new rental with the same Oasis application ID. Both registrations announced the **same Ethereum-style signing address**. The runtime keys and TLS certificate changed. Oasis assigned both rentals to the same provider node.

**The new machine failed our strict hardware policy.** The trading client stopped before it sent any Steam data. No deposit, settlement, transfer or trade took place during this run.

[New registration](https://explorer.oasis.io/testnet/sapphire/tx/47c694060e8ffedf4a9e0f0cdca1adb3981b2b63bb3873785e7a92e8a7d69291) · [Signed evidence](evidence/2026-12-14-cold-boot/) · [Verifier source](testnet/offer-verifier.rs) · [Reproduce the comparison](#reproduce-the-comparison)

## What changed between leases?

| Observation | Previous rental | New rental |
| --- | --- | --- |
| Machine ID | `00000000000007b2` | `00000000000007b3` |
| Signed attestation height | 35,322,166 | 35,323,927 |
| Registration round | [20,275,591](https://explorer.oasis.io/testnet/sapphire/tx/865cb5458a0fd108ec7997c36e488f679f5fddf8f85a4d2139c7d659cfaf0e38) | [20,277,350](https://explorer.oasis.io/testnet/sapphire/tx/47c694060e8ffedf4a9e0f0cdca1adb3981b2b63bb3873785e7a92e8a7d69291) |
| Registered TLS certificate SHA-256 | [`27fbc8dd…147e1f`](evidence/2026-12-14-restart/after/registration.json) | [`8cd68c1e…8cdd35`](evidence/2026-12-14-cold-boot/registration.json) |
| Intel TCB / advisories | UpToDate / 0 | UpToDate / 0 |
| Strict platform check | Rejected | Rejected |

Both registrations identify `0x0c75f4a5fdb8d7f22f1acbf32b02ca6218bc7eeb`. The [Rust code](testnet/identity.rs) requests versioned keys from [Oasis ROFL appd](https://docs.oasis.io/build/rofl/features/appd/). Every start generates a new TLS certificate. The runtime signs the certificate digest, verifier address and build marker in one registration.

The previous lease ended at 12:04:16 UTC. The [new rental](https://explorer.oasis.io/testnet/sapphire/tx/f4de54c2d460a3d78c2c55f6eb9498ff894a883e4e8e6ec08746d809b22952d5) ran from 13:55:01 to 14:55:01 UTC. One hour cost 5 TEST plus 0.0122012 TEST in transaction fees. TEST has no cash value.

At 14:00:38 UTC a separate TLS 1.3 diagnostic matched the [public server certificate](evidence/2026-12-14-cold-boot/server.der) against the signed digest, received the verifier’s 32-byte challenge and disconnected without sending application data. This is an operator observation. The archive lets a reader check the certificate digest. It cannot reconstruct the handshake.

## Why the client stopped

A valid Intel signature authenticates the platform report. The deployment policy then decides which platforms qualify. The [live checker](evidence/2026-12-14-cold-boot/attestation.json) verified the Intel signature and matched the registered measurement, runtime key and signed provider label against local expectations. Its signed PCK certificate reported `dynamic_platform`, `cached_keys` and `smt_enabled` as true. [dcap-qvl 0.7.1 strict policy](https://github.com/Phala-Network/dcap-qvl/blob/v0.7.1/docs/policy.md) rejects each of those settings. The live check returned exit code 2. We kept that policy in force.

The new rental established continuity of the registered address across leases. We did not test signing a fresh payment statement, recovering a funded trade on a different node, switching to an independent operator or keeping a verifier available through a full protection period. Both leases used the same ROFL application and key service.

At 14:34 UTC we [checked the active lease again](evidence/2026-12-14-screen/live-probe.json) with fresh Intel collateral. The same signed registration failed all three configuration checks. The private funding command used an empty workspace containing only this report and separate public build pins. It stopped before opening a wallet or Steam session. That last observation tests the client on a rejected report, with no transaction submitted.

## Can another host run the verifier?

The [provider screen](replay/README.md#screen-tdx-hosts-before-renting) found no eligible provider at 14:27 UTC. An unknown node lacks matching scheduler evidence. A provider has to pass on every advertised node before we consider renting. The deployed verifier still needs its own check.

| Sapphire listings on 14 December | Nodes passing | Nodes rejected | Nodes unknown |
| --- | ---: | ---: | ---: |
| [Mainnet](evidence/2026-12-14-screen/mainnet.json) | 0 | 3 | 2 |
| [Testnet](evidence/2026-12-14-screen/testnet.json) | 0 | 2 | 4 |

These are observations of the pinned schedulers. Each matched node has a registration transaction and quote digest in the linked reports. Availability can change. Before another rental, request a fresh challenge-bound quote for the proposed host.

## Reproduce the comparison

From the repository root with Python 3.12+, uv and curl installed, run the following. No wallet, machine rental or Steam login is required.

~~~sh
cd research/direct-sale-escrow
uv run --no-project script/check-oasis.py --replay-lease tdx/evidence/2026-12-14-cold-boot
~~~

The [checker](../script/check-oasis.py) compares both registrations against the saved deployment pins. It checks Intel evidence using current collateral, verifies the runtime signatures and provider labels, and checks the rental result and transaction order through Oasis Nexus. It also compares the saved DER certificate against the runtime-signed digest. This relies on the supplied build pins and public chain services. It does not verify consensus or establish a reproducible binary build.

Expected fields from this run are shown below. A successful replay means the evidence is consistent. The two entries in `strictPoliciesPassed` are the platform decisions for the two boots.

~~~json
{
  "sameProviderNode": true,
  "newCertificateAndRuntimeKeys": true,
  "strictPoliciesPassed": [false, false],
  "blockingPckFlags": [
    ["dynamic_platform", "cached_keys", "smt_enabled"],
    ["dynamic_platform", "cached_keys", "smt_enabled"]
  ],
  "authorizesEscrowPayment": false
}
~~~

To check the signed quote offline after caching dependencies, run `uv run --offline --no-project script/test-oasis.py`. The regression test uses [Intel PCS collateral](../script/fixtures/intel-pcs-2026-12-14.json) captured at 14:29:02 UTC on 14 December 2026 and fixes its clock to that instant. The quote contains its own PCK certificate chain. DCAP verifies the signature and rejects altered report data. Strict policy then rejects the host. Only the test uses this historical clock and collateral. The live checker always requests current collateral.

See the [earlier funded tests and hardware checks](replay/README.md) for chain receipts, contract rebuilds and provider screening.
