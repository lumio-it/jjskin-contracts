# Reproducing R7

Run from `research/direct-sale-escrow` in a full clone. Use Node 24, npm,
OpenSSL, Python 3.11+, Foundry with solc 0.8.33, and Rust 1.95.0 via rustup.
No wallet, Steam account or cloud project is required.

~~~sh
npm ci --ignore-scripts
npx playwright install chromium
npm run verify
~~~

The [test runner](script/check-r7.sh) builds the WXT distribution and checks
both TypeScript projects, Chromium, the Rust Observer, boot tools, Solidity
and the [browser ABI against compiled Solidity](test/contract-interface.mjs).
The [shared vectors](test/r7-vectors.json) cover delivery, reversal,
cancellation, decline, expiry and Steam Guard cancellation before migration,
after migration and after returning to the original version at a fresh epoch.

## Run the two fork tests

~~~sh
export STEAM_TEST_ETH_RPC="https://your-archive-node.example"
npm run verify:fork
~~~

Only Anvil writes state. The RPC must serve historical Ethereum blocks and
state. The two tests isolate different parts of the protocol.

**[Browser and Observer](tdx/permissionless/r7-fork.mjs).** The runner starts
two isolated Chromium profiles. The seller signs a quote. The buyer's
extension fetches matching observations, approves the exact amount and
funds escrow. The test replaces the signing node and proves a cancellation
for a full refund. It also tests wallet rejection, ambiguous results and
restarts. A second order exercises migration, an unsigned protected status
and the exact settlement boundary.

The [Rust fixture](tdx/permissionless/observer/src/fork_tests.rs) is the
ignored service test in the default Cargo run. The fork runner starts it
explicitly. Its local HTTPS origin, certificate root, clock and
[prover](tdx/permissionless/observer/src/test_prover.rs) exist only in test
builds. Each read runs TLSNotary MPC-TLS through the
[relay](tdx/permissionless/transport.mjs), including the access-token
redaction. The browser uses disposable wallet accounts and simulated
registration receipts. The actual MetaMask provider is compiled separately.
No real Steam login, TDX hardware, MetaMask confirmation or funds are used.

**[Historical TDX registration](tdx/permissionless/r7-hardware-fork.mjs).**
This test deploys the pinned release and copies its registry runtime to the
empty address bound into two historical journals on Anvil. A constructor
harness points the escrow at that address. The test checks the actual RISC
Zero verifier against [two recorded seals](tdx/evidence/r7-registration.json)
at blocks 26,657,761 and 26,657,786. It checks the first key expiring while
its replacement remains active. Raw TDX captures and platform identifiers
stay private. The seals attest to the historical image only.

## Review the interfaces

| Boundary | Review first | Invariant |
| --- | --- | --- |
| Extension → escrow | [Quote](tdx/permissionless/quote.mjs), [order](tdx/permissionless/extension/order.ts), [receipt](tdx/permissionless/extension/receipt.ts) | Both profiles see the same order. Only finalized logs and matching USDC transfers count. |
| Extension → Observer | [Bridge](tdx/permissionless/extension/bridge.mjs), [client](tdx/permissionless/r7-client.ts), [transport](tdx/permissionless/transport.mjs) | Check deployment, version, order and certificate before disclosing the opening. |
| Observer → escrow | [Parser](tdx/permissionless/observer/src/pending.rs), [outcomes](tdx/permissionless/observer/src/settlement.rs), [encoder](tdx/permissionless/settlement.ts) | Pending and protected outcomes carry no settlement authorization. |
| Registration → order | [Guest](tdx/permissionless/guest/src/main.rs), [registry](src/VerifierRegistry.sol), [escrow](src/R7SteamTradeEscrow.sol) | Replacing a key preserves the version. Changing the version requires two signatures. |

The beta relay checks the pinned TLS certificate and the `R7TLSN01`
preamble before sending an order. A two-byte big-endian length precedes
the JSON request. Each prover streams raw MPC bytes. Each Observer reply
uses two-byte lengths for chunks up to 16 KiB and a zero length to end one
round. A four-byte length precedes the final JSON receipt. Both JSON
messages are capped at 8 KiB. The alpha relay uses a different protocol.

## Model and registration checks

With Java and the TLC jar matching the digest in [check.py](spec/check.py),
run `TLA2TOOLS_JAR=/path/to/tla2tools.jar python3 spec/check.py`.
The bounded R7 model explores 46,330 distinct states. It checks six evidence
outcomes and two joint exits across four epochs. Three expected liveness
counterexamples cover a missing reader, submitter or compatible version.
The model assumes correct observations and abstracts Ethereum finality.

With the RISC Zero guest toolchain installed, run
`cargo +1.95.0 test --locked --manifest-path tdx/permissionless/Cargo.toml`.
The guest ID must match the [profile](tdx/permissionless/boot/r7.json).
The guest verifies an Intel TDX quote with current TCB status, no advisories,
debug disabled and no cached platform keys. It permits SMT and dynamic
platforms. The VM owner ID can vary across boots. The measurement still
includes owner configuration, TD configuration and all four runtime registers.

## Rebuild the Observer image

Use Apple Silicon, uv, Zig 0.14.1, bsdtar, zstd and curl. The
[Ubuntu packages](tdx/permissionless/boot/ubuntu.json) have pinned digests.
If a mirror rotated a package, supply the identical bytes in the cache.

Choose one source tree. For the **unregistered beta.1 candidate**, stay on
the PR branch and run the following command.

~~~sh
set -- --candidate
~~~

For the **measured alpha.15 build**, use a detached worktree instead.

~~~sh
review="$(mktemp -d)/alpha"
git worktree add --detach "$review" 93d3824a75759c11c0761789e635937f8c9e53ad
cd "$review/research/direct-sale-escrow"
set --
~~~

Run these commands in the same shell as the selection above.

~~~sh
u=tdx/permissionless
rustup target add --toolchain 1.95.0 x86_64-unknown-linux-musl
export ZIG="$(uv run --no-project --with ziglang==0.14.1 python -c 'import pathlib,ziglang;print(pathlib.Path(ziglang.__file__).parent/"zig")')"
export CARGO_TARGET_DIR="$(mktemp -d)"
cargo +1.95.0 fetch --locked --manifest-path "$u/observer/Cargo.toml"
sh "$u/boot/build-observer.sh"
uv run --no-project "$u/boot/build.py" "$@" --cache "$CARGO_TARGET_DIR/packages" --fetch \
  --observer "$CARGO_TARGET_DIR/x86_64-unknown-linux-musl/release/tdx-steam-observer" "$CARGO_TARGET_DIR/uki"
~~~

Compare the printed EFI digest with the [beta manifest](tdx/permissionless/boot/beta-image.json)
or the [alpha manifest](tdx/permissionless/boot/r7-image.json) for the selected tree.
The measurement and handoff tools accept only the historical image.
The beta candidate requires fresh TDX evidence, an independently checked
workload, a new registry version and key enrollment before use.
