# Reproducing R7

Run commands from this directory. Use Node 24, npm, OpenSSL, Python 3.11+,
Foundry with solc 0.8.33, and Rust via rustup with toolchain 1.95.0.
An archive-capable Ethereum RPC is optional. No wallet, Steam account,
cloud project or production server is required.

~~~sh
npm ci --ignore-scripts
npx playwright install chromium
npm run verify
~~~

The default run checks the WXT distribution, two TypeScript projects, Rust
TLSNotary exchanges, the signed transaction vectors in three languages,
Solidity, and the boot tooling. The
[shared vectors](test/r7-vectors.json) cover delivery, reversal, cancellation,
decline, expiry and Steam Guard cancellation at the initial version, after
migration and after returning to the original version at a fresh epoch.

## Ethereum fork

~~~sh
export STEAM_TEST_ETH_RPC="https://your-archive-node.example"
npm run verify:fork
~~~

Only Anvil writes state. The browser test uses temporary Chromium profiles
and local keys. The historical registration test deploys the pinned release,
copies its registry runtime to the empty registry address bound into the
two historical journals on Anvil, then uses a constructor harness to point
the escrow at that address. It checks the actual RISC Zero verifier and
the two [recorded seals](tdx/evidence/r7-registration.json) at blocks
26,657,761 and 26,657,786. It also checks that one key can expire while its
replacement stays active. The replay establishes neither current eligibility
nor production deployment. Raw TDX captures and platform identifiers stay private.

## Optional checks

* With the RISC Zero guest toolchain installed, run
  `cargo +1.95.0 test --locked --manifest-path tdx/permissionless/Cargo.toml`.
  The rebuilt guest ID must match the [review profile](tdx/permissionless/boot/r7.json).
* With Java and the TLC jar matching the SHA-256 in [check.py](spec/check.py),
  run `TLA2TOOLS_JAR=/path/to/tla2tools.jar python3 spec/check.py`.
  The bounded model includes explicit counterexamples when readers, submitters
  or compatible versions disappear. It does not model TLS, Ethereum finality
  or the correctness of Steam's responses.

## Reproduce the measured Observer

The historical build used Apple Silicon, uv, Zig 0.14.1, bsdtar, zstd and curl.
The Ubuntu package digests are [pinned](tdx/permissionless/boot/ubuntu.json).
If a mirror has rotated a package, supply the identical bytes in the cache.

~~~sh
u=tdx/permissionless
rustup target add --toolchain 1.95.0 x86_64-unknown-linux-musl
export ZIG="$(uv run --no-project --with ziglang==0.14.1 python -c 'import pathlib,ziglang;print(pathlib.Path(ziglang.__file__).parent/"zig")')"
export CARGO_TARGET_DIR="$(mktemp -d)"
cargo +1.95.0 fetch --locked --manifest-path "$u/observer/Cargo.toml"
sh "$u/boot/build-observer.sh"
uv run --no-project "$u/boot/build.py" --cache "$CARGO_TARGET_DIR/packages" --fetch \
  --observer "$CARGO_TARGET_DIR/x86_64-unknown-linux-musl/release/tdx-steam-observer" "$CARGO_TARGET_DIR/uki"
uv run --no-project "$u/boot/measure.py" "$CARGO_TARGET_DIR/uki/BOOTX64.EFI"
~~~

Matching the binary and EFI digests reproduces the image. New hardware
requires fresh attestation, an independently checked workload and registration.
