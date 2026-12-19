#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
case "${1:-local}" in
  local) unset STEAM_TEST_ETH_RPC ;;
  fork)
    : "${STEAM_TEST_ETH_RPC:?Set a read-only Ethereum archive RPC for Anvil}"
    export STEAM_TEST_ETH_BLOCK=26657095 ;;
  *) echo 'Usage: check-r7.sh [local|fork]' >&2; exit 2 ;;
esac
unset WRITE_TDX_FIXTURES INLINE_EXTENSION_DIR R7_UI_DIR JJSKIN_GUIDED
npm run check
node_modules/.bin/tsc --noEmit -p tdx/permissionless/tsconfig.json
node --test tdx/permissionless/*.test.mjs test/steam.test.mjs
python3 -m unittest discover -s tdx/permissionless/boot
python3 -m unittest discover -s tdx/permissionless -p test_prepare.py
cargo +1.95.0 test --locked --manifest-path tdx/permissionless/observer/Cargo.toml
forge test --root . --fuzz-runs 512 --fuzz-seed 0x77
node --test test/contract-interface.mjs
if [ "${1:-local}" = fork ]; then
  node --test --test-concurrency=1 tdx/permissionless/r7-hardware-fork.mjs tdx/permissionless/r7-fork.mjs
fi
