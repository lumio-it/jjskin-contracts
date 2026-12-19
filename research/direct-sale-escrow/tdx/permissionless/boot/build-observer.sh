#!/bin/sh
# Requires Rust 1.95.0 (including the musl target) and the Zig 0.14.1 binary.
set -eu
umask 077
cd "$(dirname "$0")/../../.."
: "${CARGO_TARGET_DIR:?set an absolute path for a clean build directory}"
: "${ZIG:?set the absolute path of Zig 0.14.1}"
test "$("$ZIG" version)" = 0.14.1
case "$CARGO_TARGET_DIR" in /*) ;; *) exit 2;; esac
mkdir -p "$CARGO_TARGET_DIR"
export SOURCE_DATE_EPOCH=0 LC_ALL=C TZ=UTC CARGO_INCREMENTAL=0
export CARGO_PROFILE_RELEASE_STRIP=symbols
export CC_x86_64_unknown_linux_musl="$CARGO_TARGET_DIR/cc-linux"
export AR_x86_64_unknown_linux_musl="$CARGO_TARGET_DIR/ar-linux"
cat > "$CC_x86_64_unknown_linux_musl" <<'CC'
#!/bin/sh
# cc-rs injects a Rust target triple which Zig spells differently.
for arg do
    shift
    case "$arg" in --target=x86_64-unknown-linux-musl) ;; *) set -- "$@" "$arg";; esac
done
exec "$ZIG" cc -target x86_64-linux-musl "$@"
CC
printf '%s\n' '#!/bin/sh' 'exec "$ZIG" ar "$@"' > "$AR_x86_64_unknown_linux_musl"
chmod 700 "$CC_x86_64_unknown_linux_musl" "$AR_x86_64_unknown_linux_musl"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$(rustc +1.95.0 --print sysroot)/lib/rustlib/$(rustc +1.95.0 -vV | sed -n 's/^host: //p')/bin/rust-lld"
flags="--remap-path-prefix=$PWD=/src --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$CARGO_TARGET_DIR=/target"
if [ -n "${MUSL_SYSROOT:-}" ]; then flags="$flags --sysroot=$MUSL_SYSROOT"; fi
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="$flags"
cargo +1.95.0 build --locked --offline --release --manifest-path tdx/permissionless/observer/Cargo.toml --target x86_64-unknown-linux-musl
