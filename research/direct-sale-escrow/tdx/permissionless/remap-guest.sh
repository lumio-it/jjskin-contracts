#!/bin/sh
# Invoked by build.rs for RISC Zero guest crates, including dependencies that
# embed file!() in their messages. Never put the operator's home in the image.
set -eu
rustc=$1
shift
exec "$rustc" "$@" \
    "--remap-path-prefix=$TDX_CARGO_HOME=/cargo" \
    "--remap-path-prefix=$TDX_PROJECT=/tdx"
