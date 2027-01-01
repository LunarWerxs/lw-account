#!/usr/bin/env bash
# Checks formatting, clippy lints, tests, and docs for this Rust project.
# Leaves out builds, installs, and live service calls that need credentials or external systems.
set -uo pipefail
P=0; X=0
t(){ n=$1; shift; echo "== step $n (${SECONDS}s)"; if "$@"; then P=$((P+1)); else echo "== FAILED $n"; X=$((X+1)); fi; }
export CARGO_TERM_COLOR=never CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=line-tables-only
PATH="$HOME/.cargo/bin:$PATH"
TOOLCHAIN=1.100.1
rustup toolchain install "$TOOLCHAIN" --profile minimal --component clippy --component rustfmt || exit 1
export RUSTUP_TOOLCHAIN="$TOOLCHAIN"
cargo fetch --locked || exit 1
t fmt cargo fmt --all --check
t clippy cargo clippy --all-targets --locked -- -D warnings
t test cargo test --locked --no-fail-fast
t doc env RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked
echo "== summary pass=$P fail=$X"
[ "$X" = 0 ]
