#!/usr/bin/env bash
set -euo pipefail

export TERM="${TERM:-xterm-256color}"

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
    echo "Usage: $0 <crate-name>" >&2
    exit 2
fi

crate="$1"

YELLOW=""
RESET=""
if command -v tput >/dev/null 2>&1; then
    YELLOW="$(tput setaf 3 || true)"
    RESET="$(tput sgr0 || true)"
fi

run() {
    printf '%s%s%s\n' "$YELLOW" "$*" "$RESET"
    "$@"
    echo
}

run cargo fetch --locked

# Enforce zero ECC / RSA in the published crate's dependency tree (native + wasm32).
banned_crates='xeddsa|curve25519-dalek|curve25519-dalek-derive|x25519-dalek|ed25519|ed25519-dalek|fiat-crypto|rsa|p256|p384|p521|k256|sec1|elliptic-curve'
if cargo tree --locked -p "$crate" --all-features --edges all --target=all \
    | grep -En "(^|[^a-zA-Z0-9_-])(${banned_crates}) v[0-9]" >&2; then
    printf 'publish_test.sh: banned ECC/RSA crate found in dependency tree of %s\n' "$crate" >&2
    exit 1
fi

run cargo clippy --locked --no-default-features --all-targets -p "$crate" -- -D warnings
run cargo clippy --locked --all-features --all-targets -p "$crate" -- -D warnings
run cargo test --locked --no-default-features -p "$crate"
run cargo test --locked --all-features -p "$crate"
run env RUSTDOCFLAGS='-D warnings' cargo doc --locked --no-deps --all-features -p "$crate"
run cargo publish --locked -p "$crate" --dry-run
