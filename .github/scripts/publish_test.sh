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

run .github/scripts/check_zero_ecc.sh --package "$crate"

run cargo clippy --locked --no-default-features --all-targets -p "$crate" -- -D warnings
run cargo clippy --locked --all-features --all-targets -p "$crate" -- -D warnings
run cargo test --locked --no-default-features -p "$crate"
run cargo test --locked --all-features -p "$crate"
run env RUSTDOCFLAGS='-D warnings' cargo doc --locked --no-deps --all-features -p "$crate"
run cargo publish --locked -p "$crate" --dry-run
