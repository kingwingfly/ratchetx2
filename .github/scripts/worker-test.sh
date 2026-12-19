#!/usr/bin/env bash
set -euo pipefail

export TERM="${TERM:-xterm-256color}"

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

REPO_ROOT="$(
    CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." &&
    pwd -P
)"
cd -- "$REPO_ROOT/e2ee_chat_worker"

# 1. Production build check (never includes `--features conformance`).
run worker-build --release
if diagnostic=$(cargo check --color never --offline --locked --release --target wasm32-unknown-unknown --features conformance 2>&1); then
    echo 'Release build unexpectedly accepted the conformance feature' >&2
    exit 1
fi
if ! grep -Fxq 'error: e2ee_chat_worker feature `conformance` must never be enabled in release builds' <<<"$diagnostic"; then
    printf '%s\n' "$diagnostic" >&2
    exit 1
fi

# 2. Tier 2 real `workerd` integration & storage conformance suite.
run worker-build --dev --features conformance
if [ ! -x node_modules/.bin/vitest ] || [ ! -x node_modules/.bin/cf ]; then
    run npm ci
fi
export CF_SEND_TELEMETRY="${CF_SEND_TELEMETRY:-false}"
run npm run test:workerd
