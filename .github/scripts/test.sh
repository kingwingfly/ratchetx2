#!/usr/bin/env bash
set -euo pipefail

export TERM="${TERM:-xterm-256color}"

LIBS=(-p ratchetx2 -p pq_identity -p x3dh -p party -p storage -p protocol -p session)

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

# Permanent zero-ECC / zero-RSA CI ban:
# Enforces that NIST Category-5 pure-PQC stays completely free of elliptic-curve and RSA crates
# or handwritten TS ECC signers across normal, build, and dev dependencies on native & wasm32.
check_zero_ecc_and_rsa() {
    local banned_crates='xeddsa|curve25519-dalek|curve25519-dalek-derive|x25519-dalek|ed25519|ed25519-dalek|fiat-crypto|rsa|p256|p384|p521|k256|sec1|elliptic-curve'

    if [ -e xeddsa ]; then
        printf 'zero-ECC ban failed: legacy xeddsa/ directory still exists\n' >&2
        exit 1
    fi

    if grep -En "^name = \"(${banned_crates})\"$" Cargo.lock >&2; then
        printf 'zero-ECC/RSA ban failed: banned crate found in Cargo.lock\n' >&2
        exit 1
    fi

    local tree_all
    tree_all="$(cargo tree --locked --workspace --all-features --edges all --target=all)"
    if printf '%s\n' "$tree_all" | grep -En "(^|[^a-zA-Z0-9_-])(${banned_crates}) v[0-9]" >&2; then
        printf 'zero-ECC/RSA ban failed: banned crate found in cargo tree (--target=all)\n' >&2
        exit 1
    fi

    local tree_wasm
    tree_wasm="$(cargo tree --locked --workspace --all-features --edges all --target=wasm32-unknown-unknown)"
    if printf '%s\n' "$tree_wasm" | grep -En "(^|[^a-zA-Z0-9_-])(${banned_crates}) v[0-9]" >&2; then
        printf 'zero-ECC/RSA ban failed: banned crate found in cargo tree (wasm32-unknown-unknown)\n' >&2
        exit 1
    fi

    local ts_ecc_pattern='curve25519|x25519|ed25519|xeddsa|montgomery|scalarmult|fe25519|ge25519'
    if grep -rnEi --exclude-dir=node_modules --exclude-dir=playwright-report --exclude-dir=test-results \
        "$ts_ecc_pattern" e2ee_chat_worker/tests e2ee_chat_web/e2e >&2; then
        printf 'zero-ECC ban failed: Curve25519/XEdDSA reference found in TypeScript tests\n' >&2
        exit 1
    fi

    printf 'Verified zero-ECC / zero-RSA posture across Cargo.lock, cargo tree (native + wasm32), and TS test suites.\n'
}

run cargo fetch --locked
run check_zero_ecc_and_rsa
run cargo fmt --all -- --check
run cargo clippy --locked --all-features --all-targets -- -D warnings

# Each optional feature must build on its own too. Without protox, protoc compiles the protos.
run cargo clippy --locked --all-targets --no-default-features "${LIBS[@]}" -- -D warnings
run cargo clippy --locked --all-targets --features serde "${LIBS[@]}" -- -D warnings
run cargo clippy --locked --all-targets --features prost -p ratchetx2 -p x3dh -p party -p session -- -D warnings
run cargo clippy --locked --all-targets --features server -p protocol -- -D warnings
run cargo clippy --locked --all-targets --features connect -p protocol -p session -- -D warnings

# Preview library feature isolation on host.
run cargo clippy --locked --all-targets --no-default-features -p e2ee_chat_preview -- -D warnings
run cargo clippy --locked --all-targets --features rpc -p e2ee_chat_preview -- -D warnings

# Full workspace host unit & integration tests (including pq_identity, e2ee_chat_signer, ratchetx2,
# x3dh, party, storage, protocol, session, e2ee_chat_worker, e2ee_chat_web, e2ee_chat_preview, e2ee_chat_kdf).
run cargo test --locked --all-features

# Persistence feature matrix (prost & serde isolation).
run cargo test --locked --features prost -p ratchetx2 -p x3dh -p party -p session
run cargo test --locked --features serde "${LIBS[@]}"

run env RUSTDOCFLAGS='-D warnings' cargo doc --locked --no-deps "${LIBS[@]}"
run env RUSTDOCFLAGS='-D warnings' cargo doc --locked --no-deps --all-features "${LIBS[@]}"

# The libraries must keep building for the browser. This only checks (no linking), so
# getrandom's "custom" backend stands in for the wasm_js backend an app would enable.
run env RUSTFLAGS='--cfg getrandom_backend="custom"' cargo check --locked --target wasm32-unknown-unknown "${LIBS[@]}"
run env RUSTFLAGS='--cfg getrandom_backend="custom"' cargo check --locked --target wasm32-unknown-unknown --features server,serde,connect -p protocol
run env RUSTFLAGS='--cfg getrandom_backend="custom"' cargo check --locked --target wasm32-unknown-unknown --features serde,prost -p session

# The web client, ephemeral KDF & O3 SLH-DSA signer workers, and Cloudflare Worker, which enable
# the wasm_js backend themselves.
run cargo clippy --locked --target wasm32-unknown-unknown -p e2ee_chat_kdf -p e2ee_chat_signer -- -D warnings
run cargo clippy --locked --target wasm32-unknown-unknown --all-targets -p e2ee_chat_signer -- -D warnings
run cargo clippy --locked --target wasm32-unknown-unknown -p e2ee_chat_web -p e2ee_chat_worker -- -D warnings
run cargo clippy --locked --target wasm32-unknown-unknown --features conformance -p e2ee_chat_worker -- -D warnings

# Preview library feature isolation and workers for WebAssembly.
run cargo clippy --locked --target wasm32-unknown-unknown --no-default-features -p e2ee_chat_preview -- -D warnings
run cargo clippy --locked --target wasm32-unknown-unknown --features rpc -p e2ee_chat_preview -- -D warnings
# The previews' workers, each with its features only, as the web client's trunk build compiles them.
run cargo clippy --locked --target wasm32-unknown-unknown --features pdf,worker --bins -p e2ee_chat_preview -- -D warnings
run cargo clippy --locked --target wasm32-unknown-unknown --features audio,worker --bins -p e2ee_chat_preview -- -D warnings
run cargo clippy --locked --target wasm32-unknown-unknown --features search,worker --bins -p e2ee_chat_preview -- -D warnings
run cargo clippy --locked --target wasm32-unknown-unknown --features diagram,worker --bins -p e2ee_chat_preview -- -D warnings
run cargo clippy --locked --target wasm32-unknown-unknown --no-default-features --features markdown,worker -p e2ee_chat_preview -- -D warnings
run cargo clippy --locked --target wasm32-unknown-unknown --features code,worker --bins -p e2ee_chat_preview -- -D warnings

# When a browser WebDriver (CHROMEDRIVER) and wasm-bindgen-test-runner are present (e.g. local
# verification runs), also run `e2ee_chat_signer`'s headless browser KAT & zeroing suite here.
# (CI also runs it unconditionally in `.github/scripts/e2e.sh` alongside the other wasm suites.)
if [ -n "${CHROMEDRIVER:-}" ] && command -v wasm-bindgen-test-runner >/dev/null 2>&1; then
    run env CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
        cargo test --locked --target wasm32-unknown-unknown -p e2ee_chat_signer --test wasm_bench
fi
