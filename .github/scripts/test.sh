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

REPO_ROOT="$(
    CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." &&
    pwd -P
)"
cd -- "$REPO_ROOT"

run cargo fetch --locked
run .github/scripts/check_zero_ecc.sh
run cargo fmt --all -- --check
run cargo clippy --locked --all-features --all-targets -- -D warnings

# Each optional feature must build on its own too without dev-dependency feature unification.
# Check each library individually with `--lib --no-default-features` so hidden feature leaks fail CI.
run cargo clippy --locked --lib --no-default-features -p ratchetx2 -- -D warnings
run cargo clippy --locked --lib --no-default-features --features serde -p ratchetx2 -- -D warnings
run cargo clippy --locked --lib --no-default-features --features prost -p ratchetx2 -- -D warnings
run cargo clippy --locked --lib --no-default-features -p pq_identity -- -D warnings
run cargo clippy --locked --lib --no-default-features --features serde -p pq_identity -- -D warnings
run cargo clippy --locked --lib --no-default-features --features kat -p pq_identity -- -D warnings
run cargo clippy --locked --lib --no-default-features -p x3dh -- -D warnings
run cargo clippy --locked --lib --no-default-features --features serde -p x3dh -- -D warnings
run cargo clippy --locked --lib --no-default-features --features prost -p x3dh -- -D warnings
run cargo clippy --locked --lib --no-default-features --features protox -p party -- -D warnings
run cargo clippy --locked --lib --no-default-features --features protox,serde -p party -- -D warnings
run cargo clippy --locked --lib --no-default-features --features protox,prost -p party -- -D warnings
run cargo clippy --locked --lib --no-default-features -p storage -- -D warnings
run cargo clippy --locked --lib --no-default-features --features memory -p storage -- -D warnings
run cargo clippy --locked --lib --no-default-features --features serde -p storage -- -D warnings
run cargo clippy --locked --lib --no-default-features --features testing -p storage -- -D warnings
run cargo clippy --locked --lib --no-default-features --features protox -p protocol -- -D warnings
run cargo clippy --locked --lib --no-default-features --features protox,serde -p protocol -- -D warnings
run cargo clippy --locked --lib --no-default-features --features protox,server -p protocol -- -D warnings
run cargo clippy --locked --lib --no-default-features --features protox,connect -p protocol -- -D warnings
run cargo clippy --locked --lib --no-default-features --features protox -p session -- -D warnings
run cargo clippy --locked --lib --no-default-features --features protox,serde -p session -- -D warnings
run cargo clippy --locked --lib --no-default-features --features protox,prost -p session -- -D warnings
run cargo clippy --locked --lib --no-default-features --features protox,connect -p session -- -D warnings
if command -v protoc >/dev/null 2>&1; then
    run cargo clippy --locked --lib --no-default-features --features prost-protoc -p x3dh -- -D warnings
    run cargo clippy --locked --lib --no-default-features -p party -- -D warnings
    run cargo clippy --locked --lib --no-default-features -p protocol -- -D warnings
    run cargo clippy --locked --lib --no-default-features -p session -- -D warnings
    run cargo clippy --locked --lib --no-default-features --features prost -p session -- -D warnings
fi

# Workspace-level test-target feature checks as well.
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
run cargo clippy --locked --target wasm32-unknown-unknown --all-targets -p e2ee_chat_kdf -p e2ee_chat_signer -- -D warnings
run cargo clippy --locked --target wasm32-unknown-unknown -p e2ee_chat_web -- -D warnings
run cargo clippy --locked --target wasm32-unknown-unknown --all-targets -p e2ee_chat_worker -- -D warnings
run cargo clippy --locked --target wasm32-unknown-unknown --all-targets --features conformance -p e2ee_chat_worker -- -D warnings

# Preview library feature isolation and workers for WebAssembly.
run cargo clippy --locked --target wasm32-unknown-unknown --no-default-features -p e2ee_chat_preview -- -D warnings
run cargo clippy --locked --target wasm32-unknown-unknown --features rpc -p e2ee_chat_preview -- -D warnings
# The previews' workers, each with its features only, as the web client's trunk build compiles them.
run cargo clippy --locked --target wasm32-unknown-unknown --features pdf,worker --bins -p e2ee_chat_preview -- -D warnings
run cargo clippy --locked --target wasm32-unknown-unknown --features audio,worker --bins -p e2ee_chat_preview -- -D warnings
run cargo clippy --locked --target wasm32-unknown-unknown --features search,worker --bins -p e2ee_chat_preview -- -D warnings
run cargo clippy --locked --target wasm32-unknown-unknown --features diagram,worker --bins -p e2ee_chat_preview -- -D warnings
run cargo clippy --locked --target wasm32-unknown-unknown --no-default-features --features markdown,worker -p e2ee_chat_preview -- -D warnings
run cargo clippy --locked --target wasm32-unknown-unknown --no-default-features --features code-web,worker --bin preview_code_web -p e2ee_chat_preview -- -D warnings
run cargo clippy --locked --target wasm32-unknown-unknown --no-default-features --features code-systems,worker --bin preview_code_systems -p e2ee_chat_preview -- -D warnings
run cargo clippy --locked --target wasm32-unknown-unknown --no-default-features --features code-apps,worker --bin preview_code_apps -p e2ee_chat_preview -- -D warnings
run cargo clippy --locked --target wasm32-unknown-unknown --no-default-features --features code-scripts,worker --bin preview_code_scripts -p e2ee_chat_preview -- -D warnings

# When a browser WebDriver (CHROMEDRIVER) and wasm-bindgen-test-runner are present (e.g. local
# verification runs), also run `e2ee_chat_kdf` and `e2ee_chat_signer` headless browser suites here.
# (CI also runs them unconditionally in `.github/scripts/e2e.sh` alongside the other wasm suites.)
if [ -n "${CHROMEDRIVER:-}" ] && command -v wasm-bindgen-test-runner >/dev/null 2>&1; then
    run env CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
        cargo test --locked --target wasm32-unknown-unknown -p e2ee_chat_kdf --test wasm_wire
    run env CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
        cargo test --locked --target wasm32-unknown-unknown -p e2ee_chat_signer --test wasm_bench
fi
