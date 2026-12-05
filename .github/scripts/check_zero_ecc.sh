#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."
scope=(--workspace)
if (( $# )); then
    if [[ $# != 2 || $1 != --package || -z $2 ]]; then
        echo "Usage: $0 [--package <pkg>]" >&2
        exit 2
    fi
    scope=(--package "$2")
fi

# grep and git grep return 1 for a completed scan with no matches.
reject_matches() {
    local subject=$1 status
    shift
    if "$@" >&2; then
        printf 'Forbidden ECC/RSA dependency or implementation in %s\n' "$subject" >&2
        exit 1
    else
        status=$?
        if (( status != 1 )); then
            printf 'Could not scan %s (exit %d)\n' "$subject" "$status" >&2
            exit "$status"
        fi
    fi
}

if [[ -e xeddsa || -L xeddsa ]]; then
    echo 'Legacy xeddsa path exists' >&2
    exit 1
fi
banned='xeddsa|curve25519-dalek|curve25519-dalek-derive|x25519-dalek|ed25519|ed25519-dalek|fiat-crypto|secp256k1|secp256k1-sys|rsa|p256|p384|p521|k256|sec1|elliptic-curve'
reject_matches Cargo.lock grep -En "^name[[:space:]]*=[[:space:]]*\"($banned)\"[[:space:]]*$" Cargo.lock

for target in all wasm32-unknown-unknown; do
    # Keep Cargo's status independent of grep, including when Cargo emits a partial graph.
    graph=$(cargo tree --offline --locked "${scope[@]}" --all-features --edges all --target="$target" --prefix none)
    if [[ -z $graph ]]; then
        printf 'Empty dependency graph for %s\n' "$target" >&2
        exit 1
    fi
    reject_matches "cargo tree --target=$target" grep -En "^($banned) v[0-9]" <<<"$graph"
done

sources=()
for dir in e2ee_chat_worker/tests e2ee_chat_web; do
    for ext in ts tsx mts cts js jsx mjs cjs; do
        sources+=(":(glob)$dir/**/*.$ext")
    done
done
algorithms='curve25519|x25519|ed25519|xeddsa|montgomery|scalarmult|fe25519|ge25519|ECDSA|ECDH|RSA-PSS|RSA-OAEP|RSASSA-PKCS1-v1_5'
reject_matches 'tracked TypeScript/JavaScript' git grep -aniE "$algorithms" -- "${sources[@]}"
printf 'Verified Cargo.lock, both dependency graphs, and tracked TypeScript/JavaScript (%s).\n' "${scope[*]}"
