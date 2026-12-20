The E2EE chat server as a [Cloudflare Worker](https://developers.cloudflare.com/workers/languages/rust/), with the [web client](../e2ee_chat_web) as its static assets.

- **Pure-PQC v3 Wire Services**: The Worker accepts protobuf Connect requests at `POST /<service>/<method>` with CORS enabled for `handshake.v3.HandshakeService` (9 RPCs, including `GetOwnStateV3`), `mailbox.v3.MailboxService` (5 RPCs), and `attachment.v1.AttachmentService` (4 RPCs), with zero elliptic-curve or RSA cryptography anywhere in the crate or dependency graph. The Front Worker stays sub-millisecond — enforcing cookie auth, Origin/CSRF checks, GA `[[ratelimits]]`, single-source per-route `max_body` caps from [`protocol`](../protocol) (`1 KiB` on `GetServerInfoV3` up to `256 KiB` on `PublishV3`/`RefillPrekeysV3`, `96 KiB` on `PushV3`, `32 KiB` on `SendInitialV3`), and cheap 32-byte `AccountId` extraction — while delegating **all** `SLH-DSA-SHA2-256f`, `ML-DSA-87`, and `HMAC-SHA512` cryptographic verification into the target account's `IdentityV3` Durable Object (30 s DO CPU budget).
- **Durable Objects (`IdentityV3` & `AttachmentV2`)**: Each 32-byte `account_id` owns an `IdentityV3` Durable Object (`SCHEMA_V8`, transactional upgrade from v7 and fail-closed on version mismatch) storing:
  - Its active `SLH-DSA-SHA2-256f` delegation certificate (`identity_cert`), 35-day `superseded_certs` retention for graceful operational-key rotations (`compromise_revoke = false`, dropped immediately on `compromise_revoke = true`), owner recovery receipts (`mutation_receipts` and `active_cert_receipt`), and in-memory `CertVerifyCache` for idempotent `PublishV3` retries (always rechecking freshness).
  - Its `ML-DSA-87` signed capability manifest (`manifest`), RFC 9162 `SHA-512` Merkle `ML-KEM-1024` OPK batches (`opk_batches` with immutable `leaf_hashes`, chunked `opk_leaves`, persistent `max_batch_id` surviving batch exhaustion, and rolling `claim_timestamps` for at most 32 OPK pops per hour).
  - Its byte-budgeted handshake inbox (`inbox_v3`, 30-day TTL, selecting rows strictly within `min(max_bytes, 1 MiB)` before marking `listed = 1`, plus `acked_initial_v3` idempotency tombstones).
  - Recipient-versioned 64-byte `SHA-512` write-token grants (`peer_grants`, `write_tokens`, and durable `revoked_token_floors`), unified sealed-sender-lite inline mailbox queue (`mailbox_v3`, zero R2 dependency, charging full `carried_initial` bytes against per-peer and per-recipient quotas), and `dedup` / `dedup_counts` idempotency tombstones.
  - `AttachmentV2` per attachment stores chunk metadata and `SHA-256` upload/delete token hashes; **R2** keeps **only** encrypted attachment chunks under opaque `v2/attachments/<id>/<index>` keys — zero message bodies and zero account IDs live in R2.
- **Notifications (`notify.v3`)**: Clients connect to `GET /notifications` offering `Sec-WebSocket-Protocol: e2ee-notify.v3, notify.v3.<base64url_nopad(SubscribeRequest)>` (or `notify.v3, notify.v3.<...>`), authenticated 0-RTT with `HMAC-SHA512` under the account's private 32-byte `notify_key` and `notify_key_gen`. The Front Worker checks `Origin`, `WS_RATE_LIMITER`, the sign-in cookie, and header/decoded bounds (`<= 2,560 B` header, `<= 1,536 B` decoded), strips `Cookie`/`Sec-WebSocket-Protocol`/internal headers, and forwards to `IdentityV3`. Inside `IdentityV3`, unknown accounts fail with `401` without allocating SQLite schema; valid MACs are recorded in `ws_replay` through `timestamp + skew` (256-entry cap rejecting overflow without evicting live entries), hibernated sockets are tagged with `notify_key_gen` (`101` echoing only the clean subprotocol name), and rotating `notify_key` via `PublishV3` immediately sends `Notification::notify_key_rotated` and closes old-generation hibernated sockets (`1008`).
- **Sign-in & Rate Limiting**: Writes require a signed `__Host-e2ee-chat` cookie (`HttpOnly`, `Secure`, `SameSite=Strict`), parsed with a 4 KiB header cap and strict duplicate-cookie rejection: `PublishV3`, `RefillPrekeysV3`, `ClaimBundleV3`, `SendInitialV3`, `PushV3`, `StartUpload`, `PutChunk`, `POST /ice`, and `GET /notifications` (when `PASSWORD` is configured). Signed recipient/owner read-and-manage RPCs (`GetOwnStateV3`, `FetchSignedV3`, `AckMessagesV3`, `RegisterWriteTokenV3`, `RevokeWriteTokenV3`, `ListInitialMessagesV3`, `AckInitialMessagesV3`), `GetServerInfoV3`, `GetManifestV3`, `GetChunk`, and `DeleteAttachment` do not require a sign-in cookie. Five GA `[[ratelimits]]` bindings protect ingress before DO routing:
  - `AUTH_RATE_LIMITER` (`20 / 60s`): `POST /auth/password` (`429` + `Retry-After: 60`, before body read, backed by isolate-local failure tracking and 1–5 s wrong-password backoff).
  - `WS_RATE_LIMITER` (`30 / 60s`): `GET /notifications` (`429` + `Retry-After: 60`, keyed by normalized IP + hashed cookie tag).
  - `HANDSHAKE_RATE_LIMITER` (`30 / 60s`): `ClaimBundleV3` and `SendInitialV3` (Connect `Code::Unavailable` / HTTP `503` JSON + `Retry-After: 60`).
  - `UPLOAD_RATE_LIMITER` (`30 / 60s`): `StartUpload` (Connect `Code::Unavailable` / HTTP `503` JSON + `Retry-After: 60`).
  - `ICE_RATE_LIMITER` (`20 / 60s`): `POST /ice` (`429` + `Retry-After: 60`, keyed by normalized IP + hashed cookie tag).
  - A per-isolate `LargeBodyPermit` caps concurrent `PutChunk`, `GetChunk`, `FetchSignedV3`, and `ListInitialMessagesV3` calls at 4 (acquired before reading the body, returning Connect `Code::Unavailable` `503` + `Retry-After: 1`).
  - **Operational caveats**: Cloudflare `[[ratelimits]]` counters are **per-colo and eventually consistent**, so operators **MUST** use a high-entropy random `PASSWORD` (`>= 128` bits, e.g. `openssl rand -base64 24`, never a weak passphrase) and pair with [Cloudflare WAF Rate Limiting rules](https://developers.cloudflare.com/waf/rate-limiting-rules/) for global cross-colo enforcement. When `PASSWORD` is configured, `check_rate_limit` fails **closed** uniformly on missing/misconfigured bindings, runtime throws/rejections, or malformed outcomes.
- **Stateless ICE Credentials (`POST /ice`)**: Same-origin, cookie-authenticated, rate-limited endpoint returning `{ "iceServers": [...], "relayAvailable": <bool>, "ttl": <secs> }` with `Cache-Control: no-store` and `Pragma: no-cache`. Keeps the Worker 100% zero-knowledge about calls (no `account_id`, peer, or `call_id` parameters; no Durable Object or SQLite state). All ICE variables/secrets are optional — in remote deployments, set them as **Cloudflare Secrets** (`secret_text` / Dashboard **Type: Secret**, not plain-text Variables) so `cf deploy` preserves them automatically (`keepSecrets: true`) without hardcoding deployment values in `cloudflare.config.ts`:
  - **Cloudflare Realtime TURN**: set `TURN_KEY_ID` and `TURN_API_TOKEN` as Secrets to mint short-lived credentials from Cloudflare Realtime TURN (`relayAvailable: true`).
  - **Self-hosted coturn**: set `TURN_URLS` (comma-separated `turn:`/`turns:` URIs) and `TURN_SECRET` as Secrets to mint ephemeral `HMAC-SHA1` credentials (`username = "<expiry>:<16-byte-random-hex>"`, `relayAvailable: true`).
  - **STUN**: set `STUN_URLS` (comma-separated `stun:`/`stuns:` URIs) standalone or alongside TURN.
  - **TTL**: set `TURN_TTL_SECONDS` (default `3600`, clamped to `60..=86400`).
  - When none are configured (local dev / E2E), returns `200 OK` with `{ "iceServers": [], "relayAvailable": false, "ttl": 3600 }`.
- **Retention**: `IdentityV3`'s alarm is purely synchronous local SQLite + WebSocket cleanup (zero R2 calls), expiring unread mailbox messages after `RETENTION_DAYS` (default 30) and inbox initial messages after 30 days, superseded delegation certificates after 35 days, deduplication tombstones and zeroed `dedup_counts` rows after 24 hours, empty revoked `peer_grants` tombstones after `REVOCATION_TOMBSTONE_TTL_MS` (11 minutes), `ws_replay` keys past their skew window, and expired WebSocket sessions. `AttachmentV2`'s alarm deletes chunks from R2 and wipes DO storage after `FILE_RETENTION_DAYS` (90), retrying hourly on transient R2 failure.
- Responses carry the server's time in `Date`, plus `nosniff`, `no-store`, and `no-referrer`. Static web client files are served before the Worker runs with the security headers of `e2ee_chat_web/_headers`.

# Run it locally

Needs the `wasm32-unknown-unknown` target, [trunk](https://trunkrs.dev) and [worker-build](https://crates.io/crates/worker-build) (`cargo install trunk worker-build`), Node.js (>=22.23 / >=24.22 / >=26.12) for the Cloudflare `cf` CLI, and clang with its WebAssembly target and `llvm-ar`, for the grammars of the web client's code previews.

```sh
cd e2ee_chat_worker
npm install
printf 'PASSWORD="%s"\nAUTH_KEY="%s"\n' "$(openssl rand -base64 24)" "$(openssl rand -base64 32)" > .dev.vars
npx cf dev
```

`.dev.vars` holds the local secrets for `cf dev` (git ignores it); no TURN credentials are required in local dev (`POST /ice` returns `relayAvailable: false` and calls fall back to direct local P2P). To test real TURN locally, add `TURN_KEY_ID`/`TURN_API_TOKEN` (or `TURN_URLS`/`TURN_SECRET`) to `.dev.vars` and run `npx cf dev --mode turn-cloudflare`, `npx cf dev --mode turn-coturn`, or `npx cf dev --mode turn-all`. The objects create their tables themselves.

# Deploy

`cloudflare.config.ts` sets `workersDev: false` and intentionally keeps personal domains, `TURN_KEY_ID`, and secrets out of the public config file.

- **Custom domain**: attach your Custom Domain in the Cloudflare Dashboard (**Workers & Pages → `e2ee-chat` → Settings → Domains & Routes → Add → Custom domain**, preserved across `cf deploy` because `domains` is omitted), or pass `CHAT_DOMAIN=chat.example.com` when running `npx cf deploy`.
- **Secrets (important)**: `cf deploy` preserves remote **Cloudflare Secrets** (`keepSecrets: true`, `secret_text`), drops undeclared plain-text Dashboard variables (`keepVars: false`), and does **not** upload `.dev.vars` unless `--secrets-file` is passed. Configure `PASSWORD`, `AUTH_KEY`, and any optional `TURN_KEY_ID`, `TURN_API_TOKEN` (or `TURN_KEY_API_TOKEN`), `TURN_TTL_SECONDS`, `TURN_URLS`, `TURN_SECRET`, `STUN_URLS`, or `SERVER_ID` as **Secrets** (Dashboard **Type: Secret** or `cf workers secrets update ... --type secret_text`). If `SERVER_ID` is omitted, it defaults to the request's origin. If only one half of a TURN pair is present, `POST /ice` fails closed with HTTP `500` instead of silently downgrading to direct P2P. To verify at deploy time that your remote TURN secrets are present, deploy with `npx cf deploy --mode turn-cloudflare` (or `--mode turn-coturn` / `--mode turn-all`).

First deploy (creates the R2 bucket, uploads initial required + optional secrets in one step, and deletes the temporary file):

```sh
npx cf auth login
npx cf r2 buckets create --name e2ee-chat
npx cf r2 buckets lifecycle replace e2ee-chat --rules '[{"id":"attachments-v2","enabled":true,"conditions":{"prefix":"v2/attachments/"},"deleteObjectsTransition":{"condition":{"type":"Age","maxAge":8380800}}}]'
SECRETS_FILE="$(mktemp)"
chmod 600 "$SECRETS_FILE"
cat > "$SECRETS_FILE" <<EOF
PASSWORD=$(openssl rand -base64 24)
AUTH_KEY=$(openssl rand -base64 32)
# Optional Cloudflare Realtime TURN (remove if not configuring TURN yet):
# TURN_KEY_ID=<your-realtime-turn-key-id>
# TURN_API_TOKEN=<your-realtime-turn-api-token>
# Optional canonical host pin (defaults to request origin):
# SERVER_ID=chat.example.com
EOF
npx cf deploy --secrets-file "$SECRETS_FILE"
rm -f "$SECRETS_FILE"
```

After the Worker exists, subsequent deploys are simply `npx cf deploy` (all remote Secrets and Dashboard Custom Domains are preserved automatically). Add or rotate individual secrets at any time via the Dashboard (**Type: Secret**) or:

```sh
npx cf workers secrets update TURN_KEY_ID --worker e2ee-chat --type secret_text --text "<your-turn-key-id>"
npx cf workers secrets update TURN_API_TOKEN --worker e2ee-chat --type secret_text --text "<your-turn-api-token>"
```

Without both `PASSWORD` and `AUTH_KEY`, nobody can sign in, so nobody can use the server. Keep the `v2/attachments/` R2 lifecycle rule at least `FILE_RETENTION_DAYS + 7` (97 days / 8,380,800 s by default) so orphaned chunks from failed alarms are garbage-collected safely after DO expiry. Changing `AUTH_KEY` signs everyone out.

## Upgrading from v2 (`IdentityV2`) to Pure-PQC v3 (`IdentityV3`)

`cloudflare.config.ts` declares `IdentityV3` and `AttachmentV2` under `worker.exports` (`storage: "sqlite"`) along with the `IdentityV2` deleted tombstone (`state: "deleted"`), which creates `IdentityV3` and cleanly deletes the legacy `IdentityV2` Durable Object class while preserving `AttachmentV2` and R2 attachment objects intact.

# Limits

The v3 servers' default limits apply: up to 64 `ML-KEM-1024` OPKs per RFC 9162 Merkle batch (1,024 live OPKs across 16 batches per active generation), 32 OPK-consuming claims/hour per recipient, 100 initial messages waiting per inbox (up to 24 KiB each, listed within `min(max_bytes, 1 MiB)`), inline `PushV3` envelopes up to 64 KiB + optional carried initial up to 24 KiB (`96 KiB` wire body), `FetchSignedV3` pages up to 100 messages or 1 MiB, up to 4,096 authorized peers per recipient (4 grants/peer preserving the pinned active grant), up to 2,000 messages / 64 MiB per peer and 256 MiB total per recipient, 256 live `ws_replay` nonces per account, and attachments of up to 50 chunks of 2 MiB each. Request bodies over each procedure's `max_body` are refused as soon as they grow past it.

# Storage conformance & automated tests

From the repository root, install Node dependencies once and run the canonical Worker integration and conformance harness:

```sh
npm --prefix e2ee_chat_worker ci
./.github/scripts/worker-test.sh
```

To run the manual `/conformance` endpoint locally against a fresh temporary persistence directory with an explicit test token:

```sh
cd e2ee_chat_worker
CONFORMANCE_TOKEN="$(openssl rand -hex 32)"
PERSIST_DIR="$(mktemp -d)"
printf 'CONFORMANCE_TOKEN=%s\n' "$CONFORMANCE_TOKEN"
worker-build --dev --features conformance
npx cf dev --mode test -- --persist-to "$PERSIST_DIR" --var "CONFORMANCE_TOKEN:$CONFORMANCE_TOKEN" --no-bundle
# In another shell, export the printed token value first:
# CONFORMANCE_TOKEN="<printed-token>"
# curl -X POST -H "Authorization: Bearer $CONFORMANCE_TOKEN" http://localhost:8787/conformance
```

`POST /conformance` (and the test-only `POST /conformance/pqc` fixture helper) strictly require a matching `CONFORMANCE_TOKEN` secret (`Authorization: Bearer <token>` or `X-Conformance-Token: <token>`) — a regular sign-in cookie is never accepted. `--mode test` disables production asset bundling; never deploy `--features conformance`.
