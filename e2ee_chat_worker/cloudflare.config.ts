import { bindings, defineConfig, exports } from "cf/config";

const entrypoint = "./build/worker/shim.mjs";

export default defineConfig(({ mode }) => {
  const isTest = mode === "test";
  const enableCloudflareTurn = mode === "turn-cloudflare" || mode === "turn-all";
  const enableCoturn = mode === "turn-coturn" || mode === "turn-all";
  const workerName = isTest ? "e2ee-chat-test" : "e2ee-chat";

  return {
    worker: {
      name: workerName,
      entrypoint,
      compatibilityDate: "2026-10-01",
      workersDev: false,
      previewUrls: false,

      // Attach a custom domain before deploying (`workersDev` is disabled so `__Host-` cookies and
      // `SERVER_ID` stay bound to your own origin):
      // domains: ["chat.example.com"],

      // The server's state, in SQLite-backed Durable Objects (Workers Paid plan 30 s DO CPU budget
      // for Pure-PQC v3 verification): an `IdentityV3` per 32-byte `account_id` (delegation
      // certificate, capability manifest, RFC 9162 Merkle OPK batches, inbox, write-token grants,
      // inline unified mailbox, and HMAC-SHA512 authenticated hibernating WebSockets; zero R2
      // dependency), and an `AttachmentV2` per attachment. Each deletes what expires with an alarm.
      exports: {
        IdentityV3: exports.durableObject({ storage: "sqlite" }),
        AttachmentV2: exports.durableObject({ storage: "sqlite" }),
        ...(isTest
          ? {}
          : {
              // Declarative tombstone replacing legacy `[[migrations]] deleted_classes = ["IdentityV2"]`
              // so upgrades from v2 cleanly delete `IdentityV2` while preserving `AttachmentV2`.
              IdentityV2: exports.durableObject({ state: "deleted" }),
            }),
      },

      env: {
        // Encrypted attachment chunks under opaque `v2/attachments/<id>/<index>` keys (zero mailbox
        // data or identity keys in R2). Create it with `npx cf r2 buckets create --name e2ee-chat`.
        BUCKET: bindings.r2({
          name: isTest ? "e2ee-chat-test" : "e2ee-chat",
        }),

        IDENTITIES: bindings.durableObject({
          worker: workerName,
          exportName: "IdentityV3",
        }),
        ATTACHMENTS: bindings.durableObject({
          worker: workerName,
          exportName: "AttachmentV2",
        }),

        // GA per-colo, eventually consistent rate limiters (Free-plan eligible).
        // Because counters are per-colo, operators MUST configure a high-entropy random PASSWORD
        // (>= 128 bits, e.g. `openssl rand -base64 24`) and pair with Cloudflare WAF Rate Limiting
        // rules for global cross-colo enforcement.
        AUTH_RATE_LIMITER: bindings.rateLimit({
          namespace: "1001",
          simple: { limit: 20, period: 60 },
        }),
        WS_RATE_LIMITER: bindings.rateLimit({
          namespace: "1002",
          simple: { limit: 30, period: 60 },
        }),
        HANDSHAKE_RATE_LIMITER: bindings.rateLimit({
          namespace: "1003",
          simple: { limit: 30, period: 60 },
        }),
        UPLOAD_RATE_LIMITER: bindings.rateLimit({
          namespace: "1004",
          simple: { limit: 30, period: 60 },
        }),
        ICE_RATE_LIMITER: bindings.rateLimit({
          namespace: "1005",
          simple: { limit: 20, period: 60 },
        }),

        // How long, in days, unread messages and initial messages are kept, and attachments: the
        // objects' alarms delete them then.
        RETENTION_DAYS: bindings.text("30"),
        FILE_RETENTION_DAYS: bindings.text("90"),
        // How long a sign-in lasts.
        SESSION_DAYS: bindings.text("30"),
        // Canonical audience (`host[:port]`) matching your custom domain in `domains` above.
        // Defaults to the request URL origin if omitted; set explicitly in production:
        // SERVER_ID: bindings.text("chat.example.com"),
        //
        // Optional WebRTC ICE (STUN/TURN) configuration for `POST /ice` (all optional; never required).
        // Because `bindings.secret()` emits `secrets.required` and local `cf dev` only loads `.dev.vars`
        // keys that match declared `env` bindings, enable a TURN provider explicitly — either by
        // uncommenting its pair below for production deploys or by running `npx cf dev --mode
        // turn-cloudflare` / `npx cf dev --mode turn-coturn` / `npx cf dev --mode turn-all` locally:
        // - Option A (Cloudflare Realtime TURN): set `TURN_KEY_ID` here (or in `.dev.vars`) and bind
        //   `TURN_API_TOKEN` via `npx cf workers secrets update TURN_API_TOKEN --worker e2ee-chat --type secret_text --text ...`.
        //   TURN_KEY_ID: bindings.text("your-cloudflare-turn-key-id"),
        //   TURN_API_TOKEN: bindings.secret(),
        // - Option B (Self-hosted coturn HMAC-SHA1): set `TURN_URLS` here (or in `.dev.vars`) and bind
        //   `TURN_SECRET` via `npx cf workers secrets update TURN_SECRET --worker e2ee-chat --type secret_text --text ...`.
        //   TURN_URLS: bindings.text("turn:turn.example.com:3478?transport=udp,turns:turn.example.com:5349?transport=tcp"),
        //   TURN_SECRET: bindings.secret(),
        // - Optional STUN servers (used standalone or alongside TURN):
        //   STUN_URLS: bindings.text("stun:stun.example.com:3478"),
        // - Optional ephemeral TURN credential lifetime in seconds (default 3600, clamped 60..=86400):
        //   TURN_TTL_SECONDS: bindings.text("3600"),
        ...(enableCloudflareTurn
          ? {
              TURN_KEY_ID: bindings.text(""),
              TURN_API_TOKEN: bindings.secret(),
            }
          : {}),
        ...(enableCoturn
          ? {
              TURN_URLS: bindings.text(""),
              TURN_SECRET: bindings.secret(),
            }
          : {}),

        // In `test` mode (`@cloudflare/vitest-plugin` sets `mode = "test"` automatically; E2E and
        // conformance pass `--mode test`), provide deterministic local test bindings instead of
        // required secrets.
        // In production/dev, PASSWORD (>= 128 bits of entropy, e.g. `openssl rand -base64 24`) and
        // AUTH_KEY (signs sign-in cookies) are required secrets: set with `npx cf workers secrets
        // update` / `npx cf deploy --secrets-file`, or in `.dev.vars` for `cf dev`. Without both,
        // nobody can use the server.
        ...(isTest
          ? {
              PASSWORD: bindings.text("test-server-password"),
              AUTH_KEY: bindings.text("test-cookie-signing-key-for-workerd"),
              CONFORMANCE_TOKEN: bindings.text("test-conformance-token"),
            }
          : {
              PASSWORD: bindings.secret(),
              AUTH_KEY: bindings.secret(),
            }),
      },
    },
  };
});
