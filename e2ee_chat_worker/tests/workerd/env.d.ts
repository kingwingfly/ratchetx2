/// <reference types="@cloudflare/vitest-plugin/types" />

// worker-build emits this entrypoint as JavaScript with a WASM source-phase import.
declare module "*/build/worker/shim.mjs" {
  import { WorkerEntrypoint } from "cloudflare:workers";
  export default class ChatWorker extends WorkerEntrypoint<Cloudflare.Env> {
    fetch(request: Request): Promise<Response>;
  }
}

declare namespace Cloudflare {
  interface GlobalProps {
    mainModule: typeof import("../../build/worker/shim.mjs");
  }

  interface Env {
    BUCKET: R2Bucket;
    IDENTITIES: DurableObjectNamespace;
    ATTACHMENTS: DurableObjectNamespace;
    AUTH_RATE_LIMITER: RateLimit;
    WS_RATE_LIMITER: RateLimit;
    HANDSHAKE_RATE_LIMITER: RateLimit;
    UPLOAD_RATE_LIMITER: RateLimit;
    ICE_RATE_LIMITER: RateLimit;
    RETENTION_DAYS: string;
    FILE_RETENTION_DAYS: string;
    SESSION_DAYS: string;
    PASSWORD: string;
    AUTH_KEY: string;
    CONFORMANCE_TOKEN: string;
    TURN_KEY_ID?: string;
    TURN_API_TOKEN?: string;
    TURN_SECRET?: string;
    TURN_URLS?: string;
    STUN_URLS?: string;
    TURN_TTL_SECONDS?: string;
  }
}
