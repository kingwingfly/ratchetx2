import { defineWranglerConfig } from "wrangler/experimental-config";

export default defineWranglerConfig(({ mode }) => {
  const isTest = mode === "test";

  return {
    // Omit `build` and `assetsDirectory` in `test` mode (`@cloudflare/vitest-plugin` sets
    // `mode = "test"` automatically; E2E and conformance pass `--mode test`) so `--features
    // conformance` builds can never leak into production deploys and test runs control builds
    // explicitly.
    ...(isTest
      ? {}
      : {
          // Builds the web client into ../e2ee_chat_web/dist, then the Worker.
          // Never splice ambient env vars here so `--features conformance` cannot leak into a deploy.
          build: {
            command:
              "cd ../e2ee_chat_web && trunk build --release && cd ../e2ee_chat_worker && worker-build --release",
            watchDir: [
              "src",
              "Cargo.toml",
              "../Cargo.toml",
              "../Cargo.lock",
              "../ratchetx2/src",
              "../pq_identity/src",
              "../x3dh/src",
              "../party/src",
              "../storage/src",
              "../protocol/src",
              "../protocol/proto",
              "../session/src",
              "../session/proto",
              "../e2ee_chat_web/src",
              "../e2ee_chat_web/Trunk.toml",
              "../e2ee_chat_web/index.html",
              "../e2ee_chat_web/init.js",
              "../e2ee_chat_web/style.css",
              "../e2ee_chat_web/_headers",
              "../e2ee_chat_web/manifest.webmanifest",
              "../e2ee_chat_web/media-worker.js",
              "../e2ee_chat_web/call-crypto-worker.js",
              "../e2ee_chat_web/icons",
              "../e2ee_chat_web/scripts",
              "../e2ee_chat_preview/src",
              "../e2ee_chat_signer/src",
              "../e2ee_chat_kdf/src",
            ],
          },
          // The web client. Files are served before the Worker runs; other paths, such as the
          // Connect procedures', go to the Worker.
          assetsDirectory: "../e2ee_chat_web/dist",
        }),
    types: {
      generate: false,
    },
  };
});
