Typed Pure-PQC v3 storage for the handshake, unified idempotent mailbox, WebSocket notification
auth, and attachment (`attachment.v1`) servers.

The traits [`HandshakeStoreV3`], [`MailboxStoreV3`], [`NotifyStoreV3`], and [`AttachmentStore`]
(along with their `?Send` `Local*` counterparts) describe what the servers need as atomic
operations on typed records ([`IdentityCertRecord`], [`SupersededCertRecord`],
[`StoredCapabilityManifestV3`], [`StoredSpkV3`], [`OpkBatchInputV3`], [`ClaimedBundleV3`],
[`StoredInitialMessageV3`], [`StoredMessageV3`], [`MailboxPageV3`], [`NotifyAuthRecord`],
[`StoredAttachment`] and its chunks), so each backend can store them in real tables and columns
aligned with `IdentityV3` (`SCHEMA_V8`, with transactional migration from `SCHEMA_V7`).

This crate contains zero elliptic-curve or RSA cryptography dependencies.

# Features

- **memory** (default): `MemoryStore`, an in-memory backend for tests and development servers.
- **serde**: derive `serde::Serialize` and `serde::Deserialize` on storage records for RPC and
  Durable Object serialization (forwards `pq_identity/serde`).
- **testing**: conformance suites in the `testing` module that every backend should pass.
