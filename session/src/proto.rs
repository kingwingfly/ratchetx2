//! The client's and the sessions' states as protobuf messages, generated from
//! `proto/session.proto` (package `session.v3`), so other languages can read them.
//!
//! Convert with `proto::ClientState::from(client.state())` and `ClientState::try_from(&message)`,
//! and the same for [`SessionState`](crate::SessionState). All messages are zeroized on drop, and
//! their `Debug` implementations redact every secret key, seed, and write token.
use core::fmt;

include!(concat!(env!("OUT_DIR"), "/session.v3.rs"));

impl fmt::Debug for DelegationCert {
    /// Shows metadata only, never raw key or signature buffers.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DelegationCert")
            .field("version", &self.version)
            .field("root_pk_len", &self.root_pk.len())
            .field("op_pk_len", &self.op_pk.len())
            .field("ik_kem_pk_len", &self.ik_kem_pk.len())
            .field("cert_seq", &self.cert_seq)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("signature_len", &self.signature.len())
            .finish()
    }
}

impl fmt::Debug for PeerCertPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerCertPin")
            .field("root_pk_len", &self.root_pk.len())
            .field("highest_cert_seq", &self.highest_cert_seq)
            .field("cert_body_digest_len", &self.cert_body_digest.len())
            .field("has_cached_cert", &self.cached_cert.is_some())
            .field("highest_manifest_seq", &self.highest_manifest_seq)
            .field("manifest_digest_len", &self.manifest_digest.len())
            .field("revoked_before_seq", &self.revoked_before_seq)
            .finish()
    }
}

impl fmt::Debug for ManifestBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManifestBinding")
            .field("digest_len", &self.digest.len())
            .field("spk_id_len", &self.spk_id.len())
            .field("confirmed", &self.confirmed)
            .finish()
    }
}

impl fmt::Debug for ClientState {
    /// Shows metadata only; redacts operational key seeds, `peer_slot_key`, and `notify_key`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientState")
            .field("root_pk_len", &self.root_pk.len())
            .field("active_cert", &self.active_cert)
            .field("relay_cert_seq", &self.relay_cert_seq)
            .field("max_batch_id", &self.max_batch_id)
            .field("has_pending_mutation", &self.pending_mutation.is_some())
            .field("notify_key_gen", &self.notify_key_gen)
            .field("prekeys", &self.prekeys)
            .field("last_timestamp", &self.last_timestamp)
            .field("manifest_seq", &self.manifest_seq)
            .field("prekey_generation", &self.prekey_generation)
            .field("manifest_bindings", &self.manifest_bindings.len())
            .field("mailbox_cursor", &self.mailbox_cursor)
            .field("pending_mailbox_ack", &self.pending_mailbox_ack)
            .field("next_grant_version", &self.next_grant_version)
            .field("peer_pins", &self.peer_pins.len())
            .field(
                "processed_initial_digests",
                &self.processed_initial_digests.len(),
            )
            .field("retained_ik_kem_keys", &self.retained_ik_kem_keys.len())
            .field(
                "pending_inbound_handshakes",
                &self.pending_inbound_handshakes.len(),
            )
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for PendingGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingGrant")
            .field("token_hash_len", &self.token_hash.len())
            .field("grant_version", &self.grant_version)
            .field("pin_active", &self.pin_active)
            .finish()
    }
}

impl fmt::Debug for SessionState {
    /// Shows metadata only; redacts write tokens and party keys.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionState")
            .field("party", &self.party)
            .field("handshake_id_len", &self.handshake_id.len())
            .field("known_by_peer", &self.known_by_peer)
            .field("role", &self.role)
            .field("initial_message_len", &self.initial_message.len())
            .field("others", &self.others)
            .field("me_root_pk_len", &self.me_root_pk.len())
            .field("peer_root_pk_len", &self.peer_root_pk.len())
            .field("last", &self.last)
            .field("direction_changes", &self.direction_changes)
            .field("next_session_seq", &self.next_session_seq)
            .field("peer_session_seq", &self.peer_session_seq)
            .field("active_peer_session_seq", &self.active_peer_session_seq)
            .field("inbound_token_hash_len", &self.inbound_token_hash.len())
            .field(
                "pending_register_grants",
                &self.pending_register_grants.len(),
            )
            .field(
                "has_pending_outbound_handshake",
                &self.pending_outbound_handshake.is_some(),
            )
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for EarlierSession {
    /// Shows metadata only; redacts party keys.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EarlierSession")
            .field("party", &self.party)
            .field("inbound_token_hash_len", &self.inbound_token_hash.len())
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for PendingMutation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingMutation")
            .field("operation", &self.operation)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for RetainedIkKemKey {
    /// Shows metadata only; redacts the 64-byte ML-KEM-1024 seed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetainedIkKemKey")
            .field("cert_seq", &self.cert_seq)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for PendingInboundHandshake {
    /// Shows metadata only; redacts party keys, confirm tag, payload, and write tokens.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingInboundHandshake")
            .field("handshake_id_len", &self.handshake_id.len())
            .field("sender_cert_seq", &self.sender_cert_seq)
            .field("flight2_sent", &self.flight2_sent)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for PendingOutboundHandshake {
    /// Shows metadata only; redacts `pre_master_secret` and `dk_a1_seed`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingOutboundHandshake")
            .field("handshake_id_len", &self.handshake_id.len())
            .field("cert_seq_a", &self.cert_seq_a)
            .finish_non_exhaustive()
    }
}
