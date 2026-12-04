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

impl fmt::Debug for ManifestDigestSpk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManifestDigestSpk")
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
            .field("has_pending_cert", &self.pending_cert.is_some())
            .field("notify_key_gen", &self.notify_key_gen)
            .field(
                "has_pending_notify_key",
                &!self.pending_notify_key.is_empty(),
            )
            .field("prekeys", &self.prekeys)
            .field("last_timestamp", &self.last_timestamp)
            .field("publishing", &self.publishing)
            .field("manifest_seq", &self.manifest_seq)
            .field("prekey_generation", &self.prekey_generation)
            .field(
                "recent_manifest_digests",
                &self.recent_manifest_digests.len(),
            )
            .field(
                "confirmed_manifest_digests",
                &self.confirmed_manifest_digests.len(),
            )
            .field("manifest_digest_spks", &self.manifest_digest_spks.len())
            .field("mailbox_cursor", &self.mailbox_cursor)
            .field("pending_mailbox_ack", &self.pending_mailbox_ack)
            .field("next_grant_version", &self.next_grant_version)
            .field("peer_pins", &self.peer_pins.len())
            .field(
                "processed_initial_digests",
                &self.processed_initial_digests.len(),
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
            .field("initiated_by_me", &self.initiated_by_me)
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
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for EarlierSession {
    /// Shows metadata only; redacts party keys.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EarlierSession")
            .field("party", &self.party)
            .field("inbound_token_hash_len", &self.inbound_token_hash.len())
            .finish_non_exhaustive()
    }
}
