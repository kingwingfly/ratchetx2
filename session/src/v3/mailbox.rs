//! Sealed-sender-lite unified mailbox RPCs (`mailbox.v3`), directional write-token grant
//! registration/revocation, and `Session::push_v3`.

use pq_identity::AccountId;
use protocol::{
    MAX_SAFE_INTEGER,
    handshake_v3::LocalHandshakeV3,
    mailbox_v3::{
        AckMessagesV3Request, CLIENT_MESSAGE_ID_LENGTH, EnvelopeV3, FetchSignedV3Request,
        FetchSignedV3Response, LocalMailboxV3, PEER_SLOT_ID_LENGTH, PushV3Request,
        RegisterWriteTokenV3Request, RevokeWriteTokenV3Request, WRITE_TOKEN_HASH_LENGTH,
    },
};

use crate::{
    Client, MAX_RECEIVE_PAGE, Sealed, Session,
    error::{ErrorKind, Result},
};

/// One validated page fetched from the recipient's unified v3 mailbox via
/// [`Client::fetch_mailbox_v3`].
#[derive(Debug, Clone)]
pub struct MailboxPage {
    /// Envelopes in strictly ascending `sequence` order (`> mailbox_cursor`,
    /// `<= MAX_SAFE_INTEGER`), each carrying a 64-byte `SHA-512` `token_hash`, inline encrypted
    /// message, and optional carried [`InitialBodyV3`](protocol::handshake_v3::InitialBodyV3).
    pub messages: Vec<EnvelopeV3>,
    /// Whether additional messages remain on the server after the last returned envelope.
    pub has_more: bool,
    /// The `ack_up_to_sequence` watermark piggybacked on `FetchSignedV3` (`0` if none).
    pub piggybacked_ack: u64,
}

impl MailboxPage {
    /// Highest sequence number present on this page, if non-empty.
    #[must_use]
    pub fn last_sequence(&self) -> Option<u64> {
        self.messages.last().map(|env| env.sequence)
    }
}

impl<H> Client<H> {
    /// Synchronously sign a unified [`FetchSignedV3Request`] using `self.mailbox_cursor()` and
    /// piggybacking `self.pending_mailbox_ack()`.
    pub fn sign_fetch_mailbox_v3(
        &self,
        audience: &str,
        limit: u32,
        max_bytes: u32,
    ) -> Result<FetchSignedV3Request> {
        let norm = crate::owner::audience(audience)?;
        let req_limit = if limit == 0 { MAX_RECEIVE_PAGE } else { limit };
        let auth = self.current_auth_context(&norm)?;
        Ok(FetchSignedV3Request::sign(
            &self.state.active_op_key,
            &auth,
            self.state.mailbox_cursor,
            req_limit,
            max_bytes,
            self.state.pending_mailbox_ack,
        )?)
    }

    /// Re-sign an in-flight [`FetchSignedV3Request`] once with the promoted `active_op_key`
    /// preserving `after_sequence`, `limit`, `max_bytes`, and `ack_up_to_sequence`.
    pub fn resign_fetch_mailbox_v3(
        &self,
        original: &FetchSignedV3Request,
    ) -> Result<FetchSignedV3Request> {
        let norm = crate::owner::audience(&original.audience)?;
        let auth = self.current_auth_context(&norm)?;
        Ok(FetchSignedV3Request::sign(
            &self.state.active_op_key,
            &auth,
            original.after_sequence,
            original.limit,
            original.max_bytes,
            original.ack_up_to_sequence,
        )?)
    }

    /// Validate a [`FetchSignedV3Response`] against `req_limit`, the default 1 MiB
    /// `MAX_FETCH_BYTES` ceiling, `self.mailbox_cursor()`, `piggybacked_ack`, and per-envelope
    /// wire limits.
    pub fn validate_mailbox_page(
        &self,
        req_limit: u32,
        piggybacked_ack: u64,
        response: FetchSignedV3Response,
    ) -> Result<MailboxPage> {
        self.validate_mailbox_page_with_budget(req_limit, 0, piggybacked_ack, response)
    }

    /// Validate a [`FetchSignedV3Response`] against `req_limit`, `req_max_bytes` (`0` enforces the
    /// default 1 MiB `MAX_FETCH_BYTES` ceiling), `self.mailbox_cursor()`, `piggybacked_ack`, and
    /// per-envelope header/inline/carried-initial limits.
    pub fn validate_mailbox_page_with_budget(
        &self,
        req_limit: u32,
        req_max_bytes: u32,
        piggybacked_ack: u64,
        response: FetchSignedV3Response,
    ) -> Result<MailboxPage> {
        let effective_limit = if req_limit == 0 {
            MAX_RECEIVE_PAGE
        } else {
            req_limit
        };
        protocol::mailbox_v3::validate_fetch_signed_v3_response(
            self.state.mailbox_cursor,
            piggybacked_ack,
            effective_limit,
            req_max_bytes,
            &response,
        )?;
        Ok(MailboxPage {
            messages: response.messages,
            has_more: response.has_more,
            piggybacked_ack,
        })
    }

    /// Synchronously sign an explicit [`AckMessagesV3Request`].
    pub fn sign_ack_mailbox_v3(
        &self,
        audience: &str,
        up_to_sequence: u64,
    ) -> Result<AckMessagesV3Request> {
        let norm = crate::owner::audience(audience)?;
        if up_to_sequence == 0 || up_to_sequence > MAX_SAFE_INTEGER {
            return Err(ErrorKind::InvalidArgument.into());
        }
        let auth = self.current_auth_context(&norm)?;
        Ok(AckMessagesV3Request::sign(
            &self.state.active_op_key,
            &auth,
            up_to_sequence,
        )?)
    }

    /// Re-sign an in-flight [`AckMessagesV3Request`] once with the promoted `active_op_key`
    /// preserving `up_to_sequence`.
    pub fn resign_ack_mailbox_v3(
        &self,
        original: &AckMessagesV3Request,
    ) -> Result<AckMessagesV3Request> {
        self.sign_ack_mailbox_v3(&original.audience, original.up_to_sequence)
    }

    /// Synchronously sign a [`RegisterWriteTokenV3Request`] authorizing `token_hash` under the
    /// stable `self.peer_slot_id(peer_account_id)`.
    pub fn sign_register_write_token_v3(
        &self,
        audience: &str,
        peer_account_id: &AccountId,
        token_hash: &[u8; WRITE_TOKEN_HASH_LENGTH],
        grant_version: u64,
        pin_active: bool,
    ) -> Result<RegisterWriteTokenV3Request> {
        let norm = crate::owner::audience(audience)?;
        if grant_version == 0 || grant_version > MAX_SAFE_INTEGER {
            return Err(ErrorKind::InvalidArgument.into());
        }
        let peer_slot_id = self.peer_slot_id(peer_account_id);
        let auth = self.current_auth_context(&norm)?;
        Ok(RegisterWriteTokenV3Request::sign(
            &self.state.active_op_key,
            &auth,
            &peer_slot_id,
            token_hash,
            grant_version,
            pin_active,
        )?)
    }

    /// Re-sign an in-flight [`RegisterWriteTokenV3Request`] once with the promoted `active_op_key`
    /// preserving `peer_slot_id`, `token_hash`, `grant_version`, and `pin_active`.
    pub fn resign_register_write_token_v3(
        &self,
        original: &RegisterWriteTokenV3Request,
    ) -> Result<RegisterWriteTokenV3Request> {
        let norm = crate::owner::audience(&original.audience)?;
        let peer_slot_id: [u8; PEER_SLOT_ID_LENGTH] = protocol::fixed(&original.peer_slot_id)?;
        let token_hash: [u8; WRITE_TOKEN_HASH_LENGTH] = protocol::fixed(&original.token_hash)?;
        let auth = self.current_auth_context(&norm)?;
        Ok(RegisterWriteTokenV3Request::sign(
            &self.state.active_op_key,
            &auth,
            &peer_slot_id,
            &token_hash,
            original.grant_version,
            original.pin_active,
        )?)
    }

    /// Synchronously sign a [`RevokeWriteTokenV3Request`] revoking one (`Some(token_hash)`) or
    /// all (`None`) write tokens for `peer_slot_id` and raising `min_grant_version`.
    pub fn sign_revoke_write_token_v3(
        &self,
        audience: &str,
        peer_slot_id: &[u8; PEER_SLOT_ID_LENGTH],
        token_hash: Option<&[u8; WRITE_TOKEN_HASH_LENGTH]>,
        min_grant_version: u64,
    ) -> Result<RevokeWriteTokenV3Request> {
        let norm = crate::owner::audience(audience)?;
        if min_grant_version == 0 || min_grant_version > MAX_SAFE_INTEGER {
            return Err(ErrorKind::InvalidArgument.into());
        }
        let auth = self.current_auth_context(&norm)?;
        Ok(RevokeWriteTokenV3Request::sign(
            &self.state.active_op_key,
            &auth,
            peer_slot_id,
            token_hash,
            min_grant_version,
        )?)
    }

    /// Re-sign an in-flight [`RevokeWriteTokenV3Request`] once with the promoted `active_op_key`
    /// preserving the slot, target hash, and both signed version floors.
    pub fn resign_revoke_write_token_v3(
        &self,
        original: &RevokeWriteTokenV3Request,
    ) -> Result<RevokeWriteTokenV3Request> {
        let peer_slot_id: [u8; PEER_SLOT_ID_LENGTH] = protocol::fixed(&original.peer_slot_id)?;
        let token_hash = if original.token_hash.is_empty() {
            None
        } else {
            Some(protocol::fixed::<WRITE_TOKEN_HASH_LENGTH>(
                &original.token_hash,
            )?)
        };
        let audience = crate::owner::audience(&original.audience)?;
        let auth = self.current_auth_context(&audience)?;
        Ok(RevokeWriteTokenV3Request::sign_with_target_floor(
            &self.state.active_op_key,
            &auth,
            &peer_slot_id,
            token_hash.as_ref(),
            original.min_grant_version,
            original.target_through_version,
        )?)
    }
}

impl<H: LocalHandshakeV3> Client<H> {
    /// Fetch the next page from this recipient's unified v3 mailbox, piggybacking
    /// `self.pending_mailbox_ack()` and recovering once on [`ErrorKind::StaleCertSeq`].
    ///
    /// **Crossed-start ordering**: when any local peer session is an unconfirmed initiator
    /// (`!session.is_known_by_peer()`), drain and accept pending handshake inbox initials via
    /// [`Client::list_initial_messages_v3`] BEFORE decrypting newly fetched mailbox replies so
    /// simultaneous crossed starts resolve deterministically on `handshake_id` before
    /// `known_by_peer` transitions to `true`.
    pub async fn fetch_mailbox_v3(
        &mut self,
        mailbox: &impl LocalMailboxV3,
        audience: &str,
        limit: u32,
        max_bytes: u32,
    ) -> Result<MailboxPage> {
        let request = self.sign_fetch_mailbox_v3(audience, limit, max_bytes)?;
        let req_limit = request.limit;
        let req_max_bytes = request.max_bytes;
        let piggybacked_ack = request.ack_up_to_sequence;
        let response =
            retry_once_on_stale_cert!(self, audience, request, resign_fetch_mailbox_v3, |req| {
                mailbox.fetch_signed_v3(req)
            })?;
        self.validate_mailbox_page_with_budget(req_limit, req_max_bytes, piggybacked_ack, response)
    }

    /// Explicitly acknowledge and delete unified mailbox messages up to
    /// `self.pending_mailbox_ack()`, recovering once on [`ErrorKind::StaleCertSeq`] while
    /// preserving `up_to_sequence`.
    pub async fn ack_mailbox_v3(
        &mut self,
        mailbox: &impl LocalMailboxV3,
        audience: &str,
    ) -> Result<u64> {
        let up_to = self.state.pending_mailbox_ack;
        if up_to == 0 {
            return Ok(0);
        }
        let request = self.sign_ack_mailbox_v3(audience, up_to)?;
        let response =
            retry_once_on_stale_cert!(self, audience, request, resign_ack_mailbox_v3, |req| {
                mailbox.ack_messages_v3(req)
            })?;
        self.clear_pending_mailbox_ack(up_to);
        Ok(response.deleted)
    }

    /// Register `token_hash` for `peer_account_id` under the stable [`Client::peer_slot_id`] at
    /// `grant_version`, recovering once on [`ErrorKind::StaleCertSeq`] while preserving exact
    /// slot, token hash, grant version, and `pin_active`.
    pub async fn register_write_token_v3(
        &mut self,
        mailbox: &impl LocalMailboxV3,
        audience: &str,
        peer_account_id: &AccountId,
        token_hash: &[u8; WRITE_TOKEN_HASH_LENGTH],
        grant_version: u64,
        pin_active: bool,
    ) -> Result<()> {
        let request = self.sign_register_write_token_v3(
            audience,
            peer_account_id,
            token_hash,
            grant_version,
            pin_active,
        )?;
        retry_once_on_stale_cert!(
            self,
            audience,
            request,
            resign_register_write_token_v3,
            |req| mailbox.register_write_token_v3(req)
        )?;
        Ok(())
    }

    /// Revoke one (`Some(token_hash)`) or all (`None`) write tokens for `peer_slot_id` and raise
    /// `min_grant_version`, recovering once on [`ErrorKind::StaleCertSeq`].
    pub async fn revoke_write_token_v3(
        &mut self,
        mailbox: &impl LocalMailboxV3,
        audience: &str,
        peer_slot_id: &[u8; PEER_SLOT_ID_LENGTH],
        token_hash: Option<&[u8; WRITE_TOKEN_HASH_LENGTH]>,
        min_grant_version: u64,
    ) -> Result<u32> {
        let request =
            self.sign_revoke_write_token_v3(audience, peer_slot_id, token_hash, min_grant_version)?;
        let response = retry_once_on_stale_cert!(
            self,
            audience,
            request,
            resign_revoke_write_token_v3,
            |req| mailbox.revoke_write_token_v3(req)
        )?;
        Ok(response.revoked)
    }
}

impl<M> Session<M> {
    /// Build a sealed-sender-lite [`PushV3Request`] strictly from `sealed` and
    /// `self.peer_account_id()` using [`Sealed::client_message_id`].
    pub fn push_v3_request(&self, sealed: &Sealed) -> PushV3Request {
        sealed.push_v3_request(&self.peer_account_id())
    }

    /// Build a sealed-sender-lite [`PushV3Request`] strictly from `sealed` and
    /// `self.peer_account_id()` with an explicit optional 16-byte `client_message_id`.
    pub fn push_v3_request_with_id(
        &self,
        sealed: &Sealed,
        client_message_id: Option<[u8; CLIENT_MESSAGE_ID_LENGTH]>,
    ) -> PushV3Request {
        sealed.push_v3_request_with_id(&self.peer_account_id(), client_message_id)
    }
    /// Fallible counterpart to [`Self::push_v3_request`] that validates size limits and returns
    /// [`ErrorKind::MalformedState`] if `sealed` carries an undecodable initial message.
    pub fn try_push_v3_request(&self, sealed: &Sealed) -> Result<PushV3Request> {
        sealed.try_push_v3_request(&self.peer_account_id())
    }
}

impl<M: LocalMailboxV3> Session<M> {
    /// Validate size limits (`header + content <= 64 KiB`, carried initial `<= 24 KiB`) and
    /// carried-initial integrity, then push `sealed` idempotently to the peer's unified v3
    /// mailbox, returning the relay-assigned monotonic sequence number.
    pub async fn push_v3(&self, sealed: &Sealed) -> Result<u64> {
        let request = self.try_push_v3_request(sealed)?;
        Ok(self.mailbox.push_v3(request).await?.sequence)
    }
}
