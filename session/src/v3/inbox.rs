//! Standalone handshake inbox listing, batch provisional acceptance, and explicit acknowledgement.

use std::collections::BTreeSet;

use pq_identity::AccountId;
use protocol::{
    MAX_SAFE_INTEGER,
    handshake_v3::{
        AckInitialMessagesV3Request, ListInitialMessagesV3Request, ListInitialMessagesV3Response,
        ListedInitialV3, LocalHandshakeV3,
    },
    limits::MAX_ACK_INITIAL_IDS,
};

use crate::{
    Client,
    error::{Error, Result},
};

use super::receive::{AcceptInitialOutcome, AcceptedInitial};

/// Validated page returned by [`Client::list_initial_messages_v3`] or
/// [`parse_listed_initial_messages_v3`].
#[derive(Debug, Clone)]
pub struct ListedInitialMessages {
    /// Structurally valid pending [`InitialBodyV3`](protocol::handshake_v3::InitialBodyV3)s,
    /// oldest first.
    pub messages: Vec<ListedInitialV3>,
    /// Inbox IDs of malformed entries that can never be accepted and are safe to acknowledge.
    pub malformed_ids: Vec<u64>,
    /// Highest validated inbox ID (`1..=MAX_SAFE_INTEGER`) observed on this page for cursor
    /// pagination.
    pub next_after_id: Option<u64>,
    /// Whether additional pending initial messages remain after this page.
    pub has_more: bool,
}

/// Source-compatible extended inbox page returned by [`Client::list_initial_messages_page_v3`] or
/// [`parse_listed_initial_page_v3`], preserving the server's `required_bytes` hint when the first
/// pending entry exceeded the requested `max_bytes` budget.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ListedInitialPage {
    /// Validated page contents and cursor metadata.
    pub listed: ListedInitialMessages,
    /// When `listed.messages` and `listed.malformed_ids` are empty while `listed.has_more` is
    /// `true`, the exact wire byte budget needed to fit the next blocked entry (`0` otherwise).
    pub required_bytes: u32,
}

impl ListedInitialPage {
    /// Returns `Some(required_bytes)` when this page is blocked on an entry larger than the
    /// requested `max_bytes` budget so the caller can retry without advancing `after_id`.
    #[must_use]
    pub fn required_budget(&self) -> Option<u32> {
        (self.listed.messages.is_empty()
            && self.listed.malformed_ids.is_empty()
            && self.listed.has_more
            && self.required_bytes > 0)
            .then_some(self.required_bytes)
    }
}

/// Batch result from [`Client::accept_listed_v3`].
///
/// Persist [`Client::state`] and every session in `accepted` durably BEFORE acknowledging
/// `ack_ids` via [`Client::ack_initial_messages_v3`].
///
/// Transient errors (e.g. relay unreachable during `GetManifestV3` or `ClockSkew`) are placed in
/// `transient_errors` and EXCLUDED from `ack_ids` so valid pending initials are never lost.
#[derive(Debug)]
pub struct AcceptedInboxBatch<M> {
    /// Initial messages accepted and committed locally (with OPKs consumed / SPK replays saved).
    pub accepted: Vec<AcceptedInitial<M>>,
    /// Inbox IDs safe to acknowledge after durable persistence: malformed IDs, accepted IDs,
    /// duplicate/replayed IDs (`replayed_ids`), and permanent local/crypto rejections.
    pub ack_ids: Vec<u64>,
    /// Inbox IDs recognized as already committed (`processed_initial_digests` hit or SPK-only
    /// `Replayed`); already included in `ack_ids`.
    pub replayed_ids: Vec<u64>,
    /// Permanently rejected inbox items `(id, claimed_sender_account_id, error)`; already
    /// included in `ack_ids`.
    pub rejected: Vec<(u64, AccountId, Error)>,
    /// Transient failures `(id, claimed_sender_account_id, error)` NOT included in `ack_ids` so
    /// the caller can retry later.
    pub transient_errors: Vec<(u64, AccountId, Error)>,
    /// Cursor for fetching the next page.
    pub next_after_id: Option<u64>,
    /// Whether additional inbox pages remain.
    pub has_more: bool,
}

/// Decode a wire [`ListInitialMessagesV3Response`] into a validated [`ListedInitialMessages`].
pub fn parse_listed_initial_messages_v3(
    response: &ListInitialMessagesV3Response,
) -> ListedInitialMessages {
    let mut messages = Vec::with_capacity(response.messages.len());
    let mut malformed_ids = Vec::new();
    let mut next_after_id: Option<u64> = None;
    for wire in &response.messages {
        if wire.id == 0 || wire.id > MAX_SAFE_INTEGER {
            continue;
        }
        next_after_id = Some(next_after_id.map_or(wire.id, |prev| prev.max(wire.id)));
        if wire.checked_body().is_err() {
            malformed_ids.push(wire.id);
        } else {
            messages.push(wire.clone());
        }
    }
    ListedInitialMessages {
        messages,
        malformed_ids,
        next_after_id,
        has_more: response.has_more,
    }
}

/// Decode a wire [`ListInitialMessagesV3Response`] into a [`ListedInitialPage`] retaining
/// `required_bytes` for blocked-page recovery without breaking [`ListedInitialMessages`] layout.
pub fn parse_listed_initial_page_v3(response: &ListInitialMessagesV3Response) -> ListedInitialPage {
    ListedInitialPage {
        listed: parse_listed_initial_messages_v3(response),
        required_bytes: response.required_bytes,
    }
}

impl<H> Client<H> {
    /// Synchronously sign a [`ListInitialMessagesV3Request`].
    pub fn sign_list_initial_messages_v3(
        &self,
        audience: &str,
        after_id: u64,
        max_bytes: u32,
    ) -> Result<ListInitialMessagesV3Request> {
        let norm = crate::owner::audience(audience)?;
        let auth = self.current_auth_context(&norm)?;
        Ok(ListInitialMessagesV3Request::sign(
            &self.state.active_op_key,
            &auth,
            after_id,
            max_bytes,
        )?)
    }

    /// Re-sign an in-flight [`ListInitialMessagesV3Request`] once with the promoted
    /// `active_op_key` preserving `after_id` and `max_bytes`.
    pub fn resign_list_initial_messages_v3(
        &self,
        original: &ListInitialMessagesV3Request,
    ) -> Result<ListInitialMessagesV3Request> {
        self.sign_list_initial_messages_v3(
            &original.audience,
            original.after_id,
            original.max_bytes,
        )
    }

    /// Synchronously sign one or more [`AckInitialMessagesV3Request`] batches (chunked to
    /// [`MAX_ACK_INITIAL_IDS`] = 100).
    pub fn sign_ack_initial_messages_v3(
        &self,
        audience: &str,
        ids: &[u64],
    ) -> Result<Vec<AckInitialMessagesV3Request>> {
        let norm = crate::owner::audience(audience)?;
        let ids: Vec<u64> = ids.iter().copied().filter(|&id| id != 0).collect();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut requests = Vec::with_capacity(ids.len().div_ceil(MAX_ACK_INITIAL_IDS));
        for chunk in ids.chunks(MAX_ACK_INITIAL_IDS) {
            let auth = self.current_auth_context(&norm)?;
            requests.push(AckInitialMessagesV3Request::sign(
                &self.state.active_op_key,
                &auth,
                chunk.to_vec(),
            )?);
        }
        Ok(requests)
    }

    /// Re-sign an in-flight [`AckInitialMessagesV3Request`] once with the promoted `active_op_key`
    /// preserving exact `ids`.
    pub fn resign_ack_initial_messages_v3(
        &self,
        original: &AckInitialMessagesV3Request,
    ) -> Result<AckInitialMessagesV3Request> {
        let norm = crate::owner::audience(&original.audience)?;
        let auth = self.current_auth_context(&norm)?;
        Ok(AckInitialMessagesV3Request::sign(
            &self.state.active_op_key,
            &auth,
            original.ids.clone(),
        )?)
    }
}

impl<H: LocalHandshakeV3> Client<H> {
    /// Non-destructively list pending initial messages strictly after `after_id` within
    /// `max_bytes` (`0` for the 1 MiB server cap), recovering once on
    /// [`ErrorKind::StaleCertSeq`](crate::ErrorKind::StaleCertSeq).
    pub async fn list_initial_messages_v3(
        &mut self,
        audience: &str,
        after_id: u64,
        max_bytes: u32,
    ) -> Result<ListedInitialMessages> {
        let request = self.sign_list_initial_messages_v3(audience, after_id, max_bytes)?;
        let response = retry_once_on_stale_cert!(
            self,
            audience,
            request,
            resign_list_initial_messages_v3,
            |req| self.handshake.list_initial_messages_v3(req)
        )?;
        Ok(parse_listed_initial_messages_v3(&response))
    }

    /// Like [`Client::list_initial_messages_v3`], also preserving the relay's `required_bytes`
    /// hint on [`ListedInitialPage`] when the first pending entry exceeds `max_bytes`.
    pub async fn list_initial_messages_page_v3(
        &mut self,
        audience: &str,
        after_id: u64,
        max_bytes: u32,
    ) -> Result<ListedInitialPage> {
        let request = self.sign_list_initial_messages_v3(audience, after_id, max_bytes)?;
        let response = retry_once_on_stale_cert!(
            self,
            audience,
            request,
            resign_list_initial_messages_v3,
            |req| self.handshake.list_initial_messages_v3(req)
        )?;
        Ok(parse_listed_initial_page_v3(&response))
    }

    /// Explicitly acknowledge and delete pending inbox initial messages by their stable server
    /// IDs (call ONLY after durably persisting accepted sessions). Recovers once on
    /// [`ErrorKind::StaleCertSeq`](crate::ErrorKind::StaleCertSeq) preserving the exact `ids`.
    pub async fn ack_initial_messages_v3(&mut self, audience: &str, ids: Vec<u64>) -> Result<u32> {
        let requests = self.sign_ack_initial_messages_v3(audience, &ids)?;
        let mut total = 0u32;
        for request in requests {
            let response = retry_once_on_stale_cert!(
                self,
                audience,
                request,
                resign_ack_initial_messages_v3,
                |req| self.handshake.ack_initial_messages_v3(req)
            )?;
            total = total.saturating_add(response.deleted);
        }
        Ok(total)
    }

    /// Process one page returned by [`Client::list_initial_messages_v3`] through the unified
    /// provisional receive path.
    ///
    /// - Deduplicates identical `carried_digest`s within the page strictly AFTER acceptance or
    ///   confirmed replay (never before transient failures) and against persisted
    ///   `processed_initial_digests`.
    /// - Places transient relay/clock failures in `transient_errors` WITHOUT adding their IDs to
    ///   `ack_ids` so valid pending greetings are never dropped on transient errors.
    /// - Places accepted, replayed, malformed, and permanently rejected IDs in `ack_ids`.
    pub async fn accept_listed_v3<M: Clone>(
        &mut self,
        audience: &str,
        listed: &ListedInitialMessages,
        mailbox: M,
    ) -> AcceptedInboxBatch<M> {
        let can_ack = |id: u64| id != 0 && id <= MAX_SAFE_INTEGER;
        let mut ack_ids: Vec<u64> = listed
            .malformed_ids
            .iter()
            .copied()
            .filter(|&id| can_ack(id))
            .collect();
        let mut accepted = Vec::with_capacity(listed.messages.len());
        let mut replayed_ids = Vec::new();
        let mut rejected = Vec::new();
        let mut transient_errors = Vec::new();
        let mut committed_or_replayed_digests = BTreeSet::<[u8; 64]>::new();

        for msg in &listed.messages {
            if !can_ack(msg.id) {
                continue;
            }
            let Ok(body) = msg.checked_body() else {
                ack_ids.push(msg.id);
                continue;
            };
            let digest = body.carried_digest();
            if committed_or_replayed_digests.contains(&digest) {
                replayed_ids.push(msg.id);
                ack_ids.push(msg.id);
                continue;
            }
            let claimed_sender = protocol::account_id(&body.sender_account_id)
                .unwrap_or_else(|_| AccountId::from_bytes([0u8; 32]));
            match self
                .accept_initial_v3_validated(audience, msg, body, digest, mailbox.clone())
                .await
            {
                Ok(AcceptInitialOutcome::Accepted(item)) => {
                    committed_or_replayed_digests.insert(digest);
                    ack_ids.push(msg.id);
                    accepted.push(*item);
                }
                Ok(AcceptInitialOutcome::Duplicate { .. }) => {
                    committed_or_replayed_digests.insert(digest);
                    replayed_ids.push(msg.id);
                    ack_ids.push(msg.id);
                }
                Err(err) if err.is_replayed() => {
                    committed_or_replayed_digests.insert(digest);
                    replayed_ids.push(msg.id);
                    ack_ids.push(msg.id);
                }
                Err(err) if err.is_transient_inbox_error() => {
                    transient_errors.push((msg.id, claimed_sender, err));
                }
                Err(err) => {
                    ack_ids.push(msg.id);
                    rejected.push((msg.id, claimed_sender, err));
                }
            }
        }

        AcceptedInboxBatch {
            accepted,
            ack_ids,
            replayed_ids,
            rejected,
            transient_errors,
            next_after_id: listed.next_after_id,
            has_more: listed.has_more,
        }
    }
}
