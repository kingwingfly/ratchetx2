//! Non-rotating OPK batch refills (`RefillPrekeysV3`): preparation, re-signing, commit, cancel,
//! and lock-free transmission.

use pq_identity::MAX_OPK_BATCH_SIZE;
use protocol::{
    auth::AuthContext,
    handshake_v3::{LocalHandshakeV3, OpkBatchV3, RefillPrekeysV3Request, RefillPrekeysV3Response},
};

use super::generate_operation_id;
use crate::{
    Client, OwnerMutation, OwnerRequest,
    error::{ErrorKind, Result},
    owner,
};

/// A staged non-rotating OPK batch refill request (`RefillPrekeysV3`).
///
/// Persist [`Client::state`] BEFORE calling [`transmit_refill_v3_with`] /
/// [`Client::transmit_refill_v3`], then call [`Client::commit_refill_v3`] on success or
/// [`Client::cancel_refill_before_send`] if preparation fails before transmission.
#[derive(Debug, Clone)]
pub struct PreparedRefillV3 {
    /// Signed `RefillPrekeysV3Request` carrying the newly minted RFC 9162 Merkle OPK batch.
    pub request: RefillPrekeysV3Request,
    /// SPK generation to which this OPK batch belongs.
    pub generation: u64,
    /// Monotonic batch identifier allocated for this batch.
    pub batch_id: u64,
    pub(crate) prev_last_timestamp: u64,
}

/// Lock-free transmission of a prepared `RefillPrekeysV3Request` (after persisting
/// [`Client::state`]).
pub async fn transmit_refill_v3_with(
    handshake: &impl LocalHandshakeV3,
    request: &RefillPrekeysV3Request,
) -> Result<RefillPrekeysV3Response> {
    Ok(handshake.refill_prekeys_v3(request.clone()).await?)
}

impl<H> Client<H> {
    /// Prepare a non-rotating OPK batch refill (`RefillPrekeysV3`, `1..=64` OPKs) in the active
    /// SPK generation without rotating the SPK.
    ///
    /// Persist [`Client::state`] BEFORE transmitting [`PreparedRefillV3::request`].
    pub fn prepare_refill_v3(
        &mut self,
        audience: &str,
        opk_count: usize,
    ) -> Result<PreparedRefillV3> {
        if self.pending_mutation().is_some() {
            return Err(ErrorKind::StaleVersion.into());
        }
        let norm_audience = owner::audience(audience)?;
        if opk_count == 0 || opk_count > MAX_OPK_BATCH_SIZE {
            return Err(ErrorKind::InvalidArgument.into());
        }
        if self.state.prekey_generation == 0 || self.state.prekeys.generation_count() == 0 {
            return Err(ErrorKind::Protocol.into());
        }
        let operation_id = generate_operation_id()?;
        let prev_last_timestamp = self.state.last_timestamp;
        let timestamp = self.next_timestamp()?;
        let batch = match self.state.prekeys.add_opk_batch(
            &self.account_id,
            &self.state.active_op_key,
            opk_count,
        ) {
            Ok(batch) => batch,
            Err(err) => {
                self.state.last_timestamp = prev_last_timestamp;
                return Err(err.into());
            }
        };
        let generation = batch.generation;
        let batch_id = batch.batch_id;
        let auth = AuthContext::new(
            &norm_audience,
            self.account_id,
            self.state.active_cert.cert_seq(),
            timestamp,
        );
        let request = match RefillPrekeysV3Request::sign(
            &self.state.active_op_key,
            &auth,
            OpkBatchV3::from(&batch),
            operation_id,
            self.state.owner_base(),
        ) {
            Ok(req) => req,
            Err(err) => {
                self.state.prekeys.retract_opk_batch(generation, batch_id);
                self.state.last_timestamp = prev_last_timestamp;
                return Err(err.into());
            }
        };
        if let Err(err) = self.stage_mutation(OwnerMutation::Refill(Box::new(request.clone()))) {
            self.state.prekeys.retract_opk_batch(generation, batch_id);
            self.state.last_timestamp = prev_last_timestamp;
            return Err(err);
        }
        Ok(PreparedRefillV3 {
            request,
            generation,
            batch_id,
            prev_last_timestamp,
        })
    }

    /// Refresh the original refill authorization without changing its logical operation.
    pub fn resign_refill_prekeys_v3(
        &self,
        original: &RefillPrekeysV3Request,
    ) -> Result<RefillPrekeysV3Request> {
        match self.pending_request()? {
            Some(OwnerRequest::Refill(r)) if r.operation_id == original.operation_id => Ok(*r),
            _ => Err(ErrorKind::StaleVersion.into()),
        }
    }

    /// Apply an authenticated receipt to a prepared refill.
    pub fn commit_refill_v3(
        &mut self,
        prepared: PreparedRefillV3,
        receipt: &RefillPrekeysV3Response,
    ) -> Result<()> {
        if prepared.request.operation_id != receipt.operation_id
            || prepared.request.effect_digest()? != receipt.effect_digest.as_ref()
        {
            return Err(ErrorKind::InvalidResponse.into());
        }
        self.apply_mutation_receipt(receipt)?;
        Ok(())
    }

    /// Undo a refill whose save failed before any transmission.
    pub fn cancel_refill_before_send(&mut self, prepared: PreparedRefillV3) {
        if !self.cancel_local_preparation(&prepared.request.operation_id) {
            return;
        }
        self.state
            .prekeys
            .retract_opk_batch(prepared.generation, prepared.batch_id);
        if self.state.last_timestamp == prepared.request.timestamp {
            self.state.last_timestamp = prepared.prev_last_timestamp;
        }
    }
}

impl<H: LocalHandshakeV3> Client<H> {
    /// Transmit a prepared `RefillPrekeysV3Request`.
    pub async fn transmit_refill_v3(
        &self,
        request: &RefillPrekeysV3Request,
    ) -> Result<RefillPrekeysV3Response> {
        transmit_refill_v3_with(&self.handshake, request).await
    }
}
