//! Pure-PQC v3 handshake (`handshake.v3`), unified provisional initial receive (standalone inbox
//! and carried mailbox initials with `SHA-512` deduplication), sealed-sender-lite unified mailbox
//! RPCs (`mailbox.v3`), directional write-token management, and `notify.v3` subscriptions.

use protocol::{NormalizedAudience, auth::AuthContext};

use crate::{Client, error::Result};

macro_rules! retry_once_on_stale_cert {
    ($self:expr, $audience:expr, $request:expr, $resign:ident, |$req:ident| $call:expr) => {{
        let req = $request;
        let sent_seq = req.cert_seq;
        match {
            let $req = req.clone();
            $call
        }
        .await
        {
            Ok(resp) => Ok(resp),
            Err(err) if err.kind() == protocol::ErrorKind::StaleCertSeq => {
                if $self
                    .try_recover_stale_cert_seq($audience, sent_seq)
                    .await?
                {
                    let $req = $self.$resign(&req)?;
                    Ok($call.await?)
                } else {
                    Err($crate::error::Error::from(err))
                }
            }
            Err(err) => Err($crate::error::Error::from(err)),
        }
    }};
}

mod inbox;
mod initiate;
mod mailbox;
mod peer;
mod receive;

pub use inbox::{
    ChallengedInboxBatch, ListedInitialMessages, ListedInitialPage,
    parse_listed_initial_messages_v3, parse_listed_initial_page_v3,
};
pub use initiate::{
    ClaimTicket, ClaimedPeerBundle, PreparedInitiateV3, claim_peer_bundle_v3, send_initial_v3_with,
};
pub use mailbox::MailboxPage;
pub use peer::{VerifiedPeerManifest, check_server_info_v3_with, get_peer_manifest_v3_with};
pub(crate) use receive::PendingInboundHandshake;
pub use receive::{
    AcceptInitialOutcome, AcceptedInitial, ChallengeInitialOutcome, PreparedChallengeV3,
    ProvisionalInboundInitial, ProvisionalInitialOutcome, VerifiedInboundInitial,
    fetch_and_verify_sender_cert_v3, verify_sender_cert_offline,
};

impl<H> Client<H> {
    /// Build an `AuthContext` for the current active certificate and server-synced clock.
    pub(super) fn current_auth_context(
        &self,
        audience: &NormalizedAudience,
    ) -> Result<AuthContext> {
        let timestamp = self.current_timestamp()?;
        Ok(AuthContext::new(
            audience,
            self.account_id,
            self.state.active_cert.cert_seq(),
            timestamp,
        ))
    }
}
