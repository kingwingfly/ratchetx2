//! Pending write-token grants (64-byte SHA-512 hashes) awaiting relay confirmation.

use core::fmt;

use protocol::mailbox_v3::WRITE_TOKEN_HASH_LENGTH;

use crate::MAX_PENDING_REGISTER_GRANTS;
#[cfg(feature = "serde")]
use crate::serde_helpers;
#[cfg(feature = "prost")]
use crate::{Error, ErrorKind, MAX_SAFE_INTEGER, Result, proto};

/// A write-token grant staged on a [`Session`](crate::Session) waiting to be registered on the
/// recipient's mailbox server via [`Client::register_write_token_v3`](crate::Client::register_write_token_v3).
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PendingGrant {
    /// `SHA-512("mailbox.v3/write-token\0" || wt_peer_to_me)` (64 bytes).
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::bytes_64"))]
    pub token_hash: [u8; WRITE_TOKEN_HASH_LENGTH],
    /// Strictly positive monotonic identity-wide grant version (`1..=MAX_SAFE_INTEGER`) allocated
    /// from [`Client::allocate_grant_version`](crate::Client::allocate_grant_version).
    pub grant_version: u64,
    /// Whether to pin this token as the peer's active (never-evicted) grant on the relay.
    pub pin_active: bool,
}

impl fmt::Debug for PendingGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingGrant")
            .field("token_hash_prefix", &&self.token_hash[..8])
            .field("grant_version", &self.grant_version)
            .field("pin_active", &self.pin_active)
            .finish()
    }
}

/// Merge `incoming` pending grants into `existing` in place, deduplicating by `token_hash`,
/// preserving `active_hash`, clearing `pin_active` on every non-active grant, capping at
/// [`MAX_PENDING_REGISTER_GRANTS`], and sorting ascending by `(grant_version, token_hash)`.
pub(crate) fn merge_pending_grants(
    existing: &mut Vec<PendingGrant>,
    incoming: impl IntoIterator<Item = PendingGrant>,
    active_hash: Option<[u8; WRITE_TOKEN_HASH_LENGTH]>,
) {
    for grant in incoming {
        if let Some(prev) = existing
            .iter_mut()
            .find(|g: &&mut PendingGrant| g.token_hash == grant.token_hash)
        {
            if grant.grant_version > prev.grant_version {
                *prev = grant;
            } else if grant.grant_version == prev.grant_version {
                prev.pin_active |= grant.pin_active;
            }
        } else {
            existing.push(grant);
        }
    }
    for grant in existing.iter_mut() {
        if Some(grant.token_hash) != active_hash {
            grant.pin_active = false;
        }
    }
    while existing.len() > MAX_PENDING_REGISTER_GRANTS {
        if let Some((evict_idx, _)) = existing.iter().enumerate().min_by_key(|(_, g)| {
            (
                active_hash == Some(g.token_hash),
                g.pin_active,
                g.grant_version,
            )
        }) {
            existing.remove(evict_idx);
        } else {
            break;
        }
    }
    existing.sort_unstable_by_key(|g| (g.grant_version, g.token_hash));
}

#[cfg(feature = "prost")]
impl From<&PendingGrant> for proto::PendingGrant {
    fn from(grant: &PendingGrant) -> Self {
        Self {
            token_hash: grant.token_hash.to_vec(),
            grant_version: grant.grant_version,
            pin_active: grant.pin_active,
        }
    }
}

#[cfg(feature = "prost")]
impl TryFrom<&proto::PendingGrant> for PendingGrant {
    type Error = Error;

    fn try_from(grant: &proto::PendingGrant) -> Result<Self> {
        let token_hash: [u8; WRITE_TOKEN_HASH_LENGTH] = grant
            .token_hash
            .as_slice()
            .try_into()
            .map_err(|_| Error::from(ErrorKind::MalformedState))?;
        if grant.grant_version == 0 || grant.grant_version > MAX_SAFE_INTEGER {
            return Err(ErrorKind::MalformedState.into());
        }
        Ok(Self {
            token_hash,
            grant_version: grant.grant_version,
            pin_active: grant.pin_active,
        })
    }
}
