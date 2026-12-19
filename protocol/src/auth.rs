//! Canonical `ML-DSA-87` authentication of v3 RPCs, and delegation-certificate verification.
//!
//! Every authenticated HTTP RPC is signed with hedged `ML-DSA-87` (FIPS 204) under its own
//! context string ([`SignedRequest::CONTEXT`]) over
//!
//! ```text
//! len_u32be(audience) || audience || account_id[32] || u64be(cert_seq) || u64be(timestamp)
//!     || <all operation fields>
//! ```
//!
//! A routine signed RPC verifies against the account's *stored* active certificate
//! ([`ActiveCert`]): `cert_seq == stored.cert_seq` (else [`ErrorKind::StaleCertSeq`]), the
//! certificate is live (else [`ErrorKind::CertExpired`]) and the signature verifies under
//! `stored.op_pk` (else [`ErrorKind::InvalidSignature`]). `PublishV3` instead verifies under the
//! submitted certificate, which [`verify_delegation_cert_live`] checks: cheap structural, account
//! and freshness checks strictly before the `SLH-DSA-SHA2-256f` verification, which a
//! [`CertVerifyCache`] lets idempotent retries skip while freshness is always rechecked.

use std::collections::VecDeque;
use std::fmt;
use std::sync::Mutex;

use bytes::Bytes;
use pq_identity::{
    AccountId, CERT_DIGEST_LENGTH, DelegationCert, OP_SIGNATURE_LENGTH, OpPublicKey, OpSecretKey,
};
use zeroize::Zeroizing;

use crate::{
    ErrorKind, MAX_CLOCK_SKEW, NormalizedAudience, Result, SigningBuf, check_positive_safe_integer,
    check_recent, verify_audience,
};

/// Who signs a v3 request, for whom, and when: the fields every signed RPC binds first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthContext {
    /// Canonical relay audience (`host[:port]`), as [`NormalizedAudience`] gives it.
    pub audience: String,
    /// The signing account.
    pub account_id: AccountId,
    /// Sequence number of the account's active delegation certificate, whose operational key
    /// signs.
    pub cert_seq: u64,
    /// Milliseconds since the Unix epoch, by the relay's clock.
    pub timestamp: u64,
}

impl AuthContext {
    /// The context of a request signed for `audience` by `account_id`'s certificate `cert_seq`
    /// at `timestamp`.
    pub fn new(
        audience: &NormalizedAudience,
        account_id: AccountId,
        cert_seq: u64,
        timestamp: u64,
    ) -> Self {
        Self {
            audience: audience.as_str().to_owned(),
            account_id,
            cert_seq,
            timestamp,
        }
    }

    pub(crate) fn check(&self) -> Result<()> {
        check_positive_safe_integer(self.cert_seq)?;
        check_positive_safe_integer(self.timestamp)
    }

    pub(crate) fn fields(&self) -> Result<(String, Bytes, u64, u64)> {
        self.check()?;
        Ok((
            self.audience.clone(),
            Bytes::copy_from_slice(self.account_id.as_bytes()),
            self.cert_seq,
            self.timestamp,
        ))
    }
}

/// A v3 request signed with `ML-DSA-87` under the account's operational key.
pub trait SignedRequest {
    /// The request's distinct FIPS 204 context string.
    const CONTEXT: &'static [u8];

    /// The canonical relay audience it is signed for.
    fn signed_audience(&self) -> &str;
    /// The signing account's ID (32 bytes when well-formed).
    fn signed_account_id(&self) -> &[u8];
    /// The certificate sequence number it is signed under.
    fn signed_cert_seq(&self) -> u64;
    /// Its timestamp, in milliseconds since the Unix epoch.
    fn signed_timestamp(&self) -> u64;
    /// Its `ML-DSA-87` signature (4,627 bytes when well-formed).
    fn request_signature(&self) -> &[u8];
    /// The canonical signing input: the authentication prefix followed by every operation field.
    fn signing_input(&self) -> Result<Zeroizing<Vec<u8>>>;
}

/// Starts a canonical signing input with the authentication prefix
/// `len_u32be(audience) || audience || account_id[32] || u64be(cert_seq) || u64be(timestamp)`.
pub(crate) fn auth_prefix(
    audience: &str,
    account_id: &[u8],
    cert_seq: u64,
    timestamp: u64,
    extra_capacity: usize,
) -> Result<SigningBuf> {
    let account_id = crate::account_id(account_id)?;
    let mut out = SigningBuf::with_capacity(
        (4 + 32 + 8 + 8usize)
            .saturating_add(audience.len())
            .saturating_add(extra_capacity),
    );
    out.push_audience_be(audience)?;
    out.push_bytes(account_id.as_bytes());
    out.push_u64_be(cert_seq);
    out.push_u64_be(timestamp);
    Ok(out)
}

/// Implements [`SignedRequest`] for a prost request with the standard `audience`, `account_id`,
/// `cert_seq`, `timestamp` and `signature` fields; `|request, out| { ... }` appends the operation
/// fields to the authentication prefix.
macro_rules! impl_signed_request {
    ($ty:ty, $context:expr, |$request:ident, $out:ident| $body:block) => {
        impl $crate::auth::SignedRequest for $ty {
            const CONTEXT: &'static [u8] = $context;

            fn signed_audience(&self) -> &str {
                &self.audience
            }

            fn signed_account_id(&self) -> &[u8] {
                &self.account_id
            }

            fn signed_cert_seq(&self) -> u64 {
                self.cert_seq
            }

            fn signed_timestamp(&self) -> u64 {
                self.timestamp
            }

            fn request_signature(&self) -> &[u8] {
                &self.signature
            }

            fn signing_input(&self) -> $crate::Result<::zeroize::Zeroizing<Vec<u8>>> {
                let $request = self;
                #[allow(unused_mut)]
                let mut $out = $crate::auth::auth_prefix(
                    &self.audience,
                    &self.account_id,
                    self.cert_seq,
                    self.timestamp,
                    256,
                )?;
                $body
                Ok($out.into_vec())
            }
        }
    };
}
pub(crate) use impl_signed_request;

/// Signs `request`'s canonical signing input with `signer` (hedged `ML-DSA-87`).
pub(crate) fn sign_request<R: SignedRequest>(request: &R, signer: &OpSecretKey) -> Result<Bytes> {
    let input = request.signing_input()?;
    let signature = signer.try_sign(R::CONTEXT, &input)?;
    Ok(Bytes::copy_from_slice(signature.as_slice()))
}

/// The fields of an account's stored active delegation certificate that routine signed RPCs
/// verify against.
#[derive(Debug, Clone, Copy)]
pub struct ActiveCert<'a> {
    /// The account the certificate belongs to.
    pub account_id: AccountId,
    /// The active certificate's sequence number.
    pub cert_seq: u64,
    /// When it was issued, in milliseconds since the Unix epoch.
    pub issued_at: u64,
    /// When it expires, in milliseconds since the Unix epoch.
    pub expires_at: u64,
    /// Its operational `ML-DSA-87` public key.
    pub op_pk: &'a OpPublicKey,
}

impl<'a> ActiveCert<'a> {
    /// The active fields of `cert`, whose operational key `op_pk` is (as
    /// [`DelegationCert::op_public_key`] expands it).
    pub fn new(cert: &DelegationCert, op_pk: &'a OpPublicKey) -> Self {
        Self {
            account_id: cert.account_id(),
            cert_seq: cert.cert_seq(),
            issued_at: cert.issued_at(),
            expires_at: cert.expires_at(),
            op_pk,
        }
    }

    /// Whether the certificate is live at `now`: `issued_at <= now + MAX_CLOCK_SKEW` and
    /// `now - MAX_CLOCK_SKEW < expires_at`, failing with [`ErrorKind::CertExpired`] otherwise.
    pub fn check_live(&self, now: u64) -> Result<()> {
        let now = u128::from(now);
        let skew = u128::from(MAX_CLOCK_SKEW);
        if u128::from(self.issued_at) > now + skew || now >= u128::from(self.expires_at) + skew {
            return Err(ErrorKind::CertExpired.into());
        }
        Ok(())
    }
}

#[cfg(feature = "server")]
impl<'a> From<&'a storage::IdentityCertRecord> for ActiveCert<'a> {
    fn from(record: &'a storage::IdentityCertRecord) -> Self {
        Self {
            account_id: record.root_pk.account_id(),
            cert_seq: record.cert_seq,
            issued_at: record.issued_at,
            expires_at: record.expires_at,
            op_pk: &record.op_pk,
        }
    }
}

/// Verifies a routine signed `request` for `expected_audience` against the account's stored
/// active certificate `active` at server time `now`, returning the signing account.
///
/// Checks, in order: the audience ([`ErrorKind::InvalidSignature`] if another relay's), the
/// account ([`ErrorKind::InvalidSignature`] if not `active`'s), the timestamp within
/// [`MAX_CLOCK_SKEW`] ([`ErrorKind::StaleTimestamp`]), `cert_seq == active.cert_seq`
/// ([`ErrorKind::StaleCertSeq`]), the certificate's liveness ([`ErrorKind::CertExpired`]), and
/// the `ML-DSA-87` signature under `active.op_pk` ([`ErrorKind::InvalidSignature`]).
pub fn verify_signed<R: SignedRequest>(
    request: &R,
    expected_audience: &str,
    active: &ActiveCert<'_>,
    now: u64,
) -> Result<AccountId> {
    verify_audience(request.signed_audience(), expected_audience)?;
    let account_id = crate::account_id(request.signed_account_id())?;
    check_positive_safe_integer(request.signed_cert_seq())?;
    check_positive_safe_integer(request.signed_timestamp())?;
    if request.request_signature().len() != OP_SIGNATURE_LENGTH {
        return Err(ErrorKind::Malformed.into());
    }
    if account_id != active.account_id {
        return Err(ErrorKind::InvalidSignature.into());
    }
    check_recent(request.signed_timestamp(), now)?;
    if request.signed_cert_seq() != active.cert_seq {
        return Err(ErrorKind::StaleCertSeq.into());
    }
    active.check_live(now)?;
    let input = request.signing_input()?;
    active
        .op_pk
        .verify(R::CONTEXT, &input, request.request_signature())
        .map_err(|e| crate::Error::new(ErrorKind::InvalidSignature, e))?;
    Ok(account_id)
}

/// A cache of verified delegation certificate digests ([`DelegationCert::cert_digest`]), so the
/// `IdentityV3` Durable Object does not rerun `SLH-DSA-SHA2-256f` verification on idempotent
/// `PublishV3` retries. Freshness is always rechecked; only the signature check is skipped.
pub trait CertVerifyCache: Send + Sync + fmt::Debug {
    /// Whether `cert_digest` was verified before.
    fn contains(&self, cert_digest: &[u8; CERT_DIGEST_LENGTH]) -> bool;
    /// Remember that `cert_digest` verified.
    fn insert(&self, cert_digest: [u8; CERT_DIGEST_LENGTH]);
}

/// A bounded in-memory [`CertVerifyCache`] that forgets the oldest digests first.
#[derive(Debug)]
pub struct MemoryCertVerifyCache {
    capacity: usize,
    digests: Mutex<VecDeque<[u8; CERT_DIGEST_LENGTH]>>,
}

impl MemoryCertVerifyCache {
    /// A cache remembering at most `capacity` digests.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            digests: Mutex::new(VecDeque::with_capacity(capacity.min(64))),
        }
    }

    /// How many digests it remembers.
    pub fn len(&self) -> usize {
        self.digests.lock().map_or(0, |digests| digests.len())
    }

    /// Whether it remembers none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for MemoryCertVerifyCache {
    fn default() -> Self {
        Self::new(64)
    }
}

impl CertVerifyCache for MemoryCertVerifyCache {
    fn contains(&self, cert_digest: &[u8; CERT_DIGEST_LENGTH]) -> bool {
        self.digests
            .lock()
            .is_ok_and(|digests| digests.iter().any(|d| d == cert_digest))
    }

    fn insert(&self, cert_digest: [u8; CERT_DIGEST_LENGTH]) {
        if self.capacity == 0 {
            return;
        }
        if let Ok(mut digests) = self.digests.lock() {
            if digests.contains(&cert_digest) {
                return;
            }
            while digests.len() >= self.capacity {
                digests.pop_front();
            }
            digests.push_back(cert_digest);
        }
    }
}

/// Verifies a submitted delegation certificate for live use (`PublishV3`) by account
/// `expected_account_id` at server time `now`:
///
/// 1. cheap structural checks and `AccountId(root_pk) == expected_account_id`
///    ([`ErrorKind::Malformed`]),
/// 2. live freshness ([`ErrorKind::CertExpired`]),
/// 3. only then the `SLH-DSA-SHA2-256f` signature ([`ErrorKind::InvalidSignature`]), skipped
///    when `cache` already holds the certificate's digest, and remembered in it once verified.
pub fn verify_delegation_cert_live(
    cert: &DelegationCert,
    expected_account_id: &AccountId,
    now: u64,
    cache: Option<&dyn CertVerifyCache>,
) -> Result<()> {
    check_delegation_cert_cheap(cert, expected_account_id, now)?;
    let digest = cert.cert_digest();
    if cache.is_some_and(|cache| cache.contains(&digest)) {
        return Ok(());
    }
    cert.verify_signature()?;
    if let Some(cache) = cache {
        cache.insert(digest);
    }
    Ok(())
}

/// The cheap half of [`verify_delegation_cert_live`]: structure, account binding and freshness,
/// without the `SLH-DSA-SHA2-256f` verification.
pub fn check_delegation_cert_cheap(
    cert: &DelegationCert,
    expected_account_id: &AccountId,
    now: u64,
) -> Result<()> {
    cert.validate_cheap(Some(expected_account_id), None)?;
    cert.check_freshness_live(now, MAX_CLOCK_SKEW)?;
    Ok(())
}

/// Per-account asynchronous serialization gate coordinating authentication through operation
/// commit with concurrent certificate/credential rotations across [`HandshakeV3Server`](crate::handshake_v3::HandshakeV3Server),
/// [`MailboxV3Server`](crate::mailbox_v3::MailboxV3Server), and
/// [`authenticate_subscription_serialized`](crate::notify_v3::authenticate_subscription_serialized).
///
/// Cloning an [`AccountGate`] shares the same underlying per-account lock table. Idle account
/// entries are removed once no guard or pending waiter remains.
///
/// Multi-service deployments running [`HandshakeV3Server`](crate::handshake_v3::HandshakeV3Server),
/// [`MailboxV3Server`](crate::mailbox_v3::MailboxV3Server), and
/// [`authenticate_subscription_serialized`](crate::notify_v3::authenticate_subscription_serialized)
/// over a shared store should share one [`AccountGate`] (either via [`AccountGate::v3_servers`] or
/// by passing `.gate(gate.clone())` to each builder) so certificate/notify rotations cannot
/// interleave between authentication and commit.
#[cfg(feature = "server")]
#[derive(Clone, Default)]
pub struct AccountGate {
    slots: std::sync::Arc<Mutex<std::collections::HashMap<AccountId, GateSlot>>>,
}

#[cfg(feature = "server")]
struct GateSlot {
    locked: bool,
    next_ticket: u64,
    waiters: VecDeque<(u64, Option<core::task::Waker>)>,
}

#[cfg(feature = "server")]
impl fmt::Debug for AccountGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("AccountGate");
        match self.slots.try_lock() {
            Ok(slots) => {
                s.field("active_accounts", &slots.len());
            }
            Err(_) => {
                s.field("state", &"<locked>");
            }
        }
        s.finish()
    }
}

#[cfg(feature = "server")]
pub(crate) struct AccountGateGuard {
    slots: std::sync::Arc<Mutex<std::collections::HashMap<AccountId, GateSlot>>>,
    account_id: AccountId,
}

#[cfg(feature = "server")]
impl Drop for AccountGateGuard {
    fn drop(&mut self) {
        let waker = {
            let mut map = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(slot) = map.get_mut(&self.account_id) {
                slot.locked = false;
                if let Some((_, next_waker)) = slot.waiters.front_mut() {
                    next_waker.take()
                } else {
                    map.remove(&self.account_id);
                    None
                }
            } else {
                None
            }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

#[cfg(feature = "server")]
pub(crate) struct AccountLockFuture {
    slots: std::sync::Arc<Mutex<std::collections::HashMap<AccountId, GateSlot>>>,
    account_id: AccountId,
    ticket: Option<u64>,
    acquired: bool,
}

#[cfg(feature = "server")]
impl core::future::Future for AccountLockFuture {
    type Output = AccountGateGuard;

    fn poll(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Self::Output> {
        let this = self.get_mut();
        let mut map = this
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let slot = map.entry(this.account_id).or_insert_with(|| GateSlot {
            locked: false,
            next_ticket: 0,
            waiters: VecDeque::new(),
        });
        let can_acquire = !slot.locked
            && match this.ticket {
                None => slot.waiters.is_empty(),
                Some(ticket) => slot
                    .waiters
                    .front()
                    .is_some_and(|(head, _)| *head == ticket),
            };
        if can_acquire {
            if this.ticket.is_some() {
                slot.waiters.pop_front();
            }
            slot.locked = true;
            this.acquired = true;
            return core::task::Poll::Ready(AccountGateGuard {
                slots: std::sync::Arc::clone(&this.slots),
                account_id: this.account_id,
            });
        }
        if let Some(ticket) = this.ticket {
            if let Some((_, waker_slot)) = slot.waiters.iter_mut().find(|(t, _)| *t == ticket) {
                *waker_slot = Some(cx.waker().clone());
            } else {
                slot.waiters.push_back((ticket, Some(cx.waker().clone())));
            }
        } else {
            let ticket = slot.next_ticket;
            slot.next_ticket = slot.next_ticket.wrapping_add(1);
            slot.waiters.push_back((ticket, Some(cx.waker().clone())));
            this.ticket = Some(ticket);
        }
        core::task::Poll::Pending
    }
}

#[cfg(feature = "server")]
impl Drop for AccountLockFuture {
    fn drop(&mut self) {
        if self.acquired {
            return;
        }
        let Some(ticket) = self.ticket else {
            return;
        };
        let waker = {
            let mut map = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(slot) = map.get_mut(&self.account_id) {
                if let Some(pos) = slot.waiters.iter().position(|(t, _)| *t == ticket) {
                    slot.waiters.remove(pos);
                }
                if !slot.locked {
                    if let Some((_, next_waker)) = slot.waiters.front_mut() {
                        next_waker.take()
                    } else {
                        map.remove(&self.account_id);
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

#[cfg(feature = "server")]
impl AccountGate {
    /// Creates a new shared per-account serialization gate.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a paired [`HandshakeV3Server`](crate::handshake_v3::HandshakeV3Server) and
    /// [`MailboxV3Server`](crate::mailbox_v3::MailboxV3Server) sharing `store`, `server_id`, and
    /// this [`AccountGate`], with default limits and the system clock.
    #[must_use]
    pub fn v3_servers<S: Clone>(
        &self,
        store: S,
        server_id: crate::NormalizedAudience,
    ) -> (
        crate::handshake_v3::HandshakeV3Server<S>,
        crate::mailbox_v3::MailboxV3Server<S>,
    ) {
        let handshake = crate::handshake_v3::HandshakeV3Server::builder(store.clone())
            .server_id(server_id.clone())
            .gate(self.clone())
            .build();
        let mailbox = crate::mailbox_v3::MailboxV3Server::builder(store)
            .server_id(server_id)
            .gate(self.clone())
            .build();
        (handshake, mailbox)
    }

    pub(crate) fn lock(&self, account_id: AccountId) -> AccountLockFuture {
        AccountLockFuture {
            slots: std::sync::Arc::clone(&self.slots),
            account_id,
            ticket: None,
            acquired: false,
        }
    }
}

/// Server-side helpers over the `storage` traits.
#[cfg(feature = "server")]
pub(crate) mod server {
    use storage::LocalHandshakeStoreV3;

    use super::*;

    /// Authenticates a routine signed `request` against the stored active certificate of its
    /// account, returning `(account_id, active_record)`. Cheap checks run before the store
    /// lookup; an account that never published is [`ErrorKind::NotFound`].
    pub(crate) async fn authenticate_record<S, R>(
        store: &S,
        request: &R,
        server_id: &str,
        now: u64,
    ) -> Result<(AccountId, storage::IdentityCertRecord)>
    where
        S: LocalHandshakeStoreV3,
        R: SignedRequest,
    {
        verify_audience(request.signed_audience(), server_id)?;
        let account_id = crate::account_id(request.signed_account_id())?;
        check_positive_safe_integer(request.signed_cert_seq())?;
        check_positive_safe_integer(request.signed_timestamp())?;
        if request.request_signature().len() != OP_SIGNATURE_LENGTH {
            return Err(ErrorKind::Malformed.into());
        }
        check_recent(request.signed_timestamp(), now)?;
        let record = store
            .get_identity_cert(&account_id)
            .await?
            .ok_or(ErrorKind::NotFound)?;
        verify_signed(request, server_id, &ActiveCert::from(&record), now)?;
        Ok((account_id, record))
    }

    /// Authenticates a routine signed `request` against the stored active certificate of its
    /// account, as [`verify_signed`] does.
    pub(crate) async fn authenticate<S, R>(
        store: &S,
        request: &R,
        server_id: &str,
        now: u64,
    ) -> Result<AccountId>
    where
        S: LocalHandshakeStoreV3,
        R: SignedRequest,
    {
        authenticate_record(store, request, server_id, now)
            .await
            .map(|(account_id, _)| account_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_cache_is_bounded_and_ordered() {
        let cache = MemoryCertVerifyCache::new(2);
        assert!(cache.is_empty());
        cache.insert([1; 64]);
        cache.insert([2; 64]);
        cache.insert([2; 64]);
        assert_eq!(cache.len(), 2);
        cache.insert([3; 64]);
        assert!(!cache.contains(&[1; 64]));
        assert!(cache.contains(&[2; 64]) && cache.contains(&[3; 64]));
        let none = MemoryCertVerifyCache::new(0);
        none.insert([1; 64]);
        assert!(!none.contains(&[1; 64]));
    }

    #[test]
    fn active_cert_liveness_honors_skew() {
        let op = OpSecretKey::from_seed(&[9; 32]).public_key();
        let active = ActiveCert {
            account_id: AccountId::from_bytes([1; 32]),
            cert_seq: 1,
            issued_at: 10_000_000,
            expires_at: 20_000_000,
            op_pk: &op,
        };
        assert!(active.check_live(10_000_000 - MAX_CLOCK_SKEW).is_ok());
        assert!(active.check_live(20_000_000 + MAX_CLOCK_SKEW - 1).is_ok());
        for now in [
            10_000_000 - MAX_CLOCK_SKEW - 1,
            20_000_000 + MAX_CLOCK_SKEW,
            u64::MAX,
        ] {
            assert_eq!(
                active.check_live(now).unwrap_err().kind(),
                ErrorKind::CertExpired
            );
        }
    }

    #[cfg(feature = "server")]
    #[test]
    fn account_gate_is_cancellation_safe_fifo_and_cleans_up() {
        use core::future::Future;
        use core::pin::Pin;
        use core::task::{Context, Poll, Waker};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use std::task::Wake;

        struct CountWaker(AtomicUsize);
        impl Wake for CountWaker {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let make_cx = || {
            let counter = Arc::new(CountWaker(AtomicUsize::new(0)));
            let waker = Waker::from(Arc::clone(&counter));
            (counter, waker)
        };

        let gate = AccountGate::new();
        let acct = AccountId::from_bytes([0x42; 32]);

        // 1. A acquires; B and C queue; B is polled repeatedly without growing waiter queue;
        //    A releases (waking B), then B is cancelled BEFORE polling -> C MUST be woken
        //    immediately and acquire the lock, and map MUST clean up to 0.
        let (_, w_a) = make_cx();
        let mut cx_a = Context::from_waker(&w_a);
        let mut fut_a = gate.lock(acct);
        let guard_a = match Pin::new(&mut fut_a).poll(&mut cx_a) {
            Poll::Ready(g) => g,
            Poll::Pending => panic!("A should acquire immediately"),
        };

        let (cnt_b, w_b) = make_cx();
        let mut cx_b = Context::from_waker(&w_b);
        let mut fut_b = gate.lock(acct);
        assert!(Pin::new(&mut fut_b).poll(&mut cx_b).is_pending());
        // Repeated polls of B must update in place rather than pushing duplicate wakers.
        assert!(Pin::new(&mut fut_b).poll(&mut cx_b).is_pending());
        assert!(Pin::new(&mut fut_b).poll(&mut cx_b).is_pending());
        assert_eq!(
            gate.slots.lock().unwrap().get(&acct).unwrap().waiters.len(),
            1
        );

        let (cnt_c, w_c) = make_cx();
        let mut cx_c = Context::from_waker(&w_c);
        let mut fut_c = gate.lock(acct);
        assert!(Pin::new(&mut fut_c).poll(&mut cx_c).is_pending());
        assert_eq!(
            gate.slots.lock().unwrap().get(&acct).unwrap().waiters.len(),
            2
        );

        // Drop A: wakes B (not C yet).
        drop(guard_a);
        assert_eq!(cnt_b.0.load(Ordering::SeqCst), 1);
        assert_eq!(cnt_c.0.load(Ordering::SeqCst), 0);

        // Cancel B BEFORE B polls: must pass wakeup baton to C immediately!
        drop(fut_b);
        assert_eq!(cnt_c.0.load(Ordering::SeqCst), 1);

        // C acquires cleanly.
        let guard_c = match Pin::new(&mut fut_c).poll(&mut cx_c) {
            Poll::Ready(g) => g,
            Poll::Pending => panic!("C should acquire after B was cancelled"),
        };
        drop(guard_c);
        assert!(gate.slots.lock().unwrap().is_empty());

        // 2. B cancelled WHILE A still holds lock -> A unlocks -> wakes C directly.
        let mut fut_a2 = gate.lock(acct);
        let guard_a2 = match Pin::new(&mut fut_a2).poll(&mut cx_a) {
            Poll::Ready(g) => g,
            Poll::Pending => panic!("A2 should acquire"),
        };
        let mut fut_b2 = gate.lock(acct);
        assert!(Pin::new(&mut fut_b2).poll(&mut cx_b).is_pending());
        let (cnt_c2, w_c2) = make_cx();
        let mut cx_c2 = Context::from_waker(&w_c2);
        let mut fut_c2 = gate.lock(acct);
        assert!(Pin::new(&mut fut_c2).poll(&mut cx_c2).is_pending());
        drop(fut_b2);
        assert_eq!(cnt_c2.0.load(Ordering::SeqCst), 0);
        drop(guard_a2);
        assert_eq!(cnt_c2.0.load(Ordering::SeqCst), 1);
        let guard_c2 = match Pin::new(&mut fut_c2).poll(&mut cx_c2) {
            Poll::Ready(g) => g,
            Poll::Pending => panic!("C2 should acquire"),
        };
        drop(guard_c2);
        assert!(gate.slots.lock().unwrap().is_empty());

        // 3. Sole waiter cancelled after A unlocks cleans up the slot completely.
        let mut fut_a3 = gate.lock(acct);
        let guard_a3 = match Pin::new(&mut fut_a3).poll(&mut cx_a) {
            Poll::Ready(g) => g,
            Poll::Pending => panic!("A3 should acquire"),
        };
        let mut fut_b3 = gate.lock(acct);
        assert!(Pin::new(&mut fut_b3).poll(&mut cx_b).is_pending());
        drop(guard_a3);
        drop(fut_b3);
        assert!(gate.slots.lock().unwrap().is_empty());
    }
}
