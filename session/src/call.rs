//! Ephemeral per-call pure post-quantum key agreement (`ML-KEM-1024` + `HKDF-SHA512`) and
//! authenticated in-call `RTCDataChannel` control framing (`AES-256-GCM`).
//!
//! Every WebRTC call derives fresh media and control keys strictly in RAM without persisting any
//! call key material to disk:
//!
//! 1. The caller runs [`CallInitiator::start`] to generate an ephemeral `ML-KEM-1024` keypair
//!    (`1,568`-byte encapsulation key) and a 32-byte CSPRNG nonce, sending both inside an
//!    authenticated `party.v3` `CallOffer`.
//! 2. The callee runs [`CallResponder::accept`] to validate the encapsulation key (including FIPS
//!    203 modulus checks), encapsulate a fresh 32-byte shared secret, generate a 32-byte CSPRNG
//!    nonce, and derive epoch `0` directional media keys ([`MediaEpochKeys`]), directional control
//!    `RTCDataChannel` keys, a chaining secret, and an 8-byte short authentication string (SAS).
//! 3. The caller completes the exchange with [`CallInitiator::finish`], immediately consuming and
//!    zeroizing its ephemeral `ML-KEM-1024` decapsulation seed.
//! 4. Long-running calls rotate media and control keys with mid-call `ML-KEM-1024` rekeys
//!    ([`CallKeySession::start_rekey`], [`CallKeySession::respond_rekey`] /
//!    [`CallKeySession::respond_rekey_with_control_reply`], [`CallKeySession::finish_rekey`]),
//!    mixing `prev_chain_secret || new_ss` via `HKDF-SHA512` for both forward secrecy and
//!    post-compromise security.

use core::fmt;

use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, AeadInOut, Payload},
};
use hkdf::Hkdf;
use ratchetx2::{
    KEM_CT_LENGTH, KEM_EK_LENGTH, KEM_SHARED_SECRET_LENGTH, KemEncapsulationKey, KemSeed,
};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    HANDSHAKE_ID_LENGTH,
    error::{Error, ErrorKind, Result},
};

/// Byte length of a random per-call identifier (`call_id`).
pub const CALL_ID_LENGTH: usize = protocol::content::CALL_ID_LENGTH;
/// Byte length of per-call and per-rekey CSPRNG nonces.
pub const CALL_NONCE_LENGTH: usize = protocol::content::CALL_NONCE_LENGTH;
/// Byte length of a FIPS 203 `ML-KEM-1024` encapsulation key (`1,568` bytes).
pub const CALL_KEM_EK_LENGTH: usize = KEM_EK_LENGTH;
/// Byte length of a FIPS 203 `ML-KEM-1024` ciphertext (`1,568` bytes).
pub const CALL_KEM_CT_LENGTH: usize = KEM_CT_LENGTH;
/// Byte length of each directional `AES-256-GCM` media or control key (`32` bytes).
pub const CALL_KEY_LENGTH: usize = 32;
/// Byte length of each directional `AES-256-GCM` 96-bit base IV (`12` bytes).
pub const CALL_IV_LENGTH: usize = 12;
/// Byte length of the call short authentication string (SAS) seed (`8` bytes -> 10 digits).
pub const CALL_SAS_LENGTH: usize = 8;
/// Wire format version byte prefixed to every encrypted control `RTCDataChannel` frame.
pub const CONTROL_FRAME_VERSION: u8 = 1;
/// Byte length of the unencrypted control frame header (`version[1] || epoch[4] || counter[8]`).
pub const CONTROL_HEADER_LENGTH: usize = 1 + 4 + 8;
/// Byte length of the `AES-256-GCM` authentication tag appended to control frames.
pub const CONTROL_TAG_LENGTH: usize = 16;
/// Number of recent counters tracked by the per-epoch sliding replay window.
pub const CONTROL_REPLAY_WINDOW: u64 = 64;
/// Number of previous receive epochs retained after a rekey for in-flight control frames.
pub const MAX_RETAINED_RECV_EPOCHS: usize = 2;
/// Maximum plaintext length accepted by [`CallKeySession::encrypt_control`] (64 KiB).
pub const MAX_CONTROL_PLAINTEXT_BYTES: usize = 64 * 1024;

/// Domain prefix binding call metadata into every KDF info and control AAD.
pub const CALL_CONTEXT_DOMAIN: &[u8] = b"ratchetx2.call.v1\0";
const CALL_INIT_LABEL: &[u8] = b"init\0";
const CALL_REKEY_LABEL: &[u8] = b"rekey\0";
const CALL_CONTROL_AAD_DOMAIN: &[u8] = b"ratchetx2.call.v1/ctrl\0";
const CALL_KEM_TRANSCRIPT_DOMAIN: &[u8] = b"ratchetx2.call.v1/kem\0";
const CALL_REKEY_OFFER_DIGEST_DOMAIN: &[u8] = b"ratchetx2.call.v1/rekey-offer\0";

const DIR_INIT_TO_RESP: u8 = 0x01;
const DIR_RESP_TO_INIT: u8 = 0x02;

const CONTEXT_TRANSCRIPT_LENGTH: usize =
    CALL_CONTEXT_DOMAIN.len() + CALL_ID_LENGTH + 32 + 32 + HANDSHAKE_ID_LENGTH;
const CONTROL_AAD_LENGTH: usize =
    CALL_CONTROL_AAD_DOMAIN.len() + CONTEXT_TRANSCRIPT_LENGTH + 1 + CONTROL_HEADER_LENGTH;

const INITIAL_OKM_LENGTH: usize =
    (CALL_KEY_LENGTH + CALL_IV_LENGTH) * 4 + CALL_KEY_LENGTH + CALL_SAS_LENGTH;
const REKEY_OKM_LENGTH: usize = (CALL_KEY_LENGTH + CALL_IV_LENGTH) * 4 + CALL_KEY_LENGTH;

const _: () = {
    assert!(CALL_ID_LENGTH == 16);
    assert!(CALL_NONCE_LENGTH == 32);
    assert!(CALL_KEM_EK_LENGTH == 1_568);
    assert!(CALL_KEM_CT_LENGTH == 1_568);
    assert!(CONTROL_REPLAY_WINDOW == u64::BITS as u64);
    assert!(CONTEXT_TRANSCRIPT_LENGTH == 130);
    assert!(INITIAL_OKM_LENGTH == 216);
    assert!(REKEY_OKM_LENGTH == 208);
};

/// Generate a fresh 16-byte random call identifier from the system CSPRNG.
pub fn generate_call_id() -> Result<[u8; CALL_ID_LENGTH]> {
    let mut id = [0u8; CALL_ID_LENGTH];
    getrandom::fill(&mut id).map_err(|e| Error::new(ErrorKind::RandomnessUnavailable, e))?;
    Ok(id)
}

fn generate_nonce() -> Result<[u8; CALL_NONCE_LENGTH]> {
    let mut nonce = [0u8; CALL_NONCE_LENGTH];
    getrandom::fill(&mut nonce).map_err(|e| Error::new(ErrorKind::RandomnessUnavailable, e))?;
    Ok(nonce)
}

fn fixed_nonce(bytes: &[u8]) -> Result<[u8; CALL_NONCE_LENGTH]> {
    bytes
        .try_into()
        .map_err(|_| ErrorKind::InvalidArgument.into())
}

fn kem_transcript_hash(ek: &[u8; CALL_KEM_EK_LENGTH], ct: &[u8; CALL_KEM_CT_LENGTH]) -> [u8; 64] {
    Sha512::new()
        .chain_update(CALL_KEM_TRANSCRIPT_DOMAIN)
        .chain_update(ek)
        .chain_update(ct)
        .finalize()
        .into()
}

fn rekey_offer_digest(
    ek: &[u8; CALL_KEM_EK_LENGTH],
    offer_nonce: &[u8; CALL_NONCE_LENGTH],
) -> [u8; 64] {
    Sha512::new()
        .chain_update(CALL_REKEY_OFFER_DIGEST_DOMAIN)
        .chain_update(ek)
        .chain_update(offer_nonce)
        .finalize()
        .into()
}

/// Session-bound call metadata authenticated into every call key derivation and control AAD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallContext {
    /// Random 16-byte identifier scoped to a single call attempt.
    pub call_id: [u8; CALL_ID_LENGTH],
    /// 32-byte `AccountId` of the peer that originated `CallOffer`.
    pub initiator_account_id: [u8; 32],
    /// 32-byte `AccountId` of the peer that answered with `CallAnswer`.
    pub responder_account_id: [u8; 32],
    /// 32-byte deterministic `handshake_id` of the parent Pure-PQC v3 session.
    pub handshake_id: [u8; HANDSHAKE_ID_LENGTH],
}

impl CallContext {
    /// Canonical domain-separated transcript bytes:
    /// `"ratchetx2.call.v1\0" || call_id[16] || initiator_account_id[32] || responder_account_id[32] || handshake_id[32]`.
    #[must_use]
    pub fn transcript_bytes(&self) -> [u8; CONTEXT_TRANSCRIPT_LENGTH] {
        let mut out = [0u8; CONTEXT_TRANSCRIPT_LENGTH];
        let mut offset = 0;
        let parts: [&[u8]; 5] = [
            CALL_CONTEXT_DOMAIN,
            &self.call_id,
            &self.initiator_account_id,
            &self.responder_account_id,
            &self.handshake_id,
        ];
        for part in parts {
            out[offset..offset + part.len()].copy_from_slice(part);
            offset += part.len();
        }
        out
    }
}

/// Local peer's role in the initial call setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallRole {
    /// Originated `CallOffer`.
    Initiator,
    /// Accepted `CallOffer` with `CallAnswer`.
    Responder,
}

/// Directional `AES-256-GCM` media keys and 96-bit base IVs for one call key epoch.
///
/// Zeroized on drop; [`Debug`](fmt::Debug) never prints key or IV bytes; equality is constant-time.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MediaEpochKeys {
    /// Monotonic key epoch (`0` for initial setup, `1..` for mid-call `ML-KEM-1024` rekeys).
    pub epoch: u32,
    /// 32-byte `AES-256-GCM` key for encrypting outgoing media frames.
    pub send_key: [u8; CALL_KEY_LENGTH],
    /// 12-byte base IV for outgoing media frames.
    pub send_iv: [u8; CALL_IV_LENGTH],
    /// 32-byte `AES-256-GCM` key for decrypting incoming media frames.
    pub recv_key: [u8; CALL_KEY_LENGTH],
    /// 12-byte base IV for incoming media frames.
    pub recv_iv: [u8; CALL_IV_LENGTH],
}

impl ConstantTimeEq for MediaEpochKeys {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.epoch.to_be_bytes().ct_eq(&other.epoch.to_be_bytes())
            & self.send_key.ct_eq(&other.send_key)
            & self.send_iv.ct_eq(&other.send_iv)
            & self.recv_key.ct_eq(&other.recv_key)
            & self.recv_iv.ct_eq(&other.recv_iv)
    }
}

impl PartialEq for MediaEpochKeys {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for MediaEpochKeys {}

impl fmt::Debug for MediaEpochKeys {
    /// Redacts all key and IV bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaEpochKeys")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// Ephemeral initiator state held between sending `CallOffer` and receiving `CallAnswer`.
///
/// Never persist to disk; its `ML-KEM-1024` decapsulation seed is zeroized immediately when
/// [`CallInitiator::finish`] completes or when dropped.
pub struct CallInitiator {
    context: CallContext,
    kem_seed: KemSeed,
    ek: KemEncapsulationKey,
    caller_nonce: Zeroizing<[u8; CALL_NONCE_LENGTH]>,
}

impl Drop for CallInitiator {
    fn drop(&mut self) {
        self.kem_seed.zeroize();
        self.ek.zeroize();
        self.caller_nonce.zeroize();
    }
}

impl ZeroizeOnDrop for CallInitiator {}

impl fmt::Debug for CallInitiator {
    /// Redacts the `ML-KEM-1024` decapsulation seed and caller nonce.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallInitiator")
            .field("context", &self.context)
            .finish_non_exhaustive()
    }
}

impl CallInitiator {
    /// Generate an ephemeral `ML-KEM-1024` keypair and 32-byte CSPRNG caller nonce for `context`,
    /// returning `(initiator, kem_encapsulation_key, caller_nonce)`.
    pub fn start(
        context: CallContext,
    ) -> Result<(Self, [u8; CALL_KEM_EK_LENGTH], [u8; CALL_NONCE_LENGTH])> {
        let kem_seed =
            KemSeed::try_generate().map_err(|e| Error::new(ErrorKind::RandomnessUnavailable, e))?;
        let ek = kem_seed.encapsulation_key();
        let ek_bytes = *ek.as_bytes();
        let caller_nonce = generate_nonce()?;
        let initiator = Self {
            context,
            kem_seed,
            ek,
            caller_nonce: Zeroizing::new(caller_nonce),
        };
        Ok((initiator, ek_bytes, caller_nonce))
    }

    /// Borrow the bound [`CallContext`].
    #[must_use]
    pub const fn context(&self) -> &CallContext {
        &self.context
    }

    /// Complete epoch `0` key derivation from the callee's 1,568-byte `ML-KEM-1024` `ciphertext`
    /// and 32-byte `callee_nonce`, consuming and immediately zeroizing the ephemeral `KemSeed`.
    pub fn finish(self, ciphertext: &[u8], callee_nonce: &[u8]) -> Result<CallKeySession> {
        let callee_nonce = fixed_nonce(callee_nonce)?;
        let ct: &[u8; CALL_KEM_CT_LENGTH] =
            ciphertext.try_into().map_err(|_| ErrorKind::InvalidKeys)?;
        let ss = self.kem_seed.decapsulate(ct)?;
        let kem_transcript = kem_transcript_hash(self.ek.as_bytes(), ct);
        let session = derive_initial_session(
            self.context,
            CallRole::Initiator,
            &ss,
            &self.caller_nonce,
            &callee_nonce,
            &kem_transcript,
        );
        // `self` drops here, zeroizing `kem_seed`, `ek`, and `caller_nonce`.
        Ok(session)
    }
}

/// Stateless responder entry point for accepting a `CallOffer`.
#[derive(Debug, Clone, Copy)]
pub struct CallResponder;

impl CallResponder {
    /// Validate the caller's 1,568-byte `ML-KEM-1024` `encapsulation_key` (including FIPS 203
    /// coefficient modulus checks) and 32-byte `caller_nonce`, encapsulate a fresh shared secret,
    /// and derive epoch `0` call keys.
    ///
    /// Returns `(kem_ciphertext, callee_nonce, call_key_session)`.
    pub fn accept(
        context: CallContext,
        encapsulation_key: &[u8],
        caller_nonce: &[u8],
    ) -> Result<(
        [u8; CALL_KEM_CT_LENGTH],
        [u8; CALL_NONCE_LENGTH],
        CallKeySession,
    )> {
        let caller_nonce = fixed_nonce(caller_nonce)?;
        let ek = KemEncapsulationKey::from_bytes(encapsulation_key)?;
        let (ct_vec, ss) = ek.encapsulate()?;
        let mut ct = [0u8; CALL_KEM_CT_LENGTH];
        ct.copy_from_slice(&ct_vec);
        let callee_nonce = generate_nonce()?;
        let kem_transcript = kem_transcript_hash(ek.as_bytes(), &ct);
        let session = derive_initial_session(
            context,
            CallRole::Responder,
            &ss,
            &caller_nonce,
            &callee_nonce,
            &kem_transcript,
        );
        Ok((ct, callee_nonce, session))
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct ControlSendEpoch {
    epoch: u32,
    key: [u8; CALL_KEY_LENGTH],
    base_iv: [u8; CALL_IV_LENGTH],
    next_counter: u64,
}

#[derive(Default, Zeroize)]
struct ReplayWindow {
    initialized: bool,
    highest: u64,
    bitmap: u64,
}

impl ReplayWindow {
    fn check(&self, counter: u64) -> Result<()> {
        if !self.initialized || counter > self.highest {
            return Ok(());
        }
        let delta = self.highest - counter;
        if delta >= CONTROL_REPLAY_WINDOW || ((self.bitmap >> delta) & 1) != 0 {
            return Err(ErrorKind::DuplicateMessage.into());
        }
        Ok(())
    }

    fn record(&mut self, counter: u64) {
        if !self.initialized {
            self.initialized = true;
            self.highest = counter;
            self.bitmap = 1;
            return;
        }
        if counter > self.highest {
            let shift = counter - self.highest;
            self.bitmap = if shift >= CONTROL_REPLAY_WINDOW {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest = counter;
        } else {
            let delta = self.highest - counter;
            debug_assert!(delta < CONTROL_REPLAY_WINDOW);
            self.bitmap |= 1u64 << delta;
        }
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct ControlRecvEpoch {
    epoch: u32,
    key: [u8; CALL_KEY_LENGTH],
    base_iv: [u8; CALL_IV_LENGTH],
    window: ReplayWindow,
}

struct PendingRekey {
    epoch: u32,
    kem_seed: KemSeed,
    ek: KemEncapsulationKey,
    nonce: Zeroizing<[u8; CALL_NONCE_LENGTH]>,
}

impl Drop for PendingRekey {
    fn drop(&mut self) {
        self.epoch = 0;
        self.kem_seed.zeroize();
        self.ek.zeroize();
        self.nonce.zeroize();
    }
}

impl ZeroizeOnDrop for PendingRekey {}

#[derive(Zeroize, ZeroizeOnDrop)]
struct CachedRekeyReply {
    epoch: u32,
    offer_digest: [u8; 64],
    ct: [u8; CALL_KEM_CT_LENGTH],
    answer_nonce: [u8; CALL_NONCE_LENGTH],
}

/// Active ephemeral pure-PQC call key session for one 1:1 WebRTC call.
///
/// Holds the current epoch's directional media keys, directional `AES-256-GCM` control
/// `RTCDataChannel` keys with a 64-frame sliding replay window, up to [`MAX_RETAINED_RECV_EPOCHS`]
/// previous control receive epochs for in-flight rekey transitions, the chaining secret for
/// mid-call `ML-KEM-1024` rekeying, and the 8-byte call SAS.
///
/// Zeroized on drop; [`Debug`](fmt::Debug) redacts all secret key material.
pub struct CallKeySession {
    context: CallContext,
    role: CallRole,
    epoch: u32,
    media: MediaEpochKeys,
    send_ctrl: ControlSendEpoch,
    recv_ctrl: ControlRecvEpoch,
    prev_recv_epochs: Vec<ControlRecvEpoch>,
    chain_secret: Zeroizing<[u8; CALL_KEY_LENGTH]>,
    sas: [u8; CALL_SAS_LENGTH],
    pending_rekey: Option<PendingRekey>,
    last_rekey_reply: Option<CachedRekeyReply>,
}

impl Drop for CallKeySession {
    fn drop(&mut self) {
        self.media.zeroize();
        self.send_ctrl.zeroize();
        self.recv_ctrl.zeroize();
        for prev in &mut self.prev_recv_epochs {
            prev.zeroize();
        }
        self.prev_recv_epochs.clear();
        self.chain_secret.zeroize();
        self.sas.zeroize();
        self.pending_rekey = None;
        self.last_rekey_reply = None;
    }
}

impl ZeroizeOnDrop for CallKeySession {}

impl fmt::Debug for CallKeySession {
    /// Redacts all media keys, control keys, IVs, chaining secret, SAS, and pending rekey seeds.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallKeySession")
            .field("role", &self.role)
            .field("context", &self.context)
            .field("epoch", &self.epoch)
            .field("pending_rekey_epoch", &self.pending_rekey_epoch())
            .field("retained_recv_epochs", &self.prev_recv_epochs.len())
            .finish_non_exhaustive()
    }
}

struct DerivedEpoch {
    media: MediaEpochKeys,
    send_ctrl: ControlSendEpoch,
    recv_ctrl: ControlRecvEpoch,
    chain_secret: Zeroizing<[u8; CALL_KEY_LENGTH]>,
}

struct PreparedRekeyResponse {
    ct: [u8; CALL_KEM_CT_LENGTH],
    answer_nonce: [u8; CALL_NONCE_LENGTH],
    offer_digest: [u8; 64],
    derived: DerivedEpoch,
}

fn split_epoch_material(role: CallRole, epoch: u32, okm: &[u8]) -> DerivedEpoch {
    let mut init_media_key = [0u8; CALL_KEY_LENGTH];
    let mut init_media_iv = [0u8; CALL_IV_LENGTH];
    let mut resp_media_key = [0u8; CALL_KEY_LENGTH];
    let mut resp_media_iv = [0u8; CALL_IV_LENGTH];
    let mut init_ctrl_key = [0u8; CALL_KEY_LENGTH];
    let mut init_ctrl_iv = [0u8; CALL_IV_LENGTH];
    let mut resp_ctrl_key = [0u8; CALL_KEY_LENGTH];
    let mut resp_ctrl_iv = [0u8; CALL_IV_LENGTH];
    let mut chain_secret = Zeroizing::new([0u8; CALL_KEY_LENGTH]);

    init_media_key.copy_from_slice(&okm[0..32]);
    init_media_iv.copy_from_slice(&okm[32..44]);
    resp_media_key.copy_from_slice(&okm[44..76]);
    resp_media_iv.copy_from_slice(&okm[76..88]);
    init_ctrl_key.copy_from_slice(&okm[88..120]);
    init_ctrl_iv.copy_from_slice(&okm[120..132]);
    resp_ctrl_key.copy_from_slice(&okm[132..164]);
    resp_ctrl_iv.copy_from_slice(&okm[164..176]);
    chain_secret.copy_from_slice(&okm[176..208]);

    let (send_media_key, send_media_iv, recv_media_key, recv_media_iv) = match role {
        CallRole::Initiator => (init_media_key, init_media_iv, resp_media_key, resp_media_iv),
        CallRole::Responder => (resp_media_key, resp_media_iv, init_media_key, init_media_iv),
    };
    let (send_ctrl_key, send_ctrl_iv, recv_ctrl_key, recv_ctrl_iv) = match role {
        CallRole::Initiator => (init_ctrl_key, init_ctrl_iv, resp_ctrl_key, resp_ctrl_iv),
        CallRole::Responder => (resp_ctrl_key, resp_ctrl_iv, init_ctrl_key, init_ctrl_iv),
    };

    // Wipe stack copies before returning.
    init_media_key.zeroize();
    init_media_iv.zeroize();
    resp_media_key.zeroize();
    resp_media_iv.zeroize();
    init_ctrl_key.zeroize();
    init_ctrl_iv.zeroize();
    resp_ctrl_key.zeroize();
    resp_ctrl_iv.zeroize();

    DerivedEpoch {
        media: MediaEpochKeys {
            epoch,
            send_key: send_media_key,
            send_iv: send_media_iv,
            recv_key: recv_media_key,
            recv_iv: recv_media_iv,
        },
        send_ctrl: ControlSendEpoch {
            epoch,
            key: send_ctrl_key,
            base_iv: send_ctrl_iv,
            next_counter: 0,
        },
        recv_ctrl: ControlRecvEpoch {
            epoch,
            key: recv_ctrl_key,
            base_iv: recv_ctrl_iv,
            window: ReplayWindow::default(),
        },
        chain_secret,
    }
}

fn derive_initial_session(
    context: CallContext,
    role: CallRole,
    ss: &[u8; KEM_SHARED_SECRET_LENGTH],
    caller_nonce: &[u8; CALL_NONCE_LENGTH],
    callee_nonce: &[u8; CALL_NONCE_LENGTH],
    kem_transcript: &[u8; 64],
) -> CallKeySession {
    let mut salt = Zeroizing::new([0u8; CALL_NONCE_LENGTH * 2]);
    salt[..CALL_NONCE_LENGTH].copy_from_slice(caller_nonce);
    salt[CALL_NONCE_LENGTH..].copy_from_slice(callee_nonce);

    let (mut prk, hkdf) = Hkdf::<Sha512>::extract(Some(salt.as_slice()), ss.as_slice());
    prk.zeroize();

    let transcript = context.transcript_bytes();
    let epoch_be = 0u32.to_be_bytes();
    let mut okm = Zeroizing::new([0u8; INITIAL_OKM_LENGTH]);
    hkdf.expand_multi_info(
        &[
            transcript.as_slice(),
            CALL_INIT_LABEL,
            epoch_be.as_slice(),
            kem_transcript.as_slice(),
        ],
        okm.as_mut_slice(),
    )
    .expect("216 bytes is a valid HKDF-SHA512 output length");

    let derived = split_epoch_material(role, 0, &okm[..REKEY_OKM_LENGTH]);
    let mut sas = [0u8; CALL_SAS_LENGTH];
    sas.copy_from_slice(&okm[REKEY_OKM_LENGTH..INITIAL_OKM_LENGTH]);

    CallKeySession {
        context,
        role,
        epoch: 0,
        media: derived.media,
        send_ctrl: derived.send_ctrl,
        recv_ctrl: derived.recv_ctrl,
        prev_recv_epochs: Vec::with_capacity(MAX_RETAINED_RECV_EPOCHS),
        chain_secret: derived.chain_secret,
        sas,
        pending_rekey: None,
        last_rekey_reply: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn derive_rekey_epoch(
    context: CallContext,
    role: CallRole,
    epoch: u32,
    prev_chain_secret: &[u8; CALL_KEY_LENGTH],
    new_ss: &[u8; KEM_SHARED_SECRET_LENGTH],
    offer_nonce: &[u8; CALL_NONCE_LENGTH],
    answer_nonce: &[u8; CALL_NONCE_LENGTH],
    kem_transcript: &[u8; 64],
) -> DerivedEpoch {
    let mut salt = Zeroizing::new([0u8; CALL_NONCE_LENGTH * 2]);
    salt[..CALL_NONCE_LENGTH].copy_from_slice(offer_nonce);
    salt[CALL_NONCE_LENGTH..].copy_from_slice(answer_nonce);

    let mut ikm = Zeroizing::new([0u8; CALL_KEY_LENGTH + KEM_SHARED_SECRET_LENGTH]);
    ikm[..CALL_KEY_LENGTH].copy_from_slice(prev_chain_secret);
    ikm[CALL_KEY_LENGTH..].copy_from_slice(new_ss);

    let (mut prk, hkdf) = Hkdf::<Sha512>::extract(Some(salt.as_slice()), ikm.as_slice());
    prk.zeroize();

    let transcript = context.transcript_bytes();
    let epoch_be = epoch.to_be_bytes();
    let mut okm = Zeroizing::new([0u8; REKEY_OKM_LENGTH]);
    hkdf.expand_multi_info(
        &[
            transcript.as_slice(),
            CALL_REKEY_LABEL,
            epoch_be.as_slice(),
            kem_transcript.as_slice(),
        ],
        okm.as_mut_slice(),
    )
    .expect("208 bytes is a valid HKDF-SHA512 output length");

    split_epoch_material(role, epoch, okm.as_slice())
}

fn control_direction(role: CallRole, sending: bool) -> u8 {
    match (role, sending) {
        (CallRole::Initiator, true) | (CallRole::Responder, false) => DIR_INIT_TO_RESP,
        (CallRole::Responder, true) | (CallRole::Initiator, false) => DIR_RESP_TO_INIT,
    }
}

fn control_nonce(base_iv: &[u8; CALL_IV_LENGTH], epoch: u32, counter: u64) -> [u8; CALL_IV_LENGTH] {
    let mut nonce = *base_iv;
    for (dst, src) in nonce[0..4].iter_mut().zip(epoch.to_be_bytes()) {
        *dst ^= src;
    }
    for (dst, src) in nonce[4..12].iter_mut().zip(counter.to_be_bytes()) {
        *dst ^= src;
    }
    nonce
}

fn control_aad(
    context: &CallContext,
    direction: u8,
    header: &[u8; CONTROL_HEADER_LENGTH],
) -> [u8; CONTROL_AAD_LENGTH] {
    let transcript = context.transcript_bytes();
    let mut aad = [0u8; CONTROL_AAD_LENGTH];
    let mut offset = 0;
    aad[offset..offset + CALL_CONTROL_AAD_DOMAIN.len()].copy_from_slice(CALL_CONTROL_AAD_DOMAIN);
    offset += CALL_CONTROL_AAD_DOMAIN.len();
    aad[offset..offset + transcript.len()].copy_from_slice(&transcript);
    offset += transcript.len();
    aad[offset] = direction;
    offset += 1;
    aad[offset..offset + CONTROL_HEADER_LENGTH].copy_from_slice(header);
    aad
}

impl CallKeySession {
    /// Bound [`CallContext`] of this call.
    #[must_use]
    pub const fn context(&self) -> &CallContext {
        &self.context
    }

    /// Local peer's [`CallRole`] in this call.
    #[must_use]
    pub const fn role(&self) -> CallRole {
        self.role
    }

    /// Active key epoch (`0` initially, incremented by 1 on each completed mid-call rekey).
    #[must_use]
    pub const fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Clone of the active epoch's directional [`MediaEpochKeys`] for installing into the WebRTC
    /// Encoded Transform worker.
    #[must_use]
    pub fn media_keys(&self) -> MediaEpochKeys {
        self.media.clone()
    }

    /// Raw 8-byte short authentication string (SAS) derived from the initial `ML-KEM-1024`
    /// exchange and bound to [`CallContext`].
    #[must_use]
    pub const fn sas_bytes(&self) -> [u8; CALL_SAS_LENGTH] {
        self.sas
    }

    /// Deterministic 10-digit call verification code formatted as `"XXXXX XXXXX"`, matching both
    /// peers if and only if they share the exact same call context and `ML-KEM-1024` shared secret.
    #[must_use]
    pub fn sas_digits(&self) -> String {
        let hi = u32::from_be_bytes([self.sas[0], self.sas[1], self.sas[2], self.sas[3]]) % 100_000;
        let lo = u32::from_be_bytes([self.sas[4], self.sas[5], self.sas[6], self.sas[7]]) % 100_000;
        format!("{hi:05} {lo:05}")
    }

    /// Target epoch of an in-flight local rekey initiated via [`start_rekey`](Self::start_rekey),
    /// if any.
    #[must_use]
    pub fn pending_rekey_epoch(&self) -> Option<u32> {
        self.pending_rekey.as_ref().map(|p| p.epoch)
    }

    /// Pending local rekey offer `(epoch, kem_encapsulation_key, offer_nonce)` initiated via
    /// [`start_rekey`](Self::start_rekey), if any.
    ///
    /// Allows callers to retransmit the exact same `CallRekeyOffer` on timeout or transient send
    /// failure without discarding the ephemeral `ML-KEM-1024` decapsulation seed.
    #[must_use]
    pub fn pending_rekey_offer(
        &self,
    ) -> Option<(u32, [u8; CALL_KEM_EK_LENGTH], [u8; CALL_NONCE_LENGTH])> {
        self.pending_rekey
            .as_ref()
            .map(|p| (p.epoch, *p.ek.as_bytes(), *p.nonce))
    }

    /// Abort any in-flight local rekey and immediately zeroize its ephemeral `KemSeed`.
    ///
    /// Intended for glare deferral before sending or call teardown; callers should retain the
    /// pending rekey across retransmit timeouts and use [`pending_rekey_offer`](Self::pending_rekey_offer)
    /// to retry idempotently.
    pub fn cancel_rekey(&mut self) {
        self.pending_rekey = None;
    }

    /// Encrypt one control `RTCDataChannel` message under the active send epoch using
    /// `AES-256-GCM`, monotonic counter nonce derivation, and call/epoch/direction AAD.
    ///
    /// Returns `[version(1B) || epoch(4B BE) || counter(8B BE) || ciphertext || tag(16B)]`.
    /// Fails with [`ErrorKind::LimitExceeded`] if `plaintext.len() > MAX_CONTROL_PLAINTEXT_BYTES`
    /// or [`ErrorKind::CounterExhausted`] if the 64-bit counter is exhausted.
    pub fn encrypt_control(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if plaintext.len() > MAX_CONTROL_PLAINTEXT_BYTES {
            return Err(ErrorKind::LimitExceeded.into());
        }
        let counter = self.send_ctrl.next_counter;
        let next_counter = counter.checked_add(1).ok_or(ErrorKind::CounterExhausted)?;
        let epoch = self.send_ctrl.epoch;

        let mut header = [0u8; CONTROL_HEADER_LENGTH];
        header[0] = CONTROL_FRAME_VERSION;
        header[1..5].copy_from_slice(&epoch.to_be_bytes());
        header[5..13].copy_from_slice(&counter.to_be_bytes());

        let nonce = control_nonce(&self.send_ctrl.base_iv, epoch, counter);
        let aad = control_aad(&self.context, control_direction(self.role, true), &header);
        let mut frame =
            Vec::with_capacity(CONTROL_HEADER_LENGTH + plaintext.len() + CONTROL_TAG_LENGTH);
        frame.extend_from_slice(&header);
        frame.extend_from_slice(plaintext);
        let tag = Aes256Gcm::new(&self.send_ctrl.key.into())
            .encrypt_inout_detached(
                &nonce.into(),
                &aad,
                (&mut frame[CONTROL_HEADER_LENGTH..]).into(),
            )
            .map_err(|_| ErrorKind::Protocol)?;
        frame.extend_from_slice(tag.as_slice());

        self.send_ctrl.next_counter = next_counter;
        Ok(frame)
    }

    /// Authenticate and decrypt one control `RTCDataChannel` frame, enforcing the 64-frame sliding
    /// replay window per epoch strictly after AEAD verification succeeds.
    ///
    /// Accepts frames from the active receive epoch or up to [`MAX_RETAINED_RECV_EPOCHS`]
    /// immediately preceding epochs to avoid drops during mid-call rekeys.
    pub fn decrypt_control(&mut self, frame: &[u8]) -> Result<Vec<u8>> {
        if frame.len() < CONTROL_HEADER_LENGTH + CONTROL_TAG_LENGTH {
            return Err(ErrorKind::InvalidMessage.into());
        }
        if frame.len() > CONTROL_HEADER_LENGTH + MAX_CONTROL_PLAINTEXT_BYTES + CONTROL_TAG_LENGTH {
            return Err(ErrorKind::LimitExceeded.into());
        }
        if frame[0] != CONTROL_FRAME_VERSION {
            return Err(ErrorKind::InvalidMessage.into());
        }
        let header: [u8; CONTROL_HEADER_LENGTH] = frame[..CONTROL_HEADER_LENGTH]
            .try_into()
            .expect("header length checked above");
        let epoch = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
        let counter = u64::from_be_bytes([
            header[5], header[6], header[7], header[8], header[9], header[10], header[11],
            header[12],
        ]);
        let ciphertext = &frame[CONTROL_HEADER_LENGTH..];
        let direction = control_direction(self.role, false);
        let aad = control_aad(&self.context, direction, &header);

        let recv_epoch = if self.recv_ctrl.epoch == epoch {
            &mut self.recv_ctrl
        } else if let Some(prev) = self.prev_recv_epochs.iter_mut().find(|e| e.epoch == epoch) {
            prev
        } else {
            return Err(ErrorKind::Undecryptable.into());
        };

        recv_epoch.window.check(counter)?;
        let nonce = control_nonce(&recv_epoch.base_iv, epoch, counter);
        let plaintext = Aes256Gcm::new(&recv_epoch.key.into())
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| ErrorKind::Undecryptable)?;
        recv_epoch.window.record(counter);
        Ok(plaintext)
    }

    /// Initiate a mid-call `ML-KEM-1024` rekey for `epoch = self.epoch() + 1`, storing the
    /// ephemeral decapsulation seed in memory until [`finish_rekey`](Self::finish_rekey) or
    /// [`cancel_rekey`](Self::cancel_rekey).
    ///
    /// Fails with [`ErrorKind::Protocol`] if a local rekey is already in flight (use
    /// [`pending_rekey_offer`](Self::pending_rekey_offer) to retransmit the existing offer, or
    /// [`cancel_rekey`](Self::cancel_rekey) only when abandoning it).
    ///
    /// Returns `(next_epoch, kem_encapsulation_key, offer_nonce)`.
    pub fn start_rekey(
        &mut self,
    ) -> Result<(u32, [u8; CALL_KEM_EK_LENGTH], [u8; CALL_NONCE_LENGTH])> {
        if self.pending_rekey.is_some() {
            return Err(ErrorKind::Protocol.into());
        }
        let next_epoch = self.epoch.checked_add(1).ok_or(ErrorKind::LimitExceeded)?;
        let kem_seed =
            KemSeed::try_generate().map_err(|e| Error::new(ErrorKind::RandomnessUnavailable, e))?;
        let ek = kem_seed.encapsulation_key();
        let ek_bytes = *ek.as_bytes();
        let nonce = generate_nonce()?;
        self.pending_rekey = Some(PendingRekey {
            epoch: next_epoch,
            kem_seed,
            ek,
            nonce: Zeroizing::new(nonce),
        });
        Ok((next_epoch, ek_bytes, nonce))
    }

    /// Respond to a peer's `CallRekeyOffer` for `epoch == self.epoch() + 1`, deriving and
    /// installing the next epoch's keys immediately (retaining the previous receive epoch for
    /// in-flight control frames and clearing any superseded pending local rekey on the
    /// [`CallRole::Responder`]).
    ///
    /// **Deterministic glare tie-break**: if both peers concurrently start a rekey for the same
    /// target `epoch`, the [`CallRole::Initiator`] wins — calling `respond_rekey` on the initiator
    /// while it already has a pending local rekey for `epoch` fails with [`ErrorKind::Protocol`]
    /// without mutating state or discarding its pending seed, while the [`CallRole::Responder`]
    /// yields to the initiator's offer and clears its own pending rekey.
    ///
    /// If `epoch == self.epoch()` and `(encapsulation_key, offer_nonce)` matches the cached offer
    /// digest of the last rekey this peer answered, idempotently replays the cached
    /// `(kem_ciphertext, answer_nonce, media_keys)` without mutating keys or failing with
    /// [`ErrorKind::StaleVersion`]. Mismatched digests or older epochs (`epoch < self.epoch()`)
    /// are still rejected with [`ErrorKind::StaleVersion`].
    ///
    /// Returns `(kem_ciphertext, answer_nonce, next_media_keys)`.
    ///
    /// If the `CallRekeyAnswer` itself must be sent encrypted over the in-call control
    /// `RTCDataChannel` (where the peer is still on the previous epoch until it receives the
    /// answer), use [`respond_rekey_with_control_reply`](Self::respond_rekey_with_control_reply).
    pub fn respond_rekey(
        &mut self,
        epoch: u32,
        encapsulation_key: &[u8],
        offer_nonce: &[u8],
    ) -> Result<(
        [u8; CALL_KEM_CT_LENGTH],
        [u8; CALL_NONCE_LENGTH],
        MediaEpochKeys,
    )> {
        if epoch > 0 && epoch == self.epoch {
            return self.match_cached_rekey_reply(epoch, encapsulation_key, offer_nonce);
        }
        let PreparedRekeyResponse {
            ct,
            answer_nonce,
            offer_digest,
            derived,
        } = self.prepare_respond_rekey(epoch, encapsulation_key, offer_nonce)?;
        self.commit_epoch(epoch, derived);
        self.last_rekey_reply = Some(CachedRekeyReply {
            epoch,
            offer_digest,
            ct,
            answer_nonce,
        });
        Ok((ct, answer_nonce, self.media.clone()))
    }

    /// Respond to a peer's `CallRekeyOffer` for `epoch == self.epoch() + 1` AND encrypt the
    /// `CallRekeyAnswer` control payload under the **previous** epoch's send key right before
    /// zeroizing that key and committing `epoch`.
    ///
    /// Enforces the same deterministic glare tie-break as [`respond_rekey`](Self::respond_rekey):
    /// if `self.role() == CallRole::Initiator` and a local rekey for `epoch` is already pending,
    /// rejects the peer's competing offer with [`ErrorKind::Protocol`] while preserving the
    /// initiator's pending seed.
    ///
    /// Duplicate-offer retries (`epoch <= self.epoch()`, including `epoch == self.epoch()`) are
    /// rejected with [`ErrorKind::StaleVersion`] because the previous epoch's send control key has
    /// already been zeroized; sealing a replay under `self.epoch()` would produce a frame that a
    /// peer still on `epoch - 1` cannot decrypt. Callers handling duplicate `CallRekeyOffer`
    /// retries must use [`respond_rekey`](Self::respond_rekey) and deliver the cached replay over
    /// out-of-band signaling (`mailbox.v3`).
    ///
    /// This allows in-band rekey completion over an ordered `RTCDataChannel` without retaining
    /// retired send keys after the rekey commits. Returns `(encrypted_control_frame, next_media_keys)`.
    pub fn respond_rekey_with_control_reply(
        &mut self,
        epoch: u32,
        encapsulation_key: &[u8],
        offer_nonce: &[u8],
        build_reply: impl FnOnce(&[u8; CALL_KEM_CT_LENGTH], &[u8; CALL_NONCE_LENGTH]) -> Vec<u8>,
    ) -> Result<(Vec<u8>, MediaEpochKeys)> {
        let PreparedRekeyResponse {
            ct,
            answer_nonce,
            offer_digest,
            derived,
        } = self.prepare_respond_rekey(epoch, encapsulation_key, offer_nonce)?;
        let reply_plaintext = Zeroizing::new(build_reply(&ct, &answer_nonce));
        // Encrypt the answer under the outgoing epoch BEFORE committing the new epoch.
        let frame = self.encrypt_control(&reply_plaintext)?;
        self.commit_epoch(epoch, derived);
        self.last_rekey_reply = Some(CachedRekeyReply {
            epoch,
            offer_digest,
            ct,
            answer_nonce,
        });
        Ok((frame, self.media.clone()))
    }

    /// Complete an in-flight mid-call rekey initiated with [`start_rekey`](Self::start_rekey)
    /// upon receiving the peer's `CallRekeyAnswer`, consuming and zeroizing the pending `KemSeed`.
    ///
    /// Returns the new epoch's [`MediaEpochKeys`].
    pub fn finish_rekey(
        &mut self,
        epoch: u32,
        ciphertext: &[u8],
        answer_nonce: &[u8],
    ) -> Result<MediaEpochKeys> {
        self.check_next_epoch(epoch)?;
        let answer_nonce = fixed_nonce(answer_nonce)?;
        let ct: &[u8; CALL_KEM_CT_LENGTH] =
            ciphertext.try_into().map_err(|_| ErrorKind::InvalidKeys)?;
        let Some(pending) = self.pending_rekey.as_ref() else {
            return Err(ErrorKind::Protocol.into());
        };
        if pending.epoch != epoch {
            return Err(ErrorKind::StaleVersion.into());
        }
        let ss = pending.kem_seed.decapsulate(ct)?;
        let kem_transcript = kem_transcript_hash(pending.ek.as_bytes(), ct);
        let derived = derive_rekey_epoch(
            self.context,
            self.role,
            epoch,
            &self.chain_secret,
            &ss,
            &pending.nonce,
            &answer_nonce,
            &kem_transcript,
        );
        self.commit_epoch(epoch, derived);
        Ok(self.media.clone())
    }

    fn check_next_epoch(&self, epoch: u32) -> Result<()> {
        if epoch == 0 {
            return Err(ErrorKind::InvalidArgument.into());
        }
        if epoch <= self.epoch {
            return Err(ErrorKind::StaleVersion.into());
        }
        if Some(epoch) != self.epoch.checked_add(1) {
            return Err(ErrorKind::InvalidArgument.into());
        }
        Ok(())
    }

    fn match_cached_rekey_reply(
        &self,
        epoch: u32,
        encapsulation_key: &[u8],
        offer_nonce: &[u8],
    ) -> Result<(
        [u8; CALL_KEM_CT_LENGTH],
        [u8; CALL_NONCE_LENGTH],
        MediaEpochKeys,
    )> {
        let offer_nonce = fixed_nonce(offer_nonce)?;
        let ek_bytes: &[u8; CALL_KEM_EK_LENGTH] = encapsulation_key
            .try_into()
            .map_err(|_| ErrorKind::InvalidKeys)?;
        let digest = rekey_offer_digest(ek_bytes, &offer_nonce);
        match self.last_rekey_reply.as_ref() {
            Some(cached)
                if cached.epoch == epoch && bool::from(cached.offer_digest.ct_eq(&digest)) =>
            {
                Ok((cached.ct, cached.answer_nonce, self.media.clone()))
            }
            _ => Err(ErrorKind::StaleVersion.into()),
        }
    }

    fn prepare_respond_rekey(
        &self,
        epoch: u32,
        encapsulation_key: &[u8],
        offer_nonce: &[u8],
    ) -> Result<PreparedRekeyResponse> {
        self.check_next_epoch(epoch)?;
        // Deterministic role-based glare tie-break: Initiator keeps its own pending rekey for
        // `epoch` while Responder defers to the Initiator's offer.
        if self.role == CallRole::Initiator
            && self
                .pending_rekey
                .as_ref()
                .is_some_and(|p| p.epoch == epoch)
        {
            return Err(ErrorKind::Protocol.into());
        }
        let offer_nonce = fixed_nonce(offer_nonce)?;
        let ek = KemEncapsulationKey::from_bytes(encapsulation_key)?;
        let offer_digest = rekey_offer_digest(ek.as_bytes(), &offer_nonce);
        let (ct_vec, ss) = ek.encapsulate()?;
        let mut ct = [0u8; CALL_KEM_CT_LENGTH];
        ct.copy_from_slice(&ct_vec);
        let answer_nonce = generate_nonce()?;
        let kem_transcript = kem_transcript_hash(ek.as_bytes(), &ct);
        let derived = derive_rekey_epoch(
            self.context,
            self.role,
            epoch,
            &self.chain_secret,
            &ss,
            &offer_nonce,
            &answer_nonce,
            &kem_transcript,
        );
        Ok(PreparedRekeyResponse {
            ct,
            answer_nonce,
            offer_digest,
            derived,
        })
    }

    fn commit_epoch(&mut self, epoch: u32, derived: DerivedEpoch) {
        let old_recv = core::mem::replace(&mut self.recv_ctrl, derived.recv_ctrl);
        if self.prev_recv_epochs.len() >= MAX_RETAINED_RECV_EPOCHS {
            let mut evicted = self.prev_recv_epochs.remove(0);
            evicted.zeroize();
        }
        self.prev_recv_epochs.push(old_recv);
        self.send_ctrl = derived.send_ctrl;
        self.media = derived.media;
        self.chain_secret = derived.chain_secret;
        self.epoch = epoch;
        self.pending_rekey = None;
        self.last_rekey_reply = None;
    }
}

const _: () = {
    const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<MediaEpochKeys>();
    assert_zeroize_on_drop::<CallInitiator>();
    assert_zeroize_on_drop::<PendingRekey>();
    assert_zeroize_on_drop::<CachedRekeyReply>();
    assert_zeroize_on_drop::<CallKeySession>();
};

#[cfg(test)]
mod tests {
    use super::*;

    fn test_context(seed: u8) -> CallContext {
        CallContext {
            call_id: [seed; CALL_ID_LENGTH],
            initiator_account_id: [seed.wrapping_add(1); 32],
            responder_account_id: [seed.wrapping_add(2); 32],
            handshake_id: [seed.wrapping_add(3); HANDSHAKE_ID_LENGTH],
        }
    }

    fn establish_pair(ctx: CallContext) -> (CallKeySession, CallKeySession) {
        let (initiator, ek, caller_nonce) = CallInitiator::start(ctx).unwrap();
        let (ct, callee_nonce, responder_sess) =
            CallResponder::accept(ctx, &ek, &caller_nonce).unwrap();
        let initiator_sess = initiator.finish(&ct, &callee_nonce).unwrap();
        (initiator_sess, responder_sess)
    }

    #[test]
    fn initial_key_agreement_derives_matching_directional_keys_and_sas() {
        let ctx = test_context(0x10);
        let (alice, bob) = establish_pair(ctx);

        assert_eq!(alice.role(), CallRole::Initiator);
        assert_eq!(bob.role(), CallRole::Responder);
        assert_eq!(alice.epoch(), 0);
        assert_eq!(bob.epoch(), 0);
        assert_eq!(alice.context(), &ctx);
        assert_eq!(bob.context(), &ctx);

        let ak = alice.media_keys();
        let bk = bob.media_keys();
        assert_eq!(ak.epoch, 0);
        assert_eq!(bk.epoch, 0);
        assert_eq!(ak.send_key, bk.recv_key);
        assert_eq!(ak.send_iv, bk.recv_iv);
        assert_eq!(ak.recv_key, bk.send_key);
        assert_eq!(ak.recv_iv, bk.send_iv);
        assert_ne!(ak.send_key, ak.recv_key);
        assert_ne!(ak.send_iv, ak.recv_iv);

        // SAS is identical on both peers and formatted as "XXXXX XXXXX".
        assert_eq!(alice.sas_bytes(), bob.sas_bytes());
        let sas = alice.sas_digits();
        assert_eq!(sas, bob.sas_digits());
        assert_eq!(sas.len(), 11);
        assert_eq!(&sas[5..6], " ");
        assert!(sas[0..5].bytes().all(|b| b.is_ascii_digit()));
        assert!(sas[6..11].bytes().all(|b| b.is_ascii_digit()));

        // Debug redacts all secrets.
        let dbg_sess = format!("{alice:?}");
        let dbg_keys = format!("{ak:?}");
        assert!(dbg_sess.contains("CallKeySession"));
        assert!(!dbg_sess.contains("send_key"));
        assert!(!dbg_sess.contains("chain_secret"));
        assert!(dbg_keys.contains("MediaEpochKeys"));
        assert!(!dbg_keys.contains("send_key"));
    }

    #[test]
    fn context_binding_changes_keys_and_sas_and_rejects_mismatched_context() {
        let ctx_a = test_context(0x20);
        let mut ctx_b = ctx_a;
        ctx_b.handshake_id[0] ^= 0x01;

        let (init, ek, caller_nonce) = CallInitiator::start(ctx_a).unwrap();
        let (ct, callee_nonce, mut bob_wrong_ctx) =
            CallResponder::accept(ctx_b, &ek, &caller_nonce).unwrap();
        let mut alice = init.finish(&ct, &callee_nonce).unwrap();

        assert_ne!(
            alice.media_keys().send_key,
            bob_wrong_ctx.media_keys().recv_key
        );
        assert_ne!(alice.sas_bytes(), bob_wrong_ctx.sas_bytes());

        let frame = alice.encrypt_control(b"hello").unwrap();
        assert_eq!(
            bob_wrong_ctx.decrypt_control(&frame).unwrap_err().kind(),
            ErrorKind::Undecryptable
        );
    }

    #[test]
    fn control_channel_encrypts_decrypts_reorders_and_enforces_64_frame_replay_window() {
        let (mut alice, mut bob) = establish_pair(test_context(0x30));

        // Bidirectional round-trip.
        let f0 = alice.encrypt_control(b"msg-0").unwrap();
        let f1 = alice.encrypt_control(b"msg-1").unwrap();
        let f2 = alice.encrypt_control(b"msg-2").unwrap();
        assert_eq!(bob.decrypt_control(&f2).unwrap(), b"msg-2");
        assert_eq!(bob.decrypt_control(&f0).unwrap(), b"msg-0");
        assert_eq!(bob.decrypt_control(&f1).unwrap(), b"msg-1");

        // Replay of already-decrypted frames fails with DuplicateMessage.
        assert_eq!(
            bob.decrypt_control(&f0).unwrap_err().kind(),
            ErrorKind::DuplicateMessage
        );
        assert_eq!(
            bob.decrypt_control(&f2).unwrap_err().kind(),
            ErrorKind::DuplicateMessage
        );

        // Reflection back to sender fails with Undecryptable.
        assert_eq!(
            alice.decrypt_control(&f0).unwrap_err().kind(),
            ErrorKind::Undecryptable
        );

        // Responder -> Initiator works independently.
        let r0 = bob.encrypt_control(b"reply-0").unwrap();
        assert_eq!(alice.decrypt_control(&r0).unwrap(), b"reply-0");

        // Tampering header, ciphertext, or tag fails without advancing the replay window.
        let f3 = alice.encrypt_control(b"msg-3").unwrap();
        let mut tampered_tag = f3.clone();
        *tampered_tag.last_mut().unwrap() ^= 0x01;
        assert_eq!(
            bob.decrypt_control(&tampered_tag).unwrap_err().kind(),
            ErrorKind::Undecryptable
        );
        let mut tampered_counter = f3.clone();
        tampered_counter[12] = 0xFF;
        assert_eq!(
            bob.decrypt_control(&tampered_counter).unwrap_err().kind(),
            ErrorKind::Undecryptable
        );
        // Genuine f3 still decrypts cleanly after failed tamper attempts.
        assert_eq!(bob.decrypt_control(&f3).unwrap(), b"msg-3");

        // Exact 64-frame sliding window boundary test:
        // Next frame from alice is counter 4. Generate counters 4..=68 (65 frames).
        let frames: Vec<Vec<u8>> = (4..=68)
            .map(|i| alice.encrypt_control(format!("m-{i}").as_bytes()).unwrap())
            .collect();
        // Receive counter 68 first -> window covers [5..=68].
        assert_eq!(bob.decrypt_control(&frames[64]).unwrap(), b"m-68");
        // Counter 4 (delta = 64) is outside the 64-frame window -> rejected.
        assert_eq!(
            bob.decrypt_control(&frames[0]).unwrap_err().kind(),
            ErrorKind::DuplicateMessage
        );
        // Counter 5 (delta = 63) is inside the window -> accepted once, then rejected on replay.
        assert_eq!(bob.decrypt_control(&frames[1]).unwrap(), b"m-5");
        assert_eq!(
            bob.decrypt_control(&frames[1]).unwrap_err().kind(),
            ErrorKind::DuplicateMessage
        );

        // Oversized plaintext fails before advancing counter.
        assert_eq!(
            alice
                .encrypt_control(&vec![0u8; MAX_CONTROL_PLAINTEXT_BYTES + 1])
                .unwrap_err()
                .kind(),
            ErrorKind::LimitExceeded
        );
        // Truncated or wrong-version frames fail cleanly.
        assert_eq!(
            bob.decrypt_control(&[CONTROL_FRAME_VERSION; CONTROL_HEADER_LENGTH])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidMessage
        );
        let mut bad_ver = f3;
        bad_ver[0] = 99;
        assert_eq!(
            bob.decrypt_control(&bad_ver).unwrap_err().kind(),
            ErrorKind::InvalidMessage
        );
    }

    #[test]
    fn mid_call_rekey_works_from_both_initiator_and_responder_and_retains_inflight_epochs() {
        let (mut alice, mut bob) = establish_pair(test_context(0x40));
        let initial_sas = alice.sas_bytes();
        let epoch0_alice_media = alice.media_keys();

        // In-flight epoch 0 frame sent by Alice before rekey completes.
        let inflight_e0 = alice.encrypt_control(b"inflight-e0").unwrap();

        // Rekey #1 initiated by Alice (CallRole::Initiator), answered in-band over DataChannel!
        let (epoch1, ek1, nonce1) = alice.start_rekey().unwrap();
        assert_eq!(epoch1, 1);
        assert_eq!(alice.pending_rekey_epoch(), Some(1));

        let (reply_frame, bob_e1_media) = bob
            .respond_rekey_with_control_reply(epoch1, &ek1, &nonce1, |ct, resp_nonce| {
                let mut buf = Vec::with_capacity(ct.len() + resp_nonce.len());
                buf.extend_from_slice(ct);
                buf.extend_from_slice(resp_nonce);
                buf
            })
            .unwrap();
        assert_eq!(bob.epoch(), 1);
        assert_eq!(bob_e1_media.epoch, 1);

        // Alice decrypts Bob's epoch-0 sealed RekeyAnswer and finishes rekey #1.
        let reply_plain = alice.decrypt_control(&reply_frame).unwrap();
        let (ct1, resp_nonce1) = reply_plain.split_at(CALL_KEM_CT_LENGTH);
        let alice_e1_media = alice.finish_rekey(epoch1, ct1, resp_nonce1).unwrap();
        assert_eq!(alice.epoch(), 1);
        assert_eq!(alice.pending_rekey_epoch(), None);

        // Directional media keys match and rotated away from epoch 0; SAS stays anchored.
        assert_eq!(alice_e1_media.send_key, bob_e1_media.recv_key);
        assert_eq!(alice_e1_media.send_iv, bob_e1_media.recv_iv);
        assert_eq!(alice_e1_media.recv_key, bob_e1_media.send_key);
        assert_eq!(alice_e1_media.recv_iv, bob_e1_media.send_iv);
        assert_ne!(alice_e1_media.send_key, epoch0_alice_media.send_key);
        assert_eq!(alice.sas_bytes(), initial_sas);
        assert_eq!(bob.sas_bytes(), initial_sas);

        // Delayed epoch-0 frame still decrypts cleanly on Bob (retained in prev_recv_epochs).
        assert_eq!(bob.decrypt_control(&inflight_e0).unwrap(), b"inflight-e0");
        // And epoch-1 control frames work bidirectionally.
        let f_e1 = bob.encrypt_control(b"bob-e1").unwrap();
        assert_eq!(&f_e1[1..5], &1u32.to_be_bytes());
        assert_eq!(alice.decrypt_control(&f_e1).unwrap(), b"bob-e1");

        // Rekey #2 initiated by Bob (CallRole::Responder) — tests non-initiator rekey symmetry!
        let (epoch2, ek2, nonce2) = bob.start_rekey().unwrap();
        assert_eq!(epoch2, 2);
        let (ct2, resp_nonce2, alice_e2_media) =
            alice.respond_rekey(epoch2, &ek2, &nonce2).unwrap();
        let bob_e2_media = bob.finish_rekey(epoch2, &ct2, &resp_nonce2).unwrap();
        assert_eq!(alice.epoch(), 2);
        assert_eq!(bob.epoch(), 2);
        assert_eq!(alice_e2_media.send_key, bob_e2_media.recv_key);
        assert_eq!(alice_e2_media.recv_key, bob_e2_media.send_key);
        assert_ne!(alice_e2_media.send_key, alice_e1_media.send_key);

        let f_e2 = alice.encrypt_control(b"alice-e2").unwrap();
        assert_eq!(&f_e2[1..5], &2u32.to_be_bytes());
        assert_eq!(bob.decrypt_control(&f_e2).unwrap(), b"alice-e2");

        // Rekey #3 evicts epoch 0 from the 2-epoch retained receive ring.
        let late_e0_from_bob = {
            // Rekey #3 from Alice -> epochs retained on Bob become [1, 2], active 3.
            let (e3, ek3, n3) = alice.start_rekey().unwrap();
            let (ct3, rn3, _) = bob.respond_rekey(e3, &ek3, &n3).unwrap();
            alice.finish_rekey(e3, &ct3, &rn3).unwrap();
            inflight_e0
        };
        assert_eq!(
            bob.decrypt_control(&late_e0_from_bob).unwrap_err().kind(),
            ErrorKind::Undecryptable
        );
    }

    #[test]
    fn invalid_inputs_and_stale_rekey_epochs_are_rejected_transactionally() {
        let ctx = test_context(0x50);
        let (init, ek, caller_nonce) = CallInitiator::start(ctx).unwrap();

        // Bad EK length or non-canonical FIPS 203 coefficient rejected.
        assert_eq!(
            CallResponder::accept(ctx, &ek[..100], &caller_nonce)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidKeys
        );
        let mut bad_ek = ek;
        bad_ek[0] = 0xFF;
        bad_ek[1] = 0xFF;
        assert_eq!(
            CallResponder::accept(ctx, &bad_ek, &caller_nonce)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidKeys
        );
        // Bad nonce length rejected.
        assert_eq!(
            CallResponder::accept(ctx, &ek, &[0u8; 16])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidArgument
        );

        // Bad CT length rejected by finish.
        assert_eq!(
            init.finish(&[0u8; 32], &[0xAA; CALL_NONCE_LENGTH])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidKeys
        );

        let (mut alice, mut bob) = establish_pair(ctx);
        // Stale / skipped / zero rekey epochs rejected without mutating state.
        assert_eq!(
            bob.respond_rekey(0, &ek, &caller_nonce).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            bob.respond_rekey(2, &ek, &caller_nonce).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
        // finish_rekey without pending rekey fails with Protocol.
        assert_eq!(
            alice
                .finish_rekey(1, &[0u8; CALL_KEM_CT_LENGTH], &[0u8; CALL_NONCE_LENGTH])
                .unwrap_err()
                .kind(),
            ErrorKind::Protocol
        );
        // Rekey glare: starting local rekey then deferring to peer clears pending_rekey cleanly.
        let (e1_a, ek_a, n_a) = alice.start_rekey().unwrap();
        let (_e1_b, _ek_b, _n_b) = bob.start_rekey().unwrap();
        let (ct, rn, bob_e1_media) = bob.respond_rekey(e1_a, &ek_a, &n_a).unwrap();
        assert_eq!(bob.pending_rekey_epoch(), None);
        assert_eq!(bob.epoch(), 1);
        alice.finish_rekey(e1_a, &ct, &rn).unwrap();
        assert_eq!(alice.epoch(), 1);
        // Replaying the EXACT same epoch 1 offer idempotently replays the cached answer on Bob.
        let (ct_replay, rn_replay, bob_e1_replay) = bob.respond_rekey(1, &ek_a, &n_a).unwrap();
        assert_eq!(ct_replay, ct);
        assert_eq!(rn_replay, rn);
        assert_eq!(bob_e1_replay, bob_e1_media);
        // Mismatched offer digest at epoch 1 is rejected with StaleVersion.
        let mut wrong_nonce = n_a;
        wrong_nonce[0] ^= 0x01;
        assert_eq!(
            bob.respond_rekey(1, &ek_a, &wrong_nonce)
                .unwrap_err()
                .kind(),
            ErrorKind::StaleVersion
        );
        // Initiator (Alice) did not answer epoch 1 so replaying epoch 1 to Alice returns StaleVersion.
        assert_eq!(
            alice.respond_rekey(1, &ek_a, &n_a).unwrap_err().kind(),
            ErrorKind::StaleVersion
        );
    }

    #[test]
    fn idempotent_rekey_offer_retry_late_answer_and_cached_reply_eviction() {
        let (mut alice, mut bob) = establish_pair(test_context(0x60));

        // Initiator starts epoch 1 and retains the exact pending offer for idempotent retries.
        assert!(alice.pending_rekey_offer().is_none());
        let (e1, ek1, n1) = alice.start_rekey().unwrap();
        assert_eq!(alice.pending_rekey_offer(), Some((e1, ek1, n1)));

        // Bob answers epoch 1, but simulate the first RekeyAnswer being lost in transit.
        let (ct1, rn1, bob_media1) = bob.respond_rekey(e1, &ek1, &n1).unwrap();
        assert_eq!(bob.epoch(), 1);
        assert_eq!(alice.epoch(), 0);

        // Initiator retries using `pending_rekey_offer()` without cancelling or regenerating seed.
        let (retry_epoch, retry_ek, retry_nonce) = alice
            .pending_rekey_offer()
            .expect("pending offer retained for retry");
        assert_eq!((retry_epoch, retry_ek, retry_nonce), (e1, ek1, n1));

        // Bob idempotently replays the cached reply via `respond_rekey` (for out-of-band
        // signaling), while `respond_rekey_with_control_reply` rejects duplicate-epoch retries
        // with StaleVersion so callers can never seal a replay under epoch N that a peer still on
        // epoch N - 1 cannot decrypt.
        let (ct1_dup, rn1_dup, bob_media1_dup) = bob
            .respond_rekey(retry_epoch, &retry_ek, &retry_nonce)
            .unwrap();
        assert_eq!(ct1_dup, ct1);
        assert_eq!(rn1_dup, rn1);
        assert_eq!(bob_media1_dup, bob_media1);

        assert_eq!(
            bob.respond_rekey_with_control_reply(retry_epoch, &retry_ek, &retry_nonce, |_, _| {
                Vec::new()
            })
            .unwrap_err()
            .kind(),
            ErrorKind::StaleVersion
        );

        // Mismatched EK or nonce at epoch 1 is also rejected with StaleVersion on both paths.
        let mut altered_ek = retry_ek;
        altered_ek[0] ^= 0x01;
        assert_eq!(
            bob.respond_rekey(1, &altered_ek, &retry_nonce)
                .unwrap_err()
                .kind(),
            ErrorKind::StaleVersion
        );
        assert_eq!(
            bob.respond_rekey_with_control_reply(1, &altered_ek, &retry_nonce, |_, _| Vec::new())
                .unwrap_err()
                .kind(),
            ErrorKind::StaleVersion
        );

        // Late RekeyAnswer arrives on Alice -> finishes cleanly and matches Bob's epoch-1 keys!
        let alice_media1 = alice.finish_rekey(e1, &ct1_dup, &rn1_dup).unwrap();
        assert_eq!(alice.epoch(), 1);
        assert!(alice.pending_rekey_offer().is_none());
        assert_eq!(alice_media1.send_key, bob_media1.recv_key);
        assert_eq!(alice_media1.recv_key, bob_media1.send_key);

        // Advancing to epoch 2 evicts Bob's cached epoch-1 reply so epoch 1 now returns StaleVersion.
        let (e2, ek2, n2) = alice.start_rekey().unwrap();
        let (ct2, rn2, _) = bob.respond_rekey(e2, &ek2, &n2).unwrap();
        alice.finish_rekey(e2, &ct2, &rn2).unwrap();
        assert_eq!(
            bob.respond_rekey(1, &ek1, &n1).unwrap_err().kind(),
            ErrorKind::StaleVersion
        );
    }

    #[test]
    fn generate_call_id_produces_unique_16_byte_ids() {
        let a = generate_call_id().unwrap();
        let b = generate_call_id().unwrap();
        assert_eq!(a.len(), CALL_ID_LENGTH);
        assert_ne!(a, b);
    }

    #[test]
    fn duplicate_start_rekey_rejected_and_simultaneous_glare_converges_in_both_orders() {
        // Order 1: Both peers start epoch 1; Initiator receives Responder's offer FIRST.
        let (mut alice, mut bob) = establish_pair(test_context(0x71));
        let (e1_a, ek_a, n_a) = alice.start_rekey().unwrap();
        // Calling start_rekey() a second time while pending MUST fail without replacing seed.
        assert_eq!(alice.start_rekey().unwrap_err().kind(), ErrorKind::Protocol);
        assert_eq!(alice.pending_rekey_offer(), Some((e1_a, ek_a, n_a)));

        let (e1_b, ek_b, n_b) = bob.start_rekey().unwrap();
        // Initiator wins glare tie-break and refuses Responder's competing offer (both methods).
        assert_eq!(
            alice.respond_rekey(e1_b, &ek_b, &n_b).unwrap_err().kind(),
            ErrorKind::Protocol
        );
        assert_eq!(
            alice
                .respond_rekey_with_control_reply(e1_b, &ek_b, &n_b, |_, _| Vec::new())
                .unwrap_err()
                .kind(),
            ErrorKind::Protocol
        );
        // Initiator's pending seed is preserved intact.
        assert_eq!(alice.pending_rekey_offer(), Some((e1_a, ek_a, n_a)));

        // Responder yields to Initiator's offer and clears its own pending rekey.
        let (ct, rn, bob_media) = bob.respond_rekey(e1_a, &ek_a, &n_a).unwrap();
        assert_eq!(bob.pending_rekey_epoch(), None);
        let alice_media = alice.finish_rekey(e1_a, &ct, &rn).unwrap();
        assert_eq!(alice_media.send_key, bob_media.recv_key);
        assert_eq!(alice_media.recv_key, bob_media.send_key);

        // Order 2: Responder processes Initiator's offer and Initiator finishes BEFORE Responder's
        // delayed competing offer arrives at Initiator -> rejected with StaleVersion, keys match.
        let (mut alice2, mut bob2) = establish_pair(test_context(0x72));
        let (ea, eka, na) = alice2.start_rekey().unwrap();
        let (eb, ekb, nb) = bob2.start_rekey().unwrap();
        let (ct2, rn2, bob2_media) = bob2.respond_rekey(ea, &eka, &na).unwrap();
        let alice2_media = alice2.finish_rekey(ea, &ct2, &rn2).unwrap();
        assert_eq!(
            alice2.respond_rekey(eb, &ekb, &nb).unwrap_err().kind(),
            ErrorKind::StaleVersion
        );
        assert_eq!(alice2_media.send_key, bob2_media.recv_key);
        assert_eq!(alice2_media.recv_key, bob2_media.send_key);
    }

    #[test]
    fn replay_window_near_u64_max_and_control_counter_exhaustion() {
        let mut window = ReplayWindow::default();
        let hi = u64::MAX;
        assert!(window.check(hi - 63).is_ok());
        window.record(hi - 63);
        assert!(window.check(hi).is_ok());
        window.record(hi);
        // `hi - 63` is already recorded -> DuplicateMessage.
        assert_eq!(
            window.check(hi - 63).unwrap_err().kind(),
            ErrorKind::DuplicateMessage
        );
        // `hi - 64` is strictly outside the 64-frame window -> DuplicateMessage.
        assert_eq!(
            window.check(hi - 64).unwrap_err().kind(),
            ErrorKind::DuplicateMessage
        );
        // `hi - 1` inside window and unseen -> accepted once, then rejected on replay.
        assert!(window.check(hi - 1).is_ok());
        window.record(hi - 1);
        assert_eq!(
            window.check(hi - 1).unwrap_err().kind(),
            ErrorKind::DuplicateMessage
        );

        // Exhausting the 64-bit send counter fails with `CounterExhausted` without mutating state.
        let (mut alice, _) = establish_pair(test_context(0x73));
        alice.send_ctrl.next_counter = u64::MAX;
        assert_eq!(
            alice.encrypt_control(b"last").unwrap_err().kind(),
            ErrorKind::CounterExhausted
        );
        assert_eq!(alice.send_ctrl.next_counter, u64::MAX);
    }
}
