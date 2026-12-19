use crate::content::Kind;
use crate::engine::attachments::ChunkSource;
use crate::engine::{Engine, Inner, VaultStore};
use crate::state::Ui;
use crate::transport::Fetch;
use crate::util::sleep;
use crate::vault::{
    AppState, DeferredRecord, HistoryEntry, OutgoingRecord, PendingUpload, UploadMutation,
};
use pq_identity::AccountId;
use wasm_bindgen_test::*;

struct FailingUploadVault;

impl VaultStore for FailingUploadVault {
    async fn entry(&self, _: &AccountId, _: u64) -> crate::vault::Result<Option<HistoryEntry>> {
        Ok(None)
    }
    async fn content(
        &self,
        _: &AccountId,
        _: u64,
        _: &HistoryEntry,
    ) -> crate::vault::Result<Option<Kind>> {
        Ok(None)
    }
    async fn save<'a>(
        &self,
        _: &AppState,
        _: &DeferredRecord,
        _: impl IntoIterator<Item = &'a (AccountId, u64, HistoryEntry)>,
        _: impl IntoIterator<Item = &'a (AccountId, u64, Option<OutgoingRecord>)>,
    ) -> crate::vault::Result<()> {
        Ok(())
    }
    async fn history(
        &self,
        _: &AccountId,
        _: u64,
        _: u64,
    ) -> crate::vault::Result<Vec<(u64, HistoryEntry)>> {
        Ok(Vec::new())
    }
    async fn file(&self, _: &AccountId, _: u64) -> crate::vault::Result<Vec<u8>> {
        Err(crate::vault::Error::Storage("unused".into()))
    }
    async fn outgoing(&self, _: &AccountId, _: u64) -> crate::vault::Result<OutgoingRecord> {
        Err(crate::vault::Error::Storage("unused".into()))
    }
    async fn put_chunk(
        &self,
        _: &AccountId,
        _: &[u8],
        _: u32,
        _: &[u8],
    ) -> crate::vault::Result<()> {
        Ok(())
    }
    async fn chunk(
        &self,
        _: &AccountId,
        _: &[u8],
        _: u32,
    ) -> crate::vault::Result<Option<Vec<u8>>> {
        Ok(None)
    }
    async fn chunks_kept(&self, _: &AccountId, _: &[u8]) -> crate::vault::Result<u32> {
        Ok(0)
    }
    fn has_kept_chunks_for_id(&self, _: &[u8; 16]) -> bool {
        false
    }
    async fn save_upload(&self, _: &AccountId, _: &PendingUpload) -> crate::vault::Result<()> {
        Ok(())
    }
    async fn put_chunk_and_write_upload(
        &self,
        _: &AccountId,
        _: &[u8],
        _: u32,
        _: &[u8],
        _: &[u8],
        _: Option<&PendingUpload>,
    ) -> crate::vault::Result<()> {
        Ok(())
    }
    async fn commit_upload_tx<'a>(
        &self,
        _: &AppState,
        _: &DeferredRecord,
        _: UploadMutation<'_>,
        _: impl IntoIterator<Item = &'a (AccountId, u64, HistoryEntry)>,
        _: impl IntoIterator<Item = &'a (AccountId, u64, Option<OutgoingRecord>)>,
    ) -> crate::vault::Result<()> {
        Ok(())
    }
    async fn forget_upload(&self, _: &AccountId, _: &[u8]) -> crate::vault::Result<()> {
        Ok(())
    }
    async fn upload(&self, _: &AccountId, _: &[u8]) -> crate::vault::Result<Option<PendingUpload>> {
        Err(crate::vault::Error::Storage(
            "injected pre-transfer vault.upload failure".into(),
        ))
    }
    async fn uploads(
        &self,
        _: Option<&AccountId>,
    ) -> crate::vault::Result<Vec<(AccountId, PendingUpload)>> {
        Ok(Vec::new())
    }
    fn tracked_upload_checkpoints(
        &self,
        _: Option<&AccountId>,
    ) -> Vec<crate::vault::UploadCheckpoint> {
        Vec::new()
    }
    async fn forget<'a>(
        &self,
        _: &AppState,
        _: &DeferredRecord,
        _: &AccountId,
        _: impl IntoIterator<Item = &'a (AccountId, u64, HistoryEntry)>,
        _: impl IntoIterator<Item = &'a (AccountId, u64, Option<OutgoingRecord>)>,
    ) -> crate::vault::Result<()> {
        Ok(())
    }
}

#[wasm_bindgen_test]
async fn wasm_start_waiting_uploads_preserves_polling_backoff_on_vault_failure() {
    leptos::mount::mount_to_body(|| ());
    let server = "http://localhost".to_string();
    let root_sk = pq_identity::RootSecretKey::from_seeds(&[0x11; 32], &[0x22; 32], &[0x33; 32]);
    let client = session::Client::from_root_key(
        Fetch::client(&server),
        &root_sk,
        session::ServerClock::default(),
    )
    .expect("construct session client");
    let inner = Inner::new(
        std::rc::Rc::new(FailingUploadVault),
        server,
        "localhost".into(),
        AppState::default(),
        client,
        Vec::new(),
        DeferredRecord::default(),
    );
    let eng = Engine::with_inner(Ui::new(), inner, &root_sk);
    let peer = AccountId::from_bytes([0x42u8; 32]);
    let attempt_id = [0x43u8; 16];
    let parts = js_sys::Array::new();
    parts.push(&js_sys::Uint8Array::from(&[1u8, 2, 3, 4][..]).into());
    let file = web_sys::File::new_with_u8_array_sequence(&parts, "r39_wasm.bin")
        .expect("construct browser File");
    eng.uploads
        .insert_upload_file(attempt_id, peer, ChunkSource::File(file));
    eng.uploads.mark_paused_for_sign_in(attempt_id, peer);
    let _ = eng.queue.take_wake();

    let started_any = eng.start_waiting_uploads().await;
    assert!(
        !started_any,
        "wasm32 start_waiting_uploads must NOT report started_any = true on vault failure"
    );
    sleep(25).await;
    assert!(
        eng.uploads.start_waiting_needed() && !eng.queue.take_wake(),
        "failed wasm32 start_waiting_uploads must re-arm start_waiting_needed without calling wake()"
    );
}
