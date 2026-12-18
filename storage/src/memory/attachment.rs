//! `AttachmentStore` (`attachment.v1`) implementation for [`MemoryStore`].

use std::collections::HashMap;

use bytes::Bytes;

use crate::{AttachmentId, AttachmentStore, ErrorKind, Result, StoredAttachment, uploaded_bit};

use super::MemoryStore;

impl AttachmentStore for MemoryStore {
    async fn add_attachment(&self, attachment: StoredAttachment) -> Result<bool> {
        if attachment.chunks == 0 || attachment.uploaded != 0 {
            return Err(ErrorKind::InvalidArgument.into());
        }
        let mut inner = self.inner.lock();
        if inner.attachments.contains_key(&attachment.id) {
            return Ok(false);
        }
        inner
            .attachments
            .insert(attachment.id, (attachment, HashMap::new()));
        Ok(true)
    }

    async fn attachment(&self, id: &AttachmentId) -> Result<Option<StoredAttachment>> {
        let inner = self.inner.lock();
        Ok(inner
            .attachments
            .get(id)
            .map(|(attachment, _)| attachment.clone()))
    }

    async fn put_chunk(&self, id: &AttachmentId, index: u32, data: Bytes) -> Result<()> {
        let mut inner = self.inner.lock();
        let (attachment, chunks) = inner.attachments.get_mut(id).ok_or(ErrorKind::NotFound)?;
        if index >= attachment.chunks {
            return Err(ErrorKind::InvalidArgument.into());
        }
        chunks.entry(index).or_insert(data);
        attachment.uploaded |= uploaded_bit(index);
        Ok(())
    }

    async fn chunk(&self, id: &AttachmentId, index: u32) -> Result<Option<Bytes>> {
        let inner = self.inner.lock();
        Ok(inner
            .attachments
            .get(id)
            .and_then(|(_, chunks)| chunks.get(&index).cloned()))
    }

    async fn delete_attachment(&self, id: &AttachmentId) -> Result<()> {
        self.inner.lock().attachments.remove(id);
        Ok(())
    }

    async fn delete_attachment_if_incomplete(&self, id: &AttachmentId) -> Result<bool> {
        let mut inner = self.inner.lock();
        if inner
            .attachments
            .get(id)
            .is_none_or(|(attachment, _)| attachment.is_complete())
        {
            return Ok(false);
        }
        inner.attachments.remove(id);
        Ok(true)
    }
}
