//! Conformance suite for [`LocalAttachmentStore`] (`attachment.v1`).

use bytes::Bytes;

use crate::{ErrorKind, LocalAttachmentStore, StoredAttachment};

/// Conformance suite for [`LocalAttachmentStore`].
pub async fn attachment_store<S: LocalAttachmentStore>(store: &S) {
    // Invalid metadata (chunks == 0 or non-zero initial uploaded mask) must be rejected without
    // mutating storage.
    let zero_chunks = StoredAttachment {
        id: [0xA0; 16],
        chunks: 0,
        token_hash: [3; 32],
        delete_hash: [5; 32],
        uploaded: 0,
    };
    assert_eq!(
        store
            .add_attachment(zero_chunks.clone())
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidArgument
    );
    assert_eq!(store.attachment(&zero_chunks.id).await.unwrap(), None);

    let pre_marked = StoredAttachment {
        id: [0xA1; 16],
        chunks: 2,
        token_hash: [3; 32],
        delete_hash: [5; 32],
        uploaded: 0b11,
    };
    assert_eq!(
        store
            .add_attachment(pre_marked.clone())
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidArgument
    );
    assert_eq!(store.attachment(&pre_marked.id).await.unwrap(), None);

    let attachment = StoredAttachment {
        id: [1; 16],
        chunks: 2,
        token_hash: [3; 32],
        delete_hash: [5; 32],
        uploaded: 0,
    };
    assert_eq!(store.attachment(&attachment.id).await.unwrap(), None);
    assert!(store.add_attachment(attachment.clone()).await.unwrap());
    // Out-of-bounds chunk index (>= chunks) must fail without storing data or mutating `uploaded`.
    assert_eq!(
        store
            .put_chunk(&attachment.id, 2, Bytes::from_static(b"oob"))
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidArgument
    );
    assert_eq!(store.chunk(&attachment.id, 2).await.unwrap(), None);
    assert_eq!(
        store.attachment(&attachment.id).await.unwrap(),
        Some(attachment.clone())
    );
    // An ID is taken once.
    let other = StoredAttachment {
        chunks: 5,
        ..attachment.clone()
    };
    assert!(!store.add_attachment(other).await.unwrap());
    assert_eq!(
        store.attachment(&attachment.id).await.unwrap(),
        Some(attachment.clone())
    );

    assert_eq!(store.chunk(&attachment.id, 0).await.unwrap(), None);
    store
        .put_chunk(&attachment.id, 1, Bytes::from_static(b"second"))
        .await
        .unwrap();
    store
        .put_chunk(&attachment.id, 0, Bytes::from_static(b"first"))
        .await
        .unwrap();
    // Putting a chunk again keeps the first copy.
    store
        .put_chunk(&attachment.id, 0, Bytes::from_static(b"first again"))
        .await
        .unwrap();
    assert_eq!(
        store.chunk(&attachment.id, 0).await.unwrap(),
        Some(Bytes::from_static(b"first"))
    );
    assert_eq!(
        store.chunk(&attachment.id, 1).await.unwrap(),
        Some(Bytes::from_static(b"second"))
    );
    // Both are noted as uploaded, whatever order they came in.
    let uploaded = store.attachment(&attachment.id).await.unwrap().unwrap();
    assert!(uploaded.was_uploaded(0) && uploaded.was_uploaded(1));
    assert!(!uploaded.was_uploaded(2));
    assert!(uploaded.is_complete());
    assert_eq!(store.chunk(&[9; 16], 0).await.unwrap(), None);

    // Conditional incomplete-only delete preserves a completed attachment and deletes an
    // incomplete one.
    assert!(
        !store
            .delete_attachment_if_incomplete(&attachment.id)
            .await
            .unwrap()
    );
    assert!(store.attachment(&attachment.id).await.unwrap().is_some());
    assert_eq!(
        store.chunk(&attachment.id, 0).await.unwrap(),
        Some(Bytes::from_static(b"first"))
    );
    let incomplete = StoredAttachment {
        id: [2; 16],
        chunks: 2,
        token_hash: [4; 32],
        delete_hash: [6; 32],
        uploaded: 0,
    };
    assert!(store.add_attachment(incomplete.clone()).await.unwrap());
    store
        .put_chunk(&incomplete.id, 0, Bytes::from_static(b"part0"))
        .await
        .unwrap();
    assert!(
        !store
            .attachment(&incomplete.id)
            .await
            .unwrap()
            .unwrap()
            .is_complete()
    );
    assert!(
        store
            .delete_attachment_if_incomplete(&incomplete.id)
            .await
            .unwrap()
    );
    assert_eq!(store.attachment(&incomplete.id).await.unwrap(), None);
    assert_eq!(store.chunk(&incomplete.id, 0).await.unwrap(), None);
    assert!(
        !store
            .delete_attachment_if_incomplete(&incomplete.id)
            .await
            .unwrap()
    );

    // Deleted, it is gone with its chunks, and deleting it again does nothing.
    store.delete_attachment(&attachment.id).await.unwrap();
    assert_eq!(store.attachment(&attachment.id).await.unwrap(), None);
    assert_eq!(store.chunk(&attachment.id, 0).await.unwrap(), None);
    store.delete_attachment(&attachment.id).await.unwrap();
    // Putting a chunk on a missing/deleted attachment returns NotFound.
    assert_eq!(
        store
            .put_chunk(&attachment.id, 0, Bytes::from_static(b"after-delete"))
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::NotFound
    );
}
