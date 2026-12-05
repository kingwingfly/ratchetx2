//! Conformance suite for [`LocalAttachmentStore`] (`attachment.v1`).

use bytes::Bytes;

use crate::{ErrorKind, LocalAttachmentStore, StoredAttachment};

/// Conformance suite for [`LocalAttachmentStore`].
pub async fn attachment_store<S: LocalAttachmentStore>(store: &S) {
    let attachment = StoredAttachment {
        id: [1; 16],
        chunks: 2,
        token_hash: [3; 32],
        delete_hash: [5; 32],
        uploaded: 0,
    };
    assert_eq!(store.attachment(&attachment.id).await.unwrap(), None);
    assert!(store.add_attachment(attachment.clone()).await.unwrap());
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
