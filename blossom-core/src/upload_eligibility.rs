//! Whether an upload of bytes Blossom already holds may attach to the existing
//! record. Content addressing means a second uploader with the same bytes
//! reaches the same hash, so this decides before any refs, user-list entries,
//! or derivative work are created.
use crate::types::{BlobMetadata, BlobStatus};

/// Outcome for an upload whose hash may already have a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadEligibility {
    /// No record, or a record any signed-in uploader may attach to.
    Allowed,
    /// Hidden for a safety reason. The refusal must not say which one.
    Refused,
    /// Soft-deleted. Restoring through re-upload needs the delete source and
    /// the prior status recorded first, so every deleted re-upload is refused.
    Deleted,
}

pub const REFUSED_MESSAGE: &str = "This content can't be uploaded";
pub const DELETED_MESSAGE: &str = "This was deleted and can't be re-uploaded";

/// Decide from the stored state alone. `tombstoned` covers legal-hold removals
/// and `quarantined` covers active quarantine holds, both of which can exist
/// without a metadata record.
pub fn existing_blob_upload_eligibility(
    metadata: Option<&BlobMetadata>,
    tombstoned: bool,
    quarantined: bool,
    uploader: &str,
) -> UploadEligibility {
    if tombstoned || quarantined {
        return UploadEligibility::Refused;
    }
    let Some(metadata) = metadata else {
        return UploadEligibility::Allowed;
    };
    if !metadata.quarantine_hold_ids.is_empty() {
        return UploadEligibility::Refused;
    }
    // Media its owner made private counts as restricted here.
    match metadata.serving_status() {
        BlobStatus::Banned => UploadEligibility::Refused,
        BlobStatus::Deleted => UploadEligibility::Deleted,
        // The owner already sees their restricted media, so their re-upload
        // changes nothing. Anyone else would gain a ref to hidden media.
        BlobStatus::Restricted if !metadata.owner.eq_ignore_ascii_case(uploader) => {
            UploadEligibility::Refused
        }
        BlobStatus::Restricted
        | BlobStatus::Active
        | BlobStatus::Pending
        | BlobStatus::AgeRestricted => UploadEligibility::Allowed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata(status: BlobStatus, holds: &[&str]) -> BlobMetadata {
        let mut metadata: BlobMetadata = serde_json::from_value(serde_json::json!({
            "sha256": "a".repeat(64),
            "size": 15,
            "type": "video/mp4",
            "owner": "b".repeat(64),
            "uploaded": "2026-01-01T00:00:00Z",
            "status": status,
        }))
        .unwrap();
        // Holds are an overlay loaded outside ordinary metadata reads.
        metadata.quarantine_hold_ids = holds.iter().map(|id| id.to_string()).collect();
        metadata
    }

    const OWNER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const OTHER: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    #[test]
    fn new_hash_is_allowed() {
        assert_eq!(
            existing_blob_upload_eligibility(None, false, false, OTHER),
            UploadEligibility::Allowed
        );
    }

    #[test]
    fn legal_hold_tombstone_is_refused_even_without_metadata() {
        assert_eq!(
            existing_blob_upload_eligibility(None, true, false, OWNER),
            UploadEligibility::Refused
        );
        let active = metadata(BlobStatus::Active, &[]);
        assert_eq!(
            existing_blob_upload_eligibility(Some(&active), true, false, OWNER),
            UploadEligibility::Refused
        );
    }

    #[test]
    fn quarantine_hold_without_metadata_is_refused() {
        for uploader in [OWNER, OTHER] {
            assert_eq!(
                existing_blob_upload_eligibility(None, false, true, uploader),
                UploadEligibility::Refused
            );
        }
    }

    #[test]
    fn banned_is_refused_for_everyone_including_owner() {
        let banned = metadata(BlobStatus::Banned, &[]);
        for uploader in [OWNER, OTHER] {
            assert_eq!(
                existing_blob_upload_eligibility(Some(&banned), false, false, uploader),
                UploadEligibility::Refused
            );
        }
    }

    #[test]
    fn quarantine_hold_is_refused_whatever_the_status() {
        for status in [
            BlobStatus::Active,
            BlobStatus::AgeRestricted,
            BlobStatus::Pending,
        ] {
            let held = metadata(status, &["review:synthetic"]);
            for uploader in [OWNER, OTHER] {
                assert_eq!(
                    existing_blob_upload_eligibility(Some(&held), false, false, uploader),
                    UploadEligibility::Refused
                );
                assert_eq!(
                    existing_blob_upload_eligibility(Some(&held), false, true, uploader),
                    UploadEligibility::Refused
                );
            }
        }
    }

    #[test]
    fn restricted_is_refused_for_non_owners_only() {
        let restricted = metadata(BlobStatus::Restricted, &[]);
        assert_eq!(
            existing_blob_upload_eligibility(Some(&restricted), false, false, OTHER),
            UploadEligibility::Refused
        );
        assert_eq!(
            existing_blob_upload_eligibility(Some(&restricted), false, false, &OWNER.to_uppercase()),
            UploadEligibility::Allowed
        );
    }

    #[test]
    fn owner_private_is_refused_for_non_owners_only() {
        for status in [
            BlobStatus::Active,
            BlobStatus::Pending,
            BlobStatus::AgeRestricted,
            BlobStatus::Restricted,
        ] {
            let mut private = metadata(status, &[]);
            private.owner_private = true;
            assert_eq!(
                existing_blob_upload_eligibility(Some(&private), false, false, OTHER),
                UploadEligibility::Refused,
                "{status:?}"
            );
            assert_eq!(
                existing_blob_upload_eligibility(Some(&private), false, false, OWNER),
                UploadEligibility::Allowed,
                "{status:?}"
            );
        }
    }

    #[test]
    fn owner_private_never_softens_a_removal() {
        for (status, expected) in [
            (BlobStatus::Banned, UploadEligibility::Refused),
            (BlobStatus::Deleted, UploadEligibility::Deleted),
        ] {
            let mut removed = metadata(status, &[]);
            removed.owner_private = true;
            assert_eq!(
                existing_blob_upload_eligibility(Some(&removed), false, false, OWNER),
                expected
            );
        }
    }

    #[test]
    fn deleted_is_refused_for_everyone_including_owner() {
        let deleted = metadata(BlobStatus::Deleted, &[]);
        for uploader in [OWNER, OTHER] {
            assert_eq!(
                existing_blob_upload_eligibility(Some(&deleted), false, false, uploader),
                UploadEligibility::Deleted
            );
        }
    }

    #[test]
    fn visible_statuses_stay_allowed() {
        for status in [
            BlobStatus::Active,
            BlobStatus::Pending,
            BlobStatus::AgeRestricted,
        ] {
            let existing = metadata(status, &[]);
            for uploader in [OWNER, OTHER] {
                assert_eq!(
                    existing_blob_upload_eligibility(Some(&existing), false, false, uploader),
                    UploadEligibility::Allowed
                );
            }
        }
    }
}
