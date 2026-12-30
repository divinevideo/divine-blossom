use crate::error::{BlossomError, Result};
use crate::types::{BlobMetadata, BlobStatus};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeletePlan {
    SoftDelete,
    UnlinkOnly,
}

/// Validates that a SHA-256 string is exactly 64 hex characters.
/// Used by both `/admin/moderate` and `/admin/api/moderate` before any
/// metadata lookup.
pub fn validate_sha256_format(sha256: &str) -> Result<()> {
    if sha256.len() != 64 || !sha256.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(BlossomError::BadRequest("Invalid sha256 format".into()));
    }
    Ok(())
}

/// Maps an action string from `/admin/api/moderate` to a `BlobStatus`.
/// Accepts: BAN, BLOCK, RESTRICT, AGE_RESTRICT, AGE_RESTRICTED, APPROVE,
/// ACTIVE, PENDING. DELETE is handled by callers before reaching this.
pub fn map_admin_api_action(action: &str) -> Result<BlobStatus> {
    match action.to_uppercase().as_str() {
        "BAN" | "BLOCK" => Ok(BlobStatus::Banned),
        "RESTRICT" => Ok(BlobStatus::Restricted),
        "AGE_RESTRICT" | "AGE_RESTRICTED" => Ok(BlobStatus::AgeRestricted),
        "APPROVE" | "ACTIVE" => Ok(BlobStatus::Active),
        "PENDING" => Ok(BlobStatus::Pending),
        _ => Err(BlossomError::BadRequest(format!(
            "Unknown action: {}",
            action
        ))),
    }
}

/// Maps an action string from `/admin/moderate` (webhook) to a `BlobStatus`.
/// Accepts: BLOCK, BAN, PERMANENT_BAN, AGE_RESTRICTED, AGE_RESTRICT,
/// RESTRICT, QUARANTINE, APPROVE, SAFE. DELETE is handled by callers
/// before reaching this.
pub fn map_webhook_moderate_action(action: &str) -> Result<BlobStatus> {
    match action.to_uppercase().as_str() {
        "BLOCK" | "BAN" | "PERMANENT_BAN" => Ok(BlobStatus::Banned),
        "AGE_RESTRICTED" | "AGE_RESTRICT" => Ok(BlobStatus::AgeRestricted),
        "RESTRICT" | "QUARANTINE" => Ok(BlobStatus::Restricted),
        "APPROVE" | "SAFE" => Ok(BlobStatus::Active),
        _ => Err(BlossomError::BadRequest(format!(
            "Unknown action: {}. Expected BLOCK, RESTRICT, QUARANTINE, AGE_RESTRICTED, or APPROVE",
            action
        ))),
    }
}

pub fn plan_user_delete(is_owner: bool) -> DeletePlan {
    if is_owner {
        DeletePlan::SoftDelete
    } else {
        DeletePlan::UnlinkOnly
    }
}

pub fn parse_restore_status(status: Option<&str>) -> Result<BlobStatus> {
    match status.unwrap_or("active").to_uppercase().as_str() {
        "APPROVE" | "ACTIVE" => Ok(BlobStatus::Active),
        "PENDING" => Ok(BlobStatus::Pending),
        "RESTRICT" | "RESTRICTED" => Ok(BlobStatus::Restricted),
        "AGE_RESTRICT" | "AGE_RESTRICTED" => Ok(BlobStatus::AgeRestricted),
        "DELETED" => Err(BlossomError::BadRequest(
            "Restore target status cannot be deleted".into(),
        )),
        other => Err(BlossomError::BadRequest(format!(
            "Unknown restore status: {}",
            other
        ))),
    }
}

/// Parses an optional `expected_status` precondition list on moderation writes.
///
/// Omitting the field or passing `null` returns `Ok(None)` (unconditional write).
/// Passing a JSON array validates every entry against canonical `BlobStatus` API names
/// (case-insensitive) and rejects empty arrays or non-array values with 400 Bad Request.
pub fn parse_expected_statuses(raw: Option<&serde_json::Value>) -> Result<Option<Vec<BlobStatus>>> {
    let Some(value) = raw else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let Some(items) = value.as_array() else {
        return Err(BlossomError::BadRequest(
            "expected_status must be an array of status strings".into(),
        ));
    };
    if items.is_empty() {
        return Err(BlossomError::BadRequest(
            "expected_status must be a non-empty array of status strings".into(),
        ));
    }

    let mut parsed = Vec::with_capacity(items.len());
    for item in items {
        let Some(s) = item.as_str() else {
            return Err(BlossomError::BadRequest(
                "expected_status entries must be strings".into(),
            ));
        };
        let status = match s.trim().to_ascii_lowercase().as_str() {
            "active" => BlobStatus::Active,
            "restricted" => BlobStatus::Restricted,
            "pending" => BlobStatus::Pending,
            "banned" => BlobStatus::Banned,
            "deleted" => BlobStatus::Deleted,
            "age_restricted" => BlobStatus::AgeRestricted,
            other => {
                return Err(BlossomError::BadRequest(format!(
                    "Unknown expected_status value: {other}"
                )));
            }
        };
        if !parsed.contains(&status) {
            parsed.push(status);
        }
    }

    Ok(Some(parsed))
}

/// Builds the 409 Conflict JSON body returned when a conditional moderation write
/// finds a blob whose uncached current status is not in `expected_status`.
pub fn build_status_conflict_response(
    sha256: &str,
    current_status: BlobStatus,
    expected_status: &[BlobStatus],
) -> serde_json::Value {
    let expected_names: Vec<&'static str> =
        expected_status.iter().map(|s| s.as_api_str()).collect();
    serde_json::json!({
        "success": false,
        "sha256": sha256,
        "code": "status_mismatch",
        "current_status": current_status.as_api_str(),
        "expected_status": expected_names,
        "error": format!(
            "Blob status is '{}', which is not in expected_status",
            current_status.as_api_str()
        ),
    })
}

/// Outcome of a successful creator-initiated delete.
#[derive(Debug, Clone)]
pub struct CreatorDeleteOutcome {
    pub old_status: BlobStatus,
    pub physical_delete_enabled: bool,
    pub physical_deleted: bool,
}

/// Physical-erasure side effects shared by creator deletion and account vanish.
pub trait BlobErasureOps {
    fn cleanup_derived_audio(&self, hash: &str) -> Result<()>;
    fn delete_blob_from_gcs(&self, hash: &str) -> Result<()>;
    fn delete_blob_from_replica(&self, hash: &str) -> Result<()>;
    fn delete_blob_gcs_artifacts(&self, hash: &str) -> Result<()>;
    fn purge_vcl_cache(&self, hash: &str);
}

/// Result of completing one account-vanish list entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VanishBlobOutcome {
    /// Every required main and derivative object was confirmed deleted or absent.
    FullyDeleted,
    Unlinked,
}

/// A vanish entry whose bytes must be erased before metadata finalization.
#[derive(Debug)]
pub struct PreparedVanishBlob {
    pub hash: String,
    pub metadata: Option<BlobMetadata>,
}

/// Shared-key updates accumulated across every wave of one vanish call.
///
/// Flush once after the last wave. Fastly KV allows one write per second per
/// key, so a per-wave flush would serialize those waits and increase latency.
#[derive(Debug, Default)]
pub struct VanishSharedUpdates {
    user_list_removals: Vec<String>,
    stats_removals: Vec<BlobMetadata>,
    recent_index_removals: Vec<String>,
}

impl VanishSharedUpdates {
    /// Record one list entry that completed without erasing shared blob data.
    pub fn record_unlinked(&mut self, hash: &str) {
        self.user_list_removals.push(hash.to_string());
    }

    /// Record all shared-key updates for one erased blob.
    pub fn record_erased(&mut self, blob: &PreparedVanishBlob) {
        self.user_list_removals.push(blob.hash.clone());
        self.recent_index_removals.push(blob.hash.clone());
        if let Some(metadata) = &blob.metadata {
            self.stats_removals.push(metadata.clone());
        }
    }
}

/// Batched shared-key side effects for one account-vanish call.
pub trait VanishSharedKeyOps {
    fn update_stats_on_remove_batch(&self, metadata: &[BlobMetadata]);
    fn remove_from_recent_index_batch(&self, hashes: &[String]);
    fn update_user_list_for_vanish(
        &self,
        pubkey: &str,
        removals: &[String],
        retry_hashes: &[String],
    ) -> Result<bool>;
}

/// Apply each account-wide KV mutation at most once after the last vanish wave.
///
/// A crash before this flush leaves unique-key erasure in place and keeps the
/// completed hashes on `list:<pubkey>`, so the next call rediscovers them.
/// `stats:global` decrements for those blobs are lost: blob metadata is already
/// deleted, so retry cannot subtract them. `index:recent` still keys on hash.
pub fn apply_vanish_shared_updates_with_ops<O: VanishSharedKeyOps>(
    updates: &VanishSharedUpdates,
    pubkey: &str,
    retry_hashes: &[String],
    account_complete: bool,
    ops: &O,
) -> Result<bool> {
    if !updates.stats_removals.is_empty() {
        ops.update_stats_on_remove_batch(&updates.stats_removals);
    }
    if !updates.recent_index_removals.is_empty() {
        ops.remove_from_recent_index_batch(&updates.recent_index_removals);
    }
    if !account_complete && updates.user_list_removals.is_empty() && retry_hashes.is_empty() {
        return Ok(false);
    }
    let list_empty =
        ops.update_user_list_for_vanish(pubkey, &updates.user_list_removals, retry_hashes)?;
    Ok(account_complete && list_empty)
}

/// Result of applying the reference and ownership policy to a vanish entry.
#[derive(Debug)]
pub enum PreparedVanishBlobOrOutcome {
    Erase(Box<PreparedVanishBlob>),
    Completed(VanishBlobOutcome),
}

/// Metadata and list side effects needed to vanish one blob.
pub trait VanishBlobOps: BlobErasureOps {
    fn get_blob_metadata(&self, hash: &str) -> Result<Option<BlobMetadata>>;
    fn remove_from_blob_refs(&self, hash: &str, pubkey: &str) -> Result<Vec<String>>;
    fn put_blob_metadata(&self, metadata: &BlobMetadata) -> Result<()>;
}

/// Apply reference and ownership policy before a vanish storage erasure.
pub fn prepare_vanish_blob_with_ops<O: VanishBlobOps>(
    hash: &str,
    pubkey: &str,
    ops: &O,
) -> Result<PreparedVanishBlobOrOutcome> {
    let metadata = ops.get_blob_metadata(hash)?;
    let remaining_refs = ops.remove_from_blob_refs(hash, pubkey)?;
    let other_refs: Vec<String> = remaining_refs
        .into_iter()
        .filter(|reference| !reference.eq_ignore_ascii_case(pubkey))
        .collect();

    match metadata {
        None if !other_refs.is_empty() => Ok(PreparedVanishBlobOrOutcome::Completed(
            VanishBlobOutcome::Unlinked,
        )),
        None => Ok(PreparedVanishBlobOrOutcome::Erase(Box::new(
            PreparedVanishBlob {
                hash: hash.to_string(),
                metadata: None,
            },
        ))),
        Some(metadata) if metadata.owner.eq_ignore_ascii_case(pubkey) && other_refs.is_empty() => {
            Ok(PreparedVanishBlobOrOutcome::Erase(Box::new(
                PreparedVanishBlob {
                    hash: hash.to_string(),
                    metadata: Some(metadata),
                },
            )))
        }
        Some(mut metadata) if metadata.owner.eq_ignore_ascii_case(pubkey) => {
            metadata.owner = other_refs[0].clone();
            ops.put_blob_metadata(&metadata)?;
            Ok(PreparedVanishBlobOrOutcome::Completed(
                VanishBlobOutcome::Unlinked,
            ))
        }
        Some(_) => Ok(PreparedVanishBlobOrOutcome::Completed(
            VanishBlobOutcome::Unlinked,
        )),
    }
}

/// Asynchronous unique-key operations used to finalize one vanish wave.
pub trait VanishWaveOps {
    type EvidenceHandle;
    type MetadataHandle;
    type ArtifactHandle;
    type SubtitleLookupHandle;

    fn start_evidence(&self, hash: &str) -> Result<Self::EvidenceHandle>;
    fn finish_evidence(&self, handle: Self::EvidenceHandle) -> Result<()>;
    fn start_metadata_delete(&self, hash: &str) -> Result<Self::MetadataHandle>;
    fn finish_metadata_delete(&self, hash: &str, handle: Self::MetadataHandle) -> Result<()>;
    fn start_artifact_deletes(&self, hash: &str) -> Vec<(String, Result<Self::ArtifactHandle>)>;
    fn finish_artifact_delete(&self, handle: Self::ArtifactHandle) -> Result<()>;
    fn start_subtitle_lookup(&self, hash: &str) -> Result<Self::SubtitleLookupHandle>;
    fn finish_subtitle_lookup(&self, handle: Self::SubtitleLookupHandle) -> Result<Option<String>>;
    fn start_subtitle_deletes(
        &self,
        hash: &str,
        job_id: &str,
    ) -> Vec<(String, Result<Self::ArtifactHandle>)>;
}

pub struct VanishWaveFinalize {
    pub completed: Vec<PreparedVanishBlob>,
    pub retry_hashes: Vec<String>,
    pub errors: u32,
    pub diagnostics: Vec<(String, String, String)>,
}

fn record_vanish_finalize_failure(
    blob: PreparedVanishBlob,
    error: BlossomError,
    result: &mut VanishWaveFinalize,
) {
    result.errors = result.errors.saturating_add(1);
    result.retry_hashes.push(blob.hash.clone());
    result
        .diagnostics
        .push((blob.hash, "required finalization".into(), error.to_string()));
}

/// Finalize a wave while preserving phase ordering and per-blob failure isolation.
pub fn finalize_erased_vanish_wave_with_ops<O: VanishWaveOps>(
    blobs: Vec<PreparedVanishBlob>,
    ops: &O,
) -> VanishWaveFinalize {
    let mut result = VanishWaveFinalize {
        completed: Vec::new(),
        retry_hashes: Vec::new(),
        errors: 0,
        diagnostics: Vec::new(),
    };

    let mut evidence_pending = Vec::new();
    for blob in blobs {
        match ops.start_evidence(&blob.hash) {
            Ok(handle) => evidence_pending.push((blob, handle)),
            Err(error) => record_vanish_finalize_failure(blob, error, &mut result),
        }
    }

    let mut evidence_ok = Vec::new();
    for (blob, handle) in evidence_pending {
        match ops.finish_evidence(handle) {
            Ok(()) => evidence_ok.push(blob),
            Err(error) => record_vanish_finalize_failure(blob, error, &mut result),
        }
    }

    let mut metadata_pending = Vec::new();
    let mut metadata_ok = Vec::new();
    for blob in evidence_ok {
        // Private archive state and the null generation fence may still need
        // finalization even when no public blob metadata was registered.
        match ops.start_metadata_delete(&blob.hash) {
            Ok(handle) => metadata_pending.push((blob, handle)),
            Err(error) => record_vanish_finalize_failure(blob, error, &mut result),
        }
    }
    for (blob, handle) in metadata_pending {
        match ops.finish_metadata_delete(&blob.hash, handle) {
            Ok(()) => metadata_ok.push(blob),
            Err(error) => record_vanish_finalize_failure(blob, error, &mut result),
        }
    }

    let mut artifact_pending = Vec::new();
    let mut subtitle_pending = Vec::new();
    for blob in &metadata_ok {
        for (key, pending) in ops.start_artifact_deletes(&blob.hash) {
            match pending {
                Ok(handle) => artifact_pending.push((blob.hash.clone(), key, handle)),
                Err(error) => result
                    .diagnostics
                    .push((blob.hash.clone(), key, error.to_string())),
            }
        }
        match ops.start_subtitle_lookup(&blob.hash) {
            Ok(handle) => subtitle_pending.push((blob.hash.clone(), handle)),
            Err(error) => result.diagnostics.push((
                blob.hash.clone(),
                "subtitle lookup".into(),
                error.to_string(),
            )),
        }
    }
    for (hash, key, handle) in artifact_pending {
        if let Err(error) = ops.finish_artifact_delete(handle) {
            result.diagnostics.push((hash, key, error.to_string()));
        }
    }

    let mut subtitle_deletes = Vec::new();
    for (hash, handle) in subtitle_pending {
        match ops.finish_subtitle_lookup(handle) {
            Ok(Some(job_id)) => {
                for (key, pending) in ops.start_subtitle_deletes(&hash, &job_id) {
                    match pending {
                        Ok(handle) => subtitle_deletes.push((hash.clone(), key, handle)),
                        Err(error) => {
                            result
                                .diagnostics
                                .push((hash.clone(), key, error.to_string()))
                        }
                    }
                }
            }
            Ok(None) => {}
            Err(error) => {
                result
                    .diagnostics
                    .push((hash, "subtitle lookup".into(), error.to_string()))
            }
        }
    }
    for (hash, key, handle) in subtitle_deletes {
        if let Err(error) = ops.finish_artifact_delete(handle) {
            result.diagnostics.push((hash, key, error.to_string()));
        }
    }

    result.completed = metadata_ok;
    result
}

/// Erase a blob from every required origin before invalidating edge caches.
///
/// Both origin DELETEs are idempotent, so a failure can safely be retried after
/// an earlier origin has already confirmed deletion.
pub fn erase_blob_with_ops<O: BlobErasureOps>(hash: &str, req_id: &str, ops: &O) -> Result<()> {
    ops.cleanup_derived_audio(hash)?;
    ops.delete_blob_from_gcs(hash).map_err(|e| {
        eprintln!(
            "[req={}] [ERASURE] GCS delete failed for {}: {}",
            req_id, hash, e
        );
        e
    })?;
    ops.delete_blob_from_replica(hash).map_err(|e| {
        eprintln!(
            "[req={}] [ERASURE] FOS delete failed for {}: {}. GCS may already be deleted; retry is safe.",
            req_id, hash, e
        );
        e
    })?;
    let derivative_result = ops.delete_blob_gcs_artifacts(hash).map_err(|e| {
        eprintln!(
            "[req={}] [ERASURE] derivative delete failed for {}: {}. Retry state preserved.",
            req_id, hash, e
        );
        e
    });
    // Origins are already erased at this point. Purge even when derivative
    // cleanup failed so cached personal media does not survive until retry.
    ops.purge_vcl_cache(hash);
    derivative_result?;
    Ok(())
}

/// Side-effects used by `handle_creator_delete_with_ops`. The binary crate
/// provides `DefaultCreatorDeleteOps` (forwards to Fastly KV / GCS / VCL).
/// Tests substitute a mock so the policy logic can run natively.
pub trait CreatorDeleteOps: BlobErasureOps {
    fn soft_delete(&self, hash: &str, metadata: &BlobMetadata, reason: &str) -> Result<()>;
}

/// Core creator-delete policy. Runs the delete steps against an injectable
/// `CreatorDeleteOps`. The binary crate wraps this with
/// `DefaultCreatorDeleteOps` for production use.
pub fn handle_creator_delete_with_ops<O: CreatorDeleteOps>(
    hash: &str,
    metadata: &BlobMetadata,
    reason: &str,
    physical_delete_enabled: bool,
    req_id: &str,
    ops: &O,
) -> Result<CreatorDeleteOutcome> {
    let old_status = metadata.status;

    ops.soft_delete(hash, metadata, reason)?;

    let physical_deleted = if physical_delete_enabled {
        erase_blob_with_ops(hash, req_id, ops)?;
        true
    } else {
        false
    };

    Ok(CreatorDeleteOutcome {
        old_status,
        physical_delete_enabled,
        physical_deleted,
    })
}

/// Build the JSON response body for a successful creator-delete. Both the
/// `/admin/moderate` and `/admin/api/moderate` handlers delegate to this so
/// their response contracts stay identical.
pub fn build_creator_delete_response(
    sha256: &str,
    outcome: &CreatorDeleteOutcome,
) -> serde_json::Value {
    serde_json::json!({
        "success": true,
        "sha256": sha256,
        "old_status": outcome.old_status.as_api_str(),
        "new_status": "deleted",
        "physical_deleted": outcome.physical_deleted,
        "physical_delete_skipped": !outcome.physical_delete_enabled,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ModerationResult;
    use std::cell::RefCell;

    #[derive(Default)]
    struct MockOps {
        soft_delete_err: Option<BlossomError>,
        delete_gcs_err: Option<BlossomError>,
        delete_replica_err: Option<BlossomError>,
        calls: RefCell<Vec<&'static str>>,
    }

    impl BlobErasureOps for MockOps {
        fn cleanup_derived_audio(&self, _hash: &str) -> Result<()> {
            self.calls.borrow_mut().push("cleanup_derived_audio");
            Ok(())
        }
        fn delete_blob_from_gcs(&self, _hash: &str) -> Result<()> {
            self.calls.borrow_mut().push("delete_blob_from_gcs");
            match &self.delete_gcs_err {
                Some(e) => Err(clone_error(e)),
                None => Ok(()),
            }
        }
        fn delete_blob_from_replica(&self, _hash: &str) -> Result<()> {
            self.calls.borrow_mut().push("delete_blob_from_replica");
            match &self.delete_replica_err {
                Some(e) => Err(clone_error(e)),
                None => Ok(()),
            }
        }
        fn delete_blob_gcs_artifacts(&self, _hash: &str) -> Result<()> {
            self.calls.borrow_mut().push("delete_blob_gcs_artifacts");
            Ok(())
        }
        fn purge_vcl_cache(&self, _hash: &str) {
            self.calls.borrow_mut().push("purge_vcl_cache");
        }
    }

    impl CreatorDeleteOps for MockOps {
        fn soft_delete(&self, _hash: &str, _metadata: &BlobMetadata, _reason: &str) -> Result<()> {
            self.calls.borrow_mut().push("soft_delete");
            match &self.soft_delete_err {
                Some(e) => Err(clone_error(e)),
                None => Ok(()),
            }
        }
    }

    fn clone_error(e: &BlossomError) -> BlossomError {
        match e {
            BlossomError::StorageError(m) => BlossomError::StorageError(m.clone()),
            BlossomError::MetadataError(m) => BlossomError::MetadataError(m.clone()),
            BlossomError::Internal(m) => BlossomError::Internal(m.clone()),
            other => BlossomError::Internal(format!("cloned: {:?}", other)),
        }
    }

    fn sample_metadata(status: BlobStatus) -> BlobMetadata {
        BlobMetadata {
            archive_storage: None,
            verified_gcs_generation: None,
            video_encoding_allowed: false,
            sha256: "0".repeat(64),
            size: 123,
            mime_type: "video/mp4".into(),
            uploaded: "2026-04-22T00:00:00Z".into(),
            owner: "1".repeat(64),
            status,
            owner_private: false,
            quarantine_hold_ids: Vec::new(),
            thumbnail: None,
            moderation: None::<ModerationResult>,
            transcode_status: None,
            transcode_error_code: None,
            transcode_error_message: None,
            transcode_last_attempt_at: None,
            transcode_retry_after: None,
            transcode_attempt_count: 0,
            transcode_terminal: false,
            transcode_generation: None,
            dim: None,
            transcript_status: None,
            transcript_error_code: None,
            transcript_error_message: None,
            transcript_last_attempt_at: None,
            transcript_retry_after: None,
            transcript_attempt_count: 0,
            transcript_terminal: false,
            transcript_generation: None,
            transcript_dispatch_claim_id: None,
            transcript_compensated_claim_id: None,
            transcript_last_non_authoritative_generation: None,
        }
    }

    const HASH: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    const REQ_ID: &str = "test-req-id";

    #[derive(Default)]
    struct MockVanishOps {
        metadata: RefCell<Option<BlobMetadata>>,
        refs: RefCell<Vec<String>>,
        calls: RefCell<Vec<&'static str>>,
    }

    impl BlobErasureOps for MockVanishOps {
        fn cleanup_derived_audio(&self, _hash: &str) -> Result<()> {
            self.calls.borrow_mut().push("cleanup_derived_audio");
            Ok(())
        }
        fn delete_blob_from_gcs(&self, _hash: &str) -> Result<()> {
            self.calls.borrow_mut().push("delete_blob_from_gcs");
            Ok(())
        }
        fn delete_blob_from_replica(&self, _hash: &str) -> Result<()> {
            self.calls.borrow_mut().push("delete_blob_from_replica");
            Ok(())
        }
        fn delete_blob_gcs_artifacts(&self, _hash: &str) -> Result<()> {
            self.calls.borrow_mut().push("delete_blob_gcs_artifacts");
            Ok(())
        }
        fn purge_vcl_cache(&self, _hash: &str) {
            self.calls.borrow_mut().push("purge_vcl_cache");
        }
    }

    impl VanishBlobOps for MockVanishOps {
        fn get_blob_metadata(&self, _hash: &str) -> Result<Option<BlobMetadata>> {
            self.calls.borrow_mut().push("get_blob_metadata");
            Ok(self.metadata.borrow().clone())
        }
        fn remove_from_blob_refs(&self, _hash: &str, pubkey: &str) -> Result<Vec<String>> {
            self.calls.borrow_mut().push("remove_from_blob_refs");
            self.refs
                .borrow_mut()
                .retain(|reference| !reference.eq_ignore_ascii_case(pubkey));
            Ok(self.refs.borrow().clone())
        }
        fn put_blob_metadata(&self, metadata: &BlobMetadata) -> Result<()> {
            self.calls.borrow_mut().push("put_blob_metadata");
            *self.metadata.borrow_mut() = Some(metadata.clone());
            Ok(())
        }
    }

    #[derive(Default)]
    struct MockVanishWaveOps {
        calls: RefCell<Vec<String>>,
        fail_evidence_hash: Option<String>,
        fail_metadata_hash: Option<String>,
    }

    impl MockVanishWaveOps {
        fn record(&self, phase: &str, value: &str) {
            self.calls.borrow_mut().push(format!("{phase}:{value}"));
        }
    }

    impl VanishWaveOps for MockVanishWaveOps {
        type EvidenceHandle = String;
        type MetadataHandle = String;
        type ArtifactHandle = String;
        type SubtitleLookupHandle = String;

        fn start_evidence(&self, hash: &str) -> Result<String> {
            self.record("start_evidence", hash);
            if self.fail_evidence_hash.as_deref() == Some(hash) {
                Err(BlossomError::MetadataError("evidence failed".into()))
            } else {
                Ok(hash.into())
            }
        }
        fn finish_evidence(&self, hash: String) -> Result<()> {
            self.record("finish_evidence", &hash);
            Ok(())
        }
        fn start_metadata_delete(&self, hash: &str) -> Result<String> {
            self.record("start_metadata", hash);
            Ok(hash.into())
        }
        fn finish_metadata_delete(&self, hash: &str, _handle: String) -> Result<()> {
            self.record("finish_metadata", hash);
            if self.fail_metadata_hash.as_deref() == Some(hash) {
                Err(BlossomError::MetadataError("metadata failed".into()))
            } else {
                Ok(())
            }
        }
        fn start_artifact_deletes(&self, hash: &str) -> Vec<(String, Result<String>)> {
            self.record("start_artifacts", hash);
            vec![(format!("refs:{hash}"), Ok(hash.into()))]
        }
        fn finish_artifact_delete(&self, hash: String) -> Result<()> {
            self.record("finish_artifact", &hash);
            Ok(())
        }
        fn start_subtitle_lookup(&self, hash: &str) -> Result<String> {
            self.record("start_subtitle_lookup", hash);
            Ok(hash.into())
        }
        fn finish_subtitle_lookup(&self, hash: String) -> Result<Option<String>> {
            self.record("finish_subtitle_lookup", &hash);
            Ok(Some(format!("job-{hash}")))
        }
        fn start_subtitle_deletes(
            &self,
            hash: &str,
            _job_id: &str,
        ) -> Vec<(String, Result<String>)> {
            self.record("start_subtitle_deletes", hash);
            vec![(format!("subtitle:{hash}"), Ok(hash.into()))]
        }
    }

    fn prepared_blob(hash: &str, has_metadata: bool) -> PreparedVanishBlob {
        PreparedVanishBlob {
            hash: hash.into(),
            metadata: has_metadata.then(|| sample_metadata(BlobStatus::Active)),
        }
    }

    fn vanish_ops_with_owner() -> MockVanishOps {
        MockVanishOps {
            metadata: RefCell::new(Some(sample_metadata(BlobStatus::Active))),
            refs: RefCell::new(vec!["1".repeat(64)]),
            ..Default::default()
        }
    }

    #[test]
    fn vanish_batch_policy_prepares_then_finalizes_a_sole_owner() {
        let ops = vanish_ops_with_owner();

        let blob = match prepare_vanish_blob_with_ops(HASH, &"1".repeat(64), &ops)
            .expect("sole-owner preparation should succeed")
        {
            PreparedVanishBlobOrOutcome::Erase(blob) => blob,
            PreparedVanishBlobOrOutcome::Completed(_) => panic!("sole owner must be erased"),
        };

        assert_eq!(
            *ops.calls.borrow(),
            vec!["get_blob_metadata", "remove_from_blob_refs"]
        );
        let wave_ops = MockVanishWaveOps::default();
        let result = finalize_erased_vanish_wave_with_ops(vec![*blob], &wave_ops);
        assert_eq!(result.completed.len(), 1);
        assert_eq!(result.errors, 0);
        let calls = wave_ops.calls.borrow();
        let finish_evidence = calls
            .iter()
            .position(|call| call.starts_with("finish_evidence"));
        let start_metadata = calls
            .iter()
            .position(|call| call.starts_with("start_metadata"));
        let finish_metadata = calls
            .iter()
            .position(|call| call.starts_with("finish_metadata"));
        let start_artifacts = calls
            .iter()
            .position(|call| call.starts_with("start_artifacts"));
        assert!(finish_evidence < start_metadata);
        assert!(finish_metadata < start_artifacts);
    }

    #[test]
    fn vanish_evidence_failure_preserves_metadata() {
        let failed = "a".repeat(64);
        let sibling = "b".repeat(64);
        let ops = MockVanishWaveOps {
            fail_evidence_hash: Some(failed.clone()),
            ..Default::default()
        };
        let result = finalize_erased_vanish_wave_with_ops(
            vec![prepared_blob(&failed, true), prepared_blob(&sibling, true)],
            &ops,
        );
        assert_eq!(result.errors, 1);
        assert_eq!(result.retry_hashes, vec![failed]);
        assert_eq!(result.completed[0].hash, sibling);
        assert!(!ops
            .calls
            .borrow()
            .iter()
            .any(|call| call == &format!("start_metadata:{}", result.retry_hashes[0])));
    }

    #[test]
    fn vanish_metadata_failure_stops_unique_finalization() {
        let failed = "c".repeat(64);
        let sibling = "d".repeat(64);
        for has_metadata in [true, false] {
            let ops = MockVanishWaveOps {
                fail_metadata_hash: Some(failed.clone()),
                ..Default::default()
            };
            let result = finalize_erased_vanish_wave_with_ops(
                vec![
                    prepared_blob(&failed, has_metadata),
                    prepared_blob(&sibling, true),
                ],
                &ops,
            );
            assert_eq!(result.errors, 1);
            assert_eq!(result.retry_hashes, vec![failed.clone()]);
            assert_eq!(result.completed[0].hash, sibling);
            assert!(!ops
                .calls
                .borrow()
                .iter()
                .any(|call| call == &format!("start_artifacts:{failed}")));
        }
    }

    #[test]
    fn vanish_metadata_less_erasure_keeps_required_kv_finalization() {
        let ops = MockVanishWaveOps::default();
        let result = finalize_erased_vanish_wave_with_ops(vec![prepared_blob(HASH, false)], &ops);
        assert_eq!(result.completed.len(), 1);
        assert_eq!(result.errors, 0);
        assert!(ops
            .calls
            .borrow()
            .iter()
            .any(|call| call.starts_with("start_metadata")));
        assert!(ops
            .calls
            .borrow()
            .iter()
            .any(|call| call.starts_with("finish_metadata")));
    }

    fn erased_blob(index: usize) -> PreparedVanishBlob {
        PreparedVanishBlob {
            hash: format!("{index:064x}"),
            metadata: Some(sample_metadata(BlobStatus::Active)),
        }
    }

    #[test]
    fn vanish_shared_keys_are_flushed_once_for_ten_blobs() {
        #[derive(Default)]
        struct MockSharedKeyOps {
            calls: RefCell<Vec<(&'static str, usize)>>,
            list_empty: bool,
        }

        impl VanishSharedKeyOps for MockSharedKeyOps {
            fn update_stats_on_remove_batch(&self, metadata: &[BlobMetadata]) {
                self.calls.borrow_mut().push(("stats", metadata.len()));
            }

            fn remove_from_recent_index_batch(&self, hashes: &[String]) {
                self.calls.borrow_mut().push(("recent", hashes.len()));
            }

            fn update_user_list_for_vanish(
                &self,
                _pubkey: &str,
                removals: &[String],
                _retry_hashes: &[String],
            ) -> Result<bool> {
                self.calls.borrow_mut().push(("list", removals.len()));
                Ok(self.list_empty)
            }
        }

        let mut updates = VanishSharedUpdates::default();
        for index in 0..10 {
            updates.record_erased(&erased_blob(index));
        }
        let ops = MockSharedKeyOps {
            list_empty: true,
            ..Default::default()
        };

        let account_complete =
            apply_vanish_shared_updates_with_ops(&updates, &"1".repeat(64), &[], false, &ops)
                .expect("shared updates should flush");

        assert!(!account_complete);
        assert_eq!(
            *ops.calls.borrow(),
            vec![("stats", 10), ("recent", 10), ("list", 10)]
        );

        let nonempty_list_ops = MockSharedKeyOps::default();
        let account_complete = apply_vanish_shared_updates_with_ops(
            &updates,
            &"1".repeat(64),
            &[],
            true,
            &nonempty_list_ops,
        )
        .expect("a nonempty list should remain pending");

        assert!(!account_complete);
        assert_eq!(
            *nonempty_list_ops.calls.borrow(),
            vec![("stats", 10), ("recent", 10), ("list", 10)]
        );

        ops.calls.borrow_mut().clear();
        let account_complete =
            apply_vanish_shared_updates_with_ops(&updates, &"1".repeat(64), &[], true, &ops)
                .expect("completing shared updates should flush");

        assert!(account_complete);
        assert_eq!(
            *ops.calls.borrow(),
            vec![("stats", 10), ("recent", 10), ("list", 10)]
        );
    }

    #[test]
    fn vanish_metadata_less_shared_blob_unlinks_without_erasing() {
        let ops = MockVanishOps {
            metadata: RefCell::new(None),
            refs: RefCell::new(vec!["1".repeat(64), "2".repeat(64)]),
            ..Default::default()
        };

        let outcome = prepare_vanish_blob_with_ops(HASH, &"1".repeat(64), &ops)
            .expect("shared metadata-less blob should unlink");

        assert!(matches!(
            outcome,
            PreparedVanishBlobOrOutcome::Completed(VanishBlobOutcome::Unlinked)
        ));
        assert!(!ops.calls.borrow().contains(&"delete_blob_from_gcs"));
    }

    #[test]
    fn vanish_owner_transfers_shared_blob_before_removing_list_entry() {
        let ops = MockVanishOps {
            metadata: RefCell::new(Some(sample_metadata(BlobStatus::Active))),
            refs: RefCell::new(vec!["1".repeat(64), "2".repeat(64)]),
            ..Default::default()
        };

        let outcome = prepare_vanish_blob_with_ops(HASH, &"1".repeat(64), &ops)
            .expect("shared owner should transfer the blob");

        assert!(matches!(
            outcome,
            PreparedVanishBlobOrOutcome::Completed(VanishBlobOutcome::Unlinked)
        ));
        assert_eq!(
            ops.metadata.borrow().as_ref().unwrap().owner,
            "2".repeat(64)
        );
        assert_eq!(&ops.calls.borrow()[2..], &["put_blob_metadata"]);
    }

    #[test]
    fn vanish_non_owner_unlinks_without_changing_metadata() {
        let ops = MockVanishOps {
            metadata: RefCell::new(Some(sample_metadata(BlobStatus::Active))),
            refs: RefCell::new(vec!["1".repeat(64), "2".repeat(64)]),
            ..Default::default()
        };

        let outcome = prepare_vanish_blob_with_ops(HASH, &"2".repeat(64), &ops)
            .expect("non-owner should unlink");

        assert!(matches!(
            outcome,
            PreparedVanishBlobOrOutcome::Completed(VanishBlobOutcome::Unlinked)
        ));
        assert_eq!(
            ops.metadata.borrow().as_ref().unwrap().owner,
            "1".repeat(64)
        );
        assert!(!ops.calls.borrow().contains(&"put_blob_metadata"));
    }

    #[test]
    fn creator_delete_flag_off_does_soft_delete_only_and_reports_physical_deleted_false() {
        let metadata = sample_metadata(BlobStatus::Active);
        let ops = MockOps::default();

        let outcome = handle_creator_delete_with_ops(HASH, &metadata, "user", false, REQ_ID, &ops)
            .expect("flag-off path should succeed");

        assert_eq!(outcome.old_status, BlobStatus::Active);
        assert!(!outcome.physical_delete_enabled);
        assert!(!outcome.physical_deleted);
        assert_eq!(*ops.calls.borrow(), vec!["soft_delete"]);
    }

    #[test]
    fn creator_delete_flag_on_success_does_full_sequence_in_order() {
        let metadata = sample_metadata(BlobStatus::Active);
        let ops = MockOps::default();

        let outcome = handle_creator_delete_with_ops(HASH, &metadata, "user", true, REQ_ID, &ops)
            .expect("flag-on success path should succeed");

        assert_eq!(outcome.old_status, BlobStatus::Active);
        assert!(outcome.physical_delete_enabled);
        assert!(outcome.physical_deleted);
        assert_eq!(
            *ops.calls.borrow(),
            vec![
                "soft_delete",
                "cleanup_derived_audio",
                "delete_blob_from_gcs",
                "delete_blob_from_replica",
                "delete_blob_gcs_artifacts",
                "purge_vcl_cache",
            ]
        );
    }

    #[test]
    fn creator_delete_flag_on_byte_delete_failure_returns_err_after_soft_delete_already_applied() {
        let metadata = sample_metadata(BlobStatus::Active);
        let ops = MockOps {
            delete_gcs_err: Some(BlossomError::StorageError("simulated GCS 500".into())),
            ..Default::default()
        };

        let result = handle_creator_delete_with_ops(HASH, &metadata, "user", true, REQ_ID, &ops);

        assert!(
            matches!(result, Err(BlossomError::StorageError(ref m)) if m.contains("simulated GCS 500")),
            "expected StorageError propagated from delete_blob, got {:?}",
            result,
        );
        assert_eq!(
            *ops.calls.borrow(),
            vec![
                "soft_delete",
                "cleanup_derived_audio",
                "delete_blob_from_gcs"
            ]
        );
    }

    #[test]
    fn creator_delete_replica_failure_is_retryable_and_does_not_purge() {
        let metadata = sample_metadata(BlobStatus::Active);
        let ops = MockOps {
            delete_replica_err: Some(BlossomError::StorageError("simulated FOS 403".into())),
            ..Default::default()
        };

        let result = handle_creator_delete_with_ops(HASH, &metadata, "user", true, REQ_ID, &ops);

        assert!(
            matches!(result, Err(BlossomError::StorageError(ref m)) if m.contains("simulated FOS 403")),
            "expected FOS StorageError to propagate, got {:?}",
            result,
        );
        assert_eq!(
            *ops.calls.borrow(),
            vec![
                "soft_delete",
                "cleanup_derived_audio",
                "delete_blob_from_gcs",
                "delete_blob_from_replica",
            ]
        );
    }

    #[test]
    fn creator_delete_soft_delete_failure_short_circuits_before_any_physical_ops() {
        let metadata = sample_metadata(BlobStatus::Active);
        let ops = MockOps {
            soft_delete_err: Some(BlossomError::MetadataError("simulated KV failure".into())),
            ..Default::default()
        };

        let result = handle_creator_delete_with_ops(HASH, &metadata, "user", true, REQ_ID, &ops);

        assert!(
            matches!(result, Err(BlossomError::MetadataError(ref m)) if m.contains("simulated KV failure")),
            "expected MetadataError propagated from soft_delete, got {:?}",
            result,
        );
        assert_eq!(*ops.calls.borrow(), vec!["soft_delete"]);
    }

    #[test]
    fn creator_delete_captures_old_status_from_metadata_not_post_soft_delete_state() {
        for (status, expected) in &[
            (BlobStatus::Active, BlobStatus::Active),
            (BlobStatus::Restricted, BlobStatus::Restricted),
            (BlobStatus::AgeRestricted, BlobStatus::AgeRestricted),
            (BlobStatus::Pending, BlobStatus::Pending),
            (BlobStatus::Banned, BlobStatus::Banned),
            (BlobStatus::Deleted, BlobStatus::Deleted),
        ] {
            let metadata = sample_metadata(*status);
            let ops = MockOps::default();
            let outcome =
                handle_creator_delete_with_ops(HASH, &metadata, "user", false, REQ_ID, &ops)
                    .expect("metadata-only path should succeed");
            assert_eq!(outcome.old_status, *expected);
        }
    }

    #[test]
    fn owner_delete_plan_is_soft_delete_not_hard_delete() {
        assert_eq!(plan_user_delete(true), DeletePlan::SoftDelete);
    }

    #[test]
    fn non_owner_delete_plan_unlinks_only() {
        assert_eq!(plan_user_delete(false), DeletePlan::UnlinkOnly);
    }

    #[test]
    fn restore_target_rejects_deleted_status() {
        assert!(parse_restore_status(Some("deleted")).is_err());
    }

    #[test]
    fn restore_from_deleted_allows_active_pending_or_restricted() {
        assert_eq!(parse_restore_status(None).unwrap(), BlobStatus::Active);
        assert_eq!(
            parse_restore_status(Some("pending")).unwrap(),
            BlobStatus::Pending
        );
        assert_eq!(
            parse_restore_status(Some("restricted")).unwrap(),
            BlobStatus::Restricted
        );
    }

    #[test]
    fn restore_target_accepts_age_restricted() {
        assert_eq!(
            parse_restore_status(Some("age_restricted")).unwrap(),
            BlobStatus::AgeRestricted
        );
        assert_eq!(
            parse_restore_status(Some("AGE_RESTRICTED")).unwrap(),
            BlobStatus::AgeRestricted
        );
        assert_eq!(
            parse_restore_status(Some("age_restrict")).unwrap(),
            BlobStatus::AgeRestricted
        );
    }

    #[test]
    fn response_builder_active_blob_flag_off() {
        let outcome = CreatorDeleteOutcome {
            old_status: BlobStatus::Active,
            physical_delete_enabled: false,
            physical_deleted: false,
        };
        let body = build_creator_delete_response(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &outcome,
        );
        assert_eq!(body["success"], serde_json::json!(true));
        assert_eq!(
            body["sha256"],
            serde_json::json!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(body["old_status"], serde_json::json!("active"));
        assert_eq!(body["new_status"], serde_json::json!("deleted"));
        assert_eq!(body["physical_deleted"], serde_json::json!(false));
        assert_eq!(body["physical_delete_skipped"], serde_json::json!(true));
    }

    #[test]
    fn response_builder_active_blob_flag_on_physical_success() {
        let outcome = CreatorDeleteOutcome {
            old_status: BlobStatus::Active,
            physical_delete_enabled: true,
            physical_deleted: true,
        };
        let body = build_creator_delete_response(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            &outcome,
        );
        assert_eq!(body["physical_deleted"], serde_json::json!(true));
        assert_eq!(body["physical_delete_skipped"], serde_json::json!(false));
        assert_eq!(body["old_status"], serde_json::json!("active"));
        assert_eq!(body["new_status"], serde_json::json!("deleted"));
    }

    #[test]
    fn response_builder_already_deleted_blob_idempotent_retry() {
        let outcome = CreatorDeleteOutcome {
            old_status: BlobStatus::Deleted,
            physical_delete_enabled: true,
            physical_deleted: true,
        };
        let body = build_creator_delete_response(
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            &outcome,
        );
        assert_eq!(body["old_status"], serde_json::json!("deleted"));
        assert_eq!(body["new_status"], serde_json::json!("deleted"));
        assert_eq!(body["physical_deleted"], serde_json::json!(true));
        assert_eq!(body["physical_delete_skipped"], serde_json::json!(false));
    }

    // ── validate_sha256_format ────────────────────────────────────────

    #[test]
    fn sha256_valid_lowercase_hex_passes() {
        validate_sha256_format(&"a".repeat(64)).unwrap();
    }

    #[test]
    fn sha256_valid_uppercase_hex_passes() {
        validate_sha256_format(&"A".repeat(64)).unwrap();
    }

    #[test]
    fn sha256_valid_mixed_case_passes() {
        validate_sha256_format("aAbBcCdDeEfF0011223344556677889900112233445566778899aAbBcCdDeEfF")
            .unwrap();
    }

    #[test]
    fn sha256_too_short_returns_bad_request() {
        let result = validate_sha256_format(&"a".repeat(63));
        assert!(matches!(result, Err(BlossomError::BadRequest(_))));
    }

    #[test]
    fn sha256_too_long_returns_bad_request() {
        let result = validate_sha256_format(&"a".repeat(65));
        assert!(matches!(result, Err(BlossomError::BadRequest(_))));
    }

    #[test]
    fn sha256_empty_returns_bad_request() {
        let result = validate_sha256_format("");
        assert!(matches!(result, Err(BlossomError::BadRequest(_))));
    }

    #[test]
    fn sha256_non_hex_chars_return_bad_request() {
        let mut bad = "a".repeat(62);
        bad.push_str("zz");
        let result = validate_sha256_format(&bad);
        assert!(matches!(result, Err(BlossomError::BadRequest(_))));
    }

    #[test]
    fn sha256_with_spaces_returns_bad_request() {
        let result = validate_sha256_format(&format!("{} {}", "a".repeat(32), "b".repeat(31)));
        assert!(matches!(result, Err(BlossomError::BadRequest(_))));
    }

    // ── map_admin_api_action (/admin/api/moderate) ──────────────────

    #[test]
    fn admin_api_ban_aliases_map_to_banned() {
        for action in &["BAN", "BLOCK", "ban", "Block"] {
            assert_eq!(
                map_admin_api_action(action).unwrap(),
                BlobStatus::Banned,
                "{action} should map to Banned"
            );
        }
    }

    #[test]
    fn admin_api_restrict_maps_to_restricted() {
        assert_eq!(
            map_admin_api_action("RESTRICT").unwrap(),
            BlobStatus::Restricted
        );
        assert_eq!(
            map_admin_api_action("restrict").unwrap(),
            BlobStatus::Restricted
        );
    }

    #[test]
    fn admin_api_does_not_accept_quarantine() {
        assert!(matches!(
            map_admin_api_action("QUARANTINE"),
            Err(BlossomError::BadRequest(_))
        ));
    }

    #[test]
    fn admin_api_does_not_accept_permanent_ban() {
        assert!(matches!(
            map_admin_api_action("PERMANENT_BAN"),
            Err(BlossomError::BadRequest(_))
        ));
    }

    #[test]
    fn admin_api_does_not_accept_safe() {
        assert!(matches!(
            map_admin_api_action("SAFE"),
            Err(BlossomError::BadRequest(_))
        ));
    }

    #[test]
    fn admin_api_age_restrict_aliases_map_to_age_restricted() {
        for action in &["AGE_RESTRICT", "AGE_RESTRICTED", "age_restrict"] {
            assert_eq!(
                map_admin_api_action(action).unwrap(),
                BlobStatus::AgeRestricted,
                "{action} should map to AgeRestricted"
            );
        }
    }

    #[test]
    fn admin_api_approve_aliases_map_to_active() {
        for action in &["APPROVE", "ACTIVE", "approve", "Active"] {
            assert_eq!(
                map_admin_api_action(action).unwrap(),
                BlobStatus::Active,
                "{action} should map to Active"
            );
        }
    }

    #[test]
    fn admin_api_pending_maps_to_pending() {
        assert_eq!(
            map_admin_api_action("PENDING").unwrap(),
            BlobStatus::Pending
        );
        assert_eq!(
            map_admin_api_action("pending").unwrap(),
            BlobStatus::Pending
        );
    }

    #[test]
    fn admin_api_unknown_returns_bad_request() {
        let result = map_admin_api_action("OBLITERATE");
        match result {
            Err(BlossomError::BadRequest(msg)) => assert!(
                msg.contains("OBLITERATE"),
                "error should include the unknown action name, got: {msg}"
            ),
            other => panic!("expected BadRequest, got {other:?}"),
        }
    }

    #[test]
    fn admin_api_delete_is_not_handled() {
        assert!(matches!(
            map_admin_api_action("DELETE"),
            Err(BlossomError::BadRequest(_))
        ));
    }

    // ── map_webhook_moderate_action (/admin/moderate) ─────────────────

    #[test]
    fn webhook_ban_aliases_map_to_banned() {
        for action in &["BLOCK", "BAN", "PERMANENT_BAN", "block", "permanent_ban"] {
            assert_eq!(
                map_webhook_moderate_action(action).unwrap(),
                BlobStatus::Banned,
                "{action} should map to Banned"
            );
        }
    }

    #[test]
    fn webhook_restrict_aliases_map_to_restricted() {
        for action in &["RESTRICT", "QUARANTINE", "restrict", "Quarantine"] {
            assert_eq!(
                map_webhook_moderate_action(action).unwrap(),
                BlobStatus::Restricted,
                "{action} should map to Restricted"
            );
        }
    }

    #[test]
    fn webhook_age_restrict_aliases_map_to_age_restricted() {
        for action in &["AGE_RESTRICTED", "AGE_RESTRICT", "age_restricted"] {
            assert_eq!(
                map_webhook_moderate_action(action).unwrap(),
                BlobStatus::AgeRestricted,
                "{action} should map to AgeRestricted"
            );
        }
    }

    #[test]
    fn webhook_approve_aliases_map_to_active() {
        for action in &["APPROVE", "SAFE", "approve", "safe"] {
            assert_eq!(
                map_webhook_moderate_action(action).unwrap(),
                BlobStatus::Active,
                "{action} should map to Active"
            );
        }
    }

    #[test]
    fn webhook_does_not_accept_active() {
        assert!(matches!(
            map_webhook_moderate_action("ACTIVE"),
            Err(BlossomError::BadRequest(_))
        ));
    }

    #[test]
    fn webhook_does_not_accept_pending() {
        assert!(matches!(
            map_webhook_moderate_action("PENDING"),
            Err(BlossomError::BadRequest(_))
        ));
    }

    #[test]
    fn webhook_unknown_returns_specific_error_message() {
        let result = map_webhook_moderate_action("OBLITERATE");
        match result {
            Err(BlossomError::BadRequest(msg)) => {
                assert!(
                    msg.contains("OBLITERATE"),
                    "error should include the unknown action name, got: {msg}"
                );
                assert!(
                    msg.contains(
                        "Expected BLOCK, RESTRICT, QUARANTINE, AGE_RESTRICTED, or APPROVE"
                    ),
                    "webhook error should list expected actions, got: {msg}"
                );
            }
            other => panic!("expected BadRequest, got {other:?}"),
        }
    }

    #[test]
    fn webhook_delete_is_not_handled() {
        assert!(matches!(
            map_webhook_moderate_action("DELETE"),
            Err(BlossomError::BadRequest(_))
        ));
    }

    #[test]
    fn admin_api_and_webhook_empty_string_returns_bad_request() {
        assert!(matches!(
            map_admin_api_action(""),
            Err(BlossomError::BadRequest(_))
        ));
        assert!(matches!(
            map_webhook_moderate_action(""),
            Err(BlossomError::BadRequest(_))
        ));
    }

    #[test]
    fn response_builder_old_status_covers_every_blob_status_variant() {
        let cases: &[(BlobStatus, &str)] = &[
            (BlobStatus::Active, "active"),
            (BlobStatus::Restricted, "restricted"),
            (BlobStatus::Pending, "pending"),
            (BlobStatus::Banned, "banned"),
            (BlobStatus::Deleted, "deleted"),
            (BlobStatus::AgeRestricted, "age_restricted"),
        ];
        for (status, expected) in cases {
            let outcome = CreatorDeleteOutcome {
                old_status: *status,
                physical_delete_enabled: false,
                physical_deleted: false,
            };
            let body = build_creator_delete_response(
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                &outcome,
            );
            assert_eq!(
                body["old_status"],
                serde_json::json!(expected),
                "BlobStatus::{:?} should render as {:?}",
                status,
                expected
            );
        }
    }

    #[test]
    fn parse_expected_statuses_treats_none_and_null_as_unconditional() {
        assert_eq!(parse_expected_statuses(None).unwrap(), None);
        assert_eq!(
            parse_expected_statuses(Some(&serde_json::Value::Null)).unwrap(),
            None
        );
    }

    #[test]
    fn parse_expected_statuses_accepts_all_canonical_statuses_and_deduplicates() {
        let raw = serde_json::json!([
            "active",
            "PENDING",
            "restricted",
            "age_restricted",
            "banned",
            "deleted",
            "active"
        ]);
        let parsed = parse_expected_statuses(Some(&raw))
            .unwrap()
            .expect("expected Some");
        assert_eq!(
            parsed,
            vec![
                BlobStatus::Active,
                BlobStatus::Pending,
                BlobStatus::Restricted,
                BlobStatus::AgeRestricted,
                BlobStatus::Banned,
                BlobStatus::Deleted,
            ]
        );
    }

    #[test]
    fn parse_expected_statuses_rejects_empty_non_array_and_unknown_entries() {
        for bad in [
            serde_json::json!([]),
            serde_json::json!("active"),
            serde_json::json!(123),
            serde_json::json!(["active", 42]),
            serde_json::json!(["active", "not_a_status"]),
        ] {
            assert!(
                matches!(
                    parse_expected_statuses(Some(&bad)),
                    Err(BlossomError::BadRequest(_))
                ),
                "expected BadRequest for {bad}"
            );
        }
    }

    #[test]
    fn build_status_conflict_response_names_current_and_expected_statuses() {
        let hash = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let body = build_status_conflict_response(
            hash,
            BlobStatus::Banned,
            &[BlobStatus::Active, BlobStatus::Pending],
        );
        assert_eq!(body["success"], false);
        assert_eq!(body["sha256"], hash);
        assert_eq!(body["code"], "status_mismatch");
        assert_eq!(body["current_status"], "banned");
        assert_eq!(body["expected_status"], serde_json::json!(["active", "pending"]));
        assert!(body["error"].as_str().unwrap().contains("banned"));
    }
}
