pub use blossom_core::delete_policy::*;

use crate::blossom::BlobMetadata;
use crate::blossom::BlobStatus;
use crate::error::Result;
use crate::metadata::{
    add_to_recent_index, add_to_user_list, get_blob_metadata_uncached, get_blob_refs,
    put_tombstone, remove_from_recent_index, remove_from_recent_index_batch, remove_from_user_list,
    update_blob_status_conditional, update_stats_on_remove_batch, update_stats_on_status_change,
    update_user_list_for_vanish, ConditionalStatusUpdate,
};
use fastly::kv_store::{KVStore, PendingDeleteHandle, PendingInsertHandle, PendingLookupHandle};
use std::collections::HashMap;

/// Outcome of a conditional creator-initiated delete.
#[derive(Debug, Clone)]
pub enum ConditionalCreatorDeleteOutcome {
    Deleted(CreatorDeleteOutcome),
    Conflict { current_status: BlobStatus },
}

pub fn soft_delete_blob(
    hash: &str,
    metadata: &BlobMetadata,
    reason: &str,
    legal_hold: bool,
) -> Result<()> {
    let _ = soft_delete_blob_conditional(hash, metadata, reason, legal_hold, None)?;
    Ok(())
}

fn soft_delete_blob_conditional(
    hash: &str,
    metadata: &BlobMetadata,
    reason: &str,
    legal_hold: bool,
    expected: Option<&[BlobStatus]>,
) -> Result<ConditionalStatusUpdate> {
    let outcome = soft_delete_blob_metadata_conditional(hash, metadata, reason, legal_hold, expected)?;
    if matches!(outcome, ConditionalStatusUpdate::Conflict { .. }) {
        return Ok(outcome);
    }
    crate::storage::purge_policy_cache(hash)?;
    Ok(outcome)
}

// Physical CDN erasure uses a separate bounded purge drain. Persist denial and
// indexes here without spending purge subrequests before its physical wave.
fn soft_delete_blob_metadata_conditional(
    hash: &str,
    metadata: &BlobMetadata,
    reason: &str,
    legal_hold: bool,
    expected: Option<&[BlobStatus]>,
) -> Result<ConditionalStatusUpdate> {
    let old_status = if metadata.status != BlobStatus::Deleted || expected.is_some() {
        match update_blob_status_conditional(hash, BlobStatus::Deleted, expected)? {
            ConditionalStatusUpdate::Updated { old_status } => {
                if old_status != BlobStatus::Deleted {
                    let _ = update_stats_on_status_change(old_status, BlobStatus::Deleted);
                }
                old_status
            }
            ConditionalStatusUpdate::Conflict { current_status } => {
                return Ok(ConditionalStatusUpdate::Conflict { current_status });
            }
        }
    } else {
        metadata.status
    };

    let _ = remove_from_user_list(&metadata.owner, hash);
    if let Ok(refs) = get_blob_refs(hash) {
        for pubkey in &refs {
            let _ = remove_from_user_list(pubkey, hash);
        }
    }
    let _ = remove_from_recent_index(hash);

    if legal_hold {
        let _ = put_tombstone(hash, reason);
    }

    Ok(ConditionalStatusUpdate::Updated { old_status })
}

pub(crate) struct DefaultCreatorDeleteOps;

impl BlobErasureOps for DefaultCreatorDeleteOps {
    fn cleanup_derived_audio(&self, hash: &str) -> Result<()> {
        crate::cleanup_derived_audio_for_source(hash)
    }
    fn delete_blob_from_gcs(&self, hash: &str) -> Result<()> {
        crate::storage::delete_blob(hash)
    }
    fn delete_blob_from_replica(&self, hash: &str) -> Result<()> {
        crate::storage::delete_blob_from_fos(hash)?;
        crate::storage::erase_b2_creator_replica(hash)
    }
    fn delete_blob_gcs_artifacts(&self, hash: &str) -> Result<()> {
        crate::delete_blob_gcs_artifacts(hash)
    }
    fn purge_vcl_cache(&self, hash: &str) {
        crate::purge_edge_cache(hash);
    }
}

impl CreatorDeleteOps for DefaultCreatorDeleteOps {
    fn soft_delete(&self, hash: &str, metadata: &BlobMetadata, reason: &str) -> Result<()> {
        soft_delete_blob(hash, metadata, reason, false)
    }
}

struct ConditionalCreatorDeleteOps<'a> {
    expected: Option<&'a [BlobStatus]>,
    defer_bunny_purge: bool,
    soft_delete_succeeded: std::cell::Cell<bool>,
    conflict: std::cell::Cell<Option<BlobStatus>>,
    actual_old_status: std::cell::Cell<Option<BlobStatus>>,
}

impl<'a> ConditionalCreatorDeleteOps<'a> {
    fn new(expected: Option<&'a [BlobStatus]>, defer_bunny_purge: bool) -> Self {
        Self {
            expected,
            defer_bunny_purge,
            soft_delete_succeeded: std::cell::Cell::new(false),
            conflict: std::cell::Cell::new(None),
            actual_old_status: std::cell::Cell::new(None),
        }
    }
}

impl BlobErasureOps for ConditionalCreatorDeleteOps<'_> {
    fn cleanup_derived_audio(&self, hash: &str) -> Result<()> {
        DefaultCreatorDeleteOps.cleanup_derived_audio(hash)
    }
    fn delete_blob_from_gcs(&self, hash: &str) -> Result<()> {
        DefaultCreatorDeleteOps.delete_blob_from_gcs(hash)
    }
    fn delete_blob_from_replica(&self, hash: &str) -> Result<()> {
        DefaultCreatorDeleteOps.delete_blob_from_replica(hash)
    }
    fn delete_blob_gcs_artifacts(&self, hash: &str) -> Result<()> {
        DefaultCreatorDeleteOps.delete_blob_gcs_artifacts(hash)
    }
    fn purge_vcl_cache(&self, hash: &str) {
        DefaultCreatorDeleteOps.purge_vcl_cache(hash);
    }
}

impl CreatorDeleteOps for ConditionalCreatorDeleteOps<'_> {
    fn soft_delete(&self, hash: &str, metadata: &BlobMetadata, reason: &str) -> Result<()> {
        let _defer = self.defer_bunny_purge.then(crate::defer_bunny_edge_purge);
        match soft_delete_blob_conditional(hash, metadata, reason, false, self.expected)? {
            ConditionalStatusUpdate::Updated { old_status } => {
                self.actual_old_status.set(Some(old_status));
                self.soft_delete_succeeded.set(true);
                Ok(())
            }
            ConditionalStatusUpdate::Conflict { current_status } => {
                self.conflict.set(Some(current_status));
                Err(crate::error::BlossomError::Conflict(
                    "status_mismatch".into(),
                ))
            }
        }
    }
}

impl VanishBlobOps for DefaultCreatorDeleteOps {
    fn get_blob_metadata(&self, hash: &str) -> Result<Option<BlobMetadata>> {
        crate::metadata::get_blob_metadata(hash)
    }

    fn remove_from_blob_refs(&self, hash: &str, pubkey: &str) -> Result<Vec<String>> {
        crate::metadata::remove_from_blob_refs(hash, pubkey)
    }

    fn put_blob_metadata(&self, metadata: &BlobMetadata) -> Result<()> {
        crate::metadata::put_blob_metadata(metadata)
    }
}

pub(crate) struct PrefetchedVanishOps<'a> {
    metadata: &'a HashMap<String, Option<BlobMetadata>>,
}

impl<'a> PrefetchedVanishOps<'a> {
    pub(crate) fn new(metadata: &'a HashMap<String, Option<BlobMetadata>>) -> Self {
        Self { metadata }
    }
}

impl BlobErasureOps for PrefetchedVanishOps<'_> {
    fn cleanup_derived_audio(&self, hash: &str) -> Result<()> {
        DefaultCreatorDeleteOps.cleanup_derived_audio(hash)
    }
    fn delete_blob_from_gcs(&self, hash: &str) -> Result<()> {
        DefaultCreatorDeleteOps.delete_blob_from_gcs(hash)
    }
    fn delete_blob_from_replica(&self, hash: &str) -> Result<()> {
        DefaultCreatorDeleteOps.delete_blob_from_replica(hash)
    }
    fn delete_blob_gcs_artifacts(&self, hash: &str) -> Result<()> {
        DefaultCreatorDeleteOps.delete_blob_gcs_artifacts(hash)
    }
    fn purge_vcl_cache(&self, hash: &str) {
        DefaultCreatorDeleteOps.purge_vcl_cache(hash);
    }
}

impl VanishBlobOps for PrefetchedVanishOps<'_> {
    fn get_blob_metadata(&self, hash: &str) -> Result<Option<BlobMetadata>> {
        match self.metadata.get(&hash.to_lowercase()) {
            Some(metadata) => Ok(metadata.clone()),
            None => get_blob_metadata_uncached(hash),
        }
    }

    fn remove_from_blob_refs(&self, hash: &str, pubkey: &str) -> Result<Vec<String>> {
        DefaultCreatorDeleteOps.remove_from_blob_refs(hash, pubkey)
    }

    fn put_blob_metadata(&self, metadata: &BlobMetadata) -> Result<()> {
        DefaultCreatorDeleteOps.put_blob_metadata(metadata)
    }
}

pub(crate) struct DefaultVanishWaveOps {
    store: KVStore,
}

impl DefaultVanishWaveOps {
    pub(crate) fn new() -> Result<Self> {
        Ok(Self {
            store: crate::metadata::open_store()?,
        })
    }
}

impl VanishWaveOps for DefaultVanishWaveOps {
    type EvidenceHandle = PendingInsertHandle;
    type MetadataHandle = PendingInsertHandle;
    type ArtifactHandle = PendingDeleteHandle;
    type SubtitleLookupHandle = PendingLookupHandle;

    fn start_evidence(&self, hash: &str) -> Result<Self::EvidenceHandle> {
        crate::metadata::start_vanish_erasure_evidence(&self.store, hash)
    }

    fn finish_evidence(&self, handle: Self::EvidenceHandle) -> Result<()> {
        crate::metadata::finish_vanish_erasure_evidence(&self.store, handle)
    }

    fn start_metadata_delete(&self, hash: &str) -> Result<Self::MetadataHandle> {
        crate::metadata::start_vanish_metadata_delete(&self.store, hash)
    }

    fn finish_metadata_delete(&self, hash: &str, handle: Self::MetadataHandle) -> Result<()> {
        crate::metadata::finish_vanish_metadata_delete(&self.store, hash, handle)
    }

    fn start_artifact_deletes(&self, hash: &str) -> Vec<(String, Result<Self::ArtifactHandle>)> {
        crate::metadata::vanish_blob_artifact_delete_keys(hash)
            .into_iter()
            .map(|key| {
                let pending = crate::metadata::start_vanish_best_effort_delete(&self.store, &key);
                (key, pending)
            })
            .collect()
    }

    fn finish_artifact_delete(&self, handle: Self::ArtifactHandle) -> Result<()> {
        crate::metadata::finish_vanish_best_effort_delete(&self.store, handle)
    }

    fn start_subtitle_lookup(&self, hash: &str) -> Result<Self::SubtitleLookupHandle> {
        crate::metadata::start_vanish_subtitle_job_lookup(&self.store, hash)
    }

    fn finish_subtitle_lookup(&self, handle: Self::SubtitleLookupHandle) -> Result<Option<String>> {
        crate::metadata::finish_vanish_subtitle_job_lookup(&self.store, handle)
    }

    fn start_subtitle_deletes(
        &self,
        hash: &str,
        job_id: &str,
    ) -> Vec<(String, Result<Self::ArtifactHandle>)> {
        crate::metadata::vanish_subtitle_delete_keys(hash, job_id)
            .into_iter()
            .map(|key| {
                let pending = crate::metadata::start_vanish_best_effort_delete(&self.store, &key);
                (key, pending)
            })
            .collect()
    }
}

#[cfg(test)]
std::thread_local! {
    static FAIL_VANISH_LIST_UPDATE_FOR_TEST: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Make every vanish account-list update on this thread fail until reset. The
/// local KV store never returns a stale generation, so fixtures inject the loss.
#[cfg(test)]
pub(crate) fn fail_vanish_list_update_for_test(fail: bool) {
    FAIL_VANISH_LIST_UPDATE_FOR_TEST.with(|flag| flag.set(fail));
}

pub(crate) struct DefaultVanishSharedKeyOps<'a> {
    pubkey: &'a str,
}

impl<'a> DefaultVanishSharedKeyOps<'a> {
    pub(crate) fn new(pubkey: &'a str) -> Self {
        Self { pubkey }
    }
}

impl VanishSharedKeyOps for DefaultVanishSharedKeyOps<'_> {
    fn update_stats_on_remove_batch(&self, metadata: &[BlobMetadata]) {
        if let Err(error) = update_stats_on_remove_batch(metadata) {
            eprintln!(
                "[VANISH] pubkey={} failed to update global stats batch count={}: {error}",
                self.pubkey,
                metadata.len()
            );
        }
    }

    fn remove_from_recent_index_batch(&self, hashes: &[String]) {
        if let Err(error) = remove_from_recent_index_batch(hashes) {
            eprintln!(
                "[VANISH] pubkey={} failed to update recent index batch count={}: {error}",
                self.pubkey,
                hashes.len()
            );
        }
    }

    fn update_user_list_for_vanish(
        &self,
        pubkey: &str,
        removals: &[String],
        retry_hashes: &[String],
    ) -> Result<bool> {
        #[cfg(test)]
        if FAIL_VANISH_LIST_UPDATE_FOR_TEST.with(std::cell::Cell::get) {
            return Err(crate::error::BlossomError::MetadataError(
                "list for vanish update changed too many times".into(),
            ));
        }
        update_user_list_for_vanish(pubkey, removals, retry_hashes)
    }
}

pub fn handle_creator_delete(
    hash: &str,
    metadata: &BlobMetadata,
    reason: &str,
    physical_delete_enabled: bool,
    req_id: &str,
) -> Result<CreatorDeleteOutcome> {
    match handle_creator_delete_conditional(
        hash,
        metadata,
        reason,
        physical_delete_enabled,
        req_id,
        None,
    )? {
        ConditionalCreatorDeleteOutcome::Deleted(outcome) => Ok(outcome),
        ConditionalCreatorDeleteOutcome::Conflict { .. } => {
            unreachable!("unconditional creator delete cannot return status conflict")
        }
    }
}

pub fn handle_creator_delete_conditional(
    hash: &str,
    metadata: &BlobMetadata,
    reason: &str,
    physical_delete_enabled: bool,
    req_id: &str,
    expected: Option<&[BlobStatus]>,
) -> Result<ConditionalCreatorDeleteOutcome> {
    if physical_delete_enabled && crate::storage::phase_or_cdn_invalidation_active(hash) {
        return handle_phased_creator_delete(hash, metadata, reason, expected);
    }
    let ops = ConditionalCreatorDeleteOps::new(expected, physical_delete_enabled);
    let result = handle_creator_delete_with_ops(
        hash,
        metadata,
        reason,
        physical_delete_enabled,
        req_id,
        &ops,
    );
    if let Some(current_status) = ops.conflict.get() {
        return Ok(ConditionalCreatorDeleteOutcome::Conflict { current_status });
    }
    if physical_delete_enabled && result.is_err() && ops.soft_delete_succeeded.get() {
        crate::purge_bunny_edge_cache(hash);
    }
    let mut outcome = result?;
    if let Some(actual_old_status) = ops.actual_old_status.get() {
        outcome.old_status = actual_old_status;
    }
    Ok(ConditionalCreatorDeleteOutcome::Deleted(outcome))
}

fn run_phased_soft_delete_and_begin<T, FSoft, FBegin>(
    expected: Option<&[BlobStatus]>,
    mut soft_delete: FSoft,
    mut begin_phase: FBegin,
) -> Result<std::result::Result<(BlobStatus, T), BlobStatus>>
where
    FSoft: FnMut(Option<&[BlobStatus]>) -> Result<ConditionalStatusUpdate>,
    FBegin: FnMut() -> Result<T>,
{
    if expected.is_some() {
        // Commit the conditional soft delete before opening any vanish phase or
        // erasure gate so a 409 Conflict never leaves a permanent Erasing gate
        // on a live blob.
        let old_status = match soft_delete(expected)? {
            ConditionalStatusUpdate::Updated { old_status } => old_status,
            ConditionalStatusUpdate::Conflict { current_status } => {
                return Ok(Err(current_status));
            }
        };
        let phase_state = begin_phase()?;
        Ok(Ok((old_status, phase_state)))
    } else {
        let phase_state = begin_phase()?;
        let old_status = match soft_delete(None)? {
            ConditionalStatusUpdate::Updated { old_status } => old_status,
            ConditionalStatusUpdate::Conflict { .. } => {
                unreachable!("unconditional soft delete cannot return status conflict")
            }
        };
        Ok(Ok((old_status, phase_state)))
    }
}

fn handle_phased_creator_delete(
    hash: &str,
    metadata: &BlobMetadata,
    reason: &str,
    expected: Option<&[BlobStatus]>,
) -> Result<ConditionalCreatorDeleteOutcome> {
    use crate::error::BlossomError;
    use std::collections::HashMap;

    let (actual_old_status, (audio, hashes, epochs)) = match run_phased_soft_delete_and_begin(
        expected,
        |exp| soft_delete_blob_metadata_conditional(hash, metadata, reason, false, exp),
        || {
            // Retain the source->audio mapping until BOTH hashes have proven physical
            // absence and a final eviction receipt. Otherwise retries lose discovery.
            let audio = crate::prepare_derived_audio_cleanup(hash)?;
            let mut hashes = vec![hash.to_ascii_lowercase()];
            if let Some(plan) = &audio {
                if !hashes.contains(&plan.audio_hash) {
                    hashes.push(plan.audio_hash.clone());
                }
            }
            // A creator source and its one derived audio fit the same two-hash physical
            // request budget as vanish. Purging runs in a SEPARATE drain, never inline.
            if hashes.len() > crate::storage::B2_VANISH_MAX_HASHES_PER_WAVE {
                return Err(BlossomError::StorageError(
                    "Creator erasure exceeds bounded wave".into(),
                ));
            }
            let mut epochs = HashMap::new();
            for candidate in &hashes {
                let epoch = crate::storage::begin_vanish_phase(candidate)?.ok_or_else(|| {
                    BlossomError::MetadataError("Creator erasure phase unavailable".into())
                })?;
                epochs.insert(candidate.clone(), epoch);
            }
            Ok((audio, hashes, epochs))
        },
    )? {
        Ok(started) => started,
        Err(current_status) => {
            return Ok(ConditionalCreatorDeleteOutcome::Conflict { current_status });
        }
    };
    let mut physical = Vec::new();
    for candidate in &hashes {
        if crate::storage::vanish_needs_physical(candidate)? {
            physical.push(candidate.clone());
        }
    }
    let mut final_intent_ensured: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    if !physical.is_empty() {
        match crate::storage::vanish_physical_secret_budget() {
            crate::storage::VanishPhysicalSecretBudget::Ready => {
                let result = crate::storage::erase_vanish_batch(&physical);
                for candidate in &physical {
                    if crate::storage::finish_vanish_phase(
                        candidate,
                        &epochs[candidate],
                        &result.failed_hashes,
                        &result.remaining_hashes,
                    )? {
                        final_intent_ensured.insert(candidate.to_lowercase());
                    }
                }
            }
            crate::storage::VanishPhysicalSecretBudget::DeferForKvOriginRetry => {
                // Attempt 1 spent a slot on `kv_origin_read_token` (e.g. cold-POP
                // rollback or zone-rotation CAS); return retryable 409 Conflict
                // below with the phase opened and metadata denied so Attempt 2
                // runs `erase_vanish_batch` within 5 secrets.
            }
            crate::storage::VanishPhysicalSecretBudget::Exhausted => {
                return Err(BlossomError::StorageError(
                    "Creator physical erasure cannot fit in Compute 5-secret budget under current authentication; retry via /admin/moderate webhook_secret or admin session".into(),
                ));
            }
        }
    }
    // A crash after recording absence but before enqueue must remain retryable.
    for candidate in &hashes {
        if !final_intent_ensured.contains(&candidate.to_lowercase()) {
            crate::b2_cdn_phase::ensure_final_intent(candidate)?;
        }
    }
    if hashes.iter().any(|candidate| !crate::storage::vanish_complete(candidate)) {
        return Err(BlossomError::Conflict(
            "Creator erasure pending physical confirmation and final CDN purge; retry required".into(),
        ));
    }
    if let Some(plan) = &audio {
        crate::finalize_derived_audio_cleanup(plan)?;
    }
    for candidate in &hashes {
        if !crate::b2_cdn_phase::mark_complete(candidate)? {
            return Err(BlossomError::Conflict("Creator erasure completion changed; retry required".into()));
        }
    }
    Ok(ConditionalCreatorDeleteOutcome::Deleted(
        CreatorDeleteOutcome {
            old_status: actual_old_status,
            physical_delete_enabled: true,
            physical_deleted: true,
        },
    ))
}

pub fn restore_soft_deleted_blob(
    hash: &str,
    metadata: &BlobMetadata,
    new_status: BlobStatus,
) -> Result<()> {
    let _ = restore_soft_deleted_blob_conditional(hash, metadata, new_status, None)?;
    Ok(())
}

pub fn restore_soft_deleted_blob_conditional(
    hash: &str,
    metadata: &BlobMetadata,
    new_status: BlobStatus,
    expected: Option<&[BlobStatus]>,
) -> Result<ConditionalStatusUpdate> {
    if new_status == BlobStatus::Deleted {
        return Err(crate::error::BlossomError::BadRequest(
            "Restore target status cannot be deleted".into(),
        ));
    }

    // Restoring into an account under erasure would add to a list the vanish must be
    // the only writer of, and would revive content that is being erased.
    if crate::metadata::is_vanish_in_progress(&metadata.owner)? {
        return Err(crate::error::BlossomError::Forbidden(
            "Account deletion is in progress".into(),
        ));
    }
    let old_status = match update_blob_status_conditional(hash, new_status, expected)? {
        ConditionalStatusUpdate::Updated { old_status } => old_status,
        ConditionalStatusUpdate::Conflict { current_status } => {
            return Ok(ConditionalStatusUpdate::Conflict { current_status });
        }
    };
    let _ = update_stats_on_status_change(old_status, new_status);

    let _ = add_to_user_list(&metadata.owner, hash);
    if let Ok(refs) = get_blob_refs(hash) {
        for pubkey in &refs {
            if crate::metadata::is_vanish_in_progress(pubkey).unwrap_or(true) {
                continue;
            }
            let _ = add_to_user_list(pubkey, hash);
        }
    }
    let _ = add_to_recent_index(hash);
    crate::storage::purge_policy_cache(hash)?;

    Ok(ConditionalStatusUpdate::Updated { old_status })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn phased_conditional_delete_skips_erasure_gate_on_status_conflict() {
        let events = RefCell::new(Vec::new());
        let outcome = run_phased_soft_delete_and_begin(
            Some(&[BlobStatus::Active]),
            |exp| {
                assert_eq!(exp, Some(&[BlobStatus::Active][..]));
                events.borrow_mut().push("soft_delete");
                Ok(ConditionalStatusUpdate::Conflict {
                    current_status: BlobStatus::Pending,
                })
            },
            || {
                events.borrow_mut().push("begin_phase");
                Ok("phase")
            },
        )
        .expect("conditional phased delete should not error on conflict");

        assert_eq!(outcome, Err(BlobStatus::Pending));
        assert_eq!(*events.borrow(), vec!["soft_delete"]);
    }

    #[test]
    fn phased_conditional_delete_commits_soft_delete_before_opening_phase() {
        let events = RefCell::new(Vec::new());
        let outcome = run_phased_soft_delete_and_begin(
            Some(&[BlobStatus::Active]),
            |exp| {
                assert_eq!(exp, Some(&[BlobStatus::Active][..]));
                events.borrow_mut().push("soft_delete");
                Ok(ConditionalStatusUpdate::Updated {
                    old_status: BlobStatus::Active,
                })
            },
            || {
                events.borrow_mut().push("begin_phase");
                Ok("phase")
            },
        )
        .expect("conditional phased delete should succeed");

        assert_eq!(outcome, Ok((BlobStatus::Active, "phase")));
        assert_eq!(*events.borrow(), vec!["soft_delete", "begin_phase"]);
    }

    #[test]
    fn phased_unconditional_delete_preserves_phase_before_soft_delete_order() {
        let events = RefCell::new(Vec::new());
        let outcome = run_phased_soft_delete_and_begin(
            None,
            |exp| {
                assert_eq!(exp, None);
                events.borrow_mut().push("soft_delete");
                Ok(ConditionalStatusUpdate::Updated {
                    old_status: BlobStatus::Active,
                })
            },
            || {
                events.borrow_mut().push("begin_phase");
                Ok("phase")
            },
        )
        .expect("unconditional phased delete should succeed");

        assert_eq!(outcome, Ok((BlobStatus::Active, "phase")));
        assert_eq!(*events.borrow(), vec!["begin_phase", "soft_delete"]);
    }
}
