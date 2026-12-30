// ABOUTME: Fastly KV store operations for blob metadata
// ABOUTME: Handles blob metadata and per-user blob lists

use crate::blossom::{
    AudioMapping, BlobMetadata, BlobStatus, GlobalStats, RecentIndex, SubtitleJob, UserIndex,
};
use crate::error::{BlossomError, Result};
use crate::archive_diagnostics::{note, observe_kv, KvOperation, Reason};
use blossom_core::conditional_update::{
    update_json_conditionally_with_io, update_json_conditionally_with_stale_fallback,
    CasConflictTracker, CasRetryPattern, ConditionalJsonMutation, StaleGenerationFallback,
};
use blossom_core::quarantine::{
    mutate_holds, QuarantineAction, QuarantineHolds, HOLD_CAPACITY_EXCEEDED, HOLD_VERSION_CONFLICT,
};
use blossom_core::upload_eligibility::{existing_blob_upload_eligibility, UploadEligibility};
use blossom_core::visibility::{visibility_mutation, Visibility, VisibilityRefusal};
use fastly::cache::simple as simple_cache;
use fastly::kv_store::{
    InsertMode, KVStore, KVStoreError, LookupResponse, PendingDeleteHandle, PendingInsertHandle,
    PendingLookupHandle,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// TTL for cached metadata (5 minutes) — short because moderation status can change
const METADATA_CACHE_TTL: Duration = Duration::from_secs(300);

/// KV store name (must match fastly.toml)
const KV_STORE_NAME: &str = "blossom_metadata";

/// Key prefix for blob metadata
const BLOB_PREFIX: &str = "blob:";
const QUARANTINE_PREFIX: &str = "quarantine:v1:";
const TRANSCODE_STATUS_PREFIX: &str = "transcode:v1:";
const TRANSCODE_WRITE_LOCK_PREFIX: &str = "transcode-lock:v1:";
/// Extra second added to whole-second `unix_now()` deadline comparisons and KV
/// storage TTLs so integer-second truncation (e.g. `.950` -> `.050`) never
/// shortens a documented lease, quiet, or visibility window by up to ~1 second.
const WHOLE_SECOND_CLOCK_MARGIN_SECS: u64 = 1;
/// Lifetime of the per-hash transcode write lock lease. Must outlive the
/// 120-second Fastly Compute request ceiling (docs/service-levels/media-pipeline.md)
/// so a lock can lapse only once its holder can no longer be running.
const TRANSCODE_WRITE_LOCK_TTL: Duration = Duration::from_secs(180);
/// KV storage TTL for a `"held"` lock record: covers the 180-second active lease
/// plus the full 180-second KV origin visibility window after the latest possible
/// commit (plus conservative whole-second rounding margin) so an abandoned lock
/// cannot physically expire while an unlogged commit might still lag at KV origin.
const TRANSCODE_LOCK_HELD_RECORD_TTL: Duration =
    Duration::from_secs(360 + 2 * WHOLE_SECOND_CLOCK_MARGIN_SECS);
/// Minimum quiet interval after a prior committed `TranscodeWriteLock` release
/// before a subsequent writer may use the unconditional stale-generation fallback
/// (60s + 1s whole-second truncation margin = 61s).
const TRANSCODE_FALLBACK_MIN_QUIET_SECS: u64 = 60 + WHOLE_SECOND_CLOCK_MARGIN_SECS;
/// Retain the released lock watermark for the documented 180s KV origin visibility
/// window plus `WHOLE_SECOND_CLOCK_MARGIN_SECS` (181s) so whole-second `unix_now()`
/// truncation never expires a watermark (including `erasure_fenced` or
/// `uncertain_inline_at`) before a full 180.0s of wall-clock time has elapsed.
const TRANSCODE_RELEASE_RECORD_TTL: Duration =
    Duration::from_secs(180 + WHOLE_SECOND_CLOCK_MARGIN_SECS);
/// Bounded attempts to take over a released/lapsed lock when an edge copy lags
/// behind KV origin.
const MAX_TRANSCODE_LOCK_ACQUIRE_ATTEMPTS: usize = 4;
/// Short bounded origin re-read delays when edge shows a live `blob:<hash>` that
/// has not yet materialized at KV origin (distinguishing write lag from erasure).
const BASE_ORIGIN_LAG_RETRY_DELAYS_MS: &[u64] = &[150, 350];

/// Minimum remaining KV origin request budget required before duplicate-upload
/// overlay synchronization may mutate `transcode:v1:<hash>`, leaving headroom for
/// base seeding, overlay CAS, and final base persistence within Fastly's 32-request limit.
const MIN_UPLOAD_SYNC_ORIGIN_BUDGET: usize = 8;

/// Key prefix for user blob lists
const LIST_PREFIX: &str = "list:";

/// Key for global statistics
const STATS_KEY: &str = "stats:global";

/// Key for recent uploads index
const RECENT_INDEX_KEY: &str = "index:recent";

/// Mutate one JSON KV value without overwriting a concurrent writer.
///
/// Existing values use their generation as a precondition. Missing values use
/// add-only insertion, so a concurrent creator also forces a fresh read.
pub(crate) fn update_json_conditionally<T, R, F>(
    key: &str,
    max_attempts: usize,
    operation: &str,
    mutate: F,
) -> Result<R>
where
    T: DeserializeOwned + Serialize,
    F: FnMut(Option<T>) -> std::result::Result<ConditionalJsonMutation<T, R>, String>,
{
    with_json_store_io(key, operation, JsonRead::EdgeFirst, None, None, |lookup, write, _| {
        update_json_conditionally_with_io(max_attempts, operation, mutate, lookup, write)
    })
}

/// Use the origin even when the mutation can finish without a write. An edge
/// miss would have no CAS conflict to force a fresh read in that case.
pub(crate) fn update_json_conditionally_from_origin<T, R, F>(
    key: &str,
    max_attempts: usize,
    operation: &str,
    mutate: F,
) -> Result<R>
where
    T: DeserializeOwned + Serialize,
    F: FnMut(Option<T>) -> std::result::Result<ConditionalJsonMutation<T, R>, String>,
{
    with_json_store_io(key, operation, JsonRead::Origin, None, None, |lookup, write, _| {
        update_json_conditionally_with_io(max_attempts, operation, mutate, lookup, write)
    })
}

#[derive(Clone, Copy)]
enum JsonRead {
    EdgeFirst,
    Origin,
    /// Prefer KV origin when configured, falling back to edge KV when KV origin is
    /// unconfigured (`Ok(None)`). Configured origin errors still propagate.
    OriginPreferred,
}

/// [`update_json_conditionally`] plus the bounded stale-generation fallback: one
/// unconditional write, only after retries are exhausted, every re-read returned the
/// rejected generation, and a fresh KV origin read still returns it.
///
/// TODO(#427): remove once the Fastly support case on generation-conditional write
/// failures for existing KV items (opened 2026-11-23) is resolved.
fn update_json_conditionally_with_stale_generation_fallback<T, R, F>(
    key: &str,
    max_attempts: usize,
    operation: &str,
    policy: StaleFallbackPolicy<'_>,
    mutate: F,
) -> Result<R>
where
    T: DeserializeOwned + Serialize,
    F: FnMut(Option<T>) -> std::result::Result<ConditionalJsonMutation<T, R>, String>,
{
    with_json_store_io(
        key,
        operation,
        JsonRead::EdgeFirst,
        None,
        Some(policy),
        |lookup, write, fallback| {
            update_json_conditionally_with_stale_fallback(
                max_attempts,
                operation,
                mutate,
                lookup,
                write,
                fallback,
            )
        },
    )
}

/// A write path allowed the stale-generation fallback, and the check that must
/// pass immediately before its unconditional overwrite. Receives the confirmed
/// KV origin body from the confirmation read so callers can verify the origin
/// read reflects prior committed state.
#[derive(Clone, Copy)]
struct StaleFallbackPolicy<'p> {
    /// Route name in the `kv_stale_generation_fallback.v1` record.
    route: &'static str,
    permits_overwrite: &'p dyn Fn(Option<&str>) -> bool,
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

pub(crate) fn is_uncertain_kv_write_error(error: &BlossomError) -> bool {
    matches!(
        error,
        BlossomError::MetadataError(message)
            if message.starts_with("Failed to store ")
                && !message.contains("TooManyRequests")
                && !message.contains("too many requests")
                && !message.contains("LIMITEXCEEDED")
    )
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct TranscodeLockRecord {
    version: u8,
    #[serde(default = "default_transcode_lock_state")]
    state: String,
    acquired_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    released_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_transcode_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    last_write_seq: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    overlay_migrated: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    uncertain_overlay_create: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_inline_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_inline_status: Option<crate::blossom::TranscodeStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_inline_attempt_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    uncertain_inline_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    abandoned_fallback_until: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    erasure_fenced: bool,
}

fn default_transcode_lock_state() -> String {
    "held".to_string()
}

fn parse_transcode_lock_record(body: &[u8]) -> Option<TranscodeLockRecord> {
    let record: TranscodeLockRecord = serde_json::from_slice(body).ok()?;
    if record.version != 1 || (record.state != "held" && record.state != "released") {
        return None;
    }
    Some(record)
}

fn transcode_lock_value(acquired_at: u64) -> String {
    serde_json::to_string(&TranscodeLockRecord {
        version: 1,
        state: "held".to_string(),
        acquired_at,
        released_at: None,
        last_transcode_generation: None,
        last_write_seq: 0,
        overlay_migrated: false,
        uncertain_overlay_create: false,
        last_inline_generation: None,
        last_inline_status: None,
        last_inline_attempt_count: None,
        uncertain_inline_at: None,
        abandoned_fallback_until: None,
        erasure_fenced: false,
    })
    .unwrap_or_else(|_| {
        serde_json::json!({"version": 1, "state": "held", "acquired_at": acquired_at}).to_string()
    })
}

#[allow(clippy::too_many_arguments)]
fn transcode_lock_held_value(
    acquired_at: u64,
    prev_released_at: Option<u64>,
    prev_last_transcode_generation: Option<u64>,
    prev_last_write_seq: u64,
    prev_overlay_migrated: bool,
    prev_uncertain_overlay_create: bool,
    prev_inline_generation: Option<u64>,
    prev_inline_status: Option<crate::blossom::TranscodeStatus>,
    prev_inline_attempt_count: Option<u32>,
    prev_uncertain_inline_at: Option<u64>,
    prev_abandoned_fallback_until: Option<u64>,
    prev_erasure_fenced: bool,
) -> String {
    serde_json::to_string(&TranscodeLockRecord {
        version: 1,
        state: "held".to_string(),
        acquired_at,
        released_at: prev_released_at,
        last_transcode_generation: prev_last_transcode_generation,
        last_write_seq: prev_last_write_seq,
        overlay_migrated: prev_overlay_migrated,
        uncertain_overlay_create: prev_uncertain_overlay_create,
        last_inline_generation: prev_inline_generation,
        last_inline_status: prev_inline_status,
        last_inline_attempt_count: prev_inline_attempt_count,
        uncertain_inline_at: prev_uncertain_inline_at,
        abandoned_fallback_until: prev_abandoned_fallback_until,
        erasure_fenced: prev_erasure_fenced,
    })
    .unwrap_or_else(|_| transcode_lock_value(acquired_at))
}

#[allow(clippy::too_many_arguments)]
fn transcode_lock_released_value(
    acquired_at: u64,
    released_at: Option<u64>,
    last_transcode_generation: Option<u64>,
    last_write_seq: u64,
    overlay_migrated: bool,
    uncertain_overlay_create: bool,
    last_inline_generation: Option<u64>,
    last_inline_status: Option<crate::blossom::TranscodeStatus>,
    last_inline_attempt_count: Option<u32>,
    uncertain_inline_at: Option<u64>,
    abandoned_fallback_until: Option<u64>,
    erasure_fenced: bool,
) -> String {
    serde_json::to_string(&TranscodeLockRecord {
        version: 1,
        state: "released".to_string(),
        acquired_at,
        released_at,
        last_transcode_generation,
        last_write_seq,
        overlay_migrated,
        uncertain_overlay_create,
        last_inline_generation,
        last_inline_status,
        last_inline_attempt_count,
        uncertain_inline_at,
        abandoned_fallback_until,
        erasure_fenced,
    })
    .unwrap_or_else(|_| {
        serde_json::json!({
            "version": 1,
            "state": "released",
            "acquired_at": acquired_at,
            "released_at": released_at,
            "last_transcode_generation": last_transcode_generation,
            "last_write_seq": last_write_seq,
            "overlay_migrated": overlay_migrated,
            "uncertain_overlay_create": uncertain_overlay_create,
            "last_inline_generation": last_inline_generation,
            "last_inline_status": last_inline_status,
            "last_inline_attempt_count": last_inline_attempt_count,
            "uncertain_inline_at": uncertain_inline_at,
            "abandoned_fallback_until": abandoned_fallback_until,
            "erasure_fenced": erasure_fenced,
        })
        .to_string()
    })
}

/// A transcode lock whose holder can no longer be running. Fastly may keep an expired
/// item for up to a day before deleting it, so the lease timestamp in the value — not
/// the item TTL — decides when an abandoned lock can be taken over.
fn transcode_lock_record_lapsed(record: &TranscodeLockRecord, now: u64) -> bool {
    record.state == "held"
        && now.saturating_sub(record.acquired_at)
            >= TRANSCODE_WRITE_LOCK_TTL.as_secs() + WHOLE_SECOND_CLOCK_MARGIN_SECS
}

#[cfg(test)]
fn transcode_lock_lapsed(body: &[u8], now: u64) -> bool {
    parse_transcode_lock_record(body).is_some_and(|lock| transcode_lock_record_lapsed(&lock, now))
}

fn transcode_lock_still_valid(acquired_at: u64, now: u64) -> bool {
    now.saturating_sub(acquired_at) < TRANSCODE_WRITE_LOCK_TTL.as_secs()
}

fn max_optional_generation(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

#[cfg(test)]
type TranscodeLockDropHook = Box<dyn FnOnce(&TranscodeWriteLock)>;

/// Short-lived per-hash lock serializing all transcode writers (inline and overlay
/// callbacks, stale-generation fallbacks, admission, upload sync, stuck-transcode
/// reset, and vanish fencing) so writers cannot race across `blob:<hash>` and
/// `transcode:v1:<hash>` during a flag flip or interleave with fallback/vanish.
///
/// On commit (or uncertain write attempt), releasing the lock writes a `"released"`
/// watermark carrying `released_at`, `last_transcode_generation`, `last_write_seq`,
/// and `overlay_migrated` (retried on Fastly's 1 write/s per-key throttle) so
/// subsequent writers observe migration immediately and cannot overwrite a recent
/// commit hidden by KV origin read-after-write lag.
struct TranscodeWriteLock {
    key: String,
    acquired_at: u64,
    prev_released_at: Option<u64>,
    prev_last_transcode_generation: Option<u64>,
    prev_last_write_seq: u64,
    prev_overlay_migrated: bool,
    prev_uncertain_overlay_create: bool,
    prev_inline_generation: Option<u64>,
    prev_inline_status: Option<crate::blossom::TranscodeStatus>,
    prev_inline_attempt_count: Option<u32>,
    prev_uncertain_inline_at: Option<u64>,
    prev_abandoned_fallback_until: Option<u64>,
    prev_erasure_fenced: bool,
    uncertain_write: bool,
    committed: bool,
    committed_transcode_generation: Option<u64>,
    committed_write_seq: u64,
    committed_overlay_migrated: bool,
    committed_uncertain_overlay_create: bool,
    committed_inline_generation: Option<u64>,
    committed_inline_status: Option<crate::blossom::TranscodeStatus>,
    committed_inline_attempt_count: Option<u32>,
    committed_uncertain_inline: bool,
    committed_erasure_fenced: bool,
    skip_drop_release: bool,
    #[cfg(test)]
    test_drop_release: Option<TranscodeLockDropHook>,
}

impl TranscodeWriteLock {
    fn acquire(store: &KVStore, hash: &str) -> Result<Option<Self>> {
        Self::acquire_with_origin_policy(store, hash, true)
    }

    /// Acquire the transcode write lock using edge KV only (zero KV origin HTTP
    /// requests). Used by multi-blob vanish waves so lock contention never consumes
    /// Fastly's 32-backend-request execution ceiling; unacquired hashes stay in
    /// `retry_hashes` for the next vanish poll.
    fn acquire_edge_only(store: &KVStore, hash: &str) -> Result<Option<Self>> {
        Self::acquire_with_origin_policy(store, hash, false)
    }

    fn acquire_with_origin_policy(
        store: &KVStore,
        hash: &str,
        allow_origin_reads: bool,
    ) -> Result<Option<Self>> {
        let key = transcode_write_lock_key(hash);
        let now = unix_now();
        Self::acquire_with_io(
            key.clone(),
            now,
            |value, ttl| {
                observe_kv(
                    KvOperation::InsertAdd,
                    retry_throttled_write(|| {
                        store
                            .build_insert()
                            .mode(InsertMode::Add)
                            .time_to_live(ttl)
                            .execute(&key, value.clone())
                    }),
                )
            },
            || match store.lookup(&key) {
                Ok(mut held) => {
                    let generation = held.current_generation();
                    Ok(Some((held.take_body().into_bytes(), generation)))
                }
                Err(KVStoreError::ItemNotFound) => Ok(None),
                Err(error) => Err(error),
            },
            || {
                if !allow_origin_reads || !crate::kv_origin::origin_readable() {
                    return Ok(None);
                }
                Ok(crate::kv_origin::lookup(&key)?
                    .map(|opt| opt.map(|entry| (entry.body, entry.generation))))
            },
            |generation, value, ttl| {
                observe_kv(
                    KvOperation::InsertCas,
                    retry_throttled_write(|| {
                        store
                            .build_insert()
                            .if_generation_match(generation)
                            .time_to_live(ttl)
                            .execute(&key, value.clone())
                    }),
                )
            },
        )
    }

    fn fresh(key: String, acquired_at: u64) -> Self {
        Self {
            key,
            acquired_at,
            prev_released_at: None,
            prev_last_transcode_generation: None,
            prev_last_write_seq: 0,
            prev_overlay_migrated: false,
            prev_uncertain_overlay_create: false,
            prev_inline_generation: None,
            prev_inline_status: None,
            prev_inline_attempt_count: None,
            prev_uncertain_inline_at: None,
            prev_abandoned_fallback_until: None,
            prev_erasure_fenced: false,
            uncertain_write: false,
            committed: false,
            committed_transcode_generation: None,
            committed_write_seq: 0,
            committed_overlay_migrated: false,
            committed_uncertain_overlay_create: false,
            committed_inline_generation: None,
            committed_inline_status: None,
            committed_inline_attempt_count: None,
            committed_uncertain_inline: false,
            committed_erasure_fenced: false,
            skip_drop_release: false,
            #[cfg(test)]
            test_drop_release: None,
        }
    }

    fn acquire_with_io(
        key: String,
        now: u64,
        mut add: impl FnMut(String, Duration) -> std::result::Result<(), KVStoreError>,
        mut lookup: impl FnMut() -> std::result::Result<Option<(Vec<u8>, u64)>, KVStoreError>,
        mut origin_lookup: impl FnMut() -> Result<Option<Option<(Vec<u8>, u64)>>>,
        mut cas: impl FnMut(u64, String, Duration) -> std::result::Result<(), KVStoreError>,
    ) -> Result<Option<Self>> {
        let failed = |error: KVStoreError| {
            BlossomError::MetadataError(format!("Failed to acquire transcode write lock: {error}"))
        };
        let fresh_value = transcode_lock_value(now);
        match add(fresh_value.clone(), TRANSCODE_LOCK_HELD_RECORD_TTL) {
            Ok(()) => return Ok(Some(Self::fresh(key, now))),
            Err(KVStoreError::ItemPreconditionFailed) => {}
            Err(error) => return Err(failed(error)),
        }

        let mut use_origin = false;
        for _ in 0..MAX_TRANSCODE_LOCK_ACQUIRE_ATTEMPTS {
            let current = if !use_origin {
                match lookup().map_err(failed)? {
                    Some(entry) => Some(entry),
                    None => {
                        // Edge missed the key even though Add hit a precondition failure:
                        // re-read from KV origin when available.
                        use_origin = true;
                        match origin_lookup() {
                            Ok(Some(origin_entry)) => origin_entry,
                            Ok(None) | Err(_) => return Ok(None),
                        }
                    }
                }
            } else {
                match origin_lookup() {
                    Ok(Some(origin_entry)) => origin_entry,
                    Ok(None) | Err(_) => return Ok(None),
                }
            };

            let Some((body, generation)) = current else {
                // Origin confirmed the lock was deleted or expired; retry Add.
                match add(fresh_value.clone(), TRANSCODE_LOCK_HELD_RECORD_TTL) {
                    Ok(()) => return Ok(Some(Self::fresh(key, now))),
                    Err(KVStoreError::ItemPreconditionFailed) => {
                        use_origin = true;
                        continue;
                    }
                    Err(error) => return Err(failed(error)),
                }
            };

            let Some(record) = parse_transcode_lock_record(&body) else {
                return Ok(None);
            };
            let lapsed_held = transcode_lock_record_lapsed(&record, now);
            let can_take = record.state == "released" || lapsed_held;
            if !can_take {
                if !use_origin {
                    // Edge still shows an active "held" lock; recheck KV origin so
                    // a release committed on another POP is visible immediately.
                    use_origin = true;
                    continue;
                }
                return Ok(None);
            }

            // Taking over a lapsed `"held"` lease suppresses the unconditional
            // stale-generation fallback until the holder's latest possible valid
            // commit (`acquired_at + 180s`) plus the 180s KV origin visibility
            // window (`acquired_at + 360s`) has elapsed.
            let prev_abandoned_fallback_until = max_optional_generation(
                record.abandoned_fallback_until,
                if lapsed_held {
                    Some(
                        record
                            .acquired_at
                            .saturating_add(TRANSCODE_LOCK_HELD_RECORD_TTL.as_secs()),
                    )
                } else {
                    None
                },
            )
            .filter(|&until| now < until);

            let raw_released_at = if record.state == "released" {
                record.released_at
            } else {
                Some(record.acquired_at)
            };
            // Expire watermark fields by in-value `released_at` age so no-op releases
            // (or Fastly retaining expired items before eviction) can never extend a
            // watermark past `TRANSCODE_RELEASE_RECORD_TTL`. A guard-only `"released"`
            // record (`released_at: None`) carries no commit watermark and must not
            // fabricate one from `acquired_at`.
            let watermark_expired = raw_released_at.is_none_or(|released_at| {
                now.saturating_sub(released_at) >= TRANSCODE_RELEASE_RECORD_TTL.as_secs()
            });
            let (
                prev_released_at,
                prev_last_transcode_generation,
                prev_last_write_seq,
                prev_overlay_migrated,
                prev_uncertain_overlay_create,
                prev_inline_generation,
                prev_inline_status,
                prev_inline_attempt_count,
                prev_uncertain_inline_at,
                prev_erasure_fenced,
            ) = if watermark_expired {
                (None, None, 0, false, false, None, None, None, None, false)
            } else {
                (
                    raw_released_at,
                    record.last_transcode_generation,
                    record.last_write_seq,
                    record.overlay_migrated,
                    record.uncertain_overlay_create,
                    record.last_inline_generation,
                    record.last_inline_status,
                    record.last_inline_attempt_count,
                    record.uncertain_inline_at,
                    record.erasure_fenced,
                )
            };
            let next_value = transcode_lock_held_value(
                now,
                prev_released_at,
                prev_last_transcode_generation,
                prev_last_write_seq,
                prev_overlay_migrated,
                prev_uncertain_overlay_create,
                prev_inline_generation,
                prev_inline_status,
                prev_inline_attempt_count,
                prev_uncertain_inline_at,
                prev_abandoned_fallback_until,
                prev_erasure_fenced,
            );
            match cas(generation, next_value, TRANSCODE_LOCK_HELD_RECORD_TTL) {
                Ok(()) => {
                    return Ok(Some(Self {
                        key,
                        acquired_at: now,
                        prev_released_at,
                        prev_last_transcode_generation,
                        prev_last_write_seq,
                        prev_overlay_migrated,
                        prev_uncertain_overlay_create,
                        prev_inline_generation,
                        prev_inline_status,
                        prev_inline_attempt_count,
                        prev_uncertain_inline_at,
                        prev_abandoned_fallback_until,
                        prev_erasure_fenced,
                        uncertain_write: false,
                        committed: false,
                        committed_transcode_generation: None,
                        committed_write_seq: prev_last_write_seq,
                        committed_overlay_migrated: prev_overlay_migrated,
                        committed_uncertain_overlay_create: prev_uncertain_overlay_create,
                        committed_inline_generation: prev_inline_generation,
                        committed_inline_status: prev_inline_status,
                        committed_inline_attempt_count: prev_inline_attempt_count,
                        committed_uncertain_inline: false,
                        committed_erasure_fenced: prev_erasure_fenced,
                        skip_drop_release: false,
                        #[cfg(test)]
                        test_drop_release: None,
                    }));
                }
                Err(KVStoreError::ItemPreconditionFailed) => {
                    // Edge copy of a released/lapsed lock was stale or another writer
                    // took it first; refresh from KV origin on the next pass.
                    use_origin = true;
                    continue;
                }
                Err(error) => return Err(failed(error)),
            }
        }
        Ok(None)
    }

    fn is_valid_now(&self) -> bool {
        transcode_lock_still_valid(self.acquired_at, unix_now())
    }

    fn overlay_migrated(&self) -> bool {
        self.prev_overlay_migrated || self.committed_overlay_migrated
    }

    fn uncertain_overlay_create(&self) -> bool {
        !self.overlay_migrated()
            && (self.prev_uncertain_overlay_create || self.committed_uncertain_overlay_create)
    }

    fn next_write_seq(&self) -> u64 {
        self.prev_last_write_seq
            .max(self.committed_write_seq)
            .saturating_add(1)
    }

    /// Record an ambiguous inline storage write error: prevents cross-key migration
    /// to a new overlay for the full `TRANSCODE_RELEASE_RECORD_TTL` (180s) origin
    /// visibility window measured from release (strictly after the failed write),
    /// without blocking atomic inline CAS writes on `blob:<hash>`.
    fn mark_uncertain_inline_write(&mut self) {
        self.uncertain_write = true;
        self.committed_uncertain_inline = true;
    }

    /// Record an ambiguous first overlay `InsertMode::Add` error: keeps subsequent
    /// writers off inline `blob:<hash>` while preserving the attempted `(generation,
    /// write_seq)` and allowing atomic `InsertMode::Add` self-healing if the first
    /// Add never landed (if it did land, Fastly KV rejects the second Add with
    /// `ItemPreconditionFailed` and retries on the committed overlay).
    fn mark_uncertain_overlay_create(
        &mut self,
        attempted_generation: Option<u64>,
        attempted_write_seq: u64,
    ) {
        self.uncertain_write = true;
        self.committed_uncertain_overlay_create = true;
        self.committed_transcode_generation = max_optional_generation(
            self.committed_transcode_generation
                .or(self.prev_last_transcode_generation),
            attempted_generation,
        );
        self.committed_write_seq = self
            .committed_write_seq
            .max(self.prev_last_write_seq)
            .max(attempted_write_seq)
            .max(self.next_write_seq());
    }

    /// Record an ambiguous storage write error on an already-migrated overlay key,
    /// preserving the actual attempted `(generation, write_seq)` so a delayed older
    /// callback cannot pass the stale-generation fallback guard if the write landed
    /// remotely after the previous lock watermark expired.
    fn mark_uncertain_overlay_update(
        &mut self,
        attempted_generation: Option<u64>,
        attempted_write_seq: u64,
    ) {
        self.uncertain_write = true;
        self.committed_overlay_migrated = true;
        self.committed_transcode_generation = max_optional_generation(
            self.committed_transcode_generation
                .or(self.prev_last_transcode_generation),
            attempted_generation,
        );
        self.committed_write_seq = self
            .committed_write_seq
            .max(self.prev_last_write_seq)
            .max(attempted_write_seq)
            .max(self.next_write_seq());
    }

    #[cfg(test)]
    fn disarm_drop(&mut self) {
        self.skip_drop_release = true;
    }

    #[cfg(test)]
    fn set_test_drop_release(&mut self, hook: impl FnOnce(&TranscodeWriteLock) + 'static) {
        self.test_drop_release = Some(Box::new(hook));
    }

    fn mark_inline_committed(
        &mut self,
        committed_generation: Option<u64>,
        inline_status: Option<crate::blossom::TranscodeStatus>,
        inline_attempt_count: Option<u32>,
    ) {
        self.committed = true;
        self.committed_transcode_generation = max_optional_generation(
            self.committed_transcode_generation
                .or(self.prev_last_transcode_generation),
            committed_generation,
        );
        self.committed_inline_generation = max_optional_generation(
            self.committed_inline_generation
                .or(self.prev_inline_generation),
            committed_generation,
        );
        self.committed_inline_status = inline_status;
        self.committed_inline_attempt_count = inline_attempt_count;
        self.committed_uncertain_inline = false;
    }

    fn mark_overlay_committed(
        &mut self,
        committed_generation: Option<u64>,
        committed_write_seq: u64,
    ) {
        self.committed = true;
        self.committed_transcode_generation = max_optional_generation(
            self.committed_transcode_generation
                .or(self.prev_last_transcode_generation),
            committed_generation,
        );
        self.committed_write_seq = self
            .committed_write_seq
            .max(self.prev_last_write_seq)
            .max(committed_write_seq);
        self.committed_overlay_migrated = true;
        self.committed_uncertain_overlay_create = false;
        self.committed_uncertain_inline = false;
    }

    /// Record a committed or ambiguous `"null"` overlay erasure fence so
    /// unconditional stale-generation fallback is prohibited for the full 180s
    /// KV origin visibility window even when the previous lock watermark expired
    /// and a pre-erasure overlay had a higher `write_seq`.
    fn mark_erasure_fenced(&mut self, committed: bool) {
        if committed {
            self.committed = true;
        } else {
            self.uncertain_write = true;
        }
        self.committed_erasure_fenced = true;
        self.committed_overlay_migrated = true;
        self.committed_uncertain_overlay_create = false;
        self.committed_uncertain_inline = false;
        self.committed_write_seq = self
            .committed_write_seq
            .max(self.prev_last_write_seq)
            .max(self.next_write_seq());
    }

    /// Returns true while a lapsed `"held"` lock's post-commit KV origin visibility
    /// window (`acquired_at + 360s`) is still live.
    fn abandoned_guard_active(&self, now: u64) -> bool {
        self.prev_abandoned_fallback_until
            .is_some_and(|until| now < until)
    }

    /// Returns true when a recent ambiguous inline write or abandoned lock holder has
    /// not yet cleared the full documented 180s KV origin visibility window, so a
    /// flag-on writer must defer creating a brand-new overlay from a potentially
    /// lagging `blob:<hash>` origin read.
    fn blocks_new_overlay_migration(&self, now: u64) -> bool {
        self.abandoned_guard_active(now)
            || self.prev_uncertain_inline_at.is_some_and(|at| {
                now.saturating_sub(at) < TRANSCODE_RELEASE_RECORD_TTL.as_secs()
            })
    }

    /// Returns true if a base `blob:<hash>` read appears to lag behind the previous
    /// lock holder's **inline** commit (either lower `transcode_generation`, or the
    /// same generation with an older `(status, attempt_count)` such as a clean-reupload
    /// reset). Compares only against confirmed inline watermarks so attempted overlay
    /// generations never block subsequent Add recovery against an unchanged inline base.
    fn base_lags_recent_inline_commit(&self, base: &BlobMetadata) -> bool {
        match self.prev_inline_generation {
            None => {
                base.transcode_generation.is_none()
                    && (self
                        .prev_inline_status
                        .is_some_and(|prev_status| base.transcode_status != Some(prev_status))
                        || self.prev_inline_attempt_count.is_some_and(|prev_attempts| {
                            base.transcode_attempt_count != prev_attempts
                        }))
            }
            Some(prev_gen) => match base.transcode_generation {
                None => true,
                Some(seen) if seen < prev_gen => true,
                Some(seen) if seen == prev_gen => {
                    self.prev_inline_status
                        .is_some_and(|prev_status| base.transcode_status != Some(prev_status))
                        || self.prev_inline_attempt_count.is_some_and(|prev_attempts| {
                            base.transcode_attempt_count != prev_attempts
                        })
                }
                Some(_) => false,
            },
        }
    }

    /// Permits the unconditional stale-generation overwrite only when:
    /// 1. This request still holds a non-lapsed lock lease,
    /// 2. At least `TRANSCODE_FALLBACK_MIN_QUIET_SECS` have elapsed since any
    ///    previous committed or uncertain lock release (so KV origin lag has settled),
    /// 3. The confirmed KV origin read observes at least the previous lock holder's
    ///    committed `transcode_generation`, and
    /// 4. The confirmed KV origin read observes at least the previous lock holder's
    ///    monotonic `write_seq` (catching same-generation updates such as clean reuploads).
    fn permits_stale_fallback(
        &self,
        now: u64,
        confirmed_transcode_generation: Option<u64>,
        confirmed_write_seq: u64,
    ) -> bool {
        if !transcode_lock_still_valid(self.acquired_at, now) {
            return false;
        }
        if self.prev_erasure_fenced {
            return false;
        }
        if self.prev_abandoned_fallback_until.is_some_and(|until| now < until) {
            return false;
        }
        if self.prev_released_at.is_some_and(|released_at| {
            now.saturating_sub(released_at) < TRANSCODE_FALLBACK_MIN_QUIET_SECS
        }) {
            return false;
        }
        if self.prev_last_transcode_generation.is_some_and(|prev_gen| {
            confirmed_transcode_generation.is_none_or(|seen| seen < prev_gen)
        }) {
            return false;
        }
        if self.prev_last_write_seq > 0 && confirmed_write_seq < self.prev_last_write_seq {
            return false;
        }
        true
    }

    fn release_with_io(
        &self,
        mut now_fn: impl FnMut() -> u64,
        mut write_released: impl FnMut(String, Duration) -> std::result::Result<(), KVStoreError>,
        mut delete: impl FnMut() -> std::result::Result<(), KVStoreError>,
    ) -> std::result::Result<(), KVStoreError> {
        let now = now_fn();
        if !transcode_lock_still_valid(self.acquired_at, now) {
            return Ok(());
        }
        let live_abandoned_until = self.prev_abandoned_fallback_until.filter(|&until| now < until);
        let remaining_abandoned_ttl = live_abandoned_until.map(|until| {
            Duration::from_secs(until.saturating_sub(now)).max(Duration::from_secs(1))
        });
        let released_watermark_live = (self.prev_released_at.is_some()
            || self.prev_last_transcode_generation.is_some()
            || self.prev_last_write_seq > 0
            || self.prev_overlay_migrated
            || self.prev_uncertain_overlay_create
            || self.prev_inline_generation.is_some()
            || self.prev_inline_status.is_some()
            || self.prev_inline_attempt_count.is_some()
            || self.prev_uncertain_inline_at.is_some()
            || self.prev_erasure_fenced)
            && self.prev_released_at.is_none_or(|released_at| {
                now.saturating_sub(released_at) < TRANSCODE_RELEASE_RECORD_TTL.as_secs()
            });
        let preserve_watermark = self.committed
            || self.uncertain_write
            || released_watermark_live
            || live_abandoned_until.is_some();
        if preserve_watermark {
            let (
                released_at,
                last_gen,
                last_seq,
                overlay_migrated,
                uncertain_overlay_create,
                inline_gen,
                inline_status,
                inline_attempts,
                uncertain_inline_at,
                erasure_fenced,
                ttl,
            ) = if self.committed || self.uncertain_write {
                let ttl = remaining_abandoned_ttl.map_or(TRANSCODE_RELEASE_RECORD_TTL, |rem| {
                    TRANSCODE_RELEASE_RECORD_TTL.max(rem)
                });
                (
                    Some(now),
                    self.committed_transcode_generation
                        .or(self.prev_last_transcode_generation),
                    self.committed_write_seq.max(self.prev_last_write_seq),
                    self.committed_overlay_migrated || self.prev_overlay_migrated,
                    self.committed_uncertain_overlay_create
                        && !(self.committed_overlay_migrated || self.prev_overlay_migrated),
                    self.committed_inline_generation
                        .or(self.prev_inline_generation),
                    if self.committed {
                        self.committed_inline_status
                    } else {
                        self.prev_inline_status
                    },
                    if self.committed {
                        self.committed_inline_attempt_count
                    } else {
                        self.prev_inline_attempt_count
                    },
                    if self.committed_uncertain_inline {
                        // Timestamp strictly at release (after the failed inline write)
                        // so the 180s origin-visibility window never starts early.
                        Some(now)
                    } else {
                        None
                    },
                    self.committed_erasure_fenced || self.prev_erasure_fenced,
                    ttl,
                )
            } else if released_watermark_live {
                // Known no-op exit: preserve the existing watermark with only its
                // remaining TTL so repeated no-op retries can never extend its lifetime.
                let remaining_released_ttl = self.prev_released_at.map_or(
                    TRANSCODE_RELEASE_RECORD_TTL,
                    |t| {
                        TRANSCODE_RELEASE_RECORD_TTL
                            .saturating_sub(Duration::from_secs(now.saturating_sub(t)))
                            .max(Duration::from_secs(1))
                    },
                );
                let ttl = remaining_abandoned_ttl.map_or(remaining_released_ttl, |rem| {
                    remaining_released_ttl.max(rem)
                });
                (
                    self.prev_released_at,
                    self.prev_last_transcode_generation,
                    self.prev_last_write_seq,
                    self.prev_overlay_migrated,
                    self.prev_uncertain_overlay_create,
                    self.prev_inline_generation,
                    self.prev_inline_status,
                    self.prev_inline_attempt_count,
                    self.prev_uncertain_inline_at,
                    self.prev_erasure_fenced,
                    ttl,
                )
            } else {
                // Prior released watermark expired, but an abandoned-lease fallback
                // guard is still live: preserve only the remaining guard window.
                (
                    None,
                    None,
                    0,
                    false,
                    false,
                    None,
                    None,
                    None,
                    None,
                    false,
                    remaining_abandoned_ttl.unwrap_or(Duration::from_secs(1)),
                )
            };
            let released_value = transcode_lock_released_value(
                self.acquired_at,
                released_at,
                last_gen,
                last_seq,
                overlay_migrated,
                uncertain_overlay_create,
                inline_gen,
                inline_status,
                inline_attempts,
                uncertain_inline_at,
                live_abandoned_until,
                erasure_fenced,
            );
            retry_throttled_write(|| {
                if !transcode_lock_still_valid(self.acquired_at, now_fn()) {
                    return Ok(());
                }
                write_released(released_value.clone(), ttl)
            })
        } else {
            retry_throttled_write(|| {
                if !transcode_lock_still_valid(self.acquired_at, now_fn()) {
                    return Ok(());
                }
                match delete() {
                    Ok(()) | Err(KVStoreError::ItemNotFound) => Ok(()),
                    Err(error) => Err(error),
                }
            })
        }
    }
}

impl Drop for TranscodeWriteLock {
    fn drop(&mut self) {
        if self.skip_drop_release {
            return;
        }
        #[cfg(test)]
        if let Some(hook) = self.test_drop_release.take() {
            hook(self);
            return;
        }
        if !self.is_valid_now() {
            return;
        }
        match open_store() {
            Ok(store) => {
                let key = &self.key;
                if let Err(error) = self.release_with_io(
                    unix_now,
                    |value, ttl| {
                        observe_kv(
                            KvOperation::InsertOverwrite,
                            store
                                .build_insert()
                                .time_to_live(ttl)
                                .execute(key, value),
                        )
                    },
                    || store.delete(key),
                ) {
                    eprintln!("[TRANSCODE_LOCK] failed to release {key}: {error}");
                }
            }
            Err(error) => {
                eprintln!(
                    "[TRANSCODE_LOCK] failed to open KV store to release {}: {error}",
                    self.key
                );
            }
        }
    }
}

type JsonLookup<'a> = dyn FnMut() -> std::result::Result<Option<(String, u64)>, String> + 'a;
type JsonWrite<'a> =
    dyn FnMut(String, Option<u64>, Option<Duration>) -> std::result::Result<bool, String> + 'a;
type JsonConfirm<'a> = dyn FnMut() -> Option<Option<(String, u64)>> + 'a;
type JsonOverwrite<'a> =
    dyn FnMut(String, Option<Duration>) -> std::result::Result<bool, String> + 'a;
type JsonFallback<'a, 'b> =
    StaleGenerationFallback<&'b mut JsonConfirm<'a>, &'b mut JsonOverwrite<'a>>;

/// Resolve a `JsonRead::OriginPreferred` lookup: use the KV origin entry when
/// present (including explicit `"null"` fences), propagate origin errors, and fall
/// through to edge KV when origin is unconfigured or returns HTTP 404 (so an
/// established edge-visible overlay carrying its real KV generation can still be
/// updated via generation-conditional CAS while origin read-after-write lags).
fn resolve_origin_preferred_lookup(
    operation: &str,
    origin_lookup: impl FnOnce() -> Result<Option<Option<blossom_core::kv_origin::OriginEntry>>>,
    edge_lookup: impl FnOnce() -> std::result::Result<Option<(String, u64)>, String>,
    origin_reads: &std::cell::Cell<u32>,
    origin_unconfigured: &std::cell::Cell<u32>,
    origin_errors: &std::cell::Cell<u32>,
) -> std::result::Result<Option<(String, u64)>, String> {
    match origin_lookup() {
        Ok(Some(Some(entry))) => {
            origin_reads.set(origin_reads.get() + 1);
            let body = String::from_utf8(entry.body)
                .map_err(|_| format!("Invalid UTF-8 for {operation}"))?;
            Ok(Some((body, entry.generation)))
        }
        Ok(Some(None)) => {
            origin_reads.set(origin_reads.get() + 1);
            edge_lookup()
        }
        Ok(None) => {
            origin_unconfigured.set(origin_unconfigured.get() + 1);
            edge_lookup()
        }
        Err(error) => {
            origin_errors.set(origin_errors.get() + 1);
            Err(format!("Failed to load {operation}: {error}"))
        }
    }
}

/// Keep provider I/O separate from the read-modify-write transaction so tests can
/// deterministically interleave a concurrent writer at the storage boundary.
fn with_json_store_io<R>(
    key: &str,
    operation: &str,
    read: JsonRead,
    diagnostic_route: Option<&str>,
    fallback_policy: Option<StaleFallbackPolicy<'_>>,
    run: impl FnOnce(
        &mut JsonLookup<'_>,
        &mut JsonWrite<'_>,
        &mut JsonFallback<'_, '_>,
    ) -> std::result::Result<R, String>,
) -> Result<R> {
    let store = open_store()?;
    let tracker = std::cell::RefCell::new(CasConflictTracker::default());
    let conflicted = std::cell::Cell::new(false);
    let origin_reads = std::cell::Cell::new(0u32);
    let origin_errors = std::cell::Cell::new(0u32);
    let origin_unconfigured = std::cell::Cell::new(0u32);
    let conflicts = std::cell::Cell::new(0u32);
    let budget_exhausted = std::cell::Cell::new(false);
    let budget_exhaustions_before = crate::kv_origin::budget_exhaustion_count();
    let confirmed_body = std::cell::RefCell::new(None::<String>);
    // Only an origin read can confirm the generation: the edge copy is what may be stale.
    // Paths that did not opt in never confirm, so they can never overwrite.
    let mut confirm = || match fallback_policy.map(|_| crate::kv_origin::lookup(key)) {
        Some(Ok(Some(origin))) => {
            let mapped = origin.map(|entry| {
                (
                    String::from_utf8_lossy(&entry.body).into_owned(),
                    entry.generation,
                )
            });
            *confirmed_body.borrow_mut() = mapped.as_ref().map(|(body, _)| body.clone());
            Some(mapped)
        }
        _ => {
            *confirmed_body.borrow_mut() = None;
            None
        }
    };
    let mut overwrite = |value: String, time_to_live: Option<Duration>| {
        if !fallback_policy
            .is_some_and(|policy| (policy.permits_overwrite)(confirmed_body.borrow().as_deref()))
        {
            return Ok(false);
        }
        let insert = store.build_insert();
        let insert = match time_to_live {
            Some(ttl) => insert.time_to_live(ttl),
            None => insert,
        };
        observe_kv(KvOperation::InsertOverwrite, insert.execute(key, value))
            .map(|()| true)
            .map_err(|error| match error {
                KVStoreError::TooManyRequests => {
                    format!("Rate limited storing {operation}: {error}")
                }
                other => format!("Failed to store {operation}: {other}"),
            })
    };
    let mut fallback: JsonFallback<'_, '_> = StaleGenerationFallback {
        confirm: &mut confirm,
        overwrite: &mut overwrite,
        outcome: None,
    };
    let result = run(
        &mut || {
            if matches!(read, JsonRead::Origin) {
                let read = crate::kv_origin::required_lookup(key)
                    .map_err(|error| format!("Failed to load {operation}: {error}"))?
                    .map(|entry| {
                        String::from_utf8(entry.body)
                            .map(|body| (body, entry.generation))
                            .map_err(|_| format!("Invalid UTF-8 for {operation}"))
                    })
                    .transpose()?;
                tracker
                    .borrow_mut()
                    .read(read.as_ref().map(|(_, generation)| *generation));
                return Ok(read);
            }
            if matches!(read, JsonRead::OriginPreferred) {
                let read = resolve_origin_preferred_lookup(
                    operation,
                    || crate::kv_origin::lookup(key),
                    || match observe_kv(KvOperation::Lookup, store.lookup(key)) {
                        Ok(mut lookup) => {
                            let generation = lookup.current_generation();
                            Ok(Some((lookup.take_body().into_string(), generation)))
                        }
                        Err(KVStoreError::ItemNotFound) => Ok(None),
                        Err(error) => Err(format!("Failed to load {operation}: {error}")),
                    },
                    &origin_reads,
                    &origin_unconfigured,
                    &origin_errors,
                )?;
                tracker
                    .borrow_mut()
                    .read(read.as_ref().map(|(_, generation)| *generation));
                return Ok(read);
            }
            // After a lost write the edge copy may be stale, so re-read from the origin when it is
            // configured and reachable; otherwise keep reading the edge as before.
            if conflicted.get() {
                match crate::kv_origin::lookup(key) {
                    Ok(Some(origin)) => {
                        origin_reads.set(origin_reads.get() + 1);
                        let read = origin.map(|entry| {
                            (
                                String::from_utf8_lossy(&entry.body).into_owned(),
                                entry.generation,
                            )
                        });
                        tracker
                            .borrow_mut()
                            .read(read.as_ref().map(|(_, generation)| *generation));
                        return Ok(read);
                    }
                    Ok(None) => origin_unconfigured.set(origin_unconfigured.get() + 1),
                    Err(error) => {
                        origin_errors.set(origin_errors.get() + 1);
                        // Stop retrying against a known-stale edge once this invocation's
                        // scoped origin budget is spent; falling through to edge would burn
                        // doomed writes and misclassify exhaustion as `cas_stale_read`.
                        if crate::kv_origin::is_budget_exhausted_error(&error) {
                            budget_exhausted.set(true);
                            return Err(format!("Failed to load {operation}: {error}"));
                        }
                    }
                }
            }
            match observe_kv(KvOperation::Lookup, store.lookup(key)) {
                Ok(mut lookup) => {
                    let generation = lookup.current_generation();
                    tracker.borrow_mut().read(Some(generation));
                    Ok(Some((lookup.take_body().into_string(), generation)))
                }
                Err(KVStoreError::ItemNotFound) => {
                    tracker.borrow_mut().read(None);
                    Ok(None)
                }
                Err(error) => Err(format!("Failed to load {operation}: {error}")),
            }
        },
        &mut |value, generation, time_to_live| {
            let insert = || {
                let builder = match generation {
                    Some(generation) => store.build_insert().if_generation_match(generation),
                    None => store.build_insert().mode(InsertMode::Add),
                };
                match time_to_live {
                    Some(ttl) => builder.time_to_live(ttl),
                    None => builder,
                }
            };
            // A fast erasure pass advances the fence and prunes the same
            // list within one rate window, and transcript/subtitle-job status
            // admission or immediate dispatch-failure compensation can follow
            // an upload or claim write within Fastly KV's 1-write/sec per-item
            // window. Keep the exact generation precondition on retry.
            let written = if should_retry_throttled_json_write(
                diagnostic_route,
                fallback_policy.map(|p| p.route),
            ) {
                retry_throttled_write(|| insert().execute(key, value.as_str()))
            } else {
                insert().execute(key, value)
            };
            match observe_kv(
                if generation.is_some() {
                    KvOperation::InsertCas
                } else {
                    KvOperation::InsertAdd
                },
                written,
            ) {
                Ok(()) => Ok(true),
                Err(KVStoreError::ItemPreconditionFailed) => {
                    conflicts.set(conflicts.get() + 1);
                    tracker.borrow_mut().conflict(generation);
                    conflicted.set(true);
                    Ok(false)
                }
                Err(KVStoreError::TooManyRequests) => {
                    Err(format!("Rate limited storing {operation}: TooManyRequests"))
                }
                Err(error) => Err(format!("Failed to store {operation}: {error}")),
            }
        },
        &mut fallback,
    );
    if let (Some(policy), Some(outcome)) = (fallback_policy, fallback.outcome) {
        crate::request_log::emit_kv_stale_generation_fallback(
            policy.route,
            outcome,
            conflicts.get(),
        );
    }
    if result.is_err() {
        let hit_budget_exhaustion = budget_exhausted.get()
            || crate::kv_origin::budget_exhaustion_count() > budget_exhaustions_before;
        if let Some(route) = diagnostic_route {
            if route.starts_with("archive_") {
                crate::request_log::emit_archive_cas_failure(
                    route,
                    tracker.borrow().pattern(),
                    conflicts.get(),
                    origin_reads.get(),
                    origin_errors.get(),
                    origin_unconfigured.get(),
                    hit_budget_exhaustion,
                );
            } else {
                crate::request_log::emit_transcode_cas_failure(
                    route,
                    tracker.borrow().pattern(),
                    conflicts.get(),
                    origin_reads.get(),
                    origin_errors.get(),
                    origin_unconfigured.get(),
                );
            }
        }
        if !hit_budget_exhaustion {
            match tracker.borrow().pattern() {
                Some(CasRetryPattern::StaleRead) => note(Reason::CasStaleRead),
                Some(CasRetryPattern::Contended) => note(Reason::CasContended),
                None => {}
            }
        }
    }
    result.map_err(BlossomError::MetadataError)
}

/// Key for user index (list of all uploaders)
const USER_INDEX_KEY: &str = "index:users";

/// Key prefix for auth event provenance
const AUTH_PREFIX: &str = "auth:";

/// Key prefix for tombstones (legally removed content)
const TOMBSTONE_PREFIX: &str = "tombstone:";

/// Key prefix for non-identifying account-erasure evidence.
const ERASURE_PREFIX: &str = "erasure:v1:";

const ERASURE_DOMAIN: &str = "divine-blossom-erasure-v1:";

/// Key prefix for account-linked vanish audit retry state.
const VANISH_AUDIT_PREFIX: &str = "vanish_audit:v1:";
const VANISH_AUDIT_STATE_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const VANISH_AUDIT_COMPLETED_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Key prefix for durable account-erasure in-progress state.
const VANISH_IN_PROGRESS_PREFIX: &str = "vanish_in_progress:v1:";

/// How long uploads admitted before an account's vanish marker may still finish (issue
/// #427). New uploads refuse once the marker exists; completions refuse once it is this
/// old, whatever lifetime the upload service gives its resumable sessions.
pub(crate) const VANISH_UPLOAD_DRAIN: Duration = Duration::from_secs(24 * 60 * 60);

/// How long the marker must have existed before the vanish list update may use the
/// stale-generation fallback: the upload drain plus an hour for a completion admitted at
/// its end to write the list. After this the vanish is the only writer to the list, so
/// its overwrite cannot drop a concurrent upload.
const VANISH_FALLBACK_MIN_MARKER_AGE: Duration = Duration::from_secs(25 * 60 * 60);

/// Key prefix for blob references (all uploaders of same content)
const REFS_PREFIX: &str = "refs:";

/// Key prefix for subtitle jobs
const SUBTITLE_JOB_PREFIX: &str = "subtitle_job:";

/// Key prefix for hash -> subtitle job id mapping
const SUBTITLE_HASH_PREFIX: &str = "subtitle_hash:";

/// Key prefix for audio mapping (source video -> derived audio)
const AUDIO_MAP_PREFIX: &str = "audio_map:";

/// Key prefix for reverse audio refs (derived audio -> source video hashes)
const AUDIO_REFS_PREFIX: &str = "audio_refs:";

/// Open the metadata KV store
pub(crate) fn open_store() -> Result<KVStore> {
    observe_kv(KvOperation::Open, KVStore::open(KV_STORE_NAME))
        .map_err(|e| BlossomError::MetadataError(format!("Failed to open KV store: {}", e)))?
        .ok_or_else(|| BlossomError::MetadataError("KV store not found".into()))
}

/// Get blob metadata by hash (with POP-local Simple Cache)
pub fn get_blob_metadata(hash: &str) -> Result<Option<BlobMetadata>> {
    let hash_lower = hash.to_lowercase();
    let cache_key = format!("meta:{}", hash_lower);

    // Try Simple Cache first
    if let Ok(Some(body)) = simple_cache::get(cache_key.clone()) {
        let json = body.into_string();
        if json == "null" {
            invalidate_metadata_cache(&hash_lower);
        }
        if let Ok(metadata) = serde_json::from_str::<BlobMetadata>(&json) {
            return overlay_quarantine_holds(&hash_lower, Some(metadata));
        }
        // Cache had invalid data — fall through to KV
    }

    // Cache miss: fetch from KV store
    let result = get_blob_metadata_uncached(&hash_lower)?;

    // Cache the result (including None → "null" to avoid repeated KV misses)
    let json = match &result {
        Some(m) => serde_json::to_string(m).unwrap_or_default(),
        None => "null".to_string(),
    };
    if result.is_some() && !json.is_empty() {
        let _ = simple_cache::get_or_set(cache_key.clone(), json, METADATA_CACHE_TTL);
    }

    Ok(result)
}

fn parse_blob_metadata_lookup(
    lookup: std::result::Result<LookupResponse, KVStoreError>,
) -> Result<Option<BlobMetadata>> {
    match observe_kv(KvOperation::Lookup, lookup) {
        Ok(mut lookup_result) => {
            let body = lookup_result.take_body().into_string();
            // JSON null retains a generation fence after erasure without identity data.
            let metadata: Option<BlobMetadata> = serde_json::from_str(&body).map_err(|e| {
                BlossomError::MetadataError(format!("Failed to parse metadata: {}", e))
            })?;
            Ok(metadata)
        }
        Err(KVStoreError::ItemNotFound) => Ok(None),
        Err(e) => Err(BlossomError::MetadataError(format!(
            "Failed to lookup metadata: {}",
            e
        ))),
    }
}

fn parse_blob_refs_lookup(
    lookup: std::result::Result<LookupResponse, KVStoreError>,
) -> Result<Vec<String>> {
    match lookup {
        Ok(mut lookup_result) => {
            let body = lookup_result.take_body().into_string();
            let refs: Vec<String> = serde_json::from_str(&body)
                .map_err(|e| BlossomError::MetadataError(format!("Failed to parse refs: {}", e)))?;
            Ok(refs)
        }
        Err(KVStoreError::ItemNotFound) => Ok(Vec::new()),
        Err(e) => Err(BlossomError::MetadataError(format!(
            "Failed to lookup refs: {}",
            e
        ))),
    }
}

/// Transcode lifecycle fields stored on their own KV key (`transcode:v1:<hash>`)
/// so transcode status updates do not contend with or share generation-conditional
/// failures with `blob:<hash>` (issue #427).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct TranscodeState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transcode_status: Option<crate::blossom::TranscodeStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transcode_error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transcode_error_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transcode_last_attempt_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transcode_retry_after: Option<u64>,
    #[serde(default)]
    transcode_attempt_count: u32,
    #[serde(default)]
    transcode_terminal: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transcode_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dim: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    write_seq: u64,
}

impl TranscodeState {
    fn from_blob(metadata: &BlobMetadata) -> Self {
        Self {
            transcode_status: metadata.transcode_status,
            transcode_error_code: metadata.transcode_error_code.clone(),
            transcode_error_message: metadata.transcode_error_message.clone(),
            transcode_last_attempt_at: metadata.transcode_last_attempt_at.clone(),
            transcode_retry_after: metadata.transcode_retry_after,
            transcode_attempt_count: metadata.transcode_attempt_count,
            transcode_terminal: metadata.transcode_terminal,
            transcode_generation: metadata.transcode_generation,
            size: None,
            dim: None,
            write_seq: 0,
        }
    }

    fn from_blob_with_media(metadata: &BlobMetadata) -> Self {
        let mut state = Self::from_blob(metadata);
        state.size = (metadata.size > 0).then_some(metadata.size);
        state.dim = metadata.dim.clone();
        state
    }

    fn apply_to(&self, metadata: &mut BlobMetadata) {
        // During a rolling deploy an older POP may still write a newer versioned
        // callback to `blob:<hash>`; keep whichever generation is newer.
        if metadata.transcode_generation > self.transcode_generation {
            return;
        }
        metadata.transcode_status = self.transcode_status;
        metadata.transcode_error_code = self.transcode_error_code.clone();
        metadata.transcode_error_message = self.transcode_error_message.clone();
        metadata.transcode_last_attempt_at = self.transcode_last_attempt_at.clone();
        metadata.transcode_retry_after = self.transcode_retry_after;
        metadata.transcode_attempt_count = self.transcode_attempt_count;
        metadata.transcode_terminal = self.transcode_terminal;
        metadata.transcode_generation = self.transcode_generation;
        if let Some(size) = self.size {
            metadata.size = size;
        }
        if let Some(dim) = &self.dim {
            metadata.dim = Some(dim.clone());
        }
    }
}

fn transcode_status_key(hash: &str) -> String {
    format!("{}{}", TRANSCODE_STATUS_PREFIX, hash.to_lowercase())
}

fn transcode_write_lock_key(hash: &str) -> String {
    format!("{}{}", TRANSCODE_WRITE_LOCK_PREFIX, hash.to_lowercase())
}

pub(crate) fn get_base_blob_metadata_uncached(hash: &str) -> Result<Option<BlobMetadata>> {
    let store = open_store()?;
    let key = format!("{}{}", BLOB_PREFIX, hash.to_lowercase());
    parse_blob_metadata_lookup(store.lookup(&key))
}

/// Read `blob:<hash>` from the KV origin when configured so seeding a new
/// `transcode:v1:<hash>` overlay never inherits a stale POP-local retry count
/// or status. Falls back to the edge lookup only when origin reads are
/// unconfigured; an origin read error propagates rather than using stale data.
///
/// When KV origin returns 404 (as opposed to an explicit `"null"` erasure fence)
/// while edge KV already shows a live `blob:<hash>`, retries origin boundedly
/// and returns a retryable `MetadataError` instead of `Ok(None)` so transient
/// origin read-after-write lag never turns a terminal callback into HTTP 202.
fn get_base_blob_metadata_origin_preferred(hash: &str) -> Result<Option<BlobMetadata>> {
    let key = format!("{}{}", BLOB_PREFIX, hash.to_lowercase());
    resolve_base_blob_metadata_with_retry(
        || crate::kv_origin::lookup(&key),
        || get_base_blob_metadata_uncached(hash),
        BASE_ORIGIN_LAG_RETRY_DELAYS_MS,
        std::thread::sleep,
    )
}

#[cfg(test)]
fn resolve_base_blob_metadata(
    origin: Option<Option<blossom_core::kv_origin::OriginEntry>>,
    edge_fallback: impl FnOnce() -> Result<Option<BlobMetadata>>,
) -> Result<Option<BlobMetadata>> {
    let mut origin_cell = Some(origin);
    resolve_base_blob_metadata_with_retry(
        || Ok(origin_cell.take().unwrap_or(Some(None))),
        edge_fallback,
        &[],
        |_| {},
    )
}

fn resolve_base_blob_metadata_with_retry(
    mut origin_lookup: impl FnMut() -> Result<Option<Option<blossom_core::kv_origin::OriginEntry>>>,
    edge_fallback: impl FnOnce() -> Result<Option<BlobMetadata>>,
    retry_delays_ms: &[u64],
    mut sleep: impl FnMut(Duration),
) -> Result<Option<BlobMetadata>> {
    let parse_entry = |entry: blossom_core::kv_origin::OriginEntry| {
        serde_json::from_slice::<Option<BlobMetadata>>(&entry.body)
            .map_err(|error| BlossomError::MetadataError(format!("Failed to parse metadata: {error}")))
    };
    match origin_lookup()? {
        Some(Some(entry)) => parse_entry(entry),
        Some(None) => {
            // Distinguish confirmed erasure (origin stores `"null"`, handled above)
            // from origin read-after-write lag on a freshly uploaded blob visible at edge.
            let Some(edge_blob) = edge_fallback()? else {
                return Ok(None);
            };
            for &delay_ms in retry_delays_ms {
                sleep(Duration::from_millis(delay_ms));
                match origin_lookup()? {
                    Some(Some(entry)) => return parse_entry(entry),
                    Some(None) => continue,
                    None => return Ok(Some(edge_blob)),
                }
            }
            Err(BlossomError::MetadataError(
                "Blob metadata missing at KV origin while live at edge; retry".into(),
            ))
        }
        None => edge_fallback(),
    }
}

const TRANSCODE_OVERLAY_WRITES_CONFIG: &str = "transcode_overlay_writes_enabled";

/// Whether transcode lifecycle writers target the dedicated `transcode:v1:<hash>`
/// overlay key rather than updating inline fields on `blob:<hash>`.
///
/// Defaults to `false` so an overlay-read-aware compatibility release can propagate
/// to every POP before overlay-only writes are enabled, preserving retry accounting
/// across POPs and keeping an overlay-aware rollback target.
pub(crate) fn transcode_overlay_writes_enabled() -> bool {
    crate::storage::optional_config(TRANSCODE_OVERLAY_WRITES_CONFIG)
        .ok()
        .flatten()
        .is_some_and(|value| value.trim() == "true")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TranscodeWriteTarget {
    Inline,
    Overlay { expect_existing: bool },
}

fn get_transcode_state(hash: &str) -> Result<Option<TranscodeState>> {
    let key = transcode_status_key(hash);
    match observe_kv(KvOperation::Lookup, open_store()?.lookup(&key)) {
        Ok(mut lookup) => serde_json::from_str::<Option<TranscodeState>>(
            &lookup.take_body().into_string(),
        )
        .map_err(|error| {
            BlossomError::MetadataError(format!("Invalid transcode status: {error}"))
        }),
        Err(KVStoreError::ItemNotFound) => Ok(None),
        Err(error) => Err(BlossomError::MetadataError(format!(
            "Failed to lookup transcode status: {error}"
        ))),
    }
}

fn transcode_overlay_exists_on_edge(hash: &str) -> Result<bool> {
    let key = transcode_status_key(hash);
    match observe_kv(KvOperation::Lookup, open_store()?.lookup(&key)) {
        Ok(_) => Ok(true),
        Err(KVStoreError::ItemNotFound) => Ok(false),
        Err(error) => Err(BlossomError::MetadataError(format!(
            "Failed to lookup transcode status: {error}"
        ))),
    }
}

fn transcode_overlay_exists_at_origin(hash: &str) -> Result<Option<bool>> {
    let key = transcode_status_key(hash);
    Ok(crate::kv_origin::lookup(&key)?.map(|entry| entry.is_some()))
}

/// Choose inline vs overlay storage **while holding `TranscodeWriteLock`** so
/// overlapping flag-off and flag-on writers cannot split writes across `blob:<hash>`
/// and `transcode:v1:<hash>`.
///
/// When `overlay_flag == false` and the lock carries no migration watermark, an origin
/// probe failure logs and falls back to edge so flag-off compatibility mode stays
/// resilient to transient KV origin API errors.
fn decide_transcode_write_target_with_io(
    overlay_flag: bool,
    lock_overlay_migrated: bool,
    lock_uncertain_overlay_create: bool,
    abandoned_guard_active: bool,
    allow_origin_read: bool,
    mut edge_overlay_exists: impl FnMut() -> Result<bool>,
    mut origin_overlay_exists: impl FnMut() -> Result<Option<bool>>,
) -> Result<TranscodeWriteTarget> {
    if lock_overlay_migrated {
        return Ok(TranscodeWriteTarget::Overlay {
            expect_existing: true,
        });
    }
    if lock_uncertain_overlay_create {
        return Ok(TranscodeWriteTarget::Overlay {
            expect_existing: false,
        });
    }
    if overlay_flag && !abandoned_guard_active {
        return Ok(TranscodeWriteTarget::Overlay {
            expect_existing: false,
        });
    }
    if edge_overlay_exists()? {
        return Ok(TranscodeWriteTarget::Overlay {
            expect_existing: true,
        });
    }
    if allow_origin_read {
        match origin_overlay_exists() {
            Ok(Some(true)) => {
                return Ok(TranscodeWriteTarget::Overlay {
                    expect_existing: true,
                });
            }
            Ok(Some(false)) | Ok(None) => {}
            Err(error) => {
                if abandoned_guard_active {
                    return Err(error);
                }
                eprintln!(
                    "[TRANSCODE] origin overlay probe failed with flag disabled; using edge: {error}"
                );
            }
        }
    }
    if abandoned_guard_active {
        return Err(BlossomError::MetadataError(
            TRANSCODE_ABANDONED_LOCK_DEFER_ERROR.into(),
        ));
    }
    Ok(TranscodeWriteTarget::Inline)
}

fn decide_transcode_write_target(
    hash: &str,
    lock: &TranscodeWriteLock,
    allow_origin_read: bool,
) -> Result<TranscodeWriteTarget> {
    decide_transcode_write_target_with_io(
        transcode_overlay_writes_enabled(),
        lock.overlay_migrated(),
        lock.uncertain_overlay_create(),
        lock.abandoned_guard_active(unix_now()),
        allow_origin_read && crate::kv_origin::can_read_origin(),
        || transcode_overlay_exists_on_edge(hash),
        || transcode_overlay_exists_at_origin(hash),
    )
}

fn permits_transcode_stale_fallback(
    lock: &TranscodeWriteLock,
    now: u64,
    confirmed_body: Option<&str>,
    base_exists_at_origin: impl FnOnce() -> bool,
) -> bool {
    let (confirmed_gen, confirmed_write_seq) = match confirmed_body {
        None => (None, 0),
        Some(body) => match serde_json::from_str::<Option<TranscodeState>>(body) {
            // An explicit `"null"` erasure fence or malformed body must never be overwritten.
            Ok(None) | Err(_) => return false,
            Ok(Some(state)) => (state.transcode_generation, state.write_seq),
        },
    };
    lock.permits_stale_fallback(now, confirmed_gen, confirmed_write_seq) && base_exists_at_origin()
}

fn blob_exists_at_origin(hash: &str) -> bool {
    let key = format!("{}{}", BLOB_PREFIX, hash.to_lowercase());
    matches!(
        crate::kv_origin::lookup(&key),
        Ok(Some(Some(entry)))
            if matches!(
                serde_json::from_slice::<Option<BlobMetadata>>(&entry.body),
                Ok(Some(_))
            )
    )
}

/// Get blob metadata directly from KV store (bypasses cache), alongside whether
/// the hash carries any active quarantine hold even when metadata is absent.
pub fn get_blob_metadata_uncached_with_hold_state(hash: &str) -> Result<(Option<BlobMetadata>, bool)> {
    let metadata = get_base_blob_metadata_uncached(hash)?;
    let holds = get_quarantine_holds(hash)?;
    let active_ids = holds.active_ids();
    let quarantined = !active_ids.is_empty();
    let metadata = match metadata {
        Some(mut meta) => {
            meta.quarantine_hold_ids = active_ids;
            if let Some(transcode) = get_transcode_state(hash)? {
                transcode.apply_to(&mut meta);
            }
            Some(meta)
        }
        None => None,
    };
    Ok((metadata, quarantined))
}

/// Get blob metadata directly from KV store (bypasses cache)
pub fn get_blob_metadata_uncached(hash: &str) -> Result<Option<BlobMetadata>> {
    Ok(get_blob_metadata_uncached_with_hold_state(hash)?.0)
}

/// Read the archive copy's media policy directly from the origin. An absent
/// entry allows a new admission, while JSON null is an erasure fence.
pub(crate) fn archive_copy_policy_metadata(hash: &str) -> Result<Option<BlobMetadata>> {
    use crate::kv_origin::required_lookup;

    let denied = || BlossomError::Forbidden("Archive policy denied".into());
    if required_lookup(&format!("{TOMBSTONE_PREFIX}{hash}"))?.is_some() {
        return Err(denied());
    }
    if let Some(entry) = required_lookup(&format!("{QUARANTINE_PREFIX}{hash}"))? {
        let holds: QuarantineHolds = serde_json::from_slice(&entry.body)
            .map_err(|_| BlossomError::MetadataError("Invalid archive quarantine holds".into()))?;
        holds.validate().map_err(BlossomError::MetadataError)?;
        if !holds.active_ids().is_empty() {
            return Err(denied());
        }
    }
    match required_lookup(&format!("{BLOB_PREFIX}{hash}"))? {
        Some(entry) => serde_json::from_slice::<Option<BlobMetadata>>(&entry.body)
            .map_err(|_| BlossomError::MetadataError("Invalid archive blob metadata".into()))?
            .map(Some)
            .ok_or_else(denied),
        None => Ok(None),
    }
}

/// Replica publication cannot use a POP's stale view of a new age gate or
/// takedown. Read the current policy at the KV origin before and after the PUT.
pub(crate) fn bunny_public_metadata(hash: &str) -> Result<BlobMetadata> {
    bunny_playback_policy(hash)?
        .ok_or_else(|| BlossomError::NotFound("Outside Bunny publication limits".into()))
}

/// A public parent outside the publication limits stays eligible for canonical
/// playback. Only an observed access denial is a terminal selection response.
pub(crate) fn bunny_playback_policy(hash: &str) -> Result<Option<BlobMetadata>> {
    let lookup = |key: &str| {
        crate::kv_origin::lookup(key)?.ok_or_else(|| {
            BlossomError::MetadataError("Bunny publication policy origin unavailable".into())
        })
    };
    let invalid = || BlossomError::MetadataError("Bunny publication policy invalid".into());
    let denied = || BlossomError::NotFound("Public MP4 unavailable".into());
    let entry = lookup(&format!("{BLOB_PREFIX}{hash}"))?.ok_or_else(denied)?;
    let mut metadata: BlobMetadata = serde_json::from_slice::<Option<BlobMetadata>>(&entry.body)
        .map_err(|_| invalid())?.ok_or_else(denied)?;
    let is_pubkey =
        |value: &str| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit());
    if metadata.sha256 != hash
        || matches!(metadata.status, BlobStatus::Banned | BlobStatus::Deleted)
        || !metadata.quarantine_hold_ids.is_empty()
        || !is_pubkey(&metadata.owner)
        || lookup(&format!("{TOMBSTONE_PREFIX}{hash}"))?.is_some()
    {
        return Err(denied());
    }
    if let Some(entry) = lookup(&format!("{QUARANTINE_PREFIX}{hash}"))? {
        let holds: QuarantineHolds = serde_json::from_slice(&entry.body).map_err(|_| invalid())?;
        holds.validate().map_err(BlossomError::MetadataError)?;
        if !holds.active_ids().is_empty() {
            return Err(denied());
        }
    }
    let mut uploaders: Vec<String> = match lookup(&blob_refs_key(hash))? {
        Some(entry) => serde_json::from_slice(&entry.body).map_err(|_| invalid())?,
        None => Vec::new(),
    };
    uploaders.push(metadata.owner.clone());
    uploaders
        .iter_mut()
        .for_each(|uploader| uploader.make_ascii_lowercase());
    uploaders.sort_unstable();
    uploaders.dedup();
    // Two passes plus B2, purge and gate reads must fit the Compute subrequest
    // budget, even on the policy-race cleanup path. This is a bounded pilot.
    if uploaders.len() > 3 {
        return Ok(None);
    }
    for uploader in uploaders {
        if !is_pubkey(&uploader) || lookup(&vanish_in_progress_key(&uploader))?.is_some() {
            return Err(denied());
        }
    }
    // Reactive moderation serves Active and Pending public videos; age-gated,
    // restricted, banned, deleted, and quarantined blobs stay off Bunny.
    // So does media its owner made private.
    if !matches!(
        metadata.serving_status(),
        BlobStatus::Active | BlobStatus::Pending
    ) || !metadata.mime_type.starts_with("video/")
    {
        return Ok(None);
    }
    if let Some(entry) = lookup(&transcode_status_key(hash))? {
        let transcode: Option<TranscodeState> =
            serde_json::from_slice(&entry.body).map_err(|_| invalid())?;
        if let Some(transcode) = transcode {
            transcode.apply_to(&mut metadata);
        }
    }
    if metadata.size == 0 {
        return Ok(None);
    }
    Ok(Some(metadata))
}

/// Read authoritative anonymous public-policy metadata directly from the Fastly
/// KV origin (`blob:<hash>`, `quarantine:v1:<hash>`, `b2-sync:v1:<hash>`,
/// `audio_refs:<hash>`, `refs:<hash>`, and `transcode:v1:<hash>`), bypassing
/// both POP-local `simple_cache` and eventually consistent edge KV replicas.
///
/// Returns `Ok(None)` when KV origin reads are not configured so callers that
/// emit long-lived shared cache verdicts can fail closed with `503 no-store`
/// instead of re-caching a stale POP replica.
pub(crate) fn public_policy_metadata_from_origin(
    hash: &str,
) -> Result<Option<Option<BlobMetadata>>> {
    let hash = hash.to_lowercase();
    let blob_entry = match crate::kv_origin::lookup(&format!("{BLOB_PREFIX}{hash}"))? {
        None => return Ok(None),
        Some(entry) => entry,
    };
    let Some(entry) = blob_entry else {
        return Ok(Some(None));
    };
    let mut metadata = match serde_json::from_slice::<Option<BlobMetadata>>(&entry.body)
        .map_err(|_| BlossomError::MetadataError("Invalid public policy metadata".into()))?
    {
        Some(metadata) => metadata,
        None => return Ok(Some(None)),
    };
    if let Some(entry) = crate::kv_origin::required_lookup(&format!("{QUARANTINE_PREFIX}{hash}"))? {
        let holds: QuarantineHolds = serde_json::from_slice(&entry.body)
            .map_err(|_| BlossomError::MetadataError("Invalid quarantine holds".into()))?;
        holds.validate().map_err(BlossomError::MetadataError)?;
        metadata.quarantine_hold_ids = holds.active_ids();
    }
    if let Some(entry) = crate::kv_origin::required_lookup(&format!("b2-sync:v1:{hash}"))? {
        match crate::parent_gate::parse(&entry.body) {
            Some(crate::parent_gate::Gate::Released { .. })
            | Some(crate::parent_gate::Gate::Copying { .. }) => {}
            Some(crate::parent_gate::Gate::Erasing {}) | None => return Ok(Some(None)),
        }
    }
    if let Some(entry) = crate::kv_origin::required_lookup(&format!("{AUDIO_REFS_PREFIX}{hash}"))? {
        let audio_sources: Vec<String> = serde_json::from_slice(&entry.body)
            .map_err(|_| BlossomError::MetadataError("Invalid audio refs".into()))?;
        if !audio_sources.is_empty() {
            let blob_refs: Vec<String> =
                match crate::kv_origin::required_lookup(&blob_refs_key(&hash))? {
                    Some(entry) => serde_json::from_slice(&entry.body)
                        .map_err(|_| BlossomError::MetadataError("Invalid blob refs".into()))?,
                    None => Vec::new(),
                };
            if blob_refs.is_empty() {
                return Ok(Some(None));
            }
        }
    }
    if matches!(
        metadata.access_for(None, false),
        blossom_core::types::BlobAccess::Allowed
    ) {
        if let Some(entry) = crate::kv_origin::required_lookup(&transcode_status_key(&hash))? {
            let transcode: Option<TranscodeState> = serde_json::from_slice(&entry.body)
                .map_err(|_| BlossomError::MetadataError("Invalid transcode state".into()))?;
            if let Some(transcode) = transcode {
                transcode.apply_to(&mut metadata);
            }
        }
    }
    Ok(Some(Some(metadata)))
}

/// Review holds are never read through the POP-local metadata cache.
pub fn get_quarantine_holds(hash: &str) -> Result<QuarantineHolds> {
    let key = format!("{}{}", QUARANTINE_PREFIX, hash.to_lowercase());
    let holds: QuarantineHolds = match observe_kv(KvOperation::Lookup, open_store()?.lookup(&key)) {
        Ok(mut lookup) => {
            serde_json::from_str(&lookup.take_body().into_string()).map_err(|error| {
                BlossomError::MetadataError(format!("Invalid quarantine holds: {error}"))
            })?
        }
        Err(KVStoreError::ItemNotFound) => QuarantineHolds::default(),
        Err(error) => {
            return Err(BlossomError::MetadataError(format!(
                "Quarantine holds unavailable: {error}"
            )))
        }
    };
    holds.validate().map_err(BlossomError::MetadataError)?;
    Ok(holds)
}

fn overlay_quarantine_holds(
    hash: &str,
    mut metadata: Option<BlobMetadata>,
) -> Result<Option<BlobMetadata>> {
    let holds = get_quarantine_holds(hash)?;
    if let Some(metadata) = metadata.as_mut() {
        metadata.quarantine_hold_ids = holds.active_ids();
    }
    Ok(metadata)
}

pub fn update_quarantine_holds(
    hash: &str,
    hold_id: &str,
    version: u64,
    action: QuarantineAction,
) -> Result<()> {
    with_policy_purge_intent(hash, || {
        update_quarantine_holds_inner(hash, hold_id, version, action)
    })
}

fn with_policy_purge_intent<T>(hash: &str, mutation: impl FnOnce() -> Result<T>) -> Result<T> {
    if crate::b2_cdn_purge::configured() {
        crate::b2_cdn_purge::execute(&hash.to_lowercase(), mutation)
    } else {
        mutation()
    }
}

fn update_quarantine_holds_inner(
    hash: &str,
    hold_id: &str,
    version: u64,
    action: QuarantineAction,
) -> Result<()> {
    let key = format!("{}{}", QUARANTINE_PREFIX, hash.to_lowercase());
    update_json_conditionally(&key, 5, "quarantine holds", |current| {
        mutate_holds(current, hold_id, version, action)
    })
    .map(|_| ())
    .map_err(|error| match error {
        BlossomError::MetadataError(message)
            if message == HOLD_VERSION_CONFLICT || message == HOLD_CAPACITY_EXCEEDED =>
        {
            BlossomError::Conflict(message)
        }
        other => other,
    })
}

pub(crate) fn start_vanish_blob_lookup(store: &KVStore, hash: &str) -> Result<PendingLookupHandle> {
    let metadata_key = format!("{}{}", BLOB_PREFIX, hash.to_lowercase());
    store
        .build_lookup()
        .execute_async(&metadata_key)
        .map_err(|error| {
            BlossomError::MetadataError(format!("Failed to start metadata lookup: {error}"))
        })
}

pub(crate) fn finish_vanish_blob_lookup(
    store: &KVStore,
    metadata_handle: PendingLookupHandle,
) -> Result<Option<BlobMetadata>> {
    parse_blob_metadata_lookup(store.pending_lookup_wait(metadata_handle))
}

/// Invalidate cached metadata for a hash
pub fn invalidate_metadata_cache(hash: &str) {
    let cache_key = format!("meta:{}", hash.to_lowercase());
    let _ = simple_cache::purge(cache_key);
}

/// Drop the cached record at every POP. A change that must not be answered from
/// another POP's copy needs this rather than `invalidate_metadata_cache`.
pub(crate) fn invalidate_metadata_cache_everywhere(hash: &str) -> Result<()> {
    simple_cache::purge_with_opts(
        format!("meta:{}", hash.to_lowercase()),
        simple_cache::PurgeOptions::global_scope(),
    )
    .map_err(|error| BlossomError::MetadataError(format!("Failed to purge blob metadata: {error}")))
}

/// Store the owner's choice of who may read `blob:<hash>`, leaving moderation
/// state untouched. The caller still has to evict cached copies, also when the
/// stored choice did not change: an earlier eviction may have failed.
pub(crate) fn set_owner_visibility(
    hash: &str,
    signer: &str,
    requested: Visibility,
) -> Result<std::result::Result<(), VisibilityRefusal>> {
    let key = format!("{BLOB_PREFIX}{}", hash.to_lowercase());
    let operation = "owner visibility";
    let outcome = with_policy_purge_intent(hash, || {
        with_json_store_io(
            &key,
            operation,
            JsonRead::OriginPreferred,
            None,
            None,
            |lookup, write, _| {
                update_json_conditionally_with_io(
                    5,
                    operation,
                    |current| visibility_mutation(current, signer, requested),
                    lookup,
                    write,
                )
            },
        )
    })?;
    invalidate_metadata_cache_everywhere(hash)?;
    Ok(outcome)
}

/// Correct the MIME of a previously verified MP4 without replacing any other
/// field or recreating metadata that has since been erased.
pub(crate) fn repair_mp4_type(hash: &str, verified_size: u64) -> Result<bool> {
    let key = format!("{BLOB_PREFIX}{hash}");
    let operation = "MP4 MIME repair";
    let changed = with_json_store_io(
        &key,
        operation,
        JsonRead::OriginPreferred,
        None,
        None,
        |lookup, write, _| {
            update_json_conditionally_with_io(
                5,
                operation,
                |current| Ok(mp4_type_repair(current, hash, verified_size)),
                lookup,
                write,
            )
        },
    )??;
    invalidate_metadata_cache_everywhere(hash)?;
    Ok(changed)
}

fn mp4_type_repair(
    current: Option<serde_json::Value>,
    hash: &str,
    verified_size: u64,
) -> ConditionalJsonMutation<serde_json::Value, Result<bool>> {
    use ConditionalJsonMutation::{Complete, Write};

    let Some(mut blob) = current.filter(serde_json::Value::is_object) else {
        return Complete(Err(BlossomError::NotFound("Blob not found".into())));
    };
    if !matches!(
        blob["status"].as_str(),
        Some("active" | "pending" | "restricted" | "age_restricted")
    ) {
        return Complete(Err(BlossomError::NotFound("Blob not found".into())));
    }
    if blob["sha256"].as_str() != Some(hash) || blob["size"].as_u64() != Some(verified_size) {
        return Complete(Err(BlossomError::Conflict(
            "Verified hash or size does not match stored blob metadata".into(),
        )));
    }
    match blob["type"].as_str() {
        Some("video/mp4") => Complete(Ok(false)),
        Some("application/octet-stream") => {
            blob["type"] = serde_json::json!("video/mp4");
            Write {
                value: blob,
                result: Ok(true),
                time_to_live: None,
            }
        }
        _ => Complete(Err(BlossomError::Conflict(
            "Only application/octet-stream can be corrected to video/mp4".into(),
        ))),
    }
}

/// Preserve existing inline transcode lifecycle state (at the same or newer
/// generation, including callback-updated size and dimensions) when an ordinary
/// full-record `blob:<hash>` write without an intentional transcode mutation
/// runs concurrently with a transcode writer.
fn preserve_newer_inline_transcode(next: &mut BlobMetadata, existing: &BlobMetadata) {
    if existing.transcode_generation >= next.transcode_generation {
        let mut state = TranscodeState::from_blob_with_media(existing);
        // Preserve caller-discovered dimensions on equal generation if the
        // existing record had none (e.g. duplicate upload enriching `dim`).
        if existing.transcode_generation == next.transcode_generation && existing.dim.is_none() {
            state.dim = next.dim.clone();
        }
        state.apply_to(next);
    }
}

fn copy_transcript_fields(dst: &mut BlobMetadata, src: &BlobMetadata) {
    dst.transcript_status = src.transcript_status;
    dst.transcript_error_code = src.transcript_error_code.clone();
    dst.transcript_error_message = src.transcript_error_message.clone();
    dst.transcript_last_attempt_at = src.transcript_last_attempt_at.clone();
    dst.transcript_retry_after = src.transcript_retry_after;
    dst.transcript_attempt_count = src.transcript_attempt_count;
    dst.transcript_terminal = src.transcript_terminal;
    dst.transcript_generation = src.transcript_generation;
    dst.transcript_dispatch_claim_id = src.transcript_dispatch_claim_id.clone();
    dst.transcript_compensated_claim_id = src.transcript_compensated_claim_id.clone();
    dst.transcript_last_non_authoritative_generation =
        src.transcript_last_non_authoritative_generation;
}

/// Preserve concurrent transcript transitions inside whole-record
/// `put_blob_metadata` writes (duplicate uploads enriching metadata, lifting a
/// compiler exemption, or recording an upload-service transcript failure) so a
/// stale pre-upload snapshot never overwrites an active worker, edge claim,
/// completed transcript, newer generation, active retry fence, or terminal
/// failure.
///
/// Only callers that genuinely observed a non-terminal `Failed` transcript and
/// intentionally cleared it on a clean re-upload pass
/// `allow_reset_failed_to_pending = true`; stale `Pending` snapshots read
/// before a same-generation `Pending -> Processing -> Failed` transition leave
/// `allow_reset_failed_to_pending = false` and never erase the live failure or
/// retry fence.
/// Explicit transcript mutation intent for whole-record `blob:<hash>` writes.
///
/// Unrelated whole-record updates (moderation status, delete/vanish, metadata
/// enrichment, or duplicate uploads that did not change transcript state) use
/// `PreserveLive` so a stale carried-forward `Failed`/`Processing`/`Pending`
/// snapshot can never undo a concurrent clean-upload reset or inflate a live
/// attempt count. Only explicit upload-service transcript transitions pass
/// `RecordUploadFailure` or `ResetFailedToPending`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WholeRecordTranscriptIntent {
    /// Preserve all live transcript fields from `existing` whenever `existing`
    /// has any `transcript_status`, allowing only lifting a compiler-exempt
    /// `None` record to `Some(Pending)`.
    PreserveLive,
    /// Caller intentionally recorded an upload-service transcript failure.
    RecordUploadFailure,
    /// Clean upload intentionally reset an observed non-terminal `Failed`
    /// record at the same generation to `Pending`.
    ResetFailedToPending,
}

fn preserve_concurrent_transcript_state(
    next: &mut BlobMetadata,
    existing: &BlobMetadata,
    intent: WholeRecordTranscriptIntent,
) {
    preserve_concurrent_transcript_state_at(
        next,
        existing,
        intent,
        current_generation_ms() / 1000,
    );
}

fn preserve_concurrent_transcript_state_at(
    next: &mut BlobMetadata,
    existing: &BlobMetadata,
    intent: WholeRecordTranscriptIntent,
    now_epoch_secs: u64,
) {
    // Always preserve the highest monotonic non-authoritative contention
    // watermark across every whole-record mutation path (`PreserveLive`,
    // `ResetFailedToPending`, and `RecordUploadFailure`) so a stale snapshot
    // can never regress it and allow an old redelivered rejection to clear a
    // subsequent edge Processing claim.
    let merged_non_auth_gen = match (
        next.transcript_last_non_authoritative_generation,
        existing.transcript_last_non_authoritative_generation,
    ) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    let existing_compensated_claim_id = existing.transcript_compensated_claim_id.clone();
    preserve_concurrent_transcript_state_fields(next, existing, intent, now_epoch_secs);
    next.transcript_last_non_authoritative_generation = merged_non_auth_gen;
    // Unconditionally preserve any live compensation marker on whole-record
    // writes ending in Pending/Failed so a stale upload snapshot carrying an
    // older non-empty marker can never erase newer lost-ack compensation
    // evidence. Keep Complete/Processing transitions cleared.
    if matches!(
        next.transcript_status,
        Some(
            crate::blossom::TranscriptStatus::Pending
                | crate::blossom::TranscriptStatus::Failed
        )
    ) {
        if existing_compensated_claim_id.is_some() {
            next.transcript_compensated_claim_id = existing_compensated_claim_id;
        }
    } else if matches!(
        next.transcript_status,
        Some(
            crate::blossom::TranscriptStatus::Complete
                | crate::blossom::TranscriptStatus::Processing
        )
    ) {
        next.transcript_compensated_claim_id = None;
    }
}

fn preserve_concurrent_transcript_state_fields(
    next: &mut BlobMetadata,
    existing: &BlobMetadata,
    intent: WholeRecordTranscriptIntent,
    now_epoch_secs: u64,
) {
    use crate::blossom::TranscriptStatus;

    match intent {
        WholeRecordTranscriptIntent::PreserveLive => {
            // Unrelated whole-record mutations never alter an existing
            // transcript lifecycle state; only lifting an exempt `None` record
            // to `Some(Pending)` is permitted.
            if existing.transcript_status.is_some()
                || next.transcript_status != Some(TranscriptStatus::Pending)
            {
                copy_transcript_fields(next, existing);
            }
            return;
        }
        WholeRecordTranscriptIntent::ResetFailedToPending => {
            // Only permit resetting a non-terminal Failed blob to Pending when
            // the live record is still non-terminal Failed at the same
            // generation with no active retry fence.
            let active_retry_fence = existing
                .transcript_retry_after
                .is_some_and(|retry_at| retry_at > now_epoch_secs);
            if next.transcript_status != Some(TranscriptStatus::Pending)
                || existing.transcript_status != Some(TranscriptStatus::Failed)
                || existing.transcript_terminal
                || active_retry_fence
                || existing.transcript_generation != next.transcript_generation
            {
                copy_transcript_fields(next, existing);
            }
            return;
        }
        WholeRecordTranscriptIntent::RecordUploadFailure => {}
    }

    // `RecordUploadFailure`: never regress a newer generation, Complete,
    // Processing, or terminal Failed record, and never apply a non-Failed
    // snapshot through this intent.
    if existing.transcript_generation > next.transcript_generation
        || next.transcript_status != Some(TranscriptStatus::Failed)
        || matches!(
            existing.transcript_status,
            Some(TranscriptStatus::Complete) | Some(TranscriptStatus::Processing)
        )
        || (existing.transcript_status == Some(TranscriptStatus::Failed)
            && existing.transcript_terminal)
    {
        copy_transcript_fields(next, existing);
        return;
    }

    // Derive the recoverable failure's attempt count strictly from the live
    // CAS record so a delayed upload failure carrying a stale pre-reset
    // attempt count can never turn a reset Pending (or reset + queue-rejected
    // Failed) blob terminal at DERIVATIVE_MAX_ATTEMPTS.
    next.transcript_attempt_count = existing.transcript_attempt_count.max(1);
    if existing.transcript_status == Some(TranscriptStatus::Failed) {
        next.transcript_terminal |= existing.transcript_terminal;
        if existing.transcript_retry_after > next.transcript_retry_after {
            next.transcript_retry_after = existing.transcript_retry_after;
        }
    } else if existing.transcript_status == Some(TranscriptStatus::Pending) {
        if let Some(existing_retry) = existing
            .transcript_retry_after
            .filter(|&retry_at| retry_at > now_epoch_secs)
        {
            if next
                .transcript_retry_after
                .is_none_or(|incoming| existing_retry > incoming)
            {
                next.transcript_retry_after = Some(existing_retry);
            }
        }
    }
}

/// Conditionally transition a compiler-owned blob's unset `transcript_status`
/// (`None`) to `Some(Pending)` inside KV CAS, leaving any concurrent
/// `Processing`, `Complete`, `Failed`, or already-`Pending` state untouched.
pub(crate) fn mark_compiler_transcript_wanted_if_unset(hash: &str) -> Result<bool> {
    let key = format!("{BLOB_PREFIX}{}", hash.to_lowercase());
    let changed = update_json_conditionally::<Option<BlobMetadata>, _, _>(
        &key,
        8,
        "blob metadata",
        |current| match current {
            Some(Some(mut existing)) if crate::compiler_output::needs_no_transcript(&existing) => {
                existing.transcript_status = Some(crate::blossom::TranscriptStatus::Pending);
                Ok(ConditionalJsonMutation::Write {
                    result: true,
                    value: Some(existing),
                    time_to_live: None,
                })
            }
            _ => Ok(ConditionalJsonMutation::Complete(false)),
        },
    )?;
    if changed {
        invalidate_metadata_cache(hash);
    }
    Ok(changed)
}

/// Store blob metadata
pub fn put_blob_metadata(metadata: &BlobMetadata) -> Result<()> {
    put_blob_metadata_returning(metadata).map(|_| ())
}

#[cfg(test)]
std::thread_local! {
    static NEXT_BLOB_CREATE_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Simulate another upload recording the same bytes just before the next
/// `create_blob_metadata`.
#[cfg(test)]
pub(crate) fn on_next_blob_create_for_test(hook: impl FnOnce() + 'static) {
    NEXT_BLOB_CREATE_HOOK.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(hook));
    });
}

/// Create the record for bytes that had none when the upload was checked.
/// Unlike `put_blob_metadata`, a record another writer stored first is left
/// unchanged and returned, so a concurrent first upload keeps its owner and
/// status. Returns `None` when this call created the record.
pub(crate) fn create_blob_metadata(metadata: &BlobMetadata) -> Result<Option<BlobMetadata>> {
    #[cfg(test)]
    if let Some(hook) = NEXT_BLOB_CREATE_HOOK.with(|slot| slot.borrow_mut().take()) {
        hook();
    }
    let key = format!("{}{}", BLOB_PREFIX, metadata.sha256.to_lowercase());
    let existing = update_json_conditionally::<Option<BlobMetadata>, _, _>(
        &key,
        8,
        "blob metadata",
        |current| match current {
            None => Ok(ConditionalJsonMutation::Write {
                value: Some(metadata.clone()),
                result: None,
                time_to_live: None,
            }),
            Some(Some(existing)) => Ok(ConditionalJsonMutation::Complete(Some(existing))),
            Some(None) => Err("Blob metadata has been erased".into()),
        },
    )?;
    if existing.is_none() {
        invalidate_metadata_cache(&metadata.sha256);
    }
    Ok(existing)
}

/// Every state of `blob:<hash>` read now at the KV origin (when configured)
/// and at this edge, origin first: `None` for the JSON `null` erasure fence,
/// `Some(record)` for a record. A missing key adds nothing.
pub(crate) fn observed_blob_metadata(hash: &str) -> Result<Vec<Option<BlobMetadata>>> {
    let key = format!("{}{}", BLOB_PREFIX, hash.to_lowercase());
    observed_blob_metadata_with_io(
        || crate::kv_origin::lookup(&key),
        || match observe_kv(KvOperation::Lookup, open_store()?.lookup(&key)) {
            Ok(mut lookup) => Ok(Some(lookup.take_body_bytes())),
            Err(KVStoreError::ItemNotFound) => Ok(None),
            Err(error) => Err(BlossomError::MetadataError(format!(
                "Failed to lookup metadata: {error}"
            ))),
        },
    )
}

/// `origin` answers as `kv_origin::lookup` does; `edge` returns this edge's
/// raw body, or `None` for a missing key. A body that is not blob metadata or
/// a fence is an error.
fn observed_blob_metadata_with_io(
    origin: impl FnOnce() -> Result<Option<Option<blossom_core::kv_origin::OriginEntry>>>,
    edge: impl FnOnce() -> Result<Option<Vec<u8>>>,
) -> Result<Vec<Option<BlobMetadata>>> {
    let parse = |body: &[u8]| {
        serde_json::from_slice::<Option<BlobMetadata>>(body).map_err(|error| {
            BlossomError::MetadataError(format!("Failed to parse metadata: {error}"))
        })
    };
    let mut observed = Vec::new();
    if let Some(Some(entry)) = origin()? {
        observed.push(parse(&entry.body)?);
    }
    if let Some(body) = edge()? {
        observed.push(parse(&body)?);
    }
    Ok(observed)
}

/// Store blob metadata and return the actual committed `BlobMetadata` after
/// merging concurrent monotonic fields (`video_encoding_allowed`,
/// `archive_storage`, and newer inline transcode generations).
pub(crate) fn put_blob_metadata_returning(metadata: &BlobMetadata) -> Result<BlobMetadata> {
    put_blob_metadata_for_upload_returning(metadata, WholeRecordTranscriptIntent::PreserveLive)
}

pub(crate) fn put_blob_metadata_for_upload_returning(
    metadata: &BlobMetadata,
    transcript_intent: WholeRecordTranscriptIntent,
) -> Result<BlobMetadata> {
    let key = format!("{}{}", BLOB_PREFIX, metadata.sha256.to_lowercase());
    let committed = with_json_store_io(
        &key,
        "blob metadata",
        JsonRead::EdgeFirst,
        None,
        None,
        |lookup, write, _| {
            put_blob_metadata_with_observed_state_io(
                metadata,
                None,
                transcript_intent,
                lookup,
                write,
            )
        },
    )?;
    invalidate_metadata_cache(&metadata.sha256);
    Ok(committed)
}

/// Store inline duplicate-upload metadata while revalidating the caller's
/// pre-lock `(transcode_status, transcode_generation)` on every CAS attempt.
/// If a concurrent writer (such as same-generation viewer admission to
/// `Processing` or a newer callback) changed `blob:<hash>`'s transcode state,
/// preserve the existing transcode state while still persisting non-transcode
/// metadata updates. Reject lagging reads older than `observed_generation`.
fn put_blob_metadata_with_observed_transcode_returning(
    metadata: &BlobMetadata,
    observed_status: Option<crate::blossom::TranscodeStatus>,
    observed_generation: Option<u64>,
    transcript_intent: WholeRecordTranscriptIntent,
) -> Result<BlobMetadata> {
    let key = format!("{}{}", BLOB_PREFIX, metadata.sha256.to_lowercase());
    let committed = with_json_store_io(
        &key,
        "blob metadata",
        JsonRead::EdgeFirst,
        None,
        None,
        |lookup, write, _| {
            put_blob_metadata_with_observed_state_io(
                metadata,
                Some((observed_status, observed_generation)),
                transcript_intent,
                lookup,
                write,
            )
        },
    )?;
    invalidate_metadata_cache(&metadata.sha256);
    Ok(committed)
}

fn put_blob_metadata_with_io(
    metadata: &BlobMetadata,
    lookup: &mut JsonLookup<'_>,
    write: &mut JsonWrite<'_>,
) -> std::result::Result<BlobMetadata, String> {
    put_blob_metadata_with_observed_state_io(
        metadata,
        None,
        WholeRecordTranscriptIntent::PreserveLive,
        lookup,
        write,
    )
}

#[cfg(test)]
fn put_blob_metadata_with_observed_transcode_io(
    metadata: &BlobMetadata,
    observed_transcode: Option<(Option<crate::blossom::TranscodeStatus>, Option<u64>)>,
    lookup: &mut JsonLookup<'_>,
    write: &mut JsonWrite<'_>,
) -> std::result::Result<BlobMetadata, String> {
    put_blob_metadata_with_observed_state_io(
        metadata,
        observed_transcode,
        WholeRecordTranscriptIntent::PreserveLive,
        lookup,
        write,
    )
}

fn put_blob_metadata_with_observed_state_io(
    metadata: &BlobMetadata,
    observed_transcode: Option<(Option<crate::blossom::TranscodeStatus>, Option<u64>)>,
    transcript_intent: WholeRecordTranscriptIntent,
    lookup: &mut JsonLookup<'_>,
    write: &mut JsonWrite<'_>,
) -> std::result::Result<BlobMetadata, String> {
    update_json_conditionally_with_io(
        8,
        "blob metadata",
        |current: Option<Option<BlobMetadata>>| {
            let mut next = metadata.clone();
            match current {
                Some(None) => return Err("Blob metadata has been erased".into()),
                Some(Some(existing)) => {
                    // A delayed webhook or duplicate upload cannot upgrade legacy
                    // media or erase an archive restriction recorded after its read.
                    next.video_encoding_allowed &= existing.video_encoding_allowed;
                    // Only `set_owner_visibility` changes the owner's choice, so
                    // no moderation action or re-upload can publish the blob.
                    next.owner_private = existing.owner_private;
                    // A writer holding the old generic descriptor must not
                    // undo a verified MP4 correction.
                    if next.mime_type == "application/octet-stream"
                        && existing.mime_type == "video/mp4"
                    {
                        next.mime_type = existing.mime_type.clone();
                    }
                    if existing.archive_storage.is_some() {
                        next.archive_storage = existing.archive_storage.clone();
                    }
                    if next.verified_gcs_generation.is_none()
                        && existing.verified_gcs_generation.is_some()
                    {
                        next.verified_gcs_generation = existing.verified_gcs_generation.clone();
                    }
                    if let Some((obs_status, obs_gen)) = observed_transcode {
                        if obs_gen.is_some_and(|obs| {
                            existing.transcode_generation.is_none_or(|seen| seen < obs)
                        }) {
                            return Err(
                                "blob metadata lagging behind observed upload state".into(),
                            );
                        }
                        if existing.transcode_status != obs_status
                            || existing.transcode_generation != obs_gen
                        {
                            let mut state = TranscodeState::from_blob_with_media(&existing);
                            if existing.transcode_generation == next.transcode_generation
                                && existing.dim.is_none()
                            {
                                state.dim = next.dim.clone();
                            }
                            state.apply_to(&mut next);
                        } else if next.transcode_status
                            == Some(crate::blossom::TranscodeStatus::Failed)
                        {
                            next.transcode_terminal |= existing.transcode_terminal;
                            next.transcode_attempt_count = next
                                .transcode_attempt_count
                                .max(existing.transcode_attempt_count);
                        }
                    } else {
                        preserve_newer_inline_transcode(&mut next, &existing);
                    }
                    preserve_concurrent_transcript_state(&mut next, &existing, transcript_intent);
                }
                None => {}
            }
            if next.archive_storage.is_some() {
                next.video_encoding_allowed = false;
            }
            Ok(ConditionalJsonMutation::Write {
                result: next.clone(),
                value: Some(next),
                time_to_live: None,
            })
        },
        lookup,
        write,
    )
}

/// Reduce processing permission without copying stale ownership or access fields.
pub(crate) fn restrict_video_encoding(hash: &str) -> Result<BlobMetadata> {
    Ok(restrict_video_encoding_judged(hash, |_| UploadEligibility::Allowed)?.1)
}

/// Restrict video processing for a re-upload by `uploader`, judging the record
/// read here by the upload eligibility rules first. A refused record is left
/// unchanged and returned with its outcome.
pub(crate) fn restrict_video_encoding_for_upload(
    hash: &str,
    uploader: &str,
) -> Result<(UploadEligibility, BlobMetadata)> {
    restrict_video_encoding_judged(hash, |record| {
        existing_blob_upload_eligibility(Some(record), false, false, uploader)
    })
}

fn restrict_video_encoding_judged(
    hash: &str,
    judge: impl Fn(&BlobMetadata) -> UploadEligibility,
) -> Result<(UploadEligibility, BlobMetadata)> {
    let key = format!("{BLOB_PREFIX}{}", hash.to_lowercase());
    let (outcome, mut result) = update_json_conditionally::<Option<BlobMetadata>, _, _>(
        &key,
        8,
        "video processing restriction",
        |current| {
            let Some(Some(mut current)) = current else {
                return Err("Media policy is not available".into());
            };
            let outcome = judge(&current);
            if outcome != UploadEligibility::Allowed || !current.video_encoding_allowed {
                return Ok(ConditionalJsonMutation::Complete((outcome, current)));
            }
            current.video_encoding_allowed = false;
            Ok(ConditionalJsonMutation::Write {
                result: (outcome, current.clone()),
                value: Some(current),
                time_to_live: None,
            })
        },
    )?;
    invalidate_metadata_cache(hash);
    if let Some(transcode) = get_transcode_state(hash)? {
        transcode.apply_to(&mut result);
    }
    Ok((outcome, result))
}

/// Delete blob metadata
pub fn delete_blob_metadata(hash: &str) -> Result<()> {
    let store = open_store()?;
    let handle = start_vanish_metadata_delete(&store, hash)?;
    finish_vanish_metadata_delete(&store, hash, handle)
}

fn erasure_evidence_key(hash: &str) -> String {
    let digest = Sha256::digest(format!("{}{}", ERASURE_DOMAIN, hash.to_lowercase()));
    format!("{}{}", ERASURE_PREFIX, hex::encode(digest))
}

const ERASURE_EVIDENCE_VALUE: &str = r#"{"version":1,"evidence":"vanish_erasure"}"#;

pub(crate) fn start_vanish_erasure_evidence(
    store: &KVStore,
    hash: &str,
) -> Result<PendingInsertHandle> {
    store
        .build_insert()
        .execute_async(&erasure_evidence_key(hash), ERASURE_EVIDENCE_VALUE)
        .map_err(|error| {
            BlossomError::MetadataError(format!("Failed to start erasure evidence insert: {error}"))
        })
}

pub(crate) fn finish_vanish_erasure_evidence(
    store: &KVStore,
    handle: PendingInsertHandle,
) -> Result<()> {
    store.pending_insert_wait(handle).map_err(|error| {
        BlossomError::MetadataError(format!("Failed to store erasure evidence: {error}"))
    })
}

pub(crate) fn start_vanish_metadata_delete(
    store: &KVStore,
    hash: &str,
) -> Result<PendingInsertHandle> {
    crate::archive_import::erase_record(hash)?;
    let key = format!("{}{}", BLOB_PREFIX, hash.to_lowercase());
    // Retain only a null CAS fence: deleting permits a delayed add-only registration
    // to recreate metadata after physical erasure has already completed.
    store.build_insert().execute_async(&key,"null").map_err(|error| {
        BlossomError::MetadataError(format!("Failed to start metadata delete: {error}"))
    })
}

pub(crate) fn finish_vanish_metadata_delete(
    store: &KVStore,
    hash: &str,
    handle: PendingInsertHandle,
) -> Result<()> {
    store.pending_insert_wait(handle).map_err(|error| {
        BlossomError::MetadataError(format!("Failed to delete metadata: {error}"))
    })?;
    // Purge the metadata cache across every POP immediately after the base erasure
    // commits, before acquiring the transcode lock or writing the overlay fence, so
    // another POP cannot refill an edge cache from a stale record.
    if let Err(error) = invalidate_metadata_cache_everywhere(hash) {
        eprintln!("[VANISH] {error}");
    }
    invalidate_metadata_cache(hash);
    // Acquire the per-hash transcode write lock (edge-only, zero backend HTTP
    // requests so 10-blob vanish waves stay strictly within Fastly's 32-request
    // ceiling) before writing the null CAS fence.
    let mut lock = TranscodeWriteLock::acquire_edge_only(store, hash)?.ok_or_else(|| {
        BlossomError::MetadataError("Transcode write lock held during vanish".into())
    })?;
    if let Err(error) = store
        .build_insert()
        .execute(&transcode_status_key(hash), "null")
    {
        if !matches!(error, KVStoreError::TooManyRequests) {
            lock.mark_erasure_fenced(false);
        }
        return Err(BlossomError::MetadataError(format!(
            "Failed to fence transcode status: {error}"
        )));
    }
    lock.mark_erasure_fenced(true);
    Ok(())
}

fn blob_refs_key(hash: &str) -> String {
    format!("{}{}", REFS_PREFIX, hash.to_lowercase())
}

fn auth_event_keys(hash: &str) -> [String; 2] {
    let hash = hash.to_lowercase();
    [
        format!("{}{}:upload", AUTH_PREFIX, hash),
        format!("{}{}:delete", AUTH_PREFIX, hash),
    ]
}

pub(crate) fn vanish_blob_artifact_delete_keys(hash: &str) -> Vec<String> {
    // Keep the empty reference value and null transcode overlay as CAS fences
    // against delayed imports and callbacks.
    auth_event_keys(hash).to_vec()
}

fn subtitle_hash_key(hash: &str) -> String {
    format!("{}{}", SUBTITLE_HASH_PREFIX, hash.to_lowercase())
}

fn subtitle_job_key(job_id: &str) -> String {
    format!("{}{}", SUBTITLE_JOB_PREFIX, job_id)
}

pub(crate) fn vanish_subtitle_delete_keys(hash: &str, job_id: &str) -> [String; 2] {
    [subtitle_job_key(job_id), subtitle_hash_key(hash)]
}

pub(crate) fn start_vanish_best_effort_delete(
    store: &KVStore,
    key: &str,
) -> Result<PendingDeleteHandle> {
    store.build_delete().execute_async(key).map_err(|error| {
        BlossomError::MetadataError(format!("Failed to start artifact delete: {error}"))
    })
}

pub(crate) fn finish_vanish_best_effort_delete(
    store: &KVStore,
    handle: PendingDeleteHandle,
) -> Result<()> {
    match store.pending_delete_wait(handle) {
        Ok(()) | Err(KVStoreError::ItemNotFound) => Ok(()),
        Err(error) => Err(BlossomError::MetadataError(format!(
            "Failed to delete vanish artifact: {error}"
        ))),
    }
}

pub(crate) fn start_vanish_subtitle_job_lookup(
    store: &KVStore,
    hash: &str,
) -> Result<PendingLookupHandle> {
    store
        .build_lookup()
        .execute_async(&subtitle_hash_key(hash))
        .map_err(|error| {
            BlossomError::MetadataError(format!("Failed to start subtitle job lookup: {error}"))
        })
}

pub(crate) fn finish_vanish_subtitle_job_lookup(
    store: &KVStore,
    handle: PendingLookupHandle,
) -> Result<Option<String>> {
    parse_subtitle_job_lookup(store.pending_lookup_wait(handle))
}

fn parse_subtitle_job_lookup(
    lookup: std::result::Result<LookupResponse, KVStoreError>,
) -> Result<Option<String>> {
    match lookup {
        Ok(mut lookup_result) => {
            let job_id = lookup_result.take_body().into_string().trim().to_string();
            if job_id.is_empty() {
                Ok(None)
            } else {
                Ok(Some(job_id))
            }
        }
        Err(KVStoreError::ItemNotFound) => Ok(None),
        Err(error) => Err(BlossomError::MetadataError(format!(
            "Failed to lookup subtitle job by hash: {error}"
        ))),
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct VanishAuditState {
    pub operation_id: String,
    pub authorized_at: String,
    pub authorized_delivered: bool,
    pub completed_at: Option<String>,
}

impl VanishAuditState {
    pub fn new(operation_id: String, authorized_at: String) -> Self {
        Self {
            operation_id,
            authorized_at,
            authorized_delivered: false,
            completed_at: None,
        }
    }

    pub fn mark_authorized_delivered(&mut self) {
        self.authorized_delivered = true;
    }

    pub fn needs_authorization_delivery(&self) -> bool {
        !self.authorized_delivered
    }

    pub fn begin_completion(&mut self, completed_at: String) {
        if self.completed_at.is_none() {
            self.completed_at = Some(completed_at);
        }
    }
}

fn vanish_audit_key(pubkey: &str, initiator: &str) -> String {
    format!(
        "{}{}:{}",
        VANISH_AUDIT_PREFIX,
        pubkey.to_lowercase(),
        initiator
    )
}

fn vanish_in_progress_key(pubkey: &str) -> String {
    format!("{}{}", VANISH_IN_PROGRESS_PREFIX, pubkey.to_lowercase())
}

fn vanish_marker_value(since: u64) -> String {
    serde_json::json!({"version": 1, "state": "in_progress", "since": since}).to_string()
}

/// When the marker was first stored, or `None` for a marker written before `since`
/// existed or one that does not parse.
fn vanish_marker_since(body: &[u8]) -> Option<u64> {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()?
        .get("since")?
        .as_u64()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

/// The fallback reads the marker's start time from the KV origin, so a stale edge copy
/// left by an earlier, completed vanish cannot make a new one look old.
fn vanish_marker_since_at_origin(pubkey: &str) -> Option<u64> {
    match crate::kv_origin::lookup(&vanish_in_progress_key(pubkey)) {
        Ok(Some(Some(entry))) => vanish_marker_since(&entry.body),
        _ => None,
    }
}

/// The vanish list fallback may overwrite only once uploads admitted before the marker
/// can no longer be adding to the list.
fn vanish_list_fallback_permitted(since: Option<u64>, now: u64) -> bool {
    since.is_some_and(|since| now.saturating_sub(since) >= VANISH_FALLBACK_MIN_MARKER_AGE.as_secs())
}

/// The account's vanish marker as this POP sees it: `None` when erasure is not in
/// progress, otherwise its start time (`None` for a marker without one).
pub(crate) fn vanish_marker(pubkey: &str) -> Result<Option<Option<u64>>> {
    match observe_kv(
        KvOperation::Lookup,
        open_store()?.lookup(&vanish_in_progress_key(pubkey)),
    ) {
        Ok(mut entry) => Ok(Some(vanish_marker_since(&entry.take_body().into_bytes()))),
        Err(KVStoreError::ItemNotFound) => Ok(None),
        Err(error) => Err(BlossomError::MetadataError(format!(
            "Failed to read vanish in-progress state: {error}"
        ))),
    }
}

/// Whether account erasure is in progress for `pubkey`. New uploads and restores refuse
/// while it is, so the vanish stays the only writer to the account's list.
pub fn is_vanish_in_progress(pubkey: &str) -> Result<bool> {
    Ok(vanish_marker(pubkey)?.is_some())
}

/// Whether an upload completion must refuse: its session can only have been opened after
/// the account's erasure started, because sessions admitted earlier had the drain to finish.
pub(crate) fn vanish_upload_drain_elapsed(since: Option<Option<u64>>, now: u64) -> bool {
    matches!(since, Some(Some(since)) if now.saturating_sub(since) >= VANISH_UPLOAD_DRAIN.as_secs())
}

/// Persist account-erasure state before any blob metadata is mutated.
///
/// The marker is created add-only, so a repeated or overlapping vanish request keeps the
/// original start time and can never restore an old one after a completed vanish cleared
/// it. A marker written before start times existed gets one now, conditioned on the
/// generation read, so a concurrent clear is not undone either. Neither step reads the KV
/// origin, which would spend a secret slot that B2 erasure needs.
#[cfg(test)]
pub fn mark_vanish_in_progress(pubkey: &str) -> Result<()> {
    mark_vanish_for_operation(pubkey, None)
}

pub(crate) fn mark_vanish_for_operation(pubkey: &str, operation: Option<&str>) -> Result<()> {
    let mut continuing = false;
    let store = open_store()?;
    let key = vanish_in_progress_key(pubkey);
    let marker = vanish_marker_value(unix_now());
    let stored = |error: KVStoreError| {
        BlossomError::MetadataError(format!("Failed to store vanish in-progress state: {error}"))
    };
    match store
        .build_insert()
        .mode(InsertMode::Add)
        .execute(&key, marker.clone())
    {
        Ok(()) => {}
        Err(KVStoreError::ItemPreconditionFailed) => match store.lookup(&key) {
            Ok(mut existing) => {
                let generation = existing.current_generation();
                if vanish_marker_since(&existing.take_body().into_bytes()).is_some() {
                    continuing = true;
                } else {
                    // Losing this race only leaves the marker without a start time,
                    // which keeps the fallback refused.
                    match store
                        .build_insert()
                        .if_generation_match(generation)
                        .execute(&key, marker)
                    {
                        Ok(()) | Err(KVStoreError::ItemPreconditionFailed) => {}
                        Err(error) => return Err(stored(error)),
                    }
                }
            }
            // Cleared since the add lost: a new add would start a fresh clock.
            Err(KVStoreError::ItemNotFound) => {
                store
                    .build_insert()
                    .mode(InsertMode::Add)
                    .execute(&key, vanish_marker_value(unix_now()))
                    .or_else(|error| match error {
                        KVStoreError::ItemPreconditionFailed => Ok(()),
                        error => Err(error),
                    })
                    .map_err(stored)?;
            }
            Err(error) => return Err(stored(error)),
        },
        Err(error) => return Err(stored(error)),
    }
    crate::archive_import::fence_vanish_lists(pubkey, operation, continuing, fence_user_lists)
}

const VANISH_LOCK_PREFIX: &str = "vanish_lock:v1:";

/// Lifetime of the per-account vanish lock. It must outlive any request that holds it,
/// and Fastly ends a request after 120 seconds (docs/service-levels/media-pipeline.md),
/// so a lock can expire only once its holder can no longer be running.
pub(crate) const VANISH_LOCK_TTL: Duration = Duration::from_secs(180);

fn vanish_lock_key(pubkey: &str) -> String {
    format!("{}{}", VANISH_LOCK_PREFIX, pubkey.to_lowercase())
}

fn vanish_lock_value(acquired_at: u64) -> String {
    serde_json::json!({"version": 1, "acquired_at": acquired_at}).to_string()
}

/// A lock whose holder can no longer be running. Fastly may keep an expired item for
/// up to a day before deleting it, so the lease time in the value, not the item TTL,
/// decides when a crashed holder's lock can be taken over.
fn vanish_lock_lapsed(body: &[u8], now: u64) -> bool {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|lock| lock.get("acquired_at")?.as_u64())
        .is_some_and(|acquired_at| now.saturating_sub(acquired_at) >= VANISH_LOCK_TTL.as_secs())
}

/// Take the account's vanish lock, so two vanish requests for one account never overlap
/// (issue #427). The lock is created add-only on its own key; `false` means another
/// request holds it. A lapsed lock is replaced only by a write conditioned on the
/// generation read, so two requests cannot both take it over.
pub fn acquire_vanish_lock(pubkey: &str) -> Result<bool> {
    let store = open_store()?;
    let key = vanish_lock_key(pubkey);
    let now = unix_now();
    let failed = |error: KVStoreError| {
        BlossomError::MetadataError(format!("Failed to take vanish lock: {error}"))
    };
    match observe_kv(
        KvOperation::InsertAdd,
        store
            .build_insert()
            .mode(InsertMode::Add)
            .time_to_live(VANISH_LOCK_TTL)
            .execute(&key, vanish_lock_value(now)),
    ) {
        Ok(()) => return Ok(true),
        Err(KVStoreError::ItemPreconditionFailed) => {}
        Err(error) => return Err(failed(error)),
    }
    let mut held = match store.lookup(&key) {
        Ok(held) => held,
        // Released or expired since the add lost: the next request takes it.
        Err(KVStoreError::ItemNotFound) => return Ok(false),
        Err(error) => return Err(failed(error)),
    };
    let generation = held.current_generation();
    if !vanish_lock_lapsed(&held.take_body().into_bytes(), now) {
        return Ok(false);
    }
    match observe_kv(
        KvOperation::InsertCas,
        store
            .build_insert()
            .if_generation_match(generation)
            .time_to_live(VANISH_LOCK_TTL)
            .execute(&key, vanish_lock_value(now)),
    ) {
        Ok(()) => Ok(true),
        Err(KVStoreError::ItemPreconditionFailed) => Ok(false),
        Err(error) => Err(failed(error)),
    }
}

/// Release the account's vanish lock. Only its holder calls this, before the lock's TTL
/// can have run out, so it never removes a lock another request took.
pub fn release_vanish_lock(pubkey: &str) -> Result<()> {
    match open_store()?.delete(&vanish_lock_key(pubkey)) {
        Ok(()) | Err(KVStoreError::ItemNotFound) => Ok(()),
        Err(error) => Err(BlossomError::MetadataError(format!(
            "Failed to release vanish lock: {error}"
        ))),
    }
}

/// Clear account-erasure state after the complete operation has succeeded.
pub fn clear_vanish_in_progress(pubkey: &str) -> Result<()> {
    let store = open_store()?;
    match store.delete(&vanish_in_progress_key(pubkey)) {
        Ok(()) | Err(KVStoreError::ItemNotFound) => Ok(()),
        Err(error) => Err(BlossomError::MetadataError(format!(
            "Failed to clear vanish in-progress state: {error}"
        ))),
    }
}

pub fn get_vanish_audit_state(pubkey: &str, initiator: &str) -> Result<Option<VanishAuditState>> {
    let store = open_store()?;
    let key = vanish_audit_key(pubkey, initiator);
    match store.lookup(&key) {
        Ok(mut result) => serde_json::from_str(&result.take_body().into_string())
            .map(Some)
            .map_err(|error| {
                BlossomError::MetadataError(format!(
                    "Failed to parse vanish audit retry state: {error}"
                ))
            }),
        Err(KVStoreError::ItemNotFound) => Ok(None),
        Err(error) => Err(BlossomError::MetadataError(format!(
            "Failed to read vanish audit retry state: {error}"
        ))),
    }
}

fn vanish_audit_state_ttl(state: &VanishAuditState) -> Duration {
    if state.completed_at.is_some() {
        VANISH_AUDIT_COMPLETED_TTL
    } else {
        VANISH_AUDIT_STATE_TTL
    }
}

fn should_refresh_vanish_audit_state(state: &VanishAuditState) -> bool {
    state.completed_at.is_none()
}

pub fn create_vanish_audit_state(
    pubkey: &str,
    initiator: &str,
    state: &VanishAuditState,
) -> Result<bool> {
    let store = open_store()?;
    let key = vanish_audit_key(pubkey, initiator);
    let value = serde_json::to_string(state).map_err(|error| {
        BlossomError::MetadataError(format!(
            "Failed to serialize vanish audit retry state: {error}"
        ))
    })?;
    match store
        .build_insert()
        .mode(InsertMode::Add)
        .time_to_live(VANISH_AUDIT_STATE_TTL)
        .execute(&key, value)
    {
        Ok(()) => Ok(true),
        Err(KVStoreError::ItemPreconditionFailed) => Ok(false),
        Err(error) => Err(BlossomError::MetadataError(format!(
            "Failed to create vanish audit retry state: {error}"
        ))),
    }
}

pub fn mark_vanish_audit_authorized_delivered(
    pubkey: &str,
    initiator: &str,
    operation_id: &str,
) -> Result<Option<VanishAuditState>> {
    const MAX_ATTEMPTS: usize = 3;

    let store = open_store()?;
    let key = vanish_audit_key(pubkey, initiator);
    for _ in 0..MAX_ATTEMPTS {
        let mut result = match store.lookup(&key) {
            Ok(result) => result,
            Err(KVStoreError::ItemNotFound) => return Ok(None),
            Err(error) => {
                return Err(BlossomError::MetadataError(format!(
                    "Failed to load vanish audit authorization state: {error}"
                )))
            }
        };
        let generation = result.current_generation();
        let mut state: VanishAuditState = serde_json::from_str(&result.take_body().into_string())
            .map_err(|error| {
            BlossomError::MetadataError(format!(
                "Invalid vanish audit authorization state: {error}"
            ))
        })?;
        if state.operation_id != operation_id {
            return Ok(None);
        }
        if state.authorized_delivered {
            return Ok(Some(state));
        }

        state.mark_authorized_delivered();
        let value = serde_json::to_string(&state).map_err(|error| {
            BlossomError::MetadataError(format!(
                "Failed to serialize vanish audit authorization state: {error}"
            ))
        })?;
        match store
            .build_insert()
            .if_generation_match(generation)
            .time_to_live(vanish_audit_state_ttl(&state))
            .execute(&key, value)
        {
            Ok(()) => return Ok(Some(state)),
            Err(KVStoreError::ItemPreconditionFailed) => continue,
            Err(error) => {
                return Err(BlossomError::MetadataError(format!(
                    "Failed to mark vanish authorization delivered: {error}"
                )))
            }
        }
    }

    Err(BlossomError::MetadataError(
        "Vanish audit authorization state changed too many times".into(),
    ))
}

pub fn refresh_vanish_audit_state(
    pubkey: &str,
    initiator: &str,
    operation_id: &str,
) -> Result<Option<VanishAuditState>> {
    const MAX_ATTEMPTS: usize = 3;

    let store = open_store()?;
    let key = vanish_audit_key(pubkey, initiator);
    for _ in 0..MAX_ATTEMPTS {
        let mut result = match store.lookup(&key) {
            Ok(result) => result,
            Err(KVStoreError::ItemNotFound) => return Ok(None),
            Err(error) => {
                return Err(BlossomError::MetadataError(format!(
                    "Failed to load vanish audit refresh state: {error}"
                )))
            }
        };
        let generation = result.current_generation();
        let state: VanishAuditState = serde_json::from_str(&result.take_body().into_string())
            .map_err(|error| {
                BlossomError::MetadataError(format!("Invalid vanish audit refresh state: {error}"))
            })?;
        if state.operation_id != operation_id {
            return Ok(None);
        }
        if !should_refresh_vanish_audit_state(&state) {
            return Ok(Some(state));
        }
        let value = serde_json::to_string(&state).map_err(|error| {
            BlossomError::MetadataError(format!(
                "Failed to serialize vanish audit refresh state: {error}"
            ))
        })?;
        match store
            .build_insert()
            .if_generation_match(generation)
            .time_to_live(vanish_audit_state_ttl(&state))
            .execute(&key, value)
        {
            Ok(()) => return Ok(Some(state)),
            Err(KVStoreError::ItemPreconditionFailed) => continue,
            Err(error) => {
                return Err(BlossomError::MetadataError(format!(
                    "Failed to refresh vanish audit state: {error}"
                )))
            }
        }
    }

    Err(BlossomError::MetadataError(
        "Vanish audit refresh state changed too many times".into(),
    ))
}

pub fn claim_vanish_audit_completion(
    pubkey: &str,
    initiator: &str,
    completed_at: String,
) -> Result<Option<VanishAuditState>> {
    const MAX_ATTEMPTS: usize = 3;

    let store = open_store()?;
    let key = vanish_audit_key(pubkey, initiator);
    for _ in 0..MAX_ATTEMPTS {
        let mut result = match store.lookup(&key) {
            Ok(result) => result,
            Err(KVStoreError::ItemNotFound) => return Ok(None),
            Err(error) => {
                return Err(BlossomError::MetadataError(format!(
                    "Failed to load vanish audit completion state: {error}"
                )))
            }
        };
        let generation = result.current_generation();
        let mut state: VanishAuditState = serde_json::from_str(&result.take_body().into_string())
            .map_err(|error| {
            BlossomError::MetadataError(format!("Invalid vanish audit completion state: {error}"))
        })?;
        if state.completed_at.is_some() {
            return Ok(Some(state));
        }

        state.begin_completion(completed_at.clone());
        let value = serde_json::to_string(&state).map_err(|error| {
            BlossomError::MetadataError(format!(
                "Failed to serialize vanish audit completion state: {error}"
            ))
        })?;
        match store
            .build_insert()
            .if_generation_match(generation)
            .time_to_live(VANISH_AUDIT_COMPLETED_TTL)
            .execute(&key, value)
        {
            Ok(()) => return Ok(Some(state)),
            Err(KVStoreError::ItemPreconditionFailed) => continue,
            Err(error) => {
                return Err(BlossomError::MetadataError(format!(
                    "Failed to claim vanish audit completion: {error}"
                )))
            }
        }
    }

    Err(BlossomError::MetadataError(
        "Vanish audit completion state changed too many times".into(),
    ))
}

fn archive_list_key(owner: &str) -> String {
    format!("archive-list:v1:{}", owner.to_lowercase())
}

/// Always include the supplemental index, even after disabling new redirects.
pub fn get_user_blobs(pubkey: &str) -> Result<Vec<String>> {
    merged_user_blobs(pubkey, false)
}

pub(crate) fn get_vanish_blobs(pubkey: &str) -> Result<Vec<String>> {
    merged_user_blobs(pubkey, true)
}

/// Pending purges rotate behind untouched blobs. Scan backwards from the tail
/// in pipelined KV chunks so already-acknowledged erasures — including entries
/// pushed more than 7 positions behind the tail on large-uploader accounts —
/// are promoted in batches up to one call's KV-only finalization cap instead of
/// waiting for a full pass over the account list. Leave the newest retry
/// (`hashes[len - 1]`) alone so a failed finalization cannot immediately put
/// itself back at the front.
///
/// This is only a scheduling hint. The normal wave still checks ownership,
/// derived audio, physical absence and the purge acknowledgement.
const VANISH_RETRY_PROMOTE_LIMIT: usize = crate::VANISH_PHASED_KV_ONLY_WAVES_PER_EXECUTION;
const VANISH_RETRY_PROBE_CHUNK: usize = 20;
const VANISH_RETRY_MAX_PROBES: usize = 200;

fn prioritize_vanish_retries(
    hashes: &mut [String],
    mut ready_batch: impl FnMut(&[String]) -> Vec<bool>,
    mut ready_single: impl FnMut(&str) -> bool,
    audio: impl Fn(&str) -> Result<Option<String>>,
) {
    if hashes.len() <= 2 {
        return;
    }
    let end = hashes.len() - 1;
    let start = end.saturating_sub(VANISH_RETRY_MAX_PROBES);
    let mut promoted_indices = Vec::with_capacity(VANISH_RETRY_PROMOTE_LIMIT);
    let mut chunk_end = end;
    while chunk_end > start && promoted_indices.len() < VANISH_RETRY_PROMOTE_LIMIT {
        let chunk_start = chunk_end
            .saturating_sub(VANISH_RETRY_PROBE_CHUNK)
            .max(start);
        let ready = ready_batch(&hashes[chunk_start..chunk_end]);
        for (offset, is_ready) in ready
            .into_iter()
            .take(chunk_end - chunk_start)
            .enumerate()
        {
            if !is_ready {
                continue;
            }
            let idx = chunk_start + offset;
            // Two acknowledged sources with unfinished audio could otherwise
            // alternate forever, consuming the sole physical wave on every call.
            match audio(&hashes[idx]) {
                Ok(None) => {}
                Ok(Some(hash)) if ready_single(&hash) => {}
                _ => continue,
            }
            promoted_indices.push(idx);
            if promoted_indices.len() >= VANISH_RETRY_PROMOTE_LIMIT {
                break;
            }
        }
        chunk_end = chunk_start;
    }
    if promoted_indices.is_empty() {
        return;
    }
    promoted_indices.sort_unstable();
    let mut is_promoted = vec![false; end];
    for idx in &promoted_indices {
        is_promoted[*idx] = true;
    }
    let mut promoted = Vec::with_capacity(promoted_indices.len());
    let mut rest = Vec::with_capacity(end - promoted_indices.len());
    for (idx, slot) in hashes[..end].iter_mut().enumerate() {
        let hash = std::mem::take(slot);
        if is_promoted[idx] {
            promoted.push(hash);
        } else {
            rest.push(hash);
        }
    }
    for (slot, hash) in hashes[..end]
        .iter_mut()
        .zip(promoted.into_iter().chain(rest))
    {
        *slot = hash;
    }
}

fn merged_user_blobs(pubkey: &str, erasing: bool) -> Result<Vec<String>> {
    let mut hashes = read_user_list(&format!("{LIST_PREFIX}{}", pubkey.to_lowercase()))?;
    let mut extra = read_user_list(&archive_list_key(pubkey))?;
    if erasing && !hashes.is_empty() && !extra.is_empty() {
        // A physical erasure pass may process just one hash. Alternate the
        // leading list under the account lock so retries cannot starve its
        // sibling. This short-lived hint carries no authority or hash list.
        let key = format!("vanish-turn:v1:{}", hex::encode(Sha256::digest(pubkey.to_lowercase())));
        let store = open_store()?;
        let extra_first = match store.lookup(&key) {
            Ok(mut value) => value.take_body().into_string() == "extra",
            Err(KVStoreError::ItemNotFound) => false,
            Err(e) => return Err(BlossomError::MetadataError(e.to_string())),
        };
        if extra_first {
            std::mem::swap(&mut hashes, &mut extra);
        }
        store.build_insert().time_to_live(Duration::from_secs(86400))
            .execute(&key, if extra_first { "primary" } else { "extra" })
            .map_err(|e| BlossomError::MetadataError(e.to_string()))?;
    }
    if erasing
        && (crate::storage::b2_replica_enabled() || crate::storage::cdn_invalidation_configured())
    {
        // Respect the alternating list turn. Archive-only accounts have no primary list.
        let leading = if hashes.is_empty() {
            &mut extra
        } else {
            &mut hashes
        };
        prioritize_vanish_retries(
            leading,
            crate::storage::vanish_complete_batch,
            crate::storage::vanish_complete,
            |hash| {
                get_audio_mapping(hash).map(|mapping| mapping.map(|audio| audio.audio_sha256))
            },
        );
    }
    hashes.extend(extra);
    let mut seen = HashSet::new();
    hashes.retain(|hash| seen.insert(hash.to_ascii_lowercase()));
    Ok(hashes)
}

fn read_user_list(key: &str) -> Result<Vec<String>> {
    let store = open_store()?;
    match store.lookup(key) {
        Ok(mut lookup_result) => {
            let body = lookup_result.take_body().into_string();

            let hashes: Vec<String> = serde_json::from_str(&body)
                .map_err(|e| BlossomError::MetadataError(format!("Failed to parse list: {}", e)))?;

            Ok(hashes)
        }
        Err(KVStoreError::ItemNotFound) => Ok(Vec::new()),
        Err(e) => Err(BlossomError::MetadataError(format!(
            "Failed to lookup list: {}",
            e
        ))),
    }
}

/// Add a blob hash to user's list with retry for concurrent writes
pub fn add_to_user_list(pubkey: &str, hash: &str) -> Result<()> {
    let hash_lower = hash.to_lowercase();
    let key = format!("{}{}", LIST_PREFIX, pubkey.to_lowercase());
    update_json_conditionally(&key, 5, "user list update", |current| {
        let mut hashes: Vec<String> = current.unwrap_or_default();
        if hashes
            .iter()
            .any(|entry| entry.eq_ignore_ascii_case(&hash_lower))
        {
            return Ok(ConditionalJsonMutation::Complete(()));
        }
        hashes.push(hash_lower.clone());
        Ok(ConditionalJsonMutation::Write {
            value: hashes,
            result: (),
            time_to_live: None,
        })
    })
}

/// Coalesce archive admissions for a creator into one generation-conditional write.
#[cfg(test)]
pub(crate) fn add_archive_user_hashes(owner: &str, hashes: &[String]) -> Result<()> {
    add_archive_user_hashes_observing(owner, hashes, &[], &mut Default::default()).map(|_| ())
}

#[cfg(test)]
thread_local! {
    static ARCHIVE_OWNER_LIST_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static REJECT_PRIMARY_LIST_CAS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn archive_owner_list_call_count() -> usize {
    ARCHIVE_OWNER_LIST_CALLS.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(crate) fn reset_archive_owner_list_call_count() {
    ARCHIVE_OWNER_LIST_CALLS.with(|count| count.set(0));
}

/// Like [`add_archive_user_hashes`], and also returns which hashes from
/// `observe_present` are present in the observed owner index so a
/// multi-item batch can skip redundant lookups for sibling items of the same owner.
pub(crate) fn add_archive_user_hashes_observing(
    owner: &str,
    hashes: &[String],
    observe_present: &[String],
    denials: &mut crate::archive_import::BatchDenials,
) -> Result<Vec<String>> {
    #[cfg(test)]
    ARCHIVE_OWNER_LIST_CALLS.with(|count| count.set(count.get().saturating_add(1)));
    let key = format!("{LIST_PREFIX}{}", owner.to_lowercase());
    with_json_store_io(
        &key,
        "archive user list",
        JsonRead::EdgeFirst,
        Some("archive_owner_list"),
        None,
        |lookup, write, _| {
            #[cfg(test)]
            if REJECT_PRIMARY_LIST_CAS.with(std::cell::Cell::get) {
                return update_archive_list(owner, hashes, observe_present, &key, denials, lookup, &mut |_, _, _| Ok(false));
            }
            update_archive_list(owner, hashes, observe_present, &key, denials, lookup, write)
        },
    )?
}

// Preserve typed policy failures as mutation results. Only storage/CAS errors
// belong to the outer retry loop and its primary-key conflict diagnostics.
fn update_archive_list(
    owner: &str,
    hashes: &[String],
    observe_present: &[String],
    key: &str,
    denials: &mut crate::archive_import::BatchDenials,
    lookup: &mut JsonLookup<'_>,
    write: &mut JsonWrite<'_>,
) -> std::result::Result<Result<Vec<String>>, String> {
    blossom_core::conditional_update::update_json_conditionally_or_redirect(
        5,
        "archive user list",
        archive_list_mutation(owner, hashes, observe_present),
        lookup,
        write,
        |rejected| {
            let exhausted = || "archive user list changed too many times".to_string();
            let confirmed = crate::kv_origin::required_lookup(key)
                .map_err(|e| e.to_string())?
                .filter(|entry| entry.generation == rejected)
                .ok_or_else(exhausted)?;
            let list = serde_json::from_slice(&confirmed.body).map_err(|_| exhausted())?;
            if let ConditionalJsonMutation::Complete(present) =
                archive_list_mutation(owner, hashes, observe_present)(Some(list))?
            {
                return Ok(present);
            }
            // Never copy the primary snapshot or claim siblings seen only there.
            // Recheck policy after observing each supplemental generation.
            Ok(update_json_conditionally(
                &archive_list_key(owner),
                5,
                "archive supplemental list",
                |current| {
                    // Other observed hashes have not passed the origin policy check.
                    let observed: Vec<_> = observe_present.iter()
                        .filter(|hash| hashes.contains(hash)).cloned().collect();
                    let mutation = archive_list_mutation(owner, hashes, &observed)(current)?;
                    if matches!(mutation, ConditionalJsonMutation::Complete(Err(_))) {
                        return Ok(mutation);
                    }
                    if matches!(mutation, ConditionalJsonMutation::Write { .. })
                        && !crate::storage::get_config("archive_list_redirect_enabled")
                            .is_ok_and(|v| v == "true")
                    {
                        return Err(exhausted());
                    }
                    if let Err(error) = crate::archive_import::owners_allowed_at_origin(
                        hashes.iter().map(String::as_str), owner, denials,
                    ) {
                        return Ok(ConditionalJsonMutation::Complete(Err(error)));
                    }
                    Ok(mutation)
                },
            )
            .and_then(std::convert::identity))
        },
    )
}

fn archive_list_mutation<'a>(
    owner: &'a str,
    hashes: &'a [String],
    observe_present: &'a [String],
) -> impl FnMut(Option<Vec<String>>) -> std::result::Result<
    ConditionalJsonMutation<Vec<String>, Result<Vec<String>>>, String,
> + 'a {
    move |current: Option<Vec<String>>| {
        let mut list: Vec<String> = current.unwrap_or_default();
        let before = list.len();
        for hash in hashes {
            if let Err(error) = crate::archive_import::owner_allowed(hash, owner) {
                return Ok(ConditionalJsonMutation::Complete(Err(error)));
            }
            if !list.contains(hash) {
                list.push(hash.clone());
            }
        }
        let present: Vec<String> = observe_present
            .iter()
            .filter(|hash| list.contains(hash))
            .cloned()
            .collect();
        if list.len() == before {
            return Ok(ConditionalJsonMutation::Complete(Ok(present)));
        }
        Ok(ConditionalJsonMutation::Write {
            value: list,
            result: Ok(present),
            time_to_live: None,
        })
    }
}

/// Remove a blob hash from user's list with retry for concurrent writes
pub fn remove_from_user_list(pubkey: &str, hash: &str) -> Result<()> {
    let hash_lower = hash.to_lowercase();
    for key in user_list_keys(pubkey) {
        remove_from_list(&key, &hash_lower)?;
    }
    Ok(())
}

fn user_list_keys(owner: &str) -> [String; 2] {
    [archive_list_key(owner), format!("{LIST_PREFIX}{}", owner.to_lowercase())]
}

fn remove_from_list(key: &str, hash_lower: &str) -> Result<()> {
    update_json_conditionally(key, 5, "user list removal", |current| {
        let mut hashes: Vec<String> = current.unwrap_or_default();
        // A removal also fences an add prepared while this entry was absent.
        hashes.retain(|entry| !entry.eq_ignore_ascii_case(hash_lower));
        Ok(ConditionalJsonMutation::Write {
            value: hashes,
            result: (),
            time_to_live: None,
        })
    })
}

fn rotate_hashes_to_end(hashes: &mut Vec<String>, retry_hashes: &HashSet<String>) {
    let (mut ready, retry): (Vec<_>, Vec<_>) = hashes
        .drain(..)
        .partition(|hash| !retry_hashes.contains(&hash.to_lowercase()));
    ready.extend(retry);
    *hashes = ready;
}

fn apply_vanish_user_list_update(
    hashes: &mut Vec<String>,
    removals: &[String],
    retry_hashes: &[String],
) {
    let removals: HashSet<String> = removals.iter().map(|hash| hash.to_lowercase()).collect();
    hashes.retain(|hash| !removals.contains(&hash.to_lowercase()));

    let retry_hashes: HashSet<String> = retry_hashes
        .iter()
        .map(|hash| hash.to_lowercase())
        .collect();
    rotate_hashes_to_end(hashes, &retry_hashes);
}

/// Remove completed entries and rotate failed entries with one conditional write.
pub fn update_user_list_for_vanish(
    pubkey: &str,
    removals: &[String],
    retry_hashes: &[String],
) -> Result<bool> {
    let mut empty = true;
    for key in user_list_keys(pubkey) {
        empty &= update_fenced_list(pubkey, &key, vanish_user_list_mutation(removals, retry_hashes))?;
    }
    Ok(empty)
}

pub(crate) fn fence_user_lists(pubkey: &str) -> Result<()> {
    for key in user_list_keys(pubkey) {
        update_fenced_list(pubkey, &key, |current| {
            Ok(ConditionalJsonMutation::Write {
                value: current.unwrap_or_default(),
                result: (),
                time_to_live: None,
            })
        })?;
    }
    Ok(())
}

fn update_fenced_list<R>(
    pubkey: &str,
    key: &str,
    mutate: impl FnMut(Option<Vec<String>>) -> std::result::Result<
        ConditionalJsonMutation<Vec<String>, R>, String,
    >,
) -> Result<R> {
    let permits_overwrite = |_: Option<&str>| {
        vanish_list_fallback_permitted(vanish_marker_since_at_origin(pubkey), unix_now())
    };
    update_json_conditionally_with_stale_generation_fallback(
        key,
        5,
        "list for vanish update",
        StaleFallbackPolicy {
            route: "vanish_list",
            permits_overwrite: &permits_overwrite,
        },
        mutate,
    )
}

fn vanish_user_list_mutation<'a>(
    removals: &'a [String],
    retry_hashes: &'a [String],
) -> impl FnMut(
    Option<Vec<String>>,
) -> std::result::Result<ConditionalJsonMutation<Vec<String>, bool>, String>
       + 'a {
    move |current| {
        let mut hashes = current.unwrap_or_default();
        let original = hashes.clone();
        apply_vanish_user_list_update(&mut hashes, removals, retry_hashes);
        if hashes == original && !hashes.is_empty() {
            return Ok(ConditionalJsonMutation::Complete(false));
        }
        let list_empty = hashes.is_empty();
        Ok(ConditionalJsonMutation::Write {
            value: hashes,
            result: list_empty,
            // Retain an empty generation fence; deleting/expiring the key would
            // let a delayed add-only import recreate an erased creator's list.
            // The stale-generation fallback overwrites in place, so the key stays.
            time_to_live: None,
        })
    }
}

/// Outcome of a conditional moderation status update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConditionalStatusUpdate {
    Updated { old_status: BlobStatus },
    Conflict { current_status: BlobStatus },
}

/// Update blob status (for moderation)
pub fn update_blob_status(hash: &str, status: BlobStatus) -> Result<()> {
    let _ = update_blob_status_conditional(hash, status, None)?;
    Ok(())
}

/// Update blob status against an uncached KV read inside a generation-conditional
/// CAS loop (`JsonRead::EdgeFirst`), refusing the write without modifying metadata
/// or scheduling cache purges if `expected` is provided and does not contain the
/// blob's current status. On a lost CAS write against a stale edge copy, the loop
/// re-reads from KV origin when configured and re-evaluates `expected`.
pub fn update_blob_status_conditional(
    hash: &str,
    status: BlobStatus,
    expected: Option<&[BlobStatus]>,
) -> Result<ConditionalStatusUpdate> {
    if crate::b2_cdn_purge::configured() {
        let current = get_blob_metadata_uncached(hash)?
            .ok_or_else(|| BlossomError::NotFound("Blob not found".into()))?;
        if let Some(allowed) = expected {
            if !allowed.contains(&current.status) {
                return Ok(ConditionalStatusUpdate::Conflict {
                    current_status: current.status,
                });
            }
        }
    }

    let outcome = with_policy_purge_intent(hash, || {
        let key = format!("{}{}", BLOB_PREFIX, hash.to_lowercase());
        with_json_store_io(
            &key,
            "blob status update",
            JsonRead::EdgeFirst,
            None,
            None,
            |lookup, write, _| {
                update_blob_status_conditional_with_io(status, expected, lookup, write)
            },
        )?
    })?;

    if matches!(outcome, ConditionalStatusUpdate::Updated { .. }) {
        if let Err(error) = invalidate_metadata_cache_everywhere(hash) {
            eprintln!("[METADATA] {error}");
        }
        invalidate_metadata_cache(hash);
    }
    Ok(outcome)
}

pub(crate) fn update_blob_status_conditional_with_io(
    status: BlobStatus,
    expected: Option<&[BlobStatus]>,
    lookup: &mut JsonLookup<'_>,
    write: &mut JsonWrite<'_>,
) -> std::result::Result<Result<ConditionalStatusUpdate>, String> {
    update_json_conditionally_with_io(
        8,
        "blob status update",
        |current: Option<Option<BlobMetadata>>| {
            let Some(Some(mut metadata)) = current else {
                return Ok(ConditionalJsonMutation::Complete(Err(
                    BlossomError::NotFound("Blob not found".into()),
                )));
            };
            let old_status = metadata.status;

            if let Some(allowed) = expected {
                if !allowed.contains(&old_status) {
                    return Ok(ConditionalJsonMutation::Complete(Ok(
                        ConditionalStatusUpdate::Conflict {
                            current_status: old_status,
                        },
                    )));
                }
            }

            metadata.status = status;
            Ok(ConditionalJsonMutation::Write {
                value: Some(metadata),
                result: Ok(ConditionalStatusUpdate::Updated { old_status }),
                time_to_live: None,
            })
        },
        lookup,
        write,
    )
}

/// Update transcode status for a video blob
pub fn update_transcode_status(hash: &str, status: crate::blossom::TranscodeStatus) -> Result<()> {
    let generation = edge_transcode_status_generation(status);
    update_transcode_status_with_metadata(
        hash,
        status,
        None,
        None,
        TranscodeMetadataUpdate {
            generation,
            ..TranscodeMetadataUpdate::default()
        },
    )?;
    Ok(())
}

const TRANSCODE_ADMISSION_OPERATION: &str = "transcode admission";
pub(crate) const TRANSCODE_ADMISSION_ORIGIN_BUDGET_ERROR: &str =
    "transcode admission origin read budget unavailable";
const TRANSCODE_ABANDONED_LOCK_DEFER_ERROR: &str =
    "abandoned transcode lock holder has not settled; retry";
const TRANSCODE_UNCERTAIN_INLINE_DEFER_ERROR: &str =
    "recent uncertain inline transcode write has not settled; retry";

/// Record admission only while the status observed before dispatch is unchanged.
/// A fast worker callback must not be overwritten by its slower admission response.
pub(crate) fn mark_transcode_admitted(before: &BlobMetadata) -> Result<()> {
    let overlay_flag = transcode_overlay_writes_enabled();
    let can_origin = crate::kv_origin::can_read_origin();
    let origin_readable = crate::kv_origin::origin_readable();
    if overlay_flag && !can_origin {
        // Return a dedicated error so durable queue-acknowledged admissions treat
        // budget exhaustion as advisory (preserving 202 + duplicate suppression)
        // while legacy unacknowledged dispatches still fail retryably without caching.
        return Err(BlossomError::MetadataError(
            TRANSCODE_ADMISSION_ORIGIN_BUDGET_ERROR.into(),
        ));
    }
    let store = open_store()?;
    let mut lock = TranscodeWriteLock::acquire(&store, &before.sha256)?.ok_or_else(|| {
        BlossomError::MetadataError(format!("{TRANSCODE_ADMISSION_OPERATION} changed too many times"))
    })?;
    match decide_transcode_write_target(&before.sha256, &lock, can_origin)? {
        TranscodeWriteTarget::Inline => {
            let key = format!("{BLOB_PREFIX}{}", before.sha256.to_lowercase());
            let wrote = match with_json_store_io(
                &key,
                TRANSCODE_ADMISSION_OPERATION,
                JsonRead::EdgeFirst,
                Some("transcode_admission"),
                None,
                |lookup, write, _| mark_transcode_admitted_inline_with_io(before, lookup, write),
            ) {
                Ok(wrote) => wrote,
                Err(error) => {
                    if is_uncertain_kv_write_error(&error) {
                        lock.mark_uncertain_inline_write();
                    }
                    return Err(error);
                }
            };
            if wrote {
                lock.mark_inline_committed(
                    before.transcode_generation,
                    Some(crate::blossom::TranscodeStatus::Processing),
                    Some(before.transcode_attempt_count),
                );
            }
            invalidate_metadata_cache(&before.sha256);
            Ok(())
        }
        TranscodeWriteTarget::Overlay { expect_existing } => {
            if !can_origin {
                return Err(BlossomError::MetadataError(
                    TRANSCODE_ADMISSION_ORIGIN_BUDGET_ERROR.into(),
                ));
            }
            if !expect_existing && lock.blocks_new_overlay_migration(unix_now()) {
                return Err(BlossomError::MetadataError(format!(
                    "{TRANSCODE_ADMISSION_OPERATION} changed too many times"
                )));
            }
            let Some(base_blob) = get_base_blob_metadata_origin_preferred(&before.sha256)? else {
                return Ok(());
            };
            if !expect_existing && lock.base_lags_recent_inline_commit(&base_blob) {
                return Err(BlossomError::MetadataError(format!(
                    "{TRANSCODE_ADMISSION_OPERATION} changed too many times"
                )));
            }
            let base = TranscodeState::from_blob(&base_blob);
            let key = transcode_status_key(&before.sha256);
            let min_write_seq = lock.prev_last_write_seq;
            let written_seq = std::cell::Cell::new(0u64);
            let read_mode = if expect_existing && origin_readable {
                JsonRead::OriginPreferred
            } else {
                JsonRead::EdgeFirst
            };
            let wrote = match with_json_store_io(
                &key,
                TRANSCODE_ADMISSION_OPERATION,
                read_mode,
                Some("transcode_admission"),
                None,
                |lookup, write, _| {
                    mark_transcode_admitted_with_state_tracked(
                        before,
                        &base,
                        expect_existing,
                        min_write_seq,
                        &written_seq,
                        lookup,
                        write,
                    )
                },
            ) {
                Ok(wrote) => wrote,
                Err(error) => {
                    if is_uncertain_kv_write_error(&error) {
                        if expect_existing {
                            lock.mark_uncertain_overlay_update(
                                before.transcode_generation,
                                written_seq.get(),
                            );
                        } else {
                            lock.mark_uncertain_overlay_create(
                                before.transcode_generation,
                                written_seq.get(),
                            );
                        }
                    }
                    return Err(error);
                }
            };
            if wrote {
                lock.mark_overlay_committed(before.transcode_generation, written_seq.get());
            }
            invalidate_metadata_cache(&before.sha256);
            Ok(())
        }
    }
}

fn mark_transcode_admitted_inline_with_io<L, W>(
    before: &BlobMetadata,
    lookup: L,
    write: W,
) -> std::result::Result<bool, String>
where
    L: FnMut() -> std::result::Result<Option<(String, u64)>, String>,
    W: FnMut(String, Option<u64>, Option<Duration>) -> std::result::Result<bool, String>,
{
    update_json_conditionally_with_io(
        5,
        TRANSCODE_ADMISSION_OPERATION,
        |current: Option<Option<BlobMetadata>>| {
            let Some(Some(mut current)) = current else {
                return Ok(ConditionalJsonMutation::Complete(false));
            };
            if current.transcode_status != before.transcode_status
                || current.transcode_generation != before.transcode_generation
                || current.transcode_last_attempt_at != before.transcode_last_attempt_at
                || current.transcode_attempt_count != before.transcode_attempt_count
                || current.transcode_retry_after != before.transcode_retry_after
                || current.transcode_terminal != before.transcode_terminal
            {
                return Ok(ConditionalJsonMutation::Complete(false));
            }
            current.transcode_status = Some(crate::blossom::TranscodeStatus::Processing);
            Ok(ConditionalJsonMutation::Write {
                value: Some(current),
                result: true,
                time_to_live: None,
            })
        },
        lookup,
        write,
    )
}

#[cfg(test)]
pub(crate) fn mark_transcode_admitted_with_io<L, W>(
    before: &BlobMetadata,
    lookup: L,
    write: W,
) -> std::result::Result<(), String>
where
    L: FnMut() -> std::result::Result<Option<(String, u64)>, String>,
    W: FnMut(String, Option<u64>, Option<Duration>) -> std::result::Result<bool, String>,
{
    let base = TranscodeState::from_blob(before);
    let written_seq = std::cell::Cell::new(0u64);
    mark_transcode_admitted_with_state_tracked(
        before,
        &base,
        false,
        0,
        &written_seq,
        lookup,
        write,
    )
    .map(|_| ())
}

fn mark_transcode_admitted_with_state_tracked<L, W>(
    before: &BlobMetadata,
    base: &TranscodeState,
    expect_existing: bool,
    min_write_seq: u64,
    written_seq: &std::cell::Cell<u64>,
    lookup: L,
    write: W,
) -> std::result::Result<bool, String>
where
    L: FnMut() -> std::result::Result<Option<(String, u64)>, String>,
    W: FnMut(String, Option<u64>, Option<Duration>) -> std::result::Result<bool, String>,
{
    update_json_conditionally_with_io(
        5,
        TRANSCODE_ADMISSION_OPERATION,
        |current: Option<Option<TranscodeState>>| {
            let mut current = match current {
                Some(None) => return Ok(ConditionalJsonMutation::Complete(false)),
                Some(Some(existing)) => {
                    if base.transcode_generation > existing.transcode_generation {
                        let mut adopted = base.clone();
                        adopted.write_seq = existing.write_seq;
                        adopted
                    } else {
                        existing
                    }
                }
                None if expect_existing => {
                    return Err(format!(
                        "{TRANSCODE_ADMISSION_OPERATION} changed too many times"
                    ));
                }
                None => base.clone(),
            };
            if current.transcode_status != before.transcode_status
                || current.transcode_generation != before.transcode_generation
                || current.transcode_last_attempt_at != before.transcode_last_attempt_at
                || current.transcode_attempt_count != before.transcode_attempt_count
                || current.transcode_retry_after != before.transcode_retry_after
                || current.transcode_terminal != before.transcode_terminal
            {
                return Ok(ConditionalJsonMutation::Complete(false));
            }
            current.transcode_status = Some(crate::blossom::TranscodeStatus::Processing);
            let next_seq = current.write_seq.max(min_write_seq).saturating_add(1);
            current.write_seq = next_seq;
            written_seq.set(next_seq);
            Ok(ConditionalJsonMutation::Write {
                value: Some(current),
                result: true,
                time_to_live: None,
            })
        },
        lookup,
        write,
    )
}

/// Returns true when `mark_transcode_admitted` failed solely due to CAS retry
/// exhaustion (five consecutive precondition failures while transcode fields
/// stayed unchanged, such as stale edge KV generations or concurrent writes to
/// other metadata fields).
pub(crate) fn is_transcode_admission_cas_conflict(error: &BlossomError) -> bool {
    matches!(
        error,
        BlossomError::MetadataError(message)
            if message.strip_suffix(" changed too many times")
                == Some(TRANSCODE_ADMISSION_OPERATION)
    )
}

/// Returns true when `mark_transcode_admitted` hit a condition that is advisory
/// once a durable queue acknowledgment exists (CAS retry exhaustion, spent
/// secret-store budget for origin base seeding, or lock deferral windows).
pub(crate) fn is_transcode_admission_advisory_skip(error: &BlossomError) -> bool {
    is_transcode_admission_cas_conflict(error)
        || matches!(
            error,
            BlossomError::MetadataError(message)
                if message == TRANSCODE_ADMISSION_ORIGIN_BUDGET_ERROR
                    || message == TRANSCODE_ABANDONED_LOCK_DEFER_ERROR
                    || message == TRANSCODE_UNCERTAIN_INLINE_DEFER_ERROR
        )
}

/// Additional metadata recorded alongside transcode status updates.
#[derive(Debug, Clone, Default)]
pub struct TranscodeMetadataUpdate {
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub last_attempt_at: Option<String>,
    pub retry_after: Option<u64>,
    pub terminal: Option<bool>,
    pub increment_attempt_count: bool,
    pub generation: Option<u64>,
    pub require_generation_after_versioned: bool,
    pub malformed_generation: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusUpdateOutcome {
    Applied,
    StaleGeneration {
        incoming: Option<u64>,
        stored: Option<u64>,
    },
    DuplicateGeneration {
        incoming: Option<u64>,
        stored: Option<u64>,
    },
    MissingGeneration {
        stored: Option<u64>,
    },
    MalformedGeneration {
        stored: Option<u64>,
    },
    /// A non-authoritative pre-lock or capacity-backpressure failure
    /// (`transcription_queue_full`, `lock_failed`, `lock_lease_expired`) was
    /// ignored because the transcript is already `Complete` or terminally `Failed`.
    IgnoredNonAuthoritative {
        incoming: Option<u64>,
        stored: Option<u64>,
    },
    /// A `Pending` or `Processing` update was deferred because the blob is
    /// currently fenced behind an active `transcript_retry_after` deadline
    /// (for example a preserved GCS lock lease after an ambiguous PUT).
    DeferredActiveRetryFence {
        retry_after: u64,
    },
}

fn stale_generation(incoming: Option<u64>, stored: Option<u64>) -> bool {
    matches!((incoming, stored), (Some(incoming), Some(stored)) if incoming < stored)
}

fn transcode_status_event_sequence(status: crate::blossom::TranscodeStatus) -> u64 {
    match status {
        crate::blossom::TranscodeStatus::Pending | crate::blossom::TranscodeStatus::Processing => 0,
        crate::blossom::TranscodeStatus::Complete | crate::blossom::TranscodeStatus::Failed => 1,
    }
}

fn transcript_status_event_sequence(status: crate::blossom::TranscriptStatus) -> u64 {
    match status {
        crate::blossom::TranscriptStatus::Pending
        | crate::blossom::TranscriptStatus::Processing => 0,
        crate::blossom::TranscriptStatus::Complete | crate::blossom::TranscriptStatus::Failed => 1,
    }
}

fn status_generation_from_ms(timestamp_ms: u64, event_sequence: u64) -> u64 {
    timestamp_ms
        .checked_mul(10)
        .and_then(|base| base.checked_add(event_sequence))
        .unwrap_or(u64::MAX)
}

fn current_generation_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

/// Generation for an edge-originated transcode status write, if it deserves one.
///
/// Only terminal states are stamped. A `processing` write records that the edge
/// asked for work, not that any happened, and its timestamp is the moment of the
/// write rather than the start of an attempt. Stamping it lets a re-trigger that
/// does no work outrank the attempt that actually finishes, because the winning
/// attempt's terminal generation is anchored to its earlier start.
fn edge_transcode_status_generation(status: crate::blossom::TranscodeStatus) -> Option<u64> {
    match status {
        crate::blossom::TranscodeStatus::Pending | crate::blossom::TranscodeStatus::Processing => {
            None
        }
        crate::blossom::TranscodeStatus::Complete | crate::blossom::TranscodeStatus::Failed => {
            Some(status_generation_from_ms(
                current_generation_ms(),
                transcode_status_event_sequence(status),
            ))
        }
    }
}

/// Generation for an edge-originated transcript status write, if it deserves one.
///
/// See [`edge_transcode_status_generation`] for why non-terminal writes are not
/// stamped.
pub fn edge_transcript_status_generation(status: crate::blossom::TranscriptStatus) -> Option<u64> {
    match status {
        crate::blossom::TranscriptStatus::Pending
        | crate::blossom::TranscriptStatus::Processing => None,
        crate::blossom::TranscriptStatus::Complete | crate::blossom::TranscriptStatus::Failed => {
            Some(status_generation_from_ms(
                current_generation_ms(),
                transcript_status_event_sequence(status),
            ))
        }
    }
}

fn duplicate_generation(incoming: Option<u64>, stored: Option<u64>) -> bool {
    matches!((incoming, stored), (Some(incoming), Some(stored)) if incoming == stored)
}

fn generation_rejection(
    incoming: Option<u64>,
    stored: Option<u64>,
    require_generation_after_versioned: bool,
    malformed_generation: bool,
) -> Option<StatusUpdateOutcome> {
    if malformed_generation {
        return Some(StatusUpdateOutcome::MalformedGeneration { stored });
    }
    if require_generation_after_versioned && incoming.is_none() && stored.is_some() {
        return Some(StatusUpdateOutcome::MissingGeneration { stored });
    }
    if stale_generation(incoming, stored) {
        return Some(StatusUpdateOutcome::StaleGeneration { incoming, stored });
    }
    if duplicate_generation(incoming, stored) {
        return Some(StatusUpdateOutcome::DuplicateGeneration { incoming, stored });
    }
    None
}

/// Update transcode status and associated failure metadata for a video blob.
///
/// Acquires `TranscodeWriteLock` before choosing inline vs overlay storage so
/// overlapping flag-off and flag-on POPs during a config flip cannot race across
/// `blob:<hash>` and `transcode:v1:<hash>`. When `transcode_overlay_writes_enabled=true`
/// (or the hash has already migrated to `transcode:v1:<hash>`), writes target the
/// overlay with the bounded stale-generation fallback (issue #427). Otherwise,
/// updates stay inline on `blob:<hash>`.
pub fn update_transcode_status_with_metadata(
    hash: &str,
    status: crate::blossom::TranscodeStatus,
    new_size: Option<u64>,
    dim: Option<String>,
    update: TranscodeMetadataUpdate,
) -> Result<StatusUpdateOutcome> {
    let store = open_store()?;
    let mut lock = TranscodeWriteLock::acquire(&store, hash)?.ok_or_else(|| {
        BlossomError::MetadataError("transcode status changed too many times".into())
    })?;
    let can_origin = crate::kv_origin::can_read_origin();
    let origin_readable = crate::kv_origin::origin_readable();
    let result = execute_transcode_status_update_with_io(
        transcode_overlay_writes_enabled(),
        can_origin,
        unix_now(),
        &mut lock,
        || transcode_overlay_exists_on_edge(hash),
        || transcode_overlay_exists_at_origin(hash),
        |written_inline| {
            update_transcode_status_inline(
                hash,
                status,
                new_size,
                dim.clone(),
                update.clone(),
                written_inline,
            )
        },
        || get_base_blob_metadata_origin_preferred(hash),
        |base, expect_existing, min_write_seq, lock, written_generation, written_seq| {
            let key = transcode_status_key(hash);
            let read_mode = if expect_existing && origin_readable {
                JsonRead::OriginPreferred
            } else {
                JsonRead::EdgeFirst
            };
            // TODO(#427): remove stale-generation fallback once the Fastly support case on
            // generation-conditional write failures for existing KV items is resolved.
            let permits_overwrite = |confirmed_body: Option<&str>| {
                permits_transcode_stale_fallback(lock, unix_now(), confirmed_body, || {
                    blob_exists_at_origin(hash)
                })
            };
            with_json_store_io(
                &key,
                "transcode status",
                read_mode,
                Some("transcode_status"),
                Some(StaleFallbackPolicy {
                    route: "transcode_status",
                    permits_overwrite: &permits_overwrite,
                }),
                |lookup, write, fallback| {
                    update_transcode_status_with_io_tracked(
                        base,
                        status,
                        new_size,
                        dim.clone(),
                        update.clone(),
                        expect_existing,
                        min_write_seq,
                        lookup,
                        write,
                        fallback,
                        written_generation,
                        written_seq,
                    )
                },
            )
        },
    )?;
    invalidate_metadata_cache(hash);
    Ok(result)
}

#[derive(Debug, Clone, Copy, Default)]
struct InlineCommitSummary {
    generation: Option<u64>,
    status: Option<crate::blossom::TranscodeStatus>,
    attempt_count: u32,
}

#[allow(clippy::too_many_arguments)]
fn execute_transcode_status_update_with_io(
    overlay_flag: bool,
    allow_origin_read: bool,
    now: u64,
    lock: &mut TranscodeWriteLock,
    edge_overlay_exists: impl FnMut() -> Result<bool>,
    origin_overlay_exists: impl FnMut() -> Result<Option<bool>>,
    run_inline: impl FnOnce(
        &std::cell::Cell<Option<InlineCommitSummary>>,
    ) -> Result<Option<StatusUpdateOutcome>>,
    load_base: impl FnOnce() -> Result<Option<BlobMetadata>>,
    run_overlay: impl FnOnce(
        &TranscodeState,
        bool,
        u64,
        &TranscodeWriteLock,
        &std::cell::Cell<Option<Option<u64>>>,
        &std::cell::Cell<u64>,
    ) -> Result<Option<StatusUpdateOutcome>>,
) -> Result<StatusUpdateOutcome> {
    match decide_transcode_write_target_with_io(
        overlay_flag,
        lock.overlay_migrated(),
        lock.uncertain_overlay_create(),
        lock.abandoned_guard_active(now),
        allow_origin_read,
        edge_overlay_exists,
        origin_overlay_exists,
    )? {
        TranscodeWriteTarget::Inline => {
            let written_inline = std::cell::Cell::new(None::<InlineCommitSummary>);
            let result = match run_inline(&written_inline) {
                Ok(outcome) => {
                    outcome.ok_or_else(|| BlossomError::NotFound("Blob not found".into()))?
                }
                Err(error) => {
                    if is_uncertain_kv_write_error(&error) {
                        lock.mark_uncertain_inline_write();
                    }
                    return Err(error);
                }
            };
            if result == StatusUpdateOutcome::Applied {
                let summary = written_inline.get().unwrap_or_default();
                lock.mark_inline_committed(
                    summary.generation,
                    summary.status,
                    Some(summary.attempt_count),
                );
            }
            Ok(result)
        }
        TranscodeWriteTarget::Overlay { expect_existing } => {
            if !expect_existing && lock.blocks_new_overlay_migration(now) {
                return Err(BlossomError::MetadataError(
                    "recent uncertain inline transcode write has not settled; retry".into(),
                ));
            }
            let Some(base_blob) = load_base()? else {
                return Err(BlossomError::NotFound("Blob not found".into()));
            };
            if !expect_existing && lock.base_lags_recent_inline_commit(&base_blob) {
                return Err(BlossomError::MetadataError(
                    "base blob metadata lagging behind recent transcode commit".into(),
                ));
            }
            let base = TranscodeState::from_blob(&base_blob);
            let min_write_seq = lock.prev_last_write_seq;
            let written_generation = std::cell::Cell::new(None::<Option<u64>>);
            let written_seq = std::cell::Cell::new(0u64);
            let result = match run_overlay(
                &base,
                expect_existing,
                min_write_seq,
                lock,
                &written_generation,
                &written_seq,
            ) {
                Ok(outcome) => {
                    outcome.ok_or_else(|| BlossomError::NotFound("Blob not found".into()))?
                }
                Err(error) => {
                    if is_uncertain_kv_write_error(&error) {
                        if expect_existing {
                            lock.mark_uncertain_overlay_update(
                                written_generation.get().flatten(),
                                written_seq.get(),
                            );
                        } else {
                            lock.mark_uncertain_overlay_create(
                                written_generation.get().flatten(),
                                written_seq.get(),
                            );
                        }
                    }
                    return Err(error);
                }
            };
            if result == StatusUpdateOutcome::Applied {
                lock.mark_overlay_committed(written_generation.get().flatten(), written_seq.get());
            }
            Ok(result)
        }
    }
}

fn update_transcode_status_inline(
    hash: &str,
    status: crate::blossom::TranscodeStatus,
    new_size: Option<u64>,
    dim: Option<String>,
    update: TranscodeMetadataUpdate,
    written_inline: &std::cell::Cell<Option<InlineCommitSummary>>,
) -> Result<Option<StatusUpdateOutcome>> {
    let key = format!("{BLOB_PREFIX}{}", hash.to_lowercase());
    with_json_store_io(
        &key,
        "blob metadata",
        JsonRead::EdgeFirst,
        Some("transcode_status"),
        None,
        |lookup, write, _| {
            update_transcode_status_inline_with_io(
                status,
                new_size,
                dim,
                update,
                lookup,
                write,
                written_inline,
            )
        },
    )
}

fn update_transcode_status_inline_with_io(
    status: crate::blossom::TranscodeStatus,
    new_size: Option<u64>,
    dim: Option<String>,
    update: TranscodeMetadataUpdate,
    lookup: &mut JsonLookup<'_>,
    write: &mut JsonWrite<'_>,
    written_inline: &std::cell::Cell<Option<InlineCommitSummary>>,
) -> std::result::Result<Option<StatusUpdateOutcome>, String> {
    update_json_conditionally_with_io(
        8,
        "blob metadata",
        |current: Option<Option<BlobMetadata>>| {
            let Some(Some(mut metadata)) = current else {
                return Ok(ConditionalJsonMutation::Complete(None));
            };
            let mut state = TranscodeState::from_blob_with_media(&metadata);
            if let Some(outcome) = apply_transcode_status_mutation(
                &mut state,
                status,
                new_size,
                dim.as_deref(),
                &update,
            ) {
                return Ok(ConditionalJsonMutation::Complete(Some(outcome)));
            }
            state.apply_to(&mut metadata);
            written_inline.set(Some(InlineCommitSummary {
                generation: metadata.transcode_generation,
                status: metadata.transcode_status,
                attempt_count: metadata.transcode_attempt_count,
            }));
            Ok(ConditionalJsonMutation::Write {
                value: Some(metadata),
                result: Some(StatusUpdateOutcome::Applied),
                time_to_live: None,
            })
        },
        lookup,
        write,
    )
}

/// Reset a stuck `Processing` transcode back to `Pending` for `/admin/api/reset-stuck-transcodes`.
///
/// Works even when the caller has already spent Fastly's 5-secret request budget
/// (for example admin auth + B2 miss + GCS fallback during HLS probing): when
/// `kv_origin::origin_readable()` is false (unconfigured origin, missing token, or
/// exhausted secret budget), an existing edge overlay is updated via
/// strictly conditional CAS; if no overlay exists yet, the reset updates `blob:<hash>`
/// via strictly conditional CAS rather than creating an unverified overlay from a
/// possibly stale edge base (and fails closed if the lock marks an unseen migration
/// or unsettled abandoned holder).
/// Returns `Ok(true)` if the record was reset, `Ok(false)` if it was already
/// missing or no longer `Processing`.
pub fn reset_stuck_transcode_to_pending(hash: &str) -> Result<bool> {
    let store = open_store()?;
    let mut lock = TranscodeWriteLock::acquire(&store, hash)?.ok_or_else(|| {
        BlossomError::MetadataError("transcode status changed too many times".into())
    })?;
    let origin_readable = crate::kv_origin::origin_readable();
    let reset = execute_reset_stuck_transcode_with_io(
        transcode_overlay_writes_enabled(),
        origin_readable,
        unix_now(),
        &mut lock,
        || get_transcode_state(hash),
        || transcode_overlay_exists_at_origin(hash),
        || get_base_blob_metadata_origin_preferred(hash),
        || get_base_blob_metadata_uncached(hash),
        |written_inline| {
            let key = format!("{BLOB_PREFIX}{}", hash.to_lowercase());
            with_json_store_io(
                &key,
                "blob metadata",
                JsonRead::EdgeFirst,
                Some("transcode_status"),
                None,
                |lookup, write, _| {
                    reset_stuck_transcode_inline_with_io(lookup, write, written_inline)
                },
            )
        },
        |base, expect_existing, allow_fallback, min_write_seq, lock, written_generation, written_seq| {
            let key = transcode_status_key(hash);
            let read_mode = if expect_existing && origin_readable {
                JsonRead::OriginPreferred
            } else {
                JsonRead::EdgeFirst
            };
            let permits_overwrite = |confirmed_body: Option<&str>| {
                permits_transcode_stale_fallback(lock, unix_now(), confirmed_body, || {
                    blob_exists_at_origin(hash)
                })
            };
            let fallback_policy = allow_fallback.then_some(StaleFallbackPolicy {
                route: "transcode_status",
                permits_overwrite: &permits_overwrite,
            });
            with_json_store_io(
                &key,
                "transcode status",
                read_mode,
                Some("transcode_status"),
                fallback_policy,
                |lookup, write, fallback| {
                    reset_stuck_transcode_overlay_with_io(
                        base,
                        expect_existing,
                        min_write_seq,
                        lookup,
                        write,
                        fallback,
                        written_generation,
                        written_seq,
                    )
                },
            )
        },
    )?;
    if reset {
        invalidate_metadata_cache(hash);
    }
    Ok(reset)
}

#[allow(clippy::too_many_arguments)]
fn execute_reset_stuck_transcode_with_io(
    overlay_flag: bool,
    can_origin: bool,
    now: u64,
    lock: &mut TranscodeWriteLock,
    mut edge_overlay_state: impl FnMut() -> Result<Option<TranscodeState>>,
    origin_overlay_exists: impl FnMut() -> Result<Option<bool>>,
    load_base_origin_preferred: impl FnOnce() -> Result<Option<BlobMetadata>>,
    load_base_edge: impl FnOnce() -> Result<Option<BlobMetadata>>,
    run_inline: impl FnOnce(&std::cell::Cell<Option<InlineCommitSummary>>) -> Result<bool>,
    run_overlay: impl FnOnce(
        &TranscodeState,
        bool,
        bool,
        u64,
        &TranscodeWriteLock,
        &std::cell::Cell<Option<Option<u64>>>,
        &std::cell::Cell<u64>,
    ) -> Result<bool>,
) -> Result<bool> {
    if can_origin {
        match decide_transcode_write_target_with_io(
            overlay_flag,
            lock.overlay_migrated(),
            lock.uncertain_overlay_create(),
            lock.abandoned_guard_active(now),
            true,
            || Ok(edge_overlay_state()?.is_some()),
            origin_overlay_exists,
        )? {
            TranscodeWriteTarget::Inline => {
                let written_inline = std::cell::Cell::new(None::<InlineCommitSummary>);
                let reset = match run_inline(&written_inline) {
                    Ok(reset) => reset,
                    Err(error) => {
                        if is_uncertain_kv_write_error(&error) {
                            lock.mark_uncertain_inline_write();
                        }
                        return Err(error);
                    }
                };
                if reset {
                    let summary = written_inline.get().unwrap_or_default();
                    lock.mark_inline_committed(
                        summary.generation,
                        summary.status,
                        Some(summary.attempt_count),
                    );
                }
                Ok(reset)
            }
            TranscodeWriteTarget::Overlay { expect_existing } => {
                if !expect_existing && lock.blocks_new_overlay_migration(now) {
                    return Err(BlossomError::MetadataError(
                        "recent uncertain inline transcode write has not settled; retry".into(),
                    ));
                }
                let Some(base_blob) = load_base_origin_preferred()? else {
                    return Ok(false);
                };
                if !expect_existing && lock.base_lags_recent_inline_commit(&base_blob) {
                    return Err(BlossomError::MetadataError(
                        "base blob metadata lagging behind recent transcode commit".into(),
                    ));
                }
                let base = TranscodeState::from_blob(&base_blob);
                let min_write_seq = lock.prev_last_write_seq;
                let written_generation = std::cell::Cell::new(None::<Option<u64>>);
                let written_seq = std::cell::Cell::new(0u64);
                let reset = match run_overlay(
                    &base,
                    expect_existing,
                    true,
                    min_write_seq,
                    lock,
                    &written_generation,
                    &written_seq,
                ) {
                    Ok(reset) => reset,
                    Err(error) => {
                        if is_uncertain_kv_write_error(&error) {
                            if expect_existing {
                                lock.mark_uncertain_overlay_update(
                                    written_generation.get().flatten(),
                                    written_seq.get(),
                                );
                            } else {
                                lock.mark_uncertain_overlay_create(
                                    written_generation.get().flatten(),
                                    written_seq.get(),
                                );
                            }
                        }
                        return Err(error);
                    }
                };
                if reset {
                    lock.mark_overlay_committed(
                        written_generation.get().flatten(),
                        written_seq.get(),
                    );
                }
                Ok(reset)
            }
        }
    } else if let Some(overlay_state) = edge_overlay_state()? {
        let Some(edge_base) = load_base_edge()? else {
            return Ok(false);
        };
        if edge_base.transcode_generation > overlay_state.transcode_generation {
            return Err(BlossomError::MetadataError(
                "KV origin read budget unavailable to verify newer base metadata".into(),
            ));
        }
        let base = TranscodeState::from_blob(&edge_base);
        let min_write_seq = lock.prev_last_write_seq;
        let written_generation = std::cell::Cell::new(None::<Option<u64>>);
        let written_seq = std::cell::Cell::new(0u64);
        let reset = match run_overlay(
            &base,
            true,
            false,
            min_write_seq,
            lock,
            &written_generation,
            &written_seq,
        ) {
            Ok(reset) => reset,
            Err(error) => {
                if is_uncertain_kv_write_error(&error) {
                    lock.mark_uncertain_overlay_update(
                        written_generation.get().flatten(),
                        written_seq.get(),
                    );
                }
                return Err(error);
            }
        };
        if reset {
            lock.mark_overlay_committed(written_generation.get().flatten(), written_seq.get());
        }
        Ok(reset)
    } else if lock.overlay_migrated()
        || lock.uncertain_overlay_create()
        || lock.abandoned_guard_active(now)
    {
        Err(BlossomError::MetadataError(
            "KV origin read budget unavailable to verify migrated or abandoned transcode overlay"
                .into(),
        ))
    } else {
        // Without origin budget, never create a brand-new overlay via Add from an
        // unverified edge base (a newer base generation at origin would shadow it).
        // Conditional CAS directly on `blob:<hash>` validates the KV generation atomically.
        let written_inline = std::cell::Cell::new(None::<InlineCommitSummary>);
        let reset = match run_inline(&written_inline) {
            Ok(reset) => reset,
            Err(error) => {
                if is_uncertain_kv_write_error(&error) {
                    lock.mark_uncertain_inline_write();
                }
                return Err(error);
            }
        };
        if reset {
            let summary = written_inline.get().unwrap_or_default();
            lock.mark_inline_committed(
                summary.generation,
                summary.status,
                Some(summary.attempt_count),
            );
        }
        Ok(reset)
    }
}

fn reset_stuck_transcode_inline_with_io(
    lookup: &mut JsonLookup<'_>,
    write: &mut JsonWrite<'_>,
    written_inline: &std::cell::Cell<Option<InlineCommitSummary>>,
) -> std::result::Result<bool, String> {
    update_json_conditionally_with_io(
        8,
        "blob metadata",
        |current: Option<Option<BlobMetadata>>| {
            let Some(Some(mut metadata)) = current else {
                return Ok(ConditionalJsonMutation::Complete(false));
            };
            if metadata.transcode_status != Some(crate::blossom::TranscodeStatus::Processing) {
                return Ok(ConditionalJsonMutation::Complete(false));
            }
            metadata.transcode_status = Some(crate::blossom::TranscodeStatus::Pending);
            metadata.transcode_error_code = None;
            metadata.transcode_error_message = None;
            metadata.transcode_last_attempt_at = None;
            metadata.transcode_retry_after = None;
            metadata.transcode_terminal = false;
            written_inline.set(Some(InlineCommitSummary {
                generation: metadata.transcode_generation,
                status: metadata.transcode_status,
                attempt_count: metadata.transcode_attempt_count,
            }));
            Ok(ConditionalJsonMutation::Write {
                value: Some(metadata),
                result: true,
                time_to_live: None,
            })
        },
        lookup,
        write,
    )
}

#[allow(clippy::too_many_arguments)]
fn reset_stuck_transcode_overlay_with_io(
    base: &TranscodeState,
    expect_existing: bool,
    min_write_seq: u64,
    lookup: &mut JsonLookup<'_>,
    write: &mut JsonWrite<'_>,
    fallback: &mut JsonFallback<'_, '_>,
    written_generation: &std::cell::Cell<Option<Option<u64>>>,
    written_seq: &std::cell::Cell<u64>,
) -> std::result::Result<bool, String> {
    update_json_conditionally_with_stale_fallback(
        8,
        "transcode status",
        |current: Option<Option<TranscodeState>>| {
            let from_existing_overlay = matches!(current, Some(Some(_)));
            let mut state = match current {
                Some(None) => return Ok(ConditionalJsonMutation::Complete(false)),
                Some(Some(existing)) => {
                    if base.transcode_generation > existing.transcode_generation {
                        let mut adopted = base.clone();
                        adopted.write_seq = existing.write_seq;
                        adopted
                    } else {
                        existing
                    }
                }
                None if expect_existing => {
                    return Err("transcode overlay not yet visible after migration".into());
                }
                None => base.clone(),
            };
            if from_existing_overlay && min_write_seq > 0 && state.write_seq < min_write_seq {
                return Err("transcode overlay lagging behind recent commit".into());
            }
            if state.transcode_status != Some(crate::blossom::TranscodeStatus::Processing) {
                return Ok(ConditionalJsonMutation::Complete(false));
            }
            state.transcode_status = Some(crate::blossom::TranscodeStatus::Pending);
            state.transcode_error_code = None;
            state.transcode_error_message = None;
            state.transcode_last_attempt_at = None;
            state.transcode_retry_after = None;
            state.transcode_terminal = false;
            let next_seq = state.write_seq.max(min_write_seq).saturating_add(1);
            state.write_seq = next_seq;
            written_generation.set(Some(state.transcode_generation));
            written_seq.set(next_seq);
            Ok(ConditionalJsonMutation::Write {
                value: Some(state),
                result: true,
                time_to_live: None,
            })
        },
        lookup,
        write,
        fallback,
    )
}

/// Upload-time transcode state mutation synchronized onto `transcode:v1:<hash>`.
pub(crate) enum UploadTranscodeSync {
    RecordFailure {
        error_code: String,
        error_message: Option<String>,
        last_attempt_at: Option<String>,
        terminal: bool,
    },
    ResetPending,
}

/// Synchronize a duplicate-upload transcode failure or clean-reupload reset onto
/// `transcode:v1:<hash>` only if the overlay still matches the `(status, generation)`
/// observed before the upload decision. A concurrent worker completion is never
/// downgraded back to `Pending` or `Failed`.
pub(crate) fn sync_upload_transcode_state(
    hash: &str,
    observed_status: Option<crate::blossom::TranscodeStatus>,
    observed_generation: Option<u64>,
    sync: UploadTranscodeSync,
    transcript_intent: WholeRecordTranscriptIntent,
    metadata: &mut BlobMetadata,
) -> Result<()> {
    let _origin_cap = crate::kv_origin::scope_request_cap(
        crate::kv_origin::DUPLICATE_UPLOAD_MAX_ORIGIN_REQUESTS,
    );
    let store = open_store()?;
    // Duplicate-upload sync uses edge-only lock acquisition (0 KV origin HTTP requests)
    // and verifies remaining KV origin budget before mutating the overlay so cumulative
    // retries across upload steps stay strictly within Fastly's 32-request limit.
    let mut lock = TranscodeWriteLock::acquire_edge_only(&store, hash)?.ok_or_else(|| {
        BlossomError::MetadataError("transcode status changed too many times".into())
    })?;
    let can_origin = crate::kv_origin::can_read_origin();
    let origin_readable = crate::kv_origin::origin_readable();
    let remaining_budget = crate::kv_origin::remaining_scoped_request_budget()
        .unwrap_or(crate::kv_origin::DUPLICATE_UPLOAD_MAX_ORIGIN_REQUESTS);
    execute_sync_upload_transcode_with_io(
        transcode_overlay_writes_enabled(),
        can_origin,
        remaining_budget,
        unix_now(),
        &mut lock,
        metadata,
        || transcode_overlay_exists_on_edge(hash),
        || transcode_overlay_exists_at_origin(hash),
        |meta, inline_target| {
            if inline_target {
                put_blob_metadata_with_observed_transcode_returning(
                    meta,
                    observed_status,
                    observed_generation,
                    transcript_intent,
                )
            } else {
                put_blob_metadata_for_upload_returning(meta, transcript_intent)
            }
        },
        || get_base_blob_metadata_origin_preferred(hash),
        |base, expect_existing, min_write_seq, written_generation, written_seq| {
            let key = transcode_status_key(hash);
            let read_mode = if expect_existing && origin_readable {
                JsonRead::OriginPreferred
            } else {
                JsonRead::EdgeFirst
            };
            with_json_store_io(
                &key,
                "transcode status",
                read_mode,
                Some("transcode_status"),
                None,
                |lookup, write, _| {
                    sync_upload_transcode_state_with_io_tracked(
                        base,
                        observed_status,
                        observed_generation,
                        &sync,
                        expect_existing,
                        min_write_seq,
                        written_generation,
                        written_seq,
                        lookup,
                        write,
                    )
                },
            )
        },
    )?;
    invalidate_metadata_cache(hash);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn execute_sync_upload_transcode_with_io(
    overlay_flag: bool,
    allow_origin_read: bool,
    remaining_origin_budget: usize,
    now: u64,
    lock: &mut TranscodeWriteLock,
    metadata: &mut BlobMetadata,
    edge_overlay_exists: impl FnMut() -> Result<bool>,
    origin_overlay_exists: impl FnMut() -> Result<Option<bool>>,
    mut persist_base: impl FnMut(&BlobMetadata, bool) -> Result<BlobMetadata>,
    load_base: impl FnOnce() -> Result<Option<BlobMetadata>>,
    run_overlay: impl FnOnce(
        &TranscodeState,
        bool,
        u64,
        &std::cell::Cell<Option<Option<u64>>>,
        &std::cell::Cell<u64>,
    ) -> Result<(Option<TranscodeState>, bool)>,
) -> Result<()> {
    match decide_transcode_write_target_with_io(
        overlay_flag,
        lock.overlay_migrated(),
        lock.uncertain_overlay_create(),
        lock.abandoned_guard_active(now),
        allow_origin_read,
        edge_overlay_exists,
        origin_overlay_exists,
    )? {
        TranscodeWriteTarget::Inline => {
            // Serialize the actual inline base-blob write under `TranscodeWriteLock`,
            // revalidating observed `(status, generation)` on every CAS attempt, and
            // use the actual committed state for both the caller response and watermark.
            let committed = match persist_base(metadata, true) {
                Ok(committed) => committed,
                Err(error) => {
                    if is_uncertain_kv_write_error(&error) {
                        lock.mark_uncertain_inline_write();
                    }
                    return Err(error);
                }
            };
            *metadata = committed;
            lock.mark_inline_committed(
                metadata.transcode_generation,
                metadata.transcode_status,
                Some(metadata.transcode_attempt_count),
            );
            Ok(())
        }
        TranscodeWriteTarget::Overlay { expect_existing } => {
            if allow_origin_read && remaining_origin_budget < MIN_UPLOAD_SYNC_ORIGIN_BUDGET {
                return Err(BlossomError::MetadataError(
                    "KV origin backend request budget low for upload transcode sync; retry".into(),
                ));
            }
            if !expect_existing && lock.blocks_new_overlay_migration(now) {
                return Err(BlossomError::MetadataError(
                    "recent uncertain inline transcode write has not settled; retry".into(),
                ));
            }
            let Some(base_blob) = load_base()? else {
                return Err(BlossomError::MetadataError(
                    "Blob metadata has been erased".into(),
                ));
            };
            if !expect_existing && lock.base_lags_recent_inline_commit(&base_blob) {
                return Err(BlossomError::MetadataError(
                    "base blob metadata lagging behind recent transcode commit".into(),
                ));
            }
            let base = TranscodeState::from_blob_with_media(&base_blob);
            let min_write_seq = lock.prev_last_write_seq;
            let written_generation = std::cell::Cell::new(None::<Option<u64>>);
            let written_seq = std::cell::Cell::new(0u64);
            let (final_state, wrote) = match run_overlay(
                &base,
                expect_existing,
                min_write_seq,
                &written_generation,
                &written_seq,
            ) {
                Ok(res) => res,
                Err(error) => {
                    if is_uncertain_kv_write_error(&error) {
                        let attempted_gen = written_generation
                            .get()
                            .flatten()
                            .or(base.transcode_generation);
                        if expect_existing {
                            lock.mark_uncertain_overlay_update(attempted_gen, written_seq.get());
                        } else {
                            lock.mark_uncertain_overlay_create(attempted_gen, written_seq.get());
                        }
                    }
                    return Err(error);
                }
            };
            if wrote {
                lock.mark_overlay_committed(
                    final_state.as_ref().and_then(|s| s.transcode_generation),
                    written_seq.get(),
                );
            }
            if let Some(state) = &final_state {
                state.apply_to(metadata);
            }
            let committed = persist_base(metadata, false)?;
            *metadata = committed;
            if let Some(state) = &final_state {
                state.apply_to(metadata);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
fn sync_upload_transcode_state_with_io(
    base: &TranscodeState,
    observed_status: Option<crate::blossom::TranscodeStatus>,
    observed_generation: Option<u64>,
    sync: &UploadTranscodeSync,
    lookup: &mut JsonLookup<'_>,
    write: &mut JsonWrite<'_>,
) -> std::result::Result<Option<TranscodeState>, String> {
    let written_generation = std::cell::Cell::new(None::<Option<u64>>);
    let written_seq = std::cell::Cell::new(0u64);
    sync_upload_transcode_state_with_io_tracked(
        base,
        observed_status,
        observed_generation,
        sync,
        false,
        0,
        &written_generation,
        &written_seq,
        lookup,
        write,
    )
    .map(|(state, _)| state)
}

#[allow(clippy::too_many_arguments)]
fn sync_upload_transcode_state_with_io_tracked(
    base: &TranscodeState,
    observed_status: Option<crate::blossom::TranscodeStatus>,
    observed_generation: Option<u64>,
    sync: &UploadTranscodeSync,
    expect_existing: bool,
    min_write_seq: u64,
    written_generation: &std::cell::Cell<Option<Option<u64>>>,
    written_seq: &std::cell::Cell<u64>,
    lookup: &mut JsonLookup<'_>,
    write: &mut JsonWrite<'_>,
) -> std::result::Result<(Option<TranscodeState>, bool), String> {
    update_json_conditionally_with_io(
        8,
        "transcode status",
        |current: Option<Option<TranscodeState>>| {
            let from_existing_overlay = matches!(current, Some(Some(_)));
            let mut state = match current {
                Some(None) => return Ok(ConditionalJsonMutation::Complete((None, false))),
                Some(Some(existing)) => {
                    if base.transcode_generation > existing.transcode_generation {
                        let mut adopted = base.clone();
                        adopted.write_seq = existing.write_seq;
                        adopted
                    } else {
                        existing
                    }
                }
                None if expect_existing => {
                    return Err("transcode overlay not yet visible after migration".into());
                }
                None => base.clone(),
            };
            let lagging_gen = observed_generation
                .is_some_and(|obs| state.transcode_generation.is_none_or(|seen| seen < obs));
            if lagging_gen
                || (from_existing_overlay && min_write_seq > 0 && state.write_seq < min_write_seq)
            {
                return Err("transcode overlay lagging behind observed upload state".into());
            }
            if state.transcode_status != observed_status
                || state.transcode_generation != observed_generation
            {
                return Ok(ConditionalJsonMutation::Complete((Some(state), false)));
            }
            match sync {
                UploadTranscodeSync::RecordFailure {
                    error_code,
                    error_message,
                    last_attempt_at,
                    terminal,
                } => {
                    state.transcode_status = Some(crate::blossom::TranscodeStatus::Failed);
                    state.transcode_error_code = Some(error_code.clone());
                    state.transcode_error_message = error_message.clone();
                    state.transcode_last_attempt_at = last_attempt_at.clone();
                    state.transcode_retry_after = None;
                    state.transcode_attempt_count = state.transcode_attempt_count.max(1);
                    state.transcode_terminal = state.transcode_terminal || *terminal;
                }
                UploadTranscodeSync::ResetPending => {
                    state.transcode_status = Some(crate::blossom::TranscodeStatus::Pending);
                    state.transcode_error_code = None;
                    state.transcode_error_message = None;
                    state.transcode_last_attempt_at = None;
                    state.transcode_retry_after = None;
                    state.transcode_attempt_count = 0;
                    state.transcode_terminal = false;
                }
            }
            let next_seq = state.write_seq.max(min_write_seq).saturating_add(1);
            state.write_seq = next_seq;
            written_generation.set(Some(state.transcode_generation));
            written_seq.set(next_seq);
            Ok(ConditionalJsonMutation::Write {
                result: (Some(state.clone()), true),
                value: Some(state),
                time_to_live: None,
            })
        },
        lookup,
        write,
    )
}

fn apply_transcode_status_mutation(
    state: &mut TranscodeState,
    status: crate::blossom::TranscodeStatus,
    new_size: Option<u64>,
    dim: Option<&str>,
    update: &TranscodeMetadataUpdate,
) -> Option<StatusUpdateOutcome> {
    if let Some(outcome) = generation_rejection(
        update.generation,
        state.transcode_generation,
        update.require_generation_after_versioned,
        update.malformed_generation,
    ) {
        return Some(outcome);
    }
    state.transcode_status = Some(status);
    match status {
        crate::blossom::TranscodeStatus::Failed => {
            if update.increment_attempt_count {
                state.transcode_attempt_count = state.transcode_attempt_count.saturating_add(1);
            }
            state.transcode_error_code = update.error_code.clone();
            state.transcode_error_message = update.error_message.clone();
            state.transcode_last_attempt_at = update.last_attempt_at.clone();
            state.transcode_retry_after = update.retry_after;
            state.transcode_terminal = update.terminal.unwrap_or(false);
        }
        crate::blossom::TranscodeStatus::Complete => {
            state.transcode_error_code = None;
            state.transcode_error_message = None;
            state.transcode_last_attempt_at = update.last_attempt_at.clone();
            state.transcode_retry_after = None;
            state.transcode_attempt_count = 0;
            state.transcode_terminal = false;
        }
        crate::blossom::TranscodeStatus::Processing | crate::blossom::TranscodeStatus::Pending => {
            state.transcode_error_code = update.error_code.clone();
            state.transcode_error_message = update.error_message.clone();
            state.transcode_last_attempt_at = update.last_attempt_at.clone();
            state.transcode_retry_after = update.retry_after;
            state.transcode_terminal = update.terminal.unwrap_or(false);
        }
    }
    if let Some(size) = new_size {
        state.size = Some(size);
    }
    if let Some(d) = dim {
        state.dim = Some(d.to_string());
    }
    if let Some(generation) = update.generation {
        state.transcode_generation = Some(generation);
    }
    None
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn update_transcode_status_with_io(
    base: &TranscodeState,
    status: crate::blossom::TranscodeStatus,
    new_size: Option<u64>,
    dim: Option<String>,
    update: TranscodeMetadataUpdate,
    lookup: &mut JsonLookup<'_>,
    write: &mut JsonWrite<'_>,
    fallback: &mut JsonFallback<'_, '_>,
) -> std::result::Result<Option<StatusUpdateOutcome>, String> {
    let written_generation = std::cell::Cell::new(None::<Option<u64>>);
    let written_seq = std::cell::Cell::new(0u64);
    update_transcode_status_with_io_tracked(
        base,
        status,
        new_size,
        dim,
        update,
        false,
        0,
        lookup,
        write,
        fallback,
        &written_generation,
        &written_seq,
    )
}

#[allow(clippy::too_many_arguments)]
fn update_transcode_status_with_io_tracked(
    base: &TranscodeState,
    status: crate::blossom::TranscodeStatus,
    new_size: Option<u64>,
    dim: Option<String>,
    update: TranscodeMetadataUpdate,
    expect_existing: bool,
    min_write_seq: u64,
    lookup: &mut JsonLookup<'_>,
    write: &mut JsonWrite<'_>,
    fallback: &mut JsonFallback<'_, '_>,
    written_generation: &std::cell::Cell<Option<Option<u64>>>,
    written_seq: &std::cell::Cell<u64>,
) -> std::result::Result<Option<StatusUpdateOutcome>, String> {
    update_json_conditionally_with_stale_fallback(
        8,
        "transcode status",
        |current: Option<Option<TranscodeState>>| {
            let mut state = match current {
                // Missing and erased records cannot be recreated by callbacks.
                Some(None) => return Ok(ConditionalJsonMutation::Complete(None)),
                Some(Some(existing)) => {
                    if base.transcode_generation > existing.transcode_generation {
                        let mut adopted = base.clone();
                        adopted.write_seq = existing.write_seq;
                        adopted
                    } else {
                        existing
                    }
                }
                None if expect_existing => {
                    return Err("transcode overlay not yet visible after migration".into());
                }
                None => base.clone(),
            };
            // The callback generation belongs to the record read for THIS CAS.
            // A lost write can expose a newer callback, including this delivery
            // already committed by another request.
            if let Some(outcome) = apply_transcode_status_mutation(
                &mut state,
                status,
                new_size,
                dim.as_deref(),
                &update,
            ) {
                return Ok(ConditionalJsonMutation::Complete(Some(outcome)));
            }
            let next_seq = state.write_seq.max(min_write_seq).saturating_add(1);
            state.write_seq = next_seq;
            written_generation.set(Some(state.transcode_generation));
            written_seq.set(next_seq);
            Ok(ConditionalJsonMutation::Write {
                value: Some(state),
                result: Some(StatusUpdateOutcome::Applied),
                time_to_live: None,
            })
        },
        lookup,
        write,
        fallback,
    )
}

/// Update transcript status for an audio/video blob
/// Authoritative playback transcript admission guard revalidated inside every
/// CAS iteration against the live blob record (terminal flag, attempt budget,
/// active retry deadline on any status, processing freshness, and status mode).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaybackTranscriptAdmissionMode {
    /// Missing-VTT playback dispatch (`GET /{sha256}.vtt` on 404): rejects
    /// terminal, attempt-capped, fresh Processing (< 900s), active
    /// `retry_after > now`, and any concurrent `Complete` that superseded the
    /// caller's `(observed_status, observed_generation)` observation; permits
    /// `None`, `Pending`, expired `Processing`, retryable `Failed` after
    /// cooldown, and legitimate repair of an unchanged `Complete` record whose
    /// VTT is genuinely absent.
    MissingVtt {
        observed_status: Option<crate::blossom::TranscriptStatus>,
        observed_generation: Option<u64>,
    },
    /// Readable-VTT verification dispatch (expired `Processing` or retryable
    /// `Failed` after cooldown): enforces the same full eligibility rules AND
    /// permits ONLY expired `Processing` or retryable `Failed` after cooldown,
    /// preserving `Complete`, `None`, `Pending`, active fences, attempt caps,
    /// and terminal failures.
    ReadableVttVerification,
    /// Eager post-upload dispatch (`eagerly_trigger_transcription_if_needed`):
    /// enforces full eligibility rules AND permits ONLY idle `None` / `Pending`
    /// blobs so concurrent workers, completed transcripts, and failed/fenced
    /// records are never overwritten.
    EagerUpload,
    /// Admin backfill dispatch (`handle_admin_backfill_transcriptions`):
    /// revalidates `Complete`, `Processing`, and active cooldown fences inside
    /// every CAS iteration while honoring explicit `force_retranscribe` and
    /// `reset_processing` flags.
    AdminBackfill {
        force_retranscribe: bool,
        reset_processing: bool,
    },
}

#[derive(Debug, Clone, Default)]
pub struct TranscriptMetadataUpdate {
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub last_attempt_at: Option<String>,
    pub retry_after: Option<u64>,
    pub terminal: Option<bool>,
    pub increment_attempt_count: bool,
    pub generation: Option<u64>,
    pub require_generation_after_versioned: bool,
    pub malformed_generation: bool,
    /// Optional wall-clock reference (Unix epoch seconds) for evaluating active
    /// `transcript_retry_after` fences inside the CAS loop; defaults to current
    /// system clock seconds when `None`.
    pub now_epoch_secs: Option<u64>,
    /// When `true` on a `Processing` admission update (e.g. public `force: true`
    /// subtitle job creation without worker repair authority), still checks any
    /// active retry fence but preserves an existing `Complete` blob status
    /// instead of downgrading it to `Processing`.
    pub preserve_completed_status: bool,
    /// Marks a passive VTT GET/HEAD playback observation. Never stamps a new
    /// generation, never supersedes an active `Processing` worker or `Failed`
    /// / fenced blob, and only backfills `Complete` on genuinely idle
    /// unversioned blobs (`None` or `Pending` with `transcript_generation == None`).
    pub passive_playback_observation: bool,
    /// Revalidate full playback eligibility (terminal flag, attempt budget,
    /// active retry deadline on any status, processing freshness, and mode)
    /// inside every CAS iteration before transitioning to `Processing`.
    pub playback_admission: Option<PlaybackTranscriptAdmissionMode>,
    /// When `true` alongside `PlaybackTranscriptAdmissionMode::ReadableVttVerification`,
    /// also admits idle `None` / `Pending` blobs into locked worker verification
    /// (required in replicated-storage mode so GCS fallback or unverified B2
    /// copies cannot passively certify `Complete`).
    pub allow_idle_verification: bool,
    /// When `true` on a tracked subtitle dispatch `Processing` write, preserve
    /// an already-fresh active `Processing` blob without replacing its owner
    /// claim or timestamp, returning `Applied` so tracked dispatch proceeds to
    /// worker deduplication while ensuring failed tracked compensation never
    /// overwrites the active worker's `Processing` state.
    pub preserve_active_processing: bool,
    /// When `true` on a tracked subtitle dispatch `Processing` write, preserve
    /// an existing terminal `Failed` blob (`transcript_terminal == true`)
    /// without clearing its terminal flag or error metadata, returning
    /// `Applied` so failed dispatch compensation or queue rejection can never
    /// reopen a terminal failure into retryable `Failed`.
    pub preserve_terminal_failed: bool,
    /// Unique per-dispatch claim identifier stored on `Processing` admissions
    /// and cleared (`None`) on every worker callback so compensation can fence
    /// strictly to its own undispatched claim even within the same second.
    pub dispatch_claim_id: Option<String>,
    /// When set on a non-authoritative `dispatch_failed` compensation write,
    /// apply ONLY if the live blob is still in `Processing` with this exact
    /// `transcript_dispatch_claim_id` (preventing any overwrite of a concurrent
    /// worker `Processing` webhook or another dispatch sharing the same second).
    pub expected_processing_claim_id: Option<String>,
    /// Optional opaque edge blob-claim correlation ID echoed back by the
    /// worker in transcript status webhooks (`dispatch_claim_id`). Required
    /// for non-authoritative contention/backpressure failures (`lock_failed`,
    /// `transcription_queue_full`, `cooling_down`) to clear a fresh edge-owned
    /// `Processing` claim, preventing delayed first-delivery rejections from
    /// clearing an unrelated newer playback/upload claim.
    pub webhook_claim_id: Option<String>,
}

/// Minimum age (in seconds) before `AdminBackfill { reset_processing: true }`
/// will treat an active `Processing` record as stuck and re-trigger it.
/// Prevents a budget-stopped backfill batch from re-admitting candidates that
/// were just dispatched seconds earlier in the same run (guaranteeing forward
/// progress even when both `reset_processing` and `force_retranscribe` are set).
pub(crate) const ADMIN_BACKFILL_FRESH_PROCESSING_GUARD_SECS: u64 = 60;

pub(crate) fn is_recently_dispatched_processing(
    metadata: &BlobMetadata,
    now_epoch_secs: u64,
) -> bool {
    metadata.transcript_status == Some(crate::blossom::TranscriptStatus::Processing)
        && metadata
            .transcript_last_attempt_at
            .as_deref()
            .and_then(crate::transcript_attempt_epoch_secs)
            .is_some_and(|started| {
                now_epoch_secs.saturating_sub(started) < ADMIN_BACKFILL_FRESH_PROCESSING_GUARD_SECS
            })
}

pub(crate) fn next_dispatch_token(attempt_count: u32) -> String {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut rand_bytes = [0u8; 8];
    let _ = getrandom::getrandom(&mut rand_bytes);
    format!(
        "disp_{}_{}_{}_{}",
        current_generation_ms(),
        attempt_count,
        seq,
        hex::encode(rand_bytes)
    )
}

pub(crate) fn is_non_authoritative_transcript_failure(error_code: Option<&str>) -> bool {
    matches!(
        error_code,
        Some(
            "transcription_queue_full"
                | "lock_failed"
                | "lock_lease_expired"
                | "already_processing"
                | "cooling_down"
                | "dispatch_failed"
        )
    )
}

pub(crate) fn should_advance_transcript_generation(
    status: crate::blossom::TranscriptStatus,
    error_code: Option<&str>,
) -> bool {
    if matches!(status, crate::blossom::TranscriptStatus::Failed)
        && error_code == Some("lock_lease_expired")
    {
        // `lock_lease_expired` is emitted exclusively by the authoritative
        // lock owner (with `STATUS_EVENT_TERMINAL` > its own `Processing`
        // generation). Advancing `transcript_generation` preserves ordering
        // against an out-of-order `Processing` webhook from that same expired
        // attempt even when no retry fence is present, while keeping
        // `increment_attempt_count = false` and tracked-job refund intact.
        return true;
    }
    !(matches!(status, crate::blossom::TranscriptStatus::Failed)
        && is_non_authoritative_transcript_failure(error_code))
}

enum TranscriptMutationDecision {
    /// No KV write needed; return this outcome with the observed record.
    Complete(StatusUpdateOutcome),
    /// Persist the mutated `BlobMetadata` via KV CAS and return this outcome.
    /// Used both for normal `Applied` writes and for persisting a newer
    /// owner-emitted `lock_lease_expired` ordering watermark over a preserved
    /// `Complete` or terminal `Failed` blob (`IgnoredNonAuthoritative`).
    Write(StatusUpdateOutcome),
}

fn apply_transcript_status_mutation(
    metadata: &mut BlobMetadata,
    status: crate::blossom::TranscriptStatus,
    update: &TranscriptMetadataUpdate,
) -> TranscriptMutationDecision {
    if let Some(outcome) = generation_rejection(
        update.generation,
        metadata.transcript_generation,
        update.require_generation_after_versioned,
        update.malformed_generation,
    ) {
        return TranscriptMutationDecision::Complete(outcome);
    }

    let now_epoch_secs = update
        .now_epoch_secs
        .unwrap_or_else(|| current_generation_ms() / 1000);
    let status_can_carry_retry_fence = matches!(
        metadata.transcript_status,
        Some(crate::blossom::TranscriptStatus::Failed)
            | Some(crate::blossom::TranscriptStatus::Pending)
    ) || (metadata.transcript_status
        == Some(crate::blossom::TranscriptStatus::Processing)
        && metadata.transcript_dispatch_claim_id.is_some());
    let active_retry_fence = status_can_carry_retry_fence
        .then_some(metadata.transcript_retry_after)
        .flatten()
        .filter(|&retry_at| retry_at > now_epoch_secs);

    if let Some(expected_claim_id) = &update.expected_processing_claim_id {
        if metadata.transcript_status != Some(crate::blossom::TranscriptStatus::Processing)
            || metadata.transcript_dispatch_claim_id.as_deref() != Some(expected_claim_id.as_str())
        {
            return TranscriptMutationDecision::Complete(
                StatusUpdateOutcome::IgnoredNonAuthoritative {
                    incoming: update.generation,
                    stored: metadata.transcript_generation,
                },
            );
        }
    }

    if let Some(mode) = update.playback_admission {
        if let PlaybackTranscriptAdmissionMode::AdminBackfill {
            force_retranscribe,
            reset_processing,
        } = mode
        {
            if metadata.transcript_status == Some(crate::blossom::TranscriptStatus::Complete)
                && !force_retranscribe
            {
                return TranscriptMutationDecision::Complete(
                    StatusUpdateOutcome::IgnoredNonAuthoritative {
                        incoming: update.generation,
                        stored: metadata.transcript_generation,
                    },
                );
            }
            if metadata.transcript_status == Some(crate::blossom::TranscriptStatus::Processing)
                && (!reset_processing || is_recently_dispatched_processing(metadata, now_epoch_secs))
            {
                return TranscriptMutationDecision::Complete(
                    StatusUpdateOutcome::IgnoredNonAuthoritative {
                        incoming: update.generation,
                        stored: metadata.transcript_generation,
                    },
                );
            }
            if !force_retranscribe {
                if let Some(retry_after) = metadata
                    .transcript_retry_after
                    .filter(|&retry_at| retry_at > now_epoch_secs)
                {
                    return TranscriptMutationDecision::Complete(
                        StatusUpdateOutcome::DeferredActiveRetryFence { retry_after },
                    );
                }
            }
        } else {
            // Revalidate full playback eligibility against the live blob inside
            // every CAS iteration (matching `decide_transcript_fetch_action`).
            if metadata.transcript_terminal {
                return TranscriptMutationDecision::Complete(
                    StatusUpdateOutcome::IgnoredNonAuthoritative {
                        incoming: update.generation,
                        stored: metadata.transcript_generation,
                    },
                );
            }
            if matches!(
                metadata.transcript_status,
                Some(crate::blossom::TranscriptStatus::Failed)
                    | Some(crate::blossom::TranscriptStatus::Processing)
            ) && metadata.transcript_attempt_count >= crate::DERIVATIVE_MAX_ATTEMPTS
            {
                return TranscriptMutationDecision::Complete(
                    StatusUpdateOutcome::IgnoredNonAuthoritative {
                        incoming: update.generation,
                        stored: metadata.transcript_generation,
                    },
                );
            }
            let processing_fresh = metadata
                .transcript_last_attempt_at
                .as_deref()
                .and_then(crate::transcript_attempt_epoch_secs)
                .is_some_and(|started| now_epoch_secs.saturating_sub(started) < 900);
            if metadata.transcript_status == Some(crate::blossom::TranscriptStatus::Processing)
                && processing_fresh
            {
                return TranscriptMutationDecision::Complete(
                    StatusUpdateOutcome::IgnoredNonAuthoritative {
                        incoming: update.generation,
                        stored: metadata.transcript_generation,
                    },
                );
            }
            if let Some(retry_after) = metadata
                .transcript_retry_after
                .filter(|&retry_at| retry_at > now_epoch_secs)
            {
                return TranscriptMutationDecision::Complete(
                    StatusUpdateOutcome::DeferredActiveRetryFence { retry_after },
                );
            }
            if let PlaybackTranscriptAdmissionMode::MissingVtt {
                observed_status,
                observed_generation,
            } = mode
            {
                if metadata.transcript_status == Some(crate::blossom::TranscriptStatus::Complete)
                    && (observed_status != Some(crate::blossom::TranscriptStatus::Complete)
                        || metadata.transcript_generation != observed_generation)
                {
                    return TranscriptMutationDecision::Complete(
                        StatusUpdateOutcome::IgnoredNonAuthoritative {
                            incoming: update.generation,
                            stored: metadata.transcript_generation,
                        },
                    );
                }
            }
            if mode == PlaybackTranscriptAdmissionMode::EagerUpload
                && !matches!(
                    metadata.transcript_status,
                    None | Some(crate::blossom::TranscriptStatus::Pending)
                )
            {
                return TranscriptMutationDecision::Complete(
                    StatusUpdateOutcome::IgnoredNonAuthoritative {
                        incoming: update.generation,
                        stored: metadata.transcript_generation,
                    },
                );
            }
            if mode == PlaybackTranscriptAdmissionMode::ReadableVttVerification {
                let allowed_status = matches!(
                    metadata.transcript_status,
                    Some(crate::blossom::TranscriptStatus::Processing)
                        | Some(crate::blossom::TranscriptStatus::Failed)
                ) || (matches!(
                    metadata.transcript_status,
                    None | Some(crate::blossom::TranscriptStatus::Pending)
                ) && (update.allow_idle_verification
                    || metadata.transcript_generation.is_some()));
                if !allowed_status {
                    return TranscriptMutationDecision::Complete(
                        StatusUpdateOutcome::IgnoredNonAuthoritative {
                            incoming: update.generation,
                            stored: metadata.transcript_generation,
                        },
                    );
                }
            }
        }
    }

    if update.passive_playback_observation {
        // Passive VTT GET/HEAD reads observe only the primary/cached object
        // without verifying required GCS backups. Never supersede an active
        // worker, promote an expired Processing record (which must route
        // through the worker's cache-validation and backup-repair path),
        // overwrite a failure, clear an active retry fence / preserved lock
        // lease, or stamp a generation over a versioned blob.
        let idle_unversioned = matches!(
            metadata.transcript_status,
            None | Some(crate::blossom::TranscriptStatus::Pending)
        ) && metadata.transcript_generation.is_none()
            && active_retry_fence.is_none();
        if !idle_unversioned {
            return TranscriptMutationDecision::Complete(
                StatusUpdateOutcome::IgnoredNonAuthoritative {
                    incoming: update.generation,
                    stored: metadata.transcript_generation,
                },
            );
        }
    }

    if matches!(status, crate::blossom::TranscriptStatus::Failed)
        && update.error_code.as_deref() == Some("already_processing")
    {
        // `already_processing` is strictly a per-job lock-contention refund
        // indicating another worker already owns this hash; never downgrade or
        // overwrite `blob:<hash>` state (Processing, Complete, or Failed).
        return TranscriptMutationDecision::Complete(
            StatusUpdateOutcome::IgnoredNonAuthoritative {
                incoming: update.generation,
                stored: metadata.transcript_generation,
            },
        );
    }

    if matches!(status, crate::blossom::TranscriptStatus::Failed)
        && is_non_authoritative_transcript_failure(update.error_code.as_deref())
    {
        let preserves_verified_complete = metadata.transcript_status
            == Some(crate::blossom::TranscriptStatus::Complete)
            && !(update.error_code.as_deref() == Some("lock_lease_expired")
                && update.retry_after.is_some()
                && metadata.transcript_generation.is_none());
        let preserves_terminal_failed = metadata.transcript_status
            == Some(crate::blossom::TranscriptStatus::Failed)
            && metadata.transcript_terminal;
        let preserves_active_worker_processing = matches!(
            update.error_code.as_deref(),
            Some("lock_failed") | Some("transcription_queue_full") | Some("cooling_down")
        ) && metadata.transcript_status
            == Some(crate::blossom::TranscriptStatus::Processing)
            && metadata.transcript_dispatch_claim_id.is_none()
            && metadata
                .transcript_last_attempt_at
                .as_deref()
                .and_then(crate::transcript_attempt_epoch_secs)
                .is_some_and(|started| now_epoch_secs.saturating_sub(started) < 900);
        if preserves_verified_complete
            || preserves_terminal_failed
            || preserves_active_worker_processing
        {
            let outcome = StatusUpdateOutcome::IgnoredNonAuthoritative {
                incoming: update.generation,
                stored: metadata.transcript_generation,
            };
            // When an owner-emitted `lock_lease_expired` carries a strictly
            // newer generation over a preserved `Complete` or terminal `Failed`
            // blob, persist ONLY the generation watermark so a delayed
            // `Processing` callback from that same expired attempt cannot
            // subsequently pass generation validation and overwrite the
            // preserved state.
            if update.error_code.as_deref() == Some("lock_lease_expired")
                && (preserves_verified_complete || preserves_terminal_failed)
            {
                if let Some(incoming_gen) = update.generation {
                    if metadata
                        .transcript_generation
                        .is_none_or(|stored_gen| incoming_gen > stored_gen)
                    {
                        metadata.transcript_generation = Some(incoming_gen);
                        return TranscriptMutationDecision::Write(outcome);
                    }
                }
            }
            // For non-owner contention callbacks (`lock_failed`,
            // `transcription_queue_full`, `cooling_down`), persist ONLY the
            // separate `transcript_last_non_authoritative_generation` watermark
            // (never advancing authoritative `transcript_generation`) so if
            // the webhook ack is lost and the blob later transitions to a new
            // edge Processing claim, redelivery of this contention generation
            // is rejected and cannot clear the newer claim.
            if !should_advance_transcript_generation(status, update.error_code.as_deref()) {
                if let Some(incoming_gen) = update.generation {
                    if metadata
                        .transcript_last_non_authoritative_generation
                        .is_none_or(|stored_na| incoming_gen > stored_na)
                    {
                        metadata.transcript_last_non_authoritative_generation = Some(incoming_gen);
                        return TranscriptMutationDecision::Write(outcome);
                    }
                }
            }
            // Pre-lock / capacity-backpressure failures from a non-owner must
            // never downgrade an already-completed transcript, a terminally
            // failed transcript, or a fresh worker-owned Processing state.
            return TranscriptMutationDecision::Complete(outcome);
        }
    }

    if matches!(
        status,
        crate::blossom::TranscriptStatus::Pending | crate::blossom::TranscriptStatus::Processing
    ) {
        let admin_force_bypass = matches!(
            update.playback_admission,
            Some(PlaybackTranscriptAdmissionMode::AdminBackfill {
                force_retranscribe: true,
                ..
            })
        );
        // A strictly newer lock-holding worker `Processing` webhook carries an
        // authoritative generation and proves GCS lock ownership; it may
        // supersede an active edge-claimed `Processing` blob even if an
        // unmatched concurrent rejection temporarily merged a retry fence onto
        // that edge claim.
        let authoritative_worker_claiming_edge_processing =
            status == crate::blossom::TranscriptStatus::Processing
                && update.generation.is_some()
                && metadata.transcript_status
                    == Some(crate::blossom::TranscriptStatus::Processing)
                && metadata.transcript_dispatch_claim_id.is_some();
        // An exact-owner `Pending` rollback compensation (whose
        // `expected_processing_claim_id` already matched the live edge claim)
        // must still relinquish the undispatched `Processing` claim even if an
        // unrelated `lock_failed` merged a retry fence onto the claim between
        // admission and synchronous dispatch failure, while preserving the
        // longest active retry deadline on the resulting `Pending` record.
        let exact_owner_pending_compensation = status
            == crate::blossom::TranscriptStatus::Pending
            && update.expected_processing_claim_id.is_some();
        if !admin_force_bypass
            && !authoritative_worker_claiming_edge_processing
            && !exact_owner_pending_compensation
        {
            if let Some(retry_after) = active_retry_fence {
                // Preserve active retry fences (such as a preserved GCS lock lease)
                // against delayed Processing/Pending webhooks and concurrent
                // ordinary dispatches (including public subtitle creation requests
                // that carry `force: true` without worker repair authority).
                return TranscriptMutationDecision::Complete(
                    StatusUpdateOutcome::DeferredActiveRetryFence { retry_after },
                );
            }
        }
        if update.preserve_completed_status
            && status == crate::blossom::TranscriptStatus::Processing
            && metadata.transcript_status == Some(crate::blossom::TranscriptStatus::Complete)
        {
            // Public forced subtitle creation without worker repair authority
            // preserves an already-Complete blob while still allowing a new
            // tracked job to be dispatched (and avoiding blob downgrade if the
            // ordinary worker queue rejects it).
            return TranscriptMutationDecision::Complete(StatusUpdateOutcome::Applied);
        }
        if update.preserve_terminal_failed
            && status == crate::blossom::TranscriptStatus::Processing
            && metadata.transcript_status == Some(crate::blossom::TranscriptStatus::Failed)
            && metadata.transcript_terminal
        {
            // Preserve an existing terminal failure on tracked admission so
            // failed dispatch compensation or queue rejection cannot clear
            // `transcript_terminal` unless an authoritative worker supersedes it.
            return TranscriptMutationDecision::Complete(StatusUpdateOutcome::Applied);
        }
        if update.preserve_active_processing
            && status == crate::blossom::TranscriptStatus::Processing
            && metadata.transcript_status == Some(crate::blossom::TranscriptStatus::Processing)
        {
            let processing_fresh = metadata
                .transcript_last_attempt_at
                .as_deref()
                .and_then(crate::transcript_attempt_epoch_secs)
                .is_some_and(|started| now_epoch_secs.saturating_sub(started) < 900);
            if processing_fresh {
                // Preserve an already-active fresh Processing claim (e.g. a
                // live worker holding the GCS lock) untouched so a failing
                // concurrent tracked dispatch never acquires ownership of the
                // blob transition or overwrites the active worker on rollback.
                return TranscriptMutationDecision::Complete(StatusUpdateOutcome::Applied);
            }
        }
    }

    let advance_generation =
        should_advance_transcript_generation(status, update.error_code.as_deref());
    let non_authoritative_failure = matches!(status, crate::blossom::TranscriptStatus::Failed)
        && is_non_authoritative_transcript_failure(update.error_code.as_deref());
    if non_authoritative_failure && !advance_generation {
        let fresh_edge_processing_claim = if metadata.transcript_status
            == Some(crate::blossom::TranscriptStatus::Processing)
            && metadata
                .transcript_last_attempt_at
                .as_deref()
                .and_then(crate::transcript_attempt_epoch_secs)
                .is_none_or(|started| now_epoch_secs.saturating_sub(started) < 900)
        {
            metadata.transcript_dispatch_claim_id.as_deref()
        } else {
            None
        };
        let incoming_claim_id = update
            .webhook_claim_id
            .as_deref()
            .or(update.expected_processing_claim_id.as_deref());
        let matches_active_edge_claim = fresh_edge_processing_claim
            .is_some_and(|active| incoming_claim_id == Some(active));

        // When a fresh edge-owned `Processing` claim is active, a delayed or
        // concurrent contention/backpressure webhook (`lock_failed`,
        // `transcription_queue_full`, `cooling_down`) that does NOT carry that
        // exact claim's `dispatch_claim_id` MUST NOT clear the active claim.
        // Persist only any strictly higher non-authoritative watermark and any
        // strictly longer still-active retry fence (e.g., an out-of-order
        // ambiguous-create lease fence) so neither redeliveries nor longer
        // lease fences are lost.
        if fresh_edge_processing_claim.is_some() && !matches_active_edge_claim {
            let outcome = StatusUpdateOutcome::IgnoredNonAuthoritative {
                incoming: update.generation,
                stored: metadata.transcript_generation,
            };
            let mut mutated = false;
            if let Some(incoming_gen) = update.generation {
                if metadata
                    .transcript_last_non_authoritative_generation
                    .is_none_or(|stored_na| incoming_gen > stored_na)
                {
                    metadata.transcript_last_non_authoritative_generation = Some(incoming_gen);
                    mutated = true;
                }
            }
            if let Some(incoming_retry) = update.retry_after {
                if incoming_retry > now_epoch_secs
                    && active_retry_fence.is_none_or(|existing| incoming_retry > existing)
                {
                    metadata.transcript_retry_after = Some(incoming_retry);
                    mutated = true;
                }
            }
            return if mutated {
                TranscriptMutationDecision::Write(outcome)
            } else {
                TranscriptMutationDecision::Complete(outcome)
            };
        }

        if !matches_active_edge_claim {
            if let (Some(incoming_gen), Some(last_na_gen)) = (
                update.generation,
                metadata.transcript_last_non_authoritative_generation,
            ) {
                if incoming_gen <= last_na_gen {
                    // Reject duplicate or out-of-order contention/backpressure
                    // redeliveries without changing status/claim/generation,
                    // while still preserving any strictly longer active lease
                    // fence (for example, an older ambiguous-create `lock_failed`
                    // arriving after a newer 5s `lock_failed`).
                    let outcome = StatusUpdateOutcome::IgnoredNonAuthoritative {
                        incoming: update.generation,
                        stored: metadata.transcript_generation,
                    };
                    if let Some(incoming_retry) = update.retry_after {
                        if incoming_retry > now_epoch_secs
                            && active_retry_fence.is_none_or(|existing| incoming_retry > existing)
                        {
                            metadata.transcript_retry_after = Some(incoming_retry);
                            return TranscriptMutationDecision::Write(outcome);
                        }
                    }
                    return TranscriptMutationDecision::Complete(outcome);
                }
            }
            if update
                .retry_after
                .is_some_and(|retry_at| retry_at <= now_epoch_secs)
                && metadata.transcript_status != Some(crate::blossom::TranscriptStatus::Processing)
            {
                // A delayed contention/backpressure callback whose absolute
                // cooldown deadline has already expired cannot unstick a Processing
                // claim and must not recreate an expired fence or regress a
                // subsequent clean-upload Pending reset. Persist ONLY a higher
                // non-authoritative watermark so if this webhook's ack is lost and
                // playback later obtains a fresh Processing claim, redelivery is
                // rejected and cannot clear the newer claim.
                let outcome = StatusUpdateOutcome::IgnoredNonAuthoritative {
                    incoming: update.generation,
                    stored: metadata.transcript_generation,
                };
                if let Some(incoming_gen) = update.generation {
                    if metadata
                        .transcript_last_non_authoritative_generation
                        .is_none_or(|stored_na| incoming_gen > stored_na)
                    {
                        metadata.transcript_last_non_authoritative_generation = Some(incoming_gen);
                        return TranscriptMutationDecision::Write(outcome);
                    }
                }
                return TranscriptMutationDecision::Complete(outcome);
            }
        }
    }
    metadata.transcript_status = Some(status);
    match status {
        crate::blossom::TranscriptStatus::Failed => {
            if update.increment_attempt_count {
                metadata.transcript_attempt_count =
                    metadata.transcript_attempt_count.saturating_add(1);
            }
            metadata.transcript_error_code = update.error_code.clone();
            metadata.transcript_error_message = update.error_message.clone();
            metadata.transcript_last_attempt_at = update.last_attempt_at.clone();
            metadata.transcript_retry_after = if non_authoritative_failure {
                // Enforce a minimum 5-second playback cooldown when a
                // non-authoritative failure omits `retry_after` (such as an
                // older worker emitting `lock_failed` without `retry_after_secs`),
                // while honoring any explicit worker-supplied `retry_after` and
                // always preserving any longer active retry fence.
                let effective_incoming = update
                    .retry_after
                    .or_else(|| update.now_epoch_secs.map(|now| now.saturating_add(5)));
                match (active_retry_fence, effective_incoming) {
                    (Some(existing), Some(incoming)) => Some(existing.max(incoming)),
                    (Some(existing), None) => Some(existing),
                    (None, incoming) => incoming,
                }
            } else {
                update.retry_after
            };
            metadata.transcript_terminal = update.terminal.unwrap_or(false);
            metadata.transcript_dispatch_claim_id = None;
        }
        crate::blossom::TranscriptStatus::Complete => {
            metadata.transcript_error_code = None;
            metadata.transcript_error_message = None;
            metadata.transcript_last_attempt_at = update.last_attempt_at.clone();
            metadata.transcript_retry_after = None;
            metadata.transcript_attempt_count = 0;
            metadata.transcript_terminal = false;
            metadata.transcript_dispatch_claim_id = None;
        }
        crate::blossom::TranscriptStatus::Processing
        | crate::blossom::TranscriptStatus::Pending => {
            metadata.transcript_error_code = update.error_code.clone();
            metadata.transcript_error_message = update.error_message.clone();
            metadata.transcript_last_attempt_at = update.last_attempt_at.clone();
            metadata.transcript_retry_after = if status
                == crate::blossom::TranscriptStatus::Pending
                && update.expected_processing_claim_id.is_some()
            {
                match (active_retry_fence, update.retry_after) {
                    (Some(existing), Some(incoming)) => Some(existing.max(incoming)),
                    (Some(existing), None) => Some(existing),
                    (None, incoming) => incoming,
                }
            } else {
                update.retry_after
            };
            metadata.transcript_terminal = update.terminal.unwrap_or(false);
            metadata.transcript_dispatch_claim_id = update.dispatch_claim_id.clone();
        }
    }
    if let Some(expected_claim_id) = &update.expected_processing_claim_id {
        metadata.transcript_compensated_claim_id = Some(expected_claim_id.clone());
    } else if matches!(
        status,
        crate::blossom::TranscriptStatus::Complete
            | crate::blossom::TranscriptStatus::Processing
    ) {
        metadata.transcript_compensated_claim_id = None;
    }
    if advance_generation {
        if let Some(generation) = update.generation {
            metadata.transcript_generation = Some(generation);
        }
    } else if non_authoritative_failure {
        if let Some(generation) = update.generation {
            metadata.transcript_last_non_authoritative_generation = Some(
                metadata
                    .transcript_last_non_authoritative_generation
                    .map_or(generation, |prev| prev.max(generation)),
            );
        }
    }
    TranscriptMutationDecision::Write(StatusUpdateOutcome::Applied)
}

fn update_transcript_status_with_io(
    status: crate::blossom::TranscriptStatus,
    update: &TranscriptMetadataUpdate,
    lookup: &mut JsonLookup<'_>,
    write: &mut JsonWrite<'_>,
) -> std::result::Result<Option<StatusUpdateOutcome>, String> {
    update_transcript_status_with_io_and_observed(status, update, lookup, write)
        .map(|opt| opt.map(|(outcome, _)| outcome))
}

pub(crate) fn update_transcript_status_with_io_and_observed(
    status: crate::blossom::TranscriptStatus,
    update: &TranscriptMetadataUpdate,
    lookup: &mut JsonLookup<'_>,
    write: &mut JsonWrite<'_>,
) -> std::result::Result<Option<(StatusUpdateOutcome, BlobMetadata)>, String> {
    update_json_conditionally_with_io(
        8,
        "blob metadata",
        |current: Option<Option<BlobMetadata>>| {
            let Some(Some(mut metadata)) = current else {
                return Ok(ConditionalJsonMutation::Complete(None));
            };
            match apply_transcript_status_mutation(&mut metadata, status, update) {
                TranscriptMutationDecision::Complete(outcome) => {
                    Ok(ConditionalJsonMutation::Complete(Some((outcome, metadata))))
                }
                TranscriptMutationDecision::Write(outcome) => {
                    let committed = metadata.clone();
                    Ok(ConditionalJsonMutation::Write {
                        value: Some(metadata),
                        result: Some((outcome, committed)),
                        time_to_live: None,
                    })
                }
            }
        },
        lookup,
        write,
    )
}

fn update_transcript_status_with_read_mode(
    hash: &str,
    status: crate::blossom::TranscriptStatus,
    update: TranscriptMetadataUpdate,
    read_mode: JsonRead,
) -> Result<(StatusUpdateOutcome, BlobMetadata)> {
    let key = format!("{BLOB_PREFIX}{}", hash.to_lowercase());
    let (outcome, observed) = with_json_store_io(
        &key,
        "blob metadata",
        read_mode,
        Some("transcript_status"),
        None,
        |lookup, write, _| {
            update_transcript_status_with_io_and_observed(status, &update, lookup, write)
        },
    )?
    .ok_or_else(|| BlossomError::NotFound("Blob not found".into()))?;
    if outcome == StatusUpdateOutcome::Applied {
        invalidate_metadata_cache(hash);
    }
    Ok((outcome, observed))
}

/// Update transcript status using origin-preferred reads, also recording the
/// exact KV generation attempted on the CAS write (`attempted_kv_generation`)
/// so uncertain write failures can safely fence that exact pre-claim KV
/// generation across retries without relying on any preliminary read.
pub fn update_transcript_status_with_observed_and_attempted_generation(
    hash: &str,
    status: crate::blossom::TranscriptStatus,
    update: TranscriptMetadataUpdate,
    attempted_kv_generation: &std::cell::Cell<Option<u64>>,
) -> Result<(StatusUpdateOutcome, BlobMetadata)> {
    let key = format!("{BLOB_PREFIX}{}", hash.to_lowercase());
    let (outcome, observed) = with_json_store_io(
        &key,
        "blob metadata",
        JsonRead::OriginPreferred,
        Some("transcript_status"),
        None,
        |lookup, write, _| {
            let mut recording_write =
                |value: String, generation: Option<u64>, ttl: Option<Duration>| {
                    attempted_kv_generation.set(generation);
                    write(value, generation, ttl)
                };
            update_transcript_status_with_io_and_observed(
                status,
                &update,
                lookup,
                &mut recording_write,
            )
        },
    )?
    .ok_or_else(|| BlossomError::NotFound("Blob not found".into()))?;
    if outcome == StatusUpdateOutcome::Applied {
        invalidate_metadata_cache(hash);
    }
    Ok((outcome, observed))
}

/// Update transcript status using origin-preferred reads (when KV origin is
/// configured) and return the authoritative `BlobMetadata` observed by the CAS
/// decision. Used by webhook handlers so a stale edge replica cannot produce a
/// false `DuplicateGeneration` after origin has already advanced.
pub fn update_transcript_status_with_observed(
    hash: &str,
    status: crate::blossom::TranscriptStatus,
    update: TranscriptMetadataUpdate,
) -> Result<(StatusUpdateOutcome, BlobMetadata)> {
    update_transcript_status_with_read_mode(hash, status, update, JsonRead::OriginPreferred)
}

/// Update transcript status using edge-first generation-checked CAS and return
/// the observed `BlobMetadata`. Used by secret-budget-constrained playback
/// paths (such as translated `.vtt?lang=...` requests after B2+GCS fallback
/// reads, which already spend 5 secrets) so admission never fails on the
/// 6th secret (`kv_origin_read_token`) while still failing closed on conflicts.
pub fn update_transcript_status_edge_first_with_observed(
    hash: &str,
    status: crate::blossom::TranscriptStatus,
    update: TranscriptMetadataUpdate,
) -> Result<(StatusUpdateOutcome, BlobMetadata)> {
    update_transcript_status_with_read_mode(hash, status, update, JsonRead::EdgeFirst)
}

const EDGE_COMPENSATION_MAX_ATTEMPTS: usize = 3;
const EDGE_COMPENSATION_RETRY_DELAY: Duration = Duration::from_millis(150);

fn compensate_transcript_claim_with_revalidation_io<Attempt, Sleep>(
    read_mode: JsonRead,
    pre_claim_observed: Option<(Option<crate::blossom::TranscriptStatus>, Option<u64>)>,
    mut attempt: Attempt,
    mut sleep: Sleep,
) -> Result<(StatusUpdateOutcome, BlobMetadata)>
where
    Attempt: FnMut() -> Result<(StatusUpdateOutcome, BlobMetadata)>,
    Sleep: FnMut(Duration),
{
    let max_attempts = match read_mode {
        JsonRead::Origin | JsonRead::OriginPreferred => 1,
        JsonRead::EdgeFirst => EDGE_COMPENSATION_MAX_ATTEMPTS,
    };
    let mut last_result = attempt()?;
    for _ in 1..max_attempts {
        let (outcome, ref observed) = last_result;
        // A missing-VTT playback repair can claim an unchanged `Complete(gen)`
        // record; if an edge-first compensation lookup still returns that exact
        // pre-claim `Complete(gen)` snapshot, keep revalidating until the
        // committed `Processing` claim propagates. Stop immediately only when
        // our compensation applied, a *newer* completion arrived, or a terminal
        // failure took over.
        let is_unchanged_pre_claim_complete = observed.transcript_status
            == Some(crate::blossom::TranscriptStatus::Complete)
            && pre_claim_observed.is_some_and(|(pre_status, pre_gen)| {
                pre_status == Some(crate::blossom::TranscriptStatus::Complete)
                    && pre_gen == observed.transcript_generation
            });
        let is_newer_completion = observed.transcript_status
            == Some(crate::blossom::TranscriptStatus::Complete)
            && !is_unchanged_pre_claim_complete;
        if outcome == StatusUpdateOutcome::Applied
            || is_newer_completion
            || observed.transcript_terminal
        {
            break;
        }
        // Under eventual consistency on an edge-first read, an immediate
        // compensation lookup can observe the pre-admission record before our
        // just-committed Processing claim propagates to the local POP. Pause
        // briefly and re-run the exact-owner CAS so the undispatched claim is
        // relinquished instead of stranding for 900 seconds.
        sleep(EDGE_COMPENSATION_RETRY_DELAY);
        last_result = attempt()?;
    }
    Ok(last_result)
}

/// Pre-claim transcript state captured immediately before committing an edge
/// `Processing` claim so recovery never mistakes a stale pre-claim read (even
/// from KV origin or persistent edge lag) for post-claim supersession.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreClaimRecoveryFingerprint {
    pub status: Option<crate::blossom::TranscriptStatus>,
    pub generation: Option<u64>,
    pub last_attempt_at: Option<String>,
    pub dispatch_claim_id: Option<String>,
}

impl PreClaimRecoveryFingerprint {
    pub fn from_metadata(metadata: &BlobMetadata) -> Self {
        Self {
            status: metadata.transcript_status,
            generation: metadata.transcript_generation,
            last_attempt_at: metadata.transcript_last_attempt_at.clone(),
            dispatch_claim_id: metadata.transcript_dispatch_claim_id.clone(),
        }
    }

    pub fn matches(&self, observed: &BlobMetadata) -> bool {
        self.status == observed.transcript_status
            && self.generation == observed.transcript_generation
            && self.last_attempt_at == observed.transcript_last_attempt_at
            && self.dispatch_claim_id == observed.transcript_dispatch_claim_id
    }
}

fn dispatch_claim_timestamp_ms(claim_id: &str) -> Option<u64> {
    claim_id
        .strip_prefix("disp_")
        .and_then(|rest| rest.split('_').next())
        .and_then(|ms| ms.parse::<u64>().ok())
}

fn observed_could_be_stale_pre_claim(
    observed: &BlobMetadata,
    pre_claim: Option<&PreClaimRecoveryFingerprint>,
    expected_claim_id: Option<&str>,
) -> bool {
    if pre_claim.is_some_and(|fp| fp.matches(observed)) {
        return true;
    }
    if let Some(claim_ms) = expected_claim_id.and_then(dispatch_claim_timestamp_ms) {
        let claim_secs = claim_ms / 1000;
        // Worker and edge transcript generations encode `timestamp_ms * 10 +
        // event_sequence` (`status_generation_from_ms`). Compare in the same
        // units and require strictly post-claim evidence across every field so
        // an older production generation or same-second pre-claim attempt can
        // never masquerade as supersession.
        let claim_gen_upper = status_generation_from_ms(claim_ms, 9);
        let has_gen_after = observed
            .transcript_generation
            .is_some_and(|gen| gen > claim_gen_upper);
        let has_attempt_after = observed
            .transcript_last_attempt_at
            .as_deref()
            .and_then(crate::transcript_attempt_epoch_secs)
            .is_some_and(|ts| ts > claim_secs);
        let has_claim_after = observed
            .transcript_dispatch_claim_id
            .as_deref()
            .and_then(dispatch_claim_timestamp_ms)
            .is_some_and(|ms| ms > claim_ms);
        if !has_gen_after && !has_attempt_after && !has_claim_after {
            return true;
        }
    }
    false
}

/// Source of a KV metadata read during exact-claim-ID recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecoveryReadSource {
    /// Entry returned directly by KV origin (`Ok(Some(Some(entry)))`).
    Origin,
    /// KV origin is configured but returned HTTP 404 (`Ok(Some(None))`), so
    /// edge KV was inspected as fallback; a non-matching snapshot here may be
    /// stale pre-claim state and must remain `Inconclusive`.
    EdgeAfterOriginNotFound,
    /// KV origin is not configured (`Ok(None)`); edge KV is the sole store.
    EdgeOnly,
}

/// Outcome of authoritative exact-claim-ID recovery.
#[derive(Debug, Clone)]
pub enum TranscriptClaimRecoveryResult {
    /// Our exact `claim_id` was relinquished via generation-conditional CAS
    /// and the committed blob metadata is returned.
    Relinquished(BlobMetadata),
    /// An authoritative read proved our `claim_id` is no longer live (for
    /// example, completed, failed, or taken over by another claim/worker).
    AlreadySuperseded(BlobMetadata),
    /// An explicit JSON `"null"` erasure fence was observed; no metadata was
    /// recreated.
    Erased,
    /// Recovery could not prove relinquishment or supersession (for example,
    /// KV origin returned 404, origin or edge returned a stale pre-claim
    /// snapshot, or CAS/origin errored). Keep `(hash, claim_id)`.
    Inconclusive,
}

enum RawRecoveryDecision {
    Relinquished(BlobMetadata),
    NotMatching(BlobMetadata),
    Erased,
    Missing,
}

pub(crate) fn recover_transcript_claim_with_io<Lookup, Write, Sleep>(
    status: crate::blossom::TranscriptStatus,
    update: &TranscriptMetadataUpdate,
    pre_claim: Option<&PreClaimRecoveryFingerprint>,
    fence_uncommitted_kv_generation: Option<u64>,
    mut lookup: Lookup,
    mut write: Write,
    mut sleep: Sleep,
) -> std::result::Result<TranscriptClaimRecoveryResult, String>
where
    Lookup: FnMut() -> std::result::Result<(RecoveryReadSource, Option<(String, u64)>), String>,
    Write: FnMut(String, Option<u64>, Option<Duration>) -> std::result::Result<bool, String>,
    Sleep: FnMut(Duration),
{
    let mut edge_only_attempt = 0usize;
    loop {
        let last_source = std::cell::Cell::new(RecoveryReadSource::EdgeOnly);
        let last_kv_generation = std::cell::Cell::new(None::<u64>);
        let decision = update_json_conditionally_with_io(
            8,
            "blob metadata",
            |current: Option<Option<BlobMetadata>>| match current {
                None => Ok(ConditionalJsonMutation::Complete(
                    RawRecoveryDecision::Missing,
                )),
                Some(None) => Ok(ConditionalJsonMutation::Complete(
                    RawRecoveryDecision::Erased,
                )),
                Some(Some(mut metadata)) => {
                    match apply_transcript_status_mutation(&mut metadata, status, update) {
                        TranscriptMutationDecision::Write(StatusUpdateOutcome::Applied) => {
                            let committed = metadata.clone();
                            Ok(ConditionalJsonMutation::Write {
                                value: Some(metadata),
                                result: RawRecoveryDecision::Relinquished(committed),
                                time_to_live: None,
                            })
                        }
                        TranscriptMutationDecision::Write(_) => {
                            let committed = metadata.clone();
                            Ok(ConditionalJsonMutation::Write {
                                value: Some(metadata),
                                result: RawRecoveryDecision::NotMatching(committed),
                                time_to_live: None,
                            })
                        }
                        TranscriptMutationDecision::Complete(_) => {
                            // For an uncertain initial claim write, when the
                            // observed record is not already proven compensated
                            // or post-claim superseded, prove via
                            // generation-conditional CAS (`if_generation_match`)
                            // whether live KV still holds this non-matching
                            // record (whether at the original attempted
                            // generation or after an unrelated metadata update
                            // that kept the transcript state unchanged).
                            // - If the CAS succeeds, live KV is proven not to
                            //   hold `expected_claim_id` and its generation
                            //   advances (preventing any delayed claim commit).
                            // - If the uncertain claim actually committed (or a
                            //   concurrent writer raced), KV rejects the CAS
                            //   with a conflict and the loop reloads the live
                            //   record (relinquishing `expected_claim_id` or
                            //   preserving any superseding worker).
                            if let Some(target_kv_gen) = fence_uncommitted_kv_generation {
                                if let Some(expected_claim_id) =
                                    &update.expected_processing_claim_id
                                {
                                    let already_compensated =
                                        metadata.transcript_compensated_claim_id.as_deref()
                                            == Some(expected_claim_id.as_str());
                                    let at_attempted_gen =
                                        last_kv_generation.get() == Some(target_kv_gen);
                                    let could_be_pre_claim = observed_could_be_stale_pre_claim(
                                        &metadata,
                                        pre_claim,
                                        Some(expected_claim_id.as_str()),
                                    );
                                    if !already_compensated
                                        && (at_attempted_gen || could_be_pre_claim)
                                    {
                                        metadata.transcript_compensated_claim_id =
                                            Some(expected_claim_id.clone());
                                        let committed = metadata.clone();
                                        return Ok(ConditionalJsonMutation::Write {
                                            value: Some(metadata),
                                            result: RawRecoveryDecision::Relinquished(committed),
                                            time_to_live: None,
                                        });
                                    }
                                }
                            }
                            Ok(ConditionalJsonMutation::Complete(
                                RawRecoveryDecision::NotMatching(metadata),
                            ))
                        }
                    }
                }
            },
            &mut || {
                let (source, entry) = lookup()?;
                last_source.set(source);
                last_kv_generation.set(entry.as_ref().map(|(_, gen)| *gen));
                Ok(entry)
            },
            &mut write,
        )?;

        let source = last_source.get();
        match decision {
            RawRecoveryDecision::Relinquished(committed) => {
                return Ok(TranscriptClaimRecoveryResult::Relinquished(committed));
            }
            RawRecoveryDecision::Erased => {
                return Ok(TranscriptClaimRecoveryResult::Erased);
            }
            RawRecoveryDecision::Missing => match source {
                RecoveryReadSource::Origin | RecoveryReadSource::EdgeAfterOriginNotFound => {
                    return Ok(TranscriptClaimRecoveryResult::Inconclusive);
                }
                RecoveryReadSource::EdgeOnly => {
                    edge_only_attempt += 1;
                    if edge_only_attempt >= EDGE_COMPENSATION_MAX_ATTEMPTS {
                        return Ok(TranscriptClaimRecoveryResult::Inconclusive);
                    }
                    sleep(EDGE_COMPENSATION_RETRY_DELAY);
                }
            },
            RawRecoveryDecision::NotMatching(observed) => {
                // An exact-claim-ID compensation transition atomically persists
                // `transcript_compensated_claim_id = Some(claim_id)`. Seeing
                // that exact unique claim ID proves our compensation write
                // already committed even if its acknowledgement was lost (and
                // even within the same second or without a generation bump).
                if update
                    .expected_processing_claim_id
                    .as_deref()
                    .is_some_and(|expected| {
                        observed.transcript_compensated_claim_id.as_deref() == Some(expected)
                    })
                {
                    return Ok(TranscriptClaimRecoveryResult::AlreadySuperseded(observed));
                }
                let stale_pre_claim = observed_could_be_stale_pre_claim(
                    &observed,
                    pre_claim,
                    update.expected_processing_claim_id.as_deref(),
                );
                match source {
                    RecoveryReadSource::Origin => {
                        return Ok(if stale_pre_claim {
                            TranscriptClaimRecoveryResult::Inconclusive
                        } else {
                            TranscriptClaimRecoveryResult::AlreadySuperseded(observed)
                        });
                    }
                    RecoveryReadSource::EdgeAfterOriginNotFound => {
                        return Ok(TranscriptClaimRecoveryResult::Inconclusive);
                    }
                    RecoveryReadSource::EdgeOnly => {
                        edge_only_attempt += 1;
                        if !stale_pre_claim
                            && (observed.transcript_terminal
                                || edge_only_attempt >= EDGE_COMPENSATION_MAX_ATTEMPTS)
                        {
                            return Ok(TranscriptClaimRecoveryResult::AlreadySuperseded(observed));
                        }
                        if edge_only_attempt >= EDGE_COMPENSATION_MAX_ATTEMPTS {
                            return Ok(TranscriptClaimRecoveryResult::Inconclusive);
                        }
                        sleep(EDGE_COMPENSATION_RETRY_DELAY);
                    }
                }
            }
        }
    }
}

/// Authoritatively recover an undispatched `Processing` claim.
/// Distinguishes a proven relinquishment or post-claim supersession, an
/// explicit JSON `"null"` erasure fence (clearing recovery without recreating
/// metadata), and stale pre-claim reads (from origin lag, origin 404 edge
/// fallback, or persistent edge-only lag) which remain `Inconclusive`.
pub fn recover_transcript_claim_authoritatively(
    hash: &str,
    status: crate::blossom::TranscriptStatus,
    update: TranscriptMetadataUpdate,
    pre_claim: Option<&PreClaimRecoveryFingerprint>,
    fence_uncommitted_kv_generation: Option<u64>,
) -> Result<TranscriptClaimRecoveryResult> {
    let key = format!("{BLOB_PREFIX}{}", hash.to_lowercase());
    let store = open_store()?;
    let result = recover_transcript_claim_with_io(
        status,
        &update,
        pre_claim,
        fence_uncommitted_kv_generation,
        || match crate::kv_origin::lookup(&key) {
            Ok(Some(Some(entry))) => {
                let body = String::from_utf8(entry.body)
                    .map_err(|_| "Invalid UTF-8 for blob metadata".to_string())?;
                Ok((RecoveryReadSource::Origin, Some((body, entry.generation))))
            }
            Ok(Some(None)) => {
                let edge = match observe_kv(KvOperation::Lookup, store.lookup(&key)) {
                    Ok(mut lookup) => {
                        let generation = lookup.current_generation();
                        Ok(Some((lookup.take_body().into_string(), generation)))
                    }
                    Err(KVStoreError::ItemNotFound) => Ok(None),
                    Err(error) => Err(format!("Failed to load blob metadata: {error}")),
                }?;
                Ok((RecoveryReadSource::EdgeAfterOriginNotFound, edge))
            }
            Ok(None) => {
                let edge = match observe_kv(KvOperation::Lookup, store.lookup(&key)) {
                    Ok(mut lookup) => {
                        let generation = lookup.current_generation();
                        Ok(Some((lookup.take_body().into_string(), generation)))
                    }
                    Err(KVStoreError::ItemNotFound) => Ok(None),
                    Err(error) => Err(format!("Failed to load blob metadata: {error}")),
                }?;
                Ok((RecoveryReadSource::EdgeOnly, edge))
            }
            Err(error) => Err(format!("Failed to load blob metadata: {error}")),
        },
        |value, generation, time_to_live| {
            let insert = || {
                let builder = match generation {
                    Some(generation) => store.build_insert().if_generation_match(generation),
                    None => store.build_insert().mode(InsertMode::Add),
                };
                match time_to_live {
                    Some(ttl) => builder.time_to_live(ttl),
                    None => builder,
                }
            };
            let written = retry_throttled_write(|| insert().execute(&key, value.as_str()));
            match observe_kv(
                if generation.is_some() {
                    KvOperation::InsertCas
                } else {
                    KvOperation::InsertAdd
                },
                written,
            ) {
                Ok(()) => Ok(true),
                Err(KVStoreError::ItemPreconditionFailed) => Ok(false),
                Err(KVStoreError::TooManyRequests) => {
                    Err("Rate limited storing blob metadata: TooManyRequests".to_string())
                }
                Err(error) => Err(format!("Failed to store blob metadata: {error}")),
            }
        },
        std::thread::sleep,
    )
    .map_err(BlossomError::MetadataError)?;
    if matches!(
        result,
        TranscriptClaimRecoveryResult::Relinquished(_) | TranscriptClaimRecoveryResult::Erased
    ) {
        invalidate_metadata_cache(hash);
    }
    Ok(result)
}

/// Relinquish an undispatched playback `Processing` claim using
/// `OriginPreferred` reads whenever the request secret budget allows
/// `kv_origin_read_token`, falling back to bounded edge-first revalidation on
/// secret-budget-constrained paths (e.g., translated `.vtt?lang=...` after
/// B2+GCS misses) while always preserving the exact-owner claim guard.
pub fn compensate_transcript_claim_with_observed(
    hash: &str,
    status: crate::blossom::TranscriptStatus,
    update: TranscriptMetadataUpdate,
    pre_claim_observed: Option<(Option<crate::blossom::TranscriptStatus>, Option<u64>)>,
) -> Result<(StatusUpdateOutcome, BlobMetadata)> {
    let read_mode = if crate::request_bindings::can_read_secret("kv_origin_read_token") {
        JsonRead::OriginPreferred
    } else {
        JsonRead::EdgeFirst
    };
    compensate_transcript_claim_with_revalidation_io(
        read_mode,
        pre_claim_observed,
        || update_transcript_status_with_read_mode(hash, status, update.clone(), read_mode),
        std::thread::sleep,
    )
}

pub fn update_transcript_status(
    hash: &str,
    status: crate::blossom::TranscriptStatus,
    update: TranscriptMetadataUpdate,
) -> Result<StatusUpdateOutcome> {
    update_transcript_status_with_read_mode(hash, status, update, JsonRead::EdgeFirst)
        .map(|(outcome, _)| outcome)
}

/// Conditionally mutate a persisted subtitle job using KV generation CAS so
/// concurrent completions or redispatches cannot be clobbered.
pub fn update_subtitle_job_conditionally<R, F>(job_id: &str, mutate: F) -> Result<Option<R>>
where
    F: FnMut(&mut SubtitleJob) -> Option<R>,
{
    let key = format!("{}{}", SUBTITLE_JOB_PREFIX, job_id);
    with_json_store_io(
        &key,
        "subtitle job",
        JsonRead::EdgeFirst,
        Some("subtitle_job"),
        None,
        |lookup, write, _| update_subtitle_job_with_io(mutate, lookup, write),
    )
}

/// Outcome of a conditional subtitle-job CAS mutation, explicitly separating a
/// missing record (`NotFound` — retryable for tracked webhooks experiencing
/// KV visibility lag) from a deliberate idempotent no-op (`Unchanged`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubtitleJobCasOutcome<R> {
    Updated(R),
    Unchanged,
    NotFound,
}

/// Conditionally mutate a persisted subtitle job using origin-preferred reads
/// (when KV origin is configured) and distinguish `NotFound` from `Unchanged`.
pub fn update_subtitle_job_conditionally_origin_preferred_status<R, F>(
    job_id: &str,
    mutate: F,
) -> Result<SubtitleJobCasOutcome<R>>
where
    F: FnMut(&mut SubtitleJob) -> Option<R>,
{
    let key = format!("{}{}", SUBTITLE_JOB_PREFIX, job_id);
    with_json_store_io(
        &key,
        "subtitle job",
        JsonRead::OriginPreferred,
        Some("subtitle_job"),
        None,
        |lookup, write, _| update_subtitle_job_with_io_status(mutate, lookup, write),
    )
}

/// Conditionally mutate a persisted subtitle job using origin-preferred reads
/// (when KV origin is configured) so a webhook for a newly created `job_id`
/// cannot mistake an unpropagated edge miss for a nonexistent job.
pub fn update_subtitle_job_conditionally_origin_preferred<R, F>(
    job_id: &str,
    mutate: F,
) -> Result<Option<R>>
where
    F: FnMut(&mut SubtitleJob) -> Option<R>,
{
    match update_subtitle_job_conditionally_origin_preferred_status(job_id, mutate)? {
        SubtitleJobCasOutcome::Updated(value) => Ok(Some(value)),
        SubtitleJobCasOutcome::Unchanged | SubtitleJobCasOutcome::NotFound => Ok(None),
    }
}

pub(crate) fn update_subtitle_job_with_io_status<R, F>(
    mut mutate: F,
    lookup: &mut JsonLookup<'_>,
    write: &mut JsonWrite<'_>,
) -> std::result::Result<SubtitleJobCasOutcome<R>, String>
where
    F: FnMut(&mut SubtitleJob) -> Option<R>,
{
    update_json_conditionally_with_io(
        8,
        "subtitle job",
        |current: Option<SubtitleJob>| {
            let Some(mut job) = current else {
                return Ok(ConditionalJsonMutation::Complete(
                    SubtitleJobCasOutcome::NotFound,
                ));
            };
            let Some(result) = mutate(&mut job) else {
                return Ok(ConditionalJsonMutation::Complete(
                    SubtitleJobCasOutcome::Unchanged,
                ));
            };
            Ok(ConditionalJsonMutation::Write {
                value: job,
                result: SubtitleJobCasOutcome::Updated(result),
                time_to_live: None,
            })
        },
        lookup,
        write,
    )
}

pub(crate) fn update_subtitle_job_with_io<R, F>(
    mutate: F,
    lookup: &mut JsonLookup<'_>,
    write: &mut JsonWrite<'_>,
) -> std::result::Result<Option<R>, String>
where
    F: FnMut(&mut SubtitleJob) -> Option<R>,
{
    match update_subtitle_job_with_io_status(mutate, lookup, write)? {
        SubtitleJobCasOutcome::Updated(value) => Ok(Some(value)),
        SubtitleJobCasOutcome::Unchanged | SubtitleJobCasOutcome::NotFound => Ok(None),
    }
}

/// Get subtitle job by job id
pub fn get_subtitle_job(job_id: &str) -> Result<Option<SubtitleJob>> {
    let store = open_store()?;
    let key = format!("{}{}", SUBTITLE_JOB_PREFIX, job_id);

    match store.lookup(&key) {
        Ok(mut lookup_result) => {
            let body = lookup_result.take_body().into_string();
            let job: SubtitleJob = serde_json::from_str(&body).map_err(|e| {
                BlossomError::MetadataError(format!("Failed to parse subtitle job: {}", e))
            })?;
            Ok(Some(job))
        }
        Err(KVStoreError::ItemNotFound) => Ok(None),
        Err(e) => Err(BlossomError::MetadataError(format!(
            "Failed to lookup subtitle job: {}",
            e
        ))),
    }
}

/// Store subtitle job by id
pub fn put_subtitle_job(job: &SubtitleJob) -> Result<()> {
    let store = open_store()?;
    let key = format!("{}{}", SUBTITLE_JOB_PREFIX, job.job_id);
    let json = serde_json::to_string(job).map_err(|e| {
        BlossomError::MetadataError(format!("Failed to serialize subtitle job: {}", e))
    })?;

    store
        .insert(&key, json)
        .map_err(|e| BlossomError::MetadataError(format!("Failed to store subtitle job: {}", e)))?;

    Ok(())
}

/// Store a brand-new subtitle job record only if its key does not already exist
/// (`InsertMode::Add`), guaranteeing that a freshly generated candidate can
/// never overwrite an existing job record before its mapping claim runs.
pub fn put_subtitle_job_if_absent(job: &SubtitleJob) -> Result<()> {
    let store = open_store()?;
    let key = format!("{}{}", SUBTITLE_JOB_PREFIX, job.job_id);
    let json = serde_json::to_string(job).map_err(|e| {
        BlossomError::MetadataError(format!("Failed to serialize subtitle job: {}", e))
    })?;

    store
        .build_insert()
        .mode(InsertMode::Add)
        .execute(&key, json)
        .map_err(|e| BlossomError::MetadataError(format!("Failed to store subtitle job: {}", e)))?;

    Ok(())
}

/// Delete an unpublished losing subtitle job candidate record from KV.
/// Treats `ItemNotFound` as success.
pub fn delete_subtitle_job(job_id: &str) -> Result<()> {
    let store = open_store()?;
    let key = subtitle_job_key(job_id);
    match store.delete(&key) {
        Ok(()) | Err(KVStoreError::ItemNotFound) => Ok(()),
        Err(e) => Err(BlossomError::MetadataError(format!(
            "Failed to delete subtitle job {}: {}",
            job_id, e
        ))),
    }
}

/// Get subtitle job id by media hash
pub fn get_subtitle_job_id_by_hash(hash: &str) -> Result<Option<String>> {
    let store = open_store()?;
    let key = subtitle_hash_key(hash);
    parse_subtitle_job_lookup(store.lookup(&key))
}

/// Set subtitle job id mapping for a media hash
pub fn set_subtitle_job_id_for_hash(hash: &str, job_id: &str) -> Result<()> {
    let store = open_store()?;
    let key = format!("{}{}", SUBTITLE_HASH_PREFIX, hash.to_lowercase());
    store.insert(&key, job_id.to_string()).map_err(|e| {
        BlossomError::MetadataError(format!("Failed to store subtitle hash mapping: {}", e))
    })?;
    Ok(())
}

/// Set subtitle job id mapping for a media hash only if no mapping exists yet.
/// Prevents delayed callbacks for a superseded job from overwriting a newer
/// hash-to-job mapping.
pub fn set_subtitle_job_id_for_hash_if_absent(hash: &str, job_id: &str) -> Result<bool> {
    let store = open_store()?;
    let key = subtitle_hash_key(hash);
    match store
        .build_insert()
        .mode(InsertMode::Add)
        .execute(&key, job_id.to_string())
    {
        Ok(()) => Ok(true),
        Err(KVStoreError::ItemPreconditionFailed) => Ok(false),
        Err(e) => Err(BlossomError::MetadataError(format!(
            "Failed to store subtitle hash mapping: {}",
            e
        ))),
    }
}

/// Authoritative state of a hash-to-subtitle-job mapping at KV origin.
#[derive(Debug, Clone)]
pub enum AuthoritativeSubtitleMapping {
    /// No hash mapping exists.
    Absent,
    /// Hash mapping points to a live subtitle job record.
    Present(SubtitleJob),
    /// Hash mapping exists (`job_id`), but the referenced job record is not yet
    /// visible on origin or edge (e.g. read-after-write lag). Callers must
    /// retry lookup and return a retryable error rather than replacing a live
    /// winning mapping on a transient miss.
    Unresolved { job_id: String },
}

/// Read blob metadata directly from KV origin when configured (falling back to
/// uncached edge KV only when KV origin is unconfigured), propagating origin
/// errors. Used to revalidate `Complete` before publishing a `Ready` subtitle
/// job backfill so stale POP-cached `Complete` never publishes a terminal
/// `Ready` job after origin transitioned to `Failed` or `Processing`.
pub fn get_blob_metadata_authoritative(hash: &str) -> Result<Option<BlobMetadata>> {
    let key = format!("{BLOB_PREFIX}{}", hash.to_lowercase());
    match crate::kv_origin::lookup(&key)? {
        Some(Some(entry)) => {
            let parsed: Option<BlobMetadata> =
                serde_json::from_slice(&entry.body).map_err(|e| {
                    BlossomError::MetadataError(format!("Failed to parse blob metadata: {}", e))
                })?;
            Ok(parsed)
        }
        Some(None) => Ok(None),
        None => get_blob_metadata_uncached(hash),
    }
}

/// Read a subtitle job record directly from KV origin when origin lookups are
/// configured, falling back to edge KV when origin is unconfigured. Used by
/// job-ID polling whenever edge KV returns `None` or an apparently expired
/// `Processing` record so a lagging edge replica never reports a false 404 or
/// false timeout for a newly created or already-`Ready` job.
pub fn get_subtitle_job_authoritative(job_id: &str) -> Result<Option<SubtitleJob>> {
    let job_key = format!("{}{}", SUBTITLE_JOB_PREFIX, job_id);
    match crate::kv_origin::lookup(&job_key)? {
        Some(Some(job_entry)) => {
            let job: SubtitleJob = serde_json::from_slice(&job_entry.body)
                .map_err(|e| BlossomError::MetadataError(format!("Failed to parse subtitle job: {}", e)))?;
            Ok(Some(job))
        }
        Some(None) => Ok(None),
        None => get_subtitle_job(job_id),
    }
}

pub(crate) fn resolve_subtitle_job_mapping_and_state_with_io<
    OriginHashF,
    EdgeHashF,
    OriginJobF,
    EdgeJobF,
>(
    origin_hash_lookup: OriginHashF,
    edge_hash_lookup: EdgeHashF,
    mut origin_job_lookup: OriginJobF,
    mut edge_job_lookup: EdgeJobF,
) -> Result<AuthoritativeSubtitleMapping>
where
    OriginHashF: FnOnce() -> Result<Option<Option<blossom_core::kv_origin::OriginEntry>>>,
    EdgeHashF: FnOnce() -> Result<Option<String>>,
    OriginJobF: FnMut(&str) -> Result<Option<Option<blossom_core::kv_origin::OriginEntry>>>,
    EdgeJobF: FnMut(&str) -> Result<Option<SubtitleJob>>,
{
    match origin_hash_lookup()? {
        Some(Some(mapping_entry)) => {
            let id = String::from_utf8(mapping_entry.body).map_err(|_| {
                BlossomError::MetadataError("Invalid UTF-8 for subtitle hash mapping".into())
            })?;
            let trimmed = id.trim();
            if trimmed.is_empty() {
                return Ok(AuthoritativeSubtitleMapping::Absent);
            }
            match origin_job_lookup(trimmed)? {
                Some(Some(job_entry)) => {
                    let job: SubtitleJob =
                        serde_json::from_slice(&job_entry.body).map_err(|e| {
                            BlossomError::MetadataError(format!(
                                "Failed to parse subtitle job: {}",
                                e
                            ))
                        })?;
                    Ok(AuthoritativeSubtitleMapping::Present(job))
                }
                Some(None) | None => match edge_job_lookup(trimmed)? {
                    Some(job) => Ok(AuthoritativeSubtitleMapping::Present(job)),
                    None => Ok(AuthoritativeSubtitleMapping::Unresolved {
                        job_id: trimmed.to_string(),
                    }),
                },
            }
        }
        Some(None) => {
            // Mirror `resolve_origin_preferred_subtitle_hash_lookup`: if KV
            // origin returns 404 while edge KV already exposes a mapping (origin
            // read-after-write lag), return `Unresolved` so by-hash polling
            // returns retryable 503 instead of a false 404.
            match edge_hash_lookup()? {
                Some(job_id) => Ok(AuthoritativeSubtitleMapping::Unresolved { job_id }),
                None => Ok(AuthoritativeSubtitleMapping::Absent),
            }
        }
        None => match edge_hash_lookup()? {
            Some(job_id) => match edge_job_lookup(&job_id)? {
                Some(job) => Ok(AuthoritativeSubtitleMapping::Present(job)),
                None => Ok(AuthoritativeSubtitleMapping::Unresolved { job_id }),
            },
            None => Ok(AuthoritativeSubtitleMapping::Absent),
        },
    }
}

/// Inspect the authoritative hash-to-subtitle-job mapping AND its referenced
/// job record. Checks edge visibility whenever an origin mapping or job lookup
/// returns 404 so transient KV origin read-after-write lag never misclassifies a
/// live winning job as absent.
pub fn get_subtitle_job_mapping_and_state_authoritative(
    hash: &str,
) -> Result<AuthoritativeSubtitleMapping> {
    let hash_key = subtitle_hash_key(hash);
    resolve_subtitle_job_mapping_and_state_with_io(
        || crate::kv_origin::lookup(&hash_key),
        || get_subtitle_job_id_by_hash(hash),
        |job_id| {
            let job_key = format!("{}{}", SUBTITLE_JOB_PREFIX, job_id);
            crate::kv_origin::lookup(&job_key)
        },
        get_subtitle_job,
    )
}

/// Get subtitle job by media hash
pub fn get_subtitle_job_by_hash(hash: &str) -> Result<Option<SubtitleJob>> {
    if let Some(job_id) = get_subtitle_job_id_by_hash(hash)? {
        return get_subtitle_job(&job_id);
    }
    Ok(None)
}

pub(crate) fn resolve_origin_preferred_subtitle_hash_lookup<OriginF, EdgeF>(
    origin_lookup: OriginF,
    edge_lookup: EdgeF,
) -> Result<Option<String>>
where
    OriginF: FnOnce() -> Result<Option<Option<blossom_core::kv_origin::OriginEntry>>>,
    EdgeF: FnOnce() -> Result<Option<String>>,
{
    match origin_lookup()? {
        Some(Some(entry)) => {
            let id = String::from_utf8(entry.body).map_err(|_| {
                BlossomError::MetadataError("Invalid UTF-8 for subtitle hash mapping".into())
            })?;
            let trimmed = id.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
        Some(None) => {
            // Origin returned 404, which can reflect origin read-after-write
            // lag for a freshly published mapping already visible at the edge.
            // Treat contradictory origin-404 / edge-present observations as
            // retryable rather than silently skipping webhook job reconciliation.
            if edge_lookup()?.is_some() {
                return Err(BlossomError::ServiceUnavailable {
                    message: "Subtitle hash mapping visibility inconsistent; please retry".into(),
                    retry_after: Some("2".into()),
                });
            }
            Ok(None)
        }
        None => edge_lookup(),
    }
}

/// Resolve the canonical subtitle job ID for `hash`, preferring KV origin when
/// configured and propagating configured origin lookup failures so jobless
/// completion webhooks retry instead of missing an unpropagated mapping.
pub fn get_subtitle_job_id_by_hash_authoritative(hash: &str) -> Result<Option<String>> {
    let hash_key = subtitle_hash_key(hash);
    resolve_origin_preferred_subtitle_hash_lookup(
        || crate::kv_origin::lookup(&hash_key),
        || get_subtitle_job_id_by_hash(hash),
    )
}

/// Read the canonical subtitle job for `hash`, preferring KV origin when
/// configured and checking edge fallback on origin 404 so transient origin
/// propagation lag never hides an edge-visible job.
pub fn get_subtitle_job_by_hash_authoritative(hash: &str) -> Result<Option<SubtitleJob>> {
    match get_subtitle_job_mapping_and_state_authoritative(hash)? {
        AuthoritativeSubtitleMapping::Present(job) => Ok(Some(job)),
        AuthoritativeSubtitleMapping::Absent | AuthoritativeSubtitleMapping::Unresolved { .. } => {
            Ok(None)
        }
    }
}

/// Check if user owns the blob
pub fn check_ownership(hash: &str, pubkey: &str) -> Result<bool> {
    let metadata =
        get_blob_metadata(hash)?.ok_or_else(|| BlossomError::NotFound("Blob not found".into()))?;

    Ok(metadata.owner.to_lowercase() == pubkey.to_lowercase())
}

/// Get blobs for listing with optional status filtering
pub fn list_blobs_with_metadata(
    pubkey: &str,
    include_restricted: bool,
) -> Result<Vec<BlobMetadata>> {
    let hashes = get_user_blobs(pubkey)?;
    let mut results = Vec::new();

    for hash in hashes {
        if let Some(metadata) = get_blob_metadata(&hash)? {
            // Include if active, or if include_restricted is true
            if metadata.is_listed_for(pubkey, include_restricted) {
                results.push(metadata);
            }
        }
    }

    Ok(results)
}

// ============================================================================
// Admin Dashboard: Global Stats
// ============================================================================

/// Get global statistics
pub fn get_global_stats() -> Result<GlobalStats> {
    let store = open_store()?;

    match store.lookup(STATS_KEY) {
        Ok(mut lookup_result) => {
            let body = lookup_result.take_body().into_string();
            let stats: GlobalStats = serde_json::from_str(&body).map_err(|e| {
                BlossomError::MetadataError(format!("Failed to parse stats: {}", e))
            })?;
            Ok(stats)
        }
        Err(KVStoreError::ItemNotFound) => Ok(GlobalStats::new()),
        Err(e) => Err(BlossomError::MetadataError(format!(
            "Failed to lookup stats: {}",
            e
        ))),
    }
}

/// Store global statistics
fn put_global_stats(stats: &GlobalStats) -> Result<()> {
    let store = open_store()?;
    let json = serde_json::to_string(stats)
        .map_err(|e| BlossomError::MetadataError(format!("Failed to serialize stats: {}", e)))?;

    store
        .insert(STATS_KEY, json)
        .map_err(|e| BlossomError::MetadataError(format!("Failed to store stats: {}", e)))?;

    Ok(())
}

/// Update global stats when a blob is added (with retry for concurrent writes)
pub fn update_stats_on_add(metadata: &BlobMetadata) -> Result<()> {
    update_json_conditionally(STATS_KEY, 5, "stats add", |current| {
        let mut stats: GlobalStats = current.unwrap_or_default();
        stats.add_blob(metadata);
        Ok(ConditionalJsonMutation::Write {
            value: stats,
            result: (),
            time_to_live: None,
        })
    })
}

/// Remove a vanish batch from global stats with one conditional write.
pub fn update_stats_on_remove_batch(metadata: &[BlobMetadata]) -> Result<()> {
    const MAX_ATTEMPTS: usize = 5;

    if metadata.is_empty() {
        return Ok(());
    }

    update_json_conditionally(
        STATS_KEY,
        MAX_ATTEMPTS,
        "stats for vanish update",
        |current: Option<GlobalStats>| {
            let Some(mut stats) = current else {
                return Ok(ConditionalJsonMutation::Complete(()));
            };
            for blob in metadata {
                stats.remove_blob(blob);
            }
            Ok(ConditionalJsonMutation::Write {
                value: stats,
                result: (),
                time_to_live: None,
            })
        },
    )
}

/// Update global stats when blob status changes (with retry for concurrent writes)
pub fn update_stats_on_status_change(old_status: BlobStatus, new_status: BlobStatus) -> Result<()> {
    update_json_conditionally(STATS_KEY, 5, "stats status change", |current| {
        let mut stats: GlobalStats = current.unwrap_or_default();
        stats.update_status(old_status, new_status);
        Ok(ConditionalJsonMutation::Write {
            value: stats,
            result: (),
            time_to_live: None,
        })
    })
}

/// Increment unique uploaders count (with retry for concurrent writes)
pub fn increment_unique_uploaders() -> Result<()> {
    update_json_conditionally(STATS_KEY, 5, "unique uploaders increment", |current| {
        let mut stats: GlobalStats = current.unwrap_or_default();
        stats.unique_uploaders += 1;
        Ok(ConditionalJsonMutation::Write {
            value: stats,
            result: (),
            time_to_live: None,
        })
    })
}

/// Replace global stats entirely (used for backfill)
pub fn replace_global_stats(stats: &GlobalStats) -> Result<()> {
    update_json_conditionally(STATS_KEY,5,"replace statistics",|current:Option<GlobalStats>| {
        let mut next=stats.clone();
        next.archive_import_cursor=current.map(|s|s.archive_import_cursor).unwrap_or_default();
        Ok(ConditionalJsonMutation::Write{value:next,result:(),time_to_live:None})
    })
}

// ============================================================================
// Admin Dashboard: Recent Index
// ============================================================================

/// Get the recent uploads index
pub fn get_recent_index() -> Result<RecentIndex> {
    let store = open_store()?;

    match store.lookup(RECENT_INDEX_KEY) {
        Ok(mut lookup_result) => {
            let body = lookup_result.take_body().into_string();
            let index: RecentIndex = serde_json::from_str(&body).map_err(|e| {
                BlossomError::MetadataError(format!("Failed to parse recent index: {}", e))
            })?;
            Ok(index)
        }
        Err(KVStoreError::ItemNotFound) => Ok(RecentIndex::new()),
        Err(e) => Err(BlossomError::MetadataError(format!(
            "Failed to lookup recent index: {}",
            e
        ))),
    }
}

/// Store the recent uploads index
fn put_recent_index(index: &RecentIndex) -> Result<()> {
    let store = open_store()?;
    let json = serde_json::to_string(index).map_err(|e| {
        BlossomError::MetadataError(format!("Failed to serialize recent index: {}", e))
    })?;

    store
        .insert(RECENT_INDEX_KEY, json)
        .map_err(|e| BlossomError::MetadataError(format!("Failed to store recent index: {}", e)))?;

    Ok(())
}

/// Add a hash to the recent index (with retry for concurrent writes)
pub fn add_to_recent_index(hash: &str) -> Result<()> {
    let hash_lower = hash.to_lowercase();
    update_json_conditionally(RECENT_INDEX_KEY, 5, "recent index add", |current| {
        let mut index: RecentIndex = current.unwrap_or_default();
        index.add(hash_lower.clone());
        Ok(ConditionalJsonMutation::Write {
            value: index,
            result: (),
            time_to_live: None,
        })
    })
}

/// Remove a hash from the recent index (with retry for concurrent writes)
pub fn remove_from_recent_index(hash: &str) -> Result<()> {
    let hash_lower = hash.to_lowercase();
    update_json_conditionally(RECENT_INDEX_KEY, 5, "recent index removal", |current| {
        let Some(mut index): Option<RecentIndex> = current else {
            return Ok(ConditionalJsonMutation::Complete(()));
        };
        let original_len = index.hashes.len();
        index.remove(&hash_lower);
        if index.hashes.len() == original_len {
            return Ok(ConditionalJsonMutation::Complete(()));
        }
        Ok(ConditionalJsonMutation::Write {
            value: index,
            result: (),
            time_to_live: None,
        })
    })
}

fn apply_vanish_recent_index_update(index: &mut RecentIndex, removals: &HashSet<String>) -> bool {
    let original_len = index.hashes.len();
    index
        .hashes
        .retain(|hash| !removals.contains(&hash.to_lowercase()));
    index.hashes.len() != original_len
}

/// Remove a vanish batch from the recent index with one conditional write.
pub fn remove_from_recent_index_batch(hashes: &[String]) -> Result<()> {
    const MAX_ATTEMPTS: usize = 5;

    if hashes.is_empty() {
        return Ok(());
    }

    let removals: HashSet<String> = hashes.iter().map(|hash| hash.to_lowercase()).collect();
    update_json_conditionally(
        RECENT_INDEX_KEY,
        MAX_ATTEMPTS,
        "recent index for vanish update",
        |current: Option<RecentIndex>| {
            let Some(mut index) = current else {
                return Ok(ConditionalJsonMutation::Complete(()));
            };
            if !apply_vanish_recent_index_update(&mut index, &removals) {
                return Ok(ConditionalJsonMutation::Complete(()));
            }
            Ok(ConditionalJsonMutation::Write {
                value: index,
                result: (),
                time_to_live: None,
            })
        },
    )
}

/// Replace recent index entirely (used for backfill)
pub fn replace_recent_index(index: &RecentIndex) -> Result<()> {
    put_recent_index(index)
}

// ============================================================================
// Admin Dashboard: User Index
// ============================================================================

/// Get the user index (list of all uploaders)
pub fn get_user_index() -> Result<UserIndex> {
    let store = open_store()?;

    match store.lookup(USER_INDEX_KEY) {
        Ok(mut lookup_result) => {
            let body = lookup_result.take_body().into_string();
            let index: UserIndex = serde_json::from_str(&body).map_err(|e| {
                BlossomError::MetadataError(format!("Failed to parse user index: {}", e))
            })?;
            Ok(index)
        }
        Err(KVStoreError::ItemNotFound) => Ok(UserIndex::new()),
        Err(e) => Err(BlossomError::MetadataError(format!(
            "Failed to lookup user index: {}",
            e
        ))),
    }
}

/// Store the user index
fn put_user_index(index: &UserIndex) -> Result<()> {
    let store = open_store()?;
    let json = serde_json::to_string(index).map_err(|e| {
        BlossomError::MetadataError(format!("Failed to serialize user index: {}", e))
    })?;

    store
        .insert(USER_INDEX_KEY, json)
        .map_err(|e| BlossomError::MetadataError(format!("Failed to store user index: {}", e)))?;

    Ok(())
}

/// Add a pubkey to the user index (with retry for concurrent writes)
/// Returns true if this is a new user
pub fn add_to_user_index(pubkey: &str) -> Result<bool> {
    let pubkey_lower = pubkey.to_lowercase();

    for attempt in 0..5 {
        let mut index = get_user_index()?;

        // Check if already present
        if index.contains(&pubkey_lower) {
            return Ok(false);
        }

        index.add(pubkey_lower.clone());

        match put_user_index(&index) {
            Ok(()) => return Ok(true),
            Err(e) if attempt < 4 => {
                eprintln!("[KV] Retry {} for user index add: {}", attempt + 1, e);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(BlossomError::MetadataError(
        "Max retries exceeded for user index update".into(),
    ))
}

/// Replace user index entirely (used for backfill)
pub fn replace_user_index(index: &UserIndex) -> Result<()> {
    put_user_index(index)
}

// ============================================================================
// Provenance: Signed Auth Event Storage
// ============================================================================

/// Store a signed auth event for provenance (upload or delete)
pub fn put_auth_event(hash: &str, action: &str, auth_event_json: &str) -> Result<()> {
    let store = open_store()?;
    let key = format!("{}{}:{}", AUTH_PREFIX, hash.to_lowercase(), action);

    store
        .insert(&key, auth_event_json.to_string())
        .map_err(|e| BlossomError::MetadataError(format!("Failed to store auth event: {}", e)))?;

    Ok(())
}

/// Get a stored auth event for provenance
pub fn get_auth_event(hash: &str, action: &str) -> Result<Option<String>> {
    let store = open_store()?;
    let key = format!("{}{}:{}", AUTH_PREFIX, hash.to_lowercase(), action);

    match store.lookup(&key) {
        Ok(mut lookup_result) => {
            let body = lookup_result.take_body().into_string();
            Ok(Some(body))
        }
        Err(KVStoreError::ItemNotFound) => Ok(None),
        Err(e) => Err(BlossomError::MetadataError(format!(
            "Failed to lookup auth event: {}",
            e
        ))),
    }
}

// ============================================================================
// Tombstones: Prevent re-upload of legally removed content
// ============================================================================

/// Store a tombstone for legally removed content
pub fn put_tombstone(hash: &str, reason: &str) -> Result<()> {
    let store = open_store()?;
    let key = format!("{}{}", TOMBSTONE_PREFIX, hash.to_lowercase());

    let timestamp = crate::storage::current_timestamp();
    let json = format!(
        r#"{{"reason":"{}","removed_at":"{}"}}"#,
        reason.replace('"', "\\\""),
        timestamp
    );

    store
        .insert(&key, json)
        .map_err(|e| BlossomError::MetadataError(format!("Failed to store tombstone: {}", e)))?;

    Ok(())
}

/// Check if a hash has a tombstone (legally removed)
pub fn get_tombstone(hash: &str) -> Result<Option<String>> {
    let store = open_store()?;
    let key = format!("{}{}", TOMBSTONE_PREFIX, hash.to_lowercase());

    match observe_kv(KvOperation::Lookup, store.lookup(&key)) {
        Ok(mut lookup_result) => {
            let body = lookup_result.take_body().into_string();
            Ok(Some(body))
        }
        Err(KVStoreError::ItemNotFound) => Ok(None),
        Err(e) => Err(BlossomError::MetadataError(format!(
            "Failed to lookup tombstone: {}",
            e
        ))),
    }
}

const RESUMABLE_SESSION_HASH_PREFIX: &str = "resumable_session:v1:";
const RESUMABLE_SESSION_HASH_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);

pub fn is_valid_resumable_session_id(upload_id: &str) -> bool {
    !upload_id.is_empty()
        && upload_id.len() <= 128
        && upload_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Record the declared sha256 for a newly opened resumable upload session so
/// hashless completion requests can enforce upload eligibility before proxying.
pub fn put_resumable_session_hash(upload_id: &str, sha256: &str) -> Result<()> {
    if !is_valid_resumable_session_id(upload_id) {
        return Err(BlossomError::Internal(
            "Invalid upload_id returned by upload service".into(),
        ));
    }
    let store = open_store()?;
    let key = format!("{RESUMABLE_SESSION_HASH_PREFIX}{upload_id}");
    store
        .build_insert()
        .mode(InsertMode::Overwrite)
        .time_to_live(RESUMABLE_SESSION_HASH_TTL)
        .execute(&key, sha256.to_ascii_lowercase())
        .map_err(|error| {
            BlossomError::MetadataError(format!("Failed to store resumable session hash: {error}"))
        })
}

/// Look up the declared sha256 recorded for a resumable upload session.
pub fn get_resumable_session_hash(upload_id: &str) -> Result<Option<String>> {
    if !is_valid_resumable_session_id(upload_id) {
        return Ok(None);
    }
    let store = open_store()?;
    let key = format!("{RESUMABLE_SESSION_HASH_PREFIX}{upload_id}");
    match observe_kv(KvOperation::Lookup, store.lookup(&key)) {
        Ok(mut lookup_result) => Ok(Some(lookup_result.take_body().into_string())),
        Err(KVStoreError::ItemNotFound) => Ok(None),
        Err(error) => Err(BlossomError::MetadataError(format!(
            "Failed to lookup resumable session hash: {error}"
        ))),
    }
}

// ============================================================================
// Blob References: Track all uploaders of same content-addressed blob
// ============================================================================

/// Get all pubkeys that have uploaded this blob
pub fn get_blob_refs(hash: &str) -> Result<Vec<String>> {
    let store = open_store()?;
    let key = format!("{}{}", REFS_PREFIX, hash.to_lowercase());
    parse_blob_refs_lookup(store.lookup(&key))
}

/// Everyone who uploaded these bytes, read at the KV origin when it is
/// configured, so an upload another POP just recorded is not missed.
pub(crate) fn get_blob_refs_authoritative(hash: &str) -> Result<Vec<String>> {
    match crate::kv_origin::lookup(&blob_refs_key(hash))? {
        Some(Some(entry)) => serde_json::from_slice(&entry.body).map_err(|error| {
            BlossomError::MetadataError(format!("Failed to parse blob refs: {error}"))
        }),
        Some(None) => Ok(Vec::new()),
        None => get_blob_refs(hash),
    }
}

/// A duplicate response needs a bounded check for in-progress account erasure.
pub(crate) fn blob_uploaders_allow_dedup(metadata: &BlobMetadata) -> Result<bool> {
    let mut uploaders = get_blob_refs(&metadata.sha256)?;
    if uploaders.len() >= blossom_core::canary::MAX_DEMAND_REFERENCES {
        return Ok(false);
    }
    uploaders.push(metadata.owner.clone());
    for uploader in &mut uploaders {
        uploader.make_ascii_lowercase();
    }
    uploaders.sort_unstable();
    uploaders.dedup();

    let store = open_store()?;
    for uploader in uploaders {
        if uploader.len() != 64 || !uploader.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Ok(false);
        }
        match store.lookup(&vanish_in_progress_key(&uploader)) {
            Ok(_) => return Ok(false),
            Err(KVStoreError::ItemNotFound) => {}
            Err(error) => {
                return Err(BlossomError::MetadataError(format!(
                    "Account erasure state unavailable: {error}"
                )));
            }
        }
    }
    Ok(true)
}

/// Remove a pubkey from the blob's references list. Returns the remaining refs.
pub fn remove_from_blob_refs(hash: &str, pubkey: &str) -> Result<Vec<String>> {
    crate::archive_import::unlink_owner(hash, &pubkey.to_lowercase())?;
    remove_fenced_ref(hash, pubkey)
}

/// Keep both discovery entries until the reference is gone. A failure before
/// this point leaves the hash available to account erasure without a DELETE retry.
pub(crate) fn unlink_user_blob(hash: &str, pubkey: &str) -> Result<()> {
    let owner = pubkey.to_lowercase();
    crate::archive_import::begin_unlink(hash, &owner)?;
    remove_fenced_ref(hash, &owner)?;
    remove_from_user_list(&owner, hash)?;
    crate::archive_import::finish_unlink(hash, &owner)
}

/// A signed retry after reference removal is restricted to the caller's own
/// pending unlink. Repeat the complete fenced unlink even on an edge refs miss.
pub(crate) fn can_retry_unlink(hash: &str, pubkey: &str) -> Result<bool> {
    crate::archive_import::unlink_pending(hash, &pubkey.to_lowercase())
}

fn remove_fenced_ref(hash: &str, pubkey: &str) -> Result<Vec<String>> {
    let owner = pubkey.to_lowercase();
    update_json_conditionally(&blob_refs_key(hash), 5, "blob refs remove", |current| {
        let mut refs: Vec<String> = current.unwrap_or_default();
        // Advance even when absent: an importer may have prepared an add-only write.
        refs.retain(|p| p != &owner);
        Ok(ConditionalJsonMutation::Write {value: refs.clone(), result: refs, time_to_live: None})
    })
}

/// Delete the entire blob refs entry
pub fn delete_blob_refs(hash: &str) -> Result<()> {
    update_json_conditionally(&blob_refs_key(hash),5,"clear blob refs",|_:Option<Vec<String>>| {
        Ok(ConditionalJsonMutation::Write {value:Vec::<String>::new(),result:(),time_to_live:None})
    })
}

/// Delete auth events for a hash (both upload and delete provenance)
pub fn delete_auth_events(hash: &str) -> Result<()> {
    let store = open_store()?;
    for key in auth_event_keys(hash) {
        match store.delete(&key) {
            Ok(()) => {}
            Err(KVStoreError::ItemNotFound) => {}
            Err(e) => {
                eprintln!("[KV] Failed to delete auth event {}: {}", key, e);
            }
        }
    }

    Ok(())
}

/// Delete subtitle data for a hash (job mapping + job record)
pub fn delete_subtitle_data(hash: &str) -> Result<()> {
    let hash_lower = hash.to_lowercase();

    // Look up the job ID from the hash mapping
    if let Some(job_id) = get_subtitle_job_id_by_hash(&hash_lower)? {
        let store = open_store()?;

        // Delete the job record
        let job_key = subtitle_job_key(&job_id);
        match store.delete(&job_key) {
            Ok(()) => {}
            Err(KVStoreError::ItemNotFound) => {}
            Err(e) => {
                eprintln!("[KV] Failed to delete subtitle job {}: {}", job_id, e);
            }
        }

        // Delete the hash -> job_id mapping
        let hash_key = subtitle_hash_key(&hash_lower);
        match store.delete(&hash_key) {
            Ok(()) => {}
            Err(KVStoreError::ItemNotFound) => {}
            Err(e) => {
                eprintln!(
                    "[KV] Failed to delete subtitle hash mapping {}: {}",
                    hash_lower, e
                );
            }
        }
    }

    Ok(())
}

/// Remove a pubkey from the user index (with retry for concurrent writes)
pub fn remove_from_user_index(pubkey: &str) -> Result<()> {
    let pubkey_lower = pubkey.to_lowercase();

    for attempt in 0..5 {
        let mut index = get_user_index()?;

        if !index.contains(&pubkey_lower) {
            return Ok(());
        }

        index.remove(&pubkey_lower);

        match put_user_index(&index) {
            Ok(()) => return Ok(()),
            Err(e) if attempt < 4 => {
                eprintln!("[KV] Retry {} for user index removal: {}", attempt + 1, e);
                continue;
            }
            Err(e) => return Err(e),
        }
    }

    Err(BlossomError::MetadataError(
        "Max retries exceeded for user index removal".into(),
    ))
}

/// Add a pubkey to the blob's references list
pub fn add_to_blob_refs(hash: &str, pubkey: &str) -> Result<()> {
    let owner = pubkey.to_lowercase();
    update_json_conditionally(&blob_refs_key(hash), 5, "blob refs add", |current| {
        let mut refs: Vec<String> = current.unwrap_or_default();
        if refs.contains(&owner) { return Ok(ConditionalJsonMutation::Complete(())); }
        refs.push(owner.clone());
        Ok(ConditionalJsonMutation::Write {value: refs, result: (), time_to_live: None})
    })
}

/// Archive associations check the permanent fence within the same CAS generation
/// observed by removal. A stale in-flight mutation must retry and see the fence.
pub(crate) fn add_archive_blob_ref(hash:&str, owner:&str)->Result<()> {
    update_json_conditionally(&blob_refs_key(hash),5,"archive blob refs",|current| {
        crate::archive_import::owner_allowed(hash,owner).map_err(|e|e.to_string())?;
        let mut refs:Vec<String>=current.unwrap_or_default();
        if refs.iter().any(|p|p==owner){return Ok(ConditionalJsonMutation::Complete(()));}
        refs.push(owner.to_string());
        Ok(ConditionalJsonMutation::Write{value:refs,result:(),time_to_live:None})
    })
}

/// Get audio mapping by source video hash
pub fn get_audio_mapping(source_hash: &str) -> Result<Option<AudioMapping>> {
    let store = open_store()?;
    let key = format!("{}{}", AUDIO_MAP_PREFIX, source_hash.to_lowercase());

    match store.lookup(&key) {
        Ok(mut lookup_result) => {
            let body = lookup_result.take_body().into_string();
            let mapping: AudioMapping = serde_json::from_str(&body).map_err(|e| {
                BlossomError::MetadataError(format!("Failed to parse audio mapping: {}", e))
            })?;
            Ok(Some(mapping))
        }
        Err(KVStoreError::ItemNotFound) => Ok(None),
        Err(e) => Err(BlossomError::MetadataError(format!(
            "Failed to lookup audio mapping: {}",
            e
        ))),
    }
}

/// Store audio mapping
pub fn put_audio_mapping(mapping: &AudioMapping) -> Result<()> {
    let store = open_store()?;
    let key = format!(
        "{}{}",
        AUDIO_MAP_PREFIX,
        mapping.source_sha256.to_lowercase()
    );
    let json = serde_json::to_string(mapping).map_err(|e| {
        BlossomError::MetadataError(format!("Failed to serialize audio mapping: {}", e))
    })?;
    store.insert(&key, json).map_err(|e| {
        BlossomError::MetadataError(format!("Failed to store audio mapping: {}", e))
    })?;
    Ok(())
}

/// Delete audio mapping for a source hash
pub fn delete_audio_mapping(source_hash: &str) -> Result<()> {
    let store = open_store()?;
    let key = format!("{}{}", AUDIO_MAP_PREFIX, source_hash.to_lowercase());

    match store.delete(&key) {
        Ok(()) => Ok(()),
        Err(KVStoreError::ItemNotFound) => Ok(()),
        Err(e) => Err(BlossomError::MetadataError(format!(
            "Failed to delete audio mapping: {}",
            e
        ))),
    }
}

/// Get all source video hashes that reference a derived audio hash.
pub fn get_audio_source_refs(audio_hash: &str) -> Result<Vec<String>> {
    let store = open_store()?;
    let key = format!("{}{}", AUDIO_REFS_PREFIX, audio_hash.to_lowercase());

    match store.lookup(&key) {
        Ok(mut lookup_result) => {
            let body = lookup_result.take_body().into_string();
            let refs: Vec<String> = serde_json::from_str(&body).map_err(|e| {
                BlossomError::MetadataError(format!("Failed to parse audio refs: {}", e))
            })?;
            Ok(refs)
        }
        Err(KVStoreError::ItemNotFound) => Ok(Vec::new()),
        Err(e) => Err(BlossomError::MetadataError(format!(
            "Failed to lookup audio refs: {}",
            e
        ))),
    }
}

/// Add a source video hash to the derived audio refs list.
pub fn add_to_audio_source_refs(audio_hash: &str, source_hash: &str) -> Result<()> {
    let source_hash_lower = source_hash.to_lowercase();

    for attempt in 0..5 {
        let mut refs = get_audio_source_refs(audio_hash)?;

        if refs.contains(&source_hash_lower) {
            return Ok(());
        }

        refs.push(source_hash_lower.clone());

        let store = open_store()?;
        let key = format!("{}{}", AUDIO_REFS_PREFIX, audio_hash.to_lowercase());
        let json = serde_json::to_string(&refs).map_err(|e| {
            BlossomError::MetadataError(format!("Failed to serialize audio refs: {}", e))
        })?;

        match store.insert(&key, json) {
            Ok(()) => return Ok(()),
            Err(e) if attempt < 4 => {
                eprintln!("[KV] Retry {} for audio refs update: {}", attempt + 1, e);
                continue;
            }
            Err(e) => {
                return Err(BlossomError::MetadataError(format!(
                    "Failed to store audio refs: {}",
                    e
                )))
            }
        }
    }

    Err(BlossomError::MetadataError(
        "Max retries exceeded for audio refs update".into(),
    ))
}

/// Remove a source video hash from the derived audio refs list. Returns the remaining refs.
pub fn remove_from_audio_source_refs(audio_hash: &str, source_hash: &str) -> Result<Vec<String>> {
    let source_hash_lower = source_hash.to_lowercase();

    for attempt in 0..5 {
        let mut refs = get_audio_source_refs(audio_hash)?;

        if !refs.contains(&source_hash_lower) {
            return Ok(refs);
        }

        refs.retain(|hash| hash != &source_hash_lower);

        let store = open_store()?;
        let key = format!("{}{}", AUDIO_REFS_PREFIX, audio_hash.to_lowercase());
        let json = serde_json::to_string(&refs).map_err(|e| {
            BlossomError::MetadataError(format!("Failed to serialize audio refs: {}", e))
        })?;

        match store.insert(&key, json) {
            Ok(()) => return Ok(refs),
            Err(e) if attempt < 4 => {
                eprintln!("[KV] Retry {} for audio refs removal: {}", attempt + 1, e);
                continue;
            }
            Err(e) => {
                return Err(BlossomError::MetadataError(format!(
                    "Failed to store audio refs: {}",
                    e
                )))
            }
        }
    }

    Err(BlossomError::MetadataError(
        "Max retries exceeded for audio refs removal".into(),
    ))
}

/// Delete the entire derived audio refs entry.
pub fn delete_audio_source_refs(audio_hash: &str) -> Result<()> {
    let store = open_store()?;
    let key = format!("{}{}", AUDIO_REFS_PREFIX, audio_hash.to_lowercase());

    match store.delete(&key) {
        Ok(()) => Ok(()),
        Err(KVStoreError::ItemNotFound) => Ok(()),
        Err(e) => Err(BlossomError::MetadataError(format!(
            "Failed to delete audio refs: {}",
            e
        ))),
    }
}

/// Serialize mirror PUT with all-version erasure. No TTL: an uncertain writer
/// must keep erasure pending until it is drained. Erasing remains permanent.
pub(crate) fn claim_b2_erasure(hash: &str) -> Result<()> {
    crate::parent_gate::claim_erasure(&open_store()?, &hash.to_lowercase())
}

/// Propagation-aware variant of [`claim_b2_erasure`] for phased vanish waves.
pub(crate) fn claim_b2_erasure_state(hash: &str) -> Result<crate::parent_gate::ErasureClaim> {
    crate::parent_gate::claim_erasure_state(&open_store()?, &hash.to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::{
        apply_vanish_recent_index_update, apply_vanish_user_list_update, duplicate_generation,
        edge_transcode_status_generation, edge_transcript_status_generation, erasure_evidence_key,
        generation_rejection, rotate_hashes_to_end, should_refresh_vanish_audit_state,
        stale_generation, status_generation_from_ms, transcode_status_event_sequence,
        transcript_status_event_sequence, vanish_audit_key, vanish_audit_state_ttl,
        vanish_in_progress_key, StatusUpdateOutcome, VanishAuditState,
    };
    use std::collections::HashSet;

    #[test]
    fn mp4_type_repair_preserves_every_other_field() {
        use blossom_core::conditional_update::ConditionalJsonMutation::{Complete, Write};

        let hash = "a".repeat(64);
        let original = serde_json::json!({
            "sha256": hash,
            "size": 1234,
            "type": "application/octet-stream",
            "status": "age_restricted",
            "video_encoding_allowed": false,
            "transcode_error_code": "archive_remux_incompatible",
            "other_metadata": {"keep": true}
        });
        let Write { value, result, .. } =
            super::mp4_type_repair(Some(original.clone()), &hash, 1234)
        else {
            panic!("expected a write for a verified MP4 mislabeled as generic");
        };
        assert!(result.unwrap());
        let mut expected = original;
        expected["type"] = serde_json::json!("video/mp4");
        assert_eq!(value, expected);
        assert!(matches!(
            super::mp4_type_repair(Some(value), &hash, 1234),
            Complete(Ok(false))
        ));
    }

    #[test]
    fn mp4_type_repair_rejects_wrong_size_other_formats_and_erased_blobs() {
        use blossom_core::conditional_update::ConditionalJsonMutation::Complete;
        use crate::error::BlossomError;

        let hash = "b".repeat(64);
        let mut blob = serde_json::json!({
            "sha256": hash,
            "size": 987,
            "type": "application/octet-stream",
            "status": "active"
        });
        assert!(matches!(
            super::mp4_type_repair(Some(blob.clone()), &hash, 988),
            Complete(Err(BlossomError::Conflict(_)))
        ));
        blob["type"] = serde_json::json!("audio/mp4");
        assert!(matches!(
            super::mp4_type_repair(Some(blob), &hash, 987),
            Complete(Err(BlossomError::Conflict(_)))
        ));
        assert!(matches!(
            super::mp4_type_repair(Some(serde_json::Value::Null), &hash, 987),
            Complete(Err(BlossomError::NotFound(_)))
        ));
    }

    #[test]
    fn mp4_type_repair_survives_stale_full_metadata_writes() {
        let mut stale = status_fixture();
        stale.mime_type = "application/octet-stream".into();
        let mut repaired = stale.clone();
        repaired.mime_type = "video/mp4".into();
        let updated = super::put_blob_metadata_with_io(
            &stale,
            &mut || Ok(Some((serde_json::to_string(&repaired).unwrap(), 5))),
            &mut |json, generation, _| {
                assert_eq!(generation, Some(5));
                let written: crate::blossom::BlobMetadata = serde_json::from_str(&json).unwrap();
                assert_eq!(written.mime_type, "video/mp4");
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(updated.mime_type, "video/mp4");
    }

    #[test]
    fn whole_record_writes_keep_the_owners_visibility_choice() {
        use crate::blossom::{BlobMetadata, BlobStatus};

        for owner_private in [true, false] {
            let mut stored = status_fixture();
            stored.owner_private = owner_private;
            // A moderation action or re-upload that read the record before the
            // owner changed it must neither publish nor hide the blob.
            let mut stale = status_fixture();
            stale.owner_private = !owner_private;
            stale.status = BlobStatus::AgeRestricted;
            let committed = super::put_blob_metadata_with_io(
                &stale,
                &mut || Ok(Some((serde_json::to_string(&stored).unwrap(), 5))),
                &mut |json, _, _| {
                    let written: BlobMetadata = serde_json::from_str(&json).unwrap();
                    assert_eq!(written.owner_private, owner_private);
                    Ok(true)
                },
            )
            .unwrap();
            assert_eq!(committed.owner_private, owner_private);
            assert_eq!(committed.status, BlobStatus::AgeRestricted);
        }
    }

    fn fallback_io<'a, 'b>(
        confirm: &'b mut super::JsonConfirm<'a>,
        overwrite: &'b mut super::JsonOverwrite<'a>,
    ) -> super::JsonFallback<'a, 'b> {
        blossom_core::conditional_update::StaleGenerationFallback {
            confirm,
            overwrite,
            outcome: None,
        }
    }

    #[test]
    fn vanish_list_fallback_waits_out_uploads_admitted_before_the_marker() {
        use super::{
            vanish_list_fallback_permitted, vanish_marker_since, vanish_marker_value,
            VANISH_FALLBACK_MIN_MARKER_AGE,
        };
        let min_age = VANISH_FALLBACK_MIN_MARKER_AGE.as_secs();
        // A resumable session opened just before the marker can complete for 24 hours.
        assert!(min_age > 24 * 60 * 60);
        let since = 1_000_000;
        assert_eq!(
            vanish_marker_since(vanish_marker_value(since).as_bytes()),
            Some(since)
        );
        assert!(!vanish_list_fallback_permitted(
            Some(since),
            since + min_age - 1
        ));
        assert!(vanish_list_fallback_permitted(Some(since), since + min_age));
        // Markers from before this change carry no start time, and unreadable ones
        // cannot prove their age.
        let legacy = br#"{"version":1,"state":"in_progress"}"#;
        assert_eq!(vanish_marker_since(legacy), None);
        assert_eq!(vanish_marker_since(b"null"), None);
        assert!(!vanish_list_fallback_permitted(None, u64::MAX));
        // A clock behind the marker never counts as old.
        assert!(!vanish_list_fallback_permitted(Some(since), since - 1));
    }

    #[test]
    fn vanish_lock_lapses_only_after_its_holder_can_no_longer_run() {
        use super::{vanish_lock_lapsed, vanish_lock_value, VANISH_LOCK_TTL};
        let ttl = VANISH_LOCK_TTL.as_secs();
        // Fastly ends a request after 120 seconds.
        assert!(ttl > 120);
        let acquired = 1_000_000;
        let lock = vanish_lock_value(acquired);
        assert!(!vanish_lock_lapsed(lock.as_bytes(), acquired + ttl - 1));
        assert!(vanish_lock_lapsed(lock.as_bytes(), acquired + ttl));
        // A lock without a lease time is never taken over early.
        assert!(!vanish_lock_lapsed(br#"{"version":1}"#, u64::MAX));
        assert!(!vanish_lock_lapsed(b"{", u64::MAX));
    }

    #[test]
    fn upload_completions_refuse_once_the_drain_has_elapsed() {
        use super::{
            vanish_upload_drain_elapsed, VANISH_FALLBACK_MIN_MARKER_AGE, VANISH_UPLOAD_DRAIN,
        };
        let drain = VANISH_UPLOAD_DRAIN.as_secs();
        // Completions stop at least an hour before the fallback may overwrite the list.
        assert!(VANISH_FALLBACK_MIN_MARKER_AGE.as_secs() >= drain + 60 * 60);
        let since = 1_000_000;
        assert!(!vanish_upload_drain_elapsed(None, since + drain));
        assert!(!vanish_upload_drain_elapsed(
            Some(Some(since)),
            since + drain - 1
        ));
        assert!(vanish_upload_drain_elapsed(
            Some(Some(since)),
            since + drain
        ));
        // A marker without a start time lets sessions admitted before it finish.
        assert!(!vanish_upload_drain_elapsed(Some(None), u64::MAX));
    }

    #[test]
    fn vanish_list_overwrites_on_unchanged_generation_and_keeps_empty_fence() {
        use blossom_core::conditional_update::{
            update_json_conditionally_with_stale_fallback, StaleFallbackOutcome,
        };
        use std::cell::{Cell, RefCell};
        let removals = vec!["aa".repeat(32)];
        let stored = serde_json::to_string(&removals).unwrap();
        for (origin, expected) in [
            (
                Some(Some((stored.clone(), 5))),
                Some(StaleFallbackOutcome::Written),
            ),
            (None, Some(StaleFallbackOutcome::Unconfirmed)),
        ] {
            let writes = Cell::new(0);
            let overwrites = RefCell::new(Vec::new());
            let mut confirm = || origin.clone();
            let mut overwrite = |value: String, ttl| {
                overwrites.borrow_mut().push((value, ttl));
                Ok(true)
            };
            let mut fallback = fallback_io(&mut confirm, &mut overwrite);
            let result = update_json_conditionally_with_stale_fallback(
                5,
                "list for vanish update",
                super::vanish_user_list_mutation(&removals, &[]),
                || Ok(Some((stored.clone(), 5))),
                |_, expected, _| {
                    assert_eq!(expected, Some(5));
                    writes.set(writes.get() + 1);
                    Ok(false)
                },
                &mut fallback,
            );
            assert_eq!(fallback.outcome, expected);
            assert_eq!(writes.get(), 5);
            if expected == Some(StaleFallbackOutcome::Written) {
                // The emptied list is written in place without a TTL, so the key stays as
                // the generation fence against delayed add-only imports.
                assert_eq!(result, Ok(true));
                assert_eq!(*overwrites.borrow(), vec![("[]".to_string(), None)]);
            } else {
                assert!(result.unwrap_err().contains("changed too many times"));
                assert!(overwrites.borrow().is_empty());
            }
        }
    }

    pub(super) fn status_fixture() -> crate::blossom::BlobMetadata {
        serde_json::from_value(serde_json::json!({
            "sha256": "a1".repeat(32), "size": 100, "type": "video/mp4",
            "uploaded": "2026-01-01T00:00:00Z", "owner": "b2".repeat(32),
            "status": "active", "transcode_status": "processing",
            "transcode_generation": 10, "transcode_attempt_count": 2,
            "video_encoding_allowed": true
        }))
        .unwrap()
    }

    #[test]
    fn transcript_status_cas_blocks_non_authoritative_failure_overwriting_concurrent_completion() {
        use crate::blossom::TranscriptStatus;

        for error_code in [
            "transcription_queue_full",
            "lock_failed",
            "lock_lease_expired",
        ] {
            let mut initial = status_fixture();
            initial.transcript_status = Some(TranscriptStatus::Processing);
            initial.transcript_generation = Some(50);

            let mut completed = initial.clone();
            completed.transcript_status = Some(TranscriptStatus::Complete);
            completed.transcript_generation = Some(100);
            completed.transcript_error_code = None;
            completed.transcript_attempt_count = 0;

            let mut reads = vec![
                Some((serde_json::to_string(&Some(initial)).unwrap(), 1u64)),
                Some((serde_json::to_string(&Some(completed.clone())).unwrap(), 2u64)),
            ]
            .into_iter();
            let mut writes = Vec::new();
            let update = super::TranscriptMetadataUpdate {
                error_code: Some(error_code.to_string()),
                error_message: Some("non-owner failure".to_string()),
                last_attempt_at: Some("2026-12-28T00:00:05Z".to_string()),
                retry_after: Some(1_800_000_005),
                terminal: Some(false),
                increment_attempt_count: error_code == "lock_failed",
                generation: Some(101),
                require_generation_after_versioned: true,
                malformed_generation: false,
                ..Default::default()
            };

            let outcome = super::update_transcript_status_with_io(
                TranscriptStatus::Failed,
                &update,
                &mut || Ok(reads.next().flatten()),
                &mut |json, generation, _| {
                    writes.push((generation, json));
                    // First write conflicts because completion committed at gen 2;
                    // a watermark-only write on gen 2 succeeds.
                    Ok(generation == Some(2))
                },
            )
            .unwrap();

            assert_eq!(
                outcome,
                Some(StatusUpdateOutcome::IgnoredNonAuthoritative {
                    incoming: Some(101),
                    stored: Some(100),
                }),
                "{error_code} must be ignored after CAS reload sees Complete"
            );
            if error_code == "lock_lease_expired" {
                assert_eq!(
                    writes.len(),
                    2,
                    "owner lock_lease_expired persists only the ordering watermark over Complete"
                );
                let watermarked: crate::blossom::BlobMetadata =
                    serde_json::from_str::<Option<crate::blossom::BlobMetadata>>(&writes[1].1)
                        .unwrap()
                        .unwrap();
                assert_eq!(watermarked.transcript_status, Some(TranscriptStatus::Complete));
                assert_eq!(watermarked.transcript_generation, Some(101));
                assert_eq!(watermarked.transcript_attempt_count, 0);
            } else {
                // Non-owner contention callbacks persist ONLY the separate
                // non-authoritative watermark (never downgrading Complete or
                // advancing authoritative transcript_generation), and a
                // subsequent replay of the same generation performs zero writes.
                assert_eq!(
                    writes.len(),
                    2,
                    "{error_code} persists only the non-authoritative watermark over Complete"
                );
                let watermarked: crate::blossom::BlobMetadata =
                    serde_json::from_str::<Option<crate::blossom::BlobMetadata>>(&writes[1].1)
                        .unwrap()
                        .unwrap();
                assert_eq!(watermarked.transcript_status, Some(TranscriptStatus::Complete));
                assert_eq!(watermarked.transcript_generation, Some(100));
                assert_eq!(watermarked.transcript_attempt_count, 0);
                assert_eq!(
                    watermarked.transcript_last_non_authoritative_generation,
                    Some(101)
                );
                let replay = super::update_transcript_status_with_io(
                    TranscriptStatus::Failed,
                    &update,
                    &mut || Ok(Some((writes[1].1.clone(), 3))),
                    &mut |_, _, _| panic!("{error_code} replay must perform zero writes"),
                )
                .unwrap();
                assert!(matches!(
                    replay,
                    Some(StatusUpdateOutcome::IgnoredNonAuthoritative { .. })
                ));
            }
            assert_eq!(writes[0].0, Some(1));
        }
    }

    #[test]
    fn transcript_status_cas_revalidates_stale_generation_after_concurrent_completion() {
        use crate::blossom::TranscriptStatus;

        let mut initial = status_fixture();
        initial.transcript_status = Some(TranscriptStatus::Processing);
        initial.transcript_generation = Some(10);

        let mut completed = initial.clone();
        completed.transcript_status = Some(TranscriptStatus::Complete);
        completed.transcript_generation = Some(100);

        let mut reads = vec![
            Some((serde_json::to_string(&Some(initial)).unwrap(), 1u64)),
            Some((serde_json::to_string(&Some(completed)).unwrap(), 2u64)),
        ]
        .into_iter();
        let mut write_attempts = 0usize;
        let stale_failure = super::TranscriptMetadataUpdate {
            error_code: Some("provider_error".to_string()),
            error_message: Some("delayed failure".to_string()),
            last_attempt_at: Some("2026-12-28T00:00:05Z".to_string()),
            retry_after: None,
            terminal: Some(false),
            increment_attempt_count: true,
            generation: Some(50),
            require_generation_after_versioned: true,
            malformed_generation: false,
            ..Default::default()
        };

        let outcome = super::update_transcript_status_with_io(
            TranscriptStatus::Failed,
            &stale_failure,
            &mut || Ok(reads.next().flatten()),
            &mut |_, generation, _| {
                write_attempts += 1;
                assert_eq!(generation, Some(1));
                Ok(false)
            },
        )
        .unwrap();

        assert_eq!(
            outcome,
            Some(StatusUpdateOutcome::StaleGeneration {
                incoming: Some(50),
                stored: Some(100),
            })
        );
        assert_eq!(write_attempts, 1);
    }

    #[test]
    fn non_authoritative_lock_failed_before_completion_does_not_block_authoritative_complete() {
        use crate::blossom::TranscriptStatus;

        let mut stored = status_fixture();
        stored.transcript_status = Some(TranscriptStatus::Processing);
        stored.transcript_generation = Some(50);

        let lock_failed = super::TranscriptMetadataUpdate {
            error_code: Some("lock_failed".to_string()),
            error_message: Some("storage unavailable".to_string()),
            last_attempt_at: Some("2026-12-28T00:00:01Z".to_string()),
            retry_after: None,
            terminal: Some(false),
            increment_attempt_count: false,
            generation: Some(101),
            require_generation_after_versioned: true,
            malformed_generation: false,
            ..Default::default()
        };

        let state = std::cell::RefCell::new((stored, 1u64));
        // Replaying the same non-authoritative lock_failed callback 5 times
        // (and 5 distinct lock_failed generations) must neither burn the
        // inference retry budget nor advance transcript_generation past 50.
        // Identical replays after the first delivery are zero-write no-ops.
        for replay_idx in 0..5 {
            let outcome = super::update_transcript_status_with_io(
                TranscriptStatus::Failed,
                &lock_failed,
                &mut || {
                    let (ref blob, kv_gen) = *state.borrow();
                    Ok(Some((serde_json::to_string(&Some(blob.clone())).unwrap(), kv_gen)))
                },
                &mut |json, generation, _| {
                    let (ref mut blob, ref mut kv_gen) = *state.borrow_mut();
                    assert_eq!(generation, Some(*kv_gen));
                    *blob = serde_json::from_str::<Option<crate::blossom::BlobMetadata>>(&json)
                        .unwrap()
                        .unwrap();
                    *kv_gen += 1;
                    Ok(true)
                },
            )
            .unwrap();
            if replay_idx == 0 {
                assert_eq!(outcome, Some(StatusUpdateOutcome::Applied));
            } else {
                assert!(matches!(
                    outcome,
                    Some(StatusUpdateOutcome::IgnoredNonAuthoritative { .. })
                ));
            }
        }
        // Distinct newer non-authoritative lock_failed generations also never
        // burn attempts or advance authoritative transcript_generation.
        for distinct_gen in 102..=105 {
            let mut next_lf = lock_failed.clone();
            next_lf.generation = Some(distinct_gen);
            let outcome = super::update_transcript_status_with_io(
                TranscriptStatus::Failed,
                &next_lf,
                &mut || {
                    let (ref blob, kv_gen) = *state.borrow();
                    Ok(Some((serde_json::to_string(&Some(blob.clone())).unwrap(), kv_gen)))
                },
                &mut |json, generation, _| {
                    let (ref mut blob, ref mut kv_gen) = *state.borrow_mut();
                    assert_eq!(generation, Some(*kv_gen));
                    *blob = serde_json::from_str::<Option<crate::blossom::BlobMetadata>>(&json)
                        .unwrap()
                        .unwrap();
                    *kv_gen += 1;
                    Ok(true)
                },
            )
            .unwrap();
            assert_eq!(outcome, Some(StatusUpdateOutcome::Applied));
        }
        assert_eq!(state.borrow().0.transcript_status, Some(TranscriptStatus::Failed));
        assert_eq!(state.borrow().0.transcript_attempt_count, 0);
        assert!(!state.borrow().0.transcript_terminal);
        // Non-authoritative lock_failed must NOT advance transcript_generation from 50 to 101.
        assert_eq!(state.borrow().0.transcript_generation, Some(50));

        // Authoritative lock owner completes with generation 100 (< 101, > 50).
        let complete = super::TranscriptMetadataUpdate {
            last_attempt_at: Some("2026-12-28T00:00:02Z".to_string()),
            generation: Some(100),
            require_generation_after_versioned: true,
            ..Default::default()
        };
        let outcome = super::update_transcript_status_with_io(
            TranscriptStatus::Complete,
            &complete,
            &mut || {
                let (ref blob, kv_gen) = *state.borrow();
                Ok(Some((serde_json::to_string(&Some(blob.clone())).unwrap(), kv_gen)))
            },
            &mut |json, generation, _| {
                let (ref mut blob, ref mut kv_gen) = *state.borrow_mut();
                assert_eq!(generation, Some(*kv_gen));
                *blob = serde_json::from_str::<Option<crate::blossom::BlobMetadata>>(&json)
                    .unwrap()
                    .unwrap();
                *kv_gen += 1;
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(outcome, Some(StatusUpdateOutcome::Applied));
        let final_blob = &state.borrow().0;
        assert_eq!(final_blob.transcript_status, Some(TranscriptStatus::Complete));
        assert_eq!(final_blob.transcript_generation, Some(100));
        assert_eq!(final_blob.transcript_attempt_count, 0);
        assert_eq!(final_blob.transcript_error_code, None);
    }

    #[test]
    fn blob_cas_preserves_active_retry_fence_against_delayed_processing_and_non_authoritative_updates()
    {
        use crate::blossom::TranscriptStatus;

        let now = 1_800_000_000u64;
        let fence_until = now + 185;
        let mut stored = status_fixture();
        stored.transcript_status = Some(TranscriptStatus::Processing);
        stored.transcript_generation = Some(50);

        let state = std::cell::RefCell::new((stored, 1u64));
        let apply = |status: TranscriptStatus, update: &super::TranscriptMetadataUpdate| {
            super::update_transcript_status_with_io(
                status,
                update,
                &mut || {
                    let (ref blob, kv_gen) = *state.borrow();
                    Ok(Some((serde_json::to_string(&Some(blob.clone())).unwrap(), kv_gen)))
                },
                &mut |json, generation, _| {
                    let (ref mut blob, ref mut kv_gen) = *state.borrow_mut();
                    assert_eq!(generation, Some(*kv_gen));
                    *blob = serde_json::from_str::<Option<crate::blossom::BlobMetadata>>(&json)
                        .unwrap()
                        .unwrap();
                    *kv_gen += 1;
                    Ok(true)
                },
            )
            .unwrap()
        };

        // Step 1: lock_lease_expired (gen 101) commits active fence (now + 185) and
        // advances transcript_generation to 101 so delayed earlier Processing cannot
        // resurrect Processing even after the fence expires.
        let lease_expired = super::TranscriptMetadataUpdate {
            error_code: Some("lock_lease_expired".to_string()),
            error_message: Some("publication budget expired".to_string()),
            retry_after: Some(fence_until),
            generation: Some(101),
            require_generation_after_versioned: true,
            now_epoch_secs: Some(now),
            ..Default::default()
        };
        assert_eq!(
            apply(TranscriptStatus::Failed, &lease_expired),
            Some(StatusUpdateOutcome::Applied)
        );
        assert_eq!(state.borrow().0.transcript_retry_after, Some(fence_until));
        assert_eq!(state.borrow().0.transcript_generation, Some(101));

        // Step 2: Delayed Processing AND Pending callbacks from the same expired
        // attempt (gen 100 < 101) are rejected as StaleGeneration, while newer
        // Processing/Pending callbacks (gen 102) are deferred by the active fence!
        let delayed_processing = super::TranscriptMetadataUpdate {
            generation: Some(100),
            require_generation_after_versioned: true,
            now_epoch_secs: Some(now + 1),
            ..Default::default()
        };
        let newer_processing = super::TranscriptMetadataUpdate {
            generation: Some(102),
            require_generation_after_versioned: true,
            now_epoch_secs: Some(now + 1),
            ..Default::default()
        };
        for status in [TranscriptStatus::Processing, TranscriptStatus::Pending] {
            assert_eq!(
                apply(status, &delayed_processing),
                Some(StatusUpdateOutcome::StaleGeneration {
                    incoming: Some(100),
                    stored: Some(101),
                })
            );
            assert_eq!(
                apply(status, &newer_processing),
                Some(StatusUpdateOutcome::DeferredActiveRetryFence {
                    retry_after: fence_until,
                })
            );
            assert_eq!(state.borrow().0.transcript_status, Some(TranscriptStatus::Failed));
            assert_eq!(state.borrow().0.transcript_retry_after, Some(fence_until));
        }

        // Step 3: Concurrent ordinary dispatch Processing (no generation) also reloads
        // the newly fenced record inside CAS and returns DeferredActiveRetryFence!
        let ordinary_dispatch = super::TranscriptMetadataUpdate {
            now_epoch_secs: Some(now + 2),
            ..Default::default()
        };
        assert_eq!(
            apply(TranscriptStatus::Processing, &ordinary_dispatch),
            Some(StatusUpdateOutcome::DeferredActiveRetryFence {
                retry_after: fence_until,
            })
        );
        assert_eq!(state.borrow().0.transcript_retry_after, Some(fence_until));

        // Step 4: Later non-authoritative lock_failed (missing retry_after) AND
        // transcription_queue_full (shorter retry_after = now + 5) MUST preserve
        // the longer existing fence_until!
        let lock_failed_no_retry = super::TranscriptMetadataUpdate {
            error_code: Some("lock_failed".to_string()),
            retry_after: None,
            generation: Some(102),
            require_generation_after_versioned: true,
            now_epoch_secs: Some(now + 3),
            ..Default::default()
        };
        assert_eq!(
            apply(TranscriptStatus::Failed, &lock_failed_no_retry),
            Some(StatusUpdateOutcome::Applied)
        );
        assert_eq!(state.borrow().0.transcript_retry_after, Some(fence_until));

        let shorter_queue_full = super::TranscriptMetadataUpdate {
            error_code: Some("transcription_queue_full".to_string()),
            retry_after: Some(now + 8),
            generation: Some(103),
            require_generation_after_versioned: true,
            now_epoch_secs: Some(now + 3),
            ..Default::default()
        };
        assert_eq!(
            apply(TranscriptStatus::Failed, &shorter_queue_full),
            Some(StatusUpdateOutcome::Applied)
        );
        assert_eq!(state.borrow().0.transcript_retry_after, Some(fence_until));

        // Step 5: Authoritative Complete (gen 104) STILL succeeds and clears the fence!
        let complete = super::TranscriptMetadataUpdate {
            generation: Some(104),
            require_generation_after_versioned: true,
            now_epoch_secs: Some(now + 4),
            ..Default::default()
        };
        assert_eq!(
            apply(TranscriptStatus::Complete, &complete),
            Some(StatusUpdateOutcome::Applied)
        );
        assert_eq!(state.borrow().0.transcript_status, Some(TranscriptStatus::Complete));
        assert_eq!(state.borrow().0.transcript_retry_after, None);
        assert_eq!(state.borrow().0.transcript_generation, Some(104));
    }

    #[test]
    fn duplicate_completion_cas_returns_authoritative_origin_record_after_stale_edge_conflict() {
        use crate::blossom::TranscriptStatus;

        let mut stale_edge = status_fixture();
        stale_edge.transcript_status = Some(TranscriptStatus::Processing);
        stale_edge.transcript_generation = Some(100);

        let mut origin_complete = stale_edge.clone();
        origin_complete.transcript_status = Some(TranscriptStatus::Complete);
        origin_complete.transcript_generation = Some(101);

        let mut reads = vec![
            Some((serde_json::to_string(&Some(stale_edge)).unwrap(), 1u64)),
            Some((serde_json::to_string(&Some(origin_complete)).unwrap(), 2u64)),
        ]
        .into_iter();
        let mut writes = 0usize;
        let complete_redelivery = super::TranscriptMetadataUpdate {
            generation: Some(101),
            require_generation_after_versioned: true,
            ..Default::default()
        };
        let (outcome, observed) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Complete,
            &complete_redelivery,
            &mut || Ok(reads.next().flatten()),
            &mut |_, generation, _| {
                writes += 1;
                assert_eq!(generation, Some(1));
                // Edge copy gen 1 conflicts with origin gen 2.
                Ok(false)
            },
        )
        .unwrap()
        .expect("must return DuplicateGeneration with authoritative origin snapshot");

        assert_eq!(writes, 1);
        assert_eq!(
            outcome,
            StatusUpdateOutcome::DuplicateGeneration {
                incoming: Some(101),
                stored: Some(101),
            }
        );
        assert_eq!(observed.transcript_status, Some(TranscriptStatus::Complete));
        assert_eq!(observed.transcript_generation, Some(101));
    }

    #[test]
    fn origin_preferred_duplicate_completion_rejects_stale_edge_when_origin_advanced() {
        use crate::blossom::TranscriptStatus;

        // Edge still has Complete(101), while KV origin has already advanced to
        // Processing(102). With OriginPreferred, the CAS reads origin (102) on
        // the very first lookup and returns StaleGeneration instead of a false
        // DuplicateGeneration against the stale edge copy.
        let mut stale_edge = status_fixture();
        stale_edge.transcript_status = Some(TranscriptStatus::Complete);
        stale_edge.transcript_generation = Some(101);

        let mut origin_advanced = stale_edge.clone();
        origin_advanced.transcript_status = Some(TranscriptStatus::Processing);
        origin_advanced.transcript_generation = Some(102);

        let origin_reads = std::cell::Cell::new(0u32);
        let origin_unconfigured = std::cell::Cell::new(0u32);
        let origin_errors = std::cell::Cell::new(0u32);
        let origin_body = serde_json::to_vec(&Some(origin_advanced)).unwrap();
        let edge_body = serde_json::to_string(&Some(stale_edge)).unwrap();

        let resolved = super::resolve_origin_preferred_lookup(
            "blob metadata",
            || {
                Ok(Some(Some(blossom_core::kv_origin::OriginEntry {
                    generation: 2,
                    body: origin_body.clone(),
                })))
            },
            || Ok(Some((edge_body.clone(), 1))),
            &origin_reads,
            &origin_unconfigured,
            &origin_errors,
        )
        .unwrap();
        assert_eq!(origin_reads.get(), 1);

        let mut reads = vec![resolved].into_iter();
        let mut writes = 0usize;
        let redelivered_complete = super::TranscriptMetadataUpdate {
            generation: Some(101),
            require_generation_after_versioned: true,
            ..Default::default()
        };
        let (outcome, observed) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Complete,
            &redelivered_complete,
            &mut || Ok(reads.next().flatten()),
            &mut |_, _, _| {
                writes += 1;
                Ok(true)
            },
        )
        .unwrap()
        .expect("must return StaleGeneration from origin");

        assert_eq!(writes, 0);
        assert_eq!(
            outcome,
            StatusUpdateOutcome::StaleGeneration {
                incoming: Some(101),
                stored: Some(102),
            }
        );
        assert_eq!(observed.transcript_generation, Some(102));

        // Origin-preferred subtitle hash lookup: resolves visible origin mapping
        // even when edge misses, and propagates transient origin errors.
        let resolved_id = super::resolve_origin_preferred_subtitle_hash_lookup(
            || {
                Ok(Some(Some(blossom_core::kv_origin::OriginEntry {
                    generation: 1,
                    body: b"sub_origin_winner".to_vec(),
                })))
            },
            || Ok(None),
        )
        .unwrap();
        assert_eq!(resolved_id.as_deref(), Some("sub_origin_winner"));

        let err = super::resolve_origin_preferred_subtitle_hash_lookup(
            || Err(crate::error::BlossomError::MetadataError("origin 503".into())),
            || Ok(None),
        )
        .expect_err("transient KV origin error must propagate so webhook retries");
        assert!(matches!(err, crate::error::BlossomError::MetadataError(_)));
    }

    #[test]
    fn playback_observation_never_supersedes_active_worker_or_preserved_lease() {
        use crate::blossom::TranscriptStatus;

        let now = 1_800_000_000u64;
        let lease_until = now + 240;
        let playback_obs = super::TranscriptMetadataUpdate {
            generation: None,
            now_epoch_secs: Some(now),
            passive_playback_observation: true,
            ..Default::default()
        };

        // 1. Primary VTT becomes readable while worker is still Processing
        //    (before GCS backup verification finishes): playback observation
        //    must NOT stamp Complete or a newer generation; both subsequent
        //    worker Complete(100) and Failed(100) succeed cleanly.
        let mut active_processing = status_fixture();
        active_processing.transcript_status = Some(TranscriptStatus::Processing);
        active_processing.transcript_generation = Some(50);

        let mut reads = vec![Some((
            serde_json::to_string(&Some(active_processing.clone())).unwrap(),
            1u64,
        ))]
        .into_iter();
        let mut writes = 0usize;
        let (outcome, observed) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Complete,
            &playback_obs,
            &mut || Ok(reads.next().flatten()),
            &mut |_, _, _| {
                writes += 1;
                Ok(true)
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(writes, 0);
        assert!(matches!(
            outcome,
            StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));
        assert_eq!(observed.transcript_status, Some(TranscriptStatus::Processing));
        assert_eq!(observed.transcript_generation, Some(50));

        // Subsequent worker Complete(100) and Failed(100) both apply cleanly.
        for terminal_status in [TranscriptStatus::Complete, TranscriptStatus::Failed] {
            let mut reads = vec![Some((
                serde_json::to_string(&Some(active_processing.clone())).unwrap(),
                1u64,
            ))]
            .into_iter();
            let mut committed: Option<crate::blossom::BlobMetadata> = None;
            let worker_update = super::TranscriptMetadataUpdate {
                generation: Some(100),
                require_generation_after_versioned: true,
                error_code: (terminal_status == TranscriptStatus::Failed)
                    .then(|| "backup_verification_failed".to_string()),
                ..Default::default()
            };
            let (outcome, _) = super::update_transcript_status_with_io_and_observed(
                terminal_status,
                &worker_update,
                &mut || Ok(reads.next().flatten()),
                &mut |json, _, _| {
                    committed = serde_json::from_str::<Option<crate::blossom::BlobMetadata>>(&json)
                        .unwrap();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
            assert_eq!(outcome, StatusUpdateOutcome::Applied);
            let committed = committed.expect("worker terminal write must commit");
            assert_eq!(committed.transcript_status, Some(terminal_status));
            assert_eq!(committed.transcript_generation, Some(100));
        }

        // 2. Preserved-lock failure (Failed + future transcript_retry_after):
        //    playback reading primary VTT must NEVER clear transcript_retry_after.
        let mut fenced = status_fixture();
        fenced.transcript_status = Some(TranscriptStatus::Failed);
        fenced.transcript_error_code = Some("lock_lease_expired".to_string());
        fenced.transcript_retry_after = Some(lease_until);
        fenced.transcript_generation = Some(50);

        let mut reads = vec![Some((
            serde_json::to_string(&Some(fenced.clone())).unwrap(),
            1u64,
        ))]
        .into_iter();
        let mut writes = 0usize;
        let (outcome, observed) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Complete,
            &playback_obs,
            &mut || Ok(reads.next().flatten()),
            &mut |_, _, _| {
                writes += 1;
                Ok(true)
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(writes, 0);
        assert!(matches!(
            outcome,
            StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));
        assert_eq!(observed.transcript_status, Some(TranscriptStatus::Failed));
        assert_eq!(observed.transcript_retry_after, Some(lease_until));

        // 3. Untracked idle blob (Pending, generation None): playback backfills
        //    Complete WITHOUT stamping a generation, so a racing worker's
        //    verified Complete(100), authoritative Failed(100), or preserved-lock
        //    lock_lease_expired still succeeds!
        let mut idle = status_fixture();
        idle.transcript_status = Some(TranscriptStatus::Pending);
        idle.transcript_generation = None;

        let mut reads = vec![Some((
            serde_json::to_string(&Some(idle)).unwrap(),
            1u64,
        ))]
        .into_iter();
        let mut backfilled: Option<crate::blossom::BlobMetadata> = None;
        let (outcome, _) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Complete,
            &playback_obs,
            &mut || Ok(reads.next().flatten()),
            &mut |json, _, _| {
                backfilled =
                    serde_json::from_str::<Option<crate::blossom::BlobMetadata>>(&json).unwrap();
                Ok(true)
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(outcome, StatusUpdateOutcome::Applied);
        let backfilled = backfilled.unwrap();
        assert_eq!(backfilled.transcript_status, Some(TranscriptStatus::Complete));
        assert_eq!(backfilled.transcript_generation, None);

        // Racing worker's preserved-lock failure still records retry_after over
        // the unversioned passive playback backfill.
        let mut reads = vec![Some((
            serde_json::to_string(&Some(backfilled)).unwrap(),
            2u64,
        ))]
        .into_iter();
        let mut fenced_after_backfill: Option<crate::blossom::BlobMetadata> = None;
        let preserved_lock_fail = super::TranscriptMetadataUpdate {
            error_code: Some("lock_lease_expired".to_string()),
            retry_after: Some(lease_until),
            generation: Some(100),
            now_epoch_secs: Some(now),
            ..Default::default()
        };
        let (outcome, _) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Failed,
            &preserved_lock_fail,
            &mut || Ok(reads.next().flatten()),
            &mut |json, _, _| {
                fenced_after_backfill =
                    serde_json::from_str::<Option<crate::blossom::BlobMetadata>>(&json).unwrap();
                Ok(true)
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(outcome, StatusUpdateOutcome::Applied);
        let fenced_after_backfill = fenced_after_backfill.unwrap();
        assert_eq!(
            fenced_after_backfill.transcript_status,
            Some(TranscriptStatus::Failed)
        );
        assert_eq!(fenced_after_backfill.transcript_retry_after, Some(lease_until));

        // 4. Expired Processing record (>= 900s) with readable primary VTT:
        //    passive playback observation must NOT promote it directly to
        //    Complete (required GCS backup is unverified); the edge routes it
        //    through the worker's locked cache-validation and backup-repair path.
        let mut expired_processing = status_fixture();
        expired_processing.transcript_status = Some(TranscriptStatus::Processing);
        expired_processing.transcript_generation = Some(80);
        expired_processing.transcript_last_attempt_at = Some("2026-12-28T00:00:00Z".to_string());
        let started_ts = crate::transcript_attempt_epoch_secs("2026-12-28T00:00:00Z").unwrap();

        for offset in [899u64, 900u64] {
            let obs = super::TranscriptMetadataUpdate {
                generation: None,
                now_epoch_secs: Some(started_ts + offset),
                passive_playback_observation: true,
                ..Default::default()
            };
            let mut reads = vec![Some((
                serde_json::to_string(&Some(expired_processing.clone())).unwrap(),
                1u64,
            ))]
            .into_iter();
            let mut writes = 0usize;
            let (outcome, observed) = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Complete,
                &obs,
                &mut || Ok(reads.next().flatten()),
                &mut |_, _, _| {
                    writes += 1;
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
            assert_eq!(writes, 0);
            assert!(matches!(
                outcome,
                StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
            ));
            assert_eq!(
                observed.transcript_status,
                Some(TranscriptStatus::Processing)
            );
            assert_eq!(observed.transcript_generation, Some(80));
        }

        // 5. Conditional playback admission (`PlaybackTranscriptAdmissionMode`):
        //    revalidates status, expiry, terminal flag, attempt cap, and active
        //    retry deadlines inside every CAS iteration for BOTH readable-VTT
        //    verification and missing-VTT playback dispatch.
        let refresh_update = super::TranscriptMetadataUpdate {
            last_attempt_at: Some("2026-12-28T00:15:00Z".to_string()),
            now_epoch_secs: Some(started_ts + 900),
            playback_admission: Some(super::PlaybackTranscriptAdmissionMode::ReadableVttVerification),
            ..Default::default()
        };

        // 5a. Fresh origin Processing (< 900s) -> IgnoredNonAuthoritative, 0 writes.
        let mut fresh_origin = expired_processing.clone();
        fresh_origin.transcript_last_attempt_at = Some("2026-12-28T00:10:00Z".to_string());
        let mut reads = vec![Some((
            serde_json::to_string(&Some(fresh_origin)).unwrap(),
            2u64,
        ))]
        .into_iter();
        let mut writes = 0usize;
        let (outcome, _) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Processing,
            &refresh_update,
            &mut || Ok(reads.next().flatten()),
            &mut |_, _, _| {
                writes += 1;
                Ok(true)
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(writes, 0);
        assert!(matches!(
            outcome,
            StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));

        // 5b. Terminal origin Failed -> IgnoredNonAuthoritative, 0 writes,
        //     terminal flag and error preserved.
        let mut terminal_origin = expired_processing.clone();
        terminal_origin.transcript_status = Some(TranscriptStatus::Failed);
        terminal_origin.transcript_terminal = true;
        terminal_origin.transcript_error_code = Some("audio_untranscribable".to_string());
        let mut reads = vec![Some((
            serde_json::to_string(&Some(terminal_origin)).unwrap(),
            3u64,
        ))]
        .into_iter();
        let mut writes = 0usize;
        let (outcome, observed) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Processing,
            &refresh_update,
            &mut || Ok(reads.next().flatten()),
            &mut |_, _, _| {
                writes += 1;
                Ok(true)
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(writes, 0);
        assert!(matches!(
            outcome,
            StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));
        assert_eq!(observed.transcript_status, Some(TranscriptStatus::Failed));
        assert!(observed.transcript_terminal);

        // 5c. Concurrent refresh: attempt 1 sees expired Processing (gen 1) and
        //     hits 412 conflict; CAS reload sees another POP's refreshed
        //     Processing (gen 2, < 900s) -> aborts with IgnoredNonAuthoritative!
        let mut refreshed_by_peer = expired_processing.clone();
        refreshed_by_peer.transcript_last_attempt_at = Some("2026-12-28T00:15:00Z".to_string());
        let mut reads = vec![
            Some((
                serde_json::to_string(&Some(expired_processing.clone())).unwrap(),
                1u64,
            )),
            Some((
                serde_json::to_string(&Some(refreshed_by_peer)).unwrap(),
                2u64,
            )),
        ]
        .into_iter();
        let mut write_attempts = 0usize;
        let (outcome, _) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Processing,
            &refresh_update,
            &mut || Ok(reads.next().flatten()),
            &mut |_, gen, _| {
                write_attempts += 1;
                Ok(gen != Some(1)) // Conflict on gen 1!
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(write_attempts, 1);
        assert!(matches!(
            outcome,
            StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));

        // 5d. Still expired at origin -> Applied (1 write), refreshes last_attempt_at.
        let mut reads = vec![Some((
            serde_json::to_string(&Some(expired_processing.clone())).unwrap(),
            1u64,
        ))]
        .into_iter();
        let mut committed: Option<crate::blossom::BlobMetadata> = None;
        let (outcome, _) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Processing,
            &refresh_update,
            &mut || Ok(reads.next().flatten()),
            &mut |json, _, _| {
                committed =
                    serde_json::from_str::<Option<crate::blossom::BlobMetadata>>(&json).unwrap();
                Ok(true)
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(outcome, StatusUpdateOutcome::Applied);
        assert_eq!(
            committed.unwrap().transcript_last_attempt_at.as_deref(),
            Some("2026-12-28T00:15:00Z")
        );

        // 5e. Attempt-capped or retry-fenced Processing -> rejected inside CAS.
        let mut capped_processing = expired_processing.clone();
        capped_processing.transcript_attempt_count = crate::DERIVATIVE_MAX_ATTEMPTS;
        let mut reads = vec![Some((
            serde_json::to_string(&Some(capped_processing)).unwrap(),
            1u64,
        ))]
        .into_iter();
        let mut writes = 0usize;
        let (outcome, _) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Processing,
            &refresh_update,
            &mut || Ok(reads.next().flatten()),
            &mut |_, _, _| {
                writes += 1;
                Ok(true)
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(writes, 0);
        assert!(matches!(
            outcome,
            StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));

        let mut fenced_processing = expired_processing.clone();
        fenced_processing.transcript_retry_after = Some(started_ts + 1200);
        let mut reads = vec![Some((
            serde_json::to_string(&Some(fenced_processing)).unwrap(),
            1u64,
        ))]
        .into_iter();
        let mut writes = 0usize;
        let (outcome, _) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Processing,
            &refresh_update,
            &mut || Ok(reads.next().flatten()),
            &mut |_, _, _| {
                writes += 1;
                Ok(true)
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(writes, 0);
        assert_eq!(
            outcome,
            StatusUpdateOutcome::DeferredActiveRetryFence {
                retry_after: started_ts + 1200,
            }
        );

        // 5f. Readable primary VTT with retryable backup failure after cooldown
        //     expires -> ReadableVttVerification applies cleanly so worker
        //     repairs the missing GCS backup and restores Complete.
        let mut retryable_backup_fail = status_fixture();
        retryable_backup_fail.transcript_status = Some(TranscriptStatus::Failed);
        retryable_backup_fail.transcript_error_code = Some("backup_verification_failed".to_string());
        retryable_backup_fail.transcript_retry_after = Some(started_ts + 60);
        retryable_backup_fail.transcript_attempt_count = 1;
        retryable_backup_fail.transcript_terminal = false;
        let mut reads = vec![Some((
            serde_json::to_string(&Some(retryable_backup_fail)).unwrap(),
            1u64,
        ))]
        .into_iter();
        let mut repaired_trigger = 0usize;
        let (outcome, _) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Processing,
            &refresh_update,
            &mut || Ok(reads.next().flatten()),
            &mut |_, _, _| {
                repaired_trigger += 1;
                Ok(true)
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(outcome, StatusUpdateOutcome::Applied);
        assert_eq!(repaired_trigger, 1);

        // 5g. Missing-VTT playback dispatch (`MissingVtt`): conflict against
        //     competing terminal Failed, fresh Processing, or a concurrent
        //     newer Complete aborts with no successful write and preserves the
        //     live state/watermark; legitimate repair of an unchanged Complete
        //     whose VTT is genuinely absent still succeeds.
        let missing_vtt_update = super::TranscriptMetadataUpdate {
            last_attempt_at: Some("2026-12-28T00:15:00Z".to_string()),
            now_epoch_secs: Some(started_ts + 900),
            playback_admission: Some(super::PlaybackTranscriptAdmissionMode::MissingVtt {
                observed_status: expired_processing.transcript_status,
                observed_generation: expired_processing.transcript_generation,
            }),
            ..Default::default()
        };
        let mut competing_terminal = expired_processing.clone();
        competing_terminal.transcript_status = Some(TranscriptStatus::Failed);
        competing_terminal.transcript_terminal = true;
        let mut reads = vec![
            Some((
                serde_json::to_string(&Some(expired_processing.clone())).unwrap(),
                1u64,
            )),
            Some((
                serde_json::to_string(&Some(competing_terminal)).unwrap(),
                2u64,
            )),
        ]
        .into_iter();
        let mut missing_attempts = 0usize;
        let (outcome, observed) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Processing,
            &missing_vtt_update,
            &mut || Ok(reads.next().flatten()),
            &mut |_, gen, _| {
                missing_attempts += 1;
                Ok(gen != Some(1)) // Conflict on gen 1!
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(missing_attempts, 1);
        assert!(matches!(
            outcome,
            StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));
        assert!(observed.transcript_terminal);

        // Concurrent newer Complete between Pending observation and MissingVtt
        // CAS (and Complete(50) -> Complete(51)): declines with zero writes and
        // preserves the completion watermark.
        for (obs_status, obs_gen) in [
            (Some(TranscriptStatus::Pending), None),
            (Some(TranscriptStatus::Complete), Some(50)),
        ] {
            let mut newer_complete = status_fixture();
            newer_complete.transcript_status = Some(TranscriptStatus::Complete);
            newer_complete.transcript_generation = Some(51);
            let stale_missing = super::TranscriptMetadataUpdate {
                last_attempt_at: Some("2026-12-28T00:15:00Z".to_string()),
                now_epoch_secs: Some(started_ts + 900),
                playback_admission: Some(super::PlaybackTranscriptAdmissionMode::MissingVtt {
                    observed_status: obs_status,
                    observed_generation: obs_gen,
                }),
                dispatch_claim_id: Some("stale-missing-claim".to_string()),
                ..Default::default()
            };
            let (stale_out, stale_obs) = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Processing,
                &stale_missing,
                &mut || Ok(Some((serde_json::to_string(&Some(newer_complete.clone())).unwrap(), 2))),
                &mut |_, _, _| {
                    panic!("stale missing-VTT playback must not overwrite concurrent newer Complete")
                },
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                stale_out,
                StatusUpdateOutcome::IgnoredNonAuthoritative {
                    incoming: None,
                    stored: Some(51),
                }
            );
            assert_eq!(stale_obs.transcript_status, Some(TranscriptStatus::Complete));
            assert_eq!(stale_obs.transcript_generation, Some(51));
            assert_eq!(stale_obs.transcript_dispatch_claim_id, None);
        }

        // Positive case: unchanged Complete(50) whose VTT is genuinely absent
        // is still admitted for missing-object repair.
        let mut unchanged_complete = status_fixture();
        unchanged_complete.transcript_status = Some(TranscriptStatus::Complete);
        unchanged_complete.transcript_generation = Some(50);
        let repair_missing = super::TranscriptMetadataUpdate {
            last_attempt_at: Some("2026-12-28T00:15:00Z".to_string()),
            now_epoch_secs: Some(started_ts + 900),
            playback_admission: Some(super::PlaybackTranscriptAdmissionMode::MissingVtt {
                observed_status: Some(TranscriptStatus::Complete),
                observed_generation: Some(50),
            }),
            dispatch_claim_id: Some("repair-missing-claim".to_string()),
            ..Default::default()
        };
        let mut repair_writes = 0usize;
        let (repair_out, repair_obs) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Processing,
            &repair_missing,
            &mut || {
                Ok(Some((
                    serde_json::to_string(&Some(unchanged_complete.clone())).unwrap(),
                    3,
                )))
            },
            &mut |_, _, _| {
                repair_writes += 1;
                Ok(true)
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(repair_out, StatusUpdateOutcome::Applied);
        assert_eq!(repair_writes, 1);
        assert_eq!(repair_obs.transcript_status, Some(TranscriptStatus::Processing));
        assert_eq!(
            repair_obs.transcript_dispatch_claim_id.as_deref(),
            Some("repair-missing-claim")
        );
    }

    // Run the production status transaction against a real generation-fenced
    // in-memory `TranscodeState` record; interleave another commit immediately before its first PUT.
    fn status_race(
        mut concurrent: crate::blossom::BlobMetadata,
    ) -> (StatusUpdateOutcome, crate::blossom::BlobMetadata, usize) {
        use std::cell::{Cell, RefCell};
        let base_blob = status_fixture();
        let base = super::TranscodeState::from_blob(&base_blob);
        let state = RefCell::new((serde_json::to_string(&base).unwrap(), 100u64));
        let writes = Cell::new(0);
        concurrent.sha256 = "a1".repeat(32);
        let concurrent_state = super::TranscodeState::from_blob(&concurrent);
        let mut confirm = || None;
        let mut overwrite = |_, _| Ok(false);
        let mut fallback = fallback_io(&mut confirm, &mut overwrite);
        let result = super::update_transcode_status_with_io(
            &base,
            crate::blossom::TranscodeStatus::Failed,
            Some(200),
            Some("480x480".into()),
            super::TranscodeMetadataUpdate {
                generation: Some(20),
                increment_attempt_count: true,
                error_code: Some("archive_remux_incompatible".into()),
                terminal: Some(true),
                require_generation_after_versioned: true,
                ..Default::default()
            },
            &mut || Ok(Some(state.borrow().clone())),
            &mut |json, expected, _| {
                writes.set(writes.get() + 1);
                if writes.get() == 1 {
                    *state.borrow_mut() = (serde_json::to_string(&concurrent_state).unwrap(), 101);
                }
                let mut current = state.borrow_mut();
                if expected != Some(current.1) {
                    return Ok(false);
                }
                *current = (json, current.1 + 1);
                Ok(true)
            },
            &mut fallback,
        )
        .unwrap()
        .expect("fixture exists");
        let overlay: super::TranscodeState = serde_json::from_str(&state.borrow().0).unwrap();
        let mut merged = concurrent;
        overlay.apply_to(&mut merged);
        (result, merged, writes.get())
    }

    #[test]
    fn status_cas_preserves_concurrent_unrelated_metadata() {
        let mut concurrent = status_fixture();
        concurrent.owner = "c3".repeat(32);
        concurrent.status = crate::blossom::BlobStatus::Restricted;
        concurrent.transcript_status = Some(crate::blossom::TranscriptStatus::Complete);
        concurrent.transcript_generation = Some(444);
        concurrent.video_encoding_allowed = false;
        let (outcome, stored, writes) = status_race(concurrent);
        assert_eq!(outcome, StatusUpdateOutcome::Applied);
        assert_eq!(writes, 2);
        assert_eq!(stored.owner, "c3".repeat(32));
        assert_eq!(stored.status, crate::blossom::BlobStatus::Restricted);
        assert_eq!(stored.transcript_generation, Some(444));
        assert_eq!(
            stored.transcript_status,
            Some(crate::blossom::TranscriptStatus::Complete)
        );
        assert!(!stored.video_encoding_allowed);
        assert_eq!(stored.transcode_attempt_count, 3);
        assert_eq!(stored.transcode_generation, Some(20));
        assert_eq!(stored.size, 200);
        assert_eq!(stored.dim.as_deref(), Some("480x480"));
    }

    #[test]
    fn status_cas_rechecks_newer_generation_after_conflict() {
        let mut concurrent = status_fixture();
        concurrent.transcode_generation = Some(30);
        concurrent.transcode_status = Some(crate::blossom::TranscodeStatus::Complete);
        concurrent.transcode_attempt_count = 0;
        let (outcome, stored, writes) = status_race(concurrent);
        assert_eq!(
            outcome,
            StatusUpdateOutcome::StaleGeneration {
                incoming: Some(20),
                stored: Some(30)
            }
        );
        assert_eq!(writes, 1);
        assert_eq!(
            stored.transcode_status,
            Some(crate::blossom::TranscodeStatus::Complete)
        );
        assert_eq!(stored.transcode_attempt_count, 0);
        assert_eq!(stored.size, 100);
    }

    #[test]
    fn status_cas_duplicate_race_does_not_write_or_increment_twice() {
        let mut concurrent = status_fixture();
        concurrent.transcode_generation = Some(20);
        concurrent.transcode_status = Some(crate::blossom::TranscodeStatus::Failed);
        concurrent.transcode_attempt_count = 3;
        let (outcome, stored, writes) = status_race(concurrent);
        assert_eq!(
            outcome,
            StatusUpdateOutcome::DuplicateGeneration {
                incoming: Some(20),
                stored: Some(20)
            }
        );
        assert_eq!(writes, 1);
        assert_eq!(stored.transcode_attempt_count, 3);
    }

    #[test]
    fn status_cas_does_not_recreate_erased_overlay_records() {
        use std::cell::Cell;
        let base = super::TranscodeState::from_blob(&status_fixture());
        let writes = Cell::new(0);
        let mut confirm = || None;
        let mut overwrite = |_, _| Ok(false);
        let mut fallback = fallback_io(&mut confirm, &mut overwrite);
        let outcome = super::update_transcode_status_with_io(
            &base,
            crate::blossom::TranscodeStatus::Complete,
            None,
            None,
            super::TranscodeMetadataUpdate::default(),
            &mut || Ok(Some(("null".to_string(), 100))),
            &mut |_, _, _| {
                writes.set(writes.get() + 1);
                Ok(true)
            },
            &mut fallback,
        )
        .unwrap();
        assert_eq!(outcome, None);
        assert_eq!(writes.get(), 0);
        // The record is erased after the first read but before its fenced PUT.
        let reads = Cell::new(0);
        let writes = Cell::new(0);
        let mut confirm = || None;
        let mut overwrite = |_, _| Ok(false);
        let mut fallback = fallback_io(&mut confirm, &mut overwrite);
        let result = super::update_transcode_status_with_io(
            &base,
            crate::blossom::TranscodeStatus::Complete,
            None,
            None,
            super::TranscodeMetadataUpdate {
                generation: Some(20),
                ..Default::default()
            },
            &mut || {
                reads.set(reads.get() + 1);
                Ok(Some((
                    if reads.get() == 1 {
                        serde_json::to_string(&base).unwrap()
                    } else {
                        "null".into()
                    },
                    reads.get(),
                )))
            },
            &mut |_, _, _| {
                writes.set(writes.get() + 1);
                Ok(false)
            },
            &mut fallback,
        )
        .unwrap();
        assert_eq!(result, None);
        assert_eq!(writes.get(), 1);
    }

    #[test]
    fn status_cas_keeps_storage_failure_and_exhaustion_retryable() {
        use std::cell::Cell;
        let base = super::TranscodeState::from_blob(&status_fixture());
        for explicit_error in [false, true] {
            let writes = Cell::new(0);
            let mut confirm = || None;
            let mut overwrite = |_, _| Ok(false);
            let mut fallback = fallback_io(&mut confirm, &mut overwrite);
            let result = super::update_transcode_status_with_io(
                &base,
                crate::blossom::TranscodeStatus::Complete,
                None,
                None,
                super::TranscodeMetadataUpdate {
                    generation: Some(20),
                    ..Default::default()
                },
                &mut || Ok(Some((serde_json::to_string(&base).unwrap(), 100))),
                &mut |_, _, _| {
                    writes.set(writes.get() + 1);
                    if explicit_error {
                        Err("synthetic write failure".into())
                    } else {
                        Ok(false)
                    }
                },
                &mut fallback,
            );
            assert!(result.is_err());
            assert_eq!(writes.get(), if explicit_error { 1 } else { 8 });
        }
    }

    #[test]
    fn status_cas_generation_guards_do_not_write() {
        let base = super::TranscodeState::from_blob(&status_fixture());
        for (incoming, malformed, expected) in [
            (
                None,
                false,
                StatusUpdateOutcome::MissingGeneration { stored: Some(10) },
            ),
            (
                Some(20),
                true,
                StatusUpdateOutcome::MalformedGeneration { stored: Some(10) },
            ),
        ] {
            let mut confirm = || None;
            let mut overwrite = |_, _| panic!("rejected callback must not overwrite");
            let mut fallback = fallback_io(&mut confirm, &mut overwrite);
            let result = super::update_transcode_status_with_io(
                &base,
                crate::blossom::TranscodeStatus::Failed,
                None,
                None,
                super::TranscodeMetadataUpdate {
                    generation: incoming,
                    malformed_generation: malformed,
                    require_generation_after_versioned: true,
                    increment_attempt_count: true,
                    ..Default::default()
                },
                &mut || Ok(Some((serde_json::to_string(&base).unwrap(), 100))),
                &mut |_, _, _| panic!("rejected callback must not write"),
                &mut fallback,
            )
            .unwrap();
            assert_eq!(result, Some(expected));
        }
    }

    #[test]
    fn transcode_status_overwrites_on_unchanged_generation_when_origin_confirms() {
        use blossom_core::conditional_update::StaleFallbackOutcome;
        use std::cell::{Cell, RefCell};
        let base = super::TranscodeState::from_blob(&status_fixture());
        let stored = serde_json::to_string(&base).unwrap();
        for (origin, permit, expected_outcome) in [
            (
                Some(Some((stored.clone(), 55))),
                true,
                Some(StaleFallbackOutcome::Written),
            ),
            (
                Some(Some((stored.clone(), 55))),
                false,
                Some(StaleFallbackOutcome::Refused),
            ),
            (
                Some(Some((stored.clone(), 56))),
                true,
                Some(StaleFallbackOutcome::GenerationChanged),
            ),
            (None, true, Some(StaleFallbackOutcome::Unconfirmed)),
        ] {
            let writes = Cell::new(0);
            let overwrites = RefCell::new(Vec::new());
            let mut confirm = || origin.clone();
            let mut overwrite = |value: String, ttl| {
                if !permit {
                    return Ok(false);
                }
                overwrites.borrow_mut().push((value, ttl));
                Ok(true)
            };
            let mut fallback = fallback_io(&mut confirm, &mut overwrite);
            let result = super::update_transcode_status_with_io(
                &base,
                crate::blossom::TranscodeStatus::Complete,
                Some(250),
                Some("720x720".into()),
                super::TranscodeMetadataUpdate {
                    generation: Some(20),
                    last_attempt_at: Some("2026-12-14T15:00:00Z".into()),
                    ..Default::default()
                },
                &mut || Ok(Some((stored.clone(), 55))),
                &mut |_, expected, _| {
                    assert_eq!(expected, Some(55));
                    writes.set(writes.get() + 1);
                    Ok(false)
                },
                &mut fallback,
            );
            assert_eq!(fallback.outcome, expected_outcome);
            assert_eq!(writes.get(), 8);
            if expected_outcome == Some(StaleFallbackOutcome::Written) {
                assert_eq!(result, Ok(Some(StatusUpdateOutcome::Applied)));
                let written = overwrites.borrow();
                assert_eq!(written.len(), 1);
                assert_eq!(written[0].1, None);
                let saved: super::TranscodeState = serde_json::from_str(&written[0].0).unwrap();
                assert_eq!(
                    saved.transcode_status,
                    Some(crate::blossom::TranscodeStatus::Complete)
                );
                assert_eq!(saved.transcode_generation, Some(20));
                assert_eq!(saved.transcode_attempt_count, 0);
                assert_eq!(saved.size, Some(250));
                assert_eq!(saved.dim.as_deref(), Some("720x720"));
            } else {
                assert!(result.unwrap_err().contains("changed too many times"));
                assert!(overwrites.borrow().is_empty());
            }
        }
        // Real contention (changing generations) must never trigger the fallback.
        let generation = Cell::new(55u64);
        let mut confirm = || panic!("contended writes must not invoke stale fallback");
        let mut overwrite = |_, _| panic!("contended writes must not overwrite");
        let mut fallback = fallback_io(&mut confirm, &mut overwrite);
        let contended = super::update_transcode_status_with_io(
            &base,
            crate::blossom::TranscodeStatus::Complete,
            None,
            None,
            super::TranscodeMetadataUpdate {
                generation: Some(20),
                ..Default::default()
            },
            &mut || {
                let g = generation.get();
                generation.set(g + 1);
                Ok(Some((stored.clone(), g)))
            },
            &mut |_, _, _| Ok(false),
            &mut fallback,
        );
        assert!(contended.unwrap_err().contains("changed too many times"));
        assert_eq!(fallback.outcome, None);
    }

    #[test]
    fn transcode_status_seeds_from_base_blob_when_overlay_is_absent() {
        use std::cell::{Cell, RefCell};
        let base = super::TranscodeState::from_blob(&status_fixture());
        let saved = RefCell::new(None::<String>);
        let expected_gen = Cell::new(Some(999u64));
        let mut confirm = || panic!("add-only create must not invoke stale fallback");
        let mut overwrite = |_, _| panic!("add-only create must not overwrite");
        let mut fallback = fallback_io(&mut confirm, &mut overwrite);
        let result = super::update_transcode_status_with_io(
            &base,
            crate::blossom::TranscodeStatus::Failed,
            None,
            None,
            super::TranscodeMetadataUpdate {
                generation: Some(15),
                increment_attempt_count: true,
                error_code: Some("transcode_timeout".into()),
                ..Default::default()
            },
            &mut || Ok(None),
            &mut |json, expected, _| {
                expected_gen.set(expected);
                *saved.borrow_mut() = Some(json);
                Ok(true)
            },
            &mut fallback,
        )
        .unwrap();
        assert_eq!(result, Some(StatusUpdateOutcome::Applied));
        assert_eq!(expected_gen.get(), None);
        let written: super::TranscodeState =
            serde_json::from_str(saved.borrow().as_deref().unwrap()).unwrap();
        assert_eq!(written.transcode_attempt_count, 3);
        assert_eq!(written.transcode_generation, Some(15));
        assert_eq!(
            written.transcode_status,
            Some(crate::blossom::TranscodeStatus::Failed)
        );
    }

    #[test]
    fn transcode_state_overlay_respects_newer_base_generation() {
        let mut base = status_fixture();
        base.transcode_generation = Some(30);
        base.transcode_status = Some(crate::blossom::TranscodeStatus::Complete);
        base.status = crate::blossom::BlobStatus::Banned;

        let stale_overlay = super::TranscodeState {
            transcode_status: Some(crate::blossom::TranscodeStatus::Processing),
            transcode_generation: Some(20),
            size: Some(999),
            dim: Some("100x100".into()),
            ..Default::default()
        };
        stale_overlay.apply_to(&mut base);
        assert_eq!(
            base.transcode_status,
            Some(crate::blossom::TranscodeStatus::Complete)
        );
        assert_eq!(base.transcode_generation, Some(30));
        assert_eq!(base.size, 100);
        assert_eq!(base.status, crate::blossom::BlobStatus::Banned);

        let newer_overlay = super::TranscodeState {
            transcode_status: Some(crate::blossom::TranscodeStatus::Failed),
            transcode_generation: Some(40),
            size: Some(321),
            dim: Some("640x360".into()),
            ..Default::default()
        };
        newer_overlay.apply_to(&mut base);
        assert_eq!(
            base.transcode_status,
            Some(crate::blossom::TranscodeStatus::Failed)
        );
        assert_eq!(base.transcode_generation, Some(40));
        assert_eq!(base.size, 321);
        assert_eq!(base.dim.as_deref(), Some("640x360"));
        assert_eq!(base.status, crate::blossom::BlobStatus::Banned);
    }

    #[test]
    fn clean_reupload_reset_clears_terminal_failure_and_skips_newer_completion() {
        use std::cell::RefCell;
        let mut blob = status_fixture();
        blob.transcode_status = Some(crate::blossom::TranscodeStatus::Failed);
        blob.transcode_generation = Some(20);
        blob.transcode_attempt_count = 3;
        blob.transcode_terminal = true;
        blob.transcode_error_code = Some("transcode_failed".into());
        let base = super::TranscodeState::from_blob(&blob);
        let state = RefCell::new((serde_json::to_string(&base).unwrap(), 100u64));
        super::sync_upload_transcode_state_with_io(
            &base,
            Some(crate::blossom::TranscodeStatus::Failed),
            Some(20),
            &super::UploadTranscodeSync::ResetPending,
            &mut || Ok(Some(state.borrow().clone())),
            &mut |json, expected, _| {
                let mut current = state.borrow_mut();
                if expected != Some(current.1) {
                    return Ok(false);
                }
                *current = (json, current.1 + 1);
                Ok(true)
            },
        )
        .unwrap();
        let overlay: super::TranscodeState = serde_json::from_str(&state.borrow().0).unwrap();
        let mut merged = blob.clone();
        overlay.apply_to(&mut merged);
        assert_eq!(
            merged.transcode_status,
            Some(crate::blossom::TranscodeStatus::Pending)
        );
        assert!(!merged.transcode_terminal);
        assert_eq!(merged.transcode_attempt_count, 0);
        assert_eq!(merged.transcode_error_code, None);
        assert_eq!(merged.transcode_generation, Some(20));

        // If a newer Complete(30) landed before sync ran, reset must NOT downgrade it
        // and must return the newer state so the caller's response and base write preserve it.
        let mut completed = base.clone();
        completed.transcode_status = Some(crate::blossom::TranscodeStatus::Complete);
        completed.transcode_generation = Some(30);
        completed.transcode_attempt_count = 0;
        completed.transcode_terminal = false;
        let observed = super::sync_upload_transcode_state_with_io(
            &base,
            Some(crate::blossom::TranscodeStatus::Failed),
            Some(20),
            &super::UploadTranscodeSync::ResetPending,
            &mut || Ok(Some((serde_json::to_string(&completed).unwrap(), 101))),
            &mut |_, _, _| panic!("stale reupload reset must not overwrite newer completion"),
        )
        .unwrap()
        .expect("returns observed completion");
        assert_eq!(observed.transcode_generation, Some(30));
        assert_eq!(
            observed.transcode_status,
            Some(crate::blossom::TranscodeStatus::Complete)
        );

        // Timing A: inline Complete(30) with new size and dimensions lands before sync
        // with no overlay present. Sync returns the newer state including size and dim.
        let mut inline_completed = blob.clone();
        inline_completed.transcode_status = Some(crate::blossom::TranscodeStatus::Complete);
        inline_completed.transcode_generation = Some(30);
        inline_completed.transcode_attempt_count = 0;
        inline_completed.transcode_terminal = false;
        inline_completed.size = 250;
        inline_completed.dim = Some("720x720".into());
        let inline_base = super::TranscodeState::from_blob_with_media(&inline_completed);
        let observed_inline = super::sync_upload_transcode_state_with_io(
            &inline_base,
            Some(crate::blossom::TranscodeStatus::Failed),
            Some(20),
            &super::UploadTranscodeSync::ResetPending,
            &mut || Ok(None),
            &mut |_, _, _| panic!("stale reupload reset must not overwrite newer inline completion"),
        )
        .unwrap()
        .expect("returns observed inline completion");
        let mut response_meta = blob.clone();
        observed_inline.apply_to(&mut response_meta);
        assert_eq!(response_meta.transcode_generation, Some(30));
        assert_eq!(
            response_meta.transcode_status,
            Some(crate::blossom::TranscodeStatus::Complete)
        );
        assert_eq!(response_meta.size, 250);
        assert_eq!(response_meta.dim.as_deref(), Some("720x720"));

        // Timing B: inline Complete(30) with new size and dimensions lands after sync,
        // so put_blob_metadata's newer-generation guard preserves status, size, and dim.
        let mut stale_next = blob;
        stale_next.transcode_status = Some(crate::blossom::TranscodeStatus::Pending);
        stale_next.transcode_generation = Some(20);
        stale_next.size = 100;
        stale_next.dim = None;
        super::preserve_newer_inline_transcode(&mut stale_next, &inline_completed);
        assert_eq!(stale_next.transcode_generation, Some(30));
        assert_eq!(
            stale_next.transcode_status,
            Some(crate::blossom::TranscodeStatus::Complete)
        );
        assert_eq!(stale_next.size, 250);
        assert_eq!(stale_next.dim.as_deref(), Some("720x720"));

        // First upload failure on a zero-attempt blob uses max(1) so it never double-counts.
        let mut zero_base = base;
        zero_base.transcode_status = Some(crate::blossom::TranscodeStatus::Pending);
        zero_base.transcode_generation = None;
        zero_base.transcode_attempt_count = 1; // already bumped by put_blob_metadata
        zero_base.transcode_terminal = false;
        let saved = RefCell::new(None::<String>);
        super::sync_upload_transcode_state_with_io(
            &zero_base,
            Some(crate::blossom::TranscodeStatus::Pending),
            None,
            &super::UploadTranscodeSync::RecordFailure {
                error_code: "upload_transcode_failed".into(),
                error_message: Some("bad video".into()),
                last_attempt_at: Some("2026-12-14T15:00:00Z".into()),
                terminal: false,
            },
            &mut || Ok(None),
            &mut |json, _, _| {
                *saved.borrow_mut() = Some(json);
                Ok(true)
            },
        )
        .unwrap();
        let written: super::TranscodeState =
            serde_json::from_str(saved.borrow().as_deref().unwrap()).unwrap();
        assert_eq!(written.transcode_attempt_count, 1);
        assert_eq!(
            written.transcode_status,
            Some(crate::blossom::TranscodeStatus::Failed)
        );
    }

    #[test]
    fn vanish_null_fence_blocks_late_callback_add_after_live_base_read() {
        use std::cell::Cell;
        let base = super::TranscodeState::from_blob(&status_fixture());
        let reads = Cell::new(0);
        let writes = Cell::new(0);
        let mut confirm = || panic!("erased overlay must not invoke stale fallback");
        let mut overwrite = |_, _| panic!("erased overlay must not overwrite");
        let mut fallback = fallback_io(&mut confirm, &mut overwrite);
        let outcome = super::update_transcode_status_with_io(
            &base,
            crate::blossom::TranscodeStatus::Complete,
            None,
            None,
            super::TranscodeMetadataUpdate {
                generation: Some(25),
                ..Default::default()
            },
            &mut || {
                reads.set(reads.get() + 1);
                if reads.get() == 1 {
                    // Overlay was absent when callback first read it.
                    Ok(None)
                } else {
                    // Vanish wrote the `"null"` fence before Add landed.
                    Ok(Some(("null".to_string(), 1)))
                }
            },
            &mut |_, expected, _| {
                writes.set(writes.get() + 1);
                assert_eq!(expected, None);
                Ok(false)
            },
            &mut fallback,
        )
        .unwrap();
        assert_eq!(outcome, None);
        assert_eq!(reads.get(), 2);
        assert_eq!(writes.get(), 1);
    }

    #[test]
    fn transcode_write_lock_lease_outlives_request_ceiling_and_handles_abandoned_locks() {
        use super::{
            transcode_lock_lapsed, transcode_lock_still_valid, transcode_lock_value,
            TRANSCODE_WRITE_LOCK_TTL,
        };
        let lease = TRANSCODE_WRITE_LOCK_TTL.as_secs();
        // Lease must strictly outlive the 120-second Fastly Compute request ceiling.
        assert!(lease > 120);
        let acquired = 1_700_000_000;
        let body = transcode_lock_value(acquired);
        // Active holder: not lapsed, still valid for overwrite and release.
        assert!(!transcode_lock_lapsed(body.as_bytes(), acquired + lease - 1));
        assert!(transcode_lock_still_valid(acquired, acquired + lease - 1));
        // At exact truncated `acquired + lease`, the delayed holder already stops acting
        // while takeover waits one extra second (`WHOLE_SECOND_CLOCK_MARGIN_SECS`) so
        // whole-second truncation can never overlap a live holder.
        assert!(!transcode_lock_still_valid(acquired, acquired + lease));
        assert!(!transcode_lock_lapsed(body.as_bytes(), acquired + lease));
        assert!(transcode_lock_lapsed(
            body.as_bytes(),
            acquired + lease + super::WHOLE_SECOND_CLOCK_MARGIN_SECS
        ));
        // Unparseable lock body never permits blind takeover.
        assert!(!transcode_lock_lapsed(b"1", u64::MAX));
    }

    #[test]
    fn origin_preferred_base_seed_uses_authoritative_retry_count() {
        use std::cell::RefCell;
        // Stale POP still sees Failed(20, attempts=2); origin has reset Pending(20, attempts=0).
        let mut stale_pop = status_fixture();
        stale_pop.transcode_status = Some(crate::blossom::TranscodeStatus::Failed);
        stale_pop.transcode_generation = Some(20);
        stale_pop.transcode_attempt_count = 2;

        let mut fresh_origin = stale_pop.clone();
        fresh_origin.transcode_status = Some(crate::blossom::TranscodeStatus::Pending);
        fresh_origin.transcode_attempt_count = 0;

        let origin_entry = blossom_core::kv_origin::OriginEntry {
            body: serde_json::to_vec(&fresh_origin).unwrap(),
            generation: 42,
        };
        let resolved = super::resolve_base_blob_metadata(Some(Some(origin_entry)), || {
            panic!("configured origin read must not fall back to stale POP")
        })
        .unwrap()
        .expect("origin blob exists");
        assert_eq!(resolved.transcode_attempt_count, 0);

        let base = super::TranscodeState::from_blob(&resolved);
        let saved = RefCell::new(None::<String>);
        let mut confirm = || panic!("add-only create must not invoke stale fallback");
        let mut overwrite = |_, _| panic!("add-only create must not overwrite");
        let mut fallback = fallback_io(&mut confirm, &mut overwrite);
        let outcome = super::update_transcode_status_with_io(
            &base,
            crate::blossom::TranscodeStatus::Failed,
            None,
            None,
            super::TranscodeMetadataUpdate {
                generation: Some(30),
                increment_attempt_count: true,
                error_code: Some("transcode_timeout".into()),
                ..Default::default()
            },
            &mut || Ok(None),
            &mut |json, expected, _| {
                assert_eq!(expected, None);
                *saved.borrow_mut() = Some(json);
                Ok(true)
            },
            &mut fallback,
        )
        .unwrap();
        assert_eq!(outcome, Some(StatusUpdateOutcome::Applied));
        let written: super::TranscodeState =
            serde_json::from_str(saved.borrow().as_deref().unwrap()).unwrap();
        // First failure after origin reset records attempt 1, not stale POP's 2 + 1 = 3.
        assert_eq!(written.transcode_attempt_count, 1);
        assert_eq!(written.transcode_generation, Some(30));

        // When origin is unconfigured (None), falls back to edge read.
        let unconfigured =
            super::resolve_base_blob_metadata(None, || Ok(Some(stale_pop.clone())))
                .unwrap()
                .expect("edge fallback returns blob");
        assert_eq!(unconfigured.transcode_attempt_count, 2);
    }

    #[test]
    fn transcode_admission_skips_cleanly_when_secret_budget_is_exhausted() {
        let _scope = crate::request_bindings::begin();
        assert!(crate::kv_origin::can_read_origin_for_store(true));
        for key in ["s1", "s2", "s3", "s4", "s5"] {
            let _ = crate::request_bindings::secret(key);
        }
        assert!(!crate::request_bindings::can_read_secret("kv_origin_read_token"));
        assert!(!crate::kv_origin::can_read_origin_for_store(true));
        assert!(crate::kv_origin::can_read_origin_for_store(false));
    }

    #[test]
    fn transcode_write_lock_io_handles_contention_throttled_release_stale_released_and_drop() {
        use fastly::kv_store::KVStoreError;
        use std::cell::{Cell, RefCell};
        use std::rc::Rc;
        use super::{
            parse_transcode_lock_record, TranscodeWriteLock, TRANSCODE_WRITE_LOCK_TTL,
        };

        let store: RefCell<Option<(Vec<u8>, u64)>> = RefCell::new(None);
        let next_gen = Cell::new(1u64);
        let t0 = 1_700_000_000u64;

        let cas_in_store = |expected_gen: u64, val: String| {
            let mut slot = store.borrow_mut();
            if slot.as_ref().map(|(_, g)| *g) != Some(expected_gen) {
                return Err(KVStoreError::ItemPreconditionFailed);
            }
            let g = next_gen.get();
            next_gen.set(g + 1);
            *slot = Some((val.into_bytes(), g));
            Ok(())
        };

        // 1. Fresh acquire via InsertMode::Add succeeds.
        let mut lock_a = TranscodeWriteLock::acquire_with_io(
            "transcode-lock:v1:abc".into(),
            t0,
            |val, _| {
                let mut slot = store.borrow_mut();
                if slot.is_some() {
                    return Err(KVStoreError::ItemPreconditionFailed);
                }
                let g = next_gen.get();
                next_gen.set(g + 1);
                *slot = Some((val.into_bytes(), g));
                Ok(())
            },
            || Ok(store.borrow().clone()),
            || Ok(None),
            |_, _, _| panic!("fresh add should not call CAS"),
        )
        .unwrap()
        .expect("fresh lock acquired");
        lock_a.disarm_drop();

        // 2. Concurrent second writer sees active held lock and is rejected.
        let contended = TranscodeWriteLock::acquire_with_io(
            "transcode-lock:v1:abc".into(),
            t0 + 5,
            |_, _| Err(KVStoreError::ItemPreconditionFailed),
            || Ok(store.borrow().clone()),
            || Ok(Some(store.borrow().clone())),
            |_, _, _| panic!("active held lock must not be taken over"),
        )
        .unwrap();
        assert!(contended.is_none());

        // 3. Committed release retries once on Fastly 1 write/s throttle and records watermark.
        lock_a.mark_overlay_committed(Some(30), 1);
        let release_attempts = Cell::new(0u32);
        lock_a
            .release_with_io(
                || t0 + 1,
                |val, _| {
                    let n = release_attempts.get() + 1;
                    release_attempts.set(n);
                    if n == 1 {
                        return Err(KVStoreError::TooManyRequests);
                    }
                    let g = next_gen.get();
                    next_gen.set(g + 1);
                    *store.borrow_mut() = Some((val.into_bytes(), g));
                    Ok(())
                },
                || panic!("committed release must write watermark instead of deleting"),
            )
            .expect("throttled release recovers on retry");
        assert_eq!(release_attempts.get(), 2);
        let released_gen2 = store.borrow().clone().unwrap();
        let stored_rec = parse_transcode_lock_record(&released_gen2.0).expect("released parses");
        assert_eq!(stored_rec.state, "released");
        assert_eq!(stored_rec.released_at, Some(t0 + 1));
        assert_eq!(stored_rec.last_transcode_generation, Some(30));
        assert_eq!(stored_rec.last_write_seq, 1);
        assert!(stored_rec.overlay_migrated);

        // 4. Stale POP seeing old "held" lock consults KV origin and acquires released lock via CAS.
        let stale_held_edge = super::transcode_lock_value(t0).into_bytes();
        let mut lock_b = TranscodeWriteLock::acquire_with_io(
            "transcode-lock:v1:abc".into(),
            t0 + 2,
            |_, _| Err(KVStoreError::ItemPreconditionFailed),
            || Ok(Some((stale_held_edge.clone(), 1))),
            || Ok(Some(store.borrow().clone())),
            |expected_gen, val, _| cas_in_store(expected_gen, val),
        )
        .unwrap()
        .expect("origin-confirmed released lock acquired");
        lock_b.disarm_drop();
        assert_eq!(lock_b.prev_released_at, Some(t0 + 1));
        assert_eq!(lock_b.prev_last_transcode_generation, Some(30));
        assert_eq!(lock_b.prev_last_write_seq, 1);
        assert!(lock_b.overlay_migrated());

        // Release lock_b as generation 4 ("released" at gen 40, write_seq 2).
        lock_b.mark_overlay_committed(Some(40), 2);
        lock_b
            .release_with_io(
                || t0 + 3,
                |val, _| {
                    let g = next_gen.get();
                    next_gen.set(g + 1);
                    *store.borrow_mut() = Some((val.into_bytes(), g));
                    Ok(())
                },
                || panic!("committed release must write watermark"),
            )
            .unwrap();
        let origin_gen4 = store.borrow().as_ref().unwrap().1;
        assert!(origin_gen4 > released_gen2.1);

        // 5. Stale POP seeing older "released" generation (gen 2) retries via KV origin (gen 4).
        let origin_reads = Cell::new(0u32);
        let cas_gens = RefCell::new(Vec::new());
        let mut lock_stale_released = TranscodeWriteLock::acquire_with_io(
            "transcode-lock:v1:abc".into(),
            t0 + 4,
            |_, _| Err(KVStoreError::ItemPreconditionFailed),
            || Ok(Some(released_gen2.clone())),
            || {
                origin_reads.set(origin_reads.get() + 1);
                Ok(Some(store.borrow().clone()))
            },
            |expected_gen, val, _| {
                cas_gens.borrow_mut().push(expected_gen);
                cas_in_store(expected_gen, val)
            },
        )
        .unwrap()
        .expect("stale-edge released lock recovers via origin re-read");
        lock_stale_released.disarm_drop();
        assert_eq!(origin_reads.get(), 1);
        assert_eq!(*cas_gens.borrow(), vec![released_gen2.1, origin_gen4]);
        assert_eq!(lock_stale_released.prev_last_transcode_generation, Some(40));
        assert_eq!(lock_stale_released.prev_last_write_seq, 2);

        // 6. Stale-edge released lock with origin unavailable returns None cleanly (no panic/loop).
        let unavailable = TranscodeWriteLock::acquire_with_io(
            "transcode-lock:v1:abc".into(),
            t0 + 5,
            |_, _| Err(KVStoreError::ItemPreconditionFailed),
            || Ok(Some(released_gen2.clone())),
            || Ok(None),
            |expected_gen, val, _| cas_in_store(expected_gen, val),
        )
        .unwrap();
        assert!(unavailable.is_none());

        // 7. Lapsed held lock (>= 180s + 1s clock margin) on stale edge recovers via origin re-read + CAS.
        let lapsed_at =
            t0 + 4 + TRANSCODE_WRITE_LOCK_TTL.as_secs() + super::WHOLE_SECOND_CLOCK_MARGIN_SECS;
        let mut lock_c = TranscodeWriteLock::acquire_with_io(
            "transcode-lock:v1:abc".into(),
            lapsed_at,
            |_, _| Err(KVStoreError::ItemPreconditionFailed),
            || Ok(Some((stale_held_edge.clone(), 1))),
            || Ok(Some(store.borrow().clone())),
            |expected_gen, val, _| cas_in_store(expected_gen, val),
        )
        .unwrap()
        .expect("lapsed lock taken over via origin CAS");
        lock_c.disarm_drop();

        // 8. Real Drop wiring (without disarm_drop) runs release_with_io on scope exit,
        //    and uncertain storage-write errors still persist a released watermark.
        let dropped_record: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
        {
            let mut drop_lock = TranscodeWriteLock::acquire_with_io(
                "transcode-lock:v1:drop".into(),
                t0,
                |_, _| Ok(()),
                || Ok(None),
                || Ok(None),
                |_, _, _| panic!("fresh add should not call CAS"),
            )
            .unwrap()
            .expect("drop test lock acquired");
            drop_lock.mark_uncertain_overlay_update(None, 1);
            let sink = Rc::clone(&dropped_record);
            drop_lock.set_test_drop_release(move |lock| {
                lock.release_with_io(
                    || t0 + 1,
                    |val, _| {
                        *sink.borrow_mut() = Some(val);
                        Ok(())
                    },
                    || panic!("uncertain write drop must write released watermark"),
                )
                .unwrap();
            });
            // Drop runs automatically here without calling disarm_drop().
        }
        let drop_json = dropped_record
            .borrow()
            .clone()
            .expect("Drop must run release_with_io automatically");
        let drop_rec = parse_transcode_lock_record(drop_json.as_bytes()).unwrap();
        assert_eq!(drop_rec.state, "released");
        assert_eq!(drop_rec.released_at, Some(t0 + 1));
        assert!(drop_rec.overlay_migrated);
        assert_eq!(drop_rec.last_write_seq, 1);

        // 9. Fresh no-op lock retries throttled delete and propagates persistent error.
        let mut noop_lock = TranscodeWriteLock::acquire_with_io(
            "transcode-lock:v1:noop".into(),
            t0,
            |_, _| Ok(()),
            || Ok(None),
            || Ok(None),
            |_, _, _| panic!("fresh add should not call CAS"),
        )
        .unwrap()
        .expect("fresh noop lock acquired");
        noop_lock.disarm_drop();
        let delete_attempts = Cell::new(0u32);
        noop_lock
            .release_with_io(
                || t0 + 1,
                |_, _| panic!("fresh noop release should delete"),
                || {
                    let n = delete_attempts.get() + 1;
                    delete_attempts.set(n);
                    if n == 1 {
                        Err(KVStoreError::TooManyRequests)
                    } else {
                        Ok(())
                    }
                },
            )
            .expect("throttled noop delete recovers on retry");
        assert_eq!(delete_attempts.get(), 2);

        let err = noop_lock.release_with_io(
            || t0 + 1,
            |_, _| panic!("fresh noop release should delete"),
            || Err(KVStoreError::TooManyRequests),
        );
        assert!(matches!(err, Err(KVStoreError::TooManyRequests)));
    }

    #[test]
    fn transcode_stale_fallback_refuses_to_overwrite_lagging_committed_completion() {
        use blossom_core::conditional_update::StaleFallbackOutcome;
        use fastly::kv_store::KVStoreError;
        use std::cell::{Cell, RefCell};
        use super::{
            permits_transcode_stale_fallback, TranscodeWriteLock,
            TRANSCODE_FALLBACK_MIN_QUIET_SECS,
        };

        let t0 = 1_700_000_000u64;
        // Writer A committed Complete(30) with write_seq=2 and released its lock at t0.
        let released = super::transcode_lock_released_value(
            t0,
            Some(t0),
            Some(30),
            2,
            true,
            false,
            None,
            None,
            None,
            None,
            None,
            false,
        )
        .into_bytes();
        let mut lock_b = TranscodeWriteLock::acquire_with_io(
            "transcode-lock:v1:abc".into(),
            t0 + 2,
            |_, _| Err(KVStoreError::ItemPreconditionFailed),
            || Ok(Some((released.clone(), 7))),
            || Ok(None),
            |expected, _, _| {
                assert_eq!(expected, 7);
                Ok(())
            },
        )
        .unwrap()
        .expect("Writer B acquires released lock");
        lock_b.disarm_drop();

        // Both edge reads and KV origin API still lag at Processing(10, write_seq=1) while real KV holds Complete(30, write_seq=2).
        let mut lagging_blob = status_fixture();
        lagging_blob.transcode_status = Some(crate::blossom::TranscodeStatus::Processing);
        lagging_blob.transcode_generation = Some(10);
        let mut lagging_state = super::TranscodeState::from_blob(&lagging_blob);
        lagging_state.write_seq = 1;
        let lagging_json = serde_json::to_string(&lagging_state).unwrap();

        let overwrites = RefCell::new(Vec::new());
        let cas_writes = Cell::new(0u32);
        let confirmed_body = RefCell::new(None::<String>);
        let mut confirm = || {
            *confirmed_body.borrow_mut() = Some(lagging_json.clone());
            Some(Some((lagging_json.clone(), 55)))
        };
        let mut overwrite = |value: String, ttl| {
            // Exercise the production `permits_transcode_stale_fallback` predicate directly.
            if !permits_transcode_stale_fallback(
                &lock_b,
                t0 + 2,
                confirmed_body.borrow().as_deref(),
                || true,
            ) {
                return Ok(false);
            }
            overwrites.borrow_mut().push((value, ttl));
            Ok(true)
        };
        let mut fallback = fallback_io(&mut confirm, &mut overwrite);
        let result = super::update_transcode_status_with_io(
            &lagging_state,
            crate::blossom::TranscodeStatus::Failed,
            None,
            None,
            super::TranscodeMetadataUpdate {
                generation: Some(20),
                increment_attempt_count: true,
                error_code: Some("delayed_failure".into()),
                ..Default::default()
            },
            &mut || Ok(Some((lagging_json.clone(), 55))),
            &mut |_, _, _| {
                cas_writes.set(cas_writes.get() + 1);
                Ok(false)
            },
            &mut fallback,
        );
        assert!(result.unwrap_err().contains("changed too many times"));
        assert_eq!(cas_writes.get(), 8);
        assert_eq!(fallback.outcome, Some(StaleFallbackOutcome::Refused));
        assert!(
            overwrites.borrow().is_empty(),
            "delayed Failed(20) must never overwrite hidden Complete(30)"
        );

        let after_quiet = t0 + TRANSCODE_FALLBACK_MIN_QUIET_SECS + 10;
        // Same-generation body with older write_seq (e.g., before clean-reupload reset) is refused
        // even after the quiet window passes.
        let mut same_gen_stale_seq = lagging_state.clone();
        same_gen_stale_seq.transcode_generation = Some(30);
        same_gen_stale_seq.write_seq = 1;
        let same_gen_stale_json = serde_json::to_string(&same_gen_stale_seq).unwrap();
        assert!(!permits_transcode_stale_fallback(
            &lock_b,
            after_quiet,
            Some(&same_gen_stale_json),
            || true,
        ));
        // Generation-only refusal branch: write_seq >= 2 and quiet window elapsed, yet
        // confirmed_gen (20) < prev_last_transcode_generation (30) alone refuses fallback.
        let mut stale_gen_fresh_seq = lagging_state.clone();
        stale_gen_fresh_seq.transcode_generation = Some(20);
        stale_gen_fresh_seq.write_seq = 2;
        let stale_gen_fresh_seq_json = serde_json::to_string(&stale_gen_fresh_seq).unwrap();
        assert!(!permits_transcode_stale_fallback(
            &lock_b,
            after_quiet,
            Some(&stale_gen_fresh_seq_json),
            || true,
        ));
        // Confirmed `"null"` erasure fence is always refused.
        assert!(!permits_transcode_stale_fallback(
            &lock_b,
            after_quiet,
            Some("null"),
            || true,
        ));
        // Once quiet window elapsed AND origin reflects >= gen 30 AND >= write_seq 2 AND live base,
        // genuine stuck-key fallback is permitted.
        let mut fresh_state = same_gen_stale_seq.clone();
        fresh_state.write_seq = 2;
        let fresh_json = serde_json::to_string(&fresh_state).unwrap();
        assert!(permits_transcode_stale_fallback(
            &lock_b,
            after_quiet,
            Some(&fresh_json),
            || true,
        ));
        assert!(!permits_transcode_stale_fallback(
            &lock_b,
            t0 + 5,
            Some(&fresh_json),
            || true,
        ));
    }

    #[test]
    fn erasure_fence_watermark_blocks_stale_fallback_past_quiet_window_even_with_higher_pre_erasure_seq()
    {
        use fastly::kv_store::KVStoreError;
        use std::cell::{Cell, RefCell};
        use std::time::Duration;

        let t0 = 1_700_000_000u64;
        // Pre-erasure overlay had Processing(10) with write_seq=5, and the previous lock
        // watermark has already expired.
        let mut pre_erasure_overlay = super::TranscodeState::from_blob_with_media(&status_fixture());
        pre_erasure_overlay.transcode_status = Some(crate::blossom::TranscodeStatus::Processing);
        pre_erasure_overlay.transcode_generation = Some(10);
        pre_erasure_overlay.write_seq = 5;
        let stale_origin_json = serde_json::to_string(&pre_erasure_overlay).unwrap();

        for committed_fence in [true, false] {
            let lock_store: RefCell<Option<(Vec<u8>, u64)>> = RefCell::new(None);
            let lock_gen = Cell::new(1u64);

            // 1. Vanish acquires a fresh lock (expired previous watermark -> next_write_seq = 1),
            //    writes (or ambiguously fails to write) `"null"` fence, and releases at t0.
            let mut lock_vanish =
                super::TranscodeWriteLock::fresh("transcode-lock:v1:erase-guard".into(), t0);
            lock_vanish.disarm_drop();
            lock_vanish.mark_erasure_fenced(committed_fence);
            let mut vanish_ttl = Duration::ZERO;
            lock_vanish
                .release_with_io(
                    || t0,
                    |val, ttl| {
                        vanish_ttl = ttl;
                        let g = lock_gen.get();
                        lock_gen.set(g + 1);
                        *lock_store.borrow_mut() = Some((val.into_bytes(), g));
                        Ok(())
                    },
                    || panic!("erasure fence must persist lock guard"),
                )
                .unwrap();
            assert_eq!(vanish_ttl, super::TRANSCODE_RELEASE_RECORD_TTL);

            let take_lock = |now: u64| {
                super::TranscodeWriteLock::acquire_with_io(
                    "transcode-lock:v1:erase-guard".into(),
                    now,
                    |_, _| Err(KVStoreError::ItemPreconditionFailed),
                    || Ok(lock_store.borrow().clone()),
                    || Ok(None),
                    |expected, val, _| {
                        let mut slot = lock_store.borrow_mut();
                        if slot.as_ref().map(|(_, g)| *g) != Some(expected) {
                            return Err(KVStoreError::ItemPreconditionFailed);
                        }
                        let g = lock_gen.get();
                        lock_gen.set(g + 1);
                        *slot = Some((val.into_bytes(), g));
                        Ok(())
                    },
                )
                .unwrap()
                .expect("acquires released erasure-fenced lock")
            };

            // 2. At t0 + 61 (past the 60s quiet margin, still inside 180s origin visibility
            //    window), a delayed Complete(20) callback sees stale origin Processing(10,
            //    write_seq=5 > last_write_seq=1) and a lagging live base. The production
            //    `permits_transcode_stale_fallback` predicate MUST refuse unconditional overwrite.
            let t_delayed = t0 + super::TRANSCODE_FALLBACK_MIN_QUIET_SECS + 1;
            let mut lock_cb = take_lock(t_delayed);
            lock_cb.disarm_drop();
            assert!(
                !super::permits_transcode_stale_fallback(
                    &lock_cb,
                    t_delayed,
                    Some(&stale_origin_json),
                    || true,
                ),
                "erasure fence guard must block unconditional fallback even when stale write_seq=5 > 1"
            );

            // 3. Releasing this failed callback as a no-op preserves `erasure_fenced=true`
            //    with only the remaining TTL (118s), never extending past t0 + 180.
            let mut noop_ttl = Duration::ZERO;
            lock_cb
                .release_with_io(
                    || t_delayed + 1,
                    |val, ttl| {
                        noop_ttl = ttl;
                        let g = lock_gen.get();
                        lock_gen.set(g + 1);
                        *lock_store.borrow_mut() = Some((val.into_bytes(), g));
                        Ok(())
                    },
                    || panic!("live erasure fence guard must not delete lock"),
                )
                .unwrap();
            assert_eq!(
                noop_ttl,
                Duration::from_secs(
                    super::TRANSCODE_RELEASE_RECORD_TTL
                        .as_secs()
                        .saturating_sub(super::TRANSCODE_FALLBACK_MIN_QUIET_SECS + 2)
                )
            );

            // 4. Fractional-second truncation boundary: release at 1700000000.950 truncates to
            //    t0, and acquire at 1700000180.050 (only 179.100s elapsed!) truncates to t0 + 180.
            //    Conservative whole-second rounding (181s) keeps the erasure guard live at t0 + 180
            //    and preserves the original deadline across no-op releases without extending it.
            let mut lock_cb2 = take_lock(t0 + 180);
            lock_cb2.disarm_drop();
            assert!(
                !super::permits_transcode_stale_fallback(
                    &lock_cb2,
                    t0 + 180,
                    Some(&stale_origin_json),
                    || true,
                ),
                "179.1s fractional-second boundary (truncated diff == 180) must still block fallback"
            );
            let mut boundary_ttl = Duration::ZERO;
            lock_cb2
                .release_with_io(
                    || t0 + 180,
                    |val, ttl| {
                        boundary_ttl = ttl;
                        let g = lock_gen.get();
                        lock_gen.set(g + 1);
                        *lock_store.borrow_mut() = Some((val.into_bytes(), g));
                        Ok(())
                    },
                    || panic!("erasure guard still has 1s conservative margin at t0 + 180"),
                )
                .unwrap();
            assert_eq!(boundary_ttl, Duration::from_secs(1));

            // 5. At t0 + 181 (guaranteed >= 180.001s elapsed for any fractional release in [t0, t0+1)),
            //    the guard expires cleanly.
            let mut lock_cb3 = take_lock(t0 + super::TRANSCODE_RELEASE_RECORD_TTL.as_secs());
            lock_cb3.disarm_drop();
            assert!(!lock_cb3.prev_erasure_fenced);
        }
    }

    #[test]
    fn base_blob_origin_lag_retries_and_returns_retryable_error_instead_of_not_found() {
        use blossom_core::kv_origin::OriginEntry;
        use std::cell::{Cell, RefCell};

        let live_blob = status_fixture();
        let live_bytes = serde_json::to_vec(&live_blob).unwrap();

        // 1. Origin 404 followed by materialization on retry recovers the live blob.
        let origin_calls = Cell::new(0u32);
        let slept_ms = RefCell::new(Vec::new());
        let recovered = super::resolve_base_blob_metadata_with_retry(
            || {
                let n = origin_calls.get() + 1;
                origin_calls.set(n);
                if n == 1 {
                    Ok(Some(None))
                } else {
                    Ok(Some(Some(OriginEntry {
                        body: live_bytes.clone(),
                        generation: 9,
                    })))
                }
            },
            || Ok(Some(live_blob.clone())),
            &[150, 350],
            |d| slept_ms.borrow_mut().push(d.as_millis() as u64),
        )
        .unwrap();
        assert_eq!(recovered.as_ref().map(|b| b.sha256.as_str()), Some(live_blob.sha256.as_str()));
        assert_eq!(origin_calls.get(), 2);
        assert_eq!(*slept_ms.borrow(), vec![150]);

        // 2. Persistent origin 404 contradicted by live edge blob returns retryable MetadataError
        //    (never Ok(None) / NotFound -> HTTP 202).
        let lag_calls = Cell::new(0u32);
        let lag_err = super::resolve_base_blob_metadata_with_retry(
            || {
                lag_calls.set(lag_calls.get() + 1);
                Ok(Some(None))
            },
            || Ok(Some(live_blob.clone())),
            &[150, 350],
            |_| {},
        )
        .unwrap_err();
        assert_eq!(lag_calls.get(), 3);
        assert!(
            matches!(lag_err, crate::error::BlossomError::MetadataError(_)),
            "origin lag must fail retryably, not as NotFound: {lag_err:?}"
        );

        // 3. Confirmed `"null"` erasure fence at origin immediately returns Ok(None) with 0 retries.
        let erase_calls = Cell::new(0u32);
        let erased = super::resolve_base_blob_metadata_with_retry(
            || {
                erase_calls.set(erase_calls.get() + 1);
                Ok(Some(Some(OriginEntry {
                    body: b"null".to_vec(),
                    generation: 12,
                })))
            },
            || panic!("confirmed null erasure must not consult edge"),
            &[150, 350],
            |_| panic!("confirmed erasure must not sleep"),
        )
        .unwrap();
        assert!(erased.is_none());
        assert_eq!(erase_calls.get(), 1);

        // 4. Genuine miss (origin 404 AND edge None) returns Ok(None) with 0 retries.
        let miss = super::resolve_base_blob_metadata_with_retry(
            || Ok(Some(None)),
            || Ok(None),
            &[150, 350],
            |_| panic!("genuine miss must not sleep"),
        )
        .unwrap();
        assert!(miss.is_none());
    }

    #[test]
    fn stuck_transcode_reset_budget_exhausted_validates_base_and_rejects_divergent_generation() {
        use std::cell::{Cell, RefCell};
        let _scope = crate::request_bindings::begin();
        // Exhaust all 5 Compute secret slots (admin_token + B2 pair + GCS pair).
        for key in [
            "admin_token",
            "b2_access_key_id",
            "b2_secret_access_key",
            "gcs_access_key",
            "gcs_secret_key",
        ] {
            let _ = crate::request_bindings::secret(key);
        }
        assert!(!crate::kv_origin::can_read_origin_for_store(true));
        let can_origin = crate::kv_origin::can_read_origin_for_store(true);
        let t0 = 1_700_000_000u64;

        // Case A: Stale edge Processing(10, kv_gen=1) vs real KV Processing(20, kv_gen=2) with no
        // overlay and exhausted secret budget MUST fail closed instead of creating an invisible
        // Pending(10) overlay.
        let mut stale_edge_blob = status_fixture();
        stale_edge_blob.transcode_status = Some(crate::blossom::TranscodeStatus::Processing);
        stale_edge_blob.transcode_generation = Some(10);
        let stale_edge_json = serde_json::to_string(&stale_edge_blob).unwrap();

        let mut real_base_blob = stale_edge_blob.clone();
        real_base_blob.transcode_generation = Some(20);
        let base_store = RefCell::new(Some((serde_json::to_string(&real_base_blob).unwrap(), 2u64)));
        let overlay_created = Cell::new(false);

        let mut lock_a = super::TranscodeWriteLock::fresh("transcode-lock:v1:a".into(), t0);
        lock_a.disarm_drop();
        let divergent = super::execute_reset_stuck_transcode_with_io(
            true,
            can_origin,
            t0,
            &mut lock_a,
            || Ok(None),
            || panic!("budget-exhausted reset must not probe origin"),
            || panic!("budget-exhausted reset must not read origin base"),
            || Ok(Some(stale_edge_blob.clone())),
            |written_gen| {
                super::reset_stuck_transcode_inline_with_io(
                    &mut || Ok(Some((stale_edge_json.clone(), 1))),
                    &mut |json, expected, _| {
                        let mut slot = base_store.borrow_mut();
                        if slot.as_ref().map(|(_, g)| *g) != expected {
                            return Ok(false);
                        }
                        *slot = Some((json, expected.unwrap_or(0) + 1));
                        Ok(true)
                    },
                    written_gen,
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
            |_, _, _, _, _, _, _| {
                overlay_created.set(true);
                panic!("budget-exhausted reset without existing overlay must not Add an overlay");
            },
        );
        assert!(
            divergent.is_err(),
            "divergent edge Processing(10) vs origin Processing(20) must fail closed"
        );
        assert!(!overlay_created.get());

        // Case B: Matching edge Processing(10, kv_gen=1) and KV Processing(10, kv_gen=1) succeeds
        // via conditional inline CAS with 0 extra secrets and leaves blob:<hash> Pending(10).
        let matching_store = RefCell::new(Some((stale_edge_json.clone(), 1u64)));
        let mut lock_b = super::TranscodeWriteLock::fresh("transcode-lock:v1:b".into(), t0);
        lock_b.disarm_drop();
        let matched = super::execute_reset_stuck_transcode_with_io(
            true,
            can_origin,
            t0,
            &mut lock_b,
            || Ok(None),
            || panic!("budget-exhausted reset must not probe origin"),
            || panic!("budget-exhausted reset must not read origin base"),
            || Ok(Some(stale_edge_blob.clone())),
            |written_gen| {
                super::reset_stuck_transcode_inline_with_io(
                    &mut || Ok(matching_store.borrow().clone()),
                    &mut |json, expected, _| {
                        let mut slot = matching_store.borrow_mut();
                        if slot.as_ref().map(|(_, g)| *g) != expected {
                            return Ok(false);
                        }
                        *slot = Some((json, expected.unwrap_or(0) + 1));
                        Ok(true)
                    },
                    written_gen,
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
            |_, _, _, _, _, _, _| panic!("should update inline when overlay absent and budget spent"),
        )
        .unwrap();
        assert!(matched);
        let reset_meta: crate::blossom::BlobMetadata =
            serde_json::from_str(&matching_store.borrow().as_ref().unwrap().0).unwrap();
        assert_eq!(
            reset_meta.transcode_status,
            Some(crate::blossom::TranscodeStatus::Pending)
        );
        assert_eq!(reset_meta.transcode_generation, Some(10));

        // Case C: Existing edge overlay resets via conditional overlay CAS (no fallback) with 0
        // extra secrets, while an already-Complete overlay returns Ok(false).
        let overlay_state = super::TranscodeState::from_blob(&stale_edge_blob);
        let overlay_store = RefCell::new(Some((serde_json::to_string(&overlay_state).unwrap(), 5u64)));
        let mut lock_c = super::TranscodeWriteLock::fresh("transcode-lock:v1:c".into(), t0);
        lock_c.disarm_drop();
        let overlay_reset = super::execute_reset_stuck_transcode_with_io(
            true,
            can_origin,
            t0,
            &mut lock_c,
            || Ok(Some(overlay_state.clone())),
            || panic!("budget-exhausted reset must not probe origin"),
            || panic!("budget-exhausted reset must not read origin base"),
            || Ok(Some(stale_edge_blob.clone())),
            |_| panic!("existing overlay must not write inline"),
            |base, expect_existing, allow_fallback, min_seq, _, written_gen, written_seq| {
                assert!(expect_existing);
                assert!(!allow_fallback);
                let mut confirm = || panic!("budget-exhausted reset must not confirm origin");
                let mut overwrite = |_, _| panic!("budget-exhausted reset must not overwrite");
                let mut fallback = fallback_io(&mut confirm, &mut overwrite);
                super::reset_stuck_transcode_overlay_with_io(
                    base,
                    expect_existing,
                    min_seq,
                    &mut || Ok(overlay_store.borrow().clone()),
                    &mut |json, expected, _| {
                        let mut slot = overlay_store.borrow_mut();
                        if slot.as_ref().map(|(_, g)| *g) != expected {
                            return Ok(false);
                        }
                        *slot = Some((json, expected.unwrap_or(0) + 1));
                        Ok(true)
                    },
                    &mut fallback,
                    written_gen,
                    written_seq,
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        )
        .unwrap();
        assert!(overlay_reset);
        let reset_overlay: super::TranscodeState =
            serde_json::from_str(&overlay_store.borrow().as_ref().unwrap().0).unwrap();
        assert_eq!(
            reset_overlay.transcode_status,
            Some(crate::blossom::TranscodeStatus::Pending)
        );

        // Case D: Lock marks overlay_migrated=true while edge still misses overlay and budget is
        // exhausted -> must fail closed instead of mutating blob:<hash>.
        let mut lock_d = super::TranscodeWriteLock::fresh("transcode-lock:v1:d".into(), t0);
        lock_d.prev_overlay_migrated = true;
        lock_d.disarm_drop();
        let migrated_err = super::execute_reset_stuck_transcode_with_io(
            true,
            can_origin,
            t0,
            &mut lock_d,
            || Ok(None),
            || panic!("must not probe origin"),
            || panic!("must not read origin"),
            || Ok(Some(stale_edge_blob.clone())),
            |_| panic!("migrated hash must not fall back to inline CAS"),
            |_, _, _, _, _, _, _| panic!("cannot run overlay without edge or origin visibility"),
        );
        assert!(migrated_err.is_err());
    }

    #[test]
    fn flag_flip_serialized_routing_preserves_retry_ceiling_and_rollback_visibility() {
        use fastly::kv_store::KVStoreError;
        use std::cell::{Cell, RefCell};

        // Shared model KV holding blob:<hash>, transcode:v1:<hash>, and transcode-lock:v1:<hash>.
        let mut initial_blob = status_fixture();
        initial_blob.transcode_status = Some(crate::blossom::TranscodeStatus::Failed);
        initial_blob.transcode_generation = Some(10);
        initial_blob.transcode_attempt_count = 1;
        initial_blob.transcode_terminal = false;

        let base_store: RefCell<Option<(String, u64)>> =
            RefCell::new(Some((serde_json::to_string(&initial_blob).unwrap(), 1)));
        let overlay_store: RefCell<Option<(String, u64)>> = RefCell::new(None);
        let lock_store: RefCell<Option<(Vec<u8>, u64)>> = RefCell::new(None);
        let lock_gen = Cell::new(1u64);
        let t0 = 1_700_000_000u64;

        let acquire_model_lock = |now: u64| {
            super::TranscodeWriteLock::acquire_with_io(
                "transcode-lock:v1:flip".into(),
                now,
                |val, _| {
                    let mut slot = lock_store.borrow_mut();
                    if slot.is_some() {
                        return Err(KVStoreError::ItemPreconditionFailed);
                    }
                    let g = lock_gen.get();
                    lock_gen.set(g + 1);
                    *slot = Some((val.into_bytes(), g));
                    Ok(())
                },
                || Ok(lock_store.borrow().clone()),
                || Ok(Some(lock_store.borrow().clone())),
                |expected, val, _| {
                    let mut slot = lock_store.borrow_mut();
                    if slot.as_ref().map(|(_, g)| *g) != Some(expected) {
                        return Err(KVStoreError::ItemPreconditionFailed);
                    }
                    let g = lock_gen.get();
                    lock_gen.set(g + 1);
                    *slot = Some((val.into_bytes(), g));
                    Ok(())
                },
            )
        };
        let release_model_lock = |lock: &super::TranscodeWriteLock, now: u64| {
            lock.release_with_io(
                || now,
                |val, _| {
                    let g = lock_gen.get();
                    lock_gen.set(g + 1);
                    *lock_store.borrow_mut() = Some((val.into_bytes(), g));
                    Ok(())
                },
                || {
                    *lock_store.borrow_mut() = None;
                    Ok(())
                },
            )
            .unwrap();
        };

        // 1. Flag-ON writer acquires lock for Failure 2 (gen=20). While it holds the lock, an
        //    overlapping flag-OFF writer cannot bypass serialization to mutate blob:<hash>.
        let mut lock_on = acquire_model_lock(t0).unwrap().expect("flag-on acquires lock");
        lock_on.disarm_drop();
        assert!(
            acquire_model_lock(t0 + 1).unwrap().is_none(),
            "overlapping flag-off writer must block while flag-on writer holds lock"
        );

        let r2 = super::execute_transcode_status_update_with_io(
            true,
            true,
            t0,
            &mut lock_on,
            || Ok(overlay_store.borrow().is_some()),
            || Ok(Some(overlay_store.borrow().is_some())),
            |_| panic!("flag-on writer must use overlay"),
            || {
                Ok(base_store
                    .borrow()
                    .as_ref()
                    .map(|(json, _)| serde_json::from_str(json).unwrap()))
            },
            |base, expect_existing, min_seq, _, written_gen, written_seq| {
                let mut confirm = || None;
                let mut overwrite = |_, _| Ok(false);
                let mut fallback = fallback_io(&mut confirm, &mut overwrite);
                super::update_transcode_status_with_io_tracked(
                    base,
                    crate::blossom::TranscodeStatus::Failed,
                    None,
                    None,
                    super::TranscodeMetadataUpdate {
                        generation: Some(20),
                        increment_attempt_count: true,
                        error_code: Some("err2".into()),
                        ..Default::default()
                    },
                    expect_existing,
                    min_seq,
                    &mut || Ok(overlay_store.borrow().clone()),
                    &mut |json, expected, _| {
                        let mut slot = overlay_store.borrow_mut();
                        if slot.as_ref().map(|(_, g)| *g) != expected {
                            return Ok(false);
                        }
                        *slot = Some((json, expected.unwrap_or(0) + 1));
                        Ok(true)
                    },
                    &mut fallback,
                    written_gen,
                    written_seq,
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        )
        .unwrap();
        assert_eq!(r2, StatusUpdateOutcome::Applied);
        release_model_lock(&lock_on, t0 + 1);

        // 2. Flag-OFF writer now runs Failure 3 (gen=30), EVEN IF its edge still misses the new
        //    overlay key: the released lock watermark carries overlay_migrated=true, routing it
        //    through the production overlay branch so attempts advance 2 -> 3 (never inline 1 -> 2).
        let mut lock_off = acquire_model_lock(t0 + 2).unwrap().expect("flag-off acquires released lock");
        lock_off.disarm_drop();
        assert!(lock_off.overlay_migrated());
        let r3 = super::execute_transcode_status_update_with_io(
            false,
            true,
            t0 + 2,
            &mut lock_off,
            || Ok(false), // simulate stale edge still missing transcode:v1:<hash>
            || Ok(Some(false)),
            |_| panic!("migrated hash must never fall back to inline blob:<hash>"),
            || {
                Ok(base_store
                    .borrow()
                    .as_ref()
                    .map(|(json, _)| serde_json::from_str(json).unwrap()))
            },
            |base, expect_existing, min_seq, _, written_gen, written_seq| {
                assert!(expect_existing);
                let mut confirm = || None;
                let mut overwrite = |_, _| Ok(false);
                let mut fallback = fallback_io(&mut confirm, &mut overwrite);
                super::update_transcode_status_with_io_tracked(
                    base,
                    crate::blossom::TranscodeStatus::Failed,
                    None,
                    None,
                    super::TranscodeMetadataUpdate {
                        generation: Some(30),
                        increment_attempt_count: true,
                        error_code: Some("err3".into()),
                        ..Default::default()
                    },
                    expect_existing,
                    min_seq,
                    &mut || Ok(overlay_store.borrow().clone()),
                    &mut |json, expected, _| {
                        let mut slot = overlay_store.borrow_mut();
                        if slot.as_ref().map(|(_, g)| *g) != expected {
                            return Ok(false);
                        }
                        *slot = Some((json, expected.unwrap_or(0) + 1));
                        Ok(true)
                    },
                    &mut fallback,
                    written_gen,
                    written_seq,
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        )
        .unwrap();
        assert_eq!(r3, StatusUpdateOutcome::Applied);
        release_model_lock(&lock_off, t0 + 3);

        let final_base: crate::blossom::BlobMetadata =
            serde_json::from_str(&base_store.borrow().as_ref().unwrap().0).unwrap();
        assert_eq!(final_base.transcode_generation, Some(10));
        let final_overlay: super::TranscodeState =
            serde_json::from_str(&overlay_store.borrow().as_ref().unwrap().0).unwrap();
        assert_eq!(final_overlay.transcode_attempt_count, 3);
        assert_eq!(final_overlay.transcode_generation, Some(30));

        // 3. Reverse direction on an unmigrated hash: flag-OFF updates blob:<hash> inline even if
        //    KV origin overlay probe errors (compatibility resilience), then flag-ON refuses to
        //    seed from a lagging base read below gen=20 and succeeds once origin shows gen=20.
        let unmigrated_base: RefCell<Option<(String, u64)>> =
            RefCell::new(Some((serde_json::to_string(&initial_blob).unwrap(), 1)));
        let unmigrated_overlay: RefCell<Option<(String, u64)>> = RefCell::new(None);
        let mut lock_inline = super::TranscodeWriteLock::fresh("transcode-lock:v1:u".into(), t0);
        lock_inline.disarm_drop();
        let r_inline = super::execute_transcode_status_update_with_io(
            false,
            true,
            t0,
            &mut lock_inline,
            || Ok(false),
            || Err(crate::error::BlossomError::MetadataError("origin timeout".into())),
            |written_gen| {
                super::update_transcode_status_inline_with_io(
                    crate::blossom::TranscodeStatus::Failed,
                    None,
                    None,
                    super::TranscodeMetadataUpdate {
                        generation: Some(20),
                        increment_attempt_count: true,
                        error_code: Some("inline_err2".into()),
                        ..Default::default()
                    },
                    &mut || Ok(unmigrated_base.borrow().clone()),
                    &mut |json, expected, _| {
                        let mut slot = unmigrated_base.borrow_mut();
                        if slot.as_ref().map(|(_, g)| *g) != expected {
                            return Ok(false);
                        }
                        *slot = Some((json, expected.unwrap_or(0) + 1));
                        Ok(true)
                    },
                    written_gen,
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
            || panic!("unmigrated flag-off must stay inline"),
            |_, _, _, _, _, _| panic!("unmigrated flag-off must stay inline"),
        )
        .unwrap();
        assert_eq!(r_inline, StatusUpdateOutcome::Applied);
        assert_eq!(lock_inline.committed_transcode_generation, Some(20));
        assert!(!lock_inline.overlay_migrated());

        // Subsequent flag-ON writer inheriting prev_inline_generation=20 refuses a lagging
        // base read at gen=10 so attempts=2 is never lost when seeding the new overlay.
        let mut lock_migrate = super::TranscodeWriteLock::fresh("transcode-lock:v1:u".into(), t0 + 2);
        lock_migrate.prev_inline_generation = Some(20);
        lock_migrate.prev_last_transcode_generation = Some(20);
        lock_migrate.disarm_drop();
        let lagging_seed = super::execute_transcode_status_update_with_io(
            true,
            true,
            t0 + 2,
            &mut lock_migrate,
            || Ok(false),
            || Ok(Some(false)),
            |_| panic!("flag-on must use overlay"),
            || Ok(Some(initial_blob.clone())), // lagging gen=10 < prev_last_transcode_generation=20
            |_, _, _, _, _, _| panic!("must refuse to seed overlay from lagging base"),
        );
        assert!(lagging_seed.is_err());

        // Once base reflects gen=20 (attempts=2), flag-ON seeds and advances attempts 2 -> 3.
        let r_migrate = super::execute_transcode_status_update_with_io(
            true,
            true,
            t0 + 2,
            &mut lock_migrate,
            || Ok(false),
            || Ok(Some(false)),
            |_| panic!("flag-on must use overlay"),
            || {
                Ok(unmigrated_base
                    .borrow()
                    .as_ref()
                    .map(|(json, _)| serde_json::from_str(json).unwrap()))
            },
            |base, expect_existing, min_seq, _, written_gen, written_seq| {
                assert!(!expect_existing);
                let mut confirm = || None;
                let mut overwrite = |_, _| Ok(false);
                let mut fallback = fallback_io(&mut confirm, &mut overwrite);
                super::update_transcode_status_with_io_tracked(
                    base,
                    crate::blossom::TranscodeStatus::Failed,
                    None,
                    None,
                    super::TranscodeMetadataUpdate {
                        generation: Some(30),
                        increment_attempt_count: true,
                        error_code: Some("overlay_err3".into()),
                        ..Default::default()
                    },
                    expect_existing,
                    min_seq,
                    &mut || Ok(unmigrated_overlay.borrow().clone()),
                    &mut |json, expected, _| {
                        let mut slot = unmigrated_overlay.borrow_mut();
                        if slot.as_ref().map(|(_, g)| *g) != expected {
                            return Ok(false);
                        }
                        *slot = Some((json, expected.unwrap_or(0) + 1));
                        Ok(true)
                    },
                    &mut fallback,
                    written_gen,
                    written_seq,
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        )
        .unwrap();
        assert_eq!(r_migrate, StatusUpdateOutcome::Applied);
        let migrated_overlay: super::TranscodeState =
            serde_json::from_str(&unmigrated_overlay.borrow().as_ref().unwrap().0).unwrap();
        assert_eq!(migrated_overlay.transcode_attempt_count, 3);
        assert_eq!(migrated_overlay.transcode_generation, Some(30));

        // 4. Rollback visibility: overlay-read-aware release with flag=false overlays Complete(40)
        //    onto base_blob so descriptor generation stays intact.
        let mut completed_overlay = migrated_overlay.clone();
        completed_overlay.transcode_status = Some(crate::blossom::TranscodeStatus::Complete);
        completed_overlay.transcode_generation = Some(40);
        completed_overlay.transcode_attempt_count = 0;
        completed_overlay.size = Some(420);
        completed_overlay.dim = Some("720x720".into());
        let mut merged = initial_blob.clone();
        completed_overlay.apply_to(&mut merged);
        assert_eq!(
            merged.transcode_status,
            Some(crate::blossom::TranscodeStatus::Complete)
        );
        assert_eq!(merged.size, 420);
        assert_eq!(merged.dim.as_deref(), Some("720x720"));
        assert_eq!(merged.transcode_attempt_count, 0);
    }

    #[test]
    fn noop_and_precondition_failures_never_restart_stale_fallback_quiet_window() {
        use fastly::kv_store::KVStoreError;
        use std::cell::{Cell, RefCell};
        use super::{
            parse_transcode_lock_record, permits_transcode_stale_fallback, TranscodeWriteLock,
            TRANSCODE_FALLBACK_MIN_QUIET_SECS,
        };

        let t0 = 1_700_000_000u64;
        let lock_store: RefCell<Option<(Vec<u8>, u64)>> = RefCell::new(Some((
            super::transcode_lock_released_value(
                t0,
                Some(t0),
                Some(10),
                1,
                true,
                false,
                None,
                None,
                None,
                None,
                None,
                false,
            )
            .into_bytes(),
            1,
        )));
        let lock_gen = Cell::new(2u64);

        let mut base_blob = status_fixture();
        base_blob.transcode_status = Some(crate::blossom::TranscodeStatus::Processing);
        base_blob.transcode_generation = Some(10);
        let mut stuck_state = super::TranscodeState::from_blob(&base_blob);
        stuck_state.write_seq = 1;
        let stuck_json = serde_json::to_string(&stuck_state).unwrap();

        // 1. At t0+20, a callback hits 8 CAS precondition failures and a refused fallback
        //    (known non-write). Its release must keep released_at = t0, NOT restart to t0+20.
        let mut lock_retry = TranscodeWriteLock::acquire_with_io(
            "transcode-lock:v1:quiet".into(),
            t0 + 20,
            |_, _| Err(KVStoreError::ItemPreconditionFailed),
            || Ok(lock_store.borrow().clone()),
            || Ok(Some(lock_store.borrow().clone())),
            |expected, val, _| {
                let mut slot = lock_store.borrow_mut();
                if slot.as_ref().map(|(_, g)| *g) != Some(expected) {
                    return Err(KVStoreError::ItemPreconditionFailed);
                }
                let g = lock_gen.get();
                lock_gen.set(g + 1);
                *slot = Some((val.into_bytes(), g));
                Ok(())
            },
        )
        .unwrap()
        .expect("retry acquires released lock");
        lock_retry.disarm_drop();

        let err = super::execute_transcode_status_update_with_io(
            true,
            true,
            t0 + 20,
            &mut lock_retry,
            || Ok(true),
            || Ok(Some(true)),
            |_| panic!("overlay expected"),
            || Ok(Some(base_blob.clone())),
            |base, expect_existing, min_seq, lock, written_gen, written_seq| {
                let confirmed = RefCell::new(None::<String>);
                let mut confirm = || {
                    *confirmed.borrow_mut() = Some(stuck_json.clone());
                    Some(Some((stuck_json.clone(), 5)))
                };
                let mut overwrite = |_, _| {
                    if !permits_transcode_stale_fallback(
                        lock,
                        t0 + 20,
                        confirmed.borrow().as_deref(),
                        || true,
                    ) {
                        return Ok(false);
                    }
                    panic!("quiet window has not elapsed yet");
                };
                let mut fallback = fallback_io(&mut confirm, &mut overwrite);
                super::update_transcode_status_with_io_tracked(
                    base,
                    crate::blossom::TranscodeStatus::Complete,
                    None,
                    None,
                    super::TranscodeMetadataUpdate {
                        generation: Some(20),
                        ..Default::default()
                    },
                    expect_existing,
                    min_seq,
                    &mut || Ok(Some((stuck_json.clone(), 5))),
                    &mut |_, _, _| Ok(false), // precondition failure on every attempt
                    &mut fallback,
                    written_gen,
                    written_seq,
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("changed too many times"));

        lock_retry
            .release_with_io(
                || t0 + 21,
                |val, _| {
                    let g = lock_gen.get();
                    lock_gen.set(g + 1);
                    *lock_store.borrow_mut() = Some((val.into_bytes(), g));
                    Ok(())
                },
                || panic!("prior watermark should be preserved"),
            )
            .unwrap();
        let after_noop = parse_transcode_lock_record(&lock_store.borrow().as_ref().unwrap().0)
            .expect("released record parses");
        assert_eq!(
            after_noop.released_at,
            Some(t0),
            "precondition-only failure must keep prior released_at instead of restarting quiet clock"
        );

        // 2. At t0 + 61 (> 60s after real commit at t0, but only 40s after the failed attempt),
        //    the next writer passes the quiet check and succeeds via fallback.
        let t_pass = t0 + TRANSCODE_FALLBACK_MIN_QUIET_SECS + 1;
        let mut lock_final = TranscodeWriteLock::acquire_with_io(
            "transcode-lock:v1:quiet".into(),
            t_pass,
            |_, _| Err(KVStoreError::ItemPreconditionFailed),
            || Ok(lock_store.borrow().clone()),
            || Ok(Some(lock_store.borrow().clone())),
            |expected, val, _| {
                let mut slot = lock_store.borrow_mut();
                if slot.as_ref().map(|(_, g)| *g) != Some(expected) {
                    return Err(KVStoreError::ItemPreconditionFailed);
                }
                let g = lock_gen.get();
                lock_gen.set(g + 1);
                *slot = Some((val.into_bytes(), g));
                Ok(())
            },
        )
        .unwrap()
        .expect("final writer acquires lock");
        lock_final.disarm_drop();
        assert!(permits_transcode_stale_fallback(
            &lock_final,
            t_pass,
            Some(&stuck_json),
            || true,
        ));

        // 3. A fresh lock whose callback hits a duplicate generation (known no-op) deletes the lock.
        let mut fresh_lock = TranscodeWriteLock::fresh("transcode-lock:v1:dup".into(), t0);
        fresh_lock.disarm_drop();
        let dup_outcome = super::execute_transcode_status_update_with_io(
            true,
            true,
            t0,
            &mut fresh_lock,
            || Ok(false),
            || Ok(Some(false)),
            |_| panic!("overlay expected"),
            || Ok(Some(base_blob.clone())),
            |base, expect_existing, min_seq, _, written_gen, written_seq| {
                let mut confirm = || None;
                let mut overwrite = |_, _| Ok(false);
                let mut fallback = fallback_io(&mut confirm, &mut overwrite);
                super::update_transcode_status_with_io_tracked(
                    base,
                    crate::blossom::TranscodeStatus::Processing,
                    None,
                    None,
                    super::TranscodeMetadataUpdate {
                        generation: Some(10), // duplicate of stored gen 10
                        ..Default::default()
                    },
                    expect_existing,
                    min_seq,
                    &mut || Ok(Some((stuck_json.clone(), 5))),
                    &mut |_, _, _| panic!("duplicate generation must not write"),
                    &mut fallback,
                    written_gen,
                    written_seq,
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        )
        .unwrap();
        assert!(matches!(
            dup_outcome,
            StatusUpdateOutcome::DuplicateGeneration { .. }
        ));
        let deleted = Cell::new(false);
        fresh_lock
            .release_with_io(
                || t0 + 1,
                |_, _| panic!("fresh duplicate no-op must delete lock instead of writing watermark"),
                || {
                    deleted.set(true);
                    Ok(())
                },
            )
            .unwrap();
        assert!(deleted.get());
    }

    #[test]
    fn uncertain_first_overlay_write_blocks_flag_off_inline_fallback() {
        use fastly::kv_store::KVStoreError;
        use std::cell::{Cell, RefCell};
        use super::{
            is_uncertain_kv_write_error, permits_transcode_stale_fallback, TranscodeWriteLock,
            TRANSCODE_RELEASE_RECORD_TTL,
        };

        let t0 = 1_700_000_000u64;
        let mut base_blob = status_fixture();
        base_blob.transcode_status = Some(crate::blossom::TranscodeStatus::Failed);
        base_blob.transcode_generation = Some(10);
        base_blob.transcode_attempt_count = 1;

        // Definite non-commit rate-limit errors are never classified as uncertain writes.
        assert!(!is_uncertain_kv_write_error(
            &crate::error::BlossomError::MetadataError(
                "Rate limited storing transcode status: TooManyRequests".into()
            )
        ));
        assert!(is_uncertain_kv_write_error(
            &crate::error::BlossomError::MetadataError(
                "Failed to store transcode status: backend timeout".into()
            )
        ));

        let lock_store: RefCell<Option<(Vec<u8>, u64)>> = RefCell::new(None);
        let lock_gen = Cell::new(1u64);
        let take_lock = |now: u64| {
            TranscodeWriteLock::acquire_with_io(
                "transcode-lock:v1:unc".into(),
                now,
                |_, _| Err(KVStoreError::ItemPreconditionFailed),
                || Ok(lock_store.borrow().clone()),
                || Ok(None),
                |expected, val, _| {
                    let mut slot = lock_store.borrow_mut();
                    if slot.as_ref().map(|(_, g)| *g) != Some(expected) {
                        return Err(KVStoreError::ItemPreconditionFailed);
                    }
                    let g = lock_gen.get();
                    lock_gen.set(g + 1);
                    *slot = Some((val.into_bytes(), g));
                    Ok(())
                },
            )
        };

        // 1. Flag-ON writer attempts first overlay Add through the REAL tracked mutation helper
        //    (populating written_generation=Some(20) and written_seq=1 before the write fails
        //    with an ambiguous storage error). Watermark sets `uncertain_overlay_create=true`
        //    and `last_transcode_generation=Some(20)` WITHOUT polluting `last_inline_generation`.
        let mut lock_on = TranscodeWriteLock::fresh("transcode-lock:v1:unc".into(), t0);
        lock_on.disarm_drop();
        let store_err = super::execute_transcode_status_update_with_io(
            true,
            true,
            t0,
            &mut lock_on,
            || Ok(false),
            || Ok(Some(false)),
            |_| panic!("flag-on must target overlay"),
            || Ok(Some(base_blob.clone())),
            |base, expect_existing, min_seq, _, written_gen, written_seq| {
                let mut confirm = || None;
                let mut overwrite = |_, _| Ok(false);
                let mut fallback = fallback_io(&mut confirm, &mut overwrite);
                super::update_transcode_status_with_io_tracked(
                    base,
                    crate::blossom::TranscodeStatus::Failed,
                    None,
                    None,
                    super::TranscodeMetadataUpdate {
                        generation: Some(20),
                        increment_attempt_count: true,
                        error_code: Some("err2_ambiguous".into()),
                        ..Default::default()
                    },
                    expect_existing,
                    min_seq,
                    &mut || Ok(None),
                    &mut |_, expected, _| {
                        assert_eq!(expected, None);
                        Err("Failed to store transcode status: backend timeout".into())
                    },
                    &mut fallback,
                    written_gen,
                    written_seq,
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        )
        .unwrap_err();
        assert!(store_err.to_string().contains("Failed to store"));
        assert!(!lock_on.overlay_migrated());
        assert!(lock_on.uncertain_overlay_create());
        assert_eq!(lock_on.committed_transcode_generation, Some(20));
        assert_eq!(lock_on.committed_inline_generation, None);

        lock_on
            .release_with_io(
                || t0 + 1,
                |val, _| {
                    let g = lock_gen.get();
                    lock_gen.set(g + 1);
                    *lock_store.borrow_mut() = Some((val.into_bytes(), g));
                    Ok(())
                },
                || panic!("uncertain overlay create must persist watermark"),
            )
            .unwrap();

        // 2. Outcome A (first Add DID commit remotely, but edge/origin lag and return None):
        //    Flag-OFF writer routes to overlay (never inline!) and tries atomic InsertMode::Add.
        //    Fastly KV rejects Add because the key already exists -> fails retryably without
        //    splitting inline or overwriting the committed overlay.
        let mut lock_committed = take_lock(t0 + 2).unwrap().expect("acquires lock");
        lock_committed.disarm_drop();
        assert!(lock_committed.uncertain_overlay_create());
        let committed_res = super::execute_transcode_status_update_with_io(
            false,
            true,
            t0 + 2,
            &mut lock_committed,
            || Ok(false),
            || Err(crate::error::BlossomError::MetadataError("origin unavailable".into())),
            |_| panic!("flag-off must never write inline after uncertain overlay create"),
            || Ok(Some(base_blob.clone())),
            |base, expect_existing, min_seq, _, written_gen, written_seq| {
                assert!(!expect_existing);
                let mut confirm = || None;
                let mut overwrite = |_, _| Ok(false);
                let mut fallback = fallback_io(&mut confirm, &mut overwrite);
                super::update_transcode_status_with_io_tracked(
                    base,
                    crate::blossom::TranscodeStatus::Failed,
                    None,
                    None,
                    super::TranscodeMetadataUpdate {
                        generation: Some(30),
                        increment_attempt_count: true,
                        error_code: Some("err3".into()),
                        ..Default::default()
                    },
                    expect_existing,
                    min_seq,
                    &mut || Ok(None),
                    &mut |_, expected, _| {
                        assert_eq!(expected, None); // atomic InsertMode::Add
                        Ok(false) // KV rejects Add because first Add committed remotely
                    },
                    &mut fallback,
                    written_gen,
                    written_seq,
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        );
        assert!(committed_res.unwrap_err().to_string().contains("changed too many times"));

        // 3. Outcome B (first Add NEVER committed remotely):
        //    The very next writer (even flag-off!) routes to overlay and succeeds via atomic
        //    InsertMode::Add immediately — zero 180s lockout!
        let overlay_store: RefCell<Option<(String, u64)>> = RefCell::new(None);
        let mut lock_uncommitted = take_lock(t0 + 2).unwrap_or_else(|_| {
            // Release lock_committed first (simulating next request after no-op).
            let noop_ttl = Cell::new(std::time::Duration::ZERO);
            lock_committed
                .release_with_io(
                    || t0 + 3,
                    |val, ttl| {
                        noop_ttl.set(ttl);
                        let g = lock_gen.get();
                        lock_gen.set(g + 1);
                        *lock_store.borrow_mut() = Some((val.into_bytes(), g));
                        Ok(())
                    },
                    || Ok(()),
                )
                .unwrap();
            assert!(
                noop_ttl.get() < TRANSCODE_RELEASE_RECORD_TTL,
                "no-op release must only use remaining TTL, never extend watermark"
            );
            take_lock(t0 + 4).unwrap()
        });
        if lock_uncommitted.is_none() {
            let noop_ttl = Cell::new(std::time::Duration::ZERO);
            lock_committed
                .release_with_io(
                    || t0 + 3,
                    |val, ttl| {
                        noop_ttl.set(ttl);
                        let g = lock_gen.get();
                        lock_gen.set(g + 1);
                        *lock_store.borrow_mut() = Some((val.into_bytes(), g));
                        Ok(())
                    },
                    || Ok(()),
                )
                .unwrap();
            assert!(
                noop_ttl.get() < TRANSCODE_RELEASE_RECORD_TTL,
                "no-op release must only use remaining TTL, never extend watermark"
            );
            lock_uncommitted = take_lock(t0 + 4).unwrap();
        }
        let mut lock_uncommitted = lock_uncommitted.expect("next writer acquires lock");
        lock_uncommitted.disarm_drop();
        let recovered = super::execute_transcode_status_update_with_io(
            false,
            true,
            t0 + 4,
            &mut lock_uncommitted,
            || Ok(false),
            || Ok(Some(false)),
            |_| panic!("flag-off stays on overlay"),
            || Ok(Some(base_blob.clone())),
            |base, expect_existing, min_seq, _, written_gen, written_seq| {
                assert!(!expect_existing);
                let mut confirm = || None;
                let mut overwrite = |_, _| Ok(false);
                let mut fallback = fallback_io(&mut confirm, &mut overwrite);
                super::update_transcode_status_with_io_tracked(
                    base,
                    crate::blossom::TranscodeStatus::Failed,
                    None,
                    None,
                    super::TranscodeMetadataUpdate {
                        generation: Some(20),
                        increment_attempt_count: true,
                        error_code: Some("err2_recovered".into()),
                        ..Default::default()
                    },
                    expect_existing,
                    min_seq,
                    &mut || Ok(overlay_store.borrow().clone()),
                    &mut |json, expected, _| {
                        assert_eq!(expected, None); // atomic Add succeeds when absent
                        *overlay_store.borrow_mut() = Some((json, 1));
                        Ok(true)
                    },
                    &mut fallback,
                    written_gen,
                    written_seq,
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        )
        .unwrap();
        assert_eq!(recovered, StatusUpdateOutcome::Applied);
        assert!(lock_uncommitted.overlay_migrated());
        assert!(!lock_uncommitted.uncertain_overlay_create());

        // 4. Uncommitted uncertain fallback overwrite (bumped write_seq) cannot lock out a stuck
        //    key past 180s even if no-op retries keep arriving inside the window: watermark ages
        //    out by `released_at` in acquire_with_io and fallback succeeds after 180s.
        let mut stuck_state = super::TranscodeState::from_blob(&base_blob);
        stuck_state.write_seq = 1;
        let stuck_json = serde_json::to_string(&stuck_state).unwrap();
        let phantom_watermark = super::transcode_lock_released_value(
            t0,
            Some(t0),
            Some(10),
            2, // phantom bumped seq from an uncommitted overwrite
            true,
            false,
            None,
            None,
            None,
            None,
            None,
            false,
        )
        .into_bytes();
        *lock_store.borrow_mut() = Some((phantom_watermark, 50));
        // Inside 180s: fallback is refused by bumped write_seq.
        let mut lock_inside = take_lock(t0 + 100).unwrap().expect("acquires inside 180s");
        lock_inside.disarm_drop();
        assert!(!permits_transcode_stale_fallback(
            &lock_inside,
            t0 + 100,
            Some(&stuck_json),
            || true,
        ));
        let remaining_ttl = Cell::new(std::time::Duration::ZERO);
        lock_inside
            .release_with_io(
                || t0 + 101,
                |val, ttl| {
                    remaining_ttl.set(ttl);
                    *lock_store.borrow_mut() = Some((val.into_bytes(), 51));
                    Ok(())
                },
                || panic!("still inside 180s"),
            )
            .unwrap();
        assert_eq!(
            remaining_ttl.get(),
            TRANSCODE_RELEASE_RECORD_TTL - std::time::Duration::from_secs(101)
        );

        // At t0 + 180: watermark expires by in-value `released_at` even if KV still retains the key.
        let mut lock_expired = take_lock(t0 + TRANSCODE_RELEASE_RECORD_TTL.as_secs())
            .unwrap()
            .expect("acquires after 180s");
        lock_expired.disarm_drop();
        assert_eq!(lock_expired.prev_last_write_seq, 0);
        assert!(permits_transcode_stale_fallback(
            &lock_expired,
            t0 + TRANSCODE_RELEASE_RECORD_TTL.as_secs(),
            Some(&stuck_json),
            || true,
        ));
    }

    #[test]
    fn ambiguous_inline_write_defers_migration_across_committed_and_uncommitted_outcomes() {
        use fastly::kv_store::KVStoreError;
        use std::cell::{Cell, RefCell};
        use super::{TranscodeWriteLock, TRANSCODE_FALLBACK_MIN_QUIET_SECS};

        let t0 = 1_700_000_000u64;
        let mut base_gen10 = status_fixture();
        base_gen10.transcode_status = Some(crate::blossom::TranscodeStatus::Failed);
        base_gen10.transcode_generation = Some(10);
        base_gen10.transcode_attempt_count = 1;

        let mut base_gen20 = base_gen10.clone();
        base_gen20.transcode_generation = Some(20);
        base_gen20.transcode_attempt_count = 2;

        let lock_store: RefCell<Option<(Vec<u8>, u64)>> = RefCell::new(None);
        let lock_gen = Cell::new(1u64);

        // Flag-OFF inline failure (gen=20, attempt 2) hits an ambiguous storage error.
        let mut lock_inline = TranscodeWriteLock::fresh("transcode-lock:v1:amb-inl".into(), t0);
        lock_inline.disarm_drop();
        let err = super::execute_transcode_status_update_with_io(
            false,
            true,
            t0,
            &mut lock_inline,
            || Ok(false),
            || Ok(Some(false)),
            |_| {
                Err(crate::error::BlossomError::MetadataError(
                    "Failed to store blob metadata: timeout".into(),
                ))
            },
            || panic!("flag-off stays inline"),
            |_, _, _, _, _, _| panic!("flag-off stays inline"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("Failed to store"));
        // Request started at t0, but the ambiguous inline write finished and released at t0 + 5.
        let t_release = t0 + 5;
        lock_inline
            .release_with_io(
                || t_release,
                |val, _| {
                    let g = lock_gen.get();
                    lock_gen.set(g + 1);
                    *lock_store.borrow_mut() = Some((val.into_bytes(), g));
                    Ok(())
                },
                || panic!("uncertain inline write must persist settle watermark"),
            )
            .unwrap();

        let take_lock = |now: u64| {
            TranscodeWriteLock::acquire_with_io(
                "transcode-lock:v1:amb-inl".into(),
                now,
                |_, _| Err(KVStoreError::ItemPreconditionFailed),
                || Ok(lock_store.borrow().clone()),
                || Ok(None),
                |expected, val, _| {
                    let mut slot = lock_store.borrow_mut();
                    if slot.as_ref().map(|(_, g)| *g) != Some(expected) {
                        return Err(KVStoreError::ItemPreconditionFailed);
                    }
                    let g = lock_gen.get();
                    lock_gen.set(g + 1);
                    *slot = Some((val.into_bytes(), g));
                    Ok(())
                },
            )
            .unwrap()
            .expect("acquires released lock")
        };

        // Inside the full 180s KV origin visibility window measured from release (t_release = t0 + 5):
        // at t0 + 10, t0 + 61, AND t0 + 180 (request-start + 180s, only 175s after release),
        // a flag-ON writer still refuses to seed a brand-new overlay from lagging origin gen=10.
        for check_at in [
            t0 + 10,
            t0 + TRANSCODE_FALLBACK_MIN_QUIET_SECS + 1,
            t0 + super::TRANSCODE_RELEASE_RECORD_TTL.as_secs(),
        ] {
            let mut lock_early = take_lock(check_at);
            lock_early.disarm_drop();
            let early_err = super::execute_transcode_status_update_with_io(
                true,
                true,
                check_at,
                &mut lock_early,
                || Ok(false),
                || Ok(Some(false)),
                |_| panic!("flag-on targets overlay"),
                || panic!("must defer migration before reading lagging base"),
                |_, _, _, _, _, _| panic!("must defer migration"),
            )
            .unwrap_err();
            assert!(early_err.to_string().contains("has not settled"));
            // Releasing this no-op keeps uncertain_inline_at=t_release without extending it.
            lock_early
                .release_with_io(
                    || check_at + 1,
                    |val, _| {
                        let g = lock_gen.get();
                        lock_gen.set(g + 1);
                        *lock_store.borrow_mut() = Some((val.into_bytes(), g));
                        Ok(())
                    },
                    || panic!("watermark still live"),
                )
                .unwrap();
        }

        // After the full 180s origin visibility window from release (t_release + 180):
        // Outcome A (committed): origin shows gen=20 (attempts=2) -> migrates to attempts=3.
        let t_settled = t_release + super::TRANSCODE_RELEASE_RECORD_TTL.as_secs();
        let overlay_committed: RefCell<Option<(String, u64)>> = RefCell::new(None);
        let mut lock_committed = take_lock(t_settled);
        lock_committed.disarm_drop();
        let out_a = super::execute_transcode_status_update_with_io(
            true,
            true,
            t_settled,
            &mut lock_committed,
            || Ok(false),
            || Ok(Some(false)),
            |_| panic!("flag-on targets overlay"),
            || Ok(Some(base_gen20.clone())),
            |base, expect_existing, min_seq, _, written_gen, written_seq| {
                let mut confirm = || None;
                let mut overwrite = |_, _| Ok(false);
                let mut fallback = fallback_io(&mut confirm, &mut overwrite);
                super::update_transcode_status_with_io_tracked(
                    base,
                    crate::blossom::TranscodeStatus::Failed,
                    None,
                    None,
                    super::TranscodeMetadataUpdate {
                        generation: Some(30),
                        increment_attempt_count: true,
                        error_code: Some("err3".into()),
                        ..Default::default()
                    },
                    expect_existing,
                    min_seq,
                    &mut || Ok(overlay_committed.borrow().clone()),
                    &mut |json, expected, _| {
                        assert_eq!(expected, None);
                        *overlay_committed.borrow_mut() = Some((json, 1));
                        Ok(true)
                    },
                    &mut fallback,
                    written_gen,
                    written_seq,
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        )
        .unwrap();
        assert_eq!(out_a, StatusUpdateOutcome::Applied);
        let state_a: super::TranscodeState =
            serde_json::from_str(&overlay_committed.borrow().as_ref().unwrap().0).unwrap();
        assert_eq!(state_a.transcode_attempt_count, 3);

        // Outcome B (uncommitted): settled origin still shows gen=10 (attempts=1) -> migrates
        // cleanly to attempts=2 instead of wedging on a phantom generation watermark.
        let overlay_uncommitted: RefCell<Option<(String, u64)>> = RefCell::new(None);
        let mut lock_uncommitted = TranscodeWriteLock::fresh("transcode-lock:v1:amb-b".into(), t_settled);
        lock_uncommitted.prev_uncertain_inline_at = Some(t0);
        lock_uncommitted.disarm_drop();
        let out_b = super::execute_transcode_status_update_with_io(
            true,
            true,
            t_settled,
            &mut lock_uncommitted,
            || Ok(false),
            || Ok(Some(false)),
            |_| panic!("flag-on targets overlay"),
            || Ok(Some(base_gen10.clone())),
            |base, expect_existing, min_seq, _, written_gen, written_seq| {
                let mut confirm = || None;
                let mut overwrite = |_, _| Ok(false);
                let mut fallback = fallback_io(&mut confirm, &mut overwrite);
                super::update_transcode_status_with_io_tracked(
                    base,
                    crate::blossom::TranscodeStatus::Failed,
                    None,
                    None,
                    super::TranscodeMetadataUpdate {
                        generation: Some(30),
                        increment_attempt_count: true,
                        error_code: Some("err2".into()),
                        ..Default::default()
                    },
                    expect_existing,
                    min_seq,
                    &mut || Ok(overlay_uncommitted.borrow().clone()),
                    &mut |json, expected, _| {
                        assert_eq!(expected, None);
                        *overlay_uncommitted.borrow_mut() = Some((json, 1));
                        Ok(true)
                    },
                    &mut fallback,
                    written_gen,
                    written_seq,
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        )
        .unwrap();
        assert_eq!(out_b, StatusUpdateOutcome::Applied);
        let state_b: super::TranscodeState =
            serde_json::from_str(&overlay_uncommitted.borrow().as_ref().unwrap().0).unwrap();
        assert_eq!(state_b.transcode_attempt_count, 2);
    }

    #[test]
    fn abandoned_lock_blocks_stale_fallback_across_full_post_commit_visibility_window() {
        use fastly::kv_store::KVStoreError;
        use std::cell::{Cell, RefCell};
        use std::time::Duration;

        let t0 = 1_700_000_000u64;
        let lock_store: RefCell<Option<(Vec<u8>, u64)>> = RefCell::new(None);
        let stored_ttl: Cell<Duration> = Cell::new(Duration::ZERO);
        let lock_gen = Cell::new(1u64);

        // 1. Holder A acquires the lock at t0. Its KV storage TTL is 360s
        //    (180s lease + 180s visibility window) so the key cannot physically
        //    disappear at t0 + 180 if release persistently fails after a late commit.
        let mut lock_a = super::TranscodeWriteLock::acquire_with_io(
            "transcode-lock:v1:aband".into(),
            t0,
            |val, ttl| {
                stored_ttl.set(ttl);
                *lock_store.borrow_mut() = Some((val.into_bytes(), 1));
                Ok(())
            },
            || Ok(None),
            || Ok(None),
            |_, _, _| panic!("fresh Add succeeds"),
        )
        .unwrap()
        .expect("holder A acquires lock");
        assert_eq!(stored_ttl.get(), super::TRANSCODE_LOCK_HELD_RECORD_TTL);
        lock_a.disarm_drop();

        // Suppose holder A committed Complete(30) at t0 + 100 and its release failed
        // persistently (so the lock stays `"held"` with acquired_at=t0).
        // 2. At t0 + 181 (180s lease + 1s whole-second clock margin), delayed Failed(20) takes over.
        let t_takeover =
            t0 + super::TRANSCODE_WRITE_LOCK_TTL.as_secs() + super::WHOLE_SECOND_CLOCK_MARGIN_SECS;
        let t_guard_end = t0 + super::TRANSCODE_LOCK_HELD_RECORD_TTL.as_secs();
        let mut lock_b = super::TranscodeWriteLock::acquire_with_io(
            "transcode-lock:v1:aband".into(),
            t_takeover,
            |_, _| Err(KVStoreError::ItemPreconditionFailed),
            || Ok(lock_store.borrow().clone()),
            || Ok(None),
            |expected, val, ttl| {
                let mut slot = lock_store.borrow_mut();
                if slot.as_ref().map(|(_, g)| *g) != Some(expected) {
                    return Err(KVStoreError::ItemPreconditionFailed);
                }
                stored_ttl.set(ttl);
                let g = lock_gen.get() + 1;
                lock_gen.set(g);
                *slot = Some((val.into_bytes(), g));
                Ok(())
            },
        )
        .unwrap()
        .expect("holder B takes over lapsed lock");
        assert_eq!(stored_ttl.get(), super::TRANSCODE_LOCK_HELD_RECORD_TTL);
        lock_b.disarm_drop();

        // Stale-generation fallback is blocked throughout [t_takeover, t_guard_end).
        assert!(
            !lock_b.permits_stale_fallback(t_takeover, Some(10), 1),
            "abandoned lock takeover must block unconditional fallback at takeover"
        );
        assert!(
            !lock_b.permits_stale_fallback(t_guard_end - 1, Some(10), 1),
            "abandoned lock takeover must keep blocking fallback until guard expires"
        );

        // Even after holder B exits as a no-op at t_takeover + 1, the released record preserves
        // the abandoned-fallback guard for the exact remaining window.
        let mut released_ttl = Duration::ZERO;
        lock_b
            .release_with_io(
                || t_takeover + 1,
                |val, ttl| {
                    released_ttl = ttl;
                    let g = lock_gen.get() + 1;
                    lock_gen.set(g);
                    *lock_store.borrow_mut() = Some((val.into_bytes(), g));
                    Ok(())
                },
                || panic!("live abandoned-fallback guard must not delete lock"),
            )
            .unwrap();
        assert_eq!(
            released_ttl,
            Duration::from_secs(t_guard_end - (t_takeover + 1))
        );

        // 3. Guard-only no-op releases near the end of the guard window must NOT fabricate
        //    `released_at` from `acquired_at` or restart the 60s quiet window past t_guard_end.
        let mut lock_late_noop = super::TranscodeWriteLock::acquire_with_io(
            "transcode-lock:v1:aband".into(),
            t_guard_end - 10,
            |_, _| Err(KVStoreError::ItemPreconditionFailed),
            || Ok(lock_store.borrow().clone()),
            || Ok(None),
            |expected, val, _| {
                let mut slot = lock_store.borrow_mut();
                if slot.as_ref().map(|(_, g)| *g) != Some(expected) {
                    return Err(KVStoreError::ItemPreconditionFailed);
                }
                let g = lock_gen.get() + 1;
                lock_gen.set(g);
                *slot = Some((val.into_bytes(), g));
                Ok(())
            },
        )
        .unwrap()
        .expect("acquires guard-only released record near end of window");
        lock_late_noop.disarm_drop();
        assert_eq!(lock_late_noop.prev_released_at, None);
        let mut late_noop_ttl = Duration::ZERO;
        lock_late_noop
            .release_with_io(
                || t_guard_end - 5,
                |val, ttl| {
                    late_noop_ttl = ttl;
                    let g = lock_gen.get() + 1;
                    lock_gen.set(g);
                    *lock_store.borrow_mut() = Some((val.into_bytes(), g));
                    Ok(())
                },
                || panic!("abandoned guard still has 5s remaining"),
            )
            .unwrap();
        assert_eq!(late_noop_ttl, Duration::from_secs(5));

        // 4. Holder C acquires at t_guard_end - 4 -> fallback still blocked at t_guard_end - 1,
        //    and immediately permitted at t_guard_end (no spurious quiet window extension).
        let mut lock_c = super::TranscodeWriteLock::acquire_with_io(
            "transcode-lock:v1:aband".into(),
            t_guard_end - 4,
            |_, _| Err(KVStoreError::ItemPreconditionFailed),
            || Ok(lock_store.borrow().clone()),
            || Ok(None),
            |expected, val, _| {
                let mut slot = lock_store.borrow_mut();
                if slot.as_ref().map(|(_, g)| *g) != Some(expected) {
                    return Err(KVStoreError::ItemPreconditionFailed);
                }
                let g = lock_gen.get() + 1;
                lock_gen.set(g);
                *slot = Some((val.into_bytes(), g));
                Ok(())
            },
        )
        .unwrap()
        .expect("holder C acquires released record");
        lock_c.disarm_drop();
        assert_eq!(lock_c.prev_released_at, None);
        assert!(!lock_c.permits_stale_fallback(t_guard_end - 1, Some(10), 1));
        assert!(lock_c.permits_stale_fallback(t_guard_end, Some(10), 1));
    }

    #[test]
    fn abandoned_lock_defers_unverified_cross_key_writes_while_allowing_established_overlays() {
        use std::cell::RefCell;

        let t0 = 1_700_000_000u64;
        let t_takeover = t0 + super::TRANSCODE_WRITE_LOCK_TTL.as_secs();
        let t_settled = t0 + super::TRANSCODE_LOCK_HELD_RECORD_TTL.as_secs();

        let make_abandoned_lock = |now: u64| {
            let mut lock =
                super::TranscodeWriteLock::fresh("transcode-lock:v1:aband-route".into(), now);
            lock.prev_abandoned_fallback_until = Some(t_settled);
            lock.disarm_drop();
            lock
        };

        // 1. Direction A (abandoned inline writer -> flag-ON callback):
        //    While abandoned guard is live and no overlay is visible, flag-ON defers creating
        //    a new overlay instead of seeding from lagging inline Failed(10, attempts=1).
        let mut lock_flag_on = make_abandoned_lock(t_takeover);
        let err_on = super::execute_transcode_status_update_with_io(
            true,
            true,
            t_takeover,
            &mut lock_flag_on,
            || Ok(false),
            || Ok(Some(false)),
            |_| panic!("flag-on must not write inline"),
            || panic!("must defer before seeding from lagging inline base"),
            |_, _, _, _, _, _| panic!("must defer new overlay creation during abandoned window"),
        )
        .unwrap_err();
        assert!(err_on.to_string().contains("abandoned transcode lock holder"));

        // 2. Direction B (abandoned first overlay creation -> flag-OFF callback):
        //    While abandoned guard is live and no overlay is visible, flag-OFF defers inline
        //    writes so it cannot split onto blob:<hash> before the overlay materializes.
        let mut lock_flag_off = make_abandoned_lock(t_takeover);
        let err_off = super::execute_transcode_status_update_with_io(
            false,
            true,
            t_takeover,
            &mut lock_flag_off,
            || Ok(false),
            || Ok(Some(false)),
            |_| panic!("flag-off must defer inline write during abandoned window"),
            || panic!("flag-off must not seed new overlay"),
            |_, _, _, _, _, _| panic!("flag-off must not write overlay when absent"),
        )
        .unwrap_err();
        assert!(err_off.to_string().contains("abandoned transcode lock holder"));

        // 3. Established overlay (visible on edge or origin):
        //    Both flag-ON and flag-OFF immediately update the existing overlay via conditional
        //    CAS during the abandoned window (only unconditional fallback stays suppressed).
        let base_blob = status_fixture();
        let existing_overlay = super::TranscodeState::from_blob_with_media(&base_blob);
        for overlay_flag in [true, false] {
            let overlay_store: RefCell<Option<(String, u64)>> = RefCell::new(Some((
                serde_json::to_string(&existing_overlay).unwrap(),
                3,
            )));
            let mut lock_existing = make_abandoned_lock(t_takeover);
            let outcome = super::execute_transcode_status_update_with_io(
                overlay_flag,
                true,
                t_takeover,
                &mut lock_existing,
                || Ok(false),
                || Ok(Some(true)),
                |_| panic!("established overlay must not write inline"),
                || Ok(Some(base_blob.clone())),
                |base, expect_existing, min_seq, lock, written_gen, written_seq| {
                    assert!(expect_existing);
                    assert!(!lock.permits_stale_fallback(t_takeover, Some(10), 1));
                    let mut confirm = || None;
                    let mut overwrite = |_, _| Ok(false);
                    let mut fallback = fallback_io(&mut confirm, &mut overwrite);
                    super::update_transcode_status_with_io_tracked(
                        base,
                        crate::blossom::TranscodeStatus::Complete,
                        None,
                        None,
                        super::TranscodeMetadataUpdate {
                            generation: Some(30),
                            ..Default::default()
                        },
                        expect_existing,
                        min_seq,
                        &mut || Ok(overlay_store.borrow().clone()),
                        &mut |json, expected, _| {
                            let mut slot = overlay_store.borrow_mut();
                            if slot.as_ref().map(|(_, g)| *g) != expected {
                                return Ok(false);
                            }
                            *slot = Some((json, expected.unwrap_or(0) + 1));
                            Ok(true)
                        },
                        &mut fallback,
                        written_gen,
                        written_seq,
                    )
                    .map_err(crate::error::BlossomError::MetadataError)
                },
            )
            .unwrap();
            assert_eq!(outcome, StatusUpdateOutcome::Applied);
        }

        // 3b. Established edge-visible overlay when configured KV origin still returns 404:
        //     Exercises the actual production `resolve_origin_preferred_lookup` path so both
        //     flag-ON and flag-OFF commit a generation-conditional CAS against the edge record,
        //     preserve explicit `"null"` fences, and still reject absent overlays.
        for overlay_flag in [true, false] {
            let mut edge_processing = super::TranscodeState::from_blob_with_media(&base_blob);
            edge_processing.transcode_status = Some(crate::blossom::TranscodeStatus::Processing);
            edge_processing.transcode_generation = Some(10);
            let edge_store: RefCell<Option<(String, u64)>> = RefCell::new(Some((
                serde_json::to_string(&edge_processing).unwrap(),
                7,
            )));
            let origin_reads = std::cell::Cell::new(0u32);
            let origin_unconfigured = std::cell::Cell::new(0u32);
            let origin_errors = std::cell::Cell::new(0u32);
            let mut lock_edge_hit = make_abandoned_lock(t_takeover);
            let outcome = super::execute_transcode_status_update_with_io(
                overlay_flag,
                true,
                t_takeover,
                &mut lock_edge_hit,
                || Ok(edge_store.borrow().is_some()),
                || Ok(Some(false)),
                |_| panic!("edge-visible overlay must not write inline"),
                || Ok(Some(base_blob.clone())),
                |base, expect_existing, min_seq, lock, written_gen, written_seq| {
                    assert!(expect_existing);
                    assert!(!lock.permits_stale_fallback(t_takeover, Some(10), 1));
                    let mut confirm = || None;
                    let mut overwrite = |_, _| Ok(false);
                    let mut fallback = fallback_io(&mut confirm, &mut overwrite);
                    super::update_transcode_status_with_io_tracked(
                        base,
                        crate::blossom::TranscodeStatus::Complete,
                        None,
                        None,
                        super::TranscodeMetadataUpdate {
                            generation: Some(20),
                            ..Default::default()
                        },
                        expect_existing,
                        min_seq,
                        &mut || {
                            super::resolve_origin_preferred_lookup(
                                "transcode status",
                                || Ok(Some(None)), // configured KV origin returns 404
                                || Ok(edge_store.borrow().clone()),
                                &origin_reads,
                                &origin_unconfigured,
                                &origin_errors,
                            )
                        },
                        &mut |json, expected, _| {
                            assert_eq!(expected, Some(7));
                            let mut slot = edge_store.borrow_mut();
                            if slot.as_ref().map(|(_, g)| *g) != expected {
                                return Ok(false);
                            }
                            *slot = Some((json, 8));
                            Ok(true)
                        },
                        &mut fallback,
                        written_gen,
                        written_seq,
                    )
                    .map_err(crate::error::BlossomError::MetadataError)
                },
            )
            .unwrap();
            assert_eq!(outcome, StatusUpdateOutcome::Applied);
            assert_eq!(origin_reads.get(), 1);
            let updated: super::TranscodeState =
                serde_json::from_str(&edge_store.borrow().as_ref().unwrap().0).unwrap();
            assert_eq!(
                updated.transcode_status,
                Some(crate::blossom::TranscodeStatus::Complete)
            );
            assert_eq!(updated.transcode_generation, Some(20));
        }

        // Edge `"null"` fence + origin 404 preserves the erasure fence without writing.
        {
            let origin_reads = std::cell::Cell::new(0u32);
            let origin_unconfigured = std::cell::Cell::new(0u32);
            let origin_errors = std::cell::Cell::new(0u32);
            let written_gen = std::cell::Cell::new(None::<Option<u64>>);
            let written_seq = std::cell::Cell::new(0u64);
            let mut confirm = || None;
            let mut overwrite = |_, _| Ok(false);
            let mut fallback = fallback_io(&mut confirm, &mut overwrite);
            let base = super::TranscodeState::from_blob_with_media(&base_blob);
            let outcome = super::update_transcode_status_with_io_tracked(
                &base,
                crate::blossom::TranscodeStatus::Complete,
                None,
                None,
                super::TranscodeMetadataUpdate {
                    generation: Some(20),
                    ..Default::default()
                },
                true,
                0,
                &mut || {
                    super::resolve_origin_preferred_lookup(
                        "transcode status",
                        || Ok(Some(None)),
                        || Ok(Some(("null".to_string(), 9))),
                        &origin_reads,
                        &origin_unconfigured,
                        &origin_errors,
                    )
                },
                &mut |_, _, _| panic!("edge null fence must never be overwritten"),
                &mut fallback,
                &written_gen,
                &written_seq,
            )
            .unwrap();
            assert_eq!(outcome, None);
        }

        // Admission advisory-skip classifier covers abandoned-lock and uncertain-inline deferrals
        // so durable queue-acknowledged admissions return 202 instead of HTTP 500.
        assert!(super::is_transcode_admission_advisory_skip(
            &crate::error::BlossomError::MetadataError(
                super::TRANSCODE_ABANDONED_LOCK_DEFER_ERROR.into()
            )
        ));
        assert!(super::is_transcode_admission_advisory_skip(
            &crate::error::BlossomError::MetadataError(
                super::TRANSCODE_UNCERTAIN_INLINE_DEFER_ERROR.into()
            )
        ));

        // 4. Once t0 + 360 elapses, both flag-ON migration and flag-OFF inline writes resume.
        let mut lock_settled_on = make_abandoned_lock(t_settled);
        let mut base_gen20 = status_fixture();
        base_gen20.transcode_status = Some(crate::blossom::TranscodeStatus::Failed);
        base_gen20.transcode_generation = Some(20);
        base_gen20.transcode_attempt_count = 2;
        let overlay_after: RefCell<Option<(String, u64)>> = RefCell::new(None);
        let out_on = super::execute_transcode_status_update_with_io(
            true,
            true,
            t_settled,
            &mut lock_settled_on,
            || Ok(false),
            || Ok(Some(false)),
            |_| panic!("flag-on targets overlay"),
            || Ok(Some(base_gen20.clone())),
            |base, expect_existing, min_seq, _, written_gen, written_seq| {
                assert!(!expect_existing);
                let mut confirm = || None;
                let mut overwrite = |_, _| Ok(false);
                let mut fallback = fallback_io(&mut confirm, &mut overwrite);
                super::update_transcode_status_with_io_tracked(
                    base,
                    crate::blossom::TranscodeStatus::Failed,
                    None,
                    None,
                    super::TranscodeMetadataUpdate {
                        generation: Some(30),
                        increment_attempt_count: true,
                        error_code: Some("err3".into()),
                        ..Default::default()
                    },
                    expect_existing,
                    min_seq,
                    &mut || Ok(overlay_after.borrow().clone()),
                    &mut |json, expected, _| {
                        assert_eq!(expected, None);
                        *overlay_after.borrow_mut() = Some((json, 1));
                        Ok(true)
                    },
                    &mut fallback,
                    written_gen,
                    written_seq,
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        )
        .unwrap();
        assert_eq!(out_on, StatusUpdateOutcome::Applied);
        let migrated: super::TranscodeState =
            serde_json::from_str(&overlay_after.borrow().as_ref().unwrap().0).unwrap();
        assert_eq!(migrated.transcode_attempt_count, 3);

        let mut lock_settled_off = make_abandoned_lock(t_settled);
        let out_off = super::execute_transcode_status_update_with_io(
            false,
            true,
            t_settled,
            &mut lock_settled_off,
            || Ok(false),
            || Ok(Some(false)),
            |_| Ok(Some(StatusUpdateOutcome::Applied)),
            || panic!("flag-off resumes inline"),
            |_, _, _, _, _, _| panic!("flag-off resumes inline"),
        )
        .unwrap();
        assert_eq!(out_off, StatusUpdateOutcome::Applied);
    }

    #[test]
    fn stuck_transcode_overlay_reset_rejects_lagging_pending_and_skips_current_complete() {
        let base = super::TranscodeState::from_blob_with_media(&status_fixture());

        // 1. Viewer admission bumped Pending(seq=1) -> Processing(seq=2) on the overlay,
        //    so the lock watermark requires min_write_seq=2. A lagging origin read returning
        //    Pending(seq=1) must fail retryably instead of returning Ok(false) (`skipped_not_stuck`).
        let mut stale_pending = base.clone();
        stale_pending.transcode_status = Some(crate::blossom::TranscodeStatus::Pending);
        stale_pending.write_seq = 1;
        let stale_json = serde_json::to_string(&stale_pending).unwrap();

        let written_gen = std::cell::Cell::new(None::<Option<u64>>);
        let written_seq = std::cell::Cell::new(0u64);
        let mut confirm = || None;
        let mut overwrite = |_, _| Ok(false);
        let mut fallback = fallback_io(&mut confirm, &mut overwrite);
        let err = super::reset_stuck_transcode_overlay_with_io(
            &base,
            true,
            2,
            &mut || Ok(Some((stale_json.clone(), 4))),
            &mut |_, _, _| panic!("lagging overlay must fail closed before writing"),
            &mut fallback,
            &written_gen,
            &written_seq,
        )
        .unwrap_err();
        assert!(err.contains("lagging behind recent commit"));

        // 2. A genuinely current Complete(seq=2) satisfies min_write_seq=2 and cleanly
        //    returns Ok(false) (`skipped_not_stuck`).
        let mut current_complete = base.clone();
        current_complete.transcode_status = Some(crate::blossom::TranscodeStatus::Complete);
        current_complete.transcode_generation = Some(30);
        current_complete.write_seq = 2;
        let complete_json = serde_json::to_string(&current_complete).unwrap();

        let mut confirm2 = || None;
        let mut overwrite2 = |_, _| Ok(false);
        let mut fallback2 = fallback_io(&mut confirm2, &mut overwrite2);
        let reset = super::reset_stuck_transcode_overlay_with_io(
            &base,
            true,
            2,
            &mut || Ok(Some((complete_json.clone(), 5))),
            &mut |_, _, _| panic!("current Complete must skip without writing"),
            &mut fallback2,
            &written_gen,
            &written_seq,
        )
        .unwrap();
        assert!(!reset);
    }

    #[test]
    fn inline_upload_sync_uses_actual_committed_state_when_newer_complete_wins() {
        use fastly::kv_store::KVStoreError;
        use std::cell::{Cell, RefCell};

        let t0 = 1_700_000_000u64;
        // Concurrent callback already committed Complete(30) to blob:<hash> before upload sync ran.
        let mut stored_complete = status_fixture();
        stored_complete.transcode_status = Some(crate::blossom::TranscodeStatus::Complete);
        stored_complete.transcode_generation = Some(30);
        stored_complete.transcode_attempt_count = 0;
        stored_complete.size = 777;
        stored_complete.dim = Some("720x1280".into());

        let base_store: RefCell<Option<(String, u64)>> =
            RefCell::new(Some((serde_json::to_string(&stored_complete).unwrap(), 5)));
        let lock_store: RefCell<Option<(Vec<u8>, u64)>> = RefCell::new(None);
        let lock_gen = Cell::new(1u64);

        // Clean reupload had observed Failed(20) and mutated caller metadata to Pending(20, attempts=0).
        let mut caller_meta = status_fixture();
        caller_meta.transcode_status = Some(crate::blossom::TranscodeStatus::Pending);
        caller_meta.transcode_generation = Some(20);
        caller_meta.transcode_attempt_count = 0;

        let mut lock_sync = super::TranscodeWriteLock::fresh("transcode-lock:v1:sync".into(), t0);
        lock_sync.disarm_drop();
        super::execute_sync_upload_transcode_with_io(
            false,
            true,
            crate::kv_origin::DUPLICATE_UPLOAD_MAX_ORIGIN_REQUESTS,
            t0,
            &mut lock_sync,
            &mut caller_meta,
            || Ok(false),
            || Ok(Some(false)),
            |meta, inline_target| {
                assert!(inline_target);
                // Exercise the actual production observed-transcode guard!
                super::put_blob_metadata_with_observed_transcode_io(
                    meta,
                    Some((Some(crate::blossom::TranscodeStatus::Failed), Some(20))),
                    &mut || Ok(base_store.borrow().clone()),
                    &mut |json, expected, _| {
                        let mut slot = base_store.borrow_mut();
                        if slot.as_ref().map(|(_, g)| *g) != expected {
                            return Ok(false);
                        }
                        *slot = Some((json, expected.unwrap_or(0) + 1));
                        Ok(true)
                    },
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
            || panic!("flag-off stays inline"),
            |_, _, _, _, _| panic!("flag-off stays inline"),
        )
        .unwrap();

        // Caller response metadata reflects preserved Complete(30), NOT stale Pending(20).
        assert_eq!(
            caller_meta.transcode_status,
            Some(crate::blossom::TranscodeStatus::Complete)
        );
        assert_eq!(caller_meta.transcode_generation, Some(30));
        assert_eq!(caller_meta.size, 777);
        assert_eq!(caller_meta.dim.as_deref(), Some("720x1280"));

        lock_sync
            .release_with_io(
                || t0 + 1,
                |val, _| {
                    let g = lock_gen.get();
                    lock_gen.set(g + 1);
                    *lock_store.borrow_mut() = Some((val.into_bytes(), g));
                    Ok(())
                },
                || panic!("committed inline write must persist watermark"),
            )
            .unwrap();

        // Subsequent flag-ON writer reading the actual Complete(30) record does NOT reject it as lagging.
        let mut lock_next = super::TranscodeWriteLock::acquire_with_io(
            "transcode-lock:v1:sync".into(),
            t0 + 2,
            |_, _| Err(KVStoreError::ItemPreconditionFailed),
            || Ok(lock_store.borrow().clone()),
            || Ok(None),
            |expected, val, _| {
                let mut slot = lock_store.borrow_mut();
                if slot.as_ref().map(|(_, g)| *g) != Some(expected) {
                    return Err(KVStoreError::ItemPreconditionFailed);
                }
                let g = lock_gen.get();
                lock_gen.set(g + 1);
                *slot = Some((val.into_bytes(), g));
                Ok(())
            },
        )
        .unwrap()
        .expect("flag-on acquires released lock");
        lock_next.disarm_drop();
        assert!(!lock_next.base_lags_recent_inline_commit(&stored_complete));
    }

    #[test]
    fn ambiguous_overlay_update_after_watermark_expiry_preserves_attempted_gen_and_seq() {
        use fastly::kv_store::KVStoreError;
        use std::cell::{Cell, RefCell};
        use super::{
            permits_transcode_stale_fallback, TranscodeWriteLock,
            TRANSCODE_FALLBACK_MIN_QUIET_SECS,
        };

        let t0 = 1_700_000_000u64;
        // Existing overlay has Processing(10, write_seq=5), and previous lock watermark has expired.
        let mut base_blob = status_fixture();
        base_blob.transcode_status = Some(crate::blossom::TranscodeStatus::Processing);
        base_blob.transcode_generation = Some(10);
        let mut existing_overlay = super::TranscodeState::from_blob(&base_blob);
        existing_overlay.write_seq = 5;
        let existing_json = serde_json::to_string(&existing_overlay).unwrap();

        let lock_store: RefCell<Option<(Vec<u8>, u64)>> = RefCell::new(None);
        let lock_gen = Cell::new(1u64);

        // Fresh lock receives Complete(30): attempts write_seq=6, commits remotely, then returns
        // an ambiguous storage error ("Failed to store ...").
        let mut lock_complete = TranscodeWriteLock::fresh("transcode-lock:v1:amb-ov".into(), t0);
        lock_complete.disarm_drop();
        let err = super::execute_transcode_status_update_with_io(
            true,
            true,
            t0,
            &mut lock_complete,
            || Ok(true),
            || Ok(Some(true)),
            |_| panic!("overlay expected"),
            || Ok(Some(base_blob.clone())),
            |base, expect_existing, min_seq, _, written_gen, written_seq| {
                let mut confirm = || None;
                let mut overwrite = |_, _| Ok(false);
                let mut fallback = fallback_io(&mut confirm, &mut overwrite);
                super::update_transcode_status_with_io_tracked(
                    base,
                    crate::blossom::TranscodeStatus::Complete,
                    Some(500),
                    Some("720x720".into()),
                    super::TranscodeMetadataUpdate {
                        generation: Some(30),
                        ..Default::default()
                    },
                    expect_existing,
                    min_seq,
                    &mut || Ok(Some((existing_json.clone(), 9))),
                    &mut |_, _, _| Err("Failed to store transcode status: timeout".into()),
                    &mut fallback,
                    written_gen,
                    written_seq,
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("Failed to store"));
        assert_eq!(lock_complete.committed_transcode_generation, Some(30));
        assert_eq!(lock_complete.committed_write_seq, 6);

        lock_complete
            .release_with_io(
                || t0 + 1,
                |val, _| {
                    let g = lock_gen.get();
                    lock_gen.set(g + 1);
                    *lock_store.borrow_mut() = Some((val.into_bytes(), g));
                    Ok(())
                },
                || panic!("ambiguous overlay update must write watermark"),
            )
            .unwrap();

        // After the 60s quiet window, delayed Failed(20) sees lagging origin at Processing(10,
        // write_seq=5) throughout confirmation: fallback MUST be refused by both gen 30 and seq 6.
        let t_later = t0 + TRANSCODE_FALLBACK_MIN_QUIET_SECS + 10;
        let mut lock_delayed = TranscodeWriteLock::acquire_with_io(
            "transcode-lock:v1:amb-ov".into(),
            t_later,
            |_, _| Err(KVStoreError::ItemPreconditionFailed),
            || Ok(lock_store.borrow().clone()),
            || Ok(None),
            |expected, val, _| {
                let mut slot = lock_store.borrow_mut();
                if slot.as_ref().map(|(_, g)| *g) != Some(expected) {
                    return Err(KVStoreError::ItemPreconditionFailed);
                }
                let g = lock_gen.get();
                lock_gen.set(g + 1);
                *slot = Some((val.into_bytes(), g));
                Ok(())
            },
        )
        .unwrap()
        .expect("delayed callback acquires lock");
        lock_delayed.disarm_drop();
        assert_eq!(lock_delayed.prev_last_transcode_generation, Some(30));
        assert_eq!(lock_delayed.prev_last_write_seq, 6);
        assert!(
            !permits_transcode_stale_fallback(&lock_delayed, t_later, Some(&existing_json), || true),
            "lagging Processing(10, write_seq=5) must not pass fallback guard after ambiguous Complete(30, seq=6)"
        );
    }

    #[test]
    fn clean_reupload_overlay_sync_rejects_lagging_origin_while_preserving_newer_complete() {
        let mut base_blob = status_fixture();
        base_blob.transcode_status = Some(crate::blossom::TranscodeStatus::Failed);
        base_blob.transcode_generation = Some(20);
        base_blob.transcode_attempt_count = 3;
        base_blob.transcode_terminal = true;
        let base = super::TranscodeState::from_blob_with_media(&base_blob);

        // 1. Edge observed terminal Failed(20), but lagging origin returns Processing(10):
        //    must fail retryably rather than completing as a silent no-op.
        let mut lagging = base.clone();
        lagging.transcode_status = Some(crate::blossom::TranscodeStatus::Processing);
        lagging.transcode_generation = Some(10);
        lagging.write_seq = 1;
        let lagging_json = serde_json::to_string(&lagging).unwrap();
        let written_gen = std::cell::Cell::new(None::<Option<u64>>);
        let written_seq = std::cell::Cell::new(0u64);
        let err = super::sync_upload_transcode_state_with_io_tracked(
            &base,
            Some(crate::blossom::TranscodeStatus::Failed),
            Some(20),
            &super::UploadTranscodeSync::ResetPending,
            true,
            2,
            &written_gen,
            &written_seq,
            &mut || Ok(Some((lagging_json.clone(), 4))),
            &mut |_, _, _| panic!("lagging overlay must not be overwritten or silently skipped"),
        )
        .unwrap_err();
        assert!(err.contains("lagging behind observed upload state"));

        // 2. Absent uncertain overlay (expect_existing=false, min_write_seq=2, current=None)
        //    seeds from base and recovers via atomic InsertMode::Add instead of failing lag check.
        let seeded_saved = std::cell::RefCell::new(None::<String>);
        let (seeded_state, seeded_wrote) = super::sync_upload_transcode_state_with_io_tracked(
            &base,
            Some(crate::blossom::TranscodeStatus::Failed),
            Some(20),
            &super::UploadTranscodeSync::ResetPending,
            false,
            2,
            &written_gen,
            &written_seq,
            &mut || Ok(None),
            &mut |json, expected, _| {
                assert_eq!(expected, None);
                *seeded_saved.borrow_mut() = Some(json);
                Ok(true)
            },
        )
        .unwrap();
        assert!(seeded_wrote);
        assert_eq!(
            seeded_state.unwrap().transcode_status,
            Some(crate::blossom::TranscodeStatus::Pending)
        );
        assert_eq!(written_seq.get(), 3);

        // 3. Genuinely newer Complete(30, write_seq=3) returns Complete without downgrading.
        let mut newer = base.clone();
        newer.transcode_status = Some(crate::blossom::TranscodeStatus::Complete);
        newer.transcode_generation = Some(30);
        newer.transcode_attempt_count = 0;
        newer.transcode_terminal = false;
        newer.write_seq = 3;
        let newer_json = serde_json::to_string(&newer).unwrap();
        let (observed, wrote) = super::sync_upload_transcode_state_with_io_tracked(
            &base,
            Some(crate::blossom::TranscodeStatus::Failed),
            Some(20),
            &super::UploadTranscodeSync::ResetPending,
            true,
            2,
            &written_gen,
            &written_seq,
            &mut || Ok(Some((newer_json.clone(), 8))),
            &mut |_, _, _| panic!("newer Complete(30) must not be downgraded"),
        )
        .unwrap();
        assert!(!wrote);
        assert_eq!(
            observed.unwrap().transcode_status,
            Some(crate::blossom::TranscodeStatus::Complete)
        );
    }

    #[test]
    fn unconfigured_origin_reset_uses_conditional_inline_cas_and_rejects_stale_edge_base() {
        use std::cell::RefCell;

        let _scope = crate::request_bindings::begin();
        // Both missing store_id AND configured store_id with missing/blank token must report
        // origin_readable == false so reset never creates an unverified overlay.
        assert!(!crate::kv_origin::origin_readable_for_config(false, false));
        let origin_readable = crate::kv_origin::origin_readable_for_config(true, false);
        assert!(!origin_readable);
        let t0 = 1_700_000_000u64;

        let mut stale_edge = status_fixture();
        stale_edge.transcode_status = Some(crate::blossom::TranscodeStatus::Processing);
        stale_edge.transcode_generation = Some(10);
        let stale_edge_json = serde_json::to_string(&stale_edge).unwrap();

        let mut real_base = stale_edge.clone();
        real_base.transcode_generation = Some(20);
        let real_store = RefCell::new(Some((serde_json::to_string(&real_base).unwrap(), 2u64)));

        // Flag is ON, no overlay exists, origin is UNCONFIGURED -> uses conditional inline CAS
        // on blob:<hash>, so stale edge Processing(10, kv_gen=1) vs real Processing(20, kv_gen=2)
        // fails closed instead of creating an invisible Pending(10) overlay.
        let mut lock = super::TranscodeWriteLock::fresh("transcode-lock:v1:unconf-rst".into(), t0);
        lock.disarm_drop();
        let res = super::execute_reset_stuck_transcode_with_io(
            true,
            origin_readable,
            t0,
            &mut lock,
            || Ok(None),
            || panic!("unconfigured origin must not be probed"),
            || panic!("unconfigured origin must not seed unverified overlay"),
            || Ok(Some(stale_edge.clone())),
            |written_inline| {
                super::reset_stuck_transcode_inline_with_io(
                    &mut || Ok(Some((stale_edge_json.clone(), 1))),
                    &mut |json, expected, _| {
                        let mut slot = real_store.borrow_mut();
                        if slot.as_ref().map(|(_, g)| *g) != expected {
                            return Ok(false);
                        }
                        *slot = Some((json, expected.unwrap_or(0) + 1));
                        Ok(true)
                    },
                    written_inline,
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
            |_, _, _, _, _, _, _| {
                panic!("unconfigured origin must not create unverified Pending overlay")
            },
        );
        assert!(res.is_err());
    }

    #[test]
    fn vanish_wave_edge_only_lock_acquisition_spends_zero_backend_requests() {
        use fastly::kv_store::KVStoreError;
        use std::cell::Cell;

        let t0 = 1_700_000_000u64;
        let origin_before = crate::kv_origin::request_count();
        let mut deferred = 0usize;
        let origin_calls = Cell::new(0usize);

        // Simulate a 10-blob unphased vanish wave where every hash encounters an edge miss or
        // stale held lock on Add: edge-only lock acquisition spends 0 KV origin HTTP requests
        // and cleanly defers unacquired hashes to `retry_hashes` (staying strictly <= 32).
        for idx in 0..10 {
            let acquired = super::TranscodeWriteLock::acquire_with_io(
                format!("transcode-lock:v1:wave-{idx}"),
                t0,
                |_, _| Err(KVStoreError::ItemPreconditionFailed),
                || Ok(None),
                || {
                    origin_calls.set(origin_calls.get() + 1);
                    Ok(None)
                },
                |_, _, _| panic!("no CAS when edge missed and origin disabled"),
            )
            .unwrap();
            if acquired.is_none() {
                deferred += 1;
            }
        }
        assert_eq!(deferred, 10);
        assert_eq!(
            crate::kv_origin::request_count().saturating_sub(origin_before),
            0
        );
    }

    #[test]
    fn duplicate_upload_origin_budget_bounds_cumulative_retries_without_capping_unscoped_callers() {
        let _scope = crate::request_bindings::begin();
        let t0 = 1_700_000_000u64;

        // 1. Unscoped callers (such as archive_import's 30-read worst-case settlement)
        //    are NOT throttled by the duplicate-upload 28-request cap.
        crate::kv_origin::test_origin::with_lookup(Box::new(|_| Ok(None)), || {
            assert_eq!(crate::kv_origin::remaining_scoped_request_budget(), None);
            for _ in 0..30 {
                assert!(crate::kv_origin::lookup("archive:test").is_ok());
            }
            assert_eq!(crate::kv_origin::request_count(), 30);

            // 2. Inside a duplicate-upload cap scope, cumulative KV origin lookups stop
            //    strictly at DUPLICATE_UPLOAD_MAX_ORIGIN_REQUESTS (28), and nested scopes
            //    cannot widen the remaining budget.
            {
                let _outer = crate::kv_origin::scope_request_cap(
                    crate::kv_origin::DUPLICATE_UPLOAD_MAX_ORIGIN_REQUESTS,
                );
                for _ in 0..10 {
                    assert!(crate::kv_origin::lookup("blob:test").is_ok());
                }
                assert_eq!(
                    crate::kv_origin::remaining_scoped_request_budget(),
                    Some(crate::kv_origin::DUPLICATE_UPLOAD_MAX_ORIGIN_REQUESTS - 10)
                );
                {
                    let _inner = crate::kv_origin::scope_request_cap(
                        crate::kv_origin::DUPLICATE_UPLOAD_MAX_ORIGIN_REQUESTS,
                    );
                    assert_eq!(
                        crate::kv_origin::remaining_scoped_request_budget(),
                        Some(crate::kv_origin::DUPLICATE_UPLOAD_MAX_ORIGIN_REQUESTS - 10)
                    );
                    for _ in 0..(crate::kv_origin::DUPLICATE_UPLOAD_MAX_ORIGIN_REQUESTS - 10) {
                        assert!(crate::kv_origin::lookup("blob:test").is_ok());
                    }
                    assert_eq!(crate::kv_origin::remaining_scoped_request_budget(), Some(0));
                    let err = crate::kv_origin::lookup("blob:test").unwrap_err();
                    assert!(err.to_string().contains("request budget exhausted"));
                }
                // After inner drop, outer scope is also exhausted (all 28 spent).
                assert_eq!(crate::kv_origin::remaining_scoped_request_budget(), Some(0));
                let err = crate::kv_origin::lookup("blob:test").unwrap_err();
                assert!(err.to_string().contains("request budget exhausted"));
            }
            // After outer drop, unscoped callers work normally again.
            assert_eq!(crate::kv_origin::remaining_scoped_request_budget(), None);
            assert!(crate::kv_origin::lookup("archive:after").is_ok());
        });

        // 3. When prior duplicate-upload retries leave fewer than MIN_UPLOAD_SYNC_ORIGIN_BUDGET
        //    (8) origin requests, overlay sync fails retryably BEFORE mutating the overlay.
        let mut meta = status_fixture();
        let mut lock = super::TranscodeWriteLock::fresh("transcode-lock:v1:dup-b".into(), t0);
        lock.disarm_drop();
        let err = super::execute_sync_upload_transcode_with_io(
            true,
            true,
            super::MIN_UPLOAD_SYNC_ORIGIN_BUDGET - 1,
            t0,
            &mut lock,
            &mut meta,
            || Ok(false),
            || Ok(Some(false)),
            |_, _| panic!("must fail before persisting base"),
            || panic!("must fail before reading base or mutating overlay"),
            |_, _, _, _, _| panic!("must fail before mutating overlay"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("request budget low"));
    }

    #[test]
    fn inline_upload_sync_preserves_same_generation_viewer_admission_and_rejects_lagging_base() {
        use std::cell::RefCell;

        let t0 = 1_700_000_000u64;

        // Case A (ResetPending): clean reupload observed Failed(20) and prepared Pending(20),
        // while viewer admission concurrently committed Processing(20) (SAME generation 20).
        let mut admitted = status_fixture();
        admitted.transcode_status = Some(crate::blossom::TranscodeStatus::Processing);
        admitted.transcode_generation = Some(20);
        admitted.transcode_attempt_count = 1;
        let store_reset: RefCell<Option<(String, u64)>> =
            RefCell::new(Some((serde_json::to_string(&admitted).unwrap(), 4)));

        let mut clean_reupload_meta = status_fixture();
        clean_reupload_meta.transcode_status = Some(crate::blossom::TranscodeStatus::Pending);
        clean_reupload_meta.transcode_generation = Some(20);
        clean_reupload_meta.transcode_attempt_count = 0;
        clean_reupload_meta.dim = Some("1080x1920".into());

        let mut lock_a = super::TranscodeWriteLock::fresh("transcode-lock:v1:adm-a".into(), t0);
        lock_a.disarm_drop();
        super::execute_sync_upload_transcode_with_io(
            false,
            true,
            crate::kv_origin::DUPLICATE_UPLOAD_MAX_ORIGIN_REQUESTS,
            t0,
            &mut lock_a,
            &mut clean_reupload_meta,
            || Ok(false),
            || Ok(Some(false)),
            |meta, inline_target| {
                assert!(inline_target);
                super::put_blob_metadata_with_observed_transcode_io(
                    meta,
                    Some((Some(crate::blossom::TranscodeStatus::Failed), Some(20))),
                    &mut || Ok(store_reset.borrow().clone()),
                    &mut |json, expected, _| {
                        let mut slot = store_reset.borrow_mut();
                        if slot.as_ref().map(|(_, g)| *g) != expected {
                            return Ok(false);
                        }
                        *slot = Some((json, expected.unwrap_or(0) + 1));
                        Ok(true)
                    },
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
            || panic!("flag-off stays inline"),
            |_, _, _, _, _| panic!("flag-off stays inline"),
        )
        .unwrap();
        assert_eq!(
            clean_reupload_meta.transcode_status,
            Some(crate::blossom::TranscodeStatus::Processing),
            "clean reupload must not overwrite same-generation viewer admission back to Pending"
        );
        assert_eq!(clean_reupload_meta.transcode_generation, Some(20));
        assert_eq!(clean_reupload_meta.transcode_attempt_count, 1);
        assert_eq!(clean_reupload_meta.dim.as_deref(), Some("1080x1920"));
        let stored_a: crate::blossom::BlobMetadata =
            serde_json::from_str(&store_reset.borrow().as_ref().unwrap().0).unwrap();
        assert_eq!(
            stored_a.transcode_status,
            Some(crate::blossom::TranscodeStatus::Processing)
        );
        assert_eq!(
            lock_a.committed_inline_status,
            Some(crate::blossom::TranscodeStatus::Processing)
        );

        // Case B (RecordFailure): duplicate upload observed Pending(20) and prepared Failed(20),
        // while viewer admission concurrently committed Processing(20) (SAME generation 20).
        let store_fail: RefCell<Option<(String, u64)>> =
            RefCell::new(Some((serde_json::to_string(&admitted).unwrap(), 4)));
        let mut fail_meta = status_fixture();
        fail_meta.transcode_status = Some(crate::blossom::TranscodeStatus::Failed);
        fail_meta.transcode_generation = Some(20);
        fail_meta.transcode_error_code = Some("upload_failed".into());
        fail_meta.transcode_attempt_count = 1;

        let mut lock_b = super::TranscodeWriteLock::fresh("transcode-lock:v1:adm-b".into(), t0);
        lock_b.disarm_drop();
        super::execute_sync_upload_transcode_with_io(
            false,
            true,
            crate::kv_origin::DUPLICATE_UPLOAD_MAX_ORIGIN_REQUESTS,
            t0,
            &mut lock_b,
            &mut fail_meta,
            || Ok(false),
            || Ok(Some(false)),
            |meta, inline_target| {
                assert!(inline_target);
                super::put_blob_metadata_with_observed_transcode_io(
                    meta,
                    Some((Some(crate::blossom::TranscodeStatus::Pending), Some(20))),
                    &mut || Ok(store_fail.borrow().clone()),
                    &mut |json, expected, _| {
                        let mut slot = store_fail.borrow_mut();
                        if slot.as_ref().map(|(_, g)| *g) != expected {
                            return Ok(false);
                        }
                        *slot = Some((json, expected.unwrap_or(0) + 1));
                        Ok(true)
                    },
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
            || panic!("flag-off stays inline"),
            |_, _, _, _, _| panic!("flag-off stays inline"),
        )
        .unwrap();
        assert_eq!(
            fail_meta.transcode_status,
            Some(crate::blossom::TranscodeStatus::Processing),
            "upload failure sync must not overwrite same-generation viewer admission"
        );
        assert_eq!(fail_meta.transcode_error_code, None);

        // Case C (lagging read): inline base returns gen=10 < observed gen=20 -> fails closed.
        let mut lagging = status_fixture();
        lagging.transcode_status = Some(crate::blossom::TranscodeStatus::Processing);
        lagging.transcode_generation = Some(10);
        let lagging_json = serde_json::to_string(&lagging).unwrap();
        let err = super::put_blob_metadata_with_observed_transcode_io(
            &clean_reupload_meta,
            Some((Some(crate::blossom::TranscodeStatus::Failed), Some(20))),
            &mut || Ok(Some((lagging_json.clone(), 2))),
            &mut |_, _, _| panic!("lagging inline base must fail closed before writing"),
        )
        .unwrap_err();
        assert!(err.contains("lagging behind observed upload state"));

        // Case D (ordinary put_blob_metadata with no transcode mutation):
        // Duplicate upload reads Pending(20); flag-off viewer admission commits Processing(20)
        // and records it in the lock watermark; ordinary `put_blob_metadata_with_io` writes
        // non-transcode metadata (dim) without regressing Processing(20) back to Pending(20);
        // subsequent flag-on Complete(30) migrates immediately without triggering the lag guard.
        let mut admitted_20 = status_fixture();
        admitted_20.transcode_status = Some(crate::blossom::TranscodeStatus::Processing);
        admitted_20.transcode_generation = Some(20);
        admitted_20.transcode_attempt_count = 0;
        admitted_20.dim = None;
        let base_kv: RefCell<Option<(String, u64)>> =
            RefCell::new(Some((serde_json::to_string(&admitted_20).unwrap(), 10)));

        let mut lock_admit = super::TranscodeWriteLock::fresh("transcode-lock:v1:ord-put".into(), t0);
        lock_admit.disarm_drop();
        lock_admit.mark_inline_committed(
            Some(20),
            Some(crate::blossom::TranscodeStatus::Processing),
            Some(0),
        );
        let lock_store: RefCell<Option<(Vec<u8>, u64)>> = RefCell::new(None);
        lock_admit
            .release_with_io(
                || t0 + 1,
                |val, _| {
                    *lock_store.borrow_mut() = Some((val.into_bytes(), 1));
                    Ok(())
                },
                || panic!("committed admission must persist watermark"),
            )
            .unwrap();

        let mut stale_dup_upload = status_fixture();
        stale_dup_upload.transcode_status = Some(crate::blossom::TranscodeStatus::Pending);
        stale_dup_upload.transcode_generation = Some(20);
        stale_dup_upload.dim = Some("1080x1920".into());
        let committed_dup = super::put_blob_metadata_with_io(
            &stale_dup_upload,
            &mut || Ok(base_kv.borrow().clone()),
            &mut |json, expected, _| {
                let mut slot = base_kv.borrow_mut();
                if slot.as_ref().map(|(_, g)| *g) != expected {
                    return Ok(false);
                }
                *slot = Some((json, expected.unwrap_or(0) + 1));
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(
            committed_dup.transcode_status,
            Some(crate::blossom::TranscodeStatus::Processing),
            "ordinary put_blob_metadata must preserve equal-generation inline Processing"
        );
        assert_eq!(committed_dup.dim.as_deref(), Some("1080x1920"));

        let mut lock_cb = super::TranscodeWriteLock::acquire_with_io(
            "transcode-lock:v1:ord-put".into(),
            t0 + 2,
            |_, _| Err(fastly::kv_store::KVStoreError::ItemPreconditionFailed),
            || Ok(lock_store.borrow().clone()),
            || Ok(None),
            |expected, val, _| {
                let mut slot = lock_store.borrow_mut();
                if slot.as_ref().map(|(_, g)| *g) != Some(expected) {
                    return Err(fastly::kv_store::KVStoreError::ItemPreconditionFailed);
                }
                *slot = Some((val.into_bytes(), expected + 1));
                Ok(())
            },
        )
        .unwrap()
        .expect("acquires watermarked lock");
        lock_cb.disarm_drop();
        let current_base: crate::blossom::BlobMetadata =
            serde_json::from_str(&base_kv.borrow().as_ref().unwrap().0).unwrap();
        let overlay_kv: RefCell<Option<(String, u64)>> = RefCell::new(None);
        let outcome = super::execute_transcode_status_update_with_io(
            true,
            true,
            t0 + 2,
            &mut lock_cb,
            || Ok(false),
            || Ok(Some(false)),
            |_| panic!("flag-on targets overlay"),
            || Ok(Some(current_base.clone())),
            |base, expect_existing, min_seq, _, written_gen, written_seq| {
                let mut confirm = || None;
                let mut overwrite = |_, _| Ok(false);
                let mut fallback = fallback_io(&mut confirm, &mut overwrite);
                super::update_transcode_status_with_io_tracked(
                    base,
                    crate::blossom::TranscodeStatus::Complete,
                    None,
                    None,
                    super::TranscodeMetadataUpdate {
                        generation: Some(30),
                        ..Default::default()
                    },
                    expect_existing,
                    min_seq,
                    &mut || Ok(overlay_kv.borrow().clone()),
                    &mut |json, expected, _| {
                        assert_eq!(expected, None);
                        *overlay_kv.borrow_mut() = Some((json, 1));
                        Ok(true)
                    },
                    &mut fallback,
                    written_gen,
                    written_seq,
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        )
        .unwrap();
        assert_eq!(outcome, StatusUpdateOutcome::Applied);
        let migrated: super::TranscodeState =
            serde_json::from_str(&overlay_kv.borrow().as_ref().unwrap().0).unwrap();
        assert_eq!(
            migrated.transcode_status,
            Some(crate::blossom::TranscodeStatus::Complete)
        );
        assert_eq!(migrated.transcode_generation, Some(30));
    }

    #[test]
    fn clean_reupload_inline_reset_blocks_stale_origin_migration_and_preserves_attempt_reset() {
        use fastly::kv_store::KVStoreError;
        use std::cell::{Cell, RefCell};

        let t0 = 1_700_000_000u64;
        // Start inline with Failed(gen=20, attempts=2).
        let mut stale_origin_blob = status_fixture();
        stale_origin_blob.transcode_status = Some(crate::blossom::TranscodeStatus::Failed);
        stale_origin_blob.transcode_generation = Some(20);
        stale_origin_blob.transcode_attempt_count = 2;

        // Clean reupload resets metadata in-memory to Pending(gen=20, attempts=0) (same gen=20!).
        let mut reset_blob = stale_origin_blob.clone();
        reset_blob.transcode_status = Some(crate::blossom::TranscodeStatus::Pending);
        reset_blob.transcode_attempt_count = 0;

        let persisted_base: RefCell<Option<crate::blossom::BlobMetadata>> = RefCell::new(None);
        let lock_store: RefCell<Option<(Vec<u8>, u64)>> = RefCell::new(None);
        let lock_gen = Cell::new(1u64);

        // 1. Flag-OFF clean reupload serializes persist_base under TranscodeWriteLock and
        //    records (gen=20, status=Pending, attempts=0) in the released watermark.
        let mut lock_clean = super::TranscodeWriteLock::fresh("transcode-lock:v1:reup".into(), t0);
        lock_clean.disarm_drop();
        super::execute_sync_upload_transcode_with_io(
            false,
            true,
            crate::kv_origin::DUPLICATE_UPLOAD_MAX_ORIGIN_REQUESTS,
            t0,
            &mut lock_clean,
            &mut reset_blob,
            || Ok(false),
            || Ok(Some(false)),
            |meta, inline_target| {
                assert!(inline_target);
                *persisted_base.borrow_mut() = Some(meta.clone());
                Ok(meta.clone())
            },
            || panic!("flag-off unmigrated clean reupload must stay inline"),
            |_, _, _, _, _| panic!("flag-off unmigrated clean reupload must stay inline"),
        )
        .unwrap();
        assert_eq!(
            persisted_base.borrow().as_ref().unwrap().transcode_attempt_count,
            0
        );
        lock_clean
            .release_with_io(
                || t0 + 1,
                |val, _| {
                    let g = lock_gen.get();
                    lock_gen.set(g + 1);
                    *lock_store.borrow_mut() = Some((val.into_bytes(), g));
                    Ok(())
                },
                || panic!("committed inline reset must write watermark"),
            )
            .unwrap();

        // 2. Subsequent flag-ON writer acquires lock and reads lagging origin Failed(20, attempts=2).
        //    Even though generation is still 20, the inline (status, attempts) watermark rejects it.
        let mut lock_migrate = super::TranscodeWriteLock::acquire_with_io(
            "transcode-lock:v1:reup".into(),
            t0 + 2,
            |_, _| Err(KVStoreError::ItemPreconditionFailed),
            || Ok(lock_store.borrow().clone()),
            || Ok(Some(lock_store.borrow().clone())),
            |expected, val, _| {
                let mut slot = lock_store.borrow_mut();
                if slot.as_ref().map(|(_, g)| *g) != Some(expected) {
                    return Err(KVStoreError::ItemPreconditionFailed);
                }
                let g = lock_gen.get();
                lock_gen.set(g + 1);
                *slot = Some((val.into_bytes(), g));
                Ok(())
            },
        )
        .unwrap()
        .expect("flag-on acquires released lock");
        lock_migrate.disarm_drop();

        let lagging_err = super::execute_transcode_status_update_with_io(
            true,
            true,
            t0 + 2,
            &mut lock_migrate,
            || Ok(false),
            || Ok(Some(false)),
            |_| panic!("flag-on must target overlay"),
            || Ok(Some(stale_origin_blob.clone())),
            |_, _, _, _, _, _| panic!("must refuse to seed overlay from lagging same-gen base"),
        )
        .unwrap_err();
        assert!(lagging_err.to_string().contains("lagging behind"));

        // 3. Once origin shows Pending(20, attempts=0), migration succeeds and the next failure
        //    records attempt 1 (not 3).
        let overlay_store: RefCell<Option<(String, u64)>> = RefCell::new(None);
        let outcome = super::execute_transcode_status_update_with_io(
            true,
            true,
            t0 + 2,
            &mut lock_migrate,
            || Ok(false),
            || Ok(Some(false)),
            |_| panic!("flag-on must target overlay"),
            || Ok(persisted_base.borrow().clone()),
            |base, expect_existing, min_seq, _, written_gen, written_seq| {
                let mut confirm = || None;
                let mut overwrite = |_, _| Ok(false);
                let mut fallback = fallback_io(&mut confirm, &mut overwrite);
                super::update_transcode_status_with_io_tracked(
                    base,
                    crate::blossom::TranscodeStatus::Failed,
                    None,
                    None,
                    super::TranscodeMetadataUpdate {
                        generation: Some(30),
                        increment_attempt_count: true,
                        error_code: Some("err_after_reupload".into()),
                        ..Default::default()
                    },
                    expect_existing,
                    min_seq,
                    &mut || Ok(overlay_store.borrow().clone()),
                    &mut |json, expected, _| {
                        assert_eq!(expected, None);
                        *overlay_store.borrow_mut() = Some((json, 1));
                        Ok(true)
                    },
                    &mut fallback,
                    written_gen,
                    written_seq,
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        )
        .unwrap();
        assert_eq!(outcome, StatusUpdateOutcome::Applied);
        let written: super::TranscodeState =
            serde_json::from_str(&overlay_store.borrow().as_ref().unwrap().0).unwrap();
        assert_eq!(written.transcode_attempt_count, 1);
        assert_eq!(written.transcode_generation, Some(30));
    }

    #[test]
    fn unconfigured_kv_origin_permits_consecutive_overlay_writes_while_forbidding_fallback() {
        use std::cell::RefCell;

        let _scope = crate::request_bindings::begin();
        // Verify configured origin availability is distinct from secret-budget availability,
        // including when store_id is set but the read token is missing/blank.
        assert!(crate::kv_origin::can_read_origin_for_store(false));
        assert!(!crate::kv_origin::origin_readable_for_config(false, false));
        assert!(!crate::kv_origin::origin_readable_for_config(true, false));
        assert!(crate::kv_origin::origin_readable_for_config(true, true));

        let t0 = 1_700_000_000u64;
        let mut base_blob = status_fixture();
        base_blob.transcode_generation = None;
        let overlay_store: RefCell<Option<(String, u64)>> = RefCell::new(None);

        // Callback 1 creates the overlay with KV origin unconfigured.
        let mut lock1 = super::TranscodeWriteLock::fresh("transcode-lock:v1:no-origin".into(), t0);
        lock1.disarm_drop();
        let r1 = super::execute_transcode_status_update_with_io(
            true,
            false,
            t0,
            &mut lock1,
            || Ok(overlay_store.borrow().is_some()),
            || Ok(None),
            |_| panic!("flag-on targets overlay"),
            || Ok(Some(base_blob.clone())),
            |base, expect_existing, min_seq, _, written_gen, written_seq| {
                let mut confirm = || None; // unconfigured origin cannot confirm fallback
                let mut overwrite = |_, _| panic!("unconfigured origin must never overwrite");
                let mut fallback = fallback_io(&mut confirm, &mut overwrite);
                super::update_transcode_status_with_io_tracked(
                    base,
                    crate::blossom::TranscodeStatus::Processing,
                    None,
                    None,
                    super::TranscodeMetadataUpdate {
                        generation: Some(10),
                        ..Default::default()
                    },
                    expect_existing,
                    min_seq,
                    &mut || Ok(overlay_store.borrow().clone()),
                    &mut |json, expected, _| {
                        let mut slot = overlay_store.borrow_mut();
                        if slot.as_ref().map(|(_, g)| *g) != expected {
                            return Ok(false);
                        }
                        *slot = Some((json, expected.unwrap_or(0) + 1));
                        Ok(true)
                    },
                    &mut fallback,
                    written_gen,
                    written_seq,
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        )
        .unwrap();
        assert_eq!(r1, StatusUpdateOutcome::Applied);

        // Callback 2 updates the existing migrated overlay (expect_existing=true) via edge CAS
        // without requiring KV origin configuration, even after flag flips off.
        let mut lock2 = super::TranscodeWriteLock::fresh("transcode-lock:v1:no-origin".into(), t0 + 2);
        lock2.prev_overlay_migrated = true;
        lock2.prev_last_transcode_generation = Some(10);
        lock2.prev_last_write_seq = 1;
        lock2.disarm_drop();
        let r2 = super::execute_transcode_status_update_with_io(
            false,
            false,
            t0 + 2,
            &mut lock2,
            || Ok(overlay_store.borrow().is_some()),
            || Ok(None),
            |_| panic!("migrated hash stays on overlay"),
            || Ok(Some(base_blob.clone())),
            |base, expect_existing, min_seq, _, written_gen, written_seq| {
                assert!(expect_existing);
                let mut confirm = || None;
                let mut overwrite = |_, _| panic!("unconfigured origin must never overwrite");
                let mut fallback = fallback_io(&mut confirm, &mut overwrite);
                super::update_transcode_status_with_io_tracked(
                    base,
                    crate::blossom::TranscodeStatus::Complete,
                    Some(512),
                    Some("720x720".into()),
                    super::TranscodeMetadataUpdate {
                        generation: Some(20),
                        ..Default::default()
                    },
                    expect_existing,
                    min_seq,
                    &mut || Ok(overlay_store.borrow().clone()),
                    &mut |json, expected, _| {
                        let mut slot = overlay_store.borrow_mut();
                        if slot.as_ref().map(|(_, g)| *g) != expected {
                            return Ok(false);
                        }
                        *slot = Some((json, expected.unwrap_or(0) + 1));
                        Ok(true)
                    },
                    &mut fallback,
                    written_gen,
                    written_seq,
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        )
        .unwrap();
        assert_eq!(r2, StatusUpdateOutcome::Applied);
        let final_state: super::TranscodeState =
            serde_json::from_str(&overlay_store.borrow().as_ref().unwrap().0).unwrap();
        assert_eq!(
            final_state.transcode_status,
            Some(crate::blossom::TranscodeStatus::Complete)
        );
        assert_eq!(final_state.write_seq, 2);
    }

    #[test]
    #[ignore = "requires local KV fixture; scripts/run-parent-gate-tests.py"]
    fn released_parent_gate_can_become_permanent_erasing() {
        let store = crate::metadata::open_store().unwrap();
        let hash = "d4".repeat(32);
        let key = format!("b2-sync:v1:{hash}");
        store.insert(&key, r#"{"state":"released","version":1,"settled_attempt_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","released_from_generation":"1"}"#).unwrap();
        crate::metadata::claim_b2_erasure(&hash)
            .expect("settled parent must admit erasure through CAS");
        let mut record = store.lookup(&key).unwrap();
        assert_eq!(record.take_body().into_string(), r#"{"state":"erasing"}"#);
    }

    #[test]
    fn failed_vanish_entries_rotate_behind_untouched_entries() {
        let mut hashes = vec!["a".repeat(64), "b".repeat(64), "c".repeat(64)];
        let retry = HashSet::from(["a".repeat(64), "b".repeat(64)]);

        rotate_hashes_to_end(&mut hashes, &retry);

        assert_eq!(hashes, vec!["c".repeat(64), "a".repeat(64), "b".repeat(64)]);
    }

    #[test]
    fn vanish_prioritizes_recent_acknowledgements_before_another_physical_wave() {
        let mut hashes: Vec<_> = (0..1000).map(|i| format!("{i:064x}")).collect();
        let original = hashes.clone();
        let retries = &original[..7];
        apply_vanish_user_list_update(&mut hashes, &[], retries);
        assert_eq!(hashes[0], original[7]);

        let mut probes = 0;
        let is_ready = |hash: &str| hash == retries[0] || hash == retries[3] || hash == retries[6];
        super::prioritize_vanish_retries(
            &mut hashes,
            |chunk| {
                probes += chunk.len();
                chunk.iter().map(|hash| is_ready(hash)).collect()
            },
            is_ready,
            |_| Ok(None),
        );
        assert_eq!(probes, super::VANISH_RETRY_MAX_PROBES);
        assert_eq!(&hashes[..2], &[retries[0].clone(), retries[3].clone()]);
        let untouched = &original[retries.len()..];
        assert_eq!(&hashes[2..2 + untouched.len()], untouched);
        assert_eq!(hashes.last(), retries.last());
        hashes.sort();
        assert_eq!(hashes, original);
    }

    #[test]
    fn vanish_large_uploader_backlog_promotes_full_batch_beyond_recent_tail_window() {
        let mut hashes: Vec<_> = (0..700).map(|i| format!("{i:064x}")).collect();
        let original = hashes.clone();
        // Simulate 80 blobs rotated to the tail across prior sweeps: the oldest
        // 35 are already purge-acknowledged while the newest 45 are still
        // un-acked (completely pushing the acked blobs past the old 7-item tail
        // window).
        let retries = &original[..80];
        let acked: HashSet<String> = retries[..35].iter().cloned().collect();
        apply_vanish_user_list_update(&mut hashes, &[], retries);

        let mut probes = 0;
        let mut chunks = 0;
        super::prioritize_vanish_retries(
            &mut hashes,
            |chunk| {
                chunks += 1;
                probes += chunk.len();
                chunk.iter().map(|hash| acked.contains(hash)).collect()
            },
            |hash| acked.contains(hash),
            |_| Ok(None),
        );

        let cap = super::VANISH_RETRY_PROMOTE_LIMIT;
        assert_eq!(cap, crate::VANISH_PHASED_KV_ONLY_WAVES_PER_EXECUTION);
        // Stopped early once a full batch was collected rather than scanning
        // all 200 entries.
        assert!(probes < super::VANISH_RETRY_MAX_PROBES);
        assert!(chunks <= 5);
        assert!(hashes[..cap].iter().all(|hash| acked.contains(hash)));
        assert_eq!(hashes.last(), retries.last());
        hashes.sort();
        assert_eq!(hashes, original);
    }

    #[test]
    fn vanish_promotes_acked_retries_on_small_lists_and_skips_unready_tail_blockers() {
        let mut hashes: Vec<_> = (0..5).map(|i| format!("{i:064x}")).collect();
        let original = hashes.clone();
        // Index 0 is untouched, index 1 is a failing/unready retry, indices 2..=3
        // are acknowledged, and index 4 is the newest retry (kept at the end).
        let ready = HashSet::from([original[2].clone(), original[3].clone()]);
        super::prioritize_vanish_retries(
            &mut hashes,
            |chunk| chunk.iter().map(|hash| ready.contains(hash)).collect(),
            |hash| ready.contains(hash),
            |_| Ok(None),
        );
        assert_eq!(
            hashes,
            vec![
                original[2].clone(),
                original[3].clone(),
                original[0].clone(),
                original[1].clone(),
                original[4].clone(),
            ]
        );
    }

    #[test]
    fn vanish_unfinished_derived_audio_cannot_displace_untouched_entries() {
        let mut hashes: Vec<_> = (0..20).map(|i| format!("{i:064x}")).collect();
        let original = hashes.clone();
        let audio = "a".repeat(64);
        for _ in 0..2 {
            let is_ready = |hash: &str| original[17..].iter().any(|item| item == hash);
            super::prioritize_vanish_retries(
                &mut hashes,
                |chunk| chunk.iter().map(|hash| is_ready(hash)).collect(),
                is_ready,
                |hash| {
                    if hash == original[17] {
                        Err(super::BlossomError::MetadataError("unavailable".into()))
                    } else {
                        Ok(Some(audio.clone()))
                    }
                },
            );
            assert_eq!(hashes[0], original[0]);
            hashes[18..].rotate_left(1);
        }
        let is_ready = |hash: &str| hash == original[18] || hash == audio;
        super::prioritize_vanish_retries(
            &mut hashes,
            |chunk| chunk.iter().map(|hash| is_ready(hash)).collect(),
            is_ready,
            |_| Ok(Some(audio.clone())),
        );
        assert_eq!(hashes[0], original[18]);
    }

    #[test]
    fn vanish_keeps_order_when_no_retry_is_ready() {
        for size in [0, 1, 2, 7, 8, 9, 100] {
            let mut hashes: Vec<_> = (0..size).map(|i| format!("{i:064x}")).collect();
            let original = hashes.clone();
            super::prioritize_vanish_retries(
                &mut hashes,
                |chunk| vec![false; chunk.len()],
                |_| false,
                |_| unreachable!(),
            );
            assert_eq!(hashes, original);
        }
    }

    #[test]
    fn vanish_list_batch_removes_completed_and_rotates_retries_together() {
        let mut hashes = vec![
            "a".repeat(64),
            "b".repeat(64),
            "c".repeat(64),
            "d".repeat(64),
        ];

        apply_vanish_user_list_update(
            &mut hashes,
            &["a".repeat(64), "c".repeat(64)],
            &["b".repeat(64)],
        );

        assert_eq!(hashes, vec!["d".repeat(64), "b".repeat(64)]);
    }

    #[test]
    fn vanish_recent_index_batch_keeps_other_account_hashes() {
        let mut index = crate::blossom::RecentIndex {
            hashes: vec!["a".repeat(64), "b".repeat(64), "c".repeat(64)],
        };
        let removals = HashSet::from(["a".repeat(64), "c".repeat(64)]);

        assert!(apply_vanish_recent_index_update(&mut index, &removals));
        assert_eq!(index.hashes, vec!["b".repeat(64)]);
    }

    #[test]
    fn erasure_evidence_key_is_deterministic_and_hides_the_content_hash() {
        let hash = "A".repeat(64);

        let key = erasure_evidence_key(&hash);

        assert!(key.starts_with("erasure:v1:"));
        assert_eq!(key.len(), "erasure:v1:".len() + 64);
        assert!(!key.contains(&hash.to_lowercase()));
        assert_eq!(key, erasure_evidence_key(&hash.to_lowercase()));
    }

    #[test]
    fn erasure_evidence_key_matches_audit_golden_vector() {
        assert_eq!(
            erasure_evidence_key(&"a".repeat(64)),
            "erasure:v1:60af600bf402ba1507822131764b39002f969d1fc122f1eda3e7491509505437"
        );
    }

    #[test]
    fn stale_generation_only_rejects_older_known_generations() {
        assert!(stale_generation(Some(4), Some(5)));
        assert!(!stale_generation(Some(5), Some(5)));
        assert!(!stale_generation(Some(6), Some(5)));
        assert!(!stale_generation(None, Some(5)));
        assert!(!stale_generation(Some(5), None));
        assert!(!stale_generation(None, None));
    }

    #[test]
    fn duplicate_generation_requires_equal_known_generation() {
        assert!(duplicate_generation(Some(5), Some(5)));
        assert!(!duplicate_generation(Some(4), Some(5)));
        assert!(!duplicate_generation(Some(6), Some(5)));
        assert!(!duplicate_generation(None, Some(5)));
        assert!(!duplicate_generation(Some(5), None));
    }

    #[test]
    fn edge_transcode_generation_uses_callback_event_ordering() {
        let timestamp_ms = 1_700_000_000_123;
        assert_eq!(
            transcode_status_event_sequence(crate::blossom::TranscodeStatus::Processing),
            0
        );
        assert_eq!(
            transcode_status_event_sequence(crate::blossom::TranscodeStatus::Complete),
            1
        );
        assert!(
            status_generation_from_ms(
                timestamp_ms,
                transcode_status_event_sequence(crate::blossom::TranscodeStatus::Processing),
            ) < status_generation_from_ms(
                timestamp_ms,
                transcode_status_event_sequence(crate::blossom::TranscodeStatus::Complete),
            )
        );
    }

    #[test]
    fn edge_transcript_generation_uses_callback_event_ordering() {
        let timestamp_ms = 1_700_000_000_123;
        assert_eq!(
            transcript_status_event_sequence(crate::blossom::TranscriptStatus::Processing),
            0
        );
        assert_eq!(
            transcript_status_event_sequence(crate::blossom::TranscriptStatus::Complete),
            1
        );
        assert!(
            status_generation_from_ms(
                timestamp_ms,
                transcript_status_event_sequence(crate::blossom::TranscriptStatus::Processing),
            ) < status_generation_from_ms(
                timestamp_ms,
                transcript_status_event_sequence(crate::blossom::TranscriptStatus::Complete),
            )
        );
    }

    #[test]
    fn generation_rejection_blocks_missing_generation_after_versioned_state() {
        assert_eq!(
            generation_rejection(None, Some(5), true, false),
            Some(StatusUpdateOutcome::MissingGeneration { stored: Some(5) })
        );
        assert_eq!(generation_rejection(None, None, true, false), None);
        assert_eq!(generation_rejection(None, Some(5), false, false), None);
    }

    #[test]
    fn generation_rejection_blocks_equal_generation_for_any_status() {
        assert_eq!(
            generation_rejection(Some(5), Some(5), true, false),
            Some(StatusUpdateOutcome::DuplicateGeneration {
                incoming: Some(5),
                stored: Some(5),
            })
        );
    }

    #[test]
    fn generation_rejection_blocks_malformed_generation() {
        assert_eq!(
            generation_rejection(None, Some(5), true, true),
            Some(StatusUpdateOutcome::MalformedGeneration { stored: Some(5) })
        );
        assert_eq!(
            generation_rejection(None, None, true, true),
            Some(StatusUpdateOutcome::MalformedGeneration { stored: None })
        );
    }

    #[test]
    fn edge_writes_stamp_only_terminal_states() {
        use crate::blossom::{TranscodeStatus, TranscriptStatus};

        assert_eq!(
            edge_transcode_status_generation(TranscodeStatus::Processing),
            None
        );
        assert_eq!(
            edge_transcode_status_generation(TranscodeStatus::Pending),
            None
        );
        assert!(edge_transcode_status_generation(TranscodeStatus::Complete).is_some());
        assert!(edge_transcode_status_generation(TranscodeStatus::Failed).is_some());

        assert_eq!(
            edge_transcript_status_generation(TranscriptStatus::Processing),
            None
        );
        assert_eq!(
            edge_transcript_status_generation(TranscriptStatus::Pending),
            None
        );
        assert!(edge_transcript_status_generation(TranscriptStatus::Complete).is_some());
        assert!(edge_transcript_status_generation(TranscriptStatus::Failed).is_some());
    }

    #[test]
    fn edge_retrigger_does_not_outrank_the_attempt_that_finishes() {
        // Reproduces blob 8b1067db on 2026-08-05. A transcript attempt started at
        // 02:20:54.669 and completed at 02:21:00. Between those, the edge asked for
        // transcription again; the transcoder logged the second request as a
        // duplicate and did no work for it.
        //
        // The edge previously stamped that re-trigger with a write-time generation,
        // which outranked the finishing attempt's terminal generation because the
        // latter is anchored to its earlier start. The completion was discarded and
        // the blob stayed at `processing` while its VTT sat in storage.
        let attempt_start_ms = 1_785_896_454_669;
        let retrigger_ms = 1_785_896_456_908;

        let attempt_processing = status_generation_from_ms(
            attempt_start_ms,
            transcript_status_event_sequence(crate::blossom::TranscriptStatus::Processing),
        );
        let attempt_terminal = status_generation_from_ms(
            attempt_start_ms,
            transcript_status_event_sequence(crate::blossom::TranscriptStatus::Complete),
        );

        // The write-time stamp the edge used to produce, kept here to show why the
        // completion lost rather than to assert current behaviour.
        let retrigger_stamp = status_generation_from_ms(
            retrigger_ms,
            transcript_status_event_sequence(crate::blossom::TranscriptStatus::Processing),
        );
        assert!(attempt_terminal < retrigger_stamp);
        assert_eq!(
            generation_rejection(Some(attempt_terminal), Some(retrigger_stamp), true, false),
            Some(StatusUpdateOutcome::StaleGeneration {
                incoming: Some(attempt_terminal),
                stored: Some(retrigger_stamp),
            })
        );

        // The edge no longer stamps a re-trigger, so the stored generation stays at
        // the attempt's own processing event and the completion applies.
        assert_eq!(
            edge_transcript_status_generation(crate::blossom::TranscriptStatus::Processing),
            None
        );
        assert_eq!(
            generation_rejection(
                Some(attempt_terminal),
                Some(attempt_processing),
                true,
                false
            ),
            None
        );
    }

    #[test]
    fn vanish_audit_state_preserves_phase_identity_across_retries() {
        let mut state = VanishAuditState::new("operation".into(), "authorized-at".into());
        assert!(state.needs_authorization_delivery());
        assert_eq!(state.completed_at, None);
        assert!(should_refresh_vanish_audit_state(&state));

        state.mark_authorized_delivered();
        state.begin_completion("completed-at".into());
        state.begin_completion("later-retry".into());

        assert!(state.authorized_delivered);
        assert!(!state.needs_authorization_delivery());
        assert_eq!(state.operation_id, "operation");
        assert_eq!(state.authorized_at, "authorized-at");
        assert_eq!(state.completed_at.as_deref(), Some("completed-at"));
        assert_eq!(
            vanish_audit_state_ttl(&state),
            super::VANISH_AUDIT_COMPLETED_TTL
        );
        assert!(!should_refresh_vanish_audit_state(&state));
    }

    #[test]
    fn authorization_delivery_never_clears_a_concurrent_completion() {
        let mut state = VanishAuditState::new("operation".into(), "authorized-at".into());
        state.begin_completion("completed-at".into());
        state.mark_authorized_delivered();

        assert!(state.authorized_delivered);
        assert_eq!(state.completed_at.as_deref(), Some("completed-at"));
    }

    #[test]
    fn vanish_audit_keys_separate_account_and_admin_operations() {
        let pubkey = "A".repeat(64);
        assert_ne!(
            vanish_audit_key(&pubkey, "account"),
            vanish_audit_key(&pubkey, "admin")
        );
        assert!(vanish_audit_key(&pubkey, "account").contains(&pubkey.to_lowercase()));
    }

    #[test]
    fn vanish_in_progress_key_is_account_scoped_and_case_insensitive() {
        let pubkey = "A".repeat(64);

        assert_eq!(
            vanish_in_progress_key(&pubkey),
            format!("vanish_in_progress:v1:{}", pubkey.to_lowercase())
        );
        assert_eq!(
            vanish_in_progress_key(&pubkey),
            vanish_in_progress_key(&pubkey.to_lowercase())
        );
    }

    #[test]
    fn observed_blob_metadata_reads_records_and_fences_from_both_sources() {
        use crate::blossom::BlobStatus;
        use blossom_core::kv_origin::OriginEntry;
        let record = |status: &str| {
            serde_json::json!({
                "sha256": "f0".repeat(32), "size": 15, "type": "image/jpeg",
                "uploaded": "2026-01-01T00:00:00Z", "owner": "b".repeat(64), "status": status
            })
            .to_string()
        };
        // `origin: None` is a key missing at a configured origin.
        let observed = |origin: Option<String>, edge: Option<String>| {
            super::observed_blob_metadata_with_io(
                move || {
                    Ok(Some(origin.map(|body| OriginEntry {
                        body: body.into_bytes(),
                        generation: 1,
                    })))
                },
                move || Ok(edge.map(String::into_bytes)),
            )
        };
        let statuses = |states: Vec<Option<super::BlobMetadata>>| {
            states
                .into_iter()
                .map(|state| state.map(|record| record.status))
                .collect::<Vec<_>>()
        };
        let both = observed(Some(record("banned")), Some(record("active"))).unwrap();
        assert_eq!(
            statuses(both),
            [Some(BlobStatus::Banned), Some(BlobStatus::Active)],
            "origin first, then this edge"
        );
        let origin_only = observed(Some(record("banned")), None).unwrap();
        assert_eq!(statuses(origin_only), [Some(BlobStatus::Banned)]);
        let fences = observed(Some("null".into()), Some("null".into())).unwrap();
        assert_eq!(statuses(fences), [None, None], "a fence at either source");
        let edge_fence = observed(Some(record("active")), Some("null".into())).unwrap();
        assert_eq!(statuses(edge_fence), [Some(BlobStatus::Active), None]);
        assert!(observed(None, None).unwrap().is_empty(), "missing at both");
        assert!(
            observed(Some("{".into()), None).is_err(),
            "unreadable origin body"
        );
        assert!(
            observed(None, Some("{}".into())).is_err(),
            "edge body that is not metadata"
        );
        let unconfigured =
            super::observed_blob_metadata_with_io(|| Ok(None), || Ok(Some(b"null".to_vec())));
        assert_eq!(
            statuses(unconfigured.unwrap()),
            [None],
            "edge without an origin"
        );
        let origin_error = super::observed_blob_metadata_with_io(
            || {
                Err(crate::error::BlossomError::MetadataError(
                    "origin down".into(),
                ))
            },
            || Ok(None),
        );
        assert!(origin_error.is_err(), "origin read error");
        let edge_error = super::observed_blob_metadata_with_io(
            || Ok(Some(None)),
            || {
                Err(crate::error::BlossomError::MetadataError(
                    "edge down".into(),
                ))
            },
        );
        assert!(edge_error.is_err(), "edge read error");
    }
}

fn should_retry_throttled_json_write(
    diagnostic_route: Option<&str>,
    fallback_route: Option<&str>,
) -> bool {
    fallback_route == Some("vanish_list")
        || matches!(diagnostic_route, Some("transcript_status" | "subtitle_job"))
}

/// Fastly allows one write per second to an individual KV item. Keep the
/// original generation condition on the single retry; an uncertain failure
/// or a lost precondition must reach the caller without replaying the write.
pub(crate) fn retry_throttled_write_with_sleep(
    mut write: impl FnMut() -> std::result::Result<(), KVStoreError>,
    mut sleep: impl FnMut(Duration),
) -> std::result::Result<(), KVStoreError> {
    match write() {
        Err(
            KVStoreError::TooManyRequests
            | KVStoreError::Unexpected(fastly_shared::FastlyStatus::LIMITEXCEEDED),
        ) => {
            sleep(Duration::from_millis(1050));
            write()
        }
        result => result,
    }
}

pub(crate) fn retry_throttled_write(
    write: impl FnMut() -> std::result::Result<(), KVStoreError>,
) -> std::result::Result<(), KVStoreError> {
    retry_throttled_write_with_sleep(write, std::thread::sleep)
}

#[cfg(test)]
mod kv_write_rate_tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn immediately_repeated_item_writes_wait_for_the_rate_window() {
        let mut stored = "before";
        let start = Instant::now();
        let mut attempts = 0;
        let mut write = || {
            attempts += 1;
            if start.elapsed() < Duration::from_secs(1) {
                return Err(KVStoreError::TooManyRequests);
            }
            stored = "after";
            Ok(())
        };
        retry_throttled_write(&mut write).unwrap();
        assert_eq!(attempts, 2);
        assert_eq!(stored, "after");
        let mut attempts = 0;
        assert!(matches!(
            retry_throttled_write(|| {
                attempts += 1;
                Err(KVStoreError::TooManyRequests)
            }),
            Err(KVStoreError::TooManyRequests)
        ));
        assert_eq!(attempts, 2);
        let mut attempts = 0;
        assert!(matches!(
            retry_throttled_write(|| {
                attempts += 1;
                Err(KVStoreError::ItemPreconditionFailed)
            }),
            Err(KVStoreError::ItemPreconditionFailed)
        ));
        assert_eq!(attempts, 1);
    }

    #[test]
    fn transcode_admission_cas_conflict_matches_only_retry_exhaustion() {
        let before: BlobMetadata = serde_json::from_value(serde_json::json!({
            "sha256": "a1".repeat(32),
            "size": 100,
            "type": "video/mp4",
            "uploaded": "2026-01-01T00:00:00Z",
            "owner": "b2".repeat(32),
            "status": "active",
            "transcode_status": "pending"
        }))
        .unwrap();
        let json = serde_json::to_string(&before).unwrap();

        let mut attempts = 0usize;
        let exhaustion = mark_transcode_admitted_with_io(
            &before,
            || Ok(Some((json.clone(), 1))),
            |_, _, _| {
                attempts += 1;
                Ok(false)
            },
        )
        .expect_err("rejected conditional writes must exhaust retries");
        assert_eq!(attempts, 5);
        assert!(is_transcode_admission_cas_conflict(
            &BlossomError::MetadataError(exhaustion)
        ));

        let io_err = mark_transcode_admitted_with_io(
            &before,
            || Ok(Some((json.clone(), 1))),
            |_, _, _| Err("Failed to store transcode admission: timeout".into()),
        )
        .expect_err("store error must propagate");
        assert!(!is_transcode_admission_cas_conflict(
            &BlossomError::MetadataError(io_err)
        ));

        assert!(!is_transcode_admission_cas_conflict(
            &BlossomError::StorageError("transcode admission changed too many times".into())
        ));

        let mut progressed = before.clone();
        progressed.transcode_status = Some(crate::blossom::TranscodeStatus::Complete);
        let progressed_json = serde_json::to_string(&progressed).unwrap();
        let mut lookups = 0usize;
        mark_transcode_admitted_with_io(
            &before,
            || {
                lookups += 1;
                if lookups == 1 {
                    Ok(Some((json.clone(), 1)))
                } else {
                    Ok(Some((progressed_json.clone(), 2)))
                }
            },
            |_, _, _| Ok(false),
        )
        .expect("worker callback advancing transcode fields completes cleanly");
        assert_eq!(lookups, 2);
    }
}

#[cfg(test)]
mod archive_list_tests {
    use super::*;
    use crate::kv_origin::test_origin::with_lookup;
    use blossom_core::kv_origin::OriginEntry;

    #[test]
    #[ignore = "requires synthetic KV; scripts/run-archive-import-tests.py"]
    fn archive_list_retry_and_unlink_failures() {
        let owner = "a".repeat(64);
        let hash = "b".repeat(64);
        let key = format!("list:{owner}");
        let extra = archive_list_key(&owner);
        let store = open_store().unwrap();
        let list = serde_json::to_string(&[&hash]).unwrap();
        store.insert(&key, list.clone()).unwrap();
        store.insert(&extra, r#"["other"]"#).unwrap();
        assert_eq!(get_vanish_blobs(&owner).unwrap()[0], hash);
        assert!(!update_user_list_for_vanish(&owner, &[], std::slice::from_ref(&hash)).unwrap());
        assert_eq!(get_vanish_blobs(&owner).unwrap()[0], "other");
        assert_eq!(get_vanish_blobs(&owner).unwrap()[0], hash);

        // A reference update failure must leave a supplemental-only hash
        // discoverable even if the creator goes straight to account erasure.
        store.insert(&key, "[]").unwrap();
        store.insert(&extra, list.clone()).unwrap();
        assert!(!can_retry_unlink(&hash, &owner).unwrap());
        store.insert(&blob_refs_key(&hash), "corrupt").unwrap();
        assert!(unlink_user_blob(&hash, &owner).is_err());
        assert!(crate::archive_import::owner_allowed(&hash, &owner).is_err());
        assert_eq!(get_vanish_blobs(&owner).unwrap(), [hash.clone()]);
        store.insert(&blob_refs_key(&hash), serde_json::to_string(&[&owner]).unwrap()).unwrap();
        remove_from_blob_refs(&hash, &owner).unwrap();
        assert!(update_user_list_for_vanish(&owner, std::slice::from_ref(&hash), &[]).unwrap());

        // A failure on the second list after a successful ref removal leaves
        // no dangling ref. Only the marked caller may finish its own cleanup.
        store.insert(&blob_refs_key(&hash), serde_json::to_string(&[&owner]).unwrap()).unwrap();
        store.insert(&extra, list.clone()).unwrap();
        store.insert(&key, "corrupt").unwrap();
        assert!(unlink_user_blob(&hash, &owner).is_err());
        assert!(get_blob_refs(&hash).unwrap().is_empty());
        assert!(read_user_list(&extra).unwrap().is_empty());
        store.insert(&key, "[]").unwrap();
        assert!(get_vanish_blobs(&owner).unwrap().is_empty());
        let prepared = store.lookup(&key).unwrap().current_generation();
        assert!(!can_retry_unlink(&hash, &"c".repeat(64)).unwrap());
        assert!(can_retry_unlink(&hash, &owner).unwrap());
        unlink_user_blob(&hash, &owner).unwrap();
        assert!(store.build_insert().if_generation_match(prepared).execute(&key, list).is_err());
        assert!(!can_retry_unlink(&hash, &owner).unwrap());
        assert!(get_user_blobs(&owner).unwrap().is_empty());
    }

    #[test]
    #[ignore = "requires synthetic KV; scripts/run-archive-import-tests.py"]
    fn archive_list_redirect_fences_and_preserves_primary() {
        let owner = "a".repeat(64);
        let key = format!("list:{owner}");
        let extra = archive_list_key(&owner);
        let store = open_store().unwrap();
        store.insert(&key, r#"["legacy","concurrent"]"#).unwrap();
        let hashes = vec!["new".to_string()];
        let attempt = |generations: [u64; 5], origin: u64| {
            let mut reads = generations.into_iter();
            with_lookup(
                Box::new(move |key| Ok(key.starts_with("list:").then(|| OriginEntry {
                    generation: origin,
                    body: br#"["legacy"]"#.to_vec(),
                }))),
                || update_archive_list(
                    &owner, &hashes, &["legacy".into(), "new".into()], &key, &mut Default::default(),
                    &mut || Ok(reads.next().map(|g| (r#"["legacy"]"#.into(), g))),
                    &mut |_, _, _| Ok(false),
                ),
            ).map_err(BlossomError::MetadataError)?
        };
        assert!(attempt([1, 2, 2, 2, 2], 2).is_err());
        assert!(attempt([1; 5], 2).is_err());
        for denied in [true, false] {
            let result = with_lookup(
                Box::new(move |key| {
                    if key.starts_with("list:") {
                        return Ok(Some(OriginEntry { generation: 1, body: b"[]".to_vec() }));
                    }
                    if !denied {
                        return Err(BlossomError::MetadataError("unavailable".into()));
                    }
                    Ok(key.starts_with("archive-owner-removed:").then(|| OriginEntry {
                        generation: 2, body: b"true".to_vec(),
                    }))
                }),
                || update_archive_list(
                    &owner, &hashes, &[], &key, &mut Default::default(),
                    &mut || Ok(Some(("[]".into(), 1))),
                    &mut |_, _, _| Ok(false),
                ),
            ).unwrap();
            assert!(result.is_err());
            assert_eq!(matches!(result, Err(BlossomError::Forbidden(_))), denied);
        }
        assert!(read_user_list(&extra).unwrap().is_empty());
        for _ in 0..2 {
            assert_eq!(attempt([1; 5], 1).unwrap(), hashes);
        }
        assert_eq!(read_user_list(&key).unwrap(), ["legacy", "concurrent"]);
        assert_eq!(read_user_list(&extra).unwrap(), ["new"]);
        assert_eq!(get_user_blobs(&owner).unwrap(), ["legacy", "concurrent", "new"]);
        add_to_user_list(&owner, "new").unwrap();
        assert_eq!(get_user_blobs(&owner).unwrap().len(), 3);
        remove_from_user_list(&owner, "new").unwrap();
        assert_eq!(get_user_blobs(&owner).unwrap(), ["legacy", "concurrent"]);
        attempt([1; 5], 1).unwrap();
        let generation = store.lookup(&extra).unwrap().current_generation();
        crate::archive_import::fence_account(&owner).unwrap();
        assert!(store.build_insert().if_generation_match(generation)
            .execute(&extra, "[]").is_err());
        assert!(attempt([1; 5], 1).is_err());
        assert!(!update_user_list_for_vanish(&owner, &["legacy".into(), "concurrent".into()], &[]).unwrap());
        assert!(update_user_list_for_vanish(&owner, &hashes, &[]).unwrap());
        assert!(store.build_insert().mode(InsertMode::Add).execute(&extra, "[]").is_err());
        store.insert(&extra, "malformed").unwrap();
        assert!(get_user_blobs(&owner).is_err());
    }

    #[test]
    fn whole_record_upload_writes_preserve_concurrent_worker_transcript_state() {
        use crate::blossom::TranscriptStatus;

        // Duplicate upload reads an idle blob (transcript_status = None) and
        // later persists a whole-record metadata update (e.g. enriching `dim`
        // or clearing a compiler exemption to `Pending`). Between the read and
        // the write, a worker publishes `Processing` (with or without an edge
        // claim) or `Complete`. `put_blob_metadata_with_io` MUST preserve the
        // concurrent worker transcript state while still persisting `dim`.
        for concurrent_status in [TranscriptStatus::Processing, TranscriptStatus::Complete] {
            let mut stale_upload = super::tests::status_fixture();
            stale_upload.dim = Some("720x1280".to_string());
            stale_upload.transcript_status = Some(TranscriptStatus::Pending);

            let mut live_worker = super::tests::status_fixture();
            live_worker.transcript_status = Some(concurrent_status);
            live_worker.transcript_generation = Some(777);
            live_worker.transcript_last_attempt_at = Some("2026-12-28T00:00:05Z".to_string());
            live_worker.transcript_dispatch_claim_id = if concurrent_status == TranscriptStatus::Processing {
                Some("live-claim-1".to_string())
            } else {
                None
            };

            let stored = std::cell::RefCell::new(
                serde_json::to_string(&Some(live_worker.clone())).unwrap(),
            );
            let committed = super::put_blob_metadata_with_io(
                &stale_upload,
                &mut || Ok(Some((stored.borrow().clone(), 3))),
                &mut |json, generation, _| {
                    assert_eq!(generation, Some(3));
                    *stored.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap();

            assert_eq!(committed.dim.as_deref(), Some("720x1280"));
            assert_eq!(committed.transcript_status, Some(concurrent_status));
            assert_eq!(committed.transcript_generation, Some(777));
            assert_eq!(
                committed.transcript_dispatch_claim_id,
                live_worker.transcript_dispatch_claim_id
            );
        }

        // Also verify preserve_concurrent_transcript_state preserves a worker's
        // Processing / Complete record against a stale upload failure write,
        // while still allowing an unset compiler exemption (None) to become
        // Pending when existing is still None.
        let mut compiler_exempt = super::tests::status_fixture();
        compiler_exempt.transcript_status = None;
        let mut lift_exemption = super::tests::status_fixture();
        lift_exemption.transcript_status = Some(TranscriptStatus::Pending);
        super::preserve_concurrent_transcript_state(
            &mut lift_exemption,
            &compiler_exempt,
            super::WholeRecordTranscriptIntent::PreserveLive,
        );
        assert_eq!(lift_exemption.transcript_status, Some(TranscriptStatus::Pending));

        let mut worker_complete = super::tests::status_fixture();
        worker_complete.transcript_status = Some(TranscriptStatus::Complete);
        worker_complete.transcript_generation = Some(888);
        let mut stale_failed = super::tests::status_fixture();
        stale_failed.transcript_status = Some(TranscriptStatus::Failed);
        stale_failed.transcript_error_code = Some("upload_err".to_string());
        super::preserve_concurrent_transcript_state(
            &mut stale_failed,
            &worker_complete,
            super::WholeRecordTranscriptIntent::RecordUploadFailure,
        );
        assert_eq!(stale_failed.transcript_status, Some(TranscriptStatus::Complete));
        assert_eq!(stale_failed.transcript_generation, Some(888));

        // Same-generation Pending -> Processing -> Failed (cooling_down with
        // retry_after) interleaving: a stale whole-record Pending snapshot read
        // before the cooldown MUST NOT erase the live Failed status or retry
        // fence, whereas an explicit clean-upload reset on an unfenced or
        // expired-cooldown Failed record (ResetFailedToPending) resets to Pending.
        let mut stale_pending = super::tests::status_fixture();
        stale_pending.dim = Some("720x1280".to_string());
        stale_pending.transcript_status = Some(TranscriptStatus::Pending);
        stale_pending.transcript_generation = Some(500);

        let mut live_cooldown = super::tests::status_fixture();
        live_cooldown.transcript_status = Some(TranscriptStatus::Failed);
        live_cooldown.transcript_generation = Some(500);
        live_cooldown.transcript_error_code = Some("cooling_down".to_string());
        live_cooldown.transcript_retry_after = Some(1_800_000_015);
        live_cooldown.transcript_attempt_count = 1;

        let stored_cd = std::cell::RefCell::new(
            serde_json::to_string(&Some(live_cooldown.clone())).unwrap(),
        );
        let committed_cd = super::put_blob_metadata_with_io(
            &stale_pending,
            &mut || Ok(Some((stored_cd.borrow().clone(), 7))),
            &mut |json, generation, _| {
                assert_eq!(generation, Some(7));
                *stored_cd.borrow_mut() = json.to_string();
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(committed_cd.dim.as_deref(), Some("720x1280"));
        assert_eq!(committed_cd.transcript_status, Some(TranscriptStatus::Failed));
        assert_eq!(committed_cd.transcript_error_code.as_deref(), Some("cooling_down"));
        assert_eq!(committed_cd.transcript_retry_after, Some(1_800_000_015));
        assert_eq!(committed_cd.transcript_attempt_count, 1);

        // Even with ResetFailedToPending, a still-active future retry fence is
        // preserved, whereas an expired retry deadline on an otherwise identical
        // non-terminal Failed record at the attempt cap (and an unfenced Failed
        // record) resets cleanly to Pending.
        let now = 1_800_000_000u64;
        let mut capped_future_fence = live_cooldown.clone();
        capped_future_fence.transcript_attempt_count = 3;
        capped_future_fence.transcript_retry_after = Some(now + 15);
        let mut fenced_reset = stale_pending.clone();
        super::preserve_concurrent_transcript_state_at(
            &mut fenced_reset,
            &capped_future_fence,
            super::WholeRecordTranscriptIntent::ResetFailedToPending,
            now,
        );
        assert_eq!(fenced_reset.transcript_status, Some(TranscriptStatus::Failed));
        assert_eq!(fenced_reset.transcript_attempt_count, 3);
        assert_eq!(fenced_reset.transcript_retry_after, Some(now + 15));

        let mut capped_expired_fence = capped_future_fence.clone();
        capped_expired_fence.transcript_retry_after = Some(now - 15);
        capped_expired_fence.transcript_last_non_authoritative_generation = Some(801);
        let mut expired_reset = stale_pending.clone();
        assert_eq!(expired_reset.transcript_last_non_authoritative_generation, None);
        super::preserve_concurrent_transcript_state_at(
            &mut expired_reset,
            &capped_expired_fence,
            super::WholeRecordTranscriptIntent::ResetFailedToPending,
            now,
        );
        assert_eq!(expired_reset.transcript_status, Some(TranscriptStatus::Pending));
        assert_eq!(expired_reset.transcript_attempt_count, 0);
        assert_eq!(expired_reset.transcript_retry_after, None);
        assert_eq!(
            expired_reset.transcript_last_non_authoritative_generation,
            Some(801),
            "clean-upload ResetFailedToPending must preserve live non-authoritative watermark"
        );
        // After clean-upload reset preserves watermark 801 and eager admission
        // obtains a fresh Processing claim, redelivery of gen 801 MUST be
        // rejected with zero writes (never clearing the new edge claim).
        let mut post_reset_claim = expired_reset.clone();
        post_reset_claim.transcript_status = Some(TranscriptStatus::Processing);
        post_reset_claim.transcript_dispatch_claim_id = Some("eager_after_reset".to_string());
        let stale_801 = super::TranscriptMetadataUpdate {
            error_code: Some("transcription_queue_full".to_string()),
            error_message: Some("queue full".to_string()),
            retry_after: Some(now - 15),
            terminal: Some(false),
            increment_attempt_count: false,
            generation: Some(801),
            now_epoch_secs: Some(now),
            ..Default::default()
        };
        let (stale_801_out, stale_801_obs) =
            super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Failed,
                &stale_801,
                &mut || Ok(Some((serde_json::to_string(&Some(post_reset_claim.clone())).unwrap(), 9))),
                &mut |_, _, _| {
                    panic!("redelivered gen 801 must not clear eager claim after ResetFailedToPending")
                },
            )
            .unwrap()
            .unwrap();
        assert!(matches!(
            stale_801_out,
            super::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));
        assert_eq!(stale_801_obs.transcript_status, Some(TranscriptStatus::Processing));
        assert_eq!(
            stale_801_obs.transcript_dispatch_claim_id.as_deref(),
            Some("eager_after_reset")
        );

        // Reverse interleaving 1: a moderation update (`PreserveLive`) read
        // the capped Failed(gen 500, attempts=3) blob BEFORE clean-upload reset
        // moved it to Pending(gen 500, attempts=0). Committing the moderation
        // update MUST preserve live Pending & attempt_count = 0 (never undo the
        // clean-upload reset).
        let mut moderation_stale_failed = capped_expired_fence.clone();
        moderation_stale_failed.status = crate::blossom::BlobStatus::Restricted;
        super::preserve_concurrent_transcript_state_at(
            &mut moderation_stale_failed,
            &expired_reset,
            super::WholeRecordTranscriptIntent::PreserveLive,
            now,
        );
        assert_eq!(moderation_stale_failed.status, crate::blossom::BlobStatus::Restricted);
        assert_eq!(
            moderation_stale_failed.transcript_status,
            Some(TranscriptStatus::Pending)
        );
        assert_eq!(moderation_stale_failed.transcript_attempt_count, 0);

        // Reverse interleaving 2: clean-upload reset succeeded, eager admission
        // ran and received queue backpressure (`Failed`, gen 500, attempts=0,
        // `transcription_queue_full`). Committing the stale moderation snapshot
        // (`Failed`, gen 500, attempts=3) under `PreserveLive` MUST preserve
        // live attempt_count = 0 and `transcription_queue_full` (never restore
        // attempts=3 via max()).
        let mut live_backpressure = expired_reset.clone();
        live_backpressure.transcript_status = Some(TranscriptStatus::Failed);
        live_backpressure.transcript_error_code = Some("transcription_queue_full".to_string());
        live_backpressure.transcript_retry_after = Some(now + 5);
        live_backpressure.transcript_attempt_count = 0;
        let mut moderation_vs_bp = capped_expired_fence.clone();
        moderation_vs_bp.status = crate::blossom::BlobStatus::Restricted;
        super::preserve_concurrent_transcript_state_at(
            &mut moderation_vs_bp,
            &live_backpressure,
            super::WholeRecordTranscriptIntent::PreserveLive,
            now,
        );
        assert_eq!(moderation_vs_bp.transcript_status, Some(TranscriptStatus::Failed));
        assert_eq!(moderation_vs_bp.transcript_attempt_count, 0);
        assert_eq!(
            moderation_vs_bp.transcript_error_code.as_deref(),
            Some("transcription_queue_full")
        );
        assert_eq!(moderation_vs_bp.transcript_retry_after, Some(now + 5));

        // Intentional upload-service failure (`RecordUploadFailure`) on a
        // Pending blob still transitions Pending -> Failed cleanly AND
        // preserves the live non-authoritative watermark even when the upload
        // snapshot had None.
        let mut intentional_fail = expired_reset.clone();
        intentional_fail.transcript_last_non_authoritative_generation = None;
        intentional_fail.transcript_status = Some(TranscriptStatus::Failed);
        intentional_fail.transcript_error_code = Some("upload_transcription_failed".to_string());
        intentional_fail.transcript_attempt_count = 1;
        super::preserve_concurrent_transcript_state_at(
            &mut intentional_fail,
            &expired_reset,
            super::WholeRecordTranscriptIntent::RecordUploadFailure,
            now,
        );
        assert_eq!(intentional_fail.transcript_status, Some(TranscriptStatus::Failed));
        assert_eq!(
            intentional_fail.transcript_error_code.as_deref(),
            Some("upload_transcription_failed")
        );
        assert_eq!(intentional_fail.transcript_attempt_count, 1);
        assert_eq!(
            intentional_fail.transcript_last_non_authoritative_generation,
            Some(801),
            "RecordUploadFailure must preserve live non-authoritative watermark"
        );

        // Without ResetFailedToPending (stale snapshot), even an expired
        // cooldown preserves the live Failed state; terminal Failed and newer
        // generation also stay protected despite expired retry_after.
        let mut stale_expired = stale_pending.clone();
        super::preserve_concurrent_transcript_state_at(
            &mut stale_expired,
            &capped_expired_fence,
            super::WholeRecordTranscriptIntent::PreserveLive,
            now,
        );
        assert_eq!(stale_expired.transcript_status, Some(TranscriptStatus::Failed));
        assert_eq!(stale_expired.transcript_attempt_count, 3);

        let mut terminal_expired = capped_expired_fence.clone();
        terminal_expired.transcript_terminal = true;
        let mut terminal_reset = stale_pending.clone();
        super::preserve_concurrent_transcript_state_at(
            &mut terminal_reset,
            &terminal_expired,
            super::WholeRecordTranscriptIntent::ResetFailedToPending,
            now,
        );
        assert_eq!(terminal_reset.transcript_status, Some(TranscriptStatus::Failed));
        assert!(terminal_reset.transcript_terminal);

        let mut newer_gen_expired = capped_expired_fence.clone();
        newer_gen_expired.transcript_generation = Some(501);
        let mut newer_gen_reset = stale_pending.clone();
        super::preserve_concurrent_transcript_state_at(
            &mut newer_gen_reset,
            &newer_gen_expired,
            super::WholeRecordTranscriptIntent::ResetFailedToPending,
            now,
        );
        assert_eq!(newer_gen_reset.transcript_status, Some(TranscriptStatus::Failed));
        assert_eq!(newer_gen_reset.transcript_generation, Some(501));

        let mut unfenced_failed = live_cooldown.clone();
        unfenced_failed.transcript_retry_after = None;
        let mut clean_reset = stale_pending.clone();
        super::preserve_concurrent_transcript_state_at(
            &mut clean_reset,
            &unfenced_failed,
            super::WholeRecordTranscriptIntent::ResetFailedToPending,
            now,
        );
        assert_eq!(clean_reset.transcript_status, Some(TranscriptStatus::Pending));

        // Unset upload snapshot (originally None, mapped to Pending with
        // PreserveLive) racing a same-generation transition to an unfenced
        // non-terminal Failed (e.g. lock_failed) MUST preserve live Failed.
        let mut unset_snapshot_pending = super::tests::status_fixture();
        unset_snapshot_pending.transcript_status = Some(TranscriptStatus::Pending);
        unset_snapshot_pending.transcript_generation = Some(500);
        super::preserve_concurrent_transcript_state_at(
            &mut unset_snapshot_pending,
            &unfenced_failed,
            super::WholeRecordTranscriptIntent::PreserveLive,
            now,
        );
        assert_eq!(
            unset_snapshot_pending.transcript_status,
            Some(TranscriptStatus::Failed)
        );
        assert_eq!(
            unset_snapshot_pending.transcript_error_code.as_deref(),
            Some("cooling_down")
        );
        assert_eq!(unset_snapshot_pending.transcript_attempt_count, 1);

        // Redelivered backpressure/cooldown callbacks carrying absolute
        // `retry_after_epoch_secs = T0 + 15`:
        // 1. Initial delivery at T0 commits deadline T0 + 15.
        // 2. Redelivery before expiration at T0 + 10 keeps deadline T0 + 15
        //    (never extends to T0 + 25).
        // 3. Redelivery after expiration at T0 + 20 on Failed or after a clean
        //    upload reset to Pending is a zero-write no-op (never restarts an
        //    expired fence or regresses Pending).
        // 4. Redelivery after expiration while blob is STILL edge-claimed
        //    Processing still transitions Processing -> Failed with the expired
        //    deadline so playback never stalls 900s.
        let t0 = 1_800_000_000u64;
        let abs_deadline = t0 + 15;
        let mut cooldown_blob = super::tests::status_fixture();
        cooldown_blob.transcript_status = Some(TranscriptStatus::Processing);
        cooldown_blob.transcript_dispatch_claim_id = Some("edge_claim_cd".to_string());
        let cd_store = std::cell::RefCell::new(
            serde_json::to_string(&Some(cooldown_blob.clone())).unwrap(),
        );
        let mk_cd_upd = |arrival_secs: u64| super::TranscriptMetadataUpdate {
            error_code: Some("cooling_down".to_string()),
            error_message: Some("provider cooling down".to_string()),
            retry_after: Some(abs_deadline),
            terminal: Some(false),
            increment_attempt_count: false,
            generation: Some(700),
            now_epoch_secs: Some(arrival_secs),
            webhook_claim_id: Some("edge_claim_cd".to_string()),
            ..Default::default()
        };
        let (o1, b1) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Failed,
            &mk_cd_upd(t0),
            &mut || Ok(Some((cd_store.borrow().clone(), 1))),
            &mut |json, _, _| {
                *cd_store.borrow_mut() = json.to_string();
                Ok(true)
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(o1, super::StatusUpdateOutcome::Applied);
        assert_eq!(b1.transcript_retry_after, Some(abs_deadline));

        let (o2, b2) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Failed,
            &mk_cd_upd(t0 + 10),
            &mut || Ok(Some((cd_store.borrow().clone(), 2))),
            &mut |_, _, _| {
                panic!("duplicate cooldown redelivery (same non-authoritative gen) must be zero-write no-op")
            },
        )
        .unwrap()
        .unwrap();
        assert!(matches!(
            o2,
            super::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));
        assert_eq!(
            b2.transcript_retry_after,
            Some(abs_deadline),
            "redelivery before expiry must keep exact absolute deadline T0+15 (not T0+25)"
        );

        let (o3, b3) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Failed,
            &mk_cd_upd(t0 + 20),
            &mut || Ok(Some((cd_store.borrow().clone(), 3))),
            &mut |_, _, _| panic!("expired cooldown redelivery on Failed must be zero-write no-op"),
        )
        .unwrap()
        .unwrap();
        assert!(matches!(
            o3,
            super::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));
        assert_eq!(b3.transcript_retry_after, Some(abs_deadline));

        // Clean upload resets to Pending after expiry, then delayed expired
        // cooldown redelivers: MUST NOT regress Pending or restart fence.
        let mut reset_pending_blob = b3.clone();
        reset_pending_blob.transcript_status = Some(TranscriptStatus::Pending);
        reset_pending_blob.transcript_retry_after = None;
        let (o4, b4) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Failed,
            &mk_cd_upd(t0 + 21),
            &mut || Ok(Some((serde_json::to_string(&Some(reset_pending_blob.clone())).unwrap(), 4))),
            &mut |_, _, _| panic!("expired cooldown redelivery must not overwrite Pending reset"),
        )
        .unwrap()
        .unwrap();
        assert!(matches!(
            o4,
            super::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));
        assert_eq!(b4.transcript_status, Some(TranscriptStatus::Pending));
        assert_eq!(b4.transcript_retry_after, None);

        // Redelivered queue rejection vs newer playback claim B:
        // 1. Playback claims A -> worker rejects A (`transcription_queue_full`,
        //    gen 800, 5s cooldown), edge applies Failed (recording non-auth
        //    watermark 800 without touching authoritative generation), ack lost.
        // 2. Cooldown expires -> playback obtains fresh Processing claim B
        //    (preserving non-auth watermark 800, generation unchanged).
        // 3. Redelivered rejection A (gen 800) arrives while B is Processing ->
        //    MUST be ignored with ZERO writes so claim B is never cleared.
        // 4. Genuine delayed rejection belonging to claim B (gen 801 > 800,
        //    even after its retry_after expired) STILL clears claim B cleanly.
        let mut claim_a = super::tests::status_fixture();
        claim_a.transcript_status = Some(TranscriptStatus::Processing);
        claim_a.transcript_generation = Some(500);
        claim_a.transcript_dispatch_claim_id = Some("playback_claim_A".to_string());
        let qf_store = std::cell::RefCell::new(serde_json::to_string(&Some(claim_a)).unwrap());
        let rej_a = super::TranscriptMetadataUpdate {
            error_code: Some("transcription_queue_full".to_string()),
            error_message: Some("transcription queue full".to_string()),
            retry_after: Some(t0 + 5),
            terminal: Some(false),
            increment_attempt_count: false,
            generation: Some(800),
            now_epoch_secs: Some(t0),
            webhook_claim_id: Some("playback_claim_A".to_string()),
            ..Default::default()
        };
        let (ra_out, after_ra) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Failed,
            &rej_a,
            &mut || Ok(Some((qf_store.borrow().clone(), 1))),
            &mut |json, _, _| {
                *qf_store.borrow_mut() = json.to_string();
                Ok(true)
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(ra_out, super::StatusUpdateOutcome::Applied);
        assert_eq!(after_ra.transcript_status, Some(TranscriptStatus::Failed));
        assert_eq!(after_ra.transcript_generation, Some(500));
        assert_eq!(after_ra.transcript_last_non_authoritative_generation, Some(800));

        // Cooldown expires at t0 + 6; playback claims B.
        let mut claim_b_upd = super::TranscriptMetadataUpdate {
            last_attempt_at: Some("2026-12-28T00:00:06Z".to_string()),
            now_epoch_secs: Some(t0 + 6),
            playback_admission: Some(super::PlaybackTranscriptAdmissionMode::MissingVtt {
                observed_status: Some(TranscriptStatus::Failed),
                observed_generation: Some(500),
            }),
            dispatch_claim_id: Some("playback_claim_B".to_string()),
            ..Default::default()
        };
        let (cb_out, after_cb) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Processing,
            &claim_b_upd,
            &mut || Ok(Some((qf_store.borrow().clone(), 2))),
            &mut |json, _, _| {
                *qf_store.borrow_mut() = json.to_string();
                Ok(true)
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(cb_out, super::StatusUpdateOutcome::Applied);
        assert_eq!(after_cb.transcript_status, Some(TranscriptStatus::Processing));
        assert_eq!(
            after_cb.transcript_dispatch_claim_id.as_deref(),
            Some("playback_claim_B")
        );
        assert_eq!(after_cb.transcript_last_non_authoritative_generation, Some(800));
        let _ = &mut claim_b_upd;

        // Redelivery of rejection A (gen 800) while B is outstanding: MUST NOT
        // clear claim B!
        let mut redelivered_rej_a = rej_a.clone();
        redelivered_rej_a.now_epoch_secs = Some(t0 + 7);
        let (dup_a_out, after_dup_a) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Failed,
            &redelivered_rej_a,
            &mut || Ok(Some((qf_store.borrow().clone(), 3))),
            &mut |_, _, _| {
                panic!("redelivered rejection A must not overwrite newer playback claim B")
            },
        )
        .unwrap()
        .unwrap();
        assert!(matches!(
            dup_a_out,
            super::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));
        assert_eq!(after_dup_a.transcript_status, Some(TranscriptStatus::Processing));
        assert_eq!(
            after_dup_a.transcript_dispatch_claim_id.as_deref(),
            Some("playback_claim_B")
        );

        // Genuine delayed rejection belonging to claim B (gen 801 > 800,
        // arriving after its retry_after expired) STILL clears claim B cleanly!
        let rej_b_delayed = super::TranscriptMetadataUpdate {
            error_code: Some("transcription_queue_full".to_string()),
            error_message: Some("transcription queue full".to_string()),
            retry_after: Some(t0 + 11),
            terminal: Some(false),
            increment_attempt_count: false,
            generation: Some(801),
            now_epoch_secs: Some(t0 + 21),
            webhook_claim_id: Some("playback_claim_B".to_string()),
            ..Default::default()
        };
        let (rb_out, after_rb) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Failed,
            &rej_b_delayed,
            &mut || Ok(Some((qf_store.borrow().clone(), 3))),
            &mut |json, _, _| {
                *qf_store.borrow_mut() = json.to_string();
                Ok(true)
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(rb_out, super::StatusUpdateOutcome::Applied);
        assert_eq!(after_rb.transcript_status, Some(TranscriptStatus::Failed));
        assert_eq!(after_rb.transcript_dispatch_claim_id, None);
        assert_eq!(after_rb.transcript_last_non_authoritative_generation, Some(801));

        // Expired FIRST-SEEN rejection (no prior non-authoritative watermark)
        // arriving on either `Pending` or retryable `Failed` preserves existing
        // status/retry fields AND persists ONLY the non-authoritative watermark
        // so that if ack is lost and playback subsequently claims `Processing`,
        // redelivery of that same expired rejection is a zero-write no-op and
        // cannot clear the new claim.
        for start_status in [TranscriptStatus::Pending, TranscriptStatus::Failed] {
            let mut start_blob = super::tests::status_fixture();
            start_blob.transcript_status = Some(start_status);
            start_blob.transcript_generation = Some(500);
            start_blob.transcript_retry_after = None;
            start_blob.transcript_last_non_authoritative_generation = None;
            let exp_store =
                std::cell::RefCell::new(serde_json::to_string(&Some(start_blob.clone())).unwrap());
            let first_exp_rej = super::TranscriptMetadataUpdate {
                error_code: Some("transcription_queue_full".to_string()),
                error_message: Some("transcription queue full".to_string()),
                retry_after: Some(t0 - 10),
                terminal: Some(false),
                increment_attempt_count: false,
                generation: Some(850),
                now_epoch_secs: Some(t0),
                ..Default::default()
            };
            let (first_out, after_first) = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Failed,
                &first_exp_rej,
                &mut || Ok(Some((exp_store.borrow().clone(), 1))),
                &mut |json, _, _| {
                    *exp_store.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
            assert!(matches!(
                first_out,
                super::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
            ));
            assert_eq!(after_first.transcript_status, Some(start_status));
            assert_eq!(after_first.transcript_generation, Some(500));
            assert_eq!(after_first.transcript_retry_after, None);
            assert_eq!(
                after_first.transcript_last_non_authoritative_generation,
                Some(850),
                "expired first-seen rejection on {start_status:?} must persist non-authoritative watermark"
            );

            // Playback now obtains a fresh Processing claim; redelivery of gen
            // 850 MUST perform zero writes and leave the new claim intact.
            let claim_after_exp = super::TranscriptMetadataUpdate {
                last_attempt_at: Some("2026-12-28T00:00:01Z".to_string()),
                now_epoch_secs: Some(t0 + 1),
                playback_admission: Some(super::PlaybackTranscriptAdmissionMode::MissingVtt {
                    observed_status: Some(start_status),
                    observed_generation: Some(500),
                }),
                dispatch_claim_id: Some("claim_after_expired_first_seen".to_string()),
                ..Default::default()
            };
            let (claim_out, after_claim) = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Processing,
                &claim_after_exp,
                &mut || Ok(Some((exp_store.borrow().clone(), 2))),
                &mut |json, _, _| {
                    *exp_store.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
            assert_eq!(claim_out, super::StatusUpdateOutcome::Applied);
            assert_eq!(
                after_claim.transcript_dispatch_claim_id.as_deref(),
                Some("claim_after_expired_first_seen")
            );
            assert_eq!(
                after_claim.transcript_last_non_authoritative_generation,
                Some(850)
            );

            let (redel_out, after_redel) = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Failed,
                &first_exp_rej,
                &mut || Ok(Some((exp_store.borrow().clone(), 3))),
                &mut |_, _, _| {
                    panic!(
                        "redelivered expired gen 850 must not clear newer Processing claim after {start_status:?}"
                    )
                },
            )
            .unwrap()
            .unwrap();
            assert!(matches!(
                redel_out,
                super::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
            ));
            assert_eq!(after_redel.transcript_status, Some(TranscriptStatus::Processing));
            assert_eq!(
                after_redel.transcript_dispatch_claim_id.as_deref(),
                Some("claim_after_expired_first_seen")
            );
        }

        // If blob is STILL edge-claimed Processing when a first-seen expired
        // backpressure callback arrives, it still clears Processing with the
        // expired deadline.
        let (o5, b5) = super::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Failed,
            &mk_cd_upd(t0 + 21),
            &mut || Ok(Some((serde_json::to_string(&Some(cooldown_blob.clone())).unwrap(), 5))),
            &mut |_, _, _| Ok(true),
        )
        .unwrap()
        .unwrap();
        assert_eq!(o5, super::StatusUpdateOutcome::Applied);
        assert_eq!(b5.transcript_status, Some(TranscriptStatus::Failed));
        assert_eq!(b5.transcript_retry_after, Some(abs_deadline));
        assert_eq!(b5.transcript_dispatch_claim_id, None);

        // Two-callback out-of-order lock_failed regression across BOTH active
        // edge-claim owners ("claim-a" and "claim-b") AND BOTH delivery orders
        // ("ambig_then_short" and "short_then_ambig"), with a genuinely fresh
        // edge claim timestamp (`2027-01-15T08:00:00Z` == `t0 = 1_800_000_000`):
        // Worker A hits ambiguous conditional create (gen 1000, retry_after =
        // t0 + 900) and Worker B hits 412 + transient lock-read failure (gen
        // 1050, retry_after = t0 + 7). In all four combinations, the longer
        // 900s lease fence MUST be preserved, redelivery MUST perform zero
        // writes, and an authoritative lock-holding worker Processing webhook
        // MUST still be able to supersede a fresh edge claim that carries a
        // merged fence.
        let t0_iso = "2027-01-15T08:00:00Z";
        assert_eq!(crate::transcript_attempt_epoch_secs(t0_iso), Some(t0));
        for active_owner in ["claim-a", "claim-b"] {
            for order in ["ambig_then_short", "short_then_ambig"] {
                let mut ooo_lf = super::tests::status_fixture();
                ooo_lf.transcript_status = Some(TranscriptStatus::Processing);
                ooo_lf.transcript_generation = Some(500);
                ooo_lf.transcript_dispatch_claim_id = Some(active_owner.to_string());
                ooo_lf.transcript_last_attempt_at = Some(t0_iso.to_string());
                let ooo_store =
                    std::cell::RefCell::new(serde_json::to_string(&Some(ooo_lf)).unwrap());
                let cb_a = super::TranscriptMetadataUpdate {
                    error_code: Some("lock_failed".to_string()),
                    error_message: Some("ambiguous conditional create".to_string()),
                    retry_after: Some(t0 + 900),
                    terminal: Some(false),
                    increment_attempt_count: false,
                    generation: Some(1000),
                    now_epoch_secs: Some(t0 + 2),
                    webhook_claim_id: Some("claim-a".to_string()),
                    ..Default::default()
                };
                let cb_b = super::TranscriptMetadataUpdate {
                    error_code: Some("lock_failed".to_string()),
                    error_message: Some("transient lock fetch failure".to_string()),
                    retry_after: Some(t0 + 7),
                    terminal: Some(false),
                    increment_attempt_count: false,
                    generation: Some(1050),
                    now_epoch_secs: Some(t0 + 2),
                    webhook_claim_id: Some("claim-b".to_string()),
                    ..Default::default()
                };
                let (first, second) = if order == "ambig_then_short" {
                    (&cb_a, &cb_b)
                } else {
                    (&cb_b, &cb_a)
                };
                let (first_out, after_first) =
                    super::update_transcript_status_with_io_and_observed(
                        TranscriptStatus::Failed,
                        first,
                        &mut || Ok(Some((ooo_store.borrow().clone(), 1))),
                        &mut |json, _, _| {
                            *ooo_store.borrow_mut() = json.to_string();
                            Ok(true)
                        },
                    )
                    .unwrap()
                    .unwrap();
                if first.webhook_claim_id.as_deref() == Some(active_owner) {
                    assert_eq!(
                        first_out,
                        super::StatusUpdateOutcome::Applied,
                        "owner={active_owner} order={order}: matching first callback must apply"
                    );
                    assert_eq!(after_first.transcript_status, Some(TranscriptStatus::Failed));
                } else {
                    assert!(
                        matches!(first_out, super::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }),
                        "owner={active_owner} order={order}: unmatched first callback must preserve fresh edge Processing"
                    );
                    assert_eq!(
                        after_first.transcript_status,
                        Some(TranscriptStatus::Processing)
                    );
                    assert_eq!(
                        after_first.transcript_dispatch_claim_id.as_deref(),
                        Some(active_owner)
                    );
                    // Verify authoritative worker supersession still works
                    // while fresh edge claim holds the merged fence.
                    let worker_proc = super::TranscriptMetadataUpdate {
                        last_attempt_at: Some(t0_iso.to_string()),
                        generation: Some(2001),
                        require_generation_after_versioned: true,
                        now_epoch_secs: Some(t0 + 3),
                        ..Default::default()
                    };
                    let (wp_out, after_wp) =
                        super::update_transcript_status_with_io_and_observed(
                            TranscriptStatus::Processing,
                            &worker_proc,
                            &mut || Ok(Some((ooo_store.borrow().clone(), 9))),
                            &mut |_, _, _| Ok(true),
                        )
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        wp_out,
                        super::StatusUpdateOutcome::Applied,
                        "owner={active_owner} order={order}: authoritative worker Processing must supersede fenced edge claim"
                    );
                    assert_eq!(after_wp.transcript_dispatch_claim_id, None);
                    assert_eq!(after_wp.transcript_retry_after, None);
                }
                let (_, after_both) = super::update_transcript_status_with_io_and_observed(
                    TranscriptStatus::Failed,
                    second,
                    &mut || Ok(Some((ooo_store.borrow().clone(), 2))),
                    &mut |json, _, _| {
                        *ooo_store.borrow_mut() = json.to_string();
                        Ok(true)
                    },
                )
                .unwrap()
                .unwrap();
                assert_eq!(
                    after_both.transcript_status,
                    Some(TranscriptStatus::Failed),
                    "owner={active_owner} order={order}: active claim must transition to Failed"
                );
                assert_eq!(
                    after_both.transcript_retry_after,
                    Some(t0 + 900),
                    "owner={active_owner} order={order}: longer 900s ambiguous-create lease fence must be preserved"
                );
                assert_eq!(
                    after_both.transcript_last_non_authoritative_generation,
                    Some(1050),
                    "owner={active_owner} order={order}: non-authoritative watermark must stay at 1050"
                );
                // Redelivering older callback A after the 900s fence is
                // recorded MUST be a zero-write no-op.
                let (redel_a, _) = super::update_transcript_status_with_io_and_observed(
                    TranscriptStatus::Failed,
                    &cb_a,
                    &mut || Ok(Some((ooo_store.borrow().clone(), 3))),
                    &mut |_, _, _| {
                        panic!("owner={active_owner} order={order}: duplicate cb_a must perform zero writes")
                    },
                )
                .unwrap()
                .unwrap();
                assert!(matches!(
                    redel_a,
                    super::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
                ));
            }
        }

        // Also cover the non-Processing (Failed) out-of-order case: B (gen
        // 1050, 5s) already transitioned the blob to Failed, then older A
        // (gen 1000, 900s) arrives -> extends ONLY transcript_retry_after to
        // t0 + 900 while keeping watermark 1050, AND never overwrites a newer
        // authoritative Complete owner.
        {
            let mut failed_b = super::tests::status_fixture();
            failed_b.transcript_status = Some(TranscriptStatus::Failed);
            failed_b.transcript_generation = Some(500);
            failed_b.transcript_retry_after = Some(t0 + 5);
            failed_b.transcript_last_non_authoritative_generation = Some(1050);
            let fb_store =
                std::cell::RefCell::new(serde_json::to_string(&Some(failed_b)).unwrap());
            let older_ambig = super::TranscriptMetadataUpdate {
                error_code: Some("lock_failed".to_string()),
                error_message: Some("ambiguous conditional create".to_string()),
                retry_after: Some(t0 + 900),
                terminal: Some(false),
                increment_attempt_count: false,
                generation: Some(1000),
                now_epoch_secs: Some(t0 + 2),
                webhook_claim_id: Some("claim-a".to_string()),
                ..Default::default()
            };
            let (out, after_ext) = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Failed,
                &older_ambig,
                &mut || Ok(Some((fb_store.borrow().clone(), 1))),
                &mut |json, _, _| {
                    *fb_store.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
            assert!(matches!(
                out,
                super::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
            ));
            assert_eq!(after_ext.transcript_status, Some(TranscriptStatus::Failed));
            assert_eq!(after_ext.transcript_retry_after, Some(t0 + 900));
            assert_eq!(
                after_ext.transcript_last_non_authoritative_generation,
                Some(1050)
            );
            // Redelivery of older_ambig performs zero writes.
            let _ = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Failed,
                &older_ambig,
                &mut || Ok(Some((fb_store.borrow().clone(), 2))),
                &mut |_, _, _| panic!("redelivery of older_ambig must perform zero writes"),
            )
            .unwrap()
            .unwrap();
            // Authoritative Complete at gen 501 is NEVER overwritten or fenced
            // by older_ambig.
            let mut comp_blob = super::tests::status_fixture();
            comp_blob.transcript_status = Some(TranscriptStatus::Complete);
            comp_blob.transcript_generation = Some(501);
            comp_blob.transcript_last_non_authoritative_generation = Some(1050);
            let comp_json = serde_json::to_string(&Some(comp_blob)).unwrap();
            let (_, after_comp) = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Failed,
                &older_ambig,
                &mut || Ok(Some((comp_json.clone(), 1))),
                &mut |_, _, _| panic!("older_ambig must not touch Complete blob"),
            )
            .unwrap()
            .unwrap();
            assert_eq!(after_comp.transcript_status, Some(TranscriptStatus::Complete));
            assert_eq!(after_comp.transcript_retry_after, None);
        }

        // Exact-owner eager `Pending` compensation after an unrelated
        // `lock_failed` merged an active retry fence onto the fresh edge claim
        // between admission and synchronous dispatch failure: MUST relinquish
        // the `Processing` claim (`Pending`, `dispatch_claim_id = None`),
        // preserve the longest active retry deadline (`t0 + 6` / `t0 + 900`),
        // defer subsequent admission while the fence is active, and permit
        // admission immediately once the fence expires (no 900s strand).
        for merged_fence_secs in [6u64, 900u64] {
            let mut eager_claimed = super::tests::status_fixture();
            eager_claimed.transcript_status = Some(TranscriptStatus::Processing);
            eager_claimed.transcript_generation = Some(500);
            eager_claimed.transcript_dispatch_claim_id = Some("eager-claim-1".to_string());
            eager_claimed.transcript_last_attempt_at = Some(t0_iso.to_string());
            let ec_store =
                std::cell::RefCell::new(serde_json::to_string(&Some(eager_claimed)).unwrap());

            // 1. Unrelated `lock_failed` arrives before synchronous dispatch fails.
            let unrelated_lf = super::TranscriptMetadataUpdate {
                error_code: Some("lock_failed".to_string()),
                error_message: Some("unrelated contention".to_string()),
                retry_after: Some(t0 + merged_fence_secs),
                terminal: Some(false),
                increment_attempt_count: false,
                generation: Some(1100),
                now_epoch_secs: Some(t0 + 1),
                webhook_claim_id: Some("other-claim".to_string()),
                ..Default::default()
            };
            let (lf_out, after_lf) = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Failed,
                &unrelated_lf,
                &mut || Ok(Some((ec_store.borrow().clone(), 1))),
                &mut |json, _, _| {
                    *ec_store.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
            assert!(matches!(
                lf_out,
                super::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
            ));
            assert_eq!(after_lf.transcript_status, Some(TranscriptStatus::Processing));
            assert_eq!(
                after_lf.transcript_dispatch_claim_id.as_deref(),
                Some("eager-claim-1")
            );
            assert_eq!(after_lf.transcript_retry_after, Some(t0 + merged_fence_secs));

            // 2. Synchronous dispatch fails -> exact-owner Pending compensation.
            let comp_upd = super::TranscriptMetadataUpdate {
                last_attempt_at: None,
                retry_after: None,
                terminal: Some(false),
                increment_attempt_count: false,
                generation: None,
                now_epoch_secs: Some(t0 + 1),
                expected_processing_claim_id: Some("eager-claim-1".to_string()),
                ..Default::default()
            };
            let (comp_out, after_comp) = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Pending,
                &comp_upd,
                &mut || Ok(Some((ec_store.borrow().clone(), 2))),
                &mut |json, _, _| {
                    *ec_store.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                comp_out,
                super::StatusUpdateOutcome::Applied,
                "exact-owner Pending compensation must not be blocked by merged fence ({merged_fence_secs}s)"
            );
            assert_eq!(after_comp.transcript_status, Some(TranscriptStatus::Pending));
            assert_eq!(after_comp.transcript_dispatch_claim_id, None);
            assert_eq!(
                after_comp.transcript_retry_after,
                Some(t0 + merged_fence_secs),
                "compensation must preserve the longest active retry fence ({merged_fence_secs}s)"
            );

            // 3. While fence is active, subsequent playback admission defers.
            let mid_admit = super::TranscriptMetadataUpdate {
                last_attempt_at: Some(t0_iso.to_string()),
                now_epoch_secs: Some(t0 + 2),
                playback_admission: Some(super::PlaybackTranscriptAdmissionMode::MissingVtt {
                    observed_status: Some(TranscriptStatus::Pending),
                    observed_generation: Some(500),
                }),
                dispatch_claim_id: Some("playback-during-fence".to_string()),
                ..Default::default()
            };
            let (mid_out, _) = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Processing,
                &mid_admit,
                &mut || Ok(Some((ec_store.borrow().clone(), 3))),
                &mut |_, _, _| panic!("active fence on Pending must defer admission"),
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                mid_out,
                super::StatusUpdateOutcome::DeferredActiveRetryFence {
                    retry_after: t0 + merged_fence_secs
                }
            );

            // 4. Immediately after the fence expires, playback admits cleanly
            //    (NOT stranded in Processing for 900s).
            let post_admit = super::TranscriptMetadataUpdate {
                last_attempt_at: Some(t0_iso.to_string()),
                now_epoch_secs: Some(t0 + merged_fence_secs + 1),
                playback_admission: Some(super::PlaybackTranscriptAdmissionMode::MissingVtt {
                    observed_status: Some(TranscriptStatus::Pending),
                    observed_generation: Some(500),
                }),
                dispatch_claim_id: Some("playback-after-fence".to_string()),
                ..Default::default()
            };
            let (post_out, after_post) = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Processing,
                &post_admit,
                &mut || Ok(Some((ec_store.borrow().clone(), 3))),
                &mut |json, _, _| {
                    *ec_store.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
            assert_eq!(post_out, super::StatusUpdateOutcome::Applied);
            assert_eq!(after_post.transcript_status, Some(TranscriptStatus::Processing));
            assert_eq!(
                after_post.transcript_dispatch_claim_id.as_deref(),
                Some("playback-after-fence")
            );
        }

        // Fastly KV 1-write/sec throttling recovery for transcript_status and
        // subtitle_job: verify policy routing AND generation-preserving retry
        // on BOTH eager admission and immediate compensation (including
        // reloading on ItemPreconditionFailed if a concurrent writer raced
        // during the throttle sleep).
        assert!(super::should_retry_throttled_json_write(
            Some("transcript_status"),
            None
        ));
        assert!(super::should_retry_throttled_json_write(
            Some("subtitle_job"),
            None
        ));
        assert!(!super::should_retry_throttled_json_write(None, None));
        for throttle_err in [
            KVStoreError::TooManyRequests,
            KVStoreError::Unexpected(fastly_shared::FastlyStatus::LIMITEXCEEDED),
        ] {
            let mut pending_blob = super::tests::status_fixture();
            pending_blob.transcript_status = Some(TranscriptStatus::Pending);
            pending_blob.transcript_generation = Some(10);
            let kv_state = std::cell::RefCell::new((
                serde_json::to_string(&Some(pending_blob)).unwrap(),
                1u64,
            ));
            let sleeps = std::cell::RefCell::new(Vec::<Duration>::new());
            let write_gens = std::cell::RefCell::new(Vec::<Option<u64>>::new());

            // Phase 1: Eager upload admission right after upload write hits
            // throttle once, sleeps 1050ms, and retries with the EXACT SAME
            // generation (1) -> succeeds cleanly.
            let throttle_once = std::cell::Cell::new(true);
            let eager_claim = super::TranscriptMetadataUpdate {
                last_attempt_at: Some(t0_iso.to_string()),
                now_epoch_secs: Some(t0),
                playback_admission: Some(super::PlaybackTranscriptAdmissionMode::EagerUpload),
                dispatch_claim_id: Some("eager-throttled-1".to_string()),
                ..Default::default()
            };
            let (admit_out, after_admit) = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Processing,
                &eager_claim,
                &mut || {
                    let s = kv_state.borrow();
                    Ok(Some((s.0.clone(), s.1)))
                },
                &mut |json, expected_gen, _| {
                    let res = super::retry_throttled_write_with_sleep(
                        || {
                            write_gens.borrow_mut().push(expected_gen);
                            if throttle_once.replace(false) {
                                return Err(match throttle_err {
                                    KVStoreError::TooManyRequests => KVStoreError::TooManyRequests,
                                    _ => KVStoreError::Unexpected(
                                        fastly_shared::FastlyStatus::LIMITEXCEEDED,
                                    ),
                                });
                            }
                            let mut s = kv_state.borrow_mut();
                            if expected_gen != Some(s.1) {
                                return Err(KVStoreError::ItemPreconditionFailed);
                            }
                            s.0 = json.to_string();
                            s.1 += 1;
                            Ok(())
                        },
                        |d| sleeps.borrow_mut().push(d),
                    );
                    match res {
                        Ok(()) => Ok(true),
                        Err(KVStoreError::ItemPreconditionFailed) => Ok(false),
                        Err(e) => Err(format!("store error: {e}")),
                    }
                },
            )
            .unwrap()
            .unwrap();
            assert_eq!(admit_out, super::StatusUpdateOutcome::Applied);
            assert_eq!(
                after_admit.transcript_dispatch_claim_id.as_deref(),
                Some("eager-throttled-1")
            );
            assert_eq!(write_gens.borrow().as_slice(), &[Some(1), Some(1)]);
            assert_eq!(sleeps.borrow().as_slice(), &[Duration::from_millis(1050)]);

            // Phase 2: Immediate compensation right after admission ALSO hits
            // throttle once; if a concurrent worker commits Complete during the
            // throttle sleep (bumping generation 2 -> 3), the generation-checked
            // retry gets ItemPreconditionFailed, reloads, and preserves Complete!
            let comp_throttle = std::cell::Cell::new(true);
            let comp_upd = super::TranscriptMetadataUpdate {
                last_attempt_at: None,
                retry_after: None,
                terminal: Some(false),
                increment_attempt_count: false,
                generation: None,
                now_epoch_secs: Some(t0 + 1),
                expected_processing_claim_id: Some("eager-throttled-1".to_string()),
                ..Default::default()
            };
            let (comp_out, after_comp) = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Pending,
                &comp_upd,
                &mut || {
                    let s = kv_state.borrow();
                    Ok(Some((s.0.clone(), s.1)))
                },
                &mut |json, expected_gen, _| {
                    let res = super::retry_throttled_write_with_sleep(
                        || {
                            if comp_throttle.replace(false) {
                                return Err(match throttle_err {
                                    KVStoreError::TooManyRequests => KVStoreError::TooManyRequests,
                                    _ => KVStoreError::Unexpected(
                                        fastly_shared::FastlyStatus::LIMITEXCEEDED,
                                    ),
                                });
                            }
                            let mut s = kv_state.borrow_mut();
                            if expected_gen != Some(s.1) {
                                return Err(KVStoreError::ItemPreconditionFailed);
                            }
                            s.0 = json.to_string();
                            s.1 += 1;
                            Ok(())
                        },
                        |_| {
                            // Simulate concurrent worker committing Complete
                            // while compensation waited out KV rate limit.
                            let mut s = kv_state.borrow_mut();
                            let mut b: Option<BlobMetadata> = serde_json::from_str(&s.0).unwrap();
                            if let Some(ref mut meta) = b {
                                meta.transcript_status = Some(TranscriptStatus::Complete);
                                meta.transcript_dispatch_claim_id = None;
                                meta.transcript_generation = Some(50);
                            }
                            s.0 = serde_json::to_string(&b).unwrap();
                            s.1 += 1;
                        },
                    );
                    match res {
                        Ok(()) => Ok(true),
                        Err(KVStoreError::ItemPreconditionFailed) => Ok(false),
                        Err(e) => Err(format!("store error: {e}")),
                    }
                },
            )
            .unwrap()
            .unwrap();
            assert!(matches!(
                comp_out,
                super::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
            ));
            assert_eq!(after_comp.transcript_status, Some(TranscriptStatus::Complete));
            assert_eq!(after_comp.transcript_generation, Some(50));
        }

        // Unversioned Pending blob (`transcript_generation: None`) carrying an
        // active retry fence (both 6s and 900s, e.g. after exact-owner eager
        // compensation): passive single-store playback observation MUST reject
        // promotion with zero writes before expiry, and allow promotion once
        // the fence expires.
        for fence_secs in [6u64, 900u64] {
            let mut fenced_pending = super::tests::status_fixture();
            fenced_pending.transcript_status = Some(TranscriptStatus::Pending);
            fenced_pending.transcript_generation = None;
            fenced_pending.transcript_retry_after = Some(t0 + fence_secs);
            let fp_store =
                std::cell::RefCell::new(serde_json::to_string(&Some(fenced_pending)).unwrap());
            let passive_before = super::TranscriptMetadataUpdate {
                generation: None,
                now_epoch_secs: Some(t0 + 1),
                passive_playback_observation: true,
                ..Default::default()
            };
            let (pb_out, after_pb) = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Complete,
                &passive_before,
                &mut || Ok(Some((fp_store.borrow().clone(), 1))),
                &mut |_, _, _| {
                    panic!(
                        "passive observation must perform zero writes on fenced unversioned Pending ({fence_secs}s)"
                    )
                },
            )
            .unwrap()
            .unwrap();
            assert!(matches!(
                pb_out,
                super::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
            ));
            assert_eq!(after_pb.transcript_status, Some(TranscriptStatus::Pending));
            assert_eq!(after_pb.transcript_retry_after, Some(t0 + fence_secs));

            // After expiry, passive promotion succeeds cleanly.
            let passive_after = super::TranscriptMetadataUpdate {
                generation: None,
                now_epoch_secs: Some(t0 + fence_secs + 1),
                passive_playback_observation: true,
                ..Default::default()
            };
            let (pa_out, after_pa) = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Complete,
                &passive_after,
                &mut || Ok(Some((fp_store.borrow().clone(), 1))),
                &mut |json, _, _| {
                    *fp_store.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
            assert_eq!(pa_out, super::StatusUpdateOutcome::Applied);
            assert_eq!(after_pa.transcript_status, Some(TranscriptStatus::Complete));
            assert_eq!(after_pa.transcript_retry_after, None);
        }

        // Edge-first playback dispatch-failure compensation revalidation:
        // 1. Stale pre-claim read on attempt 1 (`Pending`) -> sleeps 150ms ->
        //    attempt 2 exposes committed `Processing(expected_claim)` ->
        //    transitions cleanly (`Applied`) to `Failed` with 5s cooldown.
        // 2. Concurrent worker `Complete` on attempt 1 -> stops immediately
        //    with zero sleeps and preserves `Complete`.
        {
            let mut pre_claim = super::tests::status_fixture();
            pre_claim.transcript_status = Some(TranscriptStatus::Pending);
            let mut committed_claim = pre_claim.clone();
            committed_claim.transcript_status = Some(TranscriptStatus::Processing);
            committed_claim.transcript_last_attempt_at = Some(t0_iso.to_string());
            committed_claim.transcript_dispatch_claim_id = Some("pb-claim-42".to_string());
            let reads = std::cell::Cell::new(0usize);
            let committed_store = std::cell::RefCell::new(
                serde_json::to_string(&Some(committed_claim)).unwrap(),
            );
            let pre_claim_json = serde_json::to_string(&Some(pre_claim)).unwrap();
            let comp_upd = super::TranscriptMetadataUpdate {
                error_code: Some("dispatch_failed".to_string()),
                error_message: Some("send_async failed".to_string()),
                last_attempt_at: Some(t0_iso.to_string()),
                retry_after: Some(t0 + 5),
                terminal: Some(false),
                increment_attempt_count: false,
                generation: None,
                now_epoch_secs: Some(t0),
                expected_processing_claim_id: Some("pb-claim-42".to_string()),
                ..Default::default()
            };
            let reval_sleeps = std::cell::RefCell::new(Vec::<Duration>::new());
            let (reval_out, after_reval) =
                super::compensate_transcript_claim_with_revalidation_io(
                    super::JsonRead::EdgeFirst,
                    Some((Some(TranscriptStatus::Pending), None)),
                    || {
                        let attempt_idx = reads.get();
                        reads.set(attempt_idx + 1);
                        let res = super::update_transcript_status_with_io_and_observed(
                            TranscriptStatus::Failed,
                            &comp_upd,
                            &mut || {
                                if attempt_idx == 0 {
                                    Ok(Some((pre_claim_json.clone(), 1)))
                                } else {
                                    Ok(Some((committed_store.borrow().clone(), 2)))
                                }
                            },
                            &mut |json, _, _| {
                                *committed_store.borrow_mut() = json.to_string();
                                Ok(true)
                            },
                        )
                        .map_err(crate::error::BlossomError::MetadataError)?
                        .unwrap();
                        Ok(res)
                    },
                    |d| reval_sleeps.borrow_mut().push(d),
                )
                .unwrap();
            assert_eq!(reval_out, super::StatusUpdateOutcome::Applied);
            assert_eq!(after_reval.transcript_status, Some(TranscriptStatus::Failed));
            assert_eq!(after_reval.transcript_dispatch_claim_id, None);
            assert_eq!(after_reval.transcript_retry_after, Some(t0 + 5));
            assert_eq!(reads.get(), 2);
            assert_eq!(
                reval_sleeps.borrow().as_slice(),
                &[Duration::from_millis(150)]
            );

            // Stale pre-claim Complete(50) during missing-VTT repair MUST keep
            // revalidating until the committed Processing repair claim appears,
            // whereas a concurrent newer Complete(51) MUST stop immediately
            // with zero sleeps and preserve Complete(51).
            let mut pre_complete = super::tests::status_fixture();
            pre_complete.transcript_status = Some(TranscriptStatus::Complete);
            pre_complete.transcript_generation = Some(50);
            let mut repair_claim = pre_complete.clone();
            repair_claim.transcript_status = Some(TranscriptStatus::Processing);
            repair_claim.transcript_last_attempt_at = Some(t0_iso.to_string());
            repair_claim.transcript_dispatch_claim_id = Some("pb-claim-42".to_string());
            let pre_complete_json = serde_json::to_string(&Some(pre_complete)).unwrap();
            let repair_store =
                std::cell::RefCell::new(serde_json::to_string(&Some(repair_claim)).unwrap());
            let repair_reads = std::cell::Cell::new(0usize);
            let repair_sleeps = std::cell::RefCell::new(Vec::<Duration>::new());
            let (repair_reval_out, after_repair_reval) =
                super::compensate_transcript_claim_with_revalidation_io(
                    super::JsonRead::EdgeFirst,
                    Some((Some(TranscriptStatus::Complete), Some(50))),
                    || {
                        let idx = repair_reads.get();
                        repair_reads.set(idx + 1);
                        let res = super::update_transcript_status_with_io_and_observed(
                            TranscriptStatus::Failed,
                            &comp_upd,
                            &mut || {
                                if idx == 0 {
                                    Ok(Some((pre_complete_json.clone(), 10)))
                                } else {
                                    Ok(Some((repair_store.borrow().clone(), 11)))
                                }
                            },
                            &mut |json, _, _| {
                                *repair_store.borrow_mut() = json.to_string();
                                Ok(true)
                            },
                        )
                        .map_err(crate::error::BlossomError::MetadataError)?
                        .unwrap();
                        Ok(res)
                    },
                    |d| repair_sleeps.borrow_mut().push(d),
                )
                .unwrap();
            assert_eq!(repair_reval_out, super::StatusUpdateOutcome::Applied);
            assert_eq!(
                after_repair_reval.transcript_status,
                Some(TranscriptStatus::Failed)
            );
            assert_eq!(after_repair_reval.transcript_dispatch_claim_id, None);
            assert_eq!(repair_reads.get(), 2);
            assert_eq!(
                repair_sleeps.borrow().as_slice(),
                &[Duration::from_millis(150)]
            );

            // Concurrent newer Complete(51) stops immediately with zero sleeps.
            let mut completed = super::tests::status_fixture();
            completed.transcript_status = Some(TranscriptStatus::Complete);
            completed.transcript_generation = Some(51);
            let completed_json = serde_json::to_string(&Some(completed)).unwrap();
            let comp_sleeps = std::cell::RefCell::new(Vec::<Duration>::new());
            let comp_reads = std::cell::Cell::new(0usize);
            let (comp_reval_out, after_comp_reval) =
                super::compensate_transcript_claim_with_revalidation_io(
                    super::JsonRead::EdgeFirst,
                    Some((Some(TranscriptStatus::Complete), Some(50))),
                    || {
                        comp_reads.set(comp_reads.get() + 1);
                        let res = super::update_transcript_status_with_io_and_observed(
                            TranscriptStatus::Failed,
                            &comp_upd,
                            &mut || Ok(Some((completed_json.clone(), 12))),
                            &mut |_, _, _| {
                                panic!("concurrent completion Complete(51) must never be overwritten by compensation")
                            },
                        )
                        .map_err(crate::error::BlossomError::MetadataError)?
                        .unwrap();
                        Ok(res)
                    },
                    |d| comp_sleeps.borrow_mut().push(d),
                )
                .unwrap();
            assert!(matches!(
                comp_reval_out,
                super::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
            ));
            assert_eq!(
                after_comp_reval.transcript_status,
                Some(TranscriptStatus::Complete)
            );
            assert_eq!(after_comp_reval.transcript_generation, Some(51));
            assert_eq!(comp_reads.get(), 1);
            assert!(comp_sleeps.borrow().is_empty());
        }

        // Duplicate upload failure (`RecordUploadFailure`, e.g. recoverable
        // `invalid_media`) merging over a `Pending` record carrying an active
        // retry fence (6s and 900s) MUST preserve the longest active retry
        // deadline so subsequent playback admission stays deferred until expiry.
        for fence_secs in [6u64, 900u64] {
            let mut existing_pending = super::tests::status_fixture();
            existing_pending.transcript_status = Some(TranscriptStatus::Pending);
            existing_pending.transcript_generation = Some(500);
            existing_pending.transcript_retry_after = Some(t0 + fence_secs);

            let mut upload_failure = existing_pending.clone();
            upload_failure.transcript_status = Some(TranscriptStatus::Failed);
            upload_failure.transcript_error_code = Some("invalid_media".to_string());
            upload_failure.transcript_error_message = Some("invalid media".to_string());
            upload_failure.transcript_retry_after = None;
            upload_failure.transcript_terminal = false;
            upload_failure.transcript_attempt_count = 1;

            super::preserve_concurrent_transcript_state_at(
                &mut upload_failure,
                &existing_pending,
                super::WholeRecordTranscriptIntent::RecordUploadFailure,
                t0 + 1,
            );
            assert_eq!(
                upload_failure.transcript_status,
                Some(TranscriptStatus::Failed)
            );
            assert_eq!(
                upload_failure.transcript_retry_after,
                Some(t0 + fence_secs),
                "RecordUploadFailure must preserve active Pending retry fence ({fence_secs}s)"
            );

            // Playback admission BEFORE expiry MUST defer with the preserved fence.
            let uf_store =
                std::cell::RefCell::new(serde_json::to_string(&Some(upload_failure)).unwrap());
            let mid_admit = super::TranscriptMetadataUpdate {
                last_attempt_at: Some(t0_iso.to_string()),
                now_epoch_secs: Some(t0 + 2),
                playback_admission: Some(super::PlaybackTranscriptAdmissionMode::MissingVtt {
                    observed_status: Some(TranscriptStatus::Failed),
                    observed_generation: Some(500),
                }),
                dispatch_claim_id: Some("pb-after-uf-mid".to_string()),
                ..Default::default()
            };
            let (mid_out, _) = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Processing,
                &mid_admit,
                &mut || Ok(Some((uf_store.borrow().clone(), 1))),
                &mut |_, _, _| {
                    panic!("playback admission must defer while preserved {fence_secs}s fence is active")
                },
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                mid_out,
                super::StatusUpdateOutcome::DeferredActiveRetryFence {
                    retry_after: t0 + fence_secs
                }
            );

            // Playback admission AFTER expiry MUST succeed.
            let after_admit = super::TranscriptMetadataUpdate {
                last_attempt_at: Some(t0_iso.to_string()),
                now_epoch_secs: Some(t0 + fence_secs + 1),
                playback_admission: Some(super::PlaybackTranscriptAdmissionMode::MissingVtt {
                    observed_status: Some(TranscriptStatus::Failed),
                    observed_generation: Some(500),
                }),
                dispatch_claim_id: Some("pb-after-uf-expired".to_string()),
                ..Default::default()
            };
            let (after_out, after_obs) = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Processing,
                &after_admit,
                &mut || Ok(Some((uf_store.borrow().clone(), 1))),
                &mut |json, _, _| {
                    *uf_store.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
            assert_eq!(after_out, super::StatusUpdateOutcome::Applied);
            assert_eq!(
                after_obs.transcript_dispatch_claim_id.as_deref(),
                Some("pb-after-uf-expired")
            );
        }

        // Delayed recoverable upload failure (`RecordUploadFailure`, built from
        // a stale pre-reset snapshot with `attempts = 3`) arriving after a
        // clean upload reset `Failed(gen=500, attempts=3)` to `Pending(attempts=0)`
        // (both direct reset-to-Pending AND reset followed by queue-full
        // backpressure `Failed(attempts=0, retry_after=t0+6)`): MUST derive
        // attempt count from the live CAS record (`0.max(1) == 1`, NOT stale 3),
        // preserve the active retry fence, and admit playback after expiry.
        for (case_label, live_status) in [
            ("reset_to_pending", TranscriptStatus::Pending),
            ("reset_then_backpressure", TranscriptStatus::Failed),
        ] {
            let mut live_after_reset = super::tests::status_fixture();
            live_after_reset.transcript_status = Some(live_status);
            live_after_reset.transcript_generation = Some(500);
            live_after_reset.transcript_attempt_count = 0;
            live_after_reset.transcript_terminal = false;
            live_after_reset.transcript_retry_after = Some(t0 + 6);

            let mut stale_upload_failure = super::tests::status_fixture();
            stale_upload_failure.transcript_status = Some(TranscriptStatus::Failed);
            stale_upload_failure.transcript_generation = Some(500);
            stale_upload_failure.transcript_error_code = Some("invalid_media".to_string());
            stale_upload_failure.transcript_error_message = Some("invalid media".to_string());
            stale_upload_failure.transcript_retry_after = None;
            stale_upload_failure.transcript_terminal = false;
            stale_upload_failure.transcript_attempt_count = 3;

            super::preserve_concurrent_transcript_state_at(
                &mut stale_upload_failure,
                &live_after_reset,
                super::WholeRecordTranscriptIntent::RecordUploadFailure,
                t0 + 1,
            );
            assert_eq!(
                stale_upload_failure.transcript_status,
                Some(TranscriptStatus::Failed),
                "{case_label}: recoverable upload failure applies"
            );
            assert_eq!(
                stale_upload_failure.transcript_attempt_count,
                1,
                "{case_label}: must derive attempt count from live CAS record (1, not stale 3)"
            );
            assert!(!stale_upload_failure.transcript_terminal);
            assert_eq!(
                stale_upload_failure.transcript_retry_after,
                Some(t0 + 6),
                "{case_label}: must preserve live active retry fence"
            );

            // Playback admission succeeds cleanly once the preserved fence expires.
            let uf_store = std::cell::RefCell::new(
                serde_json::to_string(&Some(stale_upload_failure)).unwrap(),
            );
            let post_admit = super::TranscriptMetadataUpdate {
                last_attempt_at: Some(t0_iso.to_string()),
                now_epoch_secs: Some(t0 + 7),
                playback_admission: Some(super::PlaybackTranscriptAdmissionMode::MissingVtt {
                    observed_status: Some(TranscriptStatus::Failed),
                    observed_generation: Some(500),
                }),
                dispatch_claim_id: Some(format!("pb-{case_label}")),
                ..Default::default()
            };
            let (admit_out, after_admit) = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Processing,
                &post_admit,
                &mut || Ok(Some((uf_store.borrow().clone(), 1))),
                &mut |json, _, _| {
                    *uf_store.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                admit_out,
                super::StatusUpdateOutcome::Applied,
                "{case_label}: playback must admit cleanly after fence expiry instead of treating blob as terminal"
            );
            assert_eq!(
                after_admit.transcript_status,
                Some(TranscriptStatus::Processing)
            );
        }

        // Out-of-order lock_lease_expired (no retry_after, gen 1002) arriving
        // BEFORE its own Processing webhook (gen 1001) across ALL three
        // starting states: edge Processing, versioned Complete (gen 501), and
        // terminal Failed (gen 501). In all cases:
        // - The ordering watermark advances to 1002 without burning attempts or
        //   downgrading Complete/terminal Failed.
        // - Delayed Processing(1001) is rejected as StaleGeneration.
        // - A subsequent genuine worker (gen 2002) still succeeds cleanly.
        for case in ["edge_processing", "versioned_complete", "terminal_failed"] {
            let mut base_ooo = super::tests::status_fixture();
            match case {
                "edge_processing" => {
                    base_ooo.transcript_status = Some(TranscriptStatus::Processing);
                    base_ooo.transcript_generation = Some(500);
                    base_ooo.transcript_dispatch_claim_id = Some("edge-claim-ooo".to_string());
                }
                "versioned_complete" => {
                    base_ooo.transcript_status = Some(TranscriptStatus::Complete);
                    base_ooo.transcript_generation = Some(501);
                }
                "terminal_failed" => {
                    base_ooo.transcript_status = Some(TranscriptStatus::Failed);
                    base_ooo.transcript_terminal = true;
                    base_ooo.transcript_error_code = Some("no_audio".to_string());
                    base_ooo.transcript_attempt_count = 1;
                    base_ooo.transcript_generation = Some(501);
                }
                _ => unreachable!(),
            }
            let expected_status = match case {
                "edge_processing" => Some(TranscriptStatus::Failed),
                "versioned_complete" => Some(TranscriptStatus::Complete),
                "terminal_failed" => Some(TranscriptStatus::Failed),
                _ => unreachable!(),
            };
            let stored_ooo =
                std::cell::RefCell::new(serde_json::to_string(&Some(base_ooo.clone())).unwrap());
            let lease_exp_no_fence = super::TranscriptMetadataUpdate {
                error_code: Some("lock_lease_expired".to_string()),
                error_message: Some("insufficient work budget".to_string()),
                last_attempt_at: Some("2026-12-28T00:00:05Z".to_string()),
                retry_after: None,
                terminal: Some(false),
                increment_attempt_count: false,
                generation: Some(1002),
                require_generation_after_versioned: true,
                now_epoch_secs: Some(1_800_000_005),
                ..Default::default()
            };
            let (exp_out, after_exp) = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Failed,
                &lease_exp_no_fence,
                &mut || Ok(Some((stored_ooo.borrow().clone(), 1))),
                &mut |json, _, _| {
                    *stored_ooo.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
            if case == "edge_processing" {
                assert_eq!(exp_out, StatusUpdateOutcome::Applied);
            } else {
                assert_eq!(
                    exp_out,
                    StatusUpdateOutcome::IgnoredNonAuthoritative {
                        incoming: Some(1002),
                        stored: Some(501),
                    },
                    "{case} must preserve status while persisting ordering watermark"
                );
            }
            assert_eq!(after_exp.transcript_status, expected_status);
            assert_eq!(after_exp.transcript_terminal, base_ooo.transcript_terminal);
            assert_eq!(after_exp.transcript_attempt_count, base_ooo.transcript_attempt_count);
            assert_eq!(after_exp.transcript_generation, Some(1002));

            let delayed_owner_proc = super::TranscriptMetadataUpdate {
                last_attempt_at: Some("2026-12-28T00:00:06Z".to_string()),
                generation: Some(1001),
                require_generation_after_versioned: true,
                now_epoch_secs: Some(1_800_000_006),
                ..Default::default()
            };
            let (proc_out, after_proc) = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Processing,
                &delayed_owner_proc,
                &mut || Ok(Some((stored_ooo.borrow().clone(), 2))),
                &mut |_, _, _| {
                    panic!("delayed Processing(1001) must not resurrect Processing for {case}")
                },
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                proc_out,
                StatusUpdateOutcome::StaleGeneration {
                    incoming: Some(1001),
                    stored: Some(1002),
                }
            );
            assert_eq!(after_proc.transcript_status, expected_status);

            let next_worker_complete = super::TranscriptMetadataUpdate {
                last_attempt_at: Some("2026-12-28T00:00:20Z".to_string()),
                generation: Some(2002),
                require_generation_after_versioned: true,
                now_epoch_secs: Some(1_800_000_020),
                ..Default::default()
            };
            let (next_out, after_next) = super::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Complete,
                &next_worker_complete,
                &mut || Ok(Some((stored_ooo.borrow().clone(), 2))),
                &mut |json, _, _| {
                    *stored_ooo.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
            assert_eq!(next_out, StatusUpdateOutcome::Applied);
            assert_eq!(after_next.transcript_status, Some(TranscriptStatus::Complete));
            assert_eq!(after_next.transcript_generation, Some(2002));
        }

        // Same-generation transitions from Processing -> retryable Failed
        // (e.g. queue_full / cooling_down) AND Processing -> Pending (eager
        // dispatch rollback) MUST NOT be resurrected by a stale whole-record
        // upload snapshot carrying the old Processing claim.
        for recovered_status in [TranscriptStatus::Failed, TranscriptStatus::Pending] {
            let mut stale_processing = super::tests::status_fixture();
            stale_processing.dim = Some("1080x1920".to_string());
            stale_processing.transcript_status = Some(TranscriptStatus::Processing);
            stale_processing.transcript_generation = Some(500);
            stale_processing.transcript_last_attempt_at =
                Some("2026-12-28T00:00:01Z".to_string());
            stale_processing.transcript_dispatch_claim_id = Some("stale-claim-1".to_string());

            let mut recovered_live = super::tests::status_fixture();
            recovered_live.transcript_status = Some(recovered_status);
            recovered_live.transcript_generation = Some(500);
            recovered_live.transcript_dispatch_claim_id = None;
            if recovered_status == TranscriptStatus::Failed {
                recovered_live.transcript_error_code = Some("cooling_down".to_string());
                recovered_live.transcript_retry_after = Some(1_800_000_015);
            }

            let stored = std::cell::RefCell::new(
                serde_json::to_string(&Some(recovered_live.clone())).unwrap(),
            );
            let committed = super::put_blob_metadata_with_io(
                &stale_processing,
                &mut || Ok(Some((stored.borrow().clone(), 4))),
                &mut |json, generation, _| {
                    assert_eq!(generation, Some(4));
                    *stored.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap();
            assert_eq!(committed.dim.as_deref(), Some("1080x1920"));
            assert_eq!(committed.transcript_status, Some(recovered_status));
            assert_eq!(committed.transcript_dispatch_claim_id, None);
            assert_eq!(committed.transcript_retry_after, recovered_live.transcript_retry_after);
            assert_eq!(committed.transcript_error_code, recovered_live.transcript_error_code);
        }

        // Delayed whole-record upload writes (`ResetFailedToPending` and
        // `RecordUploadFailure`) carrying an older non-empty
        // `transcript_compensated_claim_id` (claim A) must NEVER overwrite a
        // newer live compensation marker (claim B) committed via lost-ack
        // compensation at the same transcript generation, so startup recovery
        // for B still clears cleanly across all three read sources.
        let claim_a = "disp_1800000100000_0_1_000000000000000a";
        let claim_b = "disp_1800000200500_0_2_000000000000000b";
        for intent in [
            super::WholeRecordTranscriptIntent::ResetFailedToPending,
            super::WholeRecordTranscriptIntent::RecordUploadFailure,
        ] {
            let mut live_after_lost_ack = super::tests::status_fixture();
            live_after_lost_ack.transcript_status = Some(TranscriptStatus::Failed);
            live_after_lost_ack.transcript_generation = Some(500);
            live_after_lost_ack.transcript_error_code = Some("dispatch_failed".to_string());
            live_after_lost_ack.transcript_dispatch_claim_id = None;
            live_after_lost_ack.transcript_compensated_claim_id = Some(claim_b.to_string());

            let mut stale_upload_snapshot = super::tests::status_fixture();
            stale_upload_snapshot.transcript_generation = Some(500);
            stale_upload_snapshot.transcript_dispatch_claim_id = None;
            stale_upload_snapshot.transcript_compensated_claim_id = Some(claim_a.to_string());
            match intent {
                super::WholeRecordTranscriptIntent::ResetFailedToPending => {
                    stale_upload_snapshot.transcript_status = Some(TranscriptStatus::Pending);
                    stale_upload_snapshot.transcript_attempt_count = 0;
                }
                super::WholeRecordTranscriptIntent::RecordUploadFailure => {
                    stale_upload_snapshot.transcript_status = Some(TranscriptStatus::Failed);
                    stale_upload_snapshot.transcript_error_code =
                        Some("invalid_media".to_string());
                    stale_upload_snapshot.transcript_attempt_count = 1;
                }
                super::WholeRecordTranscriptIntent::PreserveLive => unreachable!(),
            }

            let mut merged = stale_upload_snapshot.clone();
            super::preserve_concurrent_transcript_state_at(
                &mut merged,
                &live_after_lost_ack,
                intent,
                1_800_000_250,
            );
            assert_eq!(
                merged.transcript_compensated_claim_id.as_deref(),
                Some(claim_b),
                "{intent:?} must preserve live compensation marker B over stale marker A"
            );

            let merged_json = serde_json::to_string(&merged).unwrap();
            for source in [
                super::RecoveryReadSource::Origin,
                super::RecoveryReadSource::EdgeOnly,
                super::RecoveryReadSource::EdgeAfterOriginNotFound,
            ] {
                let restore = super::TranscriptMetadataUpdate {
                    last_attempt_at: Some("2027-01-15T08:05:00Z".to_string()),
                    now_epoch_secs: Some(1_800_000_300),
                    expected_processing_claim_id: Some(claim_b.to_string()),
                    ..Default::default()
                };
                let res = super::recover_transcript_claim_with_io(
                    TranscriptStatus::Pending,
                    &restore,
                    None,
                    None,
                    || Ok((source, Some((merged_json.clone(), 42)))),
                    |_, _, _| panic!("{intent:?}/{source:?}: recognized marker B must not rewrite"),
                    |_| {},
                )
                .unwrap();
                match res {
                    super::TranscriptClaimRecoveryResult::AlreadySuperseded(obs) => {
                        assert_eq!(
                            obs.transcript_compensated_claim_id.as_deref(),
                            Some(claim_b)
                        );
                    }
                    other => panic!(
                        "{intent:?}/{source:?} must clear recovery via preserved marker B, got {other:?}"
                    ),
                }
            }
        }
    }

    #[test]
    fn whole_record_write_preserves_existing_verified_gcs_generation() {
        let mut existing = crate::metadata::tests::status_fixture();
        existing.verified_gcs_generation = Some("1712345678901234".to_string());
        let existing_json = serde_json::to_string(&existing).unwrap();

        let mut incoming = crate::metadata::tests::status_fixture();
        incoming.verified_gcs_generation = None;
        incoming.dim = Some("720x720".to_string());

        let mut written = None;
        let saved = super::put_blob_metadata_with_observed_state_io(
            &incoming,
            None,
            super::WholeRecordTranscriptIntent::PreserveLive,
            &mut || Ok(Some((existing_json.clone(), 5))),
            &mut |value, expected_gen, _| {
                assert_eq!(expected_gen, Some(5));
                written = Some(value);
                Ok(true)
            },
        )
        .unwrap();

        assert_eq!(
            saved.verified_gcs_generation.as_deref(),
            Some("1712345678901234")
        );
        assert_eq!(saved.dim.as_deref(), Some("720x720"));
        let persisted: crate::blossom::BlobMetadata =
            serde_json::from_str(written.as_deref().unwrap()).unwrap();
        assert_eq!(
            persisted.verified_gcs_generation.as_deref(),
            Some("1712345678901234")
        );
    }
}
