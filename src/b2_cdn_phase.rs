//! Durable phase progress for purge-based B2 outer-CDN invalidation.
//!
//! A B2 original leaves the shared CDN only after its bytes are physically gone
//! from the pinned provider versions *and* the final purge has been
//! acknowledged. A warm outer entry lives for a year, so that final purge may
//! not be assumed.
//!
//! Contract, kept deliberately small:
//!
//! - One record per hash holds an **epoch** (a nonce for one physical attempt),
//!   the physical outcome, and whether the final purge has been acknowledged.
//! - Physical erasure is bounded by the existing wave. It records its outcome
//!   for every hash, including a provider failure.
//! - Only the **final** purge is blocking. An early purge is opportunistic and
//!   never gates anything.
//! - Completion requires `physical == Absent && final acknowledged`. A failed
//!   wave is still purged so cached bytes go, but it can never complete.
//! - An unknown physical outcome stays pending for a read-only reconcile.
//! - A completed hash never replays its physical erase.
//! - Every transition is bound to the record's epoch, compared with a
//!   generation compare-and-swap, so a stale acknowledgement for an old attempt
//!   can never advance a newer one.
//!
//! No state expires. A stuck phase is operator-visible, not a TTL.
#![allow(dead_code)] // Call sites are wired by the owning change after review.

use crate::error::{BlossomError, Result};
use fastly::kv_store::{InsertMode, KVStore, KVStoreError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const RECORD_PREFIX: &str = "b2-cdn-phase:v1:";
const RECORD_VERSION: u64 = 1;
const MAX_RECORD_BYTES: usize = 1024;

/// What the bounded physical wave observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Physical {
    /// The wave has not finished, or has never run.
    Pending,
    /// Every required version was confirmed absent.
    Absent,
    /// A provider delete failed. Versions may still exist.
    Failed,
    /// The wave ran but its outcome is unproven. Reconcile read-only.
    Unknown,
}

impl Physical {
    fn as_str(self) -> &'static str {
        match self {
            Physical::Pending => "pending",
            Physical::Absent => "absent",
            Physical::Failed => "failed",
            Physical::Unknown => "unknown",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "pending" => Physical::Pending,
            "absent" => Physical::Absent,
            "failed" => Physical::Failed,
            "unknown" => Physical::Unknown,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Record {
    epoch: String,
    physical: Physical,
    /// A final purge intent was durably queued for this epoch. Recorded
    /// separately from the physical outcome so a crash between "physical is
    /// absent" and "intent queued" is repaired on the next request instead of
    /// leaving the hash pending forever.
    final_queued: bool,
    /// The final purge for this epoch was purged and acknowledged.
    final_acked: bool,
    /// Reported complete. Implies `Absent` and `final_acked`.
    complete: bool,
    updated_at: u64,
}

fn open_store() -> Result<KVStore> {
    KVStore::open("blossom_metadata")
        .map_err(|_| BlossomError::MetadataError("B2 CDN phase store unavailable".into()))?
        .ok_or_else(|| BlossomError::MetadataError("B2 CDN phase store missing".into()))
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn phase_key(hash: &str) -> Option<String> {
    is_lower_hex(hash, 64).then(|| format!("{RECORD_PREFIX}{hash}"))
}

fn hash_from_key(key: &str) -> Option<&str> {
    key.strip_prefix(RECORD_PREFIX)
        .filter(|hash| is_lower_hex(hash, 64))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

fn epoch_nonce() -> Result<String> {
    let mut random = [0u8; 16];
    getrandom::getrandom(&mut random)
        .map_err(|_| BlossomError::Internal("B2 CDN phase entropy unavailable".into()))?;
    Ok(hex::encode(random))
}

fn encode(record: &Record) -> String {
    serde_json::json!({
        "version": RECORD_VERSION,
        "epoch": record.epoch,
        "physical": record.physical.as_str(),
        "final_queued": record.final_queued,
        "final_acked": record.final_acked,
        "complete": record.complete,
        "updated_at": record.updated_at,
    })
    .to_string()
}

fn parse(value: &str) -> Option<Record> {
    let object: serde_json::Value = serde_json::from_str(value).ok()?;
    let object = object.as_object()?;
    // A record with any key we do not own may be a newer schema with different
    // meaning. Unreadable, never reinterpreted.
    if object.len() != 7 {
        return None;
    }
    if object.get("version")?.as_u64()? != RECORD_VERSION {
        return None;
    }
    let epoch = object.get("epoch")?.as_str()?;
    if !is_lower_hex(epoch, 32) {
        return None;
    }
    let physical = Physical::parse(object.get("physical")?.as_str()?)?;
    let final_queued = object.get("final_queued")?.as_bool()?;
    let final_acked = object.get("final_acked")?.as_bool()?;
    let complete = object.get("complete")?.as_bool()?;
    // Completion is only coherent when the bytes are absent and the final purge
    // was acknowledged.
    if complete && (!final_acked || physical != Physical::Absent) {
        return None;
    }
    // An acknowledgement implies its intent was queued.
    if final_acked && !final_queued {
        return None;
    }
    Some(Record {
        epoch: epoch.to_string(),
        physical,
        final_queued,
        final_acked,
        complete,
        updated_at: object.get("updated_at")?.as_u64()?,
    })
}

/// Observed record plus the generation used as a compare-and-swap token.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Observed {
    record: Record,
    generation: u64,
}

#[cfg(test)]
std::thread_local! {
    static MISS_EDGE_LOOKUPS_FOR_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static STALE_EDGE_RECORD_FOR_TEST: std::cell::RefCell<Option<(String, String, u64)>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_miss_edge_lookups_for_test(miss: bool) {
    MISS_EDGE_LOOKUPS_FOR_TEST.with(|flag| flag.set(miss));
}

#[cfg(test)]
fn should_miss_edge_lookup_for_test() -> bool {
    MISS_EDGE_LOOKUPS_FOR_TEST.with(|flag| flag.get())
}

#[cfg(test)]
pub(crate) fn set_stale_edge_record_for_test(stale: Option<(String, String, u64)>) {
    STALE_EDGE_RECORD_FOR_TEST.with(|slot| *slot.borrow_mut() = stale);
}

#[cfg(test)]
fn stale_edge_record_for_test(key: &str) -> Option<(String, u64)> {
    STALE_EDGE_RECORD_FOR_TEST.with(|slot| {
        slot.borrow()
            .as_ref()
            .filter(|(target, _, _)| target == key)
            .map(|(_, body, generation)| (body.clone(), *generation))
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OriginConfirm {
    /// KV origin is not configured; edge read is the only source.
    Unconfigured,
    /// KV origin is configured, but this request's 5-secret Compute budget is
    /// already full (e.g. after a 5-secret B2+FOS physical wave).
    BudgetUnavailable,
    /// KV origin confirmed the key does not exist (404).
    Absent,
    /// KV origin returned the authoritative record and generation.
    Present(Observed),
}

fn lookup_origin_strict(store: &KVStore, key: &str) -> Result<Option<Option<Observed>>> {
    let Some(entry) = crate::kv_origin::lookup(key)? else {
        return Ok(None);
    };
    let Some(entry) = entry else {
        return Ok(Some(None));
    };
    if entry.body.len() > MAX_RECORD_BYTES {
        return Err(BlossomError::MetadataError(
            "B2 CDN phase record invalid".into(),
        ));
    }
    let value = std::str::from_utf8(&entry.body)
        .map_err(|_| BlossomError::MetadataError("B2 CDN phase record invalid".into()))?;
    let record = parse(value)
        .ok_or_else(|| BlossomError::MetadataError("B2 CDN phase record invalid".into()))?;
    Ok(Some(Some(Observed {
        record: with_creator_outcome(store, key, record)?,
        generation: entry.generation,
    })))
}

fn confirm_origin_for_key(store: &KVStore, key: &str) -> Result<OriginConfirm> {
    #[cfg(test)]
    if crate::kv_origin::test_origin::is_installed() {
        if !crate::request_bindings::can_read_secret("kv_origin_read_token") {
            return Ok(OriginConfirm::BudgetUnavailable);
        }
        return match lookup_origin_strict(store, key)? {
            None => Ok(OriginConfirm::Unconfigured),
            Some(None) => Ok(OriginConfirm::Absent),
            Some(Some(observed)) => Ok(OriginConfirm::Present(observed)),
        };
    }
    if !crate::kv_origin::is_configured() {
        return Ok(OriginConfirm::Unconfigured);
    }
    if !crate::kv_origin::can_read_origin() {
        return Ok(OriginConfirm::BudgetUnavailable);
    }
    match lookup_origin_strict(store, key)? {
        None => Ok(OriginConfirm::Unconfigured),
        Some(None) => Ok(OriginConfirm::Absent),
        Some(Some(observed)) => Ok(OriginConfirm::Present(observed)),
    }
}

// Only the exact initial Pending record can consume the creator's
// write-once outcome. Another worker can join the epoch before the creator
// finishes. Any later primary state wins, including a return to Pending.
fn outcome_key(key: &str, epoch: &str, created_at: u64) -> String {
    format!("wave-result:{key}:{epoch}:{created_at}")
}

fn with_creator_outcome(store: &KVStore, key: &str, record: Record) -> Result<Record> {
    if record.physical != Physical::Pending || record.final_queued || record.complete {
        return Ok(record);
    }
    let unavailable = || BlossomError::MetadataError("B2 wave outcome unavailable".into());
    let result_key = outcome_key(key, &record.epoch, record.updated_at);
    let mut response = match store.build_lookup().execute(&result_key) {
        Ok(response) => response,
        Err(KVStoreError::ItemNotFound) => return Ok(record),
        Err(_) => return Err(unavailable()),
    };
    let body = response.take_body_bytes();
    if body.len() > MAX_RECORD_BYTES {
        return Err(unavailable());
    }
    std::str::from_utf8(&body)
        .ok()
        .and_then(parse)
        .filter(|result| {
            result.epoch == record.epoch
                && result.physical != Physical::Pending
                && !result.complete
                && !result.final_acked
        })
        .ok_or_else(unavailable)
}

fn lookup(store: &KVStore, key: &str) -> Result<Option<Observed>> {
    #[cfg(test)]
    if should_miss_edge_lookup_for_test() {
        return Ok(None);
    }
    #[cfg(test)]
    if let Some((value, generation)) = stale_edge_record_for_test(key) {
        if value.len() > MAX_RECORD_BYTES {
            return Ok(None);
        }
        let Some(record) = parse(&value) else {
            return Ok(None);
        };
        return Ok(Some(Observed {
            record: with_creator_outcome(store, key, record)?,
            generation,
        }));
    }
    let mut response = match store.build_lookup().execute(key) {
        Ok(response) => response,
        Err(KVStoreError::ItemNotFound) => return Ok(None),
        Err(_) => {
            return Err(BlossomError::MetadataError(
                "B2 CDN phase unavailable".into(),
            ))
        }
    };
    let generation = response.current_generation();
    let body = response.take_body_bytes();
    if body.len() > MAX_RECORD_BYTES {
        return Ok(None);
    }
    let Ok(value) = std::str::from_utf8(&body) else {
        return Ok(None);
    };
    let Some(record) = parse(value) else {
        return Ok(None);
    };
    Ok(Some(Observed {
        record: with_creator_outcome(store, key, record)?,
        generation,
    }))
}

fn observed_strict_with_store(store: &KVStore, key: &str) -> Result<Option<Observed>> {
    #[cfg(test)]
    if should_miss_edge_lookup_for_test() {
        return Ok(None);
    }
    #[cfg(test)]
    if let Some((value, generation)) = stale_edge_record_for_test(key) {
        if value.len() > MAX_RECORD_BYTES {
            return Err(BlossomError::MetadataError(
                "B2 CDN phase record invalid".into(),
            ));
        }
        let record = parse(&value)
            .ok_or_else(|| BlossomError::MetadataError("B2 CDN phase record invalid".into()))?;
        return Ok(Some(Observed {
            record: with_creator_outcome(store, key, record)?,
            generation,
        }));
    }
    let mut response = match store.build_lookup().execute(key) {
        Ok(response) => response,
        Err(KVStoreError::ItemNotFound) => return Ok(None),
        Err(_) => {
            return Err(BlossomError::MetadataError(
                "B2 CDN phase unavailable".into(),
            ))
        }
    };
    let generation = response.current_generation();
    let body = response.take_body_bytes();
    if body.len() > MAX_RECORD_BYTES {
        return Err(BlossomError::MetadataError(
            "B2 CDN phase record invalid".into(),
        ));
    }
    let value = std::str::from_utf8(&body)
        .map_err(|_| BlossomError::MetadataError("B2 CDN phase record invalid".into()))?;
    let record = parse(value)
        .ok_or_else(|| BlossomError::MetadataError("B2 CDN phase record invalid".into()))?;
    Ok(Some(Observed {
        record: with_creator_outcome(store, key, record)?,
        generation,
    }))
}

/// Strict read: a present but unreadable record is an error.
///
/// Destructive decisions must not treat a malformed record as "no record", or a
/// corrupt phase would look like a fresh hash and re-run the wave.
fn observed_strict(hash: &str) -> Result<Option<Observed>> {
    let Some(key) = phase_key(&hash.to_ascii_lowercase()) else {
        return Err(BlossomError::BadRequest("Invalid hash for B2 CDN phase".into()));
    };
    let store = open_store()?;
    observed_strict_with_store(&store, &key)
}

/// A checked purge target captured *before* the purge callback runs.
///
/// The drain must not re-read the phase after the purge: the physical outcome
/// may have changed mid-flight, and a stale callback must not acknowledge the
/// new state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PurgeToken {
    hash: String,
    epoch: String,
    generation: u64,
}

/// State of the phase record when a `Phase::Final` intent is about to drain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PurgeTokenState {
    /// Phase is non-Pending and not yet acknowledged; ack with this token after purge.
    Ready(PurgeToken),
    /// Phase still reads `Physical::Pending`, or no record is visible (e.g. stale
    /// edge KV read while the write propagates). Do not clear the `Phase::Final`
    /// intent yet. Intents are only queued for a hash that has a phase record,
    /// and records are never deleted, so a missing record is never settled.
    Pending,
    /// The phase reads already acknowledged; clear the intent after purge. If
    /// that read was stale, [`ensure_final_intent`] queues a new intent once
    /// [`REQUEUE_FINAL_AFTER`] passes.
    Acked,
}

/// Capture the purge target for a hash, or report why it is not ready to ack.
///
/// Confirms unacknowledged edge reads against KV origin when configured so a
/// stale POP-local `Pending` record or stale generation cannot livelock
/// `b2-cdn-purge-drain`. Fails closed if origin is unreachable or unreadable.
/// Returns `Err` for an unreadable record so a corrupt phase is not treated as
/// "nothing to purge".
pub(crate) fn purge_token(hash: &str) -> Result<PurgeTokenState> {
    let hash = hash.to_ascii_lowercase();
    let Some(key) = phase_key(&hash) else {
        return Err(BlossomError::BadRequest("Invalid hash for B2 CDN phase".into()));
    };
    let store = open_store()?;
    let edge = observed_strict_with_store(&store, &key)?;
    if edge.as_ref().is_some_and(|obs| obs.record.final_acked) {
        return Ok(PurgeTokenState::Acked);
    }
    let observed = match confirm_origin_for_key(&store, &key)? {
        OriginConfirm::Present(origin_obs) => Some(origin_obs),
        // Phase records are never deleted; only treat origin 404 as absent when
        // edge KV also has no record.
        OriginConfirm::Absent => edge,
        OriginConfirm::Unconfigured | OriginConfirm::BudgetUnavailable => edge,
    };
    let Some(observed) = observed else {
        return Ok(PurgeTokenState::Pending);
    };
    if observed.record.final_acked {
        return Ok(PurgeTokenState::Acked);
    }
    if observed.record.physical == Physical::Pending {
        return Ok(PurgeTokenState::Pending);
    }
    Ok(PurgeTokenState::Ready(PurgeToken {
        hash,
        epoch: observed.record.epoch,
        generation: observed.generation,
    }))
}

/// Acknowledge a purge only if the phase is still the exact state the token
/// captured. A physical change during the purge bumps the generation, so the
/// stale callback cannot advance the new outcome.
///
/// When edge KV is stale relative to `token` (e.g. `purge_token` confirmed a
/// newer generation from KV origin while the edge POP still caches `Pending`),
/// confirms the exact token state at KV origin before executing the generation
/// CAS overwrite. Fails closed when origin is unconfigured or unreachable.
pub(crate) fn mark_final_purged_observed(store: &KVStore, token: &PurgeToken) -> Result<bool> {
    let Some(key) = phase_key(&token.hash) else {
        return Ok(false);
    };
    let matches_token = |obs: &Observed| {
        obs.generation == token.generation
            && obs.record.epoch == token.epoch
            && !obs.record.final_acked
            && obs.record.final_queued
    };
    let observed = match lookup(store, &key)? {
        Some(obs) if matches_token(&obs) => obs,
        _ => match confirm_origin_for_key(store, &key)? {
            OriginConfirm::Present(origin_obs) if matches_token(&origin_obs) => origin_obs,
            _ => return Ok(false),
        },
    };
    let updated = Record {
        final_acked: true,
        updated_at: now(),
        ..observed.record
    };
    match store
        .build_insert()
        .mode(InsertMode::Overwrite)
        .if_generation_match(observed.generation)
        .execute(&key, encode(&updated))
    {
        Ok(()) => Ok(true),
        Err(KVStoreError::ItemPreconditionFailed) => Ok(false),
        Err(_) => Err(BlossomError::MetadataError(
            "B2 CDN phase unavailable".into(),
        )),
    }
}

fn observed(hash: &str) -> Result<Option<Observed>> {
    let Some(key) = phase_key(&hash.to_ascii_lowercase()) else {
        return Err(BlossomError::BadRequest("Invalid hash for B2 CDN phase".into()));
    };
    lookup(&open_store()?, &key)
}

fn record_needs_physical(record: &Record) -> bool {
    !record.complete && matches!(record.physical, Physical::Pending | Physical::Failed)
}

fn needs_physical_with_origin(hash: &str, allow_origin: bool) -> Result<bool> {
    let Some(key) = phase_key(&hash.to_ascii_lowercase()) else {
        return Err(BlossomError::BadRequest("Invalid hash for B2 CDN phase".into()));
    };
    let store = open_store()?;
    let Some(edge) = observed_strict_with_store(&store, &key)? else {
        return Ok(true);
    };
    if !record_needs_physical(&edge.record) {
        return Ok(false);
    }
    if allow_origin {
        match confirm_origin_for_key(&store, &key)? {
            OriginConfirm::Present(origin_obs) => {
                return Ok(record_needs_physical(&origin_obs.record));
            }
            OriginConfirm::Absent
            | OriginConfirm::Unconfigured
            | OriginConfirm::BudgetUnavailable => {}
        }
    }
    Ok(true)
}

/// Whether the hash should run the bounded physical wave.
///
/// Only a hash that has never run (`Pending`) or whose wave definitely failed
/// may run again. `Absent` has nothing left to delete, `Complete` must never
/// replay, and `Unknown` must be reconciled read-only rather than re-issued as
/// a second destructive wave.
///
/// When edge KV reports `Pending` or `Failed` and KV origin can be read without
/// starving a subsequent 5-secret physical wave, confirms the phase state at KV
/// origin so a stale POP-local cache does not replay physical deletes.
pub(crate) fn needs_physical(hash: &str) -> Result<bool> {
    needs_physical_with_origin(
        hash,
        crate::storage::can_read_kv_origin_before_vanish_physical(),
    )
}

/// The epoch this hash's current attempt is bound to, if a record exists.
pub(crate) fn epoch(hash: &str) -> Result<Option<String>> {
    Ok(observed(hash)?.map(|observed| observed.record.epoch))
}

/// Outcome of opening a phased physical attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BeginErase {
    /// A durable phase record is open for this attempt.
    /// Only the creator carries the initial timestamp returned after
    /// `InsertMode::Add`, so an immediate edge KV lookup in the same execution
    /// may still miss before edge propagation completes.
    Opened { epoch: String, created_at: Option<u64> },
    /// `InsertMode::Add` returned `ItemPreconditionFailed`, proving a phase
    /// record already exists at KV origin while edge KV has not yet propagated
    /// it to this POP. Callers must hold the hash as pending rather than
    /// erasing or failing the sweep.
    Propagating,
}

fn begin_erase_with_io(
    mut read: impl FnMut() -> Result<Option<Observed>>,
    add: impl FnOnce(&Record) -> std::result::Result<(), KVStoreError>,
    new_epoch: impl FnOnce() -> Result<String>,
) -> Result<BeginErase> {
    if let Some(existing) = read()? {
        return Ok(BeginErase::Opened {
            epoch: existing.record.epoch,
            created_at: None,
        });
    }
    let record = Record {
        epoch: new_epoch()?,
        physical: Physical::Pending,
        final_queued: false,
        final_acked: false,
        complete: false,
        updated_at: now(),
    };
    match add(&record) {
        Ok(()) => Ok(BeginErase::Opened {
            epoch: record.epoch,
            created_at: Some(record.updated_at),
        }),
        // A concurrent writer or an earlier attempt opened the phase first.
        // Use theirs if visible at edge; otherwise hold as propagating instead
        // of failing the sweep on eventual-consistency lag.
        Err(KVStoreError::ItemPreconditionFailed) => match read()? {
            Some(observed) => Ok(BeginErase::Opened {
                epoch: observed.record.epoch,
                created_at: None,
            }),
            None => Ok(BeginErase::Propagating),
        },
        Err(_) => Err(BlossomError::MetadataError(
            "B2 CDN phase unavailable".into(),
        )),
    }
}

/// Propagation-aware [`begin_erase`] for phased vanish waves.
pub(crate) fn begin_erase_state(hash: &str) -> Result<BeginErase> {
    let hash = hash.to_ascii_lowercase();
    let key = phase_key(&hash)
        .ok_or_else(|| BlossomError::BadRequest("Invalid hash for B2 CDN phase".into()))?;
    let store = open_store()?;
    begin_erase_with_io(
        || observed_strict(&hash),
        |record| {
            store
                .build_insert()
                .mode(InsertMode::Add)
                .execute(&key, encode(record))
        },
        epoch_nonce,
    )
}

/// Open one physical attempt and return its epoch.
///
/// Idempotent for a hash that is already mid-attempt: the existing epoch is
/// returned so a retry continues the same attempt instead of orphaning a pending
/// final acknowledgement. A completed hash keeps its epoch and is never reopened.
pub(crate) fn begin_erase(hash: &str) -> Result<String> {
    match begin_erase_state(hash)? {
        BeginErase::Opened { epoch, .. } => Ok(epoch),
        BeginErase::Propagating => Err(BlossomError::MetadataError(
            "B2 CDN phase unavailable".into(),
        )),
    }
}

/// Record the bounded wave's outcome for the epoch that produced it.
///
/// Bound to `epoch`, so a late report from an older attempt cannot overwrite a
/// newer one. `Unknown` never overwrites a definite `Absent`.
pub(crate) fn record_physical(hash: &str, epoch: &str, outcome: Physical) -> Result<bool> {
    let hash = hash.to_ascii_lowercase();
    let Some(key) = phase_key(&hash) else {
        return Ok(false);
    };
    let store = open_store()?;
    let Some(observed) = lookup(&store, &key)? else {
        return Ok(false);
    };
    if observed.record.epoch != epoch || observed.record.complete {
        return Ok(false);
    }
    if observed.record.physical == Physical::Absent && outcome == Physical::Unknown {
        // Never downgrade proven absence to an unknown observation.
        return Ok(false);
    }
    if observed.record.physical == outcome {
        // Nothing changed, so a valid acknowledgement still describes this
        // exact physical state. Keep it.
        return Ok(false);
    }
    let updated = Record {
        physical: outcome,
        // A purge or intent that happened before this new observation does not
        // cover the new physical state. Require a fresh intent and purge.
        final_queued: false,
        final_acked: false,
        updated_at: now(),
        ..observed.record
    };
    match store
        .build_insert()
        .mode(InsertMode::Overwrite)
        .if_generation_match(observed.generation)
        .execute(&key, encode(&updated))
    {
        Ok(()) => Ok(true),
        Err(KVStoreError::ItemPreconditionFailed) => Ok(false),
        Err(_) => Err(BlossomError::MetadataError(
            "B2 CDN phase unavailable".into(),
        )),
    }
}

/// Record the bounded wave's outcome for `epoch` and, when the outcome leaves
/// `Physical::Pending`, durably enqueue a `Phase::Final` intent and set
/// `final_queued: true` in the same generation CAS write.
///
/// Avoiding a second edge KV read after writing the phase record prevents a
/// stale-read `Pending` lookup from leaving `final_queued: false` after the
/// intent was enqueued. The `Phase::Final` intent is durably committed *before*
/// `final_queued: true` is written, so a crash or commit failure can never
/// strand `final_queued: true` without a committed intent. If enqueueing fails,
/// the physical outcome is still recorded with `final_queued: false` so
/// `ensure_final_intent_by_stage` repairs the gap on retry without replaying
/// the physical wave. When the previous state was already `final_acked` (for
/// example, a retry after an acknowledged `Failed` wave), we first clear
/// `final_acked` with `final_queued: false` so a drain that reads the new record
/// cannot clear a new intent under the old `final_acked: true` flag, and let
/// `ensure_final_intent_by_stage` enqueue the fresh intent.
///
/// Returns `Ok(true)` when a `Phase::Final` intent was durably committed and
/// `final_queued: true` was written for this epoch.
pub(crate) fn record_physical_with_final_intent(
    hash: &str,
    epoch: &str,
    outcome: Physical,
) -> std::result::Result<bool, (crate::storage::VanishFinishStage, BlossomError)> {
    record_physical_with_final_intent_for_attempt(hash, epoch, outcome, None)
}

/// Bounded read-back delays (ms) when a 5-secret physical wave writes the
/// phase record before enqueueing and the immediate edge re-read still returns
/// the pre-write generation. Zero sleeps occur when the immediate re-read
/// already reflects the write.
const POST_WRITE_READBACK_DELAYS_MS: &[u64] = &[50, 150, 300];

/// Yield to the Fastly Compute host timer instead of busy-waiting when polling
/// for a just-written phase generation on a lagging edge POP.
fn wait_phase_interval(duration: Duration) -> Result<()> {
    let timeout_ms = u32::try_from(duration.as_millis()).unwrap_or(u32::MAX);
    if timeout_ms == 0 {
        return Ok(());
    }
    #[cfg(target_arch = "wasm32")]
    {
        let handles: [fastly_sys::AsyncItemHandle; 0] = [];
        let mut index = u32::MAX;
        // SAFETY: the empty slice pointer and output pointer remain valid for
        // this hostcall. `timeout_ms` is strictly positive (zero waits forever).
        let status = unsafe {
            fastly_sys::fastly_async_io::select(handles.as_ptr(), 0, timeout_ms, &mut index)
        };
        if status.is_err() || index != u32::MAX {
            return Err(BlossomError::MetadataError(
                "B2 CDN phase unavailable".into(),
            ));
        }
        Ok(())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::thread::sleep(duration);
        Ok(())
    }
}

/// Re-read the phase record after a successful CAS write until the generation
/// advances past `previous_generation` or the bounded delays expire.
fn read_back_after_write(
    mut read: impl FnMut() -> Result<Option<Observed>>,
    previous_generation: u64,
    delays_ms: &[u64],
    mut sleep: impl FnMut(Duration) -> Result<()>,
) -> Result<Option<Observed>> {
    let mut last = read()?;
    if last
        .as_ref()
        .is_some_and(|candidate| candidate.generation != previous_generation)
    {
        return Ok(last);
    }
    for &ms in delays_ms {
        sleep(Duration::from_millis(ms))?;
        last = read()?;
        if last
            .as_ref()
            .is_some_and(|candidate| candidate.generation != previous_generation)
        {
            return Ok(last);
        }
    }
    Ok(last)
}

/// [`record_physical_with_final_intent`], carrying whether `begin_erase_state`
/// just created `epoch` via `InsertMode::Add` in this same request.
///
/// An edge miss provides no generation for a safe primary write. Save the
/// result separately under the initial record's identity. Readers fold it
/// into that record only, keeping the primary generation for the next CAS.
pub(crate) fn record_physical_with_final_intent_for_attempt(
    hash: &str,
    epoch: &str,
    outcome: Physical,
    created_at: Option<u64>,
) -> std::result::Result<bool, (crate::storage::VanishFinishStage, BlossomError)> {
    use crate::storage::VanishFinishStage;
    let record = |error| (VanishFinishStage::PhaseRecord, error);
    let hash = hash.to_ascii_lowercase();
    let Some(key) = phase_key(&hash) else {
        return Ok(false);
    };
    let store = open_store().map_err(record)?;
    record_physical_with_final_intent_with_io(
        &hash,
        epoch,
        outcome,
        created_at.is_some(),
        POST_WRITE_READBACK_DELAYS_MS,
        wait_phase_interval,
        || observed_strict_with_store(&store, &key),
        || confirm_origin_for_key(&store, &key),
        || crate::b2_cdn_purge::enqueue_final_after_wave(&hash),
        |updated, generation| match generation {
            Some(generation) => store
                .build_insert()
                .mode(InsertMode::Overwrite)
                .if_generation_match(generation)
                .execute(&key, encode(updated)),
            None => {
                let Some(stamp) = created_at else {
                    return Err(KVStoreError::ItemPreconditionFailed);
                };
                store
                    .build_insert()
                    .mode(InsertMode::Add)
                    .execute(&outcome_key(&key, epoch, stamp), encode(updated))
            }
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn record_physical_with_final_intent_with_io(
    hash: &str,
    epoch: &str,
    outcome: Physical,
    newly_created: bool,
    readback_delays_ms: &[u64],
    mut sleep: impl FnMut(Duration) -> Result<()>,
    mut read: impl FnMut() -> Result<Option<Observed>>,
    confirm_origin: impl FnOnce() -> Result<OriginConfirm>,
    enqueue_final: impl FnOnce() -> Result<()>,
    mut write: impl FnMut(&Record, Option<u64>) -> std::result::Result<(), KVStoreError>,
) -> std::result::Result<bool, (crate::storage::VanishFinishStage, BlossomError)> {
    use crate::storage::VanishFinishStage;
    let record_err = |error| (VanishFinishStage::PhaseRecord, error);
    let intent_err = |error| (VanishFinishStage::FinalIntent, error);
    let observed = read().map_err(record_err)?;
    let Some(mut observed) = observed else {
        if !newly_created || outcome == Physical::Pending {
            return Ok(false);
        }
        if let Err(enqueue_error) = enqueue_final() {
            let fallback = Record {
                epoch: epoch.to_string(),
                physical: outcome,
                final_queued: false,
                final_acked: false,
                complete: false,
                updated_at: now(),
            };
            let _ = write(&fallback, None);
            return Err(intent_err(enqueue_error));
        }
        let updated = Record {
            epoch: epoch.to_string(),
            physical: outcome,
            final_queued: true,
            final_acked: false,
            complete: false,
            updated_at: now(),
        };
        return match write(&updated, None) {
            Ok(()) => Ok(true),
            Err(_) => Err(record_err(BlossomError::MetadataError(
                "B2 CDN phase unavailable".into(),
            ))),
        };
    };
    if observed.record.epoch != epoch || observed.record.complete {
        return Ok(false);
    }
    if observed.record.physical == Physical::Absent && outcome == Physical::Unknown {
        // Never downgrade proven absence to an unknown observation.
        return Ok(false);
    }
    let mut unchanged = observed.record.physical == outcome;
    if outcome == Physical::Pending {
        if unchanged {
            return Ok(false);
        }
        let updated = Record {
            physical: Physical::Pending,
            final_queued: false,
            final_acked: false,
            updated_at: now(),
            ..observed.record
        };
        return match write(&updated, Some(observed.generation)) {
            Ok(()) | Err(KVStoreError::ItemPreconditionFailed) => Ok(false),
            Err(_) => Err(record_err(BlossomError::MetadataError(
                "B2 CDN phase unavailable".into(),
            ))),
        };
    }
    if unchanged && (observed.record.final_queued || observed.record.final_acked) {
        // Nothing changed and a valid intent or acknowledgement already covers
        // this exact physical state. Keep it without duplicate enqueueing.
        return Ok(false);
    }

    // For an existing phase record, edge KV may serve a stale generation or
    // stale Pending state while KV origin already holds Absent + final_queued.
    // Confirm at origin before enqueueing a new committed purge intent so a
    // stale edge generation cannot accumulate duplicate intents on CAS failure.
    if !newly_created {
        match confirm_origin().map_err(record_err)? {
            OriginConfirm::Present(origin_obs) => {
                observed = origin_obs;
                if observed.record.epoch != epoch || observed.record.complete {
                    return Ok(false);
                }
                if observed.record.physical == Physical::Absent && outcome == Physical::Unknown {
                    return Ok(false);
                }
                unchanged = observed.record.physical == outcome;
                if unchanged && (observed.record.final_queued || observed.record.final_acked) {
                    return Ok(false);
                }
            }
            OriginConfirm::BudgetUnavailable if !observed.record.final_acked => {
                // The 5-secret Compute budget is already full (e.g. B2+FOS
                // physical wave). Prove the edge generation matches KV origin
                // with a CAS write BEFORE enqueueing: if edge is stale, CAS
                // rejects with zero duplicate intents. Only enqueue once the
                // post-write generation is observed (with bounded read-back
                // retries for brief in-request edge lag) so a lagging edge
                // cannot repeatedly enqueue intents that fail to mark
                // `final_queued: true`.
                let without_intent = Record {
                    physical: outcome,
                    final_queued: false,
                    final_acked: false,
                    updated_at: now(),
                    ..observed.record
                };
                match write(&without_intent, Some(observed.generation)) {
                    Ok(()) => {}
                    Err(KVStoreError::ItemPreconditionFailed) => return Ok(false),
                    Err(_) => {
                        return Err(record_err(BlossomError::MetadataError(
                            "B2 CDN phase unavailable".into(),
                        )));
                    }
                }
                let Some(fresh) = read_back_after_write(
                    &mut read,
                    observed.generation,
                    readback_delays_ms,
                    &mut sleep,
                )
                .map_err(record_err)?
                else {
                    return Ok(false);
                };
                if fresh.generation == observed.generation
                    || fresh.record.epoch != epoch
                    || fresh.record.physical != outcome
                    || fresh.record.complete
                    || fresh.record.final_queued
                    || fresh.record.final_acked
                {
                    return Ok(false);
                }
                enqueue_final().map_err(intent_err)?;
                let queued = Record {
                    final_queued: true,
                    updated_at: now(),
                    ..fresh.record
                };
                return Ok(write(&queued, Some(fresh.generation)).is_ok());
            }
            // Phase records are never deleted, so an origin 404 when edge holds
            // a record (or unconfigured origin, or a `final_acked` reset) falls
            // through to the normal edge CAS path.
            OriginConfirm::Absent
            | OriginConfirm::Unconfigured
            | OriginConfirm::BudgetUnavailable => {}
        }
    }

    if observed.record.final_acked {
        // Previous state was already acknowledged (e.g. Failed -> Absent).
        // Clear `final_acked` first so a concurrent drain cannot clear a newly
        // committed intent under the old `final_acked: true` flag; the caller's
        // `ensure_final_intent_by_stage` (or next retry) will queue the intent.
        let reset = Record {
            physical: outcome,
            final_queued: false,
            final_acked: false,
            updated_at: now(),
            ..observed.record
        };
        return match write(&reset, Some(observed.generation)) {
            Ok(()) | Err(KVStoreError::ItemPreconditionFailed) => Ok(false),
            Err(_) => Err(record_err(BlossomError::MetadataError(
                "B2 CDN phase unavailable".into(),
            ))),
        };
    }

    if let Err(enqueue_error) = enqueue_final() {
        if !unchanged {
            let fallback = Record {
                physical: outcome,
                final_queued: false,
                final_acked: false,
                updated_at: now(),
                ..observed.record
            };
            let _ = write(&fallback, Some(observed.generation));
        }
        return Err(intent_err(enqueue_error));
    }

    let updated = Record {
        physical: outcome,
        final_queued: true,
        final_acked: false,
        updated_at: now(),
        ..observed.record
    };
    match write(&updated, Some(observed.generation)) {
        Ok(()) => Ok(true),
        Err(KVStoreError::ItemPreconditionFailed) => {
            // The committed intent stays outstanding until a later attempt
            // records an outcome it can acknowledge.
            eprintln!(
                "[B2-CDN-PHASE] hash={} outcome not recorded after queueing final intent: phase changed",
                hash
            );
            Ok(false)
        }
        Err(_) => Err(record_err(BlossomError::MetadataError(
            "B2 CDN phase unavailable".into(),
        ))),
    }
}

/// Whether the drain should purge this hash's final phase.
///
/// The final purge runs when the physical outcome is definite — absent or
/// failed — because cached bytes must leave the CDN either way. An unknown
/// outcome stays pending for reconcile and does not purge.
pub(crate) fn final_purge_pending(hash: &str) -> Result<bool> {
    Ok(match observed(hash)? {
        None => false,
        Some(observed) => {
            // Every definite outcome purges cached bytes. `Unknown` purges too,
            // because a warm outer entry may still serve whatever the wave did;
            // it simply can never complete. `Pending` has not run yet.
            !observed.record.final_acked && observed.record.physical != Physical::Pending
        }
    })
}

/// Whether a final intent has been durably queued for this hash's epoch.
pub(crate) fn final_queued(hash: &str) -> Result<bool> {
    Ok(observed(hash)?.is_some_and(|observed| observed.record.final_queued))
}

/// How long a queued final purge may stay unacknowledged before a later request
/// queues another. The drain normally acknowledges within minutes. An intent can
/// be lost if a drain cleared it after a stale read, or while an older version
/// was still serving, and nothing else would ever finish that hash. Long enough
/// that an ordinary drain backlog does not queue duplicates.
const REQUEUE_FINAL_AFTER: Duration = Duration::from_secs(6 * 60 * 60);

/// Whether this record's queued final purge is overdue and needs a new intent.
fn final_intent_overdue(record: &Record) -> bool {
    record.final_queued
        && !record.final_acked
        && u128::from(now().saturating_sub(record.updated_at)) >= REQUEUE_FINAL_AFTER.as_nanos()
}

/// Record that a final intent was queued for the exact epoch.
///
/// A stale epoch is refused rather than reported as success.
fn mark_final_queued_observed(
    store: &KVStore,
    hash: &str,
    epoch: &str,
    generation: u64,
) -> Result<bool> {
    let Some(key) = phase_key(&hash.to_ascii_lowercase()) else {
        return Ok(false);
    };
    // Bind to the generation captured BEFORE the enqueue. A physical change or
    // a newer attempt during the enqueue makes this false, so a newer state is
    // never marked queued by an older intent.
    let matches_capture = |obs: &Observed| {
        obs.generation == generation
            && obs.record.epoch == epoch
            && !(obs.record.final_queued && !final_intent_overdue(&obs.record))
    };
    let observed = match lookup(store, &key)? {
        Some(obs) if matches_capture(&obs) => obs,
        _ => match confirm_origin_for_key(store, &key)? {
            OriginConfirm::Present(origin_obs) if matches_capture(&origin_obs) => origin_obs,
            _ => return Ok(false),
        },
    };
    let updated = Record {
        final_queued: true,
        updated_at: now(),
        ..observed.record
    };
    match store
        .build_insert()
        .mode(InsertMode::Overwrite)
        .if_generation_match(observed.generation)
        .execute(&key, encode(&updated))
    {
        Ok(()) => Ok(true),
        Err(KVStoreError::ItemPreconditionFailed) => Ok(false),
        Err(_) => Err(BlossomError::MetadataError(
            "B2 CDN phase unavailable".into(),
        )),
    }
}

/// Ensure a durable final purge intent exists for this hash, independent of
/// whether the physical wave runs on this request.
///
/// This repairs the crash gap where the physical outcome was recorded but the
/// intent was never queued: the next request must still enqueue, even though
/// `needs_physical` is now false. Idempotent through the durable `final_queued`
/// flag until [`REQUEUE_FINAL_AFTER`] passes without an acknowledgement, when it
/// queues a replacement for a lost intent. Returns `true` when an intent is
/// durably queued.
pub(crate) fn ensure_final_intent(hash: &str) -> Result<bool> {
    ensure_final_intent_by_stage(hash).map_err(|(_, error)| error)
}

fn ensure_final_intent_by_stage_with_origin(
    hash: &str,
    allow_origin: bool,
) -> std::result::Result<bool, (crate::storage::VanishFinishStage, BlossomError)> {
    use crate::storage::VanishFinishStage;
    let record = |error| (VanishFinishStage::PhaseRecord, error);
    let hash = hash.to_ascii_lowercase();
    let Some(key) = phase_key(&hash) else {
        return Ok(false);
    };
    let store = open_store().map_err(record)?;
    let edge = lookup(&store, &key).map_err(record)?;
    if edge
        .as_ref()
        .is_some_and(|obs| obs.record.final_queued && !final_intent_overdue(&obs.record))
    {
        return Ok(true);
    }
    let (observed, origin_confirmed) = if allow_origin {
        match confirm_origin_for_key(&store, &key).map_err(record)? {
            OriginConfirm::Present(origin_obs) => (origin_obs, true),
            OriginConfirm::Absent
            | OriginConfirm::Unconfigured
            | OriginConfirm::BudgetUnavailable => match edge {
                Some(obs) => (obs, false),
                None => return Ok(false),
            },
        }
    } else {
        match edge {
            Some(obs) => (obs, false),
            None => return Ok(false),
        }
    };
    if observed.record.final_queued && !final_intent_overdue(&observed.record) {
        return Ok(true);
    }
    if observed.record.physical == Physical::Pending {
        // Nothing physical has happened yet; this request's wave will decide.
        return Ok(false);
    }
    // Capture the exact state the intent is for, then bind the queued CAS to
    // that generation. When the record was not confirmed at KV origin (e.g.
    // unconfigured origin or 5-secret B2 budget), prove the edge generation is
    // current with a CAS write BEFORE enqueueing so a stale edge record
    // (`Absent, final_queued: false`) cannot enqueue duplicate intents on
    // repeated `ItemPreconditionFailed`.
    let epoch = observed.record.epoch.clone();
    let generation = if origin_confirmed {
        observed.generation
    } else {
        match store
            .build_insert()
            .mode(InsertMode::Overwrite)
            .if_generation_match(observed.generation)
            .execute(&key, encode(&observed.record))
        {
            Ok(()) => {}
            Err(KVStoreError::ItemPreconditionFailed) => return Ok(false),
            Err(_) => {
                return Err(record(BlossomError::MetadataError(
                    "B2 CDN phase unavailable".into(),
                )));
            }
        }
        // Re-read the generation produced by the probe CAS so
        // `mark_final_queued_observed` binds to the exact post-probe state.
        // Only accept a re-read whose generation advanced past the pre-probe
        // generation and whose record still matches what we probed; if edge
        // lags its own write, confirm the post-probe generation at KV origin
        // before enqueueing, and fail closed (no enqueue) if neither sees it.
        let is_post_probe = |candidate: &Observed| {
            candidate.generation != observed.generation && candidate.record == observed.record
        };
        match lookup(&store, &key).map_err(record)? {
            Some(probed) if is_post_probe(&probed) => probed.generation,
            _ => match confirm_origin_for_key(&store, &key).map_err(record)? {
                OriginConfirm::Present(origin_obs) if is_post_probe(&origin_obs) => {
                    origin_obs.generation
                }
                _ => return Ok(false),
            },
        }
    };
    crate::b2_cdn_purge::enqueue_final_after_wave(&hash)
        .map_err(|error| (VanishFinishStage::FinalIntent, error))?;
    mark_final_queued_observed(&store, &hash, &epoch, generation).map_err(record)
}

/// [`ensure_final_intent`], reporting whether a failure came from the phase
/// record (open, read, or mark queued) or from enqueueing the intent itself.
pub(crate) fn ensure_final_intent_by_stage(
    hash: &str,
) -> std::result::Result<bool, (crate::storage::VanishFinishStage, BlossomError)> {
    ensure_final_intent_by_stage_with_origin(
        hash,
        crate::storage::can_read_kv_origin_before_vanish_physical(),
    )
}

/// Whether the final purge for this hash is acknowledged. Used by the drain to
/// decide whether it already handled this epoch.
pub(crate) fn final_acked(hash: &str) -> Result<bool> {
    Ok(observed(hash)?.is_some_and(|observed| observed.record.final_acked))
}

/// Whether this hash's bytes are proven absent, regardless of purge state.
pub(crate) fn physical_absent(hash: &str) -> Result<bool> {
    Ok(observed(hash)?.is_some_and(|observed| observed.record.physical == Physical::Absent))
}

/// Mark the final phase purged and acknowledged for the exact epoch.
///
/// Called only after a checked purge succeeded. Bound to the epoch so a stale
/// acknowledgement cannot advance a newer attempt.
pub(crate) fn mark_final_purged(store: &KVStore, hash: &str, epoch: &str) -> Result<bool> {
    let hash = hash.to_ascii_lowercase();
    let Some(key) = phase_key(&hash) else {
        return Ok(false);
    };
    let Some(observed) = lookup(store, &key)? else {
        return Ok(false);
    };
    if observed.record.epoch != epoch
        || observed.record.final_acked
        || !observed.record.final_queued
        || !matches!(observed.record.physical, Physical::Absent | Physical::Failed)
    {
        return Ok(false);
    }
    let updated = Record {
        final_acked: true,
        updated_at: now(),
        ..observed.record
    };
    match store
        .build_insert()
        .mode(InsertMode::Overwrite)
        .if_generation_match(observed.generation)
        .execute(&key, encode(&updated))
    {
        Ok(()) => Ok(true),
        Err(KVStoreError::ItemPreconditionFailed) => Ok(false),
        Err(_) => Err(BlossomError::MetadataError(
            "B2 CDN phase unavailable".into(),
        )),
    }
}

fn record_is_complete_ready(record: &Record) -> bool {
    record.complete || (record.physical == Physical::Absent && record.final_acked)
}

fn complete_ready_with_origin(hash: &str, allow_origin: bool) -> Result<bool> {
    let Some(key) = phase_key(&hash.to_ascii_lowercase()) else {
        return Err(BlossomError::BadRequest("Invalid hash for B2 CDN phase".into()));
    };
    let store = open_store()?;
    if observed_strict_with_store(&store, &key)?
        .is_some_and(|observed| record_is_complete_ready(&observed.record))
    {
        return Ok(true);
    }
    if !allow_origin {
        return Ok(false);
    }
    Ok(match confirm_origin_for_key(&store, &key)? {
        OriginConfirm::Present(origin_obs) => record_is_complete_ready(&origin_obs.record),
        OriginConfirm::Unconfigured | OriginConfirm::BudgetUnavailable | OriginConfirm::Absent => {
            false
        }
    })
}

/// Whether erasure for this hash may be reported complete.
///
/// True only when the bytes are proven absent and the final purge is
/// acknowledged. A completed record stays true; a failed physical wave can never
/// become true.
pub(crate) fn complete_ready(hash: &str) -> Result<bool> {
    complete_ready_with_origin(
        hash,
        crate::storage::can_read_kv_origin_before_vanish_physical(),
    )
}

/// Pipelined batch check of [`complete_ready`] using async edge KV lookups.
///
/// Missing, invalid, oversized, or unreadable records yield `false`, matching
/// `complete_ready(hash).unwrap_or(false)`.
pub(crate) fn complete_ready_batch(hashes: &[String]) -> Vec<bool> {
    if hashes.is_empty() {
        return Vec::new();
    }
    let mut ready = vec![false; hashes.len()];
    let Ok(store) = open_store() else {
        return ready;
    };
    let mut pending = Vec::with_capacity(hashes.len());
    for (idx, hash) in hashes.iter().enumerate() {
        let Some(key) = phase_key(&hash.to_ascii_lowercase()) else {
            continue;
        };
        if let Ok(handle) = store.build_lookup().execute_async(&key) {
            pending.push((idx, handle));
        }
    }
    for (idx, handle) in pending {
        if let Ok(mut response) = store.pending_lookup_wait(handle) {
            let body = response.take_body_bytes();
            if body.len() <= MAX_RECORD_BYTES {
                if let Ok(value) = std::str::from_utf8(&body) {
                    if let Some(record) = parse(value) {
                        ready[idx] = record_is_complete_ready(&record);
                    }
                }
            }
        }
    }
    ready
}

/// Mark a fully purged, physically absent hash complete. Idempotent.
pub(crate) fn mark_complete(hash: &str) -> Result<bool> {
    let hash = hash.to_ascii_lowercase();
    let Some(key) = phase_key(&hash) else {
        return Ok(false);
    };
    let store = open_store()?;
    let write_complete = |observed: Observed| -> std::result::Result<bool, KVStoreError> {
        let updated = Record {
            complete: true,
            updated_at: now(),
            ..observed.record
        };
        store
            .build_insert()
            .mode(InsertMode::Overwrite)
            .if_generation_match(observed.generation)
            .execute(&key, encode(&updated))
            .map(|()| true)
    };
    if let Some(observed) = lookup(&store, &key)? {
        if observed.record.complete {
            return Ok(true);
        }
        if observed.record.physical == Physical::Absent && observed.record.final_acked {
            match write_complete(observed) {
                Ok(done) => return Ok(done),
                Err(KVStoreError::ItemPreconditionFailed) => {}
                Err(_) => {
                    return Err(BlossomError::MetadataError(
                        "B2 CDN phase unavailable".into(),
                    ))
                }
            }
        }
    }
    if !crate::storage::can_read_kv_origin_before_vanish_physical() {
        return Ok(false);
    }
    let OriginConfirm::Present(origin_obs) = confirm_origin_for_key(&store, &key)? else {
        return Ok(false);
    };
    if origin_obs.record.complete {
        return Ok(true);
    }
    if origin_obs.record.physical != Physical::Absent || !origin_obs.record.final_acked {
        return Ok(false);
    }
    match write_complete(origin_obs) {
        Ok(done) => Ok(done),
        Err(KVStoreError::ItemPreconditionFailed) => Ok(false),
        Err(_) => Err(BlossomError::MetadataError(
            "B2 CDN phase unavailable".into(),
        )),
    }
}

/// Read the record's physical outcome for operator reporting.
pub(crate) fn physical_state(hash: &str) -> Result<Option<Physical>> {
    Ok(observed(hash)?.map(|observed| observed.record.physical))
}

#[cfg(test)]
fn key_for(hash: &str) -> Option<String> {
    phase_key(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const EPOCH: &str = "0123456789abcdef0123456789abcdef";

    fn record() -> Record {
        Record {
            epoch: EPOCH.into(),
            physical: Physical::Pending,
            final_queued: false,
            final_acked: false,
            complete: false,
            updated_at: 7,
        }
    }

    #[test]
    fn record_round_trips_and_rejects_incoherent_completion() {
        assert_eq!(parse(&encode(&record())), Some(record()));
        for physical in [
            Physical::Pending,
            Physical::Absent,
            Physical::Failed,
            Physical::Unknown,
        ] {
            let value = Record {
                physical,
                ..record()
            };
            assert_eq!(parse(&encode(&value)), Some(value));
        }
        // complete without ack, or without absence, is incoherent.
        for bad in [
            Record { complete: true, ..record() },
            Record {
                complete: true,
                final_queued: true,
                final_acked: true,
                physical: Physical::Failed,
                ..record()
            },
            Record {
                complete: true,
                final_queued: true,
                final_acked: true,
                physical: Physical::Pending,
                ..record()
            },
        ] {
            assert_eq!(parse(&encode(&bad)), None, "{bad:?}");
        }
    }

    #[test]
    fn foreign_or_future_records_are_unreadable_not_reinterpreted() {
        let value: serde_json::Value = serde_json::from_str(&encode(&record())).unwrap();
        let mut future = value.clone();
        future["version"] = serde_json::json!(2);
        let mut extra = value.clone();
        extra["owner"] = serde_json::json!("someone");
        let mut bad_epoch = value.clone();
        bad_epoch["epoch"] = serde_json::json!("abcd");
        let mut bad_physical = value.clone();
        bad_physical["physical"] = serde_json::json!("invented");
        for candidate in [
            future.to_string(),
            extra.to_string(),
            bad_epoch.to_string(),
            bad_physical.to_string(),
            "null".into(),
            "[]".into(),
            "{".into(),
            "x".repeat(MAX_RECORD_BYTES + 1),
        ] {
            assert_eq!(parse(&candidate), None, "{candidate}");
        }
    }

    #[test]
    fn keys_require_a_lowercase_original_hash() {
        assert_eq!(key_for(HASH), Some(format!("b2-cdn-phase:v1:{HASH}")));
        assert_eq!(hash_from_key(&format!("b2-cdn-phase:v1:{HASH}")), Some(HASH));
        for bad in [HASH.to_uppercase(), "a".repeat(63), "a".repeat(65), String::new()] {
            assert_eq!(key_for(&bad), None, "{bad}");
        }
    }

    /// Real KV state machine, including the exact order the vanish flow uses.
    /// Runs under scripts/run-b2-cdn-phase-tests.py.
    mod storage {
        use super::*;

        fn store() -> KVStore {
            open_store().expect("fixture store")
        }

        fn reset_all() {
            let store = store();
            loop {
                let Ok(page) = store.build_list().limit(100).prefix("b2-cdn-phase").execute()
                else {
                    return;
                };
                let keys: Vec<String> = page.keys().to_vec();
                if keys.is_empty() {
                    break;
                }
                for key in keys {
                    let _ = store.build_delete().execute(&key);
                }
            }
        }

        /// Mirrors `execute_vanish`: open the attempt, run the wave, record the
        /// outcome, then require the final acknowledgement before completion.
        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn main_flow_absent_requires_final_ack_before_completion() {
            reset_all();
            let hash = "d1".repeat(32);
            assert!(needs_physical(&hash).unwrap());
            let attempt = begin_erase(&hash).unwrap();
            assert_eq!(epoch(&hash).unwrap(), Some(attempt.clone()));

            // Physical wave confirms absence.
            assert!(record_physical(&hash, &attempt, Physical::Absent).unwrap());
            assert!(physical_absent(&hash).unwrap());
            assert!(final_purge_pending(&hash).unwrap());
            // Bytes gone is not completion: the final purge has not acked.
            assert!(!complete_ready(&hash).unwrap());

            // The drain queues the intent after the definite outcome, then
            // purges and acknowledges the exact epoch.
            assert!(ensure_final_intent(&hash).unwrap());
            assert!(mark_final_purged(&store(), &hash, &attempt).unwrap());
            assert!(complete_ready(&hash).unwrap());
            assert!(mark_complete(&hash).unwrap());
            // Completed hash never replays its physical erase.
            assert!(!needs_physical(&hash).unwrap());
            assert!(complete_ready(&hash).unwrap(), "Complete must read as ready");
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn main_flow_failed_physical_purges_but_never_completes() {
            reset_all();
            let hash = "d2".repeat(32);
            let epoch = begin_erase(&hash).unwrap();
            assert!(record_physical(&hash, &epoch, Physical::Failed).unwrap());
            // Failed still needs a purge so cached bytes leave the CDN.
            assert!(final_purge_pending(&hash).unwrap());
            assert!(ensure_final_intent(&hash).unwrap());
            assert!(mark_final_purged(&store(), &hash, &epoch).unwrap());
            // But a failed wave can never be complete.
            assert!(!complete_ready(&hash).unwrap());
            assert!(!mark_complete(&hash).unwrap());
            // A retry may run the physical wave again.
            assert!(needs_physical(&hash).unwrap());
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn main_flow_unknown_stays_pending_without_purging() {
            reset_all();
            let hash = "d3".repeat(32);
            let epoch = begin_erase(&hash).unwrap();
            assert!(record_physical(&hash, &epoch, Physical::Unknown).unwrap());
            assert_eq!(physical_state(&hash).unwrap(), Some(Physical::Unknown));
            // Unknown must not replay the destructive wave, but its cached bytes
            // must still be purged; it simply can never complete.
            assert!(!needs_physical(&hash).unwrap());
            assert!(final_purge_pending(&hash).unwrap());
            assert!(!complete_ready(&hash).unwrap());
            // A later definite observation resolves it.
            assert!(record_physical(&hash, &epoch, Physical::Absent).unwrap());
            assert!(final_purge_pending(&hash).unwrap());
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn a_stale_epoch_ack_cannot_advance_a_newer_attempt() {
            reset_all();
            let hash = "d4".repeat(32);
            let old_epoch = begin_erase(&hash).unwrap();
            record_physical(&hash, &old_epoch, Physical::Absent).unwrap();
            // A fresh attempt for the same hash reuses the epoch while the record
            // exists, so simulate a *different* epoch arriving late by using a
            // bogus one; it must be refused.
            assert!(!mark_final_purged(&store(), &hash, &"f".repeat(32)).unwrap());
            assert!(!complete_ready(&hash).unwrap());
            assert!(ensure_final_intent(&hash).unwrap());
            assert!(mark_final_purged(&store(), &hash, &old_epoch).unwrap());
            assert!(complete_ready(&hash).unwrap());
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn unknown_never_downgrades_proven_absence() {
            reset_all();
            let hash = "d5".repeat(32);
            let epoch = begin_erase(&hash).unwrap();
            record_physical(&hash, &epoch, Physical::Absent).unwrap();
            assert!(!record_physical(&hash, &epoch, Physical::Unknown).unwrap());
            assert_eq!(physical_state(&hash).unwrap(), Some(Physical::Absent));
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn a_completed_hash_is_not_reopened_by_begin_erase() {
            reset_all();
            let hash = "d6".repeat(32);
            let epoch = begin_erase(&hash).unwrap();
            record_physical(&hash, &epoch, Physical::Absent).unwrap();
            ensure_final_intent(&hash).unwrap();
            mark_final_purged(&store(), &hash, &epoch).unwrap();
            mark_complete(&hash).unwrap();
            // A third request must not reopen the attempt or replay physical.
            assert_eq!(begin_erase(&hash).unwrap(), epoch);
            assert!(!needs_physical(&hash).unwrap());
            assert!(!record_physical(&hash, &epoch, Physical::Unknown).unwrap());
            assert!(complete_ready(&hash).unwrap());
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn a_failed_final_purge_leaves_final_pending_retryable() {
            reset_all();
            let hash = "d7".repeat(32);
            let epoch = begin_erase(&hash).unwrap();
            record_physical(&hash, &epoch, Physical::Absent).unwrap();
            // Purge callback failed, so the drain never acked.
            assert!(ensure_final_intent(&hash).unwrap());
            assert!(final_purge_pending(&hash).unwrap());
            assert!(!final_acked(&hash).unwrap());
            assert!(!complete_ready(&hash).unwrap());
            assert!(mark_final_purged(&store(), &hash, &epoch).unwrap());
            assert!(complete_ready(&hash).unwrap());
            reset_all();
        }

        /// The real vanish sequence through the storage seam, not a state model:
        /// first request runs the wave, second request must not replay it, and
        /// completion only appears after the final purge is acknowledged.
        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn the_real_vanish_sequence_does_not_replay_the_physical_wave() {
            use std::cell::Cell;
            use crate::storage::{vanish_attempt_for_test, vanish_complete};

            reset_all();
            let hash = "e1".repeat(32);
            let waves = Cell::new(0u32);
            let wave = |hashes: &[String]| -> std::collections::HashSet<String> {
                waves.set(waves.get() + 1);
                assert_eq!(hashes, [hash.clone()]);
                std::collections::HashSet::new()
            };

            // Request 1: opens the attempt and runs the wave.
            let (ran, complete) = vanish_attempt_for_test(&hash, wave);
            assert!(ran, "first request must run the physical wave");
            assert_eq!(waves.get(), 1);
            assert!(!complete, "no final ack yet, so not complete");
            assert!(final_purge_pending(&hash).unwrap());

            // Request 2 before the drain: absence is recorded, so the wave must
            // not replay. Still not complete.
            let (ran, complete) = vanish_attempt_for_test(&hash, wave);
            assert!(!ran, "a second request must not replay the physical wave");
            assert_eq!(waves.get(), 1, "the wave ran exactly once");
            assert!(!complete);

            // The drain queues the intent, purges, and acknowledges.
            assert!(ensure_final_intent(&hash).unwrap());
            let epoch = epoch(&hash).unwrap().expect("attempt epoch");
            assert!(mark_final_purged(&store(), &hash, &epoch).unwrap());

            // Request 3: complete, and still no replay.
            let (ran, complete) = vanish_attempt_for_test(&hash, wave);
            assert!(!ran, "a completed hash must never replay its erase");
            assert_eq!(waves.get(), 1);
            assert!(complete, "final ack plus absence is completion");
            assert!(vanish_complete(&hash));
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn a_failed_wave_is_retried_on_the_next_request() {
            use std::cell::Cell;
            use crate::storage::vanish_attempt_for_test;

            reset_all();
            let hash = "e2".repeat(32);
            let waves = Cell::new(0u32);
            let failing = |hashes: &[String]| -> std::collections::HashSet<String> {
                waves.set(waves.get() + 1);
                hashes.iter().cloned().collect()
            };
            let (ran, complete) = vanish_attempt_for_test(&hash, failing);
            assert!(ran);
            assert!(!complete, "a provider failure can never complete");
            assert_eq!(physical_state(&hash).unwrap(), Some(Physical::Failed));
            // Failure still queues a purge so cached bytes leave the CDN.
            assert!(final_purge_pending(&hash).unwrap());

            // A later request may run the wave again.
            let ok = |_: &[String]| std::collections::HashSet::new();
            let (ran, complete) = vanish_attempt_for_test(&hash, ok);
            assert!(ran, "a failed wave may be retried");
            assert_eq!(waves.get(), 1, "the failing wave ran once; retry is separate");
            assert_eq!(physical_state(&hash).unwrap(), Some(Physical::Absent));
            assert!(!complete);
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn unknown_never_replays_physical_but_still_purges() {
            reset_all();
            let hash = "f1".repeat(32);
            let epoch = begin_erase(&hash).unwrap();
            record_physical(&hash, &epoch, Physical::Unknown).unwrap();
            // An uncertain outcome must not blindly replay the destructive wave.
            assert!(!needs_physical(&hash).unwrap(), "Unknown must not re-run the wave");
            // But cached bytes must still leave the CDN.
            assert!(final_purge_pending(&hash).unwrap());
            assert!(!complete_ready(&hash).unwrap());
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn a_changed_physical_outcome_invalidates_the_previous_ack() {
            reset_all();
            let hash = "f2".repeat(32);
            let epoch = begin_erase(&hash).unwrap();
            // Failed, intent queued, purged, acked.
            record_physical(&hash, &epoch, Physical::Failed).unwrap();
            assert!(ensure_final_intent(&hash).unwrap());
            assert!(mark_final_purged(&store(), &hash, &epoch).unwrap());
            assert!(final_acked(&hash).unwrap());
            assert!(!complete_ready(&hash).unwrap(), "failed can never complete");
            // Retry observes absence. The old ack predates this physical state,
            // so it must not satisfy completion; a fresh purge is required.
            record_physical(&hash, &epoch, Physical::Absent).unwrap();
            assert!(
                !final_acked(&hash).unwrap(),
                "ack from before the new outcome must be cleared"
            );
            assert!(final_purge_pending(&hash).unwrap());
            assert!(!complete_ready(&hash).unwrap());
            assert!(ensure_final_intent(&hash).unwrap());
            assert!(mark_final_purged(&store(), &hash, &epoch).unwrap());
            assert!(complete_ready(&hash).unwrap());
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn a_same_outcome_report_keeps_a_valid_ack() {
            reset_all();
            let hash = "f3".repeat(32);
            let epoch = begin_erase(&hash).unwrap();
            record_physical(&hash, &epoch, Physical::Absent).unwrap();
            assert!(ensure_final_intent(&hash).unwrap());
            assert!(mark_final_purged(&store(), &hash, &epoch).unwrap());
            // A repeated identical observation must not force a second purge.
            assert!(!record_physical(&hash, &epoch, Physical::Absent).unwrap());
            assert!(final_acked(&hash).unwrap());
            assert!(complete_ready(&hash).unwrap());
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn a_crash_between_absent_and_enqueue_is_repaired_on_retry() {
            reset_all();
            let hash = "f4".repeat(32);
            let epoch = begin_erase(&hash).unwrap();
            // Physical recorded Absent, then the process died before enqueue.
            record_physical(&hash, &epoch, Physical::Absent).unwrap();
            assert!(!final_queued(&hash).unwrap());
            // The next request sees needs_physical == false, so the wave will not
            // run; ensure_final_intent must still queue the intent.
            assert!(!needs_physical(&hash).unwrap());
            assert!(ensure_final_intent(&hash).unwrap());
            assert!(final_queued(&hash).unwrap());
            assert!(final_purge_pending(&hash).unwrap());
            // Idempotent on a further request.
            assert!(ensure_final_intent(&hash).unwrap());
            assert!(mark_final_purged(&store(), &hash, &epoch).unwrap());
            assert!(complete_ready(&hash).unwrap());
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn finishing_a_vanish_wave_arms_the_final_purge_without_a_follow_up_read() {
            use crate::storage::{finish_vanish_phase_by_stage, vanish_complete};
            use std::collections::HashSet;

            reset_all();
            let hash = "a8".repeat(32);
            let none = HashSet::new();
            // The call account erasure makes, with no ensure_final_intent after
            // it, because that read can lag the write it follows.
            let epoch = begin_erase(&hash).unwrap();
            assert!(finish_vanish_phase_by_stage(&hash, &epoch, &none, &none).unwrap());
            assert!(physical_absent(&hash).unwrap());
            assert!(final_queued(&hash).unwrap());
            assert!(mark_final_purged(&store(), &hash, &epoch).unwrap());
            assert!(vanish_complete(&hash));
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn a_lost_final_intent_is_queued_again_once_overdue() {
            reset_all();
            let hash = "a7".repeat(32);
            let epoch = begin_erase(&hash).unwrap();
            assert!(record_physical_with_final_intent(&hash, &epoch, Physical::Absent).unwrap());
            // Rewrite the record as if it was last updated this long ago.
            let age = |by: Duration, final_acked: bool| {
                let current = observed(&hash).unwrap().unwrap().record;
                let record = Record {
                    final_acked,
                    updated_at: now() - by.as_nanos() as u64,
                    ..current
                };
                store()
                    .build_insert()
                    .mode(InsertMode::Overwrite)
                    .execute(&phase_key(&hash).unwrap(), encode(&record))
                    .unwrap();
            };
            // Enqueueing fails here, so success means none was attempted.
            let ensure_without_enqueue = || {
                crate::b2_cdn_purge::fail_enqueue_for_test(true);
                let result = ensure_final_intent(&hash);
                crate::b2_cdn_purge::fail_enqueue_for_test(false);
                result
            };

            age(REQUEUE_FINAL_AFTER - Duration::from_secs(60), false);
            assert!(ensure_without_enqueue().unwrap(), "a recent intent is trusted");

            age(REQUEUE_FINAL_AFTER, false);
            assert!(ensure_without_enqueue().is_err(), "an overdue one is replaced");
            assert!(ensure_final_intent(&hash).unwrap());
            assert!(ensure_without_enqueue().unwrap(), "the replacement restarts the wait");
            assert!(mark_final_purged(&store(), &hash, &epoch).unwrap());

            age(REQUEUE_FINAL_AFTER, true);
            assert!(ensure_without_enqueue().unwrap(), "an acknowledged purge is done");
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn a_queued_intent_is_required_before_an_ack_counts() {
            reset_all();
            let hash = "f5".repeat(32);
            let epoch = begin_erase(&hash).unwrap();
            record_physical(&hash, &epoch, Physical::Absent).unwrap();
            // No intent queued yet: an ack must not advance the record.
            assert!(!mark_final_purged(&store(), &hash, &epoch).unwrap());
            assert!(ensure_final_intent(&hash).unwrap());
            assert!(mark_final_purged(&store(), &hash, &epoch).unwrap());
            assert!(complete_ready(&hash).unwrap());
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn ensure_final_intent_never_marks_a_newer_physical_state_queued() {
            reset_all();
            let hash = "f7".repeat(32);
            let epoch = begin_erase(&hash).unwrap();
            // Old state: Absent. The request captures it, then enqueues.
            record_physical(&hash, &epoch, Physical::Absent).unwrap();
            let captured = observed(&hash).unwrap().unwrap();

            // Between the capture and the queued CAS, a retry reports a NEW
            // physical state with the same epoch. The old intent does not cover
            // it, so the queued CAS must not set the new state as queued.
            record_physical(&hash, &epoch, Physical::Failed).unwrap();
            let marked = mark_final_queued_observed(
                &store(),
                &hash,
                &captured.record.epoch,
                captured.generation,
            )
            .unwrap();
            assert!(
                !marked,
                "a stale generation must not mark a newer physical state queued"
            );
            assert!(!final_queued(&hash).unwrap());
            // And the new state remains purgeable once its own intent lands.
            assert!(final_purge_pending(&hash).unwrap());
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn a_captured_generation_still_marks_the_same_state_queued() {
            reset_all();
            let hash = "f8".repeat(32);
            let epoch = begin_erase(&hash).unwrap();
            record_physical(&hash, &epoch, Physical::Absent).unwrap();
            let captured = observed(&hash).unwrap().unwrap();
            assert!(
                mark_final_queued_observed(
                    &store(),
                    &hash,
                    &captured.record.epoch,
                    captured.generation
                )
                .unwrap()
            );
            assert!(final_queued(&hash).unwrap());
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn ensure_final_intent_does_nothing_before_the_wave() {
            reset_all();
            let hash = "f6".repeat(32);
            begin_erase(&hash).unwrap();
            assert!(!ensure_final_intent(&hash).unwrap());
            assert!(!final_queued(&hash).unwrap());
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn two_concurrent_begin_erase_calls_share_one_epoch() {
            reset_all();
            let hash = "d8".repeat(32);
            let first = begin_erase(&hash).unwrap();
            let second = begin_erase(&hash).unwrap();
            assert_eq!(first, second, "one attempt per unfinished hash");
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn record_physical_with_final_intent_sets_final_queued_and_enqueues_once() {
            reset_all();
            let store = store();
            let count_intents = |hash: &str| -> usize {
                store
                    .build_list()
                    .limit(100)
                    .prefix(&format!("b2-cdn-purge:v1:{hash}:"))
                    .execute()
                    .unwrap()
                    .keys()
                    .len()
            };

            let hash = "f9".repeat(32);
            let epoch = begin_erase(&hash).unwrap();
            assert!(record_physical_with_final_intent(&hash, &epoch, Physical::Absent).unwrap());
            assert!(physical_absent(&hash).unwrap());
            assert!(
                final_queued(&hash).unwrap(),
                "final_queued must be durable without a follow-up ensure_final_intent read"
            );
            assert_eq!(count_intents(&hash), 1, "exactly one final intent enqueued");

            // Calling ensure_final_intent afterwards is a no-op and must not duplicate.
            assert!(ensure_final_intent(&hash).unwrap());
            assert_eq!(count_intents(&hash), 1, "no duplicate intent on ensure_final_intent");

            // First drain pass captures a Ready token and acknowledges immediately.
            let PurgeTokenState::Ready(token) = purge_token(&hash).unwrap() else {
                panic!("expected Ready purge token after record_physical_with_final_intent");
            };
            assert!(mark_final_purged_observed(&store, &token).unwrap());
            assert!(complete_ready(&hash).unwrap());

            // Failed physical wave also sets final_queued: true without marking complete.
            let failed_hash = "fa".repeat(32);
            let failed_epoch = begin_erase(&failed_hash).unwrap();
            assert!(
                record_physical_with_final_intent(&failed_hash, &failed_epoch, Physical::Failed)
                    .unwrap()
            );
            assert!(final_queued(&failed_hash).unwrap());
            let PurgeTokenState::Ready(failed_token) = purge_token(&failed_hash).unwrap() else {
                panic!("expected Ready purge token for Failed wave");
            };
            assert!(mark_final_purged_observed(&store, &failed_token).unwrap());
            assert!(!complete_ready(&failed_hash).unwrap());

            for key in store
                .build_list()
                .limit(100)
                .prefix("b2-cdn-purge:")
                .execute()
                .unwrap()
                .keys()
            {
                let _ = store.build_delete().execute(key);
            }
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn prepare_failure_still_records_physical_and_recovers_on_retry() {
            reset_all();
            let store = store();
            let hash = "fb".repeat(32);
            let epoch = begin_erase(&hash).unwrap();

            crate::b2_cdn_purge::fail_enqueue_for_test(true);
            let result = record_physical_with_final_intent(&hash, &epoch, Physical::Absent);
            crate::b2_cdn_purge::fail_enqueue_for_test(false);

            assert!(matches!(
                result,
                Err((crate::storage::VanishFinishStage::FinalIntent, _))
            ));
            assert!(physical_absent(&hash).unwrap());
            assert!(!final_queued(&hash).unwrap());
            assert!(!needs_physical(&hash).unwrap());

            // Retry repairs the crash/failure gap without replaying physical erasure.
            assert!(ensure_final_intent_by_stage(&hash).unwrap());
            assert!(final_queued(&hash).unwrap());
            let PurgeTokenState::Ready(token) = purge_token(&hash).unwrap() else {
                panic!("expected Ready purge token after crash-gap repair");
            };
            assert!(mark_final_purged_observed(&store, &token).unwrap());
            assert!(complete_ready(&hash).unwrap());

            for key in store
                .build_list()
                .limit(100)
                .prefix("b2-cdn-purge:")
                .execute()
                .unwrap()
                .keys()
            {
                let _ = store.build_delete().execute(key);
            }
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn commit_failure_leaves_final_queued_false_and_recovers_on_retry() {
            reset_all();
            let store = store();
            let hash = "fd".repeat(32);
            let epoch = begin_erase(&hash).unwrap();

            // Inject a failed committed insert after the wave: final_queued
            // must stay false so retry can enqueue and acknowledge cleanly.
            crate::b2_cdn_purge::fail_commit_for_test(true);
            let result = record_physical_with_final_intent(&hash, &epoch, Physical::Absent);
            crate::b2_cdn_purge::fail_commit_for_test(false);

            assert!(matches!(
                result,
                Err((crate::storage::VanishFinishStage::FinalIntent, _))
            ));
            assert!(physical_absent(&hash).unwrap());
            assert!(
                !final_queued(&hash).unwrap(),
                "failed commit must never leave final_queued=true"
            );
            assert!(!needs_physical(&hash).unwrap());

            // A failed post-wave write must not strand a prepared intent.
            assert!(store
                .build_list()
                .limit(10)
                .prefix(&format!("b2-cdn-purge:v1:{hash}:"))
                .execute()
                .unwrap()
                .keys()
                .is_empty());

            // Retry enqueues a committed intent, marks final_queued=true, and acks.
            assert!(ensure_final_intent_by_stage(&hash).unwrap());
            assert!(final_queued(&hash).unwrap());
            let PurgeTokenState::Ready(token) = purge_token(&hash).unwrap() else {
                panic!("expected Ready purge token after commit-failure retry");
            };
            assert!(mark_final_purged_observed(&store, &token).unwrap());
            assert!(complete_ready(&hash).unwrap());

            for key in store
                .build_list()
                .limit(100)
                .prefix("b2-cdn-purge:")
                .execute()
                .unwrap()
                .keys()
            {
                let _ = store.build_delete().execute(key);
            }
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn mark_final_purged_observed_rejects_stale_generation_epoch_and_unqueued() {
            reset_all();
            let store = store();
            let hash = "fc".repeat(32);
            let epoch = begin_erase(&hash).unwrap();

            // 1. Unqueued record (physical == Absent, final_queued == false) is rejected.
            assert!(record_physical(&hash, &epoch, Physical::Absent).unwrap());
            let PurgeTokenState::Ready(unqueued_token) = purge_token(&hash).unwrap() else {
                panic!("expected Ready token for unqueued Absent record");
            };
            assert!(
                !mark_final_purged_observed(&store, &unqueued_token).unwrap(),
                "must reject acknowledgement while final_queued is false"
            );

            // 2. Mark queued, then verify mismatched epoch and stale generation are rejected.
            assert!(ensure_final_intent(&hash).unwrap());
            let PurgeTokenState::Ready(valid_token) = purge_token(&hash).unwrap() else {
                panic!("expected Ready token for queued Absent record");
            };
            let wrong_epoch = PurgeToken {
                epoch: "e".repeat(32),
                ..valid_token.clone()
            };
            assert!(
                !mark_final_purged_observed(&store, &wrong_epoch).unwrap(),
                "must reject mismatched epoch"
            );
            let stale_generation = PurgeToken {
                generation: valid_token.generation.wrapping_sub(1),
                ..valid_token.clone()
            };
            assert!(
                !mark_final_purged_observed(&store, &stale_generation).unwrap(),
                "must reject stale generation"
            );

            // 3. Exact matching token succeeds.
            assert!(mark_final_purged_observed(&store, &valid_token).unwrap());
            assert!(complete_ready(&hash).unwrap());

            for key in store
                .build_list()
                .limit(100)
                .prefix("b2-cdn-purge:")
                .execute()
                .unwrap()
                .keys()
            {
                let _ = store.build_delete().execute(key);
            }
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn corrupt_record_is_not_propagation() {
            let hash = "62".repeat(32);
            let key = phase_key(&hash).unwrap();
            store().insert(&key, "malformed").unwrap();
            assert!(begin_erase_state(&hash).is_err());
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn late_creator_cannot_reset_an_intervening_completion() {
            reset_all();
            for (id, fail_enqueue) in [("63", false), ("64", true)] {
                let hash = id.repeat(32);
                let BeginErase::Opened { epoch, created_at: Some(stamp) } =
                    begin_erase_state(&hash).unwrap()
                else {
                    panic!("expected fresh epoch");
                };
                let store = store();
                assert!(record_physical_with_final_intent(&hash, &epoch, Physical::Absent).unwrap());
                let PurgeTokenState::Ready(token) = purge_token(&hash).unwrap() else {
                    panic!("expected a purge token");
                };
                assert!(mark_final_purged_observed(&store, &token).unwrap());
                mark_complete(&hash).unwrap();
                let finished = observed_strict(&hash).unwrap().unwrap();
                assert!(finished.record.complete);

                set_miss_edge_lookups_for_test(true);
                crate::b2_cdn_purge::fail_enqueue_for_test(fail_enqueue);
                let late = record_physical_with_final_intent_for_attempt(
                    &hash, &epoch, Physical::Failed, Some(stamp),
                );
                crate::b2_cdn_purge::fail_enqueue_for_test(false);
                set_miss_edge_lookups_for_test(false);
                assert_eq!(late.is_err(), fail_enqueue);
                assert_eq!(observed_strict(&hash).unwrap().unwrap(), finished);
                assert!(!needs_physical(&hash).unwrap());
            }
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn delayed_creator_result_can_be_acknowledged_without_replaying() {
            reset_all();
            let hash = "65".repeat(32);
            let BeginErase::Opened { epoch, created_at: Some(stamp) } =
                begin_erase_state(&hash).unwrap()
            else {
                panic!("expected fresh epoch");
            };
            set_miss_edge_lookups_for_test(true);
            let result = record_physical_with_final_intent_for_attempt(
                &hash, &epoch, Physical::Absent, Some(stamp),
            );
            set_miss_edge_lookups_for_test(false);
            assert!(result.unwrap());
            assert!(!needs_physical(&hash).unwrap());
            assert!(!complete_ready(&hash).unwrap());
            let PurgeTokenState::Ready(token) = purge_token(&hash).unwrap() else {
                panic!("expected a purge token");
            };
            assert!(mark_final_purged_observed(&store(), &token).unwrap());
            assert!(complete_ready(&hash).unwrap());
            reset_all();
        }

        #[test]
        fn begin_erase_reports_propagating_when_edge_misses_after_add_conflict() {
            let mut reads = 0usize;
            let outcome = begin_erase_with_io(
                || {
                    reads += 1;
                    Ok(None)
                },
                |_| Err(KVStoreError::ItemPreconditionFailed),
                || Ok("a".repeat(32)),
            )
            .unwrap();
            assert_eq!(outcome, BeginErase::Propagating);
            assert_eq!(reads, 2);
        }

        #[test]
        fn freshly_created_phase_enqueues_final_intent_even_when_edge_lookup_misses() {
            let hash = "a".repeat(64);
            let epoch = "b".repeat(32);
            let mut enqueued = 0usize;
            let mut written: Option<(Record, Option<u64>)> = None;

            let queued = record_physical_with_final_intent_with_io(
                &hash,
                &epoch,
                Physical::Absent,
                true,
                &[],
                |_| Ok(()),
                || Ok(None),
                || Ok(OriginConfirm::Unconfigured),
                || {
                    enqueued += 1;
                    Ok(())
                },
                |record, generation| {
                    written = Some((record.clone(), generation));
                    Ok(())
                },
            )
            .unwrap();

            assert!(queued);
            assert_eq!(enqueued, 1);
            let (record, generation) = written.expect("must write Absent + final_queued");
            assert_eq!(generation, None);
            assert_eq!(record.epoch, epoch);
            assert_eq!(record.physical, Physical::Absent);
            assert!(record.final_queued);
            assert!(!record.final_acked);
            assert!(!record.complete);
        }

        #[test]
        fn non_fresh_phase_does_not_overwrite_when_edge_lookup_misses() {
            let hash = "a".repeat(64);
            let epoch = "b".repeat(32);
            let mut enqueued = 0usize;
            let mut writes = 0usize;

            let queued = record_physical_with_final_intent_with_io(
                &hash,
                &epoch,
                Physical::Absent,
                false,
                &[],
                |_| Ok(()),
                || Ok(None),
                || Ok(OriginConfirm::Unconfigured),
                || {
                    enqueued += 1;
                    Ok(())
                },
                |_, _| {
                    writes += 1;
                    Ok(())
                },
            )
            .unwrap();

            assert!(!queued);
            assert_eq!(enqueued, 0);
            assert_eq!(writes, 0);
        }

        #[test]
        fn stale_edge_pending_confirmed_absent_at_origin_does_not_enqueue_duplicate() {
            let hash = "a".repeat(64);
            let epoch = "b".repeat(32);
            let stale_edge = Observed {
                record: Record {
                    epoch: epoch.clone(),
                    physical: Physical::Pending,
                    final_queued: false,
                    final_acked: false,
                    complete: false,
                    updated_at: 10,
                },
                generation: 100,
            };
            let origin_absent = Observed {
                record: Record {
                    epoch: epoch.clone(),
                    physical: Physical::Absent,
                    final_queued: true,
                    final_acked: false,
                    complete: false,
                    updated_at: 20,
                },
                generation: 200,
            };
            let mut enqueued = 0usize;
            let mut writes = 0usize;

            let queued = record_physical_with_final_intent_with_io(
                &hash,
                &epoch,
                Physical::Absent,
                false,
                &[],
                |_| Ok(()),
                || Ok(Some(stale_edge.clone())),
                || Ok(OriginConfirm::Present(origin_absent)),
                || {
                    enqueued += 1;
                    Ok(())
                },
                |_, _| {
                    writes += 1;
                    Ok(())
                },
            )
            .unwrap();

            assert!(!queued);
            assert_eq!(enqueued, 0, "must not enqueue duplicate intent when origin already has Absent + final_queued");
            assert_eq!(writes, 0);
        }

        #[test]
        fn stale_edge_pending_with_exhausted_origin_budget_does_not_enqueue_on_cas_conflict() {
            let hash = "a".repeat(64);
            let epoch = "b".repeat(32);
            let stale_edge = Observed {
                record: Record {
                    epoch: epoch.clone(),
                    physical: Physical::Pending,
                    final_queued: false,
                    final_acked: false,
                    complete: false,
                    updated_at: 10,
                },
                generation: 100,
            };
            let mut enqueued = 0usize;
            let mut attempted_write: Option<(Record, Option<u64>)> = None;

            let queued = record_physical_with_final_intent_with_io(
                &hash,
                &epoch,
                Physical::Absent,
                false,
                &[],
                |_| Ok(()),
                || Ok(Some(stale_edge.clone())),
                || Ok(OriginConfirm::BudgetUnavailable),
                || {
                    enqueued += 1;
                    Ok(())
                },
                |record, generation| {
                    attempted_write = Some((record.clone(), generation));
                    Err(KVStoreError::ItemPreconditionFailed)
                },
            )
            .unwrap();

            assert!(!queued);
            assert_eq!(enqueued, 0, "must not enqueue before CAS proves edge generation is current");
            let (written, generation) = attempted_write.expect("must attempt CAS write");
            assert_eq!(generation, Some(100));
            assert_eq!(written.physical, Physical::Absent);
            assert!(!written.final_queued);
            assert!(!written.final_acked);
        }

        #[test]
        fn fresh_edge_with_exhausted_origin_budget_enqueues_and_marks_queued_for_absent_and_failed() {
            for outcome in [Physical::Absent, Physical::Failed] {
                let hash = "a".repeat(64);
                let epoch = "b".repeat(32);
                let state = std::cell::RefCell::new(Observed {
                    record: Record {
                        epoch: epoch.clone(),
                        physical: Physical::Pending,
                        final_queued: false,
                        final_acked: false,
                        complete: false,
                        updated_at: 10,
                    },
                    generation: 100,
                });
                let mut enqueued = 0usize;
                let mut write_count = 0usize;

                let mut sleeps = Vec::new();
                let queued = record_physical_with_final_intent_with_io(
                    &hash,
                    &epoch,
                    outcome,
                    false,
                    &[50, 150],
                    |d| {
                        sleeps.push(d.as_millis() as u64);
                        Ok(())
                    },
                    || Ok(Some(state.borrow().clone())),
                    || Ok(OriginConfirm::BudgetUnavailable),
                    || {
                        // Physical outcome must already be written before enqueueing.
                        assert_eq!(state.borrow().record.physical, outcome);
                        assert!(!state.borrow().record.final_queued);
                        enqueued += 1;
                        Ok(())
                    },
                    |record, generation| {
                        let mut current = state.borrow_mut();
                        if generation != Some(current.generation) {
                            return Err(KVStoreError::ItemPreconditionFailed);
                        }
                        write_count += 1;
                        current.record = record.clone();
                        current.generation += 1;
                        Ok(())
                    },
                )
                .unwrap();

                assert!(queued, "fresh edge CAS under BudgetUnavailable must queue for {outcome:?}");
                assert!(sleeps.is_empty(), "immediate read-back must not sleep");
                assert_eq!(enqueued, 1);
                assert_eq!(write_count, 2);
                assert_eq!(state.borrow().record.physical, outcome);
                assert!(state.borrow().record.final_queued);
                assert!(!state.borrow().record.final_acked);
            }
        }

        #[test]
        fn failed_wave_with_exhausted_origin_budget_and_in_request_lag_never_duplicates_intents() {
            let hash = "a".repeat(64);
            let epoch = "b".repeat(32);

            // 1. Persistent in-request edge lag across 5 Failed passes (edge
            // catches up between passes, but lags its own write within each
            // pass): must never enqueue duplicate intents.
            let origin = std::cell::RefCell::new(Observed {
                record: Record {
                    epoch: epoch.clone(),
                    physical: Physical::Failed,
                    final_queued: false,
                    final_acked: false,
                    complete: false,
                    updated_at: 10,
                },
                generation: 100,
            });
            let mut enqueued = 0usize;
            for _ in 0..5 {
                let pass_start = origin.borrow().clone();
                let mut sleeps = Vec::new();
                let queued = record_physical_with_final_intent_with_io(
                    &hash,
                    &epoch,
                    Physical::Failed,
                    false,
                    &[50, 150],
                    |d| {
                        sleeps.push(d.as_millis() as u64);
                        Ok(())
                    },
                    || Ok(Some(pass_start.clone())),
                    || Ok(OriginConfirm::BudgetUnavailable),
                    || {
                        enqueued += 1;
                        Ok(())
                    },
                    |record, generation| {
                        let mut current = origin.borrow_mut();
                        if generation != Some(current.generation) {
                            return Err(KVStoreError::ItemPreconditionFailed);
                        }
                        current.record = record.clone();
                        current.generation += 1;
                        Ok(())
                    },
                )
                .unwrap();
                assert!(!queued);
                assert_eq!(sleeps, vec![50, 150]);
            }
            assert_eq!(
                enqueued, 0,
                "persistent in-request lag must never accumulate duplicate Failed intents"
            );

            // 2. Transient in-request lag that clears after one bounded delay:
            // enqueues once and marks final_queued: true on that pass.
            let pass_start = origin.borrow().clone();
            let mut reads_in_pass = 0usize;
            let mut sleeps = Vec::new();
            let queued = record_physical_with_final_intent_with_io(
                &hash,
                &epoch,
                Physical::Failed,
                false,
                &[50, 150],
                |d| {
                    sleeps.push(d.as_millis() as u64);
                    Ok(())
                },
                || {
                    reads_in_pass += 1;
                    // Read 1 (initial) and Read 2 (immediate post-write) see
                    // the stale pre-write snapshot; Read 3 (after 50ms) sees
                    // the post-write origin record.
                    if reads_in_pass <= 2 {
                        Ok(Some(pass_start.clone()))
                    } else {
                        Ok(Some(origin.borrow().clone()))
                    }
                },
                || Ok(OriginConfirm::BudgetUnavailable),
                || {
                    enqueued += 1;
                    Ok(())
                },
                |record, generation| {
                    let mut current = origin.borrow_mut();
                    if generation != Some(current.generation) {
                        return Err(KVStoreError::ItemPreconditionFailed);
                    }
                    current.record = record.clone();
                    current.generation += 1;
                    Ok(())
                },
            )
            .unwrap();
            assert!(queued);
            assert_eq!(sleeps, vec![50]);
            assert_eq!(enqueued, 1);
            assert!(origin.borrow().record.final_queued);
        }

        #[test]
        fn stale_edge_pending_when_origin_unreachable_fails_closed_without_enqueueing() {
            let hash = "a".repeat(64);
            let epoch = "b".repeat(32);
            let stale_edge = Observed {
                record: Record {
                    epoch: epoch.clone(),
                    physical: Physical::Pending,
                    final_queued: false,
                    final_acked: false,
                    complete: false,
                    updated_at: 10,
                },
                generation: 100,
            };
            let mut enqueued = 0usize;
            let mut writes = 0usize;

            let result = record_physical_with_final_intent_with_io(
                &hash,
                &epoch,
                Physical::Absent,
                false,
                &[],
                |_| Ok(()),
                || Ok(Some(stale_edge.clone())),
                || Err(BlossomError::MetadataError("KV origin read failed".into())),
                || {
                    enqueued += 1;
                    Ok(())
                },
                |_, _| {
                    writes += 1;
                    Ok(())
                },
            );

            assert!(matches!(
                result,
                Err((crate::storage::VanishFinishStage::PhaseRecord, _))
            ));
            assert_eq!(enqueued, 0);
            assert_eq!(writes, 0);
        }

        #[test]
        fn stale_edge_pending_confirmed_pending_at_newer_origin_generation_writes_with_origin_gen() {
            let hash = "a".repeat(64);
            let epoch = "b".repeat(32);
            let stale_edge = Observed {
                record: Record {
                    epoch: epoch.clone(),
                    physical: Physical::Pending,
                    final_queued: false,
                    final_acked: false,
                    complete: false,
                    updated_at: 10,
                },
                generation: 100,
            };
            let origin_pending = Observed {
                record: Record {
                    epoch: epoch.clone(),
                    physical: Physical::Pending,
                    final_queued: false,
                    final_acked: false,
                    complete: false,
                    updated_at: 15,
                },
                generation: 200,
            };
            let mut enqueued = 0usize;
            let mut written: Option<(Record, Option<u64>)> = None;

            let queued = record_physical_with_final_intent_with_io(
                &hash,
                &epoch,
                Physical::Absent,
                false,
                &[],
                |_| Ok(()),
                || Ok(Some(stale_edge.clone())),
                || Ok(OriginConfirm::Present(origin_pending)),
                || {
                    enqueued += 1;
                    Ok(())
                },
                |record, generation| {
                    written = Some((record.clone(), generation));
                    Ok(())
                },
            )
            .unwrap();

            assert!(queued);
            assert_eq!(enqueued, 1);
            let (record, generation) = written.expect("must write with origin generation");
            assert_eq!(generation, Some(200));
            assert_eq!(record.physical, Physical::Absent);
            assert!(record.final_queued);
        }

        struct StaleEdgeGuard;
        impl Drop for StaleEdgeGuard {
            fn drop(&mut self) {
                set_stale_edge_record_for_test(None);
            }
        }

        fn read_real_kv_entry(store: &KVStore, key: &str) -> blossom_core::kv_origin::OriginEntry {
            let mut response = store.build_lookup().execute(key).expect("real kv entry");
            let generation = response.current_generation();
            let body = response.take_body_bytes();
            blossom_core::kv_origin::OriginEntry { body, generation }
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn stale_edge_pending_confirms_origin_absent_on_vanish_finish_without_duplicates() {
            reset_all();
            let store = store();
            let count_intents = |hash: &str| -> usize {
                store
                    .build_list()
                    .limit(100)
                    .prefix(&format!("b2-cdn-purge:v1:{hash}:"))
                    .execute()
                    .unwrap()
                    .keys()
                    .len()
            };

            let hash = "66".repeat(32);
            let key = phase_key(&hash).unwrap();
            let epoch = begin_erase(&hash).unwrap();
            let stale_pending_entry = read_real_kv_entry(&store, &key);
            let stale_pending_body =
                String::from_utf8(stale_pending_entry.body.clone()).unwrap();

            // Advance real KV origin to Absent + final_queued: true.
            assert!(record_physical_with_final_intent(&hash, &epoch, Physical::Absent).unwrap());
            assert_eq!(count_intents(&hash), 1);
            let origin_entry = read_real_kv_entry(&store, &key);
            assert_ne!(origin_entry.generation, stale_pending_entry.generation);

            // Simulate a POP serving the stale Pending copy with the older generation.
            set_stale_edge_record_for_test(Some((
                key.clone(),
                stale_pending_body,
                stale_pending_entry.generation,
            )));
            let _guard = StaleEdgeGuard;

            // With KV origin confirming Absent + final_queued: true:
            // - needs_physical (when origin read is allowed) returns false,
            // - vanish finish does not enqueue any duplicate purge intent,
            // - ensure_final_intent_by_stage returns true without enqueueing.
            let expected_key = key.clone();
            let entry_for_origin = origin_entry.clone();
            crate::kv_origin::test_origin::with_lookup(
                Box::new(move |lookup_key| {
                    Ok((lookup_key == expected_key).then(|| entry_for_origin.clone()))
                }),
                || {
                    assert!(
                        !needs_physical_with_origin(&hash, true).unwrap(),
                        "origin Absent must skip physical wave when budget allows"
                    );
                    assert!(
                        !record_physical_with_final_intent_for_attempt(
                            &hash,
                            &epoch,
                            Physical::Absent,
                            None,
                        )
                        .unwrap()
                    );
                    assert!(ensure_final_intent_by_stage_with_origin(&hash, true).unwrap());
                },
            );
            assert_eq!(
                count_intents(&hash),
                1,
                "stale edge generation must not grow duplicate purge intents"
            );

            // With KV origin unreachable: all three paths fail closed without enqueueing.
            crate::kv_origin::test_origin::with_lookup(
                Box::new(|_| Err(BlossomError::MetadataError("KV origin read failed".into()))),
                || {
                    assert!(needs_physical_with_origin(&hash, true).is_err());
                    assert!(matches!(
                        record_physical_with_final_intent_for_attempt(
                            &hash,
                            &epoch,
                            Physical::Absent,
                            None,
                        ),
                        Err((crate::storage::VanishFinishStage::PhaseRecord, _))
                    ));
                    assert!(matches!(
                        ensure_final_intent_by_stage_with_origin(&hash, true),
                        Err((crate::storage::VanishFinishStage::PhaseRecord, _))
                    ));
                },
            );
            assert_eq!(
                count_intents(&hash),
                1,
                "unreachable origin must fail closed without enqueueing"
            );

            drop(_guard);
            for purge_key in store
                .build_list()
                .limit(100)
                .prefix("b2-cdn-purge:")
                .execute()
                .unwrap()
                .keys()
            {
                let _ = store.build_delete().execute(purge_key);
            }
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn stale_edge_pending_confirms_origin_on_purge_token_and_mark_final_purged() {
            reset_all();
            let store = store();
            let hash = "67".repeat(32);
            let key = phase_key(&hash).unwrap();
            let epoch = begin_erase(&hash).unwrap();
            let stale_pending_entry = read_real_kv_entry(&store, &key);
            let stale_pending_body =
                String::from_utf8(stale_pending_entry.body.clone()).unwrap();

            assert!(record_physical_with_final_intent(&hash, &epoch, Physical::Absent).unwrap());
            let origin_entry = read_real_kv_entry(&store, &key);

            set_stale_edge_record_for_test(Some((
                key.clone(),
                stale_pending_body,
                stale_pending_entry.generation,
            )));
            let _guard = StaleEdgeGuard;

            // Unconfigured origin fails closed: edge Pending stays Pending.
            assert_eq!(purge_token(&hash).unwrap(), PurgeTokenState::Pending);
            assert!(!complete_ready_with_origin(&hash, true).unwrap());

            // Unreachable origin fails closed with an error.
            crate::kv_origin::test_origin::with_lookup(
                Box::new(|_| Err(BlossomError::MetadataError("KV origin read failed".into()))),
                || {
                    assert!(purge_token(&hash).is_err());
                    assert!(complete_ready_with_origin(&hash, true).is_err());
                },
            );

            // Configured origin returns real KV state: purge_token gets the
            // origin generation, mark_final_purged_observed advances final_acked,
            // and complete_ready_with_origin succeeds even while edge is stale.
            let expected_key = key.clone();
            let origin_store = open_store().unwrap();
            crate::kv_origin::test_origin::with_lookup(
                Box::new(move |lookup_key| {
                    if lookup_key != expected_key {
                        return Ok(None);
                    }
                    Ok(Some(read_real_kv_entry(&origin_store, lookup_key)))
                }),
                || {
                    let PurgeTokenState::Ready(token) = purge_token(&hash).unwrap() else {
                        panic!("expected Ready token from KV origin");
                    };
                    assert_eq!(token.generation, origin_entry.generation);
                    assert!(mark_final_purged_observed(&store, &token).unwrap());
                    assert!(complete_ready_with_origin(&hash, true).unwrap());
                },
            );

            drop(_guard);
            assert!(complete_ready(&hash).unwrap());
            assert!(mark_complete(&hash).unwrap());
            let final_obs = observed_strict(&hash).unwrap().unwrap();
            assert!(final_obs.record.final_acked);
            assert!(final_obs.record.complete);
            for purge_key in store
                .build_list()
                .limit(100)
                .prefix("b2-cdn-purge:")
                .execute()
                .unwrap()
                .keys()
            {
                let _ = store.build_delete().execute(purge_key);
            }
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn stale_edge_absent_unqueued_does_not_duplicate_intents_in_ensure_final_intent() {
            reset_all();
            let store = store();
            let count_intents = |hash: &str| -> usize {
                store
                    .build_list()
                    .limit(100)
                    .prefix(&format!("b2-cdn-purge:v1:{hash}:"))
                    .execute()
                    .unwrap()
                    .keys()
                    .len()
            };

            let hash = "68".repeat(32);
            let key = phase_key(&hash).unwrap();
            let epoch = begin_erase(&hash).unwrap();
            assert!(record_physical(&hash, &epoch, Physical::Absent).unwrap());
            let stale_unqueued = read_real_kv_entry(&store, &key);
            let stale_body = String::from_utf8(stale_unqueued.body.clone()).unwrap();

            // Advance real KV origin to Absent + final_queued: true (1 intent).
            assert!(ensure_final_intent(&hash).unwrap());
            assert_eq!(count_intents(&hash), 1);

            // Simulate a POP stuck on the stale `Absent, final_queued: false`
            // copy while B2 is enabled and kv_origin_read_token is uncached.
            set_stale_edge_record_for_test(Some((
                key,
                stale_body,
                stale_unqueued.generation,
            )));
            let _guard = StaleEdgeGuard;

            for _ in 0..5 {
                assert!(
                    !ensure_final_intent_by_stage(&hash).unwrap(),
                    "stale edge Absent/unqueued must reject at probe CAS without enqueueing"
                );
            }
            assert_eq!(
                count_intents(&hash),
                1,
                "repeated ensure_final_intent against stale edge must not add duplicate intents"
            );

            drop(_guard);
            for purge_key in store
                .build_list()
                .limit(100)
                .prefix("b2-cdn-purge:")
                .execute()
                .unwrap()
                .keys()
            {
                let _ = store.build_delete().execute(purge_key);
            }
            reset_all();
        }

        #[test]
        #[ignore = "requires local KV fixture; scripts/run-b2-cdn-phase-tests.py"]
        fn ensure_final_intent_recovers_when_edge_lags_its_own_probe_write() {
            reset_all();
            let store = store();
            let count_intents = |hash: &str| -> usize {
                store
                    .build_list()
                    .limit(100)
                    .prefix(&format!("b2-cdn-purge:v1:{hash}:"))
                    .execute()
                    .unwrap()
                    .keys()
                    .len()
            };

            let hash = "69".repeat(32);
            let key = phase_key(&hash).unwrap();
            let epoch = begin_erase(&hash).unwrap();
            assert!(record_physical(&hash, &epoch, Physical::Absent).unwrap());

            // 1. Edge lags its own probe write while origin is unconfigured:
            // must return Ok(false) without enqueueing a duplicate intent.
            let pre_probe = read_real_kv_entry(&store, &key);
            let pre_probe_body = String::from_utf8(pre_probe.body.clone()).unwrap();
            set_stale_edge_record_for_test(Some((
                key.clone(),
                pre_probe_body,
                pre_probe.generation,
            )));
            let _guard = StaleEdgeGuard;
            assert!(!ensure_final_intent_by_stage(&hash).unwrap());
            assert_eq!(
                count_intents(&hash),
                0,
                "lagging edge without origin confirmation must not enqueue"
            );

            // 2. Edge catches up between passes, then lags its own probe write
            // again while live KV origin is configured: origin supplies the
            // post-probe generation, enqueues once, sets final_queued: true,
            // and allows purge acknowledgement on pass 1.
            let caught_up = read_real_kv_entry(&store, &key);
            let caught_up_body = String::from_utf8(caught_up.body.clone()).unwrap();
            set_stale_edge_record_for_test(Some((
                key.clone(),
                caught_up_body,
                caught_up.generation,
            )));
            let expected_key = key.clone();
            let origin_store = open_store().unwrap();
            crate::kv_origin::test_origin::with_lookup(
                Box::new(move |lookup_key| {
                    if lookup_key != expected_key {
                        return Ok(None);
                    }
                    Ok(Some(read_real_kv_entry(&origin_store, lookup_key)))
                }),
                || {
                    assert!(
                        ensure_final_intent_by_stage(&hash).unwrap(),
                        "origin must confirm post-probe generation and mark final_queued"
                    );
                    assert_eq!(count_intents(&hash), 1);
                    let PurgeTokenState::Ready(token) = purge_token(&hash).unwrap() else {
                        panic!("expected Ready purge token from origin");
                    };
                    assert!(mark_final_purged_observed(&store, &token).unwrap());
                },
            );

            drop(_guard);
            let final_obs = observed_strict(&hash).unwrap().unwrap();
            assert!(final_obs.record.final_queued);
            assert!(final_obs.record.final_acked);
            assert!(complete_ready(&hash).unwrap());
            for purge_key in store
                .build_list()
                .limit(100)
                .prefix("b2-cdn-purge:")
                .execute()
                .unwrap()
                .keys()
            {
                let _ = store.build_delete().execute(purge_key);
            }
            reset_all();
        }
    }
}
