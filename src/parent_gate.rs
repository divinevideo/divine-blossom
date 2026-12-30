//! Shared no-TTL writer/erasure exclusion. Generations are equality fences.
use crate::archive_diagnostics::{note, observe_kv, KvOperation, Reason};
use crate::error::{BlossomError, Result};
use blossom_core::kv_origin::OriginEntry;
use fastly::http::{Method, StatusCode};
use fastly::kv_store::{InsertMode, KVStore, KVStoreError};
use fastly::{Request, Response};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::io::Read;

const MAX_BODY: u64 = 8192;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Gate {
    Copying {
        attempt_id: String,
    },
    Erasing {},
    Released {
        version: u32,
        settled_attempt_id: String,
        released_from_generation: String,
    },
}

pub(crate) fn generation(value: &str) -> Option<u64> {
    let n = value.parse::<u64>().ok()?;
    (n > 0 && n.to_string() == value).then_some(n)
}

fn identity(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && value.bytes().all(|b| (33..=126).contains(&b))
}

fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn parse(body: &[u8]) -> Option<Gate> {
    if body.len() > MAX_BODY as usize {
        return None;
    }
    let gate: Gate = serde_json::from_slice(body).ok()?;
    let valid = match &gate {
        Gate::Copying { attempt_id } => identity(attempt_id),
        Gate::Erasing {} => true,
        Gate::Released {
            version,
            settled_attempt_id,
            released_from_generation,
        } => {
            *version == 1
                && identity(settled_attempt_id)
                && generation(released_from_generation).is_some()
        }
    };
    valid.then_some(gate)
}

#[derive(Serialize)]
struct Observed {
    gate: Gate,
    generation: String,
}

fn unavailable() -> BlossomError {
    BlossomError::MetadataError("Parent gate unavailable".into())
}
fn stale() -> BlossomError {
    BlossomError::StorageError("Parent gate changed or busy".into())
}
fn key(hash: &str) -> String {
    format!("b2-sync:v1:{hash}")
}

#[cfg(test)]
std::thread_local! {
    static MISS_GATE_LOOKUPS_FOR_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn set_miss_gate_lookups_for_test(miss: bool) {
    MISS_GATE_LOOKUPS_FOR_TEST.with(|flag| flag.set(miss));
}

#[cfg(test)]
fn should_miss_gate_lookup_for_test() -> bool {
    MISS_GATE_LOOKUPS_FOR_TEST.with(|flag| flag.get())
}

fn lookup(store: &KVStore, hash: &str) -> Result<Option<Observed>> {
    #[cfg(test)]
    if should_miss_gate_lookup_for_test() {
        return Ok(None);
    }
    let mut entry = match observe_kv(KvOperation::Lookup, store.lookup(&key(hash))) {
        Ok(entry) => entry,
        Err(KVStoreError::ItemNotFound) => return Ok(None),
        Err(_) => return Err(unavailable()),
    };
    let generation = entry.current_generation();
    if generation == 0 {
        note(Reason::GateGenerationMissing);
        return Err(unavailable());
    }
    let mut body = Vec::new();
    entry
        .take_body()
        .take(MAX_BODY + 1)
        .read_to_end(&mut body)
        .map_err(|_| {
            note(Reason::GateRecordInvalid);
            unavailable()
        })?;
    let gate = parse(&body).ok_or_else(|| {
        note(Reason::GateRecordInvalid);
        unavailable()
    })?;
    Ok(Some(Observed {
        gate,
        generation: generation.to_string(),
    }))
}

fn insert(store: &KVStore, hash: &str, gate: &Gate, expected: Option<u64>) -> Result<()> {
    let body = serde_json::to_string(gate).map_err(|_| unavailable())?;
    let op = if expected.is_some() { KvOperation::InsertCas } else { KvOperation::InsertAdd };
    crate::metadata::retry_throttled_write(|| {
        let builder = store.build_insert();
        let builder = match expected {
            Some(generation) => builder.if_generation_match(generation),
            None => builder.mode(InsertMode::Add),
        };
        observe_kv(op, builder.execute(&key(hash), body.clone()))
    }).map_err(|e| match e {
        KVStoreError::ItemPreconditionFailed => stale(),
        _ => unavailable(),
    })
}

/// Outcome of claiming the parent gate for erasure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ErasureClaim {
    /// Gate is durably in `Gate::Erasing`.
    Claimed,
    /// `InsertMode::Add` hit `ItemPreconditionFailed` while edge KV still
    /// returns `ItemNotFound`: a gate record exists at KV origin but has not
    /// yet propagated to this POP. Callers must hold erasure as pending rather
    /// than erasing or failing the sweep on propagation lag.
    Propagating,
}

fn claim_erasure_with_io(
    mut read: impl FnMut() -> Result<Option<Observed>>,
    mut write: impl FnMut(&Gate, Option<u64>) -> Result<()>,
) -> Result<ErasureClaim> {
    match read()? {
        None => match write(&Gate::Erasing {}, None) {
            Ok(()) => Ok(ErasureClaim::Claimed),
            Err(BlossomError::StorageError(_)) => match read()? {
                None => Ok(ErasureClaim::Propagating),
                Some(Observed {
                    gate: Gate::Erasing {},
                    ..
                }) => Ok(ErasureClaim::Claimed),
                Some(Observed {
                    gate: Gate::Released { .. },
                    generation: g,
                }) => {
                    write(&Gate::Erasing {}, generation(&g))?;
                    Ok(ErasureClaim::Claimed)
                }
                Some(_) => Err(stale()),
            },
            Err(error) => Err(error),
        },
        Some(Observed {
            gate: Gate::Erasing {},
            ..
        }) => Ok(ErasureClaim::Claimed),
        Some(Observed {
            gate: Gate::Released { .. },
            generation: g,
        }) => {
            write(&Gate::Erasing {}, generation(&g))?;
            Ok(ErasureClaim::Claimed)
        }
        Some(_) => Err(stale()),
    }
}

/// Existing erasure callers must understand released before any emitter is enabled.
pub(crate) fn claim_erasure_state(store: &KVStore, hash: &str) -> Result<ErasureClaim> {
    if !hex(hash, 64) {
        return Err(unavailable());
    }
    claim_erasure_with_io(
        || lookup(store, hash),
        |gate, expected| insert(store, hash, gate, expected),
    )
}

/// Existing erasure callers must understand released before any emitter is enabled.
pub(crate) fn claim_erasure(store: &KVStore, hash: &str) -> Result<()> {
    match claim_erasure_state(store, hash)? {
        ErasureClaim::Claimed => Ok(()),
        ErasureClaim::Propagating => Err(stale()),
    }
}

fn present(store: &KVStore, key: &str) -> Result<bool> {
    match store.lookup(key) {
        Ok(_) => Ok(true),
        Err(KVStoreError::ItemNotFound) => Ok(false),
        Err(_) => Err(unavailable()),
    }
}

/// Copy eligibility for an existing family; it does not grant viewer approval.
fn eligible(hash: &str) -> Result<()> {
    use crate::blossom::BlobStatus;
    let denied = || BlossomError::Forbidden("Parent policy denied".into());
    let meta = crate::metadata::get_blob_metadata_uncached(hash)?.ok_or_else(denied)?;
    if meta.sha256 != hash
        || !matches!(
            meta.serving_status(),
            BlobStatus::Active | BlobStatus::Pending
        )
        || !meta.mime_type.starts_with("video/")
        || meta.size == 0
        || !meta.quarantine_hold_ids.is_empty()
        || !hex(&meta.owner.to_lowercase(), 64)
        || crate::metadata::get_tombstone(hash)?.is_some()
    {
        return Err(denied());
    }
    let mut owners = crate::metadata::get_blob_refs(hash)?;
    if owners.len() > 1000 {
        return Err(denied());
    }
    owners.push(meta.owner);
    let store = crate::metadata::open_store()?;
    for owner in owners {
        if !hex(&owner.to_lowercase(), 64)
            || present(
                &store,
                &format!("vanish_in_progress:v1:{}", owner.to_lowercase()),
            )?
        {
            return Err(denied());
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Expected {
    Missing {},
    Released {
        generation: String,
        settled_attempt_id: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    version: u32,
    parent: String,
    attempt_id: String,
    #[serde(default)]
    purpose: Option<String>,
    #[serde(default)]
    expected: Option<Expected>,
    #[serde(default)]
    generation: Option<String>,
}

fn execute(store: &KVStore, op: &str, wire: &Wire) -> Result<serde_json::Value> {
    if wire.version != 1 || !hex(&wire.parent, 64) || !hex(&wire.attempt_id, 32) {
        return Err(BlossomError::BadRequest(
            "Invalid parent gate request".into(),
        ));
    }
    if wire.purpose.as_deref() == Some("original_write") {
        return Err(unavailable());
    }
    let observed = lookup(store, &wire.parent)?;
    match op {
        "inspect"
            if wire.expected.is_none() && wire.purpose.is_none() && wire.generation.is_none() =>
        {
            Ok(
                serde_json::json!({"version":1,"parent":wire.parent,"attempt_id":wire.attempt_id,"observed":observed}),
            )
        }
        "claim"
            if wire.purpose.as_deref() == Some("existing_family") && wire.generation.is_none() =>
        {
            // OriginalWrite intentionally has no admission hook or caller-selected bypass.
            eligible(&wire.parent)?;
            let expected = match (&wire.expected, &observed) {
                (Some(Expected::Missing {}), None) => None,
                (
                    Some(Expected::Released {
                        generation: g,
                        settled_attempt_id: a,
                    }),
                    Some(Observed {
                        gate:
                            Gate::Released {
                                settled_attempt_id, ..
                            },
                        generation: current,
                    }),
                ) if g == current && a == settled_attempt_id && a != &wire.attempt_id => {
                    Some(generation(g).ok_or_else(unavailable)?)
                }
                _ => return Err(stale()),
            };
            insert(
                store,
                &wire.parent,
                &Gate::Copying {
                    attempt_id: wire.attempt_id.clone(),
                },
                expected,
            )?;
            let current = lookup(store, &wire.parent)?.ok_or_else(unavailable)?;
            if current.gate
                != (Gate::Copying {
                    attempt_id: wire.attempt_id.clone(),
                })
            {
                return Err(stale());
            }
            // Repeat uncached policy after mutation; denial retains the owned gate.
            eligible(&wire.parent)?;
            Ok(
                serde_json::json!({"version":1,"parent":wire.parent,"attempt_id":wire.attempt_id,"observed":current}),
            )
        }
        "check" | "release" if wire.expected.is_none() && wire.purpose.is_none() => {
            let g = wire
                .generation
                .as_deref()
                .and_then(generation)
                .ok_or_else(stale)?;
            let current = observed.ok_or_else(stale)?;
            if current.generation != g.to_string()
                || current.gate
                    != (Gate::Copying {
                        attempt_id: wire.attempt_id.clone(),
                    })
            {
                return Err(stale());
            }
            if op == "check" {
                eligible(&wire.parent)?;
                return Ok(
                    serde_json::json!({"version":1,"parent":wire.parent,"attempt_id":wire.attempt_id,"observed":current}),
                );
            }
            // Only the PG authority holds this credential. It must settle/drain all
            // issued effects first; there is no worker-accessible release in PG.
            insert(
                store,
                &wire.parent,
                &Gate::Released {
                    version: 1,
                    settled_attempt_id: wire.attempt_id.clone(),
                    released_from_generation: g.to_string(),
                },
                Some(g),
            )?;
            Ok(
                serde_json::json!({"version":1,"parent":wire.parent,"attempt_id":wire.attempt_id,"released_from_generation":g.to_string()}),
            )
        }
        _ => Err(BlossomError::BadRequest(
            "Unavailable parent gate operation".into(),
        )),
    }
}

fn reply(status: StatusCode, body: serde_json::Value) -> Response {
    let mut response = Response::from_status(status);
    response.set_header("Content-Type", "application/json");
    crate::canary::no_store(&mut response);
    response.set_body(body.to_string());
    response
}

fn authenticated(req: &Request) -> Result<bool> {
    let store =
        fastly::secret_store::SecretStore::open("blossom_secrets").map_err(|_| unavailable())?;
    let secret = store
        .get("b2_storage_coordination_token")
        .ok_or_else(unavailable)?;
    let expected = secret.plaintext();
    if !(16..=1024).contains(&expected.len()) {
        return Err(unavailable());
    }
    let Some(provided) = req
        .get_header_str("Authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return Ok(false);
    };
    if provided.len() != expected.len() {
        return Ok(false);
    }
    let mut one = Hmac::<Sha256>::new_from_slice(&expected).map_err(|_| unavailable())?;
    let mut two = Hmac::<Sha256>::new_from_slice(provided.as_bytes()).map_err(|_| unavailable())?;
    one.update(b"divine-parent-gate-v1");
    two.update(b"divine-parent-gate-v1");
    Ok(one.verify_slice(&two.finalize().into_bytes()).is_ok())
}

pub(crate) fn handle(mut req: Request, op: &str) -> Response {
    let error = |status| {
        reply(
            status,
            serde_json::json!({"error":"parent gate unavailable"}),
        )
    };
    if !crate::storage::get_config("b2_parent_gate_enabled").is_ok_and(|v| v == "true") {
        return error(StatusCode::SERVICE_UNAVAILABLE);
    }
    match authenticated(&req) {
        Ok(true) => {}
        Ok(false) => return error(StatusCode::UNAUTHORIZED),
        Err(_) => return error(StatusCode::SERVICE_UNAVAILABLE),
    }
    if req.get_method() != Method::POST {
        return error(StatusCode::METHOD_NOT_ALLOWED);
    }
    let mut body = Vec::new();
    if req
        .take_body()
        .take(MAX_BODY + 1)
        .read_to_end(&mut body)
        .is_err()
    {
        return error(StatusCode::BAD_REQUEST);
    }
    if body.len() > MAX_BODY as usize {
        return error(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let Ok(wire) = serde_json::from_slice::<Wire>(&body) else {
        return error(StatusCode::BAD_REQUEST);
    };
    let result = crate::metadata::open_store().and_then(|store| execute(&store, op, &wire));
    match result {
        Ok(value) => reply(StatusCode::OK, value),
        Err(BlossomError::Forbidden(_)) | Err(BlossomError::NotFound(_)) => {
            error(StatusCode::FORBIDDEN)
        }
        Err(BlossomError::StorageError(_)) => error(StatusCode::CONFLICT),
        Err(BlossomError::BadRequest(_)) => error(StatusCode::BAD_REQUEST),
        Err(_) => error(StatusCode::SERVICE_UNAVAILABLE),
    }
}

/// Pure decision for `archive_claim`: never mutates `archive_diagnostics` so a stale
/// edge read cannot taint diagnostics if a subsequent origin lookup fails.
enum ClaimDecision {
    AlreadyOwned(String),
    Insert(Option<u64>),
    InvalidReleasedGeneration,
    Rejected(Option<Reason>),
}

fn decide_archive_claim(observed: Option<Observed>, attempt: &str) -> ClaimDecision {
    match observed {
        Some(Observed {
            gate: Gate::Copying { attempt_id },
            generation,
        }) if attempt_id == attempt => ClaimDecision::AlreadyOwned(generation),
        Some(Observed {
            gate: Gate::Released { settled_attempt_id, .. },
            generation: ref g,
        }) if settled_attempt_id != attempt => match generation(g) {
            Some(parsed) => ClaimDecision::Insert(Some(parsed)),
            None => ClaimDecision::InvalidReleasedGeneration,
        },
        None => ClaimDecision::Insert(None),
        ref other => ClaimDecision::Rejected(hold_reason(other.as_ref(), attempt, None)),
    }
}

fn reject_claim(decision: ClaimDecision) -> Result<ClaimAction> {
    match decision {
        ClaimDecision::AlreadyOwned(generation) => Ok(ClaimAction::AlreadyOwned(generation)),
        ClaimDecision::Insert(expected) => Ok(ClaimAction::Insert(expected)),
        ClaimDecision::InvalidReleasedGeneration => {
            note(Reason::ReleasedGenerationInvalid);
            Err(unavailable())
        }
        ClaimDecision::Rejected(reason) => {
            if let Some(reason) = reason {
                note(reason);
            }
            Err(stale())
        }
    }
}

enum ClaimAction {
    AlreadyOwned(String),
    Insert(Option<u64>),
}

fn archive_claim_detailed_with_io(
    attempt: &str,
    mut edge_lookup: impl FnMut() -> Result<Option<Observed>>,
    origin_enabled: bool,
    mut origin_lookup: impl FnMut() -> Result<Option<Observed>>,
    mut write_claim: impl FnMut(Option<u64>) -> Result<()>,
    mut check_claim: impl FnMut(&str) -> Result<()>,
) -> Result<(String, bool)> {
    let mut consulted_origin = false;
    let edge_decision = decide_archive_claim(edge_lookup()?, attempt);
    let expected = match edge_decision {
        ClaimDecision::AlreadyOwned(generation) => return Ok((generation, false)),
        ClaimDecision::Insert(expected) => expected,
        ClaimDecision::Rejected(_) if origin_enabled => {
            // A stale edge POP can still show an older Copying attempt after release;
            // consult the KV origin before rejecting (and before noting any reason).
            consulted_origin = true;
            match reject_claim(decide_archive_claim(origin_lookup()?, attempt))? {
                ClaimAction::AlreadyOwned(generation) => return Ok((generation, false)),
                ClaimAction::Insert(expected) => expected,
            }
        }
        other => match reject_claim(other)? {
            ClaimAction::AlreadyOwned(generation) => return Ok((generation, false)),
            ClaimAction::Insert(expected) => expected,
        },
    };
    match write_claim(expected) {
        Ok(()) => {}
        Err(BlossomError::StorageError(_)) if origin_enabled && !consulted_origin => {
            // A cold edge POP can miss an in-flight claim or recent release, causing
            // InsertMode::Add or a stale CAS generation to fail with precondition failed.
            // Consult the KV origin before asking the caller to retry.
            let origin = origin_lookup()?;
            match reject_claim(decide_archive_claim(origin, attempt))? {
                ClaimAction::AlreadyOwned(generation) => return Ok((generation, false)),
                ClaimAction::Insert(origin_expected) if origin_expected != expected => {
                    write_claim(origin_expected)?;
                }
                ClaimAction::Insert(_) => return Err(stale()),
            }
        }
        Err(error) => return Err(error),
    }
    // Our insert succeeded, but edge reads can miss it or still serve the pre-write
    // state for a long time; the origin cannot.
    let (current, from_origin) = match edge_lookup()? {
        Some(observed) if hold_reason(Some(&observed), attempt, None).is_none() => {
            (observed, false)
        }
        _ if origin_enabled => (
            origin_lookup()?.ok_or_else(|| {
                note(Reason::MissingAfterWrite);
                unavailable()
            })?,
            true,
        ),
        Some(observed) => (observed, false),
        None => {
            note(Reason::MissingAfterWrite);
            return Err(unavailable());
        }
    };
    if from_origin {
        // `current` came directly from the authoritative KV origin; validate it
        // here instead of issuing a second redundant origin lookup via `check_claim`.
        if let Some(reason) = hold_reason(Some(&current), attempt, None) {
            note(reason);
            return Err(stale());
        }
    } else {
        check_claim(&current.generation)?;
    }
    Ok((current.generation, true))
}

#[cfg(test)]
fn archive_claim_with_io(
    attempt: &str,
    edge_lookup: impl FnMut() -> Result<Option<Observed>>,
    origin_enabled: bool,
    origin_lookup: impl FnMut() -> Result<Option<Observed>>,
    write_claim: impl FnMut(Option<u64>) -> Result<()>,
    check_claim: impl FnMut(&str) -> Result<()>,
) -> Result<String> {
    archive_claim_detailed_with_io(
        attempt,
        edge_lookup,
        origin_enabled,
        origin_lookup,
        write_claim,
        check_claim,
    )
    .map(|(generation, _)| generation)
}

/// Trusted archive admission shares the same no-TTL exclusion as erasure.
/// Policy and provenance are checked by archive_import, never by caller-selected flags.
/// Returns `(generation, newly_claimed)` where `newly_claimed` is `true` only when
/// this call executed the claim write (and `false` when it returned `AlreadyOwned`).
pub(crate) fn archive_claim_detailed(hash: &str, attempt: &str) -> Result<(String, bool)> {
    let store = crate::metadata::open_store()?;
    let gate = Gate::Copying {
        attempt_id: attempt.to_owned(),
    };
    archive_claim_detailed_with_io(
        attempt,
        || lookup(&store, hash),
        crate::kv_origin::enabled(),
        || lookup_origin(hash),
        |expected| insert(&store, hash, &gate, expected),
        |current_gen| archive_check(hash, attempt, current_gen),
    )
}

#[cfg(test)]
pub(crate) fn archive_claim(hash: &str, attempt: &str) -> Result<String> {
    archive_claim_detailed(hash, attempt).map(|(generation, _)| generation)
}

/// Edge-only check rejecting gate states that cannot be pre-claim edge lag
/// (permanent erasure or a release of this exact attempt/generation). Uses zero
/// KV origin HTTP lookups.
fn check_edge_fences(observed: Option<&Observed>, attempt: &str, expected: &str) -> Result<()> {
    match observed {
        Some(Observed {
            gate: Gate::Erasing {},
            ..
        }) => {
            note(Reason::Erasing);
            Err(stale())
        }
        Some(Observed {
            gate:
                Gate::Released {
                    settled_attempt_id,
                    released_from_generation,
                    ..
                },
            ..
        }) if settled_attempt_id == attempt || released_from_generation == expected => {
            note(Reason::Released);
            Err(stale())
        }
        _ => Ok(()),
    }
}

pub(crate) fn archive_check_edge_fences(hash: &str, attempt: &str, expected: &str) -> Result<()> {
    let observed = lookup(&crate::metadata::open_store()?, hash)?;
    check_edge_fences(observed.as_ref(), attempt, expected)
}
pub(crate) fn archive_check(hash: &str, attempt: &str, expected: &str) -> Result<()> {
    let observed = lookup(&crate::metadata::open_store()?, hash)?;
    let Some(edge_reason) = hold_reason(observed.as_ref(), attempt, Some(expected)) else {
        return Ok(());
    };
    // A stale edge copy can disagree with a gate this attempt holds; the origin decides.
    let reason = if crate::kv_origin::enabled() {
        let origin = lookup_origin(hash)?;
        match hold_reason(origin.as_ref(), attempt, Some(expected)) {
            None => return Ok(()),
            Some(reason) => reason,
        }
    } else {
        edge_reason
    };
    note(reason);
    Err(stale())
}
/// The gate as stored at the KV origin; `None` when origin reads are not configured or the gate is absent.
fn lookup_origin(hash: &str) -> Result<Option<Observed>> {
    let Some(Some(entry)) = crate::kv_origin::lookup(&key(hash))? else {
        return Ok(None);
    };
    parse_origin_entry(entry).map(Some)
}

fn parse_origin_entry(entry: OriginEntry) -> Result<Observed> {
    let gate = parse(&entry.body).ok_or_else(|| {
        note(Reason::GateRecordInvalid);
        unavailable()
    })?;
    Ok(Observed {
        gate,
        generation: entry.generation.to_string(),
    })
}
/// Why `attempt` does not hold the gate at `expected` (any generation when `None`).
/// Returns `None` when it does.
fn hold_reason(observed: Option<&Observed>, attempt: &str, expected: Option<&str>) -> Option<Reason> {
    match observed {
        None => Some(Reason::GateMissing),
        Some(Observed {gate: Gate::Copying {attempt_id}, generation}) if attempt_id == attempt => {
            expected.is_some_and(|e| e != generation).then_some(Reason::GenerationChanged)
        }
        Some(Observed {gate: Gate::Copying {..}, ..}) => Some(Reason::HeldByOtherAttempt),
        Some(Observed {gate: Gate::Erasing {}, ..}) => Some(Reason::Erasing),
        Some(Observed {gate: Gate::Released {..}, ..}) => Some(Reason::Released),
    }
}
fn is_already_released(observed: Option<&Observed>, attempt: &str, expected: &str) -> bool {
    matches!(
        observed,
        Some(Observed {
            gate: Gate::Released {
                settled_attempt_id,
                released_from_generation,
                ..
            },
            ..
        }) if settled_attempt_id == attempt && released_from_generation == expected
    )
}

fn archive_release_with_io(
    attempt: &str,
    expected: &str,
    mut edge_lookup: impl FnMut() -> Result<Option<Observed>>,
    origin_enabled: bool,
    mut origin_lookup: impl FnMut() -> Result<Option<Observed>>,
    mut write_release: impl FnMut(u64) -> Result<()>,
) -> Result<()> {
    let edge = edge_lookup()?;
    if is_already_released(edge.as_ref(), attempt, expected) {
        return Ok(());
    }
    let mut consulted_origin = false;
    if let Some(edge_reason) = hold_reason(edge.as_ref(), attempt, Some(expected)) {
        if origin_enabled {
            consulted_origin = true;
            let origin = origin_lookup()?;
            if is_already_released(origin.as_ref(), attempt, expected) {
                return Ok(());
            }
            if let Some(reason) = hold_reason(origin.as_ref(), attempt, Some(expected)) {
                note(reason);
                return Err(stale());
            }
        } else {
            note(edge_reason);
            return Err(stale());
        }
    }
    let parsed_expected = generation(expected).ok_or_else(stale)?;
    match write_release(parsed_expected) {
        Ok(()) => Ok(()),
        Err(BlossomError::StorageError(_)) if origin_enabled && !consulted_origin => {
            // A stale edge POP can still show Copying(attempt, expected) after another
            // request already released it; verify idempotent release at origin.
            let origin = origin_lookup()?;
            if is_already_released(origin.as_ref(), attempt, expected) {
                return Ok(());
            }
            if let Some(reason) = hold_reason(origin.as_ref(), attempt, Some(expected)) {
                note(reason);
            }
            Err(stale())
        }
        Err(error) => Err(error),
    }
}

pub(crate) fn archive_release(hash: &str, attempt: &str, expected: &str) -> Result<()> {
    let store = crate::metadata::open_store()?;
    let gate = Gate::Released {
        version: 1,
        settled_attempt_id: attempt.to_owned(),
        released_from_generation: expected.to_owned(),
    };
    archive_release_with_io(
        attempt,
        expected,
        || lookup(&store, hash),
        crate::kv_origin::enabled(),
        || lookup_origin(hash),
        |expected_gen| insert(&store, hash, &gate, Some(expected_gen)),
    )
}

fn archive_release_verified_with_io(
    attempt: &str,
    expected: &str,
    mut edge_lookup: impl FnMut() -> Result<Option<Observed>>,
    origin_enabled: bool,
    mut origin_lookup: impl FnMut() -> Result<Option<Observed>>,
    mut write_release: impl FnMut(u64) -> Result<()>,
) -> Result<()> {
    let parsed_expected = generation(expected).ok_or_else(stale)?;
    match write_release(parsed_expected) {
        Ok(()) => Ok(()),
        Err(BlossomError::StorageError(_)) => {
            let observed = if origin_enabled {
                origin_lookup()?
            } else {
                edge_lookup()?
            };
            if is_already_released(observed.as_ref(), attempt, expected) {
                return Ok(());
            }
            if let Some(reason) = hold_reason(observed.as_ref(), attempt, Some(expected)) {
                note(reason);
            }
            Err(stale())
        }
        Err(error) => Err(error),
    }
}

/// Release a parent gate whose `(attempt, expected)` ownership was already
/// verified earlier in the same request. Uses the generation-conditional CAS
/// directly so lagging edge POPs do not spend an extra origin read before the
/// write, falling back to origin/edge inspection only on precondition conflict.
pub(crate) fn archive_release_verified(hash: &str, attempt: &str, expected: &str) -> Result<()> {
    let store = crate::metadata::open_store()?;
    let gate = Gate::Released {
        version: 1,
        settled_attempt_id: attempt.to_owned(),
        released_from_generation: expected.to_owned(),
    };
    archive_release_verified_with_io(
        attempt,
        expected,
        || lookup(&store, hash),
        crate::kv_origin::enabled(),
        || lookup_origin(hash),
        |expected_gen| insert(&store, hash, &gate, Some(expected_gen)),
    )
}

/// Only a persisted GCS registration receipt may outlive a later demand copy.
/// A different release permits reading that receipt, never settling a writer.
pub(crate) fn replay_archive_registration(
    hash: &str,
    admission: Option<(&str, &str)>,
) -> Result<()> {
    let store = crate::metadata::open_store()?;
    let observed = match crate::kv_origin::lookup(&key(hash))? {
        Some(entry) => entry.map(parse_origin_entry).transpose()?,
        None => lookup(&store, hash)?,
    };
    match observed {
        Some(Observed {
            gate:
                Gate::Released {
                    settled_attempt_id,
                    released_from_generation,
                    ..
                },
            ..
        }) => {
            if let Some((attempt, expected)) = admission {
                if (settled_attempt_id == attempt) != (released_from_generation == expected) {
                    return Err(stale());
                }
            }
            Ok(())
        }
        Some(Observed {
            gate: Gate::Copying { attempt_id },
            generation: current,
        }) => {
            let (attempt, expected) = admission.ok_or_else(stale)?;
            if attempt_id != attempt || current != expected {
                return Err(stale());
            }
            write_archive_release(&store, hash, attempt, generation(expected).ok_or_else(stale)?)
        }
        Some(Observed {
            gate: Gate::Erasing {},
            ..
        }) => Err(BlossomError::Forbidden("Parent is erasing".into())),
        _ => Err(stale()),
    }
}

pub(crate) fn archive_owned(hash:&str,attempt:&str)->Result<bool> {
    Ok(matches!(lookup(&crate::metadata::open_store()?,hash)?,Some(Observed{gate:Gate::Copying{attempt_id},..}) if attempt_id==attempt))
}

/// Use authoritative reads on both sides of the CAS so a cold POP costs
/// exactly the same backend requests as a warm one.
pub(crate) fn bunny_claim(hash: &str, attempt: &str) -> Result<String> {
    let observed = refresh_lagging_copying_gate(hash, attempt, lookup_bunny_gate(hash)?)?;
    claim_observed_bunny_gate(hash, attempt, observed, &BUNNY_PUBLISH_CLAIM_READBACK_DELAYS_MS)
        .map(|(generation, _)| generation)
}

/// Bounded read-after-write retry schedules sized to keep worst-case backend
/// subrequests within Fastly Compute's 32-subrequest limit across `publish`,
/// `finalize`, and `with_delivery_removal`.
const BUNNY_PUBLISH_REFRESH_DELAYS_MS: [u64; 2] = [250, 750];
const BUNNY_PUBLISH_CLAIM_READBACK_DELAYS_MS: [u64; 4] = [200, 500, 1000, 1500];
const BUNNY_PUBLISH_RELEASE_VISIBLE_DELAYS_MS: [u64; 3] = [150, 400, 900];
const BUNNY_REMOVAL_READBACK_DELAYS_MS: [u64; 1] = [500];

fn kv_origin_lag_possible() -> bool {
    #[cfg(test)]
    if crate::storage::config_flag("bunny_fixture_local_gate") {
        return false;
    }
    crate::kv_origin::enabled()
}

/// Yield to the Fastly Compute host timer instead of consuming guest CPU or
/// relying on WASI `poll_oneoff` in production.
fn wait_bunny_gate_interval(duration: std::time::Duration) -> Result<()> {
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
            return Err(unavailable());
        }
        Ok(())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::thread::sleep(duration);
        Ok(())
    }
}

/// Returns true only when the local edge holds cryptographic/causal proof that
/// `origin_attempt` at `origin_generation` has already terminated (matching
/// `Released` or permanent `Erasing`). Stale POPs with older generations return
/// false so genuine contention never triggers extra origin polls.
fn edge_proves_copying_finished(
    origin_attempt: &str,
    origin_generation: &str,
    edge: &Observed,
) -> bool {
    match &edge.gate {
        Gate::Released {
            settled_attempt_id,
            released_from_generation,
            ..
        } => {
            settled_attempt_id == origin_attempt
                && released_from_generation == origin_generation
        }
        Gate::Erasing {} => true,
        Gate::Copying { .. } => false,
    }
}

/// A just-completed `bunny_release` can briefly lag on the KV origin API while
/// the local edge store already proves the release completed. Sleep before
/// re-reading so the caller's initial origin lookup is never repeated at 0ms.
fn refresh_lagging_copying_gate(
    hash: &str,
    attempt: &str,
    observed: Option<Observed>,
) -> Result<Option<Observed>> {
    if !kv_origin_lag_possible() {
        return Ok(observed);
    }
    let Some(Observed {
        gate: Gate::Copying { ref attempt_id },
        ref generation,
    }) = observed
    else {
        return Ok(observed);
    };
    if attempt_id == attempt {
        return Ok(observed);
    }
    let edge_proves_released = crate::metadata::open_store()
        .ok()
        .and_then(|store| lookup(&store, hash).ok().flatten())
        .is_some_and(|edge| edge_proves_copying_finished(attempt_id, generation, &edge));
    if !edge_proves_released {
        return Ok(observed);
    }
    let stale_generation = generation.clone();
    retry_bunny_gate_after_delay_counted(
        observed,
        || lookup_bunny_gate(hash),
        Some(&stale_generation),
        &BUNNY_PUBLISH_REFRESH_DELAYS_MS,
        wait_bunny_gate_interval,
    )
    .map(|(observed, _)| observed)
}

fn is_stale_bunny_readback(observed: Option<&Observed>, previous_generation: Option<&str>) -> bool {
    match (observed, previous_generation) {
        (None, _) => true,
        (Some(current), Some(previous)) => current.generation == previous,
        (Some(_), None) => false,
    }
}

/// Poll `read` after sleeping each interval in `delays_ms` until the origin
/// advances past `previous_generation` (or exhausts the bounded backoff),
/// returning the final observation and how many retry polls were executed.
fn retry_bunny_gate_after_delay_counted(
    mut observed: Option<Observed>,
    mut read: impl FnMut() -> Result<Option<Observed>>,
    previous_generation: Option<&str>,
    delays_ms: &[u64],
    mut sleep: impl FnMut(std::time::Duration) -> Result<()>,
) -> Result<(Option<Observed>, usize)> {
    let mut retries = 0;
    for &ms in delays_ms {
        sleep(std::time::Duration::from_millis(ms))?;
        retries += 1;
        observed = read()?;
        if !is_stale_bunny_readback(observed.as_ref(), previous_generation) {
            return Ok((observed, retries));
        }
    }
    Ok((observed, retries))
}

#[cfg(test)]
fn retry_bunny_gate_after_delay(
    observed: Option<Observed>,
    read: impl FnMut() -> Result<Option<Observed>>,
    previous_generation: Option<&str>,
    delays_ms: &[u64],
    sleep: impl FnMut(std::time::Duration) -> Result<()>,
) -> Result<Option<Observed>> {
    retry_bunny_gate_after_delay_counted(observed, read, previous_generation, delays_ms, sleep)
        .map(|(observed, _)| observed)
}

/// Fastly KV writes (`InsertMode::Add` and CAS updates) can lag briefly before
/// materializing on `kv_origin`; read once immediately and only sleep/retry
/// while origin still shows `None` or the pre-write generation.
fn read_back_bunny_gate_counted(
    mut read: impl FnMut() -> Result<Option<Observed>>,
    previous_generation: Option<&str>,
    delays_ms: &[u64],
    sleep: impl FnMut(std::time::Duration) -> Result<()>,
) -> Result<(Option<Observed>, usize)> {
    let observed = read()?;
    if !is_stale_bunny_readback(observed.as_ref(), previous_generation) {
        return Ok((observed, 0));
    }
    retry_bunny_gate_after_delay_counted(observed, read, previous_generation, delays_ms, sleep)
}

#[cfg(test)]
fn read_back_bunny_gate(
    read: impl FnMut() -> Result<Option<Observed>>,
    previous_generation: Option<&str>,
    delays_ms: &[u64],
    sleep: impl FnMut(std::time::Duration) -> Result<()>,
) -> Result<Option<Observed>> {
    read_back_bunny_gate_counted(read, previous_generation, delays_ms, sleep)
        .map(|(observed, _)| observed)
}

fn claim_observed_bunny_gate(
    hash: &str,
    attempt: &str,
    observed: Option<Observed>,
    readback_delays_ms: &[u64],
) -> Result<(String, usize)> {
    let (previous_generation, previous) = match observed {
        Some(Observed {
            gate: Gate::Copying { attempt_id },
            generation,
        }) if attempt_id == attempt => return Ok((generation, 0)),
        Some(Observed {
            gate: Gate::Released { .. },
            generation: prev,
        }) => {
            let parsed = generation(&prev).ok_or_else(unavailable)?;
            (Some(prev), Some(parsed))
        }
        None => (None, None),
        _ => return Err(stale()),
    };
    let store = crate::metadata::open_store()?;
    insert(
        &store,
        hash,
        &Gate::Copying {
            attempt_id: attempt.to_owned(),
        },
        previous,
    )?;
    let (current, retries) = read_back_bunny_gate_counted(
        || lookup_bunny_gate(hash),
        previous_generation.as_deref(),
        readback_delays_ms,
        wait_bunny_gate_interval,
    )?;
    let current = current.ok_or_else(unavailable)?;
    if hold_reason(Some(&current), attempt, None).is_some() {
        return Err(stale());
    }
    Ok((current.generation, retries))
}

/// The generation was read at origin for this exact attempt. A takeover or
/// erasure changes it, so the conditional write itself fences settlement.
pub(crate) fn bunny_release(hash: &str, attempt: &str, expected: &str) -> Result<()> {
    insert(
        &crate::metadata::open_store()?,
        hash,
        &Gate::Released {
            version: 1,
            settled_attempt_id: attempt.to_owned(),
            released_from_generation: expected.to_owned(),
        },
        Some(generation(expected).ok_or_else(unavailable)?),
    )
}

/// Best-effort wait for a committed `bunny_release` to materialize on the KV
/// origin API so back-to-back requests for the next asset in a family do not
/// observe the just-released `Copying` generation on a different POP.
pub(crate) fn await_bunny_release_visible(hash: &str, previous_generation: &str) {
    if !kv_origin_lag_possible() {
        return;
    }
    let _ = retry_bunny_gate_after_delay_counted(
        None,
        || lookup_bunny_gate(hash),
        Some(previous_generation),
        &BUNNY_PUBLISH_RELEASE_VISIBLE_DELAYS_MS,
        wait_bunny_gate_interval,
    );
}

/// Run a delivery-replica removal with copy exclusion. The permanent erasure
/// state already excludes every publisher and is never released here.
/// Passes `(newly_denied, readback_retried, check_gate)` to `remove` so callers
/// can defer tail work to drain when lag-readback retries consumed subrequests.
/// Keeps the cleanup gate pinned whenever `remove` returns `PurgeStep::Continued`
/// or `Err`, releasing it only once `PurgeStep::Complete` is returned.
pub(crate) fn with_delivery_removal(
    hash: &str,
    should_revoke: impl FnOnce() -> Result<bool>,
    remove: impl FnOnce(bool, bool, &dyn Fn() -> Result<()>) -> Result<crate::b2_cdn_purge::PurgeStep>,
) -> Result<crate::b2_cdn_purge::PurgeStep> {
    let observed = lookup_bunny_gate(hash)?;
    let attempt = format!("bunny-cleanup-{hash}");
    let (generation, newly_denied, readback_retried) = match observed {
        Some(Observed {
            gate: Gate::Erasing {},
            ..
        }) => return remove(false, false, &|| Ok(())),
        Some(Observed {
            gate: Gate::Copying { attempt_id },
            generation,
        }) if attempt_id == attempt => (generation, false, false),
        observed => {
            let revoke = format!("bunny-revoke-{hash}");
            let (previous, revoke_retries) = claim_observed_bunny_gate(
                hash,
                &revoke,
                observed,
                &BUNNY_REMOVAL_READBACK_DELAYS_MS,
            )?;
            match should_revoke() {
                Ok(true) => {}
                Ok(false) => {
                    bunny_release(hash, &revoke, &previous)?;
                    return Ok(crate::b2_cdn_purge::PurgeStep::Complete);
                }
                Err(error) => {
                    bunny_release(hash, &revoke, &previous)?;
                    return Err(error);
                }
            }
            // Pin the obligation before the first delete. Even an appeal
            // between paged deletion attempts must finish erasure and eviction.
            insert(
                &crate::metadata::open_store()?,
                hash,
                &Gate::Copying {
                    attempt_id: attempt.clone(),
                },
                Some(generation(&previous).ok_or_else(unavailable)?),
            )?;
            let (current, cleanup_retries) = read_back_bunny_gate_counted(
                || lookup_bunny_gate(hash),
                Some(&previous),
                &BUNNY_REMOVAL_READBACK_DELAYS_MS,
                wait_bunny_gate_interval,
            )?;
            let current = current.ok_or_else(unavailable)?;
            if hold_reason(Some(&current), &attempt, None).is_some() {
                return Err(stale());
            }
            (current.generation, true, revoke_retries + cleanup_retries > 0)
        }
    };
    let step = remove(newly_denied, readback_retried, &|| {
        check_bunny_gate(hash, &attempt, &generation)
    })?;
    if step == crate::b2_cdn_purge::PurgeStep::Complete {
        bunny_release(hash, &attempt, &generation)?;
    }
    Ok(step)
}

fn lookup_bunny_gate(hash: &str) -> Result<Option<Observed>> {
    // Loopback provider fixtures cannot share the Viceroy runtime's KV state.
    #[cfg(test)]
    if crate::storage::config_flag("bunny_fixture_local_gate") {
        if crate::storage::config_flag("bunny_fixture_meter_gate") {
            // Meter the production origin GET. The fixture API and Viceroy's
            // native KV write store are distinct, so read the actual fence locally.
            crate::kv_origin::lookup(&key(hash))?;
        }
        return lookup(&crate::metadata::open_store()?, hash);
    }
    if crate::kv_origin::enabled() {
        lookup_origin(hash)
    } else {
        lookup(&crate::metadata::open_store()?, hash)
    }
}

pub(crate) fn bunny_settled_generation(hash: &str) -> Result<Option<String>> {
    Ok(lookup_origin(hash)?.and_then(|observed| match observed.gate {
        Gate::Released { .. } => Some(observed.generation),
        _ => None,
    }))
}

pub(crate) fn check_bunny_origin_gate(hash: &str, attempt: &str, expected: &str) -> Result<()> {
    let observed = lookup_origin(hash)?;
    if hold_reason(observed.as_ref(), attempt, Some(expected)).is_some() {
        return Err(stale());
    }
    Ok(())
}

pub(crate) fn check_bunny_gate(hash: &str, attempt: &str, expected: &str) -> Result<()> {
    let observed = lookup_bunny_gate(hash)?;
    if hold_reason(observed.as_ref(), attempt, Some(expected)).is_some() {
        return Err(stale());
    }
    Ok(())
}

/// A received PUT acknowledgement settles the writer. If verification or
/// cleanup then fails, a durable outbox retry can take over the exact gate.
pub(crate) fn handoff_bunny_cleanup(hash: &str, expected: &str) -> Result<()> {
    // The KV generation condition itself fences the writer. Recovery must
    // also work after the failed cleanup spent the backend request budget.
    let expected = generation(expected).ok_or_else(unavailable)?;
    crate::b2_cdn_purge::enqueue(hash, crate::b2_cdn_purge::Phase::Single)?;
    insert(
        &crate::metadata::open_store()?, hash,
        &Gate::Copying { attempt_id: format!("bunny-cleanup-{hash}") }, Some(expected),
    )
}

/// The PG authority first retires the attempt so a late admission cannot authorize bytes.
pub(crate) fn archive_settle_current(hash: &str, attempt: &str) -> Result<()> {
    let store = crate::metadata::open_store()?;
    archive_settle_current_with_io(
        attempt,
        || lookup(&store, hash),
        || {
            crate::kv_origin::lookup(&key(hash))?
                .map(|entry| entry.map(parse_origin_entry).transpose())
                .transpose()
        },
        |generation| write_archive_release(&store, hash, attempt, generation),
    )
}

fn archive_settle_current_with_io(
    attempt: &str,
    mut edge_lookup: impl FnMut() -> Result<Option<Observed>>,
    mut origin_lookup: impl FnMut() -> Result<Option<Option<Observed>>>,
    write_release: impl FnMut(u64) -> Result<()>,
) -> Result<()> {
    // A POP miss cannot acknowledge cleanup while the origin still holds its gate.
    // Preserve edge-only behavior for services without origin-read configuration.
    let (mut observed, origin_enabled) = match origin_lookup()? {
        Some(origin) => (origin, true),
        None => (edge_lookup()?, false),
    };
    let expected = match observed.as_ref() {
        Some(Observed {
            gate: Gate::Copying { attempt_id },
            generation,
        }) if attempt_id == attempt => generation.clone(),
        _ => return Ok(()),
    };
    archive_release_with_io(
        attempt,
        &expected,
        || Ok(observed.take()),
        origin_enabled,
        || Ok(origin_lookup()?.flatten()),
        write_release,
    )
}

fn invalid_copy_settlement() -> BlossomError {
    BlossomError::BadRequest("Invalid copy settlement".into())
}

fn lookup_archive_copy_gate(hash: &str) -> Result<Option<Observed>> {
    crate::kv_origin::required_lookup(&key(hash))?
        .map(parse_origin_entry)
        .transpose()
}

/// Return the CAS generation for an owned copying gate, or None for an exact
/// release already observed at the origin.
pub(crate) fn archive_copy_settlement_precheck(
    hash: &str,
    attempt: &str,
    expected: &str,
) -> Result<Option<u64>> {
    let release_generation = generation(expected).ok_or_else(invalid_copy_settlement)?;
    match lookup_archive_copy_gate(hash)? {
        Some(Observed {
            gate: Gate::Copying { attempt_id },
            generation,
        }) if attempt_id == attempt && generation == expected => Ok(Some(release_generation)),
        Some(Observed {
            gate:
                Gate::Released {
                    settled_attempt_id,
                    released_from_generation,
                    ..
                },
            ..
        }) if settled_attempt_id == attempt && released_from_generation == expected => Ok(None),
        Some(Observed {
            gate: Gate::Erasing {},
            ..
        }) => Err(BlossomError::Forbidden("Parent is erasing".into())),
        _ => Err(invalid_copy_settlement()),
    }
}

pub(crate) fn archive_release_copy(hash: &str, attempt: &str, expected: u64) -> Result<()> {
    // The origin supplied this exact generation. A new gate owner changes it,
    // so the conditional write cannot release a later writer's gate.
    write_archive_release(&crate::metadata::open_store()?, hash, attempt, expected)
}

fn write_archive_release(store: &KVStore, hash: &str, attempt: &str, expected: u64) -> Result<()> {
    insert(
        store,
        hash,
        &Gate::Released {
            version: 1,
            settled_attempt_id: attempt.to_owned(),
            released_from_generation: expected.to_string(),
        },
        Some(expected),
    )
}

pub(crate) fn archive_copy_release_proof(
    hash: &str,
    attempt: &str,
    expected: &str,
) -> Result<serde_json::Value> {
    generation(expected).ok_or_else(invalid_copy_settlement)?;
    match lookup_archive_copy_gate(hash)? {
        Some(Observed {
            gate:
                Gate::Released {
                    version: 1,
                    settled_attempt_id,
                    released_from_generation,
                },
            generation,
        }) if settled_attempt_id == attempt && released_from_generation == expected => {
            Ok(serde_json::json!({
                "version": 1,
                "sha256": hash,
                "attempt": attempt,
                "state": "released",
                "admission_generation": expected,
                "released_from_generation": released_from_generation,
                "parent_generation": generation,
            }))
        }
        Some(Observed {
            gate: Gate::Erasing {},
            ..
        }) => Err(BlossomError::Forbidden("Parent is erasing".into())),
        _ => Err(invalid_copy_settlement()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    fn wire(parent: &str, attempt: &str, fields: serde_json::Value) -> Wire {
        let mut value = serde_json::json!({"version":1,"parent":parent,"attempt_id":attempt});
        value
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        serde_json::from_value(value).unwrap()
    }
    fn seed(store: &KVStore, parent: &str) {
        store.insert(&format!("blob:{parent}"),serde_json::json!({"sha256":parent,"size":9,"type":"video/mp4","uploaded":"2026-01-01T00:00:00Z","owner":"e".repeat(64),"status":"pending"}).to_string()).unwrap();
    }
    #[test]
    fn gate_records_are_strict_and_generations_are_not_numbers_in_json() {
        for body in [
            "null",
            "{}",
            r#"{"state":"erasing","attempt_id":"x"}"#,
            r#"{"state":"released","version":2,"settled_attempt_id":"x","released_from_generation":"1"}"#,
            r#"{"state":"released","version":1,"settled_attempt_id":"x","released_from_generation":"01"}"#,
            r#"{"state":"copying","attempt_id":""}"#,
        ] {
            assert!(parse(body.as_bytes()).is_none(), "{body}");
        }
        assert!(parse(br#"{"state":"released","version":1,"settled_attempt_id":"legacy-attempt","released_from_generation":"18446744073709551615"}"#).is_some());
        assert!(generation("18446744073709551616").is_none());
        for expected in [
            serde_json::json!({"state":"missing","unexpected":true}),
            serde_json::json!({"state":"released","generation":"1","settled_attempt_id":A,"unexpected":true}),
        ] {
            assert!(serde_json::from_value::<Wire>(serde_json::json!({"version":1,"parent":"a".repeat(64),"attempt_id":A,"purpose":"existing_family","expected":expected})).is_err());
        }
    }
    #[test]
    fn archive_hold_reasons_name_the_observed_gate_without_its_values() {
        use crate::archive_diagnostics::Reason;
        let observed = |gate: Gate, generation: &str| Observed {gate, generation: generation.into()};
        let copying = |attempt: &str| Gate::Copying {attempt_id: attempt.into()};
        assert_eq!(hold_reason(None, A, None), Some(Reason::GateMissing));
        assert_eq!(hold_reason(Some(&observed(copying(A), "7")), A, None), None);
        assert_eq!(hold_reason(Some(&observed(copying(A), "7")), A, Some("7")), None);
        assert_eq!(hold_reason(Some(&observed(copying(A), "8")), A, Some("7")), Some(Reason::GenerationChanged));
        assert_eq!(hold_reason(Some(&observed(copying(B), "7")), A, Some("7")), Some(Reason::HeldByOtherAttempt));
        assert_eq!(hold_reason(Some(&observed(Gate::Erasing {}, "7")), A, None), Some(Reason::Erasing));
        let released = Gate::Released {version: 1, settled_attempt_id: A.into(), released_from_generation: "6".into()};
        assert_eq!(hold_reason(Some(&observed(released, "7")), A, None), Some(Reason::Released));
    }
    #[test]
    fn archive_claim_recovers_cold_edge_precondition_failures_from_origin() {
        let observed = |gate: Gate, generation: &str| Observed {
            gate,
            generation: generation.into(),
        };
        let copying = |attempt: &str| Gate::Copying {
            attempt_id: attempt.into(),
        };
        let released = |attempt: &str, from: &str| Gate::Released {
            version: 1,
            settled_attempt_id: attempt.into(),
            released_from_generation: from.into(),
        };

        // 1. Cold edge misses an in-flight claim by the same attempt (e.g. register after transfer).
        let mut writes = Vec::new();
        let mut checks = Vec::new();
        let gen = archive_claim_with_io(
            A,
            || Ok(None),
            true,
            || Ok(Some(observed(copying(A), "42"))),
            |expected| {
                writes.push(expected);
                Err(stale())
            },
            |g| {
                checks.push(g.to_string());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(gen, "42");
        assert_eq!(writes, vec![None]);
        assert!(checks.is_empty());

        // 2. Cold edge misses a Released gate; origin supplies its generation and CAS succeeds.
        let mut writes = Vec::new();
        let mut origin_calls = 0;
        let gen = archive_claim_with_io(
            A,
            || Ok(None),
            true,
            || {
                origin_calls += 1;
                if origin_calls == 1 {
                    Ok(Some(observed(released(B, "40"), "41")))
                } else {
                    Ok(Some(observed(copying(A), "42")))
                }
            },
            |expected| {
                writes.push(expected);
                if expected == Some(41) {
                    Ok(())
                } else {
                    Err(stale())
                }
            },
            |g| {
                assert_eq!(g, "42");
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(gen, "42");
        assert_eq!(writes, vec![None, Some(41)]);

        // 3. Stale edge shows an older Released generation; post-write edge is still stale.
        let mut writes = Vec::new();
        let mut origin_calls = 0;
        let gen = archive_claim_with_io(
            A,
            || Ok(Some(observed(released(B, "9"), "10"))),
            true,
            || {
                origin_calls += 1;
                if origin_calls == 1 {
                    Ok(Some(observed(released(B, "11"), "12")))
                } else {
                    Ok(Some(observed(copying(A), "13")))
                }
            },
            |expected| {
                writes.push(expected);
                if expected == Some(12) {
                    Ok(())
                } else {
                    Err(stale())
                }
            },
            |g| {
                assert_eq!(g, "13");
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(gen, "13");
        assert_eq!(writes, vec![Some(10), Some(12)]);

        // 4. Cold edge misses another attempt's live Copying claim; origin rejects with HeldByOtherAttempt.
        let (result, diagnostic) = crate::archive_diagnostics::item(|| {
            crate::archive_diagnostics::with_stage(crate::archive_diagnostics::Stage::ParentClaim, || {
                archive_claim_with_io(
                    A,
                    || Ok(None),
                    true,
                    || Ok(Some(observed(copying(B), "50"))),
                    |_| Err(stale()),
                    |_| Ok(()),
                )
            })
        });
        assert!(matches!(result, Err(BlossomError::StorageError(_))));
        assert_eq!(
            serde_json::to_value(diagnostic).unwrap(),
            serde_json::json!({"stage":"parent_claim","reason":"held_by_other_attempt"})
        );

        // 5. Cold edge misses Erasing gate; origin rejects with Erasing.
        let (result, diagnostic) = crate::archive_diagnostics::item(|| {
            crate::archive_diagnostics::with_stage(crate::archive_diagnostics::Stage::ParentClaim, || {
                archive_claim_with_io(
                    A,
                    || Ok(None),
                    true,
                    || Ok(Some(observed(Gate::Erasing {}, "51"))),
                    |_| Err(stale()),
                    |_| Ok(()),
                )
            })
        });
        assert!(matches!(result, Err(BlossomError::StorageError(_))));
        assert_eq!(
            serde_json::to_value(diagnostic).unwrap(),
            serde_json::json!({"stage":"parent_claim","reason":"erasing"})
        );

        // 6. Stale edge shows Copying(other), but origin is already Released; CAS proceeds.
        let mut writes = Vec::new();
        let mut origin_calls = 0;
        let gen = archive_claim_with_io(
            A,
            || Ok(Some(observed(copying(B), "60"))),
            true,
            || {
                origin_calls += 1;
                if origin_calls == 1 {
                    Ok(Some(observed(released(B, "60"), "61")))
                } else {
                    Ok(Some(observed(copying(A), "62")))
                }
            },
            |expected| {
                writes.push(expected);
                assert_eq!(expected, Some(61));
                Ok(())
            },
            |g| {
                assert_eq!(g, "62");
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(gen, "62");
        assert_eq!(writes, vec![Some(61)]);

        // 7. When origin reads are disabled, precondition failure stays stale without calling origin.
        let mut origin_called = false;
        let result = archive_claim_with_io(
            A,
            || Ok(None),
            false,
            || {
                origin_called = true;
                Ok(None)
            },
            |_| Err(stale()),
            |_| Ok(()),
        );
        assert!(matches!(result, Err(BlossomError::StorageError(_))));
        assert!(!origin_called);

        // 8. Same-attempt Released gate at origin MUST NOT be re-opened (prevents wedging no-TTL gate).
        let mut writes = Vec::new();
        let (result, diagnostic) = crate::archive_diagnostics::item(|| {
            crate::archive_diagnostics::with_stage(crate::archive_diagnostics::Stage::ParentClaim, || {
                archive_claim_with_io(
                    A,
                    || Ok(None),
                    true,
                    || Ok(Some(observed(released(A, "10"), "11"))),
                    |expected| {
                        writes.push(expected);
                        Err(stale())
                    },
                    |_| Ok(()),
                )
            })
        });
        assert!(matches!(result, Err(BlossomError::StorageError(_))));
        assert_eq!(writes, vec![None]);
        assert_eq!(
            serde_json::to_value(diagnostic).unwrap(),
            serde_json::json!({"stage":"parent_claim","reason":"released"})
        );

        // 9. Stale edge Copying(B) followed by origin lookup error must NOT emit stale reason.
        let (result, diagnostic) = crate::archive_diagnostics::item(|| {
            crate::archive_diagnostics::with_stage(crate::archive_diagnostics::Stage::ParentClaim, || {
                archive_claim_with_io(
                    A,
                    || Ok(Some(observed(copying(B), "70"))),
                    true,
                    || Err(unavailable()),
                    |_| panic!("must not write after failed origin lookup"),
                    |_| Ok(()),
                )
            })
        });
        assert!(matches!(result, Err(BlossomError::MetadataError(_))));
        assert_eq!(
            serde_json::to_value(diagnostic).unwrap(),
            serde_json::json!({"stage":"parent_claim"})
        );

        // 10. If origin was already consulted on edge rejection, a subsequent write conflict does not re-query origin.
        let mut origin_calls = 0;
        let result = archive_claim_with_io(
            A,
            || Ok(Some(observed(copying(B), "80"))),
            true,
            || {
                origin_calls += 1;
                Ok(Some(observed(released(B, "80"), "81")))
            },
            |_| Err(stale()),
            |_| Ok(()),
        );
        assert!(matches!(result, Err(BlossomError::StorageError(_))));
        assert_eq!(origin_calls, 1);

        // 11. If origin returns the exact same expected precondition that already failed, do not duplicate the write.
        let mut writes = Vec::new();
        let result = archive_claim_with_io(
            A,
            || Ok(Some(observed(released(B, "90"), "91"))),
            true,
            || Ok(Some(observed(released(B, "90"), "91"))),
            |expected| {
                writes.push(expected);
                Err(stale())
            },
            |_| Ok(()),
        );
        assert!(matches!(result, Err(BlossomError::StorageError(_))));
        assert_eq!(writes, vec![Some(91)]);

        // 12. Post-write origin readback validates ownership directly without invoking check_claim
        //     (avoiding a second redundant origin HTTP lookup per item under edge lag).
        let mut origin_calls = 0;
        let gen = archive_claim_with_io(
            A,
            || Ok(None),
            true,
            || {
                origin_calls += 1;
                Ok(Some(observed(copying(A), "99")))
            },
            |_| Ok(()),
            |_| panic!("origin-confirmed post-write readback must not re-query via check_claim"),
        )
        .unwrap();
        assert_eq!(gen, "99");
        assert_eq!(origin_calls, 1);

        // 13. Post-write origin readback still rejects unexpected gate states with exact Reason.
        let (result, diagnostic) = crate::archive_diagnostics::item(|| {
            crate::archive_diagnostics::with_stage(
                crate::archive_diagnostics::Stage::ParentClaim,
                || {
                    archive_claim_with_io(
                        A,
                        || Ok(None),
                        true,
                        || Ok(Some(observed(Gate::Erasing {}, "100"))),
                        |_| Ok(()),
                        |_| panic!("must not call check_claim after origin readback"),
                    )
                },
            )
        });
        assert!(matches!(result, Err(BlossomError::StorageError(_))));
        assert_eq!(
            serde_json::to_value(diagnostic).unwrap(),
            serde_json::json!({"stage":"parent_claim","reason":"erasing"})
        );

        // 14. archive_claim_detailed_with_io distinguishes AlreadyOwned (false) from fresh claim (true).
        let (gen, newly_claimed) = archive_claim_detailed_with_io(
            A,
            || Ok(Some(observed(copying(A), "42"))),
            true,
            || panic!("AlreadyOwned on edge must not call origin"),
            |_| panic!("AlreadyOwned must not write"),
            |_| panic!("AlreadyOwned must not call check_claim"),
        )
        .unwrap();
        assert_eq!(gen, "42");
        assert!(!newly_claimed);

        let (gen, newly_claimed) = archive_claim_detailed_with_io(
            A,
            || Ok(None),
            true,
            || Ok(Some(observed(copying(A), "43"))),
            |_| Ok(()),
            |_| panic!("origin-confirmed write must not call check_claim"),
        )
        .unwrap();
        assert_eq!(gen, "43");
        assert!(newly_claimed);
    }

    #[test]
    fn check_edge_fences_rejects_erasing_and_same_attempt_release_only() {
        let observed = |gate: Gate, generation: &str| Observed {
            gate,
            generation: generation.into(),
        };
        let copying = |attempt: &str| Gate::Copying {
            attempt_id: attempt.into(),
        };
        let released = |attempt: &str, from: &str| Gate::Released {
            version: 1,
            settled_attempt_id: attempt.into(),
            released_from_generation: from.into(),
        };

        // Pre-claim lag states (missing, older attempt copying/released, own copying) pass.
        assert!(check_edge_fences(None, A, "10").is_ok());
        assert!(check_edge_fences(Some(&observed(copying(A), "10")), A, "10").is_ok());
        assert!(check_edge_fences(Some(&observed(copying(B), "8")), A, "10").is_ok());
        assert!(check_edge_fences(Some(&observed(released(B, "8"), "9")), A, "10").is_ok());

        // Permanent erasure and release of this attempt or generation are rejected immediately.
        let (res, diag) = crate::archive_diagnostics::item(|| {
            crate::archive_diagnostics::with_stage(
                crate::archive_diagnostics::Stage::ArchiveAdmissionCas,
                || check_edge_fences(Some(&observed(Gate::Erasing {}, "11")), A, "10"),
            )
        });
        assert!(matches!(res, Err(BlossomError::StorageError(_))));
        assert_eq!(
            serde_json::to_value(diag).unwrap(),
            serde_json::json!({"stage":"archive_admission_cas","reason":"erasing"})
        );

        let (res, diag) = crate::archive_diagnostics::item(|| {
            crate::archive_diagnostics::with_stage(
                crate::archive_diagnostics::Stage::ArchiveAdmissionCas,
                || check_edge_fences(Some(&observed(released(A, "10"), "11")), A, "10"),
            )
        });
        assert!(matches!(res, Err(BlossomError::StorageError(_))));
        assert_eq!(
            serde_json::to_value(diag).unwrap(),
            serde_json::json!({"stage":"archive_admission_cas","reason":"released"})
        );
    }

    #[test]
    fn archive_release_verified_writes_directly_and_recovers_idempotent_release_on_conflict() {
        let observed = |gate: Gate, generation: &str| Observed {
            gate,
            generation: generation.into(),
        };
        let released = |attempt: &str, from: &str| Gate::Released {
            version: 1,
            settled_attempt_id: attempt.into(),
            released_from_generation: from.into(),
        };

        // 1. Verified owner writes generation-conditional release directly with 0 edge/origin reads.
        let mut writes = Vec::new();
        archive_release_verified_with_io(
            A,
            "10",
            || panic!("must not read edge before verified CAS write"),
            true,
            || panic!("must not read origin before verified CAS write"),
            |expected| {
                writes.push(expected);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(writes, vec![10]);

        // 2. Precondition conflict checks origin and succeeds idempotently when already released.
        let mut origin_calls = 0;
        archive_release_verified_with_io(
            A,
            "10",
            || panic!("must prefer origin when origin is enabled"),
            true,
            || {
                origin_calls += 1;
                Ok(Some(observed(released(A, "10"), "11")))
            },
            |_| Err(stale()),
        )
        .unwrap();
        assert_eq!(origin_calls, 1);

        // 3. Precondition conflict against Erasing notes Reason::Erasing and rejects.
        let (result, diagnostic) = crate::archive_diagnostics::item(|| {
            crate::archive_diagnostics::with_stage(
                crate::archive_diagnostics::Stage::ParentRelease,
                || {
                    archive_release_verified_with_io(
                        A,
                        "10",
                        || Ok(None),
                        true,
                        || Ok(Some(observed(Gate::Erasing {}, "12"))),
                        |_| Err(stale()),
                    )
                },
            )
        });
        assert!(matches!(result, Err(BlossomError::StorageError(_))));
        assert_eq!(
            serde_json::to_value(diagnostic).unwrap(),
            serde_json::json!({"stage":"parent_release","reason":"erasing"})
        );
    }

    #[test]
    fn archive_release_recovers_idempotent_release_across_cold_and_stale_edges() {
        let observed = |gate: Gate, generation: &str| Observed {
            gate,
            generation: generation.into(),
        };
        let copying = |attempt: &str| Gate::Copying {
            attempt_id: attempt.into(),
        };
        let released = |attempt: &str, from: &str| Gate::Released {
            version: 1,
            settled_attempt_id: attempt.into(),
            released_from_generation: from.into(),
        };

        // 1. Stale edge still shows Copying(A, 10), write hits ItemPreconditionFailed, origin confirms Released(A, 10).
        let mut writes = Vec::new();
        archive_release_with_io(
            A,
            "10",
            || Ok(Some(observed(copying(A), "10"))),
            true,
            || Ok(Some(observed(released(A, "10"), "11"))),
            |expected| {
                writes.push(expected);
                Err(stale())
            },
        )
        .unwrap();
        assert_eq!(writes, vec![10]);

        // 2. Cold edge misses gate completely, single origin read confirms Released(A, 10) without writing.
        let mut origin_calls = 0;
        archive_release_with_io(
            A,
            "10",
            || Ok(None),
            true,
            || {
                origin_calls += 1;
                Ok(Some(observed(released(A, "10"), "11")))
            },
            |_| panic!("must not write when origin already shows released"),
        )
        .unwrap();
        assert_eq!(origin_calls, 1);

        // 3. Cold edge misses gate, origin shows Erasing -> rejects with Reason::Erasing without a second origin call.
        let mut origin_calls = 0;
        let (result, diagnostic) = crate::archive_diagnostics::item(|| {
            crate::archive_diagnostics::with_stage(crate::archive_diagnostics::Stage::ParentRelease, || {
                archive_release_with_io(
                    A,
                    "10",
                    || Ok(None),
                    true,
                    || {
                        origin_calls += 1;
                        Ok(Some(observed(Gate::Erasing {}, "12")))
                    },
                    |_| panic!("must not write against Erasing"),
                )
            })
        });
        assert!(matches!(result, Err(BlossomError::StorageError(_))));
        assert_eq!(origin_calls, 1);
        assert_eq!(
            serde_json::to_value(diagnostic).unwrap(),
            serde_json::json!({"stage":"parent_release","reason":"erasing"})
        );
    }

    #[test]
    fn archive_settlement_drains_origin_owner_on_cold_and_stale_edges() {
        let observed = |gate: Gate, generation: &str| Observed {
            gate,
            generation: generation.into(),
        };
        for edge in [
            None,
            Some(observed(Gate::Copying { attempt_id: B.into() }, "20")),
            Some(observed(
                Gate::Released {
                    version: 1,
                    settled_attempt_id: B.into(),
                    released_from_generation: "19".into(),
                },
                "20",
            )),
        ] {
            let mut edge = edge;
            let mut edge_calls = 0;
            let mut origin_calls = 0;
            let mut writes = Vec::new();
            archive_settle_current_with_io(
                A,
                || {
                    edge_calls += 1;
                    Ok(edge.take())
                },
                || {
                    origin_calls += 1;
                    Ok(Some(Some(observed(
                        Gate::Copying { attempt_id: A.into() },
                        "10",
                    ))))
                },
                |generation| {
                    writes.push(generation);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(writes, vec![10]);
            assert_eq!(origin_calls, 1);
            assert_eq!(edge_calls, 0);
        }
    }

    #[test]
    fn bunny_gate_readback_handles_immediate_lagging_add_lagging_cas_and_takeover() {
        let obs = |gate: Gate, generation: &str| Observed {
            gate,
            generation: generation.into(),
        };
        let released = |gen: &str| {
            obs(
                Gate::Released {
                    version: 1,
                    settled_attempt_id: B.into(),
                    released_from_generation: "1".into(),
                },
                gen,
            )
        };
        let copying = |attempt: &str, gen: &str| {
            obs(
                Gate::Copying {
                    attempt_id: attempt.into(),
                },
                gen,
            )
        };

        // 1. Immediate hit on Add or CAS performs zero sleeps and one read.
        let mut reads = 0;
        let mut sleeps = Vec::new();
        let immediate = read_back_bunny_gate(
            || {
                reads += 1;
                Ok(Some(copying(A, "20")))
            },
            Some("10"),
            &[50, 100],
            |d| {
                sleeps.push(d.as_millis() as u64);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(immediate.unwrap().generation, "20");
        assert_eq!(reads, 1);
        assert!(sleeps.is_empty());

        // 2. Lagging InsertMode::Add (None -> None -> Some) retries with backoff.
        let mut seq = vec![Ok(None), Ok(None), Ok(Some(copying(A, "1")))].into_iter();
        let mut sleeps = Vec::new();
        let added = read_back_bunny_gate(
            || seq.next().unwrap(),
            None,
            &[50, 100, 200],
            |d| {
                sleeps.push(d.as_millis() as u64);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(added.unwrap().generation, "1");
        assert_eq!(sleeps, vec![50, 100]);

        // 3. Lagging CAS update (old gen -> old gen -> new gen) retries until generation advances.
        let mut seq = vec![
            Ok(Some(released("10"))),
            Ok(Some(released("10"))),
            Ok(Some(copying(A, "11"))),
        ]
        .into_iter();
        let mut sleeps = Vec::new();
        let updated = read_back_bunny_gate(
            || seq.next().unwrap(),
            Some("10"),
            &[50, 100, 200],
            |d| {
                sleeps.push(d.as_millis() as u64);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(updated.unwrap().generation, "11");
        assert_eq!(sleeps, vec![50, 100]);

        // 4. Genuine takeover (different generation, different attempt) stops immediately.
        let mut sleeps = Vec::new();
        let takeover = read_back_bunny_gate(
            || Ok(Some(copying(B, "12"))),
            Some("10"),
            &[50, 100],
            |d| {
                sleeps.push(d.as_millis() as u64);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(takeover.unwrap().generation, "12");
        assert!(sleeps.is_empty());

        // 5. Persistent lag exhausts backoff and returns the last observation.
        let mut sleeps = Vec::new();
        let exhausted = read_back_bunny_gate(
            || Ok(None),
            None,
            &[50, 100],
            |d| {
                sleeps.push(d.as_millis() as u64);
                Ok(())
            },
        )
        .unwrap();
        assert!(exhausted.is_none());
        assert_eq!(sleeps, vec![50, 100]);

        // 6. Read error propagates immediately without sleeping.
        let mut sleeps = Vec::new();
        let err = read_back_bunny_gate(
            || Err(unavailable()),
            None,
            &[50, 100],
            |d| {
                sleeps.push(d.as_millis() as u64);
                Ok(())
            },
        );
        assert!(err.is_err());
        assert!(sleeps.is_empty());

        // 7. Sleep-first retry skips redundant 0ms read and stops when origin advances.
        let mut seq = vec![Ok(Some(copying(B, "10"))), Ok(Some(released("11")))].into_iter();
        let mut sleeps = Vec::new();
        let refreshed = retry_bunny_gate_after_delay(
            Some(copying(B, "10")),
            || seq.next().unwrap(),
            Some("10"),
            &[250, 750],
            |d| {
                sleeps.push(d.as_millis() as u64);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(refreshed.unwrap().generation, "11");
        assert_eq!(sleeps, vec![250, 750]);

        // 8. Host timer failure propagates immediately.
        let mut reads = 0;
        let timer_err = retry_bunny_gate_after_delay(
            Some(copying(B, "10")),
            || {
                reads += 1;
                Ok(Some(released("11")))
            },
            Some("10"),
            &[250],
            |_| Err(unavailable()),
        );
        assert!(timer_err.is_err());
        assert_eq!(reads, 0);
    }

    #[test]
    fn edge_proves_copying_finished_rejects_stale_pop_and_accepts_matching_release_or_erasing() {
        let obs = |gate: Gate, generation: &str| Observed {
            gate,
            generation: generation.into(),
        };
        // Older Released from a stale POP (different generation/attempt) must NOT trigger polling.
        assert!(!edge_proves_copying_finished(
            A,
            "20",
            &obs(
                Gate::Released {
                    version: 1,
                    settled_attempt_id: B.into(),
                    released_from_generation: "10".into(),
                },
                "11",
            )
        ));
        // Released with matching attempt but older released_from_generation must NOT trigger.
        assert!(!edge_proves_copying_finished(
            A,
            "20",
            &obs(
                Gate::Released {
                    version: 1,
                    settled_attempt_id: A.into(),
                    released_from_generation: "19".into(),
                },
                "21",
            )
        ));
        // Another Copying state does not prove completion.
        assert!(!edge_proves_copying_finished(
            A,
            "20",
            &obs(Gate::Copying { attempt_id: B.into() }, "25")
        ));
        // Exact matching Released proves A@20 completed.
        assert!(edge_proves_copying_finished(
            A,
            "20",
            &obs(
                Gate::Released {
                    version: 1,
                    settled_attempt_id: A.into(),
                    released_from_generation: "20".into(),
                },
                "21",
            )
        ));
        // Permanent Erasing also proves Copying terminated.
        assert!(edge_proves_copying_finished(
            A,
            "20",
            &obs(Gate::Erasing {}, "22")
        ));
    }

    #[test]
    fn wait_bunny_gate_interval_and_lag_readback_execute_under_host_timer() {
        // Exercises the real wasm32 `fastly_async_io::select` host timer under Viceroy
        // (and std::thread::sleep on host targets).
        wait_bunny_gate_interval(std::time::Duration::ZERO).unwrap();
        wait_bunny_gate_interval(std::time::Duration::from_millis(1)).unwrap();

        let copying = |attempt: &str, gen: &str| Observed {
            gate: Gate::Copying {
                attempt_id: attempt.into(),
            },
            generation: gen.into(),
        };
        let mut seq = vec![Ok(None), Ok(Some(copying(A, "7")))].into_iter();
        let (observed, retries) = read_back_bunny_gate_counted(
            || seq.next().unwrap(),
            None,
            &[1, 1],
            wait_bunny_gate_interval,
        )
        .unwrap();
        assert_eq!(observed.unwrap().generation, "7");
        assert_eq!(retries, 1);

        let mut seq = vec![Ok(Some(copying(A, "7"))), Ok(Some(copying(B, "8")))].into_iter();
        let (observed, retries) = retry_bunny_gate_after_delay_counted(
            Some(copying(A, "7")),
            || seq.next().unwrap(),
            Some("7"),
            &[1, 1],
            wait_bunny_gate_interval,
        )
        .unwrap();
        assert_eq!(observed.unwrap().generation, "8");
        assert_eq!(retries, 2);
    }

    #[test]
    fn bunny_gate_readback_subrequest_budgets_fit_fastly_limit() {
        const FASTLY_MAX_BACKEND_REQUESTS: usize = 32;
        // Publish/finalize worst-case body (3 uploaders + 2 transcode:v1 origin lookups)
        // = 21 HTTP requests; plus claim (8) and release (3) = 32 total.
        let publish_body = 21;
        let publish_claim =
            1 + BUNNY_PUBLISH_REFRESH_DELAYS_MS.len() + 1 + BUNNY_PUBLISH_CLAIM_READBACK_DELAYS_MS.len();
        let publish_release = BUNNY_PUBLISH_RELEASE_VISIBLE_DELAYS_MS.len();
        assert!(publish_body + publish_claim + publish_release <= FASTLY_MAX_BACKEND_REQUESTS);
        // Handoff error path skips release visibility wait and may spend 1 origin read in enqueue.
        assert!(publish_body + publish_claim + 1 <= FASTLY_MAX_BACKEND_REQUESTS);

        // Delivery removal via invalidate_b2_cdn (measured in run-bunny-pilot-revocation-tests.py):
        // - `single` (delivery_targets == 0) measures 31 on base with zero lag retries; when
        //   either readback retries (up to 2 extra origin GETs), `invalidate_bunny_pilot` defers
        //   B2/pilot tail work to the next drain (same as early-defer below) so it never hits 33.
        // - `single-with-rotated-delivery` (delivery_targets == 4, early defer) measures 29 on base.
        let removal_retries = 2 * BUNNY_REMOVAL_READBACK_DELAYS_MS.len();
        assert!(31 <= FASTLY_MAX_BACKEND_REQUESTS);
        assert!(29 + removal_retries <= FASTLY_MAX_BACKEND_REQUESTS);
    }

    #[test]
    fn archive_settlement_preserves_unconfigured_and_unowned_gate_behavior() {
        let mut writes = Vec::new();
        archive_settle_current_with_io(
            A,
            || {
                Ok(Some(Observed {
                    gate: Gate::Copying { attempt_id: A.into() },
                    generation: "10".into(),
                }))
            },
            || Ok(None),
            |generation| {
                writes.push(generation);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(writes, vec![10]);

        archive_settle_current_with_io(
            A,
            || panic!("configured origin must not use the edge view"),
            || {
                Ok(Some(Some(Observed {
                    gate: Gate::Copying { attempt_id: B.into() },
                    generation: "20".into(),
                })))
            },
            |_| panic!("cleanup must not release another attempt"),
        )
        .unwrap();
        let result = archive_settle_current_with_io(
            A,
            || panic!("an unavailable configured origin must remain retryable"),
            || Err(unavailable()),
            |_| panic!("no release without an observed gate"),
        );
        assert!(matches!(result, Err(BlossomError::MetadataError(_))));
    }

    #[test]
    fn archive_settlement_recovers_a_concurrent_release() {
        let mut origin_calls = 0;
        let mut writes = Vec::new();
        archive_settle_current_with_io(
            A,
            || panic!("configured origin must not use the edge view"),
            || {
                origin_calls += 1;
                let (gate, generation) = if origin_calls == 1 {
                    (Gate::Copying { attempt_id: A.into() }, "10")
                } else {
                    (
                        Gate::Released {
                            version: 1,
                            settled_attempt_id: A.into(),
                            released_from_generation: "10".into(),
                        },
                        "11",
                    )
                };
                Ok(Some(Some(Observed { gate, generation: generation.into() })))
            },
            |generation| {
                writes.push(generation);
                Err(stale())
            },
        )
        .unwrap();
        assert_eq!(writes, vec![10]);
        assert_eq!(origin_calls, 2);
    }

    #[test]
    fn archive_settlement_retries_when_its_origin_gate_is_still_owned() {
        let mut writes = 0;
        let result = archive_settle_current_with_io(
            A,
            || panic!("configured origin must not use the edge view"),
            || {
                Ok(Some(Some(Observed {
                    gate: Gate::Copying { attempt_id: A.into() },
                    generation: "10".into(),
                })))
            },
            |generation| {
                assert_eq!(generation, 10);
                writes += 1;
                Err(stale())
            },
        );
        assert!(matches!(result, Err(BlossomError::StorageError(_))));
        assert_eq!(writes, 1);
    }

    #[test]
    #[ignore = "requires local KV fixture; scripts/run-parent-gate-tests.py"]
    fn parent_gate_cas_fences_reacquisition_release_and_erase() {
        let store = crate::metadata::open_store().unwrap();
        let parent = "c1".repeat(32);
        seed(&store, &parent);
        let first = wire(
            &parent,
            A,
            serde_json::json!({"purpose":"existing_family","expected":{"state":"missing"}}),
        );
        execute(&store, "claim", &first).unwrap();
        let copying = lookup(&store, &parent).unwrap().unwrap();
        assert!(execute(
            &store,
            "claim",
            &wire(
                &parent,
                B,
                serde_json::json!({"purpose":"existing_family","expected":{"state":"missing"}})
            )
        )
        .is_err());
        let release = wire(
            &parent,
            A,
            serde_json::json!({"generation":copying.generation}),
        );
        execute(&store, "check", &release).unwrap();
        execute(&store, "release", &release).unwrap();
        let released = lookup(&store, &parent).unwrap().unwrap();
        assert!(
            matches!(&released.gate,Gate::Released {settled_attempt_id,..} if settled_attempt_id==A)
        );
        assert!(!crate::canary::copy_in_progress(&parent).unwrap());
        let expected = serde_json::json!({"purpose":"existing_family","expected":{"state":"released","generation":released.generation,"settled_attempt_id":A}});
        assert!(execute(&store, "claim", &wire(&parent, A, expected.clone())).is_err());
        execute(&store, "claim", &wire(&parent, B, expected)).unwrap();
        assert!(execute(&store, "release", &release).is_err());
        assert!(insert(
            &store,
            &parent,
            &Gate::Erasing {},
            generation(&released.generation)
        )
        .is_err());
        let second = lookup(&store, &parent).unwrap().unwrap();
        execute(
            &store,
            "release",
            &wire(
                &parent,
                B,
                serde_json::json!({"generation":second.generation}),
            ),
        )
        .unwrap();
        let released = lookup(&store, &parent).unwrap().unwrap();
        claim_erasure(&store, &parent).unwrap();
        assert!(insert(
            &store,
            &parent,
            &Gate::Copying {
                attempt_id: A.into()
            },
            generation(&released.generation)
        )
        .is_err());
        assert_eq!(
            lookup(&store, &parent).unwrap().unwrap().gate,
            Gate::Erasing {}
        );
        assert!(execute(&store, "release", &release).is_err());
    }
    fn request(op: &str, token: &str, value: &[u8]) -> Request {
        let mut req = Request::post(format!(
            "https://synthetic.invalid/admin/api/b2-parent-gate/{op}"
        ));
        req.set_header("Authorization", format!("Bearer {token}"));
        req.set_body(value);
        req
    }
    #[test]
    #[ignore = "requires local KV/secret/config fixture; scripts/run-parent-gate-tests.py"]
    fn parent_gate_actual_routes_authenticate_before_body_and_fail_closed() {
        let store = crate::metadata::open_store().unwrap();
        let parent = "c2".repeat(32);
        seed(&store, &parent);
        let value = serde_json::json!({"version":1,"parent":parent,"attempt_id":A,"purpose":"existing_family","expected":{"state":"missing"}}).to_string();
        for token in [
            "fixture-admin-token",
            "fixture-worker-token",
            "fixture-drain-token",
        ] {
            let response =
                crate::route_request(request("claim", token, &vec![b'x'; 8193])).unwrap();
            assert_eq!(response.get_status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                response.get_header_str("Cache-Control"),
                Some("private, no-store")
            );
            assert!(lookup(&store, &parent).unwrap().is_none());
        }
        assert_eq!(
            handle(
                request("claim", "fixture-coordination-token", &vec![b'x'; 8193]),
                "claim"
            )
            .get_status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let original = value.replace("existing_family", "original_write");
        assert_eq!(
            handle(
                request("claim", "fixture-coordination-token", original.as_bytes()),
                "claim"
            )
            .get_status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        let response = crate::route_request(request(
            "claim",
            "fixture-coordination-token",
            value.as_bytes(),
        ))
        .unwrap();
        assert_eq!(response.get_status(), StatusCode::OK);
        store
            .insert(&format!("vanish_in_progress:v1:{}", "e".repeat(64)), "null")
            .unwrap();
        let current = lookup(&store, &parent).unwrap().unwrap();
        let check=serde_json::json!({"version":1,"parent":parent,"attempt_id":A,"generation":current.generation}).to_string();
        assert_eq!(
            handle(
                request("check", "fixture-coordination-token", check.as_bytes()),
                "check"
            )
            .get_status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            lookup(&store, &parent).unwrap().unwrap().gate,
            Gate::Copying {
                attempt_id: A.into()
            }
        );
    }
    #[test]
    #[ignore = "requires disabled local config fixture; scripts/run-parent-gate-tests.py"]
    fn parent_gate_disabled_or_missing_secret_never_mutates() {
        let body=serde_json::json!({"version":1,"parent":"c3".repeat(32),"attempt_id":A,"purpose":"existing_family","expected":{"state":"missing"}}).to_string();
        assert_eq!(
            handle(
                request("claim", "fixture-coordination-token", body.as_bytes()),
                "claim"
            )
            .get_status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        let store = crate::metadata::open_store().unwrap();
        assert!(lookup(&store, &"c3".repeat(32)).unwrap().is_none());
    }

    #[test]
    fn claim_erasure_reports_propagating_on_stale_edge_add_conflict_without_erasing() {
        let mut reads = 0usize;
        let outcome = claim_erasure_with_io(
            || {
                reads += 1;
                Ok(None)
            },
            |_, expected| {
                assert_eq!(expected, None);
                Err(stale())
            },
        )
        .unwrap();
        assert_eq!(outcome, ErasureClaim::Propagating);
        assert_eq!(reads, 2);
    }

    #[test]
    fn claim_erasure_still_rejects_visible_copying_gate_after_add_conflict() {
        let mut reads = 0usize;
        let err = claim_erasure_with_io(
            || {
                reads += 1;
                if reads == 1 {
                    Ok(None)
                } else {
                    Ok(Some(Observed {
                        gate: Gate::Copying {
                            attempt_id: A.into(),
                        },
                        generation: "7".into(),
                    }))
                }
            },
            |_, _| Err(stale()),
        )
        .unwrap_err();
        assert!(matches!(err, BlossomError::StorageError(_)));
    }
}
