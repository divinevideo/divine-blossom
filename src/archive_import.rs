//! Private, default-off archive control plane. No media bytes or provider probes.
use crate::blossom::{ArchiveStorage, BlobMetadata, BlobStatus};
use crate::error::{BlossomError, Result};
use crate::archive_diagnostics::{self, observe_kv, with_stage, KvOperation, Stage};
use crate::{metadata, parent_gate};
use blossom_core::conditional_update::ConditionalJsonMutation as Mutation;
use blossom_core::storage_origin::StorageProvider;
use fastly::http::{Method, StatusCode};
use fastly::kv_store::KVStoreError;
use fastly::{Request, Response};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
};

const MAX_BODY: u64 = 65536;
// A complete request uses two six-read policy checks, two gate reads, and
// one record plus three owner-fence reads per CAS attempt. Four attempts
// cap a single item's origin requests at 30 against the Compute limit of 32.
const COPY_SETTLEMENT_RECORD_ATTEMPTS: usize = 4;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Item {
    sha256: String,
    owner: String,
    attempt: String,
    source: String,
    provenance: String,
    size: u64,
    content_type: String,
    #[serde(default)]
    generation: Option<String>,
    #[serde(default)]
    file_id: Option<String>,
    #[serde(default)]
    bucket: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    version: u32,
    items: Vec<Item>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
struct Registration {
    version: u32,
    id: String,
    sha256: String,
    owner: String,
    size: u64,
    created: bool,
    content_type: String,
    file_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bucket: Option<String>,
}
#[derive(Clone, Default, Serialize, Deserialize)]
struct Record {
    #[serde(default)]
    settled: Vec<String>,
    #[serde(default)]
    created: bool,
    admission: Option<Item>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    copy_admission: Option<bool>,
    #[serde(default)]
    receipts: BTreeMap<String, Registration>,
    #[serde(default)]
    provenance: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    settled_copies: BTreeMap<String, Item>,
}

impl Record {
    fn clear_admission(&mut self) {
        self.admission = None;
        self.copy_admission = None;
    }
}

fn unavailable() -> BlossomError {
    BlossomError::MetadataError("Archive import unavailable".into())
}
fn invalid() -> BlossomError {
    BlossomError::BadRequest("Invalid archive import".into())
}
fn denied() -> BlossomError {
    BlossomError::Forbidden("Archive policy denied".into())
}
fn hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn key(hash: &str) -> String {
    format!("archive:v1:{hash}")
}
fn read(hash: &str) -> Result<Record> {
    match observe_kv(KvOperation::Lookup, metadata::open_store()?.lookup(&key(hash))) {
        Ok(mut r) => serde_json::from_str(&r.take_body().into_string()).map_err(|_| unavailable()),
        Err(KVStoreError::ItemNotFound) => Ok(Record::default()),
        Err(_) => Err(unavailable()),
    }
}
pub(crate) fn erase_record(hash: &str) -> Result<()> {
    // Clear identity/provenance while retaining a generation fence against delayed
    // add-only admission requests. Physical erasure permanently closes the parent gate.
    metadata::update_json_conditionally(
        &key(hash),
        5,
        "clear archive record",
        |_: Option<Record>| {
            Ok(Mutation::Write {
                value: Record::default(),
                result: (),
                time_to_live: None,
            })
        },
    )
}
fn validate(i: &Item) -> Result<()> {
    if !hex(&i.sha256, 64)
        || !hex(&i.owner, 64)
        || !hex(&i.attempt, 32)
        || i.size == 0
        || i.size > 5_000_000_000
        || i.source.is_empty()
        || i.source.len() > 2048
        || i.provenance.is_empty()
        || i.provenance.len() > 1024
        || !i.content_type.starts_with("video/")
        || i.content_type.len() > 100
    {
        return Err(invalid());
    }
    Ok(())
}
fn removed_owner_key(hash: &str, owner: &str) -> String {
    format!(
        "archive-owner-removed:v1:{}",
        hex::encode(Sha256::digest(format!("{hash}:{owner}")))
    )
}
/// Evidence that a previous operation retired this owner's archive authority.
/// This never authorizes access to the blob itself.
pub(crate) fn unlink_pending(hash: &str, owner: &str) -> Result<bool> {
    match metadata::open_store()?.lookup(&removed_owner_key(hash, owner)) {
        Ok(mut entry) => Ok(entry.take_body().into_string() == "unlink_pending"),
        Err(KVStoreError::ItemNotFound) => Ok(false),
        Err(_) => Err(unavailable()),
    }
}

pub(crate) fn unlink_owner(hash: &str, owner: &str) -> Result<()> {
    finish_unlink(hash, owner)?;
    retire_owner_record(hash, owner)
}

// Every value of this permanent marker denies archive writes. Only the pending
// state permits another signed unlink, including after the last list entry is gone.
pub(crate) fn begin_unlink(hash: &str, owner: &str) -> Result<()> {
    let store = metadata::open_store()?;
    write_unlink_marker("unlink_pending", |value| store.insert(&removed_owner_key(hash, owner), value))?;
    retire_owner_record(hash, owner)
}

pub(crate) fn finish_unlink(hash: &str, owner: &str) -> Result<()> {
    let store = metadata::open_store()?;
    write_unlink_marker("true", |value| store.insert(&removed_owner_key(hash, owner), value))
}

fn write_unlink_marker(
    value: &'static str,
    mut insert: impl FnMut(&'static str) -> std::result::Result<(), KVStoreError>,
) -> Result<()> {
    metadata::retry_throttled_write(|| insert(value)).map_err(|_| unavailable())
}

fn retire_owner_record(hash: &str, owner: &str) -> Result<()> {
    metadata::update_json_conditionally(&key(hash), 5, "archive owner removal", |current| {
        let mut record: Record = current.unwrap_or_default();
        record.receipts.remove(owner);
        record.provenance.remove(owner);
        record.settled_copies.retain(|_, item| item.owner != owner);
        if record.admission.as_ref().is_some_and(|a| a.owner == owner) {
            record.clear_admission();
        }
        Ok(Mutation::Write {
            value: record,
            result: (),
            time_to_live: None,
        })
    })
}
fn removed_account_key(owner: &str) -> String {
    format!(
        "archive-account-removed:v1:{}",
        hex::encode(Sha256::digest(owner.to_lowercase()))
    )
}

/// Retire archive authority before the eraser enumerates the creator's list.
/// The same-key generation advance rejects additions prepared before this fence.
#[cfg(test)]
pub(crate) fn fence_account(owner: &str) -> Result<()> {
    fence_vanish_lists(owner, None, false, metadata::fence_user_lists)
}

/// Called under the account vanish lock. When advancing both generations
/// needed an origin read, remember that fact on the permanent removal marker.
/// The next physical pass needs all five credential slots. A freshly created
/// vanish marker, a different operation, or an incomplete fence always refences.
pub(crate) fn fence_vanish_lists(
    owner: &str,
    operation: Option<&str>,
    continuing: bool,
    advance: impl FnOnce(&str) -> Result<()>,
) -> Result<()> {
    let store = metadata::open_store()?;
    let key = removed_account_key(owner);
    let checkpoint = operation.filter(|id| !id.is_empty()).map(|id| {
        format!("lists-fenced:v1:{}", hex::encode(Sha256::digest(id)))
    });
    if let (true, Some(expected)) = (continuing, &checkpoint) {
        match store.lookup(&key) {
            Ok(mut entry) => {
                if entry.take_body().into_string() == *expected {
                    return Ok(());
                }
            }
            Err(KVStoreError::ItemNotFound) => {}
            Err(_) => return Err(unavailable()),
        }
    }
    metadata::retry_throttled_write(|| store.insert(&key, "true")).map_err(|_| unavailable())?;
    advance(owner)?;
    if let Some(checkpoint) = checkpoint {
        if crate::request_bindings::secret_cached("kv_origin_read_token") {
            metadata::retry_throttled_write(|| store.insert(&key, checkpoint.clone()))
                .map_err(|_| unavailable())?;
        }
    }
    Ok(())
}

fn owner_policy_keys(hash: &str, owner: &str) -> [String; 3] {
    [
        removed_owner_key(hash, owner),
        removed_account_key(owner),
        format!("vanish_in_progress:v1:{owner}"),
    ]
}

/// Called inside each ownership CAS mutation, after its generation was observed.
pub(crate) fn owner_allowed(hash: &str, owner: &str) -> Result<()> {
    let store = metadata::open_store()?;
    for key in owner_policy_keys(hash, owner) {
        match observe_kv(KvOperation::Lookup, store.lookup(&key)) {
            Ok(_) => return Err(denied()),
            Err(KVStoreError::ItemNotFound) => {}
            Err(_) => return Err(unavailable()),
        }
    }
    Ok(())
}

fn owner_allowed_at_origin(hash: &str, owner: &str) -> Result<()> {
    owners_allowed_at_origin(std::iter::once(hash), owner, &mut BatchDenials::default())
}

/// Request-local negative evidence takes precedence over edge hits,
/// confirmed sibling memberships, and cached receipts for the whole batch.
#[derive(Default)]
pub(crate) struct BatchDenials {
    accounts: BTreeSet<String>,
    hashes: BTreeSet<(String, String)>,
}

impl BatchDenials {
    fn denies(&self, item: &Item) -> bool {
        self.accounts.contains(&item.owner)
            || self.hashes.contains(&(item.owner.clone(), item.sha256.clone()))
    }
}

pub(crate) fn owners_allowed_at_origin<'a>(
    hashes: impl Iterator<Item = &'a str>,
    owner: &str,
    denials: &mut BatchDenials,
) -> Result<()> {
    for key in [removed_account_key(owner), format!("vanish_in_progress:v1:{owner}")] {
        if crate::kv_origin::required_lookup(&key)?.is_some() {
            denials.accounts.insert(owner.into());
            return Err(denied());
        }
    }
    for hash in hashes {
        if crate::kv_origin::required_lookup(&removed_owner_key(hash, owner))?.is_some() {
            denials.hashes.insert((owner.into(), hash.into()));
            return Err(denied());
        }
    }
    Ok(())
}

fn policy(i: &Item) -> Result<()> {
    owner_allowed(&i.sha256, &i.owner)?;
    if metadata::get_tombstone(&i.sha256)?.is_some()
        || !metadata::get_quarantine_holds(&i.sha256)?
            .active_ids()
            .is_empty()
    {
        return Err(denied());
    }
    // Compare the archive item against the base `blob:<hash>` record (matching
    // `archive_copy_policy_metadata` and `register`) rather than the transcode
    // overlay, so callback-supplied `new_size` cannot cause admit/settle drift.
    media_policy(i, metadata::get_base_blob_metadata_uncached(&i.sha256)?)
}

fn copy_settlement_policy(i: &Item) -> Result<()> {
    owner_allowed_at_origin(&i.sha256, &i.owner)?;
    media_policy(i, metadata::archive_copy_policy_metadata(&i.sha256)?)
}

fn media_policy(i: &Item, metadata: Option<BlobMetadata>) -> Result<()> {
    if metadata.is_some_and(|meta| {
        !matches!(
            meta.serving_status(),
            BlobStatus::Active | BlobStatus::Pending
        ) || meta.size != i.size
            || meta.mime_type != i.content_type
    }) {
        return Err(denied());
    }
    Ok(())
}
enum PrebatchOwnerOutcome {
    Registered(BTreeSet<String>),
    RecheckOrigin,
    Failed {
        diagnostic: Option<archive_diagnostics::Diagnostic>,
    },
}

type PrebatchOwnerList = BTreeMap<String, PrebatchOwnerOutcome>;

#[cfg(test)]
fn admit(i: &Item) -> Result<serde_json::Value> {
    admit_with_prebatch(i, false, None, &mut BatchDenials::default())
}

#[cfg(test)]
fn admit_for(i: &Item, copy: bool) -> Result<serde_json::Value> {
    admit_with_prebatch(i, copy, None, &mut BatchDenials::default())
}

fn replay_receipt(i: &Item, record: &Record, receipt: &Registration) -> Result<serde_json::Value> {
    let matching = record.admission.as_ref().filter(|a| {
        record.copy_admission != Some(true) && a.owner == i.owner && a.attempt == i.attempt
    });
    if receipt.version == 2 {
        // Another owner can replace the retained admission. The saved receipt
        // still needs a gate check, but has no authority to release that writer.
        let admission = match matching {
            Some(a) => Some((a.attempt.as_str(), a.generation.as_deref().ok_or_else(invalid)?)),
            None => None,
        };
        with_stage(Stage::ParentRelease, || {
            parent_gate::replay_archive_registration(&i.sha256, admission)
        })?;
    } else if let Some(a) = matching {
        let generation = a.generation.as_deref().ok_or_else(invalid)?;
        with_stage(Stage::ParentRelease, || {
            parent_gate::archive_release(&i.sha256, &a.attempt, generation)
        })?;
    }
    Ok(serde_json::json!({"receipt":receipt}))
}

/// Whether the `ArchiveAdmissionCas` closure must run the full origin-backed
/// `parent_gate::archive_check` rather than the zero-origin edge-only fence check.
/// Only a fresh uncontended claim when `archive:v1:<hash>` is absent (`InsertMode::Add`)
/// can skip the duplicate origin lookup on attempt 0; `AlreadyOwned` retries, any
/// persisted archive record (including erasure-cleared `Record::default()`), and all
/// CAS retries run the full gate check. If an absent-on-edge read missed a persisted
/// record at origin, `InsertMode::Add` fails with `ItemPreconditionFailed` and retries
/// with `cas_attempt > 0`, which runs the full gate check.
fn admission_cas_requires_full_gate_check(
    newly_claimed: bool,
    cas_attempt: usize,
    record_exists: bool,
) -> bool {
    !newly_claimed || cas_attempt > 0 || record_exists
}

fn admit_with_prebatch(
    i: &Item,
    copy: bool,
    prebatch: Option<&PrebatchOwnerList>,
    denials: &mut BatchDenials,
) -> Result<serde_json::Value> {
    if denials.denies(i) {
        return with_stage(Stage::OwnerList, || Err(denied()));
    }
    with_stage(Stage::Policy, || policy(i))?;
    let record = with_stage(Stage::ArchiveRead, || read(&i.sha256))?;
    if let Some(receipt) = record.receipts.get(&i.owner).filter(|_| !copy) {
        return replay_receipt(i, &record, receipt);
    }
    if record.settled.contains(&i.attempt) {
        return Err(denied());
    }
    // Register ownership before bytes are admitted so vanish can discover the in-flight hash.
    let outcome = prebatch.and_then(|map| map.get(&i.owner));
    match outcome {
        Some(PrebatchOwnerOutcome::Registered(hashes)) if hashes.contains(&i.sha256) => {}
        Some(PrebatchOwnerOutcome::Failed { diagnostic }) => {
            archive_diagnostics::restore(*diagnostic);
            return Err(unavailable());
        }
        _ => {
            with_stage(Stage::OwnerList, || {
                // A primary hit on retry must not erase the batch's origin denial.
                if matches!(outcome, Some(PrebatchOwnerOutcome::RecheckOrigin)) {
                    owners_allowed_at_origin(std::iter::once(i.sha256.as_str()), &i.owner, denials)?;
                }
                metadata::add_archive_user_hashes_observing(
                    &i.owner, std::slice::from_ref(&i.sha256), &[], denials,
                ).map(|_| ())
            })?;
        }
    }
    let (generation, newly_claimed) = with_stage(Stage::ParentClaim, || {
        parent_gate::archive_claim_detailed(&i.sha256, &i.attempt)
    })?;
    if with_stage(Stage::ArchiveRead, || read(&i.sha256))?.settled.contains(&i.attempt) {
        parent_gate::archive_settle_current(&i.sha256, &i.attempt)?;
        return Err(denied());
    }
    with_stage(Stage::Policy, || policy(i))?;
    let created = with_stage(Stage::BlobRead, || metadata::get_blob_metadata_uncached(&i.sha256))?.is_none();
    let mut admitted = i.clone();
    admitted.generation = Some(generation.clone());
    let mut cas_attempt = 0usize;
    with_stage(Stage::ArchiveAdmissionCas, || metadata::update_json_conditionally(&key(&i.sha256), 5, "archive admission", |current| {
        owner_allowed(&i.sha256, &i.owner).map_err(|e| e.to_string())?;
        let record_exists = current.is_some();
        let mut record: Record = current.unwrap_or_default();
        let needs_full_gate_check =
            admission_cas_requires_full_gate_check(newly_claimed, cas_attempt, record_exists);
        if needs_full_gate_check {
            parent_gate::archive_check(&i.sha256, &i.attempt, &generation)
                .map_err(|e| e.to_string())?;
        } else {
            parent_gate::archive_check_edge_fences(&i.sha256, &i.attempt, &generation)
                .map_err(|e| e.to_string())?;
        }
        cas_attempt += 1;
        if record.admission.as_ref() == Some(&admitted) {
            // Neither another route nor a newer edge may relabel an existing admission.
            return Ok(Mutation::Complete(()));
        }
        if record.settled.contains(&i.attempt) {
            return Err("Archive attempt settled".into());
        }
        if record
            .admission
            .as_ref()
            .is_some_and(|a| a.attempt == admitted.attempt && a.generation.is_some())
        {
            return Err("Admission identity changed".into());
        }
        record.created = record.created || created;
        record.admission = Some(admitted.clone());
        record.copy_admission = copy.then_some(true);
        Ok(Mutation::Write {
            value: record,
            result: (),
            time_to_live: None,
        })
    }))?;
    let storage = with_stage(Stage::BlobRead, || metadata::get_blob_metadata_uncached(&i.sha256))?.and_then(|m| m.archive_storage);
    Ok(serde_json::json!({"generation":generation,"storage":storage}))
}
#[cfg(test)]
fn register(i: &Item) -> Result<serde_json::Value> {
    register_original(i, StorageProvider::B2)
}
#[cfg(test)]
fn register_original(i: &Item, provider: StorageProvider) -> Result<serde_json::Value> {
    register_original_with_batch(i, provider, None, None, &mut BatchDenials::default())
}
fn register_original_with_batch(
    i: &Item,
    provider: StorageProvider,
    batch_owner_hashes: Option<&BTreeMap<String, Vec<String>>>,
    confirmed_owner_hashes: Option<&mut BTreeMap<String, BTreeSet<String>>>,
    denials: &mut BatchDenials,
) -> Result<serde_json::Value> {
    if denials.denies(i) {
        return Err(denied());
    }
    policy(i)?;
    let (version, receipt_bucket) = match provider {
        StorageProvider::B2 => (1, None),
        StorageProvider::Gcs => {
            let bucket = i
                .bucket
                .as_ref()
                .filter(|b| !b.is_empty())
                .ok_or_else(invalid)?;
            if i.file_id
                .as_deref()
                .and_then(parent_gate::generation)
                .is_none()
                || bucket != &crate::storage::get_config("gcs_bucket")?
            {
                return Err(invalid());
            }
            (2, Some(bucket.clone()))
        }
    };
    let record = read(&i.sha256)?;
    if record.copy_admission == Some(true)
        && record
            .admission
            .as_ref()
            .is_some_and(|a| a.attempt == i.attempt)
    {
        return Err(invalid());
    }
    if let Some(receipt) = record.receipts.get(&i.owner) {
        if receipt.version != version
            || receipt.bucket != receipt_bucket
            || i.file_id.as_deref() != Some(&receipt.file_id)
        {
            return Err(invalid());
        }
        return replay_receipt(i, &record, receipt);
    }
    // Pausing rollout leaves reconciliation, settlement and existing reads intact.
    if provider == StorageProvider::Gcs
        && crate::storage::optional_config("archive_import_gcs_enabled")?.as_deref() != Some("true")
    {
        return Err(unavailable());
    }
    let a = record.admission.ok_or_else(invalid)?;
    let mut original = i.clone();
    original.file_id = None;
    original.bucket = None;
    if a != original {
        return Err(invalid());
    }
    let generation = i.generation.as_deref().ok_or_else(invalid)?;
    let file_id = i
        .file_id
        .as_ref()
        .filter(|s| !s.is_empty() && s.len() <= 1024)
        .ok_or_else(invalid)?;
    let bucket = i.bucket.as_ref().ok_or_else(invalid)?;
    if provider == StorageProvider::B2 && bucket != &crate::storage::get_config("b2_media_bucket")?
    {
        return Err(invalid());
    }
    let storage = ArchiveStorage {
        provider,
        bucket: bucket.clone(),
        file_id: file_id.clone(),
    };
    let new_metadata:BlobMetadata=serde_json::from_value(serde_json::json!({
        "sha256":i.sha256,"size":i.size,"type":i.content_type,"uploaded":crate::current_timestamp(),
        "owner":i.owner,"status":"pending","transcode_status":"pending","transcript_status":"pending",
    })).map_err(|_|invalid())?;
    let owner_list_confirmed = confirmed_owner_hashes
        .as_deref()
        .and_then(|map| map.get(&i.owner))
        .is_some_and(|hashes| hashes.contains(&i.sha256));
    if !owner_list_confirmed {
        // Verify admission before mutating the list. A redirect may reveal
        // an origin-only removal, so settle that check before storing any
        // owner metadata. Check the gate again inside every blob CAS below.
        parent_gate::archive_check(&i.sha256, &i.attempt, generation)?;
        let observe = batch_owner_hashes
            .and_then(|map| map.get(&i.owner))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let present = metadata::add_archive_user_hashes_observing(
            &i.owner,
            std::slice::from_ref(&i.sha256),
            observe,
            denials,
        )?;
        if let Some(confirmed) = confirmed_owner_hashes {
            let entry = confirmed.entry(i.owner.clone()).or_default();
            entry.insert(i.sha256.clone());
            entry.extend(present);
        }
    }
    metadata::update_json_conditionally(
        &format!("blob:{}", i.sha256),
        5,
        "archive metadata",
        |current: Option<Option<BlobMetadata>>| {
            owner_allowed(&i.sha256, &i.owner).map_err(|e| e.to_string())?;
            parent_gate::archive_check(&i.sha256, &i.attempt, generation)
                .map_err(|e| e.to_string())?;
            if matches!(current, Some(None)) {
                return Ok(Mutation::Complete(Err(denied())));
            }
            let mut meta: BlobMetadata = current.flatten().unwrap_or_else(|| new_metadata.clone());
            if !matches!(
                meta.serving_status(),
                BlobStatus::Active | BlobStatus::Pending
            ) || meta.size != i.size
                || meta.mime_type != i.content_type
            {
                return Err("Archive metadata conflict".into());
            }
            if let Some(existing) = &meta.archive_storage {
                if existing.provider != provider
                    || (provider == StorageProvider::Gcs && existing != &storage)
                {
                    return Ok(Mutation::Complete(Err(invalid())));
                }
                return Ok(Mutation::Complete(Ok(())));
            }
            meta.video_encoding_allowed = false;
            meta.archive_storage = Some(storage.clone());
            Ok(Mutation::Write {
                value: Some(meta),
                result: Ok(()),
                time_to_live: None,
            })
        },
    )??;
    metadata::add_archive_blob_ref(&i.sha256, &i.owner)?;
    policy(i)?;
    let receipt = Registration {
        version,
        bucket: receipt_bucket,
        created: read(&i.sha256)?.created,
        id: hex::encode(Sha256::digest(format!(
            "archive-registration-v1:{}:{}",
            i.sha256, i.owner
        ))),
        sha256: i.sha256.clone(),
        owner: i.owner.clone(),
        size: i.size,
        content_type: i.content_type.clone(),
        file_id: file_id.clone(),
    };
    metadata::update_json_conditionally(&key(&i.sha256), 5, "archive receipt", |current| {
        policy(i).map_err(|_| "Archive policy denied".to_string())?;
        let mut record: Record = current.ok_or_else(|| "Missing admission".to_string())?;
        if record.receipts.get(&i.owner) == Some(&receipt) {
            return Ok(Mutation::Complete(()));
        }
        if record.receipts.contains_key(&i.owner) || record.admission.as_ref() != Some(&a) {
            return Err("Archive admission changed".into());
        }
        record.receipts.insert(i.owner.clone(), receipt.clone());
        record
            .provenance
            .insert(i.owner.clone(), i.provenance.clone());
        Ok(Mutation::Write {
            value: record,
            result: (),
            time_to_live: None,
        })
    })?;
    metadata::invalidate_metadata_cache(&i.sha256);
    parent_gate::archive_release_verified(&i.sha256, &i.attempt, generation)?;
    Ok(serde_json::json!({"receipt":receipt}))
}
fn retire_attempt(i: &Item) -> Result<()> {
    metadata::update_json_conditionally(&key(&i.sha256),5,"archive attempt settlement",|current| {
        let mut record:Record=current.unwrap_or_default();
        if record.settled.contains(&i.attempt){return Ok(Mutation::Complete(()));}
        record.settled.push(i.attempt.clone());
        if record.admission.as_ref().is_some_and(|a|a.attempt==i.attempt){record.clear_admission();}
        Ok(Mutation::Write{value:record,result:(),time_to_live:None})
    })
}
fn retire_copy(i: &Item) -> Result<Item> {
    metadata::update_json_conditionally_from_origin(
        &key(&i.sha256),
        COPY_SETTLEMENT_RECORD_ATTEMPTS,
        "archive copy settlement",
        |current: Option<Record>| {
            if let Err(error) = owner_allowed_at_origin(&i.sha256, &i.owner) {
                return Ok(Mutation::Complete(Err(error)));
            }
            let Some(mut record) = current else {
                return Ok(Mutation::Complete(Err(invalid())));
            };
            if let Some(bound) = record.settled_copies.get(&i.attempt) {
                if bound != i {
                    return Ok(Mutation::Complete(Err(invalid())));
                }
                return Ok(Mutation::Complete(Ok(bound.clone())));
            }
            if record.copy_admission != Some(true)
                || record.admission.as_ref() != Some(i)
                || record.settled.contains(&i.attempt)
            {
                return Ok(Mutation::Complete(Err(invalid())));
            }
            record.settled_copies.insert(i.attempt.clone(), i.clone());
            record.settled.push(i.attempt.clone());
            record.clear_admission();
            Ok(Mutation::Write {
                value: record,
                result: Ok(i.clone()),
                time_to_live: None,
            })
        },
    )?
}

fn process(i: &Item, phase: &str) -> Result<serde_json::Value> {
    with_stage(Stage::Policy, || policy(i))?;
    with_stage(Stage::ArchiveRead, || {
        if !read(&i.sha256)?.receipts.contains_key(&i.owner) {
            return Err(denied());
        }
        Ok(())
    })?;
    match phase {
        "thumbnail" => with_stage(Stage::ProcessThumbnail, || {
            let response = crate::generate_thumbnail_on_demand(&i.sha256, None)?;
            if response.get_status() != StatusCode::OK {
                return Err(unavailable());
            }
            Ok(serde_json::json!({"accepted":true}))
        }),
        "transcode" => with_stage(Stage::ProcessTranscode, || {
            let durably_admitted =
                crate::queue_transcode(&i.sha256, &i.owner).map_err(|_| unavailable())?;
            if !durably_admitted {
                let response = crate::transcode_dispatch_request(
                    crate::CLOUD_RUN_TRANSCODER_HOST,
                    "/transcode",
                    &i.sha256,
                    &i.owner,
                )
                .send(crate::TRANSCODER_BACKEND)
                .map_err(|_| unavailable())?;
                if !response.get_status().is_success() {
                    return Err(unavailable());
                }
            }
            Ok(serde_json::json!({"accepted":true}))
        }),
        "transcript" => with_stage(Stage::ProcessTranscript, || {
            let (host, backend) = crate::transcoder_origin();
            let mut req = Request::post(format!("https://{host}/transcribe"));
            req.set_header("Host", host);
            req.set_header("Content-Type", "application/json");
            req.set_body(serde_json::json!({"hash":i.sha256,"owner":i.owner}).to_string());
            let response = req.send(backend).map_err(|_| unavailable())?;
            if !response.get_status().is_success() {
                return Err(unavailable());
            }
            Ok(serde_json::json!({"accepted":true}))
        }),
        "moderation" => with_stage(Stage::ProcessModeration, || {
            // Moderation runs reactively on user reports; pre-screening archive imports is
            // opt-in via `archive_import_moderation_enabled=true` in blossom_config.
            if crate::storage::optional_config("archive_import_moderation_enabled")?
                .as_deref()
                != Some("true")
            {
                return Ok(serde_json::json!({"accepted":true,"skipped":"reactive_moderation"}));
            }
            let secret = fastly::secret_store::SecretStore::open("blossom_secrets")
                .map_err(|_| unavailable())?
                .get("moderation_api_token")
                .ok_or_else(unavailable)?;
            let token =
                String::from_utf8(secret.plaintext().to_vec()).map_err(|_| unavailable())?;
            let mut req = Request::post("https://moderation-api.divine.video/api/v1/scan");
            req.set_header("Host", "moderation-api.divine.video");
            req.set_header("Content-Type", "application/json");
            req.set_header("Authorization", format!("Bearer {}", token.trim()));
            req.set_body(
                serde_json::json!({"sha256":i.sha256,"pubkey":i.owner,"source":"blossom"})
                    .to_string(),
            );
            let response = req
                .send(crate::MODERATION_API_BACKEND)
                .map_err(|_| unavailable())?;
            if !response.get_status().is_success() {
                return Err(unavailable());
            }
            Ok(serde_json::json!({"accepted":true}))
        }),
        "index" => with_stage(Stage::ProcessIndex, || {
            // Per-owner `list:{owner}`, `blob:{sha256}`, `refs:{sha256}`, and `stats:global`
            // are already updated by `admit`, `register`, and `aggregate`. Skip the global
            // admin dashboard keys (`index:recent` and monolithic `index:users`) so bulk
            // archive imports do not CAS-contend on `index:recent` or breach Fastly KV's
            // 25 MiB value limit on `index:users`.
            Ok(serde_json::json!({"accepted":true,"skipped":"global_index_disabled"}))
        }),
        _ => Err(invalid()),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Aggregate {
    version: u32,
    previous: u64,
    next: u64,
    count: u64,
    bytes: u64,
    mime_counts: BTreeMap<String, u64>,
}
fn aggregate(a: Aggregate) -> Result<serde_json::Value> {
    if a.version != 1
        || a.next <= a.previous
        || a.count > 1000
        || a.bytes > 5_000_000_000_000
        || a.mime_counts.values().sum::<u64>() != a.count
    {
        return Err(invalid());
    }
    metadata::update_json_conditionally("stats:global", 5, "archive statistics", |current| {
        let mut stats: crate::blossom::GlobalStats = current.unwrap_or_default();
        if stats.archive_import_cursor >= a.next {
            return Ok(Mutation::Complete(()));
        }
        if stats.archive_import_cursor != a.previous {
            return Err("Archive aggregate cursor conflict".into());
        }
        stats.total_blobs += a.count;
        stats.total_size_bytes += a.bytes;
        *stats.status_counts.entry("pending".into()).or_default() += a.count;
        *stats.transcode_counts.entry("pending".into()).or_default() += a.count;
        for (mime, count) in &a.mime_counts {
            *stats.mime_type_counts.entry(mime.clone()).or_default() += count;
        }
        stats.archive_import_cursor = a.next;
        Ok(Mutation::Write {
            value: stats,
            result: (),
            time_to_live: None,
        })
    })?;
    Ok(serde_json::json!({"version":1,"checkpoint":a.next}))
}
fn reply(status: StatusCode, value: serde_json::Value) -> Response {
    let mut r = Response::from_status(status);
    r.set_header("Content-Type", "application/json");
    crate::canary::no_store(&mut r);
    r.set_body(value.to_string());
    r
}
pub(crate) fn handle(mut req: Request, op: &str) -> Response {
    let error = |s| reply(s, serde_json::json!({"error":"archive import unavailable"}));
    let Some(token) = crate::admin::extract_bearer_token(&req) else {
        return error(StatusCode::UNAUTHORIZED);
    };
    if crate::admin::validate_bearer_token_against_secret_keys(&token, &["archive_import_token"])
        .is_err()
    {
        return error(StatusCode::UNAUTHORIZED);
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
        || body.len() > MAX_BODY as usize
    {
        return error(StatusCode::BAD_REQUEST);
    }
    if op == "aggregate" {
        return match serde_json::from_slice::<Aggregate>(&body)
            .map_err(|_| invalid())
            .and_then(aggregate)
        {
            Ok(value) => reply(StatusCode::OK, value),
            Err(_) => error(StatusCode::SERVICE_UNAVAILABLE),
        };
    }
    let Ok(batch) = serde_json::from_slice::<Batch>(&body) else {
        return error(StatusCode::BAD_REQUEST);
    };
    let max_items = if op == "settle-copy" { 1 } else { 16 };
    if batch.version != 1 || batch.items.is_empty() || batch.items.len() > max_items {
        return error(StatusCode::BAD_REQUEST);
    }
    let _origin_cap = crate::kv_origin::scope_request_cap(
        crate::kv_origin::ARCHIVE_IMPORT_MAX_ORIGIN_REQUESTS,
    );
    let mut prebatch_owner_list = PrebatchOwnerList::new();
    let mut denials = BatchDenials::default();
    if op == "admit"
        && crate::storage::get_config("archive_import_enabled").is_ok_and(|v| v == "true")
    {
        let mut owners: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for i in &batch.items {
            if validate(i).and_then(|_| policy(i)).is_ok()
                && read(&i.sha256).ok().is_some_and(|record| {
                    !record.receipts.contains_key(&i.owner) && !record.settled.contains(&i.attempt)
                })
            {
                let hashes = owners.entry(i.owner.clone()).or_default();
                if !hashes.contains(&i.sha256) {
                    hashes.push(i.sha256.clone());
                }
            }
        }
        for (owner, hashes) in owners {
            let (result, diagnostic) = archive_diagnostics::item(|| {
                with_stage(Stage::OwnerList, || {
                    metadata::add_archive_user_hashes_observing(&owner, &hashes, &[], &mut denials)
                        .map(|_| ())
                })
            });
            match result {
                Ok(()) => {
                    prebatch_owner_list.insert(
                        owner,
                        PrebatchOwnerOutcome::Registered(hashes.into_iter().collect()),
                    );
                }
                Err(BlossomError::Forbidden(_)) => {
                    // A multi-item refusal may apply to just one hash. Retry
                    // individually rather than poisoning its siblings.
                    if let [hash] = hashes.as_slice() {
                        denials.hashes.insert((owner.clone(), hash.clone()));
                    }
                    prebatch_owner_list.insert(owner, PrebatchOwnerOutcome::RecheckOrigin);
                }
                Err(_) => {
                    prebatch_owner_list.insert(owner, PrebatchOwnerOutcome::Failed { diagnostic });
                }
            }
        }
    }
    let register_owner_hashes: Option<BTreeMap<String, Vec<String>>> =
        matches!(op, "register" | "register-gcs").then(|| {
            let mut owners: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for i in &batch.items {
                if validate(i).is_ok() {
                    let hashes = owners.entry(i.owner.clone()).or_default();
                    if !hashes.contains(&i.sha256) {
                        hashes.push(i.sha256.clone());
                    }
                }
            }
            owners
        });
    let mut confirmed_register_owner_hashes: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let items:Vec<_>=batch.items.iter().map(|i| {
        let (result,diagnostic)=archive_diagnostics::item(|| validate(i).and_then(|_|{
            if matches!(op,"admit"|"admit-copy") && !crate::storage::get_config("archive_import_enabled").is_ok_and(|v|v=="true") {
                let existing_receipt=op=="admit" && read(&i.sha256)?.receipts.contains_key(&i.owner);
                if !existing_receipt && !parent_gate::archive_owned(&i.sha256,&i.attempt)? {
                    return with_stage(Stage::AdmissionPaused, || Err(BlossomError::StorageError("Archive admissions paused".into())));
                }
            }
            match op {
            "admit"=>admit_with_prebatch(i,false,Some(&prebatch_owner_list),&mut denials),
            "admit-copy"=>admit_with_prebatch(i,true,None,&mut denials),
            "register"=>register_original_with_batch(i,StorageProvider::B2,register_owner_hashes.as_ref(),Some(&mut confirmed_register_owner_hashes),&mut denials),
            "register-gcs"=>register_original_with_batch(i, StorageProvider::Gcs,register_owner_hashes.as_ref(),Some(&mut confirmed_register_owner_hashes),&mut denials),
            "check"=>{policy(i)?;parent_gate::archive_check(&i.sha256,&i.attempt,i.generation.as_deref().ok_or_else(invalid)?)?;Ok(serde_json::json!({"checked":true}))},
            "settle"=>{
                retire_attempt(i)?;
                parent_gate::archive_settle_current(&i.sha256,&i.attempt)?;
                Ok(serde_json::json!({"settled":true}))
            },
            "settle-copy"=>{
                let expected = i.generation.as_deref()
                    .filter(|g| parent_gate::generation(g).is_some())
                    .ok_or_else(invalid)?;
                copy_settlement_policy(i)?;
                let generation = parent_gate::archive_copy_settlement_precheck(
                    &i.sha256, &i.attempt, expected
                )?;
                let bound = retire_copy(i)?;
                if let Some(generation) = generation {
                    parent_gate::archive_release_copy(&i.sha256, &i.attempt, generation)?;
                }
                let mut proof = parent_gate::archive_copy_release_proof(&i.sha256, &i.attempt, expected)?;
                copy_settlement_policy(&bound)?;
                proof["owner"] = serde_json::json!(bound.owner);
                Ok(serde_json::json!({"settled": true, "copy_settlement": proof}))
            },
            operation if operation.starts_with("process-") => process(i,operation.trim_start_matches("process-")),
            "reconcile"=>{policy(i)?;let r=read(&i.sha256)?;Ok(serde_json::json!({"receipt":r.receipts.get(&i.owner),"admission":r.admission}))},
            _=>Err(invalid()),
        }}));
        match result {Ok(value)=>serde_json::json!({"sha256":i.sha256,"owner":i.owner,"ok":true,"result":value}),Err(e)=>{
            let code=match e {BlossomError::Forbidden(_)=>"policy_denied",BlossomError::BadRequest(_)=>"invalid",_=>"retry"};
            let mut value=serde_json::json!({"sha256":i.sha256,"owner":i.owner,"ok":false,"error":code});
            if let Some(diagnostic)=diagnostic { value["diagnostic"]=serde_json::json!(diagnostic); }
            value
        }}
    }).collect();
    reply(
        StatusCode::OK,
        serde_json::json!({"version":1,"items":items}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kv_origin::test_origin::with_lookup;
    use blossom_core::kv_origin::OriginEntry;

    // The Viceroy store supplies normal entries. Individual tests can give the
    // origin a different view of a key to model a POP lagging behind the origin.
    fn fixture_origin(key: &str) -> Result<Option<OriginEntry>> {
        match metadata::open_store()?.lookup(key) {
            Ok(mut entry) => Ok(Some(OriginEntry {
                generation: entry.current_generation(),
                body: entry.take_body().into_bytes(),
            })),
            Err(KVStoreError::ItemNotFound) => Ok(None),
            Err(_) => Err(unavailable()),
        }
    }

    fn sample(hash: &str, owner: &str, attempt: &str) -> Item {
        Item {
            sha256: hash.repeat(64),
            owner: owner.repeat(64),
            attempt: attempt.repeat(32),
            source: "gcs:fixture:1".into(),
            provenance: "fixture-manifest:1".into(),
            size: 9,
            content_type: "video/mp4".into(),
            generation: None,
            file_id: None,
            bucket: None,
        }
    }

    #[test]
    fn archive_policy_refuses_media_its_owner_made_private() {
        let item = sample("a", "b", "c");
        let mut existing: BlobMetadata = serde_json::from_value(serde_json::json!({
            "sha256": item.sha256, "size": item.size, "type": item.content_type,
            "uploaded": "2026-01-01T00:00:00Z", "owner": item.owner, "status": "active"
        }))
        .unwrap();
        assert!(media_policy(&item, Some(existing.clone())).is_ok());
        existing.owner_private = true;
        assert!(media_policy(&item, Some(existing)).is_err());
    }

    #[test]
    #[ignore = "requires synthetic KV; scripts/run-archive-import-tests.py"]
    fn archive_vanish_resumes_fenced_operation_with_b2_budget() {
        use crate::storage::{vanish_physical_secret_budget_for, VanishPhysicalSecretBudget};
        let owner = "f".repeat(64);
        let hash = "e".repeat(64);
        metadata::add_to_user_list(&owner, &hash).unwrap();
        let origin_fence = |owner: &str| {
            let _ = crate::request_bindings::secret("kv_origin_read_token");
            metadata::fence_user_lists(owner)
        };
        {
            let _request = crate::request_bindings::begin();
            fence_vanish_lists(&owner, Some("one"), false, origin_fence).unwrap();
            assert_eq!(vanish_physical_secret_budget_for(false, true),
                VanishPhysicalSecretBudget::DeferForKvOriginRetry);
        }
        {
            let _request = crate::request_bindings::begin();
            fence_vanish_lists(&owner, Some("one"), true, origin_fence).unwrap();
            assert_eq!(metadata::get_vanish_blobs(&owner).unwrap(), [hash]);
            assert_eq!(vanish_physical_secret_budget_for(false, true),
                VanishPhysicalSecretBudget::Ready);
        }
        let _request = crate::request_bindings::begin();
        for (operation, continuing) in [("two", true), ("two", true), ("one", false)] {
            assert!(fence_vanish_lists(&owner, Some(operation), continuing, |_| Err(unavailable())).is_err());
        }
        assert!(owner_allowed(&"e".repeat(64), &owner).is_err());
    }

    #[test]
    fn archive_unlink_finalization_retries_throttle_only() {
        let mut attempts = 0;
        write_unlink_marker("true", |value| {
            assert_eq!(value, "true");
            attempts += 1;
            if attempts == 1 { Err(KVStoreError::TooManyRequests) } else { Ok(()) }
        }).unwrap();
        assert_eq!(attempts, 2);
        let mut attempts = 0;
        assert!(write_unlink_marker("true", |_| {
            attempts += 1;
            Err(KVStoreError::ItemPreconditionFailed)
        }).is_err());
        assert_eq!(attempts, 1);
    }

    #[test]
    fn archive_input_rejects_unbounded_or_malformed_identities() {
        let mut i = sample("a", "b", "c");
        assert!(validate(&i).is_ok());
        i.owner = "invalid".into();
        assert!(validate(&i).is_err());
        i = sample("a", "b", "c");
        i.size = 0;
        assert!(validate(&i).is_err());
        assert!(serde_json::from_value::<Batch>(
            serde_json::json!({"version":1,"items":[],"extra":true})
        )
        .is_err());
    }
    #[test]
    #[ignore = "requires synthetic KV and origin fixtures; scripts/run-archive-import-tests.py"]
    fn archive_registration_retry_ownership_erasure_and_range() {
        let mut i = sample("a", "b", "c");
        assert!(metadata::get_blob_metadata(&i.sha256).unwrap().is_none());
        let admitted = admit(&i).unwrap();
        i.generation = Some(admitted["generation"].as_str().unwrap().into());
        assert!(parent_gate::archive_claim(&i.sha256, &"d".repeat(32)).is_err());
        i.file_id = Some("fixture-version".into());
        i.bucket = Some("b2".into());
        let registered = register(&i).unwrap();
        assert_eq!(registered, register(&i).unwrap());
        assert_eq!(registered["receipt"]["version"], 1);
        assert!(registered["receipt"].get("bucket").is_none());
        assert_eq!(registered["receipt"]["owner"], i.owner);
        let meta = metadata::get_blob_metadata(&i.sha256).unwrap().unwrap();
        assert!(meta.archive_storage.is_some());
        assert_eq!(meta.status, BlobStatus::Pending);
        let mut second = sample("a", "d", "e");
        let admitted = admit(&second).unwrap();
        assert_eq!(admitted["storage"], serde_json::json!({"bucket":"b2","file_id":"fixture-version"}));
        second.generation = Some(admitted["generation"].as_str().unwrap().into());
        second.bucket = i.bucket.clone();
        second.file_id = i.file_id.clone();
        register(&second).unwrap();
        let refs = metadata::get_blob_refs(&i.sha256).unwrap();
        assert!(refs.contains(&i.owner) && refs.contains(&second.owner));
        assert_eq!(
            metadata::get_blob_metadata_uncached(&i.sha256)
                .unwrap()
                .unwrap()
                .owner,
            i.owner
        );
        let mut request = Request::get(format!("https://fixture.invalid/{}", i.sha256));
        request.set_header("Range", "bytes=1-3");
        let response = crate::storage::with_uncached_storage_for_test(|| {
            crate::handle_get_blob(request, &format!("/{}", i.sha256))
        })
        .unwrap();
        assert_eq!(response.get_status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(response.into_body().into_string(), "ynt");
        unlink_owner(&i.sha256, &second.owner).unwrap();
        assert!(!read(&i.sha256)
            .unwrap()
            .receipts
            .contains_key(&second.owner));
        assert!(admit(&second).is_err());
        metadata::mark_vanish_in_progress(&i.owner).unwrap();
        assert!(admit(&i).is_err());
        metadata::clear_vanish_in_progress(&i.owner).unwrap();
        parent_gate::claim_erasure(&metadata::open_store().unwrap(), &i.sha256).unwrap();
        let third = sample("a", "f", "f");
        assert!(admit(&third).is_err());
        erase_record(&i.sha256).unwrap();
        assert!(read(&i.sha256).unwrap().receipts.is_empty());
    }
    fn call_items(items: &[Item], op: &str) -> Response {
        let mut request =
            Request::post(format!("https://fixture.invalid/internal/archive/v1/{op}"));
        request.set_header("Authorization", "Bearer fixture-importer");
        request.set_body(serde_json::json!({"version":1,"items":items}).to_string());
        handle(request, op)
    }

    fn call(i: &Item, op: &str) -> serde_json::Value {
        let response = call_items(std::slice::from_ref(i), op);
        assert_eq!(response.get_status(), StatusCode::OK);
        serde_json::from_str(&response.into_body().into_string()).unwrap()
    }

    #[test]
    #[ignore = "requires synthetic KV; scripts/run-archive-import-tests.py"]
    fn archive_gcs_replay_after_demand_rotation() {
        let item = sample("a", "b", "c");
        let mut registration = item.clone();
        registration.generation =
            Some(admit(&item).unwrap()["generation"].as_str().unwrap().into());
        registration.bucket = Some("gcs".into());
        registration.file_id = Some("7".into());
        let result = call(&registration, "register-gcs");
        assert_eq!(result["items"][0]["ok"], true);
        // A later owner replaces the admission while the first receipt stays valid.
        let shared = sample("a", "d", "e");
        let mut second = shared.clone();
        second.generation = Some(admit(&shared).unwrap()["generation"].as_str().unwrap().into());
        second.bucket = registration.bucket.clone();
        second.file_id = registration.file_id.clone();
        let second_result = call(&second, "register-gcs");
        assert_eq!(second_result["items"][0]["ok"], true);
        let hash = &item.sha256;
        let gate = format!("b2-sync:v1:{hash}");
        let worker = "demand-worker";
        let generation = parent_gate::archive_claim(hash, worker).unwrap();
        assert_eq!(call(&shared, "admit")["items"][0]["error"], "retry");
        assert_eq!(call(&second, "register-gcs")["items"][0]["error"], "retry");
        assert_eq!(
            call(&registration, "register-gcs")["items"][0]["error"],
            "retry"
        );
        assert_eq!(call(&item, "admit")["items"][0]["error"], "retry");
        assert!(admit(&sample("a", "d", "e")).is_err());
        parent_gate::archive_check(hash, worker, &generation).unwrap();
        parent_gate::archive_release(hash, worker, &generation).unwrap();
        let released = fixture_origin(&gate).unwrap();
        assert_eq!(call(&shared, "admit"), second_result);
        assert_eq!(call(&second, "register-gcs"), second_result);
        assert_eq!(call(&registration, "register-gcs"), result);
        assert_eq!(call(&item, "admit"), result);
        assert_eq!(fixture_origin(&gate).unwrap(), released);
        let origin_gate = gate.clone();
        with_lookup(
            Box::new(move |key| {
                if key == origin_gate {
                    return Ok(Some(OriginEntry {
                        generation: 100,
                        body: br#"{"state":"erasing"}"#.to_vec(),
                    }));
                }
                fixture_origin(key)
            }),
            || {
                assert_eq!(call(&item, "admit")["items"][0]["error"], "policy_denied");
            },
        );
        // A successor release is never evidence for the original settlement.
        assert!(parent_gate::archive_release(
            hash,
            &item.attempt,
            registration.generation.as_deref().unwrap()
        )
        .is_err());
        parent_gate::claim_erasure(&metadata::open_store().unwrap(), hash).unwrap();
        let erasing = fixture_origin(&gate).unwrap();
        assert_eq!(call(&shared, "admit")["items"][0]["error"], "policy_denied");
        assert_eq!(call(&second, "register-gcs")["items"][0]["error"], "policy_denied");
        assert_eq!(
            call(&registration, "register-gcs")["items"][0]["error"],
            "policy_denied"
        );
        assert_eq!(call(&item, "admit")["items"][0]["error"], "policy_denied");
        assert_eq!(fixture_origin(&gate).unwrap(), erasing);

        // A retry after receipt persistence but before release must still
        // complete its own exact CAS and leave a normal release sentinel.
        let interrupted = "f".repeat(64);
        let original = parent_gate::archive_claim(&interrupted, &item.attempt).unwrap();
        parent_gate::replay_archive_registration(&interrupted, Some((&item.attempt, &original))).unwrap();
        assert!(!parent_gate::archive_owned(&interrupted, &item.attempt).unwrap());
        parent_gate::archive_release(&interrupted, &item.attempt, &original).unwrap();
    }

    #[test]
    #[ignore = "requires synthetic KV; scripts/run-archive-import-tests.py"]
    fn archive_gcs_registration_default_off_keeps_admission() {
        let mut i = sample("a", "b", "c");
        i.generation = Some(admit(&i).unwrap()["generation"].as_str().unwrap().into());
        i.bucket = Some("gcs".into());
        i.file_id = Some("7".into());
        assert_eq!(call(&i, "register-gcs")["items"][0]["error"], "retry");
        assert!(parent_gate::archive_owned(&i.sha256, &i.attempt).unwrap());
        assert!(metadata::get_blob_metadata_uncached(&i.sha256)
            .unwrap()
            .is_none());
        assert_eq!(call(&i, "settle")["items"][0]["ok"], true);
    }

    #[test]
    #[ignore = "requires synthetic KV and media; scripts/run-archive-import-tests.py"]
    fn archive_gcs_registration_ownership_and_demand() {
        let item = sample("1", "b", "c");
        let mut i = item.clone();
        i.generation = Some(admit(&item).unwrap()["generation"].as_str().unwrap().into());
        i.bucket = Some("gcs".into());
        for version in ["0", "+7", "07", "18446744073709551616", "not-a-generation"] {
            i.file_id = Some(version.into());
            assert_eq!(call(&i, "register-gcs")["items"][0]["error"], "invalid");
        }
        i.file_id = Some("7".into());
        let mut wrong = i.clone();
        wrong.bucket = Some("b2".into());
        assert_eq!(call(&wrong, "register-gcs")["items"][0]["error"], "invalid");
        wrong = i.clone();
        wrong.provenance = "different".into();
        assert_eq!(call(&wrong, "register-gcs")["items"][0]["error"], "invalid");
        let result = call(&i, "register-gcs");
        assert_eq!(result["items"][0]["ok"], true);
        let receipt = &result["items"][0]["result"]["receipt"];
        assert_eq!(receipt["version"], 2);
        assert_eq!(
            receipt["id"],
            "86e9cb237a5f553a6d9546c37565e4e8a28e20b66205488158908143cb30e4dc"
        );
        assert_eq!(receipt["bucket"], "gcs");
        assert_eq!(receipt["file_id"], "7");
        assert_eq!(receipt["created"], true);
        assert_eq!(call(&i, "register-gcs"), result);
        assert_eq!(&admit(&item).unwrap()["receipt"], receipt);
        assert_eq!(
            &call(&item, "reconcile")["items"][0]["result"]["receipt"],
            receipt
        );
        assert_eq!(call(&i, "register")["items"][0]["error"], "invalid");

        // Replaying a receipt must not release a later compatibility write.
        let mut copy = sample("1", "b", "f");
        let admitted = admit_for(&copy, true).unwrap();
        copy.generation = Some(admitted["generation"].as_str().unwrap().into());
        copy.bucket = i.bucket.clone();
        copy.file_id = i.file_id.clone();
        assert_eq!(call(&copy, "register-gcs")["items"][0]["error"], "invalid");
        assert_eq!(call(&copy, "admit")["items"][0]["error"], "retry");
        assert!(parent_gate::archive_owned(&copy.sha256, &copy.attempt).unwrap());
        assert_eq!(call(&copy, "settle")["items"][0]["ok"], true);

        let mut second = sample("1", "d", "e");
        let admission = admit(&second).unwrap();
        assert_eq!(
            admission["storage"],
            serde_json::json!({"provider":"gcs","bucket":"gcs","file_id":"7"})
        );
        second.generation = Some(admission["generation"].as_str().unwrap().into());
        second.file_id = Some("7".into());
        second.bucket = Some("b2".into());
        assert_eq!(call(&second, "register")["items"][0]["error"], "invalid");
        second.bucket = i.bucket.clone();
        second.file_id = Some("8".into());
        assert_eq!(
            call(&second, "register-gcs")["items"][0]["error"],
            "invalid"
        );
        second.file_id = i.file_id.clone();
        assert_eq!(call(&second, "register-gcs")["items"][0]["ok"], true);
        let meta = metadata::get_blob_metadata_uncached(&i.sha256)
            .unwrap()
            .unwrap();
        assert_eq!(meta.owner, i.owner);
        assert_eq!(meta.status, BlobStatus::Pending);
        assert!(!meta.allows_video_encoding());
        assert!(metadata::get_blob_refs(&i.sha256)
            .unwrap()
            .contains(&second.owner));

        let path = format!("/{}", i.sha256);
        let store = metadata::open_store().unwrap();
        let hint = format!("b2-demand:v1:{}", i.sha256);
        let head = crate::handle_head_blob(&path, None, None).unwrap();
        assert_eq!(head.get_header_str("X-Content-Length"), Some("9"));
        assert!(matches!(
            store.lookup(&hint),
            Err(KVStoreError::ItemNotFound)
        ));
        let playback = || {
            let mut req = Request::get(format!("https://fixture.invalid{path}"));
            req.set_header("Range", "bytes=1-3");
            crate::storage::with_uncached_storage_for_test(|| crate::handle_get_blob(req, &path))
        };
        let mut first_hint = None;
        for play in 0..3 {
            if play == 2 {
                store.insert(&format!("b2-ready:{}", i.sha256), serde_json::json!({
                    "version":1, "sha256":i.sha256, "key":i.sha256, "verified_sha256":i.sha256,
                    "bucket":"b2", "size":9, "verified_at":1, "destination_version_id":"warm-1",
                    "source_bucket":"gcs", "source_generation":"7",
                }).to_string()).unwrap();
            }
            let response = playback().unwrap();
            assert_eq!(response.get_status(), StatusCode::PARTIAL_CONTENT);
            assert_eq!(
                response.get_header_str("Content-Range"),
                Some("bytes 1-3/9")
            );
            assert!(response.get_header_str("x-goog-generation").is_none());
            assert_eq!(response.into_body().into_string(), "ynt");
            let entry = store.lookup(&hint).unwrap();
            assert_eq!(
                *first_hint.get_or_insert(entry.current_generation()),
                entry.current_generation()
            );
        }
        unlink_owner(&i.sha256, &second.owner).unwrap();
        assert_eq!(
            call(&second, "register-gcs")["items"][0]["error"],
            "policy_denied"
        );
        metadata::update_quarantine_holds(
            &i.sha256,
            "fixture",
            1,
            blossom_core::quarantine::QuarantineAction::Hold,
        )
        .unwrap();
        assert!(playback().is_err());
        assert!(crate::handle_head_blob(&path, None, None).is_err());
        assert_eq!(
            call(&i, "register-gcs")["items"][0]["error"],
            "policy_denied"
        );
        parent_gate::claim_erasure(&store, &i.sha256).unwrap();
        erase_record(&i.sha256).unwrap();
        assert!(read(&i.sha256).unwrap().receipts.is_empty());
    }

    #[test]
    #[ignore = "requires synthetic KV; scripts/run-archive-import-tests.py"]
    fn archive_copy_settlement_requires_copy_admission() {
        with_lookup(Box::new(fixture_origin), || {
            let mut regular = sample("a", "b", "c");
            let admitted = admit(&regular).unwrap();
            assert_eq!(admit_for(&regular, true).unwrap(), admitted);
            regular.generation = Some(admitted["generation"].as_str().unwrap().into());
            assert_eq!(call(&regular, "settle-copy")["items"][0]["error"], "invalid");
            assert_eq!(&read(&regular.sha256).unwrap().admission, &Some(regular.clone()));
            assert_eq!(call(&regular, "check")["items"][0]["ok"], true);
            regular.bucket = Some("b2".into());
            regular.file_id = Some("fixture-version".into());
            assert_eq!(call(&regular, "register")["items"][0]["ok"], true);

            let mut legacy = sample("d", "b", "e");
            legacy.generation = Some(
                admit_for(&legacy, true).unwrap()["generation"].as_str().unwrap().into(),
            );
            let key = key(&legacy.sha256);
            let entry = fixture_origin(&key).unwrap().unwrap();
            let mut stored: serde_json::Value = serde_json::from_slice(&entry.body).unwrap();
            stored.as_object_mut().unwrap().remove("copy_admission");
            metadata::open_store().unwrap().insert(&key, stored.to_string()).unwrap();
            assert_eq!(
                call(&legacy, "reconcile")["items"][0]["result"]["admission"],
                serde_json::to_value(&legacy).unwrap()
            );
            assert_eq!(call(&legacy, "settle-copy")["items"][0]["error"], "invalid");
            assert_eq!(call(&legacy, "settle")["items"][0]["result"]["settled"], true);
            assert!(read(&legacy.sha256).unwrap().admission.is_none());
            parent_gate::claim_erasure(&metadata::open_store().unwrap(), &legacy.sha256).unwrap();

            let unlinked = sample("f", "b", "f");
            admit_for(&unlinked, true).unwrap();
            unlink_owner(&unlinked.sha256, &unlinked.owner).unwrap();
            let record = read(&unlinked.sha256).unwrap();
            assert!(record.admission.is_none());
            assert!(record.copy_admission.is_none());
        });
    }

    #[test]
    #[ignore = "requires synthetic KV; scripts/run-archive-import-tests.py"]
    fn archive_copy_settlement_rechecks_origin_policy_and_bounds_batches() {
        let mut copy = sample("a", "b", "c");
        copy.generation = Some(
            admit_for(&copy, true).unwrap()["generation"].as_str().unwrap().into(),
        );
        let mut second = sample("d", "b", "e");
        let admitted = admit_for(&second, true).unwrap();
        assert_eq!(admit(&second).unwrap(), admitted);
        second.generation = Some(admitted["generation"].as_str().unwrap().into());
        let batch = [copy.clone(), second.clone()];
        assert_eq!(
            call_items(&batch, "settle-copy").get_status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(&read(&copy.sha256).unwrap().admission, &Some(copy.clone()));
        assert_eq!(&read(&second.sha256).unwrap().admission, &Some(second.clone()));
        let reconciled = call_items(&batch, "reconcile");
        assert_eq!(reconciled.get_status(), StatusCode::OK);

        let reads = std::rc::Rc::new(std::cell::Cell::new(0));
        let origin_reads = reads.clone();
        let gate_key = format!("b2-sync:v1:{}", copy.sha256);
        let removed = removed_account_key(&copy.owner);
        let mut gate_reads = 0;
        let unsettled = with_lookup(
            Box::new(move |key| {
                origin_reads.set(origin_reads.get() + 1);
                if key == gate_key {
                    gate_reads += 1;
                    if gate_reads == 2 {
                        let gate = fixture_origin(key)?.unwrap();
                        assert!(matches!(
                            parent_gate::parse(&gate.body),
                            Some(parent_gate::Gate::Released { .. })
                        ));
                    }
                }
                if key == removed && gate_reads == 2 {
                    assert_eq!(fixture_origin(key).unwrap(), None, "edge still permits the owner");
                    return Ok(Some(OriginEntry { generation: 1, body: b"true".to_vec() }));
                }
                fixture_origin(key)
            }),
            || call(&copy, "settle-copy"),
        );
        assert_eq!(unsettled["items"][0]["error"], "policy_denied");
        assert!(unsettled["items"][0]["result"].is_null());
        assert!(reads.get() <= 32);
        assert_eq!(call(&copy, "settle")["items"][0]["result"]["settled"], true);
        // Force three lost CAS writes and let the fourth succeed. The worst-case
        // successful request stays below Fastly's 32 backend-request limit.
        reads.set(0);
        let origin_reads = reads.clone();
        let archive_key = key(&second.sha256);
        let mut record_reads = 0;
        let result = with_lookup(
            Box::new(move |key| {
                origin_reads.set(origin_reads.get() + 1);
                let mut entry = fixture_origin(key)?;
                if key == archive_key {
                    record_reads += 1;
                    if record_reads < 4 {
                        entry.as_mut().unwrap().generation += 1;
                    }
                }
                Ok(entry)
            }),
            || call(&second, "settle-copy"),
        );
        assert_eq!(result["items"][0]["ok"], true);
        assert_eq!(reads.get(), 30);

        let mut erased = sample("f", "b", "f");
        erased.generation = Some(
            admit_for(&erased, true).unwrap()["generation"].as_str().unwrap().into(),
        );
        let blob_key = format!("blob:{}", erased.sha256);
        let result = with_lookup(
            Box::new(move |key| {
                if key == blob_key {
                    return Ok(Some(OriginEntry { generation: 1, body: b"null".to_vec() }));
                }
                fixture_origin(key)
            }),
            || call(&erased, "settle-copy"),
        );
        assert_eq!(result["items"][0]["error"], "policy_denied");
        assert_eq!(&read(&erased.sha256).unwrap().admission, &Some(erased));
    }

    #[test]
    #[ignore = "requires synthetic KV; scripts/run-archive-import-tests.py"]
    fn archive_copy_settlement_uses_origin_during_edge_lag() {
        let mut copy = sample("a", "b", "c");
        copy.generation = Some(
            admit_for(&copy, true).unwrap()["generation"]
                .as_str()
                .unwrap()
                .into(),
        );
        let gate_key = format!("b2-sync:v1:{}", copy.sha256);
        let archive_key = key(&copy.sha256);

        // A matching edge entry is insufficient without origin confirmation.
        assert_eq!(call(&copy, "settle-copy")["items"][0]["error"], "retry");
        assert_eq!(read(&copy.sha256).unwrap().admission, Some(copy.clone()));

        let origin_generation = u64::MAX;
        let mut reads = 0;
        let origin_gate_key = gate_key.clone();
        let completed = with_lookup(
            Box::new(move |key| {
                let mut observed = fixture_origin(key)?;
                if key == origin_gate_key {
                    reads += 1;
                    if reads == 2 {
                        let entry = observed.as_mut().unwrap();
                        assert!(matches!(
                            parent_gate::parse(&entry.body),
                            Some(parent_gate::Gate::Released { .. })
                        ));
                        entry.generation = origin_generation;
                    }
                }
                Ok(observed)
            }),
            || call(&copy, "settle-copy"),
        );
        let proof = &completed["items"][0]["result"]["copy_settlement"];
        assert_eq!(proof["parent_generation"], origin_generation.to_string());

        let mut released = fixture_origin(&gate_key).unwrap().unwrap();
        assert_ne!(released.generation, origin_generation);
        released.generation = origin_generation;
        let retained = fixture_origin(&archive_key).unwrap().unwrap();
        let edge_binding = retained.body.clone();
        metadata::open_store().unwrap().delete(&archive_key).unwrap();
        let origin_gate_key = gate_key.clone();
        let origin_archive_key = archive_key.clone();
        let replay = with_lookup(
            Box::new(move |key| {
                if key == origin_gate_key {
                    Ok(Some(released.clone()))
                } else if key == origin_archive_key {
                    Ok(Some(retained.clone()))
                } else {
                    fixture_origin(key)
                }
            }),
            || call(&copy, "settle-copy"),
        );
        assert_eq!(replay, completed);
        metadata::open_store().unwrap().insert(&archive_key, edge_binding).unwrap();

        // The gate can advance between an exact origin precheck and proof readback.
        // The POP still reports the old release and its retained binding.
        let mut gate_reads = 0;
        let moved = with_lookup(
            Box::new(move |key| {
                if key == gate_key {
                    gate_reads += 1;
                    if gate_reads == 2 {
                        return Ok(Some(OriginEntry {
                            generation: 3,
                            body: serde_json::json!({"state":"copying","attempt_id":"new-attempt"})
                                .to_string()
                                .into_bytes(),
                        }));
                    }
                }
                fixture_origin(key)
            }),
            || call(&copy, "settle-copy"),
        );
        assert_eq!(moved["items"][0]["error"], "invalid");

        let unavailable = with_lookup(Box::new(|_| Err(unavailable())), || {
            call(&copy, "settle-copy")
        });
        assert_eq!(unavailable["items"][0]["error"], "retry");
    }

    #[test]
    #[ignore = "requires synthetic KV; scripts/run-archive-import-tests.py"]
    fn archive_copy_settlement_requires_exact_release_proof() {
        with_lookup(Box::new(fixture_origin), assert_exact_release_proof);
    }

    fn assert_exact_release_proof() {
        let mut original=sample("a","b","c");
        original.generation=Some(admit(&original).unwrap()["generation"].as_str().unwrap().into());
        original.file_id=Some("fixture-version".into());original.bucket=Some("b2".into());
        register(&original).unwrap();
        let mut copy=sample("a","b","d");
        copy.generation=Some(admit_for(&copy,true).unwrap()["generation"].as_str().unwrap().into());
        for generation in ["0","1"] {
            assert_ne!(copy.generation.as_deref(),Some(generation));
            let mut wrong=copy.clone();wrong.generation=Some(generation.into());
            assert_eq!(call(&wrong, "settle-copy")["items"][0]["error"], "invalid");
            assert!(!read(&copy.sha256).unwrap().settled.contains(&copy.attempt));
            parent_gate::archive_check(&copy.sha256,&copy.attempt,copy.generation.as_deref().unwrap()).unwrap();
        }
        let completed=call(&copy,"settle-copy");
        assert_eq!(completed["items"][0]["ok"],true);
        assert!(read(&copy.sha256).unwrap().copy_admission.is_none());
        let proof=&completed["items"][0]["result"]["copy_settlement"];
        assert_eq!(proof["version"],1);assert_eq!(proof["state"],"released");
        assert_eq!(proof["owner"],copy.owner);assert_eq!(proof["attempt"],copy.attempt);
        assert_eq!(proof["sha256"],copy.sha256);
        assert_eq!(proof["admission_generation"].as_str(),copy.generation.as_deref());
        assert_eq!(proof["released_from_generation"].as_str(),copy.generation.as_deref());
        assert!(parent_gate::generation(proof["parent_generation"].as_str().unwrap()).is_some());
        // A lost response retries settlement only, never the retired admission.
        assert_eq!(call(&copy,"settle-copy"),completed);
        let mut wrong_owner=copy.clone();wrong_owner.owner="e".repeat(64);
        assert_eq!(
            call(&wrong_owner, "settle-copy")["items"][0]["error"],
            "invalid"
        );
        let mut wrong_source=copy.clone();wrong_source.source="gcs:fixture:different".into();
        assert_eq!(
            call(&wrong_source, "settle-copy")["items"][0]["error"],
            "invalid"
        );
        let mut wrong_provenance=copy.clone();wrong_provenance.provenance="another-manifest".into();
        assert_eq!(
            call(&wrong_provenance, "settle-copy")["items"][0]["error"],
            "invalid"
        );
        assert!(admit_for(&copy,true).is_err());
        let mut other=sample("a","b","e");
        other.generation=Some(admit_for(&other,true).unwrap()["generation"].as_str().unwrap().into());
        assert_eq!(call(&copy, "settle-copy")["items"][0]["error"], "invalid");
        parent_gate::archive_check(&other.sha256,&other.attempt,other.generation.as_deref().unwrap()).unwrap();
        assert!(matches!(
            parent_gate::archive_copy_release_proof(
                &copy.sha256,
                &copy.attempt,
                copy.generation.as_deref().unwrap()
            ),
            Err(BlossomError::BadRequest(_))
        ));
        assert_eq!(call(&other,"settle-copy")["items"][0]["ok"],true);
        assert_eq!(call(&copy, "settle-copy")["items"][0]["error"], "invalid");
        let mut missing=sample("f","b","f");missing.generation=Some("1".into());
        assert_eq!(
            call(&missing, "settle-copy")["items"][0]["error"],
            "invalid"
        );
        assert!(!read(&missing.sha256).unwrap().settled.contains(&missing.attempt));
        let mut erasing=sample("a","b","f");
        erasing.generation=Some(admit_for(&erasing,true).unwrap()["generation"].as_str().unwrap().into());
        assert_eq!(call(&erasing,"settle-copy")["items"][0]["ok"],true);
        parent_gate::claim_erasure(&metadata::open_store().unwrap(),&erasing.sha256).unwrap();
        let denied=call(&erasing,"settle-copy");
        assert_eq!(denied["items"][0]["error"],"policy_denied");
        assert!(parent_gate::archive_claim(&erasing.sha256,&"1".repeat(32)).is_err());
        let mut unlinked=sample("f","9","8");
        unlinked.generation=Some(admit(&unlinked).unwrap()["generation"].as_str().unwrap().into());
        unlinked.file_id=Some("fixture-unlink".into());unlinked.bucket=Some("b2".into());register(&unlinked).unwrap();
        let mut unlinked_copy=sample("f","9","9");
        unlinked_copy.generation=Some(admit_for(&unlinked_copy,true).unwrap()["generation"].as_str().unwrap().into());
        assert_eq!(call(&unlinked_copy,"settle-copy")["items"][0]["ok"],true);
        unlink_owner(&unlinked_copy.sha256,&unlinked_copy.owner).unwrap();
        assert!(read(&unlinked_copy.sha256).unwrap().settled_copies.is_empty());
        assert_eq!(call(&unlinked_copy,"settle-copy")["items"][0]["error"],"policy_denied");
        let mut forged=unlinked_copy.clone();forged.owner="a".repeat(64);
        assert_eq!(call(&forged, "settle-copy")["items"][0]["error"], "invalid");
        let mut historical=sample("8","9","a");
        historical.generation=Some(admit(&historical).unwrap()["generation"].as_str().unwrap().into());
        historical.file_id=Some("fixture-historical".into());historical.bucket=Some("b2".into());register(&historical).unwrap();
        let mut historical_copy=sample("8","9","b");
        historical_copy.generation=Some(admit_for(&historical_copy,true).unwrap()["generation"].as_str().unwrap().into());
        assert_eq!(call(&historical_copy,"settle")["items"][0]["ok"],true);
        assert_eq!(
            call(&historical_copy, "settle-copy")["items"][0]["error"],
            "invalid"
        );
        assert!(read(&historical_copy.sha256).unwrap().settled_copies.is_empty());
        let mut partial = sample("2", "b", "3");
        partial.generation =
            Some(parent_gate::archive_claim(&partial.sha256, &partial.attempt).unwrap());
        assert_eq!(
            call(&partial, "settle-copy")["items"][0]["error"],
            "invalid"
        );
        assert!(!read(&partial.sha256)
            .unwrap()
            .settled
            .contains(&partial.attempt));
        parent_gate::archive_check(
            &partial.sha256,
            &partial.attempt,
            partial.generation.as_deref().unwrap(),
        )
        .unwrap();
        metadata::open_store()
            .unwrap()
            .insert(&key(&partial.sha256), "not valid JSON")
            .unwrap();
        assert_eq!(call(&partial, "settle-copy")["items"][0]["error"], "retry");
        let mut revoked = sample("3", "7", "4");
        revoked.generation = Some(
            admit_for(&revoked, true).unwrap()["generation"]
                .as_str()
                .unwrap()
                .into(),
        );
        metadata::mark_vanish_in_progress(&revoked.owner).unwrap();
        assert_eq!(
            call(&revoked, "settle-copy")["items"][0]["error"],
            "policy_denied"
        );
        assert!(matches!(
            retire_copy(&revoked),
            Err(BlossomError::Forbidden(_))
        ));
        parent_gate::archive_check(
            &revoked.sha256,
            &revoked.attempt,
            revoked.generation.as_deref().unwrap(),
        )
        .unwrap();
        assert_eq!(call(&revoked, "settle")["items"][0]["ok"], true);
        assert!(read(&revoked.sha256).unwrap().copy_admission.is_none());
        parent_gate::claim_erasure(&metadata::open_store().unwrap(), &revoked.sha256).unwrap();
        for (hash, reason) in [("4", "quarantine"), ("5", "tombstone")] {
            let mut blocked = sample(hash, "8", "5");
            blocked.generation = Some(
                admit_for(&blocked, true).unwrap()["generation"]
                    .as_str()
                    .unwrap()
                    .into(),
            );
            if reason == "quarantine" {
                metadata::update_quarantine_holds(
                    &blocked.sha256,
                    "fixture-hold",
                    1,
                    blossom_core::quarantine::QuarantineAction::Hold,
                )
                .unwrap();
            } else {
                metadata::put_tombstone(&blocked.sha256, "fixture removal").unwrap();
            }
            assert_eq!(
                call(&blocked, "settle-copy")["items"][0]["error"],
                "policy_denied"
            );
            parent_gate::archive_check(
                &blocked.sha256,
                &blocked.attempt,
                blocked.generation.as_deref().unwrap(),
            )
            .unwrap();
            assert_eq!(call(&blocked, "settle")["items"][0]["ok"], true);
            parent_gate::claim_erasure(&metadata::open_store().unwrap(), &blocked.sha256).unwrap();
        }
    }
    #[test]
    #[ignore = "requires synthetic KV; scripts/run-archive-import-tests.py"]
    fn archive_partial_admission_can_settle_without_record() {
        let i = sample("c", "d", "e");
        parent_gate::archive_claim(&i.sha256, &i.attempt).unwrap();
        assert!(read(&i.sha256).unwrap().admission.is_none());
        metadata::mark_vanish_in_progress(&i.owner).unwrap();
        assert!(admit(&i).is_err());
        assert_eq!(call(&i, "settle-copy")["items"][0]["error"], "invalid");
        let mut proof_request = i.clone();
        proof_request.generation = Some(parent_gate::archive_claim(&i.sha256, &i.attempt).unwrap());
        assert_eq!(
            with_lookup(Box::new(fixture_origin), || call(&proof_request, "settle-copy"))["items"][0]["error"],
            "policy_denied"
        );
        assert!(parent_gate::claim_erasure(&metadata::open_store().unwrap(), &i.sha256).is_err());
        assert_eq!(call(&i, "settle")["items"][0]["ok"], true);
        assert_eq!(call(&i, "settle")["items"][0]["ok"], true);
        metadata::clear_vanish_in_progress(&i.owner).unwrap();
        assert!(
            admit(&i).is_err(),
            "a late retry must not reopen a retired admission"
        );
        parent_gate::claim_erasure(&metadata::open_store().unwrap(), &i.sha256).unwrap();
    }
    #[test]
    #[ignore = "requires synthetic KV; scripts/run-archive-import-tests.py"]
    fn archive_ownership_cas_rejects_writes_prepared_before_unlink() {
        let mut original = sample("a", "b", "c");
        let admission = admit(&original).unwrap();
        original.generation = Some(admission["generation"].as_str().unwrap().into());
        original.file_id = Some("fixture-version".into());
        original.bucket = Some("b2".into());
        register(&original).unwrap();
        let mut delayed = sample("a", "d", "e");
        let admission = admit(&delayed).unwrap();
        delayed.generation = Some(admission["generation"].as_str().unwrap().into());
        delayed.file_id = original.file_id.clone();
        delayed.bucket = original.bucket.clone();
        let store = metadata::open_store().unwrap();
        let list_key = format!("list:{}", delayed.owner);
        let refs_key = format!("refs:{}", delayed.sha256);
        // Pause the writer after its CAS lookup and policy check, before insert.
        let record_key = key(&delayed.sha256);
        let mut record_snapshot = store.lookup(&record_key).unwrap();
        let record_generation = record_snapshot.current_generation();
        let stale_record = record_snapshot.take_body().into_string();
        let list_generation = store.lookup(&list_key).unwrap().current_generation();
        let refs_generation = store.lookup(&refs_key).unwrap().current_generation();
        owner_allowed(&delayed.sha256, &delayed.owner).unwrap();
        metadata::mark_vanish_in_progress(&delayed.owner).unwrap();
        metadata::remove_from_blob_refs(&delayed.sha256, &delayed.owner).unwrap();
        metadata::update_user_list_for_vanish(&delayed.owner, &[delayed.sha256.clone()], &[])
            .unwrap();
        metadata::clear_vanish_in_progress(&delayed.owner).unwrap();
        assert_eq!(call(&delayed, "settle")["items"][0]["ok"], true);
        // Resume the stale writes after erasure and settlement both returned.
        for (key, generation, value) in [
            (record_key, record_generation, stale_record),
            (
                list_key,
                list_generation,
                serde_json::json!([delayed.sha256]).to_string(),
            ),
            (
                refs_key,
                refs_generation,
                serde_json::json!([original.owner, delayed.owner]).to_string(),
            ),
        ] {
            assert!(matches!(
                store
                    .build_insert()
                    .if_generation_match(generation)
                    .execute(&key, value),
                Err(KVStoreError::ItemPreconditionFailed)
            ));
        }
        assert!(
            metadata::add_archive_user_hashes(&delayed.owner, &[delayed.sha256.clone()]).is_err()
        );
        assert!(metadata::add_archive_blob_ref(&delayed.sha256, &delayed.owner).is_err());
        assert!(register(&delayed).is_err());
        assert!(read(&delayed.sha256).unwrap().admission.is_none());
        assert!(metadata::get_user_blobs(&delayed.owner).unwrap().is_empty());
        assert_eq!(
            metadata::get_blob_refs(&delayed.sha256).unwrap(),
            vec![original.owner]
        );
        // A brand-new admission paused while the account list was absent is also fenced.
        let late = sample("f", "e", "f");
        let key = format!("list:{}", late.owner);
        assert!(matches!(
            store.lookup(&key),
            Err(KVStoreError::ItemNotFound)
        ));
        owner_allowed(&late.sha256, &late.owner).unwrap();
        metadata::mark_vanish_in_progress(&late.owner).unwrap();
        metadata::update_user_list_for_vanish(&late.owner, &[], &[]).unwrap();
        metadata::clear_vanish_in_progress(&late.owner).unwrap();
        assert!(matches!(
            store
                .build_insert()
                .mode(fastly::kv_store::InsertMode::Add)
                .execute(&key, serde_json::json!([late.sha256]).to_string()),
            Err(KVStoreError::ItemPreconditionFailed)
        ));
        assert!(admit(&late).is_err());
        unlink_owner(&late.sha256, &late.owner).unwrap();
        assert!(matches!(
            store
                .build_insert()
                .mode(fastly::kv_store::InsertMode::Add)
                .execute(&format!("archive:v1:{}", late.sha256), "{}"),
            Err(KVStoreError::ItemPreconditionFailed)
        ));
        erase_record(&late.sha256).unwrap();
        assert!(matches!(
            store
                .build_insert()
                .mode(fastly::kv_store::InsertMode::Add)
                .execute(&format!("archive:v1:{}", late.sha256), "{}"),
            Err(KVStoreError::ItemPreconditionFailed)
        ));
        assert!(metadata::get_user_blobs(&late.owner).unwrap().is_empty());
        let erased = sample("9", "8", "7");
        let admission = admit(&erased).unwrap();
        assert!(metadata::get_blob_metadata_uncached(&erased.sha256)
            .unwrap()
            .is_none());
        let meta_key = format!("blob:{}", erased.sha256);
        owner_allowed(&erased.sha256, &erased.owner).unwrap();
        parent_gate::archive_check(
            &erased.sha256,
            &erased.attempt,
            admission["generation"].as_str().unwrap(),
        )
        .unwrap();
        metadata::mark_vanish_in_progress(&erased.owner).unwrap();
        assert_eq!(call(&erased, "settle")["items"][0]["ok"], true);
        parent_gate::claim_erasure(&store, &erased.sha256).unwrap();
        metadata::delete_blob_metadata(&erased.sha256).unwrap();
        // Resume an absent-key insert prepared by the original registration request.
        assert!(matches!(
            store
                .build_insert()
                .mode(fastly::kv_store::InsertMode::Add)
                .execute(&meta_key, "{}"),
            Err(KVStoreError::ItemPreconditionFailed)
        ));
        assert_eq!(
            store.lookup(&meta_key).unwrap().take_body().into_string(),
            "null"
        );
        assert!(metadata::get_blob_metadata_uncached(&erased.sha256)
            .unwrap()
            .is_none());
        let mut request = Request::get(format!("https://fixture.invalid/{}", erased.sha256));
        request.set_header("Host", "media.divine.video");
        assert!(matches!(
            crate::handle_get_blob(request, &format!("/{}", erased.sha256)),
            Err(BlossomError::NotFound(_))
        ));
    }
    #[test]
    #[ignore = "requires admission-disabled synthetic KV; scripts/run-archive-import-tests.py"]
    fn archive_paused_routes_drain_existing_admissions() {
        let mut i = sample("e", "f", "a");
        let admitted = admit(&i).unwrap();
        let resumed = call(&i, "admit");
        assert_eq!(resumed["items"][0]["ok"], true);
        let paused = call(&sample("f", "e", "b"), "admit");
        assert_eq!(paused["items"][0]["ok"], false);
        assert_eq!(paused["items"][0]["error"], "retry");
        assert_eq!(paused["items"][0]["diagnostic"], serde_json::json!({"stage":"admission_paused"}));
        i.generation = Some(admitted["generation"].as_str().unwrap().into());
        i.file_id = Some("fixture-version".into());
        i.bucket = Some("b2".into());
        assert_eq!(call(&i, "register")["items"][0]["ok"], true);
        parent_gate::claim_erasure(&metadata::open_store().unwrap(), &i.sha256).unwrap();
    }
    #[test]
    #[ignore = "requires synthetic KV; scripts/run-archive-import-tests.py"]
    fn archive_routes_require_dedicated_auth_and_batch_results() {
        let mut req = Request::post("https://fixture.invalid/internal/archive/v1/admit");
        req.set_header("Authorization", "Bearer fixture-admin");
        req.set_body("invalid");
        assert_eq!(handle(req, "admit").get_status(), StatusCode::UNAUTHORIZED);
        let mut req = Request::post("https://fixture.invalid/internal/archive/v1/admit");
        req.set_header("Authorization", "Bearer fixture-importer");
        let mut bad = sample("c", "d", "e");
        bad.size = 0;
        req.set_body(
            serde_json::json!({"version":1,"items":[sample("b","c","d"),bad]}).to_string(),
        );
        let response = handle(req, "admit");
        assert_eq!(response.get_status(), StatusCode::OK);
        let value: serde_json::Value =
            serde_json::from_str(&response.into_body().into_string()).unwrap();
        assert_eq!(value["items"][0]["ok"], true);
        assert_eq!(value["items"][1]["ok"], false);
        let delta = || Aggregate {
            version: 1,
            previous: 0,
            next: 1,
            count: 2,
            bytes: 18,
            mime_counts: BTreeMap::from([("video/mp4".into(), 2)]),
        };
        aggregate(delta()).unwrap();
        aggregate(delta()).unwrap();
        let stats = metadata::get_global_stats().unwrap();
        assert_eq!(stats.total_blobs, 2);
        assert_eq!(stats.total_size_bytes, 18);
        assert_eq!(stats.archive_import_cursor, 1);
    }
    #[test]
    #[ignore = "requires synthetic KV; scripts/run-archive-import-tests.py"]
    fn archive_diagnostics_are_private_static_and_isolated_between_batch_items() {
        let mut unauthenticated = Request::post("https://fixture.invalid/internal/archive/v1/admit");
        unauthenticated.set_body("synthetic-private-body");
        let response = handle(unauthenticated, "admit");
        assert_eq!(response.get_status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.into_body().into_string(), r#"{"error":"archive import unavailable"}"#);
        let mut wrong_token = Request::post("https://fixture.invalid/internal/archive/v1/admit");
        wrong_token.set_header("Authorization", "Bearer fixture-admin");
        wrong_token.set_body("synthetic-private-body");
        let response = handle(wrong_token, "admit");
        assert_eq!(response.get_status(), StatusCode::UNAUTHORIZED);
        assert!(!response.into_body().into_string().contains("diagnostic"));

        let first = sample("1", "2", "3");
        let mut second = sample("4", "5", "6");
        second.size = 0;
        let store = metadata::open_store().unwrap();
        // A malformed synthetic owner list fails in the real conditional-read path.
        store.insert(&format!("list:{}", first.owner), "synthetic-private-source-token-generation").unwrap();
        let mut request = Request::post("https://fixture.invalid/internal/archive/v1/admit");
        request.set_header("Authorization", "Bearer fixture-importer");
        request.set_body(serde_json::json!({"version":1,"items":[first,second]}).to_string());
        let response = handle(request, "admit");
        assert_eq!(response.get_status(), StatusCode::OK);
        assert_eq!(response.get_header_str("Cache-Control"), Some("private, no-store"));
        let value:serde_json::Value=serde_json::from_str(&response.into_body().into_string()).unwrap();
        assert_eq!(value["items"][0]["error"], "retry");
        assert_eq!(value["items"][0]["diagnostic"], serde_json::json!({"stage":"owner_list"}));
        assert_eq!(value["items"][1]["error"], "invalid");
        assert_eq!(value["items"][1]["diagnostic"], serde_json::json!({"stage":"operation"}));
        let diagnostic=value["items"][0]["diagnostic"].to_string();
        for sensitive in [&first.sha256,&first.owner,&first.attempt,&first.source,&first.provenance,"synthetic-private-source-token-generation"] {
            assert!(!diagnostic.contains(sensitive));
        }
        assert!(read(&first.sha256).unwrap().admission.is_none());
        assert!(!parent_gate::archive_owned(&first.sha256,&first.attempt).unwrap());
        store.insert(&format!("list:{}", first.owner), "[]").unwrap();
        let success=call(&first,"reconcile");
        assert_eq!(success["items"][0]["ok"],true);
        assert!(success["items"][0].get("diagnostic").is_none());
        fence_account(&first.owner).unwrap();
        let denied=call(&first,"admit");
        assert_eq!(denied["items"][0]["error"],"policy_denied");
        assert_eq!(denied["items"][0]["diagnostic"],serde_json::json!({"stage":"policy"}));
    }
    #[test]
    #[ignore = "requires synthetic KV; scripts/run-archive-import-tests.py"]
    fn archive_followup_index_and_reactive_moderation_enforce_policy_and_skip_global_hotspots() {
        let mut i = sample("7", "8", "9");
        // Unregistered items are denied before skipping index or moderation.
        let denied_index = call(&i, "process-index");
        assert_eq!(denied_index["items"][0]["ok"], false);
        assert_eq!(denied_index["items"][0]["error"], "policy_denied");
        let denied_mod = call(&i, "process-moderation");
        assert_eq!(denied_mod["items"][0]["ok"], false);
        assert_eq!(denied_mod["items"][0]["error"], "policy_denied");

        let admitted = admit(&i).unwrap();
        i.generation = Some(admitted["generation"].as_str().unwrap().into());
        i.file_id = Some("fixture-version".into());
        i.bucket = Some("b2".into());
        register(&i).unwrap();

        let index_res = call(&i, "process-index");
        assert_eq!(index_res["items"][0]["ok"], true);
        assert_eq!(index_res["items"][0]["result"]["accepted"], true);
        assert_eq!(index_res["items"][0]["result"]["skipped"], "global_index_disabled");
        // Global dashboard keys remain untouched by archive imports.
        let store = metadata::open_store().unwrap();
        assert!(matches!(store.lookup("index:recent"), Err(KVStoreError::ItemNotFound)));
        assert!(matches!(store.lookup("index:users"), Err(KVStoreError::ItemNotFound)));

        let mod_res = call(&i, "process-moderation");
        assert_eq!(mod_res["items"][0]["ok"], true);
        assert_eq!(mod_res["items"][0]["result"]["accepted"], true);
        assert_eq!(mod_res["items"][0]["result"]["skipped"], "reactive_moderation");

        // Policy revocation still denies both phases after registration.
        fence_account(&i.owner).unwrap();
        let revoked_index = call(&i, "process-index");
        assert_eq!(revoked_index["items"][0]["error"], "policy_denied");
        assert_eq!(revoked_index["items"][0]["diagnostic"], serde_json::json!({"stage":"policy"}));
        let revoked_mod = call(&i, "process-moderation");
        assert_eq!(revoked_mod["items"][0]["error"], "policy_denied");
        assert_eq!(revoked_mod["items"][0]["diagnostic"], serde_json::json!({"stage":"policy"}));
    }

    #[test]
    #[ignore = "requires synthetic KV; scripts/run-archive-import-tests.py"]
    fn archive_metadata_less_erasure_finalizes_private_records() {
        with_lookup(Box::new(fixture_origin), || {
            let mut first = sample("5", "6", "7");
            let mut second = sample("5", "8", "9");
            for item in [&mut first, &mut second] {
                item.generation = Some(
                    admit_for(item, true).unwrap()["generation"]
                        .as_str()
                        .unwrap()
                        .into(),
                );
                assert_eq!(call(item, "settle-copy")["items"][0]["ok"], true);
            }
            assert!(metadata::get_blob_metadata_uncached(&first.sha256).unwrap().is_none());
            assert!(metadata::get_blob_refs(&first.sha256).unwrap().is_empty());
            assert_eq!(read(&first.sha256).unwrap().settled_copies.len(), 2);

            let prepared = crate::delete_policy::prepare_vanish_blob_with_ops(
                &first.sha256,
                &first.owner,
                &crate::delete_policy::DefaultCreatorDeleteOps,
            )
            .unwrap();
            let crate::delete_policy::PreparedVanishBlobOrOutcome::Erase(prepared) = prepared else {
                panic!("metadata-less unreferenced media must enter erasure");
            };
            assert!(prepared.metadata.is_none());
            assert_eq!(read(&first.sha256).unwrap().settled_copies.len(), 1);
            let store = metadata::open_store().unwrap();
            parent_gate::claim_erasure(&store, &first.sha256).unwrap();

            // Exercise the actual post-storage-erasure finalizer with synthetic KV only.
            let result = crate::delete_policy::finalize_erased_vanish_wave_with_ops(
                vec![*prepared],
                &crate::delete_policy::DefaultVanishWaveOps::new().unwrap(),
            );
            assert_eq!(result.errors, 0);
            assert_eq!(result.completed.len(), 1);
            let record = read(&first.sha256).unwrap();
            assert!(record.settled_copies.is_empty());
            assert!(record.receipts.is_empty());
            assert!(record.provenance.is_empty());
            assert!(record.admission.is_none());
            assert!(record.copy_admission.is_none());
            assert_eq!(
                store.lookup(&format!("blob:{}", first.sha256))
                    .unwrap()
                    .take_body()
                    .into_string(),
                "null"
            );
            assert_eq!(call(&second, "settle-copy")["items"][0]["error"], "policy_denied");
        });
    }

    #[test]
    #[ignore = "requires synthetic KV; scripts/run-archive-import-tests.py"]
    fn archive_legacy_settlement_drains_origin_owner_on_cold_edge() {
        let mut copy = sample("1", "2", "3");
        copy.generation = Some(
            admit_for(&copy, true).unwrap()["generation"]
                .as_str()
                .unwrap()
                .into(),
        );
        let gate_key = format!("b2-sync:v1:{}", copy.sha256);
        let origin_gate = fixture_origin(&gate_key).unwrap().unwrap();
        // The edge view misses an origin-owned gate. Cleanup must still issue
        // the exact-generation release before acknowledging.
        metadata::open_store().unwrap().delete(&gate_key).unwrap();
        assert!(fixture_origin(&gate_key).unwrap().is_none());
        let origin_gate_key = gate_key.clone();
        let result = with_lookup(
            Box::new(move |key| {
                if key == origin_gate_key {
                    Ok(Some(origin_gate.clone()))
                } else {
                    fixture_origin(key)
                }
            }),
            || call(&copy, "settle"),
        );
        let after = fixture_origin(&gate_key).unwrap();
        let released_exact = after.as_ref().is_some_and(|entry| {
            matches!(
                parent_gate::parse(&entry.body),
                Some(parent_gate::Gate::Released {
                    settled_attempt_id,
                    released_from_generation,
                    ..
                }) if settled_attempt_id == copy.attempt
                    && Some(released_from_generation.as_str()) == copy.generation.as_deref()
            )
        });
        assert_eq!(result["items"][0]["ok"], true);
        assert!(
            released_exact,
            "origin-owned gate must be released before cleanup acknowledges"
        );
    }

    #[test]
    #[ignore = "requires synthetic KV; scripts/run-archive-import-tests.py"]
    fn archive_admit_and_register_batches_coalesce_owner_list_and_bound_origin_requests() {
        let hex_id = |prefix: &str, idx: usize, len: usize| -> String {
            let suffix = format!("{idx:02x}");
            format!("{}{}", prefix.repeat(len - suffix.len()), suffix)
        };
        let make_item = |hash_idx: usize, owner_idx: usize, attempt_idx: usize| Item {
            sha256: hex_id("a", hash_idx, 64),
            owner: hex_id("b", owner_idx, 64),
            attempt: hex_id("c", attempt_idx, 32),
            source: format!("gcs:fixture:{hash_idx}"),
            provenance: "fixture-manifest:batch".into(),
            size: 9,
            content_type: "video/mp4".into(),
            generation: None,
            file_id: None,
            bucket: None,
        };

        // 1. A 16-item admit batch across 4 owners coalesces `list:<owner>` once per owner
        //    (4 owner-list operations total, never 4 pre-batch + 16 per-item = 20).
        let admit_batch: Vec<Item> = (0..16).map(|i| make_item(i, i % 4, i)).collect();
        metadata::reset_archive_owner_list_call_count();
        let origin_reads = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let list_origin_reads = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let origin_reads_cb = origin_reads.clone();
        let list_origin_reads_cb = list_origin_reads.clone();
        let admit_resp = with_lookup(
            Box::new(move |key| {
                origin_reads_cb.set(origin_reads_cb.get() + 1);
                if key.starts_with("list:") {
                    list_origin_reads_cb.set(list_origin_reads_cb.get() + 1);
                }
                fixture_origin(key)
            }),
            || call_items(&admit_batch, "admit"),
        );
        assert_eq!(admit_resp.get_status(), StatusCode::OK);
        let admit_json: serde_json::Value =
            serde_json::from_str(&admit_resp.into_body().into_string()).unwrap();
        assert_eq!(admit_json["items"].as_array().unwrap().len(), 16);
        assert_eq!(
            metadata::archive_owner_list_call_count(),
            4,
            "16-item admit batch across 4 owners must run add_archive_user_hashes once per owner"
        );
        let mut reg_batch = Vec::with_capacity(16);
        for (idx, item) in admit_batch.iter().enumerate() {
            assert_eq!(admit_json["items"][idx]["ok"], true);
            let mut reg = item.clone();
            reg.generation = Some(
                admit_json["items"][idx]["result"]["generation"]
                    .as_str()
                    .unwrap()
                    .to_string(),
            );
            reg.bucket = Some("b2".into());
            reg.file_id = Some("fixture-version".into());
            reg_batch.push(reg);
        }
        assert_eq!(list_origin_reads.get(), 0);
        assert!(origin_reads.get() <= crate::kv_origin::ARCHIVE_IMPORT_MAX_ORIGIN_REQUESTS);
        for owner_idx in 0..4 {
            let owner = hex_id("b", owner_idx, 64);
            let blobs = metadata::get_user_blobs(&owner).unwrap();
            assert_eq!(blobs.len(), 4);
        }

        // 2. Registering the 16 admitted items observes batch sibling membership once per
        //    owner (4 owner-list operations total, never 16) and stays within origin cap.
        metadata::reset_archive_owner_list_call_count();
        origin_reads.set(0);
        list_origin_reads.set(0);
        let origin_reads_cb = origin_reads.clone();
        let list_origin_reads_cb = list_origin_reads.clone();
        let reg_resp = with_lookup(
            Box::new(move |key| {
                origin_reads_cb.set(origin_reads_cb.get() + 1);
                if key.starts_with("list:") {
                    list_origin_reads_cb.set(list_origin_reads_cb.get() + 1);
                }
                fixture_origin(key)
            }),
            || call_items(&reg_batch, "register"),
        );
        assert_eq!(reg_resp.get_status(), StatusCode::OK);
        let reg_json: serde_json::Value =
            serde_json::from_str(&reg_resp.into_body().into_string()).unwrap();
        for idx in 0..16 {
            assert_eq!(reg_json["items"][idx]["ok"], true);
        }
        assert_eq!(
            metadata::archive_owner_list_call_count(),
            4,
            "16-item register batch across 4 owners must touch list:<owner> once per owner"
        );
        assert_eq!(origin_reads.get(), 0);
        assert_eq!(list_origin_reads.get(), 0);

        // 3. A pre-batch owner_list failure short-circuits every item for that owner
        //    with Stage::OwnerList (2 owner-list calls total, never 2 + 4 = 6) without
        //    poisoning healthy owners in the same batch.
        metadata::reset_archive_owner_list_call_count();
        let broken_owner = hex_id("d", 1, 64);
        let healthy_owner = hex_id("d", 2, 64);
        let store = metadata::open_store().unwrap();
        store
            .insert(&format!("list:{broken_owner}"), "malformed-owner-list")
            .unwrap();
        let mut mixed_batch = vec![
            make_item(20, 10, 20),
            make_item(21, 10, 21),
            make_item(22, 10, 22),
            make_item(23, 11, 23),
        ];
        for item in &mut mixed_batch[0..3] {
            item.owner = broken_owner.clone();
        }
        mixed_batch[3].owner = healthy_owner.clone();
        let mixed_resp = call_items(&mixed_batch, "admit");
        assert_eq!(mixed_resp.get_status(), StatusCode::OK);
        assert_eq!(
            metadata::archive_owner_list_call_count(),
            2,
            "failing owner must short-circuit all 3 items without repeating owner_list retries"
        );
        let mixed_json: serde_json::Value =
            serde_json::from_str(&mixed_resp.into_body().into_string()).unwrap();
        for (idx, item) in mixed_batch.iter().enumerate().take(3) {
            assert_eq!(mixed_json["items"][idx]["ok"], false);
            assert_eq!(mixed_json["items"][idx]["error"], "retry");
            assert_eq!(
                mixed_json["items"][idx]["diagnostic"],
                serde_json::json!({"stage": "owner_list"})
            );
            assert!(read(&item.sha256).unwrap().admission.is_none());
            assert!(!parent_gate::archive_owned(&item.sha256, &item.attempt).unwrap());
        }
        assert_eq!(mixed_json["items"][3]["ok"], true);

        // 4. Multi-hash same-owner policy isolation: one unlinked hash does not deny
        //    a valid sibling hash for the same owner in the same admit batch.
        let shared_owner = hex_id("d", 3, 64);
        let mut unlinked_item = make_item(30, 12, 30);
        let mut valid_item = make_item(31, 12, 31);
        unlinked_item.owner = shared_owner.clone();
        valid_item.owner = shared_owner.clone();
        unlink_owner(&unlinked_item.sha256, &shared_owner).unwrap();
        let iso_resp = call_items(&[unlinked_item.clone(), valid_item.clone()], "admit");
        assert_eq!(iso_resp.get_status(), StatusCode::OK);
        let iso_json: serde_json::Value =
            serde_json::from_str(&iso_resp.into_body().into_string()).unwrap();
        assert_eq!(iso_json["items"][0]["ok"], false);
        assert_eq!(iso_json["items"][0]["error"], "policy_denied");
        assert_eq!(
            iso_json["items"][0]["diagnostic"],
            serde_json::json!({"stage": "policy"})
        );
        assert_eq!(iso_json["items"][1]["ok"], true);

        // An origin-only denial must survive the string-based CAS layer
        // and the single-item prebatch cache without denying sibling hashes.
        let blocked = make_item(32, 13, 32);
        let sibling = make_item(33, 13, 33);
        let marker = removed_owner_key(&blocked.sha256, &blocked.owner);
        store.insert(&format!("list:{}", blocked.owner), "[]").unwrap();
        for (items, offline) in [
            (vec![blocked.clone()], true),
            (vec![blocked.clone()], false),
            (vec![blocked.clone(), sibling.clone()], false),
            (vec![make_item(34, 13, 34), make_item(35, 13, 35),
                  make_item(36, 13, 36), blocked.clone()], false),
        ] {
            if items.len() > 1 {
                // The blocked hash alone can complete at the edge without
                // a conditional write. Its sibling still needs a redirect.
                store.insert(&format!("list:{}", blocked.owner),
                    serde_json::to_string(&[&blocked.sha256]).unwrap()).unwrap();
            }
            let marker = marker.clone();
            metadata::REJECT_PRIMARY_LIST_CAS.with(|flag| flag.set(true));
            let response = with_lookup(Box::new(move |key| {
                if key != marker {
                    return fixture_origin(key);
                }
                if offline {
                    return Err(unavailable());
                }
                Ok(Some(OriginEntry { generation: 1, body: b"true".to_vec() }))
            }), || call_items(&items, "admit"));
            metadata::REJECT_PRIMARY_LIST_CAS.with(|flag| flag.set(false));
            let reply: serde_json::Value =
                serde_json::from_str(&response.into_body().into_string()).unwrap();
            let blocked_idx = items.iter().position(|i| i.sha256 == blocked.sha256).unwrap();
            assert_eq!(reply["items"][blocked_idx]["error"], if offline { "retry" } else { "policy_denied" });
            if items.len() == 2 {
                assert_eq!(reply["items"][1]["ok"], true);
            }
            assert!(!parent_gate::archive_owned(&blocked.sha256, &blocked.attempt).unwrap());
        }

        // An account-wide refusal must also block cached receipt replay
        // and a sibling whose registration could complete on the primary list.
        let removed = make_item(70, 0, 70);
        let removed_account = removed_account_key(&removed.owner);
        let mut registrations = vec![removed.clone(), make_item(71, 0, 71)];
        for reg in &mut registrations {
            let admitted = admit(reg).unwrap();
            reg.generation = Some(admitted["generation"].as_str().unwrap().into());
            reg.bucket = Some("b2".into());
            reg.file_id = Some("fixture-version".into());
        }
        store.insert(&format!("list:{}", removed.owner),
            serde_json::to_string(&[&registrations[1].sha256, &admit_batch[0].sha256]).unwrap()).unwrap();
        for (operation, batch) in [
            ("admit", vec![removed.clone(), admit_batch[0].clone()]),
            ("register", registrations.clone()),
        ] {
            let marker = removed_account.clone();
            metadata::REJECT_PRIMARY_LIST_CAS.with(|flag| flag.set(true));
            let response = with_lookup(Box::new(move |key| {
                if key == marker {
                    return Ok(Some(OriginEntry { generation: 1, body: b"true".to_vec() }));
                }
                fixture_origin(key)
            }), || call_items(&batch, operation));
            metadata::REJECT_PRIMARY_LIST_CAS.with(|flag| flag.set(false));
            let reply: serde_json::Value =
                serde_json::from_str(&response.into_body().into_string()).unwrap();
            for idx in 0..2 {
                assert_eq!(reply["items"][idx]["error"], "policy_denied");
            }
        }
        for item in &registrations {
            assert!(metadata::get_blob_metadata_uncached(&item.sha256).unwrap().is_none());
            assert!(metadata::get_blob_refs(&item.sha256).unwrap().is_empty());
            assert!(read(&item.sha256).unwrap().receipts.is_empty());
        }

        // 5. Exhausting the scoped origin budget after a real KV CAS conflict fails fast
        //    instead of falling through to stale edge reads and falsely noting `cas_stale_read`.
        let conflict_key = format!("list:{}", hex_id("e", 1, 64));
        store.insert(&conflict_key, "[]").unwrap();
        let mut mutate_calls = 0usize;
        let (cas_result, cas_diagnostic) = with_lookup(Box::new(fixture_origin), || {
            let _cap = crate::kv_origin::scope_request_cap(0);
            archive_diagnostics::item(|| {
                with_stage(Stage::OwnerList, || {
                    metadata::update_json_conditionally(
                        &conflict_key,
                        5,
                        "archive user list",
                        |current: Option<Vec<String>>| {
                            mutate_calls += 1;
                            // Advance the KV generation before our CAS executes so Viceroy
                            // rejects the conditional write with ItemPreconditionFailed.
                            let _ = store.insert(&conflict_key, r#"["concurrent"]"#);
                            let mut list = current.unwrap_or_default();
                            list.push(hex_id("f", 1, 64));
                            Ok(Mutation::Write {
                                value: list,
                                result: (),
                                time_to_live: None,
                            })
                        },
                    )
                })
            })
        });
        assert!(cas_result.is_err());
        assert_eq!(
            mutate_calls, 1,
            "exhausted origin budget must fail fast instead of retrying against stale edge"
        );
        let cas_diag = serde_json::to_value(cas_diagnostic.unwrap()).unwrap();
        assert_eq!(cas_diag["stage"], "owner_list");
        assert_eq!(cas_diag["kv_error"], "item_precondition_failed");
        assert!(
            cas_diag.get("reason").is_none(),
            "budget exhaustion must not be misclassified as cas_stale_read: {cas_diag}"
        );

        // 5b. Exhausting a POSITIVE origin budget after an observed unchanged-generation
        //     retry ALSO suppresses `cas_stale_read` instead of leaking the prior pattern.
        let positive_key = format!("list:{}", hex_id("e", 2, 64));
        store.insert(&positive_key, "[]").unwrap();
        let initial_gen = store.lookup(&positive_key).unwrap().current_generation();
        let mut positive_mutates = 0usize;
        let positive_origin_calls = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let positive_origin_cb = positive_origin_calls.clone();
        let (pos_result, pos_diagnostic) = with_lookup(
            Box::new(move |_| {
                positive_origin_cb.set(positive_origin_cb.get() + 1);
                // Return the same stale generation so the tracker records `StaleRead`
                // on attempt 2, then attempt 3 exhausts the 1-request cap.
                Ok(Some(OriginEntry {
                    generation: initial_gen,
                    body: b"[]".to_vec(),
                }))
            }),
            || {
                let _cap = crate::kv_origin::scope_request_cap(1);
                archive_diagnostics::item(|| {
                    with_stage(Stage::OwnerList, || {
                        metadata::update_json_conditionally(
                            &positive_key,
                            5,
                            "archive user list",
                            |current: Option<Vec<String>>| {
                                positive_mutates += 1;
                                let _ = store.insert(&positive_key, r#"["concurrent"]"#);
                                let mut list = current.unwrap_or_default();
                                list.push(hex_id("f", 2, 64));
                                Ok(Mutation::Write {
                                    value: list,
                                    result: (),
                                    time_to_live: None,
                                })
                            },
                        )
                    })
                })
            },
        );
        assert!(pos_result.is_err());
        assert_eq!(positive_mutates, 2);
        assert_eq!(positive_origin_calls.get(), 1);
        let pos_diag = serde_json::to_value(pos_diagnostic.unwrap()).unwrap();
        assert_eq!(pos_diag["stage"], "owner_list");
        assert_eq!(pos_diag["kv_error"], "item_precondition_failed");
        assert!(
            pos_diag.get("reason").is_none(),
            "positive-budget exhaustion must suppress cas_stale_read: {pos_diag}"
        );

        // 5c. Exhausting budget INSIDE the mutation closure itself (e.g., an in-CAS
        //     `archive_check` origin lookup after a prior retry spent the last budgeted read)
        //     must also suppress `cas_stale_read` / `cas_contended`.
        let mutation_key = format!("list:{}", hex_id("e", 3, 64));
        store.insert(&mutation_key, "[]").unwrap();
        let mutation_gen = store.lookup(&mutation_key).unwrap().current_generation();
        let mut mutation_attempts = 0usize;
        let (mut_result, mut_diagnostic) = with_lookup(
            Box::new(move |_| {
                Ok(Some(OriginEntry {
                    generation: mutation_gen,
                    body: b"[]".to_vec(),
                }))
            }),
            || {
                let _cap = crate::kv_origin::scope_request_cap(1);
                archive_diagnostics::item(|| {
                    with_stage(Stage::ArchiveAdmissionCas, || {
                        metadata::update_json_conditionally(
                            &mutation_key,
                            5,
                            "archive admission",
                            |current: Option<Vec<String>>| {
                                mutation_attempts += 1;
                                if mutation_attempts == 1 {
                                    // Conflict attempt 1 so attempt 2 consumes the sole
                                    // budgeted origin read on the stale generation.
                                    let _ = store.insert(&mutation_key, r#"["concurrent"]"#);
                                    let mut list = current.unwrap_or_default();
                                    list.push(hex_id("f", 3, 64));
                                    return Ok(Mutation::Write {
                                        value: list,
                                        result: (),
                                        time_to_live: None,
                                    });
                                }
                                // Attempt 2: tracker now has `StaleRead`; trigger a
                                // budget-exhausted lookup inside the mutation closure.
                                crate::kv_origin::lookup("b2-sync:v1:exhausted")
                                    .map_err(|e| e.to_string())?;
                                unreachable!("budget was exhausted before closure lookup")
                            },
                        )
                    })
                })
            },
        );
        assert!(mut_result.is_err());
        assert_eq!(mutation_attempts, 2);
        let mut_diag = serde_json::to_value(mut_diagnostic.unwrap()).unwrap();
        assert_eq!(mut_diag["stage"], "archive_admission_cas");
        assert!(
            mut_diag.get("reason").is_none(),
            "in-mutation budget exhaustion must suppress cas_stale_read: {mut_diag}"
        );

        // 6. Interleaving regression (P1):
        //    (a) An `AlreadyOwned` admission retry must run `archive_check` before returning
        //        `Mutation::Complete(())` so a gate released after claim is never returned as live.
        let mut retry_item = make_item(40, 15, 40);
        let admitted_retry = call(&retry_item, "admit");
        assert_eq!(admitted_retry["items"][0]["ok"], true);
        let retry_gen = admitted_retry["items"][0]["result"]["generation"]
            .as_str()
            .unwrap()
            .to_string();
        let retry_gen_u64: u64 = retry_gen.parse().unwrap();
        let retry_gate_key = format!("b2-sync:v1:{}", retry_item.sha256);
        let copying_body = serde_json::json!({
            "state": "copying",
            "attempt_id": retry_item.attempt,
        })
        .to_string()
        .into_bytes();
        let released_body = serde_json::json!({
            "state": "released",
            "version": 1,
            "settled_attempt_id": retry_item.attempt,
            "released_from_generation": retry_gen,
        })
        .to_string()
        .into_bytes();
        // Put a stale prior attempt on edge so both `archive_claim` and `archive_check`
        // consult origin: call 1 (`archive_claim`) returns `AlreadyOwned(retry_gen)`, then
        // call 2 (`archive_check` inside `ArchiveAdmissionCas`) observes `Released`.
        store
            .insert(
                &retry_gate_key,
                serde_json::json!({
                    "state": "copying",
                    "attempt_id": "0".repeat(32),
                })
                .to_string(),
            )
            .unwrap();
        let retry_gate_for_origin = retry_gate_key.clone();
        let gate_origin_reads = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let gate_origin_reads_cb = gate_origin_reads.clone();
        let retry_resp = with_lookup(
            Box::new(move |k| {
                if k == retry_gate_for_origin {
                    let n = gate_origin_reads_cb.get() + 1;
                    gate_origin_reads_cb.set(n);
                    if n == 1 {
                        return Ok(Some(OriginEntry {
                            generation: retry_gen_u64,
                            body: copying_body.clone(),
                        }));
                    }
                    return Ok(Some(OriginEntry {
                        generation: retry_gen_u64 + 1,
                        body: released_body.clone(),
                    }));
                }
                fixture_origin(k)
            }),
            || call(&retry_item, "admit"),
        );
        assert_eq!(gate_origin_reads.get(), 2);
        assert_eq!(retry_resp["items"][0]["ok"], false);
        assert_eq!(retry_resp["items"][0]["error"], "retry");
        assert_eq!(
            retry_resp["items"][0]["diagnostic"],
            serde_json::json!({"stage": "archive_admission_cas", "reason": "released"})
        );

        //    (b) `register` must run `archive_check` inside the `blob:<hash>` CAS mutation
        //        so a gate released before the metadata write never persists `blob:<hash>`.
        let reg_race = make_item(41, 16, 41);
        let reg_admitted = call(&reg_race, "admit");
        assert_eq!(reg_admitted["items"][0]["ok"], true);
        retry_item = reg_race.clone();
        retry_item.generation = Some(
            reg_admitted["items"][0]["result"]["generation"]
                .as_str()
                .unwrap()
                .to_string(),
        );
        retry_item.bucket = Some("b2".into());
        retry_item.file_id = Some("fixture-version".into());
        // Release the parent gate directly (simulating concurrent settlement release right
        // before the `blob:<hash>` CAS runs while `archive:v1:<hash>` still shows admission).
        parent_gate::archive_release(
            &retry_item.sha256,
            &retry_item.attempt,
            retry_item.generation.as_deref().unwrap(),
        )
        .unwrap();
        let reg_rejected = with_lookup(Box::new(fixture_origin), || call(&retry_item, "register"));
        assert_eq!(reg_rejected["items"][0]["ok"], false);
        assert_eq!(reg_rejected["items"][0]["error"], "retry");
        assert!(
            metadata::get_blob_metadata_uncached(&retry_item.sha256)
                .unwrap()
                .is_none(),
            "register must not persist blob metadata after parent gate was released"
        );

        //    (c) Fresh claims replacing any existing admission (including a different
        //        receipted admission) require the full origin-backed `archive_check`
        //        (verified via `admission_cas_requires_full_gate_check`), and an end-to-end
        //        replacement retry whose gate was released at origin never overwrites the
        //        retained receipted admission.
        let mut first_owner_item = make_item(42, 17, 42);
        let first_admitted = call(&first_owner_item, "admit");
        assert_eq!(first_admitted["items"][0]["ok"], true);
        first_owner_item.generation = Some(
            first_admitted["items"][0]["result"]["generation"]
                .as_str()
                .unwrap()
                .to_string(),
        );
        first_owner_item.bucket = Some("b2".into());
        first_owner_item.file_id = Some("fixture-version".into());
        assert_eq!(
            with_lookup(Box::new(fixture_origin), || call(&first_owner_item, "register"))["items"]
                [0]["ok"],
            true
        );
        let retained_before = read(&first_owner_item.sha256).unwrap().admission.clone();
        assert!(retained_before.is_some());
        assert!(!admission_cas_requires_full_gate_check(true, 0, false));
        assert!(admission_cas_requires_full_gate_check(true, 0, true));
        assert!(admission_cas_requires_full_gate_check(false, 0, false));
        assert!(admission_cas_requires_full_gate_check(true, 1, false));

        //    (d) A persisted erasure-cleared `Record::default()` (`current.is_some()`,
        //        `admission == None`) with a stale edge gate must still run the full
        //        origin-backed `archive_check` so permanent `Erasing` at origin prevents
        //        repopulating the scrubbed record.
        let erased_item = make_item(43, 19, 44);
        erase_record(&erased_item.sha256).unwrap();
        assert!(read(&erased_item.sha256).unwrap().admission.is_none());
        let erased_gate_key = format!("b2-sync:v1:{}", erased_item.sha256);
        let erased_gate_for_origin = erased_gate_key.clone();
        let erased_attempt = erased_item.attempt.clone();
        let erased_origin_reads = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let erased_origin_cb = erased_origin_reads.clone();
        // Edge has a stale prior attempt's Copying gate: call 1 (`archive_claim`) returns
        // Copying(erased_attempt) and call 2 (`ArchiveAdmissionCas` on persisted empty record)
        // observes permanent `Erasing` at origin and rejects without writing into the record.
        store
            .insert(
                &erased_gate_key,
                serde_json::json!({
                    "state": "copying",
                    "attempt_id": "0".repeat(32),
                })
                .to_string(),
            )
            .unwrap();
        let erased_resp = with_lookup(
            Box::new(move |k| {
                if k == erased_gate_for_origin {
                    let n = erased_origin_cb.get() + 1;
                    erased_origin_cb.set(n);
                    if n == 1 {
                        return Ok(Some(OriginEntry {
                            generation: 800,
                            body: serde_json::json!({
                                "state": "copying",
                                "attempt_id": erased_attempt,
                            })
                            .to_string()
                            .into_bytes(),
                        }));
                    }
                    return Ok(Some(OriginEntry {
                        generation: 801,
                        body: br#"{"state":"erasing"}"#.to_vec(),
                    }));
                }
                fixture_origin(k)
            }),
            || call(&erased_item, "admit"),
        );
        assert_eq!(erased_origin_reads.get(), 2);
        assert_eq!(erased_resp["items"][0]["ok"], false);
        assert_eq!(erased_resp["items"][0]["error"], "retry");
        assert_eq!(
            erased_resp["items"][0]["diagnostic"],
            serde_json::json!({"stage": "archive_admission_cas", "reason": "erasing"})
        );
        assert!(read(&erased_item.sha256).unwrap().admission.is_none());

        let mut second_owner_item = make_item(42, 18, 43);
        second_owner_item.sha256 = first_owner_item.sha256.clone();
        // End-to-end check: when origin already released second_owner_item's attempt after
        // claim while edge shows a stale gate, replacing the receipted admission is rejected
        // inside `ArchiveAdmissionCas` and `retained_before` stays intact.
        let shared_gate_key = format!("b2-sync:v1:{}", second_owner_item.sha256);
        let shared_gate_for_origin = shared_gate_key.clone();
        let replace_attempt = second_owner_item.attempt.clone();
        let replace_origin_reads = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let replace_origin_cb = replace_origin_reads.clone();
        store
            .insert(
                &shared_gate_key,
                serde_json::json!({
                    "state": "copying",
                    "attempt_id": "0".repeat(32),
                })
                .to_string(),
            )
            .unwrap();
        let replace_resp = with_lookup(
            Box::new(move |k| {
                if k == shared_gate_for_origin {
                    let n = replace_origin_cb.get() + 1;
                    replace_origin_cb.set(n);
                    if n == 1 {
                        return Ok(Some(OriginEntry {
                            generation: 700,
                            body: serde_json::json!({
                                "state": "copying",
                                "attempt_id": replace_attempt,
                            })
                            .to_string()
                            .into_bytes(),
                        }));
                    }
                    return Ok(Some(OriginEntry {
                        generation: 701,
                        body: serde_json::json!({
                            "state": "released",
                            "version": 1,
                            "settled_attempt_id": replace_attempt,
                            "released_from_generation": "700",
                        })
                        .to_string()
                        .into_bytes(),
                    }));
                }
                fixture_origin(k)
            }),
            || call(&second_owner_item, "admit"),
        );
        assert_eq!(replace_origin_reads.get(), 2);
        assert_eq!(replace_resp["items"][0]["ok"], false);
        assert_eq!(replace_resp["items"][0]["error"], "retry");
        assert_eq!(
            replace_resp["items"][0]["diagnostic"],
            serde_json::json!({"stage": "archive_admission_cas", "reason": "released"})
        );
        assert_eq!(read(&first_owner_item.sha256).unwrap().admission, retained_before);
    }

}
