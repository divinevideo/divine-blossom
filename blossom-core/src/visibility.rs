//! Whether an owner may switch one of their blobs between "Only me" and public.
//! Content addressing means one hash can back several people's posts, and the
//! switch must never undo a moderation decision, so both are judged here before
//! anything is written.
use crate::conditional_update::ConditionalJsonMutation;
use crate::error::{BlossomError, Result};
use crate::types::{AuthAction, BlobMetadata, BlobStatus, BlossomAuthEvent};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Who may read a blob, as far as its owner decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Visibility {
    /// Only the owner.
    Owner,
    /// Whoever moderation allows.
    Public,
}

#[derive(Deserialize)]
struct VisibilityRequest {
    visibility: Visibility,
}

impl Visibility {
    pub fn from_request_body(body: &[u8]) -> Result<Self> {
        serde_json::from_slice::<VisibilityRequest>(body)
            .map(|request| request.visibility)
            .map_err(|_| {
                BlossomError::BadRequest(
                    "Body must be {\"visibility\":\"owner\"} or {\"visibility\":\"public\"}".into(),
                )
            })
    }

    pub fn is_owner_private(self) -> bool {
        self == Self::Owner
    }

    pub fn audit_action(self) -> &'static str {
        match self {
            Self::Owner => "visibility_owner",
            Self::Public => "visibility_public",
        }
    }
}

/// Why a visibility change is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VisibilityRefusal {
    /// Missing or removed. The answer never says which one.
    NotFound,
    /// The signer does not own the blob.
    NotOwner,
    /// Somebody else uploaded the same bytes, so hiding them would take down
    /// that person's post as well.
    SharedUpload,
}

impl From<VisibilityRefusal> for BlossomError {
    fn from(refusal: VisibilityRefusal) -> Self {
        match refusal {
            VisibilityRefusal::NotFound => BlossomError::NotFound("Blob not found".into()),
            VisibilityRefusal::NotOwner => {
                BlossomError::Forbidden("You don't own this blob".into())
            }
            VisibilityRefusal::SharedUpload => {
                BlossomError::Conflict("Someone else has uploaded the same file".into())
            }
        }
    }
}

/// Require a hash-bound, expiring `visibility` token. Unlike other owner writes
/// this one can be undone, so a token that never expires could be replayed to
/// publish media its owner has hidden again. The signature is checked apart.
pub fn validate_visibility_token(event: &BlossomAuthEvent, hash: &str, now: u64) -> Result<()> {
    let invalid = |message: &str| Err(BlossomError::AuthInvalid(message.into()));
    if event.get_action() != Some(AuthAction::Visibility) {
        return invalid("Action mismatch: expected visibility");
    }
    match event.get_hash() {
        None => return invalid("Hash required in auth event for visibility"),
        Some(bound) if !bound.eq_ignore_ascii_case(hash) => {
            return invalid("Hash mismatch in auth event")
        }
        Some(_) => {}
    }
    match event.get_expiration() {
        None => invalid("Missing expiration tag"),
        Some(expiration) if now > expiration => invalid("Authorization expired"),
        Some(_) => Ok(()),
    }
}

/// Judge the stored record alone: removed or held media answers like missing
/// media, and only the owner may decide about the rest.
pub fn visibility_target<'a>(
    metadata: Option<&'a BlobMetadata>,
    tombstoned: bool,
    quarantined: bool,
    signer: &str,
) -> std::result::Result<&'a BlobMetadata, VisibilityRefusal> {
    let metadata = metadata
        .filter(|metadata| {
            !tombstoned
                && !quarantined
                && metadata.quarantine_hold_ids.is_empty()
                && !matches!(metadata.status, BlobStatus::Banned | BlobStatus::Deleted)
        })
        .ok_or(VisibilityRefusal::NotFound)?;
    if !metadata.owner.eq_ignore_ascii_case(signer) {
        return Err(VisibilityRefusal::NotOwner);
    }
    Ok(metadata)
}

/// Hiding bytes that back somebody else's post is refused. Going back to public
/// never consults the other uploaders.
pub fn refuse_shared_upload(
    owner: &str,
    uploaders: &[String],
) -> std::result::Result<(), VisibilityRefusal> {
    if uploaders
        .iter()
        .any(|uploader| !uploader.eq_ignore_ascii_case(owner))
    {
        return Err(VisibilityRefusal::SharedUpload);
    }
    Ok(())
}

/// Conditional write that changes only the owner's choice on the stored record.
/// It works on raw JSON so the moderation status and every other field stay as
/// they are, and judges the record again because it may have changed since.
pub fn visibility_mutation(
    current: Option<Value>,
    signer: &str,
    requested: Visibility,
) -> std::result::Result<
    ConditionalJsonMutation<Value, std::result::Result<(), VisibilityRefusal>>,
    String,
> {
    use ConditionalJsonMutation::{Complete, Write};

    let Some(mut record) = current.filter(|record| !record.is_null()) else {
        return Ok(Complete(Err(VisibilityRefusal::NotFound)));
    };
    let metadata: BlobMetadata = serde_json::from_value(record.clone())
        .map_err(|error| format!("Failed to parse metadata: {error}"))?;
    if let Err(refusal) = visibility_target(Some(&metadata), false, false, signer) {
        return Ok(Complete(Err(refusal)));
    }
    if metadata.owner_private == requested.is_owner_private() {
        return Ok(Complete(Ok(())));
    }
    if let Some(fields) = record.as_object_mut() {
        if requested.is_owner_private() {
            fields.insert("owner_private".into(), Value::Bool(true));
        } else {
            fields.remove("owner_private");
        }
    }
    Ok(Write {
        value: record,
        result: Ok(()),
        time_to_live: None,
    })
}
