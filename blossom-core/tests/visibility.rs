use blossom_core::cache_policy::{
    blob_cache_policy, status_requires_private_response, BlobCachePolicy,
};
use blossom_core::conditional_update::{
    update_json_conditionally_with_io, ConditionalJsonMutation,
};
use blossom_core::error::BlossomError;
use blossom_core::types::{
    parse_visibility_path, BlobAccess, BlobMetadata, BlobStatus, BlossomAuthEvent,
};
use blossom_core::visibility::{
    refuse_shared_upload, validate_visibility_token, visibility_mutation, visibility_target,
    Visibility, VisibilityRefusal,
};
use serde_json::{json, Value};
use std::cell::{Cell, RefCell};

const ALL_STATUSES: [BlobStatus; 6] = [
    BlobStatus::Active,
    BlobStatus::Pending,
    BlobStatus::AgeRestricted,
    BlobStatus::Restricted,
    BlobStatus::Banned,
    BlobStatus::Deleted,
];
const NOW: u64 = 1_000;

fn hash() -> String {
    "a".repeat(64)
}

fn owner() -> String {
    "b".repeat(64)
}

fn stranger() -> String {
    "c".repeat(64)
}

fn record(status: BlobStatus) -> Value {
    json!({
        "sha256": hash(), "size": 10, "type": "video/mp4",
        "uploaded": "2026-01-01T00:00:00Z", "owner": owner(), "status": status
    })
}

fn metadata(status: BlobStatus, owner_private: bool) -> BlobMetadata {
    let mut metadata: BlobMetadata = serde_json::from_value(record(status)).unwrap();
    metadata.owner_private = owner_private;
    metadata
}

fn token(tags: &[(&str, &str)]) -> BlossomAuthEvent {
    BlossomAuthEvent {
        id: "0".repeat(64),
        pubkey: owner(),
        created_at: NOW,
        kind: 24242,
        tags: tags
            .iter()
            .map(|(name, value)| vec![name.to_string(), value.to_string()])
            .collect(),
        content: String::new(),
        sig: "0".repeat(128),
    }
}

/// Apply a change to a stored record and return what the store holds after it.
fn change(
    stored: Value,
    signer: &str,
    requested: Visibility,
) -> (Value, Result<(), VisibilityRefusal>) {
    match visibility_mutation(Some(stored.clone()), signer, requested).unwrap() {
        ConditionalJsonMutation::Complete(outcome) => (stored, outcome),
        ConditionalJsonMutation::Write {
            value,
            result,
            time_to_live,
        } => {
            assert!(time_to_live.is_none(), "a record must not expire");
            (value, result)
        }
    }
}

#[test]
fn owner_private_media_is_readable_by_its_owner_and_admins_only() {
    for status in [
        BlobStatus::Active,
        BlobStatus::Pending,
        BlobStatus::AgeRestricted,
        BlobStatus::Restricted,
    ] {
        let private = metadata(status, true);
        // Not even the age gate may tell a stranger that the file exists.
        assert_eq!(private.access_for(None, false), BlobAccess::NotFound);
        assert_eq!(
            private.access_for(Some(&stranger()), false),
            BlobAccess::NotFound,
            "{status:?}"
        );
        assert_eq!(
            private.access_for(Some(&owner().to_uppercase()), false),
            BlobAccess::Allowed,
            "{status:?}"
        );
        assert_eq!(private.access_for(None, true), BlobAccess::Allowed);
    }
}

#[test]
fn owner_private_never_opens_what_moderation_closed() {
    for status in [BlobStatus::Banned, BlobStatus::Deleted] {
        let private = metadata(status, true);
        assert_eq!(
            private.access_for(Some(&owner()), false),
            BlobAccess::NotFound
        );
        assert_eq!(private.serving_status(), status);
    }
    let mut held = metadata(BlobStatus::Active, true);
    held.quarantine_hold_ids = vec!["review:synthetic".into()];
    assert_eq!(held.access_for(Some(&owner()), false), BlobAccess::NotFound);
}

#[test]
fn public_media_keeps_its_moderation_access() {
    let expected = [
        (BlobStatus::Active, BlobAccess::Allowed, BlobAccess::Allowed),
        (
            BlobStatus::Pending,
            BlobAccess::Allowed,
            BlobAccess::Allowed,
        ),
        (
            BlobStatus::AgeRestricted,
            BlobAccess::AgeGated,
            BlobAccess::Allowed,
        ),
        (
            BlobStatus::Restricted,
            BlobAccess::NotFound,
            BlobAccess::NotFound,
        ),
        (
            BlobStatus::Banned,
            BlobAccess::NotFound,
            BlobAccess::NotFound,
        ),
        (
            BlobStatus::Deleted,
            BlobAccess::NotFound,
            BlobAccess::NotFound,
        ),
    ];
    for (status, anonymous, signed_in_stranger) in expected {
        let public = metadata(status, false);
        assert_eq!(public.serving_status(), status);
        assert_eq!(public.access_for(None, false), anonymous, "{status:?}");
        assert_eq!(
            public.access_for(Some(&stranger()), false),
            signed_in_stranger,
            "{status:?}"
        );
    }
}

#[test]
fn only_the_owner_finds_private_media_in_a_list() {
    let private = metadata(BlobStatus::Active, true);
    assert!(private.is_listed_for(&owner().to_uppercase(), true));
    assert!(!private.is_listed_for(&owner(), false));
    // Another uploader of the same bytes has them in their own list.
    assert!(!private.is_listed_for(&stranger(), true));

    let public = metadata(BlobStatus::Active, false);
    assert!(public.is_listed_for(&owner(), false));
    assert!(public.is_listed_for(&stranger(), true));
    let restricted = metadata(BlobStatus::Restricted, false);
    assert!(!restricted.is_listed_for(&owner(), false));
    assert!(restricted.is_listed_for(&owner(), true));
    let mut held = metadata(BlobStatus::Active, true);
    held.quarantine_hold_ids = vec!["review:synthetic".into()];
    assert!(!held.is_listed_for(&owner(), true));
}

#[test]
fn owner_private_responses_never_enter_a_shared_cache() {
    for status in ALL_STATUSES {
        let serving = metadata(status, true).serving_status();
        assert_eq!(
            blob_cache_policy(serving),
            BlobCachePolicy::PrivateNoStore,
            "{status:?}"
        );
        assert!(status_requires_private_response(serving), "{status:?}");
    }
    assert_eq!(
        blob_cache_policy(metadata(BlobStatus::Active, false).serving_status()),
        BlobCachePolicy::ImmutablePublic
    );
}

#[test]
fn records_without_the_field_stay_public_and_unchanged() {
    let old: BlobMetadata = serde_json::from_value(record(BlobStatus::Active)).unwrap();
    assert!(!old.owner_private);
    assert_eq!(old.access_for(None, false), BlobAccess::Allowed);
    let stored = serde_json::to_value(&old).unwrap();
    assert!(stored.get("owner_private").is_none());

    let stored = serde_json::to_value(metadata(BlobStatus::Active, true)).unwrap();
    assert_eq!(stored["owner_private"], true);
    let read: BlobMetadata = serde_json::from_value(stored).unwrap();
    assert!(read.owner_private);
}

#[test]
fn approving_a_private_blob_does_not_publish_it() {
    let (stored, outcome) = change(record(BlobStatus::Pending), &owner(), Visibility::Owner);
    assert_eq!(outcome, Ok(()));
    let mut approved: BlobMetadata = serde_json::from_value(stored).unwrap();
    approved.status = BlobStatus::Active;
    assert_eq!(approved.access_for(None, false), BlobAccess::NotFound);
    assert_eq!(
        approved.access_for(Some(&stranger()), false),
        BlobAccess::NotFound
    );
}

#[test]
fn going_public_never_changes_the_moderation_status() {
    for status in [
        BlobStatus::Active,
        BlobStatus::Pending,
        BlobStatus::AgeRestricted,
        BlobStatus::Restricted,
    ] {
        let (private, _) = change(record(status), &owner(), Visibility::Owner);
        assert_eq!(private["status"], json!(status));
        let (public, outcome) = change(private, &owner(), Visibility::Public);
        assert_eq!(outcome, Ok(()));
        assert_eq!(public, record(status), "only the owner's choice may change");
    }
}

#[test]
fn changes_keep_fields_this_version_does_not_know() {
    let mut stored = record(BlobStatus::Active);
    stored["added_by_a_newer_release"] = json!({"kept": true});
    let (private, _) = change(stored.clone(), &owner(), Visibility::Owner);
    assert_eq!(private["owner_private"], true);
    assert_eq!(private["added_by_a_newer_release"], json!({"kept": true}));
    assert_eq!(change(private, &owner(), Visibility::Public).0, stored);
}

#[test]
fn repeating_a_change_writes_nothing() {
    for (requested, owner_private) in [(Visibility::Owner, true), (Visibility::Public, false)] {
        let stored = serde_json::to_value(metadata(BlobStatus::Active, owner_private)).unwrap();
        assert!(matches!(
            visibility_mutation(Some(stored), &owner(), requested).unwrap(),
            ConditionalJsonMutation::Complete(Ok(()))
        ));
    }
}

#[test]
fn the_stored_record_is_judged_again_when_it_changed_meanwhile() {
    let reads = Cell::new(0);
    let written = RefCell::new(None);
    let outcome = update_json_conditionally_with_io(
        3,
        "owner visibility",
        |current| visibility_mutation(current, &owner(), Visibility::Public),
        || {
            let attempt = reads.get();
            reads.set(attempt + 1);
            // A ban lands between the first read and its write.
            let status = [BlobStatus::Active, BlobStatus::Banned][attempt as usize];
            let mut stored = record(status);
            stored["owner_private"] = json!(true);
            Ok(Some((stored.to_string(), attempt)))
        },
        |value, generation, _| {
            if generation == Some(0) {
                return Ok(false);
            }
            *written.borrow_mut() = Some(value);
            Ok(true)
        },
    )
    .unwrap();
    assert_eq!(outcome, Err(VisibilityRefusal::NotFound));
    assert!(written.borrow().is_none());
    assert_eq!(reads.get(), 2);
}

#[test]
fn an_erased_or_transferred_record_is_never_written() {
    for current in [None, Some(Value::Null)] {
        assert!(matches!(
            visibility_mutation(current, &owner(), Visibility::Owner).unwrap(),
            ConditionalJsonMutation::Complete(Err(VisibilityRefusal::NotFound))
        ));
    }
    let (stored, outcome) = change(record(BlobStatus::Active), &stranger(), Visibility::Owner);
    assert_eq!(outcome, Err(VisibilityRefusal::NotOwner));
    assert_eq!(stored, record(BlobStatus::Active));
}

#[test]
fn removed_and_held_media_answer_like_missing_media() {
    let active = metadata(BlobStatus::Active, false);
    let mut held = active.clone();
    held.quarantine_hold_ids = vec!["review:synthetic".into()];
    let banned = metadata(BlobStatus::Banned, false);
    let deleted = metadata(BlobStatus::Deleted, false);
    for signer in [owner(), stranger()] {
        for (record, tombstoned, quarantined) in [
            (None, false, false),
            (Some(&banned), false, false),
            (Some(&deleted), false, false),
            (Some(&held), false, false),
            (Some(&active), true, false),
            (Some(&active), false, true),
        ] {
            let refusal = visibility_target(record, tombstoned, quarantined, &signer).unwrap_err();
            assert_eq!(refusal, VisibilityRefusal::NotFound);
        }
    }
}

#[test]
fn only_the_owner_may_change_visibility() {
    let active = metadata(BlobStatus::Active, false);
    assert!(visibility_target(Some(&active), false, false, &owner().to_uppercase()).is_ok());
    assert_eq!(
        visibility_target(Some(&active), false, false, &stranger()).unwrap_err(),
        VisibilityRefusal::NotOwner
    );
}

#[test]
fn hiding_bytes_somebody_else_posted_is_refused() {
    assert_eq!(refuse_shared_upload(&owner(), &[]), Ok(()));
    assert_eq!(
        refuse_shared_upload(&owner(), &[owner().to_uppercase()]),
        Ok(())
    );
    assert_eq!(
        refuse_shared_upload(&owner(), &[owner(), stranger()]),
        Err(VisibilityRefusal::SharedUpload)
    );
}

#[test]
fn refusals_map_to_the_documented_status_codes() {
    for (refusal, status) in [
        (VisibilityRefusal::NotFound, 404),
        (VisibilityRefusal::NotOwner, 403),
        (VisibilityRefusal::SharedUpload, 409),
    ] {
        assert_eq!(BlossomError::from(refusal).status_code().as_u16(), status);
    }
}

#[test]
fn only_a_bound_unexpired_visibility_token_is_accepted() {
    let hash = hash();
    let other = "d".repeat(64);
    let accepted = token(&[("t", "visibility"), ("x", &hash), ("expiration", "1000")]);
    assert!(validate_visibility_token(&accepted, &hash, NOW).is_ok());

    let mut refused = vec![
        token(&[("t", "visibility"), ("expiration", "2000")]),
        token(&[("t", "visibility"), ("x", &other), ("expiration", "2000")]),
        token(&[("t", "visibility"), ("x", &hash), ("expiration", "999")]),
        token(&[("t", "visibility"), ("x", &hash)]),
        token(&[("x", &hash), ("expiration", "2000")]),
    ];
    for action in ["upload", "get", "delete", "list", "media"] {
        refused.push(token(&[
            ("t", action),
            ("x", &hash),
            ("expiration", "2000"),
        ]));
    }
    for event in refused {
        let error = validate_visibility_token(&event, &hash, NOW).unwrap_err();
        assert_eq!(error.status_code().as_u16(), 401, "{:?}", event.tags);
    }
}

#[test]
fn the_body_must_name_a_known_visibility() {
    let parse = |body: &str| Visibility::from_request_body(body.as_bytes());
    assert_eq!(
        parse(r#"{"visibility":"owner"}"#).unwrap(),
        Visibility::Owner
    );
    assert_eq!(
        parse(r#"{"visibility":"public"}"#).unwrap(),
        Visibility::Public
    );
    for body in [
        "",
        "{}",
        "[]",
        r#"{"visibility":"friends"}"#,
        r#"{"visibility":true}"#,
    ] {
        assert_eq!(
            parse(body).unwrap_err().status_code().as_u16(),
            400,
            "{body}"
        );
    }
    assert_eq!(serde_json::to_value(Visibility::Owner).unwrap(), "owner");
    assert_eq!(serde_json::to_value(Visibility::Public).unwrap(), "public");
}

#[test]
fn visibility_paths_need_a_whole_hash() {
    let hash = hash();
    assert_eq!(
        parse_visibility_path(&format!("/{}/visibility", hash.to_uppercase())),
        Some(hash.clone())
    );
    for path in [
        format!("/{}/visibility", &hash[1..]),
        format!("/{hash}.mp4/visibility"),
        format!("/{hash}/visibility/extra"),
        "/visibility".into(),
    ] {
        assert_eq!(parse_visibility_path(&path), None, "{path}");
    }
}
