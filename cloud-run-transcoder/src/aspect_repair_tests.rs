use super::*;
use bytes::Bytes;
use std::sync::Arc;

fn parse(arguments: &[&str]) -> Result<Option<Command>> {
    Command::parse(arguments.iter().map(OsString::from).collect())
}

#[test]
fn command_requires_one_hash_and_explicit_apply_flag() {
    let hash = "ab".repeat(32);
    assert!(parse(&[]).unwrap().is_none());
    let preview = parse(&["repair-display-aspect", &hash.to_uppercase()])
        .unwrap()
        .unwrap();
    assert_eq!(preview.hash, hash);
    assert!(!preview.apply);
    assert!(
        parse(&["repair-display-aspect", &hash, "--apply"])
            .unwrap()
            .unwrap()
            .apply
    );
    for args in [
        vec!["unknown"],
        vec!["repair-display-aspect"],
        vec!["repair-display-aspect", "../bad"],
        vec!["repair-display-aspect", &hash, "apply"],
        vec!["repair-display-aspect", "--apply", &hash],
        vec!["repair-display-aspect", &hash, "--apply", "--apply"],
        vec!["repair-display-aspect", &hash, &hash],
    ] {
        assert!(parse(&args).is_err());
    }
}

#[test]
fn repair_requires_configured_binding_and_authoritative_lookup() {
    let mut config = Config::from_lookup(|_| None);
    assert!(check_config(&config, None).is_err());
    config.transcode_repair_secret = Some("test".into());
    assert!(check_config(&config, None).is_err());
    config.media_processing_policy_url = Some("https://example.test/policy".into());
    assert!(check_config(&config, None).is_ok());
    assert!(check_config(&config, Some(OsStr::new("flase"))).is_err());
    assert!(check_config(&config, Some(OsStr::new("false"))).is_ok());
    config.transcode_writes_paused = true;
    assert!(check_config(&config, None).is_err());
}

#[tokio::test]
async fn only_seven_regular_nonempty_outputs_can_be_published() {
    let dir = tempfile::tempdir().unwrap();
    for name in filenames() {
        fs::write(dir.path().join(name), name.as_bytes())
            .await
            .unwrap();
    }
    let digests = output_digests(dir.path()).await.unwrap();
    assert_eq!(digests.len(), 7);
    assert_eq!(
        digests["master.m3u8"],
        hex::encode(Sha256::digest(b"master.m3u8"))
    );
    let extra = dir.path().join("extra");
    fs::write(&extra, b"extra").await.unwrap();
    assert!(output_digests(dir.path()).await.is_err());
    fs::remove_file(extra).await.unwrap();
    let master = dir.path().join("master.m3u8");
    fs::write(&master, []).await.unwrap();
    assert!(output_digests(dir.path()).await.is_err());
    fs::remove_file(&master).await.unwrap();
    assert!(output_digests(dir.path()).await.is_err());
    fs::create_dir(&master).await.unwrap();
    assert!(output_digests(dir.path()).await.is_err());
}

#[tokio::test]
async fn commands_refuse_allow_encode_and_dirty_claims_before_touching_media() {
    let locks = crate::hls_claim::tests::Origin::start().await;
    let media = crate::object_storage::tests::Origin::start().await;
    let state = AppState {
        gcs_client: locks.client(),
        media_storage: media.store(),
        provider_semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
        config: Config::from_lookup(|key| (key == "GCS_BUCKET").then(|| "synthetic-gcs".into())),
    };
    let hash = "ab".repeat(32);
    let claims = ClaimStore::new(locks.client(), &state.config.gcs_bucket);
    for apply in [true, false] {
        let command = Command {
            hash: hash.clone(),
            apply,
        };
        assert!(command
            .run_authorized(&state, MediaPolicy::AllowEncode)
            .await
            .is_err());
        claims.require_idle(&hash).await.unwrap();
    }
    let mut claim = claims.claim(&hash, None).await.unwrap();
    claim.begin_write(false, "synthetic", "1").await.unwrap();
    claim.reject_write().await.unwrap();
    claim.finish(false).await.unwrap();
    for apply in [true, false] {
        let command = Command {
            hash: hash.clone(),
            apply,
        };
        assert!(command
            .run_authorized(&state, MediaPolicy::CopyOnly)
            .await
            .is_err());
        assert!(claims.require_idle(&hash).await.is_err());
    }
    assert!(media.objects.lock().await.requests.is_empty());
}

#[tokio::test]
async fn failed_preparation_keeps_primary_versions_and_releases_clean_claim() {
    let locks = crate::hls_claim::tests::Origin::start().await;
    let media = crate::object_storage::tests::Origin::start().await;
    let state = AppState {
        gcs_client: locks.client(),
        media_storage: media.store(),
        provider_semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
        config: Config::from_lookup(|key| (key == "GCS_BUCKET").then(|| "synthetic-gcs".into())),
    };
    let store = &state.media_storage;
    let original = Bytes::from_static(b"verified synthetic original");
    let hash = hex::encode(Sha256::digest(&original));
    store
        .put_verified(&hash, original, "video/mp4", HashMap::new(), None)
        .await
        .unwrap();
    let key = format!("{hash}/hls/master.m3u8");
    store
        .put_verified(
            &key,
            Bytes::from_static(b"#EXTM3U"),
            "application/vnd.apple.mpegurl",
            HashMap::new(),
            None,
        )
        .await
        .unwrap();
    for apply in [false, true] {
        media.objects.lock().await.requests.clear();
        let command = Command {
            hash: hash.clone(),
            apply,
        };
        let error = command
            .run_authorized(&state, MediaPolicy::CopyOnly)
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("Missing primary derivative"),
            "{error:#}"
        );
        let seen = media.objects.lock().await;
        assert!(seen.requests.iter().all(|(method, _, _)| method != "PUT"));
        for key in [&hash, &key] {
            assert!(seen
                .requests
                .iter()
                .any(|(method, k, version)| method == "GET" && k == key && version.is_some()));
        }
        drop(seen);
        ClaimStore::new(locks.client(), &state.config.gcs_bucket)
            .require_idle(&hash)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn publication_preserves_each_objects_metadata_and_checks_both_providers() {
    let origin = crate::hls_claim::tests::Origin::start().await;
    let media = crate::object_storage::tests::Origin::start().await;
    let store = media.with_gcs_backup(origin.client());
    let bytes = Bytes::from_static(b"synthetic original");
    let hash = hex::encode(Sha256::digest(&bytes));
    let original = store
        .put_verified(&hash, bytes, "video/mp4", HashMap::new(), None)
        .await
        .unwrap()
        .object;
    let dir = tempfile::tempdir().unwrap();
    let mut pins = HashMap::new();
    for name in filenames() {
        let mut custom = HashMap::from([("provenance".into(), name.into())]);
        if name == "master.m3u8" {
            custom.insert("hls_display_width".into(), "1280".into());
            custom.insert("hls_display_height".into(), "720".into());
        }
        let receipt = store
            .put_verified(
                &format!("{hash}/hls/{name}"),
                Bytes::from_static(b"old"),
                "application/test",
                custom,
                Some("private, max-age=60".into()),
            )
            .await
            .unwrap();
        pins.insert(name.to_owned(), receipt.object);
        fs::write(dir.path().join(name), name.as_bytes())
            .await
            .unwrap();
    }
    let claims = ClaimStore::new(origin.client(), "synthetic-gcs");
    let mut claim = claims.claim(&hash, Some(&store)).await.unwrap();
    let prepared = Prepared {
        source_side: 480,
        original: original.clone(),
        pins,
        digests: output_digests(dir.path()).await.unwrap(),
    };
    prepared.check_current(&store, &hash).await.unwrap();
    let master = dir.path().join("master.m3u8");
    fs::write(&master, b"changed after staging").await.unwrap();
    assert!(prepared
        .publish(&store, &hash, dir.path(), &mut claim)
        .await
        .is_err());
    assert_eq!(claim.dirty(), Dirty::Clean);
    fs::write(&master, b"master.m3u8").await.unwrap();
    media.objects.lock().await.requests.clear();
    prepared
        .publish(&store, &hash, dir.path(), &mut claim)
        .await
        .unwrap();
    claim.mark_verified().await.unwrap();
    claim.finish(true).await.unwrap();
    let seen = media.objects.lock().await.requests.clone();
    let published: Vec<_> = seen
        .iter()
        .filter(|(method, _, _)| method == "PUT")
        .map(|(_, key, _)| key.as_str())
        .collect();
    assert_eq!(published.len(), 7);
    assert!(published[..4]
        .iter()
        .all(|key| key.ends_with(".ts") || key.ends_with(".mp4")));
    assert!(published[4..6].iter().all(|key| key.ends_with(".m3u8")));
    assert!(published[6].ends_with("/master.m3u8"));
    for name in filenames() {
        let object = store
            .stat(&format!("{hash}/hls/{name}"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(object.custom["provenance"], name);
        if name == "master.m3u8" {
            assert_eq!(object.custom["hls_display_width"], "480");
            assert_eq!(object.custom["hls_display_height"], "480");
        }
        assert_eq!(object.cache_control, prepared.pins[name].cache_control);
        assert_eq!(object.content_type, "application/test");
        assert_ne!(
            object.reference.version,
            prepared.pins[name].reference.version
        );
        assert_eq!(store.read(&object).await.unwrap(), name.as_bytes());
        assert!(store.can_reuse_output(&object).await.unwrap());
    }
    assert_eq!(store.stat(&hash).await.unwrap().unwrap(), original);
    assert!(prepared.check_current(&store, &hash).await.is_err());
    claims.require_idle(&hash).await.unwrap();
}

#[tokio::test]
async fn partial_operator_publication_blocks_all_automatic_recovery() {
    let locks = crate::hls_claim::tests::Origin::start().await;
    let hash = "cd".repeat(32);
    let claims = ClaimStore::new(locks.client(), "synthetic-gcs");
    let media = crate::object_storage::tests::Origin::start().await;
    let store = media.store();
    let segment = format!("{hash}/hls/stream_720p.ts");
    let master = format!("{hash}/hls/master.m3u8");
    media
        .objects
        .lock()
        .await
        .fail_put_by_key
        .insert(master.clone(), vec![axum::http::StatusCode::FORBIDDEN]);
    let mut claim = claims.claim(&hash, Some(&store)).await.unwrap();
    claim.set_intent(Dirty::DisplayAspect);
    let items = [(0, &segment), (2, &master)]
        .into_iter()
        .map(|(tier, key)| HlsUploadItem {
            tier,
            key: key.clone(),
            body: Bytes::from_static(b"synthetic"),
            mime: "application/test".into(),
            custom: HashMap::new(),
            cache_control: None,
        })
        .collect();
    assert!(store
        .put_hls_batch_verified(items, &mut claim)
        .await
        .is_err());
    assert!(store.stat(&segment).await.unwrap().is_some());
    assert!(store.stat(&master).await.unwrap().is_none());
    assert_eq!(claim.dirty(), Dirty::DisplayAspect);
    claim.finish(false).await.unwrap();
    for _ in 0..2 {
        let error = claims.claim(&hash, Some(&store)).await.unwrap_err();
        assert!(error.is::<hls_claim::Busy>());
    }
    assert!(claims.require_idle(&hash).await.is_err());
}
