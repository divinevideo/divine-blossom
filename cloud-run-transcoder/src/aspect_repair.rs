//! One-hash operator repair. All byte transformations and media checks finish
//! in a private directory before the first derivative can be replaced.

use std::{
    collections::HashMap,
    ffi::{OsStr, OsString},
    io::{self, Write},
    path::Path,
};

use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::fs;

use crate::{
    hls_claim::{self, Claim, ClaimStore, Dirty, OwnershipLost},
    media_policy::{self, MediaPolicy},
    object_storage::{
        HlsUploadItem, MediaStorage, ObjectMetadata, VerifiedObject, OPTIONAL_HLS_FILES,
        REQUIRED_HLS_FILES,
    },
    AppState, Config, HlsMetadata,
};

const USAGE: &str = "usage: divine-transcoder repair-display-aspect <sha256> [--apply]";

pub(crate) struct Command {
    hash: String,
    apply: bool,
}

impl Command {
    pub(crate) fn parse(args: Vec<OsString>) -> Result<Option<Self>> {
        if args.is_empty() {
            return Ok(None);
        }
        let [command, hash, flags @ ..] = args.as_slice() else {
            bail!(USAGE);
        };
        ensure!(command == "repair-display-aspect", USAGE);
        let hash = hash
            .to_str()
            .filter(|hash| crate::valid_transcode_hash(hash))
            .context(USAGE)?;
        let apply = match flags {
            [] => false,
            [flag] if flag == "--apply" => true,
            _ => bail!(USAGE),
        };
        Ok(Some(Self {
            hash: hash.to_ascii_lowercase(),
            apply,
        }))
    }

    pub(crate) async fn run(&self, state: &AppState) -> Result<()> {
        let policy = media_policy::resolve(&state.config, &self.hash).await?;
        self.run_authorized(state, policy).await
    }

    async fn run_authorized(&self, state: &AppState, policy: MediaPolicy) -> Result<()> {
        let hash = &self.hash;
        let store = &state.media_storage;
        ensure!(
            policy == MediaPolicy::CopyOnly,
            "This repair requires an authoritative copy_only decision"
        );
        let workspace = tempfile::tempdir()?;
        if !self.apply {
            let claims = ClaimStore::new(state.gcs_client.clone(), &state.config.gcs_bucket);
            claims.require_idle(hash).await?;
            let prepared = Prepared::stage(store, hash, &workspace).await?;
            prepared.check_current(store, hash).await?;
            claims.require_idle(hash).await?;
            writeln!(io::stdout(), "Preview verified seven staged derivatives. To publish, rerun repair-display-aspect {hash} --apply.")?;
            return Ok(());
        }

        let mut claim = crate::claim_hls(state, hash).await?;
        let result = self.apply(store, &workspace, &mut claim).await;
        if result
            .as_ref()
            .is_err_and(|error| error.is::<OwnershipLost>())
        {
            return result;
        }
        let release = claim.finish(result.is_ok()).await;
        if release.is_err() {
            hls_claim::count("release_failed");
        }
        let ((), warning) = crate::repair_outcome(result, release)?;
        if let Some(warning) = warning {
            bail!("Repair published and verified. {warning}");
        }
        writeln!(io::stdout(), "Published and verified seven derivatives. Confirm both progressive aliases and HLS at the serving origin before invalidating caches.")?;
        Ok(())
    }

    async fn apply(
        &self,
        store: &MediaStorage,
        workspace: &TempDir,
        claim: &mut Claim,
    ) -> Result<()> {
        ensure!(
            claim.dirty() == Dirty::Clean,
            "Rendition set is dirty; inspect the previous publication before attempting repair"
        );
        claim.set_intent(Dirty::DisplayAspect);
        let prepared = claim
            .hold(Prepared::stage(store, &self.hash, workspace))
            .await?;
        claim
            .hold(prepared.check_current(store, &self.hash))
            .await?;
        prepared
            .publish(store, &self.hash, &workspace.path().join("output"), claim)
            .await?;
        claim.mark_verified().await
    }
}

pub(crate) fn check_config(config: &Config, pause_setting: Option<&OsStr>) -> Result<()> {
    ensure!(
        !config.transcode_writes_paused
            && pause_setting.is_none_or(|value| value
                .to_str()
                .is_some_and(|s| s == "0" || s.eq_ignore_ascii_case("false"))),
        "Transcode writes are paused or TRANSCODE_WRITES_PAUSED is invalid"
    );
    ensure!(
        config.transcode_repair_secret.is_some(),
        "TRANSCODE_REPAIR_SECRET is required"
    );
    ensure!(
        config
            .media_processing_policy_url
            .as_deref()
            .is_some_and(|url| !url.trim().is_empty()),
        "MEDIA_PROCESSING_POLICY_URL is required to verify copy_only policy"
    );
    Ok(())
}

fn filenames() -> impl Iterator<Item = &'static str> {
    REQUIRED_HLS_FILES.into_iter().chain(OPTIONAL_HLS_FILES)
}

pub(super) struct Prepared {
    source_side: u32,
    original: ObjectMetadata,
    pins: HashMap<String, ObjectMetadata>,
    digests: HashMap<String, String>,
}

impl Prepared {
    async fn stage(store: &MediaStorage, hash: &str, workspace: &TempDir) -> Result<Self> {
        let input = workspace.path().join("input");
        let output = workspace.path().join("output");
        fs::create_dir(&input).await?;
        fs::create_dir(&output).await?;
        let original = store
            .download_processing_original(hash, &input.join("original"))
            .await?;
        writeln!(
            io::stdout(),
            "original {hash} version={:?}",
            original
                .object
                .reference
                .version
                .as_deref()
                .context("Missing original version")?
        )?;
        let mut pins = HashMap::new();
        for name in filenames() {
            let key = format!("{hash}/hls/{name}");
            // A missing primary is not a verified copy of the served derivative.
            let object = store
                .stat(&key)
                .await?
                .with_context(|| format!("Missing primary derivative {name}"))?;
            ensure!(object.size > 0, "Empty primary derivative {name}");
            let downloaded = store
                .download_pinned(&object, None, &input.join(name))
                .await?;
            writeln!(
                io::stdout(),
                "input {name} version={:?} sha256={}",
                object
                    .reference
                    .version
                    .as_deref()
                    .context("Missing pinned version")?,
                downloaded.sha256
            )?;
            pins.insert(name.to_owned(), object);
        }
        let source_side = crate::aspect_media::prepare(&input, &output).await?;
        let digests = output_digests(&output).await?;
        for name in filenames() {
            writeln!(io::stdout(), "staged {name} sha256={}", digests[name])?;
        }
        Ok(Self {
            source_side,
            original: original.object,
            pins,
            digests,
        })
    }

    async fn check_current(&self, store: &MediaStorage, hash: &str) -> Result<()> {
        let (_, current) = store
            .find_processing_input(hash)
            .await?
            .context("Original disappeared during repair")?;
        ensure!(current == self.original, "Original changed during repair");
        for (name, pinned) in &self.pins {
            ensure!(
                store.stat(&pinned.reference.key).await?.as_ref() == Some(pinned),
                "Primary derivative {name} changed during repair"
            );
        }
        Ok(())
    }

    async fn publish(
        &self,
        store: &MediaStorage,
        hash: &str,
        output: &Path,
        claim: &mut Claim,
    ) -> Result<()> {
        let receipts = crate::upload_hls_with_extra(
            store,
            hash,
            output,
            HlsMetadata::Repair(self),
            Vec::new(),
            Some(claim),
        )
        .await
        .context("Publication failed; inspect the HLS claim and origin versions before retrying")?;
        self.verify_receipts(hash, &receipts, store.requires_backup())
    }

    pub(super) fn headers_for(
        &self,
        name: &str,
    ) -> Result<(String, HashMap<String, String>, Option<String>)> {
        let previous = self.pins.get(name).context("Unexpected repair output")?;
        let mut custom = previous.custom.clone();
        // The reuse path reads the master dimensions for its status callback.
        if name == "master.m3u8"
            || custom.contains_key("hls_display_width")
            || custom.contains_key("hls_display_height")
        {
            for key in ["hls_display_width", "hls_display_height"] {
                custom.insert(key.to_owned(), self.source_side.to_string());
            }
        }
        Ok((
            previous.content_type.clone(),
            custom,
            previous.cache_control.clone(),
        ))
    }

    pub(super) fn verify_batch(&self, hash: &str, items: &[HlsUploadItem]) -> Result<()> {
        ensure!(
            items.len() == self.digests.len(),
            "Incomplete repair publication"
        );
        for name in filenames() {
            let key = format!("{hash}/hls/{name}");
            let item = items
                .iter()
                .find(|item| item.key == key)
                .context("Missing repair output")?;
            ensure!(
                self.digests.get(name) == Some(&hex::encode(Sha256::digest(&item.body))),
                "Staged output {name} changed before publication"
            );
        }
        Ok(())
    }

    fn verify_receipts(
        &self,
        hash: &str,
        receipts: &[VerifiedObject],
        requires_backup: bool,
    ) -> Result<()> {
        ensure!(
            receipts.len() == self.digests.len(),
            "Unexpected publication receipt count"
        );
        for name in filenames() {
            let key = format!("{hash}/hls/{name}");
            let receipt = receipts
                .iter()
                .find(|r| r.object.reference.key == key)
                .with_context(|| format!("Missing publication receipt for {name}"))?;
            ensure!(
                receipt.object.size > 0
                    && self.digests.get(name) == Some(&receipt.sha256)
                    && (!requires_backup || receipt.required_backup.is_some()),
                "Invalid publication receipt for {name}"
            );
            writeln!(
                io::stdout(),
                "published {name} version={:?} sha256={}",
                receipt
                    .object
                    .reference
                    .version
                    .as_deref()
                    .context("Missing published version")?,
                receipt.sha256
            )?;
        }
        Ok(())
    }
}

async fn output_digests(output: &Path) -> Result<HashMap<String, String>> {
    let mut entries = fs::read_dir(output).await?;
    let mut digests = HashMap::new();
    while let Some(entry) = entries.next_entry().await? {
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("Invalid repair filename"))?;
        ensure!(
            filenames().any(|expected| expected == name) && entry.file_type().await?.is_file(),
            "Unexpected repair output"
        );
        let bytes = fs::read(entry.path()).await?;
        ensure!(!bytes.is_empty(), "Empty repair output {name}");
        digests.insert(name, hex::encode(Sha256::digest(&bytes)));
    }
    ensure!(
        digests.len() == filenames().count(),
        "Repair did not prepare the full derivative set"
    );
    Ok(digests)
}

#[cfg(test)]
#[path = "aspect_repair_tests.rs"]
mod tests;
