// ABOUTME: Recognises finished compilations by the key that signed their upload
// ABOUTME: They repeat audio Divine already holds, so no transcript is made for them unasked

use crate::blossom::{BlobMetadata, BlossomAuthEvent, TranscriptStatus};
use crate::metadata::{get_blob_metadata_uncached, put_blob_metadata};
use crate::request_bindings;

/// Comma-separated hex pubkeys the compiler signs uploads with. Absent means no
/// upload is exempt. Rotating the signing key adds one: outputs signed by a key
/// that is no longer listed are ordinary media again.
const PUBKEYS_KEY: &str = "compiler_output_pubkeys";

/// Whether the compiler signed for this exact file. `auth` must already be
/// verified; an authorization naming another hash, or none, does not count.
pub(crate) fn is_signed_for(auth: &BlossomAuthEvent, hash: &str) -> bool {
    auth.get_hash()
        .is_some_and(|signed| signed.eq_ignore_ascii_case(hash))
        && is_compiler(&auth.pubkey)
}

/// Whether this is a compiler output that nobody has asked a transcript for.
/// Registration leaves its transcript status unset. Someone else uploading the
/// same bytes sets it, which puts the blob back under the ordinary rules.
pub(crate) fn needs_no_transcript(metadata: &BlobMetadata) -> bool {
    metadata.transcript_status.is_none() && is_compiler(&metadata.owner)
}

/// End the exemption when someone else's upload could not start the transcript, so
/// that the next transcript request does. Any other record is left untouched: an
/// unset status already lets a request start the job there.
pub(crate) fn record_transcript_wanted(hash: &str) {
    if let Ok(Some(mut metadata)) = get_blob_metadata_uncached(hash) {
        if needs_no_transcript(&metadata) {
            metadata.transcript_status = Some(TranscriptStatus::Pending);
            if let Err(error) = put_blob_metadata(&metadata) {
                eprintln!(
                    "[COMPILER-OUTPUT] Could not record that {hash} needs a transcript: {error}"
                );
            }
        }
    }
}

/// Whether `pubkey` is one of the compiler's. This alone never exempts an upload:
/// use [`is_signed_for`] for that.
pub(crate) fn is_compiler(pubkey: &str) -> bool {
    match request_bindings::config(PUBKEYS_KEY) {
        Ok(configured) => lists(&configured.unwrap_or_default(), pubkey),
        Err(error) => {
            // An extra transcript costs less than a failed upload.
            eprintln!("[COMPILER-OUTPUT] Treating media as ordinary: {error}");
            false
        }
    }
}

fn lists(configured: &str, pubkey: &str) -> bool {
    configured
        .split(',')
        .map(str::trim)
        .any(|listed| !listed.is_empty() && listed.eq_ignore_ascii_case(pubkey))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_whole_listed_pubkey_matches() {
        let (first, second) = ("a".repeat(64), "b".repeat(64));
        let configured = format!("{first}, {}", second.to_uppercase());
        assert!(lists(&configured, &first));
        assert!(lists(&configured, &second));
        assert!(!lists(&configured, &"c".repeat(64)));
        assert!(!lists(&configured, &first[..63]));
        // An ownerless record must not match an empty or trailing entry.
        assert!(!lists("", ""));
        assert!(!lists(&format!("{first},"), ""));
    }

    #[test]
    fn unreadable_config_exempts_nobody() {
        // The unit-test manifest has no config store.
        assert!(request_bindings::config(PUBKEYS_KEY).is_err());
        assert!(!is_compiler(&"a".repeat(64)));
    }
}
