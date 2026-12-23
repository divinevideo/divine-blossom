# Camera-proof log

Records, for every video uploaded through `media.divine.video`, whether its
Content Credentials (C2PA) lead back to a recording made with the Divine
camera. The check only writes a log line. It never blocks, hides, restricts,
delays or fails an upload, and it has no mode that would.

## Where it runs

1. The edge stores an upload as before and answers the client.
2. After the answer has been sent, the edge asks `divine-transcoder` to check
   that hash (`src/camera_proof.rs`). It waits only until the job is accepted.
3. The transcoder answers `202`, reads the stored original back and checks it
   in the background (`cloud-run-transcoder/src/camera_proof.rs`).
4. It prints one JSON line, which Cloud Logging stores as `jsonPayload`.

The edge is the one place that sees every canonical upload:

| Upload | `upload_route` |
|---|---|
| `PUT /upload`, forwarded to the upload service or stored by the edge | `direct_put` |
| `POST /upload/{id}/complete` of a resumable upload | `resumable_complete` |
| `PUT /mirror` | `mirror` |

The transcoder verifies the file itself instead of asking the verifier service.
The verifier's answer does not say how a video was made or who signed the
footage inside an edit, so it cannot tell a recording from any other trusted
file. Checking here also reads the whole file, whatever its size up to the
limit below.

## Outcomes

| `outcome` | Meaning |
|---|---|
| `verified` | Signed by ProofSign and leading back to Divine camera recordings, also through the ingredients of an edit |
| `not_camera_capture` | Signed by ProofSign, but the history does not lead back to recordings |
| `untrusted_signer` | The video, or footage inside it, was signed by someone else |
| `invalid` | A manifest is there but fails validation |
| `no_credentials` | The file has no manifest |
| `unavailable` | The check could not run; `reason` says why |

The names and rules are the app's (`ClipProvenanceVerifier` in divine-mobile).
Change them there first, then in `cloud-run-transcoder/src/camera_proof_rules.rs`.
One difference is deliberate: a reader error counts as `invalid` only when the
file does contain a manifest. Otherwise the check did not happen, and it is
`unavailable`.

`unavailable` says nothing about the video. Never add it to `no_credentials`.

| `reason` | Cause |
|---|---|
| `too_large` | Over 256 MiB |
| `original_missing`, `storage_unavailable`, `download_failed` | The original could not be read back, or its bytes do not match the hash |
| `trust_anchors_unavailable` | ProofSign's certificates could not be loaded, or were too old to call a signer foreign |
| `timeout`, `reader_timeout` | The check, or the C2PA reader in it, took too long |
| `unsupported_format` | The reader does not support this container, for example WebM or Matroska |
| `file_unreadable` | The file is damaged or incomplete |
| `remote_manifest` | The file only links to a manifest. Links are not followed |
| `reader_failed`, `report_unreadable`, `internal_error` | The check itself broke |
| `busy` | Too many checks were waiting. Logged before the file was looked at, so it may not be a video |

## The log line

| Field | Content |
|---|---|
| `event`, `schema_version` | `camera_proof_check`, `1` |
| `sha256` | Full hash of the stored file |
| `outcome`, `reason` | See above |
| `signer` | Fixed signing certificate category: `trusted`, `untrusted`, or `null`. Free-form certificate names are not logged |
| `signer_trusted` | Whether that certificate belongs to ProofSign |
| `size` | Bytes |
| `declared_type` | Normalized `type/subtype` declared by the client (lowercased, MIME parameters stripped, invalid values dropped), falling back to the stored type |
| `container` | Container found in the bytes (`mp4`, `mov`, `webm`, `matroska`, `ebml`, `avi`, `ts`, `mpg`, `flv`, `asf`), or `null` |
| `upload_route` | See above |
| `claimed_unverified_proof_headers` | Which of the app's proof headers came with the upload, see below |
| `duration_ms` | Time from accepting the job to the result |

The line holds no pubkey, IP address, location or email address. Reader
warnings log only bounded outcome and reason codes rather than raw certificate
names, MIME parameters or reader diagnostics. Do not add any personal data, and
do not publish the hash next to a pubkey.

Content decides what is a video. An MP4 sent as `application/octet-stream` is
checked. Photos, audio-only files (even when declared `video/*`) and other
non-video files leave no line.

Count distinct hashes, not lines, because a repeated upload is checked again:

```bash
gcloud logging read 'resource.labels.service_name="divine-transcoder" AND jsonPayload.event="camera_proof_check"' --project rich-compiler-479518-d2 --freshness=1d --limit=100000 --format=json | jq 'map(.jsonPayload) | unique_by(.sha256) | group_by([.outcome, .reason]) | map({outcome: .[0].outcome, reason: .[0].reason, videos: length})'
```

### Claimed proof headers

The app can send `X-ProofMode-C2PA`, `-Signature`, `-PublicKey`,
`-Attestation` and `-Manifest` with an upload.
`claimed_unverified_proof_headers` says for each of them whether it was there:
`c2pa`, `signature`, `public_key`, `attestation` and `manifest`, each `true` or
`false`. It is `null` for a check that was repeated by hand.

- **Claimed, not verified.** Any client can send any header. The server does
  not look at the contents, and the field never affects the outcome.
- **A missing header proves nothing.** The app leaves out headers that do not
  fit its size limit, which hits large Android attestations and the manifest
  first. On iOS the attestation is created when the post is published, after
  the upload, so it cannot be here.
- **The values are never logged or passed on.** They can identify a device or a
  person. Keep it that way.

## Switch it on

Transcoder first, edge second. Each step is safe to leave as it is.

1. Create the secret `camera_proof_secret` in Secret Manager from a random
   value, and let the transcoder's service account read it.
2. Deploy the transcoder build that contains the check with
   `cloud-run-transcoder/deploy.sh`. The image now also compiles `c2patool`,
   so the build takes longer. It fails if the reader cannot start.
3. Set the two values on a new revision. Check the live configuration first, as
   described in [Deployment](deployment.md#check-live-configuration-before-running-a-deploy-script).

   ```bash
   gcloud run services update divine-transcoder --project rich-compiler-479518-d2 --region us-central1 --no-traffic --update-env-vars CAMERA_PROOF_MODE=log --update-secrets CAMERA_PROOF_SECRET=camera_proof_secret:latest
   ```

   Route traffic to it as described in [HLS single writer](hls-single-writer.md).
4. Send `POST /camera-proof` without a credential. `401` is right, `404` means
   the mode is off, and `503` means the secret is missing.
5. Merge the edge change if it is not live yet. Then add the same secret value
   to the Fastly secret store as `camera_proof_secret`, and set
   `camera_proof_check` to `log` in the config store `blossom_config`.
6. Upload one video from the app and find its hash in the log.

To stop, set `camera_proof_check` to `off`. To rotate the secret, stop the
check, change both copies, and start it again.

A check can be repeated for any stored hash:

```bash
curl -sS -X POST "$TRANSCODER_URL/camera-proof" -H "Content-Type: application/json" -H "X-Divine-Camera-Proof-Secret: $CAMERA_PROOF_SECRET" -d '{"hash":"<full sha256>"}'
```

## What the log does not show

- **Requests that were lost.** The edge tries twice and then gives up, and a
  job is lost when its instance stops. Compare the number of checked videos
  with the successful uploads in the [upload log](edge-upload-observability.md)
  before trusting a share. The edge prints `[CAMERA-PROOF] Check not sent for`
  with the hash, visible in `fastly log-tail` only.
- **Files that are registered without passing an upload route**, such as archive
  imports through `/internal/archive/v1`.
- **The Bunny runtime.** It publishes uploads with its own code
  (`publishDelegatedUpload`), which does not send this request yet.
- **Videos uploaded before the check was switched on.**

## Archived Vines and stop-motion videos

Both legitimately have no manifest, and nothing in an upload says that a file
is one of them. They are counted as `no_credentials` like any other unsigned
video. There is no exemption. To tell them apart later, join `sha256` with the
published video event:

| Kind | What exists | What is missing |
|---|---|---|
| Archived Vine | The event carries the tag `platform` with the value `vine` | Confirmation from the archive's own records |
| Stop-motion | Nothing. The app knows it while editing | The app would have to add a marker to the event or the upload |

An upload that was never published has no event, so it stays unexplained.
