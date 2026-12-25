# Bunny Edge Scripting Blossom Cutover Plan (revised 2026-12-23, implementation scope)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Take `media.divine.video` and the legacy Blossom hostnames off Fastly Compute (`fastly-blossom`) and the Fastly outer VCL, onto the native Bunny runtime in `experiments/bunny-blossom/`, with verified upload, playback, derivative, moderation, and erasure behavior.

**This revision supersedes the 2026-12-02 draft.** That draft was reviewed on 2026-12-02 (verdict: rethink) and then overtaken by work merged to `main`. The first 2026-12-23 revision was written against `origin/main` at `f760d99`. The second pass applied an independent review (`RETHINK`) against `origin/main` at `0495a44` (#463 camera-proof logging; the Bunny candidate is unchanged). The third pass completed code-level verification of items left unverified in the second pass (notably B11's upload-vs-erasure contradiction, B6's 8-attempt webhook retry bound, B1's true worst-case subrequest counts, B13's deploy script, auth deltas, and the 68-route inventory) and proposed an HTTP origin. This revision keeps Standalone provisional pending measurements. See [Review record](#review-record-2026-12-23) for who found what and why each change was made.

**Governing procedure:** [docs/runbooks/fastly-to-bunny-cutover.md](../../runbooks/fastly-to-bunny-cutover.md) defines the phases, rollback rule, and go/no-go thresholds. This plan is the work queue that gets the runtime to the runbook's Phase 2 gate. Where the two disagree, the runbook wins and this plan gets fixed.

**Tech stack:** TypeScript/Deno (`experiments/bunny-blossom/`), Bunny Pull Zone `7067084` + Edge Rules with `createApp` running as a Standalone Edge Script provisionally, with an HTTP origin or separate background worker as alternatives, `SqlCatalog` (libSQL over HTTP) or `B2Catalog`, `FastlyKvOverlayCatalog` read-through, Python 3 deploy and migration tools.

## What changed since the 2026-12-02 draft

| Draft item | State on `main` | Where |
|---|---|---|
| Task 1: thumbnail token, media-status route, admission bindings | Done (#445). Bindings exist; nothing reads the admission bindings yet (see open item 2). | `app.ts:1625`, `bunny.ts:128-142` |
| Task 1: purge on transcode complete/failed | Not implemented. **The first 2026-12-23 revision proposed leaving it out; this pass reverses that.** The premise was that every Bunny JSON response is `private, no-store` (`app.ts:43-54`), which is true, but a quality URL can also serve a *publicly cacheable original MP4* (`app.ts:897-913`, `:1035-1055`), and that cached copy outlives the derivative's arrival. See Task 2 step 1.6 and Task 5. | Task 2, Task 5 |
| Task 2: Pull Zone rules for `private, no-store`, uppercase and percent-encoded paths | Done (#445) as rule generation. Actual matching on live zones is still unproven. | `deploy_bunny_blossom.py:155-310` |
| Task 2: required-secret audit mode | Not done | Task 6 |
| Task 3: bulk KV to SQL migration with a pause and delta sync | Replaced by a read-through overlay with a single-writer switch (#446, #448). The importer carries co-owners, review holds, and the encoding flag, and fails closed on derived-audio keys. For blob rows the importer only seeds: they use `ON CONFLICT DO NOTHING`, so it must not be used as a delta sync for them. Since #464, quarantine holds are upserted by version (`migrate_kv_to_sql.py:200-206`). The overlay does not read the derivative overlay keys (`transcode:v1:*`). See Task 0. | `adapters.ts:1224`, `migrate_kv_to_sql.py`, runbook Phase 2 item 2 |
| Task 5: detach and reattach the custom hostname | Replaced by "switch the Pull Zone origin and writer routes together". The in-place switch is untested. | runbook Phase 2 item 2, Task 6 |
| Task 5: rollback by replaying SQL writes to Fastly KV | Replaced by an explicit rule: repoint to Fastly only if Bunny has accepted no writes, or after freezing Bunny and proving Fastly parity. | runbook "Phase 2 rollback" |
| Host validation blocked testing before hostname attach | Addressed with `BLOSSOM_ALLOWED_HOSTS` | `app.ts:478-480`, `app.ts:1584` |
| Admin vanish response contract | Aligned with the janitor client (#452). Admin vanish stays fail-closed while non-B2 storage is configured. | README "Admin vanish retries" |

## Still open from the review

Verified against `origin/main` at `0495a44` on 2026-12-23. `main` is now at `734814c` (2026-12-25): #464 and #465 changed the quarantine path (item 10). That path runs inside the list and erasure loops: on a versioned SQL primary each hold check is now a SQL read plus a KV read (`adapters.ts:1596-1610`, `:1650-1667` at `0e37a5f`). So the subrequest counts in item 11 and Task 0 are probably low and need re-measuring at head. #469 closed item 4. The Bunny line references below match `0495a44` and have since drifted (for example `/admin/transcode-status` `:2777` is now `:2771`, and `adapters.ts:1801` is now `:2146`). The Rust `src/` references are unchanged. Tasks 0 to 5b close items 1 to 6 and 9 to 12. Items 7 and 8 need a decision first and are carried in Tasks 7 and 8.

1. **Derivative status webhooks do not match the Fastly contract.** `app.ts:2777-2820` reads `dim` and `thumbnail`; the transcoder's payload builder emits `display_width`, `display_height`, and optionally `new_size` and `retry_after` (`cloud-run-transcoder/src/main.rs:9957`). A missing blob returns 404 and a write conflict returns 409 after one attempt. Fastly answers 202 for a missing blob and retries the transcode write up to 8 total conditional update attempts (`src/metadata.rs:4898`) under a per-hash lock with 4 takeover attempts (`src/metadata.rs:65`, `update_transcode_status_with_metadata` at `:3852`); `update_transcript_status` (`src/metadata.rs:4963`) does not use the transcode lock/overlay loop.
2. **Nothing starts a transcode or transcript.** `transcoderUrl`, `hetznerTranscodeAdmissionUrl`, and `transcodeAdmissionSecret` are bound in `bunny.ts:128-142` and never read in `app.ts`. Fastly starts jobs on upload and on a GET of a missing derivative, answering 202 with `Retry-After`, and **answers 503 + `Retry-After: 5` when admission fails** (`src/main.rs:3866`).
3. **`GET /internal/media-policy/<sha256>` is not ported.** The off-GCP worker depends on it (`docs/runbooks/off-cloud-run-worker.md`).
4. **~~Fixed timeouts cover the whole stream.~~ Closed on `main` by #469 (2026-12-25); see Task 3.** As reviewed at `0495a44`: `adapters.ts:1801` aborts a storage read 15 seconds after it starts, including the body. `:1929` uses the same limit for a bounded listing call and can keep it. `app.ts:1188` aborts a forwarded upload at 60 seconds.
5. **Catalog writes use interactive transactions.** `adapters.ts:409`, `:640`, `:675`. Each statement is a separate HTTP round trip that holds the single write lock. `blob_owners` has no hash-leading index, so delete-by-hash scans the table.
6. **Purges are URL and wildcard calls per host.** The Bunny purge API is rate-limited per account, and there is no tag-based purge.
7. **~~Routes with no decision recorded.~~ Dispositions recorded in `experiments/bunny-blossom/CUTOVER_PARITY.md` by #468, which also regenerated `routes.json` to 68 matchers; rows marked `decide` still need sign-off.** As reviewed at `0495a44`: the admin OAuth dashboard, `/admin/api/scan-flagged`, `backfill`, `backfill-vtt`, `reset-stuck-transcodes`, `b2-parent-gate/*`. The second review also lists the pilot publishing endpoints and MP4 repair; `src/main.rs` now has **68** canonical route matchers (64 were recorded in `routes.json` at `0495a44`). Task 7 step 2 regenerates the full list.
8. **Owner `DELETE /<sha256>` differs.** Bunny returns 202 and queues physical erasure (`app.ts:2413-2485`); Fastly soft-deletes and returns 200.
9. **The quality-variant fallback is ungated and publicly cacheable.** Bunny serves the original MP4 for *any* missing quality file on an active MP4 (`app.ts:897-913`, `:1035-1055`). Fastly does so only for copy-only media (`src/main.rs:3081`) or a terminal transcode failure (`:3127`); otherwise it starts the transcode and answers 202.
10. **~~Quarantine API is incompatible.~~ Closed on `main` by #464 and #465 (2026-12-24); see Task 5a.** As reviewed at `0495a44`: Fastly takes `{hold_id, version, action: hold|release}` and keeps inactive entries so a delayed hold cannot undo a release (`blossom-core/src/quarantine.rs:86-110`, `src/admin.rs`). Bunny takes `action: add|remove` with no version (`app.ts:3317-3327`), so a Fastly-shaped call gets a 400. The SQL schema stores no version (`schema.sql`, `quarantine_holds`).
11. **Multiple paths exceed Bunny Edge Scripting's 50-subrequest limit.**
    - **Legacy list (`adapters.ts:1403-1496`):** one SQL page (+1), up to 10 local SQL rows with KV quarantine checks (+10), 2 legacy list fetches (+2), up to 10 skipped already-promoted rows inside the 20-entry `scanEnd` window (+10), and 10 unpromoted rows × (1 SQL + 3 KV + 1 SQL hold + 1 KV hold) (+60) = **up to ~83 subrequests** (53–63 even without local quarantine checks or promoted skips).
    - **Physical erasure (`adapters.ts:1953-1983`, `app.ts:669-678`):** `deletePrefix` deletes up to 20 B2 versions per batch with `stillDeletable()` running `catalog.get` + `getQuarantineHolds` before each delete, reaching **62–82 subrequests** before CDN purges or outbox accounting.
12. **Upload delegation and B2-only physical erasure are mutually exclusive today (B11).** `app.ts:485-486` sets `uncoveredStorage = config.blobs.hasUncoveredStorage || Boolean(config.upstreams?.uploadServiceUrl)`. With `BLOSSOM_UPLOAD_SERVICE_URL` set, `POST /admin/api/vanish` returns `503` (`app.ts:3434-3440`) and B2 erasure defers (`app.ts:663`). With it unset, `/upload/init` (`:1974-1976`), `/upload/<id>/complete` (`:2087-2089`), and `/transcribe` (`:2221-2223`) return `503`, on-demand thumbnails shut off (`:926-930`), and direct `PUT /upload` caps at 16 MiB buffered in memory (`:37`). In addition, user `DELETE /vanish` requires auth action `"vanish"` and returns `202` with cursor pagination (`app.ts:2492-2525`) vs. Fastly's `"delete"` action (`src/main.rs:6993`). There is currently **no single deployable configuration** that satisfies both uploads/thumbnails and admin vanish.

## Decisions needed (owner: rabble)

**Implementation can proceed independently of cutover.** Task 3 and local Task 0 measurements can run independently. Use the corrected Tasks 1 and 2 for derivative parity. Task 4 requires the SQL decision. Task 5 can build tag invalidation independently of the cache transition. Task 5a (quarantine) landed in #464/#465; only its staging check remains. Resolve the storage decision before Task 5b and select the runtime before its specific rehearsal in Task 6. Task 8 requires all decisions and evidence. Defaults below remain proposals.

| Decision | Options | Default if undecided |
|---|---|---|
| Primary catalog | `SqlCatalog` on a durable libSQL primary; `B2Catalog`; Bunny Database (preview, 1 GB cap, documented write loss on failover) | `SqlCatalog` on a durable primary. Do not use Bunny Database for policy state. The runbook (`docs/runbooks/fastly-to-bunny-cutover.md:43`) still lists Bunny Database as an option; it governs, so this needs a runbook change. |
| Runtime shape | Standalone Edge Script, a separate worker for expensive jobs, or an HTTP origin running `createApp` behind Pull Zone `7067084` | Keep Standalone provisional. Measure smaller bounded pages and drain batches first. Move only the paths that cannot make timely progress within budget. An HTTP origin does not change Fastly API quota. |
| Upload service & B2-only erasure boundary (B11) | Decouple `uploadServiceUrl` from `uncoveredStorage` once `cloud-run-upload` is verified B2-only (and resumable/temp objects are covered); or split thumbnails/`/transcribe`/resumable uploads onto a B2-only path | **Decouple after verifying `cloud-run-upload` writes exclusively to covered B2 prefixes**, so one single deployment supports resumable/large uploads, thumbnails, `/transcribe`, and physical erasure (Task 5b). |
| Overlay backfill per phase (`backfillOnRead`) | Explicit per-phase setting | Off in disposable shadow, during frozen import and at initial cutover. Consider enabling only after proving source immutability, promotion parity and quota benefit. |
| Owner delete | Keep Fastly's reversible soft delete; or adopt Bunny's physical erasure | Match Fastly until a product decision says otherwise. |
| Admin dashboard and maintenance routes | Port; host separately; retire | Record a retire-or-port decision per route before cutover. |

## In-flight work, do not duplicate

Snapshot taken 2026-12-25. `origin/main` was at `0e37a5f`.

**Landed since the second review:**
- #464 and #465: Task 5a, quarantine parity.
- #466: Task 6 step 5, the read-only deploy and binding audit plus edge-rule reconciliation without coverage gaps.
- #468: Task 7 dispositions in `experiments/bunny-blossom/CUTOVER_PARITY.md` and a regenerated route inventory.
- #469: Task 3, timeouts on stalled transfers rather than long ones.

**Uncommitted work in local worktrees.** None of these branches has a commit beyond `main`, and none is pushed. Check with the owner before starting the same task. All of them modify `app.ts` and `adapters.ts`, so expect merge conflicts. Land them one at a time and rebase each onto the previous.

| Task | Branch | Base | Uncommitted files |
|---|---|---|---|
| 1 (webhook contract) | `fix/bunny-derivative-callbacks` | `0495a44` | 16 |
| 2 (derivative admission) | `feat/bunny-derivative-admission` | `0495a44` | 17 |
| 2 (derivatives, second branch; overlap with the row above unclear) | `feat/bunny-derivatives` | `7009a07` | 17 |
| 3 (stream timeouts) | `fix/bunny-stream-timeouts` | `0495a44` | 6. **Superseded:** Task 3 landed in #469 from a different branch, so this worktree is probably redundant. Its owner should confirm and discard it. |
| 4 (single-request SQL writes) | `perf/bunny-sql-writes` | `7009a07` | 19 |
| 5 (tag purges) | `feat/bunny-tag-purges` | `7009a07` | 26, including the runbook |
| Integration | `feat/bunny-cutover-integration` | `734814c` | 26, including the runbook |

- Local branch `feat/bunny-blossom-cutover-work` holds a work-in-progress commit on durable erasure evidence for vanish. It is one of the eight vanish gates listed in `experiments/bunny-blossom/README.md` ("Upgrade existing catalogs before enabling admin vanish"). Those eight gates are tracked there, not here.

## Global constraints

- **Production stays untouched** until the runbook's Phase 2 staging gate passes. No DNS, Pull Zone `7067084`, or Fastly changes before then.
- **Single writer.** Fastly metadata mutations are stopped and drained before Bunny writes are enabled. There is no sync from Bunny back to Fastly KV.
- **Rollback is conditional**, per the runbook. Plan the cutover as one-way once Bunny has accepted writes.
- **Fail closed.** Banned, deleted, restricted, and held media must not be served or cached after a moderation, delete, or erasure action.
- **Pull Zone Middleware is not used for uploads** (#405).
- **No secrets in git, logs, or shell history.** Read keys from `~/.config/divine-cdn/` or a secret manager.
- **Public repository.** Keep this file and any PR to remediation language. Route anything sensitive privately.
- **One PR per task.** Do not mix services.
- **Simplest fix first.** Several review findings have a heavy remedy and a light one. Take the light one, and add the heavy one only when a measurement or failing test shows it is needed.

---

### Task 0: Measure before building (new)

Static estimates below assume one fetch per SQL operation. Measure actual calls before selecting the runtime. Step 3 requires operator approval and reports aggregate counts only.

| Path | Current estimate | First experiment |
|---|---|---|
| Legacy list | Up to 63 fetches with SQL holds or 83 with legacy holds and ten local rows | Cap scans at ten and unpromoted lookups at three. With SQL and legacy holds, budget 1 + 10 + 2 + 10 + 3 × 5 = 38, or 41 with derivative state. Prove cursor progress through empty and filtered pages. |
| Unpromoted media | Two checks of SQL, three KV keys and SQL holds each, plus storage. Legacy quarantine adds two KV reads. | Compare cold, repeated, absent and promoted requests. Include fallback reads and admission. |
| B2 erasure | Authorization and list plus 20 × (two SQL guards + delete) = 62, or 82 with legacy holds, before final verification and drain work | Reduce versions per invocation and total jobs together. Preserve every per-version guard. Ensure progress across retries and a final empty-prefix check. |

**Local measurements on 2026-12-23.** A synthetic Deno harness counted SQLite executions and mocked KV/B2 fetches on `0495a44`. With ten visible local rows, ten skipped promoted rows and ten unpromoted rows, list used 63 operations with SQL holds and 83 with legacy fallback. For 21 B2 versions the first guarded batch used 62 and 82 respectively. In-memory changes only (scan ten, look up three, delete five versions) produced a peak of 38 on a mixed list with seven skips and 22 on deletion. All 20 eligible items were returned, and all 21 versions cleared in five invocations. This excludes outer worker costs, actual transport, retries and future parity work. No production batch sizes changed.

**Private inventory on 2026-12-23.** An authorized read-only list of 119 pages with prefix `transcode` counted 71 `transcode:v1:` entries and 118,396 `transcode-lock:v1:` entries by exact prefix. No record bodies were read. This was a live scan, not a frozen snapshot. Lock entries include state retained after release. Do not equate the count with active writers. The zero-overlay shortcut is unavailable. First assess whether the 71 records can be reconciled individually at freeze. Verify the final inventory before choosing a permanent read-through implementation.

- [ ] **Step 1: Subrequest budget.** Instrument all fetches per invocation, including the outer list, vanish and purge-drain loops, retries, audit, evidence and failed calls. Run mixed pages, more than 20 versions, and overlapping drains. Record total and peak concurrent fetches, memory, latency and completion rate. Stay below 50 with headroom and at most 10 concurrent. Verify revocation deadlines and backlog recovery. If a bounded handler fails, evaluate offloading that path before moving the whole origin.
- [ ] **Step 2: Pin `BLOSSOM_FASTLY_KV_BACKFILL_ON_READ=false` through initial cutover.** Isolate all shadow mutations, including explicit promotions in subtitle creation and revision-zero writes. Discard shadow SQL. Seed a clean primary from frozen state and compare effective records by key. Rehearse the freeze duration. Full verified import remains required for overlay admin vanish (`README.md:295–314`). Only add a delta journal if the measured freeze cannot fit the permitted window.
- [ ] **Step 3: Inventory Fastly KV** with authorized read-only access. Count `transcode:v1:` and `transcode-lock:v1:` prefixes separately, including every page. Count-only inventory cannot determine which records differ from inline metadata or which locks are active. For any nonzero population, reconcile effective generations, cooldowns, size and dimensions in both overlay and importer or verify a prior drain. Settle uncertain writes and repeat at freeze, even when overlay creation is disabled. Inventory quarantine releases, subtitle jobs, provenance, resumable sessions and in-progress vanish operations before their cutover gates. Never record keys or values.
- [ ] **Step 4: Commit** `docs(bunny): record subrequest budget and overlay backfill decision`.

### Task 1: Match the derivative status webhook contract

**Files:**
- Modify: `experiments/bunny-blossom/app.ts` (`/admin/transcode-status` at `:2777`, `/admin/transcript-status` below it), `types.ts` and `schema.sql` if subtitle job fields are missing
- Test: `experiments/bunny-blossom/app_test.ts`
- Reference: `src/main.rs:parse_transcode_status_webhook_payload` (`:1750`), `parse_transcript_status_webhook_payload` (`:1799`), `derivative_reconciliation_response`, `src/metadata.rs:generation_rejection` (`:3831`), `update_transcode_status_with_metadata` (`:3852`), `cloud-run-transcoder/src/main.rs:build_transcode_status_webhook_payload` (`:9957`)

- [ ] **Step 1: Write failing tests** using payloads built the way the transcoder builds them:
  1. Use real producer fixtures with positive display dimensions and generation. Current transcode call sites omit optional `new_size` and `retry_after`. Exercise those separately, including numeric and string retry seconds converted to absolute epoch time. Preserve absent size/dimensions and store both cooldowns through SQL, legacy decoding and import. Test aliases, invalid status/hash/JSON (400) and webhook-only authorization (401/403).
  2. Match the 202 pending reconciliation payload for missing metadata. Verify a late publication eventually applies the callback through a proven reconciliation path. Since the producer accepts 2xx, establish durable recovery before acknowledging. Never recreate erased records.
  3. Both handlers return 200 with `success: true`, `sha256`, `ignored`, `incoming_generation` and `stored_generation` including nulls. Pin `stale_generation`, `duplicate_generation`, `malformed_generation`, and guarded `missing_generation` after versioned state. Treat null as absent. Ignored callbacks must have no job or purge side effects.
  4. A write conflict is retried a bounded number of times, re-reading and re-evaluating generation each time, and only then fails. Confirmed from Rust: lock takeover is bounded at **4** (`MAX_TRANSCODE_LOCK_ACQUIRE_ATTEMPTS`, `src/metadata.rs:65`), and conditional updates are bounded at **8 total attempts** (`update_json_conditionally_with_stale_fallback(8, ...)`, `src/metadata.rs:4898`). Note that `update_transcript_status` (`src/metadata.rs:4963`) does not use the transcode lock/overlay loop; enforce generation re-evaluation on every SQL retry for both webhooks and document the stronger guarantee.
  5. For both handlers, failed attempts increment with saturation. Completion resets attempts to zero, clears errors and retry time, sets terminal false and updates last attempt. Pending and processing replace optional failure fields while preserving attempt count. Retain generation unless supplied. Exhausted conditional writes return 500. Test promotion against newer overlay state and concurrent callbacks.
  6. Synchronize an existing subtitle job by supplied ID or otherwise by hash. Test queued, processing, ready and failed including text-track URL, language, duration, cue count, retry/backoff and recovery after an interrupted job write. Include adapters, schema and importer tests.
- [ ] **Step 2: Run** `cd experiments/bunny-blossom && deno task test` and confirm the new tests fail.
- [ ] **Step 3: Implement** to match the Rust handlers field for field.
- [ ] **Step 4: Run** `deno task verify`; expect all green.
- [ ] **Step 5: Commit** `fix(bunny): match the transcoder's status webhook contract`.

### Task 2: Start derivatives, gate the original fallback, and port the media-policy read

**Files:**
- Modify: `experiments/bunny-blossom/app.ts` (`serveMedia`, upload publish paths, new route), `types.ts` if needed
- Test: `experiments/bunny-blossom/app_test.ts`
- Reference: `src/main.rs:trigger_on_demand_transcoding` (`:3730`), `queue_transcode` (`:3875`), `transcode_admission_unavailable` (`:3866`), `trigger_on_demand_transcription`, `eagerly_trigger_transcription_if_needed`, `decide_transcode_fetch_action` (`:1948`), `can_fallback_quality_variant_to_original` (`:2917`), `handle_media_processing_policy` (`:7834`)

- [ ] **Step 1: Write failing tests:**
  1. Test master, quality and VTT GET and HEAD separately. Eligible GET dispatch returns 202 with ten seconds, processing returns five, cooldown returns the remaining seconds. Test missing output after completion, stale transcript processing at 900 seconds or without a timestamp, and terminal or three failed attempts (422 unless eligible for original fallback). Preserve route-specific HEAD behavior. Verify concurrent requests converge on one durable job.
  2. Check the ten-second admission marker and reread authoritative state. POST `{hash, owner}` to `/transcode/queue`, preselecting Hetzner with `x-divine-transcode-admission` when configured and available, otherwise Cloud Run. Only 202 proves durable admission. Only a Cloud Run queue 404 permits legacy async `/transcode`. Mark processing conditionally with five attempts, preserving newer callbacks. Tolerate only the documented advisory failures after durable acceptance.
  3. Invalid configuration, transport errors or unexpected queue responses propagate 503 and `Retry-After: 5` to on-demand transcode viewers. Test transcript `/transcribe` separately with optional job ID and language. VTT dispatch is best effort after marking processing. Eager upload marks after successful dispatch and preserves upload success on dispatch failure.
  4. Upload and upload-complete start transcription for transcribable types, without double-dispatching work the delegated upload service already starts (`cloud-run-upload/src/main.rs:1356-1403`).
  5. `GET /internal/media-policy/<sha256>` accepts only the transcoder webhook secrets, returns `{sha256, policy}` with `allow_encode` or `copy_only`, returns `503` + `Retry-After: 5` when the record is not readable yet, and is `private, no-store`. Verify authoritative hash identity before granting encoding permission.
  6. **New this pass:** the original-MP4 fallback for a missing quality variant is served only when the media is copy-only or the transcode is terminal, as in Fastly. When a TS counterpart exists for an encoding-eligible missing MP4, test lazy fMP4 remux (202, three seconds) before the terminal classifier. Otherwise eligible new video takes the admission path. Both fallback MIME types must be MP4.
- [ ] **Step 2: Confirm the tests fail.**
- [ ] **Step 3: Implement.** Keep the 202 responses `no-store`. Count the added subrequests against the Task 0 budget.
- [ ] **Step 4: Run** `deno task verify`.
- [ ] **Step 5: Commit** `feat(bunny): start transcodes and transcripts on demand and serve media policy`.

### Task 3: Let long transfers finish

**Landed in #469** (`5cbd32d`, from `fix/bunny-transfer-timeouts`). It changed `adapters.ts`, `app.ts` and `deno.json`, and added `transfer.ts` and `transfer_test_support.ts`. Live transfer checks through a real Pull Zone remain in Task 8.

**Files:**
- Add shared `transfer.ts` and virtual clock support in `transfer_test_support.ts`.
- Modify: `experiments/bunny-blossom/adapters.ts` (`signedRead` at `:1801`), `experiments/bunny-blossom/app.ts` (`forwardUpstream`, `:1188`)
- Test: `adapters_test.ts`, `app_test.ts`

- [x] **Step 1: Write failing tests** with a slow fake upstream: a read whose headers arrive quickly and whose body takes longer than 15 seconds completes; a read whose headers never arrive still times out; a stalled body (no bytes for the idle window) is aborted. For uploads, test a slow request body separately from a slow response.
- [x] **Step 2: Implement** a time-to-headers timeout plus an idle timeout on the body, replacing `AbortSignal.timeout` on the whole fetch. For forwarded uploads, reset the deadline as request bytes flow and give headers their own window after upload completion. Time response reads only while demanded. Propagate cancellation, preserve size limits and keep bounded listing calls unchanged.
- [x] **Step 3: Run** `deno task verify`. Passed 169 Deno and 51 Python tests. Local HTTP checks passed for slow uploads, slow downloads and stalled headers and bodies. Production-equivalent Bunny tests are outstanding.
- [x] **Step 4: Commit** `fix(bunny): time out stalled transfers instead of long ones` (#469).

### Task 4: Make catalog writes one round trip, then load-test

**Files:**
- Modify: `experiments/bunny-blossom/adapters.ts` (`SqlCatalog`, the `transaction("write")` sites (four at `0e37a5f`: `adapters.ts:468`, `:636`, `:799`, `:835`; `:636` is #464's quarantine action)), `schema.sql`
- Test: `adapters_test.ts`, `sql_test_support.ts`

Skip this task if the catalog decision is `B2Catalog`; run the load gate against that catalog instead.

- [ ] **Step 1: Write tests** that pin today's behavior: a stale revision writes nothing, a hold blocks a guarded write, and the owner index and erasure job commit with the row or not at all. **Add:** a compare-and-set that matches zero rows must not let any later statement in the batch run, including when another writer has already produced the same next revision.
- [ ] **Step 1b: Cover all three transactions.** Assert atomic owner replacement, subtitle retirement and deletion-revision outbox, including lost commit acknowledgement. Only invoke callbacks after commit. Guard subtitle upsert by parent status, gate, hold and optional revision. Subtitle cleanup reports remaining when a parent or hold exists and complete for an eligible empty set.
- [ ] **Step 2: Rewrite each write** as a single batch in which every dependent statement carries its own guard (or the batch aborts on a failed comparison), so it is one HTTP request and never holds the write lock across round trips. "The previous statement succeeded" is not a guard.
- [ ] **Step 3: Add** a hash-leading index on `blob_owners` (today `DELETE FROM blob_owners WHERE hash = ?` is a full scan), and skip rewriting owner rows on status-only changes.
- [ ] **Step 4: Run** `deno task verify`.
- [ ] **Step 5: Load gate (staging):** sustain status webhooks above observed peak (25/s was the first estimate; set the rate from measured peak plus headroom) for 10 minutes, with concurrent transcode and transcript updates on the same blobs. Pass: no lost updates, no 5xx, and p95 under 500 ms.
- [ ] **Step 6: Commit** `perf(bunny): write catalog rows in a single request`.

### Task 5: Keep revocation purges inside the purge budget

**Files:**
- Modify: `experiments/bunny-blossom/adapters.ts` (`BunnyPurger`), `app.ts` (`serveMedia` response headers, derivative status handlers)
- Test: `adapters_test.ts`, `app_test.ts`

- [ ] **Step 1: Confirm the limits** from current Bunny documentation and record them in the test file header (per-account exact and prefix rates, and the response when exceeded).
- [ ] **Step 2: Write failing tests:** cacheable media responses carry `CDN-Tag: <sha256>`; a purge is one tag call per Pull Zone; a rate-limited response honors `Retry-After` and leaves the durable outbox entry in place; **revocation purges are drained before derivative-refresh purges**; applied transcode and transcript completion or failure enqueue a deduplicated refresh per hash and zone. Fall back to bounded backoff when 429 lacks retry guidance. Test lost acknowledgements and contention between inline and drain attempts.
- [ ] **Step 3: Implement.** Keep the durable outbox as the retry path.
- [ ] **Step 4: Staging check:** 100 moderation actions during a derivative backfill; every cached copy is denied within 60 seconds and no purge is rejected.
- [ ] **Step 5: Commit** `fix(bunny): purge by tag so revocations stay within the purge rate limit`.

Tags do not reach objects cached before tagging or by the Fastly-backed origin. Handling those entries at the switch belongs to Task 8 (cache transition), not here.

### Task 5a: Quarantine parity — landed in #464 and #465

**Status (checked 2026-12-25 against `734814c`):** Steps 1–4 are on `main`.
- `/admin/api/quarantine` accepts only `{sha256, hold_id, version, action: "hold"|"release"}` and returns 409 on a same-version conflict (`app.ts:3331`).
- `quarantine_holds` has `version` and `active` columns, so a release is kept rather than deleted (`schema.sql`; `upgrade_quarantine.sql` upgrades existing databases).
- The importer writes inactive entries with their versions (`migrate_kv_to_sql.py:164-204`).
- The purge-outbox entry commits with the hold change (`enqueuePurge: true`); the inline purge after it is best effort.
- Step 3 was decided by omission: `add`/`remove` is no longer accepted, and there is no alias.

**Still open:** confirm that the moderation service already sends the versioned shape before cutover (cross-repo, not checked), and run Task 8 check 13 in staging. The original steps are kept below for the record.

**Files:**
- Modify: `experiments/bunny-blossom/app.ts` (`/admin/api/quarantine`), `adapters.ts`, `schema.sql`, `migrate_kv_to_sql.py`
- Test: `app_test.ts`, `adapters_test.ts`, `migrate_kv_to_sql_test.py`
- Reference: `blossom-core/src/quarantine.rs:mutate_holds`, `src/admin.rs:handle_admin_quarantine_action`

- [ ] **Step 1: Write failing tests:** the endpoint accepts Fastly's `{sha256, hold_id, version, action: "hold"|"release"}`; a lower version is a no-op; the same version with the same action is idempotent; the same version with the opposite action is a conflict; a delayed `hold` after a `release` does not reactivate the hold; the importer carries inactive (released) entries and their versions.
- [ ] **Step 2: Implement** a version column (or JSON body) for holds, and commit the hold change and its purge-outbox entry in one write instead of `bestEffortPurge` after the fact.
- [ ] **Step 3: Decide** whether to keep `add`/`remove` as an alias. Do not change what existing callers must send without checking the moderation service's client.
- [ ] **Step 4: Run** `deno task verify`.
- [ ] **Step 5: Commit** `fix(bunny): accept versioned quarantine hold and release`.

### Task 5b: Resolve the upload-service vs. B2-only erasure contradiction (new, B11)

**Files:**
- Modify: `experiments/bunny-blossom/app.ts` (`uncoveredStorage` at `:485-486`, `DELETE /vanish` at `:2489-2661`), `bunny.ts`, `docs/runbooks/fastly-to-bunny-cutover.md`
- Test: `experiments/bunny-blossom/app_test.ts`
- Reference: `src/main.rs:handle_vanish` (`:6991-7016`), `cloud-run-upload/src/main.rs`

- [ ] **Step 1: Verify storage coverage of `cloud-run-upload`.** Confirm whether `cloud-run-upload` still writes to GCS or any non-B2/out-of-prefix bucket (including resumable upload staging objects, thumbnails, and derivatives). Do not lift the `uncoveredStorage` guard until every byte written by `cloud-run-upload` lives under the B2 eraser's exact covered prefix (or is reconciled/cleaned up by a proven path).
- [ ] **Step 2: Decouple capability routing from storage coverage.** The governing runbook currently forbids the upload service binding at cutover. Keep that gate until a reviewed runbook change explicitly permits verified storage coverage, or choose separate bindings. Replace the conflated `Boolean(config.upstreams?.uploadServiceUrl)` check at `app.ts:485-486` with an explicit verified-B2-only configuration/gate (or separate thumbnail/`/transcribe`/resumable bindings) so a single production deployment supports resumable uploads, >16 MiB uploads, `/transcribe`, on-demand thumbnails, **and** physical B2 erasure + admin vanish.
- [ ] **Step 3: Reconcile user `DELETE /vanish`.** Decide and test whether Bunny matches Fastly's `"delete"` auth action and response shape (`src/main.rs:6991-7016`) or whether all clients already speak Bunny's `"vanish"` action + `202` cursor contract (`app.ts:2492-2525`).
- [ ] **Step 4: Write tests** proving one single configuration passes delegated resumable upload, thumbnail generation, `/transcribe`, AND successful physical erasure + admin vanish (and still fails closed when an uncovered store such as GCS is configured).
- [ ] **Step 5: Run** `deno task verify` and commit `fix(bunny): allow B2-only erasure alongside verified upload service`.

### Task 6: Platform measurements that need an operator

Steps 1, 2, and 4 touch live Bunny or Fastly accounts outside production paths. Get explicit approval in the session before running them, and use throwaway resources. Step 5 can use an offline inventory. Live binding-name checks require authorized GETs. The subrequest budget moved to Task 0 step 1.

- [ ] **Step 1: Origin switch rehearsal.**
  - **If Runtime shape = HTTP origin:** Pull Zone `7067084` stays a URL origin, so no URL-to-Standalone Edge Script conversion is needed. Rehearse pointing a scratch URL-origin Pull Zone (with a throwaway custom hostname and matching Edge Rules) from one HTTPS origin to another and back; verify TLS continuity, rule preservation (no delete-and-recreate coverage gap), and propagation timing.
  - **If Runtime shape = Standalone Edge Script:** On a scratch Pull Zone with a throwaway custom hostname, change the origin from a URL to the Standalone script and back (`deploy_bunny_blossom.py` does not implement this transition today). Record whether the hostname and certificate survive, how long each direction takes, and what requests see in between. If the switch does not keep the hostname and certificate, add a task here before Task 8 to rehearse moving a throwaway hostname between two zones, timing the certificate and not-found gap in both directions, and do not schedule the cutover until that rehearsal has a measured gap the team accepts.
- [ ] **Step 2: Fastly API read quota.** Measure the real account limit and the reads per uncached request through `FastlyKvOverlayCatalog` with `backfillOnRead` off (today 6 per cold media request: two policy reads of three KV keys each, 8 with quarantine fallback, 8–10 once `transcode:v1:*` is read). The runbook cites a default of 6,000 reads per minute; compare with peak uncached traffic, including pending media, lists, callbacks, and retries.
- [ ] **Step 3:** (moved to Task 0 step 1)
- [ ] **Step 4: Write-freeze rehearsal.** Rehearse stopping and draining Fastly metadata mutations in staging, and write down the exact enforceable mechanism. Fastly has no global write-freeze switch today. Cover GET paths that start derivative work or write metadata, in-flight resumable uploads, async derivative/moderation callbacks arriving during the freeze, and fencing legacy hostnames + direct `edgecompute.app` callers *before* switching. Prove every attempted hold, release, moderation and erasure is either drained or reliably retried. Verify stale origins cannot refill cache. Require durable intake only for actions without a reliable retry path. After any Bunny mutation, repair forward unless both sides are frozen and parity has been proven.
- [x] **Step 5 (landed in #466; running the audit against the live staging and production zones is still an operator step): Add a read-only secret audit** to `deploy_bunny_blossom.py` that compares bound secret names on a script/origin with the runbook's required list without reading values, flags mutually exclusive settings (e.g. GCS fallback enabled with erasure), and fixes rule reconciliation so existing production rules are updated without a temporary bypass gap.
- [ ] **Step 6: Record results** in the runbook and update the "Runtime shape" decision above.

### Task 7: Independent review of what landed

**Status (2026-12-25):** #468 recorded dispositions for all three steps in [`experiments/bunny-blossom/CUTOVER_PARITY.md`](../../../experiments/bunny-blossom/CUTOVER_PARITY.md):
- §1: a port, retire, host-elsewhere, or decide disposition for every Fastly route. `routes.json` is regenerated, and `inventory_test.py` checks it.
- §2: KV key families.
- §3: auth deltas.

These are disposition records, not implementations. Rows marked `decide` still need rabble's sign-off, and rows marked `partial` or `missing` stay open until the owning task passes staging. Treat that file as the source of truth for the steps below. They are kept for the record.

- [ ] **Step 1:** Review `b2_catalog.ts`, `FastlyKvOverlayCatalog`, and both importers against the Fastly KV key families in `src/metadata.rs`. Done in part by the second 2026-12-23 review (see Review record): fetch errors (429, 503, timeout) stop the run and only 404 is skipped. Still open: derivative-overlay merge (`transcode:v1:*`, sized by Task 0 step 3), inactive quarantine entries (Task 5a), subtitle jobs, provenance, and the families listed in the review's table. Record a port, drain, or retire decision per family.
- [ ] **Step 2:** Regenerate `routes.json` with `inventory.py` (done in #468: `routes.json` now records all 68 canonical matchers) and record a port, retire, or host-elsewhere decision for every Fastly route with no Bunny handler.
- [ ] **Step 3:** Decide compatibility per endpoint for the verified auth deltas between `auth.ts:141-208` and `src/viewer_auth.rs:136-164`: Fastly treats `expiration` as optional on Blossom auth events while Bunny rejects missing `expiration` by default (except list), and Bunny requires *every* `server` tag to match `reqHost`. Also verify subtitle and user vanish (`"delete"` vs. `"vanish"`) auth acceptance against active clients.

### Task 8: Extend the staging gate, then cut over by the runbook

- [ ] **Step 1: Add these checks** to runbook Phase 2 item 6 in a docs PR:
  1. Real transcoder payloads through both status webhooks under concurrency.
  2. A GET of a missing derivative returns 202 and a job runs to completion; with admission down it returns 503.
  3. A throttled GET longer than 15 seconds and longer than 65 seconds on an uncached path (signed viewer, age-restricted, pending).
  4. Pending media is never a cache hit unless `BLOSSOM_CACHE_PENDING_PUBLIC` was enabled deliberately, and a quality URL that served the original fallback serves the derivative after completion.
  5. Uppercase-hash and query-string variants are denied after a moderation action.
  6. Admin vanish through the real janitor client, including an account with more than 100 blobs.
  7. Owner delete status code with a current mobile build, and re-upload of a previously deleted blob.
  8. On-demand thumbnail with cache slicing enabled.
  9. A rollback drill that follows the runbook's rollback rule exactly.
  10. Held, banned, and co-owned media behave the same through the overlay as on Fastly, and an account erased on Fastly before the switch has no readable records afterwards.
  11. An importer run with injected throttling fails loudly, and a **keyed per-record comparison** (not only counts per status, hold, and owner) matches the source. Re-run after a source record changes to confirm the destination is rebuilt, not silently kept.
  12. Upload and delete tokens without `expiration` and with more than one `server` tag (Task 7 step 3 decides the expected result).
  13. Quarantine hold and release delivered out of order across the freeze give the same effective state as on Fastly.
  14. Cache transition: entries cached before the switch (untagged, or cached via the Fastly origin) are expired or purged by URL for revoked hashes before the switch completes. Verify this for the pilot and aliases, ranges, slices, shield and stale responses, including a delayed refill after purge.
  15. Single-config proof (B11): one production-equivalent staging configuration passes direct (>16 MiB) and resumable uploads, on-demand thumbnails, `/transcribe`, **and** physical B2 erasure + admin vanish without toggling `BLOSSOM_UPLOAD_SERVICE_URL` between runs.

  Purge under load is Task 5 step 4. The hostname-move rehearsal is conditional on Task 6 step 1.
- [ ] **Step 2:** Resolve the open decisions above.
- [ ] **Step 3:** Verify Phase 0 and pilot exit criteria. Run Phase 2 only after Tasks 0–7 and the runbook hard gates pass. Use one policy authority throughout any read ramp and retain the required observation windows and thresholds. Fence the old writer *before* the origin switch: close or repoint the legacy hostnames (`media.dvines.org`, `blossom.dvines.org`, `media-b2.divine.video`, `media-b2-cdn.divine.video`) and the direct `edgecompute.app` callers (for example `cloud-run-transcoder/backfill-vtt-force.sh`) so no second writer stays reachable when Bunny writes are enabled.
- [ ] **Step 4:** Hand off Phase 3 separately for explicit operator approval after seven full days of zero required Fastly traffic across all services. Track probe cleanup in #178 separately.

---

## Review record (2026-12-23)

### Who did what

| Step | Who | Against | Output |
|---|---|---|---|
| First 2026-12-23 revision of this plan | Plan author | `origin/main` `f760d99` | The plan as it stood before the second pass |
| Second review, verdict **RETHINK** | Independent agent review, private, run for rabble and pasted into a Claude Code session | `origin/main` `0495a44`, plan blob `bd5a94de` | 14 blocking findings (B1–B14), non-blocking notes, and a test matrix. Included read-only Bunny settings reads, in-memory SQLite replay of the importer, and mocked importer failure probes. |
| Second-pass verification & edit | Claude Code (Opus 5.5), at rabble's request | `origin/main` `0495a44`, read-only | Re-checked subset of findings in code and applied second-pass edits. |
| Third-pass verification & edit | Antigravity, at rabble's request | `origin/main` `0495a44`, read-only code check | Independently verified B1–B3, B5–B9, B11–B13, auth deltas, and 68-route count — closing the unverified gaps on B11, B6's 8-attempt bound, B1's ~83 list / 62–82+ erasure subrequest counts, and B13's deploy script. Updated runtime recommendation (D2) and added Task 5b. |
| Quarantine implementation | #464 (with Daniel Cadenas as co-author) and #465, merged to `main` | `origin/main` `7009a07`, `734814c` | Implemented Task 5a and closed B5 in code |
| Re-check after #464/#465 | Claude Code (Opus 5.5), at rabble's request, 2026-12-25 | `origin/main` `734814c`, read-only | The same second review was submitted again. The assessment did not change. Marked Task 5a, item 10, and B5 as landed and flagged that the other line references predate `734814c`. No code changes. |
| Deploy audit | #466 (co-authored with Daniel Cadenas), merged to `main` | `origin/main` `15787e6` | Implemented Task 6 step 5 and the rule-reconciliation part of B13 |
| In-flight snapshot | Claude Code (Opus 5.5), at rabble's request, 2026-12-25 | `origin/main` `15787e6`–`0e37a5f` and the local task worktrees, read-only | Listed the uncommitted task branches under "In-flight work". Did not touch those worktrees. |
| Parity inventory | #468, merged to `main` | `origin/main` `0e37a5f` | Recorded dispositions for routes, KV families, and auth deltas (Task 7) |
| Plan committed | Claude Code (Opus 5.5), at rabble's request, 2026-12-25 | `origin/main` `0e37a5f` | Committed this file to `docs/bunny-cutover-plan`. Before that it existed only as an untracked file in a worktree due for cleanup. |
| Review of #471 | Fresh-context Claude Code reviewer (Opus 5.5), at rabble's request, 2026-12-25 | head `75582d3` | REQUEST_CHANGES. Blocking: Task 3 was shown as open after #469 landed it. Non-blocking: quarantine effect on subrequest counts, four write-transaction sites, stale route-count text, importer "seed-only" wording, Bunny Database conflicting with the runbook, drifted line references, internal number mismatches. All were fixed in this revision except re-measuring the counts, which stays in Task 0. Review posted on the PR. |
| Decisions | rabble (owner) | — | Pending; see Decisions needed |

### Findings and dispositions

"Verified" means re-checked directly in repository code during the second or third pass. "Review only" means taken from the second review without re-checking (live API/infra reads).

| ID | Finding (short) | Status | Disposition and why |
|---|---|---|---|
| B1 | List and erasure can exceed 50 fetches | Static counts confirmed | Task 0 measures bounded alternatives before deciding runtime. |
| B2 | Migration omits Fastly KV families, notably the derivative overlay `transcode:v1:*` | Verified that `FastlyKvOverlayCatalog` never reads `transcode:v1:*`; other families from review | **Accepted, sized first.** Task 0 step 3 counts live KV families before Task 7 commits to merge vs. drain/retire per family. |
| B3 | Re-running the importer does not update changed records | Verified (blob rows: `ON CONFLICT DO NOTHING`, seed-only by design; holds upsert by version since #464) | **Accepted, reframed.** The importer is not used as a delta sync in this plan. Stale-row risk in shadow is avoided by `backfillOnRead=false` during shadow + discarding/rebuilding from a frozen snapshot before cutover (D1) and a keyed comparison (Task 8 check 11). |
| B4 | No enforceable single-writer boundary | Verified that Fastly has no global write-freeze switch | **Accepted in part.** Fence the old writer and legacy hostnames *before* the switch (Task 8 step 3) and rehearse an enforceable freeze covering GET-side writes and late callbacks (Task 6 step 4). A durable intake queue is deferred unless the rehearsal shows writes that cannot be stopped. |
| B5 | Quarantine semantics incompatible | Verified at `0495a44`, and worse than stated: Fastly-shaped `hold`/`release` calls got a 400 | **Accepted; fixed on `main` by #464/#465.** Versioned hold/release, retained releases, importer parity, and an atomic purge outbox. Remaining: caller check and staging check 13 (Task 5a). |
| B6 | Task 1 underspecifies the webhook contract | Verified (lock takeover 4 at `src/metadata.rs:65`; 8 total conditional update attempts at `:4898`; completion resets at `:4815-4848`; transcript path diverges at `:4963`) | **Accepted.** Task 1 tests and retry bounds updated with confirmed Rust constants. |
| B7 | Task 2's "dispatch failure does not fail the viewer" is wrong | Verified (`trigger_on_demand_transcoding` returns 503 + `Retry-After: 5`; `handle_media_processing_policy` at `src/main.rs:7834`) | **Accepted.** Task 2 test 3 corrected. |
| B8 | Conditional batch can run dependent writes after a failed compare; missing index | Verified (missing hash-leading index on `blob_owners`; interactive transactions at `adapters.ts:409`, `:640`, `:675`) | **Accepted.** Task 4 steps 1–3. |
| B9 | Skipping completion purges is unsafe | Verified; root cause is the ungated publicly-cacheable original fallback (`app.ts:897-913`, `:1035-1055`) | **Accepted, fixed at source + purge.** Gate the fallback like Fastly (Task 2 test 6) and reinstate completion refresh purges at lower priority than revocations (Task 5). |
| B10 | Tag purge cannot cover entries cached before tagging | Review only (consistent with Bunny docs as cited) | **Accepted.** Task 8 check 14. |
| B11 | B2-only erasure config conflicts with delegated upload features | **Verified (`app.ts:485-486`, `:926-930`, `:1974-1976`, `:2087-2089`, `:2221-2223`, `:3434-3440`; user vanish auth diff at `:2492`)** | **Accepted as a first-class blocker.** No single deployable config currently passes both uploads/thumbnails and admin vanish. Added dedicated **Task 5b** and **Task 8 check 15**. |
| B12 | Fastly API read quota may not cover overlay reads | Verified (`app.ts:869-872`, `:989-992`: 6–8 KV reads per cold media miss, 8–10 with `transcode:v1:*`); traffic figures are review only | **Accepted.** Task 6 step 2, measured with backfill off. Note B3 and B12 trade off through `backfillOnRead`; they are not both worst case at once. |
| B13 | Deploy tooling does not implement the switch; staging lacks bindings | Deploy script **verified** (`deploy_bunny_blossom.py:155-391`); live Bunny zone/secret reads are review only | **Accepted.** Task 6 steps 1 and 5. Choosing HTTP origin eliminates the untested URL-to-Standalone Pull Zone conversion. |
| B14 | Decisions scheduled too late | Agreed | Task 0 runs alongside correctness work. Runtime selection gates rehearsal, and the SQL choice gates Task 4. |

### Where this plan departs from the second review, and why

- **D1. Shadow isolation.** Disabling automatic backfill still permits explicit promotions. Use disposable SQL, isolate mutations, then verify the frozen import. Queue delivery during the freeze is a separate question from migration freshness.
- **D2. Runtime remains provisional.** The third pass favored an HTTP origin. The counts prove the current batches are too large. Test smaller batches and cursor progress before adding infrastructure.
- **D3. B9 fixed at the source.** Matching Fastly's fallback gate removes the stale-derivative case for new uploads; completion purges still run at lower priority than revocations to cover repairs and replacements.
- **D4. Implementation and production gates differ.** Task 3 is independent. The corrected webhook, admission and quarantine contracts can proceed while the team measures capacity. The storage and erasure gate blocks cutover.

### Not verified in this pass

Live Bunny Pull Zone settings and staging script secret bindings (taken from the second review); Bunny and Fastly documented platform limits and real Fastly account quota; production traffic, write-rate and KV family counts beyond the two Task 0 prefixes; cross-repo callers (janitor, moderation service, mobile builds).
