# Private archive failure diagnostics

An authenticated archive-control batch item that fails includes an optional `diagnostic` object alongside its existing `error` code. For example:

```json
{"stage":"parent_claim","kv_operation":"insert_add","kv_error":"item_bad_request"}
```

Every field comes from a fixed Rust enum. The diagnostic contains no media hash, owner, source, attempt, credential, provider message, request/response body or generation value. No additional backend read is performed. No diagnostic is added to unauthenticated responses or successful items, and each batch item gets an isolated observation scope. Responses retain the existing private/no-store headers.

The existing new-admission pause branch reports `admission_paused` without exposing the flag value or performing another configuration read.

Stages distinguish policy checks, archive reads, owner-list mutation, parent claim/release, archive admission CAS and blob reads. The operation/provider fields appear only when a typed KV error was observed at the existing I/O boundary; a parsing, policy or other non-provider failure can contain the stage alone. Expected missing-key reads and successfully recovered conflicts do not carry a stale provider class into a later failure.

Existing `retry`, `policy_denied` and `invalid` codes, authorization, reads, writes, retry bounds and generation fences are unchanged. These diagnostics identify an observed failure boundary; they do not establish its underlying cause or grant permission to reset, bypass or replace a gate.

## Stalled owner lists

For an existing owner list, five failed conditional writes with the same
generation can redirect only after a fresh origin lookup confirms that
generation. A changed generation, missing key, malformed origin list or
exhausted origin budget still fails closed. Only the requested hashes go to
`archive-list:v1:<owner>`. Its writes use add-only creation or a generation
precondition and recheck account and unlink markers at the edge and origin.
The primary list remains intact. No other admission or storage gate changes.

1. Deploy both list readers, unlink and account erasure paths, and the orphan
   cleanup guard first. Leave `archive_list_redirect_enabled` unset. Verify
   the origin lookup configuration and allow old requests to drain.
2. Enable `archive_list_redirect_enabled=true` for a controlled archive run.
   With many affected owners use small batches (two items initially) to fit
   the origin budget. Compare completed admissions and registrations with
   owner-list retry counts. Check listing and erasure on synthetic accounts.
3. To stop new redirects, disable the setting. Keep the dual readers and
   generation fences deployed for the lifetime of the supplemental records.
   Never restore a primary-only eraser or remove empty fence records.

The account fence advances both generations. If a list also stalls during
erasure, the existing guarded vanish fallback still requires an origin-confirmed
marker older than the upload drain and grace period. Ordinary archive writes
never use that overwrite permission.

If the dual fence used the origin credential, a successful advance records
the operation digest on the permanent removal marker. A continuing request
under the account lock can then use its full credential budget for physical
erasure. A new marker or different operation still advances both lists.
This checkpoint never skips final list pruning or changes archive denial.
