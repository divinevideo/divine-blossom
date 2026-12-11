# Fastly 5xx Diagnostics

Use this runbook to correlate failures across the outer VCL caching service and
the inner Compute service. Service chaining can make one request appear in both
services, so compare each service over the same UTC window rather than adding
their 5xx counts together.

Failed uploads additionally carry per-upload records on the separate
`edge_upload_logs` sink; see the [edge upload observability
runbook](edge-upload-observability.md). Both records share one correlation
value, keyed `request_id` here and `req_id` there, and label a given
`BlossomError` with the same `kind()` vocabulary.

## Repository State

The repository contains, but does not activate or configure:

- `vcl/recv.vcl`, which preserves a non-empty caller `X-Request-Id`, creates a
  UUID when it is absent or sanitizes to empty, and forwards the header to
  Compute.
- `vcl/error.vcl`, an `vcl_error` snippet that writes every Fastly-generated
  5xx (`obj.status` 500–599) to the endpoint named `vcl-error-diagnostics`.
  The client-facing synthetic JSON response remains 503-only; other 5xx
  statuses keep Fastly's default error delivery.
- `vcl/fetch.vcl`, which writes `divine.blossom.vcl_5xx.v1` with `"phase":"fetch"`
  for every origin 5xx. Fastly treats a syntactically valid HTTP 5xx as a
  normal response, so those never enter `vcl_error`. The fetch snippet still
  `return(pass)` on them; it does not convert them into synthetic errors.
- `vcl/log_5xx.vcl`, a `vcl_log` snippet that writes the same schema with
  `"phase":"log"` for client-facing 5xx whose `fastly_info.state` is not a
  `vcl_error` transit on that hop (`ERROR` with only CLUSTER/WAIT/REFRESH
  suffixes). It logs only the client-facing edge hop
  (`fastly.ff.visits_this_service == 0` in `vcl_log`). A shield-generated
  synthetic 5xx can therefore have both a shield `vcl_error.v1` record and an
  edge `vcl_5xx.v1` log record. The snippet also logs `ERROR-LOSTHDR`,
  `ERROR-DISCONNECT`, and `BG-ERROR-*`.
- Error-only Compute request logging to the endpoint named
  `compute-diagnostics` with the sanitized request ID, method, normalized route,
  final status, available error category, and duration. Routine successful and
  client-error responses are not persisted. Rust panics are moved (not copied)
  to `compute-diagnostics` via `fastly::log::set_panic_endpoint`: once that
  endpoint exists on the service, panic text is written there and no longer
  appears on stderr / `log-tail`. While the endpoint is absent, the call fails
  open and panics keep their default stderr output. A panic record carries only
  the panic message — no request ID or schema — so correlate it with outer VCL
  records by UTC timestamp and POP, not by request ID.

Neither endpoint is created by repository code. Compute logging fails open when
`compute-diagnostics` is unavailable. The outer VCL source is not deployed by
the Compute publish workflow and has no effect until an operator activates it.

## Live Configuration

Measured on 2026-09-02:

- Outer VCL version 24 has been active since about 2026-08-31T00:55Z, with the
  `vcl-error-diagnostics` Google Pub/Sub endpoint (`placement` none) and the
  repository-backed `recv`, `error`, `deliver`, `miss`, and `fetch` snippets.
  It also has a `pass` snippet whose source is not stored in this repository;
  preserve and review that live-only configuration separately when cloning or
  reconstructing the service.
- Compute version 372 has the `compute-diagnostics` Google Pub/Sub endpoint
  active.
- Both topics and their pull subscriptions are in
  `rich-compiler-479518-d2`. Subscription message retention is seven days.
- Each endpoint uses a dedicated service account with
  `roles/pubsub.publisher` only on its assigned topic and no project-level IAM
  role.
- GitHub Actions repository variable `FASTLY_OUTER_DIAGNOSTICS_ACTIVE` is
  `true`.

This is measured state, not an invariant. Confirm endpoint existence in the
Fastly dashboard. Do not use `fastly logging googlepubsub list --json` or
`describe`: both print the stored `SecretKey`. A single
`scripts/tail-edge-errors.sh` or `gcloud pubsub subscriptions pull` is not a
census of the backlog.

## Log Schemas

`divine.blossom.vcl_error.v1` records the request start timestamp, sanitized
request ID, service ID, method, URL (path and query, UTF-8 capped at 256
characters), status, original `obj.response`, POP, selected backend, cache
state, restart count, and elapsed milliseconds for every Fastly-generated 5xx
that reaches `vcl_error`. It does not record client address, authorization
headers, cookies, or body. Derive a route category from the URL downstream if
needed. Fastly `status_503` stats also count responses that never enter
`vcl_error` — origin 5xx passed through `vcl_fetch`, and failures after
`vcl_deliver` has started (including streamed cache fills). Those will not
appear in this sink. Minutes with `error_sub_time > 0` are the ones the snippet
can have logged.

`divine.blossom.vcl_5xx.v1` records the 5xx that skip `vcl_error`. Both phases
use the same endpoint as `vcl_error.v1`. Fields: `phase` (`fetch` or `log`),
request start timestamp, sanitized request ID, service ID, method, URL (path
and query, UTF-8 capped at 256 characters and JSON-escaped), status,
`error_reason`, POP, backend, cache state, restart count, and elapsed
milliseconds. The fetch phase also records `ff_visits` and `backend_hop`
(`origin` or `shield` from `req.backend.is_origin`, which is only available in
miss/pass/fetch).
The log phase also records `body_bytes_written` and omits `backend_hop` (the
log snippet is already edge-only). `cache_state` is final only in the `log`
phase; the fetch-phase value is provisional. `ff_visits` is not an edge/shield
discriminator in `vcl_fetch` (clustering makes it 1 at the edge fetch node).
Use fetch-phase `backend_hop` for that.
Headers, client address, authorization, cookies, and bodies are not logged.

How to split a `status_503` minute after both snippets are active:

`status_503` counts POP-hop responses, not unique client responses. A shielded
failure can add two to that counter while producing one client response, so
correlate records by request ID before comparing schema counts with the metric.

- A `vcl_error.v1` record: Fastly generated the 503 and `vcl_error` ran
  (`error_sub_time` is the matching stats signal).
- A `vcl_5xx.v1` `phase=fetch` record: a syntactically valid origin 5xx reached
  `vcl_fetch`. Fetch has no hop filter on purpose. A shielded request can emit
  two fetch records: `backend_hop=origin` is the shield POP fetching from the
  origin, while `backend_hop=shield` is the edge POP fetching from the shield.
  A fetch record can also exist without a client-facing 5xx, for example a
  background revalidation that got 5xx while the client still received stale
  200.
- A `vcl_5xx.v1` `phase=log` record: the client received a 5xx that did not
  enter `vcl_error` on the edge hop. If the request used a shield, correlate by
  request ID before treating this as complementary to `vcl_error.v1`: a
  synthetic shield error reaches the edge as a backend 5xx and produces both
  schemas for one client response.
- After accounting for correlated shield-hop records, `status_503` with neither
  schema means the request never entered VCL (platform or routing-stage 503,
  including loop detection before service code). Those remain unobservable
  from snippets.
- Streamed cache-fill failures after `vcl_deliver` has started (`beresp.do_stream`
  on 200/206) cannot enter `vcl_error` and typically cannot change the status
  already sent, so they show up as truncated 200s, not as `status_503`. This
  change does not instrument truncated 200s.

During an origin outage, unsampled fetch records from both edge and shield can
dominate a bounded subscription pull. Increase the pull limit or filter by
`schema` and `phase` before concluding that a record type is absent.

The outer service copies the selected caller/generated ID to the private
`X-Divine-Edge-Request-Id` request header before chaining so a later Compute
sanitization cannot change the VCL-side correlation value. Both services cap
the sanitized ID at 64 characters, so common caller IDs — UUIDs, W3C trace
ids, `traceparent` values — are preserved verbatim across both services;
longer caller values are preserved as their sanitized 64-character prefix, so
caller-side correlation for those is prefix-match only. `vcl/deliver.vcl`
removes that private header from client responses.
When a caller supplies only characters outside the allowed request-ID charset,
the outer service generates a fallback UUID and writes it to both
`X-Request-Id` and `X-Divine-Edge-Request-Id`.

`divine.blossom.compute_request.v1` records the sanitized request ID, method,
normalized route category, final status, available backend/error category, and
Compute duration in milliseconds for every final 5xx response. This includes
storage, metadata, and internal failures without making persistent ingestion
scale with successful request volume. A route category never contains a path
parameter or query string.

This change deliberately removes the old unconditional `[BLOSSOM ROUTE]`
stderr line, which logged every request's method, full path, and host to the
ephemeral Compute log. Route visibility now exists only as the route category
in persisted 5xx records; routine traffic writes no per-request route log.
Operators who relied on `[BLOSSOM ROUTE]` in `log-tail` for live debugging no
longer have it at any status.

Do not point these schemas at `cdn-view-logs`; that stream has a separate
view-counting contract.

## Activation And Recreation

To create or reconstruct the persistent diagnostic path, complete all of the
following:

1. Create Google Pub/Sub topics and pull subscriptions named
   `vcl-error-diagnostics` and `compute-diagnostics` in
   `rich-compiler-479518-d2`, with seven-day subscription message retention.
   Give each Fastly endpoint a separate service account that can only publish to
   its assigned topic. Configure endpoints named exactly
   `vcl-error-diagnostics` on the outer service and `compute-diagnostics` on the
   Compute service through the Fastly dashboard, then delete the temporary local
   key files. Do not pass a private key in a CLI argument.
2. Clone the active outer version so live-only configuration is copied,
   including the `pass` snippet whose source is not in this repository. Update
   the existing `error` snippet from `vcl/error.vcl`, update the existing
   `fetch` snippet from `vcl/fetch.vcl`, and add `vcl/log_5xx.vcl` as a `log`
   snippet on that draft. Do not delete the `pass` snippet. Keep automatic log
   placement disabled for `vcl-error-diagnostics`; the error, fetch, and log
   snippets emit only the selected failures.
3. Run `fastly service version validate` on the draft. Confirm it returns
   valid, that `vcl_error`, `vcl_fetch`, and `vcl_log` contain the repository
   snippets once, and that the live-only `pass` snippet is still present. Review
   the diff before activation. CI does not compile these snippets.
4. Activate the separately validated outer VCL version first, then publish the
   Compute package through the repository deployment path. After activation,
   set the GitHub Actions repository variable
   `FASTLY_OUTER_DIAGNOSTICS_ACTIVE=true`; it is absent/off by default and gates
   both automatic and manually requested Compute publishes. A missing or false
   value makes the deploy job fail visibly without publishing. If the original
   push workflow failed only at this gate, set the variable and rerun its failed
   jobs while `main` is still on that commit as described in
   [Fastly deploy and rollback](rollback.md#publish-compute-through-ci).
   Do not dispatch `publish_compute` from a later `main` commit without first
   verifying the active outer VCL matches that commit. This order is required because Compute may
   emit internal response metadata that the deliver snippet strips; publishing
   Compute first can expose those headers until the outer version is active.
5. Validate each failure stage separately with approved, controlled requests.
   Confirm a Compute 5xx preserves its supplied request ID (verbatim for
   IDs up to 64 characters after sanitization; longer IDs keep a 64-character
   prefix). Confirm an all-filtered request ID generates one shared fallback ID
   in both `X-Request-Id` and `X-Divine-Edge-Request-Id`. Confirm an outer
   backend failure preserves its supplied request ID and `obj.response` without
   producing a matching Compute record. Confirm a Compute-origin 5xx produces
   `vcl_5xx.v1` fetch and log records, not `vcl_error.v1`, and that the origin
   status and body are unchanged. Confirm a Fastly-generated 503 without a
   shield produces a `vcl_error.v1` record and no `vcl_5xx.v1` `phase=log`
   record. On a shielded path, confirm a shield-generated 503 produces a shield
   `vcl_error.v1` record plus edge `vcl_5xx.v1` fetch and log records with the
   same request ID, and count them as one client response.
   Confirm the existing Fastly-generated 503 status, JSON body, content type,
   and CORS header remain unchanged.
6. Create separate outer `status_5xx_rate` and inner
   `compute_resp_status_5xx_rate` alerts with minimum request thresholds. Add a
   low-volume absolute 5xx alert only if sustained small failures require it.
   Choose thresholds from approved operational requirements rather than this
   repository; no alert or threshold is configured by these sources.

Do not create service versions or inject failures merely to validate a source
change locally. Exact VCL compilation, endpoint delivery, retention/access, and
cross-service production correlation remain operator validation.

## Triage

- An outer VCL 5xx with no matching Compute record means one of two things:
  the request failed before Compute completed, **or** Compute terminated
  without returning — a Rust panic (plain panic message on
  `compute-diagnostics`, matched by timestamp/POP rather than request ID), a
  guest trap or OOM, or a wall-clock timeout (which may leave no Compute
  record at all). Do not treat a missing Compute record as proof the request
  never reached Compute.
- A `vcl_5xx.v1` fetch record with a Compute 5xx at the same request ID is
  origin-generated. A fetch record with `backend_hop=origin` and no Compute
  record is still a syntactically valid backend 5xx, not a Fastly synthetic.
  `backend_hop=shield` is the shield POP's response to the edge.
- A matching Compute 5xx identifies an application or origin-side failure; use
  its normalized error category without assuming the VCL record is a second
  independent request.
- POP-local VCL failures without matching Compute failures are evidence to
  include in a Fastly support case together with UTC windows, service IDs,
  `obj.response`, cache state, and request IDs.

Never add stale serving, blind retries, health checks, failover, shielding, or
routing changes as an unreviewed diagnostic response.

### Transcode status conditional-write failures

`divine.blossom.transcode_cas_failure.v1` is a failure-only record on
`compute-diagnostics` for transcode metadata transactions. It carries no key,
media identifier, body, raw provider error, or generation value:

- `route`: `transcode_status` for status updates or `transcode_admission` for the advisory edge write.
- `conflicts`: rejected conditional writes in this transaction.
- `read_pattern`: `unchanged_generation`, `changed_generation`, or `unobserved`,
  comparing each read after a conflict with that conflict's generation.
- `origin_reads`, `origin_errors`, `origin_unconfigured`: successful origin reads
  (including absence), failed reads, and unavailable configuration on retries.

A changed generation can mean a fresh read after a stale edge read; it does not
by itself prove an actively competing writer. Unchanged generations with
successful origin reads differ from unchanged generations after origin errors
and edge fallback. Correlate by UTC window with the existing request error logs;
this aggregate diagnostic deliberately contains no per-media correlation key.

Callbacks recheck their status generation and patch only transcode fields on
each conditional-write attempt. A duplicate or superseded callback performs no
write; an erased/missing record is never recreated. The attempt bound and
provider generation preconditions remain enforced. Concurrency regression tests
do not establish recovery from a persistent provider precondition mismatch;
verify actual post-deployment error/retry counts before declaring that resolved.
