# Outer VCL snippets

The service in front of `media.divine.video` is Fastly VCL
(`ML7R82HKfmTaqTpHExIDVN`), not Compute. Merging to `main` still only runs
`fastly compute publish`. Files under `vcl/` are the source for the outer
snippets; nothing else deploys them.

`vcl/snippets.json` lists the snippets this repository owns, including the
Fastly snippet name, type, and priority. `vcl/log_cdn_views.vcl` is not a live
snippet; production uses a dashboard logging endpoint. See
[CDN view counting](cdn-view-counting.md).

The managed `pass.vcl` snippet allows 60 seconds for the first response byte on
`DELETE /vanish` and `POST /admin/api/vanish`, including query strings. Erasure
finishes its current storage batch and completion audit before returning; its
loop admission budget is not a hard deadline for that work. The outer backend's
15-second delivery timeout can therefore expire after successful deletion.
Upload routes keep their existing 120-second allowance, and media delivery
keeps the backend's 15-second timeout. This change needs the separate outer VCL
draft, validation, and activation procedure below; a Compute publish does not
deploy it. After activation, verify a signed erasure of an owned fixture returns
its completion response and independently confirm that all fixture versions are
absent. A 503 alone does not establish whether deletion happened.

## Media files are refused to AI crawlers

`recv.vcl` answers `GET` and `HEAD` requests for a media path (`/{64-hex}...`:
originals, HLS, renditions, audio, captions and images) with a `403` when the
`User-Agent` names an AI crawler, an AI assistant or a scraper. Search engines
and link-preview bots still get the files, because video results and share cards
need them. The names mirror divine-router's two lists; update both together.

This stops bots that identify themselves. It does not stop one that sends a
browser `User-Agent`. It covers only hosts served by this service, so a delivery
host on another CDN needs its own rule.

After activation, check one public clip:

```bash
URL=https://media.divine.video/<sha256>
curl -sI -A 'GPTBot/1.3' "$URL" | head -1        # 403
curl -sI -A 'Googlebot-Video/1.0' "$URL" | head -1  # 200
curl -sI -A 'Mozilla/5.0' "$URL" | head -1       # 200
```

## Diff git against the active version

Read-only. Uses the read-only Fastly credential namespace and exits `1` when
git and the active version disagree.

```bash
envchain fastly-readonly python3 scripts/sync_outer_vcl.py diff
```

## Apply git onto a cloned draft

Clones the active version, upserts the managed snippets, validates the draft,
and prints `DRAFT_VERSION`. It never changes the live version.

```bash
envchain fastly-global python3 scripts/sync_outer_vcl.py apply
```

If every managed snippet already matches git, apply does not clone. A live
snippet absent from `vcl/snippets.json` makes apply refuse before cloning. This
keeps the active snippet set under review in git. A managed name missing on
Fastly is created only in the cloned draft and remains inert until an operator
reviews and activates that complete version.

Apply updates every snippet in the manifest, not one selected snippet. Review
the complete Fastly version diff before activation and do not activate a draft
that contains an unrelated change.

For a scoped repair when other snippets have known drift, prepare an operator
root containing the complete active snippet set and its manifest, preserving
each active snippet's content and metadata. Replace only the reviewed repair
in that root. Use `--root <operator-root>` before `diff` or `apply`, and require
the diff to show only that repair before cloning. Pin the active version used
for the snapshot and rebuild the operator root if it changes. Review the full
draft and validate it as usual; this does not authorize activation.

A push to `main` runs `diff` only. The same apply is available as a manual
`Outer VCL` workflow with `apply_draft`, which does not run `diff` as a
blocking prior step. Draft creation is restricted to `main` and serialized so
two workflow runs cannot update drafts concurrently. CI never makes a draft
live. A non-`main` apply dispatch fails explicitly rather than producing an
all-skipped green run.

A merge that changes a managed snippet leaves the path-scoped `diff` job red
until git and the active version agree again. Re-run the workflow after making
a matching draft live to clear that run. The log lines say what disagrees, not
which side moved: `DRIFT` is content, `MISSING_LIVE` is a managed name absent
on Fastly, `EXTRA_LIVE` is a Fastly name absent from the manifest, `META` is
type, priority, or dynamic. Use `git log -- vcl/` and the Fastly version
history to see who moved. A Fastly API error prints none of those lines.

## Add a managed snippet

Add the source file and manifest entry in a reviewed pull request. Apply creates
the missing snippet only in a cloned draft, then reads back and validates the
complete managed set. An authorized Fastly operator still reviews the full
version diff and performs activation through the normal outer-service change
procedure.

## Making a draft live

That step is an operator action, not a repository job. Follow the smoke-test,
approval, activation, and verification procedure in
[Fastly deploy and rollback](rollback.md). Do not activate from GitHub Actions.

If apply fails after printing `cloned A -> B`, treat version `B` as an abandoned
partial draft. Do not activate it; investigate the read-back failure and start
again from the then-active version.

## Default-off B2 original delivery

The B2-specific admission source is documented in [B2 outer CDN](b2-outer-cdn.md).
It requires explicit Compute configuration, exact declared host routing and a
final verified-original admission marker. It preserves the canonical GCS cache
policy. Keep activation gated on the separate purge/in-flight/shield proof;
merging this source neither deploys it nor establishes safe invalidation.
