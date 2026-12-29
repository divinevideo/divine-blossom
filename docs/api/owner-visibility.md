# Owner visibility

The owner of a blob can switch it to "Only me" and back. Bytes, derivatives, and
metadata stay in place, so the switch is reversible. It is independent of the
moderation status and of [review holds](quarantine-holds.md): going back to
public never lifts a restriction, age gate, ban, deletion, or hold, and an admin
approval never publishes a blob its owner keeps private.

Blossom hides the file only. Hiding or deleting the Nostr event that refers to it
is up to the caller.

## Change the visibility

`PUT /<sha256>/visibility`

```json
{ "visibility": "owner" }
```

`visibility` is `owner` (only the owner) or `public` (whoever moderation
allows).

Send a signed Blossom event (kind 24242) as
`Authorization: Nostr <base64_encoded_signed_event>`. All three tags are
required, and tokens for another action (`upload`, `get`, `delete`) are refused:

```json
{
  "kind": 24242,
  "content": "Change visibility",
  "tags": [
    ["t", "visibility"],
    ["x", "<sha256>"],
    ["expiration", "<unix_timestamp>"]
  ]
}
```

`expiration` is optional on uploads and deletes but not here. This change can be
undone, so a token that never expires could be replayed to publish a file its
owner has hidden again. Keep the lifetime to a few minutes.

## Responses

`200` returns the stored choice. Repeating a request is safe and evicts cached
copies again.

```json
{ "sha256": "<sha256>", "visibility": "owner" }
```

| Status | Meaning |
| --- | --- |
| `400` | Malformed hash or body |
| `401` | Authorization missing, invalid, expired, or not bound to this action and hash |
| `403` | The signer does not own the blob, or is erasing their account |
| `404` | No such blob, or it is deleted, banned, quarantined, or tombstoned. The answer does not say which |
| `409` | `owner` only: somebody else uploaded the same bytes, so hiding them would take down that person's post |
| `503` | See below. Retry after `Retry-After` seconds |

The choice is stored before cached copies are evicted. When an eviction is not
confirmed, the call returns `503` and keeps the stored choice, so a file is never
public again because a purge failed. Treat `503` as "not confirmed yet" and
repeat the same request until it returns `200`.

## Effect of `owner`

- The original, thumbnail, HLS, quality variants, transcripts, extracted audio,
  sound analysis, and `/provenance` answer `404` to everybody but the owner,
  including authenticated viewers and including age-restricted blobs. Admins keep
  their review access.
- The owner reads the file with the same viewer authentication as for any
  protected blob. Those responses are `private, no-store`, so no shared cache
  keeps them. `HEAD` carries no viewer identity and answers `404` to the owner
  as well, as for `restricted` blobs.
- `/list/<pubkey>` includes the blob only for its owner.
- Public copies outside the canonical host (Bunny, B2 delivery) are removed and
  not published again while the blob is private.
- Another user's upload of the same bytes is refused, as for `restricted` blobs.
  The owner's own upload succeeds and leaves the blob private.
- `/internal/media-status/<sha256>` reports `restricted`.

Files with their own hash, such as a thumbnail uploaded as a separate blob, need
their own request.

## Limits

An eviction reaches Divine's caches, not copies a browser or app already
downloaded, and a response that was in flight during the change can still
finish. A public response prepared from a stale read can refill an edge cache
after the eviction. Two purge rounds, the unattended purge drain, and evicting
the metadata copy at every POP narrow that window but do not close it, as for
moderation changes. After going back to `public`, an edge may answer a cached
`404` for up to 60 seconds.

## Local synthetic verification

```sh
cargo test -p blossom-core --locked
VICEROY=/path/to/viceroy python3 scripts/run-owner-visibility-tests.py
```
