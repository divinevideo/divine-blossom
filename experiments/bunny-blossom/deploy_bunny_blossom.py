#!/usr/bin/env python3
"""Deploy the native Bunny Blossom script or create an uncached forwarding zone.

Reads Bunny API key from BUNNY_API_KEY or ~/.config/divine-cdn/bunny-api-key. Never prints secrets.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from urllib.parse import urlsplit
from pathlib import Path
from typing import Any

API_BASE = "https://api.bunny.net"
DEFAULT_KEY_PATH = Path.home() / ".config" / "divine-cdn" / "bunny-api-key"

SCRIPT_TYPE_MAP = {
    "standalone": 0,
    "middleware": 2,
}

# Required runtime bindings from docs/runbooks/fastly-to-bunny-cutover.md (Phase 2 item 5)
# excluding catalog selection (SQL or B2 KV), which is validated as a mutually exclusive group.
REQUIRED_BASE_BINDINGS: tuple[str, ...] = (
    "BLOSSOM_PUBLIC_ORIGIN",
    "BLOSSOM_ALLOWED_HOSTS",
    "BLOSSOM_B2_REGION",
    "BLOSSOM_B2_BUCKET",
    "BLOSSOM_B2_BUCKET_ID",
    "BLOSSOM_B2_KEY_ID",
    "BLOSSOM_B2_KEY",
    "BLOSSOM_B2_ERASER_ID",
    "BLOSSOM_B2_ERASER_KEY",
    "BLOSSOM_BUNNY_API_KEY",
    "BLOSSOM_PURGE_HOSTS",
    "BLOSSOM_TRANSCODER_URL",
    "BLOSSOM_MODERATION_API_URL",
    "BLOSSOM_MODERATION_API_TOKEN",
    "BLOSSOM_ADMIN_TOKEN",
    "BLOSSOM_WEBHOOK_SECRET",
    "BLOSSOM_TRANSCODER_WEBHOOK_SECRET",
    "BLOSSOM_ARCHIVE_IMPORT_TOKEN",
    "BLOSSOM_PURGE_DRAIN_TOKEN",
    "BLOSSOM_THUMBNAIL_TOKEN",
    "BLOSSOM_MEDIA_STATUS_TOKEN",
)

# Non-secret boolean flags whose values may be inspected in offline --env-file audits.
# Values are never echoed in audit output.
INSPECTABLE_BOOLEAN_FLAGS: frozenset[str] = frozenset({
    "BLOSSOM_WRITES_ENABLED",
    "BLOSSOM_FASTLY_KV_READ_QUARANTINE",
    "BLOSSOM_FASTLY_KV_BACKFILL_ON_READ",
    "BLOSSOM_FASTLY_KV_VANISH_IMPORT_VERIFIED",
    "BLOSSOM_HETZNER_TRANSCODE_ENABLED",
    "BLOSSOM_PUBLIC_CACHING",
    "BLOSSOM_CACHE_PENDING_PUBLIC",
    "BLOSSOM_ALLOW_CANONICAL_ROOT",
})

DESIRED_PULL_ZONE_SETTINGS: dict[str, Any] = {
    "EnableCacheSlice": True,
    "EnableRequestCoalescing": False,
    "EnableOriginShield": False,
    "VerifyOriginSSL": True,
    "CacheControlMaxAgeOverride": -1,
    "CacheControlPublicMaxAgeOverride": -1,
    "CacheErrorResponses": False,
    "UseStaleWhileUpdating": False,
    "UseStaleWhileOffline": False,
    "DisableCookies": True,
    "FollowRedirects": False,
    "EnableSmartCache": False,
    "IgnoreQueryStrings": False,
    "EnableAccessControlOriginHeader": True,
    "AccessControlOriginHeaderExtensions": [
        "eot",
        "ttf",
        "woff",
        "woff2",
        "css",
        "js",
        "jpg",
        "jpeg",
        "png",
        "webp",
        "gif",
        "mp3",
        "mp4",
        "m4a",
        "mpeg",
        "svg",
        "webm",
        "m3u8",
        "ts",
        "vtt",
    ],
    "LogAnonymizationType": 1,
}


def load_api_key() -> str:
    env_key = os.environ.get("BUNNY_API_KEY", "").strip()
    if env_key:
        return env_key
    if DEFAULT_KEY_PATH.exists():
        val = DEFAULT_KEY_PATH.read_text().strip()
        if val:
            return val
    raise RuntimeError(f"Missing Bunny API key (set BUNNY_API_KEY or {DEFAULT_KEY_PATH})")


class BunnyClient:
    def __init__(self, api_key: str) -> None:
        self._key = api_key

    def req(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        data = json.dumps(body).encode() if body is not None else None
        headers = {"AccessKey": self._key, "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        r = urllib.request.Request(f"{API_BASE}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(r, timeout=30) as resp:
                raw = resp.read().decode()
                return json.loads(raw) if raw.strip() else None
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:400]
            raise RuntimeError(f"Bunny API {method} {path} failed ({exc.code}): {detail}") from exc


def find_script(client: BunnyClient, name: str) -> dict[str, Any] | None:
    page = 1
    while True:
        resp = client.req("GET", f"/compute/script?page={page}&perPage=100")
        if isinstance(resp, dict):
            items = resp.get("Items")
            if not isinstance(items, list):
                raise RuntimeError("Unexpected Bunny /compute/script response: missing Items list")
            has_more = bool(resp.get("HasMoreItems"))
        elif isinstance(resp, list):
            items = resp
            has_more = False
        else:
            raise RuntimeError("Unexpected Bunny /compute/script response")
        for item in items:
            if isinstance(item, dict) and item.get("Name") == name:
                return item
        if not has_more or not items:
            return None
        page += 1


def upsert_secret_or_var(
    client: BunnyClient,
    script_id: int,
    env_vars: dict[str, str],
    secrets: dict[str, str],
) -> None:
    # Bunny Edge Scripting injects runtime secrets into Deno.env reliably across Standalone and Middleware.
    for k, v in env_vars.items():
        client.req("PUT", f"/compute/script/{script_id}/secrets", {"Name": k, "Secret": v})
    for k, v in secrets.items():
        client.req("PUT", f"/compute/script/{script_id}/secrets", {"Name": k, "Secret": v})


def create_passthrough_zone(
    client: BunnyClient, name: str, origin_url: str, public_host: str
) -> dict[str, Any]:
    hostname = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")
    origin = urlsplit(origin_url)
    if (
        not hostname.fullmatch(public_host)
        or origin.scheme != "https"
        or not origin.hostname
        or origin.netloc != origin.hostname
        or not hostname.fullmatch(origin.hostname)
        or origin.hostname in {public_host, f"{name}.b-cdn.net"}
        or origin.path not in {"", "/"}
        or origin.query
        or origin.fragment
    ):
        raise ValueError("Use an HTTPS origin hostname distinct from the public and Bunny hosts")

    # Bunny must forward uploads directly. The middleware hook reconstructs the
    # streamed request, which loses its framing before it reaches Blossom.
    config = {
        "OriginUrl": origin_url.rstrip("/"),
        "Type": 1,  # Volume
        "VerifyOriginSSL": True,
        "CacheControlMaxAgeOverride": 0,
        "CacheErrorResponses": False,
        "UseStaleWhileUpdating": False,
        "UseStaleWhileOffline": False,
        "EnableOriginShield": False,
        "FollowRedirects": False,
        "OriginRetry5XXResponses": False,
        "OriginRetryConnectionTimeout": False,
        "OriginRetryResponseTimeout": False,
    }
    zone = client.req("POST", "/pullzone", {"Name": name, **config})
    path = f"/pullzone/{zone['Id']}"
    # The Blossom origin uses this header when verifying requests and creating
    # Blob Descriptors. Always overwrite any value supplied by the client.
    all_requests = {
        "Enabled": True,
        "TriggerMatchingType": 0,
        "Triggers": [{"Type": 0, "PatternMatches": ["*"], "PatternMatchingType": 0}],
    }
    rules = [
        {**all_requests, "Description": "blossom: set canonical host",
         "ActionType": 6, "ActionParameter1": "X-Original-Host", "ActionParameter2": public_host},
        # Bunny's zero edge TTL can normalize an origin's no-store to max-age=0.
        # Prohibit storage by downstream caches as well.
        {**all_requests, "Description": "blossom: disable downstream caching",
         "ActionType": 5, "ActionParameter1": "Cache-Control", "ActionParameter2": "private, no-store"},
    ]
    for rule in rules:
        client.req("POST", f"{path}/edgerules/addOrUpdate", rule)
    actual = client.req("GET", path)
    if (
        any(actual.get(key) != value for key, value in config.items())
        or any((actual.get(field) or -1) > 0 for field in ("EdgeScriptId", "MiddlewareScriptId"))
        or any(
            not any(
                all(r.get(key) == rule[key] for key in (
                    "Enabled", "ActionType", "ActionParameter1", "ActionParameter2"
                ))
                and any(t.get("Type") == 0 and t.get("PatternMatches") == ["*"] for t in r["Triggers"])
                for r in actual.get("EdgeRules", [])
            )
            for rule in rules
        )
    ):
        raise RuntimeError(f"Bunny zone {zone['Id']} did not retain the forwarding configuration")
    return actual


def desired_blossom_edge_rules() -> list[dict[str, Any]]:
    """Return the exact desired `blossom:` bypass and `private, no-store` Edge Rules.

    Every `OverrideCacheTime=0` rule is paired with a `SetResponseHeader Cache-Control:
    private, no-store` rule so Bunny never normalizes origin `no-store` into `public, max-age=0`.
    """
    bypass_specs = [
        (
            "when Authorization header is present",
            [{"Type": 1, "PatternMatches": ["*"], "PatternMatchingType": 0, "Parameter1": "Authorization"}],
        ),
        (
            "for non-GET/HEAD methods",
            [{"Type": 9, "PatternMatches": ["GET", "HEAD"], "PatternMatchingType": 2, "Parameter1": ""}],
        ),
        (
            "for control plane and API paths (1)",
            [
                {
                    "Type": 0,
                    "PatternMatches": [
                        "*://*/admin*",
                        "*://*/upload*",
                        "*://*/list/*",
                        "*://*/v1/*",
                        "*://*/api/*",
                    ],
                    "PatternMatchingType": 0,
                    "Parameter1": "",
                }
            ],
        ),
        (
            "for control plane and API paths (2)",
            [
                {
                    "Type": 0,
                    "PatternMatches": [
                        "*://*/internal/*",
                        "*://*/vanish*",
                        "*://*/report*",
                        "*://*/mirror*",
                        "*://*/health*",
                    ],
                    "PatternMatchingType": 0,
                    "Parameter1": "",
                }
            ],
        ),
        (
            "for transcribe, version, recent, and provenance paths",
            [
                {
                    "Type": 0,
                    "PatternMatches": [
                        "*://*/transcribe*",
                        "*://*/version*",
                        "*://*/*/provenance*",
                        "*://*/recent*",
                    ],
                    "PatternMatchingType": 0,
                    "Parameter1": "",
                }
            ],
        ),
        (
            "for non-canonical uppercase or percent-encoded paths",
            [
                {
                    "Type": 0,
                    "PatternMatches": [
                        "pattern:^https://[^/]+/.*[A-Z].*$",
                        "pattern:^https://[^/]+/.*%%.*$",
                    ],
                    "PatternMatchingType": 0,
                    "Parameter1": "",
                }
            ],
        ),
    ]
    rules: list[dict[str, Any]] = []
    for label, triggers in bypass_specs:
        rules.append({
            "Description": f"blossom: bypass cache {label}",
            "Enabled": True,
            "ActionType": 3,  # OverrideCacheTime
            "ActionParameter1": "0",
            "ActionParameter2": "",
            "ActionParameter3": "",
            "ExtraActions": [],
            "TriggerMatchingType": 0,
            "Triggers": triggers,
        })
        rules.append({
            "Description": f"blossom: mark responses private no-store {label}",
            "Enabled": True,
            "ActionType": 5,  # SetResponseHeader
            "ActionParameter1": "Cache-Control",
            "ActionParameter2": "private, no-store",
            "ActionParameter3": "",
            "ExtraActions": [],
            "TriggerMatchingType": 0,
            "Triggers": triggers,
        })
    return rules


def _normalize_triggers(triggers: Any) -> list[dict[str, Any]] | None:
    if not isinstance(triggers, list):
        return None
    normalized: list[dict[str, Any]] = []
    for trig in triggers:
        if not isinstance(trig, dict):
            return None
        patterns = trig.get("PatternMatches")
        if patterns is None:
            pattern_list: list[Any] = []
        elif isinstance(patterns, list):
            pattern_list = list(patterns)
        else:
            return None
        normalized.append({
            "Type": trig.get("Type"),
            "PatternMatchingType": trig.get("PatternMatchingType"),
            "Parameter1": _str_param(trig.get("Parameter1")),
            "PatternMatches": pattern_list,
        })
    return normalized


def _str_param(value: Any) -> str:
    return "" if value is None else str(value)


def _rule_matches(actual: dict[str, Any], expected: dict[str, Any]) -> bool:
    return (
        bool(actual.get("Enabled")) is bool(expected.get("Enabled"))
        and actual.get("ActionType") == expected.get("ActionType")
        and _str_param(actual.get("ActionParameter1")) == _str_param(expected.get("ActionParameter1"))
        and _str_param(actual.get("ActionParameter2")) == _str_param(expected.get("ActionParameter2"))
        and _str_param(actual.get("ActionParameter3")) == ""
        and not (actual.get("ExtraActions") or [])
        and actual.get("TriggerMatchingType") == expected.get("TriggerMatchingType")
        and _normalize_triggers(actual.get("Triggers")) == _normalize_triggers(expected.get("Triggers"))
    )


def list_script_binding_names(client: BunnyClient, script_id: int) -> set[str]:
    """Read bound secret and env variable NAMES for an Edge Script (read-only; never reads values)."""
    names: set[str] = set()
    secrets_resp = client.req("GET", f"/compute/script/{script_id}/secrets")
    secret_items = (
        secrets_resp.get("Secrets")
        if isinstance(secrets_resp, dict) and "Secrets" in secrets_resp
        else secrets_resp.get("Items", [])
        if isinstance(secrets_resp, dict)
        else secrets_resp
    )
    for item in secret_items or []:
        if isinstance(item, dict) and isinstance(item.get("Name"), str) and item["Name"].strip():
            names.add(item["Name"].strip())

    script_detail = client.req("GET", f"/compute/script/{script_id}")
    if isinstance(script_detail, dict):
        for field in ("Secrets", "Variables", "EdgeScriptVariables"):
            for item in script_detail.get(field) or []:
                if isinstance(item, dict) and isinstance(item.get("Name"), str) and item["Name"].strip():
                    names.add(item["Name"].strip())
    return names


def audit_bindings(
    bound_names: set[str] | list[str] | tuple[str, ...],
    *,
    profile: str = "production",
    allow_uncovered_storage: bool = False,
    flag_values: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Audit binding names against runbook Phase 2 item 5 and bunny.ts invariants.

    Never accepts or emits secret values.
    """
    if profile not in {"production", "shadow", "b2-erasure"}:
        raise ValueError(f"Unsupported audit profile: {profile}")

    bound = {name.strip() for name in bound_names if isinstance(name, str) and name.strip()}
    # Preserve exact case to match Deno.env.get(name)?.trim() === "true" / !== "false" in bunny.ts.
    flags = {
        k: str(v).strip()
        for k, v in (flag_values or {}).items()
        if k in INSPECTABLE_BOOLEAN_FLAGS
    }

    missing: list[str] = [name for name in REQUIRED_BASE_BINDINGS if name not in bound]
    conflicts: list[str] = []
    warnings: list[str] = []

    # 1. Catalog selection: SQL primary vs B2 KV (mutually exclusive; bunny.ts silently prefers B2 KV).
    has_kv_b2_bucket = "BLOSSOM_KV_B2_BUCKET" in bound
    has_any_kv_b2 = bool(
        bound & {"BLOSSOM_KV_B2_BUCKET", "BLOSSOM_KV_B2_REGION", "BLOSSOM_KV_B2_KEY_ID", "BLOSSOM_KV_B2_KEY", "BLOSSOM_KV_B2_PREFIX"}
    )
    has_sql_url = "BLOSSOM_SQL_URL" in bound
    has_sql_token = "BLOSSOM_SQL_TOKEN" in bound
    has_any_sql = has_sql_url or has_sql_token

    if has_kv_b2_bucket and has_any_sql:
        conflicts.append(
            "Both B2 KV catalog (BLOSSOM_KV_B2_BUCKET) and SQL catalog (BLOSSOM_SQL_URL/BLOSSOM_SQL_TOKEN) "
            "are bound; bunny.ts silently selects B2Catalog and ignores SQL."
        )
    if has_kv_b2_bucket:
        for req_key in ("BLOSSOM_KV_B2_KEY_ID", "BLOSSOM_KV_B2_KEY"):
            if req_key not in bound:
                missing.append(req_key)
    else:
        if has_any_kv_b2:
            conflicts.append(
                "Orphan BLOSSOM_KV_B2_* bindings present without BLOSSOM_KV_B2_BUCKET."
            )
        if not has_sql_url:
            missing.append("BLOSSOM_SQL_URL")
        if not has_sql_token:
            missing.append("BLOSSOM_SQL_TOKEN")

    # 2. Fastly KV read-through overlay: store ID and API token must be paired.
    has_fastly_store = "BLOSSOM_FASTLY_KV_STORE_ID" in bound
    has_fastly_token = "BLOSSOM_FASTLY_API_TOKEN" in bound
    if has_fastly_store != has_fastly_token:
        missing_pair = "BLOSSOM_FASTLY_API_TOKEN" if has_fastly_store else "BLOSSOM_FASTLY_KV_STORE_ID"
        conflicts.append(
            f"Partial Fastly KV overlay: {missing_pair} must be bound alongside its pair (bunny.ts throws at startup)."
        )
    overlay_flags = sorted(
        bound
        & {
            "BLOSSOM_FASTLY_KV_READ_QUARANTINE",
            "BLOSSOM_FASTLY_KV_BACKFILL_ON_READ",
            "BLOSSOM_FASTLY_KV_VANISH_IMPORT_VERIFIED",
        }
    )
    if overlay_flags and not (has_fastly_store and has_fastly_token):
        conflicts.append(
            f"Fastly KV overlay flag(s) {', '.join(overlay_flags)} bound without BLOSSOM_FASTLY_KV_STORE_ID and BLOSSOM_FASTLY_API_TOKEN."
        )

    # 3. GCS fallback pairing.
    has_gcs_bucket = "BLOSSOM_GCS_BUCKET" in bound
    has_gcs_id = "BLOSSOM_GCS_ACCESS_KEY" in bound
    has_gcs_secret = "BLOSSOM_GCS_SECRET_KEY" in bound
    if has_gcs_bucket and not (has_gcs_id and has_gcs_secret):
        conflicts.append(
            "BLOSSOM_GCS_BUCKET is bound without both BLOSSOM_GCS_ACCESS_KEY and BLOSSOM_GCS_SECRET_KEY."
        )
    elif (has_gcs_id or has_gcs_secret) and not has_gcs_bucket:
        conflicts.append(
            "GCS credential binding(s) present without BLOSSOM_GCS_BUCKET."
        )

    # 4. Hetzner transcode admission pairing.
    hetzner_enabled_bound = "BLOSSOM_HETZNER_TRANSCODE_ENABLED" in bound
    hetzner_explicitly_off = flags.get("BLOSSOM_HETZNER_TRANSCODE_ENABLED") == "false"
    if hetzner_enabled_bound and not hetzner_explicitly_off:
        missing_hetzner = [
            k
            for k in ("BLOSSOM_HETZNER_TRANSCODE_URL", "BLOSSOM_TRANSCODE_ADMISSION_SECRET")
            if k not in bound
        ]
        if missing_hetzner:
            conflicts.append(
                f"BLOSSOM_HETZNER_TRANSCODE_ENABLED is bound without {', '.join(missing_hetzner)}."
            )

    # 5. B11: Uncovered storage (GCS / delegated upload service) vs. B2-only physical erasure & admin vanish.
    uncovered = [k for k in ("BLOSSOM_GCS_BUCKET", "BLOSSOM_UPLOAD_SERVICE_URL") if k in bound]
    if uncovered:
        msg = (
            f"Uncovered storage binding(s) {', '.join(uncovered)} keep physical B2 erasure deferred "
            "and POST /admin/api/vanish failing closed with HTTP 503 (app.ts uncoveredStorage guard)."
        )
        if profile == "b2-erasure" or (profile == "production" and not allow_uncovered_storage):
            conflicts.append(msg)
        else:
            warnings.append(msg)

    # 6. Legacy SPIKE_* fallback & fixture guards.
    spike_bindings = sorted(name for name in bound if name.startswith("SPIKE_"))
    if spike_bindings:
        conflicts.append(
            f"Legacy SPIKE_* binding(s) must not be set on production/cutover scripts: {', '.join(spike_bindings)}."
        )

    # 7. B2-erasure Fastly KV overlay gates (app.ts:vanishImportVerified & adapters.ts:readQuarantineFallback).
    if profile == "b2-erasure" and has_fastly_store and has_fastly_token:
        if "BLOSSOM_FASTLY_KV_VANISH_IMPORT_VERIFIED" not in bound:
            conflicts.append(
                "Fastly KV overlay is bound without BLOSSOM_FASTLY_KV_VANISH_IMPORT_VERIFIED; "
                "POST /admin/api/vanish fails closed with HTTP 503 until legacy import parity is verified."
            )
        elif "BLOSSOM_FASTLY_KV_VANISH_IMPORT_VERIFIED" in flags:
            if flags["BLOSSOM_FASTLY_KV_VANISH_IMPORT_VERIFIED"] != "true":
                conflicts.append(
                    "BLOSSOM_FASTLY_KV_VANISH_IMPORT_VERIFIED must be exact lowercase \"true\"; "
                    "otherwise POST /admin/api/vanish fails closed with HTTP 503."
                )
        else:
            warnings.append(
                "BLOSSOM_FASTLY_KV_VANISH_IMPORT_VERIFIED is bound as an opaque secret; verify its value is \"true\" before enabling admin vanish."
            )

        if "BLOSSOM_FASTLY_KV_READ_QUARANTINE" not in bound:
            conflicts.append(
                "Fastly KV overlay defaults BLOSSOM_FASTLY_KV_READ_QUARANTINE to true; set it to \"false\" before b2-erasure cutover so SQL is the sole quarantine authority."
            )
        elif "BLOSSOM_FASTLY_KV_READ_QUARANTINE" in flags:
            if flags["BLOSSOM_FASTLY_KV_READ_QUARANTINE"] != "false":
                conflicts.append(
                    "BLOSSOM_FASTLY_KV_READ_QUARANTINE must be exact lowercase \"false\" in b2-erasure profile so SQL is the sole quarantine authority."
                )
        else:
            warnings.append(
                "BLOSSOM_FASTLY_KV_READ_QUARANTINE is bound as an opaque secret; verify its value is \"false\" before b2-erasure cutover."
            )

    # 8. Shadow-profile isolation checks.
    # Safe shadow values (WRITES_ENABLED=false, BACKFILL_ON_READ=false, READ_QUARANTINE=true) are
    # runtime defaults when unbound. Fail closed whenever any of these flags is bound without a
    # verifiable safe value (including opaque live Bunny secrets).
    if profile == "shadow":
        if not has_fastly_store:
            missing.append("BLOSSOM_FASTLY_KV_STORE_ID")
        if not has_fastly_token:
            missing.append("BLOSSOM_FASTLY_API_TOKEN")
        if "BLOSSOM_WRITES_ENABLED" in bound and flags.get("BLOSSOM_WRITES_ENABLED") != "false":
            conflicts.append(
                "BLOSSOM_WRITES_ENABLED must be unbound or \"false\" in shadow profile (live secret values cannot be verified remotely)."
            )
        if (
            "BLOSSOM_FASTLY_KV_BACKFILL_ON_READ" in bound
            and flags.get("BLOSSOM_FASTLY_KV_BACKFILL_ON_READ") != "false"
        ):
            conflicts.append(
                "BLOSSOM_FASTLY_KV_BACKFILL_ON_READ must be unbound or \"false\" during shadow verification to avoid promoting stale rows."
            )
        if (
            "BLOSSOM_FASTLY_KV_READ_QUARANTINE" in bound
            and flags.get("BLOSSOM_FASTLY_KV_READ_QUARANTINE") != "true"
        ):
            conflicts.append(
                "BLOSSOM_FASTLY_KV_READ_QUARANTINE must be unbound or \"true\" during shadow verification."
            )

    # 9. Informational warnings.
    if "BLOSSOM_CACHE_PENDING_PUBLIC" in bound and flags.get("BLOSSOM_CACHE_PENDING_PUBLIC") != "false":
        warnings.append(
            "BLOSSOM_CACHE_PENDING_PUBLIC is bound; verify Bunny cache eviction for pending media across moderation, quarantine, and erasure before enabling."
        )

    missing_unique = sorted(set(missing))
    return {
        "ok": not missing_unique and not conflicts,
        "profile": profile,
        "bound_count": len(bound),
        "bound_names": sorted(bound),
        "missing": missing_unique,
        "conflicts": conflicts,
        "warnings": warnings,
    }


def audit_script(
    client: BunnyClient,
    name: str,
    *,
    profile: str = "production",
    allow_uncovered_storage: bool = False,
) -> dict[str, Any]:
    """Audit a live Bunny Edge Script's bound secret/env names (read-only; never reads values)."""
    script = find_script(client, name)
    if script is None:
        return {
            "ok": False,
            "script_name": name,
            "error": f"Bunny Edge Script {name!r} not found",
        }
    script_id = int(script["Id"])
    bound_names = list_script_binding_names(client, script_id)
    report = audit_bindings(
        bound_names,
        profile=profile,
        allow_uncovered_storage=allow_uncovered_storage,
    )
    return {
        "script_id": script_id,
        "script_name": name,
        **report,
    }


# Bunny Edge Rule ActionTypes that override edge/browser cache-control behavior
# (10=OverrideCacheTimePublic, 16=OverrideBrowserCacheTime, 25/26=cache-control variants).
_BROWSER_CACHE_OVERRIDE_ACTION_TYPES: frozenset[int] = frozenset({10, 16, 25, 26})


def _rule_order_index(rule: dict[str, Any]) -> int | None:
    idx = rule.get("OrderIndex")
    return idx if isinstance(idx, int) and not isinstance(idx, bool) else None


def _rule_actions(rule: dict[str, Any]) -> list[dict[str, Any]]:
    actions = [rule]
    for extra in rule.get("ExtraActions") or []:
        if isinstance(extra, dict):
            actions.append(extra)
    return actions


def _runs_before_or_ambiguous(
    u_rule: dict[str, Any], u_idx: int, b_rule: dict[str, Any], b_idx: int
) -> bool:
    u_ord = _rule_order_index(u_rule)
    b_ord = _rule_order_index(b_rule)
    if (u_ord is None or u_ord == 0) and (b_ord is None or b_ord == 0):
        return u_idx <= b_idx
    if u_ord is not None and b_ord is not None and u_ord != 0 and b_ord != 0:
        return u_ord <= b_ord
    return True


def _runs_after_or_ambiguous(
    u_rule: dict[str, Any], u_idx: int, b_rule: dict[str, Any], b_idx: int
) -> bool:
    u_ord = _rule_order_index(u_rule)
    b_ord = _rule_order_index(b_rule)
    if (u_ord is None or u_ord == 0) and (b_ord is None or b_ord == 0):
        return u_idx >= b_idx
    if u_ord is not None and b_ord is not None and u_ord != 0 and b_ord != 0:
        return u_ord >= b_ord
    return True


def audit_pull_zone(client: BunnyClient, pull_zone_id: int) -> dict[str, Any]:
    """Compare a live Pull Zone's caching settings and `blossom:` Edge Rules against desired state (read-only)."""
    pz = client.req("GET", f"/pullzone/{pull_zone_id}")
    setting_drifts: list[dict[str, Any]] = []
    for key, expected in DESIRED_PULL_ZONE_SETTINGS.items():
        actual = pz.get(key)
        if key == "AccessControlOriginHeaderExtensions":
            actual_norm = sorted(str(x).lower() for x in (actual or []))
            expected_norm = sorted(str(x).lower() for x in expected)
            if actual_norm != expected_norm:
                setting_drifts.append({"setting": key, "actual": actual_norm, "expected": expected_norm})
        elif actual != expected:
            setting_drifts.append({"setting": key, "actual": actual, "expected": expected})

    desired_by_desc = {rule["Description"]: rule for rule in desired_blossom_edge_rules()}
    blossom_by_desc: dict[str, list[dict[str, Any]]] = {}
    blossom_bypass_rules: list[tuple[int, dict[str, Any]]] = []
    blossom_header_rules: list[tuple[int, dict[str, Any]]] = []
    unmanaged_rules: list[tuple[int, dict[str, Any]]] = []
    for idx, rule in enumerate(pz.get("EdgeRules") or []):
        desc = str(rule.get("Description") or "")
        if desc.startswith("blossom:"):
            blossom_by_desc.setdefault(desc, []).append(rule)
            if rule.get("ActionType") == 3:
                blossom_bypass_rules.append((idx, rule))
            elif (
                rule.get("ActionType") == 5
                and _str_param(rule.get("ActionParameter1")).strip().lower() == "cache-control"
            ):
                blossom_header_rules.append((idx, rule))
        else:
            unmanaged_rules.append((idx, rule))

    missing_rules: list[str] = []
    drifted_rules: list[str] = []
    duplicate_blossom_rules: list[str] = []
    for desc, expected_rule in desired_by_desc.items():
        matches = blossom_by_desc.get(desc, [])
        if not matches:
            missing_rules.append(desc)
            continue
        if len(matches) > 1:
            duplicate_blossom_rules.append(desc)
        if not all(_rule_matches(m, expected_rule) for m in matches):
            drifted_rules.append(desc)

    conflicting_unmanaged_rules: list[str] = []
    for u_idx, u_rule in unmanaged_rules:
        if not u_rule.get("Enabled"):
            continue
        label = str(u_rule.get("Description") or u_rule.get("Guid") or f"rule#{u_idx}")
        actions = _rule_actions(u_rule)
        has_cache_override = any(a.get("ActionType") == 3 for a in actions)
        has_cache_control_header = any(
            a.get("ActionType") == 5
            and _str_param(a.get("ActionParameter1")).strip().lower() == "cache-control"
            for a in actions
        )
        has_browser_cache_override = any(
            a.get("ActionType") in _BROWSER_CACHE_OVERRIDE_ACTION_TYPES for a in actions
        )
        if has_cache_override and any(
            _runs_before_or_ambiguous(u_rule, u_idx, b_rule, b_idx)
            for b_idx, b_rule in blossom_bypass_rules
        ):
            conflicting_unmanaged_rules.append(
                f"{label}: enabled OverrideCacheTime rule can take precedence over blossom: cache-bypass rules"
            )
        if has_cache_control_header and any(
            _runs_after_or_ambiguous(u_rule, u_idx, b_rule, b_idx)
            for b_idx, b_rule in blossom_header_rules
        ):
            conflicting_unmanaged_rules.append(
                f"{label}: enabled Cache-Control SetResponseHeader rule can override blossom: private, no-store rules"
            )
        if has_browser_cache_override and blossom_header_rules:
            conflicting_unmanaged_rules.append(
                f"{label}: enabled browser-cache override rule can conflict with blossom: private, no-store rules"
            )

    extra_blossom_rules = sorted(desc for desc in blossom_by_desc if desc not in desired_by_desc)
    ok = not (
        setting_drifts
        or missing_rules
        or drifted_rules
        or duplicate_blossom_rules
        or extra_blossom_rules
        or conflicting_unmanaged_rules
    )
    return {
        "ok": ok,
        "pull_zone_id": pull_zone_id,
        "setting_drifts": setting_drifts,
        "missing_rules": missing_rules,
        "drifted_rules": drifted_rules,
        "duplicate_blossom_rules": duplicate_blossom_rules,
        "extra_blossom_rules": extra_blossom_rules,
        "conflicting_unmanaged_rules": conflicting_unmanaged_rules,
        "unmanaged_rule_count": len(unmanaged_rules),
    }


def configure_blossom_pull_zone(
    client: BunnyClient,
    pull_zone_id: int,
    *,
    middleware_script_id: int | None = None,
) -> None:
    """Configure Pull Zone bypass Edge Rules and caching settings without a coverage gap.

    1. Updates existing `blossom:` rules in place by `Guid` (and creates missing ones) FIRST,
       before enabling Pull Zone caching settings or attaching middleware.
    2. Re-reads `GET /pullzone/{pull_zone_id}` to confirm all 12 desired rules are retained,
       then deletes stale or duplicate `blossom:` rules (leaving non-`blossom:` rules intact).
    3. Applies `DESIRED_PULL_ZONE_SETTINGS` (and optional `MiddlewareScriptId`) only after
       all bypass and `private, no-store` Edge Rules are verified active.

    Never applies a blanket CacheControlMaxAgeOverride: origin responses control caching
    per-object so pending, restricted, age-gated, and error responses are never cached.
    """
    pz = client.req("GET", f"/pullzone/{pull_zone_id}")

    existing_blossom = [
        rule
        for rule in (pz.get("EdgeRules") or [])
        if str(rule.get("Description", "")).startswith("blossom:")
    ]
    existing_by_desc: dict[str, list[dict[str, Any]]] = {}
    for rule in existing_blossom:
        existing_by_desc.setdefault(str(rule.get("Description", "")), []).append(rule)

    desired_rules = desired_blossom_edge_rules()
    updated_guid_by_desc: dict[str, str] = {}
    for desired in desired_rules:
        payload = dict(desired)
        matches = existing_by_desc.get(desired["Description"], [])
        if matches and matches[0].get("Guid"):
            guid = str(matches[0]["Guid"])
            payload["Guid"] = guid
            updated_guid_by_desc[desired["Description"]] = guid
        client.req("POST", f"/pullzone/{pull_zone_id}/edgerules/addOrUpdate", payload)

    # Re-read the Pull Zone to confirm every desired rule was retained before deleting stale ones.
    after_upsert = client.req("GET", f"/pullzone/{pull_zone_id}")
    after_blossom = [
        rule
        for rule in (after_upsert.get("EdgeRules") or [])
        if str(rule.get("Description") or "").startswith("blossom:")
    ]
    retained_by_desc: dict[str, list[dict[str, Any]]] = {}
    for rule in after_blossom:
        retained_by_desc.setdefault(str(rule.get("Description") or ""), []).append(rule)

    # Select exactly one verified matching Guid per desired rule (preferring the updated Guid
    # only if it actually verified) so drifted or duplicate rules are always removed.
    kept_guids: set[str] = set()
    for desired in desired_rules:
        desc = desired["Description"]
        verified = [m for m in retained_by_desc.get(desc, []) if _rule_matches(m, desired)]
        if not verified:
            raise RuntimeError(
                f"Bunny Pull Zone {pull_zone_id} did not retain Edge Rule {desc!r}"
            )
        preferred_guid = updated_guid_by_desc.get(desc)
        chosen = next(
            (m for m in verified if preferred_guid and str(m.get("Guid") or "") == preferred_guid),
            verified[0],
        )
        if chosen.get("Guid"):
            kept_guids.add(str(chosen["Guid"]))

    # Remove stale, drifted, or duplicate managed `blossom:` rules from the post-upsert state.
    for rule in after_blossom:
        guid = rule.get("Guid")
        if guid and str(guid) not in kept_guids:
            client.req("DELETE", f"/pullzone/{pull_zone_id}/edgerules/{guid}")

    update: dict[str, Any] = dict(DESIRED_PULL_ZONE_SETTINGS)
    if middleware_script_id is not None:
        update["MiddlewareScriptId"] = middleware_script_id
    client.req("POST", f"/pullzone/{pull_zone_id}", update)


def _load_env_file_for_audit(path: Path) -> tuple[set[str], dict[str, str]]:
    cfg = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(cfg, dict):
        raise ValueError("env-file must be a JSON object")
    bound: set[str] = set()
    flag_values: dict[str, str] = {}
    for section in ("env", "secrets"):
        raw = cfg.get(section)
        mapping = {} if raw is None else raw
        if not isinstance(mapping, dict):
            raise ValueError(f"env-file section {section!r} must be a JSON object")
        for key, value in mapping.items():
            if not isinstance(key, str) or not key.strip():
                continue
            k = key.strip()
            if value is not None and not isinstance(value, str):
                raise ValueError(
                    f"env-file value for {k!r} in {section!r} must be a string (not {type(value).__name__})"
                )
            val_str = "" if value is None else value.strip()
            if val_str:
                bound.add(k)
                if k in INSPECTABLE_BOOLEAN_FLAGS:
                    flag_values[k] = val_str
            else:
                # Mirror upsert_secret_or_var(): later sections (secrets) overwrite earlier ones (env).
                bound.discard(k)
                flag_values.pop(k, None)
    return bound, flag_values


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bundle, audit, and deploy Bunny Blossom Edge Script.")
    parser.add_argument("--name", help="Bunny Edge Script name")
    parser.add_argument("--mode", choices=["standalone", "middleware", "passthrough"], default="standalone")
    parser.add_argument("--env-file", type=Path, help="Private JSON file with env and secrets maps")
    parser.add_argument("--pull-zone-id", type=int, help="Optional existing Pull Zone ID to link/configure/audit")
    parser.add_argument("--origin", help="Separate HTTPS Blossom origin for passthrough mode")
    parser.add_argument("--public-host", help="Canonical Blossom hostname for passthrough mode")
    parser.add_argument(
        "--audit",
        action="store_true",
        help="Read-only audit of required bindings, conflicting flags, and/or Pull Zone settings (no writes)",
    )
    parser.add_argument(
        "--profile",
        choices=["production", "shadow", "b2-erasure"],
        default=None,
        help="Audit profile for --audit (default: production)",
    )
    parser.add_argument(
        "--allow-uncovered-storage",
        action="store_true",
        help="In production --audit profile, downgrade BLOSSOM_GCS_BUCKET / BLOSSOM_UPLOAD_SERVICE_URL from conflict to warning",
    )
    args = parser.parse_args(argv)

    if args.pull_zone_id is not None and args.pull_zone_id <= 0:
        parser.error("--pull-zone-id must be a positive integer")

    if args.audit:
        if args.mode == "passthrough" or args.origin or args.public_host:
            parser.error("--audit does not accept --mode passthrough, --origin, or --public-host")
        if not (args.env_file or args.name or args.pull_zone_id):
            parser.error("--audit requires at least one of --env-file, --name, or --pull-zone-id")
        profile = args.profile or "production"
        report: dict[str, Any] = {"ok": True, "profile": profile}
        if args.env_file:
            bound, flag_values = _load_env_file_for_audit(args.env_file)
            env_report = audit_bindings(
                bound,
                profile=profile,
                allow_uncovered_storage=args.allow_uncovered_storage,
                flag_values=flag_values,
            )
            report["env_file"] = env_report
            report["ok"] = report["ok"] and bool(env_report["ok"])
        if args.name or args.pull_zone_id:
            client = BunnyClient(load_api_key())
            if args.name:
                script_report = audit_script(
                    client,
                    args.name,
                    profile=profile,
                    allow_uncovered_storage=args.allow_uncovered_storage,
                )
                report["script"] = script_report
                report["ok"] = report["ok"] and bool(script_report["ok"])
            if args.pull_zone_id:
                pz_report = audit_pull_zone(client, args.pull_zone_id)
                report["pull_zone"] = pz_report
                report["ok"] = report["ok"] and bool(pz_report["ok"])
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["ok"] else 1

    if args.profile is not None or args.allow_uncovered_storage:
        parser.error("--profile and --allow-uncovered-storage require --audit")
    if not args.name:
        parser.error("--name is required unless --audit is used")

    if args.mode == "passthrough":
        if not args.origin or not args.public_host or args.env_file or args.pull_zone_id is not None:
            parser.error("passthrough requires --origin and --public-host and creates a new zone")
        zone = create_passthrough_zone(BunnyClient(load_api_key()), args.name, args.origin, args.public_host)
        hosts = [h["Value"] for h in zone.get("Hostnames") or []]
        print(f"Created uncached passthrough zone id={zone['Id']} hostnames={hosts}")
        return 0
    if args.origin or args.public_host:
        parser.error("--origin and --public-host require --mode passthrough")

    here = Path(__file__).resolve().parent
    entry = here / ("middleware.ts" if args.mode == "middleware" else "bunny.ts")
    with tempfile.TemporaryDirectory(prefix="bunny-blossom-") as tmp_dir:
        bundle_path = Path(tmp_dir) / "bundle.js"
        subprocess.run(
            ["deno", "bundle", "--platform=deno", str(entry), "-o", str(bundle_path)],
            cwd=here,
            check=True,
        )
        code = bundle_path.read_text()

    client = BunnyClient(load_api_key())
    script = find_script(client, args.name)
    created = False
    if script is None:
        script = client.req(
            "POST",
            "/compute/script",
            {
                "Name": args.name,
                "Code": code,
                "ScriptType": SCRIPT_TYPE_MAP[args.mode],
                "CreateLinkedPullZone": args.pull_zone_id is None,
            },
        )
        created = True
        print(f"Created Bunny Edge Script {args.name} id={script['Id']}")
    else:
        print(f"Updating Bunny Edge Script {args.name} id={script['Id']}")

    script_id = int(script["Id"])

    if args.env_file:
        cfg = json.loads(args.env_file.read_text())
        upsert_secret_or_var(
            client,
            script_id,
            cfg.get("env", {}),
            cfg.get("secrets", {}),
        )
        print(f"Bound {len(cfg.get('env', {}))} env vars and {len(cfg.get('secrets', {}))} secrets")

    # Configure known Pull Zone rules BEFORE publishing so updated code never serves through an
    # unconfigured Pull Zone. In middleware mode, always defer attaching MiddlewareScriptId until
    # after /code and /publish succeed (covers new scripts, retried failed deploys, and existing scripts).
    refreshed = client.req("GET", f"/compute/script/{script_id}")
    linked = refreshed.get("LinkedPullZones") or []
    pz_id = args.pull_zone_id or (int(linked[0]["Id"]) if linked else None)
    if pz_id:
        configure_blossom_pull_zone(
            client,
            pz_id,
            middleware_script_id=None,
        )
        pz = client.req("GET", f"/pullzone/{pz_id}")
        hosts = [h["Value"] for h in pz.get("Hostnames") or []]
        print(f"Configured Pull Zone id={pz_id} hostnames={hosts}")

    client.req("POST", f"/compute/script/{script_id}/code", {"Code": code})
    client.req("POST", f"/compute/script/{script_id}/publish", {"Note": f"deploy {args.name}"})
    print(f"Published script id={script_id}")

    if args.mode == "middleware" and pz_id:
        client.req("POST", f"/pullzone/{pz_id}", {"MiddlewareScriptId": script_id})
        print(f"Attached published middleware script id={script_id} to Pull Zone id={pz_id}")
    elif created and not pz_id:
        refreshed_after = client.req("GET", f"/compute/script/{script_id}")
        linked_after = refreshed_after.get("LinkedPullZones") or []
        if linked_after:
            pz_id = int(linked_after[0]["Id"])
            configure_blossom_pull_zone(
                client,
                pz_id,
                middleware_script_id=script_id if args.mode == "middleware" else None,
            )
            pz = client.req("GET", f"/pullzone/{pz_id}")
            hosts = [h["Value"] for h in pz.get("Hostnames") or []]
            print(f"Configured Pull Zone id={pz_id} hostnames={hosts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
