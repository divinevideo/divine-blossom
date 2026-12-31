import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

import deploy_bunny_blossom
from deploy_bunny_blossom import (
    REQUIRED_BASE_BINDINGS,
    audit_bindings,
    audit_pull_zone,
    audit_script,
    configure_blossom_pull_zone,
    create_passthrough_zone,
    desired_blossom_edge_rules,
)


class PassthroughZoneTest(unittest.TestCase):
    def test_creates_unlinked_volume_zone_with_cache_disabled(self):
        client = self.client()

        zone = create_passthrough_zone(
            client, "media-test", "https://blossom-origin.example.net", "media.example.net"
        )

        self.assertEqual(zone["Id"], 42)
        method, path, config = client.req.call_args_list[0].args
        self.assertEqual((method, path), ("POST", "/pullzone"))
        self.assertEqual(config["Type"], 1)
        self.assertEqual(config["CacheControlMaxAgeOverride"], 0)
        self.assertFalse(config["OriginRetry5XXResponses"])
        self.assertFalse(config["UseStaleWhileUpdating"])
        self.assertTrue(config["VerifyOriginSSL"])
        self.assertNotIn("EdgeScriptId", config)
        self.assertNotIn("MiddlewareScriptId", config)
        self.assertEqual(
            [(rule["ActionType"], rule["ActionParameter1"], rule["ActionParameter2"])
             for rule in zone["EdgeRules"]],
            [(6, "X-Original-Host", "media.example.net"), (5, "Cache-Control", "private, no-store")],
        )

    def test_rejects_zone_if_bunny_ignores_cache_configuration(self):
        client = self.client(CacheControlMaxAgeOverride=-1)
        with self.assertRaisesRegex(RuntimeError, "did not retain"):
            create_passthrough_zone(
                client, "media-test", "https://blossom-origin.example.net", "media.example.net"
            )

    def test_rejects_canonical_host_as_origin_before_calling_bunny(self):
        client = Mock()
        with self.assertRaises(ValueError):
            create_passthrough_zone(
                client, "media-test", "https://media.example.net", "media.example.net"
            )
        client.req.assert_not_called()

    def test_links_middleware_as_a_hook_and_keeps_the_existing_origin(self):
        client = self.client()

        configure_blossom_pull_zone(client, 42, middleware_script_id=17)

        pz_updates = [
            call.args for call in client.req.call_args_list
            if call.args[:2] == ("POST", "/pullzone/42")
        ]
        self.assertEqual(len(pz_updates), 1)
        method, path, config = pz_updates[0]
        self.assertEqual((method, path), ("POST", "/pullzone/42"))
        self.assertEqual(config["MiddlewareScriptId"], 17)
        self.assertNotIn("EdgeScriptId", config)
        # Never apply a blanket cache override; preserve origin per-object Cache-Control.
        self.assertEqual(config["CacheControlMaxAgeOverride"], -1)
        self.assertEqual(config["CacheControlPublicMaxAgeOverride"], -1)
        self.assertTrue(config["VerifyOriginSSL"])
        self.assertTrue(config["EnableCacheSlice"])
        self.assertFalse(config["CacheErrorResponses"])
        self.assertFalse(config["EnableRequestCoalescing"])
        for ext in ("mp4", "m3u8", "ts", "vtt", "m4a"):
            self.assertIn(ext, config["AccessControlOriginHeaderExtensions"])

        # Every OverrideCacheTime=0 rule must have a paired SetResponseHeader private, no-store rule
        # and all 12 rules must be upserted BEFORE the Pull Zone settings / middleware attach POST.
        add_indices = [
            i for i, call in enumerate(client.req.call_args_list)
            if call.args[:2] == ("POST", "/pullzone/42/edgerules/addOrUpdate")
        ]
        pz_post_index = next(
            i for i, call in enumerate(client.req.call_args_list)
            if call.args[:2] == ("POST", "/pullzone/42")
        )
        self.assertTrue(pz_post_index > max(add_indices))
        added_rules = [client.req.call_args_list[i].args[2] for i in add_indices]
        bypass_rules = [r for r in added_rules if r["ActionType"] == 3 and r["ActionParameter1"] == "0"]
        nostore_rules = [
            r
            for r in added_rules
            if r["ActionType"] == 5
            and r["ActionParameter1"] == "Cache-Control"
            and r["ActionParameter2"] == "private, no-store"
        ]
        self.assertEqual(len(bypass_rules), 6)
        self.assertEqual(len(nostore_rules), 6)
        self.assertEqual(
            [r["Triggers"] for r in bypass_rules],
            [r["Triggers"] for r in nostore_rules],
        )

    def test_reconciles_existing_blossom_rules_in_place_before_deleting_stale_ones(self):
        desired = desired_blossom_edge_rules()
        first_rule = desired[0]
        live_rules = [
            {**first_rule, "Guid": "guid-keep-1"},
            {**first_rule, "Guid": "guid-dup-1"},
            {"Guid": "guid-stale", "Description": "blossom: obsolete rule", "Enabled": True},
            {"Guid": "guid-custom", "Description": "custom: preserve prod header", "Enabled": True},
        ]
        calls: list[tuple[str, str, dict | None]] = []
        next_guid = 100

        def fake_req(method, path, body=None):
            nonlocal next_guid
            calls.append((method, path, body))
            if method == "GET" and path == "/pullzone/42":
                return {"Id": 42, "EdgeRules": list(live_rules)}
            if method == "POST" and path == "/pullzone/42/edgerules/addOrUpdate":
                if "Guid" in body:
                    for idx, r in enumerate(live_rules):
                        if r.get("Guid") == body["Guid"]:
                            live_rules[idx] = dict(body)
                            break
                else:
                    next_guid += 1
                    live_rules.append({**body, "Guid": f"guid-new-{next_guid}"})
                return None
            if method == "DELETE" and path.startswith("/pullzone/42/edgerules/"):
                guid = path.rsplit("/", 1)[-1]
                live_rules[:] = [r for r in live_rules if r.get("Guid") != guid]
                return None
            return None

        client = Mock(req=Mock(side_effect=fake_req))
        configure_blossom_pull_zone(client, 42)

        add_indices = [
            i for i, (m, p, _) in enumerate(calls)
            if (m, p) == ("POST", "/pullzone/42/edgerules/addOrUpdate")
        ]
        del_calls = [
            (i, p) for i, (m, p, _) in enumerate(calls)
            if m == "DELETE"
        ]
        pz_post_indices = [
            i for i, (m, p, _) in enumerate(calls)
            if (m, p) == ("POST", "/pullzone/42")
        ]
        # All 12 desired rules must be upserted & verified BEFORE any stale/duplicate rule is deleted
        # and BEFORE Pull Zone settings are updated.
        self.assertEqual(len(add_indices), 12)
        self.assertTrue(all(di > max(add_indices) for di, _ in del_calls))
        self.assertTrue(all(pi > max(di for di, _ in del_calls) for pi in pz_post_indices))
        # The matched existing rule must be updated in place via its Guid.
        first_upsert = calls[add_indices[0]][2]
        self.assertEqual(first_upsert["Guid"], "guid-keep-1")
        # Stale and duplicate blossom: rules are deleted; custom non-blossom rules are untouched.
        deleted_paths = {p for _, p in del_calls}
        self.assertEqual(
            deleted_paths,
            {
                "/pullzone/42/edgerules/guid-dup-1",
                "/pullzone/42/edgerules/guid-stale",
            },
        )

        # If Bunny fails to retain a desired Edge Rule, fail closed without deleting existing rules.
        broken_calls: list[tuple[str, str]] = []
        broken_client = Mock(
            req=Mock(
                side_effect=lambda m, p, b=None: (
                    broken_calls.append((m, p)),
                    {"Id": 42, "EdgeRules": [{"Guid": "guid-stale", "Description": "blossom: old", "Enabled": True}]}
                    if m == "GET"
                    else None,
                )[1]
            )
        )
        with self.assertRaisesRegex(RuntimeError, "did not retain Edge Rule"):
            configure_blossom_pull_zone(broken_client, 42)
        self.assertFalse(any(m == "DELETE" for m, _ in broken_calls))

        # Reversed readback order and drifted ExtraActions on matches[0]: only ONE verified matching
        # Guid per desired rule is kept, and the drifted/duplicate Guid is deleted.
        drifted_first = {**first_rule, "Guid": "guid-drifted", "ExtraActions": [{"ActionType": 5}]}
        clean_second = {**first_rule, "Guid": "guid-clean"}
        rev_rules = [drifted_first, clean_second] + [
            {**r, "Guid": f"guid-ok-{i}"} for i, r in enumerate(desired[1:], start=1)
        ]
        rev_deleted: list[str] = []
        get_count = 0

        def rev_req(method, path, body=None):
            nonlocal get_count
            if method == "GET" and path == "/pullzone/42":
                get_count += 1
                # Reverse order on readback AND simulate guid-drifted failing to drop ExtraActions.
                return {"Id": 42, "EdgeRules": list(reversed(rev_rules)) if get_count > 1 else list(rev_rules)}
            if method == "DELETE" and path.startswith("/pullzone/42/edgerules/"):
                rev_deleted.append(path.rsplit("/", 1)[-1])
                return None
            return None

        configure_blossom_pull_zone(Mock(req=Mock(side_effect=rev_req)), 42)
        self.assertEqual(rev_deleted, ["guid-drifted"])

    def test_audit_bindings_validates_required_catalog_pairs_and_mutually_exclusive_flags(self):
        clean_prod = set(REQUIRED_BASE_BINDINGS) | {"BLOSSOM_SQL_URL", "BLOSSOM_SQL_TOKEN"}
        ok = audit_bindings(clean_prod, profile="production")
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["missing"], [])
        self.assertEqual(ok["conflicts"], [])

        # Missing core bindings and partial SQL catalog fail closed.
        missing_res = audit_bindings({"BLOSSOM_SQL_URL"}, profile="production")
        self.assertFalse(missing_res["ok"])
        self.assertIn("BLOSSOM_SQL_TOKEN", missing_res["missing"])
        self.assertIn("BLOSSOM_ADMIN_TOKEN", missing_res["missing"])

        # Dual catalog (SQL + B2 KV) is flagged as a conflict because bunny.ts silently picks B2.
        dual = clean_prod | {"BLOSSOM_KV_B2_BUCKET", "BLOSSOM_KV_B2_KEY_ID", "BLOSSOM_KV_B2_KEY"}
        dual_res = audit_bindings(dual, profile="production")
        self.assertFalse(dual_res["ok"])
        self.assertTrue(any("both" in c.lower() and "catalog" in c.lower() for c in dual_res["conflicts"]))

        # Uncovered storage (GCS or upload service) conflicts with B2-only erasure unless allowed.
        for var in ("BLOSSOM_UPLOAD_SERVICE_URL", "BLOSSOM_GCS_BUCKET"):
            extra = {var}
            if var == "BLOSSOM_GCS_BUCKET":
                extra |= {"BLOSSOM_GCS_ACCESS_KEY", "BLOSSOM_GCS_SECRET_KEY"}
            res = audit_bindings(clean_prod | extra, profile="production")
            self.assertFalse(res["ok"])
            self.assertTrue(any(var in c for c in res["conflicts"]))

            allowed = audit_bindings(
                clean_prod | extra, profile="production", allow_uncovered_storage=True
            )
            self.assertTrue(allowed["ok"])
            self.assertTrue(any(var in w for w in allowed["warnings"]))

            strict_erasure = audit_bindings(
                clean_prod | extra, profile="b2-erasure", allow_uncovered_storage=True
            )
            self.assertFalse(strict_erasure["ok"])

        # Partial Fastly overlay and Hetzner admission fail closed.
        partial_overlay = audit_bindings(clean_prod | {"BLOSSOM_FASTLY_KV_STORE_ID"}, profile="production")
        self.assertFalse(partial_overlay["ok"])
        self.assertTrue(any("BLOSSOM_FASTLY_API_TOKEN" in c for c in partial_overlay["conflicts"]))

        partial_hetzner = audit_bindings(
            clean_prod | {"BLOSSOM_HETZNER_TRANSCODE_ENABLED"},
            profile="production",
            flag_values={"BLOSSOM_HETZNER_TRANSCODE_ENABLED": "true"},
        )
        self.assertFalse(partial_hetzner["ok"])
        self.assertTrue(any("BLOSSOM_HETZNER_TRANSCODE_URL" in c for c in partial_hetzner["conflicts"]))

        # Fixture / SPIKE_* legacy bindings conflict in production.
        fixture_res = audit_bindings(clean_prod | {"SPIKE_FIXTURE_SHA256"}, profile="production")
        self.assertFalse(fixture_res["ok"])
        self.assertTrue(any("SPIKE_FIXTURE_SHA256" in c for c in fixture_res["conflicts"]))

        # Shadow profile requires Fastly KV overlay and fails closed when shadow-unsafe flags are
        # bound without verifiable safe values (both explicit bad values and opaque live secrets).
        shadow_bad = audit_bindings(
            clean_prod
            | {
                "BLOSSOM_FASTLY_KV_STORE_ID",
                "BLOSSOM_FASTLY_API_TOKEN",
                "BLOSSOM_WRITES_ENABLED",
                "BLOSSOM_FASTLY_KV_BACKFILL_ON_READ",
            },
            profile="shadow",
            flag_values={
                "BLOSSOM_WRITES_ENABLED": "true",
                "BLOSSOM_FASTLY_KV_BACKFILL_ON_READ": "true",
            },
        )
        self.assertFalse(shadow_bad["ok"])
        self.assertTrue(any("BLOSSOM_WRITES_ENABLED" in c for c in shadow_bad["conflicts"]))
        self.assertTrue(any("BLOSSOM_FASTLY_KV_BACKFILL_ON_READ" in c for c in shadow_bad["conflicts"]))

        shadow_opaque = audit_bindings(
            clean_prod
            | {
                "BLOSSOM_FASTLY_KV_STORE_ID",
                "BLOSSOM_FASTLY_API_TOKEN",
                "BLOSSOM_WRITES_ENABLED",
                "BLOSSOM_FASTLY_KV_READ_QUARANTINE",
            },
            profile="shadow",
        )
        self.assertFalse(shadow_opaque["ok"])
        self.assertTrue(any("BLOSSOM_WRITES_ENABLED" in c for c in shadow_opaque["conflicts"]))
        self.assertTrue(any("BLOSSOM_FASTLY_KV_READ_QUARANTINE" in c for c in shadow_opaque["conflicts"]))

        shadow_clean = audit_bindings(
            clean_prod | {"BLOSSOM_FASTLY_KV_STORE_ID", "BLOSSOM_FASTLY_API_TOKEN"},
            profile="shadow",
        )
        self.assertTrue(shadow_clean["ok"])

        # b2-erasure profile with Fastly KV overlay requires VANISH_IMPORT_VERIFIED and
        # READ_QUARANTINE=false so POST /admin/api/vanish does not fail closed with HTTP 503.
        erasure_unverified = audit_bindings(
            clean_prod | {"BLOSSOM_FASTLY_KV_STORE_ID", "BLOSSOM_FASTLY_API_TOKEN"},
            profile="b2-erasure",
        )
        self.assertFalse(erasure_unverified["ok"])
        self.assertTrue(
            any("BLOSSOM_FASTLY_KV_VANISH_IMPORT_VERIFIED" in c for c in erasure_unverified["conflicts"])
        )
        self.assertTrue(
            any("BLOSSOM_FASTLY_KV_READ_QUARANTINE" in c for c in erasure_unverified["conflicts"])
        )

        erasure_verified = audit_bindings(
            clean_prod
            | {
                "BLOSSOM_FASTLY_KV_STORE_ID",
                "BLOSSOM_FASTLY_API_TOKEN",
                "BLOSSOM_FASTLY_KV_VANISH_IMPORT_VERIFIED",
                "BLOSSOM_FASTLY_KV_READ_QUARANTINE",
            },
            profile="b2-erasure",
            flag_values={
                "BLOSSOM_FASTLY_KV_VANISH_IMPORT_VERIFIED": "true",
                "BLOSSOM_FASTLY_KV_READ_QUARANTINE": "false",
            },
        )
        self.assertTrue(erasure_verified["ok"])

        # Case-sensitive boolean values in b2-erasure must match bunny.ts (exact "true" / "false").
        for bad_flags in (
            {"BLOSSOM_FASTLY_KV_VANISH_IMPORT_VERIFIED": "1", "BLOSSOM_FASTLY_KV_READ_QUARANTINE": "false"},
            {"BLOSSOM_FASTLY_KV_VANISH_IMPORT_VERIFIED": "TRUE", "BLOSSOM_FASTLY_KV_READ_QUARANTINE": "false"},
            {"BLOSSOM_FASTLY_KV_VANISH_IMPORT_VERIFIED": "true", "BLOSSOM_FASTLY_KV_READ_QUARANTINE": "FALSE"},
        ):
            bad_erasure = audit_bindings(
                clean_prod
                | {
                    "BLOSSOM_FASTLY_KV_STORE_ID",
                    "BLOSSOM_FASTLY_API_TOKEN",
                    "BLOSSOM_FASTLY_KV_VANISH_IMPORT_VERIFIED",
                    "BLOSSOM_FASTLY_KV_READ_QUARANTINE",
                },
                profile="b2-erasure",
                flag_values=bad_flags,
            )
            self.assertFalse(bad_erasure["ok"], bad_flags)

        # Live opaque b2-erasure bindings emit warnings (not false-clean silence).
        erasure_opaque = audit_bindings(
            clean_prod
            | {
                "BLOSSOM_FASTLY_KV_STORE_ID",
                "BLOSSOM_FASTLY_API_TOKEN",
                "BLOSSOM_FASTLY_KV_VANISH_IMPORT_VERIFIED",
                "BLOSSOM_FASTLY_KV_READ_QUARANTINE",
            },
            profile="b2-erasure",
        )
        self.assertTrue(erasure_opaque["ok"])
        self.assertTrue(
            any("BLOSSOM_FASTLY_KV_VANISH_IMPORT_VERIFIED" in w for w in erasure_opaque["warnings"])
        )
        self.assertTrue(
            any("BLOSSOM_FASTLY_KV_READ_QUARANTINE" in w for w in erasure_opaque["warnings"])
        )

        # BLOSSOM_CACHE_PENDING_PUBLIC produces a warning unless explicitly false.
        pending_warn = audit_bindings(
            clean_prod | {"BLOSSOM_CACHE_PENDING_PUBLIC"}, profile="production"
        )
        self.assertTrue(pending_warn["ok"])
        self.assertTrue(any("BLOSSOM_CACHE_PENDING_PUBLIC" in w for w in pending_warn["warnings"]))

    def test_audit_script_and_pull_zone_are_strictly_read_only_and_never_expose_values(self):
        secret_canary = "SUPER_SECRET_CANARY_VALUE_99999"
        bound = sorted(set(REQUIRED_BASE_BINDINGS) | {"BLOSSOM_SQL_URL", "BLOSSOM_SQL_TOKEN"})
        desired = desired_blossom_edge_rules()
        methods_seen: list[str] = []

        def fake_req(method, path, body=None):
            methods_seen.append(method)
            self.assertEqual(method, "GET")
            if path == "/compute/script?page=1&perPage=100":
                return {"Items": [{"Id": 77, "Name": "blossom-staging"}], "HasMoreItems": False}
            if path == "/compute/script/77/secrets":
                return {"Secrets": [{"Id": i, "Name": name, "Secret": secret_canary} for i, name in enumerate(bound)]}
            if path == "/compute/script/77":
                return {"Id": 77, "Name": "blossom-staging", "LinkedPullZones": [{"Id": 99}]}
            if path == "/pullzone/99":
                return {
                    "Id": 99,
                    **deploy_bunny_blossom.DESIRED_PULL_ZONE_SETTINGS,
                    "EnableOriginShield": True,  # intentional drift
                    "EdgeRules": [
                        {**r, "Guid": f"g-{i}"} for i, r in enumerate(desired[:-1])
                    ] + [{"Guid": "custom-1", "Description": "custom: prod header", "Enabled": True}],
                }
            raise AssertionError((method, path))

        client = Mock(req=Mock(side_effect=fake_req))
        script_report = audit_script(client, "blossom-staging", profile="production")
        self.assertTrue(script_report["ok"])
        self.assertNotIn(secret_canary, json.dumps(script_report))

        pz_report = audit_pull_zone(client, 99)
        self.assertFalse(pz_report["ok"])
        self.assertEqual([d["setting"] for d in pz_report["setting_drifts"]], ["EnableOriginShield"])
        self.assertEqual(pz_report["missing_rules"], [desired[-1]["Description"]])
        self.assertEqual(pz_report["unmanaged_rule_count"], 1)
        self.assertTrue(all(m == "GET" for m in methods_seen))

    def test_cli_offline_env_file_audit_never_prints_secret_values(self):
        secret_canary = "TOP_SECRET_OFFLINE_VALUE_12345"
        env_map = {k: f"https://example.invalid/{k}" for k in REQUIRED_BASE_BINDINGS if k.endswith(("_URL", "_ORIGIN", "_HOSTS", "_REGION", "_BUCKET", "_BUCKET_ID"))}
        secret_map = {k: secret_canary for k in REQUIRED_BASE_BINDINGS if k not in env_map}
        env_map["BLOSSOM_SQL_URL"] = "https://sql.example.invalid"
        secret_map["BLOSSOM_SQL_TOKEN"] = secret_canary

        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / "prod.json"
            env_path.write_text(json.dumps({"env": env_map, "secrets": secret_map}))
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = deploy_bunny_blossom.main(["--audit", "--env-file", str(env_path)])
            output = buf.getvalue()
            self.assertEqual(rc, 0)
            self.assertNotIn(secret_canary, output)
            parsed = json.loads(output)
            self.assertTrue(parsed["ok"])

            # Blank placeholder values in --env-file are treated as missing bindings (exit 1).
            secret_map["BLOSSOM_ADMIN_TOKEN"] = "   "
            env_path.write_text(json.dumps({"env": env_map, "secrets": secret_map}))
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = deploy_bunny_blossom.main(["--audit", "--env-file", str(env_path)])
            self.assertEqual(rc2, 1)
            parsed2 = json.loads(buf2.getvalue())
            self.assertFalse(parsed2["ok"])
            self.assertIn("BLOSSOM_ADMIN_TOKEN", parsed2["env_file"]["missing"])

    def test_audit_pull_zone_detects_drifted_and_duplicate_blossom_rules(self):
        desired = desired_blossom_edge_rules()
        drifted = {**desired[0], "Guid": "g-0", "Enabled": False}
        dup = {**desired[1], "Guid": "g-1-dup"}
        rules = [drifted, {**desired[1], "Guid": "g-1"}, dup] + [
            {**r, "Guid": f"g-{i}"} for i, r in enumerate(desired[2:], start=2)
        ] + [{"Guid": "g-extra", "Description": "blossom: leftover", "Enabled": True}]
        client = Mock(
            req=Mock(return_value={"Id": 55, **deploy_bunny_blossom.DESIRED_PULL_ZONE_SETTINGS, "EdgeRules": rules})
        )
        rep = audit_pull_zone(client, 55)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["setting_drifts"], [])
        self.assertEqual(rep["missing_rules"], [])
        self.assertEqual(rep["drifted_rules"], [desired[0]["Description"]])
        self.assertEqual(rep["duplicate_blossom_rules"], [desired[1]["Description"]])
        self.assertEqual(rep["extra_blossom_rules"], ["blossom: leftover"])

        # Extra manual actions or non-empty ActionParameter3 also count as rule drift.
        extra_action_rules = [
            {**desired[0], "Guid": "g-0", "ExtraActions": [{"ActionType": 5}]},
        ] + [{**r, "Guid": f"g-{i}"} for i, r in enumerate(desired[1:], start=1)]
        client2 = Mock(
            req=Mock(return_value={"Id": 55, **deploy_bunny_blossom.DESIRED_PULL_ZONE_SETTINGS, "EdgeRules": extra_action_rules})
        )
        rep2 = audit_pull_zone(client2, 55)
        self.assertFalse(rep2["ok"])
        self.assertEqual(rep2["drifted_rules"], [desired[0]["Description"]])

    def test_cli_validation_and_env_file_override_edges(self):
        # Audit-only flags without --audit must fail instead of silently deploying.
        for bad_args in (
            ["--name", "blossom", "--profile", "b2-erasure"],
            ["--name", "blossom", "--allow-uncovered-storage"],
            ["--audit", "--mode", "passthrough", "--name", "blossom"],
            ["--audit"],
            ["--audit", "--pull-zone-id", "0"],
            ["--audit", "--pull-zone-id", "-5"],
        ):
            with self.subTest(args=bad_args), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
                deploy_bunny_blossom.main(bad_args)
            self.assertEqual(ctx.exception.code, 2)

        # Blank override in secrets removes an earlier non-empty key in env; non-string fails.
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "override.json"
            p.write_text(json.dumps({
                "env": {"BLOSSOM_ADMIN_TOKEN": "nonempty", "BLOSSOM_WRITES_ENABLED": "true"},
                "secrets": {"BLOSSOM_ADMIN_TOKEN": "  ", "BLOSSOM_WRITES_ENABLED": ""},
            }))
            bound, flags = deploy_bunny_blossom._load_env_file_for_audit(p)
            self.assertNotIn("BLOSSOM_ADMIN_TOKEN", bound)
            self.assertNotIn("BLOSSOM_WRITES_ENABLED", bound)
            self.assertEqual(flags, {})

            p_bad = Path(tmp) / "nonstring.json"
            p_bad.write_text(json.dumps({"env": {"BLOSSOM_WRITES_ENABLED": True}, "secrets": {}}))
            with self.assertRaisesRegex(ValueError, "must be a string"):
                deploy_bunny_blossom._load_env_file_for_audit(p_bad)

            p_list = Path(tmp) / "badsection.json"
            p_list.write_text(json.dumps({"env": [], "secrets": {}}))
            with self.assertRaisesRegex(ValueError, "must be a JSON object"):
                deploy_bunny_blossom._load_env_file_for_audit(p_list)

    def test_find_script_paginates_and_rejects_malformed_dict_responses(self):
        pages = [
            {"Items": [{"Id": 1, "Name": "other"}], "HasMoreItems": True},
            {"Items": [{"Id": 2, "Name": "target-script"}], "HasMoreItems": False},
        ]
        client = Mock(req=Mock(side_effect=pages))
        found = deploy_bunny_blossom.find_script(client, "target-script")
        self.assertEqual(found, {"Id": 2, "Name": "target-script"})
        self.assertEqual(
            [c.args for c in client.req.call_args_list],
            [
                ("GET", "/compute/script?page=1&perPage=100"),
                ("GET", "/compute/script?page=2&perPage=100"),
            ],
        )

        # Empty Items with HasMoreItems=True stops cleanly without looping.
        empty_more = Mock(req=Mock(return_value={"Items": [], "HasMoreItems": True}))
        self.assertIsNone(deploy_bunny_blossom.find_script(empty_more, "missing"))
        self.assertEqual(empty_more.req.call_count, 1)

        bad_client = Mock(req=Mock(return_value={"Error": "unexpected"}))
        with self.assertRaisesRegex(RuntimeError, "missing Items"):
            deploy_bunny_blossom.find_script(bad_client, "target-script")

    def test_new_and_existing_middleware_deploys_publish_before_attaching_to_pull_zone(self):
        for existing_script in (False, True):
            with self.subTest(existing_script=existing_script):
                calls: list[tuple[str, str, dict | None]] = []
                zone = {"Id": 42, "Hostnames": [{"Value": "media.example.net"}], "EdgeRules": []}
                next_guid = 0

                def fake_req(method, path, body=None):
                    nonlocal next_guid
                    calls.append((method, path, body))
                    if method == "GET" and path.startswith("/compute/script?page="):
                        return {
                            "Items": [{"Id": 88, "Name": "blossom-mw"}] if existing_script else [],
                            "HasMoreItems": False,
                        }
                    if method == "POST" and path == "/compute/script":
                        return {"Id": 88}
                    if method == "GET" and path == "/compute/script/88":
                        return {"Id": 88, "LinkedPullZones": []}
                    if method == "GET" and path == "/pullzone/42":
                        return {
                            "Id": 42,
                            "Hostnames": zone["Hostnames"],
                            "EdgeRules": list(zone["EdgeRules"]),
                        }
                    if method == "POST" and path == "/pullzone/42/edgerules/addOrUpdate":
                        next_guid += 1
                        zone["EdgeRules"].append({**body, "Guid": f"g-{next_guid}"})
                        return None
                    return None

                fake_client = Mock(req=Mock(side_effect=fake_req))

                def fake_bundle(cmd, cwd, check):
                    out_path = Path(cmd[cmd.index("-o") + 1])
                    out_path.write_text("// synthetic bundle\n")

                with redirect_stdout(io.StringIO()), \
                        patch.object(deploy_bunny_blossom, "load_api_key", return_value="synthetic"), \
                        patch.object(deploy_bunny_blossom, "BunnyClient", return_value=fake_client), \
                        patch.object(deploy_bunny_blossom.subprocess, "run", side_effect=fake_bundle):
                    rc = deploy_bunny_blossom.main([
                        "--name", "blossom-mw", "--mode", "middleware", "--pull-zone-id", "42",
                    ])
                self.assertEqual(rc, 0)
                publish_idx = next(
                    i for i, (m, p, _) in enumerate(calls)
                    if (m, p) == ("POST", "/compute/script/88/publish")
                )
                attach_indices = [
                    i for i, (m, p, b) in enumerate(calls)
                    if (m, p) == ("POST", "/pullzone/42")
                    and isinstance(b, dict)
                    and b.get("MiddlewareScriptId") == 88
                ]
                self.assertEqual(len(attach_indices), 1)
                self.assertGreater(attach_indices[0], publish_idx)

    def test_audit_pull_zone_flags_unmanaged_rules_that_override_bypass_or_cache_control(self):
        desired = desired_blossom_edge_rules()
        blossom_rules = [
            {**r, "Guid": f"g-{i}", "OrderIndex": 10 + i} for i, r in enumerate(desired)
        ]
        # Conflicting custom rules: OverrideCacheTime before blossom:, equal-OrderIndex tie,
        # Cache-Control after blossom:, and browser-cache override (ActionType 16).
        conflicting_rules = [
            {
                "Guid": "custom-cache",
                "Description": "custom: force cache",
                "Enabled": True,
                "OrderIndex": 1,
                "ActionType": 3,
                "ActionParameter1": "86400",
            },
            *blossom_rules,
            {
                "Guid": "custom-tie",
                "Description": "custom: equal-order override",
                "Enabled": True,
                "OrderIndex": 20,
                "ActionType": 3,
                "ActionParameter1": "86400",
            },
            {
                "Guid": "custom-hdr",
                "Description": "custom: public header",
                "Enabled": True,
                "OrderIndex": 99,
                "ActionType": 5,
                "ActionParameter1": "Cache-Control",
                "ActionParameter2": "public, max-age=300",
            },
            {
                "Guid": "custom-browser-cache",
                "Description": "custom: browser cache override",
                "Enabled": True,
                "OrderIndex": 5,
                "ActionType": 16,
                "ActionParameter1": "3600",
            },
        ]
        client = Mock(
            req=Mock(return_value={
                "Id": 55,
                **deploy_bunny_blossom.DESIRED_PULL_ZONE_SETTINGS,
                "EdgeRules": conflicting_rules,
            })
        )
        rep = audit_pull_zone(client, 55)
        self.assertFalse(rep["ok"])
        self.assertEqual(len(rep["conflicting_unmanaged_rules"]), 4)
        for name in (
            "custom: force cache",
            "custom: equal-order override",
            "custom: public header",
            "custom: browser cache override",
        ):
            self.assertTrue(any(name in msg for msg in rep["conflicting_unmanaged_rules"]))

        # Safe ordering (Cache-Control before blossom:, OverrideCacheTime after blossom:) and disabled rules pass.
        safe_rules = [
            {
                "Guid": "custom-hdr-before",
                "Description": "custom: default header",
                "Enabled": True,
                "OrderIndex": 5,
                "ActionType": 5,
                "ActionParameter1": "Cache-Control",
                "ActionParameter2": "public, max-age=300",
            },
            {
                "Guid": "custom-disabled",
                "Description": "custom: disabled override",
                "Enabled": False,
                "OrderIndex": 1,
                "ActionType": 3,
                "ActionParameter1": "86400",
            },
            *blossom_rules,
            {
                "Guid": "custom-cache-after",
                "Description": "custom: fallback cache",
                "Enabled": True,
                "OrderIndex": 50,
                "ActionType": 3,
                "ActionParameter1": "86400",
            },
        ]
        client_safe = Mock(
            req=Mock(return_value={
                "Id": 55,
                **deploy_bunny_blossom.DESIRED_PULL_ZONE_SETTINGS,
                "EdgeRules": safe_rules,
            })
        )
        rep_safe = audit_pull_zone(client_safe, 55)
        self.assertTrue(rep_safe["ok"])
        self.assertEqual(rep_safe["conflicting_unmanaged_rules"], [])

    def test_normalize_triggers_rejects_non_list_pattern_matches(self):
        self.assertIsNone(deploy_bunny_blossom._normalize_triggers([{"Type": 0, "PatternMatches": "*"}]))
        self.assertIsNone(deploy_bunny_blossom._normalize_triggers([{"Type": 0, "PatternMatches": 123}]))
        self.assertEqual(
            deploy_bunny_blossom._normalize_triggers([{"Type": 0, "PatternMatches": None}]),
            [{"Type": 0, "PatternMatchingType": None, "Parameter1": "", "PatternMatches": []}],
        )

        desired = desired_blossom_edge_rules()
        malformed_rules = [
            {**r, "Guid": f"g-{i}"} for i, r in enumerate(desired)
        ]
        malformed_rules[0] = {
            **malformed_rules[0],
            "Triggers": [{"Type": 1, "PatternMatchingType": 0, "Parameter1": "Authorization", "PatternMatches": "*"}],
        }
        client = Mock(
            req=Mock(return_value={
                "Id": 55,
                **deploy_bunny_blossom.DESIRED_PULL_ZONE_SETTINGS,
                "EdgeRules": malformed_rules,
            })
        )
        rep = audit_pull_zone(client, 55)
        self.assertFalse(rep["ok"])
        self.assertIn(desired[0]["Description"], rep["drifted_rules"])

    @staticmethod
    def client(**overrides):
        zone = {"Id": 42, "EdgeRules": []}

        def request(method, path, body=None):
            if method == "POST" and path == "/pullzone":
                zone.update(body)
                return {"Id": 42}
            if method == "POST" and path == "/pullzone/42":
                zone.update(body)
                return None
            if method == "POST" and path == "/pullzone/42/edgerules/addOrUpdate":
                zone["EdgeRules"].append(body)
                return None
            if method == "GET" and path == "/pullzone/42":
                return {**zone, **overrides}
            raise AssertionError((method, path))

        return Mock(req=Mock(side_effect=request))


if __name__ == "__main__":
    unittest.main()
