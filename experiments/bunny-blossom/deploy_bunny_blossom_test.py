import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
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
        client = Mock()
        client.req.return_value = {"EdgeRules": []}

        configure_blossom_pull_zone(client, 42, middleware_script_id=17)

        method, path, config = client.req.call_args_list[0].args
        self.assertEqual((method, path), ("POST", "/pullzone/42"))
        self.assertEqual(config["MiddlewareScriptId"], 17)
        self.assertNotIn("EdgeScriptId", config)
        # Never apply a blanket cache override; preserve origin per-object Cache-Control.
        self.assertEqual(config["CacheControlMaxAgeOverride"], -1)
        self.assertEqual(config["CacheControlPublicMaxAgeOverride"], -1)
        self.assertTrue(config["VerifyOriginSSL"])
        self.assertTrue(config["EnableCacheSlice"])
        self.assertFalse(config["CacheErrorResponses"])
        for ext in ("mp4", "m3u8", "ts", "vtt", "m4a"):
            self.assertIn(ext, config["AccessControlOriginHeaderExtensions"])

        # Every OverrideCacheTime=0 rule must have a paired SetResponseHeader private, no-store rule
        # so Bunny never normalizes origin no-store into `public, max-age=0`.
        added_rules = [
            call.args[2]
            for call in client.req.call_args_list
            if call.args[:2] == ("POST", "/pullzone/42/edgerules/addOrUpdate")
        ]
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
        existing_rules = [
            {**first_rule, "Guid": "guid-keep-1"},
            {**first_rule, "Guid": "guid-dup-1"},
            {"Guid": "guid-stale", "Description": "blossom: obsolete rule", "Enabled": True},
            {"Guid": "guid-custom", "Description": "custom: preserve prod header", "Enabled": True},
        ]
        calls: list[tuple[str, str, dict | None]] = []

        def fake_req(method, path, body=None):
            calls.append((method, path, body))
            if method == "GET" and path == "/pullzone/42":
                return {"Id": 42, "EdgeRules": existing_rules}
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
        # All 12 desired rules must be upserted BEFORE any stale/duplicate rule is deleted.
        self.assertEqual(len(add_indices), 12)
        self.assertTrue(all(di > max(add_indices) for di, _ in del_calls))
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

        # Shadow profile requires Fastly KV overlay and blocks writes/backfill-on-read.
        shadow_bad = audit_bindings(
            clean_prod | {"BLOSSOM_FASTLY_KV_STORE_ID", "BLOSSOM_FASTLY_API_TOKEN"},
            profile="shadow",
            flag_values={
                "BLOSSOM_WRITES_ENABLED": "true",
                "BLOSSOM_FASTLY_KV_BACKFILL_ON_READ": "true",
            },
        )
        self.assertFalse(shadow_bad["ok"])
        self.assertTrue(any("BLOSSOM_WRITES_ENABLED" in c for c in shadow_bad["conflicts"]))
        self.assertTrue(any("BLOSSOM_FASTLY_KV_BACKFILL_ON_READ" in c for c in shadow_bad["conflicts"]))

    def test_audit_script_and_pull_zone_are_strictly_read_only_and_never_expose_values(self):
        secret_canary = "SUPER_SECRET_CANARY_VALUE_99999"
        bound = sorted(set(REQUIRED_BASE_BINDINGS) | {"BLOSSOM_SQL_URL", "BLOSSOM_SQL_TOKEN"})
        desired = desired_blossom_edge_rules()
        methods_seen: list[str] = []

        def fake_req(method, path, body=None):
            methods_seen.append(method)
            self.assertEqual(method, "GET")
            if path == "/compute/script":
                return {"Items": [{"Id": 77, "Name": "blossom-staging"}]}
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

    @staticmethod
    def client(**overrides):
        zone = {"Id": 42, "EdgeRules": []}

        def request(method, path, body=None):
            if method == "POST" and path == "/pullzone":
                zone.update(body)
                return {"Id": 42}
            if method == "POST" and path == "/pullzone/42/edgerules/addOrUpdate":
                zone["EdgeRules"].append(body)
                return None
            if method == "GET" and path == "/pullzone/42":
                return {**zone, **overrides}
            raise AssertionError((method, path))

        return Mock(req=Mock(side_effect=request))


if __name__ == "__main__":
    unittest.main()
