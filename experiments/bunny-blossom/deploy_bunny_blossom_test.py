import unittest
from unittest.mock import Mock

from deploy_bunny_blossom import configure_blossom_pull_zone, create_passthrough_zone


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
