"""Pinned source/control adapters; no network or account data."""
import hashlib
import io
from pathlib import Path
import sys
import unittest
from urllib.error import HTTPError
from unittest.mock import Mock
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from publish_bunny_media import S3Source, FastlyCatalog, BunnyAdmin, GCSProducer, APIRefused, PublicationUncertain
from sync_b2_originals import ControlAPIError

PARENT = 'a' * 64

class HTTP:
    def __init__(self, result):
        self.result = result
        self.calls = []
    def request(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result

class Body(io.BytesIO):
    closed_by_adapter = False
    def close(self):
        self.closed_by_adapter = True
        super().close()

class S3:
    def __init__(self):
        self.body = Body(b'abc')
        self.version = 'immutable-version'
        self.calls = []
    def head_object(self, **kwargs):
        self.calls.append(('HEAD', kwargs))
        return {'ContentLength': 3, 'VersionId': self.version}
    def get_object(self, **kwargs):
        self.calls.append(('GET', kwargs))
        return {'ContentLength': 3, 'VersionId': self.version, 'Body': self.body}

class AdapterTests(unittest.TestCase):
    def test_source_pins_provider_version_and_closes_body(self):
        client = S3()
        source = S3Source('fixture-bucket', client)
        identity = source.head(PARENT)
        self.assertEqual(identity['version'], 'immutable-version')
        self.assertEqual(source.read(PARENT, identity), b'abc')
        self.assertTrue(client.body.closed_by_adapter)
        self.assertEqual(client.calls[2][1]['VersionId'], 'immutable-version')

    def test_source_rejects_changed_or_absent_versions(self):
        client = S3()
        source = S3Source('fixture-bucket', client)
        identity = source.head(PARENT)
        client.version = 'new-current-version'
        with self.assertRaises(ValueError):
            source.read(PARENT, identity)
        client.version = 'null'
        with self.assertRaises(ValueError):
            source.head(PARENT)

    def test_catalog_pages_only_exact_metadata_keys_and_preserves_cursor(self):
        http = HTTP({'data': ['blob:' + PARENT, 'blob:stats'], 'meta': {'next_cursor': 'next'}})
        catalog = FastlyCatalog('fixture-store', 'fixture-token', http=http)
        self.assertEqual(catalog.page('before', 100), ([PARENT], 'next'))
        url = http.calls[0][0][0]
        self.assertIn('prefix=blob', url)
        self.assertIn('cursor=before', url)
        self.assertNotIn('fixture-token', url)
        http.result = {'data': ['not-the-prefix'], 'meta': {}}
        with self.assertRaises(ValueError):
            catalog.page(None, 100)

    def test_expired_cursor_restarts_discovery_without_discarding_committed_work(self):
        http = HTTP({'data': ['blob:' + PARENT], 'meta': {}})
        request = http.request
        def expired(*args, **kwargs):
            if not http.calls:
                http.calls.append((args, kwargs))
                raise ControlAPIError(400)
            return request(*args, **kwargs)
        http.request = expired
        catalog = FastlyCatalog('fixture-store', 'fixture-token', http=http)
        self.assertEqual(catalog.page('expired-cursor', 100), ([PARENT], None))
        self.assertIn('cursor=expired-cursor', http.calls[0][0][0])
        self.assertNotIn('cursor=', http.calls[1][0][0])

    def test_catalog_metadata_overlays_transcode_state_with_generation_precedence(self):
        class KeyedHTTP:
            def __init__(self, responses):
                self.responses = responses
                self.calls = []
            def request(self, url, **kwargs):
                self.calls.append((url, kwargs))
                for suffix, value in self.responses.items():
                    if url.endswith(suffix):
                        return value
                return None

        base = {
            'sha256': PARENT, 'status': 'active', 'type': 'video/mp4', 'size': 100,
            'transcode_status': 'pending', 'transcode_generation': 10,
        }
        overlay = {
            'transcode_status': 'complete', 'transcode_generation': 20,
            'transcode_attempt_count': 0, 'transcode_last_attempt_at': '2026-12-14T15:00:00Z',
            'size': 250, 'dim': '720x720',
        }
        catalog = FastlyCatalog('fixture-store', 'fixture-token', http=KeyedHTTP({
            'blob%3A' + PARENT: base,
            'transcode%3Av1%3A' + PARENT: overlay,
        }))
        merged = catalog.metadata(PARENT)
        self.assertEqual(merged['transcode_status'], 'complete')
        self.assertEqual(merged['transcode_generation'], 20)
        self.assertEqual(merged['size'], 250)
        self.assertEqual(merged['dim'], '720x720')

        # Newer inline generation (e.g. rolling deploy) beats an older overlay.
        newer_base = dict(base, transcode_status='complete', transcode_generation=30)
        catalog_newer = FastlyCatalog('fixture-store', 'fixture-token', http=KeyedHTTP({
            'blob%3A' + PARENT: newer_base,
            'transcode%3Av1%3A' + PARENT: overlay,
        }))
        kept = catalog_newer.metadata(PARENT)
        self.assertEqual(kept['transcode_generation'], 30)
        self.assertEqual(kept['size'], 100)

        # Erased base (None / null) returns None without looking up the overlay.
        erased_http = KeyedHTTP({'blob%3A' + PARENT: None})
        catalog_erased = FastlyCatalog('fixture-store', 'fixture-token', http=erased_http)
        self.assertIsNone(catalog_erased.metadata(PARENT))
        self.assertEqual(len(erased_http.calls), 1)

    def test_admin_uses_only_canonical_https_and_turns_unknown_server_result_uncertain(self):
        http = HTTP({'result': 'ready'})
        api = BunnyAdmin('fixture-token', http=http)
        self.assertEqual(api.finalize({'version': 1}), {'result': 'ready'})
        self.assertEqual(http.calls[0][0][0], 'https://media.divine.video/admin/api/bunny-pilot/finalize')
        self.assertEqual(http.calls[0][1]['headers']['Authorization'], 'Bearer fixture-token')
        http.result = ControlAPIError(409)
        with self.assertRaises(APIRefused):
            api.publish({})
        http.result = ControlAPIError(502)
        with self.assertRaises(ConnectionError):
            api.publish({})

    def test_server_errors_only_report_fixed_categories_and_never_authorize_retry(self):
        for body, reason in [
            (b'{"error":"Parent gate changed or busy"}', 'gate_busy'),
            (b'{"error":"Bunny worker response unverified"}', 'worker_response'),
            (b'{"error":"private fixture detail"}', 'other'),
            (b'{"error":"other","error":"Parent gate changed or busy"}', 'other'),
            (b'{"error":"Parent gate changed or busy","detail":"private"}', 'other'),
            (b'{"error":[]}', 'other'),
            (b'{"error":"Parent gate changed or busy"}' + b' ' * 1024, 'other'),
            (b'<html>gateway failure</html>', 'other'),
        ]:
            for op in ['publish', 'finalize']:
                with self.subTest(reason=reason, op=op):
                    api = BunnyAdmin('fixture-token')
                    stream = io.BytesIO(body)
                    failure = HTTPError('https://fixture.invalid/', 502, 'failure', {}, stream)
                    api.http.opener.open = Mock(side_effect=failure)
                    with self.assertRaises(PublicationUncertain) as caught:
                        getattr(api, op)({})
                    self.assertEqual(caught.exception.counter, f'uncertain_{op}_{reason}')
                    self.assertEqual(str(caught.exception), 'publication outcome uncertain')
                    self.assertTrue(stream.closed)
                    api.http.opener.open.assert_called_once()

    def test_any_existing_producer_claim_blocks_snapshot(self):
        class Bucket:
            claim = None
            def get_blob(self, key, **kwargs):
                self.key = key
                return self.claim
        class Client:
            handle = Bucket()
            def bucket(self, name):
                return self.handle
        client = Client()
        producer = GCSProducer('fixture-bucket', client)
        self.assertTrue(producer.idle(PARENT))
        self.assertEqual(client.handle.key, '.internal/hls-claims/' + PARENT)
        client.handle.claim = object()
        self.assertFalse(producer.idle(PARENT))

if __name__ == '__main__':
    unittest.main()
