#!/usr/bin/env python3
"""Exercise Bunny pilot age-gating and checked eviction against loopback only."""

import hashlib
import json
import os
import shlex
import sys
import subprocess
import tempfile
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


ROOT = Path(__file__).resolve().parent.parent
HASH = 'a' * 64
B2_HOST = 'api.backblazeb2.com'
BUCKET = 'private-media-fixture'
BUCKET_ID = 'synthetic-bucket-id'
PREFIX = f'bunny-delivery/{HASH}'
CUSTOM_HOST = 'media-bunny.divine.video'
ALIAS = 'divine-media-pilot.b-cdn.net'
DELIVERY_HOST = 'media.divine.video'
DELIVERY_ALIAS = 'divine-media-cdn.b-cdn.net'
OLD_DELIVERY_HOST = 'old.divine.video'
OLD_DELIVERY_ALIAS = 'old-cdn.b-cdn.net'
FASTLY_SERVICES = {'ML7R82HKfmTaqTpHExIDVN', 'pOvEEWykEbpnylqst1KTrR'}
TEST = 'quarantine_tests::bunny_pilot_age_gate_eviction_retries'
VERSIONS = {(PREFIX, 'original-v1'), (f'{PREFIX}/720p.mp4', '720p-v1'),
            (f'{PREFIX}/720p.mp4', '720p-v2'), (f'{PREFIX}/480p.mp4', '480p-v1'),
            *((PREFIX, f'original-v{n}') for n in range(2, 6)),
            *((f'{PREFIX}/hls/{name}', 'hls-v1') for name in ('master.m3u8', 'stream_720p.m3u8',
              'stream_480p.m3u8', 'stream_720p.ts', 'stream_480p.ts'))}


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *_):
        if self.path != "/fixture/meter":
            with self.server.lock:
                self.server.meter[-1][1] += 1

    def reply(self, status, payload, generation=None):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Content-Type', 'application/json')
        if generation is not None:
            self.send_header('generation', generation)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith('/resources/stores/kv/fixture-store/keys/'):
            assert self.headers.get('Fastly-Key') == 'synthetic-policy-key'
            if '/bunny-pilot-enrolled:v1:' in self.path:
                if self.path.endswith(f':{HASH}'):
                    return self.reply(200, 1, '1')
                return self.reply(404, {})
            if self.path.endswith('/bunny-pilot-retained-hosts:v1'):
                body = f'{CUSTOM_HOST},{ALIAS}'.encode()
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.send_header('generation', '1')
                self.end_headers()
                return self.wfile.write(body)
            if self.server.with_delivery and self.path.endswith('/bunny-delivery-retained-zones:v1'):
                body = ','.join(self.server.delivery_hosts).encode()
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.send_header('generation', '1')
                self.end_headers()
                return self.wfile.write(body)
            if self.path.endswith(f'/b2-sync:v1:{HASH}'):
                return self.reply(404, {})
            if self.path.endswith(f'/refs:{HASH}'):
                return self.reply(200, ['c' * 64, 'd' * 64], '1')
            if self.path.endswith(f'/vanish_in_progress:v1:{"d" * 64}'):
                return self.reply(200, 1, '1')
            if not self.path.endswith(f'/blob:{HASH}'):
                return self.reply(404, {})
            assert self.path.endswith(f'/blob:{HASH}')
            return self.reply(200, {'sha256': HASH, 'size': 9, 'type': 'video/mp4',
                                    'uploaded': '2026-01-01T00:00:00Z',
                                    'owner': 'b' * 64, 'status': 'active'}, '1')
        if self.path != '/b2api/v4/b2_authorize_account':
            return self.reply(404, {})
        assert self.headers.get('Host') == B2_HOST
        assert self.headers.get('Authorization', '').startswith('Basic ')
        self.reply(200, {'authorizationToken': 'synthetic-b2-token', 'apiInfo': {'storageApi': {
            'apiUrl': f'https://{B2_HOST}',
            'allowed': {'buckets': [{'id': BUCKET_ID, 'name': BUCKET}],
                        'capabilities': ['listFiles', 'deleteFiles'], 'namePrefix': None},
        }}})

    def do_POST(self):
        length = int(self.headers.get('Content-Length', '0'))
        raw = self.rfile.read(length)
        if self.path == "/fixture/meter":
            self.server.meter.append([raw.decode(), 0])
            return self.reply(200, {})
        with self.server.lock:
            try:
                status, payload = self.dispatch(raw)
            except (AssertionError, ValueError, KeyError) as error:
                self.server.errors.append(f'{self.path}: {error}')
                status, payload = 500, {}
        return self.reply(status, payload)

    def dispatch(self, raw):
        path = urlsplit(self.path)
        if path.path.startswith('/b2api/v4/'):
            assert self.headers.get('Host') == B2_HOST
            assert self.headers.get('Authorization') == 'synthetic-b2-token'
            return self.b2(path.path.rsplit('/', 1)[-1], json.loads(raw))
        if path.path == '/purge':
            return self.bunny(parse_qs(path.query))
        return self.fastly(path.path)

    def b2(self, operation, body):
        if operation == 'b2_list_file_versions':
            assert body['bucketId'] == BUCKET_ID
            assert body['prefix'] == body['startFileName'] == PREFIX
            versions = sorted(version for version in self.server.versions if version[0].startswith(PREFIX))
            self.server.events.append(('versions', len(versions)))
            return 200, {'files': [{'fileName': key, 'fileId': version} for key, version in versions],
                         'nextFileName': None, 'nextFileId': None}
        assert operation == 'b2_delete_file_version'
        version = (body['fileName'], body['fileId'])
        assert version in VERSIONS and version in self.server.versions
        self.server.versions.remove(version)
        self.server.events.append(('delete', version))
        return 200, body

    def bunny(self, params):
        assert self.headers.get('Host') == 'api.bunny.net'
        assert self.headers.get('AccessKey') == 'synthetic-bunny-key'
        assert params['async'] == ['false']
        assert len(params['url']) == 1
        target = urlsplit(params['url'][0])
        assert target.scheme == 'https'
        if self.server.with_delivery and target.netloc in self.server.delivery_hosts:
            assert target.path in (f'/{HASH}*', f'/{"c" * 64}*') and not target.query
            self.server.delivery_counts[target.netloc] += 1
            return 200, {}
        assert target.netloc in (CUSTOM_HOST, ALIAS)
        assert target.path == f'/{HASH}*' and not target.query
        assert not (self.server.versions & VERSIONS)
        assert ('versions', 0) in self.server.events
        self.server.events.append(('bunny', target.netloc))
        self.server.bunny_counts[target.netloc] += 1
        failed_purges = 0 if self.server.no_bunny_failure else (4 if self.server.fallback == "standalone-rejected" else 2)
        if target.netloc == CUSTOM_HOST and self.server.bunny_counts[target.netloc] <= failed_purges:
            return 503, {}
        return 200, {}

    def fastly(self, path):
        assert self.headers.get('Host') == 'api.fastly.com'
        if self.server.fallback and "rejected" in self.server.fallback and self.headers.get('Fastly-Key') == 'synthetic-expired':
            self.server.expired_requests += 1
            return 403, {}
        if self.server.fallback in ("standalone-5xx", "standalone-missing"):
            self.server.expired_requests += 1
            return 503, {}
        if self.server.fallback == "standalone-rejected":
            if self.headers.get('Fastly-Key') == 'synthetic-legacy-key':
                self.server.expired_requests += 1
                return 403, {}
            assert self.headers.get('Fastly-Key') == 'synthetic-fastly-key'
        elif self.server.fallback:
            assert self.headers.get('Fastly-Key') == 'synthetic-legacy-key'
        else:
            assert self.headers.get('Fastly-Key') in ('synthetic-fastly-key', 'synthetic-legacy-key')
        self.server.legacy_targets.append(path)
        if self.server.fallback == "standalone-rejected":
            self.server.packed_rounds.setdefault(len(self.server.meter), []).append(path)
        if '/purge_url/' in path:
            assert path.startswith('/service/ML7R82HKfmTaqTpHExIDVN/purge_url/')
            return 200, {}
        assert self.headers.get('Surrogate-Key') in (HASH, 'c' * 64)
        service = path.removeprefix('/service/').removesuffix('/purge')
        assert service in FASTLY_SERVICES and path == f'/service/{service}/purge'
        self.server.events.append(('fastly', service))
        return 200, {HASH: 'synthetic-purge-id'}


def manifest(port, kv, settings, fallback=None):
    native_backend = 'b2-api-' + hashlib.sha256(B2_HOST.encode()).hexdigest()[:16]
    backends = ('b2_api', native_backend, 'bunny_api', 'fastly_api', 'kv-origin-api', 'fixture_control')
    backend_sections = '\n'.join(
        f'[local_server.backends."{name}"]\nurl = "http://127.0.0.1:{port}"'
        for name in backends
    )
    pilot = json.dumps({"eraser":{"id":"synthetic-b2-id","key":"synthetic-b2-key"},"bunny_api_key":"synthetic-bunny-key","fastly_api_token":"synthetic-fastly-key"})
    if fallback in ("rejected-cold", "rejected-immediate"):
        pilot = json.dumps({**json.loads(pilot), "fastly_api_token":"synthetic-expired"})
    elif fallback and not fallback.startswith("standalone-"):
        pilot = "invalid-json" if "malformed" in fallback else None
    pilot_binding = f"{{key=\"bunny_pilot_cleanup_v1\",data='{pilot}'}}, " if pilot is not None else ""
    standalone = '' if fallback == "standalone-missing" else '{key="fastly_api_token",data="synthetic-legacy-key"},'
    return f'''manifest_version = 3
name = "synthetic-bunny-revocation"
language = "rust"
{backend_sections}
[local_server.kv_stores.blossom_metadata]
file = "{kv}"
format = "json"
[local_server.config_stores.blossom_config]
file = "{settings}"
format = "json"
[local_server.secret_stores]
blossom_secrets = [
  {{key="b2_cdn_purge_drain_token",data="synthetic-drain-token"}},
  {{key="webhook_secret",data="synthetic-webhook-token"}},
  {{key="admin_token",data="synthetic-admin-token"}},
  {pilot_binding}{standalone}
  {{key="kv_origin_read_token",data="synthetic-policy-key"}}
]
'''


def run(versions, resume, fallback=None, with_delivery=False, rotated_delivery=False, no_bunny_failure=False):
    unrelated = {(HASH, 'canonical-original'), (f'bunny-delivery/{"b" * 64}', 'other-pilot-asset')}
    with ThreadingHTTPServer(('127.0.0.1', 0), Provider) as server:
        server.lock = threading.Lock()
        server.fallback = fallback
        server.no_bunny_failure = no_bunny_failure
        server.with_delivery = with_delivery or rotated_delivery
        server.delivery_hosts = (
            (DELIVERY_HOST, DELIVERY_ALIAS, OLD_DELIVERY_HOST, OLD_DELIVERY_ALIAS)
            if rotated_delivery
            else (DELIVERY_HOST, DELIVERY_ALIAS)
        )
        server.delivery_counts = Counter()
        server.legacy_targets = []
        server.packed_rounds = {}
        server.expired_requests = 0
        server.meter = [['setup', 0]]
        server.versions = versions | unrelated
        server.events, server.errors = [], []
        server.bunny_counts = Counter()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory(prefix='bunny-pilot-revocation-') as directory:
                config, kv, settings = (Path(directory) / name for name in ('fastly.toml', 'kv.json', 'settings.json'))
                kv_seed = {}
                if rotated_delivery:
                    kv_seed['bunny-delivery-retained-zones:v1'] = f'{OLD_DELIVERY_HOST},{OLD_DELIVERY_ALIAS}'
                kv.write_text(json.dumps(kv_seed))
                configuration = {'b2_bucket_id': BUCKET_ID, 'b2_media_bucket': BUCKET,
                                                'bunny_fixture_resume_revoke': 'true' if resume else 'false',
                                                'bunny_fixture_local_gate': 'true', 'bunny_fixture_meter_gate': 'true',
                                                'b2_cdn_host': 'media-b2-cdn.divine.video',
                                                'b2_cdn_purge_hosts': 'media-b2-cdn.divine.video,media-b2.divine.video', 'metadata_kv_store_id': 'fixture-store',
                                                'bunny_pilot_zone_hosts': f'{CUSTOM_HOST},reconfigured-zone.b-cdn.net'}
                if with_delivery or rotated_delivery:
                    configuration['bunny_delivery_zones'] = f'{DELIVERY_HOST},{DELIVERY_ALIAS}'
                if no_bunny_failure:
                    configuration['bunny_fixture_no_bunny_503'] = 'true'
                if not resume:
                    configuration.pop('bunny_pilot_zone_hosts')
                if fallback:
                    configuration["fixture_failed_standalone_hint"] = str(fallback in ("standalone-5xx","standalone-missing")).lower()
                    configuration["fixture_standalone_rejected"] = str(fallback == "standalone-rejected").lower()
                    configuration["fixture_unenrolled"] = str("unrelated" in fallback).lower()
                    configuration["fixture_immediate"] = str("immediate" in fallback or "unrelated" in fallback).lower()
                    configuration["fixture_webhook"] = str("webhook" in fallback).lower()
                settings.write_text(json.dumps(configuration))
                config.write_text(manifest(server.server_port, kv, settings, fallback))
                env = os.environ.copy()
                env['CARGO_TARGET_WASM32_WASIP1_RUNNER'] = shlex.join([
                    env.get('VICEROY', 'viceroy'), 'run', '-C', str(config), '--',
                ])
                result = subprocess.run([
                    'cargo', 'test', '--locked', '--target', 'wasm32-wasip1', '--bin', 'fastly-blossom',
                    'quarantine_tests::bunny_legacy_canonical_fallback' if fallback else TEST, '--', '--ignored', '--exact', '--nocapture',
                ], cwd=ROOT, env=env, capture_output=True, text=True, timeout=900)
                if result.returncode or '1 passed; 0 failed' not in result.stdout or server.errors:
                    raise RuntimeError(result.stdout + result.stderr + repr(server.errors))
                if fallback:
                    parent = 'c' * 64 if "unrelated" in fallback else HASH
                    targets = [f'/service/ML7R82HKfmTaqTpHExIDVN/purge_url/{host}/{parent}' for host in ("media-b2-cdn.divine.video","media-b2.divine.video")]
                    targets += [f'/service/{service}/purge' for service in FASTLY_SERVICES]
                    if fallback in ("standalone-5xx", "standalone-missing"):
                        assert server.versions == unrelated, "Bunny origin cleanup starved by canonical retry"
                        assert min(server.bunny_counts[h] for h in (CUSTOM_HOST, ALIAS)) >= 4
                        assert server.expired_requests >= 8
                    elif fallback == "standalone-rejected":
                        assert len(server.packed_rounds) == 2
                        for acknowledged in server.packed_rounds.values():
                            assert Counter(acknowledged) == Counter(targets * 2), acknowledged
                        assert server.expired_requests == 4
                        assert server.versions == unrelated
                        assert server.bunny_counts == {CUSTOM_HOST: 6, ALIAS: 6}
                    else:
                        assert Counter(server.legacy_targets) == Counter(targets * 2), server.legacy_targets
                        assert not server.bunny_counts
                        if fallback == "rejected-cold":
                            assert server.expired_requests == 4, server.expired_requests
                    assert max(n for _,n in server.meter)<=32, server.meter
                    if fallback == "missing-cold":
                        reads = [line.split()[-2:] for line in result.stderr.splitlines()
                                 if line.startswith("BUNNY_QUOTA ")]
                        assert reads == [["5","4"], ["5","5"]], reads
                    print(f"PASS {fallback} {server.meter}")
                    for report in result.stderr.splitlines():
                        if report.startswith("BUNNY_QUOTA "):
                            print(report)
                    return
                assert server.versions == unrelated, server.versions
                assert Counter(entry for event, entry in server.events if event == 'delete') == Counter(versions)
                expected_bunny_count = 2 if no_bunny_failure else 4
                assert server.bunny_counts == {CUSTOM_HOST: expected_bunny_count, ALIAS: expected_bunny_count}, server.events
                if with_delivery or rotated_delivery:
                    for host in server.delivery_hosts:
                        assert server.delivery_counts[host] >= 6, (host, server.delivery_counts)
                    fastly_counts = Counter(entry for event, entry in server.events if event == 'fastly')
                    for service in FASTLY_SERVICES:
                        assert fastly_counts[service] >= 6, (service, fastly_counts)
                else:
                    assert Counter(entry for event, entry in server.events if event == 'fastly') == dict.fromkeys(FASTLY_SERVICES, 14 if resume else 8), server.events
                for report in result.stderr.splitlines():
                    if report.startswith("BUNNY_QUOTA "):
                        print(report)
                counts = [count for phase, count in server.meter if phase in ("moderate", "drain")]
                assert max(counts) <= 32, server.meter
                print(f"Revocation backend requests by execution: {counts}")
                print('PASS Bunny age gate, all-version replica removal, checked canonical and Bunny purges, durable retry')
        finally:
            server.shutdown()


if __name__ == '__main__':
    for case in sys.argv[1:] or ("standalone-5xx","standalone-missing","standalone-rejected","missing-cold","rejected-cold","rejected-immediate","malformed-immediate","missing-unrelated-immediate","missing-unrelated-webhook","paged","paged-with-rotated-delivery","clean-multi-pass-with-delivery","single","single-with-delivery","single-with-rotated-delivery"):
        if case in ("paged","single"):
            run(VERSIONS if case == "paged" else {(PREFIX,"original-v1")}, case == "paged")
        elif case == "paged-with-rotated-delivery":
            run(VERSIONS, True, rotated_delivery=True)
        elif case == "clean-multi-pass-with-delivery":
            run(VERSIONS, False, with_delivery=True, no_bunny_failure=True)
        elif case == "single-with-delivery":
            run({(PREFIX,"original-v1")}, False, with_delivery=True)
        elif case == "single-with-rotated-delivery":
            run({(PREFIX,"original-v1")}, False, rotated_delivery=True)
        else:
            run({(PREFIX,"original-v1")} if case == "standalone-rejected" else VERSIONS, False, case)
