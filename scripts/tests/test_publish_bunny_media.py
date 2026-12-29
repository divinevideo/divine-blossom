"""Behavioral enrollment tests with immutable synthetic storage and a real journal."""
import hashlib
import json
import os
import sqlite3
from pathlib import Path
import tempfile
import unittest
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from publish_bunny_media import (
    State,
    Reconciler,
    APIRefused,
    PublicationUncertain,
    extract_seed_hashes,
    fetch_seed_hashes,
    read_seed_file,
)

BODY = b'public original'
PARENT = hashlib.sha256(BODY).hexdigest()
ROOT = f'{PARENT}/hls/'


def fixture():
    objects = {PARENT: BODY}
    for r in ('720p', '480p'):
        objects[ROOT + f'stream_{r}.ts'] = b't' * 188
        objects[ROOT + f'stream_{r}.m3u8'] = (
            '#EXTM3U\n#EXT-X-VERSION:4\n#EXT-X-TARGETDURATION:6\n'
            '#EXT-X-MEDIA-SEQUENCE:0\n#EXT-X-PLAYLIST-TYPE:VOD\n'
            '#EXTINF:6.0,\n#EXT-X-BYTERANGE:188@0\n' +
            f'https://media.divine.video/{ROOT}stream_{r}.ts\n#EXT-X-ENDLIST\n').encode()
    objects[ROOT + 'master.m3u8'] = (
        '#EXTM3U\n#EXT-X-VERSION:4\n#EXT-X-STREAM-INF:BANDWIDTH=1000\n'
        f'/{ROOT}stream_720p.m3u8\n#EXT-X-STREAM-INF:BANDWIDTH=500\n'
        f'/{ROOT}stream_480p.m3u8\n').encode()
    return objects


class Source:
    def __init__(self):
        self.objects = fixture()
        self.versions = {k: 'v1' for k in self.objects}
        self.reads = 0
        self.on_read = lambda: None

    def head(self, key):
        if key not in self.objects:
            return None
        return {'provider': 'b2', 'bucket': 'fixture-bucket', 'key': key,
                'version': self.versions[key], 'size': len(self.objects[key])}

    def read(self, key, identity):
        self.reads += 1
        body = self.objects[key]
        self.on_read()
        if self.head(key) != identity:
            raise ValueError('source version changed')
        return body


class KV:
    def __init__(self):
        self.record = {'sha256': PARENT, 'status': 'active',
                       'transcode_status': 'complete', 'transcode_generation': 7,
                       'type': 'video/mp4', 'size': len(BODY)}
        self.pages = [([PARENT], 'page2'), ([], None)]
        self.calls = []

    def page(self, cursor, limit):
        self.calls.append(cursor)
        return self.pages[0 if cursor is None else 1]

    def metadata(self, parent):
        return self.record.copy()


class Producer:
    busy = False

    def idle(self, parent):
        return not self.busy


class API:
    def __init__(self, source):
        self.source = source
        self.published = {}
        self.order = []
        self.ready = False
        self.break_after = None

    def publish(self, payload):
        path = payload['path']
        if self.break_after == len(self.order):
            raise TimeoutError('lost response')
        key = path[1:]
        if key.endswith('/720p.mp4') or key.endswith('/480p.mp4'):
            key = key.rsplit('/', 1)[0] + '/hls/stream_' + key.rsplit('/', 1)[1]
        body = self.source.objects[key]
        for dep in payload.get('dependencies', []):
            if dep['path'] not in self.published:
                raise APIRefused(409)
        prefix = '/' + path.split('/')[1] + '/hls/'
        delivery = body.replace(('https://media.divine.video' + prefix).encode(), b'').replace(prefix.encode(), b'') if path.endswith('.m3u8') else body
        self.ready = False
        if path in self.published and self.published[path] != delivery:
            raise APIRefused(409)
        self.published[path] = delivery
        self.order.append(path)
        reply = {'result': 'published'}
        if path.endswith('.m3u8'):
            reply['delivery_sha256'] = hashlib.sha256(delivery).hexdigest()
        return reply

    def finalize(self, payload):
        for pin in payload['assets']:
            if pin['path'] not in self.published or hashlib.sha256(self.published[pin['path']]).hexdigest() != pin['delivery_sha256']:
                raise APIRefused(409)
        self.ready = True
        return {'result': 'ready'}


class EnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = State(Path(self.tmp.name) / 'progress.sqlite', {'source': 'fixture'})
        self.addCleanup(self.state.close)
        self.source, self.kv, self.producer = Source(), KV(), Producer()
        self.api = API(self.source)
        self.worker = Reconciler(self.kv, self.source, self.source, self.producer, self.api, self.state)

    def cycle(self, **kwargs):
        return self.worker.cycle(max_pages=1, page_size=100, max_parents=1,
                                 max_bytes=1024 * 1024 * 1024, **kwargs)

    def test_discovers_and_publishes_complete_hls_without_optional_mp4(self):
        report = self.cycle()
        self.assertEqual(report.get('ready'), 1)
        self.assertTrue(self.api.ready)
        self.assertEqual(self.api.order[-1], '/' + ROOT + 'master.m3u8')
        self.assertLess(self.api.order.index('/' + ROOT + 'stream_720p.ts'),
                        self.api.order.index('/' + ROOT + 'stream_720p.m3u8'))
        self.assertEqual(self.state.status(PARENT), 'ready')

    def test_cursor_and_completed_progress_survive_restart(self):
        self.cycle()
        self.state.close()
        self.state = State(Path(self.tmp.name) / 'progress.sqlite', {'source': 'fixture'})
        self.addCleanup(self.state.close)
        worker = Reconciler(self.kv, self.source, self.source, self.producer, self.api, self.state)
        before = len(self.api.order)
        worker.cycle(max_pages=1, page_size=100, max_parents=1, max_bytes=1024 * 1024 * 1024)
        self.assertEqual(self.kv.calls, [None, 'page2'])
        self.assertEqual(len(self.api.order), before)
        self.assertEqual(self.state.status(PARENT), 'ready')

    def test_uncertain_publication_stops_before_next_parent(self):
        later = 'b' * 64
        self.kv.pages[0] = ([PARENT, later], 'next')
        visited = []
        read = self.kv.metadata
        def record(parent):
            visited.append(parent)
            return read(parent)
        self.kv.metadata = record
        self.api.break_after = 1
        report = self.worker.cycle(max_pages=1, page_size=2, max_parents=2,
                                   max_bytes=2 * 1024**3)
        self.assertEqual(report['uncertain'], 1)
        self.assertEqual(self.state.status(PARENT), 'uncertain')
        self.assertEqual(len(self.state.data(PARENT)['published']), 1)
        self.assertNotIn(later, visited)
        self.assertEqual(self.state.pending(2), [later])
        self.assertGreater(report['reserved_media_bytes'], 0)

    def test_uncertain_finalize_reports_stage_and_keeps_receipts(self):
        def unavailable(_payload):
            raise PublicationUncertain('finalize', 'verification')
        self.api.finalize = unavailable
        report = self.cycle()
        self.assertEqual(report['uncertain_finalize_verification'], 1)
        self.assertEqual(report['uncertain'], 1)
        self.assertEqual(self.state.status(PARENT), 'uncertain')
        self.assertEqual(len(self.state.data(PARENT)['published']), len(self.api.order))
        self.assertNotIn(PARENT, json.dumps(report))
        self.assertFalse(self.api.ready)

    def test_lost_reply_is_retained_and_never_automatically_retried(self):
        self.api.break_after = 1
        self.cycle()
        self.assertEqual(self.state.status(PARENT), 'uncertain')
        self.api.break_after = None
        self.cycle()
        self.cycle()
        self.assertEqual(len(self.api.order), 1)
        self.assertFalse(self.api.ready)

    def test_malformed_reply_after_put_is_reported_and_retained_as_uncertain(self):
        publish = self.api.publish
        def malformed(payload):
            publish(payload)
            raise ValueError('invalid control response JSON')
        self.api.publish = malformed
        self.assertEqual(self.cycle().get('uncertain'), 1)
        self.assertEqual(self.state.status(PARENT), 'uncertain')
        self.assertEqual(len(self.api.order), 1)
        self.cycle()
        self.assertEqual(len(self.api.order), 1)

    def test_budget_is_reserved_before_any_source_download_or_publication(self):
        report = self.worker.cycle(max_pages=1, page_size=100, max_parents=1, max_bytes=1)
        self.assertEqual(report.get('deferred'), 1)
        self.assertEqual(self.source.reads, 0)
        self.assertEqual(self.api.order, [])

    def test_reserves_unknown_destination_sizes_not_only_small_sources(self):
        report = self.worker.cycle(max_pages=1, page_size=100, max_parents=1,
                                   max_bytes=32 * 1024 * 1024)
        self.assertEqual(report.get('deferred'), 1)
        self.assertEqual(self.source.reads, 0)
        self.assertEqual(self.api.order, [])

    def test_source_version_change_during_read_cannot_finalize(self):
        self.source.on_read = lambda: self.source.versions.update({PARENT: 'v2'})
        report = self.cycle()
        self.assertEqual(report.get('errors'), 1)
        self.assertGreater(report.get('reserved_media_bytes', 0), 0)
        self.assertEqual(self.api.order, [])
        self.assertFalse(self.api.ready)

    def test_active_producer_and_incomplete_metadata_defer(self):
        self.producer.busy = True
        self.assertEqual(self.cycle().get('deferred'), 1)
        self.assertEqual(self.api.order, [])
        self.producer.busy = False
        self.kv.record['transcode_status'] = 'processing'
        self.assertEqual(self.cycle().get('deferred'), 1)
        self.assertEqual(self.api.order, [])

    def test_dry_run_verifies_without_mutating_the_delivery_service(self):
        report = self.cycle(dry_run=True)
        self.assertEqual(report.get('would_publish'), 1)
        self.assertEqual(self.api.order, [])
        self.assertFalse(self.api.ready)

    def test_foreign_manifest_child_is_rejected_before_publication(self):
        key = ROOT + 'master.m3u8'
        self.source.objects[key] = self.source.objects[key].replace(b'/hls/stream_720p.m3u8', b'/hls/foreign.m3u8')
        self.assertEqual(self.cycle().get('errors'), 1)
        self.assertEqual(self.api.order, [])

    def test_changed_source_does_not_overwrite_an_enrolled_object(self):
        self.cycle()
        self.assertTrue(self.api.ready)
        path = '/' + ROOT + 'stream_720p.ts'
        before = self.api.published[path]
        self.source.objects[path[1:]] = b'u' * 188
        self.source.versions[path[1:]] = 'v2'
        self.cycle()
        self.cycle()
        self.assertEqual(self.api.published[path], before)
        self.assertFalse(self.api.ready)

    def test_ready_inventory_exports_only_verified_receipts_to_a_private_file(self):
        self.cycle()
        target = Path(self.tmp.name) / 'fixture.json'
        self.assertTrue(self.state.export_ready(target))
        data = json.loads(target.read_text())
        self.assertEqual(data['parent'], PARENT)
        self.assertEqual(len(data['assets']), 6)
        self.assertTrue(all(a['delivery_size'] > 0 for a in data['assets']))
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)

    def test_prepublication_read_timeout_retries_without_an_uncertain_write(self):
        self.source.on_read = lambda: (_ for _ in ()).throw(TimeoutError())
        self.cycle()
        self.assertEqual(self.state.status(PARENT), 'pending')
        self.source.on_read = lambda: None
        self.assertEqual(self.cycle().get('ready'), 1)

    def test_restart_between_acknowledged_assets_resumes_without_duplicate_puts(self):
        save = self.state.save
        interrupted = False
        def stop_after_ack(parent, status, data):
            nonlocal interrupted
            save(parent, status, data)
            if status == 'pending' and data.get('published') and not interrupted:
                interrupted = True
                raise KeyboardInterrupt()
        self.state.save = stop_after_ack
        with self.assertRaises(KeyboardInterrupt):
            self.cycle()
        self.assertEqual(len(self.api.order), 1)
        self.state.save = save
        self.assertEqual(self.cycle().get('ready'), 1)
        self.assertEqual(len(self.api.order), 6)

    def test_ready_sources_reverify_and_repair_a_removed_delivery_family(self):
        self.cycle()
        self.assertTrue(self.api.ready)
        self.api.published.clear()
        self.api.ready = False
        self.cycle()
        self.assertEqual(self.cycle().get('refused'), 1)
        self.assertFalse(self.state.data(PARENT).get('ready', False))
        self.cycle()
        self.assertEqual(self.cycle().get('ready'), 1)
        self.assertTrue(self.api.ready)

    def test_a_full_discovery_queue_still_processes_committed_work(self):
        self.state.page([PARENT] + [format(i, '064x') for i in range(9999)], None)
        self.kv.pages = [(['c' * 64], 'page2')]
        report = self.cycle()
        self.assertEqual(report.get('saturated'), 1)
        self.assertEqual(report.get('ready'), 1)
        self.assertIsNone(self.state.setting('cursor'))

    def test_dry_runs_rotate_two_candidates_and_preserve_ready_export(self):
        other = 'f' * 64
        self.kv.pages = [([PARENT, other], None)]
        seen = []
        def metadata(parent):
            if not seen or seen[-1] != parent:
                seen.append(parent)
            return {**self.kv.record, 'sha256': parent, 'type': 'video/webm'}
        self.kv.metadata = metadata
        for key, body in fixture().items():
            if key != PARENT:
                second = key.replace(PARENT, other)
                self.source.objects[second] = body.replace(PARENT.encode(), other.encode())
                self.source.versions[second] = 'v1'
        self.assertEqual(self.cycle().get('ready'), 1)
        before = self.state.data(PARENT)
        seen.clear()
        for _ in range(3):
            self.cycle(dry_run=True)
            self.assertEqual(self.state.data(PARENT), before)
            self.assertTrue(self.state.export_ready(Path(self.tmp.name) / 'ready.json'))
        self.assertEqual(seen, [other, PARENT, other])
        self.assertFalse(self.state.data(other).get('published'))
        for _ in range(2):
            self.cycle()
        self.assertTrue(self.state.data(other)['ready'])

    def test_omits_non_mp4_and_metadata_size_mismatches_from_hls_inventory(self):
        for mime, size in [('video/webm', len(BODY)), ('video/mp4', len(BODY) + 1)]:
            with self.subTest(mime=mime):
                self.kv.pages = [([PARENT], None)]
                self.kv.record.update(type=mime, size=size)
                self.cycle()
                pins = self.state.data(PARENT)['inventory']['assets']
                self.assertEqual(len(pins), 5)
                self.assertTrue(all('/hls/' in p['path'] for p in pins))
                self.assertTrue(self.state.data(PARENT)['ready'])

    def test_missing_acknowledged_child_recovers_before_first_finalize(self):
        self.kv.pages = [([PARENT], None)]
        publish = self.api.publish
        removed = False
        def withdraw(payload):
            nonlocal removed
            if payload.get('dependencies') and not removed:
                removed = True
                del self.api.published[payload['dependencies'][0]['path']]
            return publish(payload)
        self.api.publish = withdraw
        self.assertEqual(self.cycle().get('refused'), 1)
        self.assertFalse(self.api.ready)
        self.assertEqual(self.cycle().get('ready'), 1)
        self.assertTrue(self.api.ready)

    def test_lost_child_before_initial_finalize_is_repaired(self):
        finalize = self.api.finalize
        def withdraw(payload):
            del self.api.published['/' + ROOT + 'stream_720p.ts']
            self.api.finalize = finalize
            return finalize(payload)
        self.api.finalize = withdraw
        self.kv.pages = [([PARENT], None)]
        self.assertEqual(self.cycle().get('refused'), 1)
        self.assertEqual(self.cycle().get('ready'), 1)

    def test_capped_journal_advances_and_rediscovers_changed_eligibility(self):
        earlier = [format(i, '064x') for i in range(9999)]
        later = 'f' * 64
        self.state.page(earlier + [later], 'next')
        self.state.save(earlier[0], 'uncertain', {'published': []})
        self.state.save(earlier[1], 'pending', {'published': [{'path': 'acknowledged'}]})
        self.kv.page = lambda cursor, limit: ([PARENT], None) if cursor == 'next' else ([earlier[2]], 'next')
        eligible = {PARENT}
        def metadata(parent):
            if parent in eligible:
                return {**self.kv.record, 'type':'video/webm', 'sha256':parent}
            return {**self.kv.record, 'sha256':parent, **(
                {'type':'image/png'} if int(parent,16) % 3 == 0 else
                {'status':'banned'} if int(parent,16) % 3 == 1 else {'transcode_status':'processing'})}
        self.kv.metadata = metadata
        def passes(n):
            for _ in range(n):
                self.worker.cycle(max_pages=1, page_size=100, max_parents=1000, max_bytes=1024**3)
        passes(14)
        self.assertTrue(self.state.data(PARENT).get('ready'))
        for key, body in fixture().items():
            if key != PARENT:
                second = key.replace(PARENT, earlier[2])
                self.source.objects[second] = body.replace(PARENT.encode(), earlier[2].encode())
                self.source.versions[second] = 'v1'
        eligible.add(earlier[2])
        passes(14)
        self.assertTrue(self.state.data(earlier[2]).get('ready'))
        self.assertEqual(self.state.status(earlier[0]), 'uncertain')
        self.assertEqual(self.state.data(earlier[1])['published'], [{'path':'acknowledged'}])
        self.assertLessEqual(self.state.db.execute('select count(*) from jobs').fetchone()[0], 10000)

    def test_full_eligible_dry_run_reaches_next_page_and_can_enroll_rediscovered_parent(self):
        self.assertEqual(self.cycle().get('ready'), 1)
        ready = self.state.data(PARENT)
        parents = [format(i, '064x') for i in range(10000)]
        candidates, later = parents[:-1], parents[-1]
        self.state.page(candidates, 'next')
        self.state.save(candidates[0], 'uncertain', {})
        partial = {'published': [{'path': '/' + candidates[1] + '/hls/stream_720p.ts'}]}
        self.state.save(candidates[1], 'pending', partial)
        for key, body in fixture().items():
            if key == PARENT:
                continue
            suffix = key[len(PARENT):]
            relative = body.replace(f'https://media.divine.video/{ROOT}'.encode(), b'').replace(f'/{ROOT}'.encode(), b'')
            for parent in parents:
                self.source.objects[parent + suffix] = relative
                self.source.versions[parent + suffix] = 'v1'
        self.kv.page = lambda cursor, limit: ([later], 'wrapped')
        inspected = set()
        def metadata(parent):
            inspected.add(parent)
            return {**self.kv.record, 'type':'video/webm', 'sha256':parent}
        self.kv.metadata = metadata
        bounds = dict(max_pages=1, page_size=100, max_parents=1000, max_bytes=1024**4)
        inspected_count = sum(self.worker.cycle(**bounds, dry_run=True).get('would_publish', 0)
                              for _ in range(11))
        self.assertEqual(inspected_count, 11000)
        self.assertTrue(later in inspected, "next eligible catalog page was never inspected")
        self.assertEqual(self.state.setting('cursor'), 'wrapped')
        self.assertEqual(self.state.status(candidates[0]), 'uncertain')
        self.assertEqual(self.state.data(candidates[1]), partial)
        self.assertEqual(self.state.data(PARENT), ready)
        self.assertTrue(self.state.export_ready(Path(self.tmp.name) / 'verified.json'))
        self.assertEqual(len(self.api.order), 6)
        evicted, = [p for p in candidates if self.state.status(p) is None]
        self.kv.page = lambda cursor, limit: ([evicted], None)
        self.kv.metadata = lambda parent: metadata(parent) if parent == evicted else None
        for _ in range(11):
            if self.worker.cycle(**bounds).get('ready'):
                break
        self.assertTrue(self.state.data(evicted)['ready'])
        self.assertEqual(self.state.db.execute('select count(*) from jobs').fetchone()[0], 10000)

    def test_upgrade_resumes_partial_receipts_and_keeps_uncertain_jobs_fenced(self):
        # A v1 journal used the four original metadata fields in its snapshot.
        def stop_after_ack(parent, status, data):
            State.save(self.state, parent, status, data)
            if status == 'pending':
                raise KeyboardInterrupt()
        self.state.save = stop_after_ack
        with self.assertRaises(KeyboardInterrupt):
            self.cycle()
        progress = self.state.data(PARENT)
        identities = {}
        for key in self.source.objects:
            suffix = key.removeprefix(PARENT).lstrip('/')
            identities[suffix] = self.source.head(key)
        old_metadata = {k:self.kv.record[k] for k in ('sha256','status','transcode_status','transcode_generation')}
        snapshot = json.dumps({'metadata':old_metadata, 'sources':identities}, sort_keys=True).encode()
        progress['fingerprint'] = hashlib.sha256(snapshot).hexdigest()
        path = Path(self.tmp.name) / 'v1.sqlite'
        with sqlite3.connect(path) as db:
            db.execute('create table jobs (parent text primary key,status text,data text,seq integer)')
            db.executemany('insert into jobs values(?,?,?,?)', [
                (PARENT, 'pending', json.dumps(progress), 1), ('a'*64, 'inflight', '{}', 2),
                ('b'*64, 'refused', '{}', 3), ('c'*64, 'refused', json.dumps(progress), 4)])
        path.chmod(0o600)
        upgraded = State(path, {'source':'fixture'})
        self.addCleanup(upgraded.close)
        self.worker.state = upgraded
        self.assertEqual(self.cycle().get('ready'), 1)
        self.assertEqual(upgraded.status('a'*64), 'uncertain')
        self.assertEqual(upgraded.status('b'*64), 'observed')
        self.assertEqual(upgraded.data('c'*64), progress)
        self.assertEqual(len(self.api.order), 6)

    def test_saturated_dry_run_preserves_the_only_ready_export(self):
        self.state.page([PARENT] + [format(i, '064x') for i in range(9999)], None)
        self.cycle()
        self.kv.pages = [(['c' * 64], None)]
        self.state.set_setting('cursor', None)
        self.cycle(dry_run=True)
        self.assertTrue(self.state.export_ready(Path(self.tmp.name) / 'verified.json'))
        self.assertEqual(self.state.status(PARENT), 'ready')

    def test_journal_cannot_be_reused_for_another_source_scope(self):
        with self.assertRaises(ValueError):
            State(Path(self.tmp.name) / 'progress.sqlite', {'source': 'other'})

    def test_pending_public_video_enrolls_while_gated_statuses_stay_ineligible(self):
        for idx, blocked in enumerate(('age_restricted', 'restricted', 'banned', 'deleted', 'owner_private')):
            fresh_parent = format(idx + 1, '064x')
            if blocked == 'owner_private':
                self.kv.record.update(status='active', owner_private=True)
            else:
                self.kv.record['status'] = blocked
            self.kv.pages = [([fresh_parent], None)]
            self.state.set_setting('cursor', None)
            rep = self.worker.cycle(max_pages=1, page_size=100, max_parents=10, max_bytes=2 * 1024 ** 3)
            self.assertGreaterEqual(rep.get('deferred', 0), 1, blocked)
            self.assertIsNone(rep.get('ready'), blocked)
            self.assertEqual(self.state.status(fresh_parent), 'observed', blocked)
        self.kv.record['status'] = 'pending'
        del self.kv.record['owner_private']
        self.kv.pages = [([PARENT], None)]
        self.state.set_setting('cursor', None)
        report = self.worker.cycle(max_pages=1, page_size=100, max_parents=10, max_bytes=2 * 1024 ** 3)
        self.assertEqual(report.get('ready'), 1)
        self.assertEqual(self.state.status(PARENT), 'ready')

    def test_seed_parents_prioritized_ahead_of_lexical_backlog_without_starvation_or_eviction_bug(self):
        other = 'a' * 64
        second_seed = 'b' * 64
        self.state.page([other], 'lexical-cursor')
        self.kv.pages = [([other], 'next-cursor')]
        self.kv.calls.clear()
        report = self.worker.cycle(
            max_pages=0,
            page_size=10,
            max_parents=1,
            max_bytes=2 * 1024 ** 3,
            seed_parents=[PARENT, second_seed],
        )
        self.assertEqual(report.get('seeded'), 2)
        self.assertEqual(report.get('ready'), 1)
        self.assertEqual(self.state.status(PARENT), 'ready')
        self.assertEqual(self.kv.calls, [])
        self.assertEqual(self.state.setting('cursor'), 'lexical-cursor')

        # Re-seeding the same trending list must skip already-ready PARENT so
        # second_seed progresses instead of starving behind infinite PARENT retries.
        self.assertEqual(self.state.seed([PARENT, second_seed]), 1)
        self.assertEqual(self.state.pending(5)[0], second_seed)
        self.assertNotIn(PARENT, self.state.pending(5))

        # Terminal and fenced states (ready, refused, observed, uncertain) are never re-scheduled by seed().
        for status in ('refused', 'observed', 'uncertain'):
            self.state.save(other, status, {'published': []}, scheduled=False)
            self.assertEqual(self.state.seed([other]), 0, status)
            self.assertEqual(self.state.status(other), status)
            self.assertNotIn(other, self.state.pending(5), status)

        # Empty seed list with max_pages=0 is allowed when a seed source returned zero hashes.
        empty_report = self.worker.cycle(
            max_pages=0,
            page_size=10,
            max_parents=1,
            max_bytes=2 * 1024 ** 3,
            seed_parents=[],
        )
        self.assertEqual(empty_report.get('seeded', 0), 0)

    def test_seed_on_saturated_journal_evicts_oldest_observed_not_promoted_or_ready_seed(self):
        filler = [format(i + 10, '064x') for i in range(9999)]
        self.state.page([PARENT] + filler, None)
        self.state.save(filler[0], 'observed', {})
        self.cycle()
        self.assertEqual(self.state.status(PARENT), 'ready')
        fresh = 'd' * 64
        self.assertEqual(self.state.seed([PARENT, fresh]), 1)
        self.assertEqual(self.state.status(PARENT), 'ready')
        self.assertEqual(self.state.status(fresh), 'queued')
        self.assertEqual(self.state.status(filler[0]), None)

    def test_extract_fetch_and_read_seed_hashes_validate_bounds_and_permissions(self):
        second = 'b' * 64
        query_decoy = 'c' * 64
        payload = {
            'videos': [
                {'video_url': f'https://media.divine.video/{PARENT}.mp4?ref={query_decoy}'},
                {'sha256': second.upper()},
                {'video_url': f'https://media.divine.video/{PARENT}'},
                {'video_url': f'https://media.divine.video/clip?sha={query_decoy}'},
            ]
        }
        self.assertEqual(extract_seed_hashes(payload), [PARENT, second])
        self.assertEqual(extract_seed_hashes({'data': [second, PARENT]}, limit=1), [second])
        class FakeHTTP:
            def request(self, url, **kwargs):
                self.url = url
                return payload
        http = FakeHTTP()
        self.assertEqual(
            fetch_seed_hashes('https://api.divine.video/api/videos?limit=50&sort=trending', http),
            [PARENT, second],
        )
        for bad in (
            'http://api.divine.video/api/videos',
            'https://evil.example/api/videos',
            'https://api.divine.video:8443/api/videos',
            'https://@api.divine.video/api/videos',
            'https://api.divine.video:/api/videos',
            'https://api.divine.video/api/videos#frag',
        ):
            with self.assertRaises(ValueError):
                fetch_seed_hashes(bad, http)

        seed_path = Path(self.tmp.name) / 'seeds.txt'
        seed_path.write_text(f'# trending\n{PARENT}\n{second.upper()}\n{PARENT}\n')
        os.chmod(seed_path, 0o600)
        self.assertEqual(read_seed_file(seed_path), [PARENT, second])

        os.chmod(seed_path, 0o644)
        with self.assertRaises(ValueError):
            read_seed_file(seed_path)

        os.chmod(seed_path, 0o600)
        link_path = Path(self.tmp.name) / 'seeds-link.txt'
        link_path.symlink_to(seed_path)
        with self.assertRaises(OSError):
            read_seed_file(link_path)


if __name__ == '__main__':
    unittest.main()
