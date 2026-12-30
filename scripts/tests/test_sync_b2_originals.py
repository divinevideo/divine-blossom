"""Synthetic mirror lifecycle tests; no cloud credentials or network required."""
import hashlib
import importlib.util
import json
from pathlib import Path
import socket
import ssl
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import urllib.request
from urllib.parse import parse_qs, urlsplit

try:
    import boto3
    from botocore import exceptions as botocore_exceptions
    from botocore.config import Config
    from google.auth.credentials import AnonymousCredentials
    from google.cloud import storage
    from urllib3 import exceptions as urllib3_exceptions
except ImportError:
    boto3 = botocore_exceptions = Config = urllib3_exceptions = None

SPEC = importlib.util.spec_from_file_location(
    "sync_b2_originals", Path(__file__).parents[1] / "sync_b2_originals.py")
mirror = importlib.util.module_from_spec(SPEC)
if SPEC.loader and Path(SPEC.origin).exists():
    SPEC.loader.exec_module(mirror)

DATA = b"synthetic video original"
HASH = hashlib.sha256(DATA).hexdigest()
OWNER = "a" * 64


class Source:
    bucket = "synthetic-gcs"

    def __init__(self):
        self.generation = "7"
        self.data = DATA
        self.reads = []
        self.interrupt = False
        self.present = True

    def head(self, key):
        return {"generation": self.generation, "size": len(self.data)} if self.present else None

    def read(self, key, generation, start, length):
        self.reads.append((generation, start, length))
        if self.interrupt:
            self.interrupt = False
            raise OSError("synthetic interruption")
        if generation != self.generation:
            raise ValueError("generation changed")
        return self.data[start:start + length]

    def page(self, cursor, limit):
        return ([HASH] if self.present else []), None


class Destination:
    bucket = "synthetic-private-b2"

    def __init__(self):
        self.versions = {}
        self.corrupt = False
        self.after_upload = lambda: None

    def upload(self, key, path, size):
        data = path.read_bytes()
        self.versions["version-1"] = b"x" * len(data) if self.corrupt else data
        self.after_upload()
        return "version-1"

    def read(self, key, version, start, length, total_size):
        return self.versions[version][start:start + length]

    def exists(self, key, version, size):
        if version not in self.versions:
            return False
        if len(self.versions[version]) != size:
            raise ValueError("synthetic version size mismatch")
        return True


class KV:
    def __init__(self):
        self.values = {"blob:" + HASH: {"sha256": HASH, "size": len(DATA),
                       "type": "video/mp4", "owner": OWNER, "status": "active"}}
        self.after_put = lambda: None

    def get(self, key):
        return self.values.get(key)

    def put(self, key, value):
        self.values[key] = value
        self.after_put()

    def delete(self, key):
        self.values.pop(key, None)

    def snapshot(self, key, *, timeout=30):
        value = self.get(key)
        if value is None:
            return None
        encoded = json.dumps(value, sort_keys=True)
        generation = str(int(hashlib.sha256(encoded.encode()).hexdigest()[:15], 16) + 1)
        return json.loads(encoded), generation

    def delete_if_generation(self, key, generation):
        current = self.snapshot(key)
        if current is None:
            return True
        if current[1] != generation:
            return False
        self.delete(key)
        return True

    def claim_copy(self, key, attempt):
        gate = "b2-sync:v1:" + key
        if gate in self.values:
            return False
        self.values[gate] = {"state": "copying", "attempt_id": attempt}
        return True

    def release_copy(self, key, attempt):
        gate = "b2-sync:v1:" + key
        if self.values.get(gate) != {"state": "copying", "attempt_id": attempt}:
            raise ValueError("not owned")
        self.values.pop(gate)


class UploadQueueTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = mirror.State(Path(self.temp.name))
        self.addCleanup(lambda: self.state.close())

    def test_queue_survives_restart_and_older_duplicate_does_not_reset_retry(self):
        self.state.queue_upload(HASH, '7', now=100)
        self.state.defer_upload(HASH, '7', now=100)
        self.state.queue_upload(HASH, '6')
        self.state.queue_upload(HASH, '7', now=100)
        self.assertEqual(self.state.queued_uploads(10, now=101), [])
        self.state.close()
        self.state = mirror.State(Path(self.temp.name))
        self.assertEqual(self.state.queued_uploads(10, now=401), [(HASH, '7')])
        self.state.queue_upload(HASH, '8', now=100)
        self.assertEqual(self.state.queued_uploads(10, now=101), [(HASH, '8')])
        self.state.finish_upload(HASH, '7')
        self.assertEqual(self.state.queued_uploads(10, now=101), [(HASH, '8')])

    def test_ack_follows_durable_ingest_and_invalid_events_are_ignored(self):
        state, calls = self.state, []
        valid = {'eventType':'OBJECT_FINALIZE','bucketId':'synthetic-gcs','objectId':HASH,'objectGeneration':'7'}
        messages = [{'ackId':'synthetic-ack-' + str(i), 'message':{'attributes':attrs}} for i,attrs in enumerate([valid,dict(valid,objectId='thumb.jpg'),dict(valid,bucketId='foreign')])]
        class HTTP:
            def request(self,url,method,value,**kwargs):
                calls.append((url,value))
                if url.endswith(':pull'): return {'receivedMessages':messages}
                self_check = state.queued_uploads(10)
                if self_check != [(HASH,'7')]: raise AssertionError('ack before durable queue')
                return {}
        class Credentials:
            valid=True
            token='synthetic-token'
        queue = mirror.PubSubNotifications('projects/synthetic/subscriptions/uploads', 'synthetic-gcs', Credentials(), http=HTTP())
        report=queue.ingest(state, 3)
        self.assertEqual(report, {'notifications_received':3,'notifications_enqueued':1,'notifications_ignored':2})
        self.assertEqual(calls[-1][1], {'ackIds':['synthetic-ack-0','synthetic-ack-1','synthetic-ack-2']})
        self.assertTrue(all(url.startswith('https://pubsub.googleapis.com/v1/projects/synthetic/subscriptions/uploads:') for url,_ in calls))

    def test_failed_commit_never_acknowledges(self):
        class HTTP:
            def __init__(self): self.calls=[]
            def request(self,url,method,value,**kwargs):
                self.calls.append(url)
                return {'receivedMessages':[{'ackId':'synthetic','message':{'attributes':{'eventType':'OBJECT_FINALIZE','bucketId':'synthetic-gcs','objectId':HASH,'objectGeneration':'7'}}}]}
        class Credentials:
            valid=True
            token='synthetic-token'
        http=HTTP()
        queue=mirror.PubSubNotifications('projects/synthetic/subscriptions/uploads','synthetic-gcs',Credentials(),http=http)
        self.state.db.close()
        try:
            with self.assertRaises(Exception): queue.ingest(self.state,1)
        finally:
            self.state = mirror.State(Path(self.temp.name))
        self.assertEqual(len(http.calls),1)

    def test_notification_work_does_not_starve_historical_candidates(self):
        for number in range(4):
            key=('%064x' % number)
            self.state.remember(key)
            self.state.queue_upload(key,'7')
        history='f'*64
        self.state.remember(history)
        self.state.remember('e'*64)
        class EmptySource:
            def page(self,cursor,limit):return [],None
        worker=mirror.Worker(EmptySource(),None,None,self.state,max_object_bytes=100,chunk_bytes=5,max_spool_bytes=100)
        processed=[]
        def process(key,budget):processed.append(key);return 'ready'
        worker.process=process
        worker.cycle(max_objects=4,max_bytes=100)
        # Notification scheduling is enabled by the presence of queued events.
        self.assertEqual(len(processed),4)
        self.assertEqual(len(set(processed)),4)
        self.assertIn(history,processed)
        self.assertEqual(len(self.state.queued_uploads(10)),2)

    def test_image_notification_leaves_video_priority_queue(self):
        self.state.queue_upload(HASH,'7')
        kv=KV()
        kv.values['blob:'+HASH]['type']='image/jpeg'
        worker=mirror.Worker(Source(),Destination(),kv,self.state,max_object_bytes=100,chunk_bytes=5,max_spool_bytes=100)
        worker.cycle(max_objects=2,max_bytes=200)
        self.assertEqual(self.state.db.execute('SELECT COUNT(*) FROM upload_queue').fetchone()[0],0)

    def test_first_byte_budget_opportunity_alternates_between_uploads_and_history(self):
        self.state.queue_upload(HASH,'7')
        historical='f'*64
        self.state.remember(historical)
        source=Source()
        source.page=lambda cursor,limit:([],None)
        worker=mirror.Worker(source,None,None,self.state,max_object_bytes=100,chunk_bytes=5,max_spool_bytes=100)
        orders=[]
        def process(key,budget):orders.append(key);return 'pending'
        worker.process=process
        worker.cycle(max_objects=2,max_bytes=200)
        self.state.db.execute('UPDATE upload_queue SET available_at=0')
        self.state.db.commit()
        worker.cycle(max_objects=2,max_bytes=200)
        self.assertEqual(orders,[HASH,historical,historical,HASH])

    def test_due_retry_precedes_newer_arrivals(self):
        from unittest.mock import patch
        with patch.object(mirror.time,'time',return_value=100):
            self.state.queue_upload(HASH,'7')
            self.state.defer_upload(HASH,'7')
        newer='0'*64
        with patch.object(mirror.time,'time',return_value=500):
            self.state.queue_upload(newer,'8')
            self.assertEqual(self.state.queued_uploads(1),[(HASH,'7')])

    def test_notification_outage_does_not_stop_durable_work_or_history(self):
        self.state.queue_upload(HASH,'7')
        historical='f'*64
        self.state.remember(historical)
        source=Source()
        source.page=lambda cursor,limit:([],None)
        worker=mirror.Worker(source,None,None,self.state,max_object_bytes=100,chunk_bytes=5,max_spool_bytes=100)
        processed=[]
        worker.process=lambda key,budget:processed.append(key) or 'ready'
        class Outage:
            def ingest(self,state,limit):raise OSError('synthetic unavailable control service')
        report=worker.cycle(max_objects=2,max_bytes=200,notifications=Outage())
        self.assertEqual(set(processed),{HASH,historical})
        self.assertEqual(report['notification_errors'],1)
        self.assertEqual(report['errors'],1)

    def test_restricted_upload_is_deferred_until_public_access_restored(self):
        self.state.queue_upload(HASH,'7')
        source=Source()
        source.page=lambda cursor,limit:([],None)
        kv=KV()
        kv.values['blob:'+HASH]['status']='restricted'
        worker=mirror.Worker(source,Destination(),kv,self.state,max_object_bytes=100,chunk_bytes=5,max_spool_bytes=100)
        worker.cycle(max_objects=2,max_bytes=200)
        self.assertEqual(self.state.queued_uploads(10,now=0),[])
        self.assertEqual(self.state.db.execute('SELECT COUNT(*) FROM upload_queue').fetchone()[0],1)
        self.state.db.execute('UPDATE upload_queue SET available_at=0')
        self.state.db.commit()
        kv.values['blob:'+HASH]['status']='pending'
        worker.cycle(max_objects=2,max_bytes=200)
        self.assertEqual(self.state.db.execute('SELECT COUNT(*) FROM upload_queue').fetchone()[0],0)
        self.assertIsNotNone(kv.get('b2-ready:'+HASH))

class WorkerTests(unittest.TestCase):
    def test_lost_readiness_write_response_retains_parent_gate(self):
        def lost_response():
            raise OSError("synthetic lost acknowledgement")
        self.kv.after_put = lost_response
        report = self.worker.cycle(max_objects=1, max_bytes=1000)
        self.assertEqual(report["errors"], 1)
        self.assertIsNotNone(self.kv.get("b2-sync:v1:" + HASH))
        self.assertEqual(self.kv.get("b2-sync:v1:" + HASH)["state"], "copying")
        self.assertEqual(self.kv.get("b2-ready:" + HASH)["sha256"], HASH)

    def test_cycle_reports_safe_source_failure_stage_and_resets_after_success(self):
        self.source.interrupt = True
        report = self.worker.cycle(max_objects=1, max_bytes=1000)
        self.assertEqual(report['errors'], 1)
        self.assertEqual(report.get('failure_source_read'), 1)
        self.assertNotIn(HASH, json.dumps(report))
        self.assertNotIn('synthetic interruption', json.dumps(report))
        report = self.worker.cycle(max_objects=1, max_bytes=1000)
        self.assertEqual(report['ready'], 1)
        self.assertFalse(any(k.startswith('failure_') for k in report))

    def test_cycle_reports_uncertain_upload_without_releasing_gate_or_leaking_error(self):
        def unavailable(*args):
            raise OSError('SYNTHETIC_SECRET https://synthetic.invalid/signed?token=secret')
        self.dest.upload = unavailable
        report = self.worker.cycle(max_objects=1, max_bytes=1000)
        self.assertEqual(report['errors'], 1)
        self.assertEqual(report.get('failure_destination_upload'), 1)
        self.assertEqual(self.kv.get('b2-sync:v1:' + HASH)['state'], 'copying')
        self.assertIsNone(self.ready())
        self.assertNotIn('SYNTHETIC_SECRET', json.dumps(report))
        self.assertNotIn(HASH, json.dumps(report))

    def test_cycle_keeps_first_failure_stage_when_release_also_fails(self):
        def unavailable(*args):
            raise OSError('SYNTHETIC_SECRET')
        self.dest.read = unavailable
        self.kv.release_copy = unavailable
        report = self.worker.cycle(max_objects=1, max_bytes=1000)
        self.assertEqual(report['errors'], 1)
        self.assertEqual(report.get('failure_destination_read'), 1)
        self.assertNotIn('failure_gate_release', report)
        self.assertIsNone(self.ready())

    def test_cycle_preserves_destination_upload_primary_stage_when_release_also_fails(self):
        def dns_fail(*args):
            raise socket.gaierror('SYNTHETIC_SECRET https://synthetic.invalid/signed?token=secret')
        def release_fail(*args):
            raise OSError('SYNTHETIC_RELEASE_SECRET')
        self.dest.upload = dns_fail
        self.kv.release_copy = release_fail
        report = self.worker.cycle(max_objects=1, max_bytes=1000)
        self.assertEqual(report['errors'], 1)
        self.assertEqual(report.get('failure_destination_upload'), 1)
        self.assertEqual(report.get('failure_destination_upload_dns'), 1)
        self.assertNotIn('failure_gate_release', report)
        self.assertNotIn('SYNTHETIC_SECRET', json.dumps(report))
        self.assertNotIn('SYNTHETIC_RELEASE_SECRET', json.dumps(report))
        self.assertNotIn(HASH, json.dumps(report))

    def test_destination_upload_classifier_is_finite_and_secret_safe(self):
        class UnprintableError(RuntimeError):
            def __str__(self):
                raise AssertionError('upload diagnostics must not format provider exceptions')
        self.assertEqual(mirror.destination_upload_failure(UnprintableError('SYNTHETIC_SECRET')), ('other', False))
        self.assertEqual(mirror.destination_upload_failure(socket.gaierror('SYNTHETIC_SECRET')), ('dns', True))
        self.assertEqual(mirror.destination_upload_failure(ConnectionRefusedError('SYNTHETIC_SECRET')), ('transport', True))
        self.assertEqual(mirror.destination_upload_failure(ssl.SSLCertVerificationError('SYNTHETIC_SECRET')), ('tls', True))
        self.assertEqual(mirror.destination_upload_failure(ssl.SSLEOFError('SYNTHETIC_SECRET')), ('tls', False))
        self.assertEqual(mirror.destination_upload_failure(TimeoutError('SYNTHETIC_SECRET')), ('read_timeout', False))
        self.assertEqual(mirror.destination_upload_failure(OSError('SYNTHETIC_SECRET')), ('transport', False))
        self.assertEqual(len(mirror.DESTINATION_UPLOAD_DIAGNOSTIC_COUNTERS), 13)
        self.assertEqual(
            mirror.DESTINATION_UPLOAD_DIAGNOSTIC_COUNTERS,
            frozenset({
                'failure_destination_upload_http_400',
                'failure_destination_upload_http_401',
                'failure_destination_upload_http_403',
                'failure_destination_upload_http_408',
                'failure_destination_upload_http_429',
                'failure_destination_upload_http_5xx',
                'failure_destination_upload_http_other',
                'failure_destination_upload_connect_timeout',
                'failure_destination_upload_read_timeout',
                'failure_destination_upload_dns',
                'failure_destination_upload_tls',
                'failure_destination_upload_transport',
                'failure_destination_upload_other',
            }),
        )

    def test_public_pending_original_is_mirrored_without_changing_status(self):
        self.kv.values['blob:' + HASH]['status'] = 'pending'
        self.assertEqual(self.copy(), 'ready')
        self.assertEqual(self.ready()['verified_sha256'], HASH)
        self.assertEqual(self.kv.get('blob:' + HASH)['status'], 'pending')
        self.assertIsNone(self.kv.get('b2-sync:v1:' + HASH))

    def test_pending_original_cannot_override_quarantine(self):
        self.kv.values['blob:' + HASH]['status'] = 'pending'
        self.kv.values['quarantine:v1:' + HASH] = {
            'version': 1, 'holds': {'review:synthetic': {'version': 1, 'active': True}}}
        self.assertEqual(self.copy(), 'blocked')
        self.assertFalse(self.dest.versions)
        self.assertIsNone(self.ready())

    def test_pending_original_revoked_during_copy_is_not_ready(self):
        self.kv.values['blob:' + HASH]['status'] = 'pending'
        self.dest.after_upload = lambda: self.kv.values['blob:' + HASH].update(status='restricted')
        self.assertEqual(self.copy(), 'blocked')
        self.assertIsNone(self.ready())
        self.assertIsNone(self.kv.get('b2-sync:v1:' + HASH))

    def test_quarantine_hold_blocks_copy_and_revokes_existing_readiness(self):
        self.assertEqual(self.copy(), "ready")
        versions = dict(self.dest.versions)
        self.kv.values["quarantine:v1:" + HASH] = {
            "version": 1, "holds": {"review:synthetic": {"version": 1, "active": True}}}
        self.assertEqual(self.copy(), "blocked")
        self.assertIsNone(self.ready())
        self.assertEqual(self.dest.versions, versions)

    def test_released_quarantine_hold_allows_copy(self):
        self.kv.values["quarantine:v1:" + HASH] = {
            "version": 1, "holds": {"review:synthetic": {"version": 2, "active": False}}}
        self.assertEqual(self.copy(), "ready")

    def test_quarantine_during_upload_prevents_readiness(self):
        upload = self.dest.upload
        def hold_during_upload(*args):
            version = upload(*args)
            self.kv.values["quarantine:v1:" + HASH] = {
                "version": 1, "holds": {"review:synthetic": {"version": 1, "active": True}}}
            return version
        self.dest.upload = hold_during_upload
        self.assertEqual(self.copy(), "blocked")
        self.assertIsNone(self.ready())

    def test_malformed_quarantine_state_cannot_authorize_copy(self):
        for record in [[], {}, {"version": True, "holds": {}}, {"version": 2, "holds": {}},
                       {"version": 1, "holds": {}, "extra": True},
                       {"version": 1, "holds": []},
                       {"version": 1, "holds": {"": {"version": 1, "active": False}}},
                       {"version": 1, "holds": {"bad/id": {"version": 1, "active": False}}},
                       {"version": 1, "holds": {"x" * 129: {"version": 1, "active": False}}},
                       {"version": 1, "holds": {"x": {"version": 0, "active": False}}},
                       {"version": 1, "holds": {"x": {"version": True, "active": False}}},
                       {"version": 1, "holds": {"x": {"version": 9007199254740992, "active": False}}},
                       {"version": 1, "holds": {"x": {"version": 1, "active": 0}}},
                       {"version": 1, "holds": {"x": {"version": 1, "active": False, "extra": 1}}},
                       {"version": 1, "holds": {str(i): {"version": 1, "active": False} for i in range(129)}}]:
            with self.subTest(record=record):
                self.kv.values["quarantine:v1:" + HASH] = record
                self.assertEqual(self.copy(), "blocked")
                self.assertIsNone(self.ready())
        self.assertFalse(self.dest.versions)

    def test_unavailable_quarantine_lookup_cannot_publish_readiness(self):
        lookup = self.kv.get
        def unavailable(key):
            if key == "quarantine:v1:" + HASH:
                raise OSError("synthetic unavailable quarantine state")
            return lookup(key)
        self.kv.get = unavailable
        with self.assertRaises(OSError):
            self.copy()
        self.assertFalse(self.dest.versions)

    def setUp(self):
        self.assertTrue(hasattr(mirror, "State"), "durable mirror state is not implemented")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.source, self.dest, self.kv = Source(), Destination(), KV()
        self.state = mirror.State(Path(self.temp.name))
        self.addCleanup(lambda: self.state.close())
        self.worker = mirror.Worker(self.source, self.dest, self.kv, self.state,
                                    max_object_bytes=100, chunk_bytes=5, max_spool_bytes=200)

    def copy(self, budget=1000):
        return self.worker.process(HASH, mirror.Budget(budget))

    def ready(self):
        return self.kv.get("b2-ready:" + HASH)

    def test_verified_version_published_only_after_independent_read(self):
        self.assertEqual(self.copy(), "ready")
        ready = self.ready()
        self.assertEqual(ready["destination_version_id"], "version-1")
        self.assertEqual(ready["verified_sha256"], HASH)
        self.assertEqual(ready["source_generation"], "7")
        self.assertEqual(ready["bucket"], self.dest.bucket)
        self.assertEqual(ready["size"], len(DATA))

    def test_budget_bounds_bytes_and_resume_survives_reopen(self):
        budget = mirror.Budget(10)
        self.assertEqual(self.worker.process(HASH, budget), "pending")
        self.assertEqual(budget.used, 10)
        self.assertIsNone(self.ready())
        self.state.close()
        self.state = mirror.State(Path(self.temp.name))
        self.worker.state = self.state
        self.assertEqual(self.copy(), "ready")
        self.assertEqual(self.source.reads[2][1], 10)

    def test_interrupted_read_does_not_advance_spool(self):
        self.copy(5)
        self.source.interrupt = True
        with self.assertRaises(OSError):
            self.copy()
        self.assertIsNone(self.ready())
        self.assertEqual(self.copy(), "ready")
        self.assertEqual(self.source.reads[1][1], self.source.reads[2][1])

    def test_changed_generation_discards_partial_copy(self):
        self.copy(5)
        self.source.generation = "8"
        self.assertEqual(self.copy(), "ready")
        self.assertEqual(self.source.reads[1][:2], ("8", 0))
        self.assertEqual(self.ready()["source_generation"], "8")

    def test_generation_change_after_transfer_never_publishes(self):
        self.dest.after_upload = lambda: setattr(self.source, "generation", "8")
        self.assertEqual(self.copy(), "changed")
        self.assertIsNone(self.ready())

    def test_corrupt_destination_is_not_ready(self):
        self.dest.corrupt = True
        with self.assertRaises(ValueError):
            self.copy()
        self.assertIsNone(self.ready())

    def test_corrupt_source_is_not_uploaded(self):
        self.source.data = b"x" * len(DATA)
        with self.assertRaises(ValueError):
            self.copy()
        self.assertFalse(self.dest.versions)

    def test_revoked_policy_during_upload_prevents_ready(self):
        self.dest.after_upload = lambda: self.kv.values["blob:" + HASH].update(status="restricted")
        self.assertEqual(self.copy(), "blocked")
        self.assertIsNone(self.ready())

    def test_vanish_race_during_publication_removes_readiness(self):
        self.kv.after_put = lambda: self.kv.values.update({"tombstone:" + HASH: {"reason": "synthetic"}})
        self.assertEqual(self.copy(), "blocked")
        self.assertIsNone(self.ready())
        self.assertEqual(self.copy(), "blocked")

    def test_missing_source_and_policy_reconciliation_remove_ready(self):
        self.copy()
        self.source.present = False
        self.assertEqual(self.copy(), "missing")
        self.assertIsNone(self.ready())
        self.source.present = True
        self.copy()
        self.kv.values.pop("blob:" + HASH)
        self.assertEqual(self.copy(), "blocked")
        self.assertIsNone(self.ready())

    def test_object_limit_and_upload_verify_reservation(self):
        self.worker.max_object_bytes = 5
        self.assertEqual(self.copy(), "oversized")
        self.assertFalse(self.source.reads)
        self.worker.max_object_bytes = 100
        self.assertEqual(self.copy(len(DATA)), "pending")
        self.assertFalse(self.dest.versions)
        self.assertEqual(self.copy(2 * len(DATA)), "ready")

    def test_policy_is_deny_by_default_for_status_owner_refs_and_vanish(self):
        for status in ("unknown", "banned", "deleted", "restricted", "age_restricted", None):
            self.kv.values["blob:" + HASH]["status"] = status
            self.assertIsNone(mirror.approved_metadata(self.kv, HASH))
        self.kv.values["blob:" + HASH]["status"] = "active"
        self.assertIsNotNone(mirror.approved_metadata(self.kv, HASH))
        self.kv.values["blob:" + HASH]["owner_private"] = True
        self.assertIsNone(mirror.approved_metadata(self.kv, HASH))
        self.kv.values["blob:" + HASH]["owner_private"] = False
        self.assertIsNotNone(mirror.approved_metadata(self.kv, HASH))
        self.kv.values["refs:" + HASH] = ["b" * 64]
        self.kv.values["vanish_in_progress:v1:" + "b" * 64] = {}
        self.assertIsNone(mirror.approved_metadata(self.kv, HASH))

    def test_cycle_retains_removed_objects_for_bounded_reconciliation(self):
        self.worker.cycle(max_objects=2, max_bytes=1000)
        self.assertIsNotNone(self.ready())
        self.source.present = False
        report = self.worker.cycle(max_objects=2, max_bytes=1000)
        self.assertEqual(report["missing"], 1)
        self.assertIsNone(self.ready())

    def test_erasure_gate_prevents_late_copy_after_all_version_delete(self):
        # Erasure acquired its durable gate, deleted all versions and completed.
        self.kv.values["b2-sync:v1:" + HASH] = {"state": "erasing"}
        self.assertEqual(self.copy(), "terminal")
        self.assertFalse(self.dest.versions)
        self.assertIsNone(self.ready())

    def test_uncertain_put_retains_durable_gate_for_erasure_retry(self):
        def uncertain_put(key, path, size):
            self.dest.versions["late-version"] = path.read_bytes()
            raise TimeoutError("response lost after commit")
        self.dest.upload = uncertain_put
        with self.assertRaises(TimeoutError):
            self.copy()
        self.assertEqual(self.kv.get("b2-sync:v1:" + HASH)["state"], "copying")
        self.assertFalse(self.kv.claim_copy(HASH, str(uuid.uuid4())))
        self.assertIsNone(self.ready())
        self.assertEqual(self.copy(), "locked")

    def test_successful_copy_releases_gate_for_erasure(self):
        self.copy()
        self.assertIsNone(self.kv.get("b2-sync:v1:" + HASH))

    def test_crash_after_ready_publication_does_not_hide_held_gate(self):
        self.copy()
        self.kv.values["b2-sync:v1:" + HASH] = {"state": "copying", "attempt_id": "synthetic-crashed-attempt"}
        self.assertEqual(self.copy(), "locked")

    def test_policy_api_failure_cannot_publish_readiness(self):
        def failed_lookup(key):
            raise OSError("synthetic unavailable control plane")
        self.kv.get = failed_lookup
        with self.assertRaises(OSError):
            self.copy()
        self.assertNotIn("b2-ready:" + HASH, self.kv.values)
        self.assertFalse(self.dest.versions)

    def test_policy_revoked_at_gate_claim_prevents_put(self):
        claim = self.kv.claim_copy
        def revoke_at_claim(key, attempt):
            result = claim(key, attempt)
            self.kv.values["blob:" + HASH]["status"] = "deleted"
            return result
        self.kv.claim_copy = revoke_at_claim
        self.assertEqual(self.copy(), "blocked")
        self.assertFalse(self.dest.versions)
        self.assertIsNone(self.kv.get("b2-sync:v1:" + HASH))

    def test_spool_limit_never_exceeded(self):
        self.worker.max_spool_bytes = 8
        self.assertEqual(self.copy(), "pending")
        self.assertFalse(self.state.spool(HASH).exists())
        self.assertEqual(self.source.reads, [])
        self.assertIsNone(self.ready())

    def test_state_cannot_be_reused_for_another_bucket(self):
        self.state.bind({"source": "synthetic", "destination": "one"})
        with self.assertRaises(ValueError):
            self.state.bind({"source": "synthetic", "destination": "two"})


class PreflightTests(unittest.TestCase):
    def test_bucket_scoped_key_uses_v4_native_api(self):
        bucket = self.bucket()
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                requests.append((self.command, self.path))
                if self.path != "/b2api/v4/b2_authorize_account":
                    self.send_response(400)
                    self.end_headers()
                    return
                body = {"accountId": "synthetic-account", "authorizationToken": "synthetic-token",
                        "apiInfo": {"storageApi": {
                            "apiUrl": "https://api005.backblazeb2.com",
                            "s3ApiUrl": "https://s3.us-east-005.backblazeb2.com"}}}
                self.respond(body)

            def do_POST(self):
                requests.append((self.command, self.path))
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.path != "/b2api/v4/b2_list_buckets" or body != {
                        "accountId": "synthetic-account", "bucketId": "bucket-id"}:
                    self.send_response(400)
                    self.end_headers()
                    return
                self.respond({"buckets": [bucket]})

            def respond(self, value):
                data = json.dumps(value).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{server.server_port}"

            class HTTP(mirror.JsonHTTP):
                def request(self, url, *args, **kwargs):
                    origin = urlsplit(url).netloc
                    if origin not in ("api.backblazeb2.com", "api005.backblazeb2.com"):
                        raise ValueError("unexpected control origin")
                    return super().request(base + urlsplit(url).path, *args, **kwargs)

            try:
                endpoint = mirror.private_b2_endpoint(
                    "synthetic", "bucket-id", "synthetic-id", "synthetic-key", http_factory=HTTP)
                self.assertEqual(endpoint, "https://s3.us-east-005.backblazeb2.com")
                self.assertEqual(requests, [("GET", "/b2api/v4/b2_authorize_account"),
                                            ("POST", "/b2api/v4/b2_list_buckets")])
            finally:
                server.shutdown()
                thread.join()

    def bucket(self):
        return {"bucketName": "synthetic", "bucketId": "bucket-id", "bucketType": "allPrivate",
                "fileLockConfiguration": {"isClientAuthorizedToRead": True,
                    "value": {"isFileLockEnabled": False, "defaultRetention": {"mode": None, "period": None}}}}

    def run_preflight(self, bucket):
        class HTTP:
            def request(self, url, *args, **kwargs):
                if url.endswith("b2_authorize_account"):
                    return {"apiInfo": {"storageApi": {"s3ApiUrl": "https://s3.us-east-005.backblazeb2.com", "apiUrl": "https://api005.backblazeb2.com"}},
                            "accountId": "synthetic-account", "authorizationToken": "synthetic-token"}
                return {"buckets": [bucket]}
        return mirror.private_b2_endpoint("synthetic", "bucket-id", "synthetic-id", "synthetic-key",
                                          http_factory=lambda headers: HTTP())

    def test_preflight_requires_exact_private_bucket_without_retention(self):
        self.assertEqual(self.run_preflight(self.bucket()), "https://s3.us-east-005.backblazeb2.com")
        for changes in ({"bucketType": "allPublic"}, {"bucketId": "other"},
                        {"fileLockConfiguration": {"isClientAuthorizedToRead": False, "value": None}},
                        {"fileLockConfiguration": {"isClientAuthorizedToRead": True,
                         "value": {"isFileLockEnabled": True, "defaultRetention": {"mode": "governance"}}}}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.run_preflight({**self.bucket(), **changes})


class FastlyHTTPTests(unittest.TestCase):
    def test_released_parent_gate_cas_over_real_http(self):
        state = {"value": None, "generation": 0, "erase_on_release": False}
        mutations = []
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def reply(self, status, value=None):
                body = json.dumps(value).encode() if value is not None else b""
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("generation", str(state["generation"]))
                self.end_headers()
                self.wfile.write(body)
            def do_GET(self):
                self.reply(404) if state["value"] is None else self.reply(200, state["value"])
            def do_PUT(self):
                value = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                condition = self.headers.get("if-generation-match")
                mutations.append((value, condition))
                if state["erase_on_release"] and value.get("state") == "released":
                    state.update(value={"state": "erasing"}, generation=state["generation"] + 1)
                if condition is not None and condition != str(state["generation"]):
                    return self.reply(412)
                if parse_qs(urlsplit(self.path).query).get("add") == ["true"] and state["value"] is not None:
                    return self.reply(412)
                state.update(value=value, generation=state["generation"] + 1)
                self.reply(200)
            def do_DELETE(self):
                self.reply(500)  # New protocol must never delete.
        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            kv = mirror.FastlyKV("synthetic", "synthetic-token", released_parent_gates=True)
            kv.base = f"http://127.0.0.1:{server.server_port}/keys/"
            try:
                self.assertTrue(kv.claim_copy(HASH, "first-attempt"))
                kv.release_copy(HASH, "first-attempt")
                self.assertTrue(mirror.released_parent_gate(state["value"]))
                self.assertTrue(mirror.parent_gate_available(kv, state["value"]))
                legacy = mirror.FastlyKV("synthetic", "synthetic-token")
                self.assertFalse(mirror.parent_gate_available(legacy, state["value"]))
                self.assertFalse(kv.claim_copy(HASH, "first-attempt"))
                self.assertTrue(kv.claim_copy(HASH, "second-attempt"))
                state["erase_on_release"] = True
                with self.assertRaises(RuntimeError):
                    kv.release_copy(HASH, "second-attempt")
                self.assertEqual(state["value"], {"state": "erasing"})
                self.assertFalse(kv.claim_copy(HASH, "third-attempt"))
                self.assertEqual([g for v, g in mutations if v["state"] == "released"], ["1", "3"])
                for record in [None, {}, {**state["value"], "version": 1},
                               {"state": "released", "version": 1, "settled_attempt_id": "x", "released_from_generation": "01"}]:
                    self.assertFalse(mirror.released_parent_gate(record))
            finally:
                server.shutdown()
                thread.join()

    def test_present_null_parent_gate_is_not_absence_over_real_http(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "4")
                self.send_header("generation", "1")
                self.end_headers()
                self.wfile.write(b"null")
        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            kv = mirror.FastlyKV("synthetic", "synthetic-token")
            kv.base = f"http://127.0.0.1:{server.server_port}/keys/"
            try:
                self.assertIsNotNone(kv.get("b2-sync:v1:" + HASH))
            finally:
                server.shutdown()
                thread.join()

    def test_control_json_rejects_duplicate_quarantine_fields(self):
        class Handler(BaseHTTPRequestHandler):
            body = b"{}"
            def log_message(self, *_):
                pass
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", str(len(self.body)))
                self.end_headers()
                self.wfile.write(self.body)
        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            http = mirror.JsonHTTP()
            url = f"http://127.0.0.1:{server.server_port}/quarantine"
            try:
                for body in [b'{"version":2,"version":1,"holds":{}}',
                             b'{"version":1,"holds":{},"holds":{}}',
                             b'{"version":1,"holds":{"x":{"version":0,"version":1,"active":false}}}',
                             b'{"version":1,"holds":{"x":{"version":1,"active":true,"active":false}}}']:
                    with self.subTest(body=body), self.assertRaises(ValueError):
                        Handler.body = body
                        http.request(url)
                Handler.body = b'{"version":1,"holds":{"x":{"version":2,"active":false}}}'
                self.assertTrue(mirror.quarantine_allows_copy(http.request(url)))
            finally:
                server.shutdown()
                thread.join()

    def test_present_null_quarantine_is_not_a_missing_record(self):
        class HTTP:
            absent = False
            def request(self, url, **kwargs):
                if self.absent:
                    return None
                return (None, {"generation": "1"}) if kwargs.get("include_headers") else None
        http = HTTP()
        kv = mirror.FastlyKV("synthetic-store", "synthetic-token", http=http)
        self.assertIsNotNone(kv.get("quarantine:v1:" + HASH))
        self.assertFalse(mirror.quarantine_allows_copy(kv.get("quarantine:v1:" + HASH)))
        http.absent = True
        self.assertIsNone(kv.get("quarantine:v1:" + HASH))

    def test_redirects_fail_without_forwarding_credentials_or_changing_global_opener(self):
        received = []
        redirect = {"status": 302}

        class DestinationHandler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                received.append(dict(self.headers))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

        destination = ThreadingHTTPServer(("127.0.0.1", 0), DestinationHandler)

        class RedirectHandler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                self.send_response(redirect["status"])
                self.send_header("Location", f"http://127.0.0.1:{destination.server_port}/capture")
                self.send_header("Content-Length", "0")
                self.end_headers()

        source = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
        for server in (destination, source):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
        original_opener = urllib.request._opener
        http = mirror.JsonHTTP({"Authorization": "synthetic-private-token", "Fastly-Key": "synthetic-fastly-token"})
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status):
                redirect["status"] = status
                with self.assertRaises(RuntimeError):
                    http.request(f"http://127.0.0.1:{source.server_port}/redirect")
                self.assertEqual(received, [])
                self.assertIs(urllib.request._opener, original_opener)

    def test_atomic_add_gate_and_readiness_over_real_http(self):
        values = {}
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def reply(self, status, value=None):
                data = json.dumps(value).encode() if value is not None else b""
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("generation", "1")
                self.end_headers()
                self.wfile.write(data)

            def do_PUT(self):
                requests.append(self.path)
                key = urlsplit(self.path).path
                value = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if parse_qs(urlsplit(self.path).query).get("add") == ["true"] and key in values:
                    return self.reply(412)
                values[key] = value
                self.reply(200)

            def do_GET(self):
                key = urlsplit(self.path).path
                self.reply(200, values[key]) if key in values else self.reply(404)

            def do_DELETE(self):
                values.pop(urlsplit(self.path).path, None)
                self.reply(204)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        kv = mirror.FastlyKV("synthetic", "synthetic-token")
        kv.base = f"http://127.0.0.1:{server.server_port}/keys/"
        self.assertTrue(kv.claim_copy(HASH, "synthetic-attempt"))
        self.assertFalse(kv.claim_copy(HASH, "second-attempt"))
        with self.assertRaises(ValueError):
            kv.release_copy(HASH, "second-attempt")
        kv.release_copy(HASH, "synthetic-attempt")
        self.assertTrue(kv.claim_copy(HASH, "second-attempt"))
        kv.put("b2-ready:" + HASH, {"version": 1})
        self.assertEqual(kv.get("b2-ready:" + HASH), {"version": 1})
        kv.delete("b2-ready:" + HASH)
        self.assertIsNone(kv.get("b2-ready:" + HASH))
        self.assertTrue(any("b2-sync%3Av1%3A" in path and "?add=true" in path for path in requests))
        for key in ("blob:" + HASH, "b2-ready:bad"):
            with self.assertRaises(ValueError):
                kv.put(key, {})
            with self.assertRaises(ValueError):
                kv.delete(key)

    def test_generation_matched_release_preserves_a_replacement_erasure_gate(self):
        value = {"state": "copying", "attempt_id": "synthetic-attempt"}
        state = {"value": value, "generation": "7", "replace_on_read": True}
        deletes = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                data = json.dumps(state["value"]).encode()
                generation = state["generation"]
                if state["replace_on_read"]:
                    state.update(value={"state": "erasing"}, generation="8")
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                if generation is not None:
                    self.send_header("generation", generation)
                self.end_headers()
                self.wfile.write(data)

            def do_DELETE(self):
                generation = self.headers.get("if-generation-match")
                deletes.append(generation)
                # Fastly supports unconditional DELETE too; the caller must send
                # a precondition to protect a newer value after the ownership read.
                if generation is not None and generation != state["generation"]:
                    self.send_response(412)
                else:
                    state["value"] = None
                    self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        kv = mirror.FastlyKV("synthetic", "synthetic-token")
        kv.base = f"http://127.0.0.1:{server.server_port}/keys/"
        with self.assertRaises(RuntimeError):
            kv.release_copy(HASH, "synthetic-attempt")
        self.assertEqual(state["value"], {"state": "erasing"})
        self.assertEqual(deletes, ["7"])
        state["replace_on_read"] = False
        for generation in (None, "invalid", "0", str(2 ** 64)):
            state.update(value=value, generation=generation)
            with self.subTest(generation=generation), self.assertRaises(ValueError):
                kv.release_copy(HASH, "synthetic-attempt")
        self.assertEqual(deletes, ["7"])
        state.update(value=value, generation="9")
        kv.release_copy(HASH, "synthetic-attempt")
        self.assertIsNone(state["value"])
        self.assertEqual(deletes, ["7", "9"])


@unittest.skipIf(boto3 is None, "install scripts/requirements-b2-sync.txt for real SDK HTTP integration")
class SDKHTTPTests(unittest.TestCase):
    def test_real_gcs_and_s3_clients_generation_range_version_and_pagination(self):
        requests = []
        versions = {}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def reply(self, data, headers=None):
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(data)

            def do_PUT(self):
                requests.append(("PUT", self.path, dict(self.headers)))
                versions["version-1"] = self.rfile.read(int(self.headers["Content-Length"]))
                self.reply(b"", {"x-amz-version-id": "version-1"})

            def do_GET(self):
                requests.append(("GET", self.path, dict(self.headers)))
                parsed = urlsplit(self.path)
                query = parse_qs(parsed.query)
                if parsed.path == "/storage/v1/b/synthetic-gcs/o":
                    self.reply(json.dumps({"items": [{"name": HASH, "size": str(len(DATA)), "generation": "7"}],
                                           "nextPageToken": "synthetic-next-page"}).encode(), {"Content-Type": "application/json"})
                elif parsed.path.startswith("/storage/v1/"):
                    self.reply(json.dumps({"name": HASH, "size": str(len(DATA)), "generation": "7"}).encode(), {"Content-Type": "application/json"})
                else:
                    start, end = map(int, self.headers["Range"][6:].split("-"))
                    data = DATA if "ifGenerationMatch" in query else versions[query["versionId"][0]]
                    self.send_response(206)
                    self.send_header("Content-Length", str(end - start + 1))
                    self.send_header("Content-Range", f"bytes {start}-{end}/{len(data)}")
                    self.send_header("x-amz-version-id", "version-1")
                    self.end_headers()
                    self.wfile.write(data[start:end + 1])

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        endpoint = f"http://127.0.0.1:{server.server_port}"
        source = mirror.GCSSource("synthetic-gcs", storage.Client(project="synthetic", credentials=AnonymousCredentials(),
                                   client_options={"api_endpoint": endpoint}))
        self.assertEqual(source.page(None, 1), ([HASH], "synthetic-next-page"))
        self.assertEqual(source.head(HASH), {"generation": "7", "size": len(DATA)})
        self.assertEqual(source.read(HASH, "7", 2, 5), DATA[2:7])
        client = boto3.client("s3", endpoint_url=endpoint, region_name="us-east-005",
                    aws_access_key_id="synthetic", aws_secret_access_key="synthetic-secret",
                    config=Config(retries={"total_max_attempts": 1},
                                  request_checksum_calculation="when_required"))
        dest = mirror.B2Destination("synthetic-b2", client)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "original"
            path.write_bytes(DATA)
            self.assertEqual(dest.upload(HASH, path, len(DATA)), "version-1")
        self.assertEqual(dest.read(HASH, "version-1", 0, 5, len(DATA)), DATA[:5])
        self.assertTrue(any("ifGenerationMatch=7" in path for _, path, _ in requests))
        self.assertTrue(any("versionId=version-1" in path for _, path, _ in requests))

    def test_botocore_destination_upload_failure_classification(self):
        def client_error(status):
            return botocore_exceptions.ClientError(
                {"Error": {"Code": "Synthetic", "Message": "SYNTHETIC_SECRET"},
                 "ResponseMetadata": {"HTTPStatusCode": status}},
                "PutObject",
            )
        for status, expected in [
            (400, ("http_400", True)),
            (401, ("http_401", True)),
            (403, ("http_403", True)),
            (408, ("http_408", True)),
            (429, ("http_429", True)),
            (500, ("http_5xx", True)),
            (502, ("http_5xx", False)),
            (503, ("http_5xx", True)),
            (504, ("http_5xx", False)),
            (404, ("http_other", True)),
            (200, ("http_other", False)),
            (302, ("http_other", False)),
            (None, ("http_other", False)),
            ("503", ("http_other", False)),
        ]:
            with self.subTest(status=status):
                self.assertEqual(mirror.destination_upload_failure(client_error(status)), expected)

        url = "https://s3.synthetic.invalid/SYNTHETIC_SECRET"
        self.assertEqual(
            mirror.destination_upload_failure(
                botocore_exceptions.ConnectTimeoutError(endpoint_url=url, error=TimeoutError("SYNTHETIC_SECRET"))
            ),
            ("connect_timeout", True),
        )
        self.assertEqual(
            mirror.destination_upload_failure(
                botocore_exceptions.ReadTimeoutError(endpoint_url=url, error=TimeoutError("SYNTHETIC_SECRET"))
            ),
            ("read_timeout", False),
        )
        self.assertEqual(
            mirror.destination_upload_failure(
                botocore_exceptions.EndpointConnectionError(
                    endpoint_url=url,
                    error=urllib3_exceptions.NameResolutionError(None, None, socket.gaierror("SYNTHETIC_SECRET")),
                )
            ),
            ("dns", True),
        )
        self.assertEqual(
            mirror.destination_upload_failure(
                botocore_exceptions.EndpointConnectionError(
                    endpoint_url=url,
                    error=urllib3_exceptions.NewConnectionError(None, ConnectionRefusedError("SYNTHETIC_SECRET")),
                )
            ),
            ("transport", True),
        )
        self.assertEqual(
            mirror.destination_upload_failure(
                botocore_exceptions.SSLError(
                    endpoint_url=url,
                    error=urllib3_exceptions.SSLError(ssl.SSLCertVerificationError("SYNTHETIC_SECRET")),
                )
            ),
            ("tls", True),
        )
        self.assertEqual(
            mirror.destination_upload_failure(
                botocore_exceptions.SSLError(
                    endpoint_url=url,
                    error=urllib3_exceptions.SSLError(ssl.SSLEOFError("SYNTHETIC_SECRET")),
                )
            ),
            ("tls", False),
        )
        self.assertEqual(
            mirror.destination_upload_failure(
                botocore_exceptions.ConnectionClosedError(
                    error=urllib3_exceptions.ProtocolError("SYNTHETIC_SECRET"),
                    request=None,
                    endpoint_url=url,
                )
            ),
            ("transport", False),
        )
        # urllib3 1.26 lacks NameResolutionError and chains socket.gaierror via __cause__.
        with patch.object(urllib3_exceptions, "NameResolutionError", None):
            new_conn = urllib3_exceptions.NewConnectionError(None, "SYNTHETIC_SECRET")
            new_conn.__cause__ = socket.gaierror("SYNTHETIC_SECRET")
            self.assertEqual(
                mirror.destination_upload_failure(
                    botocore_exceptions.EndpointConnectionError(
                        endpoint_url=url,
                        error=new_conn,
                    )
                ),
                ("dns", True),
            )

    def _released_gate_kv(self):
        class ReleasedKV(KV):
            def __init__(self):
                super().__init__()
                self.released_parent_gates = True
                self.attempt_journal = None
                self.gate_generation = 0

            def _journal(self, key, attempt, phase, payload):
                if self.attempt_journal is not None:
                    self.attempt_journal(key, attempt, phase, payload)

            def claim_copy(self, key, attempt):
                gate = "b2-sync:v1:" + key
                existing = self.values.get(gate)
                if existing is not None and not mirror.released_parent_gate(existing):
                    self._journal(key, attempt, "claim_ack", {"accepted": False})
                    return False
                self.gate_generation += 1
                self.values[gate] = {"state": "copying", "attempt_id": attempt}
                self._journal(key, attempt, "claim_ack", {"accepted": True})
                self._journal(key, attempt, "claim_confirmed", {"gate_generation": str(self.gate_generation)})
                return True

            def release_copy(self, key, attempt):
                gate = "b2-sync:v1:" + key
                if self.values.get(gate) != {"state": "copying", "attempt_id": attempt}:
                    raise ValueError("not owned")
                generation = str(self.gate_generation)
                receipt = {"gate_generation": generation, "mode": "released"}
                self._journal(key, attempt, "release_send", receipt)
                self.gate_generation += 1
                self.values[gate] = {
                    "state": "released",
                    "version": 1,
                    "settled_attempt_id": attempt,
                    "released_from_generation": generation,
                }
                self._journal(key, attempt, "release_ack", receipt)

        return ReleasedKV()

    def _s3_client(self, endpoint, *, connect_timeout=1, read_timeout=1):
        return boto3.client(
            "s3",
            endpoint_url=endpoint,
            region_name="us-east-005",
            aws_access_key_id="synthetic",
            aws_secret_access_key="synthetic-secret",
            config=Config(
                signature_version="s3v4",
                retries={"total_max_attempts": 1},
                connect_timeout=connect_timeout,
                read_timeout=read_timeout,
                s3={"addressing_style": "path"},
                request_checksum_calculation="when_required",
                response_checksum_validation="when_required",
            ),
        )

    def _start_s3_server(self, put_mode_fn):
        versions = {}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_PUT(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                mode = put_mode_fn()
                if mode in ("502", "503", "504"):
                    payload = b"<Error><Code>ServiceUnavailable</Code><Message>SYNTHETIC_SECRET</Message></Error>"
                    self.send_response(int(mode))
                    self.send_header("Content-Type", "application/xml")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                elif mode == "read_timeout":
                    time.sleep(0.4)
                    versions["version-late"] = body
                    try:
                        self.send_response(200)
                        self.send_header("Content-Length", "0")
                        self.send_header("x-amz-version-id", "version-late")
                        self.end_headers()
                    except OSError:
                        pass
                elif mode == "mid_drop":
                    versions["version-drop"] = body
                    self.connection.close()
                else:
                    versions["version-1"] = body
                    self.send_response(200)
                    self.send_header("Content-Length", "0")
                    self.send_header("x-amz-version-id", "version-1")
                    self.end_headers()

            def do_GET(self):
                query = parse_qs(urlsplit(self.path).query)
                start, end = map(int, self.headers["Range"][6:].split("-"))
                data = versions[query["versionId"][0]]
                self.send_response(206)
                self.send_header("Content-Length", str(end - start + 1))
                self.send_header("Content-Range", f"bytes {start}-{end}/{len(data)}")
                self.send_header("x-amz-version-id", query["versionId"][0])
                self.end_headers()
                self.wfile.write(data[start:end + 1])

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}", versions

    def test_demand_http_503_and_connect_failure_release_gate_and_succeed_on_retry(self):
        for case in ("503", "connect_refused", "connect_timeout"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as state_dir, tempfile.TemporaryDirectory() as scratch_dir:
                modes = ["503", "ok"] if case == "503" else ["ok"]
                endpoint, versions = self._start_s3_server(lambda: modes.pop(0))
                state = mirror.State(Path(state_dir))
                self.addCleanup(state.close)
                state.queue_demand(HASH, {"version": 1, "sha256": HASH, "reason": "missing_readiness"}, now=100)
                kv = self._released_gate_kv()
                if case == "connect_refused":
                    sock = socket.socket()
                    sock.bind(("127.0.0.1", 0))
                    closed_port = sock.getsockname()[1]
                    sock.close()
                    first_dest = mirror.B2Destination("synthetic-b2", self._s3_client(f"http://127.0.0.1:{closed_port}"))
                    expected_counter = "failure_destination_upload_transport"
                    expected_kind = "transport"
                elif case == "connect_timeout":
                    class ConnectTimeoutClient:
                        def put_object(self, **kwargs):
                            raise botocore_exceptions.ConnectTimeoutError(
                                endpoint_url=endpoint, error=TimeoutError("SYNTHETIC_SECRET")
                            )
                    first_dest = mirror.B2Destination("synthetic-b2", ConnectTimeoutClient())
                    expected_counter = "failure_destination_upload_connect_timeout"
                    expected_kind = "connect_timeout"
                else:
                    first_dest = mirror.B2Destination("synthetic-b2", self._s3_client(endpoint))
                    expected_counter = "failure_destination_upload_http_5xx"
                    expected_kind = "http_5xx"

                worker = mirror.Worker(
                    Source(), first_dest, kv, state,
                    max_object_bytes=100, chunk_bytes=10, max_spool_bytes=100,
                    demand_scratch_dir=Path(scratch_dir),
                )
                with patch.object(mirror.time, "time", return_value=100):
                    first = worker.cycle(max_objects=1, max_bytes=1000, demand_only=True)
                self.assertEqual(first["errors"], 1)
                self.assertEqual(first["failure_destination_upload"], 1)
                self.assertEqual(first[expected_counter], 1)
                self.assertEqual(first["demand_gate_waiting"], 0)
                self.assertNotIn("SYNTHETIC_SECRET", json.dumps(first))
                self.assertEqual(kv.get("b2-sync:v1:" + HASH)["state"], "released")
                self.assertEqual(state.queued_demands(1, now=399), [])
                self.assertEqual(state.queued_demands(1, now=400), [HASH])

                phases = [
                    (phase, json.loads(payload))
                    for phase, payload in state.db.execute(
                        "SELECT phase, payload FROM attempt_events ORDER BY sequence"
                    )
                ]
                self.assertIn(("destination_put_rejected", {"kind": expected_kind}), phases)
                rejected_idx = [p for p, _ in phases].index("destination_put_rejected")
                release_idx = [p for p, _ in phases].index("release_intent")
                self.assertLess(rejected_idx, release_idx)
                self.assertEqual(phases[-1][0], "release_ack")

                # Second pass after 300s retry delay against healthy S3 endpoint succeeds.
                worker.destination = mirror.B2Destination("synthetic-b2", self._s3_client(endpoint))
                with patch.object(mirror.time, "time", return_value=401):
                    second = worker.cycle(max_objects=1, max_bytes=1000, demand_only=True)
                self.assertEqual(second.get("errors", 0), 0)
                self.assertEqual(second["ready"], 1)
                self.assertEqual(second["copies_completed"], 1)
                self.assertEqual(kv.get("b2-sync:v1:" + HASH)["state"], "released")
                self.assertEqual(versions.get("version-1"), DATA)

    def test_demand_post_put_read_timeout_and_mid_drop_keep_gate_copying_and_lock_next_pass(self):
        for mode, expected_counter in [
            ("read_timeout", "failure_destination_upload_read_timeout"),
            ("mid_drop", "failure_destination_upload_transport"),
            ("502", "failure_destination_upload_http_5xx"),
            ("504", "failure_destination_upload_http_5xx"),
        ]:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as state_dir, tempfile.TemporaryDirectory() as scratch_dir:
                endpoint, _ = self._start_s3_server(lambda: mode)
                state = mirror.State(Path(state_dir))
                self.addCleanup(state.close)
                state.queue_demand(HASH, {"version": 1, "sha256": HASH, "reason": "missing_readiness"}, now=100)
                kv = self._released_gate_kv()
                worker = mirror.Worker(
                    Source(),
                    mirror.B2Destination("synthetic-b2", self._s3_client(endpoint, read_timeout=0.1)),
                    kv,
                    state,
                    max_object_bytes=100,
                    chunk_bytes=10,
                    max_spool_bytes=100,
                    demand_scratch_dir=Path(scratch_dir),
                )
                with patch.object(mirror.time, "time", return_value=100):
                    first = worker.cycle(max_objects=1, max_bytes=1000, demand_only=True)
                self.assertEqual(first["errors"], 1)
                self.assertEqual(first["failure_destination_upload"], 1)
                self.assertEqual(first[expected_counter], 1)
                self.assertEqual(kv.get("b2-sync:v1:" + HASH)["state"], "copying")
                phases = [row[0] for row in state.db.execute("SELECT phase FROM attempt_events ORDER BY sequence")]
                self.assertEqual(phases[-1], "destination_put_intent")
                self.assertNotIn("destination_put_rejected", phases)
                self.assertNotIn("release_intent", phases)

                with patch.object(mirror.time, "time", return_value=401):
                    second = worker.cycle(max_objects=1, max_bytes=1000, demand_only=True)
                self.assertEqual(second.get("errors", 0), 0)
                self.assertEqual(second["locked"], 1)
                self.assertEqual(second["demand_gate_waiting"], 1)
                self.assertEqual(kv.get("b2-sync:v1:" + HASH)["state"], "copying")


if __name__ == "__main__":
    unittest.main()
