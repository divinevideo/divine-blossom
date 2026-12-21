#!/usr/bin/env python3
"""Exercise real Fastly KV, registration, erasure exclusion and signed range delivery."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Origin(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass
    def do_GET(self):
        assert self.path.startswith(('/b2/', '/gcs/'))
        assert self.headers.get('Range') == 'bytes=1-3'
        assert 'Credential=' in self.headers.get('Authorization', '')
        self.server.reads.append(self.path)
        self.send_response(206)
        if self.path.startswith('/gcs/'):
            self.send_header('x-goog-generation', '7')
        else:
            self.send_header('x-amz-version-id', 'warm-1')
        self.send_header('Content-Length', '3')
        self.send_header('Content-Range', 'bytes 1-3/9')
        self.end_headers()
        self.wfile.write(b'ynt')

def main():
    repo = Path(__file__).resolve().parent.parent
    with ThreadingHTTPServer(('127.0.0.1', 0), Origin) as origin:
        origin.reads = []
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory(prefix='archive-import-fixture-') as directory:
                root = Path(directory)
                kv, settings, config = root/'kv.json', root/'settings.json', root/'fastly.toml'
                defaults = {'b2_media_bucket':'b2', 'b2_media_region':'us-west-004',
                            'gcs_bucket':'gcs', 'b2_replica_enabled':'true', 'b2_demand_mirror_enabled':'true',
                            'media_read_primary':'gcs', 'fos_read_enabled':'false'}
                config.write_text(f'''manifest_version=3
name="archive-import-fixture"
language="rust"
[local_server.backends.b2_storage]
url="http://127.0.0.1:{origin.server_port}"
[local_server.backends.gcs_storage]
url="http://127.0.0.1:{origin.server_port}"
[local_server.kv_stores.blossom_metadata]
file="{kv}"
format="json"
[local_server.config_stores.blossom_config]
file="{settings}"
format="json"
[local_server.secret_stores]
blossom_secrets=[{{key="archive_import_token",data="fixture-importer"}},{{key="admin_token",data="fixture-admin"}},{{key="b2_media_access_key",data="fixture"}},{{key="b2_media_secret_key",data="fixture"}},{{key="gcs_access_key",data="fixture"}},{{key="gcs_secret_key",data="fixture"}},{{key="kv_origin_read_token",data="fixture-origin-token"}}]
''')
                env = os.environ.copy()
                env['CARGO_TARGET_WASM32_WASIP1_RUNNER'] = shlex.join([env.get('VICEROY','viceroy'),'run','-C',str(config),'--'])
                for name in [
                    'archive_vanish_resumes_fenced_operation_with_b2_budget',
                    'archive_list_retry_and_unlink_failures',
                    'archive_list_redirect_fences_and_preserves_primary',
                    'archive_gcs_replay_after_demand_rotation',
                    'archive_gcs_registration_ownership_and_demand',
                    'archive_gcs_registration_default_off_keeps_admission',
                    'archive_registration_retry_ownership_erasure_and_range',
                    'archive_routes_require_dedicated_auth_and_batch_results',
                    'archive_partial_admission_can_settle_without_record',
                    'archive_ownership_cas_rejects_writes_prepared_before_unlink',
                    'archive_paused_routes_drain_existing_admissions',
                    'archive_diagnostics_are_private_static_and_isolated_between_batch_items',
                    'archive_followup_index_and_reactive_moderation_enforce_policy_and_skip_global_hotspots',
                    'archive_copy_settlement_requires_exact_release_proof',
                    'archive_copy_settlement_uses_origin_during_edge_lag',
                    'archive_copy_settlement_requires_copy_admission',
                    'archive_copy_settlement_rechecks_origin_policy_and_bounds_batches',
                    'archive_metadata_less_erasure_finalizes_private_records',
                    'archive_legacy_settlement_drains_origin_owner_on_cold_edge',
                    'archive_admit_and_register_batches_coalesce_owner_list_and_bound_origin_requests',
                ]:
                    kv.write_text('{}')
                    values = dict(defaults)
                    if name in ('archive_list_redirect_fences_and_preserves_primary',
                                'archive_admit_and_register_batches_coalesce_owner_list_and_bound_origin_requests'):
                        values['archive_list_redirect_enabled'] = 'true'
                    values['archive_import_enabled'] = 'false' if name=='archive_paused_routes_drain_existing_admissions' else 'true'
                    if name in ('archive_gcs_registration_ownership_and_demand', 'archive_gcs_replay_after_demand_rotation'):
                        values['archive_import_gcs_enabled'] = 'true'
                    if name == 'archive_admit_and_register_batches_coalesce_owner_list_and_bound_origin_requests':
                        values['metadata_kv_store_id'] = 'fixture-kv-store'
                    settings.write_text(json.dumps(values))
                    result = subprocess.run(['cargo','test','--locked','--target','wasm32-wasip1','--bin','fastly-blossom',name,'--','--ignored','--nocapture'],cwd=repo,env=env,capture_output=True,text=True)
                    if result.returncode or 'test result: ok. 1 passed' not in result.stdout:
                        raise SystemExit(result.stdout+result.stderr)
                    print('PASS',name)
                cold, warm = '/gcs/' + '1' * 64, '/b2/' + '1' * 64 + '?versionId=warm-1'
                assert origin.reads == [cold, cold, warm, '/b2/' + 'a' * 64], origin.reads
        finally:
            origin.shutdown()
if __name__ == '__main__':
    main()
