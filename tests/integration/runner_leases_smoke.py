#!/usr/bin/env python3
"""Real TLS reservations and fencing. No worker, checkout or build is executed."""
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid

from external_providers_smoke import Session
from git_http_smoke import BINARY, git, require
from runners_smoke import unused_port

ROOT = Path(__file__).resolve().parents[2]


def main():
    with tempfile.TemporaryDirectory(prefix='saillet-reservations-') as folder:
        temp = Path(folder); tlsdir = temp / 'tls'
        result = subprocess.run(['sh', str(ROOT / 'scripts/project-env.sh'), 'go', 'run',
            str(ROOT / 'tests/integration/runner_fixture/main.go'), str(tlsdir)],
            cwd=ROOT, capture_output=True, text=True, check=True, timeout=60)
        fingerprints = json.loads(result.stdout)
        port, tlsport = unused_port(), unused_port()
        origin, tlsorigin = f'http://localhost:{port}', f'https://localhost:{tlsport}'
        initial, password = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        environment = {**os.environ, 'SAILLET_DATA_DIR': str(temp / 'data'),
            'SAILLET_DB_DRIVER': 'sqlite', 'SAILLET_DB_DSN': str(temp / 'data/test.db'),
            'SAILLET_PUBLIC_URL': origin, 'SAILLET_ADDR': f'127.0.0.1:{port}',
            'SAILLET_ADMIN_PASSWORD': initial, 'SAILLET_RUNNER_CA_DIR': str(temp / 'runner-ca'),
            'SAILLET_RUNNER_ADDR': f'127.0.0.1:{tlsport}', 'SAILLET_RUNNER_TLS_CERT': str(tlsdir / 'server.pem'),
            'SAILLET_RUNNER_TLS_KEY': str(tlsdir / 'server-key.pem'), 'SAILLET_RUNNER_LEASES_ENABLED': '1'}
        environment.pop('SAILLET_MASTER_KEY_FILE', None)
        for command in ('migrate', 'migrate', 'init-admin', 'init-runner-ca'):
            require(subprocess.run([BINARY, command], env=environment, capture_output=True, timeout=30).returncode == 0, 'Fixture initialization failed: ' + command)
        for invalid in ({**environment, 'SAILLET_RUNNER_LEASES_ENABLED': 'yes'},
                        {**environment, 'SAILLET_RUNNER_ADDR': '', 'SAILLET_RUNNER_TLS_CERT': '', 'SAILLET_RUNNER_TLS_KEY': ''}):
            require(subprocess.run([BINARY, 'serve'], env=invalid, capture_output=True, timeout=10).returncode != 0, 'Invalid reservation configuration accepted')
        logfile = (temp / 'server.log').open('ab')
        def start(env=environment):
            process = subprocess.Popen([BINARY, 'serve'], cwd=ROOT, env=env, stdout=logfile, stderr=logfile)
            for _ in range(100):
                if process.poll() is not None:
                    raise AssertionError('Reservation fixture exited')
                try:
                    with urllib.request.urlopen(origin + '/readyz', timeout=1) as response:
                        if response.status == 200: return process
                except OSError: pass
                time.sleep(.1)
            process.terminate(); process.wait(timeout=15)
            raise AssertionError('Fixture readiness failed')
        def stop(process):
            if process.poll() is None: process.terminate(); process.wait(timeout=15)
        def request(path, body=None, certificate=None, key_name='client'):
            ctx = ssl.create_default_context(cafile=str(tlsdir / 'server-ca.pem'))
            if certificate: ctx.load_cert_chain(str(certificate), str(tlsdir / (key_name + '-key.pem')))
            req = urllib.request.Request(tlsorigin + '/runner/v1' + path,
                data=json.dumps(body).encode() if body is not None else None,
                headers={'Content-Type': 'application/json'})
            try:
                with urllib.request.urlopen(req, context=ctx, timeout=5) as response:
                    return response.status, json.loads(response.read()).get('data')
            except urllib.error.HTTPError as error:
                return error.code, json.loads(error.read()).get('error')
        def ok(path, body=None, certificate=None, key_name='client'):
            code, data = request(path, body, certificate, key_name)
            require(code == 200, 'Runner protocol failed: ' + path + ' status=' + str(code) + ' code=' + str((data or {}).get('code', '')))
            return data
        ticket_values = []
        def proof(result):
            lease = result['lease']
            return {'operation_id': str(uuid.uuid4()), 'lease_id': lease['id'], 'attempt': lease['attempt'],
                'generation': lease['generation'], 'input_hash': lease['input_hash'], 'task_ticket': result['task_ticket']}
        process = start()
        try:
            admin = Session(origin); admin.login('admin', initial)
            admin.ok('/auth/password', {'current_password': initial, 'new_password': password}); admin.login('admin', password)
            project = admin.ok('/projects', {'name': 'Reservation smoke', 'slug': 'reservation-smoke'}, status=201)['id']
            other = admin.ok('/projects', {'name': 'Other project', 'slug': 'reservation-other'}, status=201)['id']
            pool_body = {'project_id': project, 'name': 'Trusted pool', 'os': 'linux', 'architecture': 'arm64',
                'trust_level': 'trusted', 'max_concurrent': 2, 'cpu_millis': 8000, 'memory_bytes': 16 * 1024**3, 'disk_bytes': 80 * 1024**3}
            pool = admin.ok('/runner-pools', pool_body, status=201)
            other_pool = admin.ok('/runner-pools', {**pool_body, 'project_id': other, 'name': 'Other scope'}, status=201)
            def enroll(pool_id, name, key_name):
                registration = admin.ok('/runner-pools/' + pool_id + '/registrations',
                    {'name': name, 'key_fingerprint': fingerprints[key_name]}, status=201)
                enrolled = ok('/enroll', {'bootstrap_token': registration['bootstrap_token'], 'csr_pem': (tlsdir / (key_name + '.csr')).read_text(), 'os': 'linux', 'architecture': 'arm64'})
                cert = tlsdir / (name + '.pem'); cert.write_text(enrolled['certificate_pem'])
                return cert, enrolled['runner']
            certificate, identity = enroll(pool['id'], 'owner', 'client')
            other_certificate, _ = enroll(other_pool['id'], 'other-owner', 'other')
            created = admin.ok('/projects/' + project + '/repositories', {'name': 'source'}, status=202)
            for _ in range(100):
                operation = admin.ok('/operations/' + created['operation_id'])
                if operation['status'] == 'succeeded': break
                require(operation['status'] != 'failed', 'Repository initialization failed'); time.sleep(.1)
            else: raise AssertionError('Repository initialization timed out')
            token, _ = admin.token(project, ['git:write'])
            source = temp / 'source'; source.mkdir()
            git(source, 'init', '--initial-branch=main'); git(source, 'config', 'user.name', 'Reservation Smoke')
            git(source, 'config', 'user.email', 'reservation@example.invalid')
            (source / 'Dockerfile').write_text('FROM scratch\n')
            git(source, 'add', '.'); git(source, 'commit', '-m', 'Immutable reservation input')
            commit = git(source, 'rev-parse', 'HEAD')
            git(source, 'remote', 'add', 'origin', origin + '/git/reservation-smoke/source.git')
            git(source, 'push', 'origin', 'main', token=token['token'])
            definition = {'schema_version': 1, 'steps': [{'id': 'checkout', 'type': 'checkout', 'depends_on': []},
                {'id': 'build', 'type': 'build', 'depends_on': ['checkout'], 'timeout_seconds': 1800}]}
            published = admin.ok('/projects/' + project + '/pipelines', {'name': 'Image input', 'repository_id': created['repository']['id'], 'definition': definition}, status=201)
            def queue():
                return admin.ok('/pipelines/' + published['pipeline']['id'] + '/runs', {'version_id': published['version']['id'], 'ref': 'main'}, status=202)['run']
            runs = [queue(), queue(), queue()]
            claim = {'operation_id': str(uuid.uuid4()), 'architecture': 'arm64', 'free_slots': 2}
            require(request('/claim', claim)[0] == 401, 'Claim allowed without current Runner identity')
            require(request('/claim', {**claim, 'job_id': 'arbitrary'}, certificate)[0] == 400, 'Client-selected job field accepted')
            own = ok('/claim', claim, certificate); ticket_values.append(own['task_ticket'])
            lease = own['lease']
            require(lease and not own['execution_permitted'] and lease['status'] == 'reserved' and lease['commit_sha'] == commit and lease['type'] == 'checkout', 'Reservation snapshot or execution boundary invalid')
            replay = ok('/claim', claim, certificate)
            require(replay['lease']['id'] == lease['id'] and replay['task_ticket'] == own['task_ticket'], 'Claim response-loss replay changed assignment')
            remote = ok('/claim', {**claim, 'operation_id': str(uuid.uuid4())}, other_certificate, 'other')
            require(remote.get('lease') is None, 'Runner claimed another project input')
            require(request('/heartbeat', proof(own), other_certificate, 'other')[0] in (401, 404, 409), 'Other Runner renewed another project lease')
            require(request('/heartbeat', {**proof(own), 'generation': lease['generation'] + 1}, certificate)[0] in (401, 409), 'Wrong generation accepted')
            require(request('/heartbeat', {**proof(own), 'input_hash': '0' * 64}, certificate)[0] in (401, 409), 'Wrong immutable input accepted')
            heartbeat_proof = proof(own)
            renewed = ok('/heartbeat', heartbeat_proof, certificate); ticket_values.append(renewed['task_ticket'])
            renewed_replay = ok('/heartbeat', heartbeat_proof, certificate)
            require(renewed_replay['lease']['expires_at'] == renewed['lease']['expires_at'], 'Heartbeat replay extended deadline twice')
            require(request('/heartbeat', {**heartbeat_proof, 'operation_id': str(uuid.uuid4())}, certificate)[0] in (401, 409), 'Old heartbeat proof remained valid after rotation')
            browser_lease = admin.ok('/runs/' + lease['run_id'] + '/leases')
            public = json.dumps(browser_lease)
            require(lease['id'] in public and all(value not in public for value in ticket_values) and 'nonce' not in public and 'task_ticket' not in public, 'Browser lease metadata exposed a task credential')
            current = admin.ok('/runs/' + lease['run_id'])
            require(current['run']['status'] == 'pending' and all(step['status'] == 'queued' for step in current['steps']), 'Reservation falsely claimed step execution')
            second = ok('/claim', {**claim, 'operation_id': str(uuid.uuid4())}, certificate); ticket_values.append(second['task_ticket'])
            require(second['lease'] and second['lease']['job_id'] != lease['job_id'], 'Second slot duplicated an active job')
            third = ok('/claim', {**claim, 'operation_id': str(uuid.uuid4())}, certificate)
            require(third.get('lease') is None, 'Project/pool concurrency exceeded two')
            released = ok('/release', proof(second), certificate)
            require(released['lease']['status'] == 'released' and not released.get('task_ticket'), 'Release retained a live ticket')
            require(request('/heartbeat', proof(second), certificate)[0] in (401, 409), 'Released lease renewed')
            # Restart must preserve current reservations, fencing and HMAC signing material.
            stop(process); process = start()
            after_restart = ok('/claim', claim, certificate)
            require(after_restart['lease']['id'] == lease['id'] and after_restart['task_ticket'] == renewed['task_ticket'], 'Restart changed active assignment or ticket')
            admin = Session(origin); admin.login('admin', password)
            current = admin.ok('/runs/' + lease['run_id'])['run']
            admin.ok('/runs/' + lease['run_id'] + '/cancel', {}, revision=current['revision'])
            require(request('/heartbeat', proof(after_restart), certificate)[0] in (401, 409), 'Canceled Run retained task authority')
            canceled_leases = admin.ok('/runs/' + lease['run_id'] + '/leases')['items']
            require(next(item for item in canceled_leases if item['id'] == lease['id'])['status'] == 'revoked', 'Cancel did not atomically revoke reservation')
            require(request('/claim', claim, certificate)[0] == 409, 'Old claim operation allocated a replacement after cancellation')
            next_claim = {**claim, 'operation_id': str(uuid.uuid4())}
            expiring = ok('/claim', next_claim, certificate); ticket_values.append(expiring['task_ticket'])
            with sqlite3.connect(temp / 'data/test.db') as db:
                db.execute("UPDATE runner_leases SET expires_at=datetime('now','-1 minute') WHERE id=?", (expiring['lease']['id'],))
            require(request('/heartbeat', proof(expiring), certificate)[0] in (401, 409), 'Expired reservation renewed')
            replacement = ok('/claim', {**claim, 'operation_id': str(uuid.uuid4())}, certificate); ticket_values.append(replacement['task_ticket'])
            require(replacement['lease']['id'] != expiring['lease']['id'], 'Expired lease resurrected')
            if replacement['lease']['job_id'] == expiring['lease']['job_id']:
                require(replacement['lease']['generation'] > expiring['lease']['generation'], 'Reclaim failed monotonic fencing')
            # No success, result, source-credential or executor-start interface exists.
            for endpoint in ('/complete', '/start', '/results', '/credentials'):
                require(request(endpoint, {}, certificate)[0] == 404, 'Unimplemented execution endpoint exposed')
            revoked = admin.ok('/runners/' + identity['id'] + '/revoke', {}, revision=identity['revision'])
            require(revoked['status'] == 'revoked' and request('/heartbeat', proof(replacement), certificate)[0] == 401, 'Revocation retained lease authority')
            flags = admin.ok('/system/capabilities')
            require(flags['runner_leases'] and not flags['runner_execution'] and not flags['pipeline_execution'], 'Lease capability overclaimed execution')
            stop(process); process = start({**environment, 'SAILLET_RUNNER_LEASES_ENABLED': '0'})
            # Identity protocol remains present, while all reservation commands fail closed.
            require(request('/claim', {**claim, 'operation_id': str(uuid.uuid4())}, other_certificate, 'other')[0] == 503, 'Disabled reservation service accepted claim')
        finally:
            stop(process); logfile.close()
        for name in ('data/test.db', 'data/test.db-wal', 'server.log'):
            path = temp / name
            if path.exists(): require(not any(ticket.encode() in path.read_bytes() for ticket in ticket_values if ticket), 'Raw task ticket persisted in DB/log')
        print(json.dumps({name: 'passed' for name in ('real_mTLS_server_selected_reservation', 'project_and_capacity_isolation',
            'claim_response_loss_idempotency', 'heartbeat_rotation_replay_and_fencing', 'browser_metadata_without_task_credentials',
            'queued_pending_no_execution', 'release_and_restart_persistence', 'atomic_cancel_revokes_reservation',
            'expired_reservation_generation_reclaim', 'revocation_and_disabled_fail_closed', 'no_execution_result_endpoints',
            'no_raw_task_ticket_in_database_or_log')}, indent=2))


if __name__ == '__main__':
    main()
