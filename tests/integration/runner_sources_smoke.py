#!/usr/bin/env python3
"""Real TLS immutable source preparation and bounded transfer. No user code is executed."""
import json
import hashlib
import io
import tarfile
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
        environment = {**os.environ, 'SAILLET_DATA_DIR': os.path.relpath(temp / 'data', ROOT),
            'SAILLET_DB_DRIVER': 'sqlite', 'SAILLET_DB_DSN': str(temp / 'data/test.db'),
            'SAILLET_PUBLIC_URL': origin, 'SAILLET_ADDR': f'127.0.0.1:{port}',
            'SAILLET_ADMIN_PASSWORD': initial, 'SAILLET_RUNNER_CA_DIR': str(temp / 'runner-ca'),
            'SAILLET_RUNNER_ADDR': f'127.0.0.1:{tlsport}', 'SAILLET_RUNNER_TLS_CERT': str(tlsdir / 'server.pem'),
            'SAILLET_RUNNER_TLS_KEY': str(tlsdir / 'server-key.pem'), 'SAILLET_RUNNER_LEASES_ENABLED': '1', 'SAILLET_RUNNER_SOURCES_ENABLED': '1'}
        environment.pop('SAILLET_MASTER_KEY_FILE', None)
        for command in ('migrate', 'migrate', 'init-admin', 'init-runner-ca'):
            require(subprocess.run([BINARY, command], env=environment, capture_output=True, timeout=30).returncode == 0, 'Fixture initialization failed: ' + command)
        for invalid in ({**environment, 'SAILLET_RUNNER_SOURCES_ENABLED': 'yes'},
                        {**environment, 'SAILLET_RUNNER_LEASES_ENABLED': '0'},
                        {**environment, 'SAILLET_RUNNER_LEASES_ENABLED': 'yes'},
                        {**environment, 'SAILLET_RUNNER_ADDR': '', 'SAILLET_RUNNER_TLS_CERT': '', 'SAILLET_RUNNER_TLS_KEY': ''}):
            require(subprocess.run([BINARY, 'serve'], env=invalid, capture_output=True, timeout=10).returncode != 0, 'Invalid reservation configuration accepted')
        logfile = (temp / 'server.log').open('ab')
        def start(env=environment):
            process = subprocess.Popen([BINARY, 'serve'], cwd=ROOT, env=env, stdout=logfile, stderr=logfile)
            last_error = ''
            for _ in range(100):
                if process.poll() is not None:
                    raise AssertionError('Source fixture exited: ' + (temp/'server.log').read_text()[-3000:])
                try:
                    with urllib.request.urlopen(origin + '/readyz', timeout=1) as response:
                        if response.status == 200: return process
                except OSError as error: last_error = str(error)
                time.sleep(.1)
            process.terminate(); process.wait(timeout=15)
            raise AssertionError('Source fixture readiness failed: '+last_error+' log='+ (temp/'server.log').read_text()[-3000:])
        def stop(process):
            if process.poll() is None: process.terminate(); process.wait(timeout=15)
        def request(path, body=None, certificate=None, key_name='client'):
            ctx = ssl.create_default_context(cafile=str(tlsdir / 'server-ca.pem'))
            if certificate: ctx.load_cert_chain(str(certificate), str(tlsdir / (key_name + '-key.pem')))
            req = urllib.request.Request(tlsorigin + '/runner/v1' + path,
                data=json.dumps(body).encode() if body is not None else None,
                headers={'Content-Type': 'application/json'})
            try:
                with urllib.request.urlopen(req, context=ctx, timeout=40) as response:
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
            (source / '原始源码.txt').write_text('source snapshot revision one\n')
            (source / '.gitattributes').write_text('原始源码.txt export-ignore\n')
            (source / 'payload.bin').write_bytes(bytes(range(256)) * 6000)
            (source / 'run.sh').write_text('#!/bin/sh\nexit 0\n'); (source / 'run.sh').chmod(0o755)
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
            lease = own['lease']; source_proof = proof(own)
            # The branch moves after trigger: source must still use the immutable Run commit.
            (source / '原始源码.txt').write_text('branch moved revision two\n')
            git(source, 'add', '.'); git(source, 'commit', '-m', 'Branch moved after queue')
            git(source, 'push', 'origin', 'main', token=token['token'])
            require(request('/source-snapshots', source_proof)[0] == 401, 'Source allowed anonymous access')
            prepared = ok('/source-snapshots', source_proof, certificate)
            snapshot = prepared['snapshot']; snapshot_id = snapshot['id']
            require(snapshot['commit_sha'] == commit and snapshot['status'] == 'ready' and prepared['execution_permitted'] is False, 'Source snapshot overclaimed execution or used moving branch')
            replay = ok('/source-snapshots', source_proof, certificate)
            require(replay['snapshot']['id'] == snapshot_id and replay['replayed'], 'Prepare replay duplicated snapshot')
            require(request('/source-snapshots', {**source_proof, 'input_hash': '0' * 64}, certificate)[0] in (401,409), 'Wrong input gained source access')
            remote = ok('/claim', {**claim, 'operation_id': str(uuid.uuid4())}, other_certificate, 'other')
            require(remote['lease'] is None, 'Cross project source isolation fixture invalid')
            def chunk(offset, length, current=None, cert=certificate, key_name='client', snapshot_value=snapshot_id):
                current = own if current is None else current
                ctx = ssl.create_default_context(cafile=str(tlsdir / 'server-ca.pem')); ctx.load_cert_chain(str(cert), str(tlsdir / (key_name + '-key.pem')))
                request_body = {**proof(current), 'offset': offset, 'length': length}
                req = urllib.request.Request(tlsorigin + '/runner/v1/source-snapshots/' + snapshot_value + '/content',
                    data=json.dumps(request_body).encode(), headers={'Content-Type':'application/json'})
                try:
                    with urllib.request.urlopen(req, context=ctx, timeout=40) as response:
                        return response.status, response.read(), {key.lower():value for key,value in response.headers.items()}
                except urllib.error.HTTPError as error:
                    return error.code, error.read(), {key.lower():value for key,value in error.headers.items()}
            require(chunk(-1, 1)[0] == 416 or chunk(-1, 1)[0] == 422, 'Negative source offset accepted')
            require(chunk(0, 1048577)[0] in (400,416,422), 'Unbounded source length accepted')
            require(chunk(snapshot['size_bytes'], 1)[0] == 416, 'EOF offset accepted')
            require(chunk(0, 1, cert=other_certificate, key_name='other')[0] in (401,404,409), 'Other project Runner obtained source')
            body = bytearray()
            for offset in range(0, snapshot['size_bytes'], 1048576):
                status, value, headers = chunk(offset, 1048576)
                require(status == 206 and headers.get('cache-control') == 'no-store' and headers.get('x-saillet-execution-permitted') == 'false', 'Source chunk protocol mismatch')
                require(headers.get('x-saillet-source-sha256') == snapshot['sha256'], 'Chunk digest scope changed')
                require(headers.get('content-range') == 'bytes '+str(offset)+'-'+str(offset+len(value)-1)+'/'+str(snapshot['size_bytes']), 'Chunk byte range incorrect')
                body.extend(value)
            require(len(body) == snapshot['size_bytes'] and hashlib.sha256(body).hexdigest() == snapshot['sha256'], 'Source archive digest mismatch')
            with tarfile.open(fileobj=io.BytesIO(body), mode='r:') as archive:
                members = archive.getmembers()
                require(len(members) == snapshot['file_count'] and all(member.isfile() for member in members), 'Archive included unsupported entries')
                require(archive.extractfile('原始源码.txt').read() == b'source snapshot revision one\n', 'Moving branch or export-ignore changed fixed source')
                require(archive.getmember('run.sh').mode == 0o755 and archive.extractfile('payload.bin').read() == bytes(range(256))*6000, 'Archive changed file mode or bytes')
            metadata = admin.ok('/runs/' + lease['run_id'] + '/source-snapshots')
            require(len(metadata['items']) == 1 and snapshot_id in json.dumps(metadata), 'Browser metadata not persisted')
            require(not any(word in json.dumps(metadata) for word in ('task_ticket','nonce','storage_path',str(temp))), 'Browser snapshot exposed secret or storage path')
            renewed = ok('/heartbeat', proof(own), certificate); ticket_values.append(renewed['task_ticket'])
            require(chunk(0,1)[0] in (401,409), 'Rotated old task ticket still authorized source')
            refreshed = ok('/source-snapshots', {**source_proof, 'task_ticket':renewed['task_ticket']}, certificate)
            require(refreshed['snapshot']['id'] == snapshot_id, 'Ticket refresh broke semantic operation idempotency')
            own = renewed
            stop(process); process = start()
            require(chunk(0,1048576)[0] == 206, 'Source failed durable restart')
            admin = Session(origin); admin.login('admin', password)
            current = admin.ok('/runs/' + lease['run_id'])
            require(current['run']['status'] == 'pending' and all(step['status'] == 'queued' for step in current['steps']), 'Prepared source marked checkout or build successful')
            admin.ok('/runs/' + lease['run_id'] + '/cancel', {}, revision=current['run']['revision'])
            require(chunk(0,1)[0] in (401,409), 'Canceled source remained readable')
            require(admin.ok('/runs/' + lease['run_id'] + '/source-snapshots')['items'][0]['id'] == snapshot_id, 'Cancellation destroyed source history')
            # A second lease has a different authorization scope even for identical source.
            next_claim = ok('/claim', {**claim, 'operation_id':str(uuid.uuid4())}, certificate); ticket_values.append(next_claim['task_ticket'])
            require(next_claim['lease'] is not None and chunk(0,1,current=next_claim)[0] in (401,404,409), 'New lease inherited another lease source grant')
            second_prepared = ok('/source-snapshots', proof(next_claim), certificate)['snapshot']
            require(second_prepared['sha256'] == snapshot['sha256'] and second_prepared['id'] != snapshot_id, 'Deterministic archive or per-lease binding failed')
            # Only disposable fixture cache is corrupted; final FD verification must refuse it.
            cache = temp / 'data/runner-sources' / project / created['repository']['id'] / (commit + '-v1.tar')
            require(cache.is_file(), 'Published source cache missing')
            with cache.open('r+b') as archive: archive.seek(512); archive.write(b'!')
            require(chunk(0,1,current=next_claim,snapshot_value=second_prepared['id'])[0] in (409,503), 'Corrupt source archive streamed')
            flags = admin.ok('/system/capabilities')
            require(flags['runner_source_snapshots'] and not flags['runner_execution'] and not flags['pipeline_execution'], 'Source capability overclaimed execution')
            stop(process); process = start({**environment, 'SAILLET_RUNNER_SOURCES_ENABLED':'0'})
            require(request('/source-snapshots', proof(next_claim), certificate)[0] == 503, 'Disabled source preparation accepted')
            require(chunk(0,1,current=next_claim,snapshot_value=second_prepared['id'])[0] == 503, 'Disabled source transfer accepted')
        finally:
            stop(process); logfile.close()
        for name in ('data/test.db','data/test.db-wal','server.log'):
            path = temp / name
            if path.exists(): require(not any(ticket.encode() in path.read_bytes() for ticket in ticket_values if ticket), 'Raw source task ticket persisted')
        print(json.dumps({name:'passed' for name in ('real_mTLS_source_preparation','fixed_commit_and_raw_attribute_bytes',
            'deterministic_tar_and_executable_mode','bounded_chunked_transfer_and_checksum','current_ticket_and_project_lease_fencing',
            'semantic_prepare_replay_after_heartbeat','durable_restart_and_history','cancel_revokes_future_content',
            'cache_corruption_refused','default_off_and_no_execution','no_task_ticket_persistence')},indent=2))

if __name__ == '__main__':
    main()
