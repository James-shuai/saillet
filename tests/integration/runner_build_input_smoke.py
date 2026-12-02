#!/usr/bin/env python3
"""Exercise immutable build-input handoff with disposable mTLS identities.

This test runs only the control plane and source preparation commands. It does
not start a Runner service, build engine, container, or repository code.
"""
import hashlib
import http.server
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid

from external_providers_smoke import Session
from git_http_smoke import BINARY, git, require
from runners_smoke import unused_port


ROOT = Path(__file__).resolve().parents[2]


def main():
    runner_binary = ROOT / 'bin/saillet-runner'
    require(BINARY.is_file() and runner_binary.is_file(), 'Run make build runner first')
    with tempfile.TemporaryDirectory(prefix='saillet-build-input-') as directory:
        temp = Path(directory)
        tlsdir, extra_tls = temp / 'tls', temp / 'extra-tls'

        def tls_fixture(folder):
            result = subprocess.run(
                ['sh', str(ROOT / 'scripts/project-env.sh'), 'go', 'run',
                 str(ROOT / 'tests/integration/runner_fixture/main.go'), str(folder)],
                cwd=ROOT, capture_output=True, text=True, check=True, timeout=60)
            return json.loads(result.stdout)

        fingerprints = tls_fixture(tlsdir)
        extra_fingerprints = tls_fixture(extra_tls)
        port, tlsport = unused_port(), unused_port()
        origin = f'http://localhost:{port}'
        tlsorigin = f'https://localhost:{tlsport}'
        initial, password = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        environment = {key: value for key, value in os.environ.items() if not key.startswith('SAILLET_')}
        environment.update({
            'SAILLET_DATA_DIR': os.path.relpath(temp / 'data', ROOT),
            'SAILLET_DB_DRIVER': 'sqlite', 'SAILLET_DB_DSN': str(temp / 'data/test.db'),
            'SAILLET_PUBLIC_URL': origin, 'SAILLET_ADDR': f'127.0.0.1:{port}',
            'SAILLET_ADMIN_PASSWORD': initial, 'SAILLET_RUNNER_CA_DIR': str(temp / 'runner-ca'),
            'SAILLET_RUNNER_ADDR': f'127.0.0.1:{tlsport}',
            'SAILLET_RUNNER_TLS_CERT': str(tlsdir / 'server.pem'),
            'SAILLET_RUNNER_TLS_KEY': str(tlsdir / 'server-key.pem'),
            'SAILLET_RUNNER_LEASES_ENABLED': '1', 'SAILLET_RUNNER_SOURCES_ENABLED': '1',
            'SAILLET_RUNNER_CHECKOUT_ENABLED': '1', 'SAILLET_RUNNER_BUILD_INPUTS_ENABLED': '1',
        })
        for command in ('migrate', 'init-admin', 'init-runner-ca'):
            result = subprocess.run([BINARY, command], cwd=ROOT, env=environment,
                                    capture_output=True, timeout=30)
            require(result.returncode == 0, 'Fixture initialization failed: ' + command)
        for change in ({'SAILLET_RUNNER_BUILD_INPUTS_ENABLED': 'yes'},
                       {'SAILLET_RUNNER_CHECKOUT_ENABLED': '0'},
                       {'SAILLET_RUNNER_SOURCES_ENABLED': '0'},
                       {'SAILLET_RUNNER_LEASES_ENABLED': '0'}):
            result = subprocess.run([BINARY, 'serve'], cwd=ROOT, env={**environment, **change},
                                    capture_output=True, timeout=10)
            require(result.returncode != 0, 'Invalid build-input configuration accepted')

        logfile = (temp / 'server.log').open('ab')
        process = subprocess.Popen([BINARY, 'serve'], cwd=ROOT, env=environment,
                                   stdout=logfile, stderr=logfile)
        children = []
        proxy = None
        thread = None
        unblock = threading.Event()
        tickets = []
        outputs = []
        try:
            for _ in range(100):
                require(process.poll() is None, 'Build-input fixture exited unexpectedly')
                try:
                    with urllib.request.urlopen(origin + '/readyz', timeout=1) as response:
                        if response.status == 200:
                            break
                except OSError:
                    pass
                time.sleep(.1)
            else:
                raise AssertionError('Build-input fixture readiness failed')

            def request(path, body, cert=None, key=None):
                context = ssl.create_default_context(cafile=str(tlsdir / 'server-ca.pem'))
                if cert:
                    context.load_cert_chain(str(cert), str(key))
                req = urllib.request.Request(tlsorigin + '/runner/v1' + path,
                    data=json.dumps(body).encode(), headers={'Content-Type': 'application/json'})
                try:
                    response = urllib.request.urlopen(req, context=context, timeout=40)
                except urllib.error.HTTPError as error:
                    response = error
                with response:
                    raw = response.read()
                    if response.status == 206:
                        return response.status, response.headers, raw
                    payload = json.loads(raw)
                    return response.status, response.headers, payload.get('data') or payload.get('error')

            def ok(path, body, cert=None, key=None):
                status, _, data = request(path, body, cert, key)
                require(status == 200, 'Runner protocol failed: ' + path + ' status=' + str(status))
                return data

            def proof(result):
                lease = result['lease']
                tickets.append(result['task_ticket'])
                return {'operation_id': str(uuid.uuid4()), 'lease_id': lease['id'],
                        'attempt': lease['attempt'], 'generation': lease['generation'],
                        'input_hash': lease['input_hash'], 'task_ticket': result['task_ticket']}

            admin = Session(origin)
            admin.login('admin', initial)
            admin.ok('/auth/password', {'current_password': initial, 'new_password': password})
            admin.login('admin', password)
            project = admin.ok('/projects', {'name': 'Build input', 'slug': 'build-input-smoke'}, status=201)['id']
            other_project = admin.ok('/projects', {'name': 'Other', 'slug': 'build-input-other'}, status=201)['id']
            pool_body = {'project_id': project, 'name': 'Handoff pool', 'os': 'linux',
                         'architecture': 'arm64', 'trust_level': 'trusted', 'max_concurrent': 2,
                         'cpu_millis': 8000, 'memory_bytes': 16 * 1024**3, 'disk_bytes': 80 * 1024**3}
            pool = admin.ok('/runner-pools', pool_body, status=201)
            other_pool = admin.ok('/runner-pools', {**pool_body, 'project_id': other_project, 'name': 'Other'}, status=201)

            def enroll(pool_id, name, keydir, keyname, fingerprint):
                registration = admin.ok('/runner-pools/' + pool_id + '/registrations',
                    {'name': name, 'key_fingerprint': fingerprint}, status=201)
                enrolled = ok('/enroll', {'bootstrap_token': registration['bootstrap_token'],
                    'csr_pem': (keydir / (keyname + '.csr')).read_text(),
                    'os': 'linux', 'architecture': 'arm64'})
                cert = keydir / (name + '.pem')
                cert.write_text(enrolled['certificate_pem'])
                return cert, keydir / (keyname + '-key.pem'), enrolled['runner']

            producer_cert, producer_key, producer = enroll(pool['id'], 'producer', tlsdir, 'client', fingerprints['client'])
            consumer_cert, consumer_key, consumer = enroll(pool['id'], 'consumer', tlsdir, 'other', fingerprints['other'])
            outsider_cert, outsider_key, _ = enroll(other_pool['id'], 'outsider', extra_tls, 'client', extra_fingerprints['client'])
            require(producer['id'] != consumer['id'], 'Producer and consumer must be distinct identities')

            created = admin.ok('/projects/' + project + '/repositories', {'name': 'source'}, status=202)
            for _ in range(100):
                operation = admin.ok('/operations/' + created['operation_id'])
                if operation['status'] == 'succeeded':
                    break
                require(operation['status'] != 'failed', 'Repository initialization failed')
                time.sleep(.1)
            else:
                raise AssertionError('Repository initialization timed out')
            token, _ = admin.token(project, ['git:write'])
            source = temp / 'source'
            source.mkdir()
            git(source, 'init', '--initial-branch=main')
            git(source, 'config', 'user.name', 'Build input smoke')
            git(source, 'config', 'user.email', 'build-input@example.invalid')
            context_dir = source / 'services/app'
            (context_dir / 'build').mkdir(parents=True)
            dockerfile = b'FROM scratch\nCOPY ignored.txt /ignored.txt\n'
            (context_dir / 'build/Containerfile').write_bytes(dockerfile)
            (context_dir / 'build/Containerfile.dockerignore').write_bytes(b'ignored.txt\n')
            (context_dir / '.dockerignore').write_bytes(b'ignored.txt\n')
            (context_dir / 'ignored.txt').write_bytes(b'original pinned content\n')
            (context_dir / 'payload.bin').write_bytes(bytes(range(256)) * 10000)
            (source / 'README.md').write_text('root outside build context\n')
            git(source, 'add', '.')
            git(source, 'commit', '-m', 'Pinned build source')
            commit = git(source, 'rev-parse', 'HEAD')
            git(source, 'remote', 'add', 'origin', origin + '/git/build-input-smoke/source.git')
            git(source, 'push', 'origin', 'main', token=token['token'])
            definition = {'schema_version': 1, 'steps': [
                {'id': 'checkout', 'type': 'checkout', 'depends_on': []},
                {'id': 'build', 'type': 'build', 'depends_on': ['checkout'],
                 'context': 'services/app', 'dockerfile': 'build/Containerfile', 'timeout_seconds': 1800}]}
            published = admin.ok('/projects/' + project + '/pipelines',
                {'name': 'Immutable handoff', 'repository_id': created['repository']['id'],
                 'definition': definition}, status=201)
            def queue():
                return admin.ok('/pipelines/' + published['pipeline']['id'] + '/runs',
                    {'version_id': published['version']['id'], 'ref': 'main'}, status=202)['run']
            runs = [queue(), queue()]
            (context_dir / 'ignored.txt').write_bytes(b'changed after run was queued\n')
            git(source, 'add', '.')
            git(source, 'commit', '-m', 'Change branch after queue')
            git(source, 'push', 'origin', 'main', token=token['token'])

            def configuration(name, server_origin, cert, key, complete_checkout=False):
                work, config = temp / name, temp / (name + '.json')
                value = {'server_origin': server_origin, 'server_ca_file': str(tlsdir / 'server-ca.pem'),
                         'client_cert_file': str(cert), 'client_key_file': str(key),
                         'work_dir': str(work), 'architecture': 'arm64', 'free_slots': 1,
                         'complete_checkout': complete_checkout}
                config.write_text(json.dumps(value))
                config.chmod(0o600)
                return config, work

            def run_cli(*args, success=True):
                result = subprocess.run([runner_binary, *args], cwd=ROOT, capture_output=True,
                                        text=True, timeout=90)
                outputs.extend((result.stdout, result.stderr))
                require((result.returncode == 0) == success, 'Runner CLI exit mismatch: ' + result.stderr)
                return json.loads(result.stdout if result.returncode == 0 else result.stderr)

            checkouts = []
            for number in range(2):
                config, work = configuration('producer-' + str(number), tlsorigin, producer_cert, producer_key, True)
                outcome = run_cli('prepare-source', '--config', str(config))
                require(outcome['phase'] == 'checkout_completed' and outcome['execution_permitted'] is False,
                        'Producer did not complete verified checkout')
                journal = json.loads((work / 'journal.json').read_text())
                checkouts.append(journal)
            require({j['lease']['run_id'] for j in checkouts} == {r['id'] for r in runs},
                    'Producer did not complete both queued checkouts')

            operation_id = str(uuid.uuid4())
            claim_args = {'operation_id': operation_id, 'architecture': 'arm64', 'free_slots': 1}
            require(request('/build-inputs/claim', claim_args)[0] == 401, 'Anonymous consumer accepted')
            require(request('/build-inputs/claim', {**claim_args, 'job_id': str(uuid.uuid4())},
                            consumer_cert, consumer_key)[0] == 400, 'Client-selected build accepted')
            legacy = ok('/claim', claim_args, consumer_cert, consumer_key)
            require(legacy['lease'] is None and legacy['execution_permitted'] is False,
                    'Legacy claim assigned build input')
            require(request('/build-inputs/claim', claim_args, consumer_cert, consumer_key)[0] == 409,
                    'Cross-mode operation identifier was reused')
            outsider = ok('/build-inputs/claim', {**claim_args, 'operation_id': str(uuid.uuid4())},
                          outsider_cert, outsider_key)
            require(outsider['lease'] is None, 'Runner claimed input from another project')
            build_claim = ok('/build-inputs/claim', {**claim_args, 'operation_id': str(uuid.uuid4())},
                             consumer_cert, consumer_key)
            lease = build_claim['lease']
            require(lease['type'] == 'build' and lease['runner_id'] == consumer['id'] and
                    build_claim['execution_permitted'] is False, 'Build reservation identity was wrong')
            build_proof = proof(build_claim)
            require(request('/build-inputs/source', build_proof, producer_cert, producer_key)[0] in (401, 404, 409),
                    'Producer accessed consumer reservation')
            require(request('/build-inputs/source', {**build_proof, 'source_snapshot_id': str(uuid.uuid4())},
                            consumer_cert, consumer_key)[0] == 400, 'Client-selected snapshot accepted')
            input_result = ok('/build-inputs/source', build_proof, consumer_cert, consumer_key)
            binding = input_result['input']
            checkout = next(j for j in checkouts if j['lease']['run_id'] == lease['run_id'])
            require(input_result['execution_permitted'] is False and binding['execution_permitted'] is False and
                    binding['runner_id'] == consumer['id'] and binding['source_snapshot']['runner_id'] == producer['id'] and
                    binding['checkout_output']['runner_id'] == producer['id'] and
                    binding['checkout_output']['source_snapshot_id'] == binding['source_snapshot_id'] and
                    binding['source_snapshot_id'] == checkout['snapshot']['id'] and binding['commit_sha'] == commit,
                    'Producer provenance or immutable input binding changed')
            archive = bytearray()
            while len(archive) < binding['source_size_bytes']:
                offset = len(archive)
                status, headers, chunk = request('/build-inputs/content',
                    {**build_proof, 'offset': offset, 'length': 1 << 20}, consumer_cert, consumer_key)
                expected = min(1 << 20, binding['source_size_bytes'] - offset)
                require(status == 206 and headers['X-Saillet-Execution-Permitted'] == 'false' and
                        headers['X-Saillet-Source-SHA256'] == binding['source_sha256'] and len(chunk) == expected and
                        headers['Content-Range'] == f'bytes {offset}-{offset + expected - 1}/{binding["source_size_bytes"]}',
                        'Invalid source chunk')
                archive.extend(chunk)
            require(hashlib.sha256(archive).hexdigest() == binding['source_sha256'], 'Archive digest mismatch')
            require(request('/build-inputs/content', {**build_proof, 'offset': 0, 'length': (1 << 20) + 1},
                            consumer_cert, consumer_key)[0] == 422, 'Oversized chunk was accepted')
            released = ok('/release', build_proof, consumer_cert, consumer_key)
            require(released['lease']['status'] == 'released' and released['execution_permitted'] is False,
                    'Input-only reservation was not released')

            # Proxy drops committed replies and pauses selected chunks, exercising
            # the real client's retry and crash recovery without persisting tickets.
            drops = {'/build-inputs/claim', '/build-inputs/source'}
            captures = {}
            mode = {'crash': True, 'cancel': False}
            seen = threading.Event()
            lock = threading.Lock()
            upstream = ssl.create_default_context(cafile=str(tlsdir / 'server-ca.pem'))
            upstream.load_cert_chain(str(consumer_cert), str(consumer_key))

            class Proxy(http.server.BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass

                def do_POST(self):
                    self.forward()

                def do_GET(self):
                    self.forward()

                def forward(self):
                    body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
                    fields = json.loads(body) if body else {}
                    path = self.path.removeprefix('/runner/v1')
                    with lock:
                        if fields.get('task_ticket'):
                            tickets.append(fields['task_ticket'])
                        if fields.get('operation_id'):
                            captures.setdefault(path, []).append(fields['operation_id'])
                        cancel_wait = mode['cancel'] and path == '/build-inputs/content' and fields.get('offset', 0) > 0
                    if cancel_wait:
                        seen.set()
                        unblock.wait(timeout=30)
                    req = urllib.request.Request(tlsorigin + self.path, data=body or None,
                                                 method=self.command, headers={'Content-Type': 'application/json'})
                    try:
                        response = urllib.request.urlopen(req, context=upstream, timeout=40)
                    except urllib.error.HTTPError as error:
                        response = error
                    with response:
                        status, content, headers = response.status, response.read(), dict(response.headers)
                    with lock:
                        dropped = status == 200 and path in drops
                        if dropped:
                            drops.remove(path)
                        crash_wait = mode['crash'] and path == '/build-inputs/content' and fields.get('offset', 0) > 0
                    if dropped:
                        self.close_connection = True
                        try:
                            self.connection.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                        self.connection.close()
                        return
                    if crash_wait:
                        seen.set()
                        unblock.wait(timeout=30)
                    try:
                        self.send_response(status)
                        for key, value in headers.items():
                            if key.lower() not in ('server', 'date', 'content-length', 'connection', 'transfer-encoding'):
                                self.send_header(key, value)
                        self.send_header('Content-Length', str(len(content)))
                        self.send_header('Connection', 'close')
                        self.end_headers()
                        self.wfile.write(content)
                    except OSError:
                        pass

            proxy = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Proxy)
            proxy.daemon_threads = True
            proxy_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            proxy_tls.minimum_version = ssl.TLSVersion.TLSv1_3
            proxy_tls.load_cert_chain(str(tlsdir / 'server.pem'), str(tlsdir / 'server-key.pem'))
            proxy_tls.load_verify_locations(str(temp / 'runner-ca/ca.pem'))
            proxy_tls.verify_mode = ssl.CERT_REQUIRED
            proxy.socket = proxy_tls.wrap_socket(proxy.socket, server_side=True)
            thread = threading.Thread(target=proxy.serve_forever, daemon=True)
            thread.start()
            proxy_origin = 'https://localhost:' + str(proxy.server_address[1])
            config, work = configuration('consumer-resume', proxy_origin, consumer_cert, consumer_key)
            child = subprocess.Popen([runner_binary, 'prepare-build-input', '--config', str(config)],
                                     cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            children.append(child)
            require(seen.wait(timeout=60), 'Build input did not reach interruption checkpoint')
            checkpoint = json.loads((work / 'journal.json').read_text())
            require(checkpoint['phase'] == 'downloading' and checkpoint['downloaded_bytes'] > 0,
                    'Chunk progress was not durable before interruption')
            child.kill()
            stdout, stderr = child.communicate(timeout=10)
            outputs.extend((stdout, stderr))
            with lock:
                mode['crash'] = False
            unblock.set()
            prepared = run_cli('prepare-build-input', '--config', str(config))
            journal = json.loads((work / 'journal.json').read_text())
            require(prepared['phase'] == 'released' and prepared['execution_permitted'] is False and
                    journal['mode'] == 'build_input' and journal['claim_operation_id'] == checkpoint['claim_operation_id'] and
                    journal['lease']['id'] == checkpoint['lease']['id'], 'Interrupted transfer changed its reservation')
            require(not drops and all(len(captures.get(path, [])) >= 2 and captures[path][0] == captures[path][1]
                                      for path in ('/build-inputs/claim', '/build-inputs/source')),
                    'Lost replies did not replay the original operation')
            relative = Path(prepared['source_path'])
            require(not relative.is_absolute() and '..' not in relative.parts, 'Unsafe prepared source path')
            tree = work / relative
            require((tree / 'services/app/ignored.txt').read_bytes() == b'original pinned content\n' and
                    (tree / 'services/app/payload.bin').read_bytes() == bytes(range(256)) * 10000,
                    'Consumer did not receive pinned complete source')
            plan = prepared['plan']
            require(plan['context'] == 'services/app' and plan['dockerfile'] == 'build/Containerfile' and
                    plan['dockerfile_path'] == 'services/app/build/Containerfile' and
                    plan['dockerfile_sha256'] == hashlib.sha256(dockerfile).hexdigest() and
                    plan['context_file_count'] == 5 and
                    plan['dockerignore_present'] and plan['dockerfile_ignore_present'] and
                    plan['ignore_rules_applied'] is False and plan['execution_permitted'] is False,
                    'Build input plan or ignore semantics were incorrect')
            status = run_cli('status', '--work-dir', str(work))
            require(status['source_integrity'] == 'verified' and status['authorization_valid'] is False and
                    status['execution_permitted'] is False and status['plan'] == plan,
                    'Offline inspection implied build authority or changed the plan')
            wrong_source = run_cli('prepare-source', '--config', str(config), success=False)
            require(wrong_source['error']['code'] == 'WORKSPACE_SCOPE_MISMATCH',
                    'Checkout preparation accepted a build-input workspace')
            wrong_config = temp / 'wrong-mode.json'
            wrong_value = json.loads(config.read_text())
            wrong_value.update({'server_origin': tlsorigin, 'client_cert_file': str(producer_cert),
                                'client_key_file': str(producer_key), 'work_dir': str(temp / 'producer-0')})
            wrong_config.write_text(json.dumps(wrong_value))
            wrong_config.chmod(0o600)
            wrong_build = run_cli('prepare-build-input', '--config', str(wrong_config), success=False)
            require(wrong_build['error']['code'] == 'WORKSPACE_SCOPE_MISMATCH',
                    'Build-input preparation accepted a checkout workspace')
            run_id = journal['lease']['run_id']
            current = admin.ok('/runs/' + run_id)
            require(current['run']['status'] == 'pending' and
                    next(s for s in current['steps'] if s['type'] == 'checkout')['status'] == 'succeeded' and
                    next(s for s in current['steps'] if s['type'] == 'build')['status'] == 'queued',
                    'Input preparation changed build execution state')
            admin.ok('/runs/' + run_id + '/cancel', {}, revision=current['run']['revision'])
            canceled = admin.ok('/runs/' + run_id)
            require(next(s for s in canceled['steps'] if s['type'] == 'checkout')['status'] == 'succeeded',
                    'Cancellation erased completed checkout')

            # Cancel a second run while a chunk is in flight; the consumer must
            # not publish a verified or authorized result after revocation.
            with lock:
                mode['cancel'] = True
            seen.clear()
            unblock.clear()
            cancel_config, cancel_work = configuration('consumer-cancel', proxy_origin, consumer_cert, consumer_key)
            cancel_child = subprocess.Popen([runner_binary, 'prepare-build-input', '--config', str(cancel_config)],
                                            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            children.append(cancel_child)
            require(seen.wait(timeout=60), 'Cancel transfer did not reach checkpoint')
            cancel_journal = json.loads((cancel_work / 'journal.json').read_text())
            cancel_run = cancel_journal['lease']['run_id']
            require(cancel_run != run_id, 'Cancellation test selected wrong run')
            current = admin.ok('/runs/' + cancel_run)['run']
            admin.ok('/runs/' + cancel_run + '/cancel', {}, revision=current['revision'])
            unblock.set()
            stdout, stderr = cancel_child.communicate(timeout=60)
            outputs.extend((stdout, stderr))
            require(cancel_child.returncode != 0 and
                    json.loads((cancel_work / 'journal.json').read_text())['phase'] == 'blocked',
                    'Canceled reservation produced a verified input')
            current = admin.ok('/runs/' + cancel_run)
            require(next(s for s in current['steps'] if s['type'] == 'checkout')['status'] == 'succeeded' and
                    next(s for s in current['steps'] if s['type'] == 'build')['status'] == 'canceled',
                    'Cancellation damaged checkout history')
            (tree / 'services/app/ignored.txt').write_text('tampered after preparation')
            run_cli('status', '--work-dir', str(work), success=False)
            run_cli('prepare-build-input', '--config', str(config), success=False)
            for path in (work / 'journal.json', cancel_work / 'journal.json'):
                raw = path.read_bytes()
                require(b'task_ticket' not in raw and b'PRIVATE KEY' not in raw and
                        not any(ticket.encode() in raw for ticket in tickets), 'Journal contained credentials')
            require(not any(ticket in output for ticket in tickets for output in outputs),
                    'Runner output contained a task ticket')
            with sqlite3.connect(temp / 'data/test.db') as database:
                count = database.execute('SELECT count(*) FROM runner_leases WHERE id=?', (checkpoint['lease']['id'],)).fetchone()[0]
                require(count == 1, 'Recovery duplicated the reservation')
        finally:
            unblock.set()
            for child in children:
                if child.poll() is None:
                    child.kill()
                    child.communicate(timeout=10)
            if proxy is not None:
                proxy.shutdown()
                proxy.server_close()
            if thread is not None:
                thread.join(timeout=5)
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)
            logfile.close()
        print(json.dumps({name: 'passed' for name in (
            'cross_runner_pinned_provenance', 'legacy_claim_and_project_isolation',
            'chunk_bounds_and_archive_digest', 'non_root_context_and_ignore_semantics',
            'response_loss_and_SIGKILL_resume', 'cancellation_revokes_inflight_transfer',
            'workspace_mode_isolation_and_tamper_detection', 'no_execution_and_no_persisted_tickets')}, indent=2))


if __name__ == '__main__':
    main()
