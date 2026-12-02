#!/usr/bin/env python3
"""Runner identity over real TLS; no executor is installed, started, or simulated."""
import hashlib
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
from git_http_smoke import BINARY, require

ROOT = Path(__file__).resolve().parents[2]


def unused_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def main():
    require(BINARY.is_file(), 'Run make build first')
    with tempfile.TemporaryDirectory(prefix='saillet-runners-') as folder:
        temp = Path(folder)
        tlsdir = temp / 'tls'
        generated = subprocess.run(['sh', str(ROOT / 'scripts/project-env.sh'), 'go', 'run',
            str(ROOT / 'tests/integration/runner_fixture/main.go'), str(tlsdir)],
            capture_output=True, text=True, cwd=ROOT, timeout=60, check=True)
        fingerprints = json.loads(generated.stdout)
        port, tlsport = unused_port(), unused_port()
        origin, runner_origin = f'http://localhost:{port}', f'https://localhost:{tlsport}'
        initial, password = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        environment = {**os.environ, 'SAILLET_DATA_DIR': str(temp / 'data'),
            'SAILLET_DB_DRIVER': 'sqlite', 'SAILLET_DB_DSN': str(temp / 'data/test.db'),
            'SAILLET_ADDR': f'127.0.0.1:{port}', 'SAILLET_PUBLIC_URL': origin,
            'SAILLET_ADMIN_PASSWORD': initial, 'SAILLET_RUNNER_ADDR': f'127.0.0.1:{tlsport}',
            'SAILLET_RUNNER_CA_DIR': str(temp / 'runner-ca'),
            'SAILLET_RUNNER_TLS_CERT': str(tlsdir / 'server.pem'),
            'SAILLET_RUNNER_TLS_KEY': str(tlsdir / 'server-key.pem')}
        environment.pop('SAILLET_MASTER_KEY_FILE', None)
        def cli(command, env=environment):
            return subprocess.run([BINARY, command], env=env, capture_output=True, timeout=30)
        require(cli('init-runner-ca').returncode == 0, 'Explicit Runner CA init failed')
        keyfile = temp / 'runner-ca/ca-key.pem'
        key_digest = hashlib.sha256(keyfile.read_bytes()).digest()
        require(keyfile.stat().st_mode & 0o777 == 0o600, 'Runner CA key permission incorrect')
        require(cli('init-runner-ca').returncode != 0 and hashlib.sha256(keyfile.read_bytes()).digest() == key_digest, 'CA init overwrote existing key')
        require(not (temp / 'data/test.db').exists(), 'CA initialization unexpectedly opened DB')
        for command in ('migrate', 'migrate', 'init-admin'):
            require(cli(command).returncode == 0, 'CLI failed: ' + command)
        missing_tls = {**environment, 'SAILLET_RUNNER_TLS_KEY': ''}
        require(cli('serve', missing_tls).returncode != 0, 'Configured TLS accepted missing key')
        os.chmod(tlsdir / 'server-key.pem', 0o644)
        require(cli('serve').returncode != 0, 'TLS accepted unsafe private key mode')
        os.chmod(tlsdir / 'server-key.pem', 0o600)
        log = (temp / 'server.log').open('ab')
        def start():
            process = subprocess.Popen([BINARY, 'serve'], env=environment, stdout=log, stderr=log)
            for _ in range(100):
                if process.poll() is not None:
                    raise AssertionError('Runner fixture exited; see isolated test log')
                try:
                    with urllib.request.urlopen(origin + '/readyz', timeout=1) as response:
                        if response.status == 200:
                            return process
                except OSError:
                    pass
                time.sleep(.1)
            process.terminate(); process.wait(timeout=10)
            raise AssertionError('Runner fixture readiness timed out')
        def stop(process):
            if process.poll() is None:
                process.terminate(); process.wait(timeout=15)
        def context(certificate=None):
            ctx = ssl.create_default_context(cafile=str(tlsdir / 'server-ca.pem'))
            if certificate:
                ctx.load_cert_chain(str(certificate), str(tlsdir / 'client-key.pem'))
            return ctx
        def runner(path, body=None, certificate=None, ctx=None):
            req = urllib.request.Request(runner_origin + '/runner/v1' + path,
                data=json.dumps(body).encode() if body is not None else None,
                headers={'Content-Type': 'application/json'})
            try:
                with urllib.request.urlopen(req, context=ctx or context(certificate), timeout=5) as response:
                    return response.status, json.loads(response.read()).get('data')
            except urllib.error.HTTPError as error:
                return error.code, json.loads(error.read()).get('error')
        process = start()
        bootstrap_values = []
        try:
            owner = Session(origin); owner.login('admin', initial)
            owner.ok('/auth/password', {'current_password': initial, 'new_password': password})
            owner.login('admin', password)
            project = owner.ok('/projects', {'name': 'Runner smoke', 'slug': 'runner-smoke'}, status=201)['id']
            other = owner.ok('/projects', {'name': 'Other', 'slug': 'runner-other'}, status=201)['id']
            pool_body = {'project_id': project, 'name': 'Trusted Linux arm64', 'os': 'linux',
                'architecture': 'arm64', 'trust_level': 'trusted', 'max_concurrent': 1,
                'cpu_millis': 4000, 'memory_bytes': 8 * 1024**3, 'disk_bytes': 40 * 1024**3}
            pool = owner.ok('/runner-pools', pool_body, status=201, key='runner-pool-once')
            require(owner.ok('/runner-pools', pool_body, status=201, key='runner-pool-once')['id'] == pool['id'], 'Pool idempotency duplicated')
            require(owner.request('/runner-pools', {**pool_body, 'name': 'Too small', 'memory_bytes': 1})[0] == 422, 'Pool accepted insufficient declared capacity')
            require(owner.ok('/runner-pools?project_id=' + other)['items'] == [], 'Pool project filter leaked another project')
            registration_path = '/runner-pools/' + pool['id'] + '/registrations'
            registration_body = {'name': 'fixture-runner', 'key_fingerprint': fingerprints['client']}
            registration = owner.ok(registration_path, registration_body, status=201, key='register-runner-once')
            bootstrap_values.append(registration['bootstrap_token'])
            repeated = owner.ok(registration_path, registration_body, status=201, key='register-runner-once')
            require(repeated['runner']['id'] == registration['runner']['id'] and not repeated.get('bootstrap_token') and not repeated.get('secret_available'), 'Bootstrap secret replay or duplicate identity')
            enroll = {'bootstrap_token': registration['bootstrap_token'], 'csr_pem': (tlsdir / 'client.csr').read_text(), 'os': 'linux', 'architecture': 'arm64'}
            require(runner('/identity')[0] == 401, 'Identity allowed without mTLS')
            require(runner('/enroll', {**enroll, 'csr_pem': (tlsdir / 'other.csr').read_text()})[0] in (401, 403, 422), 'Bootstrap ignored preregistered key')
            require(runner('/enroll', {**enroll, 'architecture': 'amd64'})[0] in (401, 403, 422), 'Bootstrap ignored pool architecture')
            status, enrolled = runner('/enroll', enroll)
            require(status == 200, 'TLS enrollment failed: ' + str(status))
            client_cert = tlsdir / 'client.pem'; client_cert.write_text(enrolled['certificate_pem'])
            status, identity = runner('/identity', certificate=client_cert)
            require(status == 200 and identity['id'] == registration['runner']['id'], 'mTLS did not bind original identity')
            replay_status, replay = runner('/enroll', enroll)
            require(replay_status in (200, 201) and replay['certificate_pem'] == enrolled['certificate_pem'], 'Enrollment response-loss replay changed certificate')
            require(runner('/enroll', {**enroll, 'csr_pem': (tlsdir / 'other.csr').read_text()})[0] in (401, 403, 409, 422), 'Consumed bootstrap rebound to another key')
            renewal = {'csr_pem': enroll['csr_pem'], 'operation_id': str(uuid.uuid4())}
            require(runner('/renew', renewal, certificate=client_cert)[0] == 409, 'Certificate renewed before 12h window')
            # Age only the isolated certificate metadata to enter the 12h renewal window.
            with sqlite3.connect(temp / 'data/test.db') as db:
                db.execute("UPDATE runner_certificates SET created_at=datetime('now','-13 hours') WHERE runner_id=? AND status='active'", (identity['id'],))
            code, renewed = runner('/renew', renewal, certificate=client_cert)
            require(code == 200, 'Due certificate renewal failed: ' + str(code))
            renewed_cert = tlsdir / 'renewed.pem'; renewed_cert.write_text(renewed['certificate_pem'])
            require(runner('/identity', certificate=renewed_cert)[0] == 401, 'Unconfirmed certificate granted general identity access')
            require(runner('/identity', certificate=client_cert)[0] == 200, 'Renewal prematurely invalidated old certificate')
            repeat_code, repeat_renewal = runner('/renew', renewal, certificate=client_cert)
            require(repeat_code == 200 and repeat_renewal['certificate_pem'] == renewed['certificate_pem'], 'Renewal response-loss replay changed certificate')
            confirmed_code, confirmed = runner('/confirm', {'operation_id': renewal['operation_id']}, certificate=renewed_cert)
            require(confirmed_code == 200, 'New certificate confirmation failed')
            require(runner('/identity', certificate=client_cert)[0] == 401, 'Confirmed rotation left superseded certificate active')
            require(runner('/identity', certificate=renewed_cert)[0] == 200, 'Confirmed certificate not active')
            # Expiry is simulated only in this disposable fixture, never in real user data.
            with sqlite3.connect(temp / 'data/test.db') as db:
                db.execute("UPDATE runner_certificates SET not_after=datetime('now','-1 minute') WHERE runner_id=? AND status='active'", (identity['id'],))
                db.execute("UPDATE runner_identities SET certificate_expires_at=datetime('now','-1 minute') WHERE id=?", (identity['id'],))
            require(runner('/identity', certificate=renewed_cert)[0] == 401, 'Expired current certificate authenticated')
            latest = next(row for row in owner.ok('/runner-pools/' + pool['id'] + '/runners')['items'] if row['id'] == identity['id'])
            recovery = owner.ok('/runners/' + identity['id'] + '/recovery', {}, revision=latest['revision'], status=201)
            bootstrap_values.append(recovery['bootstrap_token'])
            recovery_body = {**enroll, 'bootstrap_token': recovery['bootstrap_token']}
            require(runner('/enroll', {**recovery_body, 'csr_pem': (tlsdir / 'other.csr').read_text()})[0] in (401, 403, 422), 'Recovery allowed replacement private key')
            recovered_code, recovered = runner('/enroll', recovery_body)
            require(recovered_code == 200 and recovered['runner']['id'] == identity['id'], 'Recovery changed original Runner ID')
            recovered_cert = tlsdir / 'recovered.pem'; recovered_cert.write_text(recovered['certificate_pem'])
            active_code, identity = runner('/identity', certificate=recovered_cert)
            require(active_code == 200, 'Recovered identity not active')
            client_cert = recovered_cert
            # All browser Runner management operations remain restricted to system admins.
            member_initial, member_password = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
            member = owner.ok('/users', {'username': 'runner-member', 'display_name': 'Member', 'password': member_initial}, status=201)
            owner.ok('/projects/' + project + '/members', {'user_id': member['id'], 'role': 'project_owner'}, status=201)
            ordinary = Session(origin); ordinary.login('runner-member', member_initial)
            ordinary.ok('/auth/password', {'current_password': member_initial, 'new_password': member_password})
            ordinary.login('runner-member', member_password)
            require(ordinary.request('/runner-pools?project_id=' + project)[0] == 403, 'Project owner obtained system Runner management')
            require(ordinary.request(registration_path, {'name': 'forbidden'})[0] == 403, 'Project owner created Runner identity')
            try:
                runner('/identity', ctx=ssl.create_default_context())
                raise AssertionError('Untrusted server TLS was accepted')
            except urllib.error.URLError:
                pass
            legacy = context(); legacy.maximum_version = ssl.TLSVersion.TLSv1_2
            try:
                runner('/identity', ctx=legacy)
                raise AssertionError('Runner listener accepted TLS below 1.3')
            except urllib.error.URLError:
                pass
            # Dedicated identity methods never appear on the browser listener.
            request = urllib.request.Request(origin + '/runner/v1/identity')
            try:
                urllib.request.urlopen(request, timeout=5)
                raise AssertionError('Browser listener exposed Runner identity route')
            except urllib.error.HTTPError as error:
                require(error.code == 404, 'Browser identity endpoint should be absent')
            # Revocation is checked again on each new request, independent of TLS validity.
            revoked = owner.ok('/runners/' + identity['id'] + '/revoke', {}, revision=identity['revision'])
            require(revoked['status'] == 'revoked', 'Runner revoke did not persist')
            require(runner('/identity', certificate=client_cert)[0] == 401, 'Revoked Runner still authenticated')
            require(runner('/renew', renewal, certificate=client_cert)[0] == 401, 'Revoked Runner renewed')
            require(owner.request('/runners/' + identity['id'] + '/recovery', {}, revision=revoked['revision'])[0] == 409, 'Recovery resurrected revoked identity')
            owner.ok('/runner-pools/' + pool['id'] + '/revoke', {}, revision=pool['revision'])
            require(owner.request(registration_path, {'name': 'after-revoke'})[0] == 409, 'Revoked pool issued bootstrap')
            flags = owner.ok('/system/capabilities')
            require(flags['runner_identity_management'] and flags['runner_enrollment'] and not flags['runner_leases'] and not flags['runner_execution'], 'Runner capabilities overclaimed')
            stop(process); process = start()
            require(runner('/identity', certificate=client_cert)[0] == 401, 'Restart lost revocation')
            owner = Session(origin); owner.login('admin', password)
            require(owner.ok('/runner-pools/' + pool['id'] + '/runners')['items'][0]['status'] == 'revoked', 'Revocation metadata not durable')
        finally:
            stop(process); log.close()
        for filename in ('data/test.db', 'data/test.db-wal', 'server.log'):
            file = temp / filename
            if file.exists():
                require(not any(value.encode() in file.read_bytes() for value in bootstrap_values), 'Bootstrap plaintext persisted in DB/log')
        print(json.dumps({name: 'passed' for name in ('explicit_CA_init_no_overwrite', 'TLS_config_and_key_permissions',
            'project_pool_declared_capacity', 'single_reveal_bootstrap_idempotency', 'real_TLS_CSR_bound_enrollment',
            'same_CSR_response_loss_recovery', 'mTLS_current_identity_and_revoke', 'due_renewal_pending_confirmation_supersession', 'expired_same_identity_same_key_recovery',
            'system_admin_only_management', 'no_premature_renewal_or_revoked_recovery',
            'separate_browser_and_Runner_listeners', 'no_bootstrap_plaintext_in_DB_log', 'restart_revocation_persistence')}, indent=2))


if __name__ == '__main__':
    main()
