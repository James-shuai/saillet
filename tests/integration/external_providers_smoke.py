#!/usr/bin/env python3
"""Compiled control-plane smoke; disposable secrets, no external provider calls."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid

from git_http_smoke import BINARY, BrowserSession, require


class Session(BrowserSession):
    def request(self, path, body=None, *, method=None, key=None, revision=None):
        headers = {'Content-Type': 'application/json', 'Origin': self.origin}
        csrf = next((c.value for c in self.jar if c.name == 'saillet_csrf'), '')
        if csrf:
            headers['X-CSRF-Token'] = csrf
        if body is not None or method in ('POST', 'PATCH'):
            headers['Idempotency-Key'] = key or str(uuid.uuid4())
        if revision is not None:
            headers['If-Match'] = str(revision)
        request = urllib.request.Request(self.origin + '/api/v1' + path,
            data=json.dumps(body).encode() if body is not None else None,
            headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=10) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())


def main():
    require(BINARY.is_file(), 'Run make build first')
    with tempfile.TemporaryDirectory(prefix='saillet-external-') as directory:
        temp = Path(directory)
        sock = socket.socket()
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
        sock.close()
        origin = f'http://localhost:{port}'
        password, next_password = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        keyfile = temp / 'keys/master-keyring.json'
        environment = {**os.environ, 'SAILLET_DATA_DIR': str(temp),
            'SAILLET_DB_DRIVER': 'sqlite', 'SAILLET_DB_DSN': str(temp / 'test.db'),
            'SAILLET_ADDR': f'127.0.0.1:{port}', 'SAILLET_PUBLIC_URL': origin,
            'SAILLET_ADMIN_PASSWORD': password, 'SAILLET_MASTER_KEY_FILE': str(keyfile)}
        result = subprocess.run([BINARY, 'init-master-key'], env=environment, capture_output=True, timeout=20)
        require(result.returncode == 0, 'Master key initialization failed')
        require(keyfile.stat().st_mode & 0o777 == 0o600, 'Master key permission mismatch')
        digest = hashlib.sha256(keyfile.read_bytes()).digest()
        repeat = subprocess.run([BINARY, 'init-master-key'], env=environment, capture_output=True, timeout=20)
        require(repeat.returncode != 0 and hashlib.sha256(keyfile.read_bytes()).digest() == digest, 'Existing master key overwritten')
        require(not (temp / 'test.db').exists(), 'Master key initialization opened database')
        for command in ('migrate', 'migrate', 'init-admin'):
            require(subprocess.run([BINARY, command], env=environment, capture_output=True, timeout=30).returncode == 0, 'CLI failed: ' + command)
        for invalid in (temp / 'missing-key', temp / 'invalid-key'):
            if invalid.name == 'invalid-key':
                invalid.write_text('{}')
                invalid.chmod(0o600)
            rejected = subprocess.run([BINARY, 'serve'], env={**environment, 'SAILLET_MASTER_KEY_FILE': str(invalid)}, capture_output=True, timeout=10)
            require(rejected.returncode != 0, 'Invalid explicit keyring accepted')
        tokens = [secrets.token_urlsafe(32) for _ in range(4)]
        with (temp / 'server.log').open('wb') as logfile:
            process = subprocess.Popen([BINARY, 'serve'], env=environment, stdout=logfile, stderr=logfile)
            try:
                for _ in range(100):
                    try:
                        with urllib.request.urlopen(origin + '/readyz', timeout=1) as response:
                            if response.status == 200:
                                break
                    except OSError:
                        pass
                    time.sleep(.1)
                else:
                    raise AssertionError('Server readiness failed')
                owner = Session(origin)
                owner.login('admin', password)
                owner.ok('/auth/password', {'current_password': password, 'new_password': next_password})
                owner.login('admin', next_password)
                project = owner.ok('/projects', {'name': 'External smoke', 'slug': 'external-smoke'}, status=201)['id']
                other = owner.ok('/projects', {'name': 'Other', 'slug': 'other-external'}, status=201)['id']
                endpoint_body = {'project_id': project, 'name': 'GitHub', 'provider': 'github', 'base_url': 'https://api.github.com', 'allowed_cidrs': []}
                endpoint = owner.ok('/provider-endpoints', endpoint_body, status=201)
                for url in ('http://api.github.com', 'file:///etc/passwd', 'https://127.0.0.1', 'https://169.254.169.254', 'https://[::1]', 'https://user:pass@example.com'):
                    code, _ = owner.request('/provider-endpoints', {**endpoint_body, 'base_url': url})
                    require(code == 422, 'Unsafe endpoint accepted')
                code, _ = owner.request('/provider-endpoints', {**endpoint_body, 'allowed_cidrs': ['0.0.0.0/0']})
                require(code == 422, 'Broad address grant accepted')
                expiry = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)).isoformat()
                body = {'name': 'Write-only', 'provider': 'github', 'secret': tokens[0], 'expires_at': expiry}
                path = f'/projects/{project}/external-credentials'
                credential = owner.ok(path, body, status=201, key='external-create-once')
                replay = owner.ok(path, body, status=201, key='external-create-once')
                require(replay['id'] == credential['id'], 'Credential replay duplicated record')
                require(all(word not in json.dumps(replay) for word in (tokens[0], 'ciphertext', 'nonce')), 'Secret leaked in metadata')
                connection = {'name': 'GitHub connection', 'endpoint_id': endpoint['id'], 'credential_id': credential['id']}
                integration = owner.ok(f'/projects/{project}/integrations', connection, status=201)
                require(integration['status'] == 'unverified', 'Saving configuration claimed successful connection')
                capabilities = owner.ok('/integrations/' + integration['id'] + '/capabilities')
                require(capabilities['read_refs'] and not capabilities['ssh'] and not capabilities['webhooks'] and not capabilities['clone'], 'Capabilities overclaimed')
                code, _ = owner.request(f'/projects/{other}/integrations', connection)
                require(code == 404, 'Cross-project endpoint or credential accepted')
                rotate = '/external-credentials/' + credential['id'] + '/rotate'
                rotated = owner.ok(rotate, {'secret': tokens[1]}, revision=1)
                require(rotated['current_version'] == 2 and rotated['expires_at'] is not None, 'Rotation lost expiry or version')
                require(owner.request(rotate, {'secret': tokens[2]}, revision=1)[0] == 409, 'Stale rotation accepted')
                rotated = owner.ok(rotate, {'secret': tokens[2], 'expires_at': None}, revision=2)
                require(rotated['expires_at'] is None, 'Explicit expiry clear ignored')
                codeup_endpoint = owner.ok('/provider-endpoints', {**endpoint_body, 'name': 'Pending Codeup', 'provider': 'codeup', 'base_url': 'https://codeup.aliyun.com'}, status=201)
                codeup_credential = owner.ok(path, {'name': 'Pending Codeup', 'provider': 'codeup', 'secret': tokens[3]}, status=201)
                codeup = owner.ok(f'/projects/{project}/integrations', {'name': 'Pending', 'endpoint_id': codeup_endpoint['id'], 'credential_id': codeup_credential['id']}, status=201)
                caps = owner.ok('/integrations/' + codeup['id'] + '/capabilities')
                require(not any(caps.values()), 'Codeup unimplemented capability claimed')
                test = owner.ok('/integrations/' + codeup['id'] + '/test', {}, key='unsupported-test-once')
                require(test['status'] == 'failed' and test['error_code'] == 'capability_not_supported', 'Unsupported provider test claimed success')
                repeated = owner.ok('/integrations/' + codeup['id'] + '/test', {}, key='unsupported-test-once')
                require(repeated['checked_at'] == test['checked_at'], 'Connection test replay not stable')
                reporter_password, reporter_next = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
                reporter_user = owner.ok('/users', {'username': 'reporter', 'display_name': 'Reporter', 'password': reporter_password}, status=201)
                owner.ok(f'/projects/{project}/members', {'user_id': reporter_user['id'], 'role': 'reporter'}, status=201)
                reporter = Session(origin)
                reporter.login('reporter', reporter_password)
                reporter.ok('/auth/password', {'current_password': reporter_password, 'new_password': reporter_next})
                reporter.login('reporter', reporter_next)
                for hidden_path in (path, '/provider-endpoints', '/provider-endpoints?project_id=' + project):
                    require(reporter.request(hidden_path)[0] in (403, 404), 'Reporter obtained credential management metadata')
                require(reporter.request(path, body)[0] in (403, 404), 'Reporter created external credential')
                revoked = owner.ok('/external-credentials/' + credential['id'] + '/revoke', {})
                require(revoked['revoked_at'] is not None, 'Credential not revoked')
                require(owner.request(rotate, {'secret': tokens[0]}, revision=revoked['revision'])[0] == 409, 'Revoked credential revived')
                listed = owner.ok(f'/projects/{project}/integrations')['items']
                require(next(i for i in listed if i['id'] == integration['id'])['status'] == 'failed', 'Revoked credential shown ready')
                owner.ok('/integrations/' + integration['id'] + '/revoke', {}, revision=integration['revision'])
                exposed = json.dumps([owner.ok(path), owner.ok('/audits'), listed])
                require(not any(t in exposed for t in tokens), 'Plain secret exposed by API')
            finally:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        for filename in ('test.db', 'test.db-wal', 'test.db-shm', 'server.log'):
            file = temp / filename
            if file.exists():
                require(not any(token.encode() in file.read_bytes() for token in tokens), 'Plain secret persisted in disposable fixture')
        print(json.dumps({name: 'passed' for name in ('explicit_key_init_and_no_overwrite', 'invalid_key_startup_refused', 'registered_endpoint_validation', 'encrypted_write_only_credentials', 'rotation_expiry_and_revocation', 'cross_project_and_role_isolation', 'truthful_capabilities_and_test_replay', 'no_plaintext_in_database_log_or_audit')}, indent=2))


if __name__ == '__main__':
    main()
