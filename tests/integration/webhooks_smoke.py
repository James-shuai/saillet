#!/usr/bin/env python3
"""Exercise External Webhooks registration, HMAC signature verification, Inbox dedup, and pipeline trigger against bin/saillet."""
import hashlib
import hmac
import http.cookiejar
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

ROOT = Path(__file__).resolve().parents[2]
BINARY = ROOT / 'bin/saillet'


def require(cond, msg):
    if not cond:
        raise AssertionError(msg)


class Client:
    def __init__(self, origin):
        self.origin = origin
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def request(self, path, body=None, *, method=None, key=None):
        headers = {'Content-Type': 'application/json', 'Origin': self.origin}
        csrf = next((c.value for c in self.jar if c.name == 'saillet_csrf'), '')
        if csrf:
            headers['X-CSRF-Token'] = csrf
        if body is not None or method in ('POST', 'PATCH'):
            headers['Idempotency-Key'] = key or str(uuid.uuid4())
        req = urllib.request.Request(self.origin + '/api/v1' + path, data=json.dumps(body).encode() if body is not None else None, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=15) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def ok(self, path, body=None, *, status=200, **kw):
        code, payload = self.request(path, body, **kw)
        require(code == status, f'{path}: expected {status}, got {code}: {payload}')
        return payload['data']


def post_webhook(url, raw_body, headers):
    req = urllib.request.Request(url, data=raw_body, headers={'Content-Type': 'application/json', **headers}, method='POST')
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def main():
    require(BINARY.is_file(), 'Run make build first')
    with tempfile.TemporaryDirectory(prefix='saillet-webhook-smoke-') as tmp:
        tmp = Path(tmp)
        sock = socket.socket(); sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]; sock.close()
        origin = f'http://localhost:{port}'
        pw1, pw2 = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        env = {
            **os.environ,
            'SAILLET_DB_DRIVER': 'sqlite',
            'SAILLET_DB_DSN': str(tmp / 'platform.db'),
            'SAILLET_DATA_DIR': str(tmp),
            'SAILLET_ADDR': f'127.0.0.1:{port}',
            'SAILLET_PUBLIC_URL': origin,
            'SAILLET_ADMIN_PASSWORD': pw1,
        }
        env.pop('SAILLET_MASTER_KEY_FILE', None)
        for cmd in ['migrate', 'init-admin', 'init-master-key']:
            require(subprocess.run([BINARY, cmd], env=env, capture_output=True).returncode == 0, cmd + ' failed')
        log = open(tmp / 'server.log', 'wb')
        proc = subprocess.Popen([BINARY, 'serve'], env=env, stdout=log, stderr=log)
        try:
            admin = Client(origin)
            for _ in range(60):
                try:
                    with urllib.request.urlopen(origin + '/readyz', timeout=2) as r:
                        if r.status == 200:
                            break
                except OSError:
                    time.sleep(0.1)
            else:
                raise AssertionError('server not ready')

            admin.ok('/auth/login', {'username': 'admin', 'password': pw1})
            admin.ok('/auth/password', {'current_password': pw1, 'new_password': pw2})
            admin.ok('/auth/login', {'username': 'admin', 'password': pw2})

            proj = admin.ok('/projects', {'name': 'Webhook Smoke', 'slug': 'wh-smoke', 'description': 'WH'}, status=201)
            pid = proj['id']
            repo_res = admin.ok(f'/projects/{pid}/repositories', {'name': 'svc'}, status=202)
            rid = repo_res['repository']['id']
            for _ in range(50):
                if admin.ok('/operations/' + repo_res['operation_id'])['status'] == 'succeeded':
                    break
                time.sleep(0.1)
            else:
                raise AssertionError('repo init timeout')

            pipe = admin.ok(f'/projects/{pid}/pipelines', {
                'name': 'ci',
                'repository_id': rid,
                'definition': {
                    'schema_version': 1,
                    'steps': [
                        {'id': 'src', 'type': 'checkout', 'depends_on': [], 'timeout_seconds': 300},
                        {'id': 'bld', 'type': 'build', 'depends_on': ['src'], 'context': '.', 'dockerfile': 'Dockerfile', 'timeout_seconds': 300},
                    ],
                },
            }, status=201)
            pipe_id = pipe['pipeline']['id']

            wh = admin.ok(f'/projects/{pid}/webhooks', {
                'provider': 'github',
                'repository_id': rid,
                'pipeline_id': pipe_id,
                'target_ref': 'refs/heads/main',
            }, status=201)
            reg_id = wh['registration']['id']
            wh_secret = wh['webhook_secret']
            require(len(wh_secret) >= 32, 'missing one-time webhook secret')

            # Secret must not appear in list
            listed = admin.ok(f'/projects/{pid}/webhooks')['items']
            require(wh_secret not in json.dumps(listed), 'webhook secret leaked in list')

            hook_url = f'{origin}/api/v1/webhooks/github/{reg_id}'
            commit_sha = 'a' * 40
            body = json.dumps({'ref': 'refs/heads/main', 'after': commit_sha}).encode()
            sig = 'sha256=' + hmac.new(wh_secret.encode(), body, hashlib.sha256).hexdigest()

            # Invalid signature rejected
            bad_code, _ = post_webhook(hook_url, body, {'X-GitHub-Delivery': 'deliv-1', 'X-GitHub-Event': 'push', 'X-Hub-Signature-256': 'sha256=' + '0' * 64})
            require(bad_code == 401, f'expected 401 for bad sig, got {bad_code}')

            # Valid delivery dispatches pipeline run
            c1, p1 = post_webhook(hook_url, body, {'X-GitHub-Delivery': 'deliv-1', 'X-GitHub-Event': 'push', 'X-Hub-Signature-256': sig})
            require(c1 == 202 and p1['data']['deduplicated'] is False and p1['data']['status'] == 'dispatched', f'unexpected first delivery: {c1} {p1}')
            run_id = p1['data']['run_id']
            require(bool(run_id), 'missing dispatched run_id')

            # Duplicate delivery is deduplicated without creating second run
            c2, p2 = post_webhook(hook_url, body, {'X-GitHub-Delivery': 'deliv-1', 'X-GitHub-Event': 'push', 'X-Hub-Signature-256': sig})
            require(c2 == 202 and p2['data']['deduplicated'] is True and p2['data']['run_id'] == run_id, f'unexpected duplicate delivery: {c2} {p2}')

            # Revoked webhook rejects new deliveries
            admin.ok(f'/webhooks-config/{reg_id}/revoke', {}, status=200)
            c3, _ = post_webhook(hook_url, body, {'X-GitHub-Delivery': 'deliv-2', 'X-GitHub-Event': 'push', 'X-Hub-Signature-256': sig})
            require(c3 == 404, f'expected 404 after revoke, got {c3}')

            print(json.dumps({'webhooks_smoke': 'passed', 'dispatched_run_id': run_id}, indent=2))
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            log.close()


if __name__ == '__main__':
    main()
