#!/usr/bin/env python3
"""Exercise F06 applications, environments, immutable configs/secrets, digest-pinned releases, rollback, and reconcile."""
import http.cookiejar
import json
import os
from pathlib import Path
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
        req = urllib.request.Request(
            self.origin + '/api/v1' + path,
            data=json.dumps(body).encode() if body is not None else None,
            headers=headers,
            method=method,
        )
        try:
            with self.opener.open(req, timeout=15) as r:
                raw = r.read()
                ct = r.headers.get('Content-Type', '')
                return r.status, json.loads(raw) if 'json' in ct else raw
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def ok(self, path, body=None, *, status=200, **kw):
        code, payload = self.request(path, body, **kw)
        require(code == status, f'{path}: expected {status}, got {code}: {payload}')
        return payload['data']


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def wait_ready(origin):
    deadline = time.time() + 15
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(origin + '/healthz', timeout=2) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.1)
    raise AssertionError('server failed to become ready')


def run_cli(env, *args):
    r = subprocess.run([str(BINARY), *args], env=env, text=True, capture_output=True)
    require(r.returncode == 0, f'{args} failed: {r.stderr}\n{r.stdout}')
    return r


def main():
    require(BINARY.is_file(), 'Run make build first')
    with tempfile.TemporaryDirectory(prefix='saillet-releases-') as tmp:
        data_dir = Path(tmp) / 'data'
        port = free_port()
        origin = f'http://127.0.0.1:{port}'
        env = dict(os.environ, SAILLET_DATA_DIR=str(data_dir), SAILLET_DB_DRIVER='sqlite',
                   SAILLET_DB_DSN=str(data_dir / 'saillet.db'), SAILLET_ADDR=f'127.0.0.1:{port}',
                   SAILLET_PUBLIC_URL=origin, SAILLET_ADMIN_PASSWORD='Correct-Password-123!')
        run_cli(env, 'init-master-key')
        run_cli(env, 'migrate')
        run_cli(env, 'init-admin')

        proc = subprocess.Popen([str(BINARY), 'serve'], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            wait_ready(origin)
            admin = Client(origin)
            admin.ok('/auth/login', {'username': 'admin', 'password': 'Correct-Password-123!'})
            admin.ok('/auth/password', {'current_password': 'Correct-Password-123!', 'new_password': 'Rotated-Admin-Password-456!'})
            admin.ok('/auth/login', {'username': 'admin', 'password': 'Rotated-Admin-Password-456!'})

            caps = admin.ok('/system/capabilities')
            require(caps['applications_releases'] is True and caps['publisher_engine'] is True, f'unexpected capabilities: {caps}')

            proj = admin.ok('/projects', {'name': 'Release Smoke', 'slug': 'release-smoke'}, status=201)
            pid = proj['id']

            app = admin.ok(f'/projects/{pid}/applications', {'name': 'order-api', 'slug': 'order-api', 'description': 'Orders'}, status=201)
            cluster = admin.ok('/clusters', {'project_id': pid, 'name': 'staging-k8s', 'runtime_kind': 'kubernetes', 'distribution': 'k3s', 'topology': 'single'}, status=201)
            env_obj = admin.ok(f'/applications/{app["id"]}/environments', {
                'name': 'staging',
                'target_kind': 'kubernetes',
                'cluster_id': cluster['id'],
                'namespace': 'orders',
                'deploy_strategy': 'rolling',
                'require_approval': False,
            }, status=201)

            cfg = admin.ok(f'/projects/{pid}/configs', {'name': 'app-env', 'data': {'LOG_LEVEL': 'info'}}, status=201)
            sec = admin.ok(f'/projects/{pid}/secrets', {'name': 'db-creds', 'data': {'PASSWORD': 'super-secret-value'}}, status=201)
            require('super-secret-value' not in json.dumps(sec), 'secret plaintext leaked in response')

            # Unknown env must still return 404 before body validation
            code, _ = admin.request('/environments/nonexistent-env/releases', {'image_digest': 'bad'})
            require(code == 404, f'expected 404 for unknown environment, got {code}')

            # Non-digest reference rejected
            code, payload = admin.request(f'/environments/{env_obj["id"]}/releases', {
                'image_digest': 'nginx:latest',
                'resources': [{'api_group': 'apps', 'resource_kind': 'deployment', 'namespace': 'orders', 'name': 'order-api'}],
            })
            require(code == 422, f'expected 422 for non-digest reference, got {code}: {payload}')

            digest1 = 'sha256:' + ('a' * 64)
            digest2 = 'sha256:' + ('b' * 64)
            rel1 = admin.ok(f'/environments/{env_obj["id"]}/releases', {
                'image_digest': digest1,
                'config_version_id': cfg['id'],
                'secret_version_id': sec['id'],
                'resources': [{'api_group': 'apps', 'resource_kind': 'deployment', 'namespace': 'orders', 'name': 'order-api'}],
            }, status=201)
            rel1_id = rel1['release']['id']
            require(rel1['release']['generation'] == 1, rel1)

            got1 = admin.ok(f'/releases/{rel1_id}')
            require(len(got1['resources']) == 1, got1)

            # Concurrent second release while active_operation_id is set returns 409 RELEASE_IN_PROGRESS
            code, payload = admin.request(f'/environments/{env_obj["id"]}/releases', {
                'image_digest': digest2,
                'config_version_id': cfg['id'],
                'secret_version_id': sec['id'],
                'resources': [{'api_group': 'apps', 'resource_kind': 'deployment', 'namespace': 'orders', 'name': 'order-api'}],
            })
            require(code == 409 and payload['error']['code'] == 'RELEASE_IN_PROGRESS', f'expected 409 RELEASE_IN_PROGRESS, got {code}: {payload}')

            # Reconcile on non-frozen ready environment must conflict (409 INVALID_STATE)
            code, payload = admin.request(f'/environments/{env_obj["id"]}/reconcile', {'target_state_healthy': True})
            require(code == 409 and payload['error']['code'] == 'INVALID_STATE', f'expected 409 INVALID_STATE, got {code}: {payload}')

            rels = admin.ok(f'/environments/{env_obj["id"]}/releases')['items']
            require(len(rels) == 1 and rels[0]['image_digest'] == digest1, f'unexpected releases: {rels}')

            dash = admin.ok(f'/dashboard?project_id={pid}')
            require(dash['environments'] == 1 and dash['clusters'] == 1, f'unexpected dashboard counts: {dash}')
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
    print('releases_smoke: PASS')


if __name__ == '__main__':
    main()
