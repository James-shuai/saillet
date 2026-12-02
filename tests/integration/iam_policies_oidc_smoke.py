#!/usr/bin/env python3
"""Exercise OIDC provider config, Teams/Groups, 5D Resource Policies, and K8s/Docker admission against bin/saillet."""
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


def main():
    require(BINARY.is_file(), 'Run make build first')
    with tempfile.TemporaryDirectory(prefix='saillet-iam-smoke-') as tmp:
        tmp = Path(tmp)
        sock = socket.socket(); sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]; sock.close()
        origin = f'http://localhost:{port}'
        pw1, pw2 = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        dev_pw1, dev_pw2 = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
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

            proj = admin.ok('/projects', {'name': 'IAM Smoke', 'slug': 'iam-smoke', 'description': 'IAM'}, status=201)
            pid = proj['id']
            dev_user = admin.ok('/users', {'username': 'devpol', 'display_name': 'Dev Pol', 'password': dev_pw1}, status=201)
            admin.ok(f'/projects/{pid}/members', {'user_id': dev_user['id'], 'role': 'developer'}, status=201)

            dev = Client(origin)
            dev.ok('/auth/login', {'username': 'devpol', 'password': dev_pw1})
            dev.ok('/auth/password', {'current_password': dev_pw1, 'new_password': dev_pw2})
            dev.ok('/auth/login', {'username': 'devpol', 'password': dev_pw2})

            # OIDC provider creation & loopback rejection in production mode
            code_http, _ = admin.request('/oidc/providers', {
                'name': 'bad-http', 'issuer': 'http://idp.example.com', 'auth_url': 'http://idp.example.com/auth',
                'token_url': 'http://idp.example.com/token', 'jwks_url': 'http://idp.example.com/jwks', 'client_id': 'c1',
            })
            require(code_http == 422, f'expected HTTPS required 422, got {code_http}')
            oidc = admin.ok('/oidc/providers', {
                'name': 'corp-sso', 'issuer': 'https://sso.example.com', 'auth_url': 'https://sso.example.com/auth',
                'token_url': 'https://sso.example.com/token', 'jwks_url': 'https://sso.example.com/jwks',
                'client_id': 'saillet-web', 'client_secret': 'super-secret-oidc-val',
            }, status=201)
            require('super-secret-oidc-val' not in json.dumps(oidc), 'OIDC secret leaked')

            # Teams + Groups + 5D Policy UNION / DENY
            team = admin.ok(f'/projects/{pid}/teams', {'name': 'backend-team'}, status=201)
            grp = admin.ok('/groups', {'name': 'eng-group', 'description': 'Eng'}, status=201)
            admin.ok(f'/groups/{grp["id"]}/members', {'user_id': dev_user['id']}, status=201)
            admin.ok(f'/teams/{team["id"]}/groups', {'group_id': grp['id'], 'role': 'developer'}, status=201)

            admin.ok(f'/projects/{pid}/policies', {
                'subject_type': 'team', 'subject_id': team['id'], 'effect': 'allow',
                'action': 'read', 'resource_type': 'k8s_pod', 'namespace': 'prod', 'match_labels': {'app': 'web'},
            }, status=201)
            admin.ok(f'/projects/{pid}/policies', {
                'subject_type': 'team', 'subject_id': team['id'], 'effect': 'allow',
                'action': 'read', 'resource_type': 'k8s_pod', 'namespace': 'prod', 'match_labels': {'app': 'api'},
            }, status=201)

            res_api = dev.ok('/policies/evaluate', {
                'project_id': pid, 'action': 'read', 'resource_type': 'k8s_pod',
                'cluster_id': 'c1', 'namespace': 'prod', 'labels': {'app': 'api'},
            })
            require(res_api['allowed'] is True, f'expected union allow for api, got {res_api}')

            # Explicit deny overrides allow
            admin.ok(f'/projects/{pid}/policies', {
                'subject_type': 'user', 'subject_id': dev_user['id'], 'effect': 'deny',
                'action': 'read', 'resource_type': 'k8s_pod', 'namespace': 'prod', 'match_labels': {'app': 'api'},
            }, status=201)
            res_denied = dev.ok('/policies/evaluate', {
                'project_id': pid, 'action': 'read', 'resource_type': 'k8s_pod',
                'cluster_id': 'c1', 'namespace': 'prod', 'labels': {'app': 'api'},
            })
            require(res_denied['allowed'] is False, f'expected explicit deny, got {res_denied}')

            # Admission validation rejects privileged / docker.sock
            adm_bad = dev.ok('/admission/validate', {
                'target': 'docker',
                'docker': {
                    'project_id': pid, 'team_id': team['id'],
                    'mounts': [{'type': 'bind', 'source': '/var/run/docker.sock', 'target': '/var/run/docker.sock'}],
                    'privileged': True,
                },
            })
            require(adm_bad['allowed'] is False, f'expected docker admission deny, got {adm_bad}')

            print(json.dumps({'iam_policies_oidc_smoke': 'passed'}, indent=2))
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
