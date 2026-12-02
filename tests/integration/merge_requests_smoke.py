#!/usr/bin/env python3
"""Exercise Merge Requests, branch protection, non-author approval, and conditional merge against bin/saillet."""
import base64
import datetime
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

    def request(self, path, body=None, *, method=None, key=None, headers_extra=None):
        headers = {'Content-Type': 'application/json', 'Origin': self.origin}
        csrf = next((c.value for c in self.jar if c.name == 'saillet_csrf'), '')
        if csrf:
            headers['X-CSRF-Token'] = csrf
        if body is not None or method in ('POST', 'PATCH'):
            headers['Idempotency-Key'] = key or str(uuid.uuid4())
        if headers_extra:
            headers.update(headers_extra)
        req = urllib.request.Request(
            self.origin + '/api/v1' + path,
            data=json.dumps(body).encode() if body is not None else None,
            headers=headers,
            method=method,
        )
        try:
            with self.opener.open(req, timeout=15) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read())

    def ok(self, path, body=None, *, status=200, **kw):
        code, payload = self.request(path, body, **kw)
        require(code == status, f'{path}: expected {status}, got {code}: {payload}')
        return payload['data']


def git(cwd, *args, token=None, username='admin', ok=True):
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env.update({
        'GIT_TERMINAL_PROMPT': '0',
        'GIT_CONFIG_NOSYSTEM': '1',
        'GIT_CONFIG_GLOBAL': os.devnull,
        'GIT_CONFIG_COUNT': '1',
        'GIT_CONFIG_KEY_0': 'credential.helper',
        'GIT_CONFIG_VALUE_0': '',
    })
    if token:
        auth = base64.b64encode((username + ':' + token).encode()).decode()
        env.update({'GIT_CONFIG_COUNT': '2', 'GIT_CONFIG_KEY_1': 'http.extraHeader', 'GIT_CONFIG_VALUE_1': 'Authorization: Basic ' + auth})
    res = subprocess.run(['git', *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=45)
    if ok:
        require(res.returncode == 0, f'git {args} failed: {res.stderr}')
    else:
        require(res.returncode != 0, f'git {args} unexpectedly succeeded')
    return res.stdout.strip()


def main():
    require(BINARY.is_file(), 'Run make build first')
    with tempfile.TemporaryDirectory(prefix='saillet-mr-smoke-') as tmp:
        tmp = Path(tmp)
        sock = socket.socket()
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
        sock.close()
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
        for cmd in ['migrate', 'init-admin']:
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

            proj = admin.ok('/projects', {'name': 'MR Smoke', 'slug': 'mr-smoke', 'description': 'MR test'}, status=201)
            pid = proj['id']
            dev_user = admin.ok('/users', {'username': 'devmr', 'display_name': 'Dev MR', 'password': dev_pw1}, status=201)
            admin.ok(f'/projects/{pid}/members', {'user_id': dev_user['id'], 'role': 'developer'}, status=201)

            dev = Client(origin)
            dev.ok('/auth/login', {'username': 'devmr', 'password': dev_pw1})
            dev.ok('/auth/password', {'current_password': dev_pw1, 'new_password': dev_pw2})
            dev.ok('/auth/login', {'username': 'devmr', 'password': dev_pw2})

            repo_res = admin.ok(f'/projects/{pid}/repositories', {'name': 'app'}, status=202)
            rid = repo_res['repository']['id']
            for _ in range(50):
                if admin.ok('/operations/' + repo_res['operation_id'])['status'] == 'succeeded':
                    break
                time.sleep(0.1)
            else:
                raise AssertionError('repo init timeout')

            exp = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)).isoformat()
            admin_pat = admin.ok('/auth/tokens', {'name': 'adm', 'project_id': pid, 'scopes': ['git:read', 'git:write'], 'expires_at': exp}, status=201)['token']
            dev_pat = dev.ok('/auth/tokens', {'name': 'dev', 'project_id': pid, 'scopes': ['git:read', 'git:write'], 'expires_at': exp}, status=201)['token']
            clone_url = f'{origin}/git/mr-smoke/app.git'

            work = tmp / 'work'
            git(tmp, 'clone', clone_url, str(work), token=admin_pat, username='admin')
            git(work, 'config', 'user.name', 'Admin')
            git(work, 'config', 'user.email', 'admin@example.com')
            (work / 'README.md').write_text('hello\n')
            git(work, 'add', 'README.md')
            git(work, 'commit', '-m', 'init main')
            git(work, 'push', 'origin', 'HEAD:refs/heads/main', token=admin_pat, username='admin')

            git(work, 'checkout', '-b', 'feat/mr')
            (work / 'feature.txt').write_text('new feature\n')
            git(work, 'add', 'feature.txt')
            git(work, 'commit', '-m', 'add feature')
            git(work, 'push', 'origin', 'HEAD:refs/heads/feat/mr', token=dev_pat, username='devmr')

            admin.ok(f'/repositories/{rid}/branch-rules', {
                'branch_pattern': 'main',
                'protect_push': True,
                'allow_force_push': False,
                'allow_delete': False,
                'required_approvals': 1,
                'require_checks': True,
            }, status=201)

            mr = dev.ok(f'/repositories/{rid}/merge-requests', {
                'title': 'Add feature',
                'description': 'Please review',
                'source_branch': 'feat/mr',
                'target_branch': 'main',
            }, status=201)
            mrid = mr['id']

            checked = dev.ok(f'/merge-requests/{mrid}/check', {}, status=200)
            require(checked['status'] == 'mergeable' and len(checked['candidate_sha']) == 40, f'unexpected check state: {checked}')

            # Self-approval must be rejected
            c_self, _ = dev.request(f'/merge-requests/{mrid}/reviews', {'decision': 'approved', 'comment': 'self'})
            require(c_self in (403, 409, 422), f'expected self-approval rejection, got {c_self}')

            # Non-author approval succeeds
            admin.ok(f'/merge-requests/{mrid}/reviews', {'decision': 'approved', 'comment': 'LGTM'}, status=201)

            # Merge without required check must be blocked (409)
            c_nochk, _ = admin.request(f'/merge-requests/{mrid}/merge', {}, headers_extra={'If-Match': str(checked['revision'])})
            require(c_nochk == 409, f'expected check gate 409, got {c_nochk}')

            # Report check passed
            admin.ok(f'/merge-requests/{mrid}/checks', {'name': 'ci/build', 'status': 'passed'}, status=200)

            # Developer cannot merge protected branch MR
            c_dev_merge, _ = dev.request(f'/merge-requests/{mrid}/merge', {}, headers_extra={'If-Match': str(checked['revision'])})
            require(c_dev_merge in (403, 404), f'expected dev merge denied, got {c_dev_merge}')

            # Admin conditional merge succeeds
            merged = admin.ok(f'/merge-requests/{mrid}/merge', {}, status=200, headers_extra={'If-Match': str(checked['revision'])})
            require(merged['status'] == 'merged', f'expected merged, got {merged}')

            # Verify feature.txt is on main in remote
            git(work, 'fetch', 'origin', 'main', token=admin_pat, username='admin')
            tree_out = git(work, 'ls-tree', 'FETCH_HEAD')
            require('feature.txt' in tree_out, 'merged file missing on main')

            print(json.dumps({'merge_requests_smoke': 'passed', 'mr_id': mrid, 'candidate_sha': checked['candidate_sha']}, indent=2))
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
