#!/usr/bin/env python3
"""Exercise real authenticated Git HTTP and browsing against disposable local data.

Secrets are supplied only through an isolated process environment, never a URL,
command-line argument, fixture checked into source control, or printed output.
"""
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
import urllib.parse
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[2]
BINARY = ROOT / 'bin/saillet'


def require(condition, message):
    if not condition:
        raise AssertionError(message)


class BrowserSession:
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
        request = urllib.request.Request(self.origin + '/api/v1' + path,
            data=json.dumps(body).encode() if body is not None else None,
            headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=15) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())

    def ok(self, path, body=None, *, status=200, **kwargs):
        actual, payload = self.request(path, body, **kwargs)
        require(actual == status, f'API {path.split("?")[0]}: expected {status}, got {actual}')
        return payload['data']

    def login(self, username, password):
        return self.ok('/auth/login', {'username': username, 'password': password})

    def token(self, project, scopes, name='Git smoke', key=None):
        expiry = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)).isoformat()
        body = {'name': name, 'project_id': project, 'scopes': scopes, 'expires_at': expiry}
        result = self.ok('/auth/tokens', body, status=201, key=key)
        require(result['secret_available'] and result['token'].startswith('slt_'), 'PAT secret not returned exactly once')
        return result, body


def git(directory, *args, token=None, username='admin', success=True):
    environment = dict(os.environ)
    for key in list(environment):
        if key.startswith('GIT_'):
            del environment[key]
    environment.update({'GIT_TERMINAL_PROMPT': '0', 'GIT_CONFIG_NOSYSTEM': '1',
        'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_CONFIG_COUNT': '1',
        'GIT_CONFIG_KEY_0': 'credential.helper', 'GIT_CONFIG_VALUE_0': ''})
    if token:
        auth = base64.b64encode((username + ':' + token).encode()).decode()
        environment.update({'GIT_CONFIG_COUNT': '2', 'GIT_CONFIG_KEY_1': 'http.extraHeader',
            'GIT_CONFIG_VALUE_1': 'Authorization: Basic ' + auth})
    result = subprocess.run(['git', *args], cwd=directory, env=environment,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45)
    if success:
        require(result.returncode == 0, 'Git command failed: ' + args[0])
    else:
        require(result.returncode != 0, 'Git unexpectedly allowed: ' + args[0])
    return result.stdout.decode('utf-8', errors='replace').strip()


def main():
    require(BINARY.is_file(), 'Run make build first')
    with tempfile.TemporaryDirectory(prefix='saillet-git-http-') as temporary:
        temporary = Path(temporary)
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        port = listener.getsockname()[1]
        listener.close()
        origin = f'http://localhost:{port}'
        password, next_password = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        environment = {**os.environ, 'SAILLET_DATA_DIR': str(temporary / 'data'),
            'SAILLET_DB_DRIVER': 'sqlite', 'SAILLET_DB_DSN': str(temporary / 'data/test.db'),
            'SAILLET_ADDR': f'127.0.0.1:{port}', 'SAILLET_PUBLIC_URL': origin,
            'SAILLET_ADMIN_PASSWORD': password}
        environment.pop('SAILLET_MASTER_KEY_FILE', None)
        for command in ('migrate', 'migrate', 'init-admin'):
            result = subprocess.run([BINARY, command], env=environment, capture_output=True, timeout=30)
            require(result.returncode == 0, f'CLI {command} failed')
        with (temporary / 'server.log').open('wb') as logfile:
            server = subprocess.Popen([BINARY, 'serve'], env=environment, stdout=logfile, stderr=logfile)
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
                    raise AssertionError('Server did not become ready')
                owner = BrowserSession(origin)
                owner.login('admin', password)
                owner.ok('/auth/password', {'current_password': password, 'new_password': next_password})
                owner.login('admin', next_password)
                project = owner.ok('/projects', {'name': 'Git HTTP smoke', 'slug': 'git-smoke', 'description': ''}, status=201)
                created = owner.ok(f'/projects/{project["id"]}/repositories', {'name': 'source'}, status=202)
                repository = created['repository']
                for _ in range(100):
                    operation = owner.ok('/operations/' + created['operation_id'])
                    if operation['status'] == 'succeeded':
                        break
                    require(operation['status'] != 'failed', 'Repository initialization failed')
                    time.sleep(.1)
                else:
                    raise AssertionError('Repository initialization timed out')
                url = origin + '/git/git-smoke/source.git'
                full, token_body = owner.token(project['id'], ['git:write'], key='one-time-secret')
                token = full['token']
                replay = owner.ok('/auth/tokens', token_body, status=201, key='one-time-secret')
                require(replay['token'] is None and replay['secret_available'] is False, 'Secret leaked on idempotency replay')
                require(replay['credential']['id'] == full['credential']['id'], 'Token replay created another credential')
                listed = json.dumps(owner.ok('/auth/tokens'))
                require(token not in listed and 'token_hash' not in listed, 'Secret or hash exposed in token list')
                work = temporary / 'work'
                work.mkdir()
                git(work, 'init', '--initial-branch=main')
                git(work, 'config', 'user.email', 'test@example.invalid')
                git(work, 'config', 'user.name', 'Saillet smoke')
                (work / 'README.md').write_text('# 轻帆\n真实 Git HTTP 推送。\n')
                (work / 'src').mkdir()
                (work / 'src/app.go').write_text('package main\n')
                git(work, 'add', '.')
                git(work, 'commit', '-m', '首个提交')
                initial = git(work, 'rev-parse', 'HEAD')
                git(work, 'remote', 'add', 'origin', url)
                git(work, 'push', 'origin', 'main', token=token)
                git(temporary, 'ls-remote', url, success=False)
                require(initial in git(temporary, 'ls-remote', url, token=token), 'Pushed SHA missing from remote')
                read, _ = owner.token(project['id'], ['git:read'], name='Read-only')
                clone = temporary / 'clone'
                git(temporary, 'clone', url, str(clone), token=read['token'])
                require((clone / 'README.md').read_text() == (work / 'README.md').read_text(), 'Clone content mismatch')
                (work / 'README.md').write_text('# 轻帆\n第二个提交。\n')
                git(work, 'commit', '-am', '第二个提交')
                second = git(work, 'rev-parse', 'HEAD')
                git(work, 'push', 'origin', 'main', token=read['token'], success=False)
                git(work, 'push', 'origin', 'main', token=token)
                git(clone, 'fetch', 'origin', token=read['token'])
                require(git(clone, 'rev-parse', 'origin/main') == second, 'Fetch did not retrieve new commit')
                git(work, 'tag', '-a', 'v1.0.0', '-m', 'Tagged release')
                git(work, 'push', 'origin', 'refs/tags/v1.0.0', token=token)
                git(work, 'push', '--force', 'origin', initial + ':refs/heads/main', token=token, success=False)
                git(work, 'push', 'origin', ':refs/heads/main', token=token, success=False)
                tree = owner.ok(f'/repositories/{repository["id"]}/tree?ref=main')
                require(tree['commit'] == second and {'README.md', 'src'} <= {entry['name'] for entry in tree['entries']}, 'Tree listing mismatch')
                blob = owner.ok(f'/repositories/{repository["id"]}/blob?ref={second}&path=README.md')
                require('第二个提交' in blob['content'], 'Blob content mismatch')
                history = owner.ok(f'/repositories/{repository["id"]}/commits?ref=main&limit=1')
                require(history['items'][0]['sha'] == second and history['next_cursor'], 'Commit pagination missing')
                page = owner.ok(f'/repositories/{repository["id"]}/commits?' + urllib.parse.urlencode({'cursor': history['next_cursor'], 'limit': 1, 'ref': 'main'}))
                require(page['items'][0]['sha'] == initial, 'Commit cursor lost snapshot')
                diff = owner.ok(f'/repositories/{repository["id"]}/diff?base={initial}&head={second}')
                require('第二个提交' in diff['patch'], 'Diff content mismatch')
                developer_password, developer_next = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
                developer_user = owner.ok('/users', {'username': 'developer', 'display_name': 'Developer', 'password': developer_password}, status=201)
                owner.ok(f'/projects/{project["id"]}/members', {'user_id': developer_user['id'], 'role': 'developer'}, status=201)
                developer = BrowserSession(origin)
                developer.login('developer', developer_password)
                developer.ok('/auth/password', {'current_password': developer_password, 'new_password': developer_next})
                developer.login('developer', developer_next)
                dev_token, _ = developer.token(project['id'], ['git:write'])
                git(work, 'checkout', '-b', 'feature/work')
                (work / 'feature.txt').write_text('developer feature\n')
                git(work, 'add', '.')
                git(work, 'commit', '-m', 'Feature')
                git(work, 'push', 'origin', 'HEAD:refs/heads/feature/work', token=dev_token['token'], username='developer')
                git(work, 'push', 'origin', 'HEAD:refs/heads/main', token=dev_token['token'], username='developer', success=False)
                other = owner.ok('/projects', {'name': 'Other project', 'slug': 'other-project', 'description': ''}, status=201)
                status, _ = developer.request(f'/projects/{other["id"]}/repositories')
                require(status == 404, 'Invisible project metadata exposed')
                # Disable the owner of the developer credential; the same PAT must fail immediately.
                owner.ok('/users/' + developer_user['id'], {'status': 'disabled'}, method='PATCH')
                git(temporary, 'ls-remote', url, token=dev_token['token'], username='developer', success=False)
                owner.ok('/users/' + developer_user['id'], {'status': 'active'}, method='PATCH')
                git(temporary, 'ls-remote', url, token=dev_token['token'], username='developer', success=False)
                owner.ok('/auth/tokens/' + read['credential']['id'] + '/revoke', {}, method='POST')
                git(temporary, 'ls-remote', url, token=read['token'], success=False)
                owner.ok('/auth/tokens/' + full['credential']['id'] + '/revoke', {}, method='POST')
                git(temporary, 'ls-remote', url, token=token, success=False)
                print(json.dumps({name: 'passed' for name in ['one_time_PAT_and_replay', 'authenticated_push_clone_fetch',
                    'read_only_scope', 'protected_main_no_force_or_delete', 'developer_feature_only',
                    'real_tree_blob_history_diff', 'account_disable_and_token_revocation', 'private_metadata_isolation']}, indent=2))
            finally:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()


if __name__ == '__main__':
    main()
