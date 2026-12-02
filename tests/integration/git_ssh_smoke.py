#!/usr/bin/env python3
"""Exercise real Git SSH server and user SSH keys against compiled bin/saillet."""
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


def git_ssh(cwd, key_path, ssh_port, *args, ok=True):
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    ssh_cmd = f'ssh -i {key_path} -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p {ssh_port}'
    env.update({'GIT_TERMINAL_PROMPT': '0', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_SSH_COMMAND': ssh_cmd})
    res = subprocess.run(['git', *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=45)
    if ok:
        require(res.returncode == 0, f'git {args} failed: {res.stderr}')
    else:
        require(res.returncode != 0, f'git {args} unexpectedly succeeded')
    return res.stdout.strip()


def main():
    require(BINARY.is_file(), 'Run make build first')
    with tempfile.TemporaryDirectory(prefix='saillet-ssh-smoke-') as tmp:
        tmp = Path(tmp)
        s1 = socket.socket(); s1.bind(('127.0.0.1', 0)); http_port = s1.getsockname()[1]; s1.close()
        s2 = socket.socket(); s2.bind(('127.0.0.1', 0)); ssh_port = s2.getsockname()[1]; s2.close()
        origin = f'http://localhost:{http_port}'
        pw1, pw2 = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        rep_pw1, rep_pw2 = secrets.token_urlsafe(24), secrets.token_urlsafe(24)

        adm_priv = tmp / 'adm_ed25519'
        rep_priv = tmp / 'rep_ed25519'
        subprocess.run(['ssh-keygen', '-t', 'ed25519', '-N', '', '-f', str(adm_priv)], check=True, capture_output=True)
        subprocess.run(['ssh-keygen', '-t', 'ed25519', '-N', '', '-f', str(rep_priv)], check=True, capture_output=True)
        os.chmod(adm_priv, 0o600)
        os.chmod(rep_priv, 0o600)

        env = {
            **os.environ,
            'SAILLET_DB_DRIVER': 'sqlite',
            'SAILLET_DB_DSN': str(tmp / 'platform.db'),
            'SAILLET_DATA_DIR': str(tmp),
            'SAILLET_ADDR': f'127.0.0.1:{http_port}',
            'SAILLET_PUBLIC_URL': origin,
            'SAILLET_GIT_SSH_ADDR': f'127.0.0.1:{ssh_port}',
            'SAILLET_ADMIN_PASSWORD': pw1,
        }
        env.pop('SAILLET_MASTER_KEY_FILE', None)
        for cmd in ['migrate', 'init-admin', 'init-ssh-host-key']:
            require(subprocess.run([BINARY, cmd], env=env, capture_output=True).returncode == 0, cmd + ' failed')
        # Re-running init-ssh-host-key must refuse to overwrite
        require(subprocess.run([BINARY, 'init-ssh-host-key'], env=env, capture_output=True).returncode != 0, 'duplicate init-ssh-host-key must fail')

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

            caps = None
            admin.ok('/auth/login', {'username': 'admin', 'password': pw1})
            admin.ok('/auth/password', {'current_password': pw1, 'new_password': pw2})
            admin.ok('/auth/login', {'username': 'admin', 'password': pw2})
            caps = admin.ok('/system/capabilities')
            require(caps['git_ssh'] is True and caps['ssh_keys'] is True, f'capabilities unexpected: {caps}')

            proj = admin.ok('/projects', {'name': 'SSH Smoke', 'slug': 'ssh-smoke', 'description': 'SSH'}, status=201)
            pid = proj['id']
            rep = admin.ok('/users', {'username': 'repssh', 'display_name': 'Rep', 'password': rep_pw1}, status=201)
            admin.ok(f'/projects/{pid}/members', {'user_id': rep['id'], 'role': 'reporter'}, status=201)

            rep_cli = Client(origin)
            rep_cli.ok('/auth/login', {'username': 'repssh', 'password': rep_pw1})
            rep_cli.ok('/auth/password', {'current_password': rep_pw1, 'new_password': rep_pw2})
            rep_cli.ok('/auth/login', {'username': 'repssh', 'password': rep_pw2})

            admin.ok('/auth/ssh-keys', {'title': 'admin-key', 'public_key': (tmp / 'adm_ed25519.pub').read_text().strip()}, status=201)
            rep_key = rep_cli.ok('/auth/ssh-keys', {'title': 'rep-key', 'public_key': (tmp / 'rep_ed25519.pub').read_text().strip()}, status=201)

            repo_res = admin.ok(f'/projects/{pid}/repositories', {'name': 'core'}, status=202)
            for _ in range(50):
                if admin.ok('/operations/' + repo_res['operation_id'])['status'] == 'succeeded':
                    break
                time.sleep(0.1)
            else:
                raise AssertionError('repo init timeout')

            ssh_url = f'ssh://git@127.0.0.1:{ssh_port}/ssh-smoke/core.git'
            w1 = tmp / 'w1'
            git_ssh(tmp, adm_priv, ssh_port, 'clone', ssh_url, str(w1))
            git_ssh(w1, adm_priv, ssh_port, 'config', 'user.name', 'Admin')
            git_ssh(w1, adm_priv, ssh_port, 'config', 'user.email', 'admin@example.com')
            (w1 / 'hello.txt').write_text('ssh ok\n')
            git_ssh(w1, adm_priv, ssh_port, 'add', 'hello.txt')
            git_ssh(w1, adm_priv, ssh_port, 'commit', '-m', 'ssh commit')
            git_ssh(w1, adm_priv, ssh_port, 'push', 'origin', 'HEAD:refs/heads/main')

            # Reporter can clone via SSH, cannot push
            w2 = tmp / 'w2'
            git_ssh(tmp, rep_priv, ssh_port, 'clone', ssh_url, str(w2))
            require((w2 / 'hello.txt').read_text() == 'ssh ok\n', 'cloned file mismatch')
            git_ssh(w2, rep_priv, ssh_port, 'config', 'user.name', 'Rep')
            git_ssh(w2, rep_priv, ssh_port, 'config', 'user.email', 'rep@example.com')
            git_ssh(w2, rep_priv, ssh_port, 'checkout', '-b', 'rep-branch')
            (w2 / 'hack.txt').write_text('no\n')
            git_ssh(w2, rep_priv, ssh_port, 'add', 'hack.txt')
            git_ssh(w2, rep_priv, ssh_port, 'commit', '-m', 'denied')
            git_ssh(w2, rep_priv, ssh_port, 'push', 'origin', 'HEAD:refs/heads/rep-branch', ok=False)

            # Arbitrary shell command over SSH must be rejected
            sh_res = subprocess.run(
                ['ssh', '-i', str(adm_priv), '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null', '-p', str(ssh_port), 'git@127.0.0.1', 'id'],
                capture_output=True, text=True, timeout=15,
            )
            require(sh_res.returncode != 0, 'arbitrary SSH command unexpectedly succeeded')

            # Revoked SSH key can no longer clone
            rep_cli.ok(f'/auth/ssh-keys/{rep_key["id"]}/revoke', {}, status=200)
            git_ssh(tmp, rep_priv, ssh_port, 'clone', ssh_url, str(tmp / 'w3'), ok=False)

            print(json.dumps({'git_ssh_smoke': 'passed'}, indent=2))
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
