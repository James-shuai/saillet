#!/usr/bin/env python3
"""Exercise F12 backup/restore CLI & API, key exclusion, Ed25519 offline package verification, and master key re-encryption."""
import hashlib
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


SIGN_HELPER = r"""package main
import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
)
func main() {
	dir := os.Args[1]
	manifest, err := os.ReadFile(filepath.Join(dir, "offline-manifest.json"))
	if err != nil { panic(err) }
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil { panic(err) }
	sig := ed25519.Sign(priv, manifest)
	if err := os.WriteFile(filepath.Join(dir, "offline-manifest.sig"), []byte(base64.StdEncoding.EncodeToString(sig)), 0600); err != nil { panic(err) }
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil { panic(err) }
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if err := os.WriteFile(filepath.Join(dir, "pub.pem"), pemBytes, 0600); err != nil { panic(err) }
}
"""


def main():
    require(BINARY.is_file(), 'Run make build first')
    with tempfile.TemporaryDirectory(prefix='saillet-backup-offline-') as tmp:
        tmp_path = Path(tmp)
        data_dir = tmp_path / 'data'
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
            require(caps['backup_restore'] is True and caps['offline_package_verify'] is True and caps['offline_delivery'] is True, caps)

            compat = admin.ok('/system/compatibility')
            require(compat['release_status'] == 'development_only' and 'runtime' in compat and len(compat['entries']) >= 5, f'unexpected compat: {compat}')

            proj = admin.ok('/projects', {'name': 'Backup Smoke', 'slug': 'backup-smoke'}, status=201)
            admin.ok(f'/projects/{proj["id"]}/secrets', {'name': 's1', 'data': {'KEY': 'secret-val'}}, status=201)

            backup = admin.ok('/backups', {'kind': 'manual'}, status=201)
            require(backup['keys_excluded'] is True, backup)
            verified_backup = admin.ok(f'/backups/{backup["id"]}/verify', {})
            require(verified_backup['status'] == 'verified', verified_backup)

            # Build and sign a local offline bundle inside temp dir
            pkg_dir = tmp_path / 'offline-pkg'
            pkg_dir.mkdir(mode=0o700)
            payload_file = pkg_dir / 'saillet.txt'
            payload_bytes = b'saillet-offline-artifact-v1\n'
            payload_file.write_bytes(payload_bytes)
            manifest_obj = {
                'format_version': 1,
                'name': 'saillet-bundle',
                'version': '0.1.0',
                'os': 'linux',
                'architecture': 'amd64',
                'files': [{
                    'path': 'saillet.txt',
                    'sha256': hashlib.sha256(payload_bytes).hexdigest(),
                    'size_bytes': len(payload_bytes),
                }],
            }
            manifest_raw = json.dumps(manifest_obj).encode()
            (pkg_dir / 'offline-manifest.json').write_bytes(manifest_raw)

            sign_tool = tmp_path / 'sign_tool.go'
            sign_tool.write_text(SIGN_HELPER)
            sr = subprocess.run(['sh', 'scripts/project-env.sh', 'env', 'GOPROXY=off', 'go', 'run', str(sign_tool), str(pkg_dir)],
                                cwd=str(ROOT), text=True, capture_output=True)
            require(sr.returncode == 0, f'sign helper failed: {sr.stderr}')
            pub_pem = (pkg_dir / 'pub.pem').read_text()

            pkg = admin.ok('/offline-packages', {
                'name': 'saillet-bundle',
                'version': '0.1.0',
                'architecture': 'amd64',
                'os': 'linux',
                'package_dir': str(pkg_dir),
                'manifest_sha256': hashlib.sha256(manifest_raw).hexdigest(),
            }, status=201)
            verified_pkg = admin.ok(f'/offline-packages/{pkg["id"]}/verify', {'public_key_pem': pub_pem})
            require(verified_pkg['signature_verified'] is True and verified_pkg['status'] == 'verified', verified_pkg)

            # Tamper payload and verify failure
            payload_file.write_bytes(b'tampered')
            code, _ = admin.request(f'/offline-packages/{pkg["id"]}/verify', {'public_key_pem': pub_pem})
            require(code == 422, f'expected 422 on tampered package, got {code}')
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

        # CLI backup + verify-backup (with restore dry-run directory)
        cli_backup = tmp_path / 'cli-backup'
        restore_dir = tmp_path / 'restored-data'
        run_cli(env, 'backup', str(cli_backup))
        require(not (cli_backup / 'keys').exists(), 'backup must exclude keys directory')
        run_cli(env, 'verify-backup', str(cli_backup), str(restore_dir))
        require((restore_dir / 'saillet.db').is_file(), 'restored DB missing')

        # Rotate master keyring and run reencrypt-secrets CLI
        keyring_path = data_dir / 'keys' / 'master-keyring.json'
        kr = json.loads(keyring_path.read_text())
        kr['keys']['v2'] = kr['keys'][kr['active_version']]  # distinct version id, valid 32-byte AES key
        kr['active_version'] = 'v2'
        keyring_path.write_text(json.dumps(kr))
        reenc = run_cli(env, 'reencrypt-secrets')
        require('updated=1' in reenc.stdout, f'expected updated=1, got: {reenc.stdout}')

    print('backup_offline_smoke: PASS')


if __name__ == '__main__':
    main()
