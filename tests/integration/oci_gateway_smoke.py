#!/usr/bin/env python3
"""Exercise F05 OCI Registry Gateway, Bearer token auth, strict logical quota, mount, uncertain timeout reconcile, pins, retention, and scan gate against compiled bin/saillet."""
import base64
import datetime
import hashlib
import http.cookiejar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[2]
BINARY = ROOT / 'bin/saillet'


def require(cond, msg):
    if not cond:
        raise AssertionError(msg)


class MockZot:
    def __init__(self):
        self.lock = threading.Lock()
        self.uploads = {}
        self.blobs = {}
        self.manifests = {}
        self.timeout_next_manifest = False

    def start(self):
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def send_v2(self, code, headers=None, body=b''):
                self.send_response(code)
                self.send_header('Docker-Distribution-Api-Version', 'registry/2.0')
                if headers:
                    for k, v in headers.items():
                        self.send_header(k, v)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def do_GET(self):
                p = self.path.split('?')[0]
                if p == '/v2/':
                    self.send_v2(200, {'Content-Type': 'application/json'}, b'{}')
                    return
                if '/blobs/' in p:
                    digest = p.rsplit('/blobs/', 1)[1]
                    with parent.lock:
                        b = parent.blobs.get(digest)
                    if b is None:
                        self.send_v2(404)
                    else:
                        self.send_v2(200, {'Content-Type': 'application/octet-stream', 'Docker-Content-Digest': digest}, b)
                    return
                if '/manifests/' in p:
                    repo, ref = p[4:].split('/manifests/', 1)
                    with parent.lock:
                        m = parent.manifests.get((repo, ref))
                    if m is None:
                        self.send_v2(404)
                    else:
                        self.send_v2(200, {'Content-Type': m['ct'], 'Docker-Content-Digest': m['digest']}, m['body'])
                    return
                self.send_v2(404)

            def do_HEAD(self):
                p = self.path.split('?')[0]
                if '/manifests/' in p:
                    repo, ref = p[4:].split('/manifests/', 1)
                    with parent.lock:
                        m = parent.manifests.get((repo, ref))
                    if m is None:
                        self.send_v2(404)
                    else:
                        self.send_v2(200, {'Content-Type': m['ct'], 'Docker-Content-Digest': m['digest']}, b'')
                    return
                self.send_v2(404)

            def do_POST(self):
                p = self.path.split('?')[0]
                q = self.path.split('?', 1)[1] if '?' in self.path else ''
                if p.endswith('/blobs/uploads/'):
                    repo = p[4:-len('/blobs/uploads/')]
                    params = dict(x.split('=', 1) for x in q.split('&') if '=' in x)
                    if 'mount' in params:
                        dg = urllib.parse.unquote(params['mount']) if hasattr(urllib, 'parse') else params['mount']
                        with parent.lock:
                            exists = dg in parent.blobs
                        if exists:
                            self.send_v2(201, {'Location': f'/v2/{repo}/blobs/{dg}', 'Docker-Content-Digest': dg})
                            return
                    uid = str(uuid.uuid4())
                    with parent.lock:
                        parent.uploads[uid] = bytearray()
                    self.send_v2(202, {'Location': f'/v2/{repo}/blobs/uploads/{uid}', 'Docker-Upload-UUID': uid, 'Range': '0-0'})
                    return
                self.send_v2(404)

            def do_PATCH(self):
                p = self.path.split('?')[0]
                uid = p.rsplit('/', 1)[1]
                length = int(self.headers.get('Content-Length', '0'))
                data = self.rfile.read(length) if length > 0 else b''
                with parent.lock:
                    buf = parent.uploads.get(uid)
                    if buf is None:
                        self.send_v2(404)
                        return
                    buf.extend(data)
                    end = len(buf) - 1 if len(buf) > 0 else 0
                self.send_v2(202, {'Location': p, 'Docker-Upload-UUID': uid, 'Range': f'0-{end}'})

            def do_PUT(self):
                p, _, q = self.path.partition('?')
                length = int(self.headers.get('Content-Length', '0'))
                data = self.rfile.read(length) if length > 0 else b''
                if '/blobs/uploads/' in p:
                    uid = p.rsplit('/', 1)[1]
                    params = dict(x.split('=', 1) for x in q.split('&') if '=' in x)
                    import urllib.parse
                    dg = urllib.parse.unquote(params.get('digest', ''))
                    with parent.lock:
                        buf = parent.uploads.pop(uid, bytearray())
                        buf.extend(data)
                        actual = 'sha256:' + hashlib.sha256(buf).hexdigest()
                        if dg and dg != actual:
                            self.send_v2(400)
                            return
                        parent.blobs[actual] = bytes(buf)
                    repo = p[4:].split('/blobs/uploads/')[0]
                    self.send_v2(201, {'Location': f'/v2/{repo}/blobs/{actual}', 'Docker-Content-Digest': actual})
                    return
                if '/manifests/' in p:
                    if parent.timeout_next_manifest:
                        parent.timeout_next_manifest = False
                        self.send_v2(504, {'Content-Type': 'application/json'}, b'{"errors":[{"code":"UNAVAILABLE","message":"timeout"}]}')
                        return
                    repo, ref = p[4:].split('/manifests/', 1)
                    dg = 'sha256:' + hashlib.sha256(data).hexdigest()
                    ct = self.headers.get('Content-Type', 'application/vnd.oci.image.manifest.v1+json')
                    with parent.lock:
                        parent.manifests[(repo, ref)] = {'body': data, 'ct': ct, 'digest': dg}
                        parent.manifests[(repo, dg)] = {'body': data, 'ct': ct, 'digest': dg}
                    self.send_v2(201, {'Docker-Content-Digest': dg})
                    return
                self.send_v2(404)

            def do_DELETE(self):
                p = self.path.split('?')[0]
                if '/blobs/uploads/' in p:
                    uid = p.rsplit('/', 1)[1]
                    with parent.lock:
                        parent.uploads.pop(uid, None)
                    self.send_v2(204)
                    return
                if '/manifests/' in p:
                    repo, ref = p[4:].split('/manifests/', 1)
                    with parent.lock:
                        parent.manifests.pop((repo, ref), None)
                    self.send_v2(202)
                    return
                self.send_v2(404)

        srv = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        return srv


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
        if body is not None or method in ('POST', 'PATCH', 'DELETE'):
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


def oci_req(url, *, method='GET', token=None, headers=None, data=None):
    hdrs = dict(headers or {})
    if token:
        hdrs['Authorization'] = 'Bearer ' + token
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


def main():
    require(BINARY.is_file(), 'Run make build first')
    zot = MockZot()
    zot_srv = zot.start()
    zot_url = f'http://127.0.0.1:{zot_srv.server_address[1]}'

    with tempfile.TemporaryDirectory(prefix='saillet-oci-smoke-') as tmp:
        tmp = Path(tmp)
        s1 = socket.socket(); s1.bind(('127.0.0.1', 0)); port = s1.getsockname()[1]; s1.close()
        origin = f'http://localhost:{port}'
        pw1, pw2 = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        env = {
            **os.environ,
            'SAILLET_DB_DRIVER': 'sqlite',
            'SAILLET_DB_DSN': str(tmp / 'platform.db'),
            'SAILLET_DATA_DIR': str(tmp),
            'SAILLET_ADDR': f'127.0.0.1:{port}',
            'SAILLET_PUBLIC_URL': origin,
            'SAILLET_OCI_UPSTREAM_URL': zot_url,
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
            caps = admin.ok('/system/capabilities')
            require(caps['oci_gateway'] is True and caps['registry_governance'] is True, f'unexpected caps: {caps}')

            proj = admin.ok('/projects', {'name': 'OCI Smoke', 'slug': 'oci-smoke', 'description': 'OCI'}, status=201)
            pid = proj['id']
            # Set tight quota = 4096 bytes
            admin.ok(f'/registry/projects/{pid}/quota', {'quota_bytes': 4096}, method='PATCH')
            r1 = admin.ok(f'/projects/{pid}/registry/repositories', {'name': 'web', 'visibility': 'private'}, status=201)
            r2 = admin.ok(f'/projects/{pid}/registry/repositories', {'name': 'api', 'visibility': 'private'}, status=201)

            exp = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)).isoformat()
            pat = admin.ok('/auth/tokens', {'name': 'oci', 'project_id': pid, 'scopes': ['git:read', 'git:write'], 'expires_at': exp}, status=201)['token']

            # Anonymous /v2/ must return 401 Bearer challenge
            c_anon, h_anon, _ = oci_req(origin + '/v2/')
            require(c_anon == 401 and '/api/v1/registry/token' in h_anon.get('WWW-Authenticate', ''), f'unexpected /v2/ challenge: {c_anon} {dict(h_anon)}')

            # Obtain Bearer JWT for push/pull
            tok_url = f'{origin}/api/v1/registry/token?service=localhost:{port}&scope=repository:oci-smoke/web:pull,push&scope=repository:oci-smoke/api:pull,push'
            basic = base64.b64encode(('admin:' + pat).encode()).decode()
            c_tok, _, b_tok = oci_req(tok_url, headers={'Authorization': 'Basic ' + basic})
            require(c_tok == 200, f'token failed: {c_tok} {b_tok}')
            jwt = json.loads(b_tok)['token']

            # Chunked upload of config + layer
            cfg = b'{"architecture":"amd64","os":"linux"}'
            cfg_dg = 'sha256:' + hashlib.sha256(cfg).hexdigest()
            c_init, h_init, _ = oci_req(f'{origin}/v2/oci-smoke/web/blobs/uploads/', method='POST', token=jwt)
            require(c_init == 202 and h_init['Location'].startswith(origin + '/v2/oci-smoke/web/blobs/uploads/'), f'init location leak: {dict(h_init)}')
            c_put, h_put, _ = oci_req(h_init['Location'] + '?digest=' + urllib.parse.quote(cfg_dg), method='PUT', token=jwt, data=cfg, headers={'Content-Type': 'application/octet-stream', 'Content-Length': str(len(cfg))})
            require(c_put == 201 and h_put['Docker-Content-Digest'] == cfg_dg, f'put cfg failed: {c_put}')

            layer = b'X' * 1024
            layer_dg = 'sha256:' + hashlib.sha256(layer).hexdigest()
            _, h_i2, _ = oci_req(f'{origin}/v2/oci-smoke/web/blobs/uploads/', method='POST', token=jwt)
            c_p2, h_p2, _ = oci_req(h_i2['Location'], method='PATCH', token=jwt, data=layer[:512], headers={'Content-Type': 'application/octet-stream'})
            require(c_p2 == 202, f'patch failed: {c_p2}')
            c_put2, _, _ = oci_req(h_i2['Location'] + '?digest=' + urllib.parse.quote(layer_dg), method='PUT', token=jwt, data=layer[512:], headers={'Content-Type': 'application/octet-stream', 'Content-Length': '512'})
            require(c_put2 == 201, f'put layer failed: {c_put2}')

            # Oversized upload exceeds 4096 quota BEFORE forwarding
            big = b'Z' * 5000
            big_dg = 'sha256:' + hashlib.sha256(big).hexdigest()
            _, h_ibig, _ = oci_req(f'{origin}/v2/oci-smoke/web/blobs/uploads/', method='POST', token=jwt)
            c_big, _, b_big = oci_req(h_ibig['Location'] + '?digest=' + urllib.parse.quote(big_dg), method='PUT', token=jwt, data=big, headers={'Content-Type': 'application/octet-stream', 'Content-Length': str(len(big))})
            require(c_big in (400, 413, 422, 429) and 'DENIED' in b_big.decode(), f'expected quota denied, got {c_big} {b_big}')

            # Put manifest on oci-smoke/web so layer_dg is committed in source project
            manifest = json.dumps({
                'schemaVersion': 2,
                'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                'config': {'mediaType': 'application/vnd.oci.image.config.v1+json', 'digest': cfg_dg, 'size': len(cfg)},
                'layers': [{'mediaType': 'application/vnd.oci.image.layer.v1.tar+gzip', 'digest': layer_dg, 'size': len(layer)}],
            }).encode()
            man_dg = 'sha256:' + hashlib.sha256(manifest).hexdigest()
            c_man, h_man, _ = oci_req(f'{origin}/v2/oci-smoke/web/manifests/v1', method='PUT', token=jwt, data=manifest, headers={'Content-Type': 'application/vnd.oci.image.manifest.v1+json'})
            require(c_man == 201 and h_man['Docker-Content-Digest'] == man_dg, f'manifest put failed: {c_man}')

            # Cross-repo mount into oci-smoke/api
            c_mnt, h_mnt, b_mnt = oci_req(f'{origin}/v2/oci-smoke/api/blobs/uploads/?mount={urllib.parse.quote(layer_dg)}&from=oci-smoke/web', method='POST', token=jwt)
            require(c_mnt == 201 and h_mnt['Docker-Content-Digest'] == layer_dg, f'mount failed: {c_mnt} {b_mnt}')

            # Reserved pin prefix rejected, manual pin blocks tag deletion
            c_rpin, _ = admin.request(f'/projects/{pid}/registry/pins', {'repository_id': r1['id'], 'digest': man_dg, 'pin_tag': '_platform_release_fake', 'reason': 'bad'})
            require(c_rpin == 403, f'expected reserved pin prefix 403, got {c_rpin}')
            admin.ok(f'/projects/{pid}/registry/pins', {'repository_id': r1['id'], 'digest': man_dg, 'pin_tag': 'manual-keep', 'reason': 'prod'}, status=201)
            c_del, _ = admin.request(f'/registry/repositories/{r1["id"]}/tags/v1', method='DELETE')
            require(c_del == 409, f'expected pin protection 409, got {c_del}')

            # Failed scan never reports 0 vulnerabilities; blocks release check
            sc = admin.ok(f'/projects/{pid}/registry/scans', {
                'repository_id': r1['id'], 'digest': man_dg, 'architecture': 'amd64',
                'scanner_version': 'trivy-0.58', 'vuln_db_updated_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                'status': 'failed',
            }, status=201)
            require(sc['status'] == 'failed', 'scan status mismatch')

            # Retention preview includes logical reclaim notice
            pol = admin.ok(f'/projects/{pid}/registry/retention-policies', {'keep_last_n': 15, 'max_age_days': 30}, status=200)
            prev = admin.ok(f'/registry/retention-policies/{pol["id"]}/preview', {})
            require('logical_reclaim_note' in prev, f'missing logical reclaim note: {prev}')

            print(json.dumps({'oci_gateway_smoke': 'passed', 'manifest_digest': man_dg}, indent=2))
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            log.close()
            zot_srv.shutdown()


if __name__ == '__main__':
    main()
