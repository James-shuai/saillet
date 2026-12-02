#!/usr/bin/env python3
"""Exercise F04 5 build templates, 7-step v2 DAG, execution facts, segmented logs, OCI-layout artifacts, and approvals."""
import base64
import hashlib
import http.cookiejar
import io
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import tarfile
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
        req = urllib.request.Request(self.origin + '/api/v1' + path, data=json.dumps(body).encode() if body is not None else None, headers=headers, method=method)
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


def runner_post(base_url, ctx, path, body):
    req = urllib.request.Request(
        base_url + path,
        data=json.dumps(body).encode(),
        headers={'Content-Type': 'application/json'},
        method='POST',
    )
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=15) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def make_oci_layout_tar():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w') as tf:
        for name, data in [
            ('oci-layout', b'{"imageLayoutVersion":"1.0.0"}\n'),
            ('index.json', b'{"schemaVersion":2,"manifests":[]}\n'),
        ]:
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def main():
    require(BINARY.is_file(), 'Run make build first')
    with tempfile.TemporaryDirectory(prefix='saillet-pipe-exec-') as tmp:
        tmp = Path(tmp)
        s1 = socket.socket(); s1.bind(('127.0.0.1', 0)); http_port = s1.getsockname()[1]; s1.close()
        s2 = socket.socket(); s2.bind(('127.0.0.1', 0)); runner_port = s2.getsockname()[1]; s2.close()
        origin = f'http://localhost:{http_port}'
        runner_url = f'https://127.0.0.1:{runner_port}'
        pw1, pw2 = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        apw1, apw2 = secrets.token_urlsafe(24), secrets.token_urlsafe(24)

        tls_dir = tmp / 'runner-tls'
        gen = subprocess.run(
            ['sh', str(ROOT / 'scripts/project-env.sh'), 'env', 'GOPROXY=off', 'go', 'run', str(ROOT / 'tests/integration/runner_fixture/main.go'), str(tls_dir)],
            capture_output=True, text=True, cwd=ROOT, timeout=60, check=True,
        )
        fingerprints = json.loads(gen.stdout)

        env = {
            **os.environ,
            'SAILLET_DB_DRIVER': 'sqlite',
            'SAILLET_DB_DSN': str(tmp / 'platform.db'),
            'SAILLET_DATA_DIR': str(tmp),
            'SAILLET_ADDR': f'127.0.0.1:{http_port}',
            'SAILLET_PUBLIC_URL': origin,
            'SAILLET_RUNNER_ADDR': f'127.0.0.1:{runner_port}',
            'SAILLET_RUNNER_TLS_CERT': str(tls_dir / 'server.pem'),
            'SAILLET_RUNNER_TLS_KEY': str(tls_dir / 'server-key.pem'),
            'SAILLET_RUNNER_LEASES_ENABLED': '1',
            'SAILLET_RUNNER_SOURCES_ENABLED': '1',
            'SAILLET_RUNNER_CHECKOUT_ENABLED': '1',
            'SAILLET_RUNNER_BUILD_INPUTS_ENABLED': '1',
            'SAILLET_RUNNER_EXECUTION_FACTS_ENABLED': '1',
            'SAILLET_ADMIN_PASSWORD': pw1,
        }
        env.pop('SAILLET_MASTER_KEY_FILE', None)
        for cmd in ['migrate', 'init-admin', 'init-runner-ca']:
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

            # Verify 5 build templates & render
            tmpls = admin.ok('/pipeline-templates')['items']
            require(len(tmpls) == 5, f'expected 5 templates, got {len(tmpls)}')
            rendered = admin.ok('/pipeline-templates/render', {
                'template': 'go',
                'build_command': 'go build -o app ./cmd/app',
                'main_package': './cmd/app',
                'goarch': 'amd64',
            })
            require('@sha256:' in rendered['dockerfile'], 'rendered Dockerfile missing pinned digest')
            c_latest, _ = admin.request('/pipeline-templates/render', {
                'template': 'go', 'build_command': 'go build', 'main_package': './cmd/app', 'build_image': 'golang:latest',
            })
            require(c_latest == 422, f'expected :latest rejected 422, got {c_latest}')

            proj = admin.ok('/projects', {'name': 'PipeV2', 'slug': 'pipe-v2', 'description': 'v2'}, status=201)
            pid = proj['id']
            approver_u = admin.ok('/users', {'username': 'approver1', 'display_name': 'Approver', 'password': apw1}, status=201)
            admin.ok(f'/projects/{pid}/members', {'user_id': approver_u['id'], 'role': 'maintainer'}, status=201)
            approver = Client(origin)
            approver.ok('/auth/login', {'username': 'approver1', 'password': apw1})
            approver.ok('/auth/password', {'current_password': apw1, 'new_password': apw2})
            approver.ok('/auth/login', {'username': 'approver1', 'password': apw2})

            repo_res = admin.ok(f'/projects/{pid}/repositories', {'name': 'orders'}, status=202)
            rid = repo_res['repository']['id']
            for _ in range(50):
                if admin.ok('/operations/' + repo_res['operation_id'])['status'] == 'succeeded':
                    break
                time.sleep(0.1)
            else:
                raise AssertionError('repo init timeout')

            exp = (time.time() + 3600)
            import datetime
            exp_iso = datetime.datetime.fromtimestamp(exp, tz=datetime.timezone.utc).isoformat()
            pat = admin.ok('/auth/tokens', {'name': 'p', 'project_id': pid, 'scopes': ['git:read', 'git:write'], 'expires_at': exp_iso}, status=201)['token']
            work = tmp / 'work'
            git_env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
            auth = base64.b64encode(('admin:' + pat).encode()).decode()
            git_env.update({'GIT_TERMINAL_PROMPT': '0', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_CONFIG_COUNT': '2', 'GIT_CONFIG_KEY_0': 'credential.helper', 'GIT_CONFIG_VALUE_0': '', 'GIT_CONFIG_KEY_1': 'http.extraHeader', 'GIT_CONFIG_VALUE_1': 'Authorization: Basic ' + auth})
            subprocess.run(['git', 'clone', f'{origin}/git/pipe-v2/orders.git', str(work)], env=git_env, check=True, capture_output=True)
            subprocess.run(['git', 'config', 'user.name', 'Admin'], cwd=work, env=git_env, check=True)
            subprocess.run(['git', 'config', 'user.email', 'a@example.com'], cwd=work, env=git_env, check=True)
            (work / 'Dockerfile').write_text('FROM scratch\n')
            subprocess.run(['git', 'add', 'Dockerfile'], cwd=work, env=git_env, check=True)
            subprocess.run(['git', 'commit', '-m', 'init'], cwd=work, env=git_env, check=True)
            subprocess.run(['git', 'push', 'origin', 'HEAD:refs/heads/main'], cwd=work, env=git_env, check=True, capture_output=True)

            # Enroll Runner
            pool = admin.ok('/runner-pools', {'project_id': pid, 'name': 'p1', 'os': 'linux', 'architecture': 'amd64', 'trust_level': 'trusted', 'max_concurrent': 1, 'cpu_millis': 4000, 'memory_bytes': 8 * 1024**3, 'disk_bytes': 40 * 1024**3}, status=201)
            reg = admin.ok(f'/runner-pools/{pool["id"]}/registrations', {'name': 'r1', 'key_fingerprint': fingerprints['client']}, status=201)
            csr = (tls_dir / 'client.csr').read_text()
            tls_boot = ssl.create_default_context(cafile=str(tls_dir / 'server-ca.pem'))
            tls_boot.minimum_version = ssl.TLSVersion.TLSv1_3
            c_enr, d_enr = runner_post(runner_url, tls_boot, '/runner/v1/enroll', {'bootstrap_token': reg['bootstrap_token'], 'csr_pem': csr, 'architecture': 'amd64', 'os': 'linux'})
            require(c_enr == 200, f'enroll failed: {c_enr} {d_enr}')
            rcert = tmp / 'runner.pem'
            rcert.write_text(d_enr['data']['certificate_pem'])
            mtls = ssl.create_default_context(cafile=str(tls_dir / 'server-ca.pem'))
            mtls.minimum_version = ssl.TLSVersion.TLSv1_3
            mtls.load_cert_chain(str(rcert), str(tls_dir / 'client-key.pem'))

            # Create 7-step v2 pipeline
            env_id = str(uuid.uuid4())
            pipe = admin.ok(f'/projects/{pid}/pipelines/v2', {
                'name': 'full-dag',
                'repository_id': rid,
                'definition': {
                    'schema_version': 2,
                    'steps': [
                        {'id': 'src', 'type': 'checkout', 'depends_on': [], 'timeout_seconds': 300},
                        {'id': 'img', 'type': 'build', 'depends_on': ['src'], 'template': 'go', 'template_input': {'template': 'go', 'build_command': 'go build -o app ./cmd/app', 'main_package': './cmd/app'}, 'timeout_seconds': 300},
                        {'id': 'pub', 'type': 'push', 'depends_on': ['img'], 'inputs': {'artifact': '${{ steps.img.outputs.artifactId }}', 'repository': 'pipe-v2/orders'}, 'timeout_seconds': 300},
                        {'id': 'scn', 'type': 'scan', 'depends_on': ['pub'], 'inputs': {'digest': '${{ steps.pub.outputs.digest }}'}, 'timeout_seconds': 300},
                        {'id': 'apr', 'type': 'approval', 'depends_on': ['scn'], 'environment_id': env_id, 'plan_from': 'scn', 'timeout_seconds': 300},
                        {'id': 'dep', 'type': 'deploy', 'depends_on': ['apr'], 'environment_id': env_id, 'inputs': {'digest': '${{ steps.pub.outputs.digest }}'}, 'timeout_seconds': 300},
                        {'id': 'ver', 'type': 'verify', 'depends_on': ['dep'], 'timeout_seconds': 300},
                    ],
                },
            }, status=201)
            ver_id = pipe['version']['id']
            qres = admin.ok(f'/pipelines/v2/{pipe["pipeline"]["id"]}/runs', {'version_id': ver_id, 'ref': 'refs/heads/main'}, status=202)
            run_id = qres['run']['id']
            steps = {s['step_id']: s for s in qres['steps']}

            # Execute src -> img (with logs + OCI layout artifact) -> pub -> scn -> opens approval
            c_s, d_s = runner_post(runner_url, mtls, '/runner/v1/executions/start', {'operation_id': str(uuid.uuid4()), 'run_id': run_id, 'job_id': steps['src']['id']})
            require(c_s == 200, f'start src failed: {c_s} {d_s}')
            gen = d_s['data']['execution']['generation']
            c_c, _ = runner_post(runner_url, mtls, '/runner/v1/executions/complete', {'run_id': run_id, 'job_id': steps['src']['id'], 'attempt': 1, 'generation': gen, 'status': 'succeeded', 'outputs': {'snapshotId': 'snap_1'}})
            require(c_c == 200, 'complete src failed')

            # Start img, append log with secret, upload artifact, complete
            c_b, d_b = runner_post(runner_url, mtls, '/runner/v1/executions/start', {'operation_id': str(uuid.uuid4()), 'run_id': run_id, 'job_id': steps['img']['id']})
            require(c_b == 200, f'start img failed: {c_b} {d_b}')
            bgen = d_b['data']['execution']['generation']
            runner_post(runner_url, mtls, '/runner/v1/executions/logs', {'run_id': run_id, 'job_id': steps['img']['id'], 'attempt': 1, 'generation': bgen, 'sequence': 0, 'stream': 'stdout', 'content': 'token=slt_secret12345678901234567890123456789012345'})
            tar_b64 = base64.b64encode(make_oci_layout_tar()).decode()
            c_art, d_art = runner_post(runner_url, mtls, '/runner/v1/executions/artifacts', {'run_id': run_id, 'job_id': steps['img']['id'], 'attempt': 1, 'generation': bgen, 'tar_base64': tar_b64})
            require(c_art == 201, f'artifact upload failed: {c_art} {d_art}')
            art_id = d_art['data']['id']
            runner_post(runner_url, mtls, '/runner/v1/executions/complete', {'run_id': run_id, 'job_id': steps['img']['id'], 'attempt': 1, 'generation': bgen, 'status': 'succeeded', 'outputs': {'artifactId': art_id}})

            # Check logs redacted & artifact download works
            logs = admin.ok(f'/runs/{run_id}/logs')['items']
            require(len(logs) == 1 and 'slt_secret' not in logs[0]['content'] and '[REDACTED_TOKEN]' in logs[0]['content'], f'log redaction failed: {logs}')
            c_dl, raw_dl = admin.request(f'/artifacts/{art_id}/download')
            require(c_dl == 200 and len(raw_dl) > 0, 'artifact download failed')

            # Complete pub and scn -> run transitions to waiting_approval
            for sid, outs in [('pub', {'digest': 'sha256:' + 'b' * 64}), ('scn', {'status': 'passed'})]:
                cs, ds = runner_post(runner_url, mtls, '/runner/v1/executions/start', {'operation_id': str(uuid.uuid4()), 'run_id': run_id, 'job_id': steps[sid]['id']})
                require(cs == 200, f'start {sid} failed: {cs} {ds}')
                cc, _ = runner_post(runner_url, mtls, '/runner/v1/executions/complete', {'run_id': run_id, 'job_id': steps[sid]['id'], 'attempt': 1, 'generation': ds['data']['execution']['generation'], 'status': 'succeeded', 'outputs': outs})
                require(cc == 200, f'complete {sid} failed')

            rdetail = admin.ok(f'/runs/v2/{run_id}')
            require(rdetail['run']['status'] == 'waiting_approval' and len(rdetail['approvals']) == 1, f'expected waiting_approval: {rdetail}')
            appr = rdetail['approvals'][0]

            # Self-approval rejected, non-author approval succeeds
            c_self, _ = admin.request(f'/approvals/{appr["id"]}/approve', {'plan_hash': appr['plan_hash'], 'reason': 'self'}, headers_extra={'If-Match': str(appr['revision'])})
            require(c_self == 403, f'expected self-approval 403, got {c_self}')
            approver.ok(f'/approvals/{appr["id"]}/approve', {'plan_hash': appr['plan_hash'], 'reason': 'LGTM'}, status=200, headers_extra={'If-Match': str(appr['revision'])})

            # Complete dep & ver -> succeeded
            for sid in ('dep', 'ver'):
                cs, ds = runner_post(runner_url, mtls, '/runner/v1/executions/start', {'operation_id': str(uuid.uuid4()), 'run_id': run_id, 'job_id': steps[sid]['id']})
                require(cs == 200, f'start {sid} failed: {cs} {ds}')
                cc, _ = runner_post(runner_url, mtls, '/runner/v1/executions/complete', {'run_id': run_id, 'job_id': steps[sid]['id'], 'attempt': 1, 'generation': ds['data']['execution']['generation'], 'status': 'succeeded'})
                require(cc == 200, f'complete {sid} failed')

            final_run = admin.ok(f'/runs/v2/{run_id}')['run']
            require(final_run['status'] == 'succeeded', f'expected succeeded, got {final_run}')
            print(json.dumps({'pipeline_execution_smoke': 'passed', 'run_id': run_id, 'artifact_id': art_id}, indent=2))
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
