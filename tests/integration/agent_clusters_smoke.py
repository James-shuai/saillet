#!/usr/bin/env python3
"""Exercise F07-F11 clusters, kubeconfig encryption, Node Agent PKI/mTLS CLI, metrics, alert rules, and registry robots."""
import http.cookiejar
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[2]
SERVER_BIN = ROOT / 'bin/saillet'
AGENT_BIN = ROOT / 'bin/saillet-agent'
FIXTURE_PKG = './tests/integration/runner_fixture'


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


def run_cli(bin_path, env, *args, expect_ok=True):
    r = subprocess.run([str(bin_path), *args], env=env, text=True, capture_output=True)
    if expect_ok:
        require(r.returncode == 0, f'{bin_path.name} {args} failed: {r.stderr}\n{r.stdout}')
    return r


def main():
    require(SERVER_BIN.is_file(), 'Run make build first')
    require(AGENT_BIN.is_file(), 'Run make agent first')
    with tempfile.TemporaryDirectory(prefix='saillet-agent-clusters-') as tmp:
        tmp_path = Path(tmp)
        data_dir = tmp_path / 'data'
        tls_dir = tmp_path / 'tls'
        agent_dir = tmp_path / 'agent-state'
        agent_dir.mkdir(mode=0o700)

        # Generate disposable TLS 1.3 certs for agent listener verification
        r = subprocess.run(['sh', 'scripts/project-env.sh', 'env', 'GOPROXY=off', 'go', 'run', FIXTURE_PKG, str(tls_dir)],
                           cwd=str(ROOT), text=True, capture_output=True)
        require(r.returncode == 0, f'tls fixture failed: {r.stderr}')
        fingerprints = json.loads(r.stdout.strip())
        agent_key = agent_dir / 'client-key.pem'
        shutil.copy2(tls_dir / 'client-key.pem', agent_key)
        os.chmod(agent_key, 0o600)

        http_port = free_port()
        agent_port = free_port()
        origin = f'http://127.0.0.1:{http_port}'
        agent_origin = f'https://127.0.0.1:{agent_port}'
        env = dict(
            os.environ,
            SAILLET_DATA_DIR=str(data_dir),
            SAILLET_DB_DRIVER='sqlite',
            SAILLET_DB_DSN=str(data_dir / 'saillet.db'),
            SAILLET_ADDR=f'127.0.0.1:{http_port}',
            SAILLET_PUBLIC_URL=origin,
            SAILLET_AGENT_ADDR=f'127.0.0.1:{agent_port}',
            SAILLET_AGENT_TLS_CERT=str(tls_dir / 'server.pem'),
            SAILLET_AGENT_TLS_KEY=str(tls_dir / 'server-key.pem'),
            SAILLET_ADMIN_PASSWORD='Correct-Password-123!',
        )
        run_cli(SERVER_BIN, env, 'init-master-key')
        run_cli(SERVER_BIN, env, 'init-agent-ca')
        run_cli(SERVER_BIN, env, 'migrate')
        run_cli(SERVER_BIN, env, 'init-admin')

        proc = subprocess.Popen([str(SERVER_BIN), 'serve'], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            wait_ready(origin)
            admin = Client(origin)
            admin.ok('/auth/login', {'username': 'admin', 'password': 'Correct-Password-123!'})
            admin.ok('/auth/password', {'current_password': 'Correct-Password-123!', 'new_password': 'Rotated-Admin-Password-456!'})
            admin.ok('/auth/login', {'username': 'admin', 'password': 'Rotated-Admin-Password-456!'})

            caps = admin.ok('/system/capabilities')
            require(caps['clusters_governance'] is True and caps['agent_enrollment'] is True and caps['metrics_alerts'] is True, caps)

            proj = admin.ok('/projects', {'name': 'Cluster Smoke', 'slug': 'cluster-smoke'}, status=201)
            pid = proj['id']

            # Create docker host pool + import existing K8s cluster with encrypted kubeconfig
            docker_cluster = admin.ok('/clusters', {
                'project_id': pid,
                'name': 'docker-pool-1',
                'runtime_kind': 'docker',
                'distribution': 'other',
                'topology': 'single',
            }, status=201)
            k8s_import = admin.ok('/clusters/new/import', {
                'project_id': pid,
                'name': 'k8s-existing',
                'runtime_kind': 'kubernetes',
                'distribution': 'other',
                'topology': 'multi',
                'api_endpoint': 'https://10.0.0.10:6443',
                'kubeconfig': (
                    'apiVersion: v1\n'
                    'kind: Config\n'
                    'clusters:\n'
                    '- name: c1\n'
                    '  cluster:\n'
                    '    server: https://10.0.0.10:6443\n'
                    'contexts:\n'
                    '- name: ctx1\n'
                    '  context:\n'
                    '    cluster: c1\n'
                    '    user: u1\n'
                    'current-context: ctx1\n'
                    'users:\n'
                    '- name: u1\n'
                    '  user:\n'
                    '    token: very-secret-kube-token\n'
                ),
                'k8s_version': 'v1.31.0',
                'cni': 'cilium',
                'host_metrics_available': True,
            })
            k8s_detail = admin.ok(f'/clusters/{k8s_import["id"]}')
            require(k8s_detail['has_kubeconfig'] is True and 'very-secret-kube-token' not in json.dumps(k8s_detail), k8s_detail)

            # Node enrollment + real saillet-agent binary lifecycle
            enrollment = admin.ok(f'/clusters/{docker_cluster["id"]}/enrollments', {
                'name': 'edge-node-1',
                'role': 'docker_host',
                'os': 'linux',
                'architecture': 'arm64',
                'pubkey_fingerprint': fingerprints['client'],
            }, status=201)
            node_id = enrollment['node']['id']
            token = enrollment['bootstrap_token']

            cfg_path = agent_dir / 'agent.json'
            cfg_path.write_text(json.dumps({
                'server_origin': agent_origin,
                'server_ca_file': str(tls_dir / 'server-ca.pem'),
                'client_cert_file': str(agent_dir / 'client.pem'),
                'client_key_file': str(agent_key),
                'state_dir': str(agent_dir),
                'cluster_id': docker_cluster['id'],
                'node_id': node_id,
                'role': 'docker_host',
                'os': 'linux',
                'architecture': 'arm64',
            }))
            os.chmod(cfg_path, 0o600)

            run_cli(AGENT_BIN, env, 'enroll', '--config', str(cfg_path), '--token', token)
            run_cli(AGENT_BIN, env, 'report-metrics', '--config', str(cfg_path))
            metrics = admin.ok(f'/metrics?node_id={node_id}')
            require(metrics['status'] == 'ok' and metrics['cpu_percent'] is not None, metrics)

            # Docker container ownership & host port reservation
            team = admin.ok(f'/projects/{pid}/teams', {'name': 'platform-team'}, status=201)
            container = admin.ok(f'/nodes/{node_id}/containers', {
                'project_id': pid,
                'team_id': team['id'],
                'environment_id': str(uuid.uuid4()),
                'logical_name': 'api-svc',
                'status': 'planned',
            }, status=201)
            admin.ok(f'/nodes/{node_id}/ports', {'project_id': pid, 'protocol': 'tcp', 'host_ip': '127.0.0.1', 'host_port': 19000, 'resource_id': container['id']}, status=201)

            # Dispatch allowlisted operation and have agent poll+report
            admin.ok(f'/nodes/{node_id}/operations', {
                'action': 'docker_apply',
                'project_id': pid,
                'generation': 1,
                'payload': {'resource_id': container['id'], 'image_digest': 'sha256:' + ('a' * 64)},
            }, status=201)
            poll_res = run_cli(AGENT_BIN, env, 'poll-once', '--config', str(cfg_path))
            poll_json = json.loads(poll_res.stdout.strip())
            require(poll_json.get('polled') == 1 and poll_json.get('processed') == 1 and poll_json.get('rejected') == 0, poll_res.stdout)

            # Alert rules & evaluation (disk_percent > 0 fires either on evaluate or background ticker)
            admin.ok('/alerts/rules', {
                'project_id': pid,
                'name': 'Disk Positive Smoke',
                'metric': 'disk_percent',
                'threshold': 0.0,
                'duration_seconds': 0,
                'severity': 'warning',
                'enabled': True,
            }, status=201)
            eval_res = admin.ok('/alerts/evaluate', {})
            events = admin.ok(f'/alerts/events?project_id={pid}')['items']
            require(eval_res['fired_alerts'] >= 1 or len(events) >= 1, f'expected firing alert: eval={eval_res}, events={events}')

            # Registry robot account lifecycle (pull-only scope enforced)
            robot = admin.ok(f'/projects/{pid}/robots', {'name': 'ci-bot', 'scopes': 'pull', 'ttl_days': 30}, status=201)
            rotated = admin.ok(f'/robots/{robot["robot"]["id"]}/rotate', {})
            require(rotated['secret'] != robot['secret'], 'robot secret did not change')
            admin.ok(f'/robots/{robot["robot"]["id"]}/revoke', {})

            # Early renew before 12h fails closed with RENEWAL_NOT_DUE; status reports enrolled node
            renew_early = run_cli(AGENT_BIN, env, 'renew', '--config', str(cfg_path), expect_ok=False)
            require(renew_early.returncode != 0 and 'RENEWAL_NOT_DUE' in renew_early.stderr, f'expected RENEWAL_NOT_DUE, got {renew_early.stderr}')
            status_res = run_cli(AGENT_BIN, env, 'status', '--config', str(cfg_path))
            require(node_id in status_res.stdout, status_res.stdout)

            nodes_list = admin.ok(f'/clusters/{docker_cluster["id"]}/nodes')['items']
            rev = nodes_list[0]['revision']
            admin.ok(f'/nodes/{node_id}/revoke', method='POST', headers_extra={'If-Match': str(rev)})
            revoked_metrics = run_cli(AGENT_BIN, env, 'report-metrics', '--config', str(cfg_path), expect_ok=False)
            require(revoked_metrics.returncode != 0, 'revoked node agent should fail report-metrics')
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
    print('agent_clusters_smoke: PASS')


if __name__ == '__main__':
    main()
