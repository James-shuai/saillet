#!/usr/bin/env python3
"""Real standalone Runner binary, durable interruption and response-loss recovery. No builds."""
import json
import hashlib
import io
import tarfile
import http.server
import threading
import signal
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid

from external_providers_smoke import Session
from git_http_smoke import BINARY, git, require
from runners_smoke import unused_port

ROOT = Path(__file__).resolve().parents[2]


def main():
    runner_binary = ROOT / 'bin/saillet-runner'
    require(runner_binary.is_file(), 'Run make runner first')
    with tempfile.TemporaryDirectory(prefix='saillet-runner-client-') as folder:
        temp = Path(folder); tlsdir = temp / 'tls'
        result = subprocess.run(['sh', str(ROOT / 'scripts/project-env.sh'), 'go', 'run',
            str(ROOT / 'tests/integration/runner_fixture/main.go'), str(tlsdir)],
            cwd=ROOT, capture_output=True, text=True, check=True, timeout=60)
        fingerprints = json.loads(result.stdout)
        port, tlsport = unused_port(), unused_port()
        origin, tlsorigin = f'http://localhost:{port}', f'https://localhost:{tlsport}'
        initial, password = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        environment = {**os.environ, 'SAILLET_DATA_DIR': os.path.relpath(temp / 'data', ROOT),
            'SAILLET_DB_DRIVER': 'sqlite', 'SAILLET_DB_DSN': str(temp / 'data/test.db'),
            'SAILLET_PUBLIC_URL': origin, 'SAILLET_ADDR': f'127.0.0.1:{port}',
            'SAILLET_ADMIN_PASSWORD': initial, 'SAILLET_RUNNER_CA_DIR': str(temp / 'runner-ca'),
            'SAILLET_RUNNER_ADDR': f'127.0.0.1:{tlsport}', 'SAILLET_RUNNER_TLS_CERT': str(tlsdir / 'server.pem'),
            'SAILLET_RUNNER_TLS_KEY': str(tlsdir / 'server-key.pem'), 'SAILLET_RUNNER_LEASES_ENABLED': '1', 'SAILLET_RUNNER_SOURCES_ENABLED': '1'}
        environment.pop('SAILLET_MASTER_KEY_FILE', None)
        for command in ('migrate', 'migrate', 'init-admin', 'init-runner-ca'):
            require(subprocess.run([BINARY, command], env=environment, capture_output=True, timeout=30).returncode == 0, 'Fixture initialization failed: ' + command)
        for invalid in ({**environment, 'SAILLET_RUNNER_SOURCES_ENABLED': 'yes'},
                        {**environment, 'SAILLET_RUNNER_LEASES_ENABLED': '0'},
                        {**environment, 'SAILLET_RUNNER_LEASES_ENABLED': 'yes'},
                        {**environment, 'SAILLET_RUNNER_ADDR': '', 'SAILLET_RUNNER_TLS_CERT': '', 'SAILLET_RUNNER_TLS_KEY': ''}):
            require(subprocess.run([BINARY, 'serve'], env=invalid, capture_output=True, timeout=10).returncode != 0, 'Invalid reservation configuration accepted')
        logfile = (temp / 'server.log').open('ab')
        def start(env=environment):
            process = subprocess.Popen([BINARY, 'serve'], cwd=ROOT, env=env, stdout=logfile, stderr=logfile)
            last_error = ''
            for _ in range(100):
                if process.poll() is not None:
                    raise AssertionError('Source fixture exited: ' + (temp/'server.log').read_text()[-3000:])
                try:
                    with urllib.request.urlopen(origin + '/readyz', timeout=1) as response:
                        if response.status == 200: return process
                except OSError as error: last_error = str(error)
                time.sleep(.1)
            process.terminate(); process.wait(timeout=15)
            raise AssertionError('Source fixture readiness failed: '+last_error+' log='+ (temp/'server.log').read_text()[-3000:])
        def stop(process):
            if process.poll() is None: process.terminate(); process.wait(timeout=15)
        def request(path, body=None, certificate=None, key_name='client'):
            ctx = ssl.create_default_context(cafile=str(tlsdir / 'server-ca.pem'))
            if certificate: ctx.load_cert_chain(str(certificate), str(tlsdir / (key_name + '-key.pem')))
            req = urllib.request.Request(tlsorigin + '/runner/v1' + path,
                data=json.dumps(body).encode() if body is not None else None,
                headers={'Content-Type': 'application/json'})
            try:
                with urllib.request.urlopen(req, context=ctx, timeout=40) as response:
                    return response.status, json.loads(response.read()).get('data')
            except urllib.error.HTTPError as error:
                return error.code, json.loads(error.read()).get('error')
        def ok(path, body=None, certificate=None, key_name='client'):
            code, data = request(path, body, certificate, key_name)
            require(code == 200, 'Runner protocol failed: ' + path + ' status=' + str(code) + ' code=' + str((data or {}).get('code', '')))
            return data
        ticket_values = []
        def proof(result):
            lease = result['lease']
            return {'operation_id': str(uuid.uuid4()), 'lease_id': lease['id'], 'attempt': lease['attempt'],
                'generation': lease['generation'], 'input_hash': lease['input_hash'], 'task_ticket': result['task_ticket']}
        process = start()
        try:
            admin = Session(origin); admin.login('admin', initial)
            admin.ok('/auth/password', {'current_password': initial, 'new_password': password}); admin.login('admin', password)
            project = admin.ok('/projects', {'name': 'Reservation smoke', 'slug': 'reservation-smoke'}, status=201)['id']
            other = admin.ok('/projects', {'name': 'Other project', 'slug': 'reservation-other'}, status=201)['id']
            pool_body = {'project_id': project, 'name': 'Trusted pool', 'os': 'linux', 'architecture': 'arm64',
                'trust_level': 'trusted', 'max_concurrent': 2, 'cpu_millis': 8000, 'memory_bytes': 16 * 1024**3, 'disk_bytes': 80 * 1024**3}
            pool = admin.ok('/runner-pools', pool_body, status=201)
            other_pool = admin.ok('/runner-pools', {**pool_body, 'project_id': other, 'name': 'Other scope'}, status=201)
            def enroll(pool_id, name, key_name):
                registration = admin.ok('/runner-pools/' + pool_id + '/registrations',
                    {'name': name, 'key_fingerprint': fingerprints[key_name]}, status=201)
                enrolled = ok('/enroll', {'bootstrap_token': registration['bootstrap_token'], 'csr_pem': (tlsdir / (key_name + '.csr')).read_text(), 'os': 'linux', 'architecture': 'arm64'})
                cert = tlsdir / (name + '.pem'); cert.write_text(enrolled['certificate_pem'])
                return cert, enrolled['runner']
            certificate, identity = enroll(pool['id'], 'owner', 'client')
            other_certificate, _ = enroll(other_pool['id'], 'other-owner', 'other')
            created = admin.ok('/projects/' + project + '/repositories', {'name': 'source'}, status=202)
            for _ in range(100):
                operation = admin.ok('/operations/' + created['operation_id'])
                if operation['status'] == 'succeeded': break
                require(operation['status'] != 'failed', 'Repository initialization failed'); time.sleep(.1)
            else: raise AssertionError('Repository initialization timed out')
            token, _ = admin.token(project, ['git:write'])
            source = temp / 'source'; source.mkdir()
            git(source, 'init', '--initial-branch=main'); git(source, 'config', 'user.name', 'Reservation Smoke')
            git(source, 'config', 'user.email', 'reservation@example.invalid')
            (source / 'Dockerfile').write_text('FROM scratch\n')
            (source / '原始源码.txt').write_text('source snapshot revision one\n')
            (source / '.gitattributes').write_text('原始源码.txt export-ignore\n')
            (source / 'payload.bin').write_bytes(bytes(range(256)) * 6000)
            (source / 'run.sh').write_text('#!/bin/sh\nexit 0\n'); (source / 'run.sh').chmod(0o755)
            git(source, 'add', '.'); git(source, 'commit', '-m', 'Immutable reservation input')
            commit = git(source, 'rev-parse', 'HEAD')
            git(source, 'remote', 'add', 'origin', origin + '/git/reservation-smoke/source.git')
            git(source, 'push', 'origin', 'main', token=token['token'])
            definition = {'schema_version': 1, 'steps': [{'id': 'checkout', 'type': 'checkout', 'depends_on': []},
                {'id': 'build', 'type': 'build', 'depends_on': ['checkout'], 'timeout_seconds': 1800}]}
            published = admin.ok('/projects/' + project + '/pipelines', {'name': 'Image input', 'repository_id': created['repository']['id'], 'definition': definition}, status=201)
            def queue():
                return admin.ok('/pipelines/' + published['pipeline']['id'] + '/runs', {'version_id': published['version']['id'], 'ref': 'main'}, status=202)['run']
            runs = [queue(), queue(), queue()]
            claim = {'operation_id': str(uuid.uuid4()), 'architecture': 'arm64', 'free_slots': 2}
            require(request('/claim', claim)[0] == 401, 'Claim allowed without current Runner identity')
            require(request('/claim', {**claim, 'job_id': 'arbitrary'}, certificate)[0] == 400, 'Client-selected job field accepted')
            # A trusted local TLS fault-injection proxy discards successful replies.
            # Secrets stay in memory; the standalone client receives no shortcut or test mode.
            children=[]
            drops = {'/claim','/heartbeat','/source-snapshots','/release'}
            hold_release=threading.Event();release_committed=threading.Event();release_continue=threading.Event()
            captures = {}; fault_lock = threading.Lock()
            upstream = ssl.create_default_context(cafile=str(tlsdir / 'server-ca.pem'))
            upstream.load_cert_chain(str(certificate), str(tlsdir / 'client-key.pem'))
            class Proxy(http.server.BaseHTTPRequestHandler):
                def log_message(self,*args): pass
                def do_GET(self): self.forward()
                def do_POST(self): self.forward()
                def forward(self):
                    body = self.rfile.read(int(self.headers.get('Content-Length','0')))
                    path = self.path.removeprefix('/runner/v1')
                    if body:
                        fields = json.loads(body)
                        if fields.get('task_ticket'): ticket_values.append(fields['task_ticket'])
                        captures.setdefault(path,[]).append(fields.get('operation_id'))
                    req = urllib.request.Request(tlsorigin+self.path,data=body or None,method=self.command,headers={'Content-Type':'application/json'})
                    try:
                        response = urllib.request.urlopen(req,context=upstream,timeout=40)
                    except urllib.error.HTTPError as error: response=error
                    with response:
                        status=response.status; content=response.read(); headers=dict(response.headers)
                    with fault_lock:
                        dropped=status==200 and path in drops
                        if dropped: drops.remove(path)
                    if dropped:
                        self.close_connection=True
                        try:self.connection.shutdown(socket.SHUT_RDWR)
                        except OSError:pass
                        self.connection.close();return
                    if path=='/release' and status==200 and hold_release.is_set():
                        release_committed.set();release_continue.wait(timeout=10)
                    if path.endswith('/content'):time.sleep(.25)
                    try:
                        self.send_response(status)
                        for key,value in headers.items():
                            if key.lower() not in ('server','date','content-length','connection','transfer-encoding'):self.send_header(key,value)
                        self.send_header('Content-Length',str(len(content)));self.send_header('Connection','close');self.end_headers();self.wfile.write(content)
                    except OSError:pass
            proxy=http.server.ThreadingHTTPServer(('127.0.0.1',0),Proxy);proxy.daemon_threads=True
            proxy_tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);proxy_tls.minimum_version=ssl.TLSVersion.TLSv1_3
            proxy_tls.load_cert_chain(str(tlsdir/'server.pem'),str(tlsdir/'server-key.pem'))
            proxy_tls.load_verify_locations(str(temp/'runner-ca/ca.pem'));proxy_tls.verify_mode=ssl.CERT_REQUIRED
            proxy.socket=proxy_tls.wrap_socket(proxy.socket,server_side=True)
            thread=threading.Thread(target=proxy.serve_forever,daemon=True);thread.start()
            runner_origin='https://localhost:'+str(proxy.server_address[1])
            def configuration(work_name,origin_value=runner_origin,cert=certificate,key_name='client'):
                work=temp/work_name;path=temp/(work_name+'.json')
                value={'server_origin':origin_value,'server_ca_file':str(tlsdir/'server-ca.pem'),'client_cert_file':str(cert),'client_key_file':str(tlsdir/(key_name+'-key.pem')),'work_dir':str(work),'architecture':'arm64','free_slots':1}
                path.write_text(json.dumps(value));path.chmod(0o600);return path,work
            config,work=configuration('worker')
            def run_cli(*args,success=True,timeout=60):
                result=subprocess.run([runner_binary,*args],cwd=ROOT,capture_output=True,text=True,timeout=timeout)
                require((result.returncode==0)==success,'Runner CLI exit mismatch: '+result.stderr)
                return result,json.loads(result.stdout if result.returncode==0 else result.stderr)
            result,checked=run_cli('check','--config',str(config))
            require(checked['runner_id']==identity['id'] and checked['execution_permitted'] is False,'mTLS Runner identity check failed')
            def wait_checkpoint(target_work,child):
                for _ in range(1000):
                    if child.poll() is not None:raise AssertionError('Runner exited before interrupt checkpoint')
                    try:
                        journal=json.loads((target_work/'journal.json').read_text())
                        if journal.get('phase')=='downloading' and journal.get('downloaded_bytes',0)>0:return journal
                    except (FileNotFoundError,json.JSONDecodeError):pass
                    time.sleep(.01)
                raise AssertionError('Runner checkpoint not observed')
            child=subprocess.Popen([runner_binary,'prepare-source','--config',str(config)],cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            children.append(child)
            checkpoint=wait_checkpoint(work,child)
            competitor,_=run_cli('prepare-source','--config',str(config),success=False)
            require(competitor.returncode!=0,'Concurrent workspace writer admitted')
            child.kill();child.communicate(timeout=10)
            # Resume in a new process: recover original claim and current ticket, no second assignment.
            result,prepared=run_cli('prepare-source','--config',str(config));output_values=[result.stdout,result.stderr]
            require(prepared['phase']=='released' and prepared['execution_permitted'] is False,'Source-only preparation overclaimed completion')
            journal=json.loads((work/'journal.json').read_text())
            require(journal['claim_operation_id']==checkpoint['claim_operation_id'] and journal['lease']['id']==checkpoint['lease']['id'],'Interrupted claim was replaced')
            relative=Path(prepared['source_path']);require(not relative.is_absolute() and '..' not in relative.parts,'Client returned unsafe source path')
            tree=work/relative
            require((tree/'原始源码.txt').read_bytes()==b'source snapshot revision one\n' and (tree/'payload.bin').read_bytes()==bytes(range(256))*6000,'Standalone client materialized wrong fixed input')
            require((tree/'run.sh').stat().st_mode & 0o777==0o755,'Client discarded executable mode')
            require(not drops,'Expected response-loss faults were not exercised')
            for path in ('/claim','/source-snapshots','/release'):
                require(len(captures.get(path,[]))>=2 and captures[path][0]==captures[path][1],'Lost reply did not reuse operation: '+path)
            with sqlite3.connect(temp/'data/test.db') as db:
                require(db.execute('SELECT count(*) FROM runner_leases WHERE runner_id=?',(identity['id'],)).fetchone()[0]==1,'Restart or retry allocated duplicate reservations')
                require(db.execute('SELECT status FROM runner_leases WHERE id=?',(prepared['lease_id'],)).fetchone()[0]=='released','Client did not release its reservation')
            _,status=run_cli('status','--work-dir',str(work))
            require(status['source_integrity']=='verified' and status['authorization_valid'] is False,'Offline status treated source bytes as authority')
            _,again=run_cli('prepare-source','--config',str(config));require(again['lease_id']==prepared['lease_id'],'Terminal rerun allocated a new task')
            current=admin.ok('/runs/'+journal['lease']['run_id'])
            require(current['run']['status']=='pending' and all(step['status']=='queued' for step in current['steps']),'Client marked checkout/build successful')
            # Cancellation during a second disposable transfer stops subsequent work.
            second_config,second_work=configuration('cancel-worker')
            second=subprocess.Popen([runner_binary,'prepare-source','--config',str(second_config)],cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            children.append(second)
            canceled_checkpoint=wait_checkpoint(second_work,second)
            cancel_run=canceled_checkpoint['lease']['run_id'];current=admin.ok('/runs/'+cancel_run)['run']
            admin.ok('/runs/'+cancel_run+'/cancel',{},revision=current['revision'])
            stdout,stderr=second.communicate(timeout=45);output_values.extend([stdout,stderr])
            require(second.returncode!=0 and json.loads((second_work/'journal.json').read_text())['phase']=='blocked','Canceled client published an authorized prepared state')
            # A release committed on the server but not acknowledged locally must recover
            # through owned terminal metadata, without replaying a lost secret proof.
            release_config,release_work=configuration('release-crash-worker')
            hold_release.set()
            releasing=subprocess.Popen([runner_binary,'prepare-source','--config',str(release_config)],cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            children.append(releasing)
            require(release_committed.wait(timeout=40),'Release crash checkpoint not observed')
            before_release=json.loads((release_work/'journal.json').read_text())
            require(before_release['phase']=='release_pending','Release intent not durable before request')
            releasing.kill();releasing.communicate(timeout=10);hold_release.clear();release_continue.set()
            _,release_recovered=run_cli('prepare-source','--config',str(release_config))
            require(release_recovered['phase']=='released' and release_recovered['lease_id']==before_release['lease']['id'],'Lost release acknowledgment did not recover owned terminal lease')
            # Empty polls are durable decisions, not a reason to silently change claim IDs.
            empty_config,empty_work=configuration('empty-worker',tlsorigin,other_certificate,'other')
            _,empty=run_cli('prepare-source','--config',str(empty_config));_,empty_again=run_cli('prepare-source','--config',str(empty_config))
            require(empty['phase']=='no_work' and empty_again['phase']=='no_work','No-work decision was not stable')
            # Finalized files are verified again, not trusted because a journal says released.
            (tree/'原始源码.txt').write_text('tampered after preparation')
            run_cli('status','--work-dir',str(work),success=False)
            run_cli('prepare-source','--config',str(config),success=False)
            for candidate in (work/'journal.json',second_work/'journal.json',empty_work/'journal.json'):
                content=candidate.read_bytes()
                require(b'task_ticket' not in content and b'PRIVATE KEY' not in content and not any(value.encode() in content for value in ticket_values),'Runner journal persisted task credentials')
            require(not any(value in text for value in ticket_values for text in output_values),'Runner output exposed task credentials')
            proxy.shutdown();proxy.server_close();thread.join(timeout=5)
        finally:
            for child_process in locals().get('children',[]):
                if child_process.poll() is None:child_process.kill();child_process.communicate(timeout=10)
            stop(process);logfile.close()
        print(json.dumps({name:'passed' for name in ('standalone_binary_real_mTLS','response_loss_stable_operations',
            'SIGKILL_checkpoint_resume_same_lease','workspace_exclusive_writer','verified_source_and_executable_modes',
            'release_and_offline_repeat','release_committed_before_crash_recovery','cancel_stops_preparation','no_work_stable_decision','tampered_tree_refused',
            'no_build_or_checkout_success','no_task_ticket_in_journal_or_output')},indent=2))

if __name__=='__main__':main()
