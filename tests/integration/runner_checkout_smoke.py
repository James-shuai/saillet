#!/usr/bin/env python3
"""Real Runner verified source checkout completion; no builds or user code."""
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
            'SAILLET_RUNNER_TLS_KEY': str(tlsdir / 'server-key.pem'), 'SAILLET_RUNNER_LEASES_ENABLED': '1', 'SAILLET_RUNNER_SOURCES_ENABLED': '1', 'SAILLET_RUNNER_CHECKOUT_ENABLED': '1'}
        environment.pop('SAILLET_MASTER_KEY_FILE', None)
        for command in ('migrate', 'migrate', 'init-admin', 'init-runner-ca'):
            require(subprocess.run([BINARY, command], env=environment, capture_output=True, timeout=30).returncode == 0, 'Fixture initialization failed: ' + command)
        for invalid in ({**environment, 'SAILLET_RUNNER_CHECKOUT_ENABLED': 'yes'},
                        {**environment, 'SAILLET_RUNNER_SOURCES_ENABLED': '0'},
                        {**environment, 'SAILLET_RUNNER_SOURCES_ENABLED': 'yes'},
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
            children=[]; complete_requests=[]
            before_gate=threading.Event();before_seen=threading.Event();before_continue=threading.Event()
            after_gate=threading.Event();after_seen=threading.Event();after_continue=threading.Event()
            upstream=ssl.create_default_context(cafile=str(tlsdir/'server-ca.pem'));upstream.load_cert_chain(str(certificate),str(tlsdir/'client-key.pem'))
            class Proxy(http.server.BaseHTTPRequestHandler):
                def log_message(self,*args):pass
                def do_GET(self):self.forward()
                def do_POST(self):self.forward()
                def forward(self):
                    body=self.rfile.read(int(self.headers.get('Content-Length','0')));path=self.path.removeprefix('/runner/v1')
                    if body:
                        data=json.loads(body)
                        if data.get('task_ticket'):ticket_values.append(data['task_ticket'])
                        if path=='/checkout/complete':complete_requests.append(data)
                    if path=='/checkout/complete' and before_gate.is_set():before_seen.set();before_continue.wait(timeout=15)
                    req=urllib.request.Request(tlsorigin+self.path,data=body or None,method=self.command,headers={'Content-Type':'application/json'})
                    try:response=urllib.request.urlopen(req,context=upstream,timeout=40)
                    except urllib.error.HTTPError as error:response=error
                    with response:status=response.status;content=response.read();headers=dict(response.headers)
                    if path=='/checkout/complete' and status==200 and after_gate.is_set():after_seen.set();after_continue.wait(timeout=15)
                    try:
                        self.send_response(status)
                        for key,value in headers.items():
                            if key.lower() not in ('server','date','content-length','connection','transfer-encoding'):self.send_header(key,value)
                        self.send_header('Content-Length',str(len(content)));self.send_header('Connection','close');self.end_headers();self.wfile.write(content)
                    except OSError:pass
            proxy=http.server.ThreadingHTTPServer(('127.0.0.1',0),Proxy);proxy.daemon_threads=True
            serverctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);serverctx.minimum_version=ssl.TLSVersion.TLSv1_3
            serverctx.load_cert_chain(str(tlsdir/'server.pem'),str(tlsdir/'server-key.pem'));serverctx.load_verify_locations(str(temp/'runner-ca/ca.pem'));serverctx.verify_mode=ssl.CERT_REQUIRED
            proxy.socket=serverctx.wrap_socket(proxy.socket,server_side=True)
            thread=threading.Thread(target=proxy.serve_forever,daemon=True);thread.start()
            runner_origin='https://localhost:'+str(proxy.server_address[1])
            def configuration(name):
                work=temp/name;file=temp/(name+'.json')
                data={'server_origin':runner_origin,'server_ca_file':str(tlsdir/'server-ca.pem'),'client_cert_file':str(certificate),'client_key_file':str(tlsdir/'client-key.pem'),'work_dir':str(work),'architecture':'arm64','free_slots':1,'complete_checkout':True}
                file.write_text(json.dumps(data));file.chmod(0o600);return file,work
            def run_cli(*args,success=True):
                result=subprocess.run([runner_binary,*args],cwd=ROOT,capture_output=True,text=True,timeout=60)
                require((result.returncode==0)==success,'Runner exit mismatch: '+result.stderr)
                return json.loads(result.stdout if result.returncode==0 else result.stderr)
            config,work=configuration('completed-source')
            completed=run_cli('prepare-source','--config',str(config))
            require(completed['phase']=='checkout_completed' and completed['execution_permitted'] is False,'Verified checkout was not reported correctly')
            journal=json.loads((work/'journal.json').read_text());run_id=journal['lease']['run_id'];snapshot=journal['snapshot']
            require((work/completed['source_path']/'原始源码.txt').read_bytes()==b'source snapshot revision one\n','Runner did not verify fixed source')
            run=admin.ok('/runs/'+run_id)
            require(run['run']['status']=='pending' and next(x for x in run['steps'] if x['type']=='checkout')['status']=='succeeded' and next(x for x in run['steps'] if x['type']=='build')['status']=='queued','Checkout/build status incorrect')
            outputs=admin.ok('/runs/'+run_id+'/checkout-outputs')['items'];require(len(outputs)==1 and outputs[0]['source_snapshot_id']==snapshot['id'] and outputs[0]['source_sha256']==snapshot['sha256'],'Immutable checkout output not persisted')
            public=json.dumps(outputs);require('task_ticket' not in public and 'nonce' not in public and str(temp) not in public,'Browser output disclosed secret or path')
            previous=complete_requests[-1];replay=ok('/checkout/complete',previous,certificate)
            require(replay['replayed'] and replay['output']['id']==outputs[0]['id'] and replay['execution_permitted'] is False,'Checkout completion replay duplicated or changed outcome')
            require(request('/checkout/complete',{**previous,'source_sha256':'0'*64},certificate)[0] in (401,409,422),'Modified completion reused operation')
            require(request('/checkout/complete',previous,other_certificate,'other')[0] in (401,404,409),'Other project Runner completed checkout')
            require(run_cli('status','--work-dir',str(work))['source_integrity']=='verified','Completed local source did not reverify')
            repeat=run_cli('prepare-source','--config',str(config));require(repeat['lease_id']==completed['lease_id'],'Completed local journal claimed another task')
            # Build execution is not ready: scheduler skips it and finds another checkout.
            nextclaim=ok('/claim',{'operation_id':str(uuid.uuid4()),'architecture':'arm64','free_slots':1},certificate)
            require(nextclaim['lease'] and nextclaim['lease']['type']=='checkout' and nextclaim['lease']['run_id']!=run_id and not nextclaim['execution_permitted'],'Unimplemented build was assigned')
            ok('/release',proof(nextclaim),certificate)
            current=admin.ok('/runs/'+run_id)['run'];admin.ok('/runs/'+run_id+'/cancel',{},revision=current['revision'])
            canceled=admin.ok('/runs/'+run_id)
            require(next(x for x in canceled['steps'] if x['type']=='checkout')['status']=='succeeded' and next(x for x in canceled['steps'] if x['type']=='build')['status']=='canceled','Cancel overwrote completed source fact')
            require(len(admin.ok('/runs/'+run_id+'/checkout-outputs')['items'])==1,'Cancel erased checkout output history')
            # Crash after server commits but before client receives confirmation.
            config2,work2=configuration('crash-source');after_gate.set()
            child=subprocess.Popen([runner_binary,'prepare-source','--config',str(config2)],cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);children.append(child)
            require(after_seen.wait(timeout=50),'Committed checkout response checkpoint not reached')
            before=json.loads((work2/'journal.json').read_text());require(before['phase']=='completion_pending','Completion intent not durable before request')
            child.kill();child.communicate(timeout=10);after_gate.clear();after_continue.set()
            recovered=run_cli('prepare-source','--config',str(config2));require(recovered['phase']=='checkout_completed' and recovered['lease_id']==before['lease']['id'],'Lost completion response did not recover same lease')
            run2=admin.ok('/runs/'+before['lease']['run_id']);require(next(x for x in run2['steps'] if x['type']=='checkout')['status']=='succeeded','Crash recovery lost checkout fact')
            # Cancellation while the completion message is in transit wins atomically.
            config3,work3=configuration('cancel-source');before_gate.set()
            child3=subprocess.Popen([runner_binary,'prepare-source','--config',str(config3)],cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);children.append(child3)
            require(before_seen.wait(timeout=50),'Completion request checkpoint not reached')
            in_flight=json.loads((work3/'journal.json').read_text());run3=in_flight['lease']['run_id'];current=admin.ok('/runs/'+run3)['run']
            admin.ok('/runs/'+run3+'/cancel',{},revision=current['revision']);before_gate.clear();before_continue.set()
            stdout,stderr=child3.communicate(timeout=45);require(child3.returncode!=0,'Canceled completion was accepted')
            run3data=admin.ok('/runs/'+run3);require(all(x['status']=='canceled' for x in run3data['steps']) and not admin.ok('/runs/'+run3+'/checkout-outputs')['items'],'Canceled run acquired successful output')
            with sqlite3.connect(temp/'data/test.db') as db:
                require(db.execute('SELECT count(*) FROM runner_checkout_outputs').fetchone()[0]==2,'Completion replay/cancel produced duplicate output')
            flags=admin.ok('/system/capabilities');require(flags['runner_checkout_completion'] and not flags['runner_execution'] and not flags['pipeline_execution'],'Capabilities overclaimed build')
            stop(process);process=start({**environment,'SAILLET_RUNNER_CHECKOUT_ENABLED':'0'})
            require(request('/checkout/complete',previous,certificate)[0]==503,'Disabled checkout completion accepted')
            proxy.shutdown();proxy.server_close();thread.join(timeout=5)
        finally:
            before_continue.set() if 'before_continue' in locals() else None
            after_continue.set() if 'after_continue' in locals() else None
            for child in locals().get('children',[]):
                if child.poll() is None:child.kill();child.communicate(timeout=10)
            stop(process);logfile.close()
        for name in ('data/test.db','data/test.db-wal','server.log'):
            path=temp/name
            if path.exists():require(not any(ticket.encode() in path.read_bytes() for ticket in ticket_values if ticket),'Task ticket persisted in database or log')
        print(json.dumps({name:'passed' for name in ('real_runner_verified_checkout','atomic_output_and_dag_state','idempotent_completion_and_scope',
            'pending_build_never_assigned','cancel_preserves_completed_checkout','crash_after_completion_recovery',
            'cancel_race_no_success','disabled_fail_closed','no_task_ticket_persistence')},indent=2))

if __name__=='__main__':main()
