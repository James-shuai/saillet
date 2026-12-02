#!/usr/bin/env python3
"""Exercise the built binary against a disposable local SQLite database and real Git."""
import http.cookiejar,json,os,secrets,socket,subprocess,tempfile,time,urllib.request,urllib.error
from pathlib import Path
root=Path(__file__).resolve().parents[2]
binary=root/'bin/saillet'
if not binary.exists(): raise SystemExit('Run make build first')
with tempfile.TemporaryDirectory(prefix='saillet-smoke-') as tmp:
    sock=socket.socket();sock.bind(('127.0.0.1',0));port=sock.getsockname()[1];sock.close()
    base=f'http://localhost:{port}'
    password=secrets.token_urlsafe(24);next_password=secrets.token_urlsafe(24)
    env={**os.environ,'SAILLET_DB_DRIVER':'sqlite','SAILLET_DB_DSN':str(Path(tmp)/'platform.db'),'SAILLET_DATA_DIR':tmp,'SAILLET_ADDR':f'127.0.0.1:{port}','SAILLET_PUBLIC_URL':base,'SAILLET_ADMIN_PASSWORD':password}
    env.pop('SAILLET_MASTER_KEY_FILE', None)
    for command in ['migrate','migrate','init-admin']:
        r=subprocess.run([binary,command],env=env,capture_output=True,text=True)
        assert r.returncode==0,(command,r.stderr)
    assert subprocess.run([binary,'init-admin'],env=env,capture_output=True).returncode!=0
    jar=http.cookiejar.CookieJar();opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    def request(path,body=None,key=None,method=None):
        headers={'Content-Type':'application/json','Origin':base}
        csrf=next((c.value for c in jar if c.name=='saillet_csrf'),'')
        if csrf:headers['X-CSRF-Token']=csrf
        if key:headers['Idempotency-Key']=key
        req=urllib.request.Request(base+path,data=json.dumps(body).encode() if body is not None else None,headers=headers,method=method)
        try:
            with opener.open(req,timeout=5) as response:
                raw=response.read()
                return response.status,json.loads(raw) if 'json' in response.headers.get('Content-Type','') else raw,response.headers
        except urllib.error.HTTPError as e:return e.code,json.loads(e.read()),e.headers
    with open(Path(tmp)/'server.log','wb') as log:
        process=subprocess.Popen([binary,'serve'],env=env,stdout=log,stderr=log)
        try:
            for _ in range(50):
                try:
                    if request('/readyz')[0]==200:break
                except (OSError,urllib.error.URLError):pass
                time.sleep(.1)
            else:raise AssertionError('server never became ready')
            status,payload,_=request('/api/v1/auth/login',{'username':'admin','password':password});assert status==200 and payload['data']['must_change_password']
            assert request('/api/v1/projects')[0]==403
            assert request('/api/v1/auth/password',{'current_password':password,'new_password':next_password})[0]==200
            assert request('/api/v1/auth/me')[0]==401
            assert request('/api/v1/auth/login',{'username':'admin','password':next_password})[0]==200
            project={'name':'Smoke project','slug':'smoke-project','description':'Disposable CLI integration data'}
            status,payload,_=request('/api/v1/projects',project,'cli-project-key');assert status==201
            pid=payload['data']['id'];assert request('/api/v1/projects',project,'cli-project-key')[1]['data']['id']==pid
            status,payload,_=request(f'/api/v1/projects/{pid}/repositories',{'name':'smoke-repo'},'cli-repo-key');assert status==202
            op=payload['data']['operation_id'];rid=payload['data']['repository']['id']
            for _ in range(50):
                state=request('/api/v1/operations/'+op)[1]['data']['status']
                if state in ['succeeded','failed']:break
                time.sleep(.1)
            assert state=='succeeded',state
            result=subprocess.run(['git','--git-dir='+str(Path(tmp)/'git/repos'/(rid+'.git')),'rev-parse','--is-bare-repository'],capture_output=True,text=True)
            assert result.returncode==0 and result.stdout.strip()=='true'
            assert request('/api/v1/repositories/'+rid+'/refs')[1]['data']['items']==[]
            assert request('/api/v1/environments/not-implemented/releases',{},'not-real-release')[0]==404
            status,html,_=request('/login');assert status==200 and b'/assets/' in html
            import re
            for asset in re.findall(rb'(?:src|href)="(/assets/[^\"]+)"',html):assert request(asset.decode())[0]==200
            assert request('/api/v1/auth/logout',{})[0]==200
            assert request('/api/v1/auth/me')[0]==401
            print(json.dumps({'compiled_binary':'passed','explicit_migrations':'passed','atomic_admin_initialization':'passed','forced_password_and_revocation':'passed','idempotent_project_create':'passed','native_git_operation':'passed','embedded_frontend_assets':'passed','unsupported_operation_denied':'passed'},indent=2))
        finally:
            process.terminate()
            try:process.wait(timeout=10)
            except subprocess.TimeoutExpired:process.kill();process.wait()
