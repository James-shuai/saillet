#!/usr/bin/env python3
"""Start the compiled foundation server; leaves administrator initialization to the operator."""
import json,os,socket,subprocess,time,urllib.request
from pathlib import Path
root=Path(__file__).resolve().parents[1]
origin='http://localhost:8080'
sock=socket.socket()
try:sock.bind(('127.0.0.1',8080))
except OSError:raise SystemExit('Port 8080 is already in use; no process was replaced')
finally:sock.close()
data=root/'data';data.mkdir(mode=0o700,exist_ok=True)
env={**os.environ,'SAILLET_DATA_DIR':str(data),'SAILLET_DB_DRIVER':'sqlite','SAILLET_DB_DSN':str(data/'saillet.db'),'SAILLET_ADDR':'127.0.0.1:8080','SAILLET_PUBLIC_URL':origin}
binary=root/'bin/saillet'
subprocess.run([binary,'migrate'],env=env,check=True)
with open(data/'server.log','ab') as log:
    process=subprocess.Popen([binary,'serve'],cwd=root,env=env,stdout=log,stderr=log,start_new_session=True)
for _ in range(50):
    if process.poll() is not None:raise SystemExit('Server exited; see data/server.log')
    try:
        with urllib.request.urlopen(origin+'/readyz',timeout=1) as response:
            if response.status==200:
                (data/'server.pid').write_text(str(process.pid)+'\n')
                print(json.dumps({'pid':process.pid,'preview':origin+'/demo','login':origin+'/login','admin':'existing accounts preserved; initialization is explicit via make init-admin'},ensure_ascii=False))
                break
    except OSError:pass
    time.sleep(.1)
else:
    process.terminate()
    raise SystemExit('Server did not become ready; see data/server.log')
