#!/usr/bin/env python3
"""Real Git snapshots and durable pipeline queues; no build executor is simulated."""
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.request

from external_providers_smoke import Session
from git_http_smoke import BINARY, git, require


def main():
    require(BINARY.is_file(), 'Run make build first')
    with tempfile.TemporaryDirectory(prefix='saillet-pipelines-') as folder:
        temporary = Path(folder)
        sock = socket.socket()
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
        sock.close()
        origin = f'http://localhost:{port}'
        password, next_password = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        environment = {**os.environ, 'SAILLET_DATA_DIR': str(temporary / 'data'),
            'SAILLET_DB_DRIVER': 'sqlite', 'SAILLET_DB_DSN': str(temporary / 'data/test.db'),
            'SAILLET_ADDR': f'127.0.0.1:{port}', 'SAILLET_PUBLIC_URL': origin,
            'SAILLET_ADMIN_PASSWORD': password}
        environment.pop('SAILLET_MASTER_KEY_FILE', None)
        for command in ('migrate', 'migrate', 'init-admin'):
            require(subprocess.run([BINARY, command], env=environment, capture_output=True, timeout=30).returncode == 0, 'CLI failed: ' + command)
        log = (temporary / 'server.log').open('ab')

        def start():
            process = subprocess.Popen([BINARY, 'serve'], env=environment, stdout=log, stderr=log)
            for _ in range(100):
                try:
                    with urllib.request.urlopen(origin + '/readyz', timeout=1) as response:
                        if response.status == 200:
                            return process
                except OSError:
                    pass
                time.sleep(.1)
            process.terminate()
            process.wait(timeout=10)
            raise AssertionError('Pipeline server readiness failed')

        def stop(process):
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

        process = start()
        try:
            owner = Session(origin)
            owner.login('admin', password)
            owner.ok('/auth/password', {'current_password': password, 'new_password': next_password})
            owner.login('admin', next_password)
            project = owner.ok('/projects', {'name': 'Pipeline smoke', 'slug': 'pipeline-smoke'}, status=201)['id']
            other = owner.ok('/projects', {'name': 'Other', 'slug': 'other-pipeline'}, status=201)['id']
            created = owner.ok(f'/projects/{project}/repositories', {'name': 'source'}, status=202)
            repository = created['repository']['id']
            for _ in range(100):
                operation = owner.ok('/operations/' + created['operation_id'])
                if operation['status'] == 'succeeded':
                    break
                require(operation['status'] != 'failed', 'Repository initialization failed')
                time.sleep(.1)
            else:
                raise AssertionError('Repository initialization timed out')
            token, _ = owner.token(project, ['git:write'])
            work = temporary / 'work'
            work.mkdir()
            git(work, 'init', '--initial-branch=main')
            git(work, 'config', 'user.name', 'Saillet Pipeline Smoke')
            git(work, 'config', 'user.email', 'pipeline@example.invalid')
            (work / 'Dockerfile').write_text('FROM scratch\n')
            git(work, 'add', '.')
            git(work, 'commit', '-m', 'Initial immutable source')
            first = git(work, 'rev-parse', 'HEAD')
            git(work, 'remote', 'add', 'origin', origin + '/git/pipeline-smoke/source.git')
            git(work, 'push', 'origin', 'main', token=token['token'])
            definition = {'schema_version': 1, 'steps': [
                {'id': 'checkout', 'type': 'checkout', 'depends_on': []},
                {'id': 'image', 'type': 'build', 'depends_on': ['checkout'], 'context': '.', 'dockerfile': 'Dockerfile', 'timeout_seconds': 1800}]}
            create_body = {'name': 'Container image', 'repository_id': repository, 'definition': definition}
            path = f'/projects/{project}/pipelines'
            published = owner.ok(path, create_body, status=201, key='pipeline-create-once')
            pipeline, version = published['pipeline'], published['version']
            replay = owner.ok(path, create_body, status=201, key='pipeline-create-once')
            require(replay['pipeline']['id'] == pipeline['id'], 'Pipeline create replay duplicated definition')
            pipeline_path = '/pipelines/' + pipeline['id']
            require(owner.request(f'/projects/{other}/pipelines', {**create_body, 'name': 'Wrong project'})[0] == 404, 'Cross-project repository accepted')
            for invalid in (
                {'schema_version': 1, 'steps': [{'id': 'evil', 'type': 'shell', 'command': 'echo forbidden'}]},
                {'schema_version': 1, 'steps': [{'id': 'a', 'type': 'checkout', 'depends_on': ['b']}, {'id': 'b', 'type': 'build', 'depends_on': ['a']}]},
                {'schema_version': 1, 'steps': [{'id': 'a', 'type': 'checkout'}, {'id': 'b', 'type': 'build', 'depends_on': ['a'], 'context': '../private'}]},
            ):
                require(owner.request(path, {**create_body, 'name': 'Rejected invalid', 'definition': invalid})[0] == 422, 'Invalid pipeline DAG accepted')
            run_body = {'version_id': version['id'], 'ref': 'main'}
            queued = owner.ok(pipeline_path + '/runs', run_body, status=202, key='fixed-source-run-once')
            run = queued['run']
            require(run['status'] == 'pending' and run['queue_reason'] == 'runner_not_configured', 'Queue falsely claimed execution')
            require(run['commit_sha'] == first and len(run['input_hash']) == 64 and all(step['status'] == 'queued' for step in queued['steps']), 'Snapshot or queued steps invalid')
            (work / 'README.md').write_text('Moved source branch\n')
            git(work, 'add', '.')
            git(work, 'commit', '-m', 'Move branch after queue')
            second = git(work, 'rev-parse', 'HEAD')
            git(work, 'push', 'origin', 'main', token=token['token'])
            repeated = owner.ok(pipeline_path + '/runs', run_body, status=202, key='fixed-source-run-once')
            require(repeated['run']['id'] == run['id'] and repeated['run']['commit_sha'] == first, 'Replay changed immutable source')
            definition2 = json.loads(json.dumps(definition))
            definition2['steps'][1]['timeout_seconds'] = 900
            changed = owner.ok(pipeline_path + '/versions', {'definition': definition2}, revision=pipeline['revision'], status=201)
            require(changed['version']['version'] == 2, 'Published version did not increment')
            require(owner.request(pipeline_path + '/versions', {'definition': definition}, revision=pipeline['revision'])[0] == 409, 'Stale definition revision accepted')
            require(owner.ok('/pipeline-versions/' + version['id'])['input_hash'] == version['input_hash'], 'Publishing changed an immutable version')
            canceled = owner.ok('/runs/' + run['id'] + '/cancel', {}, revision=run['revision'])
            require(canceled['run']['status'] == 'canceled' and all(step['status'] == 'canceled' for step in canceled['steps']), 'Queued cancel did not converge')
            retried = owner.ok('/runs/' + run['id'] + '/retry', {}, status=202, key='retry-new-run-once')['run']
            require(retried['id'] != run['id'] and retried['retry_of'] == run['id'] and retried['commit_sha'] == first and retried['input_hash'] == run['input_hash'] and retried['pipeline_version_id'] == version['id'], 'Retry re-resolved source or resurrected original run')
            fresh = owner.ok(pipeline_path + '/runs', {'version_id': changed['version']['id'], 'ref': 'main'}, status=202)['run']
            require(fresh['commit_sha'] == second, 'New trigger did not resolve current branch')
            user_password, user_next = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
            developer_user = owner.ok('/users', {'username': 'developer', 'display_name': 'Developer', 'password': user_password}, status=201)
            owner.ok(f'/projects/{project}/members', {'user_id': developer_user['id'], 'role': 'developer'}, status=201)
            developer = Session(origin)
            developer.login('developer', user_password)
            developer.ok('/auth/password', {'current_password': user_password, 'new_password': user_next})
            developer.login('developer', user_next)
            require(developer.request(path, {**create_body, 'name': 'Forbidden developer definition'})[0] in (403, 404), 'Developer managed definitions')
            require(developer.request('/runs/' + fresh['id'] + '/cancel', {}, revision=fresh['revision'])[0] in (403, 404), 'Developer canceled another actor run')
            own = developer.ok(pipeline_path + '/runs', run_body, status=202)['run']
            require(developer.ok('/runs/' + own['id'] + '/cancel', {}, revision=own['revision'])['run']['status'] == 'canceled', 'Developer cannot cancel own queued run')
            require(developer.request(f'/projects/{other}/runs')[0] == 404, 'Invisible project runs exposed')
            flags = owner.ok('/system/capabilities')
            require(flags['pipeline_definitions'] and flags['pipeline_queue'] and not flags['pipeline_execution'] and not flags['runner_execution'], 'Execution capability overclaimed')
            stop(process)
            process = start()
            owner = Session(origin)
            owner.login('admin', next_password)
            persisted = owner.ok('/runs/' + retried['id'])['run']
            require(persisted['status'] == 'pending' and persisted['commit_sha'] == first, 'Restart lost queued immutable run')
            require(owner.ok('/runs/' + run['id'])['run']['status'] == 'canceled', 'Restart resurrected canceled run')
            with sqlite3.connect(temporary / 'data/test.db') as db:
                require(db.execute('SELECT count(*) FROM pipeline_runs WHERE id=?', (retried['id'],)).fetchone()[0] == 1, 'Retry not durable')
            print(json.dumps({name: 'passed' for name in ('versioned_DAG_validation', 'idempotent_create_and_trigger', 'real_git_immutable_snapshot', 'version_revision_conflict', 'cancel_and_retry_new_run_same_source', 'project_and_actor_permissions', 'honest_queue_capabilities', 'restart_persistence')}, indent=2))
        finally:
            stop(process)
            log.close()


if __name__ == '__main__':
    main()
