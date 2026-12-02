"""Run fresh Astra audits with shell access confined to frozen inputs and scratch files."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

from blind_audit import DISABLED
from sandboxed.study import HERE, PROMPT, REPAIR_PROMPT, read, write, event
from supervisor_transport import call

HOST='hy@pc16.cloudlab.umass.edu'
IMAGE='tdn-audit:seven-v1'


def remote(argv,data=None,timeout=120):
    result=call(HOST,argv,data=data,timeout=timeout)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors='replace')[-2200:])
    return result.stdout


def launch(payload,session,destination):
    if not session.startswith('audit-') or len(session)!=30:
        raise ValueError('Unexpected audit identifier')
    root='/var/tmp/tdn-sandbox-seven/'+session+'/'+secrets.token_hex(12)
    container='tdn-'+session
    with tempfile.TemporaryFile() as archive:
        with tarfile.open(fileobj=archive,mode='w:gz') as tar:
            for p in sorted(Path(payload).rglob('*')):
                if p.is_file():
                    info=tar.gettarinfo(str(p),arcname=str(p.relative_to(payload)))
                    info.uid=info.gid=0
                    info.uname=info.gname=''
                    info.mode=0o444
                    info.mtime=1577836800
                    with p.open('rb') as stream:
                        tar.addfile(info,stream)
        archive.seek(0)
        remote(['sudo','-n','mkdir','-p',root+'/input',root+'/work'])
        remote(['sudo','-n','tar','-xzf','-','-C',root+'/input'],archive.read(),timeout=180)
    remote(['sudo','-n','chown','10001:10001',root+'/work'])
    remote(['sudo','-n','chmod','0755',root,root+'/input'])
    argv=['sudo','-n','docker','run','-d','--name',container,'--network','none','--read-only',
          '--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','512',
          '--cpus','4','--memory','16g','--user','10001:10001',
          '--tmpfs','/tmp:rw,noexec,nosuid,size=2g',
          '--mount','type=bind,src='+root+'/input,dst=/input,readonly',
          '--mount','type=bind,src='+root+'/work,dst=/work',IMAGE]
    identifier=remote(argv).decode().strip()
    inspect=json.loads(remote(['sudo','-n','docker','inspect',container]))[0]
    config=inspect['HostConfig']
    if config['NetworkMode']!='none' or not config['ReadonlyRootfs'] or config['CapDrop']!=['ALL']:
        raise ValueError('The audit container is not isolated')
    write(destination/'isolation.json',dict(container=identifier,image=inspect['Image'],host_config=config,
          mounts=inspect['Mounts'],user=inspect['Config']['User']))
    boundary=r'''import json,os,socket
from pathlib import Path
r={'uid':os.getuid(),'input':Path('/input/csfc.pdf').is_file(),'home':os.environ.get('HOME'),'host_key_visible':Path('/home/hy/.ssh').exists(),'docker_socket':Path('/var/run/docker.sock').exists(),'initial_work_files':[p.name for p in Path('/work').iterdir()]}
try:
 Path('/input/forbidden-write').write_text('x');r['input_writable']=True
except OSError:r['input_writable']=False
try:
 socket.create_connection(('1.1.1.1',443),timeout=1);r['internet']=True
except OSError:r['internet']=False
Path('/work/boundary-check').write_text('ok');r['work_writable']=True
print(json.dumps(r))
'''
    result=json.loads(remote(['sudo','-n','docker','exec',container,'python3','-c',boundary]))
    if result['uid']!=10001 or result['internet'] or result['host_key_visible'] or result['input_writable'] or result['docker_socket'] or not result['input'] or result['initial_work_files']:
        raise ValueError('The sandbox boundary check failed')
    remote(['sudo','-n','docker','exec',container,'rm','/work/boundary-check'])
    write(destination/'boundary-check.json',result)
    return container,root


def phase(destination,container,prompt,limit=3600):
    destination.mkdir(parents=True,exist_ok=False)
    actions=destination/'commands'
    with tempfile.TemporaryDirectory(prefix='document-audit-') as temporary:
        workspace=str(Path(temporary)/'workspace')
        Path(workspace).mkdir()
        runtime=Path(temporary)/'runtime'
        runtime.mkdir(mode=0o700)
        shutil.copyfile(Path.home()/'.codex/auth.json',runtime/'auth.json')
        (runtime/'auth.json').chmod(0o600)
        environment=dict(os.environ,CODEX_HOME=str(runtime),HOME=temporary)
        skills='skills.config=['+','.join('{path='+json.dumps(str(runtime/'skills/.system'/name/'SKILL.md'))+',enabled=false}'
              for name in ('imagegen','openai-docs','skill-creator','skill-installer'))+']'
        argv=['codex','exec','--ignore-user-config','--ignore-rules','--skip-git-repo-check','--ephemeral','--json',
              '-s','read-only','-C',workspace,'-m','gpt-6-astra','-c','model_reasoning_effort="high"',
              '-c','web_search="disabled"','-c','project_doc_max_bytes=0','-c','history.persistence="none"',
              '--enable','skip_host_skill_discovery','--disable','skill_search','--disable','skill_mcp_dependency_install','-c',skills,
              '-c','mcp_servers.sandbox.command='+json.dumps(str(HERE/'.runtime/venv/bin/python')),
              '-c','mcp_servers.sandbox.args='+json.dumps([str(HERE/'sandboxed/terminal_server.py'),
                  '--host',HOST,'--container',container,'--log',str(actions.resolve())])]
        for operation in ('execute','image'):
            argv.extend(['-c',f'mcp_servers.sandbox.tools.{operation}.approval_mode="approve"'])
        for feature in DISABLED:
            argv.extend(['--disable',feature])
        argv.extend(['-o',str(destination.resolve()/'answer.md'),prompt])
        write(destination/'invocation.json',dict(argv=argv,prompt=prompt))
        start=datetime.now(timezone.utc).isoformat()
        started=time.monotonic()
        timeout=False
        with (destination/'events.jsonl').open('w') as stdout,(destination/'stderr.txt').open('w') as stderr:
            process=subprocess.Popen(argv,stdout=stdout,stderr=stderr,cwd=workspace,env=environment,start_new_session=True)
            try:
                code=process.wait(timeout=limit)
            except subprocess.TimeoutExpired:
                import signal
                os.killpg(process.pid,signal.SIGTERM)
                try:process.wait(timeout=15)
                except subprocess.TimeoutExpired:os.killpg(process.pid,signal.SIGKILL)
                code=124
                timeout=True
        elapsed=time.monotonic()-started
    rows=[]
    for line in (destination/'events.jsonl').read_text().splitlines():
        try:rows.append(json.loads(line))
        except ValueError:continue
    items=[r.get('item',{}) for r in rows if r.get('type')=='item.completed']
    foreign=[x for x in items if (x.get('type')=='mcp_tool_call' and x.get('server')!='sandbox') or
             x.get('type') in {'command_execution','file_change','web_search','collab_tool_call'}]
    commands=[json.loads(x) for x in (actions/'actions.jsonl').read_text().splitlines()] if (actions/'actions.jsonl').exists() else []
    answer=(destination/'answer.md').read_text() if (destination/'answer.md').exists() else ''
    status='completed' if code==0 and answer and commands and not foreign else ('timeout' if timeout else 'invalid_run')
    record=dict(started_at=start,finished_at=datetime.now(timezone.utc).isoformat(),duration_seconds=elapsed,
                returncode=code,status=status,model='gpt-6-astra',reasoning='high',timeout_seconds=limit,
                command_calls=len(commands),command_seconds=sum(r['seconds'] for r in commands),
                unexpected_tools=foreign,usage=[r for r in rows if r.get('type')=='turn.completed'])
    write(destination/'execution.json',record)
    return record


def run_one(study,assignment):
    study=Path(study).resolve()
    session=assignment['session']
    folder=study/'audits'/session
    if (folder/'completed.json').exists():
        return read(folder/'completed.json')
    if folder.exists():
        return dict(session=session,status='already_started_by_another_coordinator')
    receipt_path=study/'inputs'/session/'receipt.json'
    if not receipt_path.exists():
        export_log=study/'commands'/('export-'+session+'.log')
        with export_log.open('w') as stream:
            export=subprocess.run([sys.executable,'-m','sandboxed.inputs',str(study),'--session',session],
                                  cwd=HERE,stdout=stream,stderr=subprocess.STDOUT)
        if export.returncode:
            raise RuntimeError('Input preparation failed; see '+str(export_log))
    receipt=read(receipt_path)
    folder.mkdir(parents=True,exist_ok=False)
    container,root=launch(receipt['payload'],session,folder)
    event(study,'astra_started',session=session)
    try:
        diagnosis=phase(folder/'diagnosis',container,PROMPT)
        event(study,'astra_diagnosis',session=session,**diagnosis)
        if diagnosis['status']!='completed':
            raise ValueError('The diagnosis did not finish: '+diagnosis['status'])
        diagnosis_archive=remote(['sudo','-n','tar','-czf','-','-C',root+'/work','.'],timeout=180)
        (folder/'diagnosis-work.tar.gz').write_bytes(diagnosis_archive)
        answer=(folder/'diagnosis/answer.md').read_text()
        repair=phase(folder/'repair',container,REPAIR_PROMPT+'\n\nEarlier diagnosis:\n'+answer)
        event(study,'astra_repair',session=session,**repair)
        if repair['status']!='completed':
            raise ValueError('The repair proposal did not finish: '+repair['status'])
        (folder/'repair-work.tar.gz').write_bytes(remote(['sudo','-n','tar','-czf','-','-C',root+'/work','.'],timeout=180))
        result=dict(session=session,diagnosis=diagnosis,repair=repair,input_receipt_sha256=__import__('hashlib').sha256(
            (study/'inputs'/session/'receipt.json').read_bytes()).hexdigest())
        write(folder/'completed.json',result)
        return result
    finally:
        remote(['sudo','-n','docker','rm','-f',container])


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('study',type=Path)
    parser.add_argument('--workers',type=int,default=4)
    parser.add_argument('--reverse',action='store_true')
    args=parser.parse_args()
    study=args.study.resolve()
    pending=read(study/'assignments.json')
    if args.reverse:
        pending.reverse()
    futures={}
    with ThreadPoolExecutor(args.workers) as pool:
        while pending or futures:
            for future,a in list(futures.items()):
                if future.done():
                    try:future.result()
                    except Exception as exc:
                        event(study,'audit_error',session=a['session'],error=str(exc))
                    del futures[future]
            for a in pending[:]:
                if len(futures)>=args.workers:
                    break
                source=study/'placements'/str(a['repeat'])/'single'/a['network']/(a['key']+'.json')
                if source.exists():
                    futures[pool.submit(run_one,study,a)]=a
                    pending.remove(a)
            time.sleep(5)
