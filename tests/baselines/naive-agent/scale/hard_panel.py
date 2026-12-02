"""Run the registered hard panel with one capture per replica and bounded audit concurrency."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import time

from scale.hard_study import collect_one,combined,capture_control,read,tdn


def names(study):return ['healthy-control',*[r['key'] for r in read(study/'protocol.json')['cases']],'combined']


def ready(study,network,name):
    if name=='healthy-control':return (study/'observations'/network/name/'confirmation.json').exists()
    if name=='combined':return (study/'combined'/network/'healthy-after.json').exists()
    return (study/'single'/network/(name+'.json')).exists()


def capture_network(study,network):
    capture_control(study,network)
    checks=study/'lean-v1/healthy-control/controls'/(network+'-frozen')/'verification.json'
    while not checks.exists():time.sleep(10)
    if any(r['status']!='pass' for r in read(checks).values()):raise ValueError('Repair the healthy proof before injecting faults: '+network)
    for case in names(study)[1:-1]:
        print(json.dumps(dict(network=network,case=case,phase='capture-start')),flush=True)
        result=collect_one(study,network,case)
        print(json.dumps(dict(network=network,case=case,phase='qualified',record=result)),flush=True)
    print(json.dumps(combined(study,network)),flush=True)


def proof_file(study,network,name):
    root=study/'lean-v1/healthy-control'
    folder=root/'controls'/(network+'-frozen') if name=='healthy-control' else root/('combined' if name=='combined' else 'single')/network/name
    return folder/'verification.json'


def prove_panel(study):
    cells=[(n,k) for k in names(study) for n in ('Base','10xLevels','10xLevels-Dense')]
    while True:
        pending=[]
        for n,k in cells:
            p=proof_file(study,n,k)
            if p.exists():
                results=read(p)
                bad={s:r['status'] for s,r in results.items() if r['status'] not in ({'pass'} if k=='healthy-control' else {'pass','rejected','inconclusive'})}
                if bad:raise ValueError('Proof/import failure: '+n+'/'+k+str(bad))
                continue
            pending.append((n,k))
        if not pending:return
        available=next(((n,k) for n,k in pending if ready(study,n,k)),None)
        if available:
            n,k=available;print(json.dumps(dict(network=n,case=k,phase='tdn-start')),flush=True)
            results=tdn(study,n,k)
            print(json.dumps(dict(network=n,case=k,phase='tdn-end',status={s:r['status'] for s,r in results.items()})),flush=True)
        else:time.sleep(10)


def audit_complete(study,network,name):
    revision=read(study/'protocol.json')['final_audit_view_revision']
    path=study/'preflight-sessions'/('view-'+str(revision))/network/(name+'.json')
    if not path.exists():return False
    folder=study/'trials'/read(path)['opaque_id']/'astra'
    if not (folder/'execution.json').exists():return False
    first=read(folder/'execution.json')
    if first['status']=='timeout':return True
    return first['status']=='completed' and (folder/'repair/execution.json').exists() and read(folder/'repair/execution.json')['status'] in ('completed','timeout')


def audit_panel(study):
    cells=[(n,k) for k in names(study) for n in ('Base','10xLevels','10xLevels-Dense')]
    jobs={}
    def run(n,k):
        path=study/'commands'/(str(time.time_ns())+'-audit-'+n+'-'+k+'.log')
        with path.open('x') as log:
            result=subprocess.run([sys.executable,'-m','scale.hard_study','audit',str(study),n,k],stdout=log,stderr=subprocess.STDOUT)
        print(json.dumps(dict(network=n,case=k,code=result.returncode,log=str(path))),flush=True)
        if result.returncode or not audit_complete(study,n,k):raise ValueError('Audit needs attention: '+str(path))
    with ThreadPoolExecutor(3) as pool:
        while not all(audit_complete(study,n,k) for n,k in cells):
            for future in jobs.values():
                if future.done():future.result()
            active=sum(not f.done() for f in jobs.values())
            for n,k in cells:
                if active>=3:break
                if (n,k) not in jobs and ready(study,n,k) and not audit_complete(study,n,k):
                    jobs[n,k]=pool.submit(run,n,k);active+=1
            time.sleep(10)


if __name__=='__main__':
    parser=ArgumentParser(description=__doc__);parser.add_argument('action',choices=('capture','tdn','audit'));parser.add_argument('study',type=Path);parser.add_argument('--network')
    a=parser.parse_args();s=a.study.resolve()
    if a.action=='capture':capture_network(s,a.network)
    elif a.action=='tdn':prove_panel(s)
    else:audit_panel(s)
