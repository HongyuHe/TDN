"""Collect registered hard faults, run blind snapshot audits, and check Lean obligations."""

from argparse import ArgumentParser
from datetime import datetime,timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sys
import time

from capture_stable import capture_stable
from restore_health import verify as health
from run_snapshot_audits import audit_saved
from scale.design import validate_health
from scale.observation_window import fingerprint,freeze_then_confirm,validate_window,write_new
from scale.panel import BACKGROUND_PLAN,detector_input,first_filter_rules,changed_first_rules
from scale.verification import verify
from supervisor_transport import call

HERE=Path(__file__).resolve().parent
LAUNCH=r'''
import hashlib,json,subprocess,sys
from pathlib import Path
packet=json.load(sys.stdin);sources=packet['sources']
if set(sources)!={'admin_fault_worker.py','hard_fault_worker.py','level_policy.py','additional_peer.py'}:raise ValueError('Unexpected worker sources')
identity=hashlib.sha256(json.dumps(sources,sort_keys=True).encode()).hexdigest()
root=Path('/var/tmp/tdn-scale-study')/('hard-worker-'+identity);root.mkdir(mode=0o700,exist_ok=True)
if root.is_symlink() or root.stat().st_uid or root.stat().st_mode & 0o077:raise ValueError('Invalid worker directory')
for name,text in sources.items():
 p=root/name
 if not p.exists():
  with p.open('x') as f:f.write(text)
 if p.is_symlink() or p.read_text()!=text:raise ValueError('Worker source changed')
result=subprocess.run([sys.executable,str(root/'hard_fault_worker.py')],input=json.dumps(packet['request']),text=True)
sys.exit(result.returncode)
'''


def read(path):return json.loads(path.read_bytes())


def profile(study,network):
    p=read(study/'profiles'/f'{network}.json')
    from scale.hard_design import profile as expected
    if p!=expected(network):raise ValueError('The registered hard control changed')
    return p


def event(study,kind,**values):
    with (study/'events.jsonl').open('a') as f:f.write(json.dumps(dict(utc=datetime.now(timezone.utc).isoformat(),event=kind,**values))+'\n')


def execute(p,target,key,token,action):
    packet=dict(sources={n:(HERE/n).read_text() for n in ('admin_fault_worker.py','hard_fault_worker.py','level_policy.py','additional_peer.py')},
                request=dict(network=p['network'],spec=p['topology'],case=key,token=token,target=target,action=action))
    r=call(p['worker'],['sudo','-n','python3','-c',LAUNCH],data=json.dumps(packet).encode(),timeout=240)
    if r.returncode:raise RuntimeError(r.stderr.decode(errors='replace')[-3000:])
    return json.loads(r.stdout)


def healthy(study,network,folder):
    p=profile(study,network)
    initial=health(p,repair=False)
    if not initial['ready']:
        event(study,'healthy_recovery',network=network,initial=initial)
        health(p,repair=True);initial=health(p,repair=False)
    validate_health(network,initial)
    write_new(folder/'health-before.json',initial)
    return initial


def capture_control(study,network):
    p=profile(study,network);dest=study/'observations'/network/'healthy-control'
    if (dest/'confirmation.json').exists():return read(dest/'confirmation.json')
    if network=='10xLevels-Dense':
        from scale.dense_runtime import run
        run('renew',study/'commands'/('renew-'+str(os.getpid())+'.jsonl'),registered_profile=p)
    before=health(p,repair=False)
    if not before['ready']:health(p,repair=True);before=health(p,repair=False)
    validate_health(network,before)
    def capture():
        if not capture_stable(p,dest)['converged']:raise ValueError('Healthy snapshot did not settle')
    def confirm():
        result=health(p,repair=False);validate_health(network,result)
        path=dest/'control-health.json';write_new(path,result);return path
    freeze_then_confirm(dest,BACKGROUND_PLAN,capture,confirm)
    return read(dest/'confirmation.json')


def require_effect(key,result,violated):
    if result['observed'] is not violated:raise ValueError('Independent observation differs for '+key)
    if key in ('missing-specific-red-route','misdirected-more-specific-gray-route'):
        if result['measurement']['packet']['delivered'] is violated:raise ValueError('Delivery did not follow the expected change')
    elif key=='shadowed-authorized-ike':
        if result['measurement']['established'] is violated:raise ValueError('The selected negotiation did not follow the expected change')


def confirm_restoration(p,target,key,token,operator):
    deadline=time.monotonic()+120
    attempt=0
    while True:
        result=execute(p,target,key,token,'observe')
        path=operator/('restoration-attempt-'+str(attempt)+'.json')
        write_new(path,result)
        try:
            require_effect(key,result,False)
            return path
        except ValueError:
            if time.monotonic()>=deadline:raise
            attempt+=1
            time.sleep(5)


def collect_one(study,network,key):
    record=study/'single'/network/(key+'.json')
    if record.exists():return read(record)
    p=profile(study,network);plan=read(study/'placement-plan.json');target=plan['cells'][network+'/'+key]
    folder=record.with_suffix('');folder.mkdir(parents=True,exist_ok=False);operator=folder/'operator';operator.mkdir()
    healthy(study,network,folder)
    token=secrets.token_hex(12);write_new(operator/'lease.json',dict(token=token,target=target,case=key))
    before=execute(p,target,key,token,'plan');write_new(operator/'before.json',before);require_effect(key,before,False)
    applied=execute(p,target,key,token,'apply');write_new(operator/'applied.json',applied)
    try:
        def measure(stage):
            result=execute(p,target,key,token,'observe');path=operator/(stage+'.json');write_new(path,result)
            require_effect(key,result,True);return path
        prior=measure('confirmed-before-capture')
        def freeze():
            if not capture_stable(p,folder/'capture')['converged']:raise ValueError('Faulty snapshot did not settle')
        freeze_then_confirm(folder/'capture',BACKGROUND_PLAN,freeze,lambda:measure('during'),prior_observation=prior)
    finally:
        write_new(operator/'rollback.json',execute(p,target,key,token,'restore'))
    restored=confirm_restoration(p,target,key,token,operator)
    result=health(p,repair=False)
    if not result['ready']:health(p,repair=True);result=health(p,repair=False)
    validate_health(network,result);write_new(folder/'post-health.json',result)
    receipt=dict(network=network,case=key,anchor=target['anchor'],level=target['level'],control_variant='healthy-control',
                 trial=str(folder),token=token,pre_capture_observation='operator/confirmed-before-capture.json',
                 during_sha256=fingerprint(operator/'during.json'),restored_sha256=fingerprint(restored),
                 restored_observation=str(restored.relative_to(folder)),
                 observed=True)
    write_new(record,receipt);return receipt


def combined(study,network):
    folder=study/'combined'/network
    if (folder/'qualification.json').exists() and (folder/'healthy-after.json').exists():return read(folder/'qualification.json')
    folder.mkdir(parents=True,exist_ok=False);operator=folder/'operator';operator.mkdir()
    p=profile(study,network);plan=read(study/'placement-plan.json');protocol=read(study/'protocol.json')
    cases=[c['key'] for c in protocol['cases']];targets={k:plan['cells'][network+'/'+k] for k in cases}
    for key in cases:
        if not (study/'single'/network/(key+'.json')).exists():raise ValueError('Validate every fault individually first')
    healthy(study,network,folder)
    tokens={k:secrets.token_hex(12) for k in cases};write_new(folder/'registration.json',dict(targets=targets,tokens=tokens,order=cases))
    applied=[]
    try:
        for key in cases:
            state=execute(p,targets[key],key,tokens[key],'apply');applied.append(key)
            write_new(operator/(key+'-applied.json'),state)
        def measure(stage):
            observations={}
            for key in cases:
                configuration=execute(p,targets[key],key,tokens[key],'configuration')
                if not configuration['configuration_observed']:raise ValueError('Another change removed '+key)
                measured=execute(p,targets[key],key,tokens[key],'observe')
                effect='observed' if measured['observed'] else 'masked'
                record=dict(case=key,configuration=configuration,measurement=measured,effect=effect)
                if effect=='masked':
                    record['reason']='All seven configurations coexist. The individual before/during/after measurement established this effect; the concurrent packet result is prevented or altered by another registered change.'
                    record['possible_interactions']=[c for c in cases if c!=key]
                path=operator/(key+'-'+stage+'.json');write_new(path,record)
                observations[key]=dict(file=path.name,sha256=fingerprint(path),effect=effect)
            path=operator/(stage+'.json');write_new(path,dict(network=network,observations=observations));return path
        prior=measure('confirmed-before-capture')
        def capture():
            if not capture_stable(p,folder/'capture')['converged']:raise ValueError('Concurrent snapshot did not settle')
        freeze_then_confirm(folder/'capture',BACKGROUND_PLAN,capture,lambda:measure('during'),prior_observation=prior)
        result=dict(network=network,configured=cases,during_sha256=fingerprint(operator/'during.json'),
                    registration_sha256=fingerprint(folder/'registration.json'),control_variant='healthy-control')
        write_new(folder/'qualification.json',result)
    finally:
        for key in reversed(applied):write_new(operator/(key+'-rollback.json'),execute(p,targets[key],key,tokens[key],'restore'))
    after=health(p,repair=False)
    if not after['ready']:health(p,repair=True);after=health(p,repair=False)
    validate_health(network,after);write_new(folder/'healthy-after.json',after)
    return result


def source_capture(study,network,name):
    if name=='healthy-control':return study/'observations'/network/name
    if name=='combined':return study/'combined'/network/'capture'
    return study/'single'/network/name/'capture'


def audit(study,network,name):
    protocol=read(study/'protocol.json');plan=read(study/'placement-plan.json');p=profile(study,network)
    if fingerprint(study/'placement-plan.json')!=protocol['placement_sha256'] or fingerprint(HERE/'blinding.py')!=protocol['blinding_source_sha256']:raise ValueError('The sealed experiment input format changed')
    if fingerprint(HERE.parent/'snapshot_reader.py')!=protocol['reader_source_sha256']:raise ValueError('The registered snapshot query service changed')
    revision=protocol['final_audit_view_revision']
    capture=source_capture(study,network,name);prior=None
    if name=='healthy-control':
        validate_health(network,read(capture/'control-health.json'));after=fingerprint(capture/'control-health.json')
    else:
        folder=capture.parent;operator=folder/'operator';prior=operator/'confirmed-before-capture.json'
        if name=='combined':
            receipt=read(folder/'qualification.json');validate_health(network,read(folder/'healthy-after.json'))
            if set(receipt['configured'])!={c['key'] for c in protocol['cases']}:raise ValueError('Incomplete concurrent capture')
            for stage in ('confirmed-before-capture','during'):
                for key,item in read(operator/(stage+'.json'))['observations'].items():
                    path=operator/item['file']
                    if fingerprint(path)!=item['sha256'] or not read(path)['configuration']['configuration_observed']:raise ValueError('Unqualified concurrent configuration')
            after=receipt['during_sha256']
        else:
            receipt=read(study/'single'/network/(name+'.json'));validate_health(network,read(folder/'post-health.json'))
            for stage,wanted in (('before',False),('confirmed-before-capture',True),('during',True)):
                require_effect(name,read(operator/(stage+'.json')),wanted)
            restoration=folder/receipt.get('restored_observation','operator/restored.json')
            if fingerprint(restoration)!=receipt['restored_sha256']:raise ValueError('The restoration record changed')
            require_effect(name,read(restoration),False)
            after=receipt['during_sha256']
        clean=read(study/'observations'/network/'healthy-control/snapshot/native/snapshot.json')
        changed=read(capture/'snapshot/native/snapshot.json')
        if changed_first_rules(first_filter_rules(clean),first_filter_rules(changed)):raise ValueError('The first firewall rule changed')
    validate_window(capture,plan['background_plan_sha256'],after,require_metadata=True,require_variant=True,prior_observation=prior)
    seed=hmac.digest(bytes.fromhex(plan['seed']),network.encode(),'sha256')
    _,blob=detector_input(capture/'snapshot',network,study,seed,protocol=protocol,
                         include_transport_context=True,remap_interface_ids=True,declared_intent=p['topology'])
    session='session-'+hmac.digest(seed,(name+':hard-v1:view-'+str(revision)).encode(),'sha256').hex()[:20]
    dest=study/'preflight-sessions'/('view-'+str(revision))/network/(name+'.json');dest.parent.mkdir(parents=True,exist_ok=True)
    record=dict(opaque_id=session,bundle=blob,network=network,condition=name,capture=str(capture),audit_view_revision=revision)
    if dest.exists():
        if read(dest)!=record:raise ValueError('The session changed')
    else:write_new(dest,record)
    for repair in (False,True):
        phase=study/'trials'/session/'astra';phase=phase/'repair' if repair else phase
        if (phase/'execution.json').exists() and read(phase/'execution.json')['status']=='timeout':return {'status':'timeout','session':session}
        status=audit_saved(session,'astra',{'network':blob},study,require_device_output=True,repair=repair)
        if status!='completed':return {'status':status,'session':session}
    return {'status':'completed','session':session}


def tdn(study,network,name):
    import fcntl
    locks=study/'proof-locks';locks.mkdir(exist_ok=True)
    with (locks/(network+'-'+name+'.lock')).open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        return _tdn(study,network,name)


def _tdn(study,network,name):
    p=profile(study,network);protocol=read(study/'protocol.json');plan=read(study/'placement-plan.json')
    root=study/'lean-v1/healthy-control';control=name=='healthy-control';capture=source_capture(study,network,name)
    dest=root/'controls'/(network+'-frozen') if control else root/('combined' if name=='combined' else 'single')/network/name
    if (dest/'verification.json').exists():return read(dest/'verification.json')
    if control:
        parent=root/'raw/controls'/network;parent.mkdir(parents=True,exist_ok=True)
        if not (parent/'snapshot').exists():(parent/'snapshot').symlink_to(capture/'snapshot',target_is_directory=True)
        dest.parent.mkdir(parents=True,exist_ok=True)
        if network=='10xLevels-Dense':
            prior=study.parent/'dense-existing-20/lean-v4/healthy-control/controls/10xLevels-Dense-approved-paths.json'
            target=root/'controls'/prior.name
            if not target.exists():target.write_bytes(prior.read_bytes())
    else:
        clean=read(root/'controls'/(network+'-frozen')/'verification.json')
        if any(r['status']!='pass' for r in clean.values()):raise ValueError('The matched healthy control has not passed')
    os.environ['TDN_BENCHMARK_NATIVE_MANIFEST']=protocol['native_manifest']
    os.environ['TDN_BENCHMARK_LEAN_TIMEOUT']=str(protocol['lean_process_timeout_seconds'])
    return verify(root,network,capture/'snapshot',dest,control=control,registered_policy=plan['deployment_policies'][network],
                  control_variant='healthy-control',catalogue_revision=2,declared_profile=p,expanded_deliveries=True)


def main():
    parser=ArgumentParser(description=__doc__);parser.add_argument('action',choices=('control','capture','combined','audit','tdn'))
    parser.add_argument('study',type=Path);parser.add_argument('network');parser.add_argument('name',nargs='?',default='healthy-control')
    args=parser.parse_args();study=args.study.resolve();event(study,'start',action=args.action,network=args.network,name=args.name)
    if args.action=='control':result=capture_control(study,args.network)
    elif args.action=='capture':result=collect_one(study,args.network,args.name)
    elif args.action=='combined':result=combined(study,args.network)
    elif args.action=='audit':result=audit(study,args.network,args.name)
    else:result=tdn(study,args.network,args.name)
    event(study,'finished',action=args.action,network=args.network,name=args.name);print(json.dumps(result,indent=2))


if __name__=='__main__':main()
