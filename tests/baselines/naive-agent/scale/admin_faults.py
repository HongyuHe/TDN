"""Confirm registered fault effects, freeze the device state and restore the assigned replica."""
from datetime import datetime,timezone
import hashlib
import json
from pathlib import Path
import secrets
import time

from capture_stable import capture_stable
from restore_health import verify
from scale.design import control_profile, validate_health
from scale.observation_window import fingerprint,freeze_then_confirm,write_new
from scale.panel import BACKGROUND_PLAN
from snapshot_inputs import put
from supervisor_transport import call

HERE=Path(__file__).resolve().parent
LAUNCH=r'''
import hashlib,json,subprocess,sys
from pathlib import Path
packet=json.load(sys.stdin)
sources=packet['sources']
if set(sources)!={'admin_fault_worker.py','level_policy.py','additional_peer.py'}:raise ValueError('Unknown worker sources')
identity=hashlib.sha256(json.dumps(sources,sort_keys=True).encode()).hexdigest()
root=Path('/var/tmp/tdn-scale-study')/('admin-worker-'+identity)
root.mkdir(mode=0o700,exist_ok=True)
if root.is_symlink() or root.stat().st_uid:raise ValueError('Invalid worker directory')
for name,text in sources.items():
 p=root/name
 if not p.exists():
  with p.open('x') as f:f.write(text)
 if p.is_symlink() or p.read_text()!=text:raise ValueError('Worker digest changed')
result=subprocess.run([sys.executable,str(root/'admin_fault_worker.py')],input=json.dumps(packet['request']),text=True)
sys.exit(result.returncode)
'''

def execute(profile,target,case,token,action):
    packet={'sources':{n:(HERE/n).read_text() for n in ('admin_fault_worker.py','level_policy.py','additional_peer.py')},
            'request':{'network':profile['network'],'spec':profile['topology'],'case':case,'token':token,
                       'target':target,'action':action}}
    result=call(profile['worker'],['sudo','-n','python3','-c',LAUNCH],data=json.dumps(packet).encode(),timeout=180)
    if result.returncode:raise RuntimeError(result.stderr.decode(errors='replace')[-2200:])
    return json.loads(result.stdout)


def collect(study,network,case,trial):
    plan=json.loads((study/'placement-plan.json').read_bytes())
    target=plan['cells'][network+'/'+case];variant=target['control_variant'];profile=control_profile(network,variant)
    trial.mkdir(parents=True,exist_ok=False);operator=trial/'operator';operator.mkdir()
    token=secrets.token_hex(12)
    write_new(operator/'lease.json',{'case':case,'network':network,'token':token,'worker_sha256':fingerprint(HERE/'admin_fault_worker.py')})
    before=execute(profile,target,case,token,'plan');write_new(operator/'before.json',before)
    if before['observed']:raise ValueError('The independently observed healthy condition already contains this fault')
    change=execute(profile,target,case,token,'apply');write_new(operator/'applied.json',change)
    started=datetime.now(timezone.utc).isoformat()
    try:
        def confirm(stage):
            result=execute(profile,target,case,token,'observe');path=operator/(stage+'.json');write_new(path,result)
            if result['observed'] is not True:raise ValueError('The expected live effect was absent at '+stage)
            return path
        prior=confirm('confirmed-before-capture')
        def capture():
            if not capture_stable(profile,trial/'capture')['converged']:
                raise ValueError('The network did not converge during fault capture')
        freeze_then_confirm(trial/'capture',BACKGROUND_PLAN,capture,lambda:confirm('during'),prior_observation=prior)
    finally:
        write_new(operator/'rollback.json',execute(profile,target,case,token,'restore'))
    restored=execute(profile,target,case,token,'observe');write_new(operator/'restored.json',restored)
    if restored['observed']:raise ValueError('The behavior remains after restoring the original configuration')
    health=verify(profile,repair=False)
    if not health['ready']:
        write_new(operator/'initial-recovery.json',health)
        verify(profile,repair=True)
        health=verify(profile,repair=False)
    write_new(trial/'post-health.json',health);validate_health(network,health)
    return finalize(trial, network, case, target, started)


def finalize(trial, network, case, target, started):
    operator = trial/'operator'
    variant = target['control_variant']
    for stage, expected in (('before', False), ('during', True), ('restored', False)):
        if json.loads((operator/(stage+'.json')).read_bytes())['observed'] is not expected:
            raise ValueError('Missing independent observation at '+stage)
    validate_health(network, json.loads((trial/'post-health.json').read_bytes()))
    refs={phase:{'file':phase+'.json','sha256':fingerprint(operator/(phase+'.json')),'violated':phase=='during'} for phase in ('before','during','restored')}
    held=json.loads((operator/'during.json').read_bytes())
    summary={'case':case,'anchor':target['anchor'],'readings':refs,'facts':{},'observation':held}
    if case=='outer-gray-default-admission':summary['facts']=dict(zone='Gray',matched_explicit_rule=False,default_policy='ACCEPT',approved=False,accepted=True,chain='INPUT')
    if case=='outer-gray-source-reachability':
        summary['facts']=dict(ingress=held['ingress'],source=held['source'],complete_ingress_routes=True,reachable_prefixes=held['reachable_prefixes'],accepted=True)
    if case=='gray-management-data-interface':summary['facts']=dict(interface_role='data',local_management_session=True,accepted=True)
    if 'path'in held:summary['path']=held['path']
    write_new(operator/'confirmation.json',summary)
    write_new(trial/'cell.json',{'network':network,'case':case,'observed':True,'control_variant':variant,'start':started,'restored_at':datetime.now(timezone.utc).isoformat()})
    return dict(network=network,case=case,anchor=target['anchor'],level=target['level'],control_variant=variant,
                trial=str(trial.resolve()),location_evidence='operator/confirmation.json',location_sha256=fingerprint(operator/'confirmation.json'),
                pre_capture_observation='operator/confirmed-before-capture.json',during_sha256=fingerprint(operator/'during.json'))
