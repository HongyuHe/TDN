"""Switch only the registered harmless route and firewall-order variations."""
import hashlib
import json
from pathlib import Path

from restore_health import verify
from scale.design import control_profile, validate_health
from supervisor_transport import call

REMOTE = r'''
import fcntl,json,subprocess,sys
from pathlib import Path
request=json.load(sys.stdin);root=Path('/var/tmp/tdn-scale-study')/request['network']
lock=(root/'provision.lock').open('a');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
old,new=request['old'],request['new']
if json.loads((root/'spec.json').read_bytes())!=old:raise ValueError('Unexpected current replica')
if (root/'active.json').exists():raise ValueError('A fault still owns the replica')
for lease in root.glob('admin-*.json'):
 if not json.loads(lease.read_bytes()).get('restored'):raise ValueError('An administrator change remains active')
devices={d['id']:d for d in old['devices']};following={d['id']:d for d in new['devices']}
if devices.keys()!=following.keys() or old['links']!=new['links']:raise ValueError('A control switch cannot change devices or links')
inventory=json.loads(subprocess.check_output(['docker','inspect',*devices]))
if any(d['HostConfig']['NetworkMode']!='none' or not d['State']['Running'] or d['Config']['Labels'].get('twinet.msc.lab')!=old['name'] for d in inventory):raise ValueError('Unregistered replica')
def run(name,args,data=None):
 return subprocess.run(['docker','exec','-i',name,*args],input=data,text=True,check=True,capture_output=True,timeout=25).stdout
def routes(device):return {(r['prefix'],r['via']) for r in device.get('routes',[])}
receipts=[]
for name,d in devices.items():
 for prefix,via in sorted(routes(d)-routes(following[name])):run(name,['ip','-4','route','del',prefix,'via',via])
 for prefix,via in sorted(routes(following[name])-routes(d)):run(name,['ip','-4','route','add',prefix,'via',via])
 if name in request['filters']:
  run(name,['iptables-restore','--wait','5'],request['filters'][name])
  rows=lambda raw:[l.split(' [')[0] if l.startswith(':') else l for l in raw.splitlines() if l.startswith((':','-A '))]
  if rows(run(name,['iptables-save','-t','filter']))!=rows(request['filters'][name]):raise ValueError('Filter readback differs')
 receipts.append(name)
(root/'spec.json').write_text(json.dumps(new))
print(json.dumps({'network':request['network'],'devices':receipts,'routes_and_filters_installed':True}))
'''


def switch(study, network, old_variant, new_variant):
    old=control_profile(network,old_variant)
    new=control_profile(network,new_variant)
    native=study/'observations'/network/new_variant/'snapshot/native'
    snapshot=json.loads((native/'snapshot.json').read_bytes())
    filters={}
    for row in snapshot['observations']:
        if row['kind']!='filters4':continue
        raw=(native/row['raw_path']).read_bytes()
        if row['returncode'] or hashlib.sha256(raw).hexdigest()!=row['raw_sha256']:
            raise ValueError('The healthy filter capture changed')
        filters[row['device_id']]=json.loads(raw)['stdout']
    expected={d['id'] for d in new['topology']['devices']}
    if set(filters)!=expected:raise ValueError('Incomplete healthy filter table inventory')
    packet=dict(network=network,old=old['topology'],new=new['topology'],filters=filters)
    result=call(new['worker'],['sudo','-n','python3','-c',REMOTE],data=json.dumps(packet).encode(),timeout=900)
    if result.returncode:raise RuntimeError(result.stderr.decode(errors='replace')[-1600:])
    health=verify(new,repair=False)
    validate_health(network,health)
    return dict(old=old_variant,new=new_variant,installation=json.loads(result.stdout),health=health)
