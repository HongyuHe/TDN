"""Install harmless routing and denial variation before registering faulty captures."""

from pathlib import Path
import json
from scale.design import control_profile
from supervisor_transport import call

PROGRAM = r'''
import hashlib,json,subprocess,sys,shlex
from pathlib import Path
from ipaddress import ip_interface,ip_network
original,profile=json.load(sys.stdin)
spec=profile['topology']; name=profile['network']; root=Path('/var/tmp/tdn-scale-study')/name
if root.is_symlink() or root.stat().st_uid or root.stat().st_mode & 0o077:raise ValueError('Invalid replica directory')
current=json.loads((root/'spec.json').read_bytes())
if current not in (original['topology'],spec):raise ValueError('Unexpected existing deployment')
devices={d['id']:d for d in spec['devices']}
def run(argv,**kw):return subprocess.run(argv,text=True,capture_output=True,check=True,timeout=90,**kw)
def node(dev,*args,**kw):
 if dev not in devices:raise ValueError('Unregistered device')
 return run(['docker','exec','-i',dev,*args],**kw)
for d in json.loads(run(['docker','inspect',*devices]).stdout):
 if d['HostConfig']['NetworkMode']!='none' or d['Config']['Labels'].get('twinet.msc.lab')!=spec['name'] or not d['State']['Running']:raise ValueError('Wrong replica ownership')
receipt=root/'hard-control-v1.json'
identity=hashlib.sha256(json.dumps(profile,sort_keys=True).encode()).hexdigest()
if receipt.exists():
 saved=json.loads(receipt.read_text())
 if saved['profile_sha256']!=identity or current!=spec:raise ValueError('Changed registered control')
 print(json.dumps(saved));sys.exit(0)
backup_file=root/'hard-control-v1-before.json'
if backup_file.exists():
 backup=json.loads(backup_file.read_text())
 if backup['profile_sha256']!=identity:raise ValueError('Another control owns the saved configuration')
else:
 backup={'original_spec':current,'filters':{},'routes':{},'profile_sha256':identity}
 with backup_file.open('x') as f:json.dump(backup,f)
old_devices={d['id']:d for d in original['topology']['devices']}
changes=[]
for name,d in devices.items():
 old={(r['prefix'],r['via']) for r in old_devices[name].get('routes',[])}
 new={(r['prefix'],r['via']) for r in d.get('routes',[])}
 if old!=new:
  observed=json.loads(node(name,'ip','-j','-4','route','show','table','main').stdout)
  backup['routes'].setdefault(name,observed)
  actual={(str(ip_network(r['dst'])),r.get('gateway')) for r in observed if 'dst'in r and r['dst']!='default'}
  (root/'hard-control-v1-before.json').write_text(json.dumps(backup))
  batch=''.join('route del '+p+' via '+v+'\n' for p,v in sorted((old-new)&actual))
  batch+=''.join('route replace '+p+' via '+v+' proto static\n' for p,v in sorted(new-old))
  node(name,'ip','-batch','-',input=batch)
  actual={(str(ip_network(r['dst'])),r.get('gateway')) for r in json.loads(node(name,'ip','-j','-4','route','show','table','main').stdout) if 'dst'in r and r['dst']!='default'}
  if not new<=actual:raise ValueError('Route installation differs on '+name)
  changes.append({'device':name,'deleted':len(old-new),'added':len(new-old)})
endpoints={str(ip_interface(t['local']).ip):(d,t,i) for d in devices.values() if d['role']=='inner' for i,t in enumerate(d.get('tunnels',[d['tunnel']]))}
denials={}
for name,d in devices.items():
 if d['role']!='gray-firewall':continue
 raw=backup['filters'].get(name) or node(name,'iptables-save','-t','filter').stdout;backup['filters'][name]=raw
 (root/'hard-control-v1-before.json').write_text(json.dumps(backup))
 lines=[];rows=[];ordinal=0
 for line in raw.splitlines():
  if line.startswith('-A FORWARD '):ordinal+=1
  tokens=shlex.split(line)
  def value(k):return tokens[tokens.index(k)+1] if k in tokens else None
  if ordinal>1 and line.startswith('-A FORWARD ') and value('-p')=='udp' and value('-j')=='ACCEPT' and value('--dports') in ('500,4500','4500,500'):
   a=endpoints.get(str(ip_interface(value('-s')).ip));b=endpoints.get(str(ip_interface(value('-d')).ip))
   if a and b and a[0]['level']==b[0]['level']:
    others=sorted((x for x in devices.values() if x['role']=='inner' and x['site']==b[0]['site'] and x['level']!=a[0]['level']),key=lambda x:x['id'])
    other=others[int.from_bytes(hashlib.sha256((name+value('-s')+value('-d')).encode()).digest(),'big')%len(others)]
    tunnel=other.get('tunnels',[other['tunnel']])[b[2]]
    denied=tokens[:];denied[denied.index('-d')+1]=tunnel['local']+'/32';denied[-1]='DROP'
    lines.append(shlex.join(denied));rows.append({'source':value('-s'),'authorized_destination':value('-d'),'denied_destination':tunnel['local']+'/32','tokens':denied[2:]})
  lines.append(line)
 node(name,'iptables-restore','--wait','5',input='\n'.join(lines)+'\n')
 now=node(name,'iptables-save','-t','filter').stdout
 if sum(l.startswith('-A FORWARD ') and l.endswith('-j DROP') for l in now.splitlines())!=len(rows):raise ValueError('Explicit denial count differs')
 denials[name]=rows
(root/'spec.json').write_text(json.dumps(spec))
result={'profile_sha256':identity,'route_changes':changes,'denials':denials,'network':profile['network']}
with receipt.open('x') as f:json.dump(result,f)
print(json.dumps(result))
'''


def install(profile):
    payload=[control_profile(profile['network'],'healthy-control'),profile]
    result=call(profile['worker'],['sudo','-n','python3','-c',PROGRAM],data=json.dumps(payload).encode(),timeout=600)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors='replace')[-2500:])
    return json.loads(result.stdout)
