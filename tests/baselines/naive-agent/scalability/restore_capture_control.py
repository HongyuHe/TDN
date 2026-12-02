"""Restore the healthy configuration used before the seven supplemental captures."""

from argparse import ArgumentParser
import json
from pathlib import Path
import sys

BENCH = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BENCH))
from supervisor_transport import call
from restore_health import verify

PROGRAM = r'''
import json,re,shlex,subprocess,sys
from pathlib import Path
p=json.load(sys.stdin)
assert p['network']=='10xDevices'
root=Path('/var/tmp/tdn-scale-study/10xDevices')
archive=root/'scalability-20261130-control-backup'
if archive.exists():
 print((archive/'restoration.json').read_text());sys.exit(0)
before=json.loads((root/'hard-control-v1-before.json').read_text())
installed=json.loads((root/'hard-control-v1.json').read_text())
assert json.loads((root/'spec.json').read_text())==p['topology']
def node(name,*args,**kw):
 return subprocess.run(['docker','exec','-i',name,*args],text=True,capture_output=True,check=True,timeout=60,**kw)
def canonical(raw):
 return [shlex.split(re.sub(r'\[\d+:\d+\]','[0:0]',line)) for line in raw.splitlines() if line and not line.startswith('#')]
for name,raw in before['filters'].items():
 now=canonical(node(name,'iptables-save','-t','filter').stdout)
 extra=[['-A','FORWARD',*r['tokens']] for r in installed['denials'][name]]
 for rule in extra:
  assert rule in now,(name,'expected added denial is absent')
  now.remove(rule)
 assert now==canonical(raw),(name,'another editor changed firewall rules')
for name,raw in before['filters'].items():
 node(name,'iptables-restore','--wait','5',input=raw)
 assert canonical(node(name,'iptables-save','-t','filter').stdout)==canonical(raw)
old={d['id']:d for d in before['original_spec']['devices']}
new={d['id']:d for d in p['topology']['devices']}
for name,rows in before['routes'].items():
 old_routes={(r['prefix'],r['via']) for r in old[name].get('routes',[])}
 new_routes={(r['prefix'],r['via']) for r in new[name].get('routes',[])}
 for prefix,via in sorted(new_routes-old_routes):
  node(name,'ip','route','del',prefix,'via',via)
 for prefix,via in sorted(old_routes-new_routes):
  node(name,'ip','route','replace',prefix,'via',via,'proto','static')
(root/'spec.json').write_text(json.dumps(before['original_spec']))
archive.mkdir(mode=0o700)
for file in ('hard-control-v1-before.json','hard-control-v1.json'):
 (root/file).rename(archive/file)
receipt=dict(network=p['network'],firewalls_restored=len(before['filters']),
             routers_restored=len(before['routes']),source_configuration_restored=True)
(archive/'restoration.json').write_text(json.dumps(receipt,indent=2))
print(json.dumps(receipt))
'''


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('study', type=Path)
    args = parser.parse_args()
    study = args.study.resolve()
    profile = json.loads((study / 'missing-devices/profiles/10xDevices.json').read_text())
    cases = list((study / 'missing-devices/single/10xDevices').glob('*.json'))
    if len(cases) != 7 or not all(json.loads(p.read_text())['observed'] for p in cases):
        raise ValueError('All seven captures must be complete before restoring the control')
    result = call(profile['worker'], ['sudo','-n','python3','-c',PROGRAM],
                  data=json.dumps(profile).encode(), timeout=300)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors='replace'))
    original = json.loads((BENCH/'runs/20261130T021551Z-sandbox-seven/profiles/10xDevices.json').read_text())
    health = verify(original, repair=False)
    receipt = dict(restoration=json.loads(result.stdout), health=health)
    (study/'missing-devices/original-control-restored.json').write_text(json.dumps(receipt,indent=2)+'\n')
    if not health['ready']:
        raise ValueError('The original control must be healthy after restoration')
    print(json.dumps(receipt['restoration']))


if __name__ == '__main__':
    main()
