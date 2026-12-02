"""Check the original peer pairs and re-establish any missing installed tunnel."""

from mode_lab import remote
from delivery_lab import ping


HEALTH = r"""
import json,subprocess,sys,time,re
from concurrent.futures import ThreadPoolExecutor
request=json.load(sys.stdin)
nodes=request["nodes"]
def status(node):
    p=subprocess.run(['docker','exec',node['id'],'swanctl','--list-sas','--raw'],capture_output=True,text=True,timeout=12)
    missing=[]
    if node.get('tunnels'):
        xfrm=subprocess.check_output(['docker','exec',node['id'],'ip','xfrm','state','list','nokeys'],text=True,timeout=12)
        actual=set()
        for block in re.split(r'(?m)^src ',xfrm)[1:]:
            endpoints=re.match(r'(\S+) dst (\S+)',block);reqid=re.search(r'\breqid (\d+)\b',block)
            if endpoints and reqid:actual.add((*endpoints.groups(),int(reqid[1])))
        expected={(t[a],t[b],t['reqid']) for t in node['tunnels'] for a,b in [('local','remote'),('remote','local')]}
        missing=sorted(expected-actual)
    return {'device':node['id'],'installed':p.returncode==0 and 'state=INSTALLED' in p.stdout and not missing,
            'established':'state=ESTABLISHED' in p.stdout,'missing_states':missing}
def initiate(node):
    return subprocess.run(['docker','exec',node['id'],'swanctl','--initiate','--child','protected','--timeout','12'],
                          capture_output=True,text=True,timeout=18).returncode
with ThreadPoolExecutor(max_workers=12) as pool:before=list(pool.map(status,nodes))
missing={r['device'] for r in before if not r['installed']}
attempted=[]
for role in ['outer','inner']:
    fix=[n for n in nodes if request['repair'] and n['site']=='A' and n['role']==role and (n['id'] in missing or n['tunnel']['peer'] in missing)]
    with ThreadPoolExecutor(max_workers=4) as pool:
        attempted.extend(dict(device=n['id'],code=code) for n,code in zip(fix,pool.map(initiate,fix)))
for _ in range(4):
    with ThreadPoolExecutor(max_workers=12) as pool:after=list(pool.map(status,nodes))
    if all(r['installed'] and r['established'] for r in after):break
    time.sleep(2)
print(json.dumps({'before':before,'after':after,'attempted':attempted}))
"""


def verify(p, *, repair=True):
    nodes = [d for d in p["topology"]["devices"] if d["role"] in ("inner", "outer")]
    sa = remote(HEALTH, {"nodes":nodes,"repair":repair}, p["worker"])
    if repair and p['network'] == '10xLevels-Dense' and any(x.get('missing_states') for x in sa['after']):
        from pathlib import Path
        import tempfile
        import json
        from scale.dense_runtime import run
        with tempfile.TemporaryDirectory(prefix='tdn-dense-recovery-') as temp:
            path = Path(temp) / 'repair.jsonl'
            run('repair', path, variant=p['control_variant'], registered_profile=p)
            repairs = [json.loads(line) for line in path.read_text().splitlines()]
        recovered = remote(HEALTH, {"nodes":nodes,"repair":False}, p["worker"])
        sa = {**recovered, 'initial':sa, 'dense_repairs':repairs}
    probes = ping(p)
    return {
        "tunnels": sa,
        "delivery": probes,
        "ready": not sa['attempted'] and all(x["installed"] and x["established"]
                                              for instant in ('before', 'after') for x in sa[instant])
        and all(x["delivered"] for x in probes),
    }
