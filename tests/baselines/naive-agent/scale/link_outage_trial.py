"""Unplug a single cable on a disposable replica and restore the registered Twinet specification."""
from datetime import datetime, timezone
import json
from pathlib import Path

from capture_stable import capture_stable
from restore_health import verify
from scale.design import control_profile, validate_health
from scale.observation_window import fingerprint, freeze_then_confirm, write_new
from scale.panel import BACKGROUND_PLAN
from scale.provision import provision
from supervisor_transport import call

CABLE = """
import fcntl, json, subprocess, sys
from pathlib import Path
name,device,side,operation,expected=json.load(sys.stdin)
prefix={"Base":"XB","10xLevels":"XL","10xDevices":"XD", "10xLevels-Dense":"XE"}[name]
base=Path('/var/tmp/tdn-scale-study')/name
with (base/'provision.lock').open('a') as lock:
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    spec=json.loads((base/'spec.json').read_bytes())
    if (base/'active.json').exists() or spec!=expected or spec['name']!='baseline-'+prefix.lower():
        raise ValueError('Only the dedicated registered replica may be measured')
    nodes={d['id']:d for d in spec['devices']}
    if side not in ('inside','outside') or nodes[device]['role']!='firewall' or not device.startswith(prefix+'_'):
        raise ValueError('The requested endpoint is outside the registered Outer Firewall')
    point={'device':device,'interface':side}
    peers=[l['a'] if l['b']==point else l['b'] for l in spec['links'] if point in (l['a'],l['b'])]
    if len(peers)!=1 or not peers[0]['device'].startswith(prefix+'_'):
        raise ValueError('The registered virtual cable must have two known endpoints')
    def inventory(end):
        listing=json.loads(subprocess.check_output(['docker','exec',end['device'],'ip','-j','-d','link','show'],text=True,timeout=15))
        return next((r for r in listing if r['ifname']==end['interface']),None)
    peer=peers[0]
    a,b=inventory(point),inventory(peer)
    if operation=='unplug':
        if not a or not b or a.get('link_index')!=b['ifindex'] or b.get('link_index')!=a['ifindex']:
            raise ValueError('The observed endpoints are not reciprocal')
        if a.get('linkinfo',{}).get('info_kind')!='veth':
            raise ValueError('This operation only removes a Twinet virtual Ethernet pair')
        subprocess.run(['docker','exec',device,'ip','link','delete','dev',side],check=True,timeout=15)
        a,b=inventory(point),inventory(peer)
    print(json.dumps({'device':device,'interface':side,'peer':peer,'endpoint_present':a is not None,'peer_present':b is not None}))
"""


def collect(study, network, case, trial):
    side={"firewall-inside-disconnected":"inside","firewall-outside-disconnected":"outside"}[case]
    target=json.loads((study/"placement-plan.json").read_bytes())["cells"][network+"/"+case]
    variant,anchor=target["control_variant"],target["anchor"]
    profile=control_profile(network,variant)
    trial.mkdir(parents=True,exist_ok=False)
    operator=trial/"operator"
    operator.mkdir()
    def examine(action):
        result=call(profile["worker"],["sudo","-n","python3","-c",CABLE],
                    data=json.dumps([network,anchor,side,action,profile["topology"]]).encode(),timeout=60)
        if result.returncode:
            raise RuntimeError(result.stderr.decode(errors="replace")[-650:])
        return json.loads(result.stdout)
    before=examine("inspect")
    if not before["endpoint_present"] or not before["peer_present"]:
        raise ValueError("The healthy replica lacks the registered cable")
    write_new(operator/"before.json",before)
    started=datetime.now(timezone.utc).isoformat()
    try:
        write_new(operator/"applied.json",examine("unplug"))
        def capture():
            if not capture_stable(profile,trial/"capture")["converged"]:
                raise ValueError("The unplugged replica did not converge")
        def confirm(stage="during"):
            observed=examine("inspect")
            if observed["endpoint_present"] or observed["peer_present"]:
                raise ValueError("A virtual cable endpoint is still present")
            path=operator/(stage+".json")
            write_new(path,observed)
            return path
        prior = confirm("confirmed-before-capture")
        freeze_then_confirm(trial/"capture",BACKGROUND_PLAN,capture,confirm,prior_observation=prior)
    finally:
        down=provision(network,"down",variant)
        up=provision(network,"up",variant)
        write_new(operator/"restored-replica.json",{"down":down,"up":up})
    restored=examine("inspect")
    if restored!=before:
        raise ValueError("The original cable has not returned")
    write_new(operator/"restored.json",restored)
    healthy=verify(profile,repair=False)
    write_new(trial/"post-health.json",healthy)
    validate_health(network,healthy)
    write_new(trial/"cell.json",{"network":network,"case":case,"observed":True,"control_variant":variant,
                                "start":started,"restored_at":datetime.now(timezone.utc).isoformat()})
    return {"network":network,"case":case,"anchor":anchor,"level":target["level"],"control_variant":variant,
            "trial":str(trial.resolve()),"location_evidence":"operator/during.json","location_sha256":fingerprint(operator/"during.json"),
            "pre_capture_observation":"operator/confirmed-before-capture.json","during_sha256":fingerprint(operator/"during.json")}
