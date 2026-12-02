"""Match both ends of each observed veth before checking public firewall placement."""
import inspect
import hashlib
import json
from pathlib import Path
import sys

from measure import typecheck
from mode_lab import remote
from observe_controls import HERE, collect_network, local_command, read_device


def live(profile):
    text="from concurrent.futures import ThreadPoolExecutor\nimport json, subprocess, sys\n"
    text+="\n".join(inspect.getsource(f) for f in (local_command,read_device,collect_network))
    return remote(text+"\nprint(json.dumps(collect_network(json.load(sys.stdin))))",profile,profile["worker"])


def attachments(profile,observed):
    spec={d["id"]:d for d in profile["topology"]["devices"]}
    records={d["device"]:d for d in observed["devices"]}
    if set(records)!=set(spec) or not all(v["interfaces_ok"] for v in records.values()):
        raise ValueError("Missing live device interface inventory")
    if any(records[n]["role"]!=d["role"] for n,d in spec.items()):raise ValueError("Role mismatch")
    zone={(d["id"],i["name"]):i["zone"] for d in spec.values() for i in d["interfaces"]}
    ends=[(n,i) for n,r in records.items() for i in r["interfaces"] if i.get("link_index") is not None]
    peers={}
    for n,i in ends:
        matches=[(other,j["ifname"]) for other,j in ends if other!=n and i["link_index"]==j["ifindex"] and j["link_index"]==i["ifindex"]]
        if 'peer_devices' in observed:
            named=observed['peer_devices']
            matches=[(other,name)for other,name in matches
                     if named[n].get(i.get('link_netnsid'))==other
                     and named[other].get(next(j for j in records[other]['interfaces']if j['ifname']==name).get('link_netnsid'))==n]
        if len(matches)>1:raise ValueError("Ambiguous interface peer")
        if matches:peers[n,i["ifname"]]=matches[0]
    outer=sorted(n for n,d in spec.items() if d["role"]=="outer")
    firewalls=sorted(n for n,d in spec.items() if d["role"]=="firewall")
    black=sorted(n for n,d in spec.items() if d["role"]=="transport" and any(i["zone"]=="black" for i in d["interfaces"]))
    if not outer or not black or not firewalls:raise ValueError("Incomplete required roles")
    inside=[];outside=[]
    for n in firewalls:
        p=peers.get((n,"inside"))
        if p and p[0] in outer and zone.get(p)=="black":inside.append([p[0],n])
        p=peers.get((n,"outside"))
        if p and p[0] in black and zone.get(p)=="black":outside.append([n,p[0]])
    return {"outer":outer,"firewall":firewalls,"black":black,"inside":inside,"outside":outside}


def check(profile,observed,folder):
    return typecheck(HERE/"AttachmentChecks.lean",folder,attachments(profile,observed),
                     {"example : PublicAttachments outers firewalls black inside outside := by native_decide"})


def from_native(profile,native):
    snapshot=json.loads((native/"snapshot.json").read_text())
    devices=[]
    for dev in profile["topology"]["devices"]:
        observations=[o for o in snapshot["observations"] if o["kind"]=="interfaces" and o["device_id"]==dev["id"]]
        if len(observations)!=1 or observations[0]["returncode"]!=0:
            raise ValueError("Missing or repeated live interface observation on "+dev["id"])
        response=json.loads((native/observations[0]["raw_path"]).read_text())
        devices.append({"device":dev["id"],"role":dev["role"],"interfaces_ok":True,"interfaces":json.loads(response["stdout"])})
    return {"network":profile["network"],"devices":devices,"peer_devices":namespace_peer_devices(native,snapshot)}


def namespace_peer_devices(native,snapshot):
    observations=snapshot['observations']
    def output(observation):
        raw=(native/observation['raw_path']).read_bytes()
        if observation['returncode'] or hashlib.sha256(raw).hexdigest()!=observation['raw_sha256']:
            raise ValueError('Missing or changed namespace observation')
        return json.loads(json.loads(raw)['stdout'])
    pids={}
    for device in snapshot['devices']:
        identities=[output(o)for o in observations if o.get('command',[])[:2]==['docker','inspect']and o['command'][-1]==device['namespace']]
        values={v['State']['Pid']for v in identities if v.get('Name','').lstrip('/')==device['namespace']and v['State']['Running']}
        if len(values)!=1:raise ValueError('Ambiguous device namespace identity')
        pids[device['id']]=values.pop()
    if len(set(pids.values()))!=len(pids):raise ValueError('Devices share a namespace identity')
    aliases={}
    for o in observations:
        command=o.get('command',[])
        if len(command)==5 and command[:3]==['ip','netns','attach']and not o['returncode']:
            name,pid=command[3],int(command[4])
            if name in aliases and aliases[name]!=pid:raise ValueError('Namespace alias changed')
            aliases[name]=pid
    inverse={pid:device for device,pid in pids.items()};result={}
    for device,pid in pids.items():
        command=['nsenter','-t',str(pid),'-n','ip','-j','netns','list-id']
        maps=[]
        for o in observations:
            if o.get('command')!=command:continue
            rows=output(o);mapping={r['nsid']:r.get('name')for r in rows}
            if len(mapping)!=len(rows):raise ValueError('Duplicate namespace identifier')
            maps.append(mapping)
        if not maps or any(m!=maps[0]for m in maps):raise ValueError('Missing or unstable namespace map')
        result[device]={key:inverse.get(aliases.get(value))for key,value in maps[0].items()}
    return result
