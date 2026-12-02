"""Observe a local-only ESP destination mistake at an isolated benchmark Outer Firewall."""
from datetime import datetime, timezone
from ipaddress import ip_interface
import json
import secrets

from capture_stable import capture_stable
from delivery_lab import ping
from scale.design import control_profile
from scale.observation_window import freeze_then_confirm, write_new
from scale.panel import BACKGROUND_PLAN, rule_depth_third
from scale.replacement_evidence import topology_endpoints, iface_address, finish_trial
from supervisor_transport import call


CASE = "firewall-esp-wrong-destination"


def collect(study, network, case, trial):
    if case != CASE:
        raise ValueError("Unexpected local-input case")
    target = json.loads((study / "placement-plan.json").read_bytes())["cells"][network+"/"+case]
    variant, anchor = target["control_variant"], target["anchor"]
    p = control_profile(network,variant)
    spec = p["topology"]
    firewall, neighbors = topology_endpoints(spec,case,anchor)
    gw, inside_iface = neighbors["inside"]
    black, black_iface = neighbors["outside"]
    local = iface_address(firewall,"outside")
    source = iface_address(black,black_iface)
    outer = iface_address(gw,inside_iface)
    if local == outer or ip_interface(next(i["address"] for i in firewall["interfaces"]
                                         if i["name"]=="outside")).network != ip_interface(
            next(i["address"] for i in black["interfaces"] if i["name"]==black_iface)).network:
        raise ValueError("The two distinct local addresses and their direct attachment are required")
    def command(argv, data=None, timeout=24):
        result = call(p["worker"],["sudo","-n",*argv],data=data,timeout=timeout)
        if result.returncode:
            raise ValueError(result.stderr.decode(errors="replace")[-800:])
        return result.stdout.decode()
    current = command(["cat","/var/tmp/tdn-scale-study/"+network+"/spec.json"])
    if json.loads(current) != spec:
        raise ValueError("The running control differs from the private registration")
    for name in (anchor, black["id"]):
        if command(["docker","inspect","-f","{{.HostConfig.NetworkMode}}",name]).strip()!="none":
            raise ValueError("The firewall and its immediate neighbor must use isolated network namespaces")
    trial.mkdir(parents=True,exist_ok=False)
    op=trial/"operator"
    op.mkdir()
    def firewall_cmd(*args):
        return command(["docker","exec",anchor,*args])
    def rows():
        return [line for line in firewall_cmd("iptables-save","-t","filter").splitlines() if line.startswith("-A INPUT ")]
    original=rows()
    match=["-s",source+"/32","-d",local+"/32","-i","outside","-p","esp","-j","ACCEPT"]
    normalized="-A INPUT "+" ".join(match)
    slots=[index for index in range(2,len(original)+2)
           if rule_depth_third(index,len(original)+1)==target["rule_depth_third"]]
    if not slots or normalized in original:
        raise ValueError("The registered local exception already exists or no non-first position is available")
    index=slots[len(slots)//2]

    def measure(stage):
        # One diagnostic addressed to the firewall's own interface, with one-hop TTL.
        packet=secrets.token_hex(24)
        receiver = """import socket,sys,time
body=bytes.fromhex(sys.argv[2])
with socket.socket(socket.AF_INET,socket.SOCK_RAW,50) as sock:
 sock.bind((sys.argv[1],0));sock.settimeout(0.4);print('ready',flush=True);end=time.monotonic()+1.5
 while time.monotonic()<end:
  try:data,_=sock.recvfrom(2048)
  except socket.timeout:continue
  if data[(data[0]&15)*4:]==body:print('received',flush=True);break
"""
        sender = """import socket,sys
with socket.socket(socket.AF_INET,socket.SOCK_RAW,50) as sock:
 sock.setsockopt(socket.IPPROTO_IP,socket.IP_TTL,1);sock.bind((sys.argv[1],0))
 print(sock.sendto(bytes.fromhex(sys.argv[3]),(sys.argv[2],0)))
"""
        probe = """import json,subprocess,sys
firewall,neighbor,local,source,marker,receiver,sender=json.load(sys.stdin)
with subprocess.Popen(['docker','exec',firewall,'python3','-u','-c',receiver,local,marker],stdout=subprocess.PIPE,text=True) as p:
 if p.stdout.readline().strip()!='ready':raise ValueError('Local observer did not bind')
 q=subprocess.run(['docker','exec',neighbor,'python3','-c',sender,source,local,marker],capture_output=True,text=True,check=True,timeout=8)
 count=p.stdout.read().splitlines().count('received')
 if p.wait(timeout=4) or int(q.stdout)!=len(bytes.fromhex(marker)):raise ValueError('Incomplete diagnostic')
 print(json.dumps({'sent':1,'post_input_count':count}))
"""
        result=json.loads(command(["python3","-c",probe],json.dumps(
            [anchor,black["id"],local,source,packet,receiver,sender]).encode(),timeout=15))
        delivery=ping(p)
        result.update(utc=datetime.now(timezone.utc).isoformat(),case=case,anchor=anchor,destination=local,
                      local_outer=gw["id"],local_outer_address=outer,ip_protocol=50,
                      legitimate_delivery=all(d["delivered"] for d in delivery) and bool(delivery),
                      deliveries=delivery,rule=normalized,ordered_local_input=rows())
        path=op/(stage+".json")
        write_new(path,result)
        if not result["legitimate_delivery"] or result["post_input_count"]!=int(stage not in {"before","restored"}):
            raise ValueError("The local-input observation did not confirm "+stage)
        return path
    measure("before")
    unit="tdn-local-esp-"+secrets.token_hex(6)
    command(["systemd-run","--quiet","--unit",unit,"--on-active=60m","/usr/bin/docker","exec",anchor,
             "iptables","-w","5","-D","INPUT",*match])
    try:
        firewall_cmd("iptables","-w","5","-I","INPUT",str(index),*match)
        if rows()!=original[:index-1]+[normalized]+original[index-1:]:
            raise ValueError("Local filter changed unexpectedly")
        prior=measure("confirmed-before-capture")
        def capture():
            if not capture_stable(p,trial/"capture")["converged"]:
                raise ValueError("The local filter did not settle")
        freeze_then_confirm(trial/"capture",BACKGROUND_PLAN,capture,lambda:measure("during"),prior_observation=prior)
    finally:
        if normalized in rows():
            firewall_cmd("iptables","-w","5","-D","INPUT",*match)
        if rows()!=original:
            raise ValueError("The original local filter was not restored")
        command(["systemctl","stop",unit+".timer"])
    measure("restored")
    return finish_trial(study, network, case, trial)
