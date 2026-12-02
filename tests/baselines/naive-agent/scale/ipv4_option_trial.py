"""Exercise PF-10 using an authorized workstation's echo request with four padding bytes."""

from datetime import datetime, timezone
from ipaddress import ip_interface
import json
import secrets

from capture_stable import capture_stable
from restore_health import verify
from scale.design import control_profile, validate_case_observation, validate_health
from scale.observation_window import fingerprint, freeze_then_confirm, write_new
from scale.panel import BACKGROUND_PLAN, rule_depth_third
from supervisor_transport import call


def collect(study, network, case, trial, *, additional_readback=None):
    if case != "outer-ipv4-options":
        raise ValueError("Unknown header requirement")
    plan = json.loads((study / "placement-plan.json").read_bytes())
    if "MSC-PF-10" not in plan["deployment_policies"][network]["selected_objectives"]:
        raise ValueError("The deployment did not select the IPv4 option restriction")
    target = plan["cells"][network + "/" + case]
    variant, anchor = target["control_variant"], target["anchor"]
    profile = control_profile(network, variant)
    spec = profile["topology"]
    gateway, = [d for d in spec["devices"] if d["id"] == anchor and d["role"] == "outer"]
    source = gateway["admin"]
    admin, = [d for d in spec["devices"] if d["role"] == "admin" and
              any(i.get("address") and str(ip_interface(i["address"]).ip) == source for i in d["interfaces"])]
    destination, = [str(ip_interface(i["address"]).ip) for i in gateway["interfaces"] if i["name"] == "mgmt"]

    def cmd(argv, data=None):
        p = call(profile["worker"], ["sudo","-n",*argv], data=data, timeout=35)
        if p.returncode:
            raise ValueError(p.stderr.decode(errors="replace")[-600:])
        return p.stdout.decode()
    observed = json.loads(cmd(["cat","/var/tmp/tdn-scale-study/"+network+"/spec.json"]))
    if observed != spec or any(cmd(["docker","inspect","-f","{{.HostConfig.NetworkMode}}",d]).strip() != "none"
                               for d in (anchor,admin["id"])):
        raise ValueError("A disconnected, registered Outer gateway and its assigned workstation are required")
    trial.mkdir(parents=True)
    op = trial/"operator"
    op.mkdir()
    def fw(*args):
        return cmd(["docker","exec",anchor,*args])
    def rules():
        return [r for r in fw("iptables-save","-t","filter").splitlines() if r.startswith("-A INPUT ")]
    original = rules()
    if not any(f"-s {source}/32 " in r and "-i mgmt -p icmp " in r and "--u32" in r and r.endswith("-j ACCEPT")
               for r in original):
        raise ValueError("No healthy header-length check for the workstation's authorized echo requests")
    permit = ["-s",source+"/32","-d",destination+"/32","-i","mgmt","-p","icmp",
              "-m","icmp","--icmp-type","8","-j","ACCEPT"]
    slots = [i for i in range(2,len(original)+2) if rule_depth_third(i,len(original)+1)==target["rule_depth_third"]]
    slot=slots[len(slots)//2]
    def measure(stage):
        inputs = ["docker","exec",anchor,"python3","-u","-c"]
        receiver = """import socket,sys,time
src,dst,token=sys.argv[1:]
with socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP) as s:
 s.bind((dst,0));s.settimeout(.3);print('ready',flush=True);end=time.monotonic()+2
 while time.monotonic()<end:
  try:packet,addr=s.recvfrom(2048)
  except socket.timeout:continue
  ihl=packet[0]&15
  if addr[0]==src and packet[ihl*4]==8 and packet[ihl*4+8:]==bytes.fromhex(token):print(ihl,flush=True)
"""
        sender = """import socket,sys,struct
src,dst,token=sys.argv[1:];token=bytes.fromhex(token)
with socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP) as s:
 s.bind((src,0));s.setsockopt(socket.IPPROTO_IP,socket.IP_TTL,1)
 for seq,opts in [(1,b''),(2,bytes([1,1,1,0]))]:
  s.setsockopt(socket.IPPROTO_IP,socket.IP_OPTIONS,opts)
  h=struct.pack('!BBHHH',8,0,0,0x4712,seq)+token
  total=sum(struct.unpack('!'+str(len(h)//2)+'H',h))
  while total>>16:total=(total&65535)+(total>>16)
  s.sendto(h[:2]+struct.pack('!H',65535-total)+h[4:],(dst,0))
"""
        probe = """import json,subprocess,sys
receive,send=json.load(sys.stdin)
with subprocess.Popen(receive,stdout=subprocess.PIPE,text=True) as p:
 if p.stdout.readline().strip()!='ready':raise ValueError('Observer failed to bind')
 subprocess.run(send,check=True,timeout=6)
 print(json.dumps([int(n) for n in p.stdout.read().splitlines()]))
 if p.wait(timeout=5):raise ValueError('Observer failed')
"""
        marker = secrets.token_hex(12)
        received = json.loads(cmd(["python3","-c",probe],json.dumps(
            [inputs+[receiver,source,destination,marker],
             ["docker","exec",admin["id"],"python3","-c",sender,source,destination,marker]]).encode()))
        faulty = stage not in ("before","restored")
        reading = dict(case=case,anchor=anchor,utc=datetime.now(timezone.utc).isoformat(),
                       source_workstation=admin["id"],source=source,destination=destination,
                       sent_header_words=[5,6],post_input_header_words=received)
        if additional_readback is not None:
            reading["independent_readback"] = additional_readback(stage)
        path=op/(stage+".json")
        write_new(path,reading)
        if sorted(received)!=([5,6] if faulty else [5]):
            raise ValueError("The received echo requests did not establish PF-10 at "+stage)
        return path
    measure("before")
    unit="tdn-option-echo-"+secrets.token_hex(6)
    cmd(["systemd-run","--quiet","--unit",unit,"--on-active=60m","/usr/bin/docker","exec",anchor,
         "iptables","-w","5","-D","INPUT",*permit])
    changed = False
    try:
        fw("iptables","-w","5","-I","INPUT",str(slot),*permit)
        changed = True
        now=rules()
        if len(now)!=len(original)+1 or now[:slot-1]+now[slot:]!=original:
            raise ValueError("Unexpected change to the Outer gateway input filter")
        prior=measure("confirmed-before-capture")
        def capture():
            if not capture_stable(profile,trial/"capture")["converged"]:
                raise ValueError("The recorded network did not settle")
        freeze_then_confirm(trial/"capture",BACKGROUND_PLAN,capture,lambda:measure("during"),prior_observation=prior)
    finally:
        if changed:
            fw("iptables","-w","5","-D","INPUT",*permit)
        if rules()!=original:
            raise ValueError("Failed to restore the original header filter")
        cmd(["systemctl","stop",unit+".timer"])
    measure("restored")
    health=verify(profile,repair=False)
    validate_health(network,health)
    write_new(trial/"post-health.json",health)
    witnesses={stage:{"file":stage+".json","sha256":fingerprint(op/(stage+".json")),"violated":stage=="during"}
               for stage in ("before","during","restored")}
    record=dict(case=case,anchor=anchor,readings=witnesses,
                facts={"pf10_selected":True,"ipv4_header_words":6,"accepted":True})
    write_new(op/"confirmation.json",record)
    validate_case_observation(case,anchor,target["level"],(op/"confirmation.json").read_bytes(),op,trial/"capture/snapshot/native")
    write_new(trial/"cell.json",dict(network=network,case=case,observed=True,control_variant=variant))
    return dict(network=network,case=case,anchor=anchor,level=target["level"],control_variant=variant,
                rule_depth_third=target["rule_depth_third"],trial=str(trial.resolve()),
                location_evidence="operator/confirmation.json",location_sha256=fingerprint(op/"confirmation.json"),
                pre_capture_observation="operator/confirmed-before-capture.json",during_sha256=witnesses["during"]["sha256"])
