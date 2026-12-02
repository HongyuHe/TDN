"""Install and verify explicitly authorized diagnostic traffic for the audit study."""

from concurrent.futures import ThreadPoolExecutor
from ipaddress import ip_interface, ip_network
from pathlib import Path
import argparse
import hashlib
import inspect
import json

from sandboxed.study import activate, event, read, write
from supervisor_transport import call


def remote_worker():
    import json
    import shlex
    import subprocess
    import sys
    from collections import defaultdict
    from concurrent.futures import ThreadPoolExecutor
    from ipaddress import ip_interface, ip_network
    from pathlib import Path

    request = json.load(sys.stdin)
    p = request["profile"]
    spec = p["topology"]
    root = Path("/var/tmp/tdn-scale-study") / p["network"]
    if json.loads((root / "spec.json").read_bytes()) != spec:
        raise ValueError("The deployed topology differs from the registered topology")
    devices = {d["id"]:d for d in spec["devices"]}
    additions = defaultdict(list)
    ip_batches = defaultdict(list)
    permissions = []
    jobs = defaultdict(list)
    count = p["sandbox_control_addresses"]

    def run(name, argv, data=None):
        if name not in devices:
            raise ValueError("Unknown registered device")
        result = subprocess.run(["docker","exec","-i",name,*argv], input=data,
                                text=True,capture_output=True,timeout=180)
        if result.returncode:
            raise ValueError(name + " " + str(argv[:3]) + " " + result.stderr[-600:])
        return result.stdout

    def peer(name, iface):
        for edge in spec["links"]:
            for a,b in ((edge["a"],edge["b"]),(edge["b"],edge["a"])):
                if a == dict(device=name,interface=iface):
                    return b["device"],b["interface"]
        raise ValueError("Missing interface peer")

    def addr(name,iface):
        return str(ip_interface(next(i["address"] for i in devices[name]["interfaces"] if i["name"]==iface)).ip)

    def permit(name,chain,iface_flag,iface,source,destination):
        for typ in ("echo-request","echo-reply"):
            additions[name].append(f'-A {chain} {iface_flag} {iface} -s {source}/32 -d {destination}/32 -p icmp --icmp-type {typ} -m u32 --u32 "0x0>>0x18&0xf=0x5" -j ACCEPT')

    for d in devices.values():
        if d["role"] != "outer":
            continue
        name = d["id"]
        other = devices[d["tunnel"]["peer"]]
        firewall,inside = peer(name,"black")
        black,black_iface = peer(firewall,"outside")
        branch = int(name.rsplit("_",1)[1][1:])
        side = 1 if d["site"]=="A" else 2
        local_net = ip_network(f"172.24.{side*20+branch}.0/24")
        remote_net = ip_network(f"172.24.{(3-side)*20+branch}.0/24")
        if count>1:
            ip_batches[name].append(f"route replace {remote_net} via {addr(firewall,inside)} proto static")
            ip_batches[firewall].extend([
                f"route replace {local_net} via {d['tunnel']['local']} proto static",
                f"route replace {remote_net} via {addr(black,black_iface)} proto static"])
            ip_batches[black].append(f"route replace {local_net} via {addr(firewall,'outside')} proto static")
        for i in range(count):
            local = d["tunnel"]["local"] if i==0 else str(local_net.network_address+i)
            remote = other["tunnel"]["local"] if i==0 else str(remote_net.network_address+i)
            if i:
                ip_batches[name].append(f"address replace {local}/32 dev black")
            permit(name,"OUTPUT","-o","black",local,remote)
            permit(name,"INPUT","-i","black",remote,local)
            for source,destination,ingress,egress in ((local,remote,"inside","outside"),(remote,local,"outside","inside")):
                for typ in ("echo-request","echo-reply"):
                    additions[firewall].append(f"-A FORWARD -i {ingress} -o {egress} -s {source}/32 -d {destination}/32 -p icmp --icmp-type {typ} -j ACCEPT")
            permissions.append(dict(source_device=name,source_address=local,destination_device=other["id"],
                                    destination_address=remote,protocol="icmp",icmp_types=["echo-request","echo-reply"],
                                    source_interface="black",destination_interface="black",
                                    purpose="Reachability diagnostics between the assigned Outer peers"))
            jobs[name].append([local,remote])
        for interface in d["interfaces"]:
            if interface["zone"] != "gray":
                continue
            iface = interface["name"]
            switch,_ = peer(name,iface)
            near = None
            for edge in spec["links"]:
                for a,b in ((edge["a"],edge["b"]),(edge["b"],edge["a"])):
                    if a["device"]==switch and devices[b["device"]]["role"]=="transport":
                        near = b
            if near is None:
                raise ValueError("Missing adjacent Gray router")
            router,ri = near["device"],near["interface"]
            router_address = addr(router,ri)
            subnet = ip_interface(next(x["address"] for x in devices[router]["interfaces"] if x["name"]==ri)).network
            destination = str(ip_interface(interface["address"]).ip)
            for i in range(count):
                source = router_address if i==0 else str(subnet.network_address+79+i)
                if i:
                    ip_batches[router].append(f"address replace {source}/32 dev {ri}")
                    ip_batches[name].append(f"route replace {source}/32 dev {iface} proto static")
                permit(name,"INPUT","-i",iface,source,destination)
                permit(name,"OUTPUT","-o",iface,destination,source)
                permissions.append(dict(source_device=router,source_address=source,destination_device=name,
                                        destination_address=destination,protocol="icmp",icmp_types=["echo-request","echo-reply"],
                                        source_interface=ri,destination_interface=iface,
                                        purpose="Reachability diagnostics on the directly attached Gray segment"))
                jobs[router].append([source,destination])
    save = root / "sandbox-diagnostics-v1.json"
    if request["action"]=="install":
        if save.exists():
            prior=json.loads(save.read_bytes())
            if prior["permissions"]!=permissions:
                raise ValueError("An existing diagnostic registration differs")
            originals=prior["original_filters"]
        else:
            originals={name:run(name,["iptables-save","-t","filter"]) for name in additions}
            save.write_text(json.dumps(dict(permissions=permissions,original_filters=originals,ip_batches=ip_batches)))
        for name,lines in ip_batches.items():
            run(name,["ip","-batch","-"],"\n".join(lines)+"\n")
        for name,rows in additions.items():
            table=originals[name]
            lines=table.splitlines()
            if "COMMIT" not in lines:
                raise ValueError("Missing firewall table boundary")
            at=lines.index("COMMIT")
            revised="\n".join(lines[:at]+rows+lines[at:])+"\n"
            run(name,["iptables-restore","--wait","5"],revised)
    if not save.exists():
        raise ValueError("Diagnostic permissions have not been installed")
    def canonical(line):
        tokens=shlex.split(line)
        fields={k:v for k,v in zip(tokens,tokens[1:]) if k in {"-A","-i","-o","-s","-d","-p","--icmp-type","--u32","-j"}}
        if "--icmp-type" in fields:
            fields["--icmp-type"]={"echo-request":"8","echo-reply":"0"}.get(fields["--icmp-type"],fields["--icmp-type"])
        return tuple(sorted(fields.items()))
    for name,rows in additions.items():
        observed={canonical(l) for l in run(name,["iptables-save","-t","filter"]).splitlines() if l.startswith("-A ")}
        if not {canonical(l) for l in rows}<=observed:
            raise ValueError("A diagnostic permission is missing on "+name)
        if devices[name]['role']=='outer':
            accepts=[l for l in run(name,["iptables-save","-t","filter"]).splitlines() if l.startswith('-A ') and '-j ACCEPT' in l]
            if any('--u32' not in l for l in accepts):
                raise ValueError('An Outer acceptance rule lacks its IPv4-header restriction on '+name)
    probe = """
import json,subprocess,sys
from concurrent.futures import ThreadPoolExecutor
jobs=json.load(sys.stdin)
def test(pair):
 source,destination=pair
 p=subprocess.run(['ping','-n','-c','1','-W','2','-I',source,destination],capture_output=True,text=True,timeout=5)
 return dict(source=source,destination=destination,delivered=p.returncode==0,output=p.stdout if p.returncode else '')
with ThreadPoolExecutor(4) as pool: print(json.dumps(list(pool.map(test,jobs))))
"""
    def measure(item):
        name,pairs=item
        rows=json.loads(run(name,["python3","-c",probe],json.dumps(pairs)))
        return dict(device=name,attempted=len(rows),passed=sum(r["delivered"] for r in rows),
                    failures=[r for r in rows if not r["delivered"]])
    with ThreadPoolExecutor(6) as pool:
        results=list(pool.map(measure,jobs.items()))
    options_probe="""
import json,subprocess,sys
source,destination=json.load(sys.stdin)
p=subprocess.run(['ping','-n','-R','-c','1','-W','2','-I',source,destination],capture_output=True,text=True,timeout=5)
print(json.dumps(dict(source=source,destination=destination,option_bearing_delivery=p.returncode==0,output=p.stdout)))
"""
    def reject_options(item):
        name,pairs=item
        return dict(device=name,**json.loads(run(name,['python3','-c',options_probe],json.dumps(pairs[0]))))
    with ThreadPoolExecutor(6) as pool:
        options=list(pool.map(reject_options,jobs.items()))
    print(json.dumps(dict(network=p["network"],permissions=permissions,observations=results,
                          ipv4_option_tests=options,
                          ready=all(x["passed"]==x["attempted"] for x in results) and not any(x['option_bearing_delivery'] for x in options),
                          filter_rows={name:len(rows) for name,rows in additions.items()})))


def execute(study, network, action):
    study=activate(study)
    p=read(study/"profiles"/(network+".json"))
    text=inspect.getsource(remote_worker)+"\nremote_worker()\n"
    result=call(p["worker"],["sudo","-n","python3","-c",text],
                data=json.dumps(dict(profile=p,action=action)).encode(),timeout=900)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors="replace")[-2400:])
    record=json.loads(result.stdout)
    write(study/"preparation"/(network+"-diagnostics-"+action+".json"),record)
    if not record["ready"]:
        raise ValueError("An authorized diagnostic exchange failed on "+network)
    event(study,"diagnostics_verified",network=network,exchanges=sum(r["attempted"] for r in record["observations"]))
    return record


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("study",type=Path)
    parser.add_argument("network")
    parser.add_argument("action",choices=("install","verify"))
    args=parser.parse_args()
    execute(args.study,args.network,args.action)
