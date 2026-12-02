"""Install and exercise additional services inside the registered dense replica."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from ipaddress import ip_network
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import shlex
import re
import time


def command(args, data=None, timeout=90, check=True):
    result = subprocess.run(args, input=data, text=True, capture_output=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(str(args[:6]) + ": " + result.stderr[-1200:] + result.stdout[-500:])
    return result


def inside(node, *args, **kwargs):
    return command(["docker", "exec", "-i", node, *args], **kwargs)


def installed_states(name):
    text = inside(name, "ip", "xfrm", "state", "list", "nokeys").stdout
    states = set()
    for block in re.split(r"(?m)^src ", text)[1:]:
        endpoints = re.match(r"(\S+) dst (\S+)", block)
        reqid = re.search(r"\breqid (\d+)\b", block)
        if endpoints and reqid:
            states.add((*endpoints.groups(), int(reqid[1])))
    return states, text


def connections(device):
    rows = []
    for tunnel in device["tunnels"]:
        rows.append(f''' {tunnel["connection"]} {{
  version = 2
  unique = never
  local_addrs = {tunnel["local"]}
  remote_addrs = {tunnel["remote"]}
  proposals = aes256gcm16-prfsha384-ecp384
  reauth_time = 3h
  rekey_time = 0s
  over_time = 10m
  dpd_delay = 10s
  keyingtries = 0
  mobike = no
  local {{
   auth = ecdsa-384-sha384
   certs = cert.pem
   id = {device["id"]}.msc.test
  }}
  remote {{
   auth = ecdsa-384-sha384
   id = {tunnel["peer"]}.msc.test
   cacerts = ca.pem
   revocation = strict
  }}
  children {{
   {tunnel["child"]} {{
    local_ts = {tunnel["local_ts"]}
    remote_ts = {tunnel["remote_ts"]}
    mode = tunnel
    reqid = {tunnel["reqid"]}
    esp_proposals = aes256gcm16-ecp384
    rekey_time = 50m
    life_time = 1h
    start_action = trap
    dpd_action = trap
    close_action = trap
   }}
  }}
 }}''')
    return "connections {\n" + "\n".join(rows) + "\n}\n"


def inner_filters(device, original):
    preserved = [line for line in original.splitlines()
                 if line.startswith(("*", ":")) or
                 (line.startswith("-A ") and (" -i lo " in line or " -o lo " in line or
                                              " -i mgmt " in line or " -o mgmt " in line))]
    rows = []
    for tunnel in device["tunnels"]:
        a, b = tunnel["local"], tunnel["remote"]
        for chain, iface, src, dst in (("INPUT", "-i", b, a), ("OUTPUT", "-o", a, b)):
            for proto in ("-p udp -m multiport --dports 500,4500", "-p esp"):
                rows.append(f"-A {chain} {iface} gray -s {src}/32 -d {dst}/32 {proto} -j ACCEPT")
        for address in ip_network(tunnel["local_ts"]):
            for proto in ("tcp", "udp", "esp", "icmp"):
                rows.append(f'-A FORWARD -i red -o gray -s {address}/32 -d {tunnel["remote_ts"]} '
                            f'-p {proto} -m policy --dir out --pol ipsec --mode tunnel --reqid {tunnel["reqid"]} -j ACCEPT')
                rows.append(f'-A FORWARD -i gray -o red -s {tunnel["remote_ts"]} -d {address}/32 '
                            f'-p {proto} -m policy --dir in --pol ipsec --mode tunnel --reqid {tunnel["reqid"]} -j ACCEPT')
    return "\n".join(preserved + rows + ["COMMIT", ""])


def shared_filters(device, original):
    preserved = [line for line in original.splitlines() if
                 line.startswith(("*", ":")) or (line.startswith("-A ") and not line.startswith("-A FORWARD "))]
    rows = []
    if device["role"] == "gray-firewall":
        for flow in device["boundary_flows"]:
            prefix = f'-A FORWARD -i {flow["ingress"]} -o {flow["egress"]} -s {flow["source"]} -d {flow["destination"]}'
            rows.extend([prefix + " -p esp -j ACCEPT", prefix + " -p udp -m multiport --dports 500,4500 -j ACCEPT"])
    elif device["role"] == "outer":
        tunnel = device["tunnel"]
        for flow in tunnel["flows"]:
            for proto in ("-p esp", "-p udp -m multiport --dports 500,4500"):
                for i, o, source, destination, direction in (
                    (flow["inside"], "black", flow["local"], flow["remote"], "out"),
                    ("black", flow["inside"], flow["remote"], flow["local"], "in")):
                    rows.append(f'-A FORWARD -i {i} -o {o} -s {source} -d {destination} {proto} '
                                f'-m policy --dir {direction} --pol ipsec --mode tunnel --reqid {tunnel["reqid"]} '
                                '-m u32 --u32 "0>>0x18&0xf=0x5" -j ACCEPT')
    else:
        raise ValueError("Only shared Gray firewalls and Outer gateways use the shared filter generator")
    return "\n".join(preserved + rows + ["COMMIT", ""])


def main():
    request = json.load(sys.stdin)
    base = Path("/var/tmp/tdn-scale-study/10xLevels-Dense")
    spec = json.loads((base / "spec.json").read_bytes())
    action = request["action"]
    if (spec != request["spec"] and action != "control") or spec["name"] != "baseline-xe":
        raise ValueError("The dense deployment does not match the supplied specification")
    devices = {d["id"]: d for d in spec["devices"]}
    inspected = json.loads(command(["docker", "inspect", *devices]).stdout)
    for node in inspected:
        name = node["Name"].lstrip("/")
        if (name not in devices or node["HostConfig"]["NetworkMode"] != "none" or
                node["Config"]["Labels"].get("twinet.msc.lab") != "baseline-xe"):
            raise ValueError("Unexpected container ownership or external networking")
    if action == "install":
        previous = {}
        capacity = {"gc_thresh1": 32768, "gc_thresh2": 65536, "gc_thresh3": 131072}
        for key, minimum in capacity.items():
            path = Path("/proc/sys/net/ipv4/neigh/default") / key
            previous[key] = int(path.read_text())
            path.write_text(str(max(previous[key], minimum)))
        print(json.dumps({"neighbor_capacity_before": previous, "neighbor_capacity_minimum": capacity}), flush=True)
        def install(device):
            name = device["id"]
            if device["role"] in ("inner", "outer", "gray-firewall", "transport"):
                command(["docker", "update", "--cpus", "1", "--memory", "512m", "--memory-swap", "512m", "--pids-limit", "256", name])
            addresses = device.get("additional_addresses", [])
            if addresses:
                batch = "".join(f'address replace {a["address"]} dev {a["interface"]}\n' for a in addresses)
                inside(name, "ip", "-batch", "-", data=batch)
            if device.get("routes"):
                batch = "".join(f'route replace {r["prefix"]} via {r["via"]} proto static\n' for r in device["routes"])
                inside(name, "ip", "-batch", "-", data=batch, timeout=180)
            if device["role"] in ("gray-firewall", "outer"):
                original = inside(name, "iptables-save", "-t", "filter").stdout
                updated = shared_filters(device, original)
                if name in request["rotations"]:
                    updated = healthy_filter_table(updated, request["rotations"][name])
                inside(name, "iptables-restore", "--wait", "5", data=updated)
            if device.get("tunnels"):
                config = base / "state/devices" / name / "swanctl/swanctl.conf"
                config.write_text(connections(device))
                original = inside(name, "iptables-save", "-t", "filter").stdout
                ordered = healthy_filter_table(inner_filters(device, original), request["rotations"][name])
                inside(name, "iptables-restore", "--wait", "5", data=ordered)
                inside(name, "swanctl", "--load-conns", timeout=180)
            return name
        with ThreadPoolExecutor(max_workers=8) as pool:
            installed = list(pool.map(install, devices.values()))
        print(json.dumps({"utc": datetime.now(timezone.utc).isoformat(), "installed": installed}))
    elif action == "control":
        following = request["spec"]
        normalized = lambda s: {**s, "devices": [{**d, "boundary_flows": sorted(d.get("boundary_flows", []), key=lambda f: json.dumps(f, sort_keys=True))} for d in s["devices"]]}
        if normalized(spec) != normalized(following):
            raise ValueError("A dense control change may only reorder existing permits")
        def reorder(device):
            name = device["id"]
            original = inside(name, "iptables-save", "-t", "filter").stdout
            if device["role"] == "gray-firewall":
                order = {tuple(f[k] for k in ("ingress", "egress", "source", "destination")): i
                         for i, f in enumerate(device["boundary_flows"])}
                lines = original.splitlines()
                positions = [i for i, row in enumerate(lines) if row.startswith("-A FORWARD ")]
                def key(row):
                    words = shlex.split(row)
                    fields = dict(zip(words, words[1:]))
                    return order[tuple(fields[k] for k in ("-i", "-o", "-s", "-d"))], fields["-p"]
                ordered = sorted((lines[i] for i in positions), key=key)
                for i, row in zip(positions, ordered):
                    lines[i] = row
                updated = "\n".join(lines) + "\n"
            elif name in request["rotations"]:
                updated = healthy_filter_table(original, request["rotations"][name])
            else:
                return name
            inside(name, "iptables-restore", "--wait", "5", data=updated)
            return name
        with ThreadPoolExecutor(max_workers=8) as pool:
            changed = list(pool.map(reorder, following["devices"]))
        (base / "spec.json").write_text(json.dumps(following))
        print(json.dumps({"control": request["variant"], "devices": changed}))
    elif action == "initiate":
        gateways = [d for d in devices.values() if d.get("site") == "A" and d.get("tunnels")]
        jobs = [(d["id"], d["tunnels"][slot]) for slot in range(1, 64) for d in gateways]
        def initiate(job):
            node, tunnel = job
            try:
                result = inside(node, "swanctl", "--initiate", "--child", tunnel["child"],
                                "--timeout", "30", timeout=40, check=False)
            except subprocess.TimeoutExpired:
                return {"device": node, "child": tunnel["child"], "returncode": 124,
                        "stdout": "", "stderr": "The service negotiation exceeded 40 seconds"}
            return {"device": node, "child": tunnel["child"], "returncode": result.returncode,
                    "stdout": result.stdout, "stderr": result.stderr}
        with ThreadPoolExecutor(max_workers=20) as pool:
            for row in pool.map(initiate, jobs):
                print(json.dumps(row), flush=True)
    elif action == "renew":
        hosts = [d['id'] for d in devices.values() if d['role'] == 'host']
        paused = []
        try:
            for name in hosts:
                command(['docker', 'pause', name])
                paused.append(name)
            def refresh(item):
                name, tunnel = item
                started = time.monotonic()
                endpoints = (name, tunnel['peer'])
                required = {(tunnel['local'], tunnel['remote']), (tunnel['remote'], tunnel['local'])}
                def associations(node):
                    result = set()
                    text = installed_states(node)[1]
                    for block in re.split(r'(?m)^src ', text)[1:]:
                        addresses = re.match(r'(\S+) dst (\S+)', block)
                        reqid = re.search(r'\breqid (\d+)\b', block)
                        spi = re.search(r'\bspi (0x[0-9a-f]+)\b', block)
                        if addresses and reqid and spi and int(reqid[1]) == tunnel['reqid'] and int(spi[1], 16):
                            result.add((*addresses.groups(), spi[1]))
                    return result
                before = {node: associations(node) for node in endpoints}
                for endpoint in (name, tunnel['peer']):
                    inside(endpoint, 'swanctl', '--terminate', '--ike', tunnel.get('connection', 'msc'),
                           '--force', '--timeout', '4', timeout=15, check=False)
                result = inside(name, 'swanctl', '--initiate', '--child', tunnel.get('child', 'protected'),
                                '--timeout', '30', timeout=45, check=False)
                fresh = False
                for _ in range(20):
                    after = {node: associations(node) for node in endpoints}
                    old = set.union(*before.values())
                    common = set.intersection(*after.values()) - old
                    fresh = required <= {(source, destination) for source, destination, _ in common}
                    if fresh:
                        break
                    time.sleep(.25)
                return {'device': name, 'peer': tunnel['peer'], 'child': tunnel.get('child', 'protected'),
                        'returncode': 0 if fresh else 1, 'command_returncode': result.returncode,
                        'fresh_association_at_both_peers': fresh,
                        'before': {node: sorted(values) for node, values in before.items()},
                        'after': {node: sorted(values) for node, values in after.items()},
                        'stdout': result.stdout, 'stderr': result.stderr,
                        'seconds': time.monotonic() - started, 'utc': datetime.now(timezone.utc).isoformat()}
            for role in ('outer', 'inner'):
                gateways = [d for d in devices.values() if d['role'] == role and d['site'] == 'A']
                jobs = ([(d['id'], d['tunnel']) for d in gateways] if role == 'outer' else
                        [(d['id'], d['tunnels'][slot]) for slot in range(64) for d in gateways])
                with ThreadPoolExecutor(max_workers=8) as pool:
                    failed = []
                    for row in pool.map(refresh, jobs):
                        print(json.dumps(row), flush=True)
                        if row['returncode']:
                            failed.append((row['device'], row['child']))
                    if failed:
                        raise ValueError('Registered healthy tunnels did not renew: ' + repr(failed))
        finally:
            failures = []
            for name in paused:
                restored = command(['docker', 'unpause', name], check=False)
                if restored.returncode:
                    failures.append(name)
            if failures:
                raise ValueError('Red hosts need resuming after renewal: ' + repr(failures))
    elif action == "repair":
        gateways = [d for d in devices.values() if d.get("tunnels")]
        with ThreadPoolExecutor(max_workers=12) as pool:
            observed = dict(zip((d["id"] for d in gateways),
                                pool.map(lambda d: installed_states(d["id"])[0], gateways)))
        repairs = []
        for d in gateways:
            if d["site"] != "A":
                continue
            for t in d["tunnels"]:
                required = {(t[a], t[b], t["reqid"]) for a, b in (("local", "remote"), ("remote", "local"))}
                if any(not required <= observed[n] for n in (d["id"], t["peer"])):
                    repairs.append((d["id"], t))
        def repair(item):
            name, tunnel = item
            for endpoint in (name, tunnel["peer"]):
                inside(endpoint, "swanctl", "--terminate", "--ike", tunnel["connection"], "--force", check=False)
            result = inside(name, "swanctl", "--initiate", "--child", tunnel["child"],
                            "--timeout", "30", timeout=45, check=False)
            return {"device": name, "peer": tunnel["peer"], "child": tunnel["child"],
                    "returncode": result.returncode, "stdout": result.stdout, "stderr": result.stderr}
        with ThreadPoolExecutor(max_workers=4) as pool:
            for row in pool.map(repair, repairs):
                print(json.dumps(row), flush=True)
    elif action == "inventory":
        def inspect(device):
            name = device["id"]
            routes = json.loads(inside(name, "ip", "-j", "route", "show", "table", "all").stdout)
            filters = inside(name, "iptables-save", "-t", "filter").stdout
            result = {"device": name, "routes": len(routes),
                      "forward_rules": sum(line.startswith("-A FORWARD ") for line in filters.splitlines())}
            if device.get("tunnels"):
                actual, states = installed_states(name)
                expected = {(t[a], t[b], t["reqid"]) for t in device["tunnels"]
                            for a, b in (("local", "remote"), ("remote", "local"))}
                result.update(expected_states=len(expected), observed_states=len(actual),
                              missing_states=sorted(expected - actual), xfrm_states=states)
            return result
        with ThreadPoolExecutor(max_workers=12) as pool:
            for row in pool.map(inspect, devices.values()):
                print(json.dumps(row), flush=True)
    elif action == "health":
        jobs = []
        gateways = [d for d in devices.values() if d["role"] == "inner"]
        for slot in range(64):
            for offset in range(8) if request.get("every_address") else (2,):
                for d in gateways:
                    tunnel = d["tunnels"][slot]
                    host = d["id"].replace("_I_", "_R_")
                    local = ip_network(tunnel["local_ts"])
                    remote = ip_network(tunnel["remote_ts"])
                    jobs.append((host, str(local.network_address + offset),
                                 str(remote.network_address + offset), tunnel["child"]))
        if "probe_jobs" in request:
            requested = [tuple(row) for row in request["probe_jobs"]]
            if not set(requested) <= set(jobs) or len(set(requested)) != len(requested):
                raise ValueError("A repeated delivery check must name distinct registered address pairs")
            jobs = requested
        def ping(job):
            node, source, destination, child = job
            result = inside(node, "ping", "-n", "-I", source, "-c", "1", "-W", "2", destination,
                            timeout=5, check=False)
            return {"source_device": node, "source": source, "destination": destination,
                    "child": child, "delivered": result.returncode == 0, "output": result.stdout}
        with ThreadPoolExecutor(max_workers=64) as pool:
            for row in pool.map(ping, jobs):
                print(json.dumps(row), flush=True)
    else:
        raise ValueError("Unsupported dense deployment operation")


if __name__ == "__main__":
    main()
