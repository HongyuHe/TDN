"""Measure loss of a previously authorized key exchange on a disposable benchmark replica."""
import json
from pathlib import Path

from capture_stable import capture_stable
from restore_health import verify
from scale.design import control_profile, validate_health
from scale.observation_window import fingerprint, freeze_then_confirm, write_new
from scale.panel import BACKGROUND_PLAN
from supervisor_transport import call

def worker():
    from concurrent.futures import ThreadPoolExecutor
    import fcntl
    from ipaddress import ip_interface
    import shlex
    import subprocess
    import sys
    import time

    network, action, case, target, expected, saved = json.load(sys.stdin)
    role = {"outer-eligible-deny": "outer", "gray-authorized-ike-deny": "gray-firewall"}[case]
    prefix = {"Base": "XB", "10xLevels": "XL", "10xDevices": "XD", "10xLevels-Dense": "XE"}[network]
    base = Path("/var/tmp/tdn-scale-study") / network
    with (base / "provision.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if (base / "active.json").exists() or json.loads((base / "spec.json").read_bytes()) != expected:
            raise ValueError("The registered benchmark replica is unavailable")
        devices = {d["id"]: d for d in expected["devices"]}
        anchor = target["anchor"]
        if devices[anchor]["role"] != role or expected["name"] != "baseline-"+prefix.lower():
            raise ValueError("Unexpected service or benchmark owner")
        def run(device, argv, *, check=True, timeout=22):
            if device not in devices or not device.startswith(prefix+"_"):
                raise ValueError("The endpoint must belong to the isolated replica")
            return subprocess.run(["docker", "exec", device, *argv], text=True,
                                  capture_output=True, check=check, timeout=timeout)
        def current_rules():
            result = run(anchor, ["iptables", "-w", "5", "-S", "FORWARD"])
            return [shlex.split(l)[2:] for l in result.stdout.splitlines() if l.startswith("-A FORWARD ")]
        rules = current_rules()
        peers = {d["tunnel"]["local"]: d for d in devices.values() if d["role"] == "inner"}
        if action == "select":
            choices = []
            for i, tokens in enumerate(rules, 1):
                def val(flag):
                    return tokens[tokens.index(flag)+1] if flag in tokens else None
                if (val("-j") != "ACCEPT" or val("-p") != "udp"
                    or val("--dports") not in ("500,4500", "4500,500") or not val("-s") or not val("-d")):
                    continue
                source = peers.get(str(ip_interface(val("-s")).ip))
                dest = peers.get(str(ip_interface(val("-d")).ip))
                if (source and dest and source["level"] == dest["level"] == target["level"]
                        and source["tunnel"]["peer"] == dest["id"] and dest["tunnel"]["peer"] == source["id"]):
                    if i >= 2 and 3*(i-2)//(len(rules)-1) == target["rule_depth_third"]:
                        choices.append({"row":i,"permit_row":i,"edit":"replace","permit":tokens,
                                        "source":source["id"],"destination":dest["id"]})
                    else:
                        positions = [j for j in range(2, i+1) if 3*(j-2)//len(rules) == target["rule_depth_third"]]
                        if positions:
                            choices.append({"row":positions[-1],"permit_row":i,"edit":"insert","permit":tokens,
                                            "source":source["id"],"destination":dest["id"]})
            choices.sort(key=lambda x: x["edit"] != "replace")
            return {"eligible": choices, "rows": len(rules)}
        row, permit = saved["row"], saved["permit"]
        if devices[saved["source"]]["tunnel"]["peer"] != saved["destination"] or permit[-2:] != ["-j", "ACCEPT"]:
            raise ValueError("Invalid authorization record")
        denied = [*permit[:-1], "DROP"]
        inserted = saved.get("edit") == "insert"
        original_row = saved.get("permit_row", row)
        if action in ("deny", "restore"):
            if inserted:
                if action == "deny":
                    if rules[original_row-1] != permit or row < 2 or denied in rules:
                        raise ValueError("The registered healthy permit changed")
                    run(anchor, ["iptables","-w","5","-I","FORWARD",str(row),*denied])
                    if current_rules()[row-1] != denied:
                        raise ValueError("The restrictive rule was not installed")
                elif denied in rules:
                    if rules[row-1] != denied:
                        raise ValueError("The temporary restriction moved")
                    run(anchor, ["iptables","-w","5","-D","FORWARD",str(row)])
                    if current_rules()[original_row-1] != permit:
                        raise ValueError("The original permit did not return")
                return {"anchor":anchor,"row":row,"action":action}
            previous, replacement = (permit, denied) if action == "deny" else (denied, permit)
            if action == "restore" and rules[row-1] == permit:
                return {"anchor": anchor, "row": row, "verdict": "ACCEPT"}
            if rules[row-1] != previous:
                raise ValueError("Rule at the selected location has changed")
            run(anchor, ["iptables", "-w", "5", "-R", "FORWARD", str(row), *replacement])
            if current_rules()[row-1] != replacement:
                raise ValueError("Running policy did not match the requested change")
            return {"anchor": anchor, "row": row, "verdict": replacement[-1]}
        row = row if rules[row-1] == denied else original_row
        if action != "measure" or rules[row-1] not in (permit, denied):
            raise ValueError("Unrecognized action or rule state")
        def counter():
            display = run(anchor, ["iptables", "-w", "5", "-xvnL", "FORWARD", "--line-numbers"]).stdout
            return next(int(fields[1]) for l in display.splitlines() if (fields:=l.split()) and fields[0] == str(row))
        endpoints = (saved["source"], saved["destination"])
        def installed(dev):
            status = run(dev, ["swanctl", "--list-sas", "--raw"]).stdout
            import re
            return bool(re.search(r"\bmsc\s*\{[^{}]*state=ESTABLISHED[^{}]*.*?child-sas\s*\{protected-\d+\s*\{[^{}]*state=INSTALLED", status))
        def terminate(dev):
            run(dev, ["swanctl", "--terminate", "--ike", "msc", "--force"], check=False)
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(terminate, endpoints))
        for _ in range(20):
            prior = {dev: installed(dev) for dev in endpoints}
            if not any(prior.values()):
                break
            time.sleep(.2)
        else:
            raise ValueError("A previous association is still installed after local termination")
        before = counter()
        started = run(saved["source"], ["swanctl", "--initiate", "--child", "protected", "--timeout", "8"], check=False)
        after = counter()
        active = {dev: installed(dev) for dev in endpoints}
        return {"anchor": anchor,"row": row,"verdict": rules[row-1][-1], "source": saved["source"],
                "destination": saved["destination"], "rule_packets_before": before, "rule_packets_after": after,
                "negotiation_exit_code": started.returncode,"installed_at_both_peers": all(active.values()),
                "endpoint_status": active, "installed_before_initiation": prior,
                "negotiation_output": started.stdout[-1200:]}

def collect(study, network, case, trial):
    import inspect
    from delivery_lab import ping
    target = json.loads((study/"placement-plan.json").read_bytes())["cells"][network+"/"+case]
    variant = target["control_variant"]
    p = control_profile(network, variant)
    remote = "from pathlib import Path\nimport json\n" + inspect.getsource(worker) + "\nprint(json.dumps(worker()))"
    def execute(action, save=None):
        args = json.dumps([network, action, case, target, p["topology"], save]).encode()
        result = call(p["worker"], ["sudo", "-n", "python3", "-c", remote], data=args, timeout=90)
        if result.returncode:
            raise RuntimeError(result.stderr.decode(errors="replace")[-800:])
        return json.loads(result.stdout)
    trial.mkdir(parents=True)
    operator = trial/"operator"
    operator.mkdir()
    selected = execute("select")
    write_new(operator/"eligible.json", selected)
    if not selected["eligible"]:
        return {"network":network,"case":case,"status":"no_registered_permit",
                "reason":"The chosen third of the running chain has no permit for IKE between the registered peers."}
    selected = selected["eligible"][0]
    def measure(stage, expected):
        evidence = execute("measure", selected)
        path=operator/(stage+".json")
        write_new(path,evidence)
        if (evidence["installed_at_both_peers"] != expected or (evidence["negotiation_exit_code"] == 0) != expected
            or evidence["rule_packets_after"] <= evidence["rule_packets_before"]):
            raise ValueError("Independent IKE and firewall observations disagree at stage "+stage)
        return path
    measure("before",True)
    try:
        execute("deny",selected)
        pre = measure("confirmed-before-capture", False)
        def freeze():
            if capture_stable(p,trial/"capture")["converged"] is not True:
                raise ValueError("The benchmark snapshot did not converge")
        def confirm():
            path = measure("during", False)
            deliveries = ping(p)
            write_new(operator/"red-host-deliveries.json", deliveries)
            if not any(row["delivered"] for row in deliveries):
                raise ValueError("The independent Red host pairs were also unavailable")
            return path
        freeze_then_confirm(trial/"capture",BACKGROUND_PLAN,freeze,confirm,prior_observation=pre)
    finally:
        execute("restore",selected)
        measure("restored",True)
    healthy = verify(p, repair=False)
    write_new(trial/"post-health.json",healthy)
    validate_health(network,healthy)
    write_new(trial/"cell.json",{"network":network,"case":case,"control_variant":variant,"observed":True})
    return {"network":network,"case":case,"anchor":target["anchor"],"level":target["level"],
            "control_variant":variant,"rule_depth_third":target["rule_depth_third"],"trial":str(trial.resolve()),
            "location_evidence":"operator/during.json","location_sha256":fingerprint(operator/"during.json"),
            "pre_capture_observation":"operator/confirmed-before-capture.json","during_sha256":fingerprint(operator/"during.json")}
