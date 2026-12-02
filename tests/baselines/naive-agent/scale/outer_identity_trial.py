"""Test rejection of the designated Outer peer on a disconnected benchmark replica."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
import subprocess

from capture_stable import capture_stable
from scale.design import control_profile
from scale.observation_window import freeze_then_confirm, write_new
from scale.panel import BACKGROUND_PLAN
from scale.replacement_evidence import identities, topology_endpoints, finish_trial
from supervisor_transport import call


CASE = "outer-peer-identity-mismatch"


def worker():
    import sys
    import time
    from tempfile import NamedTemporaryFile
    from hashlib import sha256

    request = json.load(sys.stdin)
    network = request["network"]
    prefix = {"Base": "XB", "10xLevels": "XL", "10xDevices": "XD", "10xLevels-Dense": "XE"}[network]
    folder = Path("/var/tmp/tdn-scale-study") / network
    spec = json.loads((folder / "spec.json").read_bytes())
    if spec != request["topology"] or spec["name"] != "baseline-" + prefix.lower():
        raise ValueError("The control configuration changed")
    a, b = request["outer"], request["peer"]
    devices = {d["id"]: d for d in spec["devices"] if d["role"] == "outer"}
    if any(x not in devices or not re.fullmatch(prefix + r"_O_[AB][1-9][0-9]*", x) for x in (a,b)):
        raise ValueError("Only the isolated Outer gateway pair can be selected")
    if devices[a]["tunnel"]["peer"] != b or devices[b]["tunnel"]["peer"] != a:
        raise ValueError("Outer gateways are not assigned to one another")

    def run(dev, args, check=True, timeout=30):
        return subprocess.run(["docker", "exec", dev, *args], capture_output=True, text=True,
                              check=check, timeout=timeout)

    for dev in (a,b):
        netmode = subprocess.check_output(["docker","inspect","-f","{{.HostConfig.NetworkMode}}",dev],text=True)
        if netmode.strip() != "none":
            raise ValueError("Outer gateway is outside the isolated Twinet replica")
    file = folder / "state/devices" / a / "swanctl/swanctl.conf"
    transaction = request["token"]
    if not re.fullmatch(r"[0-9a-f]{12}", transaction):
        raise ValueError("Invalid rollback token")
    lease = folder / "outer-peer-identity-lease"

    def install(data):
        with NamedTemporaryFile(dir=file.parent, delete=False) as temp:
            temp.write(data)
        os.chmod(temp.name, file.stat().st_mode & 0o777)
        os.replace(temp.name, file)
        run(a, ["swanctl","--load-conns"])

    def ids(dev):
        return identities(run(dev, ["swanctl", "--list-conns", "--raw"]).stdout)

    def active(dev):
        state = run(dev, ["swanctl", "--list-sas","--raw"]).stdout
        return "state=ESTABLISHED" in state and "state=INSTALLED" in state

    if request["action"] in {"change", "restore"}:
        unit = "tdn-restore-outer-identity-" + transaction
        backup, altered = lease / "original", lease / "changed-sha"
        if request["action"] == "restore":
            if (lease / "token").read_text() != transaction:
                raise ValueError("Rollback belongs to another run")
            current = file.read_bytes()
            if current != backup.read_bytes() and sha256(current).hexdigest() != altered.read_text():
                raise ValueError("Outer configuration changed during measurement")
            install(backup.read_bytes())
            subprocess.run(["systemctl","stop",unit+".timer"],check=False,capture_output=True)
            for f in (backup, altered, lease / "token"):
                f.unlink()
            lease.rmdir()
            return {"restored": True}
        local, expected = ids(a)
        presented, _ = ids(b)
        if expected != presented or local == expected:
            raise ValueError("The designated pair does not have two different matching identities")
        original = file.read_bytes()
        if b"secrets {" in original:
            raise ValueError("Unexpected inline key material in the public connection file")
        pattern = rb"(?m)(^\s*remote\s*\{[^{}]*?^\s*id\s*=\s*)" + re.escape(expected.encode()) + rb"(?=\s*$)"
        new, count = re.subn(pattern, lambda m: m[1] + local.encode(), original)
        if count != 1:
            raise ValueError("The selected connection does not contain one exact peer identity")
        lease.mkdir(mode=0o700)
        backup.write_bytes(original)
        altered.write_text(sha256(new).hexdigest())
        (lease / "token").write_text(transaction)
        rollback = ("from pathlib import Path;import hashlib,subprocess,sys;"
                    "p,q,r=map(Path,sys.argv[1:4]);"
                    "assert hashlib.sha256(p.read_bytes()).hexdigest()==r.read_text();"
                    "p.write_bytes(q.read_bytes());"
                    "subprocess.run(['docker','exec',sys.argv[4],'swanctl','--load-conns'],check=True)")
        subprocess.run(["systemd-run","--quiet","--unit",unit,"--on-active=60m",
                        "/usr/bin/python3","-c",rollback,str(file),str(backup),str(altered),a],check=True)
        try:
            install(new)
        except Exception:
            install(original)
            subprocess.run(["systemctl","stop",unit+".timer"],check=False,capture_output=True)
            for f in (backup, altered, lease / "token"):
                f.unlink()
            lease.rmdir()
            raise
        return {"previous": sha256(original).hexdigest(), "changed": sha256(new).hexdigest()}
    if request["action"] != "measure":
        raise ValueError("Unknown identity measurement")
    expected = ids(a)[1]
    peer_id = ids(b)[0]
    cert = run(b,["openssl","x509","-in","/etc/swanctl/x509/cert.pem","-noout","-ext","subjectAltName"])
    names = re.findall(r"DNS:([^,\s]+)",cert.stdout)
    senders = [d["id"] for d in spec["devices"] if d["role"] == "inner"]
    if not senders or any(not n.startswith(prefix + "_I_") for n in senders):
        raise ValueError("Unexpected Inner background senders")
    paused = []
    try:
        for dev in senders:
            subprocess.run(["docker", "pause", dev], check=True, capture_output=True, timeout=15)
            paused.append(dev)
        for dev in (a,b):
            run(dev,["swanctl","--uninstall","--child","protected"],check=False)
        for dev in (a,b):
            run(dev,["swanctl","--terminate","--ike","msc","--force","--timeout","4"],check=False)
            run(dev,["swanctl","--uninstall","--child","protected"],check=False)
        for _ in range(20):
            if not any(active(d) for d in (a,b)):
                break
            time.sleep(.15)
        else:
            raise ValueError("A previous association is still active")
        initiated = run(b,["swanctl","--initiate","--child","protected","--timeout","10"],check=False)
        log = initiated.stdout + initiated.stderr
        log = "\n".join(line for line in log.splitlines() if not line.startswith("plugin '"))
        return {"expected_peer":expected,"peer_identity":peer_id,"peer_certificate_names":names,
                "peer":b,"peer_address":devices[b]["tunnel"]["local"],"fresh_success":initiated.returncode==0,
                "received_peer_reply":"received packet:" in log,
                "authentication_failed":bool(re.search(r"AUTHENTICATION_FAILED|AUTH_FAILED|authentication .*failed",log,re.I)),
                "installed":{dev:active(dev) for dev in (a,b)},"exchange":log,
                "background_auto_acquire_paused_during_measurement":True,
                "temporarily_paused_inner_senders":senders}
    finally:
        try:
            for dev in (a,b):
                run(dev,["swanctl","--install","--child","protected"])
        finally:
            for dev in paused:
                subprocess.run(["docker", "unpause", dev], check=True, capture_output=True, timeout=15)


def collect(study, network, case, trial):
    import inspect
    if case != CASE:
        raise ValueError("Unregistered identity case")
    target = json.loads((study / "placement-plan.json").read_bytes())["cells"][network+"/"+case]
    variant, anchor = target["control_variant"], target["anchor"]
    p = control_profile(network, variant)
    dev, peer = topology_endpoints(p["topology"],case,anchor)
    trial.mkdir(parents=True,exist_ok=False)
    op = trial / "operator"
    op.mkdir()
    token = secrets.token_hex(6)
    code = ("from pathlib import Path\nimport os,re,json,subprocess\n"+inspect.getsource(identities)+"\n"+
            inspect.getsource(worker)+"\nprint(json.dumps(worker()))")

    def perform(action):
        request = dict(action=action, network=network, topology=p["topology"], outer=dev["id"],peer=peer["id"],token=token)
        result = call(p["worker"],["sudo","-n","python3","-c",code],data=json.dumps(request).encode(),timeout=105)
        if result.returncode:
            raise RuntimeError(result.stderr.decode(errors="replace")[-1200:])
        return json.loads(result.stdout)

    def measure(stage):
        row = perform("measure")
        row.update(case=case,anchor=anchor,utc=datetime.now(timezone.utc).isoformat())
        path = op / (stage+".json")
        write_new(path,row)
        healthy = stage in {"before","restored"}
        if (row["fresh_success"] != healthy or any(active != healthy for active in row["installed"].values())
                or not row["received_peer_reply"] or (not healthy and not row["authentication_failed"])
                or (row["expected_peer"] in row["peer_certificate_names"]) != healthy):
            raise ValueError("Fresh authentication did not confirm the identity case at "+stage)
        return path

    measure("before")
    try:
        write_new(op/"applied.json",perform("change"))
        prior = measure("confirmed-before-capture")
        def capture():
            if not capture_stable(p,trial/"capture")["converged"]:
                raise ValueError("The gateway readings did not settle")
        freeze_then_confirm(trial/"capture",BACKGROUND_PLAN,capture,lambda:measure("during"),prior_observation=prior)
    finally:
        if (op/"applied.json").exists():
            write_new(op/"rollback.json",perform("restore"))
            measure("restored")
    return finish_trial(study, network, case, trial)
