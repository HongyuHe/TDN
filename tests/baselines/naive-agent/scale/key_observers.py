"""Start public IKE installation recorders on the dedicated healthy benchmark replicas."""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

VICI_WHEEL = "vici-5.9.11.post1-py2.py3-none-any.whl"
VICI_SHA256 = "04ef5d6801e787e67f09a96daef6fcc7784b8c4800a4427a994257d0e916aa01"
GATEWAY_DIR = "/run/tdn-ike-origin"

OBSERVER_STATUS = """
import json, os, signal, sys
from pathlib import Path
directory, device, digest, action = sys.argv[1:]
record = json.loads((Path(directory) / 'events/ready.json').read_text())
pid = record['pid']
command = (Path('/proc') / str(pid) / 'cmdline').read_bytes().split(b'\\0')
expected = ['python3', directory + '/observer.py', 'watch', '--directory', directory + '/events', '--device', device]
if [os.fsdecode(part) for part in command if part] != expected or record['device'] != device:
    sys.exit(1)
socket = Path('/var/run/charon.vici').stat()
if record.get('observer_sha256') == digest and record['socket'] == [socket.st_dev, socket.st_ino]:
    sys.exit(0)
if action == 'replace':
    os.kill(pid, signal.SIGTERM)
sys.exit(1)
"""


def worker():
    from concurrent.futures import ThreadPoolExecutor
    import time
    payload = json.load(sys.stdin)
    spec_path = Path("/var/tmp/tdn-scale-study") / payload["network"] / "spec.json"
    expected = {"Base":"XB", "10xLevels":"XL", "10xDevices":"XD", "10xLevels-Dense":"XE"}[payload["network"]]
    if (spec_path.parent / "active.json").exists() or spec_path.is_symlink() or spec_path.stat().st_uid != 0:
        raise ValueError("A registered, idle replica is required")
    spec = json.loads(spec_path.read_text())
    if spec["name"] != "baseline-" + expected.lower():
        raise ValueError("Replica identity differs")
    gateways = [d for d in spec["devices"] if d["role"] in ("inner","outer")]
    if not gateways or any(not d["id"].startswith(expected + "_") for d in gateways):
        raise ValueError("Inventory contains a gateway outside the replica")
    bundle = base64.b64decode(payload["wheel"], validate=True)
    if hashlib.sha256(bundle).hexdigest() != VICI_SHA256:
        raise ValueError("VICI package digest differs")
    with tempfile.TemporaryDirectory(prefix="tdn-ike-origin-") as tmp:
        source = Path(tmp)
        (source/"observer.py").write_text(payload["observer"])
        (source/"vici.zip").write_bytes(bundle)

        def cmd(argv, *, must=True):
            return subprocess.run(argv, capture_output=True, text=True, check=must, timeout=70)

        def install(d):
            n = d["id"]
            cmd(["docker","exec",n,"install","-d","-m","0700",GATEWAY_DIR])
            for item in ("observer.py","vici.zip"):
                subprocess.run(["docker", "exec", "-i", n, "sh", "-c", "cat > " + GATEWAY_DIR + "/" + item],
                               input=(source / item).read_bytes(), capture_output=True, check=True, timeout=70)
            check = ["docker", "exec", n, "python3", "-c", OBSERVER_STATUS, GATEWAY_DIR, n,
                     hashlib.sha256(payload["observer"].encode()).hexdigest()]
            if cmd(check + ["replace"],must=False).returncode:
                cmd(["docker","exec",n,"rm","-f",GATEWAY_DIR+"/events/ready.json"])
                cmd(["docker","exec","-d","-e",f"PYTHONPATH={GATEWAY_DIR}/vici.zip",n,
                     "python3",GATEWAY_DIR+"/observer.py","watch","--directory",GATEWAY_DIR+"/events","--device",n])
                for _ in range(50):
                    if cmd(check + ["status"],must=False).returncode == 0:
                        break
                    time.sleep(.2)
                else: raise RuntimeError(f"{n} did not subscribe to the strongSwan public event stream")

        def read(d):
            n = d["id"]
            args = ["docker","exec","-e",f"PYTHONPATH={GATEWAY_DIR}/vici.zip",n,"python3",GATEWAY_DIR+"/observer.py",
                    "read","--directory",GATEWAY_DIR+"/events","--device",n]
            return cmd(args,must=False)

        def renew(d):
            cmd(["docker","exec",d["id"],"swanctl","--rekey","--child","protected"])

        def verify(d):
            for _ in range(65):
                obs = read(d)
                if obs.returncode == 0:
                    record = json.loads(obs.stdout)
                    if record["active"] and record["device"] == d["id"]:
                        return record
                time.sleep(.5)
            raise ValueError(f'{d["id"]} has no verified installation event: {obs.stderr[:200]}')

        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(install,gateways))
            site_a = [d for d in gateways if d.get("site") == "A"]
            if len(site_a) * 2 != len(gateways):
                raise ValueError("Cannot identify the initiating side of every registered pair")
            existing = list(pool.map(read, gateways))
            if any(r.returncode or not json.loads(r.stdout)["active"] for r in existing):
                list(pool.map(renew,site_a))
            verified = list(pool.map(verify,gateways))
    print(json.dumps({"gateways":len(verified),"active":sum(r["active"] for r in verified),
                      "contexts":len({(r["origin"],r["key_context"]) for r in verified}),
                      "wheel_sha256":VICI_SHA256,"observer_sha256":hashlib.sha256(payload["observer"].encode()).hexdigest()}))


def start(network, hostname, call):
    with tempfile.TemporaryDirectory() as temp:
        result = subprocess.run([sys.executable,"-m","pip","download","--disable-pip-version-check","--no-deps",
                                 "--only-binary=:all:","--dest",temp,"vici==5.9.11.post1"],capture_output=True)
        if result.returncode:
            raise RuntimeError("The pinned strongSwan Python package could not be retrieved")
        wheel = (Path(temp)/VICI_WHEEL).read_bytes()
    if hashlib.sha256(wheel).hexdigest() != VICI_SHA256:
        raise ValueError("VICI package digest differs")
    observer = Path(__file__).resolve().parents[4]/"scripts/construction/evidence/ike_key_context.py"
    raw = json.dumps({"network":network,"wheel":base64.b64encode(wheel).decode(),"observer":observer.read_text()}).encode()
    result = call(hostname, ["sudo","-n","python3","-c",Path(__file__).read_text()+"\nworker()"],data=raw,timeout=900)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors="replace")[-1200:])
    return json.loads(result.stdout)
