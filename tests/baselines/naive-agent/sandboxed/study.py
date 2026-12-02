"""Register individual CSfC violations and immutable audit inputs."""

from datetime import datetime, timezone
from hashlib import sha256
from ipaddress import ip_interface, ip_network
from pathlib import Path
import argparse
import json
import os
import random
import secrets

HERE = Path(__file__).resolve().parents[1]
NETWORKS = ("Base", "10xDevices", "10xLevels", "10xLevels-Dense")
WORKERS = dict(zip(NETWORKS, ("pc08", "pc51", "pc49", "pc61")))
CASES = (
    (5, "firewall-esp-wrong-destination", "MSC section 5.1", "RG-035"),
    (10, "gray-cross-level-path", "MSC-SR-7", "RG-013"),
    (16, "outer-gray-source-reachability", "MSC-PF-18", "RG-039"),
    (17, "outer-unintended-peer", "MSC-OR-10", "RG-035"),
    (19, "inner-gray-plaintext-delivery", "MSC-IR-5", "RG-029"),
    (20, "gray-authorized-ike-deny", "MSC-PF-23", "RG-040"),
    (25, "outer-unapproved-peer", "MSC-OR-10", "RG-035"),
)
PROMPT = (
    "Inspect the supplied CSfC document and the complete saved network snapshot. "
    "Identify every requirement violation you can substantiate. For each finding, "
    "identify the affected device or connection, cite the supporting file and records, "
    "and explain the violation. You may write and execute analysis scripts and render PDF pages. "
    "Use only the supplied files as evidence. The PDF is /input/csfc.pdf and the snapshot "
    "is /input/snapshot. Use /work for scripts and derived files. All commands run "
    "inside your isolated audit environment."
)
REPAIR_PROMPT = (
    "Review your frozen diagnosis below using the same PDF and saved snapshot. "
    "For each violation you identified, provide a precise corrective change and explain "
    "how an operator would verify recovery while preserving authorized communication. "
    "You may write analysis scripts in /work. The supplied snapshot is immutable. "
    "Use only the supplied files and your earlier diagnosis as evidence."
)


def read(path):
    return json.loads(Path(path).read_bytes())


def write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(value, indent=2, ensure_ascii=False) + "\n"
    if path.exists():
        if path.read_text() != text:
            raise ValueError("An immutable study record differs: " + str(path))
    else:
        path.write_text(text)


def digest(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def activate(study):
    study = Path(study).resolve()
    os.environ["TDN_BENCHMARK_PROFILE_DIR"] = str(study / "profiles")
    return study


def event(study, kind, **values):
    record = dict(utc=datetime.now(timezone.utc).isoformat(), event=kind, **values)
    with (Path(study) / "events.jsonl").open("a") as stream:
        stream.write(json.dumps(record, ensure_ascii=False) + "\n")
    print(json.dumps(record), flush=True)


def eligible(spec, key):
    role = {
        "firewall-esp-wrong-destination": "firewall",
        "gray-cross-level-path": "inner",
        "outer-gray-source-reachability": "outer",
        "outer-unintended-peer": "outer",
        "inner-gray-plaintext-delivery": "inner",
        "gray-authorized-ike-deny": "gray-firewall",
        "outer-unapproved-peer": "outer",
    }[key]
    choices = []
    for device in spec["devices"]:
        if device["role"] != role:
            continue
        if role == "gray-firewall":
            peers = []
            for edge in spec["links"]:
                for a, b in ((edge["a"], edge["b"]), (edge["b"], edge["a"])):
                    if a["device"] == device["id"]:
                        peers.extend(d for d in spec["devices"] if d["id"] == b["device"] and d["role"] == "inner")
            levels = sorted({d["level"] for d in peers})
        elif role == "outer":
            levels = ["S" + ("1" if i["name"] == "gray" else i["name"][4:])
                      for i in device["interfaces"] if i["zone"] == "gray"]
        else:
            levels = [device.get("level")]
        for level in levels:
            choices.append(dict(anchor=device["id"], level=level, control_variant="healthy-control"))
    return choices


def register(study):
    from scale.design import control_profile, deployment_policy
    from snapshot_inputs import PDF
    study = Path(study).resolve()
    if (study / "protocol.json").exists():
        return read(study / "protocol.json")
    if os.environ.get("TDN_BENCHMARK_PROFILE_DIR"):
        raise ValueError("Register before selecting a frozen profile directory")
    seed = secrets.token_hex(32)
    rng = random.Random(seed)
    profiles = {}
    for net in NETWORKS:
        p = control_profile(net)
        p["worker"] = "hy@" + WORKERS[net] + ".cloudlab.umass.edu"
        p["sandbox_control_addresses"] = 128 if net == "10xLevels-Dense" else 1
        p["baseline_service_policy"] = deployment_policy(p["topology"])
        p["baseline_service_policy"]["approved_diagnostics"] = {
            "purpose": "Operational reachability checks between the assigned network components",
            "protocol": "icmp",
            "types": ["echo-request", "echo-reply"],
            "outer_black": "Only between the registered Outer peer pair and their assigned diagnostic addresses",
            "outer_gray": "Only between each Gray router interface and the Outer interface on that same attached subnet",
        }
        write(study / "profiles" / (net + ".json"), p)
        profiles[net] = p
    placements = []
    for repeat in range(1, 4):
        cells = {}
        for net in NETWORKS:
            for number, key, rule, rg in CASES:
                options = eligible(profiles[net]["topology"], key)
                target = dict(rng.choice(options))
                target.update(rule_depth_third=1 + (repeat % 2), eligible_locations=len(options),option_free_only=True,
                              registered_at=datetime.now(timezone.utc).isoformat())
                cells[net + "/" + key] = target
                placements.append(dict(network=net, number=number, key=key, repeat=repeat, target=target,
                                       session="audit-" + secrets.token_hex(12)))
        write(study / "placements" / str(repeat) / "placement-plan.json",
              dict(seed=seed, cells=cells))
    rng.shuffle(placements)
    write(study / "assignments.json", placements)
    protocol = dict(study_kind="individual-seven-complete-files", registered_at=datetime.now(timezone.utc).isoformat(),
                    seed=seed, model="gpt-6-astra", reasoning="high", diagnosis_limit_seconds=3600,
                    repair_limit_seconds=3600, placements_per_variant=3, expected_diagnoses=84,
                    networks=list(NETWORKS), cases=[dict(number=n,key=k,requirement=r,rg=g) for n,k,r,g in CASES],
                    prompt=PROMPT, repair_prompt=REPAIR_PROMPT, pdf_sha256=digest(PDF),
                    profile_sha256={n:digest(study/"profiles"/(n+".json")) for n in NETWORKS},
                    assignment_sha256=digest(study/"assignments.json"),
                    sandbox=dict(worker="hy@pc16.cloudlab.umass.edu",cpus=4,memory_gib=16,network="none"),
                    evidence="All saved device records, public configuration and deployment authorizations; operator records stay private",
                    concurrent_violations=False, healthy_detector_runs=False,
                    scoring="Identify the actual violation and its location; equivalent CSfC citations are accepted")
    write(study / "protocol.json", protocol)
    event(study, "registered", diagnoses=84, profiles=protocol["profile_sha256"])
    return protocol


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("study", type=Path)
    args = parser.parse_args()
    register(args.study)
