"""Run each registered dense-network observation and retain independent detection records."""

from argparse import ArgumentParser
from datetime import datetime, timezone
import importlib
import hashlib
import json
import os
from pathlib import Path
import sys
import traceback

from scale.design import CONTROLS, control_profile, validate_control_shape
from scale.dense_runtime import run as dense_operation
from scale.observation_window import fingerprint
from scale.panel import BACKGROUND_PLAN, collect_control
from scale.snapshot_session import run as audit
from scale.verification import verify
from snapshot_inputs import put


COLLECTORS = {
    "inner-mode": "mode_trial", "outer-mode": "mode_trial",
    "outer-ipv4-options": "ipv4_option_trial",
    "inner-missing-red-route": "route_omission",
    "outer-peer-identity-mismatch": "outer_identity_trial",
    "firewall-esp-wrong-destination": "firewall_local_esp",
    "outer-eligible-deny": "allowed_ike_outage",
    "gray-authorized-ike-deny": "allowed_ike_outage",
}


def read(path):
    return json.loads(path.read_bytes())


def event(study, kind, **values):
    with (study / "events.jsonl").open("a") as stream:
        stream.write(json.dumps({"utc": datetime.now(timezone.utc).isoformat(), "event": kind, **values}) + "\n")


def capture_one(study, network, name):
    if name in CONTROLS:
        capture = study / "observations" / network / name
        if not (capture / "confirmation.json").exists():
            collect_control(study, network, name, capture, BACKGROUND_PLAN)
        native = capture / "snapshot/native"
        validate_control_shape(network, name, read(native / "snapshot.json"), read(native / "spec.json"), healthy=True)
        return {"network": network, "control": name, "capture": str(capture)}
    record = study / "single" / network / (name + ".json")
    if record.exists():
        return read(record)
    record.parent.mkdir(parents=True, exist_ok=True)
    module = importlib.import_module("scale." + COLLECTORS.get(name, "admin_faults"))
    result = module.collect(study, network, name, record.with_suffix(""))
    if result.get("status") == "no_registered_permit":
        raise ValueError("No effective denial at the registered firewall position")
    put(record, result)
    return result


def tdn(study, network, name, epoch):
    plan = read(study / "placement-plan.json")
    control = name in CONTROLS
    combined = name == "combined"
    if combined:
        from scale.snapshot_session import combined_observations
        receipt, _ = combined_observations(study, network, read(study / "protocol.json")["cases"])
        variant = receipt["control_variant"]
        capture = study / "combined" / network / "capture"
    else:
        variant = name if control else plan["cells"][network + "/" + name]["control_variant"]
        capture = study / "observations" / network / name if control else Path(read(study / "single" / network / (name + ".json"))["trial"]) / "capture"
    proof = study / ("lean-" + epoch) / variant
    if control:
        original = proof / "raw/controls" / network
        original.mkdir(parents=True, exist_ok=True)
        link = original / "snapshot"
        if not link.exists():
            link.symlink_to(capture / "snapshot", target_is_directory=True)
        if link.resolve() != (capture / "snapshot").resolve():
            raise ValueError("The control points to another snapshot")
        dest = proof / "controls" / (network + "-frozen")
        dest.parent.mkdir(parents=True, exist_ok=True)
    else:
        healthy = read(proof / "controls" / (network + "-frozen") / "verification.json")
        if any(r["status"] != "pass" for r in healthy.values()):
            raise ValueError("Repair the failed healthy control before comparing faulty snapshots")
        dest = proof / ("combined" if combined else "single") / network / name
    if (dest / "verification.json").is_file():
        return read(dest / "verification.json")
    if control and variant != "healthy-control":
        reuse_paths(study, network, variant, epoch)
    protocol = read(study / 'protocol.json')
    os.environ["TDN_BENCHMARK_LEAN_TIMEOUT"] = str(protocol["lean_process_timeout_seconds"])
    if protocol.get('native_manifest'):
        os.environ['TDN_BENCHMARK_NATIVE_MANIFEST'] = protocol['native_manifest']
    return verify(proof, network, capture / "snapshot", dest, control=control,
                  control_variant=variant, catalogue_revision=2,
                  registered_policy=plan["deployment_policies"][network])


def reuse_paths(study, network, variant, epoch):
    base = study / ("lean-" + epoch)
    source = base / "healthy-control/controls" / (network + "-approved-paths.json")
    checks = base / "healthy-control/controls" / (network + "-frozen") / "verification.json"
    target = base / variant / "controls" / source.name
    if target.exists() or not source.exists() or not checks.exists():
        return
    if any(row["status"] != "pass" for row in read(checks).values()):
        raise ValueError("Path witnesses must come from a passing healthy control")
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_suffix(".pending-" + str(os.getpid()))
    temporary.write_bytes(source.read_bytes())
    try:
        os.link(temporary, target)
    finally:
        temporary.unlink()
    event(study, "reused_path_candidates", network=network, variant=variant, epoch=epoch,
          source=str(source), target=str(target), sha256=hashlib.sha256(target.read_bytes()).hexdigest(),
          qualification="The delivery checker replays every supplied path against this control's own imported state.")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("capture", "audit", "tdn", "control"))
    parser.add_argument("study", type=Path)
    parser.add_argument("name")
    parser.add_argument("--network", default="10xLevels-Dense")
    parser.add_argument("--epoch", default="v1")
    args = parser.parse_args()
    study = args.study.resolve()
    event(study, "start", action=args.action, network=args.network, name=args.name, epoch=args.epoch)
    try:
        if args.action == "capture":
            result = capture_one(study, args.network, args.name)
        elif args.action == "audit":
            protocol = read(study / "protocol.json")
            if fingerprint(Path(__file__).resolve().parents[1] / 'snapshot_reader.py') != protocol['reader_source_sha256']:
                raise ValueError('The registered snapshot query service changed')
            revision = protocol.get("final_audit_view_revision", 4)
            result = audit(study, args.network, args.name, all_faults=args.name == "combined", view_revision=revision)
        elif args.action == "tdn":
            result = tdn(study, args.network, args.name, args.epoch)
        else:
            if args.network != "10xLevels-Dense":
                raise ValueError("Use the registered original topology provisioning for this network")
            output = study / "control-changes" / (str(os.getpid()) + "-" + args.name + ".jsonl")
            dense_operation("control", output, variant=args.name)
            result = {"receipt": str(output)}
    except BaseException:
        event(study, "failed", action=args.action, network=args.network, name=args.name, traceback=traceback.format_exc())
        raise
    event(study, "finished", action=args.action, network=args.network, name=args.name, epoch=args.epoch)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
