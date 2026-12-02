"""Run a read-only diagnosis and then a repair proposal for the same frozen network."""

from argparse import ArgumentParser
import hmac
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from run_snapshot_audits import audit_saved
from scale.design import CONTROLS, validate_case_observation, validate_control_shape, validate_health
from scale.observation_window import fingerprint, validate_window
from scale.panel import changed_first_rules, changed_rules, detector_input, first_filter_rules, rule_depth_third
from snapshot_inputs import put


def read(path):
    return json.loads(path.read_bytes())


def combined_observations(study, network, cases):
    folder = study / "combined" / network
    receipt = read(folder / "qualification.json")
    operator = (folder / "operator").resolve()
    required = {c["key"] for c in cases}
    if set(receipt["configured"]) != required or receipt["network"] != network:
        raise ValueError("A combined audit requires every registered configuration fault on the same network")
    before = operator / "confirmed-before-capture.json"
    after = operator / "during.json"
    for stage_file in (before, after):
        stage = read(stage_file)
        if (stage["network"] != network or stage["replica"] != receipt["replica"] or
                set(stage["observations"]) != required or
                len({i["file"] for i in stage["observations"].values()}) != len(required)):
            raise ValueError("The simultaneous measurements do not cover the same distinct faults and replica")
        for key, item in stage["observations"].items():
            path = (operator / item["file"]).resolve()
            if path.parent != operator or fingerprint(path) != item["sha256"]:
                raise ValueError("Invalid combined observation file")
            observation = read(path)
            if (observation["case"] != key or observation["replica"] != stage["replica"] or
                    observation["device"] != receipt["configured"][key]["device"] or
                    observation["configuration_observed"] is not True or
                    observation["effect"] not in {"observed","masked","unresolved"} or not observation["device_readings"]):
                raise ValueError("Each configuration requires its own device reading and observable effect status")
            if observation["effect"] == "masked" and (observation.get("masked_by") not in required - {key}
                                                       or not observation.get("reason")):
                raise ValueError("A masked effect must identify the other fault and explain the interference")
    if fingerprint(after) != receipt["during_sha256"]:
        raise ValueError("The combined post-capture confirmation changed")
    return receipt, before


def run(study, network, name, *, all_faults=False, view_revision=1):
    plan = read(study / "placement-plan.json")
    protocol = read(study / "protocol.json")
    sealed_source = protocol.get("blinding_source_sha256")
    if sealed_source and fingerprint(Path(__file__).with_name("blinding.py")) != sealed_source:
        raise ValueError("The audit transformation changed after its input format was sealed")
    if fingerprint(study / "placement-plan.json") != protocol["placement_sha256"]:
        raise ValueError("The study no longer matches its registered placements")
    prior = None
    if all_faults:
        if name != "combined":
            raise ValueError("Unexpected combined-condition identifier")
        receipt, prior = combined_observations(study, network, protocol["cases"])
        capture = study / "combined" / network / "capture"
        variant = receipt["control_variant"]
        after_hash = receipt["during_sha256"]
    elif name in CONTROLS:
        variant = name
        capture = study / "observations" / network / name
        validate_health(network, read(capture / "control-health.json"))
        after_hash = fingerprint(capture / "control-health.json")
    else:
        row = plan["cells"][network + "/" + name]
        entry = read(study / "single" / network / (name + ".json"))
        variant = row["control_variant"]
        if (entry["network"], entry["case"], entry["anchor"], entry["level"], entry["control_variant"]) != (
                network, name, row["anchor"], row["level"], variant):
            raise ValueError("The observation differs from the registered case")
        trial = Path(entry["trial"])
        capture = trial / "capture"
        if read(trial / "cell.json")["observed"] is not True:
            raise ValueError("The recorded configuration did not produce the intended change")
        validate_health(network, read(trial / "post-health.json"))
        operator = trial / "operator"
        location = (trial / entry["location_evidence"]).resolve()
        if location.parent != operator.resolve() or fingerprint(location) != entry["location_sha256"]:
            raise ValueError("Independent observation unavailable")
        validate_case_observation(name, row["anchor"], row["level"], location.read_bytes(), operator, capture / "snapshot/native")
        prior = (trial / entry["pre_capture_observation"]).resolve()
        if prior.parent != operator.resolve():
            raise ValueError("Missing pre-capture evidence")
        after_hash = entry["during_sha256"]
        native = capture / "snapshot/native"
        healthy = study / "observations" / network / variant / "snapshot/native"
        clean = read(healthy / "snapshot.json")
        changed = read(native / "snapshot.json")
        validate_control_shape(network,variant,clean,read(healthy/"spec.json"),healthy=True)
        validate_control_shape(network,variant,changed,read(native/"spec.json"),healthy=False)
        if changed_first_rules(first_filter_rules(clean),first_filter_rules(changed)):
            raise ValueError("The first firewall rule changed")
        difference = changed_rules(healthy,native,name,row["anchor"])
        if difference and rule_depth_third(difference["ranks"][0],difference["length"]) != row["rule_depth_third"]:
            raise ValueError("The actual firewall change differs from its registered position")
    if read(capture / "capture.json").get("control_variant") != variant:
        raise ValueError("Snapshot belongs to another control configuration")
    validate_window(capture, plan["background_plan_sha256"], after_hash, require_metadata=True,
                    require_variant=True, prior_observation=prior)
    seed = hmac.digest(bytes.fromhex(plan["seed"]), network.encode(), "sha256")
    _, blob = detector_input(capture / "snapshot", network, study, seed, protocol=protocol, variant=variant,
                             include_transport_context=view_revision >= 3,
                             remap_interface_ids=view_revision >= 5)
    identity = name + ':' + receipt['registration_sha256'] if all_faults else name
    if view_revision!=1:identity+=':view-'+str(view_revision)
    session = "session-" + hmac.digest(seed, identity.encode(), "sha256").hex()[:20]
    preflight = study / "preflight-sessions"
    if view_revision >= 4:
        preflight = preflight / ("view-" + str(view_revision))
    put(preflight / network / (name + ".json"), dict(
        opaque_id=session, bundle=blob, network=network, condition=name, capture=str(capture),audit_view_revision=view_revision))
    bundles = {"network": blob}
    execution = study / "trials" / session / "astra" / "execution.json"
    if execution.exists() and read(execution)["status"] == "timeout":
        if read(execution)["bundles"] != bundles:
            raise ValueError("The timed-out diagnosis used different inputs")
        return {"status": "timeout", "session": session, "repair": "No completed diagnosis"}
    status = audit_saved(session, "astra", bundles, study, require_device_output=True)
    if status == "timeout":
        return {"status": "timeout", "session": session, "repair": "No completed diagnosis"}
    if status != "completed":
        raise RuntimeError("No valid blinded diagnosis")
    repair = study / "trials" / session / "astra" / "repair" / "execution.json"
    if repair.exists() and read(repair)["status"] == "timeout":
        if read(repair)["bundles"] != bundles:
            raise ValueError("The timed-out repair used different inputs")
        return {"status": "completed", "session": session, "repair": "timeout"}
    repair_status = audit_saved(session, "astra", bundles, study, require_device_output=True, repair=True)
    if repair_status == "timeout":
        return {"status": "completed", "session": session, "repair": "timeout"}
    if repair_status != "completed":
        raise RuntimeError("No valid repair response")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("study", type=Path)
    parser.add_argument("network", choices=("Base", "10xLevels", "10xDevices", "10xLevels-Dense"))
    parser.add_argument("case")
    parser.add_argument("--combined", action="store_true")
    parser.add_argument("--view-revision", type=int, default=1)
    args = parser.parse_args()
    if args.view_revision < 1:
        parser.error("--view-revision must be positive")
    run(args.study.resolve(), args.network, args.case,
        all_faults=args.combined, view_revision=args.view_revision)
