"""Apply the current Lean suite to an archived scaling study in a separate directory."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from scale.catalog import CASES
from scale.design import CONTROLS
from scale.observation_window import validate_window
from scale.profiles import NETWORKS
from scale.review import lean_verdict
from scale.verification import REGISTERED_PROOF_SUITES, read, verify
from snapshot_inputs import put


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def replay_measured(source, output, workers):
    report = read(source / "results.json")
    protocol = read(source / "study/protocol.json")
    placement = source / "study/placement-plan.json"
    if digest(placement) != protocol["placement_sha256"]:
        raise ValueError("The deployment policy differs from the registered study")
    plan = read(placement)
    rows = report["rows"]
    jobs = {(r["network"], r["case"]): r for r in rows}
    if len(jobs) != len(rows) or not all(r["comparison_complete"] for r in rows):
        raise ValueError("Expected unique, completed measurements")
    os.environ["TDN_BENCHMARK_LEAN_TIMEOUT"] = str(protocol["lean_process_timeout_seconds"])

    def run(row):
        name, key, variant = row["network"], row["case"], row["variant"]
        control = key in CONTROLS
        expected = key if control else plan["cells"][name + "/" + key]["control_variant"]
        if variant != expected or (name, variant) not in jobs:
            raise ValueError(f"Missing or incorrect matched control for {name}/{key}")
        files = row["files_relative_to_study"]
        capture = source / files["capture"]
        observation = capture / "control-health.json" if control else source / files["observation"]
        validate_window(capture, plan["background_plan_sha256"], digest(observation),
                        require_metadata=True, require_variant=True)
        snapshot = (capture / "snapshot").resolve()
        proof_root = output / name / variant
        controls = proof_root / "controls"
        matched = controls / (name + "-frozen")
        dest = matched if control else proof_root / "cases" / key
        if control:
            controls.mkdir(parents=True)
            frozen = proof_root / "raw/controls" / name
            frozen.mkdir(parents=True)
            (frozen / "snapshot").symlink_to(snapshot, target_is_directory=True)
            paths_file = name + "-approved-paths.json"
            original = (source / files["matched_control_result"]).parent.parent / paths_file
            (controls / paths_file).write_bytes(original.read_bytes())
        checks = verify(proof_root, name, snapshot, dest, control=control, control_variant=variant,
                        registered_policy=plan["deployment_policies"][name])
        if set(checks) != REGISTERED_PROOF_SUITES:
            raise ValueError(f"Incomplete set of checks for {name}/{key}")
        if control:
            errors = {k: v["status"] for k, v in checks.items() if v["status"] != "pass"}
            verdict, failures = ("needs_repair" if errors else "accepted"), {}
        else:
            verdict, failures, errors = lean_verdict(checks, read(matched / "verification.json"))
        result = dict(network=name, case=key, control_variant=variant, status=verdict,
                      failures=failures, errors=errors, seal_sha256=digest(capture / "observation-seal.json"),
                      verification=str((dest / "verification.json").relative_to(output)),
                      verification_sha256=digest(dest / "verification.json"),
                      typecheck_ns=sum(v["typecheck_ns"] or 0 for v in checks.values()))
        put(dest / "replay-result.json", result)
        print(name, key, verdict, failures, errors, flush=True)
        return result

    with ThreadPoolExecutor(max_workers=workers) as pool:
        controls = list(pool.map(run, [r for r in rows if r["case"] in CONTROLS]))
        put(output / "control-results.json", controls)
        if any(c["errors"] for c in controls):
            raise ValueError("A matched healthy control did not pass")
        faults = list(pool.map(run, [r for r in rows if r["case"] not in CONTROLS]))
    put(output / "results.json", dict(original_results_sha256=digest(source / "results.json"),
        placement_sha256=digest(placement), controls=controls, faults=faults))


def replay(source, output, workers=3):
    if output.exists() or output.resolve().is_relative_to(source.resolve()):
        raise ValueError("Choose a new directory outside the archived study")
    if (source / "study/placement-plan.json").is_file() and (source / "results.json").is_file():
        return replay_measured(source, output, workers)
    (output / "controls").mkdir(parents=True)
    os.environ.setdefault("TDN_BENCHMARK_LEAN_TIMEOUT", "1200")

    def run(job):
        name, key = job
        if key == "control":
            original = source / "raw/controls" / name
            target = output / "controls" / (name + "-frozen")
            registered = (
                source / "verified-tdn/controls" / (name + "-approved-paths.json")
            )
            put(output / "controls" / registered.name, read(registered))
            bundle = None
        else:
            cell = source / "measurements" / name / key
            original = cell / "capture"
            target = output / "measurements" / name / key / "tdn"
            receipt = read(cell / "cell.json")
            manifest = read(cell / "reader-input.json")
            bundle = manifest["bundle"]
            if (
                not receipt["observed"]
                or receipt["bundle"] != bundle
                or digest(source / "raw" / bundle) + ".json.gz" != bundle
            ):
                raise ValueError("Invalid original capture registration")
            for file in (
                "native/snapshot.json",
                "native/spec.json",
                "processing/observations.json",
            ):
                if (
                    digest(original / "snapshot" / file)
                    != manifest["source_hashes"][file]
                ):
                    raise ValueError("Snapshot differs from the blind reader input")
        checks = verify(
            output, name, original / "snapshot", target, control=key == "control"
        )
        if key == "control":
            rejected = []
            errors = {
                k: v["status"] for k, v in checks.items() if v["status"] != "pass"
            }
        else:
            clean = read(output / "controls" / (name + "-frozen") / "verification.json")
            _, failures, errors = lean_verdict(checks, clean)
            rejected = list(failures)
        print(name, key, "rejected", rejected, "errors", errors, flush=True)
        return dict(
            network=name,
            case=key,
            bundle=bundle,
            rejected=rejected,
            errors=errors,
            verification_sha256=digest(target / "verification.json"),
        )

    with ThreadPoolExecutor(max_workers=workers) as pool:
        controls = list(pool.map(run, [(n, "control") for n in NETWORKS]))
        put(output / "control-results.json", controls)
        if any(x["rejected"] or x["errors"] for x in controls):
            raise ValueError("A healthy control did not pass. See control-results.json")
        results = list(pool.map(run, [(n, c.key) for c in CASES for n in NETWORKS]))
    put(output / "results.json", results)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--workers", type=int, choices=range(1, 7), default=3)
    a = p.parse_args()
    replay(a.source.resolve(), a.output.resolve(), a.workers)
