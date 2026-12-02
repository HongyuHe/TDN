"""Replay a corrected architecture checker while preserving every earlier result."""

from argparse import ArgumentParser
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import time

from architecture_cases import complete_proof_input
from measure import typecheck
from scale.dense_study import event


def refresh(study, epoch):
    study = study.resolve()
    protocol = json.loads((study / "protocol.json").read_bytes())
    os.environ["TDN_BENCHMARK_NATIVE_MANIFEST"] = protocol["native_manifest"]
    os.environ["TDN_BENCHMARK_LEAN_TIMEOUT"] = str(protocol["lean_process_timeout_seconds"])
    source = Path(__file__).resolve().parents[1] / "MscArchitectureChecks.lean"
    lines = source.read_text().splitlines()
    lines.insert(next(i for i, line in enumerate(lines) if line.startswith("load_network_records ")),
                 "set_option tdn.import.compactRecords true")
    expected = hashlib.sha256(("\n".join(lines) + "\n").encode()).hexdigest()
    for verification in sorted((study / ("lean-" + epoch)).glob("**/verification.json")):
        result = json.loads(verification.read_bytes())
        if result["architecture"].get("source_sha256") == expected:
            continue
        parts = verification.relative_to(study / ("lean-" + epoch)).parts
        variant, condition = parts[:2]
        if condition == "controls":
            network = parts[2].removesuffix("-frozen")
            capture = study / "observations" / network / variant
        elif condition == "single":
            network, name = parts[2:4]
            receipt = json.loads((study / "single" / network / (name + ".json")).read_bytes())
            capture = Path(receipt["trial"]) / "capture"
        elif condition == "combined":
            network = parts[2]
            capture = study / "combined" / network / "capture"
        else:
            raise ValueError("Unrecognized verification location")
        evidence = complete_proof_input(capture / "snapshot/native")
        archive = verification.parent / "previous-checks" / ("architecture-" + str(time.time_ns()))
        archive.parent.mkdir(exist_ok=True)
        (verification.parent / "architecture").rename(archive)
        (archive / "verification-before.json").write_bytes(verification.read_bytes())
        checked = typecheck(source, verification.parent / "architecture", evidence, set(source.read_text().splitlines()))
        allowed = {"pass"} if condition == "controls" else {"pass", "rejected"}
        if checked["status"] not in allowed:
            raise ValueError("The corrected checker did not finish: " + str(verification))
        result["architecture"] = {key: checked[key] for key in
                                  ("status", "typecheck_ns", "failed_obligations", "source_sha256", "evidence_sha256")}
        temporary = verification.with_suffix(".pending")
        temporary.write_text(json.dumps(result, indent=2) + "\n")
        temporary.replace(verification)
        summary = verification.parent / "summary.json"
        if summary.exists():
            rows = json.loads(summary.read_bytes())
            rows["architecture"] = result["architecture"]
            summary.write_text(json.dumps(rows, indent=2) + "\n")
        event(study, "architecture_replayed", verification=str(verification), archive=str(archive),
              source_sha256=checked["source_sha256"], result=checked["status"])
        print(json.dumps({"verification": str(verification), "status": checked["status"]}), flush=True)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("study", type=Path)
    parser.add_argument("--epoch", required=True)
    args = parser.parse_args()
    refresh(args.study, args.epoch)
