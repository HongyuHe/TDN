"""Complete one uniformly blinded audit and repair proposal for every dense capture."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from scale.design import CONTROLS


def run(study, workers=3, wait_pid=None, include_combined=False):
    study = study.resolve()
    if wait_pid:
        while True:
            try:
                os.kill(wait_pid, 0)
            except ProcessLookupError:
                break
            time.sleep(10)
    protocol = json.loads((study / "protocol.json").read_bytes())
    revision = protocol["final_audit_view_revision"]
    cases = [row["key"] for row in protocol["cases"]]
    names = [*CONTROLS, *cases, *(["combined"] if include_combined else [])]
    jobs = {}

    def complete(name):
        p = study / "preflight-sessions" / ("view-" + str(revision)) / "10xLevels-Dense" / (name + ".json")
        if not p.exists():
            return False
        receipt = json.loads(p.read_bytes())
        folder = study / "trials" / receipt["opaque_id"] / "astra"
        detection = folder / "execution.json"
        repair = folder / "repair/execution.json"
        if not detection.exists():
            return False
        record = json.loads(detection.read_bytes())
        if record["bundles"] != {"network": receipt["bundle"]}:
            raise ValueError("A completed audit names a different snapshot")
        if record["status"] == "timeout":
            return True
        return record["status"] == "completed" and repair.exists() and json.loads(repair.read_bytes())["status"] in {"completed", "timeout"}

    def ready(name):
        if name in CONTROLS:
            return (study / "observations/10xLevels-Dense" / name / "confirmation.json").exists()
        if name == "combined":
            return (study / "combined/10xLevels-Dense/healthy-after.json").exists()
        return (study / "single/10xLevels-Dense" / (name + ".json")).exists()

    def command(name):
        log = study / "commands" / (str(time.time_ns()) + "-audit-view-" + str(revision) + "-" + name + ".log")
        with log.open("xb") as stream:
            result = subprocess.run([sys.executable, "-m", "scale.dense_study", "audit", str(study), name],
                                    stdout=stream, stderr=subprocess.STDOUT)
        print(json.dumps({"name": name, "view_revision": revision, "code": result.returncode, "log": str(log)}), flush=True)
        if result.returncode or not complete(name):
            raise RuntimeError("An audit needs attention: " + str(log))

    with ThreadPoolExecutor(max_workers=workers) as pool:
        while True:
            for future in jobs.values():
                if future.done():
                    future.result()
            if all(complete(name) for name in names):
                return
            active = sum(not future.done() for future in jobs.values())
            for name in names:
                if active >= workers:
                    break
                if name not in jobs and not complete(name) and ready(name):
                    jobs[name] = pool.submit(command, name)
                    active += 1
            time.sleep(10)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("study", type=Path)
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--wait-pid", type=int)
    parser.add_argument("--include-combined", action="store_true")
    args = parser.parse_args()
    run(args.study, args.workers, args.wait_pid, args.include_combined)
