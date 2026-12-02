"""Check frozen dense snapshots with their paired healthy inputs and retained logs."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json
import subprocess
import sys
import time

from scale.design import CONTROLS


def run(study, epoch, workers, external_control=None):
    study = study.resolve()
    plan = json.loads((study / "placement-plan.json").read_bytes())
    cases = {key.split("/", 1)[1]: value["control_variant"]
             for key, value in plan["cells"].items() if key.startswith("10xLevels-Dense/")}
    logs = study / "commands"
    jobs = {}

    def output(name):
        variant = name if name in CONTROLS else cases[name]
        base = study / ("lean-" + epoch) / variant
        return (base / "controls/10xLevels-Dense-frozen/verification.json" if name in CONTROLS
                else base / "single/10xLevels-Dense" / name / "verification.json")

    def completed(name):
        path = output(name)
        if not path.exists():
            return False
        result = json.loads(path.read_bytes())
        allowed = {"pass"} if name in CONTROLS else {"pass", "rejected", "inconclusive"}
        if any(row["status"] not in allowed for row in result.values()):
            raise ValueError("A snapshot needs repair before scoring: " + str(path))
        return True

    def command(name):
        log = logs / (str(time.time_ns()) + "-tdn-" + name + ".log")
        argv = [sys.executable, "-m", "scale.dense_study", "tdn", str(study), name, "--epoch", epoch]
        with log.open("xb") as stream:
            result = subprocess.run(argv, stdout=stream, stderr=subprocess.STDOUT)
        print(json.dumps({"name": name, "code": result.returncode, "log": str(log)}), flush=True)
        if result.returncode or not completed(name):
            raise RuntimeError("TDN check did not complete: " + str(log))

    with ThreadPoolExecutor(max_workers=workers) as pool:
        while True:
            for future in jobs.values():
                if future.done():
                    future.result()
            names = [*CONTROLS, *cases]
            if all(completed(name) for name in names):
                return
            active = sum(not future.done() for future in jobs.values())
            for name in names:
                if name in jobs or completed(name) or name == external_control:
                    continue
                if active >= workers:
                    break
                if name in CONTROLS:
                    ready = study / "observations/10xLevels-Dense" / name / "confirmation.json"
                else:
                    ready = study / "single/10xLevels-Dense" / (name + ".json")
                    if not completed(cases[name]):
                        continue
                if ready.exists():
                    jobs[name] = pool.submit(command, name)
                    active += 1
            time.sleep(10)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("study", type=Path)
    parser.add_argument("--epoch", required=True)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--external-control", choices=CONTROLS)
    args = parser.parse_args()
    run(args.study, args.epoch, args.workers, args.external_control)
