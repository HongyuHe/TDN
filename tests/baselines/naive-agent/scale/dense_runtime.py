"""Run the dense deployment's installation and measured traffic checks."""

from argparse import ArgumentParser
import json
from pathlib import Path

from scale.design import control_profile
from supervisor_transport import call


def run(action, output, every_address=False, variant="healthy-control", retry_file=None, registered_profile=None):
    profile = registered_profile or control_profile("10xLevels-Dense", variant)
    from cohort import registered_profile as permitted
    if not permitted(profile):
        raise ValueError("Unregistered dense profile")
    request = {"spec": profile["topology"], "action": action, "every_address": every_address,
               "rotations": profile["filter_rotations"], "variant": variant}
    if retry_file is not None:
        rows = [json.loads(line) for line in retry_file.read_text().splitlines()]
        request["probe_jobs"] = [[r["source_device"], r["source"], r["destination"], r["child"]]
                                 for r in rows if not r["delivered"]]
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("xb") as stream:
        result = call(profile["worker"], ["sudo", "-n", "python3", "-c",
                      Path(__file__).with_name("control_filters.py").read_text() + "\n" + Path(__file__).with_name("dense_worker.py").read_text()],
                      data=json.dumps(request).encode(), timeout=5400, stream=stream)
    output.with_suffix(".stderr").write_bytes(result.stderr)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors="replace")[-1800:])


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("install", "initiate", "health", "control", "inventory", "repair", "renew"))
    parser.add_argument("output", type=Path)
    parser.add_argument("--every-address", action="store_true")
    parser.add_argument("--variant", default="healthy-control")
    parser.add_argument("--retry-file", type=Path)
    args = parser.parse_args()
    run(args.action, args.output, args.every_address, args.variant, args.retry_file)
