"""Execute the registered dense comparison while retaining each completed observation."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json
import subprocess
import sys
import time

from scale.design import CONTROLS


def run(study, epoch, only=None, defer_tdn=False, defer_audits=False):
    study = study.resolve()
    plan = json.loads((study / "placement-plan.json").read_bytes())
    records = study / "commands"
    records.mkdir(exist_ok=True)

    def command(action, name):
        if action == 'audit':
            revision = json.loads((study/'protocol.json').read_bytes()).get('final_audit_view_revision', 4)
            receipts = list((study/'preflight-sessions').glob('**/'+name+'.json'))
            for receipt in receipts:
                row = json.loads(receipt.read_bytes())
                if row.get('audit_view_revision') != revision or row.get('network') != '10xLevels-Dense':
                    continue
                directory = study/'trials'/row['opaque_id']/'astra'
                detection = directory/'execution.json'
                repair = directory/'repair/execution.json'
                if not detection.exists():
                    continue
                result = json.loads(detection.read_bytes())
                if result['bundles'] != {'network': row['bundle']}:
                    raise ValueError('The saved audit used another snapshot')
                finished = result['status'] == 'timeout' or (result['status'] == 'completed' and repair.exists()
                    and json.loads(repair.read_bytes())['status'] in {'completed','timeout'})
                if finished:
                    print(json.dumps({'action':action,'name':name,'status':'reused_completed_record',
                                      'execution':str(detection)}),flush=True)
                    return
        log = records / (str(time.time_ns()) + "-" + action + "-" + name + ".log")
        argv = [sys.executable, "-m", "scale.dense_study", action, str(study), name, "--epoch", epoch]
        with log.open("xb") as output:
            result = subprocess.run(argv, stdout=output, stderr=subprocess.STDOUT)
        print(json.dumps({"action": action, "name": name, "code": result.returncode, "log": str(log)}), flush=True)
        if result.returncode:
            raise RuntimeError(str(log))

    pending = []
    with ThreadPoolExecutor(max_workers=3) as audits, ThreadPoolExecutor(max_workers=1) as proofs:
        for variant in CONTROLS:
            command("control", variant)
            command("capture", variant)
            if not defer_tdn:
                command("tdn", variant)
                verdicts = json.loads((study / ("lean-" + epoch) / variant / "controls/10xLevels-Dense-frozen/verification.json").read_bytes())
                if any(value["status"] != "pass" for value in verdicts.values()):
                    raise ValueError("A healthy-control proof failed: " + variant)
            if not defer_audits:
                pending.append(audits.submit(command, "audit", variant))
            cases = [key.split("/", 1)[1] for key, value in plan["cells"].items()
                     if key.startswith("10xLevels-Dense/") and value["control_variant"] == variant
                     and (only is None or key.split("/", 1)[1] in only)]
            for name in cases:
                for completed in pending:
                    if completed.done():
                        completed.result()
                command("capture", name)
                if not defer_audits:
                    pending.append(audits.submit(command, "audit", name))
                if not defer_tdn:
                    pending.append(proofs.submit(command, "tdn", name))
        for finished in pending:
            finished.result()
    command("control", CONTROLS[0])


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("study", type=Path)
    parser.add_argument("--epoch", default="v1")
    parser.add_argument("--only", nargs="+")
    parser.add_argument("--defer-tdn", action="store_true")
    parser.add_argument("--defer-audits", action="store_true")
    args = parser.parse_args()
    run(args.study, args.epoch, args.only, args.defer_tdn, args.defer_audits)
