"""Print a compact status of the serial CloudLab measurement queue."""

from argparse import ArgumentParser
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import time


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('study', type=Path)
    args = parser.parse_args()
    root = args.study
    results = [json.loads(p.read_bytes()) for p in (root/'measured').glob('*/case.json')]
    events = [json.loads(line) for line in (root/'events.jsonl').read_text().splitlines()]
    active = next((e for e in reversed(events) if e['event']=='case_begin'), None)
    done = {r['id'] for r in results}
    output = dict(utc=datetime.now(timezone.utc).isoformat(),
                  violations=sum(not r['control'] for r in results),
                  controls=sum(r['control'] for r in results),
                  by_topology=dict(Counter(r['network'] for r in results if not r['control'])),
                  errors=[r['id'] for r in results if not r['complete'] or r['control'] and r['verdict']!='pass'])
    if active and active['id'] not in done:
        output['active'] = active['id']
        path = root/'measured'/active['id']/'progress.log'
        if path.exists() and path.read_text().splitlines():
            check, stage, stamp = path.read_text().splitlines()[-1].split()
            output.update(check=check, stage=stage, seconds_in_stage=round((time.monotonic_ns()-int(stamp))/1e9,1))
    print(json.dumps(output))


if __name__ == '__main__':
    main()
