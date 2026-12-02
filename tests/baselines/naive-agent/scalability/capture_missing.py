"""Capture the seven additional violations on the existing 10xDevices emulation."""

from argparse import ArgumentParser
from dataclasses import asdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import sys

BENCH = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BENCH))
from scale import hard_design, hard_control, hard_study
from scale.design import deployment_policy, topology_digest


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + '\n')


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('study', type=Path)
    args = parser.parse_args()
    study = args.study.resolve() / 'missing-devices'
    network = '10xDevices'
    if not (study / 'protocol.json').exists():
        os.environ['TDN_BENCHMARK_PROFILE_DIR'] = str(BENCH / 'runs/20261130T021551Z-sandbox-seven/profiles')
        p = hard_design.profile(network)
        policy = dict(p.get('baseline_service_policy') or deployment_policy(p['topology']))
        diagnostics = BENCH / 'runs/20261130T021551Z-sandbox-seven/preparation' / (network + '-diagnostics-install.json')
        if diagnostics.exists():
            policy['approved_diagnostic_permissions'] = json.loads(diagnostics.read_text())['permissions']
        seed = secrets.token_bytes(32)
        rows = hard_design.placements(network, p, seed)
        write(study / 'profiles' / (network + '.json'), p)
        write(study / 'placement-plan.json', dict(seed=seed.hex(),
              cells={network + '/' + k: v for k, v in rows.items()},
              deployment_policies={network: policy},
              controls={network: {'healthy-control': topology_digest(p['topology'])}}))
        receipt = hard_control.install(p)
        write(study / 'control-installation.json', receipt)
        write(study / 'protocol.json', dict(catalogue_revision=2,
              cases=[asdict(c) for c in hard_design.CASES], networks=[network],
              created_utc=datetime.now(timezone.utc).isoformat(),
              purpose='Supply the seven missing 10xDevices snapshots for the TDN-only scalability benchmark',
              detector_invoked=False, independent_before_during_after_required=True))
    os.environ['TDN_BENCHMARK_PROFILE_DIR'] = str(study / 'profiles')
    print('Capturing healthy 10xDevices control', flush=True)
    hard_study.capture_control(study, network)
    for case in hard_design.CASES:
        print('Capturing ' + case.key, flush=True)
        receipt = hard_study.collect_one(study, network, case.key)
        print(json.dumps(receipt), flush=True)


if __name__ == '__main__':
    main()
