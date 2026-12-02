"""Check completeness, timing boundaries, input identity, and serial execution."""

from argparse import ArgumentParser
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path

NETWORKS = ('Base', '10xDevices', '10xLevels', '10xLevels-Dense')


def read(path):
    return json.loads(path.read_bytes())


def validate(study, epoch):
    records = [read(p) for p in (study / epoch).glob('*/case.json')]
    cases = [r for r in records if not r['control']]
    controls = [r for r in records if r['control']]
    expected = {(n, i) for n in NETWORKS for i in range(1, 28)}
    assert len(cases) == len(expected) == 108
    assert {(r['network'], r['number']) for r in cases} == expected
    assert len({r['id'] for r in records}) == len(records)
    assert len(controls) == 16 and all(r['verdict'] == 'pass' for r in controls)
    native_hashes, manifest_hashes, suites = set(), set(), None
    source_hashes = {}
    for case in records:
        assert case['complete'] and case['bundled'] and case['affinity'] == [2], case['id']
        assert len(case['suites']) == 12
        keys = set(case['suites'])
        if suites is None:
            suites = keys
        assert keys == suites
        assert abs(case['verification_seconds'] - sum(r['typecheck_ns'] / 1e9 for r in case['suites'].values())) < 1e-8
        assert 0 < case['verification_seconds'] <= case['process_seconds']
        folder = study / epoch / case['id']
        bundle = read(folder / 'bundle.json')
        assert not bundle['unassigned_errors']
        assert '-j1' in bundle['command'] and '-DElab.async=false' in bundle['command']
        assert sha256((folder / 'SnapshotVerification.lean').read_bytes()).hexdigest() == bundle['source_sha256']
        prepared = study / 'prepared' / case['id']
        for name, result in case['suites'].items():
            assert result['status'] in ('pass', 'rejected', 'inconclusive'), (case['id'], name)
            assert result['typecheck_ns'] > 0
            spec = read(prepared / name / 'prepared.json')
            for filename, field in (('evidence.json', 'evidence_sha256'), (spec['source'], 'source_sha256')):
                digest = sha256((prepared / name / filename).read_bytes()).hexdigest()
                assert digest == result[field] == spec[field], (case['id'], name, filename)
            native_hashes.add(result['native_runtime']['library_sha256'])
            manifest_hashes.add(result['native_runtime']['manifest_sha256'])
            source_hashes.setdefault(name, set()).add(result['source_sha256'])
        metadata = read(study / 'prepared-cases' / (case['id'] + '.json'))
        snapshot = Path(metadata['snapshot']) / 'native/snapshot.json'
        assert sha256(snapshot.read_bytes()).hexdigest() == metadata['metrics']['snapshot_sha256'], case['id']
        if not case['control']:
            control = 'control-' + Path(metadata['origin']).name + '-' + case['network'] + '-' + metadata['control_variant']
            healthy = next(r for r in controls if r['id'] == control)
            assert datetime.fromisoformat(healthy['ended_utc']) <= datetime.fromisoformat(case['started_utc'])
    assert len(native_hashes) == len(manifest_hashes) == 1
    assert all(len(values) == 1 for values in source_hashes.values())
    ordered = sorted(records, key=lambda c: c['started_utc'])
    for previous, current in zip(ordered, ordered[1:]):
        assert datetime.fromisoformat(previous['ended_utc']) <= datetime.fromisoformat(current['started_utc']), (previous['id'], current['id'])
    result = dict(utc=datetime.now(timezone.utc).isoformat(), status='pass',
                  violations=len(cases), healthy_inputs=len(controls),
                  cases_per_topology=dict(Counter(r['network'] for r in cases)),
                  verdicts=dict(Counter(r['verdict'] for r in cases)),
                  complete_check_groups=len(cases) * len(suites),
                  native_library_sha256=next(iter(native_hashes)),
                  native_manifest_sha256=next(iter(manifest_hashes)),
                  input_and_program_hashes_checked=True, serial_intervals_checked=True,
                  raw_snapshot_hashes_checked=True,
                  matched_healthy_inputs_passed_first=True, cpu_affinity=[2])
    (study / 'final-validation.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('study', type=Path)
    parser.add_argument('--epoch', default='measured')
    args = parser.parse_args()
    print(json.dumps(validate(args.study.resolve(), args.epoch), indent=2))
