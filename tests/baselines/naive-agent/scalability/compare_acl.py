"""Check paired ACL replay verdicts and summarize verification and preparation costs."""

from argparse import ArgumentParser
from collections import Counter
import csv
from hashlib import sha256
import json
from pathlib import Path
import re
from statistics import median


def read(path):
    return json.loads(path.read_bytes())


def names(result):
    def declaration(line):
        match = re.match(r'(?:lemma|theorem)\s+([^ :]+)', line)
        return match.group(1) if match else line
    return sorted(declaration(line) for line in result['failed_obligations'])


def compare(original, updated, output):
    output.mkdir(parents=True, exist_ok=True)
    records = []
    for old_path in sorted((original / 'measured').glob('*/case.json')):
        old = read(old_path)
        new_path = updated / 'measured' / old['id'] / 'case.json'
        if not new_path.exists():
            raise ValueError('Missing updated verification: ' + old['id'])
        new = read(new_path)
        assert old['complete'] and new['complete'], old['id']
        assert old['verdict'] == new['verdict'], old['id']
        assert old['metrics'] == new['metrics'], old['id']
        assert set(old['suites']) == set(new['suites']), old['id']
        before = original / 'prepared' / old['id'] / 'service-policy'
        after = updated / 'prepared' / old['id'] / 'service-policy'
        old_data, new_data = read(before / 'evidence.json'), read(after / 'evidence.json')
        assert {key: new_data[key] for key in old_data} == old_data, old['id']
        for suite, old_result in old['suites'].items():
            new_result = new['suites'][suite]
            assert old_result['status'] == new_result['status'], (old['id'], suite)
            assert names(old_result) == names(new_result), (old['id'], suite)
            if suite != 'service-policy':
                for key in ('source_sha256', 'evidence_sha256'):
                    assert old_result[key] == new_result[key], (old['id'], suite, key)
        compilation = read(after / 'compilation.json')
        assert compilation['original_evidence_sha256'] == sha256((before / 'evidence.json').read_bytes()).hexdigest()
        records.append(dict(id=old['id'], network=old['network'], control=old['control'],
                            verdict=new['verdict'],
                            old_acl_seconds=old['suites']['service-policy']['typecheck_ns']/1e9,
                            new_acl_seconds=new['suites']['service-policy']['typecheck_ns']/1e9,
                            old_verification_seconds=old['verification_seconds'],
                            new_verification_seconds=new['verification_seconds'],
                            old_process_seconds=old['process_seconds'],
                            new_process_seconds=new['process_seconds'],
                            compilation_seconds=compilation['seconds'], nodes=compilation['nodes'],
                            queries=compilation['queries'], chains=compilation['chains']))
    cases = [row for row in records if not row['control']]
    controls = [row for row in records if row['control']]
    assert len(cases) == 108 and len(controls) == 16
    assert all(row['verdict'] == 'pass' for row in controls)
    summary = dict(violations=len(cases), controls=len(controls),
                   verdicts=dict(Counter(row['verdict'] for row in cases)),
                   all_clause_verdicts_equal=True, original_policy_inputs_equal=True,
                   unchanged_groups_have_identical_inputs_and_programs=True, topologies={})
    for network in ('Base', '10xDevices', '10xLevels', '10xLevels-Dense'):
        subset = [row for row in cases if row['network'] == network]
        summary['topologies'][network] = {
            key: median(row[key] for row in subset)
            for key in records[0] if key.endswith('_seconds')}
        summary['topologies'][network].update(
            cases=len(subset),
            median_acl_speedup=median(row['old_acl_seconds']/row['new_acl_seconds'] for row in subset),
            median_total_speedup=median(row['old_verification_seconds']/row['new_verification_seconds'] for row in subset))
    with (output / 'paired-times.csv').open('w') as stream:
        writer=csv.DictWriter(stream, fieldnames=list(records[0]))
        writer.writeheader()
        writer.writerows(records)
    (output / 'comparison.json').write_text(json.dumps(summary, indent=2)+'\n')
    return summary


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('original', type=Path)
    parser.add_argument('updated', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(args.original.resolve(), args.updated.resolve(), args.output.resolve()), indent=2))
