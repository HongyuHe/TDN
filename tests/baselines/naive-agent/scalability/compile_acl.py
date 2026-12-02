"""Add checked ACL diagrams to an immutable prepared scalability panel."""

from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
import sys
import time

BENCH = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BENCH))
from scale.acl_decision_diagram import compile_policy


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True) + '\n')


def prepare(original, destination):
    source = BENCH / 'ServicePolicyChecks.lean'
    lines = source.read_text().splitlines()
    first = next(i for i, line in enumerate(lines) if line.startswith('load_network_records '))
    lines.insert(first, 'set_option tdn.import.compactRecords true')
    records = sorted((original / 'prepared-cases').glob('*.json'),
                     key=lambda path: ('Dense' not in path.name, not path.name.startswith('control-'), path.name))
    for metadata in records:
        case = json.loads(metadata.read_bytes())
        previous = original / 'prepared' / case['id']
        output = destination / 'prepared' / case['id']
        if (destination / 'prepared-cases' / metadata.name).exists():
            continue
        if output.exists():
            archived = destination / 'interrupted' / (case['id'] + '-' + str(time.time_ns()))
            archived.parent.mkdir(parents=True, exist_ok=True)
            output.rename(archived)
        output.mkdir(parents=True, exist_ok=True)
        for program in sorted(previous.glob('*/prepared.json')):
            spec = json.loads(program.read_bytes())
            evidence_path = program.parent / 'evidence.json'
            assert digest(evidence_path) == spec['evidence_sha256']
            assert digest(program.parent / spec['source']) == spec['source_sha256']
            target = output / program.parent.name
            if program.parent.name != 'service-policy':
                target.symlink_to(program.parent.resolve(), target_is_directory=True)
                continue
            target.mkdir(exist_ok=True)
            evidence = json.loads(evidence_path.read_bytes())
            compiled, stats = compile_policy(evidence)
            assert {key: compiled[key] for key in evidence} == evidence
            (target / source.name).write_text('\n'.join(lines) + '\n')
            write(target / 'evidence.json', compiled)
            write(target / 'compilation.json', dict(stats, original_evidence_sha256=digest(evidence_path),
                                                  original_source_sha256=spec['source_sha256']))
            write(target / 'prepared.json', dict(spec, source=source.name,
                  source_sha256=digest(target / source.name), evidence_sha256=digest(target / 'evidence.json'),
                  expected_lines=sorted(set(lines))))
        write(destination / 'prepared-cases' / metadata.name, case)
        print(json.dumps(dict(id=case['id'], **stats)), flush=True)


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('original', type=Path)
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    prepare(args.original.resolve(), args.destination.resolve())
