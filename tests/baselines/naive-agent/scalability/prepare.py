"""Prepare identical TDN checks and provenance for remote serial measurements."""

from argparse import ArgumentParser
from datetime import datetime, timezone
from hashlib import sha256
import fcntl
import json
from pathlib import Path
import shutil
import sys
import time

BENCH = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BENCH))
import measure


def read(path):
    return json.loads(path.read_bytes())


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + '\n')


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def prepare_check(source, directory, evidence, expected_lines):
    directory.mkdir(parents=True, exist_ok=False)
    lines = source.read_text().splitlines()
    first = next((i for i, line in enumerate(lines) if line.startswith('load_network_records ')), None)
    if first is not None and 'set_option tdn.import.compactRecords true' not in lines:
        lines.insert(first, 'set_option tdn.import.compactRecords true')
    target = directory / source.name
    target.write_text('\n'.join(lines) + '\n')
    (directory / 'evidence.json').write_text(json.dumps(evidence, sort_keys=True) + '\n')
    result = dict(status='prepared', typecheck_ns=None, failed_obligations=[],
                  source_sha256=digest(target), evidence_sha256=digest(directory / 'evidence.json'),
                  source=target.name, expected_lines=sorted(expected_lines))
    write(directory / 'prepared.json', result)
    return result


measure.typecheck = prepare_check
from scale.verification import verify
from scale.design import deployment_policy
from scale.topology_metrics import metrics


def origins():
    runs = BENCH / 'runs'
    return {
        'original': runs / '20261127T1800Z-revised-twenty',
        'dense': runs / '20261128T2200Z-dense-hard/dense-existing-20',
        'hard': runs / '20261128T2200Z-dense-hard/hard-seven',
    }


def intended_profile(origin, network, variant):
    saved = origin / 'profiles' / (network + '.json')
    if saved.exists():
        return read(saved)
    control = origin / 'observations' / network / variant / 'snapshot/native/spec.json'
    return dict(network=network, topology=read(control), control_variant=variant,
                black_transport_interpretation='Public Internet represented by the isolated Black underlay')


def references(origin, network, variant, workspace):
    for epoch in ('lean-repaired', 'lean-v4', 'lean-v3', 'lean-v1', 'lean'):
        source = origin / epoch / variant / 'controls'
        if (source / (network + '-approved-paths.json')).exists():
            for suffix in ('-approved-paths.json', '-management-inputs.json'):
                target = workspace / 'controls' / (network + suffix)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source / (network + suffix), target)
            return


def size_metrics(snapshot):
    native = snapshot / 'native'
    result = metrics(native)
    data = read(native / 'snapshot.json')
    links = [r for r in data['links'] if r['status'] == 'observed' and r['relation'] == 'veth']
    result.update(connections=len(links), observed_relations=len(data['links']),
                  route_entries=len(data['routes']),
                  firewall_rules=sum(len(r['ordered_rules']) for r in data['filters']),
                  rule_route_entries=len(data['routes']) + sum(len(r['ordered_rules']) for r in data['filters']),
                  connection_definition='Observed inter-device veth interface pairs, counted once; internal OVS memberships excluded',
                  route_definition='All captured IPv4 and IPv6 entries in all routing tables',
                  firewall_definition='All captured ordered iptables/ip6tables filter-chain rules; default policies excluded')
    return result


def cells(study):
    sources = origins()
    twenty = read(sources['original'] / 'protocol.json')['cases']
    seven = read(sources['hard'] / 'protocol.json')['cases']
    rows = []
    for network in ('Base', '10xDevices', '10xLevels', '10xLevels-Dense'):
        for number, case in enumerate(twenty + seven, 1):
            origin = sources['original'] if number <= 20 else sources['hard']
            if network == '10xLevels-Dense' and number <= 20:
                origin = sources['dense']
            if network == '10xDevices' and number > 20:
                origin = study / 'missing-devices'
            key = case['key']
            snapshot = origin / 'single' / network / key / 'capture/snapshot'
            record = origin / 'single' / network / (key + '.json')
            if not record.exists():
                rows.append(dict(network=network, number=number, key=key, available=False,
                                 snapshot=str(snapshot), origin=str(origin)))
                continue
            receipt = read(record)
            variant = receipt.get('control_variant', 'healthy-control')
            rows.append(dict(network=network, number=number, key=key, available=True,
                             snapshot=str(snapshot), origin=str(origin), control_variant=variant,
                             label=case.get('description', case.get('title', key))))
    return rows


def _prepare(study, cell, control=False):
    origin, network, variant = Path(cell['origin']), cell['network'], cell['control_variant']
    cohort = origin.name + '-' + network + '-' + variant
    workspace = study / 'preparation' / cohort
    workspace.mkdir(parents=True, exist_ok=True)
    references(origin, network, variant, workspace)
    p = intended_profile(origin, network, variant)
    policy_file = origin / 'placement-plan.json'
    policy = read(policy_file)['deployment_policies'][network] if policy_file.exists() else deployment_policy(p['topology'])
    name = 'control-' + cohort if control else network + '__' + f"{cell['number']:02d}" + '__' + cell['key']
    summary_path = study / 'prepared-cases' / (name + '.json')
    if summary_path.exists():
        return read(summary_path)
    snapshot = origin / 'observations' / network / variant / 'snapshot' if control else Path(cell['snapshot'])
    out = study / 'prepared' / name
    if out.exists() and not (out / 'verification.json').exists():
        archived = study / 'preparation/interrupted' / (name + '-' + str(time.time_ns()))
        archived.parent.mkdir(parents=True, exist_ok=True)
        out.rename(archived)
    if control:
        link = workspace / 'raw/controls' / network
        link.parent.mkdir(parents=True, exist_ok=True)
        if not link.exists() and not link.is_symlink():
            link.symlink_to(snapshot.parent)
        control_out = workspace / 'controls' / (network + '-frozen')
        control_out.parent.mkdir(parents=True, exist_ok=True)
        if not control_out.exists() and not control_out.is_symlink():
            control_out.symlink_to(out)
    started = time.monotonic()
    if (out / 'verification.json').exists():
        result = read(out / 'verification.json')
    else:
        result = verify(workspace, network, snapshot, out, control=control,
                        registered_policy=policy, control_variant=variant, catalogue_revision=2,
                        declared_profile=p, expanded_deliveries=True)
    failures = {k: v for k, v in result.items() if v['status'] != 'prepared'}
    record = dict(cell, id=name, control=control, snapshot=str(snapshot),
                  prepared_at=datetime.now(timezone.utc).isoformat(),
                  preparation_seconds=time.monotonic()-started,
                  metrics=size_metrics(snapshot), suites=result,
                  profile=p, deployment_policy=policy, preparation_errors=failures)
    write(summary_path, record)
    print(json.dumps(dict(id=name, seconds=round(record['preparation_seconds'], 2), errors=failures)), flush=True)
    return record


def prepare(study, cell, control=False):
    identity = (Path(cell['origin']).name + '-' + cell['network'] + '-' + cell['control_variant']
                if control else cell['network'] + '-' + cell['key'])
    lock_dir = study / 'preparation/locks'
    lock_dir.mkdir(parents=True, exist_ok=True)
    with (lock_dir / identity).open('a') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        return _prepare(study, cell, control)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('study', type=Path)
    parser.add_argument('--network')
    parser.add_argument('--number', type=int)
    parser.add_argument('--numbers')
    parser.add_argument('--skip-controls', action='store_true')
    args = parser.parse_args()
    study = args.study.resolve()
    panel = cells(study)
    write(study / 'inventory.json', panel)
    selected = [c for c in panel if c['available'] and
                (not args.network or c['network'] == args.network) and
                (not args.number or c['number'] == args.number) and
                (not args.numbers or c['number'] in {int(n) for n in args.numbers.split(',')})]
    for cell in selected:
        if not args.skip_controls:
            prepare(study, cell, True)
        prepare(study, cell)


if __name__ == '__main__':
    main()
