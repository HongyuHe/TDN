"""Migrate historical generated record names to the current TDN input schema."""

from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path


def rename(row, old, new):
    if old in row:
        if new in row and row[new] != row[old]:
            raise ValueError('Conflicting fields: ' + old + ', ' + new)
        row[new] = row.pop(old)


def normalize(suite, data):
    if suite == 'service-policy':
        for row in data['chains']:
            rename(row, 'fallback', 'defaultPolicy')
    if suite == 'deliveries':
        for path in data['templates']:
            rename(path['startHeader'], 'ipv4HeaderWords', 'ipv4Ihl')
            rename(path['startHeader'], 'networkBytes', 'l3PacketBytes')
    if suite == 'firewall':
        for row in data['records']['components']:
            row['kind'] = {'ordinaryGrayRouter': 'transitGrayRouter',
                           'ordinaryGraySwitch': 'transitGraySwitch'}.get(row['kind'], row['kind'])
            rename(row, 'infrastructure', 'isInfrastructure')
        for row in data['records']['interfaces']:
            for old, new in (('physical', 'isPhysical'), ('externalData', 'isCipherSideData'),
                             ('managementNetwork', 'isManagementNetwork')):
                rename(row, old, new)
    return data


def main():
    p = ArgumentParser(description=__doc__)
    p.add_argument('study', type=Path)
    p.add_argument('--only')
    args = p.parse_args()
    changes = []
    for path in sorted((args.study / 'prepared-cases').glob('*.json')):
        case = json.loads(path.read_bytes())
        if args.only and case['id'] != args.only:
            continue
        delivery = args.study / 'prepared' / case['id'] / 'deliveries'
        source = delivery / 'AddressDeliveryChecks.lean'
        if source.exists():
            old_source = source.read_text()
            new_source = old_source.replace('def ip := dataPlaneModelFromRecords devices ifaces routes links switches',
                'def ip : IpForwardingTables := DataPlaneForwarding.dataPlaneModelFromRecords devices ifaces routes links switches')
            new_source = new_source.replace('unfold executionModel ip dataPlaneModelFromRecords',
                                            'unfold executionModel ip DataPlaneForwarding.dataPlaneModelFromRecords')
            if old_source != new_source:
                source.write_text(new_source)
                info_path = delivery / 'prepared.json'
                info = json.loads(info_path.read_bytes())
                before = info['source_sha256']
                info['source_sha256'] = sha256(source.read_bytes()).hexdigest()
                info_path.write_text(json.dumps(info, indent=2) + '\n')
                case['suites']['deliveries']['source_sha256'] = info['source_sha256']
                changes.append(dict(case=case['id'], suite='deliveries-source', before=before, after=info['source_sha256']))
        for suite in ('firewall', 'deliveries', 'service-policy'):
            folder = args.study / 'prepared' / case['id'] / suite
            file = folder / 'evidence.json'
            if not file.exists():
                continue
            original = file.read_bytes()
            data = normalize(suite, json.loads(original))
            revised = (json.dumps(data, sort_keys=True) + '\n').encode()
            if revised == original:
                continue
            old, new = sha256(original).hexdigest(), sha256(revised).hexdigest()
            archive = args.study / 'preparation/schema-migrations' / (old + '.json')
            archive.parent.mkdir(parents=True, exist_ok=True)
            if not archive.exists():
                archive.write_bytes(original)
            file.write_bytes(revised)
            meta_path = folder / 'prepared.json'
            meta = json.loads(meta_path.read_bytes())
            meta['evidence_sha256'] = new
            meta_path.write_text(json.dumps(meta, indent=2) + '\n')
            case['suites'][suite]['evidence_sha256'] = new
            changes.append(dict(case=case['id'], suite=suite, before=old, after=new))
        path.write_text(json.dumps(case, indent=2) + '\n')
    with (args.study / 'preparation/schema-migrations.jsonl').open('a') as stream:
        for change in changes:
            stream.write(json.dumps(change) + '\n')
    print(json.dumps(dict(changed=len(changes))))


if __name__ == '__main__':
    main()
