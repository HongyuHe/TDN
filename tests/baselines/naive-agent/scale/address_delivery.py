"""Check every registered Red address using shared paths and the imported datapath."""

from ipaddress import ip_interface
from pathlib import Path

from delivery_paths import inputs, read
from measure import typecheck


def addresses(device):
    iface, = [i for i in device['interfaces'] if i['zone'] == 'red' and i.get('address')]
    values = [iface['address'], *(p['address'] for p in device.get('additional_addresses', [])
                                if p['interface'] == iface['name'])]
    return sorted({int(ip_interface(a).ip) for a in values})


def evidence(root, network, records_file, native, declared):
    data = inputs(root, network, records_file, native=native, declared=declared)
    records = read(records_file)
    devices = {d['id']: d for d in declared['topology']['devices']}
    iface_names = {v: k for k, v in records['portIds'].items()}
    templates = data.pop('paths')
    demands = data.pop('demands')
    by_pair = {(p['demand']['sourceIface'], p['demand']['destinationIface']): i for i, p in enumerate(templates)}
    requests = []
    for demand in demands:
        pair = demand['sourceIface'], demand['destinationIface']
        source, destination = (devices[iface_names[i].split(':', 1)[0]] for i in pair)
        sa, da = addresses(source), addresses(destination)
        if len(sa) != len(da) or any(a - sa[0] != b - da[0] for a, b in zip(sa, da)):
            raise ValueError('The registered same-enclave address offsets differ')
        index = by_pair.get(pair, len(templates))
        requests.extend(dict(template=index, sourceAddress=a, destinationAddress=b) for a, b in zip(sa, da))
    endpoint_variants = {}
    for device in devices.values():
        tunnels = device.get('tunnels')
        if not tunnels:
            continue
        first = device['tunnel']
        key = tuple(int(ip_interface(first[k]).ip) for k in ('local', 'remote'))
        endpoint_variants[key] = [tuple(int(ip_interface(t[k]).ip) for k in ('local', 'remote')) for t in tunnels]
    wires = {}
    for row in data['wirePairs']:
        key = row['source'], row['destination']
        for source, destination in endpoint_variants.get(key, [key]):
            updated = {**row, 'source': source, 'destination': destination}
            identity = row['iface'], source, destination
            if identity in wires and wires[identity] != updated:
                raise ValueError('Different link encodings for the same observed interface and endpoint pair')
            wires[identity] = updated
    data.update(templates=templates, requests=requests, wirePairs=list(wires.values()))
    data.pop('managementServices')
    return data


def check(root, network, records_file, output, *, native, declared):
    data = evidence(root, network, records_file, native, declared)
    source = Path(__file__).resolve().parents[1] / 'AddressDeliveryChecks.lean'
    return typecheck(source, output, data, set(source.read_text().splitlines()))
