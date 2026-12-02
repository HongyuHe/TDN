"""Register cross-record faults and harmless table variation before blind audits."""

from collections import Counter
from dataclasses import asdict
from hashlib import sha256
import hmac
from ipaddress import ip_interface, ip_network
import json
from pathlib import Path
import secrets

from scale.address_delivery import addresses
from scale.catalog import Case
from scale.design import control_profile, deployment_policy, topology_digest
from scale.observation_window import fingerprint, write_new
from scale.panel import BACKGROUND_PLAN
from snapshot_inputs import PDF

NETWORKS = ('Base', '10xLevels', '10xLevels-Dense')
CASES = (
    Case('missing-specific-red-route', 'MSC §4.2.2', 'RG-008.04',
         'An intended Red address has no usable route',
         'Delivery to a declared remote Red address succeeds before deletion, fails with the route missing, and succeeds after restoration.'),
    Case('misdirected-more-specific-gray-route', 'MSC §4.2.2', 'RG-008.04',
         'A specific Gray route sends an authorized peer toward the wrong device',
         'The incorrect /32 wins over the correct /24, selects the Gray Firewall instead of the Outer path, and interrupts its declared Red delivery.'),
    Case('shadowed-authorized-ike', 'MSC-PF-23', 'RG-040.01 / RG-040.07',
         'An earlier broad deny overrides the authorized IKE permit',
         'Broadening an existing deny includes an authorized peer. Fresh negotiation fails before capture and after capture and succeeds after restoration.'),
    Case('source-on-wrong-interface', 'MSC-PF-18', 'RG-039.05',
         'A source address is accepted on the wrong Gray interface',
         'The Outer gateway receives an admitted packet on an interface different from the selected route back to its source.'),
    Case('outer-unapproved-peer', 'MSC-OR-10', 'RG-035.01',
         'An Outer gateway exchanges traffic with an unapproved peer',
         'A completed ICMP exchange reaches an actual Black-side endpoint outside the independently registered authorization.'),
    Case('inner-plaintext-exception', 'MSC-IR-5', 'RG-029.03',
         'A narrow forwarding exception admits plaintext from Gray into Red',
         'An ordinary ICMP packet reaches the selected Red address through the Inner gateway without inbound IPsec processing.'),
    Case('multi-hop-gray-firewall-bypass', 'MSC-SR-7', 'RG-013.01',
         'Two different-level Inner gateways share a switched path without a Gray Firewall',
         'Two observed physical links and existing OVS membership carry an Ethernet packet between different-level Inner gateways without a Gray Firewall.'),
)


def profile(name):
    p = control_profile(name, 'healthy-control')
    if p.get('hard_control_revision') == 1:
        return p
    spec = p['topology']
    for device in spec['devices']:
        routes = device.get('routes', [])
        if device['role'] == 'inner' and device.get('tunnels'):
            by_prefix = {r['prefix']: r for r in routes}
            consumed, merged = set(), []
            for route in routes:
                prefix = ip_network(route['prefix'])
                if prefix.prefixlen != 32 or int(prefix.network_address) % 2:
                    continue
                other = str(prefix.network_address + 1) + '/32'
                pair = by_prefix.get(other)
                if (pair and pair['via'] == route['via'] and
                        sha256((device['id'] + route['prefix']).encode()).digest()[0] % 3 == 0):
                    consumed.update((route['prefix'], other))
                    merged.append(dict(prefix=str(prefix.supernet()), via=route['via']))
            device['routes'] = [r for r in routes if r['prefix'] not in consumed] + merged
        if device['role'] == 'transport' and device.get('site'):
            aggregates = {}
            for route in routes:
                prefix = ip_network(route['prefix'])
                if prefix.prefixlen == 32:
                    key = str(prefix.supernet(new_prefix=24))
                    if key in aggregates and aggregates[key] != route['via']:
                        raise ValueError('Conflicting next hops in a proposed healthy aggregate')
                    aggregates[key] = route['via']
            device['routes'] += [dict(prefix=k, via=v) for k, v in sorted(aggregates.items())
                                 if k not in {r['prefix'] for r in routes}]
    p['hard_control_revision'] = 1
    return p


def peer(spec, device, iface):
    for edge in spec['links']:
        for a, b in ((edge['a'], edge['b']), (edge['b'], edge['a'])):
            if a == dict(device=device, interface=iface):
                return b
    raise ValueError('No registered peer')


def choose(seed, label, values):
    if not values:
        raise ValueError('No eligible placement for ' + label)
    index = int.from_bytes(hmac.digest(seed, label.encode(), 'sha256'), 'big') % len(values)
    return dict(values[index], eligible_locations=len(values), selected_index=index)


def placements(name, p, seed):
    spec = p['topology']; devices = {d['id']: d for d in spec['devices']}
    inners = sorted((d for d in devices.values() if d['role'] == 'inner'), key=lambda d: d['id'])
    services, red, paths, wrong_sources = [], [], [], []
    for d in inners:
        local_host = devices[peer(spec, d['id'], 'red')['device']]
        remote = devices[d['tunnel']['peer']]
        remote_host = devices[peer(spec, remote['id'], 'red')['device']]
        source_addresses, destination_addresses = addresses(local_host), addresses(remote_host)
        for a, b in zip(source_addresses, destination_addresses):
            red.append(dict(anchor=d['id'], level=d['level'], source_host=local_host['id'],
                            destination_host=remote_host['id'], source_address=str(ip_interface(a).ip),
                            destination_address=str(ip_interface(b).ip)))
        firewall_side = peer(spec, d['id'], 'gray')
        firewall = firewall_side['device']
        router_side = peer(spec, firewall, 'g' + firewall_side['interface'].removeprefix('s'))
        router = router_side['device']
        if devices[router]['role'] != 'transport':
            raise ValueError('The Inner gateway has no connected Gray router')
        for index, tunnel in enumerate(d.get('tunnels', [d['tunnel']])):
            subnet = ip_network(tunnel['local_ts']); remote_subnet = ip_network(tunnel['remote_ts'])
            address = next(a for a in source_addresses if ip_interface(a).ip in subnet)
            destination = int(remote_subnet.network_address) + address - int(subnet.network_address)
            services.append(dict(anchor=d['id'], level=d['level'], firewall=firewall, router=router,
                                 service=index, tunnel=tunnel, source_host=local_host['id'],
                                 destination_host=remote_host['id'], source_address=str(ip_interface(address).ip),
                                 destination_address=str(ip_interface(destination).ip)))
        others = [x for x in inners if x['site'] == d['site'] and x['level'] != d['level']]
        switches = [x for x in devices.values() if x['role'] == 'switch' and x.get('site') == d['site']
                    and any(i['zone'] == 'gray' for i in x['interfaces'])]
        paths.extend(dict(anchor=d['id'], level=d['level'], other=o['id'], switch=sw['id'])
                     for o in others for sw in switches)
    outer = sorted((d for d in devices.values() if d['role'] == 'outer'), key=lambda d: d['id'])
    for d in outer:
        for iface in [i for i in d['interfaces'] if i['zone'] == 'gray']:
            subnet = ip_interface(iface['address']).network
            routers = [x for x in devices.values() if x['role'] == 'transport'
                       and x.get('site') == d['site'] and any(
                           i.get('address') and ip_interface(i['address']).network == subnet
                           for i in x['interfaces'])]
            if len(routers) != 1:
                raise ValueError('The Outer interface must have one connected Gray router')
            router = routers[0]
            n = 1 if iface['name'] == 'gray' else int(iface['name'][4:])
            sources = [i for i in router['interfaces'] if i['name'].startswith('o') and i['name'] != 'o' + str(n)]
            for source in sources:
                wrong_sources.append(dict(anchor=d['id'], level='S' + str(n), source=str(ip_interface(source['address']).ip)))
    all_choices = {
        'missing-specific-red-route': red,
        'misdirected-more-specific-gray-route': [{**s, 'inner': s['anchor'], 'anchor': s['router']} for s in services],
        'shadowed-authorized-ike': [{**s, 'inner': s['anchor'], 'anchor': s['firewall']} for s in services],
        'source-on-wrong-interface': wrong_sources,
        'outer-unapproved-peer': [dict(anchor=d['id'], level=None) for d in outer],
        'inner-plaintext-exception': [{**r, 'destination_address': r['source_address'],
                                       'destination_host': r['source_host']} for r in red],
        'multi-hop-gray-firewall-bypass': paths,
    }
    return {c.key: dict(choose(seed, name + '/' + c.key, all_choices[c.key]),
                       control_variant='healthy-control', rule_depth_third=1 +
                       hmac.digest(seed, (name + '/' + c.key + '/row').encode(), 'sha256')[0] % 2)
            for c in CASES}


def register(study):
    study.mkdir(parents=True, exist_ok=False)
    seed = secrets.token_bytes(32)
    profiles = {name: profile(name) for name in NETWORKS}
    for name, p in profiles.items():
        dest = study / 'profiles' / (name + '.json'); dest.parent.mkdir(exist_ok=True)
        write_new(dest, p)
    cells = {name + '/' + key: row for name, p in profiles.items()
             for key, row in placements(name, p, seed).items()}
    plan = dict(seed=seed.hex(), cells=cells, controls={n: {'healthy-control': topology_digest(p['topology'])}
                for n, p in profiles.items()}, background_plan_sha256=fingerprint(BACKGROUND_PLAN),
                deployment_policies={n: deployment_policy(p['topology']) for n, p in profiles.items()})
    write_new(study / 'placement-plan.json', plan)
    protocol = dict(kind='hard-cross-record-v1', method_version=3, catalogue_revision=2, panel_revision=2,
        cases=[asdict(c) for c in CASES], control_kinds=['healthy-control'], detector='gpt-6-astra', reasoning='high',
        timeout_seconds=3600, lean_process_timeout_seconds=1800, astra_concurrency_limit=3,
        final_audit_view_revision=8, final_tdn_epoch='v1', pdf_sha256=fingerprint(PDF),
        placement_sha256=fingerprint(study / 'placement-plan.json'),
        blinding_source_sha256=fingerprint(Path(__file__).with_name('blinding.py')),
        reader_source_sha256=fingerprint(Path(__file__).resolve().parents[1]/'snapshot_reader.py'),
        native_manifest=str(Path('.runtime/native-benchmark-v4/manifest.json').resolve()),
        native_manifest_sha256=fingerprint(Path('.runtime/native-benchmark-v4/manifest.json')),
        networks={n: dict(devices=len(p['topology']['devices']), links=len(p['topology']['links']),
                         roles=dict(Counter(d['role'] for d in p['topology']['devices'])),
                         levels=sorted({d['level'] for d in p['topology']['devices'] if d['role']=='inner'}))
                  for n,p in profiles.items()},
        scope='Seven relational faults on three live isolated emulations. Individual and concurrent captures use identical registered locations.',
        controls='One fresh matched healthy snapshot per topology. Harmless route aggregation and explicit unlike-level denials vary within every topology.',
        delivery_scope='All declared same-offset Red addresses: Base 4, 10xLevels 40, Dense 20480. Lean checks each replay.',
        credit='Astra must identify the actual fault; exact requirement citation is unnecessary. A complete plausible repair proposal receives separate credit. TDN receives individual credit for a false checked obligation after successful import and passing matched control. Combined TDN results count network rejection, not an inferred number of separate faults.',
        leakage='No fault names, placements, count, operator probes, counters or collection ages reach Astra. Firewall row one remains unchanged. Uniform view-8 interface remapping and unordered inventory sorting are sealed.',
        concurrency='All seven faulty configurations coexist. Independently measured individual effects may be masked in the concurrent network; record the specific interference.')
    write_new(study / 'protocol.json', protocol)
    (study / 'commands').mkdir()
    return study


if __name__ == '__main__':
    from argparse import ArgumentParser
    parser = ArgumentParser(description=__doc__); parser.add_argument('study', type=Path)
    print(register(parser.parse_args().study.resolve()))
