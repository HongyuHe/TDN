"""Import an observed Linux MACsec/L2TP/ESP delivery and its interface records for Lean."""
import argparse
from collections import defaultdict
import hashlib
from ipaddress import ip_address, ip_network
from itertools import permutations
import json
from pathlib import Path
import re
import subprocess


def bounds(prefix):
    net = ip_network("0.0.0.0/0" if prefix == "default" else prefix, strict=False)
    return int(net.network_address), int(net.broadcast_address), net.prefixlen


def ethernet(raw):
    if len(raw) < 14 or raw[12:14] in (b"\x81\x00", b"\x88\xa8"):
        raise ValueError("Expected a full, untagged Ethernet header")
    header = dict(destination=int.from_bytes(raw[:6], "big"), source=int.from_bytes(raw[6:12], "big"),
                  etherType=int.from_bytes(raw[12:14], "big"), vlanTags=[])
    return dict(header=header, headerBytes=list(raw[:14]), payload=list(raw[14:]))


def ip_filters(text):
    verdict = {"ACCEPT": "allow", "DROP": "deny"}
    chains = {}
    for line in text.splitlines():
        if line.startswith(":"):
            name, policy, _ = line[1:].split()
            chains[name] = (verdict[policy], [])
        elif line.startswith("-A "):
            _, chain, *tokens = line.split()
            conds, direction = [], None
            for opt, arg in zip(tokens[::2], tokens[1::2], strict=True):
                if opt in ("-s", "-d"):
                    lo, hi, _ = bounds(arg)
                    conds.append({{"-s": "sourceRange", "-d": "destinationRange"}[opt]: {"low": lo, "high": hi}})
                elif opt == "-p":
                    conds.append({"protocol": {"name": arg}})
                elif opt in ("--sport", "--dport"):
                    conds.append({{"--sport": "sourcePorts", "--dport": "destinationPorts"}[opt]: {"ports": [int(arg)]}})
                elif opt == "--dir":
                    direction = {"in": "inboundPolicy", "out": "outboundPolicy"}[arg]
                elif opt == "--reqid" and direction:
                    conds.append({direction: {"requestId": int(arg)}})
                elif opt == "-j":
                    chains[chain][1].append(dict(matchConditions=conds, verdict=verdict[arg]))
                elif (opt, arg) not in (("-m", "policy"), ("-m", "udp"), ("--pol", "ipsec")):
                    raise ValueError(f"Unsupported filter option {opt} {arg}")
            if tokens[-2] != "-j":
                raise ValueError(f"Missing final verdict in {line}")
    fields = {}
    for hook in ("INPUT", "FORWARD", "OUTPUT"):
        default, rows = chains[hook]
        fields[hook.lower() + "DefaultPolicy"] = default
        fields[hook.lower() + "Rules"] = rows
    return fields


def xfrm(device):
    states, policies = [], {"in": [], "out": []}
    for block in re.split(r"(?m)(?=^src )", device["xfrmStates"].strip()):
        if not block:
            continue
        match = re.match(r"src (\S+) dst (\S+)\s+proto esp spi (\S+) reqid (\d+) mode tunnel\b", block)
        if not match:
            raise ValueError("Unsupported installed XFRM state")
        src, dst, spi, req = match.groups()
        states.append(dict(sender=int(ip_address(src)), receiver=int(ip_address(dst)), spi=int(spi, 0), reqid=int(req)))
    for block in re.split(r"(?m)(?=^src )", device["xfrmPolicies"].strip()):
        if not block:
            continue
        match = re.fullmatch(r"src (\S+) dst (\S+)\s+dir (in|out|fwd) priority (\d+)\s+"
                             r"tmpl src (\S+) dst (\S+)\s+proto esp reqid (\d+) mode tunnel\s*", block)
        if not match:
            raise ValueError("Unsupported XFRM policy")
        src, dst, direct, priority, a, b, req = match.groups()
        sl, sh, _ = bounds(src)
        dl, dh, _ = bounds(dst)
        row = dict(id=int(req), tag=2, sender=int(ip_address(a)), receiver=int(ip_address(b)),
                   sourceLow=sl, sourceHigh=sh, destinationLow=dl, destinationHigh=dh,
                   priority=int(priority), requiredSpi=None)
        if direct == "fwd":
            if "dir in" not in device["xfrmPolicies"].replace("dir fwd", ""):
                raise ValueError("The capture has a forwarding-only XFRM policy")
        else:
            policies[direct].append(row)
    return dict(egressPolicies=policies["out"], ingressPolicies=policies["in"], states=states)


def link_filters(device, slots):
    chains = {}
    for row in device["linkFilters"]["nftables"]:
        if "chain" in row:
            chain = row["chain"]
            name = chain["name"]
            match = re.search(r"chain " + re.escape(name) + r'\s*\{\s*type filter hook (\w+) device "([^"]+)"',
                              device["linkFilterHooks"])
            if not match or match[1] != chain["hook"] or chain["policy"] != "drop":
                raise ValueError(f"Unrecognized link filter {name}")
            chains[name] = (slots[match[2]], {"ingress": "inbound", "egress": "outbound"}[match[1]], [])
        elif "rule" in row:
            rule = row["rule"]
            selector, action = rule["expr"]
            match = selector["match"]
            if (match["left"] != {"payload": {"protocol": "ether", "field": "type"}} or match["op"] != "=="
                    or action != {"accept": None}):
                raise ValueError("Unsupported Ethernet rule")
            chains[rule["chain"]][2].append(dict(matchConditions=[{"etherTypes": {"values": [int(match["right"])]}}],
                                                  verdict="allow"))
    ifaces = defaultdict(dict)
    for iface, direction, rules in chains.values():
        if direction in ifaces[iface]:
            raise ValueError("Multiple hook chains on one captured interface")
        ifaces[iface][direction] = {"rules": rules, "fallback": "deny"}
    if any(set(rule) != {"inbound", "outbound"} for rule in ifaces.values()):
        raise ValueError("Missing link filter direction")
    return list(ifaces.items())


def macsec_ports(device, slots):
    ports = []
    for port in device["macsec"]:
        link = next(row for row in device["ifaces"] if row["ifname"] == port["ifname"])
        key = lambda sci, sa: dict(tag=1, sci=int(sci, 16), associationNumber=sa["an"], keyGeneration=int(sa["key"], 16))
        selected = [sa for sa in port["sa_list"] if sa["active"] and sa["an"] == port["encoding_sa"]]
        if len(selected) != 1 or port["cipher_suite"] != "GCM-AES-256":
            raise ValueError("Expected one active MACsec transmit association")
        ports.append(dict(controlledPort=slots[port["ifname"]], commonPort=slots[link["link"]],
                          settings=dict(controlledPortEnabled="UP" in link["flags"], protectFrames=port["protect"],
                                        encryptFrames=port["encrypt"], confidentialityOffset=0),
                          isStrictValidation=port["validate"] == "strict", transmitAssociation=key(port["sci"], selected[0]),
                          receiveAssociations=[key(sc["sci"], sa) for sc in port["rx_sc"] if sc["active"]
                                               for sa in sc["sa_list"] if sa["active"]]))
    return ports


def l2_tunnel(device, slots):
    tunnel = re.fullmatch(r"Tunnel (\d+), encap UDP\s+From (\S+) to (\S+)\s+Peer tunnel (\d+)\s+"
                          r"UDP source / dest ports: (\d+)/(\d+)\s+UDP checksum: (?:enabled|disabled)\s*", device["tunnels"].strip())
    session = re.fullmatch(r"Session (\d+) in tunnel (\d+)\s+Peer session (\d+), tunnel (\d+)\s+"
                           r"interface name: (\S+)\s+offset 0, peer offset 0\s*", device["sessions"].strip())
    if not tunnel or not session or (tunnel[1], tunnel[4]) != (session[2], session[4]):
        raise ValueError("Unmatched L2TP tunnel and session")
    entry, = [row["ifname"] for row in device["addresses"] if any(i["local"] == tunnel[2] for i in row["addr_info"])]
    return dict(virtualIface=slots[session[5]], routingIface=slots[entry], localSession=int(session[1]),
                transmit=dict(source=int(ip_address(tunnel[2])), destination=int(ip_address(tunnel[3])),
                              sourcePort=int(tunnel[5]), destinationPort=int(tunnel[6]), peerSession=int(session[3]),
                              protocol="l2tpv3", networkProtocol="udp"))


def import_capture(data):
    inventory = data["devices"]
    indexed = [(name, iface["ifname"]) for name in sorted(inventory) for iface in inventory[name]["ifaces"]]
    numbers = {f"{n}:{i}": idx for idx, (n, i) in enumerate(indexed)}
    interfaces, devices, routes, links, bridges = [], [], [], [], []
    filters, macsec, tunnels, ttls = [], [], [], []
    for name, device in sorted(inventory.items()):
        slots = {iface: numbers[f"{name}:{iface}"] for n, iface in indexed if name == n}
        fields = ip_filters(device["netfilter"])
        fields["localAddresses"] = [int(ip_address(a["local"])) for row in device["addresses"] for a in row["addr_info"]]
        if name in ("HA", "HB"):
            fields["ifaceSecurityDomain"] = 1
        if "xfrmStates" in device:
            fields.update(xfrm(device))
        masters = defaultdict(list)
        for row in device["ifaces"]:
            if "master" in row:
                masters[row["master"]].append(slots[row["ifname"]])
            interfaces.append(dict(owner=len(devices), name=row["ifname"], canOriginateTraffic=name in ("HA", "HB") and row["ifname"] == "red"))
            ttls.append(device["defaultTtl"])
        for members in masters.values():
            bridges.extend(permutations(members, 2))
        priorities = {}
        for rule in device["rules"]:
            if rule.get("src") != "all" or set(rule) != {"priority", "src", "table"}:
                raise ValueError(f"Unsupported Linux routing policy {rule}")
            priorities[rule["table"]] = rule["priority"]
        for row in device["fib"]:
            if row.get("type", "unicast") != "unicast":
                continue
            lo, hi, plen = bounds(row["dst"])
            for ingress in slots.values():
                routes.append(dict(ingress=ingress, egress=slots[row["dev"]], destPrefixLow=lo, destPrefixHigh=hi,
                                   prefixLength=plen, metric=row.get("metric", 0), tablePriority=priorities[row.get("table","main")]))
        if "linkFilters" in device:
            filters.extend(link_filters(device, slots))
        if "macsec" in device:
            macsec.extend(macsec_ports(device, slots))
        if "sessions" in device:
            tunnels.append(l2_tunnel(device, slots))
        devices.append(fields)
    for link in data["links"]:
        a, b = link["endpoints"]
        def observed(endpoint):
            node, iface = endpoint.split(":")
            return next(r for r in inventory[node]["ifaces"] if r["ifname"] == iface)
        left, right = observed(a), observed(b)
        if (left["ifindex"], right["ifindex"]) != (right["link_index"], left["link_index"]):
            raise ValueError(f"Unconfirmed virtual link between {a} and {b}")
        links.extend([(numbers[a], numbers[b]), (numbers[b], numbers[a])])
    observed = data["transfer"]["frames"]
    raw = bytes.fromhex(data["transfer"]["sourceFrame"])
    if observed["HA:red"]["wire"] != raw.hex() or observed["HB:red"]["wire"] != raw.hex():
        raise ValueError("Origin and delivery captures disagree")
    frame = dict(body={"ethernet": {"header": ethernet(raw)["header"]}}, originDomain=1, outerHeader=None,
                 innerHeaders=[], payload=int.from_bytes(b"\x01" + raw[14:], "big"))
    state = dict(isInitialEntry=True, iface=numbers["HA:red"], datapathStage="egressReady", frame=frame,
                 ingressIface=numbers["HA:red"], authenticatedInboundPolicies=[], conntrackState="new")
    wire = [dict(iface=numbers[iface], encoded=ethernet(bytes.fromhex(reading["wire"]))) for iface, reading in observed.items()]
    case = dict(state=state, devices=devices, ifaces=interfaces, routes=routes, links=links, bridges=bridges, macsecPorts=macsec,
                l2Tunnels=tunnels, headers=dict(ipsec=ttls, l2Tunnel=ttls), wireImages=wire, linkPolicies=filters)
    waypoints = """
      linkTransmit IA:red | bridge IA:macsec0 | encryptMACsec IA:gray | linkTransmit OA:innerframes |
      bridge OA:l2tpeth0 | encapsulate OA:lo | route OA:black | outputFilter OA:black | encryptIPsec OA:black |
      route OA:black | linkTransmit FA:inside | receive FA:inside | route FA:outside | forwardFilter FA:outside |
      forwardWithoutEncap FA:outside | linkTransmit FB:outside | receive FB:outside | route FB:inside | forwardFilter FB:inside |
      forwardWithoutEncap FB:inside | linkTransmit OB:black | decryptIPsec OB:black | inputFilter OB:black |
      decapsulate OB:l2tpeth0 | bridge OB:innerframes | linkTransmit IB:gray | decryptMACsec IB:macsec0 |
      bridge IB:red | linkTransmit HB:red | deliver HB:red"""
    path = [[a, numbers[p]] for a, p in (w.split() for w in waypoints.split("|"))]
    return case, path, numbers


def main():
    parser = argparse.ArgumentParser(__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--binary", default=".lake/build/bin/datapath")
    args = parser.parse_args()
    raw = args.capture.read_bytes()
    case, path, ifaces = import_capture(json.loads(raw))
    full = subprocess.run([args.binary, "normalize"], input=json.dumps(case) + "\n", text=True, capture_output=True)
    if full.returncode:
        raise ValueError(full.stderr)
    record = dict(input=json.loads(full.stdout), path=path, destination=ifaces["HB:red"], captureSha256=hashlib.sha256(raw).hexdigest())
    args.output.write_text(json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
