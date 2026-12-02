"""Check the Outer gateways' forwarding rules for designated Inner IKE peers."""
from argparse import ArgumentParser
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path

from measure import typecheck


SOURCE = Path(__file__).resolve().parents[1] / "OuterPeerAdmissionChecks.lean"


def evidence(design, forwarding):
    registered = [d for d in design["devices"] if d["role"] == "inner"]
    assignments = [(int(IPv4Address(t["local"])), d) for d in registered
                   for t in d.get("tunnels", [d["tunnel"]])]
    inners = dict(assignments)
    if not registered or len(inners) != len(assignments):
        raise ValueError("Designated Inner gateways must have distinct IPv4 addresses")
    bindings = {row["interfaceId"]: row for row in forwarding["ifaceBindings"]}
    if len(bindings) != len(forwarding["ifaceBindings"]):
        raise ValueError("Duplicate observed interface identity")
    absent = set(forwarding["validation"]["snapshot"].get("ipv4_link_observations", {}).get("absent_interfaces", []))
    served, unavailable = set(), {}
    pairs, devices, ifaces = [], [], []
    for gateway in design["devices"]:
        if gateway["role"] != "outer":
            continue
        name = gateway["id"]
        owner = forwarding["deviceIds"][name]
        devices.append(forwarding["devices"][owner])
        tunnel = gateway["tunnel"]
        zones = {iface["name"]: iface["zone"] for iface in gateway["interfaces"]}
        needed = {flow["inside"] for flow in tunnel["flows"]} | {tunnel["outside"]}
        by_name = {}
        for iface_name in sorted(needed):
            key = name + ":" + iface_name
            if key in absent:
                if key in bindings or key in forwarding["portIds"]:
                    raise ValueError("Contradictory observations for " + key)
                unavailable[key] = "observed absent"
                continue
            index = forwarding["portIds"][key]
            binding, observed = bindings[key], forwarding["ports"][index]
            if (binding["portId"] != index or binding["ownerId"] != owner or binding["ownerDeviceId"] != name
                    or observed["owner"] != owner or observed["name"] != iface_name or not binding["observationIds"]):
                raise ValueError("Unverified interface assignment for " + key)
            if binding["observedUp"] is False:
                unavailable[key] = "observed down"
                continue
            mtu = binding["mtu"]
            if binding["observedUp"] is not True or type(mtu) is not int or mtu <= 0:
                raise ValueError("Missing observed link status or MTU for " + key)
            by_name[iface_name] = len(ifaces), mtu
            ifaces.append({**observed, "owner": len(devices) - 1})
        for flow in tunnel["flows"]:
            if zones[flow["inside"]] != "gray" or zones[tunnel["outside"]] != "black":
                raise ValueError("Invalid Gray or Black assignment on " + name)
            local, remote = (IPv4Network(flow[k]) for k in ("local", "remote"))
            if local.prefixlen != 32 or remote.prefixlen != 32:
                raise ValueError("Expected individual Inner endpoints on " + name)
            src, dst = int(local.network_address), int(remote.network_address)
            a, b = inners[src], inners[dst]
            if a["tunnel"]["peer"] != b["id"] or b["tunnel"]["peer"] != a["id"] or a["level"] != b["level"]:
                raise ValueError(f"Unregistered same-level Inner peers for {name}: {a['id']} / {b['id']}")
            if a["site"] != gateway["site"] or a["site"] == b["site"]:
                raise ValueError("Wrong local or remote site for " + name)
            served.add(a["id"])
            gray, black = by_name.get(flow["inside"]), by_name.get(tunnel["outside"])
            pairs.append({"grayIface": gray[0] if gray else None, "blackIface": black[0] if black else None,
                          "localInner": src, "remoteInner": dst, "mtu": min(gray[1], black[1]) if gray and black else None})
    expected = {d["id"] for d in registered}
    if served != expected:
        raise ValueError(f"Missing designated Inner gateways: {sorted(expected - served)}")
    return {"devices": devices, "ports": ifaces, "peerPairs": pairs, "unavailableInterfaces": unavailable}


def check(design, forwarding, output):
    return typecheck(SOURCE, output, evidence(design, forwarding), set(SOURCE.read_text().splitlines()))


def main():
    from scale.design import control_profile
    from scale.profiles import NETWORKS

    parser = ArgumentParser(description=__doc__)
    parser.add_argument("network", choices=NETWORKS)
    parser.add_argument("control_variant")
    parser.add_argument("forwarding_evidence", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    design = control_profile(args.network, args.control_variant)["topology"]
    data = evidence(design, json.loads(args.forwarding_evidence.read_bytes()))
    result = typecheck(SOURCE, args.output, data, set(SOURCE.read_text().splitlines()))
    print(json.dumps({"innerAssignments": len(data["peerPairs"]), "status": result["status"],
                      "failures": result["failed_obligations"]}))
    if result["status"] not in {"pass", "rejected"}:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
