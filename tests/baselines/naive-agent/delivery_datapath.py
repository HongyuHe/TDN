"""Build constructive ICMP delivery inputs from the registered path and observed link policies."""
import hashlib
import json
from pathlib import Path

from tdn_evidence.bridge_processing import project_bridge_processing


def observation(native, entry):
    data = (native / entry["raw_path"]).read_bytes()
    if entry["returncode"] or hashlib.sha256(data).hexdigest() != entry["raw_sha256"]:
        raise ValueError("Unverified " + entry["kind"] + " on " + str(entry["device_id"]))
    return json.loads(data)["stdout"]


def packet_choices(path, old_ifaces, current_ids, link_addresses, wire_pairs):
    rows = [(None, path["start"]), *path["steps"]]
    instructions = []
    for i in range(1, len(rows)):
        old, dest = rows[i]
        prev = rows[i-1][1]
        stage = prev["datapathStage"]
        if old == "internalProcessing" and stage == "received" and i+1 < len(rows) and rows[i+1][0] == "bridge":
            continue
        actions = {"encrypt":"encryptIPsec", "decrypt":"decryptIPsec", "route":"route",
                   "bridge":"bridge", "linkTransmit":"linkTransmit", "deliver":"deliver"}
        if old == "filter":
            action = {"routed":"forwardFilter", "outputRouted":"outputFilter"}[stage]
        elif old == "internalProcessing":
            action = {"received":"receive", "filtered":"forwardWithoutEncap", "ingress":"inputFilter"}[stage]
        else:
            action = actions[old]
        target_name = old_ifaces[dest["iface"]]
        instructions.append({"action":action, "iface":current_ids[target_name],
                             "tracking":dest["frame"]["packet"]["connectionState"] if action in ("receive","decryptIPsec") else None})

    wires = []
    segment = []
    for i in range(1, len(rows)):
        old, dest = rows[i]
        prev = rows[i-1][1]
        if old == "linkTransmit":
            if not segment:
                segment.append(old_ifaces[prev["iface"]])
            segment.append(old_ifaces[dest["iface"]])
        elif old == "bridge":
            segment.append(old_ifaces[dest["iface"]])
        elif old == "internalProcessing" and prev["datapathStage"] == "received" and i+1<len(rows) and rows[i+1][0]=="bridge":
            continue
        elif segment:
            wires.append((segment, prev["frame"]["packet"]))
            segment=[]
    if segment:
        wires.append((segment,rows[-1][1]["frame"]["packet"]))
    for names, packet in wires:
        if len(names) <= 2:
            continue
        macs = link_addresses[names[0]], link_addresses[names[-1]]
        if not all(macs) or macs[0] == macs[1]:
            raise ValueError("Missing distinct link-layer endpoint addresses on the switched segment")
        for name in names:
            key = (current_ids[name], packet["source"], packet["destination"])
            if key in wire_pairs and wire_pairs[key] != macs:
                raise ValueError("The observations give multiple Ethernet envelopes for the same packet and interface")
            wire_pairs[key] = macs
    return instructions


def link_inputs(native, records):
    snapshot = json.loads((native/"snapshot.json").read_bytes())
    switching = project_bridge_processing(native, snapshot)
    ids = records["portIds"]
    policies = []
    for switch in switching["switches"]:
        for p in switch["ports"]:
            policies.append((ids[p["interfaceId"]], {"inbound":p["nftInbound"], "outbound":p["nftOutbound"]}))
    addresses, ttl = {}, {}
    for row in snapshot["observations"]:
        device = row["device_id"]
        if row["kind"] == "interfaces":
            for iface in json.loads(observation(native, row)):
                mac = iface.get("address","")
                if mac.count(":")==5:
                    addresses[f'{device}:{iface["ifname"]}'] = int(mac.replace(":",""),16)
        elif row["kind"] == "ipv4-default-ttl":
            n=int(observation(native,row).strip())
            if not 1 <= n <= 255 or device in ttl:
                raise ValueError("Invalid or duplicate IPv4 hop limit on " + device)
            ttl[device] = n
        elif row["kind"]=="routes4":
            for route in json.loads(observation(native,row)):
                if "hoplimit" in route or "hoplimit" in route.get("metrics",{}):
                    raise ValueError("A per-route hop limit requires a matching outer-header lookup")
    expected = {d["id"] for d in snapshot["devices"] if d["role"] in ("inner","outer")}
    if set(ttl)!=expected:
        raise ValueError("Fresh gateway IPv4 hop-limit measurements are required for " + ", ".join(sorted(expected-set(ttl))))
    owner_hops = [(records["deviceIds"][d],n) for d,n in sorted(ttl.items())]
    return addresses, policies, owner_hops
