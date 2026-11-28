"""Compare observable Linux decisions with outputs of the compiled Lean protocol modules."""
import argparse
import copy
import ipaddress
import json
from pathlib import Path
import subprocess


def run_component(binary, component, cases):
    lines = "".join(json.dumps(case, separators=(",", ":")) + "\n" for case in cases)
    result = subprocess.run([binary, component], input=lines, text=True, capture_output=True, check=True)
    outputs = [json.loads(line) for line in result.stdout.splitlines()]
    if len(outputs) != len(cases):
        raise ValueError("Lean returned an unexpected number of results")
    return outputs


def compare_tunnels(binary, template, reference):
    def loopback_case(stage):
        case = copy.deepcopy(template)
        case["state"]["datapathStage"] = stage
        return case

    sender, receiver = (int(ipaddress.ip_address(addr)) for addr in ("10.20.0.1", "10.20.0.2"))
    inner_src, inner_dst = (int(ipaddress.ip_address(addr)) for addr in ("10.21.0.1", "10.21.0.2"))
    policy = dict(id=17, tag=1, sender=sender, receiver=receiver, sourceLow=inner_src, sourceHigh=inner_src,
                  destinationLow=inner_dst, destinationHigh=inner_dst, priority=0, requiredSpi=None)
    association = dict(reqid=17, spi=257, sender=sender, receiver=receiver)
    ipsec_cases = []
    for policies, sas in [([], []), ([policy], []), ([policy], [association])]:
        case = loopback_case("filtered")
        case["state"]["frame"]["body"]["datagram"]["header"].update(source=inner_src, destination=inner_dst)
        case["devices"] = [{"egressPolicies": policies, "states": sas}]
        ipsec_cases.append(case)
    for outputs, observed in zip(run_component(binary, "ipsec", ipsec_cases), reference["ipsec"], strict=True):
        expected = []
        for action, state in outputs:
            if action == "forwardWithoutEncap":
                expected.append({"action": "udp"})
            elif action == "encryptIPsec":
                expected.append({"action": "esp", "spi": state["frame"]["body"]["ipsec"]["sa"]["spi"]})
        if expected != ([] if observed is None else [observed]):
            raise ValueError(f"IPsec mismatch: Linux {observed}, Lean {expected}")
    for measurement in reference["macsec"]:
        case = loopback_case("egressReady")
        sa = {"tag": 1, "sci": 3, "associationNumber": 0, "keyGeneration": 1}
        case["macsecPorts"] = [dict(controlledPort=0, commonPort=1, isStrictValidation=True,
            settings=dict(controlledPortEnabled=True, protectFrames=measurement["protect"],
                          encryptFrames=measurement["encrypt"], confidentialityOffset=0),
            transmitAssociation=sa if measurement["installed"] else None, receiveAssociations=[])]
        outputs, = run_component(binary, "macsec", [case])
        expected = []
        for action, state in outputs:
            body = state["frame"]["body"]
            if action == "forwardWithoutEncap":
                expected.append({"action": "udp"})
            else:
                name = "macsecEncrypted" if action == "encryptMACsec" else "macsecWithOptions"
                fields = body[name]
                expected.append({"action": "macsec", "encrypted": fields.get("encryptFrames", True),
                                 "an": fields["association"]["associationNumber"]})
        observed = measurement["observed"]
        if expected != ([] if observed is None else [observed]):
            raise ValueError(f"MACsec mismatch: Linux {observed}, Lean {expected}")
    case = loopback_case("egressReady")
    case["l2Tunnels"] = [dict(virtualIface=0, routingIface=1, localSession=61,
        transmit=dict(source=sender, destination=receiver, sourcePort=1701, destinationPort=1702,
                      peerSession=62, protocol="l2tpv3", networkProtocol="udp"))]
    outputs, = run_component(binary, "tunnel", [case])
    sessions = [{"action": "l2tp", "session": state["frame"]["body"]["l2Tunnel"]["endpoint"]["peerSession"]}
                for action, state in outputs if action == "encapsulate"]
    if sessions != [reference["tunnel"]]:
        raise ValueError(f"L2TP mismatch: Linux {reference['tunnel']}, Lean {sessions}")

    wire = reference["bridge"]
    raw = bytes(wire["header"])
    ethernet = {"destination": int.from_bytes(raw[:6], "big"), "source": int.from_bytes(raw[6:12], "big"),
                "etherType": int.from_bytes(raw[12:14], "big"), "vlanTags": []}
    encoded = {"header": ethernet, "headerBytes": wire["header"], "payload": wire["payload"]}
    frame = {"body": {"ethernet": {"header": ethernet}}, "originDomain": 0, "outerHeader": None,
             "innerHeaders": [], "payload": int.from_bytes(bytes([1, *wire["payload"]]), "big")}
    open_chain = {"rules": [], "fallback": "allow"}
    blocked = {"rules": [{"matchConditions": [{"etherTypes": {"values": [ethernet["etherType"]]}}],
                          "verdict": "deny"}], "fallback": "allow"}
    for measurement in wire["observed"]:
        case = loopback_case("received")
        case["state"]["frame"] = frame
        case["bridges"] = [[0, 1]]
        case["wireImages"] = [{"iface": iface, "encoded": encoded} for iface in [0, 1]]
        case["linkPolicies"] = [
            [0, {"inbound": blocked if measurement["deny"] == "ingress" else open_chain, "outbound": open_chain}],
            [1, {"inbound": open_chain, "outbound": blocked if measurement["deny"] == "egress" else open_chain}]]
        outputs, = run_component(binary, "bridge", [case])
        forwarded = any(action == "bridge" and state["iface"] == 1 for action, state in outputs)
        if forwarded != measurement["delivered"]:
            raise ValueError(f"Bridge mismatch for {measurement}, Lean forwarded={forwarded}")


def main():
    parser = argparse.ArgumentParser(__doc__)
    parser.add_argument("observations", type=Path)
    parser.add_argument("--tunnels", type=Path, help="Optional Ethernet observations from tunnel_reference.py")
    parser.add_argument("--binary", type=Path, default=Path(".lake/build/bin/datapath"))
    args = parser.parse_args()
    reference = json.loads(args.observations.read_text())
    template = json.loads(subprocess.check_output([args.binary, "--example"], text=True))
    routes = []
    for prefix, egress, metric in reference["routes"]["table"]:
        net = ipaddress.ip_network(prefix)
        routes.append(dict(ingress=0, egress=egress, destPrefixLow=int(net.network_address),
                           destPrefixHigh=int(net.broadcast_address), prefixLength=net.prefixlen,
                           metric=metric, tablePriority=0))
    route_inputs = []
    for destination in reference["routes"]["destinations"]:
        case = copy.deepcopy(template)
        case["routes"] = routes
        case["state"]["frame"]["body"]["datagram"]["header"]["destination"] = int(ipaddress.ip_address(destination))
        route_inputs.append(case)
    for address, expected, outputs in zip(reference["routes"]["destinations"],
            reference["routes"]["observed"], run_component(args.binary, "route", route_inputs), strict=True):
        choices = {state["iface"] for action, state in outputs if action == "route"}
        if choices != (set() if expected is None else {expected}):
            raise ValueError(f"Route mismatch at {address}: Linux {expected}, Lean {choices}")
    acl_inputs = []
    for measurement in reference["acl"]:
        case = copy.deepcopy(template)
        case["state"]["datapathStage"] = "outputRouted"
        case["state"]["frame"]["body"]["datagram"]["header"].update(
            destination=int(ipaddress.ip_address("127.0.0.1")), destinationPort=measurement["port"])
        rules = [{"matchConditions": [{"protocol": {"name": "udp"}}, {"destinationPorts": {"ports": [port]}}],
                  "verdict": verdict} for port, verdict in measurement["rules"]]
        case["devices"] = [{"outputRules": rules, "outputDefaultPolicy": measurement["default"]}]
        acl_inputs.append(case)
    for measurement, outputs in zip(reference["acl"], run_component(args.binary, "acl", acl_inputs), strict=True):
        accepted = any(action == "outputFilter" for action, state in outputs)
        if accepted != measurement["received"]:
            raise ValueError(f"UDP output mismatch for {measurement}, Lean accepted={accepted}")
    if args.tunnels:
        compare_tunnels(args.binary, template, json.loads(args.tunnels.read_text()))
        print("Three IPsec cases, four MACsec cases, one L2TP session, and three bridge filter cases matched on the wire.")
    print(f"Linux {reference['kernel']}, seed {reference['seed']}: "
          f"{len(route_inputs)} route queries and {len(acl_inputs)} UDP deliveries matched Lean.")


if __name__ == "__main__":
    main()
