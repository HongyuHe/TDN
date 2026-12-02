from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

BENCH = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BENCH))

from measure import typecheck
from scale.peer_admission import SOURCE, evidence
from scale.verification import REGISTERED_PROOF_SUITES
from tdn_evidence.parsers.execution import empty_device


def records():
    devices, observed, ids, bindings, interfaces = [], [], {}, [], []
    for site, other, local, remote in (("A", "B", 1, 2), ("B", "A", 2, 1)):
        outer = "O_" + site
        local_ip, remote_ip = "10.0.0." + str(local), "10.0.0." + str(remote)
        devices.extend([
            dict(id="I_" + site, role="inner", site=site, level="S1", tunnel=dict(local=local_ip, peer="I_" + other)),
            dict(id=outer, role="outer", site=site,
                 interfaces=[dict(name="gray", zone="gray"), dict(name="black", zone="black")],
                 tunnel=dict(outside="black", flows=[dict(inside="gray", local=local_ip + "/32", remote=remote_ip + "/32")])),
        ])
        owner = len(observed)
        ids[outer] = owner
        d = empty_device()
        d["forwardRules"] = [dict(atoms=[], verdict="allow")]
        for direction, src, dst in (("egressPolicies", local, remote), ("ingressPolicies", remote, local)):
            policy = dict(id=17, tag=2, priority=5, sender=src, receiver=dst, requiredSpi=24,
                          sourceLow=0x0A000000 + src, sourceHigh=0x0A000000 + src,
                          destinationLow=0x0A000000 + dst, destinationHigh=0x0A000000 + dst)
            d[direction] = [policy]
            d["states"].append(dict(reqid=17, spi=24, sender=src, receiver=dst))
        observed.append(d)
        for name in ("gray", "black"):
            bindings.append(dict(interfaceId=outer + ":" + name, portId=len(interfaces), ownerId=owner,
                                 ownerDeviceId=outer, observationIds=["links"], observedUp=True, mtu=1400))
            interfaces.append(dict(owner=owner, name=name, stack=[], canOriginateTraffic=False))
    return {"devices": devices}, dict(devices=observed, deviceIds=ids, ports=interfaces, ifaceBindings=bindings,
        portIds={r["interfaceId"]: r["portId"] for r in bindings}, validation={"snapshot": {}})


class OuterGrayPeerAdmissionTests(unittest.TestCase):
    def test_registered_check_distinguishes_denial_from_insufficient_evidence(self):
        self.assertIn("outer-peer-admission", REGISTERED_PROOF_SUITES)
        cases = [("healthy", "pass", None), ("gray", "rejected", "leave"), ("black", "rejected", "return"),
                 ("shadowed", "pass", None), ("no-state", "inconclusive", None),
                 ("partial-length", "inconclusive", None)]
        with TemporaryDirectory() as work:
            for key, status, direction in cases:
                with self.subTest(key=key):
                    intent, forwarding = records()
                    gateway = forwarding["devices"][0]
                    if key == "no-state":
                        gateway["states"] = []
                    elif key == "partial-length":
                        gateway["forwardRules"].insert(0, dict(atoms=[
                            {"l3PacketBytesRange": {"low": 600, "high": 700}}], verdict="deny"))
                    elif key != "healthy":
                        rule = dict(atoms=[{"ingress": {"name": "gray" if key == "shadowed" else key}},
                                           {"destinationPorts": {"ports": [4500]}}], verdict="deny")
                        gateway["forwardRules"].insert(1 if key == "shadowed" else 0, rule)
                    result = typecheck(SOURCE, Path(work) / key, evidence(intent, forwarding),
                                       set(SOURCE.read_text().splitlines()))
                    self.assertEqual(result["status"], status, result["errors"])
                    failures = result["failed_obligations"]
                    self.assertEqual(len(failures), int(direction is not None))
                    if direction:
                        self.assertIn(direction, failures[0])

    def test_missing_observation_requires_explicit_interface_census(self):
        intent, forwarding = records()
        key = "O_A:black"
        forwarding["portIds"].pop(key)
        forwarding["ifaceBindings"] = [r for r in forwarding["ifaceBindings"] if r["interfaceId"] != key]
        with self.assertRaises(KeyError):
            evidence(intent, forwarding)
        forwarding["validation"]["snapshot"]["ipv4_link_observations"] = {"absent_interfaces": [key]}
        result = evidence(intent, forwarding)
        self.assertEqual(result["unavailableInterfaces"], {key: "observed absent"})
        self.assertEqual(len(result["peerPairs"]), 2)
        self.assertEqual(sum(p["blackIface"] is None for p in result["peerPairs"]), 1)
