import ipaddress
import unittest

from scale.dense import topology
from scale.dense_worker import connections, inner_filters
from scale.panel import eligible
from scale.design import CASES


class DenseTopologyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = topology()

    def test_devices_and_security_levels_are_held_fixed(self):
        self.assertEqual(len(self.spec["devices"]), 213)
        self.assertEqual(len(self.spec["links"]), 292)
        self.assertEqual(len({d["level"] for d in self.spec["devices"] if d["role"] == "host"}), 20)

    def test_service_selectors_are_disjoint_and_cover_active_addresses(self):
        nodes = {d["id"]: d for d in self.spec["devices"]}
        for dev in nodes.values():
            if dev["role"] != "inner":
                continue
            networks = [ipaddress.ip_network(t["local_ts"]) for t in dev["tunnels"]]
            covered = [a for n in networks for a in n]
            self.assertEqual(len(set(covered)), 512)
            red = nodes[dev["id"].replace("_I_", "_R_")]
            observed = {ipaddress.ip_interface(a["address"]).ip for a in red["additional_addresses"]}
            observed.add(ipaddress.ip_interface(red["interfaces"][0]["address"]).ip)
            self.assertEqual(set(covered), observed)
            peer = nodes[dev["tunnel"]["peer"]]
            for local, remote in zip(dev["tunnels"], peer["tunnels"]):
                self.assertEqual(local["local"], remote["remote"])
                self.assertEqual(local["local_ts"], remote["remote_ts"])

    def test_red_destinations_have_only_host_routes(self):
        for dev in self.spec["devices"]:
            if dev["role"] != "inner":
                continue
            remote = ipaddress.ip_network(dev["tunnels"][-1]["remote_ts"])
            broad = ipaddress.ip_network(str(remote.network_address) + "/22", strict=False)
            routes = [ipaddress.ip_network(r["prefix"]) for r in dev["routes"]]
            matching = [r for r in routes if r.overlaps(broad)]
            self.assertEqual(len(matching), 512)
            self.assertTrue(all(r.prefixlen == 32 for r in matching))

    def test_every_existing_fault_has_an_eligible_location(self):
        for case in CASES:
            with self.subTest(case=case.key):
                self.assertTrue(eligible(self.spec, case.key))

    def test_every_forward_permission_retains_its_ipsec_guard(self):
        dev = next(d for d in self.spec["devices"] if d["role"] == "inner")
        original = '*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT DROP [0:0]\n-A INPUT -i lo -p tcp -j ACCEPT\nCOMMIT\n'
        rules = inner_filters(dev, original).splitlines()
        forward = [r for r in rules if r.startswith("-A FORWARD")]
        self.assertEqual(len(forward), 4096)
        self.assertTrue(all("--pol ipsec --mode tunnel --reqid" in r for r in forward))
        config = connections(dev)
        self.assertEqual(config.count("mode = tunnel"), 64)
        self.assertEqual(config.count("unique = never"), 64)


if __name__ == "__main__":
    unittest.main()
