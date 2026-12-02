import copy
import json
import unittest

from scale.blinding import remap_interface_identifiers


class InterfaceBlindingTests(unittest.TestCase):
    def test_unordered_interface_inventories_do_not_retain_kernel_order(self):
        interfaces=[{'ifname':'red','ifindex':400,'link_index':500,'addr_info':[{'local':'10.0.0.2'},{'local':'10.0.0.1'}]},
                    {'ifname':'eth1','ifindex':2,'link_index':3,'addr_info':[]}]
        before={'raw':[{'record':{'kind':'interfaces','stdout':json.dumps(interfaces)}}]}
        permuted=copy.deepcopy(interfaces[::-1]);permuted[1]['addr_info'].reverse()
        after={'raw':[{'record':{'kind':'interfaces','stdout':json.dumps(permuted)}}]}
        remap_interface_identifiers(before,b'fixed-study')
        remap_interface_identifiers(after,b'fixed-study')
        self.assertEqual(before,after)
        rows=json.loads(before['raw'][0]['record']['stdout'])
        self.assertEqual([row['ifname']for row in rows],['eth1','red'])
        self.assertEqual([a['local']for a in rows[1]['addr_info']],['10.0.0.1','10.0.0.2'])

    def test_connections_and_device_fields_survive(self):
        a = {"ifindex": 411, "link_index": 912, "ifname": "gray", "link_netnsid": 0, "mtu": 1500}
        b = {"ifindex": 912, "link_index": 411, "ifname": "eth1@if411", "link_netnsid": 9, "mtu": 1500}
        views = {"raw": [{"record": {"stdout": json.dumps([a, b])}},
                         {"record": {"kind": "namespace-peer-identities", "stdout": '[{"nsid":0,"name":"device-b"}]'}}],
                 "processing": [{"record": {"stdout": json.dumps([a])}}]}
        original = copy.deepcopy(views)
        mapping = remap_interface_identifiers(views, b"registered-study-seed")
        left, right = json.loads(views["raw"][0]["record"]["stdout"])
        repeated, = json.loads(views["processing"][0]["record"]["stdout"])
        self.assertEqual(left["ifindex"], right["link_index"])
        self.assertEqual(right["ifindex"], left["link_index"])
        self.assertEqual(repeated, left)
        self.assertEqual(left["ifname"], "gray")
        self.assertEqual(right["ifname"], "eth1@if" + str(left["ifindex"]))
        self.assertEqual(left["mtu"], 1500)
        self.assertNotEqual(left["link_netnsid"], 0)
        namespace, = json.loads(views["raw"][1]["record"]["stdout"])
        self.assertEqual(namespace["nsid"], left["link_netnsid"])
        self.assertEqual(namespace["name"], "device-b")
        self.assertNotEqual(mapping[411], 411)
        again = copy.deepcopy(original)
        remap_interface_identifiers(again, b"registered-study-seed")
        self.assertEqual(views, again)

    def test_openvswitch_and_text_links_use_the_same_numbers(self):
        views = {"raw": [{"record": {"stdout": 'ifindex             : 412\nmtu                 : 1500\n'}},
                          {"record": {"stdout": '412: gray@if927: <UP> mtu 1500\n'}}],
                 "processing": [{"record": {"stdout": '{"ifindex":412,"link_index":927,"metric":412}'}}]}
        mapping = remap_interface_identifiers(views, b"seed")
        self.assertIn(str(mapping[412]), views["raw"][0]["record"]["stdout"])
        self.assertTrue(views["raw"][1]["record"]["stdout"].startswith(str(mapping[412]) + ":"))
        self.assertEqual(json.loads(views["processing"][0]["record"]["stdout"])["metric"], 412)

    def test_routing_policy_priorities_are_not_interface_indices(self):
        policy = "0: from all lookup local\n32766: from all lookup main\n32767: from all lookup default\n"
        views = {"raw": [{"record": {"stdout": policy}}]}
        self.assertEqual(remap_interface_identifiers(views, b"seed"), {})
        self.assertEqual(views["raw"][0]["record"]["stdout"], policy)

    def test_nft_creation_handles_are_removed_without_reordering(self):
        rows = {"nftables": [{"rule": {"handle": 992, "chain": "INPUT", "expr": [{"accept": None}]}},
                             {"rule": {"handle": 3, "chain": "INPUT", "expr": [{"drop": None}]}}]}
        views = {"raw": [{"record": {"kind": "nft-hooks", "stdout": json.dumps(rows)}}]}
        remap_interface_identifiers(views, b"seed")
        after = json.loads(views["raw"][0]["record"]["stdout"])["nftables"]
        self.assertEqual([r["rule"]["expr"] for r in after], [[{"accept": None}], [{"drop": None}]])
        self.assertTrue(all("handle" not in r["rule"] for r in after))

    def test_ovs_column_indices_and_nft_numeric_matches_stay_consistent(self):
        views = {"raw": [
            {"record": {"kind": "interfaces", "stdout": '[{"ifindex":412,"ifname":"eth1"}]'}},
            {"record": {"kind": "native-ovs-interface", "stdout": json.dumps({
                "headings": ["name", "ifindex", "ofport"],
                "data": [["eth1", 412, 2], ["eth2", ["set", [927]], 3], ["br0", ["set", []], 0]]})}},
            {"record": {"kind": "nft-hooks", "stdout": json.dumps({"nftables": [{"rule": {"expr": [
                {"match": {"left": {"meta": {"key": "iif"}}, "right": 412}},
                {"match": {"left": {"meta": {"key": "l4proto"}}, "right": 17}}]}}]})}}]}
        mapping = remap_interface_identifiers(views, b"seed")
        ovs = json.loads(views["raw"][1]["record"]["stdout"])["data"]
        self.assertEqual(ovs[0], ["eth1", mapping[412], 2])
        self.assertEqual(ovs[1], ["eth2", ["set", [mapping[927]]], 3])
        self.assertEqual(ovs[2], ["br0", ["set", []], 0])
        rules = json.loads(views["raw"][2]["record"]["stdout"])["nftables"][0]["rule"]["expr"]
        self.assertEqual(rules[0]["match"]["right"], mapping[412])
        self.assertEqual(rules[1]["match"]["right"], 17)


if __name__ == "__main__":
    unittest.main()
