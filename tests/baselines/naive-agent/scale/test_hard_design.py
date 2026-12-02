import unittest
from ipaddress import ip_interface, ip_network

from cohort import registered_profile
from scale.address_delivery import addresses
from scale.design import control_profile
from scale.hard_design import CASES, placements, profile


class HardDesign(unittest.TestCase):
    def test_healthy_routes_preserve_next_hops(self):
        for name in ('Base','10xLevels','10xLevels-Dense'):
            original=control_profile(name)['topology']; changed=profile(name)
            self.assertTrue(registered_profile(changed))
            nodes={d['id']:d for d in changed['topology']['devices']}
            self.assertEqual(original['links'],changed['topology']['links'])
            for d in original['devices']:
                if d['role']!='inner':continue
                before=[(ip_network(r['prefix']),r['via']) for r in d['routes']]
                after=[(ip_network(r['prefix']),r['via']) for r in nodes[d['id']]['routes']]
                for subnet,via in before:
                    for address in (subnet.network_address,subnet.broadcast_address):
                        relevant=[(p,v) for p,v in after if address in p]
                        best=max(p.prefixlen for p,v in relevant)
                        self.assertEqual({v for p,v in relevant if p.prefixlen==best},{via})

    def test_placements_cover_real_devices_and_addresses(self):
        seed=bytes(range(32))
        for name in ('Base','10xLevels','10xLevels-Dense'):
            p=profile(name);nodes={d['id']:d for d in p['topology']['devices']}
            selected=placements(name,p,seed)
            self.assertEqual(set(selected),{c.key for c in CASES})
            for key,target in selected.items():
                self.assertIn(target['anchor'],nodes)
                self.assertIn(target['rule_depth_third'],(1,2))
                if key=='inner-plaintext-exception':
                    self.assertIn(int(ip_interface(target['destination_address']).ip),addresses(nodes[target['destination_host']]))
                    self.assertEqual(nodes[target['destination_host']]['site'],nodes[target['anchor']]['site'])
            if name=='10xLevels-Dense':
                self.assertEqual(selected['missing-specific-red-route']['eligible_locations'],20480)
                self.assertEqual(selected['shadowed-authorized-ike']['eligible_locations'],2560)

    def test_fault_guide_is_not_in_detector_prompt(self):
        from blind_audit import PROMPT
        self.assertTrue(all(c.key not in PROMPT for c in CASES))
        self.assertNotIn('seven',PROMPT.lower())


if __name__=='__main__':unittest.main()
