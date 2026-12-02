from types import SimpleNamespace
import unittest

from scale.admin_fault_worker import configuration


class RuleReadbackTests(unittest.TestCase):
    def read(self, action='ACCEPT', source='10.0.1.1/32'):
        raw=f'-P FORWARD DROP\n-A FORWARD -s {source} -d 10.0.2.1/32 -i left -o right -p tcp -m tcp --dport 80 -j {action}\n'
        net=SimpleNamespace(case='gray-ordinary-http',anchor='firewall',node=lambda *args:SimpleNamespace(stdout=raw))
        state={'inserted':[dict(device='firewall',chain='FORWARD',tokens=[
            '-i','left','-o','right','-s','10.0.1.1/32','-d','10.0.2.1/32','-p','tcp','--dport','80','-j','ACCEPT'])]}
        return configuration(net,state)

    def test_canonical_rule_order_preserves_the_match(self):
        self.assertTrue(self.read()['configuration_observed'])

    def test_action_changes_are_not_discarded(self):
        self.assertFalse(self.read(action='DROP')['configuration_observed'])

    def test_address_changes_are_not_discarded(self):
        self.assertFalse(self.read(source='10.0.1.2/32')['configuration_observed'])


if __name__=='__main__':unittest.main()
