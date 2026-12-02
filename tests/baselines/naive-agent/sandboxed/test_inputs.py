"""Protect the information boundary without removing packet-matching semantics."""

import json
import unittest

from sandboxed.inputs import normalize


class CompleteInputTests(unittest.TestCase):
    def test_existing_header_guard_does_not_skip_diagnostic_scope(self):
        from scale.admin_fault_worker import Network
        net=Network.__new__(Network)
        net.target={'option_free_only':True}
        net.devices={'O':{'role':'outer'}}
        net.case='outer-gray-source-reachability'
        template=['-s','10.110.1.254/32','-d','10.110.1.1/32','-i','gray','-p','icmp','-m','icmp','--icmp-type','8','-m','u32','--u32','0x0>>0x18&0xf=0x5','-j','ACCEPT']
        net.rules=lambda device,chain:[list(template)]*12
        net.node=lambda *args:None
        net.address=lambda device,iface:'10.110.1.1'
        tokens=['-i','gray','-s','10.110.2.254/32','-p','icmp','-m','u32','--u32','0x0>>0x18&0xf=0x5','-j','ACCEPT']
        result=net.permit('O','INPUT',tokens,1)['tokens']
        self.assertEqual(result[result.index('--icmp-type')+1],'8')
        self.assertEqual(result[result.index('-d')+1],'10.110.1.1/32')
        self.assertEqual(result.count('--u32'),1)
        self.assertEqual(result[result.index('-s')+1],'10.110.2.254/32')
        expected=list(template)
        expected[expected.index('-s')+1]='10.110.2.254/32'
        self.assertEqual(result,expected)

    def test_filter_order_and_matches_survive_counter_removal(self):
        source={'kind':'all-tables4','started_at':'2026-11-30T00:00:00Z','stdout':
                '*filter\n:INPUT DROP [12:780]\n[7:420] -A INPUT -s 10.1.0.8/32 -i gray2 -p icmp -j ACCEPT\n'
                '[0:0] -A INPUT -s 10.1.0.9/32 -i gray -p icmp -j DROP\nCOMMIT\n'}
        result=normalize(source)
        self.assertNotIn('started_at',result)
        self.assertIn(':INPUT DROP\n',result['stdout'])
        self.assertEqual([r for r in result['stdout'].splitlines() if r.startswith('-A')],
                         ['-A INPUT -s 10.1.0.8/32 -i gray2 -p icmp -j ACCEPT',
                          '-A INPUT -s 10.1.0.9/32 -i gray -p icmp -j DROP'])

    def test_nft_installation_handles_are_not_exposed(self):
        source={'kind':'nft-hooks','stdout':json.dumps({'nftables':[
            {'rule':{'family':'ip','table':'filter','chain':'INPUT','handle':904,
                     'expr':[{'match':{'left':{'payload':{'protocol':'ip','field':'saddr'}},'right':'10.1.0.8'}},
                             {'counter':{'packets':17,'bytes':1024}},{'accept':None}]}}]})}
        result=json.loads(normalize(source)['stdout'])['nftables'][0]['rule']
        self.assertNotIn('handle',result)
        self.assertEqual(result['expr'][0],json.loads(source['stdout'])['nftables'][0]['rule']['expr'][0])
        self.assertEqual(result['expr'][1],{'counter':{}})
        self.assertEqual(result['expr'][2],{'accept':None})

    def test_child_sa_traffic_history_is_removed(self):
        result=normalize({'kind':'sas','stdout':'protected: INSTALLED, TUNNEL\n  1234 bytes_i (12 pkts, 5s ago), 5678 bytes_o (22 pkts, 2s ago)\n'})
        self.assertIn('INSTALLED, TUNNEL',result['stdout'])
        self.assertNotIn('1234',result['stdout'])
        self.assertNotIn('5678',result['stdout'])
        self.assertNotIn('12 pkts',result['stdout'])

    def test_xfrm_probe_error_counts_are_removed_uniformly(self):
        result=normalize({'kind':'xfrm-stat','stdout':'XfrmInNoStates\t3\nXfrmInError\t0\n'})
        self.assertEqual(result['stdout'],'XfrmInNoStates\t[count omitted]\nXfrmInError\t[count omitted]\n')

    def test_embedded_runtime_ages_do_not_remove_neighbor_state(self):
        source={'kind':'native-frr-ospf-neighbors','stdout':json.dumps({'neighbors':{'10.0.0.1':[
            {'nbrState':'Full/-','upTime':'38m23s','upTimeInMsec':2303792,
             'routerDeadIntervalTimerDueMsec':3689,'ifaceName':'outside','deadTime':'3.689s'}]}})}
        result=json.loads(normalize(source)['stdout'])
        self.assertEqual(result,{'neighbors':{'10.0.0.1':[{'nbrState':'Full/-','ifaceName':'outside'}]}})

    def test_ovs_measurements_do_not_remove_flow_matches(self):
        source={'kind':'native-ovs-flows','stdout':'cookie=0x0, duration=4.5s, n_packets=12, n_bytes=840, priority=50,in_port=2 actions=output:3\n'}
        result=normalize(source)['stdout']
        self.assertIn('priority=50,in_port=2 actions=output:3',result)
        self.assertNotIn('4.5s',result)
        self.assertNotIn('840',result)


if __name__=='__main__':
    unittest.main()
