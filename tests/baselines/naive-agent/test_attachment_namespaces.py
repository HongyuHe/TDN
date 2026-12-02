import unittest

from attachment_view import attachments


class AttachmentNamespaceTests(unittest.TestCase):
    def fixture(self):
        spec={'O':('outer',[('black','black')]),'F':('firewall',[('inside','black'),('outside','black')]),'B':('transport',[('black','black')]),'I':('inner',[('gray','gray')])}
        profile={'topology':{'devices':[dict(id=n,role=role,interfaces=[dict(name=p,zone=z)for p,z in ports])for n,(role,ports)in spec.items()]}}
        ports={'O':[dict(ifname='black',ifindex=2,link_index=3,link_netnsid=0)],
               'F':[dict(ifname='inside',ifindex=3,link_index=2,link_netnsid=0),dict(ifname='outside',ifindex=4,link_index=5,link_netnsid=1)],
               'B':[dict(ifname='black',ifindex=5,link_index=4,link_netnsid=0)],
               'I':[dict(ifname='gray',ifindex=3,link_index=2,link_netnsid=0)]}
        observed={'devices':[dict(device=n,role=spec[n][0],interfaces_ok=True,interfaces=p)for n,p in ports.items()],
                  'peer_devices':{'O':{0:'F'},'F':{0:'O',1:'B'},'B':{0:'F'},'I':{0:'B'}}}
        return profile,observed

    def test_reused_interface_numbers_require_reciprocal_namespaces(self):
        profile,observed=self.fixture();r=attachments(profile,observed)
        self.assertEqual(r['inside'],[['O','F']]);self.assertEqual(r['outside'],[['F','B']])

    def test_wrong_namespace_does_not_establish_an_attachment(self):
        profile,observed=self.fixture();observed['peer_devices']['F'][0]='I'
        self.assertEqual(attachments(profile,observed)['inside'],[])

    def test_ambiguous_legacy_inventory_fails_instead_of_guessing(self):
        profile,observed=self.fixture();observed.pop('peer_devices')
        with self.assertRaisesRegex(ValueError,'Ambiguous interface peer'):attachments(profile,observed)


if __name__=='__main__':unittest.main()
