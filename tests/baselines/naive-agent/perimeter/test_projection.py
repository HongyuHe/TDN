import ipaddress
import unittest

from perimeter.run import observed_addresses


class PerimeterAddressTests(unittest.TestCase):
    def test_all_aliases_and_both_address_families_are_retained(self):
        addresses = [dict(family='inet', local='10.1.4.'+str(i), scope='global') for i in range(8, 64)]
        addresses += [dict(family='inet', local='127.0.0.1', scope='host'),
                      dict(family='inet6', local='fd00::1', scope='global')]
        primary, namespace = observed_addresses(dict(addresses=addresses))
        self.assertEqual(primary, int(ipaddress.ip_address('10.1.4.8')))
        self.assertEqual(namespace, [int(ipaddress.ip_address(a['local'])) +
                                    (2**128 if a['family'] == 'inet6' else 0) for a in addresses])

    def test_address_free_interface_remains_address_free(self):
        self.assertEqual(observed_addresses(dict(addresses=[])), (None, []))


if __name__ == '__main__':
    unittest.main()
