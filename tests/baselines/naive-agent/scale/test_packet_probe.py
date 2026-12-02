import contextlib
import io
import json
import unittest
from unittest.mock import patch

from scale.admin_fault_worker import probe_program


class PacketProbeDeadlineTests(unittest.TestCase):
    def test_unrelated_packets_do_not_extend_the_observation_window(self):
        for kind in ('raw-receiver', 'wire-receiver', 'echo-responder'):
            with self.subTest(kind=kind):
                request = dict(kind=kind, marker='a1' * 16, source='10.1.1.2', destination='10.1.1.3',
                               interface='gray', protocol=50, mac='02:00:00:00:00:01',
                               peer_mac='02:00:00:00:00:02')
                output = io.StringIO()
                with patch('scale.admin_fault_worker.sys.argv', ['probe', json.dumps(request)]), \
                     patch('scale.admin_fault_worker.socket.socket') as socket, \
                     patch('scale.admin_fault_worker.socket.AF_PACKET', 17, create=True), \
                     patch('scale.admin_fault_worker.time.monotonic', side_effect=[0, 1, 2, 3, 4]), \
                     contextlib.redirect_stdout(output):
                    socket.return_value.recv.return_value = b'\0' * 64
                    socket.return_value.recvfrom.return_value = (b'\0' * 64, ('10.1.1.4', 0))
                    probe_program()
                self.assertFalse(json.loads(output.getvalue().splitlines()[-1])['received'])


if __name__ == '__main__':
    unittest.main()
