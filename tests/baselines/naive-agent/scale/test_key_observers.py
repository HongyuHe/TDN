import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "scripts/construction/evidence"))
from ike_key_context import attest, installations, live_children


def parent(left=True):
    child = {"uniqueid": "5", "reqid": "17", "protocol": "ESP", "mode": "TUNNEL", "state": "INSTALLED",
             "spi-in": "00000101" if left else "00000102", "spi-out": "00000102" if left else "00000101"}
    return {"version": "2", "state": "ESTABLISHED", "initiator-spi": "0000000000000011",
            "responder-spi": "0000000000000022", "local-host": "10.0.0.1" if left else "10.0.0.2",
            "remote-host": "10.0.0.2" if left else "10.0.0.1", "child-sas": {"data-5": child}}


KERNEL = """src 10.0.0.1 dst 10.0.0.2
  proto esp spi 0x00000102 reqid 17 mode tunnel
src 10.0.0.2 dst 10.0.0.1
  proto esp spi 0x00000101 reqid 17 mode tunnel
"""


class KeyOrigin(unittest.TestCase):
    def test_peers_and_surviving_child_agree(self):
        receipts = []
        for side in (True,False):
            p = parent(side)
            events = installations("child-updown", {"up": b"yes", "peer": p})
            p["responder-spi"] = "0000000000000033"
            receipts.append(attest("gateway", events, live_children([{"peer":p}]), KERNEL))
        self.assertEqual(receipts[0], receipts[1])
        self.assertTrue(receipts[0]["active"])

    def test_missing_or_unmatched_record_has_no_verdict(self):
        p = parent()
        active = live_children([{"peer":p}])
        events = installations("child-updown", {"up":b"yes","peer":p})
        with self.assertRaises(ValueError):
            attest("gateway", [], active, KERNEL)
        with self.assertRaises(ValueError):
            attest("gateway", events, active, KERNEL.replace("mode tunnel","mode transport"))
        with self.assertRaises(ValueError):
            attest("gateway", events, active + active, KERNEL)
        with self.assertRaises(ValueError):
            attest("gateway", events, [], KERNEL)
        self.assertFalse(attest("gateway", events, [], "")["active"])

    def test_rekey_uses_new_child_and_down_creates_no_origin(self):
        p = parent()
        original = p["child-sas"]["data-5"]
        new = {**original, "uniqueid": "6", "spi-out": "00000202"}
        old = installations("child-updown", {"up":b"yes","peer":p})
        self.assertEqual(installations("child-updown", {"peer":p}), [])
        p["child-sas"] = {"data":{"old": original, "new":new}}
        fresh = installations("child-rekey", {"peer":p})
        self.assertEqual(old[0]["origin"], fresh[0]["origin"])
        self.assertNotEqual(old[0]["key_context"], fresh[0]["key_context"])


if __name__ == "__main__":
    unittest.main()
