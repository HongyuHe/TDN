"""Check imported trace diagnostics without treating a prefix as a delivery proof."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
MODULE = "TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4"
DATA = ROOT / "data/evidence/spec006-fragment-offset/spec005-size-field/spec004-wire-fields/DualStack_RedV4_GrayV4_BlackV4_SampleTrace.json"


class ForwardingReplayTests(unittest.TestCase):
    def check_trace(self, actions, checks, *, missing_endpoint=False):
        original = json.loads(DATA.read_text())
        records = {f"{MODULE}.witnessState{i}": original[f"{MODULE}.witnessState{i}"]
                   for i in range(len(actions) + 1)}
        records[f"{MODULE}.witnessActions"] = actions
        if missing_endpoint:
            del records[f"{MODULE}.witnessState{len(actions)}"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "record.json").write_text(json.dumps(records))
            file = root / "Trial.lean"
            file.write_text(f'import TDN.Import.IpTrace\nimport {MODULE}\nnamespace {MODULE}\n'
                            'read_ip_trace forwardingModel from "record.json"\n' + checks + '\n')
            return subprocess.run(["lake", "env", "lean", str(file)], cwd=ROOT,
                                  capture_output=True, text=True, timeout=60)

    def assert_checked(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_empty_trace_does_not_record_delivery(self):
        self.assert_checked(self.check_trace([], '''
example : recordedActions = [] := by native_decide
example : recordedState0.packetState.datapathStage ≠ .delivered := by native_decide
'''))

    def test_valid_prefix_does_not_record_delivery(self):
        self.assert_checked(self.check_trace(["route", "filter"], '''
example : rejectedRecordedSteps = [] := by native_decide
example : recordedState2.packetState.datapathStage ≠ .delivered := by native_decide
'''))

    def test_wrong_recorded_hop_is_reported(self):
        self.assert_checked(self.check_trace(["drop", "filter"], '''
example : rejectedRecordedSteps = [0] := by native_decide
'''))

    def test_missing_endpoint_is_rejected(self):
        result = self.check_trace(["route"], '', missing_endpoint=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("A trace requires an endpoint for every action", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
