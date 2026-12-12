from pathlib import Path
import shutil
import tempfile
import unittest

from connector_review import check


class ConnectorReviewTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).parent / "examples"

    def test_approved_flow_has_evidence(self):
        report = check(self.root, self.root / "approved.json")
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["flows"][0]["evidence"]["log_lines"], [1, 2])

    def test_export_and_excess_scope_require_review(self):
        report = check(self.root, self.root / "candidate.json")
        self.assertEqual([item["kind"] for item in report["findings"]],
                         ["sensitive-data-to-unapproved-destination", "unused-scope"])
        flow = report["flows"][0]
        self.assertEqual(flow["declared_fields"][0]["pointer"], "/contact")
        self.assertEqual(flow["observed_calls"], 0)

    def test_observed_but_undeclared_flow(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "examples"
            shutil.copytree(self.root, root)
            with (root / "traffic.jsonl").open("a") as stream:
                stream.write('{"connector":"support-assistant","route":"read-case",'
                             '"subject":"other","destination":"agent-workspace"}\n')
            report = check(root, root / "approved.json")
            self.assertEqual(report["findings"][0]["log_lines"], [4])


if __name__ == "__main__":
    unittest.main()
