import json
import unittest
from pathlib import Path

from api_data_diff import compare, inventory, render, strict_object


class TideTests(unittest.TestCase):
    def setUp(self):
        folder = Path(__file__).parent / "examples"
        self.before = json.loads((folder / "before.json").read_text())
        self.after = json.loads((folder / "after.json").read_text())

    def test_three_distinct_findings(self):
        self.assertEqual(
            [(f.kind, f.field.pointer) for f in compare(self.before, self.after)],
            [("classification-lowered", "/account_ref"), ("label-removed", "/contact_alias"),
             ("sensitive-field-added", "/recipients/*/email")],
        )
        self.assertEqual(compare(self.before, self.before), [])

    def test_unknown_class_fails_input(self):
        properties = self.after["components"]["schemas"]["Case"]["properties"]
        properties["case_id"]["x-data-classification"] = "sensitve"
        with self.assertRaisesRegex(ValueError, "unknown data classification"):
            inventory(self.after)

    def test_duplicate_inputs_fail(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            json.loads('{"x":1,"x":2}', object_pairs_hook=strict_object)

    def test_report_escapes_schema_strings(self):
        properties = self.after["components"]["schemas"]["Case"]["properties"]
        properties["<script>"] = {"type": "string", "x-data-classification": "sensitive"}
        page = render(compare(self.before, self.after))
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<script>", page)


if __name__ == "__main__":
    unittest.main()
