import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("audit_provenance", ROOT / "scripts/audit-provenance.py")
AUDIT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUDIT)


class ProvenanceAuditTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.document = json.loads((ROOT / "docs/sbom/botrange-image.spdx.json").read_text())
        cls.records = AUDIT.unresolved(cls.document)

    def test_preserves_every_unresolved_coordinate(self):
        source = [
            item for item in self.document.get("packages", [])
            if "NOASSERTION" in (item.get("licenseConcluded"), item.get("licenseDeclared"))
        ]
        self.assertEqual(len(self.records), len(source))
        coordinates = {(item["name"], item["version"], item["spdx_id"]) for item in self.records}
        self.assertEqual(len(coordinates), len(self.records))
        self.assertTrue(all(item["review"] == "pending_source_evidence" for item in self.records))

    def test_review_surface_contains_no_host_paths_or_approval(self):
        encoded = json.dumps(self.records)
        for forbidden in ("/" + "Users/", "C:" + "\\\\Users\\\\", "file://"):
            self.assertNotIn(forbidden, encoded)
        self.assertNotIn('"review": "approved"', encoded)

    def test_cli_reports_entries_and_name_rollup(self):
        result = subprocess.run([sys.executable, ROOT / "scripts/audit-provenance.py"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"noassertion_entries={len(self.records)}", result.stdout)
        self.assertIn(f"unique_names={len({item['name'] for item in self.records})}", result.stdout)
        self.assertIn("legal_approval=false", result.stdout)


if __name__ == "__main__":
    unittest.main()
