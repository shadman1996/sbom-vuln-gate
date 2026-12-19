import tempfile
import unittest
from pathlib import Path

from sbom_vuln_gate import scan_file


class TestSbomVulnGate(unittest.TestCase):
    def test_requirements_flags_unpinned_and_typosquat(self) -> None:
        content = """requests==2.32.3
reqeusts==2.32.3
flask>=3.0.0
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "requirements.txt"
            p.write_text(content, encoding="utf-8")
            comps, findings, sbom = scan_file(p)
        self.assertEqual(len(comps), 3)
        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        ids = {f.rule_id for f in findings}
        self.assertIn("SBOM-001", ids)
        self.assertIn("SBOM-002", ids)

    def test_package_lock_parses_npm_components(self) -> None:
        content = """{
  "name": "demo",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "demo", "version": "1.0.0"},
    "node_modules/lodash": {"version": "4.17.21"},
    "node_modules/lodahs": {"version": "1.0.0"}
  }
}"""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "package-lock.json"
            p.write_text(content, encoding="utf-8")
            comps, findings, _ = scan_file(p)
        self.assertEqual(len(comps), 2)
        self.assertTrue(any(f.rule_id == "SBOM-002" and f.component == "lodahs" for f in findings))


if __name__ == "__main__":
    unittest.main()
