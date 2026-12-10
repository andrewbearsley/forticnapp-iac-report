import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from xml.etree import ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOL = ROOT / "forticnapp_iac_report.py"
RESULTS = ROOT / "examples" / "results"
MAP = ROOT / "pci-dss-4" / "policy-map.tsv"


def run(*args):
    return subprocess.run([sys.executable, str(TOOL), *map(str, args)], capture_output=True, text=True)


class ScanReport(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.scan = RESULTS / "scan-2.json"

    def test_codequality_is_valid_gitlab_json(self):
        out = self.tmp / "cq.json"
        self.assertEqual(run(self.scan, "--codequality", out, "--min-severity", "high").returncode, 0)
        issues = json.loads(out.read_text())
        self.assertTrue(issues)
        for i in issues:
            self.assertEqual(set(i), {"description", "check_name", "fingerprint", "severity", "location"})
            self.assertIn(i["severity"], {"info", "minor", "major", "critical", "blocker"})
            self.assertFalse(i["location"]["path"].startswith("./"))
        self.assertEqual(len({i["fingerprint"] for i in issues}), len(issues))

    def test_junit_has_one_failure_per_failed_finding(self):
        out = self.tmp / "junit.xml"
        run(self.scan, "--junit", out, "--min-severity", "high")
        failures = ET.parse(out).getroot().findall(".//failure")
        data = json.loads(self.scan.read_text())
        expected = [f for f in data["findings"] if not f["pass"] and f["severity"] in ("Critical", "High")]
        self.assertEqual(len(failures), len(expected))

    def test_fail_on_match_sets_exit_code(self):
        self.assertEqual(run(self.scan, "--fail-on-match", "--min-severity", "critical").returncode, 1)
        self.assertEqual(run(self.scan, "--min-severity", "critical").returncode, 0)

    def test_pci_grouping_uses_custom_policy_names(self):
        out = self.tmp / "r.html"
        run(self.scan, "--group", "pci", "--html", out)
        self.assertIn("PCI DSS 4.0 requirement 1.3.1", out.read_text())


class PeriodReport(unittest.TestCase):
    def test_period_report_counts_fixed_findings(self):
        out = pathlib.Path(tempfile.mkdtemp()) / "period.html"
        self.assertEqual(run(RESULTS, "--group", "pci", "--map", MAP, "--html", out).returncode, 0)
        page = out.read_text()
        self.assertIn("2 scans of 1 repository", page)
        self.assertIn("Fixed in period", page)
        self.assertIn('class="st fixed"', page)
        self.assertNotIn("<b>1.4.4, 7.2.1</b>", page)


if __name__ == "__main__":
    unittest.main()
