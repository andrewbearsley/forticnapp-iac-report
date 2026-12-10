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
        self.assertIn("2 scans of andrewbearsley/lacework-iac-scan-example@main", page)
        self.assertIn("Fixed in period", page)
        self.assertIn('class="st fixed"', page)
        self.assertNotIn("<b>1.4.4, 7.2.1</b>", page)

    def test_branch_scan_does_not_hide_fixes_on_main(self):
        tmp = pathlib.Path(tempfile.mkdtemp())
        for f in RESULTS.glob("*.json"):
            (tmp / f.name).write_text(f.read_text())
        stale = json.loads((RESULTS / "scan-1.json").read_text())
        stale.update(gitBranch="old-feature", completedAt="2026-12-31T00:00:00Z")
        (tmp / "scan-3.json").write_text(json.dumps(stale))
        out = tmp / "period.html"
        r = run(tmp, "--branch", "main", "--group", "pci", "--map", MAP, "--html", out)
        self.assertEqual(r.returncode, 0)
        self.assertIn('class="st fixed"', out.read_text())
        mixed = run(tmp, "--html", tmp / "mixed.html")
        self.assertIn("more than one branch", mixed.stderr)


    def test_branch_names_are_escaped(self):
        tmp = pathlib.Path(tempfile.mkdtemp())
        scan = json.loads((RESULTS / "scan-1.json").read_text())
        scan["gitBranch"] = "<script>x</script>"
        (tmp / "a.json").write_text(json.dumps(scan))
        scan["completedAt"] = "2026-12-31T00:00:00Z"
        (tmp / "b.json").write_text(json.dumps(scan))
        out = tmp / "period.html"
        run(tmp, "--html", out)
        self.assertNotIn("<script>", out.read_text())

    def test_since_drops_older_results(self):
        out = pathlib.Path(tempfile.mkdtemp()) / "period.html"
        r = run(RESULTS, "--since", "2026-12-10", "--html", out)
        self.assertEqual(r.returncode, 0)
        page = out.read_text()
        self.assertIn("1 scan of ", page)       # a folder always gives a period report
        self.assertIn("period report", page)

class Errors(unittest.TestCase):
    def test_missing_result_exits_2(self):
        r = run("missing.json", "--summary")
        self.assertEqual(r.returncode, 2)
        self.assertIn("cannot read missing.json", r.stderr)


if __name__ == "__main__":
    unittest.main()
