from contextlib import redirect_stdout
import io
import unittest

from scripts.check_image_report import check


class ImageReportTests(unittest.TestCase):
    def test_gate_and_binary_coverage(self):
        os_result = {"Class": "os-pkgs", "Target": "Debian", "Packages": [{"Name": "libc6"}]}
        binary = {"Type": "gobinary", "Target": "/usr/local/bin/naabu", "Packages": [{"Name": "stdlib"}]}
        report = {"SchemaVersion": 2, "Results": [os_result, binary]}
        vulnerability = {"Severity": "CRITICAL", "VulnerabilityID": "example", "PkgName": "stdlib"}
        binary["Vulnerabilities"] = [vulnerability]
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(check(report), 0)
            vulnerability["FixedVersion"] = "2.0"
            self.assertEqual(check(report), 1)
            vulnerability["Severity"] = "HIGH"
            self.assertEqual(check(report), 0)
        self.assertIn("usr/local/bin/naabu: analyzed", output.getvalue())
        self.assertIn("usr/local/bin/httpx: not analyzed", output.getvalue())

    def test_missing_os_inventory_fails(self):
        with self.assertRaises(ValueError):
            check({"SchemaVersion": 2, "Results": []})
