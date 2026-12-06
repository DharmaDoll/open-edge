"""Evaluate the Trivy JSON report for the open-edge release image."""
import json
import sys
from pathlib import Path

TOOLS = ("subfinder", "dnsx", "naabu", "httpx")


def check(report):
    results = report["Results"]
    if report.get("SchemaVersion") != 2 or not any(
        r.get("Class") == "os-pkgs" and r.get("Packages") for r in results
    ):
        raise ValueError("OS package inventory missing or unsupported report format")

    critical = []
    covered = set()
    for result in results:
        target = result["Target"].removeprefix("/")
        if result.get("Type") == "gobinary" and result.get("Packages"):
            covered.add(target)
        for vuln in result.get("Vulnerabilities", []):
            if vuln.get("Severity") == "CRITICAL" and vuln.get("FixedVersion"):
                critical.append((target, vuln["VulnerabilityID"], vuln["PkgName"], vuln["FixedVersion"]))

    for tool in TOOLS:
        path = f"usr/local/bin/{tool}"
        print(f"{path}: " + ("analyzed" if path in covered else "not analyzed"))
    print(f"Fixable CRITICAL findings: {len(critical)}")
    for item in critical:
        print(*item, sep=" | ")
    return 1 if critical else 0


if __name__ == "__main__":
    sys.exit(check(json.loads(Path(sys.argv[1]).read_text())))
