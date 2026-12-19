"""Print auditable Trivy metadata without changing the scanner's exit status."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def summarize(path: Path) -> None:
    report = json.loads(path.read_text(encoding="utf-8"))
    for result in report.get("Results", []):
        findings = result.get("Vulnerabilities") or []
        print(
            json.dumps(
                {
                    "target": result.get("Target"),
                    "type": result.get("Type"),
                    "finding_count": len(findings),
                },
                ensure_ascii=False,
            )
        )
        for finding in findings:
            print(
                json.dumps(
                    {
                        key: finding.get(key)
                        for key in (
                            "VulnerabilityID",
                            "PkgName",
                            "InstalledVersion",
                            "FixedVersion",
                            "Severity",
                            "Status",
                        )
                    },
                    ensure_ascii=False,
                )
            )


if __name__ == "__main__":
    summarize(Path(sys.argv[1]))
