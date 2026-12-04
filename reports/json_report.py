"""JSON report generation for security scan results."""

import json
from datetime import datetime
from pathlib import Path

from models.finding import Finding


class JSONReportGenerator:
    """Generate JSON formatted security reports."""

    @staticmethod
    def generate(
        target_url: str,
        findings: list[Finding],
        output_path: Path | str = "reports/scan_report.json",
    ) -> str:
        """
        Generate a JSON report from scan findings.

        Args:
            target_url: The website that was scanned
            findings: List of Finding objects from security checks
            output_path: Where to save the JSON report

        Returns:
            JSON string of the report
        """
        output_path = Path(output_path)

        # Count findings by severity
        counts = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "total": len(findings),
        }

        for finding in findings:
            severity_str = str(finding.severity).lower()
            if severity_str in counts:
                counts[severity_str] += 1

        # Build report structure
        report = {
            "metadata": {
                "target": target_url,
                "scan_timestamp": datetime.now().isoformat(),
                "scanner_version": "Phase 3.1",
            },
            "summary": {
                "critical": counts["critical"],
                "high": counts["high"],
                "medium": counts["medium"],
                "low": counts["low"],
                "total": counts["total"],
            },
            "findings": [
                {
                    "name": finding.name,
                    "severity": str(finding.severity),
                    "url": finding.url,
                    "description": finding.description,
                    "recommendation": finding.recommendation,
                }
                for finding in findings
            ],
        }

        # Write to file
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w") as f:
            json.dump(report, f, indent=2)

        return json.dumps(report, indent=2)

