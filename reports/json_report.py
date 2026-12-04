"""JSON report generation for security scan results."""

import json
from datetime import datetime
from pathlib import Path

from models.finding import Finding
from reports.risk_scorer import RiskScorer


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

        # Calculate risk information
        counts = RiskScorer.get_summary_counts(findings)
        score = RiskScorer.calculate_score(findings)
        risk_level, risk_description = RiskScorer.classify_risk(score)

        # Build report structure
        report = {
            "metadata": {
                "target": target_url,
                "scan_timestamp": datetime.now().isoformat(),
                "scanner_version": "Phase 3",
            },
            "risk_assessment": {
                "overall_score": score,
                "risk_level": risk_level,
                "risk_description": risk_description,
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
