"""Main report generation orchestrator."""

from pathlib import Path

from models.finding import Finding
from reports.json_report import JSONReportGenerator
from reports.html_report import HTMLReportGenerator
from reports.risk_scorer import RiskScorer


class ReportGenerator:
    """Generate comprehensive security reports in multiple formats."""

    def __init__(
        self,
        target_url: str,
        findings: list[Finding],
        output_dir: Path | str = "reports",
    ):
        """
        Initialize report generator with scan results.

        Args:
            target_url: The website that was scanned
            findings: List of Finding objects from security checks
            output_dir: Directory to save reports to
        """
        self.target_url = target_url
        self.findings = findings
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate_all(self) -> dict[str, Path]:
        """
        Generate all report formats and return paths.

        Returns:
            Dictionary with report type as key and Path as value
        """
        reports = {}

        # Generate JSON report
        json_path = self.output_dir / "scan_report.json"
        JSONReportGenerator.generate(self.target_url, self.findings, json_path)
        reports["json"] = json_path

        # Generate HTML report
        html_path = self.output_dir / "scan_report.html"
        HTMLReportGenerator.generate(self.target_url, self.findings, html_path)
        reports["html"] = html_path

        return reports

    def get_risk_summary(self) -> dict:
        """Get risk assessment summary."""
        counts = RiskScorer.get_summary_counts(self.findings)
        score = RiskScorer.calculate_score(self.findings)
        risk_level, risk_description = RiskScorer.classify_risk(score)

        return {
            "score": score,
            "level": risk_level,
            "description": risk_description,
            "counts": counts,
        }
