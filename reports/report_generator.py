"""Main report generation orchestrator."""

from pathlib import Path

from models.finding import Finding
from reports.json_report import JSONReportGenerator
from reports.html_report import HTMLReportGenerator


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

    def get_severity_summary(self) -> dict:
        """Get severity count summary."""
        counts = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "total": len(self.findings),
        }

        for finding in self.findings:
            severity_str = str(finding.severity).lower()
            if severity_str in counts:
                counts[severity_str] += 1

        return counts

