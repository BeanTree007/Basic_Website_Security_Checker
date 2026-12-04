"""Tests for JSON report generation."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from models.finding import Finding, Severity
from reports.json_report import JSONReportGenerator


class TestJSONReportGeneration:
    """Test JSON report creation and format."""

    def test_generate_empty_findings(self):
        """Generate report with no findings."""
        with TemporaryDirectory() as tmpdir:
            output_path = Path(tmpdir) / "report.json"
            json_str = JSONReportGenerator.generate(
                "https://example.com",
                [],
                output_path,
            )
            report = json.loads(json_str)

            assert report["metadata"]["target"] == "https://example.com"
            assert report["summary"]["total"] == 0
            assert len(report["findings"]) == 0

    def test_generate_with_findings(self):
        """Generate report with multiple findings."""
        with TemporaryDirectory() as tmpdir:
            output_path = Path(tmpdir) / "report.json"
            findings = [
                Finding(
                    name="Missing Header",
                    severity=Severity.MEDIUM,
                    url="https://example.com",
                    description="CSP header missing",
                    recommendation="Add CSP header",
                ),
                Finding(
                    name="Exposed File",
                    severity=Severity.HIGH,
                    url="https://example.com/.env",
                    description="Sensitive file exposed",
                    recommendation="Remove sensitive files",
                ),
            ]
            json_str = JSONReportGenerator.generate(
                "https://example.com",
                findings,
                output_path,
            )
            report = json.loads(json_str)

            assert report["summary"]["high"] == 1
            assert report["summary"]["medium"] == 1
            assert report["summary"]["total"] == 2
            assert len(report["findings"]) == 2

    def test_report_structure(self):
        """Report has correct structure."""
        with TemporaryDirectory() as tmpdir:
            output_path = Path(tmpdir) / "report.json"
            findings = [
                Finding(
                    name="Test",
                    severity=Severity.LOW,
                    url="https://example.com",
                    description="Description",
                    recommendation="Recommendation",
                )
            ]
            json_str = JSONReportGenerator.generate(
                "https://example.com",
                findings,
                output_path,
            )
            report = json.loads(json_str)

            # Check top-level keys
            assert "metadata" in report
            assert "risk_assessment" in report
            assert "summary" in report
            assert "findings" in report

            # Check metadata
            assert "target" in report["metadata"]
            assert "scan_timestamp" in report["metadata"]
            assert "scanner_version" in report["metadata"]

            # Check risk assessment
            assert "overall_score" in report["risk_assessment"]
            assert "risk_level" in report["risk_assessment"]
            assert "risk_description" in report["risk_assessment"]

            # Check summary counts
            assert all(k in report["summary"] for k in ["critical", "high", "medium", "low", "total"])

            # Check finding fields
            finding = report["findings"][0]
            assert "name" in finding
            assert "severity" in finding
            assert "url" in finding
            assert "description" in finding
            assert "recommendation" in finding

    def test_file_created(self):
        """Report file is created at specified path."""
        with TemporaryDirectory() as tmpdir:
            output_path = Path(tmpdir) / "subdir" / "report.json"
            JSONReportGenerator.generate("https://example.com", [], output_path)
            assert output_path.exists()
            assert output_path.is_file()

    def test_risk_score_in_json(self):
        """Risk score is included in report."""
        with TemporaryDirectory() as tmpdir:
            output_path = Path(tmpdir) / "report.json"
            findings = [
                Finding(
                    name="High Issue",
                    severity=Severity.HIGH,
                    url="https://example.com",
                    description="Test",
                    recommendation="Test",
                ),
                Finding(
                    name="Medium Issue",
                    severity=Severity.MEDIUM,
                    url="https://example.com",
                    description="Test",
                    recommendation="Test",
                ),
            ]
            json_str = JSONReportGenerator.generate(
                "https://example.com",
                findings,
                output_path,
            )
            report = json.loads(json_str)

            # High: 5 + Medium: 3 = 8
            assert report["risk_assessment"]["overall_score"] == 8
            assert report["risk_assessment"]["risk_level"] == "Moderate"

    def test_json_serialization_all_severities(self):
        """All severity levels serialize correctly."""
        with TemporaryDirectory() as tmpdir:
            output_path = Path(tmpdir) / "report.json"
            findings = [
                Finding(
                    name="Critical",
                    severity=Severity.CRITICAL,
                    url="https://example.com",
                    description="Test",
                    recommendation="Test",
                ),
                Finding(
                    name="High",
                    severity=Severity.HIGH,
                    url="https://example.com",
                    description="Test",
                    recommendation="Test",
                ),
                Finding(
                    name="Medium",
                    severity=Severity.MEDIUM,
                    url="https://example.com",
                    description="Test",
                    recommendation="Test",
                ),
                Finding(
                    name="Low",
                    severity=Severity.LOW,
                    url="https://example.com",
                    description="Test",
                    recommendation="Test",
                ),
            ]
            json_str = JSONReportGenerator.generate(
                "https://example.com",
                findings,
                output_path,
            )
            report = json.loads(json_str)

            severities = [f["severity"] for f in report["findings"]]
            assert "Critical" in severities
            assert "High" in severities
            assert "Medium" in severities
            assert "Low" in severities
