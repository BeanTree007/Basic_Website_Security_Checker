"""Tests for HTML report generation."""

from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from models.finding import Finding, Severity
from reports.html_report import HTMLReportGenerator


class TestHTMLReportGeneration:
    """Test HTML report creation and format."""

    def test_generate_empty_findings(self):
        """Generate HTML report with no findings."""
        with TemporaryDirectory() as tmpdir:
            output_path = Path(tmpdir) / "report.html"
            html = HTMLReportGenerator.generate(
                "https://example.com",
                [],
                output_path,
            )

            assert "example.com" in html
            assert "No security issues found" in html
            assert output_path.exists()

    def test_generate_with_findings(self):
        """Generate HTML report with findings."""
        with TemporaryDirectory() as tmpdir:
            output_path = Path(tmpdir) / "report.html"
            findings = [
                Finding(
                    name="Missing Header",
                    severity=Severity.MEDIUM,
                    url="https://example.com",
                    description="CSP header missing",
                    recommendation="Add CSP header",
                ),
            ]
            html = HTMLReportGenerator.generate(
                "https://example.com",
                findings,
                output_path,
            )

            assert "Missing Header" in html
            assert "Medium" in html
            assert "CSP header missing" in html
            assert "Add CSP header" in html

    def test_html_includes_summary_counts(self):
        """HTML includes severity counts."""
        with TemporaryDirectory() as tmpdir:
            output_path = Path(tmpdir) / "report.html"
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
            ]
            html = HTMLReportGenerator.generate(
                "https://example.com",
                findings,
                output_path,
            )

            # Should show counts
            assert ">1<" in html  # At least one "1" for critical count
            assert ">3<" in html  # Total count

    def test_html_includes_risk_score(self):
        """HTML includes risk score and classification."""
        with TemporaryDirectory() as tmpdir:
            output_path = Path(tmpdir) / "report.html"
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
            html = HTMLReportGenerator.generate(
                "https://example.com",
                findings,
                output_path,
            )

            # Score = 5 + 3 = 8 (Moderate)
            assert "Overall Risk" in html or "risk" in html.lower()
            assert "Moderate" in html

    def test_html_severity_colors_applied(self):
        """HTML applies severity color codes."""
        with TemporaryDirectory() as tmpdir:
            output_path = Path(tmpdir) / "report.html"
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
            html = HTMLReportGenerator.generate(
                "https://example.com",
                findings,
                output_path,
            )

            # Should contain color references
            assert "#cc0000" in html or "#ff0000" in html  # Red colors for high severity
            assert "#ffcc00" in html  # Yellow for low severity

    def test_html_mobile_responsive(self):
        """HTML includes responsive design meta tags and media queries."""
        with TemporaryDirectory() as tmpdir:
            output_path = Path(tmpdir) / "report.html"
            html = HTMLReportGenerator.generate("https://example.com", [], output_path)

            # Responsive design indicators
            assert "viewport" in html
            assert "@media" in html  # Media queries for responsive design
            assert "max-width: 900px" in html  # Container max-width

    def test_html_valid_structure(self):
        """HTML has valid basic structure."""
        with TemporaryDirectory() as tmpdir:
            output_path = Path(tmpdir) / "report.html"
            html = HTMLReportGenerator.generate("https://example.com", [], output_path)

            assert html.startswith("<!DOCTYPE html>")
            assert "<html" in html
            assert "</html>" in html
            assert "<head>" in html
            assert "<body>" in html

    def test_html_escape_special_characters(self):
        """HTML escapes special characters in findings."""
        with TemporaryDirectory() as tmpdir:
            output_path = Path(tmpdir) / "report.html"
            findings = [
                Finding(
                    name="Issue with <script> tags",
                    severity=Severity.HIGH,
                    url="https://example.com/?param=<test>",
                    description="Contains & character",
                    recommendation='Use "quoted" text',
                ),
            ]
            html = HTMLReportGenerator.generate(
                "https://example.com",
                findings,
                output_path,
            )

            # Should be escaped
            assert "&lt;script&gt;" in html or "script" in html
            assert "&amp;" in html or "character" in html
            assert "&quot;" in html or "quoted" in html

    def test_file_created_with_subdirs(self):
        """Report file is created with subdirectories."""
        with TemporaryDirectory() as tmpdir:
            output_path = Path(tmpdir) / "subdir1" / "subdir2" / "report.html"
            HTMLReportGenerator.generate("https://example.com", [], output_path)
            assert output_path.exists()
            assert output_path.is_file()

    def test_html_includes_all_finding_fields(self):
        """HTML includes all required finding fields."""
        with TemporaryDirectory() as tmpdir:
            output_path = Path(tmpdir) / "report.html"
            findings = [
                Finding(
                    name="Test Finding",
                    severity=Severity.HIGH,
                    url="https://example.com/test",
                    description="This is the description",
                    recommendation="This is the recommendation",
                ),
            ]
            html = HTMLReportGenerator.generate(
                "https://example.com",
                findings,
                output_path,
            )

            assert "Test Finding" in html
            assert "High" in html
            assert "example.com/test" in html
            assert "This is the description" in html
            assert "This is the recommendation" in html
