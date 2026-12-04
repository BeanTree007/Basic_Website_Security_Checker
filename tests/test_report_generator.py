"""Tests for the report generator orchestrator."""

from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from models.finding import Finding, Severity
from reports.report_generator import ReportGenerator


class TestReportGenerator:
    """Test the main report generator orchestrator."""

    def test_initialization(self):
        """ReportGenerator initializes with correct data."""
        findings = []
        gen = ReportGenerator("https://example.com", findings)
        assert gen.target_url == "https://example.com"
        assert gen.findings == findings
        assert gen.output_dir.name == "reports"

    def test_custom_output_dir(self):
        """ReportGenerator accepts custom output directory."""
        with TemporaryDirectory() as tmpdir:
            custom_dir = Path(tmpdir) / "custom_reports"
            gen = ReportGenerator("https://example.com", [], custom_dir)
            assert gen.output_dir == custom_dir

    def test_generate_all_creates_files(self):
        """generate_all() creates both JSON and HTML reports."""
        with TemporaryDirectory() as tmpdir:
            output_dir = Path(tmpdir)
            findings = [
                Finding(
                    name="Test",
                    severity=Severity.HIGH,
                    url="https://example.com",
                    description="Test",
                    recommendation="Test",
                )
            ]
            gen = ReportGenerator("https://example.com", findings, output_dir)
            reports = gen.generate_all()

            assert len(reports) == 2
            assert "json" in reports
            assert "html" in reports
            assert reports["json"].exists()
            assert reports["html"].exists()

    def test_generate_all_returns_paths(self):
        """generate_all() returns dictionary with Path objects."""
        with TemporaryDirectory() as tmpdir:
            output_dir = Path(tmpdir)
            gen = ReportGenerator("https://example.com", [], output_dir)
            reports = gen.generate_all()

            for key, path in reports.items():
                assert isinstance(path, Path)
                assert path.is_absolute() or path.is_relative_to(output_dir)

    def test_get_severity_summary_empty(self):
        """get_severity_summary() with no findings."""
        gen = ReportGenerator("https://example.com", [])
        summary = gen.get_severity_summary()

        assert summary["critical"] == 0
        assert summary["high"] == 0
        assert summary["medium"] == 0
        assert summary["low"] == 0
        assert summary["total"] == 0

    def test_get_severity_summary_with_findings(self):
        """get_severity_summary() counts findings correctly."""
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
        gen = ReportGenerator("https://example.com", findings)
        summary = gen.get_severity_summary()

        assert summary["critical"] == 1
        assert summary["high"] == 1
        assert summary["medium"] == 1
        assert summary["low"] == 0
        assert summary["total"] == 3

    def test_output_dir_creation(self):
        """Output directory is created if it doesn't exist."""
        with TemporaryDirectory() as tmpdir:
            output_dir = Path(tmpdir) / "new_dir" / "nested"
            gen = ReportGenerator("https://example.com", [], output_dir)

            assert output_dir.exists()
            assert output_dir.is_dir()

