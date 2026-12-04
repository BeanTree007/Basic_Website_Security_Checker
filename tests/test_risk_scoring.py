"""Tests for the risk scoring system."""

import pytest

from models.finding import Finding, Severity
from reports.risk_scorer import RiskScorer


class TestRiskScoring:
    """Test risk score calculations."""

    def test_calculate_score_empty(self):
        """Empty findings list should score 0."""
        score = RiskScorer.calculate_score([])
        assert score == 0

    def test_calculate_score_single_finding(self):
        """Single finding scores correctly."""
        finding = Finding(
            name="Test",
            severity=Severity.HIGH,
            url="https://example.com",
            description="Test",
            recommendation="Test",
        )
        score = RiskScorer.calculate_score([finding])
        assert score == 5

    def test_calculate_score_multiple_findings(self):
        """Multiple findings are summed correctly."""
        findings = [
            Finding(
                name="Critical Issue",
                severity=Severity.CRITICAL,
                url="https://example.com",
                description="Test",
                recommendation="Test",
            ),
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
            Finding(
                name="Low Issue",
                severity=Severity.LOW,
                url="https://example.com",
                description="Test",
                recommendation="Test",
            ),
        ]
        # Critical: 10, High: 5, Medium: 3, Low: 1 = 19
        score = RiskScorer.calculate_score(findings)
        assert score == 19

    def test_calculate_score_all_critical(self):
        """Multiple critical findings accumulate."""
        findings = [
            Finding(
                name=f"Critical {i}",
                severity=Severity.CRITICAL,
                url="https://example.com",
                description="Test",
                recommendation="Test",
            )
            for i in range(3)
        ]
        score = RiskScorer.calculate_score(findings)
        assert score == 30  # 3 * 10


class TestRiskClassification:
    """Test risk level classification."""

    def test_classify_low_risk(self):
        """Score 0-5 is Low Risk."""
        for score in [0, 1, 3, 5]:
            level, description = RiskScorer.classify_risk(score)
            assert level == "Low"

    def test_classify_moderate_risk(self):
        """Score 6-15 is Moderate Risk."""
        for score in [6, 10, 15]:
            level, description = RiskScorer.classify_risk(score)
            assert level == "Moderate"

    def test_classify_high_risk(self):
        """Score 16+ is High Risk."""
        for score in [16, 20, 100]:
            level, description = RiskScorer.classify_risk(score)
            assert level == "High"

    def test_classify_risk_description(self):
        """Descriptions are non-empty."""
        level, description = RiskScorer.classify_risk(0)
        assert description
        assert isinstance(description, str)


class TestSummaryCounts:
    """Test finding count summaries."""

    def test_summary_empty(self):
        """Empty findings should have all zeros."""
        counts = RiskScorer.get_summary_counts([])
        assert counts["critical"] == 0
        assert counts["high"] == 0
        assert counts["medium"] == 0
        assert counts["low"] == 0
        assert counts["total"] == 0

    def test_summary_all_severities(self):
        """Counts each severity level."""
        findings = [
            Finding(
                name="Critical",
                severity=Severity.CRITICAL,
                url="https://example.com",
                description="Test",
                recommendation="Test",
            ),
            Finding(
                name="Critical 2",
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
        counts = RiskScorer.get_summary_counts(findings)
        assert counts["critical"] == 2
        assert counts["high"] == 1
        assert counts["medium"] == 1
        assert counts["low"] == 1
        assert counts["total"] == 5
