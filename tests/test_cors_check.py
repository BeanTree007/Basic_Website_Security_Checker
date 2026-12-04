"""Tests for CORS misconfiguration detection."""

from unittest.mock import Mock, patch

import pytest

from checks.cors_check import CorsCheck
from checks.base_check import CheckTarget
from models.finding import Finding, Severity


class TestCorsCheck:
    """Test CORS misconfiguration detection."""

    def test_cors_wildcard_origin(self):
        """Detect overly permissive wildcard CORS policy."""
        session = Mock()
        response = Mock()
        response.headers = {"Access-Control-Allow-Origin": "*"}
        response.status_code = 200
        session.head.return_value = response

        target = CheckTarget(url="https://example.com", urls=[], session=session)
        check = CorsCheck()
        findings = check.run(target)

        assert len(findings) >= 1
        assert any(f.name == "Overly Permissive CORS Policy" for f in findings)
        assert any(f.severity == Severity.MEDIUM for f in findings)

    def test_cors_null_origin(self):
        """Detect CORS policy that accepts null origin."""
        session = Mock()
        response = Mock()
        response.headers = {"Access-Control-Allow-Origin": "null"}
        response.status_code = 200
        session.head.return_value = response

        target = CheckTarget(url="https://example.com", urls=[], session=session)
        check = CorsCheck()
        findings = check.run(target)

        assert len(findings) >= 1
        assert any(f.name == "CORS Policy Accepts Null Origin" for f in findings)

    def test_cors_specific_origin_safe(self):
        """Safe CORS configuration with specific origin."""
        session = Mock()
        response = Mock()
        response.headers = {"Access-Control-Allow-Origin": "https://trusted.com"}
        response.status_code = 200
        session.head.return_value = response

        target = CheckTarget(url="https://example.com", urls=[], session=session)
        check = CorsCheck()
        findings = check.run(target)

        # Should not generate findings for specific origins
        cors_findings = [f for f in findings if "CORS" in f.name]
        assert len(cors_findings) == 0

    def test_no_cors_header(self):
        """No finding when CORS header is absent."""
        session = Mock()
        response = Mock()
        response.headers = {}
        response.status_code = 200
        session.head.return_value = response

        target = CheckTarget(url="https://example.com", urls=[], session=session)
        check = CorsCheck()
        findings = check.run(target)

        # No CORS header = no findings
        cors_findings = [f for f in findings if "CORS" in f.name]
        assert len(cors_findings) == 0

    def test_cors_with_multiple_urls(self):
        """CORS check evaluates multiple URLs."""
        session = Mock()

        # First URL has wildcard
        response1 = Mock()
        response1.headers = {"Access-Control-Allow-Origin": "*"}

        # Second URL has no CORS header
        response2 = Mock()
        response2.headers = {}

        session.head.side_effect = [response1, response2]

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/api/users"],
            session=session,
        )
        check = CorsCheck()
        findings = check.run(target)

        # Should find one CORS issue
        cors_findings = [f for f in findings if "CORS" in f.name]
        assert len(cors_findings) >= 1

    def test_cors_no_duplicate_findings(self):
        """CORS check does not generate duplicate findings."""
        session = Mock()
        response = Mock()
        response.headers = {"Access-Control-Allow-Origin": "*"}
        response.status_code = 200
        session.head.return_value = response

        # Multiple URLs but same issue
        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com", "https://example.com/api"],
            session=session,
        )
        check = CorsCheck()
        findings = check.run(target)

        # Should generate only one wildcard finding
        wildcard_findings = [
            f for f in findings if f.name == "Overly Permissive CORS Policy"
        ]
        assert len(wildcard_findings) == 1

    def test_cors_handles_request_error(self):
        """CORS check handles network errors gracefully."""
        session = Mock()
        session.head.side_effect = Exception("Network error")

        target = CheckTarget(url="https://example.com", urls=[], session=session)
        check = CorsCheck()
        findings = check.run(target)

        # Should not raise exception
        assert isinstance(findings, list)

    def test_cors_recommendation_clear(self):
        """CORS finding includes actionable recommendation."""
        session = Mock()
        response = Mock()
        response.headers = {"Access-Control-Allow-Origin": "*"}
        session.head.return_value = response

        target = CheckTarget(url="https://example.com", urls=[], session=session)
        check = CorsCheck()
        findings = check.run(target)

        cors_findings = [f for f in findings if "CORS" in f.name]
        assert len(cors_findings) > 0
        finding = cors_findings[0]
        assert len(finding.recommendation) > 0
        assert "trusted" in finding.recommendation.lower()

    def test_cors_description_clear(self):
        """CORS finding includes clear description."""
        session = Mock()
        response = Mock()
        response.headers = {"Access-Control-Allow-Origin": "*"}
        session.head.return_value = response

        target = CheckTarget(url="https://example.com", urls=[], session=session)
        check = CorsCheck()
        findings = check.run(target)

        cors_findings = [f for f in findings if "CORS" in f.name]
        assert len(cors_findings) > 0
        finding = cors_findings[0]
        assert len(finding.description) > 0
        assert "any origin" in finding.description.lower() or "*" in finding.description
