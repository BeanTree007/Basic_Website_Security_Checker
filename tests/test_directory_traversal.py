"""Tests for directory traversal vulnerability detection."""

from unittest.mock import Mock
from urllib.parse import urlencode

import pytest

from checks.directory_traversal import DirectoryTraversalCheck
from checks.base_check import CheckTarget
from models.finding import Finding, Severity


class TestDirectoryTraversalCheck:
    """Test directory traversal detection."""

    def test_no_parameters_no_findings(self):
        """No findings when URLs have no parameters."""
        session = Mock()
        response = Mock()
        response.status_code = 404
        response.text = "<html>Not found</html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com", "https://example.com/about"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        traversal_findings = [f for f in findings if "traversal" in f.name.lower()]
        assert len(traversal_findings) == 0

    def test_404_response_no_finding(self):
        """404 responses generally don't trigger findings."""
        session = Mock()
        response = Mock()
        response.status_code = 404
        response.text = "<html>404 Not Found</html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?id=1"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        traversal_findings = [f for f in findings if "traversal" in f.name.lower()]
        assert len(traversal_findings) == 0

    def test_directory_listing_indicates_traversal(self):
        """Directory listing response indicates traversal success."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        response.text = "<html>Index of /parent<br><a href='file.txt'>file.txt</a></html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?path=test"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        traversal_findings = [f for f in findings if "traversal" in f.name.lower()]
        assert len(traversal_findings) >= 1

    def test_forbidden_response_indicates_traversal(self):
        """403 Forbidden might indicate traversal was detected."""
        session = Mock()
        response = Mock()
        response.status_code = 403
        response.text = "<html>Access Denied</html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?path=test"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        traversal_findings = [f for f in findings if "traversal" in f.name.lower()]
        assert len(traversal_findings) >= 1

    def test_handles_request_error_gracefully(self):
        """Directory traversal check handles network errors."""
        session = Mock()
        session.get.side_effect = Exception("Timeout")

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?id=1"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        # Should not raise exception
        assert isinstance(findings, list)

    def test_multiple_parameters_tested(self):
        """Directory traversal check tests multiple parameters."""
        session = Mock()
        response = Mock()
        response.status_code = 404
        response.text = "Not found"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?id=1&path=test"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        # Should attempt to test parameters
        assert session.get.called

    def test_traversal_finding_has_recommendation(self):
        """Traversal finding includes actionable recommendation."""
        session = Mock()
        response = Mock()
        response.status_code = 403
        response.text = "<html>Access Denied</html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?path=test"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        traversal_findings = [f for f in findings if "traversal" in f.name.lower()]
        assert len(traversal_findings) >= 1
        finding = traversal_findings[0]
        assert len(finding.recommendation) > 0
        assert "validate" in finding.recommendation.lower() or "normalize" in finding.recommendation.lower()

    def test_traversal_finding_has_description(self):
        """Traversal finding includes clear description."""
        session = Mock()
        response = Mock()
        response.status_code = 403
        response.text = "<html>Access Denied</html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?path=test"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        traversal_findings = [f for f in findings if "traversal" in f.name.lower()]
        assert len(traversal_findings) >= 1
        finding = traversal_findings[0]
        assert len(finding.description) > 0
        assert "traversal" in finding.description.lower()

    def test_traversal_severity_high(self):
        """Traversal findings have High severity."""
        session = Mock()
        response = Mock()
        response.status_code = 403
        response.text = "<html>Access Denied</html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?path=test"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        traversal_findings = [f for f in findings if "traversal" in f.name.lower()]
        assert len(traversal_findings) >= 1
        assert all(f.severity == Severity.HIGH for f in traversal_findings)

    def test_no_duplicate_findings_same_parameter(self):
        """No duplicate findings for same parameter across payloads."""
        session = Mock()
        response = Mock()
        response.status_code = 403
        response.text = "<html>Access Denied</html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?path=test"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        # Multiple payloads tested, but should not create duplicate findings
        traversal_findings = [f for f in findings if "traversal" in f.name.lower()]
        assert len(traversal_findings) <= 1

    def test_benign_response_no_finding(self):
        """Normal responses don't trigger false positives."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        response.text = "<html><body>File content here</body></html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?id=1"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        traversal_findings = [f for f in findings if "traversal" in f.name.lower()]
        assert len(traversal_findings) == 0

    def test_payload_injection_format(self):
        """Payloads are correctly injected into URLs."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        response.text = "Normal response"
        session.get.return_value = response

        # Test that payloads are actually injected
        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?id=1&name=test"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        # Verify session.get was called (payload injection attempted)
        assert session.get.called
