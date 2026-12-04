"""Tests for directory traversal vulnerability detection with high confidence."""

from unittest.mock import Mock

import pytest

from checks.directory_traversal import DirectoryTraversalCheck, ConfidenceLevel
from checks.base_check import CheckTarget
from models.finding import Finding, Severity


class TestDirectoryTraversalFalsePositivePrevention:
    """Test that false positives are prevented with stricter requirements."""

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

        assert len(findings) == 0

    def test_404_response_no_finding(self):
        """404 responses alone do NOT trigger findings."""
        session = Mock()
        response = Mock()
        response.status_code = 404
        response.text = "<html>404 Not Found</html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?path=test"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        # Should NOT generate finding - 404 alone is weak indicator
        assert len(findings) == 0

    def test_403_response_no_finding(self):
        """403 Forbidden responses alone do NOT trigger findings."""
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

        # Should NOT generate finding - 403 alone is weak indicator
        assert len(findings) == 0

    def test_404_large_response_no_finding(self):
        """404 with large response body alone does NOT trigger findings."""
        session = Mock()
        response = Mock()
        response.status_code = 404
        # Large 404 page (custom error)
        response.text = "<html>" + "X" * 2000 + "</html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?path=test"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        # Should NOT generate finding - size alone is weak indicator
        assert len(findings) == 0

    def test_non_file_parameter_skipped(self):
        """Non-file parameters are not tested."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        response.text = "index of /parent"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/search?query=test&sort=date"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        # 'query' and 'sort' are not file-related parameters
        # Even with directory listing response, should not test/report
        assert len(findings) == 0

    def test_200_normal_content_no_finding(self):
        """Normal 200 responses don't trigger findings."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        response.text = "<html><body>Welcome to our site</body></html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?path=test"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        # Normal content = no finding
        assert len(findings) == 0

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
        assert len(findings) == 0

    def test_branded_404_page_no_finding(self):
        """Branded 404 error pages don't trigger findings."""
        session = Mock()
        response = Mock()
        response.status_code = 404
        # Branded error page with logo, navigation, branding
        response.text = """
        <html>
        <head><title>Page Not Found - MyCompany</title></head>
        <body>
        <header><logo>MyCompany</logo></header>
        <div>404 - The page you requested was not found</div>
        <div>Try using the search or navigation menu above</div>
        <footer>Copyright MyCompany 2024</footer>
        </body>
        </html>
        """ + "X" * 1000

        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?path=test"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        # Custom 404 alone is not evidence of traversal
        assert len(findings) == 0

    def test_redirect_response_no_finding(self):
        """Redirect responses alone don't trigger findings."""
        session = Mock()
        response = Mock()
        response.status_code = 302
        response.text = ""
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?path=test"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        # Redirect is not evidence
        assert len(findings) == 0


class TestDirectoryTraversalStrongDetection:
    """Test that strong evidence generates findings."""

    def test_apache_directory_listing_generates_finding(self):
        """Apache directory listing is strong evidence."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        # Actual Apache directory listing HTML structure
        response.text = """
        <html>
        <head><title>Index of /</title></head>
        <body>
        <h1>Index of /parent</h1>
        <hr><pre><img src="/icons/text.gif"> <a href="file.txt">file.txt</a>
        <img src="/icons/folder.gif"> <a href="subdir/">[DIR]</a>
        </pre><hr>
        </body>
        </html>
        """
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?path=test"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        # Apache directory listing is strong evidence
        assert len(findings) >= 1
        assert findings[0].severity == Severity.HIGH
        assert "traversal" in findings[0].name.lower()

    def test_index_of_directory_generates_finding(self):
        """'Index of' directory listing is strong evidence."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        response.text = "<html><h1>Index of /parent</h1><pre>file.txt</pre></html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?path=test"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        # Directory listing pattern is strong evidence
        assert len(findings) >= 1
        assert findings[0].severity == Severity.HIGH

    def test_directory_listing_text_generates_finding(self):
        """Directory listing text is strong evidence."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        response.text = "<html>Directory Listing:<br>file1.txt<br>file2.php<br>subdir</html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?path=test"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        # Directory listing pattern detected
        assert len(findings) >= 1

    def test_multiple_file_extensions_in_listing(self):
        """Multiple file extensions in response indicates listing."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        # Looks like a file listing with multiple file types
        response.text = """
        <html>
        <body>
        config.php | readme.txt | style.css | app.js | data.json
        </body>
        </html>
        """ + "X" * 1000  # Large response suggests listing, not error

        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?path=test"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        # Multiple file extensions with large response = likely listing
        assert len(findings) >= 1

    def test_finding_has_clear_evidence_description(self):
        """Finding description clearly explains the evidence."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        response.text = "<h1>Index of /parent</h1><file>test.txt</file>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?path=test"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        assert len(findings) >= 1
        finding = findings[0]
        # Description should explain what was observed
        assert "index of" in finding.description.lower() or "directory" in finding.description.lower()
        assert "traversal" in finding.description.lower()
        # Should mention evidence
        assert "Evidence:" in finding.description or "indicator" in finding.description.lower()

    def test_finding_severity_high(self):
        """Directory traversal findings have High severity."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        response.text = "<h1>Index of /parent</h1><pre>files</pre>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?path=test"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        assert len(findings) >= 1
        assert findings[0].severity == Severity.HIGH

    def test_no_duplicate_findings(self):
        """No duplicate findings for same parameter."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        response.text = "<h1>Index of /</h1><pre>file.txt</pre>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/file?path=test"],
            session=session,
        )
        check = DirectoryTraversalCheck()
        findings = check.run(target)

        # Multiple payloads tested, only one finding per parameter
        assert len(findings) == 1

    def test_confidence_assessment_low(self):
        """Confidence assessment correctly identifies weak evidence as LOW."""
        check = DirectoryTraversalCheck()
        response = Mock()
        response.status_code = 403
        response.text = "Access Denied"

        confidence, evidence = check._assess_confidence(response)
        assert confidence == ConfidenceLevel.LOW

    def test_confidence_assessment_high(self):
        """Confidence assessment correctly identifies strong evidence as HIGH."""
        check = DirectoryTraversalCheck()
        response = Mock()
        response.status_code = 200
        response.text = "<h1>Index of /parent</h1>"

        confidence, evidence = check._assess_confidence(response)
        assert confidence == ConfidenceLevel.HIGH

    def test_file_parameter_detection(self):
        """File-related parameters are correctly identified."""
        check = DirectoryTraversalCheck()

        # Should be detected as file parameters
        assert check._is_likely_file_parameter("path")
        assert check._is_likely_file_parameter("file")
        assert check._is_likely_file_parameter("document")
        assert check._is_likely_file_parameter("include")

        # Should NOT be detected as file parameters
        assert not check._is_likely_file_parameter("sort")
        assert not check._is_likely_file_parameter("query")
        assert not check._is_likely_file_parameter("limit")
        assert not check._is_likely_file_parameter("page")

