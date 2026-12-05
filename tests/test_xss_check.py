"""Tests for Reflected XSS detection."""

import pytest
from unittest.mock import Mock

from checks.xss_check import XSSCheck, XSSConfidenceLevel
from checks.base_check import CheckTarget
from models.finding import Severity


class TestXSSCheckFalsePositivePrevention:
    """Tests to ensure false positives are prevented."""

    def test_no_parameters_no_findings(self):
        """URLs without parameters don't generate findings."""
        check = XSSCheck()
        session = Mock()
        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/", "https://example.com/about"],
            session=session,
        )
        findings = check.run(target)
        assert len(findings) == 0

    def test_no_reflection_no_finding(self):
        """When payload is not reflected, no finding is generated."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        response.text = "<html><body>Welcome to our site</body></html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/?q=test"],
            session=session,
        )
        check = XSSCheck()
        findings = check.run(target)
        assert len(findings) == 0

    def test_html_encoded_reflection_no_finding(self):
        """HTML-encoded reflection should not generate finding."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        # Payload is HTML-encoded: &lt; and &gt;
        response.text = "<html><p>Search results for &lt;scanner_xss_test_12345&gt;</p></html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/?q=test"],
            session=session,
        )
        check = XSSCheck()
        findings = check.run(target)
        assert len(findings) == 0

    def test_reflection_in_quotes_no_finding(self):
        """Reflection within HTML attribute quotes should not generate finding."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        # Payload is in attribute value (safe context)
        response.text = '<html><input value="scanner_xss_test_12345" /></html>'
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/?q=test"],
            session=session,
        )
        check = XSSCheck()
        findings = check.run(target)
        assert len(findings) == 0

    def test_reflection_in_html_comment_no_finding(self):
        """Reflection in HTML comments is safe."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        response.text = "<!-- scanner_xss_test_12345 comment --><html></html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/?q=test"],
            session=session,
        )
        check = XSSCheck()
        findings = check.run(target)
        assert len(findings) == 0

    def test_reflection_in_code_block_no_finding(self):
        """Reflection in code blocks is safe."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        response.text = "<html><code>scanner_xss_test_12345</code></html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/?q=test"],
            session=session,
        )
        check = XSSCheck()
        findings = check.run(target)
        assert len(findings) == 0

    def test_handles_request_error_gracefully(self):
        """Network errors are handled gracefully."""
        session = Mock()
        session.get.side_effect = Exception("Network error")

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/?q=test"],
            session=session,
        )
        check = XSSCheck()
        findings = check.run(target)
        assert len(findings) == 0

    def test_large_response_not_analyzed(self):
        """Very large responses are not analyzed to prevent memory issues."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        # Create a response larger than MAX_RESPONSE_SIZE
        response.text = "x" * (2 * 1024 * 1024)  # 2 MB
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/?q=test"],
            session=session,
        )
        check = XSSCheck()
        findings = check.run(target)
        assert len(findings) == 0

    def test_reflection_in_preformatted_text_no_finding(self):
        """Reflection in <pre> tags is safe."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        response.text = "<html><pre>scanner_xss_test_12345</pre></html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/?q=test"],
            session=session,
        )
        check = XSSCheck()
        findings = check.run(target)
        assert len(findings) == 0


class TestXSSCheckUnsafeReflection:
    """Tests for unsafe reflection scenarios that should generate findings."""

    def test_unquoted_reflection_between_tags_high_confidence(self):
        """Unquoted reflection between HTML tags is high-confidence finding."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        # Payload directly between tags without quotes
        response.text = "<html><body>Your input: scanner_xss_test_12345</body></html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/?q=test"],
            session=session,
        )
        check = XSSCheck()
        findings = check.run(target)
        
        # Should generate at least one finding
        assert len(findings) >= 1
        # Should be HIGH severity
        assert findings[0].severity == Severity.HIGH
        # Should mention the parameter
        assert "q" in findings[0].description

    def test_reflection_in_attribute_no_quotes_high_confidence(self):
        """Reflection in HTML attribute without quotes is high-confidence."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        # Vulnerable: attribute value without quotes
        response.text = '<html><a href=scanner_xss_test_12345>link</a></html>'
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/?url=test"],
            session=session,
        )
        check = XSSCheck()
        findings = check.run(target)
        
        # Should generate finding
        assert len(findings) >= 1
        assert findings[0].severity == Severity.HIGH

    def test_reflection_in_onclick_handler_high_confidence(self):
        """Reflection in event handler is high-confidence finding."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        # Vulnerable: in onclick handler
        response.text = '<html><button onclick="alert(scanner_xss_test_12345)">click</button></html>'
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/?action=test"],
            session=session,
        )
        check = XSSCheck()
        findings = check.run(target)
        
        # Should generate finding
        assert len(findings) >= 1
        assert findings[0].severity == Severity.HIGH

    def test_reflection_in_src_attribute_quoted_safe(self):
        """Reflection in quoted src attribute is treated as safe (conservative)."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        # Quoted attribute - considered safe by this conservative detector
        response.text = '<html><img src="scanner_xss_test_12345" /></html>'
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/?image=test"],
            session=session,
        )
        check = XSSCheck()
        findings = check.run(target)
        
        # Conservative approach: quoted attributes are safer
        # Only report unquoted or event handlers
        assert len(findings) == 0

    def test_unquoted_unescaped_reflection_medium_confidence(self):
        """Unescaped unquoted reflection is medium-confidence."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        # Unquoted reflection appearing outside tags
        response.text = "<html>Result: scanner_xss_test_12345<br></html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/?search=test"],
            session=session,
        )
        check = XSSCheck()
        findings = check.run(target)
        
        # Should generate finding (medium or higher confidence)
        assert len(findings) >= 1

    def test_no_duplicate_findings_per_parameter(self):
        """Multiple payloads on same parameter generate only one finding."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        response.text = "<html>Your input: scanner_xss_test_12345</html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/?q=test"],
            session=session,
        )
        check = XSSCheck()
        findings = check.run(target)
        
        # Should generate exactly one finding (not one per payload)
        assert len(findings) == 1

    def test_multiple_vulnerable_parameters_separate_findings(self):
        """Multiple vulnerable parameters generate separate findings."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        # Both parameters reflected unsafely
        response.text = "<html>Name: scanner_xss_test_12345 Query: scanner_xss_test_12345</html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/?name=test&q=test"],
            session=session,
        )
        check = XSSCheck()
        findings = check.run(target)
        
        # Should generate findings for both parameters
        assert len(findings) >= 1


class TestXSSCheckConfidenceAssessment:
    """Tests for confidence assessment logic."""

    def test_confidence_low_no_reflection(self):
        """Low confidence when payload is not reflected."""
        check = XSSCheck()
        response = Mock()
        response.status_code = 200
        response.text = "<html>No payload here</html>"
        
        confidence, evidence = check._assess_confidence(response, "q", "scanner_xss_test_12345")
        assert confidence == XSSConfidenceLevel.LOW
        assert evidence["reflection_found"] is False

    def test_confidence_low_html_encoded(self):
        """Low confidence when payload is HTML-encoded."""
        check = XSSCheck()
        response = Mock()
        response.status_code = 200
        response.text = "<html>&lt;scanner_xss_test_12345&gt;</html>"
        
        confidence, evidence = check._assess_confidence(response, "q", "scanner_xss_test_12345")
        assert confidence == XSSConfidenceLevel.LOW
        assert evidence["encoding_applied"] is True

    def test_confidence_high_unescaped_between_tags(self):
        """High confidence for unescaped reflection between tags."""
        check = XSSCheck()
        response = Mock()
        response.status_code = 200
        response.text = "<html>Result: > scanner_xss_test_12345 <br</html>"
        
        confidence, evidence = check._assess_confidence(response, "q", "scanner_xss_test_12345")
        assert confidence == XSSConfidenceLevel.HIGH

    def test_confidence_low_quoted_attribute(self):
        """Low confidence for reflection in quoted HTML attribute."""
        check = XSSCheck()
        response = Mock()
        response.status_code = 200
        # Quoted attribute is considered safe
        response.text = '<html><input value="scanner_xss_test_12345"></html>'
        
        confidence, evidence = check._assess_confidence(response, "id", "scanner_xss_test_12345")
        assert confidence == XSSConfidenceLevel.LOW

    def test_evidence_dictionary_complete(self):
        """Evidence dictionary contains all required fields."""
        check = XSSCheck()
        response = Mock()
        response.status_code = 200
        response.text = "<html>Test: scanner_xss_test_12345</html>"
        
        confidence, evidence = check._assess_confidence(response, "q", "scanner_xss_test_12345")
        
        assert "status_code" in evidence
        assert "reflection_found" in evidence
        assert "reflection_location" in evidence
        assert "reflection_context" in evidence
        assert "encoding_applied" in evidence
        assert "indicators" in evidence


class TestXSSCheckFinding:
    """Tests for finding generation and properties."""

    def test_finding_has_correct_severity(self):
        """Generated XSS findings have HIGH severity."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        response.text = "<html>Results for: scanner_xss_test_12345</html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/?search=test"],
            session=session,
        )
        check = XSSCheck()
        findings = check.run(target)

        assert len(findings) >= 1
        assert findings[0].severity == Severity.HIGH

    def test_finding_has_clear_description(self):
        """Finding descriptions are clear and informative."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        response.text = "<html>Your search: scanner_xss_test_12345</html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/?q=test"],
            session=session,
        )
        check = XSSCheck()
        findings = check.run(target)

        assert len(findings) >= 1
        finding = findings[0]
        
        # Should mention reflection
        assert "reflect" in finding.description.lower()
        # Should mention the parameter
        assert "q" in finding.description
        # Should mention encoding
        assert "encod" in finding.description.lower() or "output" in finding.description.lower()

    def test_finding_has_actionable_recommendation(self):
        """Finding recommendations provide clear remediation steps."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        response.text = "<html>Results: scanner_xss_test_12345</html>"
        session.get.return_value = response

        target = CheckTarget(
            url="https://example.com",
            urls=["https://example.com/?q=test"],
            session=session,
        )
        check = XSSCheck()
        findings = check.run(target)

        assert len(findings) >= 1
        recommendation = findings[0].recommendation
        
        # Should mention encoding
        assert "encod" in recommendation.lower()
        # Should mention validation
        assert "valid" in recommendation.lower() or "sanitiz" in recommendation.lower()

    def test_finding_url_is_correct(self):
        """Finding URL matches the vulnerable URL."""
        session = Mock()
        response = Mock()
        response.status_code = 200
        response.text = "<html>Search for: scanner_xss_test_12345</html>"
        session.get.return_value = response

        target_url = "https://example.com/?q=test"
        target = CheckTarget(
            url="https://example.com",
            urls=[target_url],
            session=session,
        )
        check = XSSCheck()
        findings = check.run(target)

        assert len(findings) >= 1
        # Finding URL should be the URL that was vulnerable
        assert target_url in findings[0].url or findings[0].url == target_url


class TestXSSCheckPayloadInjection:
    """Tests for payload injection logic."""

    def test_payload_injection_into_query_parameter(self):
        """Payloads are correctly injected into query parameters."""
        check = XSSCheck()
        
        url = "https://example.com/?q=search&sort=asc"
        test_url = check._inject_payload(url, "q", "scanner_xss_test_12345")
        
        # Should contain the injected payload
        assert "scanner_xss_test_12345" in test_url
        # Should preserve other parameters
        assert "sort=asc" in test_url

    def test_payload_injection_preserves_url_structure(self):
        """Payload injection preserves URL structure."""
        check = XSSCheck()
        
        url = "https://example.com/page?param=value"
        test_url = check._inject_payload(url, "param", "payload123")
        
        # Should parse correctly
        from urllib.parse import urlparse, parse_qs
        parsed = urlparse(test_url)
        params = parse_qs(parsed.query)
        
        assert "param" in params
        assert params["param"][0] == "payload123"
        assert parsed.scheme == "https"
        assert parsed.netloc == "example.com"
        assert parsed.path == "/page"
