"""Reflected Cross-Site Scripting (XSS) detection with high confidence."""

from enum import Enum
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import re

from models.finding import Finding, Severity
from checks.base_check import CheckTarget, VulnerabilityCheck


class XSSConfidenceLevel(Enum):
    """Confidence levels for reflected XSS detection."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3

    def __ge__(self, other):
        """Compare enum values by their numeric values."""
        if isinstance(other, XSSConfidenceLevel):
            return self.value >= other.value
        return NotImplemented

    def __gt__(self, other):
        """Compare enum values by their numeric values."""
        if isinstance(other, XSSConfidenceLevel):
            return self.value > other.value
        return NotImplemented

    def __le__(self, other):
        """Compare enum values by their numeric values."""
        if isinstance(other, XSSConfidenceLevel):
            return self.value <= other.value
        return NotImplemented

    def __lt__(self, other):
        """Compare enum values by their numeric values."""
        if isinstance(other, XSSConfidenceLevel):
            return self.value < other.value
        return NotImplemented


class XSSCheck(VulnerabilityCheck):
    """
    Detect reflected Cross-Site Scripting (XSS) vulnerabilities with high confidence.

    This check focuses on:
    - Discovering parameters in URLs
    - Testing safe, identifiable payloads
    - Detecting unescaped reflection in HTML content
    - Generating high-confidence findings

    Intentionally conservative approach prioritizes accuracy and defensibility.
    """

    # Safe, harmless test payloads for reflection detection
    # These are clearly identifiable markers, not actual attack vectors
    TEST_PAYLOADS = [
        "scanner_xss_test_12345",
        "xss_test_6789",
    ]

    # Pattern indicating reflection has occurred
    # We'll search for exact payload string in response
    REFLECTION_PATTERN_TEMPLATE = r"{payload}"

    # Confidence score thresholds
    MIN_CONFIDENCE_FOR_FINDING = XSSConfidenceLevel.MEDIUM

    # Maximum response size to analyze (prevent memory issues with large responses)
    MAX_RESPONSE_SIZE = 1024 * 1024  # 1 MB

    def run(self, target: CheckTarget) -> list[Finding]:
        """
        Check for reflected XSS vulnerabilities with high confidence.

        Tests query parameters in discovered URLs for unsafe reflection.
        Only reports findings when sufficient evidence exists.

        Args:
            target: CheckTarget containing the site to analyze

        Returns:
            List of high-confidence reflected XSS findings
        """
        findings: list[Finding] = []
        seen_issues = set()

        # Only check discovered URLs for query parameters
        urls_to_check = target.urls if target.urls else []

        for url in urls_to_check:
            try:
                # Parse URL to identify query parameters
                parsed = urlparse(url)
                params = parse_qs(parsed.query, keep_blank_values=True)

                if not params:
                    # No query parameters to test
                    continue

                # Test each parameter with XSS test payloads
                for param_name in params.keys():
                    for payload in self.TEST_PAYLOADS:
                        # Build test URL with XSS payload
                        test_url = self._inject_payload(url, param_name, payload)

                        try:
                            response = target.session.get(
                                test_url,
                                timeout=10,
                                allow_redirects=False,
                            )

                            # Assess confidence of XSS vulnerability
                            confidence, evidence = self._assess_confidence(
                                response, param_name, payload
                            )

                            if confidence >= self.MIN_CONFIDENCE_FOR_FINDING:
                                issue_key = f"xss_{param_name}_{url}"
                                if issue_key not in seen_issues:
                                    seen_issues.add(issue_key)
                                    findings.append(
                                        Finding(
                                            name="Potential Reflected Cross-Site Scripting (XSS)",
                                            severity=Severity.HIGH,
                                            url=url,
                                            description=self._build_description(
                                                param_name, evidence, confidence
                                            ),
                                            recommendation=(
                                                "Properly encode all user-controlled input before "
                                                "rendering in HTML output. Use context-aware output "
                                                "encoding (HTML entity encoding, attribute encoding, "
                                                "JavaScript encoding, etc.). Validate input against an "
                                                "allow-list of expected values when possible. Consider "
                                                "implementing a Content-Security-Policy header to "
                                                "mitigate XSS risks."
                                            ),
                                        )
                                    )
                                    break  # Found issue for this parameter, move to next

                        except Exception:
                            # Network error or timeout; skip this test
                            continue

            except Exception:
                # Skip URLs that can't be parsed
                continue

        return findings

    @staticmethod
    def _inject_payload(url: str, param_name: str, payload: str) -> str:
        """
        Inject an XSS test payload into a URL parameter.

        Args:
            url: The URL to modify
            param_name: The parameter name to inject into
            payload: The test payload

        Returns:
            Modified URL with payload injected
        """
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)

        # Inject payload into the parameter
        params[param_name] = [payload]

        # Rebuild query string
        query_parts = []
        for key, values in params.items():
            for value in values:
                query_parts.append(f"{key}={value}")
        query_string = "&".join(query_parts)

        # Rebuild URL
        new_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        if query_string:
            new_url += f"?{query_string}"
        if parsed.fragment:
            new_url += f"#{parsed.fragment}"

        return new_url

    def _assess_confidence(self, response, param_name: str, payload: str) -> tuple[XSSConfidenceLevel, dict]:
        """
        Assess confidence that response indicates reflected XSS vulnerability.

        Returns confidence level and supporting evidence.

        Args:
            response: Response object from the XSS test
            param_name: The parameter name being tested
            payload: The payload that was injected

        Returns:
            Tuple of (XSSConfidenceLevel, evidence_dict)
        """
        evidence = {
            "status_code": response.status_code,
            "reflection_found": False,
            "reflection_location": None,
            "reflection_context": None,
            "encoding_applied": False,
            "indicators": [],
        }

        try:
            # Only analyze reasonable response sizes
            if len(response.text) > self.MAX_RESPONSE_SIZE:
                return XSSConfidenceLevel.LOW, evidence

            response_text = response.text

            # Check if the payload was reflected in the response
            if payload not in response_text:
                # Payload not reflected
                return XSSConfidenceLevel.LOW, evidence

            evidence["reflection_found"] = True

            # Check if reflection is HTML-encoded (safe)
            # Common HTML entities for < and > characters
            html_encoded_patterns = [
                f"&lt;{payload}&gt;",
                f"&quot;{payload}&quot;",
                f"&#x27;{payload}&#x27;",
                f"&#39;{payload}&#39;",
                f"&amp;",  # & encoded
            ]

            is_html_encoded = any(pattern in response_text for pattern in html_encoded_patterns)
            if is_html_encoded:
                evidence["encoding_applied"] = True
                evidence["indicators"].append("Payload appears HTML-encoded (safe)")
                return XSSConfidenceLevel.LOW, evidence

            # Check for clearly benign contexts FIRST before checking unsafe contexts
            # Reflection in comments is definitely safe
            if re.search(rf"<!--.*?{re.escape(payload)}.*?-->", response_text, re.DOTALL):
                evidence["encoding_applied"] = True
                evidence["indicators"].append("Reflection in HTML comment (safe)")
                return XSSConfidenceLevel.LOW, evidence

            # Reflection in <pre> tag is safe
            if re.search(rf"<pre[^>]*>.*?{re.escape(payload)}.*?</pre>", response_text, re.IGNORECASE | re.DOTALL):
                evidence["encoding_applied"] = True
                evidence["indicators"].append("Reflection in <pre> tag (safe)")
                return XSSConfidenceLevel.LOW, evidence

            # Reflection in <code> tag is safe
            if re.search(rf"<code[^>]*>.*?{re.escape(payload)}.*?</code>", response_text, re.IGNORECASE | re.DOTALL):
                evidence["encoding_applied"] = True
                evidence["indicators"].append("Reflection in <code> tag (safe)")
                return XSSConfidenceLevel.LOW, evidence

            # Check if reflection is within attribute quotes (safe)
            # Look for patterns like: attr="payload" or attr='payload'
            quoted_attr_patterns = [
                rf'[a-zA-Z\-]+="{re.escape(payload)}"',  # In double-quoted attribute
                rf"[a-zA-Z\-]+='{re.escape(payload)}'",  # In single-quoted attribute
            ]
            for pattern in quoted_attr_patterns:
                if re.search(pattern, response_text, re.IGNORECASE):
                    evidence["encoding_applied"] = True
                    evidence["indicators"].append("Reflection in HTML attribute value (safe)")
                    return XSSConfidenceLevel.LOW, evidence

            # Check for unsafe HTML reflection
            # Reflection appearing in dangerous contexts indicates potential XSS
            unsafe_patterns = [
                rf">\s*{re.escape(payload)}\s*<",  # Between HTML tags (dangerous)
                rf'value={re.escape(payload)}[\s>]',  # In HTML attribute without quotes
                rf'src={re.escape(payload)}[\s>]',  # In src attribute without quotes
                rf'href={re.escape(payload)}[\s>]',  # In href without quotes
                rf'onclick=".*?{re.escape(payload)}.*?"',  # In event handler (very dangerous)
                rf"onclick='.*?{re.escape(payload)}.*?'",  # In event handler (very dangerous)
                rf'on\w+=".*?{re.escape(payload)}.*?"',  # In any event handler (very dangerous)
                rf"on\w+='.*?{re.escape(payload)}.*?'",  # In any event handler (very dangerous)
            ]

            for unsafe_pattern in unsafe_patterns:
                if re.search(unsafe_pattern, response_text, re.IGNORECASE | re.DOTALL):
                    evidence["indicators"].append("Payload reflected in potentially unsafe context")
                    evidence["reflection_location"] = "HTML content (unsafe context)"
                    return XSSConfidenceLevel.HIGH, evidence

            # Check for reflection location
            payload_index = response_text.find(payload)
            if payload_index != -1:
                # Get surrounding context (150 chars before and after)
                start = max(0, payload_index - 150)
                end = min(len(response_text), payload_index + len(payload) + 150)
                context = response_text[start:end]
                evidence["reflection_context"] = context

                # Look for unquoted reflection outside of tag content
                patterns_unquoted = [
                    rf">\s*{re.escape(payload)}",  # After tag opening
                    rf"{re.escape(payload)}\s*<",  # Before tag closing
                ]

                for pattern in patterns_unquoted:
                    if re.search(pattern, response_text):
                        evidence["reflection_location"] = "HTML content (unquoted)"
                        evidence["indicators"].append("Payload reflected unquoted in HTML")
                        return XSSConfidenceLevel.MEDIUM, evidence

            # Reflection found but in quoted/safe context
            evidence["encoding_applied"] = True
            evidence["indicators"].append("Payload appears safely handled")
            return XSSConfidenceLevel.LOW, evidence

        except Exception:
            # If we can't analyze the response, return LOW confidence
            return XSSConfidenceLevel.LOW, evidence

    @staticmethod
    def _build_description(param_name: str, evidence: dict, confidence: XSSConfidenceLevel) -> str:
        """
        Build a clear, defensible finding description.

        Explains what was observed and why it indicates potential XSS vulnerability.

        Args:
            param_name: The vulnerable parameter name
            evidence: Dictionary of evidence supporting the finding
            confidence: Confidence level of the finding

        Returns:
            Detailed description suitable for professional review
        """
        indicators_text = ""
        if evidence["indicators"]:
            indicators_text = "\n\nEvidence:\n"
            for indicator in evidence["indicators"]:
                indicators_text += f"- {indicator}\n"

        location_text = ""
        if evidence.get("reflection_location"):
            location_text = f"\n\nReflection Location: {evidence['reflection_location']}"

        return (
            f"User-controlled input submitted to parameter '{param_name}' was reflected in the "
            f"HTML response without sufficient output encoding. The application appears to process "
            f"and return user input in HTML content, which may allow script injection if an attacker "
            f"crafts a malicious parameter value."
            f"{location_text}"
            f"{indicators_text}"
        )
