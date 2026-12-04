"""Directory traversal vulnerability detection with improved accuracy and confidence."""

from enum import Enum
from urllib.parse import urlparse, parse_qs

from models.finding import Finding, Severity
from checks.base_check import CheckTarget, VulnerabilityCheck


class ConfidenceLevel(Enum):
    """Confidence levels for traversal detection."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3

    def __ge__(self, other):
        """Compare enum values by their numeric values."""
        if isinstance(other, ConfidenceLevel):
            return self.value >= other.value
        return NotImplemented

    def __gt__(self, other):
        """Compare enum values by their numeric values."""
        if isinstance(other, ConfidenceLevel):
            return self.value > other.value
        return NotImplemented

    def __le__(self, other):
        """Compare enum values by their numeric values."""
        if isinstance(other, ConfidenceLevel):
            return self.value <= other.value
        return NotImplemented

    def __lt__(self, other):
        """Compare enum values by their numeric values."""
        if isinstance(other, ConfidenceLevel):
            return self.value < other.value
        return NotImplemented


class DirectoryTraversalCheck(VulnerabilityCheck):
    """
    Detect directory traversal vulnerabilities with high confidence.

    This check prioritizes accuracy and defensibility over quantity.
    Only reports findings when sufficient evidence exists.
    """

    # Small, controlled set of harmless traversal payloads for detection
    # These do not attempt to access sensitive system files
    TRAVERSAL_PAYLOADS = [
        "../",
        "..\\",
        "....//",
        "....\\\\",
    ]

    # Strong indicators of directory listing behavior
    # These patterns strongly suggest the application is serving directory contents
    DIRECTORY_LISTING_PATTERNS = [
        "index of /",
        "directory listing",
        "<pre>",  # Common Apache directory listing format
        "[to parent directory]",
        "[parent directory]",
        "parent directory",
        "readme.txt",
        "readme.md",
    ]

    # Confidence score thresholds
    MIN_CONFIDENCE_FOR_FINDING = ConfidenceLevel.HIGH

    def run(self, target: CheckTarget) -> list[Finding]:
        """
        Check for directory traversal vulnerabilities with high confidence.

        Only reports findings when strong evidence is detected.
        Conservative approach prioritizes accuracy over detection quantity.

        Args:
            target: CheckTarget containing the site to analyze

        Returns:
            List of high-confidence directory traversal findings
        """
        findings: list[Finding] = []
        seen_issues = set()

        # Only check discovered URLs for parameters
        urls_to_check = target.urls if target.urls else []

        for url in urls_to_check:
            try:
                # Parse URL to identify parameters
                parsed = urlparse(url)
                params = parse_qs(parsed.query)

                if not params:
                    # No query parameters to test
                    continue

                # Test each parameter with traversal payloads
                for param_name in params.keys():
                    # Skip non-file-like parameters
                    if not self._is_likely_file_parameter(param_name):
                        continue

                    for payload in self.TRAVERSAL_PAYLOADS:
                        # Build test URL with traversal payload
                        test_url = self._inject_traversal_payload(
                            url,
                            param_name,
                            payload,
                        )

                        try:
                            response = target.session.get(
                                test_url,
                                timeout=10,
                                allow_redirects=False,
                            )

                            # Assess confidence of traversal vulnerability
                            confidence, evidence = self._assess_confidence(response)

                            if confidence >= self.MIN_CONFIDENCE_FOR_FINDING:
                                issue_key = f"traversal_{param_name}_{url}"
                                if issue_key not in seen_issues:
                                    seen_issues.add(issue_key)
                                    findings.append(
                                        Finding(
                                            name="Directory Traversal Vulnerability",
                                            severity=Severity.HIGH,
                                            url=url,
                                            description=self._build_description(
                                                param_name, evidence, confidence
                                            ),
                                            recommendation=(
                                                "Normalize and validate all file paths before "
                                                "processing user input. Use path canonicalization to "
                                                "resolve '..' sequences. Implement access controls to "
                                                "restrict file access to intended directories only. "
                                                "Consider using an allow-list of permitted files."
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
    def _is_likely_file_parameter(param_name: str) -> bool:
        """
        Check if a parameter name suggests it handles file paths.

        Filters out parameters unlikely to be file-related to reduce
        false positives and unnecessary testing.

        Args:
            param_name: The parameter name to evaluate

        Returns:
            True if parameter likely handles file paths, False otherwise
        """
        # Common file-related parameter names
        file_patterns = [
            "file",
            "path",
            "dir",
            "directory",
            "document",
            "doc",
            "resource",
            "include",
            "template",
            "view",
            "redirect",
            "goto",
            "url",
        ]

        param_lower = param_name.lower()
        return any(pattern in param_lower for pattern in file_patterns)

    @staticmethod
    def _inject_traversal_payload(url: str, param_name: str, payload: str) -> str:
        """
        Inject a traversal payload into a URL parameter.

        Args:
            url: The URL to modify
            param_name: The parameter name to inject into
            payload: The traversal payload

        Returns:
            Modified URL with payload injected
        """
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)

        # Inject payload into the parameter
        if param_name in params:
            params[param_name] = [payload]
        else:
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

    def _assess_confidence(self, response) -> tuple[ConfidenceLevel, dict]:
        """
        Assess confidence that response indicates traversal vulnerability.

        Returns confidence level and supporting evidence.

        Args:
            response: Response object from the traversal test

        Returns:
            Tuple of (ConfidenceLevel, evidence_dict)
        """
        evidence = {
            "status_code": response.status_code,
            "indicators": [],
        }

        try:
            content = response.text.lower()
            content_len = len(response.text)

            # STRONG INDICATORS - Direct evidence of directory listing
            # These are the only indicators that warrant HIGH confidence findings

            # Check for explicit directory listing patterns
            for pattern in self.DIRECTORY_LISTING_PATTERNS:
                if pattern.lower() in content:
                    evidence["indicators"].append(
                        f"Directory listing pattern detected: '{pattern}'"
                    )
                    # Directory listing is very strong evidence
                    return ConfidenceLevel.HIGH, evidence

            # Check for Apache directory listing HTML structure
            if self._looks_like_apache_listing(content):
                evidence["indicators"].append("Apache-style directory listing structure detected")
                return ConfidenceLevel.HIGH, evidence

            # Check for file listing indicators (file/dir entries)
            if self._looks_like_file_listing(content, content_len):
                evidence["indicators"].append("File listing structure detected")
                return ConfidenceLevel.HIGH, evidence

            # MODERATE INDICATORS - Circumstantial evidence
            # These alone do NOT warrant findings

            # 403 on traversal payload: May indicate server detected attack
            # BUT: 403 is very common and unreliable indicator
            # This should NOT generate a finding by itself
            if response.status_code == 403:
                evidence["indicators"].append("403 Forbidden returned (weak indicator)")

            # 404 with unusual response size: May indicate path processing
            # BUT: Custom 404 pages vary widely
            # This should NOT generate a finding by itself
            if response.status_code == 404 and content_len > 1000:
                evidence["indicators"].append("404 with large response body (weak indicator)")

            # WEAK INDICATORS - Should be ignored
            # Size differences, redirects, generic errors alone are unreliable

            # No strong evidence found
            return ConfidenceLevel.LOW, evidence

        except Exception:
            # If we can't analyze the response, return LOW confidence
            return ConfidenceLevel.LOW, evidence

    @staticmethod
    def _looks_like_apache_listing(content: str) -> bool:
        """
        Check if content looks like Apache directory listing.

        Apache listings typically have specific HTML structure.

        Args:
            content: Response content (lowercase)

        Returns:
            True if content appears to be Apache directory listing
        """
        # Apache directory listing includes these patterns
        # Content is already lowercased
        apache_indicators = [
            "index of",
            "<h1>index",
            "<title>index of",
            "[ico]",  # Icon column indicator (case variations)
            "[txt]",  # Text file icon
            "[dir]",  # Directory icon
            "[parentdir]",  # Parent directory
        ]

        matches = sum(1 for indicator in apache_indicators if indicator in content)
        # Need at least 2 strong indicators to avoid false positives
        return matches >= 2

    @staticmethod
    def _looks_like_file_listing(content: str, content_len: int) -> bool:
        """
        Check if content looks like a file or directory listing.

        File listings typically have file entries with consistent structure.

        Args:
            content: Response content (lowercase)
            content_len: Length of response content

        Returns:
            True if content appears to be a file listing
        """
        # File listings are substantial in size (not error pages)
        if content_len < 500:
            return False

        # Look for file entry patterns:
        # - Multiple lines with file extensions
        # - Directory markers
        # - Date/size indicators

        file_patterns = [
            ".txt",
            ".php",
            ".html",
            ".css",
            ".js",
            ".py",
            ".java",
            ".rb",
            ".go",
        ]

        # Count how many file extensions appear
        extension_count = sum(1 for pattern in file_patterns if pattern in content)

        # If multiple file extensions appear, likely a listing
        return extension_count >= 2 and ("[dir]" in content or "/>" in content)

    @staticmethod
    @staticmethod
    def _build_description(param_name: str, evidence: dict, confidence: ConfidenceLevel) -> str:
        """
        Build a clear, defensible finding description.

        Explains what was observed and why it indicates traversal vulnerability.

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

        return (
            f"The parameter '{param_name}' accepts directory traversal "
            f"sequences (../, ..\\ etc.) and returns content consistent with "
            f"directory listing or file inclusion. The server appears to process "
            f"traversal payloads and serve directory contents without proper "
            f"validation or path normalization."
            f"{indicators_text}"
        )

