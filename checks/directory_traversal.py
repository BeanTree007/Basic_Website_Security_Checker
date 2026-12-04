"""Directory traversal vulnerability detection."""

import re
from urllib.parse import urljoin, urlparse, parse_qs

from models.finding import Finding, Severity
from checks.base_check import CheckTarget, VulnerabilityCheck


class DirectoryTraversalCheck(VulnerabilityCheck):
    """Detect potential directory traversal vulnerabilities."""

    # Small, controlled set of harmless traversal payloads for detection
    # These do not attempt to access sensitive system files
    TRAVERSAL_PAYLOADS = [
        "../",
        "..\\",
        "....//",
        "....\\\\",
    ]

    # Indicators that suggest traversal behavior
    TRAVERSAL_INDICATORS = [
        "../",
        "..\\",
        "..",
    ]

    def run(self, target: CheckTarget) -> list[Finding]:
        """
        Check for directory traversal vulnerabilities.

        Safely tests a limited set of common traversal patterns against
        discovered URLs to detect whether path traversal appears possible.

        Args:
            target: CheckTarget containing the site to analyze

        Returns:
            List of findings for potential directory traversal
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

                            # Check if response indicates traversal success
                            if self._indicates_traversal(response, param_name):
                                issue_key = f"traversal_{param_name}_{url}"
                                if issue_key not in seen_issues:
                                    seen_issues.add(issue_key)
                                    findings.append(
                                        Finding(
                                            name="Potential Directory Traversal Vulnerability",
                                            severity=Severity.HIGH,
                                            url=url,
                                            description=(
                                                f"The parameter '{param_name}' appears to accept "
                                                "path traversal sequences. The server may not properly "
                                                "validate or normalize file paths before accessing them."
                                            ),
                                            recommendation=(
                                                "Normalize and validate all file paths before "
                                                "processing user input. Use path canonicalization to "
                                                "resolve '..' sequences. Implement access controls to "
                                                "restrict file access to intended directories only."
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
            # Replace first value with payload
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

    @staticmethod
    def _indicates_traversal(response, param_name: str) -> bool:
        """
        Check if a response indicates successful traversal.

        Conservative detection: looks for specific patterns that suggest
        the server processed a traversal payload differently than a normal
        parameter value.

        Args:
            response: Response object from the traversal test
            param_name: The parameter name that was tested

        Returns:
            True if response suggests traversal behavior, False otherwise
        """
        try:
            # Check for suspicious status codes that might indicate traversal handling
            if response.status_code == 400:
                # Bad request might indicate traversal was detected and rejected
                return False

            if response.status_code == 404:
                # Not found might indicate the server tried to access a traversed path
                # Only flag if content seems different from normal 404
                content_len = len(response.text)
                if content_len < 500:
                    # Very short response might be a standard 404
                    return False
                # Longer response suggests actual path processing
                return True

            if response.status_code == 403:
                # Forbidden might indicate access control triggered by traversal
                return True

            # 2xx responses with traversal indicators in content are suspicious
            if 200 <= response.status_code < 300:
                # Check if response contains traversal sequences or unusual patterns
                content = response.text.lower()

                # Look for directory listing or file inclusion indicators
                if any(indicator in content for indicator in [
                    "index of",
                    "directory listing",
                    "../" in content,
                    "parent directory",
                ]):
                    return True

            return False

        except Exception:
            # If we can't analyze the response, don't report false positive
            return False
