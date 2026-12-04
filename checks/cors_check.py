"""CORS misconfiguration detection vulnerability check."""

from models.finding import Finding, Severity
from checks.base_check import CheckTarget, VulnerabilityCheck


class CorsCheck(VulnerabilityCheck):
    """Detect overly permissive CORS configurations."""

    def run(self, target: CheckTarget) -> list[Finding]:
        """
        Check for CORS misconfigurations.

        Evaluates Access-Control-Allow-Origin headers to identify
        potentially overly permissive configurations that may
        unnecessarily expose resources.

        Args:
            target: CheckTarget containing the site to analyze

        Returns:
            List of findings for CORS misconfigurations
        """
        findings: list[Finding] = []
        seen_issues = set()

        # Check the target URL and discovered URLs for CORS headers
        urls_to_check = [target.url] + (target.urls if target.urls else [])

        for url in urls_to_check:
            try:
                response = target.session.head(
                    url,
                    timeout=10,
                    allow_redirects=True,
                )
            except Exception:
                # Skip URLs that can't be reached
                continue

            cors_header = response.headers.get("Access-Control-Allow-Origin", "").strip()

            if not cors_header:
                # No CORS header found; not a misconfiguration
                continue

            # Check for overly permissive configurations
            if cors_header == "*":
                # Wildcard origin is a clear misconfiguration
                issue_key = "cors_wildcard"
                if issue_key not in seen_issues:
                    seen_issues.add(issue_key)
                    findings.append(
                        Finding(
                            name="Overly Permissive CORS Policy",
                            severity=Severity.MEDIUM,
                            url=target.url,
                            description=(
                                "The server responds with Access-Control-Allow-Origin: *. "
                                "This allows requests from any origin, potentially exposing "
                                "resources to unauthorized cross-origin access."
                            ),
                            recommendation=(
                                "Restrict Access-Control-Allow-Origin to specific, "
                                "trusted domains. Use explicit domain lists instead of "
                                "wildcards. Example: Access-Control-Allow-Origin: "
                                "https://trusted-domain.com"
                            ),
                        )
                    )

            # Check for null origin (browser sends null for sandboxed contexts)
            elif cors_header == "null":
                issue_key = "cors_null_origin"
                if issue_key not in seen_issues:
                    seen_issues.add(issue_key)
                    findings.append(
                        Finding(
                            name="CORS Policy Accepts Null Origin",
                            severity=Severity.MEDIUM,
                            url=target.url,
                            description=(
                                "The server responds with Access-Control-Allow-Origin: null. "
                                "This allows requests from sandboxed frames and local file "
                                "origins, potentially exposing resources."
                            ),
                            recommendation=(
                                "Avoid allowing 'null' as an origin. If CORS is necessary, "
                                "explicitly specify trusted domains instead of using 'null'."
                            ),
                        )
                    )

        return findings
