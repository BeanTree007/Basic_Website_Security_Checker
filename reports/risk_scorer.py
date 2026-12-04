"""Risk scoring system for security findings."""

from models.finding import Finding, Severity


class RiskScorer:
    """Calculate overall risk score from findings."""

    # Point values for each severity level
    SEVERITY_POINTS = {
        Severity.CRITICAL: 10,
        Severity.HIGH: 5,
        Severity.MEDIUM: 3,
        Severity.LOW: 1,
    }

    @staticmethod
    def calculate_score(findings: list[Finding]) -> int:
        """
        Calculate total risk score from findings.

        Score calculation:
        - Critical: 10 points each
        - High: 5 points each
        - Medium: 3 points each
        - Low: 1 point each

        Returns the sum of all points.
        """
        total_score = 0
        for finding in findings:
            points = RiskScorer.SEVERITY_POINTS.get(finding.severity, 0)
            total_score += points
        return total_score

    @staticmethod
    def classify_risk(score: int) -> tuple[str, str]:
        """
        Classify risk level based on score.

        Returns (risk_level, description) tuple.

        Score ranges:
        - 0-5: Low Risk
        - 6-15: Moderate Risk
        - 16+: High Risk
        """
        if score <= 5:
            return ("Low", "Minor security concerns")
        elif score <= 15:
            return ("Moderate", "Notable security risks present")
        else:
            return ("High", "Significant security issues detected")

    @staticmethod
    def get_summary_counts(findings: list[Finding]) -> dict[str, int]:
        """Return count of findings by severity."""
        counts = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "total": len(findings),
        }

        for finding in findings:
            if finding.severity == Severity.CRITICAL:
                counts["critical"] += 1
            elif finding.severity == Severity.HIGH:
                counts["high"] += 1
            elif finding.severity == Severity.MEDIUM:
                counts["medium"] += 1
            elif finding.severity == Severity.LOW:
                counts["low"] += 1

        return counts
