"""HTML report generation for security scan results."""

from datetime import datetime
from pathlib import Path

from models.finding import Finding


class HTMLReportGenerator:
    """Generate professional HTML security reports."""

    # CSS for severity colors
    SEVERITY_COLORS = {
        "Critical": "#cc0000",  # Dark red
        "High": "#ff0000",      # Red
        "Medium": "#ff9900",    # Orange
        "Low": "#ffcc00",       # Yellow
    }

    # Severity definitions for user education
    SEVERITY_DEFINITIONS = {
        "Critical": "Issues that expose sensitive information, create immediate security risk, or enable direct exploitation.",
        "High": "Issues that may expose sensitive information, significantly increase attack surface, or create substantial security risk.",
        "Medium": "Issues that weaken security posture and should be addressed, but may require additional conditions to be exploited.",
        "Low": "Minor weaknesses, hardening opportunities, or security best-practice recommendations.",
    }

    @staticmethod
    def generate(
        target_url: str,
        findings: list[Finding],
        output_path: Path | str = "reports/scan_report.html",
    ) -> str:
        """
        Generate a professional HTML report from scan findings.

        Args:
            target_url: The website that was scanned
            findings: List of Finding objects from security checks
            output_path: Where to save the HTML report

        Returns:
            HTML string of the report
        """
        output_path = Path(output_path)

        # Count findings by severity
        counts = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        }

        for finding in findings:
            severity_str = str(finding.severity).lower()
            if severity_str in counts:
                counts[severity_str] += 1

        scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Build findings HTML
        findings_html = ""
        for i, finding in enumerate(findings, 1):
            severity_color = HTMLReportGenerator.SEVERITY_COLORS.get(
                str(finding.severity), "#666666"
            )
            findings_html += f"""
    <div class="finding">
        <div class="finding-header">
            <span class="finding-number">#{i}</span>
            <span class="finding-name">{HTMLReportGenerator._escape_html(finding.name)}</span>
            <span class="severity" style="background-color: {severity_color};">
                {finding.severity}
            </span>
        </div>
        <div class="finding-content">
            <div class="finding-section">
                <strong>URL:</strong>
                <div class="finding-url">{HTMLReportGenerator._escape_html(finding.url)}</div>
            </div>
            <div class="finding-section">
                <strong>Description:</strong>
                <p>{HTMLReportGenerator._escape_html(finding.description)}</p>
            </div>
            <div class="finding-section">
                <strong>Recommendation:</strong>
                <p>{HTMLReportGenerator._escape_html(finding.recommendation)}</p>
            </div>
        </div>
    </div>
"""

        # Build severity definitions section
        definitions_html = ""
        for severity in ["Critical", "High", "Medium", "Low"]:
            color = HTMLReportGenerator.SEVERITY_COLORS[severity]
            definition = HTMLReportGenerator.SEVERITY_DEFINITIONS[severity]
            definitions_html += f"""
        <div class="severity-definition">
            <h4><span class="severity-badge" style="background-color: {color};">{severity}</span> Severity</h4>
            <p>{definition}</p>
        </div>
"""

        # Build complete HTML
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Scan Report - {HTMLReportGenerator._escape_html(target_url)}</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}

        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
            line-height: 1.6;
            color: #333;
            background: #f5f5f5;
        }}

        .container {{
            max-width: 900px;
            margin: 0 auto;
            padding: 20px;
        }}

        header {{
            background: white;
            border-bottom: 3px solid #0066cc;
            padding: 30px;
            margin-bottom: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}

        h1 {{
            font-size: 28px;
            margin-bottom: 10px;
            color: #222;
        }}

        h2 {{
            font-size: 22px;
            margin: 30px 0 20px 0;
            color: #222;
            border-bottom: 2px solid #0066cc;
            padding-bottom: 10px;
        }}

        h3 {{
            font-size: 16px;
            margin: 15px 0 10px 0;
            color: #333;
        }}

        h4 {{
            font-size: 14px;
            margin: 10px 0 5px 0;
            color: #333;
            display: flex;
            align-items: center;
            gap: 10px;
        }}

        .target-url {{
            font-family: monospace;
            font-size: 14px;
            color: #666;
            word-break: break-all;
            background: #f9f9f9;
            padding: 10px;
            border-radius: 4px;
            margin-top: 10px;
        }}

        .summary-section {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 20px;
            margin-top: 20px;
        }}

        .summary-card {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            text-align: center;
        }}

        .summary-card h3 {{
            font-size: 12px;
            color: #666;
            text-transform: uppercase;
            margin: 0 0 10px 0;
            letter-spacing: 1px;
        }}

        .summary-card .value {{
            font-size: 36px;
            font-weight: bold;
            color: #0066cc;
        }}

        .meta-info {{
            font-size: 12px;
            color: #999;
            margin-top: 20px;
            border-top: 1px solid #eee;
            padding-top: 15px;
        }}

        .severity-definitions {{
            background: white;
            padding: 25px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            margin: 30px 0;
        }}

        .severity-definition {{
            margin-bottom: 20px;
        }}

        .severity-definition:last-child {{
            margin-bottom: 0;
        }}

        .severity-definition p {{
            color: #555;
            margin-top: 8px;
        }}

        .severity-badge {{
            display: inline-block;
            padding: 3px 10px;
            border-radius: 3px;
            color: white;
            font-weight: bold;
            font-size: 12px;
        }}

        .findings-section {{
            margin-top: 30px;
        }}

        .no-findings {{
            background: white;
            padding: 40px;
            text-align: center;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            color: #666;
        }}

        .finding {{
            background: white;
            margin-bottom: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            overflow: hidden;
        }}

        .finding-header {{
            padding: 15px 20px;
            border-left: 5px solid #ccc;
            display: flex;
            align-items: center;
            gap: 15px;
            background: #f9f9f9;
        }}

        .finding-number {{
            font-weight: bold;
            color: #999;
            font-size: 12px;
            min-width: 30px;
        }}

        .finding-name {{
            flex: 1;
            font-weight: bold;
            color: #222;
        }}

        .severity {{
            padding: 4px 12px;
            border-radius: 4px;
            color: white;
            font-weight: bold;
            font-size: 12px;
            text-transform: uppercase;
        }}

        .finding-content {{
            padding: 20px;
        }}

        .finding-section {{
            margin-bottom: 15px;
        }}

        .finding-section:last-child {{
            margin-bottom: 0;
        }}

        .finding-section strong {{
            display: block;
            color: #0066cc;
            margin-bottom: 8px;
            font-size: 13px;
            text-transform: uppercase;
        }}

        .finding-url {{
            font-family: monospace;
            font-size: 13px;
            color: #666;
            background: #f9f9f9;
            padding: 8px;
            border-radius: 4px;
            word-break: break-all;
        }}

        .finding-section p {{
            color: #555;
            margin: 0;
        }}

        footer {{
            text-align: center;
            padding: 20px;
            color: #999;
            font-size: 12px;
            margin-top: 40px;
        }}

        @media (max-width: 768px) {{
            .container {{
                padding: 10px;
            }}

            header {{
                padding: 20px;
            }}

            h1 {{
                font-size: 20px;
            }}

            .finding-header {{
                flex-direction: column;
                align-items: flex-start;
                gap: 10px;
            }}

            .severity {{
                align-self: flex-start;
            }}

            .summary-section {{
                grid-template-columns: 1fr;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>Website Security Report</h1>
            <div class="target-url">{HTMLReportGenerator._escape_html(target_url)}</div>

            <h2>Summary</h2>
            <div class="summary-section">
                <div class="summary-card">
                    <h3>Critical</h3>
                    <div class="value" style="color: #cc0000;">{counts['critical']}</div>
                </div>
                <div class="summary-card">
                    <h3>High</h3>
                    <div class="value" style="color: #ff0000;">{counts['high']}</div>
                </div>
                <div class="summary-card">
                    <h3>Medium</h3>
                    <div class="value" style="color: #ff9900;">{counts['medium']}</div>
                </div>
                <div class="summary-card">
                    <h3>Low</h3>
                    <div class="value" style="color: #ffcc00;">{counts['low']}</div>
                </div>
                <div class="summary-card">
                    <h3>Total</h3>
                    <div class="value">{counts['critical'] + counts['high'] + counts['medium'] + counts['low']}</div>
                </div>
            </div>

            <div class="meta-info">
                <strong>Scan Date:</strong> {scan_time}
            </div>
        </header>

        <div class="severity-definitions">
            <h2>Understanding Severity Levels</h2>
            {definitions_html}
        </div>

        <div class="findings-section">
            <h2>Findings</h2>
            {findings_html if findings else '<div class="no-findings">No security issues detected during this scan.</div>'}
        </div>

        <footer>
            <p>Generated by Basic Website Security Checker</p>
        </footer>
    </div>
</body>
</html>
"""

        # Write to file
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)

        return html

    @staticmethod
    def _escape_html(text: str) -> str:
        """Escape HTML special characters."""
        return (
            text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#39;")
        )

