# Basic Website Security Checker

A web vulnerability assessment tool that safely evaluates websites for common security weaknesses. The project crawls a target website and performs modular security checks to identify potential security issues, then generates comprehensive reports.

**Important:** Only crawl websites you own or have explicit permission to assess. The tool sends real HTTP requests and can place load on a website.

## Current Capabilities

✅ **Website Crawling** – Discover pages within a target website  
✅ **Security Header Analysis** – Detect missing security headers  
✅ **Cookie Security Analysis** – Identify insecure cookie attributes  
✅ **Sensitive File Exposure Detection** – Find exposed common files  
✅ **CORS Misconfiguration Detection** – Identify overly permissive CORS policies  
✅ **Directory Traversal Detection** – Detect potential path traversal vulnerabilities  
✅ **Reflected XSS Detection** – Identify reflected cross-site scripting vulnerabilities  
✅ **Professional Reports** – Generate JSON and HTML scan reports  
✅ **Web Dashboard** – User-friendly browser-based interface  

The tool does not exploit vulnerabilities or perform harmful actions. New security checks can be added with minimal modification to the core application.

## Installation

Requires Python 3.10 or newer. From the project directory:

```shell
python -m venv .venv
```

Activate the environment (`.venv\Scripts\activate` on Windows or
`source .venv/bin/activate` on macOS/Linux), then install:

```shell
python -m pip install -r requirements.txt
```

## Usage

### Web Dashboard (Recommended)

Launch the web-based dashboard for an interactive scanning experience:

```shell
python app.py
```

Then visit `http://localhost:5000` in your browser.

**Features:**
- Clean, professional interface for security scanning
- Real-time scan execution with progress
- Detailed findings with severity levels
- Expandable finding cards with comprehensive explanations
- Download JSON and view HTML reports directly from the dashboard
- Mobile-friendly responsive design

### Command-Line Interface

For command-line scanning:

```shell
python scanner.py 'https://example.com/'
python scanner.py 'https://example.com/' --max-depth 2 --max-pages 100 --timeout 10
python scanner.py 'https://example.com/' --verbose
```

Quote URLs, particularly those containing `&`, so that the shell passes the
entire URL to the program. In PowerShell, single quotes work well.

The starting page is depth 0; `--max-depth 0` visits only the starting URL and
its redirects. The default maximum depth is 2. `--max-pages` defaults to 100 and
limits the number of distinct discovered URLs, including the starting URL and
redirect destinations. The timeout defaults to 10 seconds per request; it applies
to connection and read operations, not the entire crawl. Use `--verbose` for debugging output showing progress through each security check. Use `python scanner.py --help` for all options.

## Example Output

```
Target: https://example.com

Discovered 15 page(s)
Crawl Complete

============================================================
Running Security Checks...
============================================================

Scan Results

[High]
Sensitive File Exposed: /.env

URL:
https://example.com/.env

Description:
Environment configuration file containing sensitive variables.

Recommendation:
Remove or restrict access to /.env.

------------------------------------------------------------

[Medium]
Missing Content-Security-Policy Header

URL:
https://example.com

Description:
The website does not send a Content-Security-Policy header. Content Security Policy restricts script execution and resource loading.

Recommendation:
Implement a Content-Security-Policy header.

------------------------------------------------------------

[Low]
Cookie Missing Secure Flag

URL:
https://example.com

Description:
The cookie 'session' does not have the Secure flag set.

Recommendation:
Set the Secure flag to ensure the cookie is only sent over HTTPS.

============================================================
SCAN COMPLETE
============================================================

Target: https://example.com

Findings:
  Critical: 0
  High:     1
  Medium:   1
  Low:      1

  Total: 3

Reports Generated:
  - reports/scan_report.json
  - reports/scan_report.html
============================================================
```

## Security Checks

### Security Headers Check
Detects missing HTTP security headers:
- **Content-Security-Policy** – Restricts script execution and resource loading
- **X-Frame-Options** – Prevents clickjacking attacks
- **Strict-Transport-Security** – Enforces HTTPS connections

Severity: **MEDIUM**

### Cookie Security Check
Analyzes cookies for missing security attributes:
- **HttpOnly** – Prevents JavaScript access to the cookie
- **Secure** – Ensures the cookie is only sent over HTTPS
- **SameSite** – Prevents CSRF attacks

Severity: **LOW**

### Sensitive File Exposure Check
Safely tests for exposure of common sensitive files and directories:
- `/.env` – Environment configuration
- `/.git/` – Git repository directory
- `/backup.zip` – Backup archives
- `/config.php.bak` – PHP configuration backups
- `/web.config` – ASP.NET configuration
- `/.htaccess` – Apache configuration
- `/config.xml` – Generic configuration
- `/web.config.bak` – ASP.NET backup

Only performs simple GET requests (HEAD requests where possible) and does not attempt exploitation. Includes content validation to reduce false positives from catch-all routes and custom error pages.

Severity: **HIGH**

### CORS Misconfiguration Check
Detects overly permissive Cross-Origin Resource Sharing configurations:
- **Wildcard origin (`*`)** – Allows requests from any origin
- **Null origin** – Allows requests from sandboxed frames

CORS headers are evaluated at the target URL to identify potentially risky configurations. Specific origin restrictions are considered safe.

Severity: **MEDIUM**

### Directory Traversal Detection
Safely detects potential directory traversal vulnerabilities in URL parameters. Uses a small, controlled set of harmless traversal patterns (`../`, `..\\`) to test whether input validation appears insufficient.

**Detection methodology:**
- Only tests parameters with file-related names (e.g., `path`, `file`, `document`, `include`)
- Requires strong evidence to report a finding: directory listing response patterns indicating successful traversal
- Weak indicators alone (403 Forbidden, 404 Not Found, response size) do NOT generate findings
- Uses internal confidence scoring to avoid false positives from error pages and normal access controls

This conservative approach prioritizes accuracy and defensibility over quantity, making findings suitable for professional portfolio and educational use.

Severity: **HIGH**

### Reflected Cross-Site Scripting (XSS) Detection
Detects reflected XSS vulnerabilities by testing URL parameters with safe, identifiable payloads.

**Detection methodology:**
- Tests query parameters in discovered URLs with harmless test strings (e.g., `scanner_xss_test_12345`)
- Analyzes responses to determine if input is reflected without proper encoding
- Distinguishes between safe contexts (HTML comments, quoted attributes, encoded content) and unsafe contexts (unquoted content, event handlers)
- Uses internal confidence scoring to minimize false positives

**Findings are generated when:**
- Payload is reflected unquoted between HTML tags
- Payload is reflected in unquoted HTML attributes
- Payload is reflected in event handlers (onclick, etc.)

**Safe reflections that do NOT generate findings:**
- Payload is HTML-encoded (e.g., `&lt;payload&gt;`)
- Payload is in HTML comments
- Payload is in `<pre>` or `<code>` tags
- Payload is in quoted HTML attribute values (conservative approach)

Severity: **HIGH**

**Important limitations:**
- Detects only reflected XSS, not stored or DOM-based XSS
- Requires the application to reflect user input in HTML responses
- Cannot detect XSS in dynamically rendered content (JavaScript-executed)
- Conservative approach may miss some vulnerabilities but prioritizes accuracy

## Reporting

After each scan, the tool generates two report formats in the `reports/` directory:

### JSON Report (`scan_report.json`)

Structured data format suitable for integration with other tools:

```json
{
  "metadata": {
    "target": "https://example.com",
    "scan_timestamp": "2024-01-15T14:30:00.123456",
    "scanner_version": "Phase 3.1"
  },
  "summary": {
    "critical": 0,
    "high": 1,
    "medium": 1,
    "low": 1,
    "total": 3
  },
  "findings": [
    {
      "name": "Sensitive File Exposed",
      "severity": "High",
      "url": "https://example.com/.env",
      "description": "Environment configuration file exposed",
      "recommendation": "Remove or restrict access to /.env"
    }
  ]
}
```

### HTML Report (`scan_report.html`)

Professional, mobile-friendly report for sharing with stakeholders:

- **Summary section** – Target URL, scan date, finding counts by severity level
- **Severity definitions** – Clear explanations of Critical, High, Medium, and Low severity levels
- **Color-coded severity** – High (red), Medium (orange), Low (yellow), Critical (dark red)
- **Detailed findings** – Each finding displays name, severity, URL, description, and recommendation
- **Responsive design** – Works on desktop, tablet, and mobile devices
- **No external dependencies** – Self-contained CSS and HTML

## Understanding Severity Levels

The scanner categorizes findings into severity levels to help you prioritize remediation:

| Level    | Description |
| -------- | ----------- |
| **Critical** | Severe vulnerabilities requiring immediate remediation to prevent exploitation |
| **High** | Issues that may expose sensitive information, significantly increase attack surface, or create substantial security risk |
| **Medium** | Issues that weaken security posture and should be addressed, but may require additional conditions to be exploited |
| **Low** | Minor weaknesses, hardening opportunities, or security best-practice recommendations |

Severity levels are determined by the potential impact and likelihood of exploitation, based on each vulnerability type.

## Crawler Details

The crawler follows HTML links on the exact starting hostname, resolves relative links and HTML base URLs, removes fragments, and avoids fetching the same normalized URL twice. It uses one `requests` session with Chrome-like headers and cookies throughout a crawl.

It does not visit subdomains or follow redirects to other hostnames. Redirects are followed automatically one at a time so each destination can be checked before requesting it; loops and excessive redirects are stopped. Query strings are retained, so distinct queries are distinct URLs. Pages are listed when discovered, even if a later request fails.

**Browser and access limitations:** The headers resemble a browser, but `requests` is not a browser. It does not execute JavaScript, render pages, solve challenges, or submit forms. Some sites only reveal links after JavaScript runs; others require a login, block automated requests, or present a CAPTCHA or Cloudflare challenge. Those sites may be inaccessible or only partially visible to this crawler. This is expected and does not indicate a crawler bug.

## Project Structure

```
.
├── app.py                  # Flask web application and routes
├── scanner.py              # Command-line entry point and security check orchestration
├── crawler.py              # Website crawler and crawl result model
├── config.py               # Default configuration (timeout, limits, headers)
├── checks/                 # Security check modules (plugin-style architecture)
│   ├── __init__.py        # Check exports
│   ├── base_check.py      # Base class for all security checks
│   ├── security_headers.py # Security header check implementation
│   ├── cookie_security.py  # Cookie security check implementation
│   ├── sensitive_files.py  # Sensitive file exposure check implementation
│   ├── cors_check.py       # CORS misconfiguration check implementation
│   ├── directory_traversal.py # Directory traversal detection implementation
│   └── xss_check.py        # Reflected XSS detection implementation
├── models/                 # Shared data models
│   ├── __init__.py        # Model exports
│   └── finding.py         # Finding and severity models
├── reports/               # Report generation modules
│   ├── __init__.py        # Report exports
│   ├── report_generator.py # Main report orchestrator
│   ├── json_report.py      # JSON report formatter
│   ├── html_report.py      # HTML report formatter
│   └── risk_scorer.py      # Risk scoring and classification (internal use)
├── tests/                 # Automated tests
│   ├── test_crawler.py     # Crawler tests
│   ├── test_finding.py     # Finding model tests
│   ├── test_security_headers.py  # Security header check tests
│   ├── test_cookie_security.py   # Cookie security check tests
│   ├── test_sensitive_files.py   # Sensitive file check tests
│   ├── test_cors_check.py        # CORS check tests
│   ├── test_directory_traversal.py # Directory traversal tests
│   ├── test_xss_check.py         # Reflected XSS check tests
│   ├── test_app.py               # Flask application tests
│   ├── test_risk_scoring.py      # Risk scoring tests
│   ├── test_json_report.py       # JSON report tests
│   ├── test_html_report.py       # HTML report tests
│   └── test_report_generator.py  # Report generator tests
├── templates/             # Flask HTML templates
│   ├── index.html         # Homepage with scan input
│   ├── results.html       # Results display page
│   └── error.html         # Error page template
├── static/                # Static web assets
│   ├── css/
│   │   └── style.css      # Professional dark theme stylesheet
│   └── js/
│       └── script.js      # Client-side scan and results handling
├── requirements.txt       # Project dependencies
└── README.md             # This file
```

## Web Dashboard

The dashboard provides a professional, user-friendly interface for security scanning:

**Features:**
- **Homepage**: Clean URL input with optional advanced parameters
- **Real-time Scanning**: Secure scan execution through Flask backend
- **Results Display**: Professional dashboard showing:
  - Scan summary (target URL, timestamp, finding counts)
  - Severity breakdown with visual indicators
  - Findings grouped by severity level
  - Expandable finding cards with detailed information
- **Report Generation**: Download JSON or view HTML reports directly
- **Responsive Design**: Works seamlessly on desktop, tablet, and mobile
- **Professional Appearance**: Dark theme suitable for portfolio/recruiter review

**Dashboard Architecture:**
- **Backend**: Flask application orchestrates scanner engine
- **Frontend**: HTML/CSS/JavaScript with minimal dependencies
- **Separation**: Dashboard is a presentation layer only; scanner remains independent
- **Reusability**: Both CLI and web interface use identical scanning engine

## Architecture: Plugin-Style Security Checks

The security check framework uses an extensible plugin architecture. Each check:

1. Extends the `VulnerabilityCheck` base class
2. Implements the `run(target: CheckTarget)` method
3. Returns a list of `Finding` objects
4. Operates independently with no special logic in the core application

**To add a new check:**

1. Create a new module in `checks/` (e.g., `checks/xss_detection.py`)
2. Define a class extending `VulnerabilityCheck`
3. Implement the `run()` method
4. Export the class in `checks/__init__.py`
5. Add an instance to the `checks` list in `scanner.py`'s `run_security_checks()` function

New checks **automatically** appear in JSON and HTML reports without any report-generator modifications.

Example:

```python
# checks/xss_detection.py
from checks.base_check import CheckTarget, VulnerabilityCheck
from models.finding import Finding, Severity

class XSSDetectionCheck(VulnerabilityCheck):
    def run(self, target: CheckTarget) -> list[Finding]:
        findings = []
        # Perform XSS detection
        return findings
```

Then in `scanner.py`:

```python
from checks import XSSDetectionCheck

def run_security_checks(...):
    checks = [
        SecurityHeadersCheck(),
        CookieSecurityCheck(),
        SensitiveFileExposureCheck(),
        XSSDetectionCheck(),  # Add new check
    ]
    # ...
```

## Testing

Run the automated tests without contacting external websites:

```shell
python -m pytest tests/ -v
```

All 100+ tests pass, covering:
- Crawler functionality and URL discovery
- Security check implementations (6 checks total)
- Finding model and severity levels
- Risk scoring and classification
- JSON and HTML report generation
- Web-based dashboard with professional UI
- Edge cases and error handling

## Future Enhancements

The modular architecture is designed to easily support additional vulnerability checks such as:

- SQL injection detection
- SSRF (Server-Side Request Forgery) detection
- API security testing
- Authentication and session testing
- Additional custom security headers
- Subdomain enumeration
- Certificate analysis
- And many more...

The dashboard is designed to automatically display new vulnerability types as they are added.

A future browser-based crawler (for example, using Playwright or Selenium) could support JavaScript-rendered content when authorized; it would not guarantee access or bypass a site's protections.

## References

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)
- [MDN: HTTP Headers](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers)

