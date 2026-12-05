# Quick Start Guide - Website Security Scanner

## 🚀 Get Started in 2 Minutes

### Prerequisites
- Python 3.10 or newer
- pip package manager

### Step 1: Set Up Environment

```bash
# Navigate to project directory
cd Basic_Website_Security_Checker

# Create virtual environment
python -m venv .venv

# Activate environment (Windows)
.venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### Step 2: Run Web Dashboard

```bash
python app.py
```

**Output:**
```
 * Running on http://127.0.0.1:5000
 * Press CTRL+C to quit
```

### Step 3: Open Browser

Navigate to: `http://localhost:5000`

### Step 4: Scan Website

1. Enter a URL (e.g., `https://example.com`)
2. Click "START SCAN"
3. Wait for scan to complete
4. View findings in dashboard
5. Download or view reports

---

## 📋 Available Security Checks

The scanner checks for:

✅ **Security Headers** – Missing CSP, X-Frame-Options, HSTS
✅ **Cookie Security** – Missing HttpOnly, Secure, SameSite flags
✅ **Sensitive Files** – Exposed .env, .git, backup files
✅ **CORS Misconfiguration** – Overly permissive CORS policies
✅ **Directory Traversal** – Path traversal vulnerabilities
✅ **Reflected XSS** – Cross-site scripting vulnerabilities

---

## 🎯 Recommended Use Cases

### Personal Security Assessment
```bash
python app.py
# Visit http://localhost:5000
# Scan your own websites
```

### Portfolio Demonstration
```bash
# Run dashboard
python app.py

# Share with recruiters/interviewers
# Have them test with their own websites
```

### Learning & Education
```bash
# Study security vulnerabilities
# Understand findings explanations
# Review recommendations
# Download detailed reports
```

---

## 💻 Command-Line Interface (Alternative)

If you prefer CLI instead of dashboard:

```bash
# Basic scan
python scanner.py https://example.com

# Advanced options
python scanner.py https://example.com --max-depth 3 --max-pages 200 --timeout 15

# Verbose output
python scanner.py https://example.com --verbose

# Help
python scanner.py --help
```

---

## 🧪 Run Tests

Verify everything is working:

```bash
# Run full test suite
python -m pytest -v

# Expected output:
# 186 passed in ~14 seconds
```

---

## 📊 Understanding Results

### Severity Levels

| Level | Meaning | Action |
|-------|---------|--------|
| **Critical** | Severe vulnerability | Fix immediately |
| **High** | Serious security risk | Address soon |
| **Medium** | Weakens security | Should address |
| **Low** | Minor issue | Consider addressing |

### Finding Details

Each finding includes:
- **What Was Found** – Description of the vulnerability
- **Why It Matters** – Security impact explanation
- **Evidence** – Technical proof
- **Recommendation** – How to fix it
- **Affected URL** – Where it was found

---

## 📥 Download Reports

From the results page, you can:

1. **Download JSON Report** – For programmatic processing
2. **View HTML Report** – For sharing and documentation

---

## 🔧 Troubleshooting

### "Port 5000 already in use"
```bash
# Windows: Kill process using port 5000
netstat -ano | findstr :5000
taskkill /PID <PID> /F

# Or use different port in app.py:
# Change: app.run(debug=True, port=5000)
# To:     app.run(debug=True, port=5001)
```

### "ModuleNotFoundError" when running app.py
```bash
# Make sure virtual environment is activated
.venv\Scripts\activate

# Reinstall dependencies
pip install -r requirements.txt
```

### "Connection refused" when scanning
```bash
# Verify target website is accessible
# Check your internet connection
# Try a different website
```

---

## 📚 Project Files

```
.
├── app.py                 # Flask web application
├── scanner.py             # CLI interface
├── crawler.py             # Website crawler
├── checks/                # Security check modules
├── models/                # Data models
├── reports/               # Report generators
├── templates/             # HTML templates
├── static/                # CSS and JavaScript
├── tests/                 # Automated tests
└── README.md              # Full documentation
```

---

## 🎓 Next Steps

### Try These Example Websites
```
https://example.com
https://httpbin.org
https://insecure-website.com
```

### Download Reports
1. After scanning, click "JSON REPORT" or "HTML REPORT"
2. Save for later review
3. Share with team members

### Understand Findings
1. Click "EXPAND DETAILS" on each finding
2. Read the explanation
3. Review recommendations
4. Plan fixes

### Run CLI Scan
```bash
python scanner.py https://your-site.com
```

---

## 🆘 Support

### Common Questions

**Q: Can I scan websites I don't own?**
A: No, only scan websites you own or have explicit permission to test.

**Q: Does it exploit vulnerabilities?**
A: No, it only tests for vulnerabilities safely; it never exploits them.

**Q: Can it bypass login/authentication?**
A: No, it can only test publicly accessible pages.

**Q: Does it execute JavaScript?**
A: No, it uses HTTP requests only. Some pages may appear partially visible.

**Q: How long does a scan take?**
A: Usually 30 seconds to 5 minutes depending on website size.

---

## 📖 Learn More

For complete documentation, see:
- **README.md** – Full project documentation
- **PHASE_6_COMPLETION.md** – Phase 6 implementation details
- **PHASE_6_DELIVERABLES.md** – Complete deliverables list

---

## ✅ You're Ready!

```bash
python app.py
# Then visit http://localhost:5000
```

**Start scanning! 🚀**
