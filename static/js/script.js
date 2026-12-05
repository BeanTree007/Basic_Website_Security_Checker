/**
 * Website Security Scanner - Frontend JavaScript
 * Handles UI interactions, form submission, and results display
 */

// ==================== HOME PAGE ====================

document.addEventListener('DOMContentLoaded', function() {
    // Check which page we're on
    const scanForm = document.getElementById('scanForm');
    const resultsContainer = document.getElementById('resultsContainer');

    if (scanForm) {
        // We're on the home page
        initializeHomePage();
    } else if (resultsContainer) {
        // We're on the results page
        initializeResultsPage();
    }
});

/**
 * Initialize the home page
 */
function initializeHomePage() {
    const scanForm = document.getElementById('scanForm');
    const errorMessage = document.getElementById('errorMessage');

    scanForm.addEventListener('submit', async function(e) {
        e.preventDefault();

        // Clear previous errors
        errorMessage.classList.add('hidden');
        errorMessage.textContent = '';

        // Get form values
        const url = document.getElementById('urlInput').value.trim();
        const maxDepth = parseInt(document.getElementById('maxDepth').value) || 2;
        const timeout = parseInt(document.getElementById('timeout').value) || 10;
        const maxPages = parseInt(document.getElementById('maxPages').value) || 50;

        // Validate URL
        if (!url) {
            showError('Please enter a URL');
            return;
        }

        if (!url.startsWith('http://') && !url.startsWith('https://')) {
            showError('URL must start with http:// or https://');
            return;
        }

        // Disable button and show spinner
        const scanButton = document.getElementById('scanButton');
        const spinner = document.getElementById('spinner');
        const btnText = document.querySelector('.btn-text');

        scanButton.disabled = true;
        spinner.classList.remove('hidden');
        btnText.textContent = 'Scanning...';

        try {
            // Send scan request
            const response = await fetch('/api/scan', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                    url: url,
                    max_depth: maxDepth,
                    timeout: timeout,
                    max_pages: maxPages,
                }),
            });

            const data = await response.json();

            if (!response.ok || !data.success) {
                showError(data.error || 'Scan failed. Please try again.');
                scanButton.disabled = false;
                spinner.classList.add('hidden');
                btnText.textContent = 'Start Scan';
                return;
            }

            // Store scan results in session storage
            sessionStorage.setItem('scanResults', JSON.stringify(data));

            // Redirect to results page
            window.location.href = '/results';

        } catch (error) {
            showError('Network error: ' + error.message);
            scanButton.disabled = false;
            spinner.classList.add('hidden');
            btnText.textContent = 'Start Scan';
        }
    });

    function showError(message) {
        const errorMessage = document.getElementById('errorMessage');
        errorMessage.textContent = message;
        errorMessage.classList.remove('hidden');
    }
}

// ==================== RESULTS PAGE ====================

/**
 * Initialize the results page
 */
function initializeResultsPage() {
    const scanResults = sessionStorage.getItem('scanResults');

    if (!scanResults) {
        showErrorPage('No scan results found. Please run a new scan.');
        return;
    }

    try {
        const results = JSON.parse(scanResults);

        if (!results.success) {
            showErrorPage(results.error || 'Scan failed');
            return;
        }

        displayResults(results);

    } catch (error) {
        showErrorPage('Error parsing results: ' + error.message);
    }
}

/**
 * Display scan results on the results page
 */
function displayResults(results) {
    const container = document.getElementById('resultsContainer');

    // Hide loading state
    container.classList.remove('loading');

    // Update summary
    document.getElementById('targetUrl').textContent = results.target_url;
    document.getElementById('scanDate').textContent = results.scan_timestamp;
    document.getElementById('totalFindings').textContent = results.summary.total;

    // Update counts
    document.getElementById('criticalCount').textContent = results.summary.critical;
    document.getElementById('highCount').textContent = results.summary.high;
    document.getElementById('mediumCount').textContent = results.summary.medium;
    document.getElementById('lowCount').textContent = results.summary.low;

    // Display findings
    if (results.summary.total === 0) {
        document.getElementById('noFindings').classList.remove('hidden');
    } else {
        displayFindingsByCategory('critical', results.findings.critical);
        displayFindingsByCategory('high', results.findings.high);
        displayFindingsByCategory('medium', results.findings.medium);
        displayFindingsByCategory('low', results.findings.low);
    }

    // Setup report download buttons
    setupReportButtons(results);

    // Clear session storage to prevent duplicate scans
    sessionStorage.removeItem('scanResults');
}

/**
 * Display findings for a specific severity category
 */
function displayFindingsByCategory(severity, findings) {
    if (!findings || findings.length === 0) {
        return;
    }

    const groupId = severity + 'Findings';
    const listId = severity + 'List';

    const group = document.getElementById(groupId);
    const list = document.getElementById(listId);

    // Clear existing findings
    list.innerHTML = '';

    // Create finding cards
    findings.forEach(finding => {
        const card = createFindingCard(finding);
        list.appendChild(card);
    });

    // Show the group
    group.classList.remove('hidden');
}

/**
 * Create a finding card element
 */
function createFindingCard(finding) {
    const template = document.getElementById('findingCardTemplate');
    const card = template.content.cloneNode(true);

    // Set finding data
    card.querySelector('.finding-title').textContent = finding.name;
    card.querySelector('.finding-url-value').textContent = finding.url;
    card.querySelector('.finding-description').textContent = finding.description;
    card.querySelector('.finding-importance').textContent = getImportanceText(finding.name, finding.severity);
    card.querySelector('.finding-recommendation').textContent = finding.recommendation;

    return card;
}

/**
 * Get importance explanation based on severity
 */
function getImportanceText(findingName, severity) {
    const importanceMap = {
        'Critical': 'This is a severe security issue that requires immediate remediation.',
        'High': 'This is a significant security issue that could expose sensitive information or create a substantial security risk.',
        'Medium': 'This issue weakens your security posture and should be addressed in the short term.',
        'Low': 'This is a minor weakness or best-practice recommendation to improve your security.',
    };

    return importanceMap[severity] || 'Please review and address this security issue.';
}

/**
 * Setup report download/view buttons
 */
function setupReportButtons(results) {
    const downloadJsonBtn = document.getElementById('downloadJsonBtn');
    const viewHtmlBtn = document.getElementById('viewHtmlBtn');

    // Convert Finding objects to JSON-serializable format
    const allFindingsJson = results.all_findings.map(f => ({
        name: f.name,
        severity: f.severity,
        url: f.url,
        description: f.description,
        recommendation: f.recommendation,
    }));

    downloadJsonBtn.addEventListener('click', async function() {
        try {
            const response = await fetch('/api/report/json', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                    target_url: results.target_url,
                    scan_timestamp: results.scan_timestamp,
                    summary: results.summary,
                    all_findings_json: allFindingsJson,
                }),
            });

            const report = await response.json();

            // Create blob and download
            const element = document.createElement('a');
            const file = new Blob([JSON.stringify(report, null, 2)], {type: 'application/json'});
            element.href = URL.createObjectURL(file);
            element.download = `scan_report_${new Date().toISOString().split('T')[0]}.json`;
            document.body.appendChild(element);
            element.click();
            document.body.removeChild(element);

        } catch (error) {
            alert('Failed to download JSON report: ' + error.message);
        }
    });

    viewHtmlBtn.addEventListener('click', async function() {
        try {
            const response = await fetch('/api/report/html', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                    target_url: results.target_url,
                    scan_timestamp: results.scan_timestamp,
                    summary: results.summary,
                    all_findings_json: allFindingsJson,
                }),
            });

            const data = await response.json();

            if (data.error) {
                alert('Failed to generate HTML report: ' + data.error);
                return;
            }

            // Open HTML in new window
            const newWindow = window.open();
            newWindow.document.write(data.html);
            newWindow.document.close();

        } catch (error) {
            alert('Failed to view HTML report: ' + error.message);
        }
    });
}

/**
 * Show error page
 */
function showErrorPage(message) {
    const errorContainer = document.getElementById('errorContainer');
    const resultsContainer = document.getElementById('resultsContainer');
    const errorMessage = document.getElementById('errorMessage');

    if (errorContainer && resultsContainer) {
        resultsContainer.classList.add('hidden');
        errorContainer.classList.remove('hidden');
        errorMessage.textContent = message;
    }
}

// ==================== UTILITY FUNCTIONS ====================

/**
 * Format a date/time string for display
 */
function formatDateTime(dateString) {
    try {
        const date = new Date(dateString);
        return date.toLocaleString();
    } catch {
        return dateString;
    }
}

/**
 * Escape HTML special characters
 */
function escapeHtml(text) {
    const map = {
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#039;'
    };
    return text.replace(/[&<>"']/g, m => map[m]);
}
