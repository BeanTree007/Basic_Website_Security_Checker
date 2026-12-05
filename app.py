"""
Web Dashboard for Website Security Scanner.

This module provides a Flask-based web interface for the security scanner.
The dashboard is a presentation layer that calls the existing scanner components.
"""

import os
import json
from datetime import datetime
from pathlib import Path
from flask import Flask, render_template, request, jsonify, send_file
from urllib.parse import urlparse

from scanner import run_security_scan
from models.finding import Severity


# Initialize Flask app
app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max

# Directory for storing scan results
REPORTS_DIR = Path(__file__).parent / 'reports'
REPORTS_DIR.mkdir(exist_ok=True)


def is_valid_url(url: str) -> bool:
    """
    Validate that a string is a valid URL.
    
    Args:
        url: URL string to validate
        
    Returns:
        True if valid URL, False otherwise
    """
    if not url or not isinstance(url, str):
        return False
    
    # Ensure URL has a scheme
    if not url.startswith(('http://', 'https://')):
        return False
    
    try:
        result = urlparse(url)
        # Must have scheme and netloc
        return all([result.scheme, result.netloc])
    except Exception:
        return False


def format_timestamp(dt: datetime) -> str:
    """Format datetime for display."""
    return dt.strftime('%Y-%m-%d %H:%M:%S')


def group_findings_by_severity(findings: list) -> dict:
    """
    Group findings by severity level.
    
    Args:
        findings: List of Finding objects
        
    Returns:
        Dictionary with severity levels as keys and finding lists as values
    """
    grouped = {
        'Critical': [],
        'High': [],
        'Medium': [],
        'Low': [],
    }
    
    for finding in findings:
        # Get the severity value (string)
        severity_value = finding.severity.value if hasattr(finding.severity, 'value') else str(finding.severity)
        if severity_value in grouped:
            grouped[severity_value].append(finding)
    
    return grouped


@app.route('/')
def index():
    """Render homepage."""
    return render_template('index.html')


@app.route('/api/scan', methods=['POST'])
def api_scan():
    """
    API endpoint to execute a security scan.
    
    Expected JSON payload:
    {
        "url": "https://example.com",
        "max_depth": 2,
        "timeout": 10,
        "max_pages": 50
    }
    
    Returns:
        JSON response with scan results or error message
    """
    try:
        try:
            data = request.get_json()
        except Exception:
            return jsonify({
                'success': False,
                'error': 'Invalid JSON format'
            }), 400
        
        if not data:
            return jsonify({
                'success': False,
                'error': 'No JSON data provided'
            }), 400
        
        url = data.get('url', '').strip()
        
        # Validate URL
        if not url:
            return jsonify({
                'success': False,
                'error': 'URL is required'
            }), 400
        
        if not is_valid_url(url):
            return jsonify({
                'success': False,
                'error': 'Invalid URL. Please ensure it starts with http:// or https://'
            }), 400
        
        # Extract optional parameters
        max_depth = data.get('max_depth', 2)
        timeout = data.get('timeout', 10)
        max_pages = data.get('max_pages', 50)
        
        try:
            max_depth = int(max_depth)
            timeout = int(timeout)
            max_pages = int(max_pages)
        except (ValueError, TypeError):
            return jsonify({
                'success': False,
                'error': 'Invalid parameter values'
            }), 400
        
        # Execute scan
        try:
            scan_timestamp = datetime.now()
            findings = run_security_scan(
                url=url,
                max_depth=max_depth,
                timeout=timeout,
                max_pages=max_pages
            )
            
            # Group findings by severity
            grouped_findings = group_findings_by_severity(findings)
            
            # Create result object
            # Store findings as dicts for JSON serialization
            findings_dicts = [f.to_dict() for f in findings]
            
            result = {
                'success': True,
                'target_url': url,
                'scan_timestamp': format_timestamp(scan_timestamp),
                'findings': {
                    'critical': [f.to_dict() for f in grouped_findings['Critical']],
                    'high': [f.to_dict() for f in grouped_findings['High']],
                    'medium': [f.to_dict() for f in grouped_findings['Medium']],
                    'low': [f.to_dict() for f in grouped_findings['Low']],
                },
                'summary': {
                    'critical': len(grouped_findings['Critical']),
                    'high': len(grouped_findings['High']),
                    'medium': len(grouped_findings['Medium']),
                    'low': len(grouped_findings['Low']),
                    'total': len(findings),
                },
                'all_findings': findings_dicts,
            }
            
            return jsonify(result), 200
        
        except Exception as e:
            # Catch scan execution errors
            error_msg = str(e)
            return jsonify({
                'success': False,
                'error': f'Scan failed: {error_msg}'
            }), 500
    
    except Exception as e:
        return jsonify({
            'success': False,
            'error': f'Server error: {str(e)}'
        }), 500


@app.route('/results', methods=['GET', 'POST'])
def results():
    """
    Display scan results.
    
    Can be accessed via POST (from scan API) or GET (from home page).
    """
    return render_template('results.html')


@app.route('/api/report/json', methods=['POST'])
def download_json_report():
    """Generate and return JSON report for a scan."""
    try:
        try:
            data = request.get_json()
        except Exception:
            return jsonify({'error': 'Invalid JSON format'}), 400
        
        if not data or 'findings' not in data:
            # Allow missing findings - just provide structure
            if not data:
                return jsonify({'error': 'No data provided'}), 400
        
        # Create report data structure
        report = {
            'metadata': {
                'target': data.get('target_url', 'Unknown'),
                'scan_timestamp': data.get('scan_timestamp', 'Unknown'),
                'scanner_version': 'Phase 6',
            },
            'summary': data.get('summary', {}),
            'findings': data.get('all_findings_json', []),
        }
        
        return jsonify(report), 200
    
    except Exception as e:
        return jsonify({'error': f'Failed to generate report: {str(e)}'}), 500


@app.route('/api/report/html', methods=['POST'])
def generate_html_report():
    """Generate HTML report for a scan."""
    try:
        try:
            data = request.get_json()
        except Exception:
            return jsonify({'error': 'Invalid JSON format'}), 400
        
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        url = data.get('target_url')
        all_findings_json = data.get('all_findings_json', [])
        
        if not url:
            return jsonify({'error': 'Missing target_url'}), 400
        
        # Reconstruct Finding objects from JSON
        from models.finding import Finding, Severity
        findings = []
        
        for f_data in all_findings_json:
            try:
                severity = Severity[f_data.get('severity', 'LOW').upper()]
            except (KeyError, AttributeError):
                severity = Severity.LOW
            
            finding = Finding(
                name=f_data.get('name', 'Unknown'),
                severity=severity,
                url=f_data.get('url', ''),
                description=f_data.get('description', ''),
                recommendation=f_data.get('recommendation', ''),
            )
            findings.append(finding)
        
        # Generate HTML
        from reports.html_report import HTMLReportFormatter
        formatter = HTMLReportFormatter(url, findings)
        html_content = formatter.format()
        
        return {'html': html_content}, 200
    
    except Exception as e:
        return jsonify({'error': f'Failed to generate HTML report: {str(e)}'}), 500


@app.errorhandler(404)
def not_found(error):
    """Handle 404 errors."""
    return render_template('error.html', 
                         status_code=404,
                         message='Page not found'), 404


@app.errorhandler(500)
def server_error(error):
    """Handle 500 errors."""
    return render_template('error.html',
                         status_code=500,
                         message='Internal server error'), 500


if __name__ == '__main__':
    # Run Flask app
    app.run(debug=False, host='127.0.0.1', port=5000)
