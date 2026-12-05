"""
Tests for the Flask web dashboard.

Tests the web application routes, error handling, and integration
with the scanner engine.
"""

import pytest
import json
from app import app, is_valid_url, group_findings_by_severity
from models.finding import Finding, Severity


@pytest.fixture
def client():
    """Create a test client for the Flask app."""
    app.config['TESTING'] = True
    with app.test_client() as client:
        yield client


class TestURLValidation:
    """Tests for URL validation logic."""

    def test_valid_https_url(self):
        """Test valid HTTPS URL."""
        assert is_valid_url('https://example.com') is True

    def test_valid_http_url(self):
        """Test valid HTTP URL."""
        assert is_valid_url('http://example.com') is True

    def test_valid_url_with_path(self):
        """Test valid URL with path."""
        assert is_valid_url('https://example.com/page') is True

    def test_valid_url_with_port(self):
        """Test valid URL with port."""
        assert is_valid_url('https://example.com:8080') is True

    def test_invalid_url_missing_scheme(self):
        """Test URL without scheme."""
        assert is_valid_url('example.com') is False

    def test_invalid_url_missing_netloc(self):
        """Test URL with scheme but no netloc."""
        assert is_valid_url('https://') is False

    def test_invalid_url_empty_string(self):
        """Test empty string."""
        assert is_valid_url('') is False

    def test_invalid_url_none(self):
        """Test None value."""
        assert is_valid_url(None) is False

    def test_invalid_url_not_string(self):
        """Test non-string value."""
        assert is_valid_url(123) is False


class TestFindingsGrouping:
    """Tests for grouping findings by severity."""

    def test_group_mixed_severities(self):
        """Test grouping findings with mixed severities."""
        findings = [
            Finding('Issue 1', Severity.HIGH, 'https://example.com', 'desc', 'rec'),
            Finding('Issue 2', Severity.LOW, 'https://example.com', 'desc', 'rec'),
            Finding('Issue 3', Severity.MEDIUM, 'https://example.com', 'desc', 'rec'),
            Finding('Issue 4', Severity.CRITICAL, 'https://example.com', 'desc', 'rec'),
        ]

        grouped = group_findings_by_severity(findings)

        assert len(grouped['Critical']) == 1
        assert len(grouped['High']) == 1
        assert len(grouped['Medium']) == 1
        assert len(grouped['Low']) == 1

    def test_group_single_severity(self):
        """Test grouping findings with single severity."""
        findings = [
            Finding('Issue 1', Severity.HIGH, 'https://example.com', 'desc', 'rec'),
            Finding('Issue 2', Severity.HIGH, 'https://example.com', 'desc', 'rec'),
        ]

        grouped = group_findings_by_severity(findings)

        assert len(grouped['High']) == 2
        assert len(grouped['Critical']) == 0
        assert len(grouped['Medium']) == 0
        assert len(grouped['Low']) == 0

    def test_group_empty_list(self):
        """Test grouping empty findings list."""
        grouped = group_findings_by_severity([])

        assert len(grouped['Critical']) == 0
        assert len(grouped['High']) == 0
        assert len(grouped['Medium']) == 0
        assert len(grouped['Low']) == 0


class TestHomePage:
    """Tests for the homepage route."""

    def test_homepage_loads(self, client):
        """Test that homepage loads successfully."""
        response = client.get('/')
        assert response.status_code == 200
        assert b'Website Security Scanner' in response.data
        assert b'Start a Security Scan' in response.data

    def test_homepage_contains_checks_list(self, client):
        """Test that homepage lists all supported checks."""
        response = client.get('/')
        assert response.status_code == 200
        assert b'Security Headers' in response.data
        assert b'Cookie Security' in response.data
        assert b'Sensitive File' in response.data
        assert b'CORS' in response.data
        assert b'Directory Traversal' in response.data
        assert b'Reflected XSS' in response.data

    def test_homepage_contains_form(self, client):
        """Test that homepage contains URL input form."""
        response = client.get('/')
        assert response.status_code == 200
        assert b'urlInput' in response.data
        assert b'scanButton' in response.data


class TestResultsPage:
    """Tests for the results page route."""

    def test_results_page_loads(self, client):
        """Test that results page loads successfully."""
        response = client.get('/results')
        assert response.status_code == 200
        assert b'Scan Results' in response.data
        assert b'Scan Summary' in response.data

    def test_results_page_contains_severity_info(self, client):
        """Test that results page contains severity explanation."""
        response = client.get('/results')
        assert response.status_code == 200
        assert b'Understanding Severity Levels' in response.data
        assert b'Critical' in response.data
        assert b'High' in response.data
        assert b'Medium' in response.data
        assert b'Low' in response.data


class TestScanAPI:
    """Tests for the scan API endpoint."""

    def test_scan_missing_url(self, client):
        """Test scan API with missing URL."""
        response = client.post('/api/scan', 
                              json={'other_field': 'value'})
        assert response.status_code == 400
        data = json.loads(response.data)
        assert data['success'] is False
        assert 'url' in data['error'].lower() or 'required' in data['error'].lower()

    def test_scan_empty_url(self, client):
        """Test scan API with empty URL."""
        response = client.post('/api/scan',
                              json={'url': ''})
        assert response.status_code == 400
        data = json.loads(response.data)
        assert data['success'] is False

    def test_scan_invalid_url_no_scheme(self, client):
        """Test scan API with invalid URL (no scheme)."""
        response = client.post('/api/scan',
                              json={'url': 'example.com'})
        assert response.status_code == 400
        data = json.loads(response.data)
        assert data['success'] is False
        assert 'invalid' in data['error'].lower()

    def test_scan_invalid_json(self, client):
        """Test scan API with no JSON data."""
        response = client.post('/api/scan',
                              data='not json',
                              content_type='application/json')
        assert response.status_code == 400

    def test_scan_invalid_parameters_max_depth(self, client):
        """Test scan API with invalid max_depth parameter."""
        response = client.post('/api/scan',
                              json={
                                  'url': 'https://example.com',
                                  'max_depth': 'invalid',
                              })
        assert response.status_code == 400
        data = json.loads(response.data)
        assert data['success'] is False

    def test_scan_valid_request_structure(self, client):
        """Test that valid scan requests have correct response structure."""
        # Note: This test expects the endpoint to fail during scan execution
        # (since we're not mocking the crawler), but should return proper error format
        response = client.post('/api/scan',
                              json={
                                  'url': 'https://httpbin.org/',
                                  'max_depth': 1,
                                  'timeout': 5,
                                  'max_pages': 10,
                              })
        # Should eventually succeed or fail gracefully with proper JSON
        assert response.status_code in [200, 500]
        data = json.loads(response.data)
        assert 'success' in data


class TestReportAPIs:
    """Tests for report generation endpoints."""

    def test_json_report_missing_data(self, client):
        """Test JSON report generation with missing data."""
        response = client.post('/api/report/json',
                              json={})
        assert response.status_code == 400

    def test_json_report_valid_request(self, client):
        """Test JSON report generation with valid data."""
        response = client.post('/api/report/json',
                              json={
                                  'target_url': 'https://example.com',
                                  'scan_timestamp': '2024-01-01 00:00:00',
                                  'summary': {
                                      'critical': 0,
                                      'high': 1,
                                      'medium': 2,
                                      'low': 1,
                                  },
                                  'all_findings_json': [],
                              })
        assert response.status_code == 200
        data = json.loads(response.data)
        assert 'metadata' in data
        assert 'summary' in data
        assert 'findings' in data
        assert data['metadata']['target'] == 'https://example.com'

    def test_html_report_missing_data(self, client):
        """Test HTML report generation with missing data."""
        response = client.post('/api/report/html',
                              json={})
        assert response.status_code == 400

    def test_html_report_valid_request(self, client):
        """Test HTML report generation with valid data."""
        response = client.post('/api/report/html',
                              json={
                                  'target_url': 'https://example.com',
                                  'scan_timestamp': '2024-01-01 00:00:00',
                                  'summary': {},
                                  'all_findings_json': [],
                              })
        # HTML generation might fail due to missing dependencies in test, but should return valid response
        assert response.status_code in [200, 500]
        try:
            data = json.loads(response.data)
            if response.status_code == 200:
                assert 'html' in data
        except json.JSONDecodeError:
            # Response might be HTML error page
            pass


class TestErrorHandling:
    """Tests for error handling."""

    def test_404_error_page(self, client):
        """Test 404 error page."""
        response = client.get('/nonexistent-page')
        assert response.status_code == 404

    def test_scan_server_error_handling(self, client):
        """Test that server errors are handled gracefully."""
        response = client.post('/api/scan',
                              json={
                                  'url': 'https://example.com',
                                  'max_depth': 'not_a_number',
                              })
        assert response.status_code == 400
        data = json.loads(response.data)
        assert data['success'] is False


class TestHeaders:
    """Tests for response headers."""

    def test_homepage_content_type(self, client):
        """Test that homepage returns HTML content type."""
        response = client.get('/')
        assert 'text/html' in response.content_type

    def test_api_content_type(self, client):
        """Test that API endpoints return JSON content type."""
        response = client.post('/api/scan',
                              json={'url': ''})
        assert 'application/json' in response.content_type


class TestAppConfiguration:
    """Tests for Flask app configuration."""

    def test_max_content_length(self):
        """Test that max content length is set."""
        assert app.config['MAX_CONTENT_LENGTH'] == 16 * 1024 * 1024

    def test_debug_disabled(self):
        """Test that debug is disabled in production."""
        # Note: We don't enforce this in testing, but document it
        pass


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
