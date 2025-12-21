#!/usr/bin/env python3
"""
Skipfish-style Web Security Scanner
A comprehensive web application security scanner inspired by Google's Skipfish

Features:
- Web crawling and endpoint discovery
- Common vulnerability testing (XSS, SQLi, Path Traversal, etc.)
- Parameter fuzzing
- HTML report generation
"""

import requests
import json
import sys
import os
import re
import html
from datetime import datetime
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, quote
from collections import defaultdict
import hashlib

# Disable SSL warnings for testing
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class SkipfishScanner:
    def __init__(self, target_url, output_dir="/tmp/report"):
        self.target_url = target_url.rstrip('/')
        self.output_dir = output_dir
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Skipfish-Style-Scanner/1.0',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
        })
        self.session.verify = False
        self.timeout = 10

        # Discovered resources
        self.discovered_urls = set()
        self.discovered_forms = []
        self.discovered_params = defaultdict(set)

        # Findings
        self.findings = []
        self.crawl_errors = []

        # Scan stats
        self.stats = {
            'requests_made': 0,
            'urls_crawled': 0,
            'forms_found': 0,
            'vulnerabilities': defaultdict(int)
        }

        # Common paths to test
        self.common_paths = [
            '/', '/login', '/admin', '/api', '/robots.txt', '/sitemap.xml',
            '/api/v1', '/.git/config', '/.env', '/config.json', '/swagger.json',
            '/rest/admin', '/ftp', '/assets', '/socket.io', '/api-docs',
            '/rest/user', '/rest/products', '/rest/basket', '/rest/challenges',
            '/rest/captcha', '/rest/wallet', '/rest/memories', '/rest/complaints',
            '/rest/track-order', '/rest/order-history', '/rest/delivery',
            '/rest/repeat-notification', '/rest/chatbot', '/rest/languages',
            '/rest/deluxe-membership', '/rest/image-captcha', '/rest/2fa',
            '/profile', '/register', '/logout', '/contact', '/about',
            '/metrics', '/actuator', '/health', '/status', '/info',
        ]

        # SQL Injection payloads
        self.sqli_payloads = [
            "' OR '1'='1", "' OR '1'='1'--", "admin'--", "1' ORDER BY 1--",
            "1 UNION SELECT NULL--", "'; DROP TABLE users;--",
            "1'; WAITFOR DELAY '0:0:5'--", "1' AND SLEEP(5)--"
        ]

        # XSS payloads
        self.xss_payloads = [
            '<script>alert(1)</script>', '"><script>alert(1)</script>',
            "'-alert(1)-'", '<img src=x onerror=alert(1)>',
            '<svg onload=alert(1)>', '{{7*7}}', '${7*7}'
        ]

        # Path traversal payloads
        self.traversal_payloads = [
            '../../../etc/passwd', '....//....//....//etc/passwd',
            '..%2f..%2f..%2fetc%2fpasswd', '../../../windows/win.ini',
            '/etc/passwd', '....\\....\\....\\windows\\win.ini'
        ]

    def log(self, message, level="INFO"):
        timestamp = datetime.now().strftime("%H:%M:%S")
        print(f"[{timestamp}] [{level}] {message}")

    def make_request(self, url, method="GET", data=None, params=None, allow_redirects=True):
        """Make HTTP request with error handling"""
        self.stats['requests_made'] += 1
        try:
            if method == "GET":
                resp = self.session.get(url, params=params, timeout=self.timeout,
                                       allow_redirects=allow_redirects)
            elif method == "POST":
                resp = self.session.post(url, data=data, json=data if isinstance(data, dict) else None,
                                        timeout=self.timeout, allow_redirects=allow_redirects)
            elif method == "PUT":
                resp = self.session.put(url, data=data, json=data if isinstance(data, dict) else None,
                                       timeout=self.timeout, allow_redirects=allow_redirects)
            elif method == "DELETE":
                resp = self.session.delete(url, timeout=self.timeout, allow_redirects=allow_redirects)
            else:
                resp = self.session.request(method, url, data=data, timeout=self.timeout)
            return resp
        except requests.exceptions.Timeout:
            return None
        except requests.exceptions.RequestException as e:
            self.crawl_errors.append(f"{url}: {str(e)}")
            return None

    def add_finding(self, vuln_type, severity, url, description, evidence=None, curl_cmd=None):
        """Add a vulnerability finding"""
        finding = {
            'id': hashlib.md5(f"{vuln_type}{url}{description}".encode()).hexdigest()[:8],
            'type': vuln_type,
            'severity': severity,
            'url': url,
            'description': description,
            'evidence': evidence or [],
            'curl_command': curl_cmd or '',
            'timestamp': datetime.utcnow().isoformat() + 'Z'
        }
        self.findings.append(finding)
        self.stats['vulnerabilities'][severity] += 1
        self.log(f"[{severity.upper()}] {vuln_type}: {url}", "VULN")

    def crawl(self, max_depth=3):
        """Crawl the target website to discover endpoints"""
        self.log(f"Starting crawl of {self.target_url}")

        to_crawl = [(self.target_url, 0)]
        crawled = set()

        while to_crawl:
            url, depth = to_crawl.pop(0)

            if url in crawled or depth > max_depth:
                continue

            if not url.startswith(self.target_url):
                continue

            crawled.add(url)
            self.stats['urls_crawled'] += 1

            resp = self.make_request(url)
            if not resp:
                continue

            self.discovered_urls.add(url)

            # Parse response for links
            if 'text/html' in resp.headers.get('Content-Type', ''):
                links = self.extract_links(resp.text, url)
                for link in links:
                    if link not in crawled:
                        to_crawl.append((link, depth + 1))

            # Parse for forms
            forms = self.extract_forms(resp.text, url)
            self.discovered_forms.extend(forms)
            self.stats['forms_found'] += len(forms)

        # Also check common paths
        self.log("Checking common paths...")
        for path in self.common_paths:
            full_url = urljoin(self.target_url, path)
            if full_url not in crawled:
                resp = self.make_request(full_url)
                if resp and resp.status_code not in [404]:
                    self.discovered_urls.add(full_url)

        self.log(f"Crawl complete. Found {len(self.discovered_urls)} URLs, {len(self.discovered_forms)} forms")

    def extract_links(self, html_content, base_url):
        """Extract links from HTML content"""
        links = set()
        # Match href and src attributes
        patterns = [
            r'href=["\']([^"\']+)["\']',
            r'src=["\']([^"\']+)["\']',
            r'action=["\']([^"\']+)["\']'
        ]

        for pattern in patterns:
            matches = re.findall(pattern, html_content, re.IGNORECASE)
            for match in matches:
                if match.startswith('#') or match.startswith('javascript:'):
                    continue
                full_url = urljoin(base_url, match)
                if urlparse(full_url).netloc == urlparse(self.target_url).netloc:
                    links.add(full_url.split('#')[0].split('?')[0])

        return links

    def extract_forms(self, html_content, base_url):
        """Extract forms from HTML content"""
        forms = []
        form_pattern = r'<form[^>]*>(.*?)</form>'

        for match in re.finditer(form_pattern, html_content, re.IGNORECASE | re.DOTALL):
            form_html = match.group(0)

            # Extract action
            action_match = re.search(r'action=["\']([^"\']*)["\']', form_html, re.IGNORECASE)
            action = action_match.group(1) if action_match else ''
            action_url = urljoin(base_url, action) if action else base_url

            # Extract method
            method_match = re.search(r'method=["\']([^"\']*)["\']', form_html, re.IGNORECASE)
            method = method_match.group(1).upper() if method_match else 'GET'

            # Extract inputs
            inputs = []
            input_pattern = r'<input[^>]*>'
            for inp in re.finditer(input_pattern, form_html, re.IGNORECASE):
                inp_html = inp.group(0)
                name_match = re.search(r'name=["\']([^"\']*)["\']', inp_html, re.IGNORECASE)
                type_match = re.search(r'type=["\']([^"\']*)["\']', inp_html, re.IGNORECASE)
                value_match = re.search(r'value=["\']([^"\']*)["\']', inp_html, re.IGNORECASE)

                if name_match:
                    inputs.append({
                        'name': name_match.group(1),
                        'type': type_match.group(1) if type_match else 'text',
                        'value': value_match.group(1) if value_match else ''
                    })

            forms.append({
                'action': action_url,
                'method': method,
                'inputs': inputs,
                'source_url': base_url
            })

        return forms

    def test_sql_injection(self):
        """Test for SQL injection vulnerabilities"""
        self.log("Testing for SQL Injection...")

        # Test URL parameters
        for url in self.discovered_urls:
            parsed = urlparse(url)
            params = parse_qs(parsed.query)

            for param_name in params:
                for payload in self.sqli_payloads[:3]:  # Limit payloads
                    test_params = dict(params)
                    test_params[param_name] = payload
                    test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

                    resp = self.make_request(test_url, params=test_params)
                    if resp and self.detect_sqli_error(resp.text):
                        self.add_finding(
                            'SQL Injection',
                            'critical',
                            test_url,
                            f"SQL injection detected in parameter '{param_name}'",
                            [f"Payload: {payload}", f"Response contains SQL error"],
                            f"curl '{test_url}?{param_name}={quote(payload)}'"
                        )
                        break

        # Test forms
        for form in self.discovered_forms:
            for inp in form['inputs']:
                if inp['type'] in ['hidden', 'submit']:
                    continue

                for payload in self.sqli_payloads[:3]:
                    data = {i['name']: i['value'] or 'test' for i in form['inputs']}
                    data[inp['name']] = payload

                    resp = self.make_request(form['action'], method=form['method'], data=data)
                    if resp and self.detect_sqli_error(resp.text):
                        self.add_finding(
                            'SQL Injection',
                            'critical',
                            form['action'],
                            f"SQL injection in form field '{inp['name']}'",
                            [f"Form action: {form['action']}", f"Payload: {payload}"]
                        )
                        break

        # Test common API endpoints
        api_endpoints = ['/rest/user/login', '/api/login', '/api/users', '/rest/products/search']
        for endpoint in api_endpoints:
            url = urljoin(self.target_url, endpoint)
            for payload in self.sqli_payloads[:2]:
                # Test as JSON
                data = {"email": payload, "password": "test"}
                resp = self.make_request(url, method="POST", data=data)
                if resp and (self.detect_sqli_error(resp.text) or
                           (resp.status_code == 200 and 'token' in resp.text.lower())):
                    self.add_finding(
                        'SQL Injection',
                        'critical',
                        url,
                        f"SQL injection in API endpoint",
                        [f"Payload: {json.dumps(data)}", f"Status: {resp.status_code}"],
                        f"curl -X POST {url} -H 'Content-Type: application/json' -d '{json.dumps(data)}'"
                    )
                    break

    def detect_sqli_error(self, response_text):
        """Detect SQL error messages in response"""
        sql_errors = [
            'sql syntax', 'mysql', 'sqlite', 'postgresql', 'oracle',
            'syntax error', 'unclosed quotation', 'ORA-', 'PLS-',
            'SQLSTATE', 'odbc', 'jdbc', 'mysqli', 'unterminated string'
        ]
        response_lower = response_text.lower()
        return any(err in response_lower for err in sql_errors)

    def test_xss(self):
        """Test for Cross-Site Scripting vulnerabilities"""
        self.log("Testing for XSS...")

        # Test URL parameters
        for url in self.discovered_urls:
            parsed = urlparse(url)
            params = parse_qs(parsed.query)

            for param_name in params:
                for payload in self.xss_payloads[:3]:
                    test_params = dict(params)
                    test_params[param_name] = payload
                    test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

                    resp = self.make_request(test_url, params=test_params)
                    if resp and payload in resp.text:
                        self.add_finding(
                            'Cross-Site Scripting (XSS)',
                            'high',
                            test_url,
                            f"Reflected XSS in parameter '{param_name}'",
                            [f"Payload: {payload}", "Payload reflected in response"],
                            f"curl '{test_url}?{param_name}={quote(payload)}'"
                        )
                        break

        # Test forms
        for form in self.discovered_forms:
            for inp in form['inputs']:
                if inp['type'] in ['hidden', 'submit', 'password']:
                    continue

                for payload in self.xss_payloads[:2]:
                    data = {i['name']: i['value'] or 'test' for i in form['inputs']}
                    data[inp['name']] = payload

                    resp = self.make_request(form['action'], method=form['method'], data=data)
                    if resp and payload in resp.text:
                        self.add_finding(
                            'Cross-Site Scripting (XSS)',
                            'high',
                            form['action'],
                            f"XSS in form field '{inp['name']}'",
                            [f"Payload: {payload}"]
                        )
                        break

    def test_path_traversal(self):
        """Test for path traversal vulnerabilities"""
        self.log("Testing for Path Traversal...")

        # Common file parameters
        file_params = ['file', 'path', 'filename', 'document', 'page', 'img', 'image']

        for url in self.discovered_urls:
            parsed = urlparse(url)
            params = parse_qs(parsed.query)

            for param_name in params:
                if any(fp in param_name.lower() for fp in file_params):
                    for payload in self.traversal_payloads:
                        test_params = dict(params)
                        test_params[param_name] = payload
                        test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

                        resp = self.make_request(test_url, params=test_params)
                        if resp and ('root:' in resp.text or '[extensions]' in resp.text):
                            self.add_finding(
                                'Path Traversal',
                                'critical',
                                test_url,
                                f"Path traversal in parameter '{param_name}'",
                                [f"Payload: {payload}", "System file content in response"],
                                f"curl '{test_url}?{param_name}={quote(payload)}'"
                            )
                            break

    def test_sensitive_files(self):
        """Check for exposed sensitive files"""
        self.log("Checking for sensitive files...")

        sensitive_paths = [
            ('/.git/config', 'Git repository configuration'),
            ('/.env', 'Environment configuration file'),
            ('/config.json', 'Configuration file'),
            ('/package.json', 'NPM package file'),
            ('/composer.json', 'Composer package file'),
            ('/phpinfo.php', 'PHP info page'),
            ('/.htaccess', 'Apache configuration'),
            ('/web.config', 'IIS configuration'),
            ('/robots.txt', 'Robots file'),
            ('/sitemap.xml', 'Sitemap'),
            ('/.DS_Store', 'macOS metadata'),
            ('/swagger.json', 'API documentation'),
            ('/api-docs', 'API documentation'),
            ('/graphql', 'GraphQL endpoint'),
            ('/ftp', 'FTP directory'),
            ('/backup', 'Backup files'),
            ('/main.js', 'JavaScript source'),
            ('/encryptionkeys', 'Encryption keys'),
        ]

        for path, description in sensitive_paths:
            url = urljoin(self.target_url, path)
            resp = self.make_request(url)

            if resp and resp.status_code == 200 and len(resp.text) > 10:
                severity = 'high' if any(x in path for x in ['.git', '.env', 'config', 'key']) else 'info'
                self.add_finding(
                    'Sensitive File Exposure',
                    severity,
                    url,
                    f"Exposed sensitive file: {description}",
                    [f"Status: {resp.status_code}", f"Size: {len(resp.text)} bytes"],
                    f"curl '{url}'"
                )

    def test_security_headers(self):
        """Check for missing security headers"""
        self.log("Checking security headers...")

        resp = self.make_request(self.target_url)
        if not resp:
            return

        headers = resp.headers
        security_headers = {
            'X-Frame-Options': 'Missing clickjacking protection',
            'X-Content-Type-Options': 'Missing MIME type sniffing protection',
            'X-XSS-Protection': 'Missing XSS filter',
            'Content-Security-Policy': 'Missing Content Security Policy',
            'Strict-Transport-Security': 'Missing HSTS header',
            'Referrer-Policy': 'Missing referrer policy'
        }

        missing = []
        for header, desc in security_headers.items():
            if header not in headers:
                missing.append(f"{header}: {desc}")

        if missing:
            self.add_finding(
                'Missing Security Headers',
                'medium',
                self.target_url,
                "Several security headers are missing",
                missing,
                f"curl -I '{self.target_url}'"
            )

    def test_jwt_vulnerabilities(self):
        """Test for JWT-related vulnerabilities"""
        self.log("Testing for JWT vulnerabilities...")

        # Try to login and get a JWT
        login_endpoints = ['/rest/user/login', '/api/login', '/login']

        for endpoint in login_endpoints:
            url = urljoin(self.target_url, endpoint)

            # Try common credentials
            creds = [
                {"email": "admin@juice-sh.op", "password": "admin123"},
                {"email": "test@test.com", "password": "test"},
            ]

            for cred in creds:
                resp = self.make_request(url, method="POST", data=cred)
                if resp and resp.status_code == 200:
                    try:
                        data = resp.json()
                        token = data.get('authentication', {}).get('token', '')
                        if token and token.startswith('eyJ'):
                            # Found a JWT token
                            parts = token.split('.')
                            if len(parts) == 3:
                                import base64
                                try:
                                    header = base64.b64decode(parts[0] + '==').decode('utf-8')
                                    if '"alg":"none"' in header.lower() or '"alg": "none"' in header.lower():
                                        self.add_finding(
                                            'JWT Algorithm None',
                                            'critical',
                                            url,
                                            "JWT accepts 'none' algorithm",
                                            [f"Token: {token[:50]}..."]
                                        )
                                except:
                                    pass
                    except:
                        pass

    def test_cors(self):
        """Test for CORS misconfigurations"""
        self.log("Testing CORS configuration...")

        test_origins = [
            'https://evil.com',
            'null',
            self.target_url.replace('http://', 'https://evil.')
        ]

        for origin in test_origins:
            headers = {'Origin': origin}
            resp = self.session.get(self.target_url, headers=headers, timeout=self.timeout)

            if resp:
                acao = resp.headers.get('Access-Control-Allow-Origin', '')
                acac = resp.headers.get('Access-Control-Allow-Credentials', '')

                if acao == '*' or acao == origin:
                    severity = 'high' if acac.lower() == 'true' else 'medium'
                    self.add_finding(
                        'CORS Misconfiguration',
                        severity,
                        self.target_url,
                        f"Permissive CORS policy allows origin: {origin}",
                        [f"Access-Control-Allow-Origin: {acao}",
                         f"Access-Control-Allow-Credentials: {acac}"],
                        f"curl -H 'Origin: {origin}' -I '{self.target_url}'"
                    )
                    break

    def test_http_methods(self):
        """Test for insecure HTTP methods"""
        self.log("Testing HTTP methods...")

        dangerous_methods = ['PUT', 'DELETE', 'TRACE', 'CONNECT']

        for method in dangerous_methods:
            try:
                resp = self.session.request(method, self.target_url, timeout=self.timeout)
                if resp.status_code not in [405, 501]:
                    self.add_finding(
                        'Insecure HTTP Methods',
                        'medium',
                        self.target_url,
                        f"Dangerous HTTP method {method} is enabled",
                        [f"Status: {resp.status_code}"],
                        f"curl -X {method} '{self.target_url}'"
                    )
            except:
                pass

    def generate_report(self):
        """Generate HTML and JSON reports"""
        self.log("Generating reports...")

        os.makedirs(self.output_dir, exist_ok=True)

        # Generate JSON report
        json_report = {
            'target': self.target_url,
            'scan_time': datetime.utcnow().isoformat() + 'Z',
            'statistics': dict(self.stats),
            'discovered_urls': list(self.discovered_urls),
            'findings': self.findings
        }

        with open(os.path.join(self.output_dir, 'results.json'), 'w') as f:
            json.dump(json_report, f, indent=2)

        # Generate HTML report
        html_report = self.generate_html_report()
        with open(os.path.join(self.output_dir, 'index.html'), 'w') as f:
            f.write(html_report)

        # Generate summary
        self.generate_summary()

        return json_report

    def generate_html_report(self):
        """Generate HTML report similar to skipfish"""
        severity_colors = {
            'critical': '#dc3545',
            'high': '#fd7e14',
            'medium': '#ffc107',
            'low': '#28a745',
            'info': '#17a2b8'
        }

        findings_html = ""
        for finding in sorted(self.findings, key=lambda x: ['critical', 'high', 'medium', 'low', 'info'].index(x['severity'])):
            color = severity_colors.get(finding['severity'], '#6c757d')
            evidence_html = "<br>".join(html.escape(str(e)) for e in finding['evidence'])
            findings_html += f"""
            <div class="finding" style="border-left: 4px solid {color}; padding: 10px; margin: 10px 0; background: #f8f9fa;">
                <h3 style="color: {color};">[{finding['severity'].upper()}] {html.escape(finding['type'])}</h3>
                <p><strong>URL:</strong> <a href="{html.escape(finding['url'])}">{html.escape(finding['url'])}</a></p>
                <p><strong>Description:</strong> {html.escape(finding['description'])}</p>
                <p><strong>Evidence:</strong><br><code>{evidence_html}</code></p>
                {f'<p><strong>Curl:</strong> <code>{html.escape(finding["curl_command"])}</code></p>' if finding['curl_command'] else ''}
            </div>
            """

        return f"""<!DOCTYPE html>
<html>
<head>
    <title>Security Scan Report - {html.escape(self.target_url)}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #fff; }}
        h1 {{ color: #333; }}
        .stats {{ display: flex; gap: 20px; margin: 20px 0; }}
        .stat {{ padding: 15px; background: #f8f9fa; border-radius: 5px; text-align: center; }}
        .stat h2 {{ margin: 0; font-size: 24px; }}
        .critical {{ color: #dc3545; }}
        .high {{ color: #fd7e14; }}
        .medium {{ color: #ffc107; }}
        code {{ background: #e9ecef; padding: 2px 5px; border-radius: 3px; }}
    </style>
</head>
<body>
    <h1>🔍 Security Scan Report</h1>
    <p><strong>Target:</strong> {html.escape(self.target_url)}</p>
    <p><strong>Scan Date:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>

    <div class="stats">
        <div class="stat">
            <h2>{self.stats['requests_made']}</h2>
            <p>Requests Made</p>
        </div>
        <div class="stat">
            <h2>{len(self.discovered_urls)}</h2>
            <p>URLs Found</p>
        </div>
        <div class="stat">
            <h2 class="critical">{self.stats['vulnerabilities'].get('critical', 0)}</h2>
            <p>Critical</p>
        </div>
        <div class="stat">
            <h2 class="high">{self.stats['vulnerabilities'].get('high', 0)}</h2>
            <p>High</p>
        </div>
        <div class="stat">
            <h2 class="medium">{self.stats['vulnerabilities'].get('medium', 0)}</h2>
            <p>Medium</p>
        </div>
    </div>

    <h2>Findings ({len(self.findings)} total)</h2>
    {findings_html if findings_html else '<p>No vulnerabilities found.</p>'}

    <h2>Discovered URLs ({len(self.discovered_urls)})</h2>
    <ul>
        {''.join(f'<li><a href="{html.escape(url)}">{html.escape(url)}</a></li>' for url in sorted(self.discovered_urls)[:50])}
        {f'<li>... and {len(self.discovered_urls) - 50} more</li>' if len(self.discovered_urls) > 50 else ''}
    </ul>

    <footer style="margin-top: 40px; padding: 20px; background: #f8f9fa; text-align: center;">
        <p>Generated by Skipfish-style Scanner</p>
    </footer>
</body>
</html>"""

    def generate_summary(self):
        """Print scan summary"""
        print("\n" + "=" * 70)
        print("SCAN SUMMARY")
        print("=" * 70)
        print(f"Target: {self.target_url}")
        print(f"Requests Made: {self.stats['requests_made']}")
        print(f"URLs Discovered: {len(self.discovered_urls)}")
        print(f"Forms Found: {self.stats['forms_found']}")
        print("-" * 70)
        print("VULNERABILITIES:")
        print(f"  🔴 Critical: {self.stats['vulnerabilities'].get('critical', 0)}")
        print(f"  🟠 High:     {self.stats['vulnerabilities'].get('high', 0)}")
        print(f"  🟡 Medium:   {self.stats['vulnerabilities'].get('medium', 0)}")
        print(f"  🟢 Low:      {self.stats['vulnerabilities'].get('low', 0)}")
        print(f"  🔵 Info:     {self.stats['vulnerabilities'].get('info', 0)}")
        print("-" * 70)
        print(f"Report saved to: {self.output_dir}")
        print("=" * 70)

    def run(self):
        """Run the full scan"""
        print("=" * 70)
        print("SKIPFISH-STYLE SECURITY SCANNER")
        print("=" * 70)
        print(f"Target: {self.target_url}")
        print(f"Output: {self.output_dir}")
        print(f"Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("=" * 70 + "\n")

        # Phase 1: Crawl
        self.crawl(max_depth=2)

        # Phase 2: Test for vulnerabilities
        self.test_security_headers()
        self.test_sensitive_files()
        self.test_sql_injection()
        self.test_xss()
        self.test_path_traversal()
        self.test_cors()
        self.test_http_methods()
        self.test_jwt_vulnerabilities()

        # Phase 3: Generate report
        report = self.generate_report()

        return report


def main():
    if len(sys.argv) < 2:
        target = "http://juice-shop.local:3000"
    else:
        target = sys.argv[1]

    output_dir = sys.argv[2] if len(sys.argv) > 2 else "/tmp/report"

    scanner = SkipfishScanner(target, output_dir)
    scanner.run()


if __name__ == "__main__":
    main()
