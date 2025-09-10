#!/usr/bin/env python3
"""
SAST Web Scanner "MGZeke" v1.2
Extended with Sn1per-inspired reconnaissance features:
- Subdomain enumeration (wordlist-based DNS guesses)
- TCP port scanning (common ports) with lightweight banner/title collection
- Technology fingerprinting (headers/meta) and heuristic CVE hints
- Artifact outputs per-target in an output directory

Includes OWASP Web Top 10 passive/active checks.
Non-destructive by default; no intrusive exploits.
"""

import re
import os
import ssl
import json
import time
import socket
import argparse
import concurrent.futures
from typing import List, Dict, Any, Tuple, Optional, Set
from dataclasses import dataclass
from enum import Enum
from datetime import datetime
from urllib.parse import urlparse, urlencode, urlunparse, parse_qsl, urljoin

try:
    import requests
except Exception:
    requests = None


class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


@dataclass
class Finding:
    rule_id: str
    title: str
    description: str
    severity: Severity
    line_number: int
    code_snippet: str
    recommendation: str
    owasp_category: str


# -------------------------- Subdomain Enumeration ---------------------------
class SubdomainEnumerator:
    def __init__(self, wordlist: Optional[List[str]] = None, max_workers: int = 20, timeout: float = 2.5):
        self.timeout = timeout
        self.max_workers = max_workers
        self.wordlist = wordlist or [
            "www", "api", "dev", "staging", "test", "admin", "beta", "cdn", "img", "static",
            "assets", "mail", "mx", "blog", "portal", "sso", "dashboard", "stage", "uat", "qa",
        ]

    def resolve(self, fqdn: str) -> Optional[str]:
        try:
            return socket.gethostbyname(fqdn)
        except Exception:
            return None

    def enumerate(self, domain: str) -> Dict[str, str]:
        results: Dict[str, str] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as ex:
            future_map = {ex.submit(self.resolve, f"{sub}.{domain}"): sub for sub in self.wordlist}
            for fut in concurrent.futures.as_completed(future_map):
                sub = future_map[fut]
                ip = fut.result()
                if ip:
                    results[f"{sub}.{domain}"] = ip
        return results


# ------------------------------- Port Scanner -------------------------------
COMMON_PORTS_DEFAULT = [
    80, 443, 8080, 8443, 8000, 3000, 5000, 22, 21, 25, 110, 143, 993, 995, 3306, 5432, 6379, 27017,
    9200, 15672, 5601, 27018, 1521, 8081, 9000, 9201, 11211, 389, 636, 389, 53, 69, 161, 123
]

class PortScanner:
    def __init__(self, ports: Optional[List[int]] = None, timeout: float = 1.5, max_workers: int = 64):
        self.ports = ports or COMMON_PORTS_DEFAULT
        self.timeout = timeout
        self.max_workers = max_workers

    def scan_host(self, host: str) -> Dict[int, Dict[str, Any]]:
        results: Dict[int, Dict[str, Any]] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as ex:
            future_map = {ex.submit(self._probe_port, host, p): p for p in self.ports}
            for fut in concurrent.futures.as_completed(future_map):
                port = future_map[fut]
                info = fut.result()
                if info:
                    results[port] = info
        return dict(sorted(results.items(), key=lambda kv: kv[0]))

    def _probe_port(self, host: str, port: int) -> Optional[Dict[str, Any]]:
        try:
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                banner = b""
                try:
                    if port in (80, 8080, 8000, 443, 8443):
                        # Minimal HTTP GET for title extraction later
                        req = f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
                        sock.sendall(req)
                        banner = sock.recv(2048)
                    else:
                        # Read any immediate banner
                        banner = sock.recv(2048)
                except Exception:
                    pass
                btxt = banner.decode(errors='ignore')
                return {"status": "open", "banner": btxt}
        except Exception:
            return None


# -------------------------- Web Checks and Detector -------------------------
@dataclass
class TargetResponse:
    target: str
    scheme: str
    host: str
    port: int
    path: str
    status_code: Optional[int]
    headers: Dict[str, str]
    body: str
    cookies: Dict[str, str]
    tls_version: Optional[str]
    notes: List[str]


class WebDetector:
    def __init__(self):
        self.secret_regexes: List[Tuple[str, re.Pattern]] = [
            ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
            ("Google API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
            ("Slack Token", re.compile(r"xox[baprs]-[0-9a-zA-Z-]{10,48}")),
            ("JWT Token", re.compile(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+")),
        ]

    def detect(self, resp: TargetResponse) -> List[Finding]:
        findings: List[Finding] = []
        findings.extend(self._check_transport_security(resp))
        findings.extend(self._check_security_headers(resp))
        findings.extend(self._check_cookie_flags(resp))
        findings.extend(self._check_version_disclosure(resp))
        findings.extend(self._check_directory_listing(resp))
        findings.extend(self._check_cors_misconfig(resp))
        findings.extend(self._check_sensitive_info(resp))
        findings.extend(self._check_methods_and_trace(resp))
        findings.extend(self._check_common_exposed_files(resp))
        findings.extend(self._check_forms_csrf(resp))
        findings.extend(self._check_reflected_input(resp))
        return findings

    def _mkfinding(self, rule_id: str, title: str, description: str, severity: Severity,
                   code_snippet: str, recommendation: str, category: str) -> Finding:
        return Finding(
            rule_id=rule_id,
            title=title,
            description=description,
            severity=severity,
            line_number=1,
            code_snippet=code_snippet[:400],
            recommendation=recommendation,
            owasp_category=category,
        )

    def _check_transport_security(self, resp: TargetResponse) -> List[Finding]:
        findings: List[Finding] = []
        if resp.scheme == "http":
            findings.append(self._mkfinding(
                "A02_TLS_HTTP",
                "Cleartext HTTP detected",
                "Endpoint served over HTTP without TLS; data can be intercepted",
                Severity.HIGH,
                f"GET {resp.target}",
                "Enforce HTTPS with redirects and HSTS; disable plain HTTP if possible",
                "A02:2021 - Cryptographic Failures",
            ))
        if resp.scheme == "https" and not resp.tls_version:
            findings.append(self._mkfinding(
                "A02_TLS_UNKNOWN",
                "TLS version undetermined",
                "Could not determine TLS version; ensure strong TLS configuration",
                Severity.INFO,
                f"HTTPS {resp.host}:{resp.port}",
                "Allow only TLS 1.2+ with modern ciphers; enable HSTS",
                "A02:2021 - Cryptographic Failures",
            ))
        if resp.scheme == "https" and resp.tls_version in {"TLSv1", "TLSv1.1"}:
            findings.append(self._mkfinding(
                "A02_TLS_WEAK",
                "Weak TLS version in use",
                f"Negotiated {resp.tls_version}; obsolete and insecure",
                Severity.HIGH,
                f"TLS {resp.tls_version} on {resp.host}:{resp.port}",
                "Disable TLS 1.0/1.1; require TLS 1.2 or 1.3",
                "A02:2021 - Cryptographic Failures",
            ))
        return findings

    def _check_security_headers(self, resp: TargetResponse) -> List[Finding]:
        findings: List[Finding] = []
        headers = {k.lower(): v for k, v in resp.headers.items()}
        expected = [
            ("strict-transport-security", "A02:2021 - Cryptographic Failures", Severity.HIGH,
             "Add HSTS header with max-age>=15552000; includeSubDomains; preload if eligible"),
            ("content-security-policy", "A05:2021 - Security Misconfiguration", Severity.HIGH,
             "Set a restrictive CSP (default-src 'none'; ...) and allow only needed sources"),
            ("x-content-type-options", "A05:2021 - Security Misconfiguration", Severity.MEDIUM,
             "Add X-Content-Type-Options: nosniff to prevent MIME sniffing"),
            ("x-frame-options", "A05:2021 - Security Misconfiguration", Severity.MEDIUM,
             "Set X-Frame-Options: DENY or SAMEORIGIN to prevent clickjacking"),
            ("referrer-policy", "A05:2021 - Security Misconfiguration", Severity.LOW,
             "Use Referrer-Policy: no-referrer or strict-origin-when-cross-origin"),
            ("permissions-policy", "A05:2021 - Security Misconfiguration", Severity.LOW,
             "Define a Permissions-Policy limiting powerful browser features"),
        ]
        for name, cat, sev, rec in expected:
            if name not in headers:
                findings.append(self._mkfinding(
                    f"HDR_MISSING_{name.upper().replace('-', '_')}",
                    f"Missing {name} header",
                    f"Security header {name} not present",
                    sev,
                    f"Response headers: {list(resp.headers.keys())[:8]}...",
                    rec,
                    cat,
                ))
        return findings

    def _check_cookie_flags(self, resp: TargetResponse) -> List[Finding]:
        findings: List[Finding] = []
        set_cookie_headers = [v for k, v in resp.headers.items() if k.lower() == "set-cookie"]
        for cookie_str in set_cookie_headers:
            name = cookie_str.split("=", 1)[0].strip()
            lower = cookie_str.lower()
            if "httponly" not in lower:
                findings.append(self._mkfinding(
                    "A05_COOKIE_HTTPONLY",
                    f"Cookie {name} missing HttpOnly",
                    "Cookies without HttpOnly are readable by JavaScript",
                    Severity.MEDIUM,
                    cookie_str,
                    "Set HttpOnly on session/auth cookies",
                    "A05:2021 - Security Misconfiguration",
                ))
            if "secure" not in lower and resp.scheme == "https":
                findings.append(self._mkfinding(
                    "A02_COOKIE_SECURE",
                    f"Cookie {name} missing Secure flag",
                    "Cookies without Secure may be sent over HTTP",
                    Severity.MEDIUM,
                    cookie_str,
                    "Set Secure on cookies when using HTTPS",
                    "A02:2021 - Cryptographic Failures",
                ))
            if "samesite=" not in lower:
                findings.append(self._mkfinding(
                    "A05_COOKIE_SAMESITE",
                    f"Cookie {name} missing SameSite",
                    "Missing SameSite may increase CSRF risk",
                    Severity.LOW,
                    cookie_str,
                    "Set SameSite=Lax or Strict on session cookies",
                    "A05:2021 - Security Misconfiguration",
                ))
        return findings

    def _check_version_disclosure(self, resp: TargetResponse) -> List[Finding]:
        findings: List[Finding] = []
        server = resp.headers.get("Server") or resp.headers.get("server")
        x_powered = resp.headers.get("X-Powered-By") or resp.headers.get("x-powered-by")
        if server and re.search(r"/\\d", server):
            findings.append(self._mkfinding(
                "A05_SERVER_VERSION",
                "Server version disclosure",
                f"Server header exposes version: {server}",
                Severity.LOW,
                f"Server: {server}",
                "Avoid version disclosure or use a generic banner",
                "A05:2021 - Security Misconfiguration",
            ))
        if x_powered:
            findings.append(self._mkfinding(
                "A05_X_POWERED",
                "Technology disclosure via X-Powered-By",
                f"Header exposes stack: {x_powered}",
                Severity.LOW,
                f"X-Powered-By: {x_powered}",
                "Remove X-Powered-By or configure server to omit it",
                "A05:2021 - Security Misconfiguration",
            ))
        return findings

    def _check_directory_listing(self, resp: TargetResponse) -> List[Finding]:
        if resp.status_code and 200 <= resp.status_code < 300:
            if re.search(r"<title>Index of /", resp.body, re.IGNORECASE) or re.search(r"<h1>Index of /", resp.body, re.IGNORECASE):
                return [self._mkfinding(
                    "A05_DIR_LISTING",
                    "Directory listing enabled",
                    "The server appears to list directory contents",
                    Severity.MEDIUM,
                    "<title>Index of /...",
                    "Disable autoindex/directory listing in server configuration",
                    "A05:2021 - Security Misconfiguration",
                )]
        return []

    def _check_cors_misconfig(self, resp: TargetResponse) -> List[Finding]:
        findings: List[Finding] = []
        origin = resp.headers.get("Access-Control-Allow-Origin", "")
        creds = resp.headers.get("Access-Control-Allow-Credentials", "")
        if origin == "*" and creds.lower() == "true":
            findings.append(self._mkfinding(
                "A05_CORS_WILDCARD_CREDENTIALS",
                "CORS allows credentials with wildcard origin",
                "This configuration is insecure and allows any origin with credentials",
                Severity.HIGH,
                f"Access-Control-Allow-Origin: *; Access-Control-Allow-Credentials: {creds}",
                "Never use '*' with credentials; echo specific origins or disable credentials",
                "A05:2021 - Security Misconfiguration",
            ))
        elif origin == "*":
            findings.append(self._mkfinding(
                "A05_CORS_WILDCARD",
                "CORS wildcard origin",
                "Wildcard origin may allow unintended cross-origin reads",
                Severity.LOW,
                f"Access-Control-Allow-Origin: {origin}",
                "Restrict to specific origins or omit header if not needed",
                "A05:2021 - Security Misconfiguration",
            ))
        return findings

    def _check_sensitive_info(self, resp: TargetResponse) -> List[Finding]:
        findings: List[Finding] = []
        if resp.status_code and resp.status_code >= 500 and re.search(r"exception|stack trace|traceback", resp.body, re.IGNORECASE):
            findings.append(self._mkfinding(
                "A09_STACK_TRACE",
                "Detailed error/stack trace exposed",
                "Server error reveals stack trace or internal details",
                Severity.MEDIUM,
                "...stack trace snippet...",
                "Return generic errors; disable detailed traces in production; log internally",
                "A09:2021 - Security Logging and Monitoring Failures",
            ))
        for name, pattern in self.secret_regexes:
            m = pattern.search(resp.body)
            if m:
                findings.append(self._mkfinding(
                    "A02_SECRET_LEAK",
                    f"Potential secret disclosure: {name}",
                    "Response appears to contain sensitive credentials or tokens",
                    Severity.CRITICAL,
                    m.group(0),
                    "Remove secrets from responses; rotate exposed credentials immediately",
                    "A02:2021 - Cryptographic Failures",
                ))
        return findings

    def _check_methods_and_trace(self, resp: TargetResponse) -> List[Finding]:
        allow = resp.headers.get("Allow") or resp.headers.get("allow")
        findings: List[Finding] = []
        if allow and "TRACE" in allow.upper():
            findings.append(self._mkfinding(
                "A05_TRACE_ENABLED",
                "HTTP TRACE method enabled",
                "TRACE can assist cross-site tracing attacks",
                Severity.MEDIUM,
                f"Allow: {allow}",
                "Disable TRACE; permit only necessary methods",
                "A05:2021 - Security Misconfiguration",
            ))
        return findings

    def _check_common_exposed_files(self, resp: TargetResponse) -> List[Finding]:
        if re.search(r"(?m)^(SECRET|PASSWORD|DB_PASS|API_KEY)\s*=\s*.+$", resp.body):
            return [self._mkfinding(
                "A05_ENV_EXPOSED",
                ".env-like content exposed",
                "Sensitive configuration appears publicly accessible",
                Severity.CRITICAL,
                resp.body.splitlines()[0][:200],
                "Block access to config files via server rules; never serve them",
                "A05:2021 - Security Misconfiguration",
            )]
        return []

    def _check_forms_csrf(self, resp: TargetResponse) -> List[Finding]:
        findings: List[Finding] = []
        for form in re.finditer(r"<form[\s\S]*?</form>", resp.body, re.IGNORECASE):
            block = form.group(0)
            if not re.search(r"<input[^>]+type=\"hidden\"[^>]+(csrf|token)", block, re.IGNORECASE):
                findings.append(self._mkfinding(
                    "A01_CSRF_LACK",
                    "Form without apparent CSRF token",
                    "No hidden CSRF/token field detected in form markup",
                    Severity.LOW,
                    block[:200],
                    "Implement CSRF tokens and validate server-side",
                    "A01:2021 - Broken Access Control",
                ))
        return findings

    def _check_reflected_input(self, resp: TargetResponse) -> List[Finding]:
        findings: List[Finding] = []
        marker = "MGZ_REFLECT_12345"
        if marker in resp.notes and marker in resp.body:
            if re.search(rf"<script[^>]*>[\s\S]*?{marker}[\s\S]*?</script>", resp.body, re.IGNORECASE) or \
               re.search(rf"on\w+\s*=\s*\"[^\"]*{marker}[^\"]*\"", resp.body, re.IGNORECASE):
                findings.append(self._mkfinding(
                    "A03_REFLECTED_XSS",
                    "Potential reflected XSS",
                    "Input value appears reflected within script/handler context",
                    Severity.HIGH,
                    "...reflection evidence in response...",
                    "Contextually encode all untrusted data; use templating auto-escaping; add CSP",
                    "A03:2021 - Injection",
                ))
            else:
                findings.append(self._mkfinding(
                    "A03_REFLECTION",
                    "User input reflected in response",
                    "Reflected input may lead to injection if not encoded",
                    Severity.MEDIUM,
                    "...reflection evidence...",
                    "Ensure proper output encoding for the context; validate inputs",
                    "A03:2021 - Injection",
                ))
        return findings


# -------------------------- Fingerprinting Utilities ------------------------
class Fingerprinter:
    def fingerprint(self, base_url: str, session: Optional["requests.Session"]) -> Dict[str, Any]:
        info: Dict[str, Any] = {"technologies": [], "headers": {}, "title": None}
        if session is None:
            return info
        try:
            r = session.get(base_url, timeout=6, verify=False, allow_redirects=True)
            info["headers"] = dict(r.headers)
            html = r.text
            title_m = re.search(r"<title>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
            if title_m:
                info["title"] = title_m.group(1).strip()[:120]
            headers = {k.lower(): v for k, v in r.headers.items()}
            server = headers.get("server", "")
            xpb = headers.get("x-powered-by", "")
            gen_m = re.search(r"<meta[^>]+name=\"generator\"[^>]+content=\"([^\"]+)\"", html, re.IGNORECASE)
            if server:
                info["technologies"].append(server)
            if xpb:
                info["technologies"].append(xpb)
            if gen_m:
                info["technologies"].append(gen_m.group(1))
            info["technologies"] = list({t.strip(): 1 for t in info["technologies"]}.keys())
        except Exception:
            pass
        return info

    def cve_hints(self, tech_list: List[str]) -> List[str]:
        hints: List[str] = []
        for t in tech_list:
            low = t.lower()
            if "apache" in low and ("2.2" in low or "2.4.4" in low):
                hints.append("Apache HTTPD appears old; review recent CVEs and update")
            if "nginx" in low and ("1.10" in low or "1.12" in low):
                hints.append("Nginx version may be outdated; check changelogs and CVEs")
            if "php" in low and ("5." in low or "7.0" in low):
                hints.append("PHP version unsupported; upgrade to maintained releases")
            if "wordpress" in low:
                hints.append("WordPress detected; ensure core/plugins/themes are up-to-date")
            if "express" in low or "node.js" in low:
                hints.append("Node/Express detected; review dependencies for known vulnerabilities")
        return hints


# ------------------------------ Main Scanner -------------------------------
class WebScanner:
    def __init__(self, timeout: float = 8.0, max_redirects: int = 5, active: bool = False,
                 common_paths: Optional[List[str]] = None, methods: Optional[List[str]] = None,
                 max_links: int = 10):
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.active = active
        self.max_links = max_links
        self.detector = WebDetector()
        self.common_paths = common_paths or [
            "/.git/", "/.env", "/.svn/", "/server-status", "/actuator", "/actuator/health",
            "/admin", "/login", "/wp-admin", "/wp-login.php", "/phpinfo.php",
            "/robots.txt", "/sitemap.xml", "/swagger-ui/", "/api-docs", "/v2/api-docs", "/openapi.json",
            "/graphql", "/console", "/metrics", "/config.json", "/keys.json",
        ]
        self.methods = [m.upper() for m in (methods or ["GET", "HEAD", "OPTIONS", "TRACE"])]

    def _new_session(self) -> Optional["requests.Session"]:
        if requests is None:
            return None
        s = requests.Session()
        s.max_redirects = self.max_redirects
        return s

    def _base_fetch(self, target: str) -> TargetResponse:
        parsed = urlparse(target if re.match(r"^https?://", target, re.IGNORECASE) else f"http://{target}")
        scheme = parsed.scheme or "http"
        host = parsed.hostname or target
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"

        body = ""
        headers: Dict[str, str] = {}
        cookies: Dict[str, str] = {}
        status_code: Optional[int] = None
        tls_version = None
        notes: List[str] = []

        if scheme == "https":
            try:
                ctx = ssl.create_default_context()
                with socket.create_connection((host, port), timeout=self.timeout) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                        tls_version = ssock.version()
            except Exception:
                pass

        if requests is None:
            return TargetResponse(target, scheme, host, port, path, status_code, headers, body, cookies, tls_version, notes)

        session = self._new_session()
        hdrs = {"User-Agent": "MGZeke/1.2 (+OWASP-Top10-Scanner)"}
        marker = "MGZ_REFLECT_12345"
        query = dict(parse_qsl(parsed.query))
        query["mgz"] = marker
        new_query = urlencode(query, doseq=True)
        url = urlunparse((scheme, f"{host}:{port}", path, "", new_query, ""))

        try:
            r = session.get(url, headers=hdrs, timeout=self.timeout, allow_redirects=True, verify=False)
            status_code = r.status_code
            headers = dict(r.headers)
            body = r.text[:200000]
            cookies = {c.name: c.value for c in r.cookies}
            notes.append(marker)
        except Exception:
            try:
                r = session.head(url, headers=hdrs, timeout=self.timeout, allow_redirects=True, verify=False)
                status_code = r.status_code
                headers = dict(r.headers)
                body = ""
                cookies = {c.name: c.value for c in r.cookies}
            except Exception:
                pass

        return TargetResponse(target, scheme, host, port, path, status_code, headers, body, cookies, tls_version, notes)

    def active_checks(self, base_resp: TargetResponse) -> List[Finding]:
        if requests is None:
            return []
        findings: List[Finding] = []
        session = self._new_session()
        base_url = f"{base_resp.scheme}://{base_resp.host}:{base_resp.port}"
        headers = {"User-Agent": "MGZeke/1.2 (+OWASP-Top10-Scanner)"}

        # path enumeration
        for p in self.common_paths:
            url = urljoin(base_url + "/", p.lstrip("/"))
            try:
                r = session.get(url, headers=headers, timeout=self.timeout, allow_redirects=True, verify=False)
                if r.status_code and r.status_code < 400:
                    if any(k in p for k in ["admin", "console", "swagger", "api-docs", "phpinfo"]):
                        findings.append(Finding(
                            rule_id="A01_UNPROTECTED_RESOURCE",
                            title="Sensitive endpoint accessible",
                            description=f"Endpoint {p} is accessible without authentication",
                            severity=Severity.HIGH,
                            line_number=1,
                            code_snippet=f"GET {url} -> {r.status_code}",
                            recommendation="Restrict access; enforce authZ; remove in prod",
                            owasp_category="A01:2021 - Broken Access Control",
                        ))
                    if any(k in p for k in [".env", ".git", ".svn", "config.json", "keys.json", "server-status", "phpinfo"]):
                        findings.append(Finding(
                            rule_id="A05_EXPOSED_FILE",
                            title="Potentially sensitive file exposed",
                            description=f"{p} appears accessible",
                            severity=Severity.CRITICAL if any(k in p for k in [".env", "keys.json"]) else Severity.MEDIUM,
                            line_number=1,
                            code_snippet=(r.text[:200] if r.text else str(r.headers)[:200]),
                            recommendation="Block access via server config; never expose secrets/config",
                            owasp_category="A05:2021 - Security Misconfiguration",
                        ))
            except Exception:
                continue

        # method probing
        for m in self.methods:
            try:
                r = session.request(m, base_url, timeout=self.timeout, allow_redirects=True, verify=False)
                if m == "TRACE" and r.status_code and r.status_code < 400:
                    findings.append(Finding(
                        rule_id="A05_TRACE_ENABLED",
                        title="HTTP TRACE method enabled",
                        description="TRACE can assist cross-site tracing attacks",
                        severity=Severity.MEDIUM,
                        line_number=1,
                        code_snippet=f"TRACE {base_url} -> {r.status_code}",
                        recommendation="Disable TRACE method",
                        owasp_category="A05:2021 - Security Misconfiguration",
                    ))
                if m == "OPTIONS" and "Allow" in r.headers and "TRACE" in r.headers.get("Allow", ""):
                    findings.append(Finding(
                        rule_id="A05_TRACE_LISTED",
                        title="TRACE appears in Allow header",
                        description="Server lists TRACE as supported method",
                        severity=Severity.LOW,
                        line_number=1,
                        code_snippet=f"Allow: {r.headers.get('Allow')}",
                        recommendation="Remove TRACE from allowed methods",
                        owasp_category="A05:2021 - Security Misconfiguration",
                    ))
            except Exception:
                pass

        # open redirect check
        for param in ["next", "redirect", "url", "dest", "destination"]:
            try:
                test_url = base_url + f"/?{param}=" + requests.utils.quote("//example.com", safe="")
                r = session.get(test_url, timeout=self.timeout, allow_redirects=False, verify=False)
                loc = r.headers.get("Location", "")
                if r.status_code in (301, 302, 303, 307, 308) and loc.startswith("//"):
                    findings.append(Finding(
                        rule_id="A01_OPEN_REDIRECT",
                        title="Open redirect via unvalidated parameter",
                        description=f"Parameter '{param}' appears to allow redirects to external origins",
                        severity=Severity.MEDIUM,
                        line_number=1,
                        code_snippet=f"Location: {loc}",
                        recommendation="Whitelist redirect targets; use relative paths",
                        owasp_category="A01:2021 - Broken Access Control",
                    ))
            except Exception:
                pass

        # injection heuristics
        inj_params = {"sqli": "' OR '1'='1", "xss": "<svg onload=alert(1)>"}
        for name, payload in inj_params.items():
            try:
                test = base_url + "/?q=" + requests.utils.quote(payload, safe="")
                r = session.get(test, timeout=self.timeout, allow_redirects=True, verify=False)
                text = r.text[:100000]
                if name == "sqli" and re.search(r"SQL|mysql|ORA-\d+|SQLite|syntax error", text, re.IGNORECASE):
                    findings.append(Finding(
                        rule_id="A03_SQLI_ERROR",
                        title="Potential SQL injection error leakage",
                        description="Server returned SQL error messages in response to crafted input",
                        severity=Severity.HIGH,
                        line_number=1,
                        code_snippet=text[:200],
                        recommendation="Use parameterized queries; sanitize inputs; generic errors",
                        owasp_category="A03:2021 - Injection",
                    ))
                if name == "xss" and "<svg onload=alert(1)>" in text:
                    findings.append(Finding(
                        rule_id="A03_REFLECTED_XSS",
                        title="Potential reflected XSS",
                        description="Payload appears reflected unencoded in response",
                        severity=Severity.HIGH,
                        line_number=1,
                        code_snippet="...payload reflected...",
                        recommendation="Contextually encode outputs; enable strict CSP; validate inputs",
                        owasp_category="A03:2021 - Injection",
                    ))
            except Exception:
                pass

        # SSRF heuristic endpoints
        for p in ["/fetch", "/proxy", "/download", "/image", "/api/fetch", "/api/proxy"]:
            u = urljoin(base_url + "/", p.lstrip("/"))
            try:
                r = session.get(u + "?url=http://example.com", timeout=self.timeout, allow_redirects=True, verify=False)
                if r.status_code and r.status_code < 500 and ("http://example.com" in r.text or "fetched" in r.text.lower()):
                    findings.append(Finding(
                        rule_id="A10_SSRF_RISK",
                        title="Potential SSRF endpoint detected",
                        description=f"Endpoint {p} may fetch arbitrary URLs based on user input",
                        severity=Severity.MEDIUM,
                        line_number=1,
                        code_snippet=(r.text[:200] if r.text else str(r.headers)[:200]),
                        recommendation="Validate outbound destinations; block link-local/metadata IP ranges",
                        owasp_category="A10:2021 - Server-Side Request Forgery (SSRF)",
                    ))
            except Exception:
                pass

        return findings

    def limited_crawl(self, base_resp: TargetResponse) -> List[Finding]:
        if requests is None:
            return []
        findings: List[Finding] = []
        session = self._new_session()
        base = f"{base_resp.scheme}://{base_resp.host}:{base_resp.port}"
        links = self._extract_same_host_links(base_resp, limit=self.max_links)
        for url in links:
            try:
                r = session.get(url, timeout=self.timeout, allow_redirects=True, verify=False)
                crawled = TargetResponse(
                    target=url,
                    scheme=urlparse(url).scheme,
                    host=base_resp.host,
                    port=urlparse(url).port or base_resp.port,
                    path=urlparse(url).path or "/",
                    status_code=r.status_code,
                    headers=dict(r.headers),
                    body=r.text[:100000],
                    cookies={c.name: c.value for c in r.cookies},
                    tls_version=base_resp.tls_version,
                    notes=[],
                )
                findings.extend(self.detector.detect(crawled))
            except Exception:
                continue
        return findings

    def _extract_same_host_links(self, resp: TargetResponse, limit: int = 10) -> List[str]:
        links: List[str] = []
        seen: Set[str] = set()
        base = f"{resp.scheme}://{resp.host}:{resp.port}"
        for m in re.finditer(r"href=\"([^\"]+)\"", resp.body):
            href = m.group(1)
            if href.startswith("javascript:"):
                continue
            absolute = urljoin(base + resp.path, href)
            parsed = urlparse(absolute)
            if parsed.hostname == resp.host and absolute not in seen:
                links.append(absolute)
                seen.add(absolute)
                if len(links) >= limit:
                    break
        return links


# ------------------------------- Artifacts ---------------------------------
class ArtifactWriter:
    def __init__(self, out_dir: Optional[str]):
        self.out_dir = out_dir
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)

    def save_json(self, target: str, name: str, data: Any) -> Optional[str]:
        if not self.out_dir:
            return None
        safe = self._safe_name(target)
        tdir = os.path.join(self.out_dir, safe)
        os.makedirs(tdir, exist_ok=True)
        path = os.path.join(tdir, f"{name}.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        return path

    def save_text(self, target: str, name: str, text: str) -> Optional[str]:
        if not self.out_dir:
            return None
        safe = self._safe_name(target)
        tdir = os.path.join(self.out_dir, safe)
        os.makedirs(tdir, exist_ok=True)
        path = os.path.join(tdir, f"{name}.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def _safe_name(self, target: str) -> str:
        return re.sub(r"[^A-Za-z0-9_.-]", "_", target)


# -------------------------------- Reporting --------------------------------
class ReportGenerator:
    @staticmethod
    def generate_json_report(findings: Dict[str, List[Finding]], recon: Dict[str, Any]) -> str:
        all_findings: List[Dict[str, Any]] = []
        for target, fs in findings.items():
            for f in fs:
                all_findings.append({
                    "target": target,
                    "rule_id": f.rule_id,
                    "title": f.title,
                    "description": f.description,
                    "severity": f.severity.value,
                    "line_number": f.line_number,
                    "code_snippet": f.code_snippet,
                    "recommendation": f.recommendation,
                    "owasp_category": f.owasp_category,
                })
        return json.dumps({
            "framework_version": "OWASP Web Top 10 2021 (passive+active) + Recon",
            "total_targets": len(findings),
            "total_findings": len(all_findings),
            "generated_at": datetime.utcnow().isoformat() + "Z",
            "findings": all_findings,
            "recon": recon,
        }, indent=2)

    @staticmethod
    def generate_text_report(findings: Dict[str, List[Finding]], recon: Dict[str, Any]) -> str:
        report = f"\n{'='*96}\nWEB SECURITY ANALYSIS - SUMMARY REPORT (OWASP 2021 + Recon)\n{'='*96}\n"
        report += f"Targets scanned: {len(findings)}\n"
        report += f"Total findings: {sum(len(f) for f in findings.values())}\n"
        report += f"{'='*96}\n"
        for target, fs in findings.items():
            report += f"\n{'='*80}\nTarget: {target}\nTotal Findings: {len(fs)}\n{'='*80}\n\n"
            groups: Dict[str, List[Finding]] = {}
            for f in fs:
                groups.setdefault(f.severity.value, []).append(f)
            for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
                if sev in groups:
                    report += f"\n{sev} SEVERITY FINDINGS:\n{'-'*40}\n"
                    for f in groups[sev]:
                        report += f"\n[{f.rule_id}] {f.title}\nDescription: {f.description}\nCategory: {f.owasp_category}\n"
                        if f.code_snippet:
                            report += f"Evidence: {f.code_snippet}\n"
                        report += f"Recommendation: {f.recommendation}\n{'-'*40}\n"
            # Recon snippet
            r = recon.get(target, {})
            if r:
                report += f"\nRecon:\n"
                subs = r.get('subdomains', {})
                ports = r.get('ports', {})
                fp = r.get('fingerprint', {})
                if subs:
                    report += f"- Subdomains found: {len(subs)}\n"
                if ports:
                    report += f"- Open ports: {', '.join(str(p) for p in list(ports.keys())[:20])}\n"
                if fp:
                    report += f"- Title: {fp.get('title')}\n- Technologies: {', '.join(fp.get('technologies', []))}\n"
        return report


# ---------------------------------- CLI ------------------------------------

def load_targets(target: str) -> List[str]:
    if os.path.isfile(target):
        items: List[str] = []
        with open(target, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if s and not s.startswith("#"):
                    items.append(s)
        return items
    return [target]


def load_paths_file(path_file: Optional[str]) -> Optional[List[str]]:
    if path_file and os.path.isfile(path_file):
        lst: List[str] = []
        with open(path_file, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if s and not s.startswith("#"):
                    if not s.startswith("/"):
                        s = "/" + s
                    lst.append(s)
        return lst
    return None


def main():
    parser = argparse.ArgumentParser(description='SAST Web Scanner - MGZeke v1.2 (OWASP + Recon)')
    parser.add_argument('target', help='URL/IP/host to scan, or a file containing one per line')
    parser.add_argument('--format', '-f', choices=['text', 'json'], default='text', help='Output format')
    parser.add_argument('--timeout', '-t', type=float, default=8.0, help='Request timeout (seconds)')

    # Active web checks
    parser.add_argument('--active', action='store_true', help='Enable active endpoint tests (safe by default)')
    parser.add_argument('--paths-file', help='File with additional paths to probe (one per line)')
    parser.add_argument('--methods', nargs='*', default=["GET", "HEAD", "OPTIONS", "TRACE"], help='HTTP methods to probe at base URL')
    parser.add_argument('--max-links', type=int, default=10, help='Max links to crawl on same host')

    # Recon features (Sn1per-like)
    parser.add_argument('--subs', action='store_true', help='Enumerate common subdomains')
    parser.add_argument('--subs-wordlist', help='Custom wordlist file for subdomain guesses')
    parser.add_argument('--ports', action='store_true', help='Scan common TCP ports')
    parser.add_argument('--port-list', nargs='*', type=int, help='Custom port list (space separated)')
    parser.add_argument('--fingerprint', action='store_true', help='Collect title/headers and tech hints')

    # Artifacts
    parser.add_argument('--out', help='Output directory to save artifacts (JSON/text)')

    parser.add_argument('--version', action='version', version='SAST_Web_MGZeke 1.2')

    args = parser.parse_args()

    targets = load_targets(args.target)

    # Prepare web scanner
    add_paths = load_paths_file(args.paths_file)
    methods = [m.upper() for m in args.methods]

    web_scanner = WebScanner(timeout=args.timeout, active=args.active, common_paths=add_paths, methods=methods, max_links=args.max_links)

    # Recon helpers
    wordlist: Optional[List[str]] = None
    if args.subs_wordlist and os.path.isfile(args.subs_wordlist):
        with open(args.subs_wordlist, 'r', encoding='utf-8') as f:
            wordlist = [ln.strip() for ln in f if ln.strip() and not ln.startswith('#')]
    sub_enum = SubdomainEnumerator(wordlist=wordlist) if args.subs else None
    port_scanner = PortScanner(ports=args.port_list) if args.ports else None
    finger = Fingerprinter() if args.fingerprint else None

    artifact = ArtifactWriter(args.out)

    all_findings: Dict[str, List[Finding]] = {}
    recon: Dict[str, Any] = {}

    for target in targets:
        # Web scan base fetch
        base_resp = web_scanner._base_fetch(target)
        findings = web_scanner.detector.detect(base_resp)
        if args.active:
            findings.extend(web_scanner.active_checks(base_resp))
            findings.extend(web_scanner.limited_crawl(base_resp))
        all_findings[target] = findings

        # Recon per-target
        rinfo: Dict[str, Any] = {}
        hostname = urlparse(target).hostname or target
        if args.subs and sub_enum and re.match(r"^[A-Za-z0-9.-]+$", hostname or ""):
            subs = sub_enum.enumerate(hostname)
            rinfo['subdomains'] = subs
            if subs:
                artifact.save_json(target, 'subdomains', subs)
        if args.ports and port_scanner:
            # Use resolved IP for scanning if possible
            host_for_ports = hostname
            try:
                host_for_ports = socket.gethostbyname(hostname)
            except Exception:
                pass
            ports = port_scanner.scan_host(host_for_ports)
            rinfo['ports'] = ports
            if ports:
                artifact.save_json(target, 'ports', ports)
        if args.fingerprint and finger:
            base_url = f"{base_resp.scheme}://{base_resp.host}:{base_resp.port}"
            sess = web_scanner._new_session()
            fp = finger.fingerprint(base_url, sess)
            fp['hints'] = finger.cve_hints(fp.get('technologies', []))
            rinfo['fingerprint'] = fp
            if fp:
                artifact.save_json(target, 'fingerprint', fp)
        if rinfo:
            recon[target] = rinfo

        # Save findings per target if artifacts enabled
        if args.out:
            serializable = [{
                "rule_id": f.rule_id,
                "title": f.title,
                "description": f.description,
                "severity": f.severity.value,
                "evidence": f.code_snippet,
                "recommendation": f.recommendation,
                "category": f.owasp_category,
            } for f in findings]
            artifact.save_json(target, 'findings', serializable)

    # Output combined report
    if args.format == 'json':
        out = ReportGenerator.generate_json_report(all_findings, recon)
        print(out)
    else:
        out = ReportGenerator.generate_text_report(all_findings, recon)
        print(out)


if __name__ == '__main__':
    main()
