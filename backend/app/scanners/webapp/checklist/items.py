# ruff: noqa: E501 - checklist wording and tables read better unwrapped
"""The 82 rows of the security inspection checklist, in sign-off order.

`pending` is what a row says when nothing in this build evaluates it yet. Rows with an
evaluator (see `evaluate.py`) have an empty `pending`.
"""

from __future__ import annotations

from dataclasses import dataclass

LATER = "Not automated yet (planned: new URL checks). Verify manually."
ACCESS = "Needs test accounts, an API definition or a UAT environment (planned). Verify manually."
SERVER = "Needs server-side access or files (planned). Verify manually."
MANUAL = "Has to be confirmed by a person."


@dataclass(frozen=True)
class Item:
    no: int
    name: str
    expected: str
    pending: str = ""


@dataclass(frozen=True)
class Section:
    title: str
    items: tuple[Item, ...]


I = Item  # noqa: E741 - table shorthand

SECTIONS: tuple[Section, ...] = (
    Section("SSL / TLS Security", (
        I(1, "SSL certificate validity", "Valid certificate"),
        I(2, "Certificate expiry", "Not expired"),
        I(3, "Domain certificate match", "Correct domain / wildcard"),
        I(4, "HTTPS enabled", "HTTPS accessible"),
        I(5, "HTTP redirection", "HTTP redirects to HTTPS"),
        I(6, "TLS 1.2 support", "Enabled"),
        I(7, "TLS 1.3 support", "Enabled"),
        I(8, "Weak TLS protocols", "TLS 1.0 / 1.1 disabled"),
        I(9, "Weak cipher suites", "Not supported", LATER),
    )),
    Section("HTTP Security Headers", (
        I(10, "X-Content-Type-Options", "nosniff"),
        I(11, "X-Frame-Options", "SAMEORIGIN"),
        I(12, "Referrer-Policy", "strict-origin-when-cross-origin"),
        I(13, "Permissions-Policy", "Camera, microphone, geolocation restricted"),
        I(14, "HSTS", "max-age=31536000"),
        I(15, "Content-Security-Policy", "Policy configured and enforced where appropriate"),
        I(16, "X-XSS-Protection", "0 (legacy header disabled)"),
        I(17, "Server version disclosure", "Version information hidden"),
    )),
    Section("Cookie Security", (
        I(18, "Secure flag", "Enabled for authentication cookies"),
        I(19, "HttpOnly flag", "Enabled for session cookies"),
        I(20, "SameSite attribute", "Lax / Strict as required"),
        I(21, "Cookie expiration", "Appropriate expiry", LATER),
        I(22, "Cookie domain", "Restricted to required domain", LATER),
        I(23, "Sensitive token storage", "No unnecessary exposure in localStorage/sessionStorage", LATER),
    )),
    Section("Sensitive Files & Directory Protection", (
        I(24, "/.env", "404 / No sensitive content"),
        I(25, "/.git/config", "404 / No repository exposure"),
        I(26, "/backup.sql", "404 / No database exposure"),
        I(27, "/database.sql", "404 / No database exposure"),
        I(28, "/config.bak", "404 / No backup exposure"),
        I(29, "/test.log", "404 / No log exposure"),
        I(30, "/phpinfo.php", "404"),
        I(31, "/server-status", "404"),
        I(32, "Source map (.map)", "No sensitive source exposure", LATER),
        I(33, "Directory listing", "Disabled"),
        I(34, "Hidden files / dotfiles", "Restricted"),
    )),
    Section("HTTP Methods Security", (
        I(35, "Frontend GET", "Allowed", LATER),
        I(36, "Frontend HEAD", "Allowed", LATER),
        I(37, "Frontend POST", "403", LATER),
        I(38, "Frontend PUT", "403", LATER),
        I(39, "Frontend DELETE", "403", LATER),
        I(40, "API GET / POST", "Allowed as required", ACCESS),
        I(41, "API PUT / PATCH / DELETE", "Allowed only as required", ACCESS),
        I(42, "API TRACE", "Rejected"),
        I(43, "OPTIONS / CORS preflight", "Correctly handled"),
    )),
    Section("Rate Limiting & Brute Force Protection", (
        I(44, "General frontend rate limit", "10 requests/sec configured", ACCESS),
        I(45, "API rate limit", "5 requests/sec configured", ACCESS),
        I(46, "Login rate limit", "5 requests/min configured", ACCESS),
        I(47, "Login brute-force protection", "Excessive attempts restricted", ACCESS),
        I(48, "Rate-limit response", "HTTP 429 when limit exceeded", ACCESS),
        I(49, "Connection limit", "20 connections/IP configured", ACCESS),
    )),
    Section("API Security & CORS", (
        I(50, "API authentication", "Authentication required where applicable", ACCESS),
        I(51, "API authorization", "Role-based access enforced", ACCESS),
        I(52, "CORS origin", "Only trusted origins allowed"),
        I(53, "CORS credentials", "No wildcard origin with credentials"),
        I(54, "Unauthorized API request", "401 / 403 as appropriate", ACCESS),
        I(55, "IDOR testing", "Users cannot access unauthorized records", ACCESS),
        I(56, "SQL injection testing", "No SQL injection vulnerability"),
        I(57, "API input validation", "Invalid input rejected safely", ACCESS),
    )),
    Section("Cache Security", (
        I(58, "Cache-Control", "no-store / no-cache for sensitive API responses"),
        I(59, "Pragma", "no-cache", LATER),
        I(60, "Expires", "0", LATER),
        I(61, "Authentication response caching", "Sensitive response not cached"),
        I(62, "Sensitive user data caching", "Not stored in shared caches", ACCESS),
    )),
    Section("Access Control & IP Restriction", (
        I(63, "Access policy file", "Correct policy included", ACCESS),
        I(64, "Authorized IP access", "Allowed", ACCESS),
        I(65, "Unauthorized IP access", "Denied where restriction applies", ACCESS),
        I(66, "Unknown HTTP Host", "Connection rejected", LATER),
        I(67, "Unknown HTTPS Host", "Connection rejected", LATER),
    )),
    Section("Frontend & Information Disclosure", (
        I(68, "Mixed content", "No HTTP resources on HTTPS page"),
        I(69, "JavaScript exposure", "No hardcoded secrets / API keys", LATER),
        I(70, "Console errors", "No sensitive information disclosure", LATER),
        I(71, "Source map exposure", "No sensitive source code exposure", LATER),
        I(72, "Error messages", "No stack traces / internal details"),
        I(73, "Frontend API endpoint", "Correct HTTPS API endpoint", LATER),
        I(74, "File upload validation", "Type, size and authorization checked", ACCESS),
    )),
    Section("Additional Server-Side VAPT Checks", (
        I(75, "Nginx configuration audit", "No insecure directives", SERVER),
        I(76, "Open ports inspection", "Only required ports exposed"),
        I(77, "WAF protection", "Appropriate protection enabled", LATER),
        I(78, "Dependency vulnerability scan", "No unresolved critical vulnerabilities", SERVER),
        I(79, "Docker/container security", "Least privilege and restricted exposure", SERVER),
        I(80, "Server OS security", "Security updates applied", SERVER),
        I(81, "Nginx access/error logs", "Security events recorded", MANUAL),
        I(82, "Backup and recovery", "Backup available and tested", MANUAL),
    )),
)

ALL_ITEMS: tuple[Item, ...] = tuple(i for s in SECTIONS for i in s.items)
