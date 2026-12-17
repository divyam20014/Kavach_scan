"""Web scan profile: which checks run, with which budgets, derived from the project's scan
policy and the start request's parameters. The same object is shown in the UI before the
operator confirms and is written into the job's outputs (the job manifest).

Safe mode is always on in this build: the scanner sends no injection test input
(TBD-049). Injection coverage comes from passive indicators plus imported tool results.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import Field

from app.models.common import StrictModel
from app.models.project import ScanPolicy
from app.scanners.webapp.checklist import activechecks, apichecks
from app.scanners.webapp.rules import CATALOG_VERSION, RULES, Kind

PROFILE_VERSION = 1
MAX_SEED_PATHS = 20
#: "none" (default, unauthenticated) or a single operator-configured session credential,
#: resolved only from an environment alias at run time -- never a raw secret value (mirrors
#: `apisec/profile.py`'s `AuthProfile`). See TBD_DECISIONS.md.
AUTH_SCHEMES: tuple[str, ...] = ("none", "bearer", "header", "cookie", "basic", "form")
AUTH_ALIAS_PATTERN = re.compile(r"^env:[A-Z][A-Z0-9_]{1,127}$")


# parameter name -> (type, default, description). Unknown names are rejected at submit.
PARAMETERS: dict[str, tuple[type, Any, str]] = {
    "seed_paths": (str, "", "Extra in-scope start paths, comma separated"),
    "only_rule": (str, "", "Retest: record the result of this one check and nothing else"),
    "max_pages": (int, None, "Lower the page limit for this scan"),
    "max_depth": (int, None, "Lower the crawl depth for this scan"),
    "respect_robots": (bool, True, "Honour robots.txt disallow rules while crawling"),
    "tls_verify": (bool, True, "Verify TLS certificates (off: crawl hosts with invalid certs)"),
    "check_cors": (bool, True, "Send one request per origin with a test Origin header"),
    "run_tls_tool": (bool, True, "Run the built-in TLS protocol prober"),
    "check_http_methods": (bool, True, "Send one OPTIONS request per origin to read Allow"),
    "checklist": (
        bool,
        False,
        "Security inspection checklist: fill in the 82-point checklist and probe for "
        "sensitive files, TRACE and CORS preflight handling",
    ),
    "checklist_write_methods": (
        bool,
        False,
        "Checklist only: also send POST, PUT and DELETE to a path that does not exist, to see "
        "whether they are refused",
    ),
    "checklist_api_urls": (
        str,
        "",
        "Checklist only: API URLs that should require a login, one per line",
    ),
    "checklist_private_urls": (
        str,
        "",
        "Checklist only: URLs of records that belong to user A, one per line (IDOR test)",
    ),
    "checklist_admin_urls": (
        str,
        "",
        "Checklist only: URLs that only user A's role may open, one per line (role test)",
    ),
    "checklist_user_a_ref": (
        str,
        "",
        "Checklist only: env:NAME holding user A's header line, e.g. 'Authorization: Bearer ...'",
    ),
    "checklist_user_b_ref": (
        str,
        "",
        "Checklist only: env:NAME holding user B's header line",
    ),
    "checklist_user_b_url": (
        str,
        "",
        "Checklist only: a URL user B can open, to prove user B's login works",
    ),
    "checklist_api_methods": (
        str,
        "",
        "Checklist only: expected methods per endpoint, one per line, e.g. 'GET,POST https://...'",
    ),
    "checklist_rate_limits": (
        bool,
        False,
        "Checklist only: send a short burst of requests to see whether rate limits apply (UAT)",
    ),
    "checklist_rate_api_url": (str, "", "Checklist only: API URL for the rate-limit test"),
    "checklist_login_url": (
        str,
        "",
        "Checklist only: login endpoint to try wrong passwords against (UAT, throwaway account)",
    ),
    "checklist_login_body": (
        str,
        "",
        "Checklist only: login request body, with {password} where the wrong password goes",
    ),
    "checklist_ip_access": (
        str,
        "",
        "Checklist only: 'allowed' or 'denied', what should happen from this machine's IP",
    ),
    "checklist_upload_url": (str, "", "Checklist only: upload endpoint to test as user A (UAT)"),
    "checklist_upload_field": (str, "", "Checklist only: form field name for the file"),
    "checklist_upload_max_mb": (int, None, "Checklist only: the upload size limit in MB"),
    "auth_scheme": (
        str,
        "none",
        "Authenticated crawling: 'none' (default), 'bearer', 'header', 'cookie', 'basic', or "
        "'form' (log in through a login form and keep the session cookies)",
    ),
    "auth_login_url": (
        str,
        "",
        "Form login only: login page URL or a path such as /login (must be in scope)",
    ),
    "auth_username_ref": (str, "", "Form login only: env:NAME holding the username"),
    "auth_password_ref": (str, "", "Form login only: env:NAME holding the password"),
    "auth_username_field": (
        str,
        "",
        "Form login only: username input name, when it cannot be detected",
    ),
    "auth_header_name": (
        str,
        "Authorization",
        "Header name for bearer/header schemes, or cookie name for the cookie scheme",
    ),
    "auth_secret_ref": (
        str,
        "",
        "Credential reference, e.g. env:VAPT_SESSION_TOKEN (required unless auth_scheme is "
        "'none'; never a raw secret value)",
    ),
}

CHECKLIST_LIMITATIONS = [
    "Sensitive-file probing requests a fixed list of paths per origin, without credentials; "
    "files under other names or paths are not found.",
    "Per origin, a few extra requests are sent: GET, HEAD, TRACE, a CORS preflight, one request "
    "with an unknown .invalid Host name, and TLS hellos offering weak cipher suites.",
    "POST, PUT and DELETE are tested only when that option is turned on.",
    "In-scope scripts and the source maps they reference are downloaded. Console output and "
    "browser storage are read from the first target only, and need Playwright plus Edge or Chrome.",
    "API and access checks request only the URLs entered for them; no endpoint or record ID is "
    "guessed. They use GET and OPTIONS, except the login and upload tests, which POST.",
    "The rate-limit test sends up to 130 requests faster than the project's request rate. The "
    "login test can lock the account it names. The upload test can leave files on the server. "
    "Each runs only when configured for the scan.",
    "A checklist row is marked Pass only when its check ran. Rows that are not automated yet, "
    "or had nothing to examine, are Pending.",
]

LIMITATIONS = [
    "Active SQL injection/XSS confirmation is opt-in and disabled by default (project scan "
    "policy active_probes.sqli_error_differential/xss_reflection, TBD-115): when off, "
    "injection coverage is passive indicators only. When on, each already-crawled "
    "parameter gets exactly one confirmation request per probe type -- never a "
    "payload-fuzzing loop, never blind/time-based injection, never a fresh crawl.",
    "JavaScript is not executed; links created only by scripts are not discovered.",
    "Authenticated crawling supports exactly one operator-configured session credential "
    "(bearer/header/cookie/basic) or one form login (auth_scheme=form), resolved from "
    "environment aliases; it never attempts login guessing. Form login handles a plain "
    "HTML username/password form (hidden fields such as CSRF tokens are carried over); "
    "multi-step, CAPTCHA, MFA and JavaScript-built logins are not supported. Links that "
    "look like logout or account deletion are not followed.",
    "Content-Security-Policy is checked for presence and basic unsafe patterns only.",
    "Sensitive-file probing is not built in; directory listings, debug and default pages "
    "are detected only on pages the crawler reaches.",
    "No active DAST (OWASP ZAP or equivalent) is run; injection coverage is passive "
    "indicators plus the bounded, opt-in active confirmation checks described above.",
    "HTTP method checks read what the server's own OPTIONS response advertises; they do not "
    "attempt TRACE/PUT/DELETE/CONNECT against any route.",
]


class ProfileCheck(StrictModel):
    group: str
    label: str
    kind: Literal["passive", "probe", "active", "tool"]
    rule_ids: list[str]
    enabled: bool
    reason: str = ""


class Budgets(StrictModel):
    max_pages: int
    max_depth: int
    requests_per_second: float
    max_concurrency: int
    max_requests_per_target: int
    max_duration_seconds: int
    max_response_bytes: int
    max_redirects: int


class WebScanProfile(StrictModel):
    profile_version: int = PROFILE_VERSION
    catalog_version: str = CATALOG_VERSION
    safe_mode: bool = True
    checklist: bool = False
    # Never the secret or the env alias name -- only the non-sensitive scheme/header-name
    # metadata is persisted/displayed (mirrors apisec's `auth_aliases` minimization).
    auth_scheme: Literal["none", "bearer", "header", "cookie", "basic", "form"] = "none"
    auth_header_name: str = "Authorization"
    respect_robots: bool
    tls_verify: bool
    seed_paths: list[str] = Field(default_factory=list)
    only_rule: str = ""
    budgets: Budgets
    checks: list[ProfileCheck]
    limitations: list[str] = Field(default_factory=lambda: list(LIMITATIONS))

    def enabled(self, group: str) -> bool:
        return any(c.group == group and c.enabled for c in self.checks)


GROUPS: list[tuple[str, str, list[str], str | None]] = [
    # group, label, rules, toggle parameter (None = always on)
    (
        "transport",
        "HTTPS availability, redirect and certificate",
        ["WEB-TLS-001", "WEB-TLS-002", "WEB-TLS-003", "WEB-TLS-004"],
        None,
    ),
    (
        "tls_tool",
        "TLS protocol/cipher analysis (built-in prober)",
        ["WEB-TLS-005", "WEB-TLS-006"],
        "run_tls_tool",
    ),
    ("headers", "Security headers", [f"WEB-HDR-00{i}" for i in range(1, 9)], None),
    ("cookies", "Cookie attributes", ["WEB-COOKIE-001", "WEB-COOKIE-002", "WEB-COOKIE-003"], None),
    (
        "disclosure",
        "Version leakage, debug/default pages, directory listing, sensitive HTML comments",
        ["WEB-INFO-001", "WEB-INFO-002", "WEB-INFO-003", "WEB-INFO-004", "WEB-INFO-005"],
        None,
    ),
    ("sensitive_files", "Sensitive-file exposure probing", ["WEB-FILE-001"], None),
    (
        "checklist_probes",
        "Weak ciphers, unknown Host, scripts and source maps",
        ["WEB-TLS-007", "WEB-HOST-001", "WEB-JS-001", "WEB-JS-002"],
        None,
    ),
    ("write_methods", "POST / PUT / DELETE refusal test", ["WEB-METHOD-002"], None),
    (
        "api_access",
        "API login, roles, IDOR, rate limits, IP and upload (only what you configure)",
        [f"WEB-API-00{i}" for i in range(1, 10)],
        None,
    ),
    ("redirects", "Unsafe redirect indicators (passive)", ["WEB-REDIR-001"], None),
    ("cors", "CORS policy", ["WEB-CORS-001"], "check_cors"),
    (
        "http_methods",
        "HTTP method enumeration (OPTIONS)",
        ["WEB-METHOD-001"],
        "check_http_methods",
    ),
    ("caching", "Caching of sensitive-looking responses", ["WEB-CACHE-001"], None),
    ("mixed_content", "Mixed content on HTTPS pages", ["WEB-MIXED-001"], None),
    (
        "subresource_integrity",
        "Third-party script/stylesheet integrity",
        ["WEB-SRI-001"],
        None,
    ),
    ("autocomplete", "Password-field autocomplete", ["WEB-FORM-001"], None),
    ("components", "Component/version detection", ["WEB-COMP-001"], None),
    ("cve", "CVE matching (local catalog)", ["WEB-COMP-002"], None),
    (
        "injection_indicators",
        "Passive injection indicators (reflection, database errors)",
        ["WEB-REFL-001", "WEB-DBERR-001"],
        None,
    ),
    (
        "active_sqli",
        "Active SQL injection confirmation (opt-in, project scan policy)",
        ["WEB-SQLI-001"],
        None,
    ),
    (
        "active_xss",
        "Active XSS reflection confirmation (opt-in, project scan policy)",
        ["WEB-XSS-001"],
        None,
    ),
    (
        "active_sqli_boolean",
        "Active SQL injection boolean-differential check (opt-in, project scan policy)",
        ["WEB-SQLI-002"],
        None,
    ),
    (
        "active_redirect",
        "Active open-redirect probe (opt-in, project scan policy)",
        ["WEB-REDIR-001"],
        None,
    ),
]
ALWAYS_SKIPPED = {
    "cve": "Runs only when a local CVE catalog is imported (none imported in this build)",
}


def _bool(params: dict[str, Any], name: str) -> bool:
    return bool(params.get(name, PARAMETERS[name][1]))


def _split(text: str) -> list[str]:
    return [p.strip() for p in text.replace("\n", ",").split(",") if p.strip()]


def validate_parameters(params: dict[str, Any], policy: ScanPolicy) -> list[str]:
    """Return human-readable problems; empty means the parameters are acceptable."""
    errors: list[str] = []
    for name, value in params.items():
        if name not in PARAMETERS:
            errors.append(f"unknown parameter {name!r} for the web scanner")
            continue
        kind = PARAMETERS[name][0]
        if value is None:
            continue
        if kind is bool and not isinstance(value, bool):
            errors.append(f"{name} must be true or false")
        elif kind is int and (isinstance(value, bool) or not isinstance(value, int)):
            errors.append(f"{name} must be an integer")
        elif kind is str and not isinstance(value, str):
            errors.append(f"{name} must be text")
    pages = params.get("max_pages")
    if (
        isinstance(pages, int)
        and not isinstance(pages, bool)
        and not 1 <= pages <= policy.max_pages
    ):
        errors.append(f"max_pages must be between 1 and the project limit ({policy.max_pages})")
    depth = params.get("max_depth")
    if (
        isinstance(depth, int)
        and not isinstance(depth, bool)
        and not (0 <= depth <= policy.max_crawl_depth)
    ):
        errors.append(
            f"max_depth must be between 0 and the project limit ({policy.max_crawl_depth})"
        )
    only_rule = params.get("only_rule")
    if isinstance(only_rule, str) and only_rule and only_rule not in RULES:
        errors.append(f"only_rule {only_rule!r} is not a check of the web scanner")
    seeds = params.get("seed_paths")
    if isinstance(seeds, str) and seeds:
        paths = _split(seeds)
        if len(paths) > MAX_SEED_PATHS:
            errors.append(f"at most {MAX_SEED_PATHS} seed paths")
        if any(not p.startswith("/") or "://" in p or "\\" in p for p in paths):
            errors.append("seed paths must be relative paths starting with '/'")
    auth_scheme = params.get("auth_scheme")
    scheme = auth_scheme if isinstance(auth_scheme, str) and auth_scheme in AUTH_SCHEMES else None
    if auth_scheme is not None and isinstance(auth_scheme, str) and scheme is None:
        errors.append(f"auth_scheme must be one of {AUTH_SCHEMES}, got {auth_scheme!r}")
    if scheme == "form":
        login = params.get("auth_login_url")
        if not isinstance(login, str) or not (
            login.startswith("/")
            and "://" not in login
            and "\\" not in login
            or login.startswith(("http://", "https://"))
        ):
            errors.append("auth_login_url must be a path starting with '/' or an http(s) URL")
        for name in ("auth_username_ref", "auth_password_ref"):
            ref = params.get(name)
            if not isinstance(ref, str) or not AUTH_ALIAS_PATTERN.match(ref):
                errors.append(f"{name} must look like env:NAME (uppercase) for form login")
        field_name = params.get("auth_username_field")
        if isinstance(field_name, str) and len(field_name) > 100:
            errors.append("auth_username_field must be at most 100 characters")
    elif (scheme or "none") != "none":
        ref = params.get("auth_secret_ref")
        if not isinstance(ref, str) or not AUTH_ALIAS_PATTERN.match(ref):
            errors.append(
                "auth_secret_ref must look like env:NAME (uppercase) when auth_scheme is not 'none'"
            )
    header_name = params.get("auth_header_name")
    if isinstance(header_name, str) and (not header_name or len(header_name) > 64):
        errors.append("auth_header_name must be 1-64 characters")
    errors += apichecks.parameter_problems(params)
    errors += activechecks.parameter_problems(params)
    return errors


def build_profile(params: dict[str, Any], policy: ScanPolicy) -> WebScanProfile:
    checks: list[ProfileCheck] = []
    for group, label, rule_ids, toggle in GROUPS:
        kinds = {RULES[r].kind for r in rule_ids}
        kind = next(k for k in (Kind.ACTIVE, Kind.TOOL, Kind.PROBE, Kind.PASSIVE) if k in kinds)
        enabled, reason = True, ""
        if group in ALWAYS_SKIPPED:
            enabled, reason = False, ALWAYS_SKIPPED[group]
        elif group in ("sensitive_files", "checklist_probes", "api_access"):
            if not _bool(params, "checklist"):
                enabled, reason = False, "Runs only in a security checklist scan"
        elif group == "write_methods":
            if not (_bool(params, "checklist") and _bool(params, "checklist_write_methods")):
                enabled, reason = False, "Runs only in a checklist scan with this option on"
        elif group == "active_sqli" and not policy.active_probes.sqli_error_differential:
            enabled, reason = (
                False,
                (
                    "Disabled: enable active_probes.sqli_error_differential in the project's "
                    "scan policy to opt in"
                ),
            )
        elif group == "active_xss" and not policy.active_probes.xss_reflection:
            enabled, reason = (
                False,
                (
                    "Disabled: enable active_probes.xss_reflection in the project's scan "
                    "policy to opt in"
                ),
            )
        elif group == "active_sqli_boolean" and not policy.active_probes.sqli_boolean_differential:
            enabled, reason = (
                False,
                "Disabled: enable active_probes.sqli_boolean_differential in the project's "
                "scan policy to opt in",
            )
        elif group == "active_redirect" and not policy.active_probes.open_redirect:
            enabled, reason = (
                False,
                "Disabled: enable active_probes.open_redirect in the project's scan policy "
                "to opt in",
            )
        elif toggle is not None and not _bool(params, toggle):
            enabled, reason = False, "Disabled for this scan"
        checks.append(
            ProfileCheck(
                group=group,
                label=label,
                kind=kind.value,
                rule_ids=rule_ids,
                enabled=enabled,
                reason=reason,
            )
        )
    pages = params.get("max_pages")
    depth = params.get("max_depth")
    seeds = params.get("seed_paths")
    auth_scheme_raw = params.get("auth_scheme")
    auth_scheme: Literal["none", "bearer", "header", "cookie", "basic", "form"] = (
        auth_scheme_raw if auth_scheme_raw in AUTH_SCHEMES else "none"
    )
    header_name = params.get("auth_header_name")
    checklist = _bool(params, "checklist")
    limitations = list(LIMITATIONS)
    if checklist:
        replaced = ("Sensitive-file probing is not built in", "HTTP method checks read")
        limitations = [t for t in limitations if not t.startswith(replaced)]
        limitations += CHECKLIST_LIMITATIONS
    return WebScanProfile(
        checklist=checklist,
        limitations=limitations,
        auth_scheme=auth_scheme,
        auth_header_name=(
            header_name if isinstance(header_name, str) and header_name else "Authorization"
        ),
        respect_robots=_bool(params, "respect_robots"),
        tls_verify=_bool(params, "tls_verify"),
        seed_paths=_split(seeds) if isinstance(seeds, str) else [],
        only_rule=str(params.get("only_rule") or ""),
        budgets=Budgets(
            max_pages=min(int(pages), policy.max_pages) if pages else policy.max_pages,
            max_depth=policy.max_crawl_depth if depth is None else int(depth),
            requests_per_second=policy.requests_per_second,
            max_concurrency=policy.max_concurrency,
            max_requests_per_target=policy.max_requests_per_target,
            max_duration_seconds=policy.max_duration_seconds,
            max_response_bytes=policy.max_response_bytes,
            max_redirects=policy.max_redirects,
        ),
        checks=checks,
    )
