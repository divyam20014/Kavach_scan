# ruff: noqa: E501 - check messages read better unwrapped
"""Checklist checks that need more than headers: methods, unknown Host, scripts, source maps,
API endpoints, WAF, and what the page does in a real browser.

Each function returns `(results, facts)`: findings/passes for the scan's coverage, and one or
more `ProbeFact`s for checklist rows. Secret values and storage values are used in memory only
and never appear in a result, a fact or evidence.
"""

from __future__ import annotations

import json
import re
import secrets as random_token
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

from app.codeguard import secrets as secret_rules
from app.codeguard.model import SourceFile
from app.integrations.browser import BrowserReport, Fetch
from app.integrations.http_service import HttpExchange, HttpService
from app.scanners.webapp.checklist.probes import ProbeFact, _no_answer
from app.scanners.webapp.checks import DEBUG_SIGNATURES
from app.scanners.webapp.crawler import canonical_url
from app.scanners.webapp.rules import CheckResult, EvidenceDraft, Outcome
from app.scope.engine import ScopePolicy

Outcome2 = tuple[list[CheckResult], list[ProbeFact]]
Checkpoint = Callable[[], None]


def _finding(rule: str, subject: str, rationale: str, *, parameter: str = "", method: str = "GET") -> CheckResult:
    return CheckResult(
        rule, Outcome.FINDING, subject, rationale, parameter=parameter, method=method,
        evidence=EvidenceDraft(response_excerpt=rationale[:600]),
    )


# ------------------------------------------------------------------ HTTP methods (35-39)


def read_methods(origin: str, service: HttpService) -> Outcome2:
    facts = []
    for row, method in ((35, "GET"), (36, "HEAD")):
        url = origin + "/"
        exchange = service.fetch(method, url, follow_redirects=False)
        status = exchange.status
        if status is None:
            facts.append(ProbeFact(row, "pending", f"{url}: {_no_answer(exchange)}"))
        elif 200 <= status < 400:
            facts.append(ProbeFact(row, "pass", f"{url}: {method} answered HTTP {status}"))
        elif status in (403, 405, 501):
            facts.append(ProbeFact(row, "fail", f"{url}: {method} was refused with HTTP {status}"))
        else:
            facts.append(ProbeFact(row, "pending", f"{url}: {method} answered HTTP {status}"))
    return [], facts


def write_methods(origin: str, service: HttpService) -> Outcome2:
    """Opt-in. Sent with an empty body to a random path that does not exist, so no real resource is addressed."""
    results: list[CheckResult] = []
    facts: list[ProbeFact] = []
    for row, method in ((37, "POST"), (38, "PUT"), (39, "DELETE")):
        url = f"{origin}/kavach-method-check-{random_token.token_hex(8)}"
        exchange = service.fetch(method, url, body=b"", follow_redirects=False)
        status = exchange.status
        if status is None:
            facts.append(ProbeFact(row, "pending", f"{origin}: {_no_answer(exchange)}"))
        elif status in (401, 403, 405, 501):
            facts.append(ProbeFact(row, "pass", f"{origin}: {method} refused with HTTP {status}"))
        elif 200 <= status < 300:
            message = f"{method} to a path that does not exist was answered with HTTP {status} instead of being refused"
            results.append(_finding("WEB-METHOD-002", origin, message, parameter=method, method=method))
            facts.append(ProbeFact(row, "fail", f"{origin}: {message}"))
        else:
            facts.append(ProbeFact(row, "pending", f"{origin}: {method} to a path that does not exist answered HTTP {status}, which does not show whether the method is blocked"))
    return results, facts


# ------------------------------------------------------------------ unknown Host (66, 67)


def unknown_host(origin: str, plain: HttpService, wrong_host: HttpService, host_name: str) -> Outcome2:
    row = 67 if origin.startswith("https://") else 66
    url = origin + "/"
    control = plain.fetch("GET", url, follow_redirects=False)
    if control.response is None:
        return [], [ProbeFact(row, "pending", f"{url}: the site did not answer a normal request, so the comparison was not made ({_no_answer(control)})")]
    probe = wrong_host.fetch("GET", url, follow_redirects=False)
    response = probe.response
    if response is None:
        if probe.error_kind in ("blocked", "policy"):
            return [], [ProbeFact(row, "pending", f"{url}: {_no_answer(probe)}")]
        return [], [ProbeFact(row, "pass", f"{url}: the connection was rejected for Host {host_name}")]
    status = response.status
    if status in (400, 403, 404, 410, 421, 444):
        return [], [ProbeFact(row, "pass", f"{url}: Host {host_name} was rejected with HTTP {status}")]
    if 200 <= status < 400:
        what = f"redirected to {(response.location or '?')[:200]}" if status >= 300 else f"served a page (HTTP {status})"
        message = f"a request for the unknown host name {host_name} was {what}; there is no rejecting default server"
        return [_finding("WEB-HOST-001", url, message)], [ProbeFact(row, "fail", f"{url}: {message}")]
    return [], [ProbeFact(row, "pending", f"{url}: Host {host_name} was answered with HTTP {status}")]


# ------------------------------------------------------------------ JavaScript (69, 32, 71, 73)

MAX_SCRIPTS = 40
MAX_MAP_REFERENCES = 40
#: provider-specific formats: a match in shipped JavaScript is very unlikely to be anything else
STRONG_SECRETS = frozenset({
    "CG-SEC-001", "CG-SEC-002", "CG-SEC-003", "CG-SEC-004", "CG-SEC-005",
    "CG-SEC-007", "CG-SEC-009", "CG-SEC-010", "CG-SEC-011",
})
_SPLIT = re.compile(r"(?<=[;{}])")
_MAX_LINE = 1400


@dataclass(frozen=True)
class Asset:
    url: str
    text: str
    truncated: bool = False
    source_map_header: str = ""
    inline: bool = False


def fetch_scripts(urls: Iterable[str], service: HttpService, policy: ScopePolicy, checkpoint: Checkpoint) -> tuple[list[Asset], list[str]]:
    """Download in-scope scripts. Returns (assets, reasons some scripts were not examined)."""
    assets: list[Asset] = []
    gaps: list[str] = []
    wanted = sorted({c for u in urls if (c := canonical_url(u))})
    external = {urlsplit(u).hostname or "?" for u in wanted if not policy.is_target_in_scope(u).allowed}
    if external:
        gaps.append(f"scripts from out-of-scope host(s) were not fetched: {', '.join(sorted(external)[:5])}")
    in_scope = [u for u in wanted if policy.is_target_in_scope(u).allowed]
    if len(in_scope) > MAX_SCRIPTS:
        gaps.append(f"only the first {MAX_SCRIPTS} of {len(in_scope)} scripts were examined")
    for url in in_scope[:MAX_SCRIPTS]:
        checkpoint()
        exchange = service.fetch("GET", url)
        response = exchange.response
        if response is None or not 200 <= response.status < 300:
            gaps.append(f"{url} could not be fetched")
            continue
        if response.truncated:
            gaps.append(f"{url} was too large to read completely")
        assets.append(Asset(
            url=exchange.final_url, text=response.body.decode("utf-8", "replace"), truncated=response.truncated,
            source_map_header=response.header("SourceMap") or response.header("X-SourceMap") or "",
        ))
    return assets, gaps


def _lines_for_scanning(text: str) -> str:
    """Minified code is one enormous line, and the secret matcher skips long lines. Break it up."""
    out: list[str] = []
    for line in text.splitlines():
        if len(line) <= _MAX_LINE:
            out.append(line)
            continue
        for piece in _SPLIT.split(line):
            # overlapping windows, so a key on a boundary is still seen whole
            out.extend(piece[i : i + _MAX_LINE] for i in range(0, max(len(piece), 1), _MAX_LINE - 300))
    return "\n".join(out)


def javascript_secrets(assets: list[Asset], gaps: list[str], checkpoint: Checkpoint) -> Outcome2:
    if not assets:
        return [], [ProbeFact(69, "pending", "; ".join(gaps[:5]) or "No script or HTML page was available to examine.")]
    strong: dict[tuple[str, str], None] = {}
    review: dict[tuple[str, str], None] = {}
    for asset in assets:
        checkpoint()
        sf = SourceFile(path="bundle.js", language="javascript", text=_lines_for_scanning(asset.text), size=len(asset.text))
        for pattern, _line, _value, _severity, _confidence, _masked in secret_rules.scan_text(sf):
            (strong if pattern.id in STRONG_SECRETS else review)[(asset.url, pattern.kind)] = None
    results = [_finding("WEB-JS-001", url, f"a value matching the format of a {kind} is served to every visitor (value withheld)", parameter=kind) for url, kind in strong]
    if strong:
        return results, [ProbeFact(69, "fail", "; ".join(f"{url}: {kind}" for url, kind in list(strong)[:6]))]
    if review:
        listed = "; ".join(f"{url}: possible {kind}" for url, kind in list(review)[:6])
        return [], [ProbeFact(69, "pending", f"{listed}. These patterns are often harmless in frontend code (or keys meant to be public): check them by hand.")]
    if gaps:
        return [], [ProbeFact(69, "pending", f"No secret found in {len(assets)} file(s), but coverage was incomplete: {'; '.join(gaps[:4])}")]
    return [], [ProbeFact(69, "pass", f"No credential pattern found in {len(assets)} script(s) and page(s)")]


_MAP_COMMENT = re.compile(r"(?://[#@]|/\*[#@])\s*sourceMappingURL=([^\s'\"*]+)")


def source_maps(assets: list[Asset], gaps: list[str], service: HttpService, policy: ScopePolicy, checkpoint: Checkpoint) -> Outcome2:
    """Only maps a script points to are requested; no path is guessed."""
    scripts = [a for a in assets if not a.inline]
    results: list[CheckResult] = []
    exposed: list[str] = []
    harmless: list[str] = []
    unknown: list[str] = []
    references: list[tuple[Asset, str]] = []
    for asset in scripts:
        found = _MAP_COMMENT.findall(asset.text)
        ref = asset.source_map_header or (found[-1] if found else "")
        if ref:
            references.append((asset, ref))
    for asset, ref in references[:MAX_MAP_REFERENCES]:
        checkpoint()
        if ref.startswith("data:"):
            message = f"{asset.url} embeds its source map inline"
            exposed.append(message)
            results.append(_finding("WEB-JS-002", asset.url, message))
            continue
        url = urljoin(asset.url, ref)
        if not policy.is_target_in_scope(url).allowed:
            unknown.append(f"{url} is out of scope and was not requested")
            continue
        exchange = service.fetch("GET", url)
        response = exchange.response
        if response is None:
            unknown.append(f"{url}: {_no_answer(exchange)}")
        elif response.status in (401, 403, 404, 410):
            harmless.append(f"{url}: HTTP {response.status}")
        elif not 200 <= response.status < 300 or response.truncated:
            unknown.append(f"{url}: HTTP {response.status}" + (", too large to read completely" if response.truncated else ""))
        else:
            try:
                data = json.loads(response.body)
            except (ValueError, RecursionError):
                harmless.append(f"{url}: not a source map")
                continue
            if not isinstance(data, dict) or "sources" not in data:
                harmless.append(f"{url}: not a source map")
            elif any(isinstance(c, str) and c.strip() for c in (data.get("sourcesContent") or [])):
                message = f"{url} is public and contains the original source code of {len(data['sources'])} file(s)"
                exposed.append(message)
                results.append(_finding("WEB-JS-002", url, message))
            else:
                harmless.append(f"{url}: public, but lists file names only (no source code)")
    if exposed:
        verdict = ("fail", "; ".join(exposed[:6]))
    elif unknown or gaps:
        verdict = ("pending", "; ".join((unknown + gaps)[:6]))
    elif not scripts:
        verdict = ("pending", "No script was found on the pages scanned.")
    elif harmless:
        verdict = ("pass", "; ".join(harmless[:6]))
    else:
        verdict = ("pass", f"None of the {len(scripts)} script(s) references a source map")
    return results, [ProbeFact(row, verdict[0], verdict[1]) for row in (32, 71)]  # type: ignore[arg-type]


_URL_LITERAL = re.compile(r"""["'`](https?://[^\s"'`<>\\]{3,300})""")
_LOCAL_HOST = re.compile(r"^(?:localhost|127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)")


def api_endpoints(assets: list[Asset]) -> Outcome2:
    bad: dict[str, None] = {}
    good: dict[str, None] = {}
    for asset in assets:
        for raw in _URL_LITERAL.findall(asset.text):
            try:
                parts = urlsplit(raw)
                host = (parts.hostname or "").lower()
            except ValueError:
                continue
            is_api = host.startswith(("api.", "api-")) or re.search(r"(?:^|/)(?:api|graphql)(?:/|$)", parts.path, re.I)
            if not is_api:
                continue
            shown = f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}{parts.path}"[:200]
            if parts.scheme == "http" or _LOCAL_HOST.match(host):
                bad[shown] = None
            else:
                good[shown] = None
    if bad:
        return [], [ProbeFact(73, "fail", "The frontend refers to an API over plain HTTP or on a local/private address: " + "; ".join(list(bad)[:6]))]
    if good:
        return [], [ProbeFact(73, "pass", "API address(es) found in the frontend, all HTTPS: " + "; ".join(list(good)[:6]) + ". Confirm they are the right environment.")]
    return [], [ProbeFact(73, "pending", "No absolute API address was found in the pages or scripts (the frontend may use relative paths). Verify in the browser's Network tab.")]


# ------------------------------------------------------------------ WAF (77)

_WAF_HEADERS: tuple[tuple[str, str, str], ...] = (
    ("cf-ray", "", "Cloudflare"), ("x-sucuri-id", "", "Sucuri"), ("x-iinfo", "", "Imperva"),
    ("x-cdn", "imperva", "Imperva"), ("server", "akamaighost", "Akamai"),
    ("x-azure-ref", "", "Azure Front Door"), ("x-amz-cf-id", "", "Amazon CloudFront"),
)
WAF_TEST_QUERY = "kavach_waf_check=%3Cscript%3Ealert(1)%3C%2Fscript%3E"


def waf(origin: str, service: HttpService, *, send_test_request: bool) -> Outcome2:
    url = origin + "/"
    control = service.fetch("GET", url, follow_redirects=False)
    response = control.response
    if response is None:
        return [], [ProbeFact(77, "pending", f"{url}: {_no_answer(control)}")]
    seen = sorted({name for header, needle, name in _WAF_HEADERS if (value := response.header(header)) is not None and needle in value.lower()})
    product = f"{', '.join(seen)} is in front of the site" if seen else "No known WAF or CDN header was seen"
    if not send_test_request:
        return [], [ProbeFact(77, "pending", f"{url}: {product}. That alone does not show that blocking rules are on. Enable the project's xss_reflection probe to send one attack-shaped test request, or confirm in the WAF console.")]
    probe = service.fetch("GET", f"{url}?{WAF_TEST_QUERY}", follow_redirects=False)
    if probe.status in (403, 406, 419, 429) and response.status < 400:
        return [], [ProbeFact(77, "pass", f"{url}: an attack-shaped test request was blocked with HTTP {probe.status} (a normal request got {response.status}). {product}.")]
    if probe.status is None:
        return [], [ProbeFact(77, "pending", f"{url}: {product}. The test request got no answer ({probe.error_kind}); it may have been dropped by a WAF.")]
    return [], [ProbeFact(77, "pending", f"{url}: {product}. An attack-shaped test request was not blocked (HTTP {probe.status}); a WAF may be absent or in monitor-only mode.")]


# ------------------------------------------------------------------ in the browser (23, 70)

_TOKEN_KEY = re.compile(r"(?i)token|jwt|secret|passw|api[_-]?key|auth|credential|session")
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{5,}")
_CONSOLE_SIGNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("a JSON Web Token", _JWT),
    ("a server file path", re.compile(r"(?:/(?:var|srv|home|usr|opt|etc)/[\w./-]+|[A-Za-z]:\\(?:Users|inetpub|www)\\)")),
    ("a private IP address", re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b")),
    ("a database error", re.compile(r"(?i)SQLSTATE\[|You have an error in your SQL syntax|ORA-\d{5}|PSQLException")),
    ("a credential", re.compile(r"(?i)\b(?:password|passwd|secret|api[_-]?key)\b\s*[:=]\s*\S{4,}")),
    *DEBUG_SIGNATURES,
)


def browser_fetch(service: HttpService) -> Fetch:
    def fetch(url: str) -> tuple[int, list[tuple[str, str]], bytes] | None:
        exchange: HttpExchange = service.fetch("GET", url)
        response = exchange.response
        if response is None or exchange.redirect_blocked is not None:
            return None
        return response.status, list(response.headers), response.body

    return fetch


def browser_checks(url: str, report: BrowserReport, *, authenticated: bool) -> Outcome2:
    if not report.ok:
        return [], [ProbeFact(row, "pending", report.reason) for row in (23, 70)]
    facts: list[ProbeFact] = []
    tokens = sorted({f"{area}[{key[:80]}]" for area, key, value in report.storage if value and (_TOKEN_KEY.search(key) or _JWT.search(value))})
    if tokens:
        facts.append(ProbeFact(23, "fail", f"{url}: token-like values are readable by scripts in {', '.join(tokens[:8])} (values withheld). Mark N/A if they are not secrets."))
    elif authenticated:
        facts.append(ProbeFact(23, "pass", f"{url}: no token-like key or value in localStorage or sessionStorage ({len(report.storage)} entries)"))
    else:
        facts.append(ProbeFact(23, "pending", f"{url}: nothing token-like is stored before signing in ({len(report.storage)} entries). Rerun with authenticated crawling, or check after logging in."))
    found = sorted({label for message in report.console for label, pattern in _CONSOLE_SIGNS if pattern.search(message)})
    if found:
        facts.append(ProbeFact(70, "fail", f"{url}: browser console output contains {', '.join(found)} (text withheld)"))
    else:
        facts.append(ProbeFact(70, "pass", f"{url}: the page loaded in a headless browser with {len(report.console)} console error(s)/warning(s), none showing tokens, paths, addresses or stack traces"))
    return [], facts
