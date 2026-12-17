# ruff: noqa: E501 - checklist wording and tables read better unwrapped
"""Turn one web scan's results into the 82-row checklist.

The rule throughout: a row is `pass` only when the check ran and saw the control in place.
A check that was skipped, errored, had nothing to look at or does not exist yet is
`pending` with the reason. With several targets, the worst answer wins.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urljoin, urlsplit

from app.integrations.http_service import HttpExchange
from app.scanners.webapp.checklist.items import ALL_ITEMS, SECTIONS
from app.scanners.webapp.checklist.probes import ProbeFact
from app.scanners.webapp.checklist.urlchecks import Asset
from app.scanners.webapp.checks import SESSION_COOKIE
from app.scanners.webapp.crawler import HTML_TYPES, PageRecord
from app.scanners.webapp.html import HtmlInfo
from app.scanners.webapp.rules import CheckResult, Outcome

PASS, FAIL, NA, PENDING = "pass", "fail", "na", "pending"
Verdict = tuple[str, str]

MAX_RESPONSES = 1000
MAX_DETAILS = 6
MAX_COOKIES = 500
MAX_HTML_ASSETS = 30
SESSION_COOKIE_MAX = timedelta(days=30)
COOKIE_MAX = timedelta(days=400)  # the lifetime cap browsers themselves apply
HSTS_YEAR = 31536000
STRICT_REFERRER = frozenset(
    {"strict-origin-when-cross-origin", "strict-origin", "same-origin", "no-referrer"}
)
KNOWN_REFERRER = STRICT_REFERRER | {
    "origin", "origin-when-cross-origin", "no-referrer-when-downgrade", "unsafe-url",
}


@dataclass(frozen=True)
class ResponseFact:
    url: str
    status: int
    html: bool
    password_form: bool
    sets_cookie: bool
    referrer_policy: str | None
    permissions_policy: str | None
    hsts: str | None
    xss_protection: str | None
    frame_options: str | None
    cache_control: str | None
    pragma: str | None = None
    expires: str | None = None


@dataclass(frozen=True)
class CookieFact:
    """A Set-Cookie header without its value."""

    url: str
    name: str
    domain: str
    max_age: str | None
    expires: str | None


def parse_cookie(url: str, raw: str) -> CookieFact:
    attrs: dict[str, str] = {}
    for part in raw.split(";")[1:]:
        key, _, value = part.strip().partition("=")
        attrs[key.lower()] = value.strip()
    return CookieFact(
        url=url,
        name=raw.split("=", 1)[0].strip()[:100],
        domain=attrs.get("domain", "").lstrip(".").lower(),
        max_age=attrs.get("max-age"),
        expires=attrs.get("expires"),
    )


@dataclass
class Observations:
    """Header values the checklist needs from pages the crawler already fetched."""

    responses: list[ResponseFact] = field(default_factory=list)
    cookies: list[CookieFact] = field(default_factory=list)
    script_urls: set[str] = field(default_factory=set)
    html_assets: list[Asset] = field(default_factory=list)  # in memory only, for inline scripts

    def observe(self, page: PageRecord, exchange: HttpExchange, info: HtmlInfo | None) -> None:
        response = exchange.response
        if response is None or len(self.responses) >= MAX_RESPONSES:
            return
        h = response.header
        url = exchange.final_url
        for raw in response.header_all("Set-Cookie"):
            if len(self.cookies) < MAX_COOKIES:
                self.cookies.append(parse_cookie(url, raw))
        if info is not None:
            base = urljoin(url, info.base_href) if info.base_href else url
            for tag in info.resource_tags:
                if tag.tag == "script":
                    self.script_urls.add(urljoin(base, tag.src))
            if len(self.html_assets) < MAX_HTML_ASSETS:
                text = response.body.decode("utf-8", "replace")
                self.html_assets.append(Asset(url=url, text=text, inline=True))
        self.responses.append(
            ResponseFact(
                url=exchange.final_url,
                status=response.status,
                html=page.content_type in HTML_TYPES,
                password_form=bool(info and any(f.has_password for f in info.forms)),
                sets_cookie=bool(response.header_all("Set-Cookie")),
                referrer_policy=h("Referrer-Policy"),
                permissions_policy=h("Permissions-Policy"),
                hsts=h("Strict-Transport-Security"),
                xss_protection=h("X-XSS-Protection"),
                frame_options=h("X-Frame-Options"),
                cache_control=h("Cache-Control"),
                pragma=h("Pragma"),
                expires=h("Expires"),
            )
        )


def _join(lines: Iterable[str]) -> str:
    unique = list(dict.fromkeys(lines))
    more = len(unique) - MAX_DETAILS
    return "; ".join(unique[:MAX_DETAILS]) + (f"; and {more} more" if more > 0 else "")


def _from_rules(
    results: list[CheckResult],
    rules: set[str],
    *,
    nothing: str = "No response was available to check this.",
    where: Callable[[CheckResult], bool] = lambda _r: True,
) -> Verdict:
    mine = [r for r in results if r.rule_id in rules and where(r)]
    failed = [r for r in mine if r.outcome == Outcome.FINDING]
    if failed:
        return FAIL, _join(f"{r.subject}: {r.rationale}" for r in failed)
    errors = [r for r in mine if r.outcome == Outcome.ERROR]
    if errors:
        return PENDING, _join(f"{r.subject}: {r.rationale}" for r in errors)
    passed = [r for r in mine if r.outcome == Outcome.PASS]
    if passed:
        return PASS, _join(f"{r.subject}: {r.rationale}" for r in passed)
    skipped = [r.rationale for r in mine if r.outcome == Outcome.SKIPPED]
    return PENDING, _join(skipped) or nothing


def _from_facts(facts: list[ProbeFact], row: int) -> Verdict:
    mine = [f for f in facts if f.row == row]
    if not mine:
        return PENDING, "The probe for this check did not run."
    for status in (FAIL, PENDING):
        hits = [f.detail for f in mine if f.status == status]
        if hits:
            return status, _join(hits)
    return PASS, _join(f.detail for f in mine)


def _from_pages(
    pages: list[ResponseFact], judge: Callable[[ResponseFact], str], ok: str, nothing: str
) -> Verdict:
    """`judge` returns the problem with a response, or '' when it is fine."""
    if not pages:
        return PENDING, nothing
    problems = [f"{p.url}: {why}" for p in pages if (why := judge(p))]
    if problems:
        return FAIL, _join(problems)
    return PASS, f"{ok} ({len(pages)} response(s) checked)"


def _referrer(p: ResponseFact) -> str:
    tokens = [t.strip().lower() for t in (p.referrer_policy or "").split(",")]
    known = [t for t in tokens if t in KNOWN_REFERRER]  # browsers use the last one they know
    if not known:
        return "Referrer-Policy is missing" if not p.referrer_policy else f"Referrer-Policy is {p.referrer_policy[:100]}"
    return "" if known[-1] in STRICT_REFERRER else f"Referrer-Policy is {known[-1]}"


def _permissions(p: ResponseFact) -> str:
    value = (p.permissions_policy or "").lower()
    if not value:
        return "Permissions-Policy is missing"
    open_features = []
    for feature in ("camera", "microphone", "geolocation"):
        m = re.search(rf"(?:^|,)\s*{feature}\s*=\s*(\([^)]*\)|[^,]*)", value)
        if m is None or "*" in m.group(1):
            open_features.append(feature)
    return f"not restricted: {', '.join(open_features)}" if open_features else ""


def _hsts(p: ResponseFact) -> str:
    if not p.hsts:
        return "Strict-Transport-Security is missing"
    m = re.search(r"max-age\s*=\s*\"?(\d+)", p.hsts, re.I)
    age = int(m.group(1)) if m else 0
    return "" if age >= HSTS_YEAR else f"max-age is {age}, below {HSTS_YEAR}"


def _xss_header(p: ResponseFact) -> str:
    value = (p.xss_protection or "").strip()
    return f"X-XSS-Protection is {value[:60]}" if value and not value.startswith("0") else ""


def _not_cached(p: ResponseFact) -> str:
    value = (p.cache_control or "").lower()
    if "no-store" in value or "no-cache" in value:
        return ""
    return f"Cache-Control is {value[:100] or 'missing'}"


def _pragma(p: ResponseFact) -> str:
    value = (p.pragma or "").lower()
    return "" if "no-cache" in value else f"Pragma is {value[:100] or 'missing'}"


def _expires(p: ResponseFact, now: datetime) -> str:
    if p.expires is None:
        return "Expires is missing"
    value = p.expires.strip()
    if value in ("0", "-1"):
        return ""
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return ""  # browsers treat an invalid date as already expired
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return "" if when <= now + timedelta(minutes=1) else f"Expires is {value[:100]}"


def _lifetime(cookie: CookieFact, now: datetime) -> timedelta | None:
    """How long the browser keeps the cookie; None for a session cookie."""
    if cookie.max_age is not None and re.fullmatch(r"-?\d{1,12}", cookie.max_age):
        return timedelta(seconds=int(cookie.max_age))
    if cookie.expires:
        try:
            when = parsedate_to_datetime(cookie.expires)
        except (TypeError, ValueError):
            return None
        return (when if when.tzinfo else when.replace(tzinfo=UTC)) - now
    return None


def _cookie_rows(cookies: list[CookieFact], now: datetime) -> dict[int, Verdict]:
    live = [c for c in cookies if (life := _lifetime(c, now)) is None or life > timedelta(0)]
    if not live:
        why = "No cookie was set on the pages scanned. If the site sets cookies at login, rerun with authenticated crawling."
        return {21: (PENDING, why), 22: (PENDING, why)}
    too_long, too_wide = [], []
    for c in live:
        life = _lifetime(c, now)
        limit = SESSION_COOKIE_MAX if SESSION_COOKIE.search(c.name) else COOKIE_MAX
        if life is not None and life > limit + timedelta(hours=1):
            too_long.append(f"{c.name} is kept for {life.days} days (limit used: {limit.days})")
        host = (urlsplit(c.url).hostname or "").lower()
        if c.domain and c.domain != host:
            too_wide.append(f"{c.name} is shared with all of {c.domain} (set by {host})")
    names = _join(c.name for c in live)
    return {
        21: (FAIL, _join(too_long)) if too_long else (PASS, f"Expiry is reasonable for: {names}"),
        22: (FAIL, _join(too_wide)) if too_wide else (PASS, f"Not shared with a parent domain: {names}"),
    }


def _certificate(results: list[CheckResult]) -> dict[int, Verdict]:
    verdict = _from_rules(results, {"WEB-TLS-003"}, nothing="No HTTPS endpoint was examined.")
    if verdict[0] != FAIL:
        return {1: verdict, 2: verdict, 3: verdict}
    text = verdict[1].lower()
    unknown = (PENDING, f"Could not be judged because verification failed first: {verdict[1]}")
    expired = "expired" in text or "not yet valid" in text
    mismatch = "hostname mismatch" in text or "not valid for" in text or "doesn't match" in text
    return {
        1: verdict,
        2: verdict if expired else unknown,
        3: verdict if mismatch else unknown,
    }


def _tls_versions(results: list[CheckResult]) -> dict[int, Verdict]:
    reports = [
        (r.subject, r.data["protocols"])
        for r in results
        if r.rule_id == "WEB-TLS-006" and "protocols" in r.data
    ]
    if not reports:
        why = _from_rules(results, {"WEB-TLS-006"}, nothing="No HTTPS origin was probed.")[1]
        return {row: (PENDING, why) for row in (6, 7, 8)}
    out: dict[int, Verdict] = {}
    for row, version in ((6, "TLS 1.2"), (7, "TLS 1.3")):
        off = [o for o, p in reports if p.get(version) is False]
        untested = [o for o, p in reports if version not in p]
        if off:
            out[row] = FAIL, f"{version} is not offered by {_join(off)}"
        elif untested:
            out[row] = PENDING, f"{version} could not be tested against {_join(untested)}"
        else:
            out[row] = PASS, f"{version} is offered by {_join(o for o, _ in reports)}"
    legacy = ("TLS 1.0", "TLS 1.1")
    offered = [f"{o} accepts {v}" for o, p in reports for v in legacy if p.get(v)]
    untested = [f"{v} against {o}" for o, p in reports for v in legacy if v not in p]
    if offered:
        out[8] = FAIL, _join(offered)
    elif untested:  # "could not try it" is not "it is disabled"
        out[8] = PENDING, f"This machine could not test {_join(untested)}. Verify with SSL Labs."
    else:
        out[8] = PASS, "TLS 1.0 and TLS 1.1 were both refused"
    return out


def _sqli(results: list[CheckResult]) -> Verdict:
    rules = {"WEB-SQLI-001", "WEB-SQLI-002"}
    status, detail = _from_rules(results, rules | {"WEB-DBERR-001"})
    if status == FAIL:
        return status, detail
    tested = [r for r in results if r.rule_id in rules and r.outcome == Outcome.PASS]
    if not tested:
        return PENDING, (
            "No injection test ran. Enable active_probes.sqli_error_differential in the "
            "project's scan policy (and make sure the crawl reaches pages with parameters)."
        )
    status, detail = _from_rules(results, rules)
    if status == PASS:
        return PASS, f"No injection indicated by {len(tested)} bounded probe(s) on crawled parameters. This is not an exhaustive test."
    return status, detail


def _ports(snapshot: dict[str, Any] | None, hosts: set[str]) -> Verdict:
    entries = {
        host: data
        for host, data in ((snapshot or {}).get("hosts") or {}).items()
        if host in hosts and isinstance(data, dict) and data.get("tested_ports")
    }
    if not entries:
        return PENDING, "No completed Attack Surface Mapper scan of this host in the project. Run one, then rerun the checklist."
    open_ports: dict[str, list[int]] = {}
    for host, data in entries.items():
        ports = set()
        for p in data.get("open_ports") or []:
            raw = p.get("port") if isinstance(p, dict) else p
            if str(raw).isdigit():
                ports.add(int(str(raw)))
        open_ports[host] = sorted(ports)
    when = str((snapshot or {}).get("taken_at", ""))[:10]
    listed = "; ".join(
        f"{h}: open {', '.join(map(str, p)) or 'none'} of {len(entries[h]['tested_ports'])} tested"
        for h, p in open_ports.items()
    )
    extra = {p for ports in open_ports.values() for p in ports} - {80, 443}
    if extra:
        return PENDING, f"{listed} (port scan of {when}). Confirm that each open port is required."
    if all(len(entries[h]["tested_ports"]) < 10 for h in entries):
        return PENDING, f"{listed} (port scan of {when}). Too few ports were tested to conclude anything."
    return PASS, f"{listed} (port scan of {when})"


def build_checklist(
    *,
    results: list[CheckResult],
    observations: Observations,
    facts: list[ProbeFact],
    hosts: set[str],
    targets: list[str],
    port_snapshot: dict[str, Any] | None,
    stopped: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    pages = observations.responses
    html = [p for p in pages if p.html and 200 <= p.status < 300]
    https = [p for p in pages if p.url.startswith("https://") and p.status < 400]
    no_html = "No HTML page was fetched successfully."
    at = now or datetime.now(UTC)
    v: dict[int, Verdict] = {}
    v.update(_certificate(results))
    v.update(_cookie_rows(observations.cookies, at))
    v[9] = _from_rules(results, {"WEB-TLS-007"}, nothing="No HTTPS origin was probed.")
    v.update(_tls_versions(results))
    v[4] = _from_rules(results, {"WEB-TLS-001"})
    v[5] = _from_rules(results, {"WEB-TLS-002"})
    v[10] = _from_rules(results, {"WEB-HDR-003"})
    v[11] = _from_rules(results, {"WEB-HDR-004"})
    if v[11][0] == PASS:
        values = sorted({p.frame_options.upper() for p in html if p.frame_options})
        v[11] = PASS, (f"X-Frame-Options: {', '.join(values)}" if values else "Framing is restricted by CSP frame-ancestors")
    v[12] = _from_pages(html, _referrer, "A strict Referrer-Policy is set", no_html)
    v[13] = _from_pages(html, _permissions, "Camera, microphone and geolocation are restricted", no_html)
    v[14] = _from_pages(https, _hsts, f"HSTS max-age is at least {HSTS_YEAR}", "No HTTPS response was fetched.")
    v[15] = _from_rules(results, {"WEB-HDR-002"})
    v[16] = _from_pages(pages, _xss_header, "X-XSS-Protection is absent or 0", "No response was fetched.")
    v[17] = _from_rules(results, {"WEB-INFO-001"})
    no_cookie = "No cookie was set on the pages scanned. If the site sets cookies at login, rerun with authenticated crawling."
    v[18] = _from_rules(results, {"WEB-COOKIE-001"}, nothing=no_cookie)
    v[19] = _from_rules(results, {"WEB-COOKIE-002"}, nothing="No session-like cookie was set on the pages scanned. If the site sets one at login, rerun with authenticated crawling.")
    v[20] = _from_rules(results, {"WEB-COOKIE-003"}, nothing=no_cookie)
    for row in (23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 50, 51, 54, 55, 57, 62, 64, 65, 66, 67, 69, 70, 71, 73, 74, 77):
        v[row] = _from_facts(facts, row)
    v[33] = _from_rules(results, {"WEB-INFO-004"})

    cors = [r for r in results if r.rule_id == "WEB-CORS-001" and r.parameter != "preflight"]
    wildcard = [r for r in cors if r.outcome == Outcome.OBSERVATION]
    v[52] = _from_rules(cors, {"WEB-CORS-001"}, nothing="The CORS check did not run.")
    if wildcard and v[52][0] != FAIL:
        v[52] = FAIL, _join(f"{r.subject}: any origin is allowed (Access-Control-Allow-Origin: *). Mark N/A if this is intentionally public." for r in wildcard)
    with_credentials = [
        r for r in cors if r.outcome == Outcome.FINDING and "with Allow-Credentials: true" in r.rationale
    ]
    if with_credentials:
        v[53] = FAIL, _join(f"{r.subject}: {r.rationale}" for r in with_credentials)
    elif any(r.outcome in (Outcome.PASS, Outcome.FINDING, Outcome.OBSERVATION) for r in cors):
        v[53] = PASS, "Credentials are not allowed for a wildcard or untrusted origin"
    else:
        v[53] = v[52]

    v[56] = _sqli(results)
    sensitive = [p for p in pages if 200 <= p.status < 300 and (p.sets_cookie or p.password_form)]
    v[58] = _from_pages(sensitive, _not_cached, "Sensitive-looking responses send no-store or no-cache", "No sensitive-looking response (login form or cookie) was seen. Rerun with authenticated crawling to check API responses.")
    none_seen = "No sensitive-looking response (login form or cookie) was seen. Rerun with authenticated crawling."
    v[59] = _from_pages(sensitive, _pragma, "Sensitive-looking responses send Pragma: no-cache", none_seen)
    v[60] = _from_pages(sensitive, lambda p: _expires(p, at), "Sensitive-looking responses are already expired", none_seen)
    login = [p for p in html if p.password_form]
    v[61] = _from_pages(login, _not_cached, "Login pages are not cacheable", "No login page was reached by the crawl.")

    if https:
        v[68] = _from_rules(results, {"WEB-MIXED-001"})
    elif pages:
        v[68] = NA, "No page was served over HTTPS, so mixed content does not apply (see row 4)."
    else:
        v[68] = PENDING, "No response was fetched."
    errors = _from_rules(results, {"WEB-INFO-002", "WEB-DBERR-001"})
    not_found = [f.detail for f in facts if f.row == 72 and f.status == FAIL]
    if not_found:
        errors = FAIL, _join(([errors[1]] if errors[0] == FAIL else []) + not_found)
    v[72] = errors
    v[76] = _ports(port_snapshot, hosts)

    counts: Counter[str] = Counter()
    sections = []
    for section in SECTIONS:
        rows = []
        for item in section.items:
            if item.pending:
                status, detail = PENDING, item.pending
            else:
                status, detail = v.get(item.no, (PENDING, "This check did not run."))
            counts[status] += 1
            rows.append({"no": item.no, "name": item.name, "expected": item.expected, "status": status, "detail": detail})
        sections.append({"title": section.title, "rows": rows})
    return {
        "schema_version": 1,
        "generated_at": (now or datetime.now(UTC)).isoformat(),
        "targets": targets,
        "stopped_early": stopped,
        # A list, not a dict: a key named "pass" would be treated as secret by the redactor.
        "counts": [{"status": s, "count": counts[s]} for s in (PASS, FAIL, NA, PENDING)],
        "total": len(ALL_ITEMS),
        "sections": sections,
    }
