"""Opt-in active checks (WEB-SQLI-001/002, WEB-XSS-001, WEB-REDIR-001).

Disabled by default -- `ScanPolicy.active_probes` (TBD-014, TBD-016, TBD-115). When a probe type is
enabled on a project, this sends a few bounded, read-only requests per parameter the passive crawl
already observed (never a fresh crawl, never a payload-fuzzing loop, never time-based or
data-extracting injection):

- query-string parameters of crawled pages, and the fields of crawled forms (GET forms always;
  POST forms only with `active_probes.form_post_probes`, because a POST may write data). Login
  forms and
  token-like hidden fields are never probed.
- SQLi error differential (WEB-SQLI-001): append a quote (then a double quote) to the original
value and look
  for a database error signature from the passive WEB-DBERR-001 catalog that the original
  response lacks.
- SQLi boolean differential (WEB-SQLI-002): an always-true and an always-false condition
appended to the
  original value; the true result must match the original response and repeat, the false one
  must differ.
  Reported as probable, never confirmed.
- XSS (WEB-XSS-001): a unique alphanumeric canary followed by `" ' < >`; the response is read
to see which
  HTML context each reflection lands in and whether the character that leaves that context
  survived. The
  probe contains no script.
- Open redirect (WEB-REDIR-001): a redirect-looking parameter is given an off-site `.invalid`
URL; a 3xx
  Location or meta refresh to it confirms. The redirect is observed, never followed.

Every request goes through the same `HttpService` (scope check per hop, budgets, pacing) the
rest of the
scanner uses, plus its own tighter `max_active_probe_requests_per_target` ceiling.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from difflib import SequenceMatcher
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from app.integrations.http_service import HttpExchange, HttpService
from app.models.common import Confidence
from app.scanners.webapp.checks import DB_ERRORS
from app.scanners.webapp.crawler import HTML_TYPES, FormRecord, PageRecord
from app.scanners.webapp.evidence import http_evidence
from app.scanners.webapp.rules import CheckResult, Outcome
from app.scanners.webapp.session import LOGOUT_URL
from app.scope.engine import ScopePolicy

SQLI_PROBE = "'"
SQLI_PROBES = ("'", '"')
XSS_MARKER_PREFIX = "kvx"
MAX_PARAMETERS_PER_PAGE = 10
MAX_FORMS = 25
REDIRECT_HOST = "kavach-probe.invalid"
REDIRECT_PROBE = f"https://{REDIRECT_HOST}/r"
REDIRECT_PROBE_SCHEMELESS = f"//{REDIRECT_HOST}/r"

_TOKEN_NAME = re.compile(
    r"(?i)csrf|xsrf|token|nonce|viewstate|eventvalidation|authenticity|captcha"
)
_SKIP_TYPES = frozenset(
    {"submit", "button", "image", "reset", "file", "password", "checkbox", "radio"}
)
_REDIRECT_NAME = re.compile(
    r"(?i)^(?:url|uri|u|next|redirect|redirect_?(?:to|url|uri)|return|return_?(?:to|url|path)|returnto|dest|destination|"
    r"goto|go|target|continue|callback|back|forward|rurl|link|out|checkout_?url|image_?url|site)$"
)


def _with_param(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != name]
    query.append((name, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


@dataclass(frozen=True)
class Target:
    """One parameter of one request the crawl already observed."""

    method: str  # GET | POST
    url: str  # GET: the URL without the parameters in `base`; POST: the form action
    name: str
    base: tuple[tuple[str, str], ...]  # every parameter with the value the page itself supplies
    subject: str  # the page the parameter was seen on

    @property
    def value(self) -> str:
        return next((v for k, v in self.base if k == self.name), "")

    @property
    def key(self) -> tuple[str, str, str]:
        parts = urlsplit(self.url)
        return (self.method, f"{parts.netloc}{parts.path}", self.name)


def _hash_id(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:8]


def _normalise(body: str) -> str:
    return re.sub(r"\s+", " ", body).strip()


def _similar(a: str, b: str) -> bool:
    a, b = _normalise(a), _normalise(b)
    if a == b:
        return True
    if abs(len(a) - len(b)) > max(16, len(a) // 200):
        return False
    return SequenceMatcher(None, a[:20_000], b[:20_000], autojunk=False).ratio() >= 0.995


def _different(a: str, b: str) -> bool:
    a, b = _normalise(a), _normalise(b)
    if a == b:
        return False
    if abs(len(a) - len(b)) > max(32, len(a) // 50):
        return True
    return SequenceMatcher(None, a[:20_000], b[:20_000], autojunk=False).ratio() < 0.97


def _html_context(body: str, index: int) -> str:
    """Where the character at `index` sits: text, comment, script, style, rcdata, or inside a tag
    (attr_dq, attr_sq, attr_unquoted, attr_name)."""
    head = body[:index]
    low = head.lower()
    for tag, name in (("<script", "script"), ("<style", "style")):
        start = low.rfind(tag)
        if start >= 0 and low.rfind(f"</{tag[1:]}") < start:
            open_end = head.find(">", start)
            if open_end >= 0:
                return name
    comment = head.rfind("<!--")
    if comment >= 0 and head.rfind("-->") < comment:
        return "comment"
    for tag in ("<textarea", "<title"):
        start = low.rfind(tag)
        if start >= 0 and low.rfind("</" + tag[1:]) < start and head.find(">", start) >= 0:
            return "rcdata"
    lt = head.rfind("<")
    if lt >= 0 and head.rfind(">") < lt:
        quote = ""
        for ch in head[lt:]:
            if quote:
                if ch == quote:
                    quote = ""
            elif ch in "\"'":
                quote = ch
        if quote == '"':
            return "attr_dq"
        if quote == "'":
            return "attr_sq"
        return "attr_unquoted" if head.rstrip().endswith("=") else "attr_name"
    return "text"


# (context, raw character that follows the canary) -> what that means
_BREAKOUTS: dict[tuple[str, str], tuple[str, Confidence]] = {
    ("text", "<"): ("angle bracket unencoded in HTML text", Confidence.CONFIRMED),
    ("rcdata", "<"): ("angle bracket unencoded inside <title>/<textarea>", Confidence.CONFIRMED),
    ("attr_dq", '"'): ("double quote unencoded in a double-quoted attribute", Confidence.CONFIRMED),
    ("attr_sq", "'"): ("single quote unencoded in a single-quoted attribute", Confidence.CONFIRMED),
    ("attr_unquoted", ">"): (
        "angle bracket unencoded in an unquoted attribute",
        Confidence.CONFIRMED,
    ),
    ("attr_name", ">"): ("angle bracket unencoded inside a tag", Confidence.CONFIRMED),
    ("script", '"'): ("double quote unencoded inside a script block", Confidence.PROBABLE),
    ("script", "'"): ("single quote unencoded inside a script block", Confidence.PROBABLE),
    ("script", "<"): ("angle bracket unencoded inside a script block", Confidence.PROBABLE),
}


def classify_reflections(body: str, canary: str) -> tuple[list[tuple[str, str]], int]:
    """Every (context, raw following character) pair for the canary in `body`, and the "
    "reflection count."""
    pairs: list[tuple[str, str]] = []
    count = 0
    start = 0
    while True:
        i = body.find(canary, start)
        if i < 0:
            break
        count += 1
        end = i + len(canary)
        nxt = body[end : end + 1]
        pairs.append((_html_context(body, i), nxt if nxt in "\"'<>" and nxt else ""))
        start = end
    return pairs, count


class ActiveChecks:
    def __init__(
        self,
        service: HttpService,
        policy: Callable[[], ScopePolicy],
        *,
        sqli_enabled: bool,
        xss_enabled: bool,
        max_requests: int,
        boolean_enabled: bool = False,
        redirect_enabled: bool = False,
        post_forms: bool = False,
        avoid_logout: bool = False,
    ) -> None:
        self.avoid_logout = avoid_logout
        self.service = service
        self.policy = policy
        self.sqli_enabled = sqli_enabled
        self.xss_enabled = xss_enabled
        self.boolean_enabled = boolean_enabled
        self.redirect_enabled = redirect_enabled
        self.post_forms = post_forms
        self.max_requests = max_requests
        self.results: list[CheckResult] = []
        self._sent = 0
        self._tested: set[tuple[str, tuple[str, str, str]]] = set()
        self._baselines: dict[
            tuple[str, str, tuple[tuple[str, str], ...]], tuple[HttpExchange, str] | None
        ] = {}

    # ------------------------------------------------------------------ targets

    def run(self, pages: list[PageRecord], forms: Iterable[FormRecord] = ()) -> None:
        if not (
            self.sqli_enabled or self.xss_enabled or self.boolean_enabled or self.redirect_enabled
        ):
            return
        for target in self._targets(pages, list(forms)):
            if self._sent >= self.max_requests:
                break
            if self.redirect_enabled:
                self._redirect(target)
            if self.xss_enabled and self._sent < self.max_requests:
                self._xss(target)
            if self.sqli_enabled and self._sent < self.max_requests:
                self._sqli(target)
            if self.boolean_enabled and self._sent < self.max_requests:
                self._sqli_boolean(target)

    def _is_logout(self, url: str) -> bool:
        """With a logged-in session, never send requests to a link that would end it."""
        return self.avoid_logout and bool(LOGOUT_URL.search(urlsplit(url).path))

    def _targets(self, pages: list[PageRecord], forms: list[FormRecord]) -> list[Target]:
        out: list[Target] = []
        for page in pages:
            if page.content_type not in HTML_TYPES or self._is_logout(page.url):
                continue
            query = tuple(parse_qsl(urlsplit(page.url).query, keep_blank_values=True))
            seen: set[str] = set()
            for name, _ in query:
                if name in seen or len(seen) >= MAX_PARAMETERS_PER_PAGE:
                    continue
                seen.add(name)
                parts = urlsplit(page.url)
                bare = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
                out.append(Target("GET", bare, name, query, page.url))
        for form in forms[:MAX_FORMS]:
            if (
                form.login_form
                or (form.method == "POST" and not self.post_forms)
                or form.method not in ("GET", "POST")
                or self._is_logout(form.action)
            ):
                continue
            base = tuple((f, form.values.get(f, "")) for f in form.fields)
            probed = [
                f
                for f in form.fields
                if form.types.get(f, "text") not in _SKIP_TYPES and not _TOKEN_NAME.search(f)
            ]
            for name in probed[:MAX_PARAMETERS_PER_PAGE]:
                out.append(Target(form.method, form.action, name, base, form.page))
        return out

    # ------------------------------------------------------------------ sending

    def _in_scope(self, url: str) -> bool:
        return self.policy().is_target_in_scope(url).allowed

    def _request(self, target: Target, value: str | None) -> HttpExchange | None:
        """One request with the target parameter set to `value` (None keeps the page's own value).
        Returns None when the budget is spent or the destination is out of scope."""
        params = [
            (k, (value if value is not None else v) if k == target.name else v)
            for k, v in target.base
        ]
        if target.method == "GET":
            parts = urlsplit(target.url)
            query = urlencode(params)
            url = urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))
            body: bytes | None = None
            headers: tuple[tuple[str, str], ...] = ()
        else:
            url = target.url
            body = urlencode(params).encode()
            headers = (("Content-Type", "application/x-www-form-urlencoded"),)
        if self._sent >= self.max_requests or not self._in_scope(url):
            return None
        self._sent += 1
        return self.service.fetch(
            target.method, url, headers=headers, body=body, follow_redirects=False
        )

    def _baseline(self, target: Target, base_value: str) -> tuple[HttpExchange, str] | None:
        key = (
            target.method,
            target.url,
            tuple((k, base_value if k == target.name else v) for k, v in target.base),
        )
        if key not in self._baselines:
            exchange = self._request(target, base_value)
            if exchange is None or exchange.response is None:
                self._baselines[key] = None
            else:
                self._baselines[key] = (exchange, _text(exchange))
        return self._baselines[key]

    def _once(self, kind: str, target: Target) -> bool:
        key = (kind, target.key)
        if key in self._tested:
            return False
        self._tested.add(key)
        return True

    def _error(self, rule: str, target: Target, exchange: HttpExchange) -> None:
        self.results.append(
            CheckResult(
                rule,
                Outcome.ERROR,
                target.subject,
                f"confirmation request failed: {exchange.error_kind} {exchange.error}"[:300],
                parameter=target.name,
                method=target.method,
            )
        )

    # ------------------------------------------------------------------ SQL injection

    def _sqli(self, target: Target) -> None:
        if not self._once("sqli", target):
            return
        base_value = target.value or "1"
        baseline = self._baseline(target, base_value)
        baseline_body = baseline[1] if baseline else ""
        for probe in SQLI_PROBES:
            exchange = self._request(target, base_value + probe)
            if exchange is None:
                return
            if exchange.response is None:
                self._error("WEB-SQLI-001", target, exchange)
                return
            body = _text(exchange)
            for label, pattern in DB_ERRORS:
                m = pattern.search(body)
                if m and not pattern.search(baseline_body):
                    self.results.append(
                        CheckResult(
                            "WEB-SQLI-001",
                            Outcome.FINDING,
                            target.subject,
                            f"{label} error signature appeared after appending {probe!r} to "
                            f"parameter {target.name} ({target.method}); it is absent from the "
                            "unmodified response",
                            parameter=target.name,
                            method=target.method,
                            status=exchange.response.status,
                            evidence=http_evidence(exchange, body_match=m.group(0)),
                        )
                    )
                    return
        self.results.append(
            CheckResult(
                "WEB-SQLI-001",
                Outcome.PASS,
                target.subject,
                f"no database error signature after quote probes on parameter {target.name}",
                parameter=target.name,
                method=target.method,
            )
        )

    def _sqli_boolean(self, target: Target) -> None:
        if not self._once("sqli_boolean", target):
            return
        base_value = target.value or "1"
        baseline = self._baseline(target, base_value)
        if baseline is None:
            return
        numeric = base_value.isdigit()
        true_v = base_value + (" AND 1=1" if numeric else "' AND '1'='1")
        false_v = base_value + (" AND 1=2" if numeric else "' AND '1'='2")
        true_x = self._request(target, true_v)
        false_x = self._request(target, false_v) if true_x is not None else None
        if true_x is None or false_x is None:
            return
        if true_x.response is None or false_x.response is None:
            self._error("WEB-SQLI-002", target, true_x if true_x.response is None else false_x)
            return
        base_x, base_body = baseline
        true_body, false_body = _text(true_x), _text(false_x)
        same_status = true_x.response.status == base_x.response.status if base_x.response else False
        if not (
            same_status and _similar(base_body, true_body) and _different(base_body, false_body)
        ):
            self.results.append(
                CheckResult(
                    "WEB-SQLI-002",
                    Outcome.PASS,
                    target.subject,
                    f"no true/false response differential on parameter {target.name}",
                    parameter=target.name,
                    method=target.method,
                )
            )
            return
        again = self._request(target, true_v)  # the true result must repeat
        if again is None or again.response is None or not _similar(true_body, _text(again)):
            self.results.append(
                CheckResult(
                    "WEB-SQLI-002",
                    Outcome.OBSERVATION,
                    target.subject,
                    f"the response to parameter {target.name} changed between requests, so a "
                    "differential "
                    "could not be attributed to the injected condition",
                    parameter=target.name,
                    method=target.method,
                )
            )
            return
        self.results.append(
            CheckResult(
                "WEB-SQLI-002",
                Outcome.FINDING,
                target.subject,
                f"parameter {target.name} ({target.method}): {true_v!r} returned the original "
                f"response "
                f"(twice) while {false_v!r} changed it",
                parameter=target.name,
                method=target.method,
                status=false_x.response.status,
                evidence=http_evidence(false_x),
            )
        )

    # ------------------------------------------------------------------ XSS

    def _xss(self, target: Target) -> None:
        if not self._once("xss", target):
            return
        canary = f"{XSS_MARKER_PREFIX}{_hash_id(target.url, target.name)}"
        probe = f"{canary}\"{canary}'{canary}<{canary}>"
        exchange = self._request(target, probe)
        if exchange is None:
            return
        if exchange.response is None:
            self._error("WEB-XSS-001", target, exchange)
            return
        ctype = next(
            (v for k, v in exchange.response.headers if k.lower() == "content-type"), ""
        ).lower()
        body = _text(exchange)
        if ctype and "html" not in ctype:
            self.results.append(
                self._xss_pass(
                    target, "the response is not HTML, so a reflection is not script-injectable"
                )
            )
            return
        pairs, count = classify_reflections(body, canary)
        if not count:
            self.results.append(self._xss_pass(target, "the probe was not reflected"))
            return
        hits = [(p, _BREAKOUTS[p]) for p in pairs if p in _BREAKOUTS]
        if not hits:
            contexts = ", ".join(sorted({c for c, _ in pairs}))
            self.results.append(
                self._xss_pass(
                    target,
                    f"reflected {count} time(s) in {contexts}, with the breakout characters "
                    "encoded",
                )
            )
            return
        (context, char), (meaning, confidence) = max(
            hits, key=lambda h: h[1][1] == Confidence.CONFIRMED
        )
        self.results.append(
            CheckResult(
                "WEB-XSS-001",
                Outcome.FINDING,
                target.subject,
                f"parameter {target.name} ({target.method}) is reflected in {context}: {meaning} "
                f"(character {char!r} came back raw)",
                parameter=target.name,
                method=target.method,
                status=exchange.response.status,
                confidence=confidence,
                evidence=http_evidence(exchange, body_match=canary + char),
            )
        )

    def _xss_pass(self, target: Target, why: str) -> CheckResult:
        return CheckResult(
            "WEB-XSS-001",
            Outcome.PASS,
            target.subject,
            f"parameter {target.name} ({target.method}): {why}",
            parameter=target.name,
            method=target.method,
        )

    # ------------------------------------------------------------------ open redirect

    def _redirect(self, target: Target) -> None:
        looks_like_redirect = bool(_REDIRECT_NAME.match(target.name)) or bool(
            re.match(r"(?i)(?:https?:)?//|/[^/\s]", target.value)
        )
        if not looks_like_redirect or not self._once("redirect", target):
            return
        probes = [REDIRECT_PROBE]
        if _REDIRECT_NAME.match(target.name):
            probes.append(REDIRECT_PROBE_SCHEMELESS)
        for probe in probes:
            exchange = self._request(target, probe)
            if exchange is None:
                return
            if exchange.response is None:
                self._error("WEB-REDIR-001", target, exchange)
                return
            via = _redirects_to_probe(exchange, target)
            if via:
                self.results.append(
                    CheckResult(
                        "WEB-REDIR-001",
                        Outcome.FINDING,
                        target.subject,
                        f"parameter {target.name} ({target.method}) sent the client to the "
                        "off-site URL "
                        f"{probe!r} through {via}",
                        parameter=target.name,
                        method=target.method,
                        status=exchange.response.status,
                        evidence=http_evidence(exchange, body_match=REDIRECT_HOST),
                    )
                )
                return
        self.results.append(
            CheckResult(
                "WEB-REDIR-001",
                Outcome.PASS,
                target.subject,
                f"parameter {target.name} did not redirect to an off-site URL",
                parameter=target.name,
                method=target.method,
            )
        )


def _text(exchange: HttpExchange) -> str:
    response = exchange.response
    return (
        response.body.decode("utf-8", "replace") if response is not None and response.body else ""
    )


def _redirects_to_probe(exchange: HttpExchange, target: Target) -> str:
    response = exchange.response
    if response is None:
        return ""
    if 300 <= response.status < 400:
        location = next((v for k, v in response.headers if k.lower() == "location"), "")
        if location and urlsplit(urljoin(exchange.url, location)).hostname == REDIRECT_HOST:
            return f"a {response.status} Location header"
    refresh = re.search(
        r"""(?is)<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["'][^"']*url\s*=\s*([^"'>\s]+)""",
        _text(exchange),
    )
    if refresh and urlsplit(urljoin(exchange.url, refresh.group(1))).hostname == REDIRECT_HOST:
        return "a meta refresh"
    return ""
