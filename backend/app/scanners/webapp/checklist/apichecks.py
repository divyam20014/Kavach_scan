# ruff: noqa: E501 - check messages read better unwrapped
"""Checklist checks against API endpoints the operator names (TBD-120).

No endpoint or record ID is guessed: every URL requested here was typed into the scan's
options. Only GET and OPTIONS are sent. The same URL is read as up to three callers -- nobody,
user A (owns the records / has the privileged role) and user B (an ordinary second user) --
and the answers are compared.

Credentials come from environment aliases holding one header line, e.g.
`Authorization: Bearer ...` or `Cookie: session=...`. Response bodies are compared in memory
and never appear in a result, a fact or evidence.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.integrations.http_service import HttpExchange, HttpService
from app.scanners.webapp.checklist.probes import ProbeFact, _looks_html, _no_answer
from app.scanners.webapp.checks import DEBUG_SIGNATURES
from app.scanners.webapp.rules import CheckResult, EvidenceDraft, Outcome

MAX_URLS = 20
MAX_FUZZED_PARAMETERS = 3
#: malformed but inert: wrong type, empty, out of range, too long. No injection syntax (TBD-049).
INVALID_VALUES: tuple[tuple[str, str], ...] = (
    ("text instead of a value", "kavach-invalid"),
    ("an empty value", ""),
    ("a 40-digit number", "9" * 40),
    ("a 1500-character value", "A" * 1500),
)

URL_PARAMETERS = (
    "checklist_api_urls",
    "checklist_private_urls",
    "checklist_admin_urls",
    "checklist_user_b_url",
)
REF_PARAMETERS = ("checklist_user_a_ref", "checklist_user_b_ref")
METHODS_PARAMETER = "checklist_api_methods"
_KNOWN_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})
_REF = re.compile(r"^env:[A-Z][A-Z0-9_]{1,127}$")
_HEADER_LINE = re.compile(r"^([!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}):[ \t]*([^\r\n\x00]+)$")

Headers = tuple[tuple[str, str], ...]
ServiceFactory = Callable[[Headers], HttpService]
Outcome2 = tuple[list[CheckResult], list[ProbeFact]]


def urls_in(value: Any) -> list[str]:
    return list(dict.fromkeys(str(value or "").split()))


def methods_in(value: Any) -> list[tuple[frozenset[str], str]]:
    """Parse lines of `GET,POST https://host/path`. Raises ValueError with a readable message."""
    out: list[tuple[frozenset[str], str]] = []
    for line in str(value or "").splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 2:
            raise ValueError(f"write each line as METHODS URL, e.g. GET,POST https://api.example.com/users (got {line.strip()!r})")
        methods = frozenset(m.upper() for m in parts[0].split(",") if m)
        if not methods or methods - _KNOWN_METHODS:
            raise ValueError(f"unknown HTTP method in {parts[0]!r}")
        out.append((methods, parts[1]))
    return out


def _url_problem(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return "is not a valid URL"
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return "must be a full http(s) URL"
    if parts.username or parts.password:
        return "must not contain a username or password"
    return ""


def parameter_problems(params: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    for name in URL_PARAMETERS:
        value = params.get(name)
        if not isinstance(value, str):
            continue
        urls = urls_in(value)
        if len(urls) > MAX_URLS:
            errors.append(f"{name}: at most {MAX_URLS} URLs")
        for url in urls[:MAX_URLS]:
            if problem := _url_problem(url):
                errors.append(f"{name}: each entry {problem}")
                break
    methods = params.get(METHODS_PARAMETER)
    if isinstance(methods, str):
        try:
            entries = methods_in(methods)
        except ValueError as exc:
            errors.append(f"{METHODS_PARAMETER}: {exc}")
        else:
            if len(entries) > MAX_URLS:
                errors.append(f"{METHODS_PARAMETER}: at most {MAX_URLS} lines")
            if any(_url_problem(url) for _m, url in entries):
                errors.append(f"{METHODS_PARAMETER}: each line needs a full http(s) URL without credentials")
    for name in REF_PARAMETERS:
        value = params.get(name)
        # deliberately not echoed back: someone may have pasted the token itself
        if isinstance(value, str) and value and not _REF.fullmatch(value):
            errors.append(f"{name} must look like env:NAME (uppercase); put the header itself in that environment variable")
    return errors


@dataclass(frozen=True)
class User:
    headers: Headers = ()
    problem: str = ""  # why this user cannot be used


def resolve_user(label: str, ref: Any, environ: Mapping[str, str]) -> User:
    if not ref:
        return User(problem=f"No login was given for user {label}.")
    value = environ.get(str(ref)[4:], "").strip()
    if not value:
        return User(problem=f"The environment variable for user {label} ({ref}) is not set where the app is running.")
    match = _HEADER_LINE.fullmatch(value)
    if not match:
        return User(problem=f"The environment variable for user {label} ({ref}) must hold one header line, e.g. 'Authorization: Bearer ...'.")
    return User(headers=((match[1], match[2]),))


def _shown(url: str) -> str:
    """The URL without its query string, which may carry tokens or personal data."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def _get(service: HttpService, url: str) -> HttpExchange:
    return service.fetch("GET", url, follow_redirects=False)


def _finding(rule: str, url: str, message: str, *, parameter: str = "", method: str = "GET") -> CheckResult:
    return CheckResult(
        rule, Outcome.FINDING, _shown(url), message, parameter=parameter, method=method,
        evidence=EvidenceDraft(response_excerpt=f"{message}\n[response body deliberately not stored]"),
    )


# ------------------------------------------------------------------ no login, fake token (50, 54)

_LOGIN_LOCATION = re.compile(r"(?i)log-?in|sign-?in|/auth|sso|oauth")


def _judge_anonymous(exchange: HttpExchange) -> tuple[str, str]:
    response = exchange.response
    if response is None:
        return "pending", _no_answer(exchange)
    status = response.status
    if status in (401, 403):
        return "pass", f"refused with HTTP {status}"
    if 300 <= status < 400:
        if _LOGIN_LOCATION.search(response.location or ""):
            return "pass", f"sent to the login page (HTTP {status})"
        return "pending", f"answered with a redirect (HTTP {status}) that does not look like a login page"
    if 200 <= status < 300:
        if not response.body.strip():
            return "pending", f"answered HTTP {status} with an empty body"
        if _looks_html(exchange):
            return "pending", f"answered HTTP {status} with an HTML page (a login page, or the frontend's catch-all?)"
        return "fail", f"answered HTTP {status} with {len(response.body)} bytes of data"
    return "pending", f"answered HTTP {status}, which does not show whether a login is required"


def authentication(urls: list[str], make: ServiceFactory, checkpoint: Callable[[], None]) -> Outcome2:
    if not urls:
        why = "Add the API URLs that should require a login under 'API and access checks'."
        return [], [ProbeFact(50, "pending", why), ProbeFact(54, "pending", why)]
    results: list[CheckResult] = []
    facts: list[ProbeFact] = []
    nobody = make(())
    fake = make((("Authorization", f"Bearer kavach-invalid-{secrets.token_hex(12)}"),))
    for url in urls:
        checkpoint()
        for service, who, rows in ((nobody, "with no login", (50, 54)), (fake, "with a made-up token", (54,))):
            status, what = _judge_anonymous(_get(service, url))
            detail = f"{_shown(url)} {who}: {what}"
            facts += [ProbeFact(row, status, detail) for row in rows]  # type: ignore[arg-type]
            if status == "fail":
                results.append(_finding("WEB-API-001", url, f"an endpoint that should require a login {what} {who}", parameter=who))
    return results, facts


# ------------------------------------------------------------------ invalid input (57)


def input_validation(urls: list[str], make: ServiceFactory, user_a: User, checkpoint: Callable[[], None]) -> Outcome2:
    with_query = [u for u in urls if urlsplit(u).query]
    if not with_query:
        return [], [ProbeFact(57, "pending", "Add an API URL with a query parameter (e.g. ?id=42) to the URLs that should require a login.")]
    service = make(user_a.headers)
    results: list[CheckResult] = []
    facts: list[ProbeFact] = []
    for url in with_query:
        baseline = _get(service, url)
        status = baseline.status
        if status is None or not 200 <= status < 300:
            got = _no_answer(baseline) if status is None else f"answered HTTP {status}"
            facts.append(ProbeFact(57, "pending", f"{_shown(url)}: the unmodified request {got}, so invalid input would not reach the endpoint. Check the URL and user A's login."))
            continue
        assert baseline.response is not None  # noqa: S101 - status is set
        normal = baseline.response.body.decode("utf-8", "replace")
        parts = urlsplit(url)
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        problems: list[str] = []
        unanswered = 0
        sent = 0
        for index, (name, _value) in enumerate(pairs[:MAX_FUZZED_PARAMETERS]):
            for label, bad in INVALID_VALUES:
                checkpoint()
                changed = [(k, bad if i == index else v) for i, (k, v) in enumerate(pairs)]
                response = _get(service, urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(changed), ""))).response
                sent += 1
                if response is None:
                    unanswered += 1
                    continue
                text = response.body.decode("utf-8", "replace")
                leaked = next((what for what, rx in DEBUG_SIGNATURES if rx.search(text) and not rx.search(normal)), "")
                if leaked:
                    problems.append(f"{label} in '{name[:60]}' returned internal details ({leaked})")
                elif response.status >= 500:
                    problems.append(f"{label} in '{name[:60]}' caused HTTP {response.status}")
        if problems:
            message = "; ".join(problems[:4])
            results.append(_finding("WEB-API-002", url, message))
            facts.append(ProbeFact(57, "fail", f"{_shown(url)}: {message}"))
        elif unanswered:
            facts.append(ProbeFact(57, "pending", f"{_shown(url)}: {unanswered} of {sent} invalid requests got no answer"))
        else:
            facts.append(ProbeFact(57, "pass", f"{_shown(url)}: {sent} requests with invalid values caused no server error or internal details"))
    return results, facts


# ------------------------------------------------------------------ user A vs user B (51, 55, 62)


def _cacheable_by_shared_cache(exchange: HttpExchange) -> str:
    assert exchange.response is not None  # noqa: S101 - only called on 2xx
    value = (exchange.response.header("Cache-Control") or "").lower()
    directives = {d.strip().split("=")[0] for d in value.split(",")}
    if "no-store" in directives or ("private" in directives and "public" not in directives):
        return ""
    return f"Cache-Control is {value[:100] or 'missing'}"


def access_control(
    private_urls: list[str],
    admin_urls: list[str],
    b_url: str,
    make: ServiceFactory,
    user_a: User,
    user_b: User,
    checkpoint: Callable[[], None],
) -> Outcome2:
    results: list[CheckResult] = []
    facts: list[ProbeFact] = []
    groups = (
        (55, private_urls, "idor", "a record that belongs to user A", "Add the URLs of records that belong to user A."),
        (51, admin_urls, "role", "something only user A's role may open", "Add URLs that only user A's role (e.g. admin) may open."),
    )
    if not private_urls and not admin_urls:
        facts.append(ProbeFact(62, "pending", "Add URLs that return user A's private data."))
    as_a = make(user_a.headers) if not user_a.problem else None
    as_b = make(user_b.headers) if not user_b.problem else None
    nobody = make(())

    # A refusal only means something if user B's login works at all.
    b_unproven = ""
    if as_b is not None:
        if not b_url:
            b_unproven = "add a URL user B can open, to prove user B's login works"
        else:
            own = _get(as_b, b_url)
            if own.status is None or not 200 <= own.status < 300:
                b_unproven = f"user B could not open {_shown(b_url)} ({'no answer' if own.status is None else f'HTTP {own.status}'}), so user B's login may have expired"
            else:
                public = _get(nobody, b_url)
                if public.response is not None and 200 <= public.response.status < 300:
                    b_unproven = f"{_shown(b_url)} opens without any login, so it does not prove user B's login works"

    for row, urls, kind, what, missing in groups:
        if not urls:
            facts.append(ProbeFact(row, "pending", missing))
            continue
        if as_a is None:
            facts.append(ProbeFact(row, "pending", user_a.problem))
            facts.append(ProbeFact(62, "pending", user_a.problem))
            continue
        for url in urls:
            checkpoint()
            owner = _get(as_a, url)
            response = owner.response
            if response is None or not 200 <= response.status < 300 or not response.body.strip():
                got = _no_answer(owner) if response is None else f"got HTTP {response.status}" + (" with an empty body" if 200 <= response.status < 300 else "")
                detail = f"{_shown(url)}: user A {got}. Check the URL and user A's login."
                facts += [ProbeFact(row, "pending", detail), ProbeFact(62, "pending", detail)]
                continue
            problem = _cacheable_by_shared_cache(owner)
            if problem:
                message = f"private data may be stored by a shared cache: {problem}"
                results.append(_finding("WEB-API-004", url, message))
                facts.append(ProbeFact(62, "fail", f"{_shown(url)}: {problem}"))
            else:
                facts.append(ProbeFact(62, "pass", f"{_shown(url)}: marked private or no-store"))
            if as_b is None:
                facts.append(ProbeFact(row, "pending", user_b.problem))
                continue
            other = _get(as_b, url)
            answer = other.response
            if answer is None:
                facts.append(ProbeFact(row, "pending", f"{_shown(url)} as user B: {_no_answer(other)}"))
            elif 200 <= answer.status < 300 and answer.body == response.body:
                anonymous = _get(nobody, url).response
                if _looks_html(owner) and anonymous is not None and anonymous.body == response.body:
                    facts.append(ProbeFact(row, "pending", f"{_shown(url)} returns the same HTML page to everyone, logged in or not. Use the URL of the API call that loads the data."))
                else:
                    message = f"user B received the same response as user A for {what}"
                    results.append(_finding("WEB-API-003", url, message, parameter=kind))
                    facts.append(ProbeFact(row, "fail", f"{_shown(url)}: {message} (HTTP {answer.status}, {len(answer.body)} bytes)"))
            elif answer.status in (401, 403, 404):
                if b_unproven:
                    facts.append(ProbeFact(row, "pending", f"{_shown(url)}: user B got HTTP {answer.status}, but {b_unproven}."))
                else:
                    facts.append(ProbeFact(row, "pass", f"{_shown(url)}: user A can open it, user B is refused with HTTP {answer.status}"))
            else:
                facts.append(ProbeFact(row, "pending", f"{_shown(url)}: user B got HTTP {answer.status} with a different response from user A's. Check by hand what it contains."))
    return results, facts


# ------------------------------------------------------------------ allowed methods (40, 41)

_WRITE = frozenset({"PUT", "PATCH", "DELETE"})


def allowed_methods(entries: list[tuple[frozenset[str], str]], make: ServiceFactory, user_a: User, checkpoint: Callable[[], None]) -> Outcome2:
    if not entries:
        why = "List the methods each API endpoint should allow under 'API and access checks'."
        return [], [ProbeFact(40, "pending", why), ProbeFact(41, "pending", why)]
    service = make(user_a.headers)
    results: list[CheckResult] = []
    facts: list[ProbeFact] = []
    for expected, url in entries:
        checkpoint()
        where = _shown(url)
        exchange = service.fetch("OPTIONS", url, follow_redirects=False)
        response = exchange.response
        header = response.header("Allow") if response is not None else None
        if response is None or header is None:
            why = _no_answer(exchange) if response is None else f"OPTIONS answered HTTP {response.status} without an Allow header"
            detail = f"{where}: {why}, so the allowed methods could not be read. Check them in the server or gateway config."
            facts += [ProbeFact(40, "pending", detail), ProbeFact(41, "pending", detail)]
            continue
        advertised = {m.strip().upper() for m in header.split(",") if m.strip()}
        missing = sorted((expected & {"GET", "POST"}) - advertised)
        if missing:
            facts.append(ProbeFact(40, "fail", f"{where}: {', '.join(missing)} should be allowed but the server advertises {', '.join(sorted(advertised))}"))
        else:
            facts.append(ProbeFact(40, "pass", f"{where}: the server advertises {', '.join(sorted(advertised))}"))
        extra = sorted((advertised & _WRITE) - expected)
        if extra:
            message = f"the server advertises {', '.join(extra)}, which this endpoint should not allow"
            results.append(_finding("WEB-API-005", url, message, method="OPTIONS"))
            facts.append(ProbeFact(41, "fail", f"{where}: {message}"))
        else:
            facts.append(ProbeFact(41, "pass", f"{where}: no unexpected PUT, PATCH or DELETE is advertised (read from OPTIONS; none was sent)"))
    return results, facts


def run(params: Mapping[str, Any], environ: Mapping[str, str], make: ServiceFactory, checkpoint: Callable[[], None]) -> Outcome2:
    user_a = resolve_user("A", params.get("checklist_user_a_ref"), environ)
    user_b = resolve_user("B", params.get("checklist_user_b_ref"), environ)
    api_urls = urls_in(params.get("checklist_api_urls"))
    b_urls = urls_in(params.get("checklist_user_b_url"))
    results: list[CheckResult] = []
    facts: list[ProbeFact] = []
    for part in (
        authentication(api_urls, make, checkpoint),
        input_validation(api_urls, make, user_a, checkpoint),
        access_control(urls_in(params.get("checklist_private_urls")), urls_in(params.get("checklist_admin_urls")), b_urls[0] if b_urls else "", make, user_a, user_b, checkpoint),
        allowed_methods(methods_in(params.get(METHODS_PARAMETER)), make, user_a, checkpoint),
    ):
        results += part[0]
        facts += part[1]
    return results, facts
