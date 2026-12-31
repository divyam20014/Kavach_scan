# ruff: noqa: E501 - check messages read better unwrapped
"""Checklist checks that can affect the target, so each one is opt-in (TBD-120).

- rate limits (44, 45, 48): a short, capped burst of GETs that stops at the first 429 or 503;
- login protection (46, 47): a fixed number of sign-in attempts with a random wrong password,
  which can lock the account named in the request body;
- IP restriction (64, 65): one GET, judged against what the operator says should happen from
  this machine's address;
- upload validation (74): a few tiny multipart uploads (plus one oversized one, if a limit is
  given), which leave files behind if the server accepts them.
"""

from __future__ import annotations

import json
import secrets
import time
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from app.integrations.http_service import HttpExchange, HttpService
from app.scanners.webapp.checklist.apichecks import (
    Headers,
    ServiceFactory,
    User,
    _finding,
    _shown,
    _url_problem,
    resolve_user,
)
from app.scanners.webapp.checklist.probes import ProbeFact, _no_answer
from app.scanners.webapp.rules import CheckResult

Outcome2 = tuple[list[CheckResult], list[ProbeFact]]
Checkpoint = Callable[[], None]

FRONTEND_LIMIT, FRONTEND_BURST = 10, 80
API_LIMIT, API_BURST = 5, 50
BURST_WORKERS = 4
LOGIN_ATTEMPTS = 12
PASSWORD_PLACEHOLDER = "{password}"  # noqa: S105 - a template marker  # kavach:allow
MAX_UPLOAD_LIMIT_MB = 25
_LIMITED = frozenset({429, 503})


def parameter_problems(params: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    for name in ("checklist_rate_api_url", "checklist_login_url", "checklist_upload_url"):
        value = params.get(name)
        if isinstance(value, str) and value and (len(value.split()) != 1 or _url_problem(value)):
            errors.append(f"{name} must be one full http(s) URL without credentials")
    body = params.get("checklist_login_body")
    url = params.get("checklist_login_url")
    if bool(body) != bool(url):
        errors.append("the login test needs both checklist_login_url and checklist_login_body")
    elif isinstance(body, str) and body and (PASSWORD_PLACEHOLDER not in body or len(body) > 2000):
        errors.append("checklist_login_body must contain {password} where the password goes (a random wrong one is filled in) and be under 2000 characters")
    expectation = params.get("checklist_ip_access")
    if isinstance(expectation, str) and expectation not in ("", "allowed", "denied"):
        errors.append("checklist_ip_access must be 'allowed', 'denied' or empty")
    field = params.get("checklist_upload_field")
    if isinstance(field, str) and field and (len(field) > 100 or any(c in field for c in '"\r\n\x00')):
        errors.append("checklist_upload_field is not a valid form field name")
    size = params.get("checklist_upload_max_mb")
    if isinstance(size, int) and not isinstance(size, bool) and not 0 <= size <= MAX_UPLOAD_LIMIT_MB:
        errors.append(f"checklist_upload_max_mb must be between 0 and {MAX_UPLOAD_LIMIT_MB}")
    return errors


# ------------------------------------------------------------------ rate limits (44, 45, 48)


@dataclass(frozen=True)
class Burst:
    sent: int
    seconds: float
    statuses: tuple[int | None, ...]

    @property
    def rate(self) -> float:
        return self.sent / max(self.seconds, 0.001)


def burst(service: HttpService, url: str, count: int, checkpoint: Checkpoint, clock: Callable[[], float] = time.monotonic) -> Burst:
    statuses: list[int | None] = []
    started = clock()
    with ThreadPoolExecutor(max_workers=BURST_WORKERS) as pool:
        while len(statuses) < count:
            checkpoint()
            wave = min(BURST_WORKERS * 2, count - len(statuses))
            futures = [pool.submit(service.fetch, "GET", url, follow_redirects=False) for _ in range(wave)]
            statuses += [f.result().status for f in futures]
            if _LIMITED & {s for s in statuses if s is not None}:
                break
    return Burst(len(statuses), clock() - started, tuple(statuses))


def _judge_burst(row: int, url: str, limit: int, result: Burst) -> tuple[list[CheckResult], ProbeFact]:
    where = _shown(url)
    limited = [s for s in result.statuses if s in _LIMITED]
    if limited:
        return [], ProbeFact(row, "pass", f"{where}: limited (HTTP {limited[0]}) within {result.sent} requests")
    unanswered = sum(s is None for s in result.statuses)
    if unanswered:
        return [], ProbeFact(row, "pending", f"{where}: {unanswered} of {result.sent} requests got no answer. A limiter may be dropping them; check the server log.")
    if result.rate >= 2 * limit:
        message = f"{result.sent} requests in {result.seconds:.1f}s ({result.rate:.0f}/s) were all served; no limit of {limit}/s is being applied"
        return [_finding("WEB-API-006", url, message)], ProbeFact(row, "fail", f"{where}: {message}")
    return [], ProbeFact(row, "pending", f"{where}: only {result.rate:.0f} requests/s could be sent from here, too slow to test a limit of {limit}/s")


def rate_limits(enabled: bool, frontend_url: str, api_url: str, service: HttpService, checkpoint: Checkpoint, pause: Callable[[float], None]) -> Outcome2:
    if not enabled:
        why = "Not tested. Turn on 'Test rate limits' under 'Rate limits, login, IP and upload' (UAT only)."
        return [], [ProbeFact(row, "pending", why) for row in (44, 45, 48)]
    results: list[CheckResult] = []
    facts: list[ProbeFact] = []
    seen: set[int] = set()
    plan = [(44, frontend_url, FRONTEND_LIMIT, FRONTEND_BURST)]
    if api_url:
        plan.append((45, api_url, API_LIMIT, API_BURST))
    else:
        facts.append(ProbeFact(45, "pending", "Enter an API URL for the rate-limit test."))
    for index, (row, url, limit, count) in enumerate(plan):
        if index:
            pause(3.0)  # let a shared limiter drain before the next measurement
        outcome = burst(service, url, count, checkpoint)
        seen |= {s for s in outcome.statuses if s is not None}
        found, fact = _judge_burst(row, url, limit, outcome)
        results += found
        facts.append(fact)
    if 429 in seen:
        facts.append(ProbeFact(48, "pass", "Requests over the limit were answered with HTTP 429"))
    elif 503 in seen:
        facts.append(ProbeFact(48, "fail", "Requests over the limit were answered with HTTP 503 instead of 429 (nginx: set limit_req_status 429)"))
    else:
        facts.append(ProbeFact(48, "pending", "No request was rate limited, so the response code could not be checked."))
    return results, facts


# ------------------------------------------------------------------ login protection (46, 47)


def _login_request(template: str) -> tuple[bytes, str]:
    password = f"kavach-wrong-{secrets.token_hex(8)}"
    if template.lstrip().startswith("{") and not template.lstrip().startswith(PASSWORD_PLACEHOLDER):
        return template.replace(PASSWORD_PLACEHOLDER, json.dumps(password)[1:-1]).encode(), "application/json"
    return template.replace(PASSWORD_PLACEHOLDER, quote(password)).encode(), "application/x-www-form-urlencoded"


def login_protection(url: str, template: str, service: HttpService, checkpoint: Checkpoint) -> Outcome2:
    if not url or not template:
        why = "Not tested. Enter the login URL and request body under 'Rate limits, login, IP and upload' (UAT, throwaway account)."
        return [], [ProbeFact(46, "pending", why), ProbeFact(47, "pending", why)]
    where = _shown(url)

    def both(status: str, detail: str) -> list[ProbeFact]:
        return [ProbeFact(row, status, f"{where}: {detail}") for row in (46, 47)]  # type: ignore[arg-type]

    statuses: list[int] = []
    for attempt in range(1, LOGIN_ATTEMPTS + 1):
        checkpoint()
        body, content_type = _login_request(template)
        exchange: HttpExchange = service.fetch("POST", url, headers=(("Content-Type", content_type),), body=body, follow_redirects=False)
        status = exchange.status
        if status is None:
            return [], both("pending", f"attempt {attempt} got no answer ({_no_answer(exchange)})")
        if status == 429:
            detail = f"HTTP 429 on attempt {attempt}"
            return [], [ProbeFact(46, "pass", f"{where}: {detail}"), ProbeFact(47, "pass", f"{where}: {detail}")]
        if statuses and status in (403, 423) and statuses[0] not in (403, 423):
            return [], [
                ProbeFact(46, "pending", f"{where}: the account or address was locked (HTTP {status}) on attempt {attempt}, but no per-minute limit (429) was seen"),
                ProbeFact(47, "pass", f"{where}: locked with HTTP {status} on attempt {attempt}"),
            ]
        if not statuses and status in (404, 405, 415, 500, 502, 503):
            return [], both("pending", f"the first attempt was answered with HTTP {status}. Check the login URL and request body.")
        statuses.append(status)
    seen = sorted(set(statuses))
    if set(seen) <= {400, 401, 403, 422}:
        message = f"{LOGIN_ATTEMPTS} wrong passwords in a row were all answered with HTTP {'/'.join(map(str, seen))}; no rate limit or lockout appeared"
        return [_finding("WEB-API-007", url, message, method="POST")], both("fail", message)
    return [], both("pending", f"{LOGIN_ATTEMPTS} wrong passwords were answered with HTTP {'/'.join(map(str, seen))}. The status alone does not show whether sign-in was being blocked; check the response or the app's logs.")


# ------------------------------------------------------------------ IP restriction (64, 65)


def ip_access(expectation: str, url: str, service: HttpService) -> Outcome2:
    other_allowed = "Run a scan from an allowed address with 'This machine should be allowed'."
    other_denied = "Run a scan from an address outside the allow list with 'This machine should be blocked'."
    if expectation not in ("allowed", "denied"):
        return [], [ProbeFact(64, "pending", other_allowed), ProbeFact(65, "pending", other_denied)]
    exchange = service.fetch("GET", url, follow_redirects=False)
    status = exchange.status
    where = _shown(url)
    got = _no_answer(exchange) if status is None else f"HTTP {status}"
    if expectation == "allowed":
        other = ProbeFact(65, "pending", other_denied)
        if status is not None and (status < 400 or status == 401):
            return [], [ProbeFact(64, "pass", f"{where}: reachable from this machine ({got})"), other]
        if status == 403:
            return [], [ProbeFact(64, "fail", f"{where}: this machine should be allowed but got HTTP 403"), other]
        return [], [ProbeFact(64, "pending", f"{where}: {got}, which does not show whether this address is allowed"), other]
    other = ProbeFact(64, "pending", other_allowed)
    if status == 403:
        return [], [ProbeFact(65, "pass", f"{where}: this machine is refused with HTTP 403"), other]
    if status is not None and 200 <= status < 300:
        message = f"this machine should be blocked but the site answered HTTP {status}"
        return [_finding("WEB-API-008", url, message)], [ProbeFact(65, "fail", f"{where}: {message}"), other]
    return [], [ProbeFact(65, "pending", f"{where}: {got}. A firewall drop and a site that is down look the same from here; confirm in the server or firewall log."), other]


# ------------------------------------------------------------------ upload validation (74)


def _multipart(field: str, filename: str, content: bytes) -> tuple[Headers, bytes]:
    boundary = f"kavach{secrets.token_hex(16)}"
    head = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="{field}"; filename="{filename}"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode()
    return (("Content-Type", f"multipart/form-data; boundary={boundary}"),), head + content + f"\r\n--{boundary}--\r\n".encode()


def uploads(url: str, field: str, max_mb: int, make: ServiceFactory, user_a: User, checkpoint: Checkpoint) -> Outcome2:
    def fact(status: str, detail: str) -> list[ProbeFact]:
        return [ProbeFact(74, status, detail)]  # type: ignore[arg-type]

    if not url:
        return [], fact("pending", "Not tested. Enter the upload URL under 'Rate limits, login, IP and upload' (UAT).")
    if user_a.problem:
        return [], fact("pending", f"The upload test needs user A's login. {user_a.problem}")
    where = _shown(url)
    as_a, nobody = make(user_a.headers), make(())
    tag = secrets.token_hex(4)
    text = b"Harmless file uploaded by a Kavach security checklist scan. Safe to delete.\n"

    def send(service: HttpService, filename: str, content: bytes) -> int | None:
        checkpoint()
        headers, body = _multipart(field or "file", filename, content)
        return service.fetch("POST", url, headers=headers, body=body, follow_redirects=False).status

    control = send(as_a, f"kavach-{tag}.txt", text)
    if control is None or not 200 <= control < 300:
        got = "got no answer" if control is None else f"was answered with HTTP {control}"
        return [], fact("pending", f"{where}: an ordinary .txt upload as user A {got}, so refusals of other files would prove nothing. Check the URL, the field name and the login.")

    accepted: list[str] = []
    unclear: list[str] = []
    refused: list[str] = []
    cases = [
        ("an upload with no login", nobody, f"kavach-{tag}-anonymous.txt", text, (401, 403)),
        ("a .php file", as_a, f"kavach-{tag}.php", text, (400, 403, 415, 422)),
    ]
    if max_mb:
        cases.append((f"a file over {max_mb} MB", as_a, f"kavach-{tag}-large.txt", b"0" * ((max_mb * 1024 + 256) * 1024), (400, 413, 422)))
    for label, service, filename, content, refusals in cases:
        status = send(service, filename, content)
        if status is not None and 200 <= status < 300:
            accepted.append(f"{label} was accepted (HTTP {status})")
        elif status in refusals:
            refused.append(f"{label} was refused (HTTP {status})")
        else:
            unclear.append(f"{label}: {'no answer' if status is None else f'HTTP {status}'}")
    if accepted:
        message = "; ".join(accepted)
        return [_finding("WEB-API-009", url, message, method="POST")], fact("fail", f"{where}: {message}")
    if unclear:
        return [], fact("pending", f"{where}: {'; '.join(unclear + refused)}")
    if not max_mb:
        return [], fact("pending", f"{where}: {'; '.join(refused)}. Enter the size limit to test that too.")
    return [], fact("pass", f"{where}: {'; '.join(refused)}")


def run(
    params: Mapping[str, Any],
    environ: Mapping[str, str],
    target: str,
    make: ServiceFactory,
    burst_service: HttpService,
    checkpoint: Checkpoint,
    pause: Callable[[float], None],
) -> Outcome2:
    user_a = resolve_user("A", params.get("checklist_user_a_ref"), environ)
    results: list[CheckResult] = []
    facts: list[ProbeFact] = []
    # Ordered so that the two tests that can get this address blocked come last.
    parts: tuple[Callable[[], Outcome2], ...] = (
        lambda: ip_access(str(params.get("checklist_ip_access") or ""), target, make(())),
        lambda: uploads(str(params.get("checklist_upload_url") or ""), str(params.get("checklist_upload_field") or ""), int(params.get("checklist_upload_max_mb") or 0), make, user_a, checkpoint),
        lambda: rate_limits(bool(params.get("checklist_rate_limits")), target, str(params.get("checklist_rate_api_url") or ""), burst_service, checkpoint, pause),
        lambda: login_protection(str(params.get("checklist_login_url") or ""), str(params.get("checklist_login_body") or ""), burst_service, checkpoint),
    )
    for part in parts:
        found, noted = part()
        results += found
        facts += noted
    return results, facts
