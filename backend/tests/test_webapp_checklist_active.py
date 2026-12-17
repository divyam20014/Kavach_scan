# ruff: noqa: E501
"""Opt-in checklist checks: rate limits, login protection, IP restriction, uploads."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from typing import Any, ClassVar

import pytest

from app.integrations.browser import BrowserReport
from app.integrations.http_service import HttpExchange
from app.integrations.tls_probe import TlsProbeReport
from app.jobs import context as job_context
from app.jobs.manager import JobManager, StartScanRequest
from app.models.common import ScanModule
from app.models.project import ScanPolicy
from app.scanners.webapp.checklist import activechecks as av
from app.scanners.webapp.checklist.apichecks import User
from app.scanners.webapp.profile import validate_parameters
from app.scanners.webapp.runner import WebAppRunner
from app.scope.guard import TransportResponse
from app.storage.repository import StorageRepository
from tests.jobhelpers import terminal, wait_for
from tests.webfixtures import MapResolver, _Logged, lab_project, start_server


class _Service:
    def __init__(self, answer: Callable[[str, str, bytes], int | None]) -> None:
        self.answer = answer
        self.sent: list[tuple[str, str, bytes]] = []

    def fetch(self, method: str, url: str, *, body: bytes | None = None, **_kw: Any) -> HttpExchange:
        self.sent.append((method, url, body or b""))
        status = self.answer(method, url, body or b"")
        if status is None:
            return HttpExchange(method=method, url=url, error_kind="timeout", error="timed out")
        return HttpExchange(method=method, url=url, response=TransportResponse(status=status))


def _statuses(outcome: av.Outcome2) -> dict[int, str]:
    return {f.row: f.status for f in outcome[1]}


def _noop() -> None:
    pass


URL = "https://uat.a.test/"
API = "https://uat.a.test/api/health"


# ---------------------------------------------------------------------- rate limits


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        (av.Burst(16, 0.5, (200,) * 15 + (429,)), "pass"),
        (av.Burst(16, 0.5, (200,) * 15 + (503,)), "pass"),
        (av.Burst(80, 2.0, (200,) * 80), "fail"),
        (av.Burst(80, 20.0, (200,) * 80), "pending"),
        (av.Burst(80, 2.0, (200,) * 79 + (None,)), "pending"),
    ],
)
def test_burst_verdicts(result: av.Burst, expected: str) -> None:
    assert av._judge_burst(44, URL, 10, result)[1].status == expected


def test_burst_stops_at_the_first_429_and_never_exceeds_its_count() -> None:
    service: Any = _Service(lambda *_a: 429)
    assert av.burst(service, URL, 80, _noop).sent == av.BURST_WORKERS * 2
    service = _Service(lambda *_a: 200)
    assert av.burst(service, URL, 50, _noop).sent == 50 == len(service.sent)


def test_rate_limit_test_sends_nothing_unless_turned_on() -> None:
    service: Any = _Service(lambda *_a: 200)
    outcome = av.rate_limits(False, URL, API, service, _noop, lambda _s: None)
    assert _statuses(outcome) == {44: "pending", 45: "pending", 48: "pending"}
    assert service.sent == []


@pytest.mark.parametrize(("status", "row48"), [(429, "pass"), (503, "fail")])
def test_rate_limit_status_code(status: int, row48: str) -> None:
    service: Any = _Service(lambda *_a: status)
    outcome = av.rate_limits(True, URL, API, service, _noop, lambda _s: None)
    assert _statuses(outcome) == {44: "pass", 45: "pass", 48: row48}


# ---------------------------------------------------------------------- login protection

BODY = '{"email":"throwaway@a.test","password":"{password}"}'


def _login(answers: list[int | None]) -> tuple[av.Outcome2, Any]:
    queue = iter(answers)
    service: Any = _Service(lambda *_a: next(queue))
    return av.login_protection(URL + "login", BODY, service, _noop), service


@pytest.mark.parametrize(
    ("answers", "expected", "attempts"),
    [
        ([401] * 5 + [429], {46: "pass", 47: "pass"}, 6),
        ([401] * 5 + [423], {46: "pending", 47: "pass"}, 6),
        ([401] * 12, {46: "fail", 47: "fail"}, 12),
        ([200] * 12, {46: "pending", 47: "pending"}, 12),
        ([404], {46: "pending", 47: "pending"}, 1),
        ([None], {46: "pending", 47: "pending"}, 1),
    ],
)
def test_login_protection(answers: list[int | None], expected: dict[int, str], attempts: int) -> None:
    outcome, service = _login(answers)
    assert _statuses(outcome) == expected
    assert len(service.sent) == attempts


def test_each_login_attempt_uses_a_new_random_wrong_password() -> None:
    _outcome, service = _login([401] * 12)
    passwords = [json.loads(body)["password"] for _m, _u, body in service.sent]
    assert len(set(passwords)) == 12 and all(p.startswith("kavach-wrong-") for p in passwords)


def test_form_encoded_login_body() -> None:
    body, content_type = av._login_request("user=throwaway&pass={password}")
    assert content_type == "application/x-www-form-urlencoded" and b"pass=kavach-wrong-" in body


# ---------------------------------------------------------------------- IP restriction


@pytest.mark.parametrize(
    ("expectation", "status", "expected"),
    [
        ("allowed", 200, {64: "pass", 65: "pending"}),
        ("allowed", 401, {64: "pass", 65: "pending"}),
        ("allowed", 403, {64: "fail", 65: "pending"}),
        ("allowed", None, {64: "pending", 65: "pending"}),
        ("denied", 403, {64: "pending", 65: "pass"}),
        ("denied", 200, {64: "pending", 65: "fail"}),
        ("denied", None, {64: "pending", 65: "pending"}),
    ],
)
def test_ip_access(expectation: str, status: int | None, expected: dict[int, str]) -> None:
    service: Any = _Service(lambda *_a: status)
    assert _statuses(av.ip_access(expectation, URL, service)) == expected


def test_ip_access_sends_nothing_without_an_expectation() -> None:
    service: Any = _Service(lambda *_a: 200)
    av.ip_access("", URL, service)
    assert service.sent == []


# ---------------------------------------------------------------------- uploads

A = User(headers=(("Authorization", "a-token"),))


def _upload(answer: Callable[[bool, bytes], int | None], max_mb: int = 1) -> av.Outcome2:
    def make(headers: Any) -> Any:
        return _Service(lambda _m, _u, body: answer(bool(headers), body))

    return av.uploads(URL + "files", "file", max_mb, make, A, _noop)


def _strict(logged_in: bool, body: bytes) -> int:
    if not logged_in:
        return 401
    if b'.php"' in body:
        return 415
    return 413 if len(body) > 1024 * 1024 else 201


@pytest.mark.parametrize(
    ("answer", "max_mb", "expected"),
    [
        (_strict, 1, "pass"),
        (_strict, 0, "pending"),
        (lambda _a, _b: 201, 1, "fail"),
        (lambda a, b: 201 if a and b'.php"' in b else _strict(a, b), 1, "fail"),
        (lambda a, _b: 400 if a else 401, 1, "pending"),
        (lambda a, b: 500 if b'.php"' in b else _strict(a, b), 1, "pending"),
    ],
)
def test_uploads(answer: Callable[[bool, bytes], int], max_mb: int, expected: str) -> None:
    assert _statuses(_upload(answer, max_mb)) == {74: expected}


def test_upload_needs_a_url_and_a_login() -> None:
    def make(_headers: Any) -> Any:
        raise AssertionError("no request may be prepared")

    assert _statuses(av.uploads("", "", 0, make, A, _noop)) == {74: "pending"}
    assert _statuses(av.uploads(URL, "", 0, make, User(problem="no login"), _noop)) == {74: "pending"}


# ---------------------------------------------------------------------- parameters


@pytest.mark.parametrize(
    "params",
    [
        {"checklist_login_url": "https://a.test/login"},
        {"checklist_login_url": "https://a.test/login", "checklist_login_body": "user=x&pass=real"},
        {"checklist_ip_access": "maybe"},
        {"checklist_upload_url": "ftp://a.test/"},
        {"checklist_upload_field": 'a"\r\nX-Evil: 1'},
        {"checklist_upload_max_mb": 5000},
    ],
)
def test_bad_parameters_are_rejected(params: dict[str, Any]) -> None:
    assert validate_parameters(params, ScanPolicy())


# ---------------------------------------------------------------------- end to end


class LimitedHandler(_Logged):
    """Serves 20 requests to /api/health, then 429. The login endpoint never limits anything."""

    hits: ClassVar[list[Any]] = []

    def do_GET(self) -> None:  # noqa: N802
        self._record()
        calls = sum(h.path == "/api/health" for h in type(self).hits)
        if self.path == "/":
            self._send(200, b"<!doctype html><html><body>home</body></html>")
        elif self.path == "/api/health":
            self._send(429 if calls > 20 else 200, b"{}", ctype="application/json")
        else:
            self._send(404, b"not found", ctype="text/plain")

    def do_POST(self) -> None:  # noqa: N802
        self._record()
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self._send(401, b"{}", ctype="application/json")


@pytest.fixture
def limited() -> Iterator[int]:
    LimitedHandler.hits = []
    server = start_server(LimitedHandler)
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def _scan(repo: StorageRepository, settings: Any, port: int, params: dict[str, Any]) -> dict[int, dict[str, Any]]:
    pid = repo.create_project(lab_project([port])).project_id
    runner = WebAppRunner(
        tls_probe=lambda *_a: TlsProbeReport(),
        browser=lambda _url, _fetch: BrowserReport(False, "no browser in this test"),
    )
    jm = JobManager(repo, settings, runners={ScanModule.WEB_APP: runner}, resolver_factory=MapResolver)
    scan, _ = jm.submit(pid, StartScanRequest(module=ScanModule.WEB_APP, targets=[f"http://lab.test:{port}/"], parameters=params, confirmed=True))
    jm.start()
    try:
        done = wait_for(repo, pid, scan.scan_id, terminal, timeout=180)
    finally:
        jm.stop()
    data = json.loads(repo.read_scan_output(pid, done.scan_id, "checklist.json"))
    return {r["no"]: r for s in data["sections"] for r in s["rows"]}


def test_rate_and_login_tests_end_to_end(repo: StorageRepository, settings: Any, limited: int) -> None:
    base = f"http://lab.test:{limited}"
    rows = _scan(repo, settings, limited, {
        "checklist": True,
        "checklist_rate_limits": True,
        "checklist_rate_api_url": f"{base}/api/health",
        "checklist_login_url": f"{base}/api/login",
        "checklist_login_body": BODY,
    })
    assert rows[45]["status"] == "pass", rows[45]
    assert rows[48]["status"] == "pass", rows[48]
    assert rows[46]["status"] == rows[47]["status"] == "fail", (rows[46], rows[47])
    assert sum(h.method == "POST" for h in LimitedHandler.hits) == av.LOGIN_ATTEMPTS


def test_nothing_opt_in_runs_on_a_plain_checklist_scan(repo: StorageRepository, settings: Any, limited: int) -> None:
    rows = _scan(repo, settings, limited, {"checklist": True})
    assert {rows[n]["status"] for n in (44, 45, 46, 47, 48, 64, 65, 74)} == {"pending"}
    assert not any(h.method == "POST" or h.path == "/api/health" for h in LimitedHandler.hits)


def test_unthrottled_requests_have_a_hard_ceiling(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(job_context, "MAX_UNTHROTTLED_REQUESTS", 3)
    ctx = job_context.JobContext.__new__(job_context.JobContext)
    import threading
    from collections import defaultdict

    ctx._lock = threading.RLock()
    ctx._per_target = defaultdict(int)
    ctx._unthrottled = 0
    ctx.policy = ScanPolicy()
    monkeypatch.setattr(ctx, "checkpoint", _noop, raising=False)
    for _ in range(3):
        ctx.acquire_request("a.test", throttle=False)
    with pytest.raises(job_context.BudgetExhausted):
        ctx.acquire_request("a.test", throttle=False)
