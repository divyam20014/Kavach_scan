# ruff: noqa: E501
"""Checklist API and access checks (rows 40, 41, 50, 51, 54, 55, 57, 62)."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from typing import Any, ClassVar
from urllib.parse import parse_qs, urlsplit

import pytest

from app.integrations.browser import BrowserReport
from app.integrations.http_service import HttpExchange
from app.integrations.tls_probe import TlsProbeReport
from app.jobs.manager import JobManager, StartScanRequest
from app.models.common import ScanModule
from app.models.project import ScanPolicy
from app.scanners.webapp.checklist import apichecks as ac
from app.scanners.webapp.profile import validate_parameters
from app.scanners.webapp.runner import WebAppRunner
from app.scope.guard import TransportResponse
from app.storage.repository import StorageRepository
from tests.jobhelpers import terminal, wait_for
from tests.webfixtures import MapResolver, _Logged, lab_project, start_server

Answer = tuple[int, bytes, dict[str, str]]


def _exchange(method: str, url: str, answer: Answer | None) -> HttpExchange:
    if answer is None:
        return HttpExchange(method=method, url=url, error_kind="timeout", error="timed out")
    status, body, headers = answer
    merged = {"Content-Type": "application/json", **headers}
    response = TransportResponse(status=status, location=merged.get("Location"), body=body, headers=tuple(merged.items()))
    return HttpExchange(method=method, url=url, response=response)


class _Api:
    """A fake API: `answer(who, method, url)` where who is '', 'fake', 'A' or 'B'."""

    def __init__(self, answer: Callable[[str, str, str], Answer | None]) -> None:
        self.answer = answer
        self.sent: list[tuple[str, str, str]] = []

    def make(self, headers: ac.Headers) -> Any:
        value = headers[0][1] if headers else ""
        who = "fake" if "kavach-invalid" in value else {"a-token": "A", "b-token": "B"}.get(value, "")
        api = self

        class Service:
            def fetch(self, method: str, url: str, **_kw: Any) -> HttpExchange:
                api.sent.append((who, method, url))
                return _exchange(method, url, api.answer(who, method, url))

        return Service()


def _statuses(outcome: ac.Outcome2) -> dict[int, set[str]]:
    out: dict[int, set[str]] = {}
    for fact in outcome[1]:
        out.setdefault(fact.row, set()).add(fact.status)
    return out


URL = "https://api.a.test/orders"
A = ac.User(headers=(("Authorization", "a-token"),))
B = ac.User(headers=(("Authorization", "b-token"),))


def _noop() -> None:
    pass


# ---------------------------------------------------------------------- rows 50, 54


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        ((401, b"", {}), "pass"),
        ((403, b"", {}), "pass"),
        ((302, b"", {"Location": "/login?next=/orders"}), "pass"),
        ((302, b"", {"Location": "/home"}), "pending"),
        ((200, b'[{"order": 1}]', {}), "fail"),
        ((200, b"<!doctype html><div id=root>", {"Content-Type": "text/html"}), "pending"),
        ((200, b"", {}), "pending"),
        ((404, b"", {}), "pending"),
        ((500, b"", {}), "pending"),
        (None, "pending"),
    ],
)
def test_request_without_a_login(answer: Answer | None, expected: str) -> None:
    api = _Api(lambda _w, _m, _u: answer)
    outcome = ac.authentication([URL], api.make, _noop)
    assert _statuses(outcome) == {50: {expected}, 54: {expected}}


def test_a_made_up_token_that_is_accepted_fails_row_54_only() -> None:
    api = _Api(lambda who, _m, _u: (200, b'{"ok":1}', {}) if who == "fake" else (401, b"", {}))
    outcome = ac.authentication([URL], api.make, _noop)
    assert _statuses(outcome) == {50: {"pass"}, 54: {"pass", "fail"}}
    assert [r.rule_id for r in outcome[0]] == ["WEB-API-001"]


# ---------------------------------------------------------------------- row 57


def test_invalid_input_that_causes_a_500_fails() -> None:
    def answer(_who: str, _m: str, url: str) -> Answer:
        value = parse_qs(urlsplit(url).query, keep_blank_values=True)["id"][0]
        return (200, b"{}", {}) if value == "42" else (500, b"", {})

    outcome = ac.input_validation([URL + "?id=42"], _Api(answer).make, A, _noop)
    assert _statuses(outcome) == {57: {"fail"}}
    assert outcome[0][0].rule_id == "WEB-API-002"


@pytest.mark.parametrize(("status", "expected"), [(200, "pass"), (400, "pass"), (502, "fail")])
def test_invalid_input_outcomes(status: int, expected: str) -> None:
    api = _Api(lambda _w, _m, url: (200, b"{}", {}) if url.endswith("id=42") else (status, b"{}", {}))
    assert _statuses(ac.input_validation([URL + "?id=42"], api.make, A, _noop)) == {57: {expected}}


def test_invalid_input_is_not_judged_when_the_normal_request_is_refused() -> None:
    api = _Api(lambda _w, _m, _u: (401, b"", {}))
    assert _statuses(ac.input_validation([URL + "?id=42"], api.make, ac.User(), _noop)) == {57: {"pending"}}
    assert len(api.sent) == 1


def test_no_injection_syntax_is_sent() -> None:
    api = _Api(lambda _w, _m, _u: (200, b"{}", {}))
    ac.input_validation([URL + "?id=42&page=1"], api.make, A, _noop)
    assert not any(c in url for _w, _m, url in api.sent for c in ("'", "%27", "%22", "%3C", "%3B"))


# ---------------------------------------------------------------------- rows 51, 55, 62

SECRET = b'{"iban": "private-to-user-a"}'
OWN = "https://api.a.test/me"


def _records(b_answer: Answer, *, cache: str = "no-store", b_login_works: bool = True) -> _Api:
    def answer(who: str, _m: str, url: str) -> Answer:
        if url == OWN:
            return (200, b'{"me":"b"}', {}) if who == "B" and b_login_works else (401, b"", {})
        if who == "A":
            return (200, SECRET, {"Cache-Control": cache} if cache else {})
        return b_answer if who == "B" else (401, b"", {})

    return _Api(answer)


def _access(api: _Api, b_url: str = OWN, b: ac.User = B) -> ac.Outcome2:
    return ac.access_control([URL + "/1001"], [], b_url, api.make, A, b, _noop)


@pytest.mark.parametrize(
    ("b_answer", "expected"),
    [
        ((403, b"", {}), "pass"),
        ((404, b"", {}), "pass"),
        ((200, SECRET, {}), "fail"),
        ((200, b'{"something":"else"}', {}), "pending"),
        ((500, b"", {}), "pending"),
    ],
)
def test_idor(b_answer: Answer, expected: str) -> None:
    outcome = _access(_records(b_answer))
    assert _statuses(outcome)[55] == {expected}
    assert "private-to-user-a" not in repr(outcome)


def test_a_refusal_proves_nothing_if_user_b_cannot_log_in() -> None:
    assert _statuses(_access(_records((401, b"", {}), b_login_works=False)))[55] == {"pending"}
    assert _statuses(_access(_records((401, b"", {})), b_url=""))[55] == {"pending"}


def test_a_public_page_does_not_prove_user_b_can_log_in() -> None:
    def answer(who: str, _m: str, url: str) -> Answer:
        if url == OWN:
            return (200, b"public", {})
        return (200, SECRET, {}) if who == "A" else (401, b"", {})

    assert _statuses(_access(_Api(answer)))[55] == {"pending"}


def test_same_html_shell_for_everyone_is_not_called_idor() -> None:
    shell: Answer = (200, b"<!doctype html><div id=root>", {"Content-Type": "text/html"})
    api = _Api(lambda _w, _m, _u: shell)
    assert _statuses(_access(api))[55] == {"pending"}


@pytest.mark.parametrize(
    ("cache", "expected"),
    [("no-store", "pass"), ("private, max-age=60", "pass"), ("public, max-age=60", "fail"), ("max-age=600", "fail"), ("", "fail")],
)
def test_private_data_caching(cache: str, expected: str) -> None:
    assert _statuses(_access(_records((403, b"", {}), cache=cache)))[62] == {expected}


def test_roles() -> None:
    api = _records((200, SECRET, {}))
    outcome = ac.access_control([], [URL + "/admin"], OWN, api.make, A, B, _noop)
    assert _statuses(outcome) == {55: {"pending"}, 51: {"fail"}, 62: {"pass"}}
    assert outcome[0][0].parameter == "role"


def test_missing_logins_leave_the_rows_pending_and_send_nothing_as_that_user() -> None:
    api = _records((403, b"", {}))
    outcome = ac.access_control([URL + "/1001"], [], OWN, api.make, ac.User(problem="no A"), ac.User(problem="no B"), _noop)
    assert _statuses(outcome) == {55: {"pending"}, 51: {"pending"}, 62: {"pending"}}
    assert api.sent == []


# ---------------------------------------------------------------------- rows 40, 41


@pytest.mark.parametrize(
    ("allow", "expected"),
    [
        ("GET, POST, OPTIONS", {40: {"pass"}, 41: {"pass"}}),
        ("GET, POST, DELETE", {40: {"pass"}, 41: {"fail"}}),
        ("GET", {40: {"fail"}, 41: {"pass"}}),
        (None, {40: {"pending"}, 41: {"pending"}}),
    ],
)
def test_allowed_methods(allow: str | None, expected: dict[int, set[str]]) -> None:
    api = _Api(lambda _w, _m, _u: (204, b"", {"Allow": allow} if allow else {}))
    outcome = ac.allowed_methods(ac.methods_in(f"GET,POST {URL}"), api.make, A, _noop)
    assert _statuses(outcome) == expected
    assert {m for _w, m, _u in api.sent} == {"OPTIONS"}


# ---------------------------------------------------------------------- parameters


@pytest.mark.parametrize(
    "params",
    [
        {"checklist_api_urls": "not-a-url"},
        {"checklist_private_urls": "https://user:pw@a.test/x"},
        {"checklist_admin_urls": "\n".join(f"https://a.test/{i}" for i in range(21))},
        {"checklist_api_methods": "https://a.test/x"},
        {"checklist_api_methods": "STEAL https://a.test/x"},
        {"checklist_user_a_ref": "Bearer abc123"},
    ],
)
def test_bad_parameters_are_rejected(params: dict[str, Any]) -> None:
    assert validate_parameters(params, ScanPolicy())


def test_a_token_pasted_into_the_alias_field_is_not_echoed_back() -> None:
    errors = validate_parameters({"checklist_user_b_ref": "Bearer pasted-token-value"}, ScanPolicy())
    assert errors and "pasted-token-value" not in " ".join(errors)


@pytest.mark.parametrize(
    ("environ", "usable"),
    [({"U": "Authorization: Bearer x"}, True), ({"U": "Cookie: session=x"}, True), ({"U": "just-a-token"}, False), ({}, False)],
)
def test_user_header_resolution(environ: dict[str, str], usable: bool) -> None:
    assert (not ac.resolve_user("A", "env:U", environ).problem) is usable


# ---------------------------------------------------------------------- end to end


class ApiHandler(_Logged):
    """Orders API with a real IDOR: any logged-in user can read order 1001."""

    hits: ClassVar[list[Any]] = []

    def do_GET(self) -> None:  # noqa: N802
        self._record()
        who = {"Bearer token-of-a": "A", "Bearer token-of-b": "B"}.get(self.headers.get("Authorization") or "")
        if self.path == "/":
            self._send(200, b"<!doctype html><html><body>home</body></html>")
        elif self.path.startswith("/api/"):
            if who is None:
                self._send(401, b"", ctype="application/json")
            elif self.path == "/api/me":
                self._send(200, json.dumps({"me": who}).encode(), ctype="application/json")
            elif self.path == "/api/admin":
                self._send(200 if who == "A" else 403, b'{"admin": true}', [("Cache-Control", "no-store")], ctype="application/json")
            else:
                self._send(200, b'{"card": "order-data-never-stored"}', [("Cache-Control", "no-store")], ctype="application/json")
        else:
            self._send(404, b"not found", ctype="text/plain")


@pytest.fixture
def api_port() -> Iterator[int]:
    ApiHandler.hits = []
    server = start_server(ApiHandler)
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def test_api_checks_end_to_end(repo: StorageRepository, settings: Any, api_port: int, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KAVACH_TEST_USER_A", "Authorization: Bearer token-of-a")
    monkeypatch.setenv("KAVACH_TEST_USER_B", "Authorization: Bearer token-of-b")
    base = f"http://lab.test:{api_port}"
    pid = repo.create_project(lab_project([api_port])).project_id
    runner = WebAppRunner(
        tls_probe=lambda *_a: TlsProbeReport(),
        browser=lambda _url, _fetch: BrowserReport(False, "no browser in this test"),
    )
    jm = JobManager(repo, settings, runners={ScanModule.WEB_APP: runner}, resolver_factory=MapResolver)
    params = {
        "checklist": True,
        "checklist_api_urls": f"{base}/api/orders/1001?expand=items",
        "checklist_private_urls": f"{base}/api/orders/1001",
        "checklist_admin_urls": f"{base}/api/admin",
        "checklist_user_a_ref": "env:KAVACH_TEST_USER_A",
        "checklist_user_b_ref": "env:KAVACH_TEST_USER_B",
        "checklist_user_b_url": f"{base}/api/me",
    }
    scan, _ = jm.submit(pid, StartScanRequest(module=ScanModule.WEB_APP, targets=[base + "/"], parameters=params, confirmed=True))
    jm.start()
    try:
        done = wait_for(repo, pid, scan.scan_id, terminal, timeout=150)
    finally:
        jm.stop()

    raw = repo.read_scan_output(pid, done.scan_id, "checklist.json")
    rows = {r["no"]: r for s in json.loads(raw)["sections"] for r in s["rows"]}
    expected = {50: "pass", 54: "pass", 57: "pass", 55: "fail", 51: "pass", 62: "pass", 40: "pending", 41: "pending"}
    assert {n: rows[n]["status"] for n in expected} == expected, {n: rows[n] for n in expected}

    findings = repo.list_findings(pid, limit=200).items
    assert [f.rule_id for f in findings if f.rule_id.startswith("WEB-API-")] == ["WEB-API-003"]
    stored = raw.decode() + "".join(f.model_dump_json() for f in findings)
    stored += "".join(repo.get_evidence(pid, e).model_dump_json() for f in findings for e in f.evidence_ids)
    for secret in ("token-of-a", "token-of-b", "order-data-never-stored"):
        assert secret not in stored
