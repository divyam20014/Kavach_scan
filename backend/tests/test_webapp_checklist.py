# ruff: noqa: E501
"""Security inspection checklist: probes, row evaluation, exports and an end-to-end scan."""

from __future__ import annotations

import csv
import io
import json
import socket
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any, ClassVar

import pytest
from fastapi.testclient import TestClient

from app.core.settings import RuntimeSettings
from app.integrations.browser import BrowserReport
from app.integrations.http_client import HttpClientConfig
from app.integrations.http_service import HttpExchange
from app.integrations.tls_probe import CipherProbeReport, TlsProbeReport, probe_weak_ciphers
from app.jobs.manager import JobManager, StartScanRequest
from app.models.common import ScanModule, ScanState
from app.scanners.webapp.checklist import evaluate as ev
from app.scanners.webapp.checklist import urlchecks as uc
from app.scanners.webapp.checklist.export import to_csv, to_html
from app.scanners.webapp.checklist.items import ALL_ITEMS
from app.scanners.webapp.checklist.probes import FILE_PROBES, ProbeFact, classify_file
from app.scanners.webapp.profile import build_profile
from app.scanners.webapp.rules import CheckResult, Outcome
from app.scanners.webapp.runner import WebAppRunner
from app.scope.guard import TransportResponse
from app.storage.repository import StorageRepository
from tests.jobhelpers import terminal, wait_for
from tests.webfixtures import MapResolver, _Logged, lab_project, start_server


def _exchange(status: int, body: bytes, ctype: str = "text/plain") -> HttpExchange:
    response = TransportResponse.__new__(TransportResponse)
    object.__setattr__(response, "status", status)
    object.__setattr__(response, "body", body)
    object.__setattr__(response, "headers", [("Content-Type", ctype)])
    return HttpExchange(method="GET", url="http://x/", response=response)


def _probe(path: str) -> Any:
    return next(p for p in FILE_PROBES if p.path == path)


NOT_FOUND = _exchange(404, b"nope")


@pytest.mark.parametrize(
    ("path", "status", "body", "ctype", "expected"),
    [
        ("/.env", 200, b"DB_PASSWORD=hunter2\n", "text/plain", "fail"),
        ("/.env", 404, b"", "text/plain", "pass"),
        ("/.env", 403, b"denied", "text/plain", "pass"),
        ("/.env", 301, b"", "text/plain", "pass"),
        ("/.env", 500, b"boom", "text/plain", "pending"),
        ("/.env", 200, b"<!doctype html><div id=root></div>", "text/html", "pass"),
        ("/.git/config", 200, b"[core]\n\tbare = false\n", "text/plain", "fail"),
        ("/backup.sql", 200, b"-- MySQL dump 10.13\n", "application/sql", "fail"),
        ("/backup.sql", 200, b"\x1f\x8b opaque", "application/octet-stream", "pending"),
        ("/phpinfo.php", 200, b"<html><title>PHP 8.1.2 - phpinfo()</title>", "text/html", "fail"),
        ("/server-status", 200, b"<html><h1>Apache Server Status for x</h1>", "text/html", "fail"),
        ("/server-status", 200, b"<html>our status page</html>", "text/html", "pass"),
    ],
)
def test_a_file_is_exposed_only_when_its_content_matches(
    path: str, status: int, body: bytes, ctype: str, expected: str
) -> None:
    assert classify_file(_probe(path), _exchange(status, body, ctype), NOT_FOUND)[0] == expected


def test_a_site_answering_200_with_the_same_body_for_anything_passes() -> None:
    same = b"ok"
    assert classify_file(_probe("/config.bak"), _exchange(200, same), _exchange(200, same))[0] == "pass"


def test_no_answer_is_pending_not_pass() -> None:
    failed = HttpExchange(method="GET", url="http://x/", error_kind="timeout", error="timed out")
    assert classify_file(_probe("/.env"), failed, NOT_FOUND)[0] == "pending"


# ---------------------------------------------------------------------- row evaluation


def _page(url: str = "https://a.test/", **over: Any) -> ev.ResponseFact:
    values: dict[str, Any] = {
        "url": url, "status": 200, "html": True, "password_form": False, "sets_cookie": False,
        "referrer_policy": "strict-origin-when-cross-origin",
        "permissions_policy": "camera=(), microphone=(), geolocation=(self)",
        "hsts": "max-age=31536000", "xss_protection": "0", "frame_options": "SAMEORIGIN", "cache_control": None,
    }
    values.update(over)
    return ev.ResponseFact(**values)


def _rows(
    results: list[CheckResult] | None = None,
    pages: list[ev.ResponseFact] | None = None,
    facts: list[ProbeFact] | None = None,
    ports: dict[str, Any] | None = None,
) -> dict[int, dict[str, Any]]:
    data = ev.build_checklist(
        results=results or [], observations=ev.Observations(pages or []), facts=facts or [],
        hosts={"a.test"}, targets=["https://a.test/"], port_snapshot=ports, stopped="",
    )
    return {r["no"]: r for s in data["sections"] for r in s["rows"]}


def test_there_are_82_rows_numbered_like_the_sign_off_sheet() -> None:
    assert [i.no for i in ALL_ITEMS] == list(range(1, 83))


def test_nothing_passes_when_nothing_ran() -> None:
    assert {r["status"] for r in _rows().values()} == {"pending"}


@pytest.mark.parametrize(
    ("row", "override", "expected"),
    [
        (12, {}, "pass"),
        (12, {"referrer_policy": "unsafe-url"}, "fail"),
        (12, {"referrer_policy": "no-referrer, unsafe-url"}, "fail"),
        (12, {"referrer_policy": None}, "fail"),
        (13, {}, "pass"),
        (13, {"permissions_policy": "camera=(), microphone=()"}, "fail"),
        (13, {"permissions_policy": "camera=*, microphone=(), geolocation=()"}, "fail"),
        (14, {}, "pass"),
        (14, {"hsts": "max-age=15552000"}, "fail"),
        (14, {"hsts": None}, "fail"),
        (16, {}, "pass"),
        (16, {"xss_protection": None}, "pass"),
        (16, {"xss_protection": "1; mode=block"}, "fail"),
        (61, {"password_form": True, "cache_control": "no-store"}, "pass"),
        (61, {"password_form": True, "cache_control": "private, max-age=600"}, "fail"),
        (61, {}, "pending"),
        (58, {"sets_cookie": True, "cache_control": "no-cache"}, "pass"),
        (58, {"sets_cookie": True}, "fail"),
    ],
)
def test_header_rows(row: int, override: dict[str, Any], expected: str) -> None:
    assert _rows(pages=[_page(**override)])[row]["status"] == expected


def _tls(protocols: dict[str, bool]) -> list[CheckResult]:
    return [CheckResult("WEB-TLS-006", Outcome.OBSERVATION, "https://a.test", "", data={"protocols": protocols})]


def test_legacy_tls_is_pending_when_this_machine_could_not_test_it() -> None:
    rows = _rows(_tls({"TLS 1.2": True, "TLS 1.3": True}))
    assert (rows[6]["status"], rows[7]["status"], rows[8]["status"]) == ("pass", "pass", "pending")
    all_tested = {"TLS 1.0": False, "TLS 1.1": False, "TLS 1.2": True, "TLS 1.3": False}
    rows = _rows(_tls(all_tested))
    assert (rows[7]["status"], rows[8]["status"]) == ("fail", "pass")
    assert _rows(_tls({**all_tested, "TLS 1.1": True}))[8]["status"] == "fail"


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        ("certificate has expired", ("fail", "fail", "pending")),
        ("Hostname mismatch, certificate is not valid for 'a.test'", ("fail", "pending", "fail")),
        ("self-signed certificate", ("fail", "pending", "pending")),
    ],
)
def test_certificate_failures_are_attributed_to_the_right_row(error: str, expected: tuple[str, ...]) -> None:
    rows = _rows([CheckResult("WEB-TLS-003", Outcome.FINDING, "https://a.test/", error)])
    assert (rows[1]["status"], rows[2]["status"], rows[3]["status"]) == expected


def test_worst_origin_wins() -> None:
    facts = [ProbeFact(24, "pass", "site: 404"), ProbeFact(24, "fail", "api: exposed")]
    assert _rows(facts=facts)[24]["status"] == "fail"


def test_sql_injection_does_not_pass_without_an_injection_test() -> None:
    clean = [CheckResult("WEB-DBERR-001", Outcome.PASS, "https://a.test", "no error text")]
    assert _rows(clean)[56]["status"] == "pending"
    probed = [*clean, CheckResult("WEB-SQLI-001", Outcome.PASS, "https://a.test/p", "no signature")]
    assert _rows(probed)[56]["status"] == "pass"


def test_wildcard_cors_fails_the_origin_row_but_not_the_credentials_row() -> None:
    rows = _rows([CheckResult("WEB-CORS-001", Outcome.OBSERVATION, "https://a.test/", "wildcard")])
    assert (rows[52]["status"], rows[53]["status"]) == ("fail", "pass")


def test_open_ports_row_uses_the_port_scan() -> None:
    def snapshot(open_ports: list[int], tested: int) -> dict[str, Any]:
        return {"hosts": {"a.test": {"open_ports": open_ports, "tested_ports": list(range(tested))}}}

    assert _rows(ports=snapshot([80, 443], 70))[76]["status"] == "pass"
    assert _rows(ports=snapshot([443, 3306], 70))[76]["status"] == "pending"
    assert _rows(ports=snapshot([443], 2))[76]["status"] == "pending"
    assert _rows()[76]["status"] == "pending"


def test_exports_escape_html_and_neutralise_formulas() -> None:
    data = ev.build_checklist(
        results=[], observations=ev.Observations(), facts=[ProbeFact(24, "fail", "=HYPERLINK(1)<script>alert(1)</script>")],
        hosts=set(), targets=["https://a.test/<b>"], port_snapshot=None, stopped="",
    )
    html = to_html(data).decode()
    assert "<script>" not in html and "&lt;script&gt;" in html and "a.test/<b>" not in html
    rows = list(csv.reader(io.StringIO(to_csv(data).decode("utf-8-sig"))))
    assert len(rows) == 83
    assert next(r for r in rows if r[0] == "24")[5].startswith("'=")


def test_sensitive_file_probing_is_enabled_only_by_the_checklist_option() -> None:
    policy = lab_project([80]).scan_policy
    assert not build_profile({}, policy).enabled("sensitive_files")
    assert build_profile({"checklist": True}, policy).enabled("sensitive_files")


# ---------------------------------------------------------------------- end to end


class LeakyHandler(_Logged):
    """A site with an exposed .env and .git/config, TRACE enabled and a reflecting preflight."""

    hits: ClassVar[list[Any]] = []

    def do_GET(self) -> None:  # noqa: N802
        self._record()
        if self.path == "/":
            self._send(200, b"<!doctype html><html><body>home</body></html>", [("X-Content-Type-Options", "nosniff")])
        elif self.path == "/.env":
            self._send(200, b"DB_PASSWORD=planted-value-never-stored\n", ctype="text/plain")
        elif self.path == "/.git/config":
            self._send(200, b"[core]\n\trepositoryformatversion = 0\n", ctype="text/plain")
        else:
            self._send(404, b"not found", ctype="text/plain")

    def do_TRACE(self) -> None:  # noqa: N802
        self._record()
        self._send(200, str(self.headers).encode(), ctype="message/http")

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._record()
        self._send(204, b"", [("Access-Control-Allow-Origin", self.headers.get("Origin") or "none")])


@pytest.fixture
def leaky() -> Iterator[int]:
    LeakyHandler.hits = []
    server = start_server(LeakyHandler)
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def _run(repo: StorageRepository, settings: RuntimeSettings, port: int, **params: Any) -> tuple[str, Any]:
    pid = repo.create_project(lab_project([port])).project_id
    runner = WebAppRunner(
        tls_probe=lambda *_a: TlsProbeReport(),
        browser=lambda _url, _fetch: BrowserReport(False, "no browser in this test"),
    )
    jm = JobManager(repo, settings, runners={ScanModule.WEB_APP: runner}, resolver_factory=MapResolver)
    scan, _ = jm.submit(pid, StartScanRequest(module=ScanModule.WEB_APP, targets=[f"http://lab.test:{port}/"], parameters=params, confirmed=True))
    jm.start()
    try:
        return pid, wait_for(repo, pid, scan.scan_id, terminal, timeout=150)
    finally:
        jm.stop()


def test_checklist_scan_end_to_end(repo: StorageRepository, settings: RuntimeSettings, leaky: int) -> None:
    pid, done = _run(repo, settings, leaky, checklist=True)
    assert done.state in (ScanState.COMPLETED, ScanState.COMPLETED_WITH_WARNINGS), done.final_reason

    raw = repo.read_scan_output(pid, done.scan_id, "checklist.json")
    rows = {r["no"]: r for s in json.loads(raw)["sections"] for r in s["rows"]}
    assert len(rows) == 82
    expected = {10: "pass", 12: "fail", 15: "fail", 24: "fail", 25: "fail", 26: "pass", 34: "pass", 42: "fail", 43: "fail", 68: "na", 9: "pending", 35: "pass", 37: "pending", 66: "fail", 69: "pass", 70: "pending", 82: "pending"}
    assert {n: rows[n]["status"] for n in expected} == expected, {n: rows[n] for n in expected}

    findings = repo.list_findings(pid, limit=200).items
    files = sorted(f.url or "" for f in findings if f.rule_id == "WEB-FILE-001")
    assert files == [f"http://lab.test:{leaky}/.env", f"http://lab.test:{leaky}/.git/config"]
    stored = raw.decode() + "".join(repo.get_evidence(pid, e).model_dump_json() for f in findings for e in f.evidence_ids)
    assert "planted-value-never-stored" not in stored
    assert any(h.method == "TRACE" for h in LeakyHandler.hits)


def test_an_ordinary_web_scan_sends_none_of_the_checklist_probes(repo: StorageRepository, settings: RuntimeSettings, leaky: int) -> None:
    _pid, done = _run(repo, settings, leaky)
    assert "work/checklist.json" not in done.output_refs
    paths = {h.path for h in LeakyHandler.hits}
    assert not paths & {p.path for p in FILE_PROBES}
    assert not any(h.method == "TRACE" for h in LeakyHandler.hits)


def test_export_endpoint(client: TestClient, repo: StorageRepository, settings: RuntimeSettings, leaky: int) -> None:
    pid, done = _run(repo, settings, leaky, checklist=True)
    base = f"/api/projects/{pid}/scans/{done.scan_id}/checklist/export"
    html = client.get(base)
    assert html.status_code == 200 and "Final Inspection Summary" in html.text
    as_csv = client.get(base, params={"format": "csv"})
    assert as_csv.status_code == 200 and "attachment" in as_csv.headers["content-disposition"]
    assert client.get(base, params={"format": "exe"}).status_code == 422


# ---------------------------------------------------------------------- URL checks


class _Service:
    """Answers from a function of (method, url) and remembers what was asked."""

    def __init__(self, answer: Callable[[str, str], HttpExchange]) -> None:
        self.answer = answer
        self.sent: list[tuple[str, str]] = []

    def fetch(self, method: str, url: str, **_kw: Any) -> Any:
        self.sent.append((method, url))
        return self.answer(method, url)


def _always(status: int, body: bytes = b"") -> Any:
    return _Service(lambda _m, _u: _exchange(status, body))


def _down(kind: str = "network") -> Any:
    return _Service(lambda m, u: HttpExchange(method=m, url=u, error_kind=kind, error="boom"))


def _statuses(outcome: uc.Outcome2) -> dict[int, str]:
    return {f.row: f.status for f in outcome[1]}


@pytest.mark.parametrize(("status", "expected"), [(200, "pass"), (302, "pass"), (405, "fail"), (500, "pending")])
def test_get_and_head(status: int, expected: str) -> None:
    assert _statuses(uc.read_methods("https://a.test", _always(status))) == {35: expected, 36: expected}


@pytest.mark.parametrize(("status", "expected"), [(405, "pass"), (403, "pass"), (200, "fail"), (204, "fail"), (404, "pending")])
def test_write_methods(status: int, expected: str) -> None:
    service = _always(status)
    outcome = uc.write_methods("https://a.test", service)
    assert _statuses(outcome) == {37: expected, 38: expected, 39: expected}
    assert bool(outcome[0]) == (expected == "fail")
    assert all(url.startswith("https://a.test/kavach-method-check-") for _m, url in service.sent)


@pytest.mark.parametrize(
    ("origin", "answer", "row", "expected"),
    [
        ("http://a.test", _always(200), 66, "fail"),
        ("http://a.test", _always(301), 66, "fail"),
        ("https://a.test", _always(421), 67, "pass"),
        ("https://a.test", _down(), 67, "pass"),
        ("https://a.test", _down("blocked"), 67, "pending"),
        ("https://a.test", _always(502), 67, "pending"),
    ],
)
def test_unknown_host(origin: str, answer: Any, row: int, expected: str) -> None:
    assert _statuses(uc.unknown_host(origin, _always(200), answer, "x.invalid")) == {row: expected}


def test_unknown_host_is_not_judged_when_the_site_is_down() -> None:
    assert _statuses(uc.unknown_host("http://a.test", _down(), _down(), "x.invalid")) == {66: "pending"}


def test_the_client_allows_put_delete_and_a_foreign_host_name_only_when_asked() -> None:
    assert not any(HttpClientConfig().allows(m) for m in ("PUT", "DELETE", "TRACE", "PATCH"))
    probe = HttpClientConfig(allow_write_probe=True)
    assert probe.allows("PUT") and probe.allows("DELETE") and not probe.allows("PATCH")
    assert HttpClientConfig(host_override="kavach-1.invalid").host_override
    for name in ("victim.example.com", "a.invalid\r\nX-Injected: 1", "169.254.169.254"):
        with pytest.raises(ValueError):
            HttpClientConfig(host_override=name)


def _secret() -> str:
    return "AKIA" + "Q3EGRTZXK7NBVW2P"  # assembled here so the file holds no key-shaped literal


def test_a_key_inside_a_minified_bundle_is_found_and_not_repeated() -> None:
    filler = ";".join(f"var v{i}=function(){{return {i}}}" for i in range(4000))
    text = filler + f';var cfg={{accessKeyId:"{_secret()}"}};' + filler
    outcome = uc.javascript_secrets([uc.Asset("https://a.test/app.js", text)], [], lambda: None)
    assert _statuses(outcome) == {69: "fail"}
    assert [r.rule_id for r in outcome[0]] == ["WEB-JS-001"]
    assert _secret() not in repr(outcome)


def test_clean_scripts_pass_only_with_full_coverage() -> None:
    clean = [uc.Asset("https://a.test/app.js", "console.log(1 + 1)")]
    assert _statuses(uc.javascript_secrets(clean, [], lambda: None)) == {69: "pass"}
    assert _statuses(uc.javascript_secrets(clean, ["cdn not fetched"], lambda: None)) == {69: "pending"}
    assert _statuses(uc.javascript_secrets([], [], lambda: None)) == {69: "pending"}


@pytest.mark.parametrize(
    ("status", "body", "expected"),
    [
        (200, b'{"version":3,"sources":["a.ts"],"sourcesContent":["const a = 1"]}', "fail"),
        (200, b'{"version":3,"sources":["a.ts"]}', "pass"),
        (200, b"<!doctype html>", "pass"),
        (404, b"", "pass"),
        (500, b"", "pending"),
    ],
)
def test_source_maps(status: int, body: bytes, expected: str) -> None:
    policy: Any = type("P", (), {"is_target_in_scope": staticmethod(lambda _u: type("D", (), {"allowed": True}))})
    service = _always(status, body)
    assets = [uc.Asset("https://a.test/js/app.js", "x()\n//# sourceMappingURL=app.js.map")]
    outcome = uc.source_maps(assets, [], service, policy, lambda: None)
    assert _statuses(outcome) == {32: expected, 71: expected}
    assert service.sent == [("GET", "https://a.test/js/app.js.map")]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('fetch("https://api.a.test/v1/users")', "pass"),
        ('fetch("http://api.a.test/v1/users")', "fail"),
        ('const base = "https://192.168.1.20/api"', "fail"),
        ('fetch("/api/users")', "pending"),
        ('a.href = "http://www.w3.org/2000/svg"', "pending"),
    ],
)
def test_api_endpoints(text: str, expected: str) -> None:
    assert _statuses(uc.api_endpoints([uc.Asset("https://a.test/app.js", text)])) == {73: expected}


def test_waf_sends_the_attack_shaped_request_only_when_allowed() -> None:
    service = _Service(lambda _m, url: _exchange(403 if "?" in url else 200, b""))
    assert _statuses(uc.waf("https://a.test", service, send_test_request=False)) == {77: "pending"}
    assert len(service.sent) == 1
    assert _statuses(uc.waf("https://a.test", service, send_test_request=True)) == {77: "pass"}
    assert _statuses(uc.waf("https://a.test", _always(200), send_test_request=True)) == {77: "pending"}


_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl"


@pytest.mark.parametrize(
    ("report", "authenticated", "expected"),
    [
        (BrowserReport(False, "no browser"), False, {23: "pending", 70: "pending"}),
        (BrowserReport(True, "", [("localStorage", "theme", "dark")], []), False, {23: "pending", 70: "pass"}),
        (BrowserReport(True, "", [("localStorage", "theme", "dark")], []), True, {23: "pass", 70: "pass"}),
        (BrowserReport(True, "", [("sessionStorage", "u", _JWT)], []), False, {23: "fail", 70: "pass"}),
        (BrowserReport(True, "", [], ["failed to read /var/www/app/config.php"]), False, {23: "pending", 70: "fail"}),
    ],
)
def test_browser_rows(report: BrowserReport, authenticated: bool, expected: dict[int, str]) -> None:
    outcome = uc.browser_checks("https://a.test/", report, authenticated=authenticated)
    assert _statuses(outcome) == expected
    assert _JWT not in repr(outcome) and "config.php" not in repr(outcome)


# ---------------------------------------------------------------------- weak cipher probe


@contextmanager
def _tls_server(supported: set[int]) -> Iterator[int]:
    """Reads a ClientHello and answers with a ServerHello for the first suite it supports, else an alert."""
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.2)
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                continue
            with conn, conn.makefile("rb") as stream:
                head = stream.read(5)
                hello = stream.read(int.from_bytes(head[3:5], "big"))
                at = 4 + 2 + 32 + 1
                size = int.from_bytes(hello[at : at + 2], "big")
                offered = [int.from_bytes(hello[i : i + 2], "big") for i in range(at + 2, at + 2 + size, 2)]
                chosen = next((s for s in offered if s in supported), None)
                if chosen is None:
                    conn.sendall(b"\x15\x03\x03\x00\x02\x02\x28")
                    continue
                body = b"\x03\x03" + bytes(32) + b"\x00" + chosen.to_bytes(2, "big") + b"\x00"
                message = b"\x02" + len(body).to_bytes(3, "big") + body
                conn.sendall(b"\x16\x03\x03" + len(message).to_bytes(2, "big") + message)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        stop.set()
        thread.join(timeout=2)
        listener.close()


@pytest.mark.parametrize(
    ("supported", "status", "mention"),
    [
        ({0xC02F}, "refused", "refused all"),
        ({0xC02F, 0x000A, 0x0005}, "accepted", "DES-CBC3-SHA, RC4-SHA"),
        (set(), "inconclusive", "did not answer"),
    ],
)
def test_weak_cipher_probe(supported: set[int], status: str, mention: str) -> None:
    with _tls_server(supported) as port:
        report = probe_weak_ciphers("127.0.0.1", port, "a.test", timeout=3)
    assert report.status == status and mention in report.detail


# ---------------------------------------------------------------------- cookie and cache rows

_NOW = datetime(2026, 6, 1, tzinfo=UTC)


def _cookie_status(row: int, *headers: str, url: str = "https://app.a.test/") -> str:
    observations = ev.Observations(cookies=[ev.parse_cookie(url, h) for h in headers])
    data = ev.build_checklist(
        results=[], observations=observations, facts=[], hosts=set(), targets=[], port_snapshot=None, stopped="", now=_NOW,
    )
    assert "s3cretvalue" not in json.dumps(data)
    return str(next(r["status"] for s in data["sections"] for r in s["rows"] if r["no"] == row))


@pytest.mark.parametrize(
    ("row", "header", "expected"),
    [
        (21, "sessionid=s3cretvalue; Secure", "pass"),
        (21, "sessionid=s3cretvalue; Max-Age=3600", "pass"),
        (21, "sessionid=s3cretvalue; Max-Age=31536000", "fail"),
        (21, "prefs=s3cretvalue; Max-Age=31536000", "pass"),
        (21, "prefs=s3cretvalue; Expires=Wed, 01 Jan 2031 00:00:00 GMT", "fail"),
        (21, "prefs=; Max-Age=0", "pending"),
        (22, "a=s3cretvalue", "pass"),
        (22, "a=s3cretvalue; Domain=app.a.test", "pass"),
        (22, "a=s3cretvalue; Domain=.a.test", "fail"),
    ],
)
def test_cookie_rows(row: int, header: str, expected: str) -> None:
    assert _cookie_status(row, header) == expected


@pytest.mark.parametrize(
    ("row", "override", "expected"),
    [
        (59, {"pragma": "no-cache"}, "pass"),
        (59, {}, "fail"),
        (60, {"expires": "0"}, "pass"),
        (60, {"expires": "Thu, 01 Jan 1970 00:00:00 GMT"}, "pass"),
        (60, {"expires": "Wed, 01 Jan 2099 00:00:00 GMT"}, "fail"),
        (60, {}, "fail"),
    ],
)
def test_legacy_cache_header_rows(row: int, override: dict[str, Any], expected: str) -> None:
    assert _rows(pages=[_page(password_form=True, **override)])[row]["status"] == expected


@pytest.mark.parametrize(("status", "expected"), [("accepted", Outcome.FINDING), ("refused", Outcome.PASS), ("inconclusive", Outcome.ERROR)])
def test_cipher_report_becomes_row_9(status: str, expected: Outcome) -> None:
    result = CheckResult("WEB-TLS-007", expected, "https://a.test", CipherProbeReport(status, "detail").detail)
    want = {Outcome.FINDING: "fail", Outcome.PASS: "pass", Outcome.ERROR: "pending"}[expected]
    assert _rows([result])[9]["status"] == want


# ---------------------------------------------------------------------- opt-in, end to end


def test_put_and_delete_are_not_sent_without_the_option(repo: StorageRepository, settings: RuntimeSettings, leaky: int) -> None:
    _run(repo, settings, leaky, checklist=True)
    assert not {h.method for h in LeakyHandler.hits} & {"POST", "PUT", "DELETE"}


def test_the_option_sends_each_write_method_to_a_random_path(repo: StorageRepository, settings: RuntimeSettings, leaky: int, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(self: Any) -> None:
        self._record()
        self._send(405, b"no")

    for method in ("POST", "PUT", "DELETE"):
        monkeypatch.setattr(LeakyHandler, f"do_{method}", refuse, raising=False)
    pid, done = _run(repo, settings, leaky, checklist=True, checklist_write_methods=True)
    writes = [h for h in LeakyHandler.hits if h.method in ("POST", "PUT", "DELETE")]
    assert {h.method for h in writes} == {"POST", "PUT", "DELETE"}
    assert all(h.path.startswith("/kavach-method-check-") for h in writes)
    rows = {r["no"]: r for s in json.loads(repo.read_scan_output(pid, done.scan_id, "checklist.json"))["sections"] for r in s["rows"]}
    assert [rows[n]["status"] for n in (37, 38, 39)] == ["pass", "pass", "pass"]
