# ruff: noqa: E501
"""Security inspection checklist: probes, row evaluation, exports and an end-to-end scan."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterator
from typing import Any, ClassVar

import pytest
from fastapi.testclient import TestClient

from app.core.settings import RuntimeSettings
from app.integrations.http_service import HttpExchange
from app.integrations.tls_probe import TlsProbeReport
from app.jobs.manager import JobManager, StartScanRequest
from app.models.common import ScanModule, ScanState
from app.scanners.webapp.checklist import evaluate as ev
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
    runner = WebAppRunner(tls_probe=lambda *_a: TlsProbeReport())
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
    expected = {10: "pass", 12: "fail", 15: "fail", 24: "fail", 25: "fail", 26: "pass", 34: "pass", 42: "fail", 43: "fail", 68: "na", 9: "pending", 82: "pending"}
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
