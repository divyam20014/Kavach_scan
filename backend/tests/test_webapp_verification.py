"""Phase 05 verification: edge cases for the web scanner against local fixtures only.

- by default the scanner sends no crafted input (only GET, only URLs that appeared as
  links); active confirmation probes (WEB-SQLI-001/WEB-XSS-001) exist but are opt-in,
  disabled unless a project's scan policy explicitly enables them (TBD-115);
- response caps, content-type limits, redirect validation into excluded paths;
- 503 backoff, and cancellation interrupting a long Retry-After wait;
- every evidence format and every scan output is free of secrets;
- the TLS prober is pure Python: no subprocess output to redact, no "tool missing" skip state.
"""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import pytest
from fastapi.testclient import TestClient

from app.core.settings import RuntimeSettings
from app.integrations.http_client import HttpClientConfig, PinnedHttpTransport
from app.integrations.http_service import HttpService
from app.jobs.manager import JobManager, StartScanRequest
from app.main import create_app
from app.models.common import Confidence, ScanModule, ScanState
from app.models.evidence import MAX_EXCERPT_CHARS
from app.models.project import ScanPolicy
from app.scanners.webapp.evidence import MAX_BODY_WINDOW
from app.scanners.webapp.profile import build_profile
from app.scanners.webapp.rules import RULES, Kind
from app.scanners.webapp.runner import WebAppRunner
from app.scope import MemorySink, ScopeGuard
from app.storage.repository import StorageRepository
from tests.conftest import LOCAL_BASE_URL, LOCAL_CLIENT
from tests.jobhelpers import terminal, wait_for
from tests.test_http_adapters import FakeCtx
from tests.webfixtures import (
    SESSION_SECRET,
    LabHandler,
    MapResolver,
    VictimHandler,
    lab_project,
    lab_servers,
    make_pki,
    server_context,
    start_server,
)


@pytest.fixture
def ports() -> Iterator[tuple[int, int]]:
    with lab_servers() as p:
        yield p


@pytest.fixture
def lab_client(settings: RuntimeSettings, repo: StorageRepository) -> Iterator[TestClient]:
    """An API client whose own job manager resolves and runs exactly like the test's `_jm`.

    The shared `client` fixture starts a second JobManager on the same repository with the real
    system resolver. Both managers poll one queue, so under load that manager could claim the
    test's scan first, fail to resolve `lab.test`, and finish it as "completed" with every URL
    scope-blocked and no evidence (the long-standing intermittent failure of the evidence test).
    """
    app = create_app(
        settings,
        repository=repo,
        job_runners={ScanModule.WEB_APP: WebAppRunner()},
        resolver_factory=MapResolver,
    )
    with TestClient(app, base_url=LOCAL_BASE_URL, client=LOCAL_CLIENT) as test_client:
        yield test_client


def _jm(
    repo: StorageRepository, settings: RuntimeSettings, runner: WebAppRunner | None = None
) -> JobManager:
    return JobManager(
        repo,
        settings,
        runners={ScanModule.WEB_APP: runner or WebAppRunner()},
        resolver_factory=MapResolver,
    )


def _run(
    repo: StorageRepository,
    settings: RuntimeSettings,
    pid: str,
    target: str,
    runner: WebAppRunner | None = None,
    **params: Any,
) -> Any:
    jm = _jm(repo, settings, runner)
    scan, _ = jm.submit(
        pid,
        StartScanRequest(
            module=ScanModule.WEB_APP, targets=[target], parameters=params, confirmed=True
        ),
    )
    jm.start()
    try:
        # 150s, not 90s: TBD-107 traced a real stuck-near-completion failure (in a sibling
        # test using the same shape) to bounded Windows antivirus/indexer retry delays
        # compounding across several sequential output writes on a long-running suite run.
        return wait_for(repo, pid, scan.scan_id, terminal, timeout=150)
    finally:
        jm.stop()


def _out(repo: StorageRepository, pid: str, sid: str, name: str) -> Any:
    return json.loads(repo.read_scan_output(pid, sid, name))


# ---------------------------------------------------------------------- no crafted input


LINKED_QUERIES = {
    "/dberror?id=1",
    "/sqli?id=2",
    "/echo?msg=%3Cb%3Ehello%3C%2Fb%3E",
    "/echo-safe?msg=%3Ci%3Esafe%3C%2Fi%3E",
}


def test_scanner_sends_no_crafted_input(
    repo: StorageRepository, settings: RuntimeSettings, ports: tuple[int, int]
) -> None:
    """Safe mode: only GET and the read-only, non-mutating OPTIONS method-enumeration probe
    (WEB-METHOD-001, one per origin) are ever sent; every query string sent is one that
    appeared in a crawled link."""
    lab, victim = ports
    pid = repo.create_project(lab_project([lab])).project_id
    _run(repo, settings, pid, f"http://lab.test:{lab}/")
    assert {h.method for h in LabHandler.hits} == {"GET", "OPTIONS"}
    assert sum(h.method == "OPTIONS" for h in LabHandler.hits) == 1  # one per origin, not per page
    sent_queries = {h.path for h in LabHandler.hits if "?" in h.path}
    allowed = {unquote(q) for q in LINKED_QUERIES} | {
        unquote(f"/go?next=http%3A%2F%2Fvictim.test%3A{victim}%2Fsteal")
    }
    assert {unquote(q) for q in sent_queries} <= allowed, sent_queries
    # The only non-default header the scanner ever adds is the fixed CORS test Origin.
    origins = {h.headers.get("origin") for h in LabHandler.hits} - {None}
    assert origins == {"https://vapt-cors-check.invalid"}
    assert not any(
        h.headers.get("cookie") or h.headers.get("authorization") for h in LabHandler.hits
    )


def test_active_rules_exist_only_as_opt_in_and_passive_rule_stays_unconfirmed() -> None:
    """TBD-115: active confirmation rules now exist, but only ever as an explicit,
    per-project opt-in (ScanPolicy.active_probes) -- disabled in every default profile,
    never reachable via a scan-start parameter."""
    web = [r for r in RULES.values() if r.rule_id.startswith("WEB-")]
    active = [r for r in web if r.kind == Kind.ACTIVE]
    assert {r.rule_id for r in active} == {
        "WEB-SQLI-001",
        "WEB-SQLI-002",
        "WEB-XSS-001",
        "WEB-REDIR-001",
    }

    default_profile = build_profile({}, ScanPolicy())
    assert not default_profile.enabled("active_sqli")
    assert not default_profile.enabled("active_xss")
    groups = ("active_sqli", "active_xss", "active_sqli_boolean", "active_redirect")
    bypass_attempt = build_profile(dict.fromkeys(groups, True), ScanPolicy())
    for group in groups:
        assert not default_profile.enabled(group)
        assert not bypass_attempt.enabled(group)

    refl = RULES["WEB-REFL-001"]
    assert refl.confidence == Confidence.POTENTIAL and "passive" in refl.title.lower()
    assert "neither confirmed" in refl.summary


def test_active_parameters_are_rejected(
    repo: StorageRepository, settings: RuntimeSettings, ports: tuple[int, int]
) -> None:
    from app.core.errors import ValidationFailedError

    lab, _ = ports
    pid = repo.create_project(lab_project([lab])).project_id
    for name in ("active_sqli", "active_xss", "active_ack", "payloads"):
        with pytest.raises(ValidationFailedError):
            _jm(repo, settings).submit(
                pid,
                StartScanRequest(
                    module=ScanModule.WEB_APP,
                    targets=[f"http://lab.test:{lab}/"],
                    parameters={name: True},
                    confirmed=True,
                ),
            )
    assert LabHandler.hits == []


# ---------------------------------------------------------------------- caps / content types / redirects


def test_response_cap_and_content_type_limits(
    repo: StorageRepository, settings: RuntimeSettings, ports: tuple[int, int]
) -> None:
    lab, _ = ports
    pid = repo.create_project(lab_project([lab], max_response_bytes=64 * 1024)).project_id
    done = _run(
        repo, settings, pid, f"http://lab.test:{lab}/about", seed_paths="/big,/text", max_depth=1
    )
    pages = {
        p["url"].split(f":{lab}", 1)[1]: p
        for p in _out(repo, pid, done.scan_id, "pages.json")["pages"]
    }
    assert pages["/big"]["truncated"] is True and pages["/big"]["bytes"] <= 64 * 1024
    assert pages["/text"]["content_type"] == "text/plain" and pages["/text"]["links_found"] == 0
    assert "/from-plain-text" not in [h.path for h in LabHandler.hits]  # non-HTML is never parsed


def test_redirect_into_excluded_path_is_recorded_not_followed(
    repo: StorageRepository, settings: RuntimeSettings, ports: tuple[int, int]
) -> None:
    lab, _ = ports
    pid = repo.create_project(lab_project([lab])).project_id
    done = _run(
        repo, settings, pid, f"http://lab.test:{lab}/to-private", max_depth=0, respect_robots=False
    )
    page = _out(repo, pid, done.scan_id, "pages.json")["pages"][0]
    assert page["status"] == 302 and "/private/keys" in page["redirect_blocked_to"]
    assert not any(h.path.startswith("/private") for h in LabHandler.hits)
    assert _out(repo, pid, done.scan_id, "summary.json")["redirects_blocked"] == 1


# ---------------------------------------------------------------------- backoff and cancellation


def test_503_retry_after_is_honoured(ports: tuple[int, int]) -> None:
    lab, _ = ports
    guard = ScopeGuard(lab_project([lab]), resolver=MapResolver(), sink=MemorySink())
    ctx = FakeCtx(guard)
    service = HttpService(ctx, PinnedHttpTransport(HttpClientConfig()))
    exchange = service.fetch("GET", f"http://lab.test:{lab}/flaky")
    assert exchange.status == 200 and ctx.sleeps[0] >= 0.9
    assert ctx.counters["rate_limited_responses"] == 1


def test_cancel_interrupts_a_long_retry_after_wait(
    repo: StorageRepository, settings: RuntimeSettings, ports: tuple[int, int]
) -> None:
    lab, _ = ports
    pid = repo.create_project(lab_project([lab])).project_id
    jm = _jm(repo, settings)
    scan, _ = jm.submit(
        pid,
        StartScanRequest(
            module=ScanModule.WEB_APP,
            confirmed=True,
            targets=[f"http://lab.test:{lab}/unavailable"],
            parameters={"respect_robots": False},
        ),
    )
    jm.start()
    try:
        deadline = time.monotonic() + 30
        while (
            not any(h.path == "/unavailable" for h in LabHandler.hits)
            and time.monotonic() < deadline
        ):
            time.sleep(0.05)
        time.sleep(0.5)  # now inside the 25 s Retry-After backoff
        started = time.monotonic()
        jm.cancel(pid, scan.scan_id)
        done = wait_for(repo, pid, scan.scan_id, terminal, timeout=20)
        elapsed = time.monotonic() - started
    finally:
        jm.stop()
    assert done.state == ScanState.CANCELLED and elapsed < 8, elapsed
    assert sum(h.path == "/unavailable" for h in LabHandler.hits) == 1  # no retry after cancel


# ---------------------------------------------------------------------- evidence and outputs


def test_every_evidence_record_and_output_is_bounded_and_secret_free(
    repo: StorageRepository, settings: RuntimeSettings, ports: tuple[int, int], lab_client: TestClient
) -> None:
    client = lab_client
    lab, _ = ports
    pid = repo.create_project(lab_project([lab])).project_id
    done = _run(repo, settings, pid, f"http://lab.test:{lab}/")
    evidence = repo.list_evidence(pid, limit=200).items
    if not evidence:  # report how the scan really ended instead of an uninformative message
        tail = client.get(
            f"/api/projects/{pid}/scans/{done.scan_id}/events", params={"limit": 500}
        ).text[-3000:]
        raise AssertionError(
            f"findings must carry evidence; scan ended {done.model_dump_json()[:1200]}; events tail: {tail}"
        )
    for ev in evidence:
        assert ev.evidence_type in (
            "http_exchange",
            "tls_certificate",
            "text_excerpt",
            "tool_output",
        )
        for text in (ev.request_excerpt, ev.response_excerpt):
            assert len(text) <= MAX_EXCERPT_CHARS and SESSION_SECRET not in text
        if "[body excerpt" in ev.response_excerpt:  # body window is bounded
            body_part = ev.response_excerpt.split("[body excerpt", 1)[1]
            assert len(body_part) <= MAX_BODY_WINDOW + 200
        assert not ev.has_blob  # no response bodies are stored as blobs
    for finding in repo.list_findings(pid, limit=200).items:
        dumped = finding.model_dump_json()
        assert SESSION_SECRET not in dumped
    for kind in ("summary", "coverage", "pages", "profile"):
        body = client.get(f"/api/projects/{pid}/scans/{done.scan_id}/results/{kind}").text
        assert SESSION_SECRET not in body
        # Nothing secret is in these outputs, so redaction must not have wiped any structural
        # field (regression: a "pass" outcome-count key was once redacted as secret-like).
        assert "[REDACTED]" not in body, (kind, body[body.find("[REDACTED]") - 80 :][:200])
    events = client.get(
        f"/api/projects/{pid}/scans/{done.scan_id}/events", params={"limit": 500}
    ).text
    console = client.get(f"/api/projects/{pid}/scans/{done.scan_id}/console").text
    assert SESSION_SECRET not in events and SESSION_SECRET not in console


def test_tls_probe_writes_no_subprocess_output_and_never_relies_on_an_external_tool(
    repo: StorageRepository, settings: RuntimeSettings, tmp_path: Path
) -> None:
    """The TLS prober is pure Python: no subprocess, no raw tool-output file to redact, and
    no "tool not installed" skip state -- every HTTPS origin gets a real protocol probe."""
    pki = make_pki(tmp_path)

    def factory(config: HttpClientConfig) -> PinnedHttpTransport:
        from dataclasses import replace

        return PinnedHttpTransport(replace(config, ssl_context_factory=pki.client_context))

    LabHandler.hits = []
    server = start_server(LabHandler, server_context(pki, "valid"))
    port = server.server_address[1]
    try:
        pid = repo.create_project(lab_project([port], schemes=["https"])).project_id
        done = _run(
            repo,
            settings,
            pid,
            f"https://lab.test:{port}/",
            WebAppRunner(transport_factory=factory),
            max_depth=0,
        )
    finally:
        server.shutdown()
        server.server_close()
    work = repo.scan_work_dir(pid, done.scan_id)
    assert list(work.glob("tls-tool-*.json")) == []  # no external tool, no raw tool output
    assert done.tool_versions == {}  # never populated: there is no external tool to version
    cov = _out(repo, pid, done.scan_id, "coverage.json")["results"]
    tls_rows = {r["rule_id"]: r["outcome"] for r in cov if r["rule_id"] in ("WEB-TLS-005", "WEB-TLS-006")}
    # a real HTTPS origin is present, so the probe always runs: never "skipped" for a missing tool.
    assert tls_rows.get("WEB-TLS-006") in ("observation", "error")
    assert tls_rows.get("WEB-TLS-005") in ("pass", "finding", "error")
    assert VictimHandler.hits == []
