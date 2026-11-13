"""Phase 06 verification: changing/private IPs, coverage honesty, and secret-free evidence.
Local fixtures only."""

from __future__ import annotations

import json
from typing import Any

from app.core.settings import RuntimeSettings
from app.jobs.manager import JobManager, StartScanRequest
from app.models.common import ScanModule
from app.scanners.surface.runner import SurfaceRunner
from app.storage.repository import StorageRepository
from tests.jobhelpers import terminal, wait_for
from tests.surfacefixtures import surface_dns, surface_project


def _mgr(repo: StorageRepository, settings: RuntimeSettings, runner: SurfaceRunner) -> JobManager:
    return JobManager(
        repo, settings, runners={ScanModule.ATTACK_SURFACE: runner}, resolver_factory=surface_dns
    )


def _runner(**kw: Any) -> SurfaceRunner:
    kw.setdefault("connect_timeout", 1.0)
    kw.setdefault("banner_timeout", 0.4)
    return SurfaceRunner(**kw)


def _scan(
    repo: StorageRepository, jm: JobManager, pid: str, targets: list[str], **params: Any
) -> Any:
    scan, _ = jm.submit(
        pid,
        StartScanRequest(
            module=ScanModule.ATTACK_SURFACE, targets=targets, parameters=params, confirmed=True
        ),
    )
    jm.start()
    try:
        # Confirmed directly (TBD-107): under a loaded full-suite run, a real failure here
        # traced to the summary stage's own several sequential `atomic_write_bytes` calls,
        # each with a bounded (5s) Windows antivirus/indexer retry-on-PermissionError
        # (`storage/atomic.py::_replace_with_retry`, the project's own already-documented
        # risk R2 in ARCHITECTURE.md) -- not an HTTP timing issue. A wider outer margin
        # here absorbs several such retries compounding on an already-busy machine.
        return wait_for(repo, pid, scan.scan_id, terminal, timeout=150)
    finally:
        jm.stop()


def _out(repo: StorageRepository, pid: str, sid: str, name: str) -> Any:
    return json.loads(repo.read_scan_output(pid, sid, name))


# ---------------------------------------------------------------------- changing / private IPs


def test_changing_dns_answer_is_revalidated_each_scan(
    repo: StorageRepository, settings: RuntimeSettings
) -> None:
    """Re-resolution happens every scan; an in-scope host that 'rebinds' from an allowed
    loopback address to a private one is blocked and never connected the second time."""
    from tests.surfacefixtures import RecordsResolver

    resolver = RecordsResolver(table={"lab.test": ["127.0.0.1"], "a.lab.test": ["127.0.0.1"]})
    pid = repo.create_project(surface_project([80], hosts=["lab.test", "a.lab.test"])).project_id

    def run() -> Any:
        jm = JobManager(
            repo,
            settings,
            runners={ScanModule.ATTACK_SURFACE: _runner()},
            resolver_factory=lambda: resolver,
        )
        return _scan(repo, jm, pid, ["lab.test"], hosts="a.lab.test", ports="80")

    first = run()
    # first scan: a.lab.test -> 127.0.0.1, allowed via the override, so it is eligible/checked
    assert resolver.calls.count("a.lab.test") >= 1
    s1 = _out(repo, pid, first.scan_id, "summary.json")
    assert "a.lab.test" in s1["hosts_checked"]

    # it 'rebinds' to a private address: re-resolved, now blocked, never connected
    resolver.table["a.lab.test"] = ["10.1.2.3"]
    second = run()
    assert resolver.calls.count("a.lab.test") >= 2  # re-resolved, not cached from the first scan
    s2 = _out(repo, pid, second.scan_id, "summary.json")
    assert s2["dns"]["blocked_addresses"] >= 1
    assert "a.lab.test" in s2["hosts_not_checked"]
    hosts = _out(repo, pid, second.scan_id, "hosts.json")
    assert hosts["dns"]["a.lab.test"]["blocked"]


def test_out_of_scope_host_is_never_resolved(
    repo: StorageRepository, settings: RuntimeSettings
) -> None:
    from tests.surfacefixtures import RecordsResolver

    resolver = RecordsResolver(table=surface_dns().table, cnames=surface_dns().cnames)
    pid = repo.create_project(surface_project([80])).project_id
    jm = JobManager(
        repo,
        settings,
        runners={ScanModule.ATTACK_SURFACE: _runner()},
        resolver_factory=lambda: resolver,
    )
    done = _scan(repo, jm, pid, ["lab.test"], hosts="elsewhere.example", ports="80")
    # elsewhere.example is out of scope: it is classified but never resolved.
    assert "elsewhere.example" not in resolver.calls
    summary = _out(repo, pid, done.scan_id, "summary.json")
    assert summary["candidates_by_status"].get("out_of_scope", 0) == 1


def test_coverage_does_not_imply_all_ports_scanned(
    repo: StorageRepository, settings: RuntimeSettings
) -> None:
    pid = repo.create_project(surface_project([80, 443])).project_id
    done = _scan(repo, _mgr(repo, settings, _runner()), pid, ["lab.test"], ports="80,443,9999")
    summary = _out(repo, pid, done.scan_id, "summary.json")
    # explicit list only; 9999 not in scope is reported, total tested is exactly 2
    assert summary["ports_tested"] == [80, 443]
    assert set(summary["ports_not_tested"]) == {"9999"}
    coverage = _out(repo, pid, done.scan_id, "coverage.json")["results"]
    cov = next(r for r in coverage if r["rule_id"] == "SURF-COV-001")
    assert "2 port(s) tested" in cov["rationale"]
    # the summary never claims a full/complete port scan
    assert "all ports" not in json.dumps(summary).lower()


# ---------------------------------------------------------------------- redaction / passivity


def test_tcp_probe_sends_nothing_to_the_service(
    repo: StorageRepository, settings: RuntimeSettings
) -> None:
    from tests.surfacefixtures import BannerServer

    svc = BannerServer(b"SSH-2.0-OpenSSH_9.0\r\n")
    try:
        pid = repo.create_project(surface_project([svc.port])).project_id
        _scan(repo, _mgr(repo, settings, _runner()), pid, ["lab.test"], ports=str(svc.port))
    finally:
        received = svc.received
        svc.close()
    # the banner was read, but the scanner must never have written anything to the socket
    assert received == b"", received


def test_banner_secret_never_reaches_outputs_or_evidence(
    repo: StorageRepository, settings: RuntimeSettings
) -> None:
    from tests.surfacefixtures import BannerServer

    secret = "api_key=sk_live_ZZZ987654321abc"  # noqa: S105 - fixture value that must be redacted
    svc = BannerServer(f"220 FTP ready {secret} token=qwerty12345\r\n".encode())
    try:
        pid = repo.create_project(surface_project([svc.port])).project_id
        done = _scan(repo, _mgr(repo, settings, _runner()), pid, ["lab.test"], ports=str(svc.port))
    finally:
        svc.close()
    blob = b""
    for path in repo.root.rglob("*"):
        if path.is_file() and pid in str(path):
            blob += path.read_bytes()
    assert blob and b"sk_live_ZZZ987654321abc" not in blob and b"qwerty12345" not in blob
    assert done.scan_id


def test_reports_disclose_passive_source_and_connect_scan_method(
    repo: StorageRepository, settings: RuntimeSettings
) -> None:
    pid = repo.create_project(surface_project([80])).project_id
    done = _scan(repo, _mgr(repo, settings, _runner()), pid, ["lab.test"], ports="80")
    summary = _out(repo, pid, done.scan_id, "summary.json")
    assert summary["port_method"] == "connect"
    assert summary["tool_versions"] == {}  # no external tool ever ran
    profile = _out(repo, pid, done.scan_id, "profile.json")
    assert any(src["name"] == "crtsh" for src in profile["sources"])
