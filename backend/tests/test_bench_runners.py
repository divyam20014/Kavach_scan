"""Benchmark harness: running Kavach and the optional reference tools, without needing them installed."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from bench import runners  # noqa: E402
from bench.datasets import seed_secrets_repo  # noqa: E402

DATA = Path(__file__).parent / "bench_data"


def _fake_tool(monkeypatch: pytest.MonkeyPatch, *, returncode: int = 0, stdout: str = "",
               stderr: str = "", report: str | None = None,
               raises: Exception | None = None) -> list[tuple[list[str], dict[str, str]]]:
    """Pretend every reference tool is installed and `_execute` returns the given result."""
    calls: list[tuple[list[str], dict[str, str]]] = []
    monkeypatch.setattr(runners.shutil, "which", lambda name: f"/fake/{name}")

    def fake_execute(argv, timeout, env=None):  # type: ignore[no-untyped-def]
        calls.append((list(argv), dict(env or {})))
        if argv[-1] == "--version":
            return 0, "9.9.9\n", ""
        if raises:
            raise raises
        if report is not None and "--report-path" in argv:
            Path(argv[argv.index("--report-path") + 1]).write_text(report, encoding="utf-8")
        return returncode, stdout, stderr

    monkeypatch.setattr(runners, "_execute", fake_execute)
    return calls


def test_unavailable_tool_is_not_an_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(runners.shutil, "which", lambda name: None)
    r = runners.run_tool("gitleaks", "secrets", tmp_path)
    assert (r.status, r.findings) == ("unavailable", [])
    assert runners.available("gitleaks") is False
    assert runners.available("kavach") is True


def test_nonzero_exit_with_valid_output_is_ok(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _fake_tool(monkeypatch, returncode=1, report=(DATA / "gitleaks.json").read_text(encoding="utf-8"))
    r = runners.run_tool("gitleaks", "secrets", tmp_path)
    assert r.status == "ok"
    assert len(r.findings) == 2
    assert r.version == "9.9.9"


def test_nonzero_exit_without_output_is_failed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _fake_tool(monkeypatch, returncode=2, stdout="", stderr="boom")
    r = runners.run_tool("gitleaks", "secrets", tmp_path)
    assert r.status == "failed"
    assert "boom" in r.detail


def test_timeout_is_reported(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _fake_tool(monkeypatch, raises=subprocess.TimeoutExpired(cmd="x", timeout=1))
    assert runners.run_tool("gitleaks", "secrets", tmp_path, timeout=1).status == "timeout"


def test_malformed_output_marks_failed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    _fake_tool(monkeypatch, returncode=0, stdout='{"results": [')
    r = runners.run_tool("semgrep", "sast", tmp_path, rules_dir=rules)
    assert r.status == "failed"
    assert "semgrep" in r.detail


def test_semgrep_stdout_is_parsed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    _fake_tool(monkeypatch, stdout=(DATA / "semgrep.json").read_text(encoding="utf-8"))
    r = runners.run_tool("semgrep", "sast", tmp_path, rules_dir=rules)
    assert r.status == "ok"
    assert r.findings[0].vuln_class == "cwe-89"


def test_build_argv_never_uses_shell_strings(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    cache = tmp_path / "cache"
    rules.mkdir()
    cache.mkdir()
    for tool, area in (("semgrep", "sast"), ("trivy", "sca"), ("gitleaks", "secrets")):
        (cache / "db").mkdir(exist_ok=True)
        (cache / "db" / "trivy.db").write_bytes(b"x")
        argv = runners.build_argv(tool, area, tmp_path, tmp_path / "out.json",
                                  rules_dir=rules, cache_dir=cache)
        assert argv is not None
        assert argv[0] == tool
        assert all(isinstance(a, str) and a for a in argv)


def test_tool_area_coverage(tmp_path: Path) -> None:
    assert runners.build_argv("gitleaks", "sast", tmp_path, None) is None
    assert runners.build_argv("trivy", "secrets", tmp_path, None) is None
    assert runners.build_argv("semgrep", "sca", tmp_path, None) is None


def test_semgrep_refuses_registry_configs_and_needs_local_rules(tmp_path: Path) -> None:
    assert runners.build_argv("semgrep", "sast", tmp_path, None, rules_dir=None) is None
    rules = tmp_path / "rules"
    rules.mkdir()
    argv = runners.build_argv("semgrep", "sast", tmp_path, None, rules_dir=rules)
    assert argv is not None
    assert "--metrics=off" in argv and "--disable-version-check" in argv
    assert not any(a.startswith("p/") or a.startswith("r/") or a.startswith("http") for a in argv)


def test_trivy_without_local_database_is_unavailable_never_a_download(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls = _fake_tool(monkeypatch)
    r = runners.run_tool("trivy", "sca", tmp_path, cache_dir=tmp_path / "nocache")
    assert r.status == "unavailable"
    assert not [c for c, _env in calls if c[0] == "trivy" and c[-1] != "--version"]
    argv = runners.build_argv("trivy", "sca", tmp_path, None, cache_dir=_with_db(tmp_path))
    assert argv is not None and "--skip-db-update" in argv and "--offline-scan" in argv


def _with_db(tmp_path: Path) -> Path:
    cache = tmp_path / "cache"
    (cache / "db").mkdir(parents=True, exist_ok=True)
    (cache / "db" / "trivy.db").write_bytes(b"x")
    return cache


def test_kavach_secrets_runs_in_process_and_never_keeps_values(tmp_path: Path) -> None:
    key = seed_secrets_repo(tmp_path, seed=1)
    r = runners.run_tool("kavach", "secrets", tmp_path)
    assert r.status == "ok"
    assert r.findings
    assert all(f.area == "secrets" and f.vuln_class == "secret" for f in r.findings)
    assert all(f.secret_preview == "" for f in r.findings)
    assert {f.path for f in r.findings} & {k.path for k in key}


def test_kavach_sca_without_catalog_is_unavailable_not_clean(tmp_path: Path) -> None:
    r = runners.run_tool("kavach", "sca", tmp_path)
    assert r.status == "unavailable"
    assert "catalog" in r.detail


def test_kavach_sast_maps_cwe_to_vuln_class(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "from flask import Flask, request\nimport sqlite3\napp = Flask(__name__)\n\n"
        "@app.route('/u')\ndef u():\n    c = sqlite3.connect('d')\n"
        "    return str(c.execute(\"SELECT * FROM t WHERE n='\" + request.args['n'] + \"'\").fetchall())\n",
        encoding="utf-8")
    r = runners.run_tool("kavach", "sast", tmp_path)
    assert r.status == "ok"
    assert any(f.vuln_class == "cwe-89" for f in r.findings)


def test_every_tool_call_disables_version_checks_and_telemetry(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    calls = _fake_tool(monkeypatch, stdout='{"results": []}')
    runners.run_tool("semgrep", "sast", tmp_path, rules_dir=rules)
    assert len(calls) == 2  # `--version` and the scan
    for _argv, env in calls:
        assert env["SEMGREP_ENABLE_VERSION_CHECK"] == "0"
        assert env["SEMGREP_SEND_METRICS"] == "off"
        assert env["TRIVY_SKIP_VERSION_CHECK"] == "true"


def test_execute_decodes_utf8_and_survives_invalid_bytes() -> None:
    code = "import sys; sys.stdout.buffer.write('é.py'.encode() + b' \\x81 ' + 'Á'.encode())"
    rc, out, _err = runners._execute([sys.executable, "-c", code], 30, {})
    assert rc == 0
    assert "é.py" in out and "Á" in out


def test_execute_timeout_is_enforced_even_when_a_grandchild_holds_the_output() -> None:
    import time

    code = (
        "import subprocess, sys, time\n"
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(25)'])\n"
        "time.sleep(60)\n")
    start = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        runners._execute([sys.executable, "-c", code], 2, {})
    assert time.monotonic() - start < 10
