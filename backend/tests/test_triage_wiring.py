"""Triage inside a real scan: hiding, keeping, turning it off, the runner parameter and the CI gate."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Any

from app.codeguard import engine, suppressions
from app.codeguard import runner as cg_runner
from app.codeguard.ci import run as ci_run

AWS = "AKIA" + "IOSFODNN7EXAMPLQ"
BUG = """
    import os
    from flask import request
    def a():
        os.system("ls " + request.args["x"])
"""


def write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text), encoding="utf-8")
    return root


def fps(res: engine.ScanResult) -> list[str]:
    return [f.fingerprint for f in res.findings]


def test_scan_hides_test_path_findings_and_counts_them(tmp_path: Path) -> None:
    write(tmp_path, {"app/v.py": BUG, "tests/test_v.py": BUG})
    res = engine.run_scan(tmp_path, engines=["injection"], intelligence=False, sbom=False)
    assert {f.path for f in res.findings} == {"app/v.py"}
    hidden = [s for s in res.suppressed if s.source == "triage"]
    assert hidden and all(s.path == "tests/test_v.py" and s.rule == "TRI-01" for s in hidden)
    assert res.triage_counts["suppressed"] == len(hidden)
    assert all(f.extra["triage"] in ("act_now", "review", "low_priority") for f in res.findings)


def test_triage_false_reproduces_the_old_result(tmp_path: Path) -> None:
    write(tmp_path, {"app/v.py": BUG, "tests/test_v.py": BUG, "docs/d.py": BUG})
    on = engine.run_scan(tmp_path, engines=["injection"], intelligence=False, sbom=False)
    off = engine.run_scan(
        tmp_path, engines=["injection"], intelligence=False, sbom=False, triage=False
    )
    assert off.triage_counts == {} and all("triage" not in f.extra for f in off.findings)
    hidden = {s.fingerprint for s in on.suppressed if s.source == "triage"}
    assert hidden and set(fps(off)) == set(fps(on)) | hidden


def test_secret_in_tests_stays_visible_through_a_real_scan(tmp_path: Path) -> None:
    write(tmp_path, {"tests/conf.py": f'aws_access_key_id = "{AWS}"\n'})
    res = engine.run_scan(tmp_path, engines=["secrets"], intelligence=False, sbom=False)
    found = [f for f in res.findings if f.path == "tests/conf.py"]
    assert found and all(f.extra["triage"] == "low_priority" for f in found)
    assert AWS not in json.dumps([s.__dict__ for s in res.suppressed])


def test_without_intelligence_a_warning_says_reachability_was_missing(tmp_path: Path) -> None:
    write(tmp_path, {"app/v.py": BUG})
    res = engine.run_scan(tmp_path, engines=["injection"], intelligence=False, sbom=False)
    warnings = [w for s in res.statuses for w in s.warnings]
    assert any("triage ran without reachability" in w for w in warnings)
    assert any(w.startswith("triage:") for w in warnings)


def test_suppression_file_keep_entry_restores_a_finding(tmp_path: Path) -> None:
    write(tmp_path, {"app/v.py": BUG, "tests/test_v.py": BUG})
    first = engine.run_scan(tmp_path, engines=["injection"], intelligence=False, sbom=False)
    fp = next(s.fingerprint for s in first.suppressed if s.source == "triage")
    (tmp_path / suppressions.FILE_NAME).write_text(
        json.dumps({"triage_keep": [{"fingerprint": fp[:20]}]}), encoding="utf-8"
    )
    second = engine.run_scan(tmp_path, engines=["injection"], intelligence=False, sbom=False)
    assert fp in fps(second) and not [s for s in second.suppressed if s.source == "triage"]


def test_runner_parameter_triage() -> None:
    assert cg_runner.validate_parameters({"triage": False}, None) == []  # type: ignore[arg-type]
    assert cg_runner.validate_parameters({"triage": "no"}, None)  # type: ignore[arg-type]
    assert cg_runner.CodeGuardProfile(triage=False).triage is False
    assert cg_runner.CodeGuardProfile().triage is True


def test_ci_gate_ignores_hidden_findings(tmp_path: Path) -> None:
    write(tmp_path, {"tests/test_v.py": BUG})
    res: Any = ci_run(tmp_path, engines=("injection",), fail_on="low", context={})
    assert res.findings == [] and res.gate["status"] == "passed"
