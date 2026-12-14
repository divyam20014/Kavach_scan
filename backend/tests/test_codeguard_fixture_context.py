"""Tool folders are not scanned and credentials in test code are capped at low."""

from __future__ import annotations

from pathlib import Path

from app.codeguard.correlate import correlate
from app.codeguard.engine import run_scan
from app.codeguard.model import EngineFinding


def _f(path: str, engine: str = "secrets", sev: str = "medium", rule: str = "CG-SEC-014") -> EngineFinding:
    return EngineFinding(rule_id=rule, engine=engine, title="t", message="m", severity=sev, confidence="potential",
                         path=path, line=1, code="x")


def test_credentials_in_test_paths_are_capped_and_tagged() -> None:
    fs = [_f("frontend/e2e/login.spec.ts", sev="high"), _f("backend/tests/test_x.py"), _f("backend/tests/conftest.py", "git_history"),
          _f("backend/app/config.py", sev="high")]
    out = {f.path: f for f in correlate(fs, [], []).findings}
    assert out["frontend/e2e/login.spec.ts"].severity == "low"
    assert out["frontend/e2e/login.spec.ts"].extra["context"] == "test-fixture"
    assert out["backend/tests/test_x.py"].severity == "low"
    assert out["backend/tests/conftest.py"].extra["context"] == "test-fixture"
    assert out["backend/app/config.py"].severity == "high" and "context" not in out["backend/app/config.py"].extra


def test_non_credential_findings_in_tests_keep_their_severity() -> None:
    f = _f("backend/tests/test_x.py", engine="injection", sev="high", rule="CG-PY-SQLI")
    assert correlate([f], [], []).findings[0].severity == "high"


def test_assistant_tool_folders_are_not_scanned(tmp_path: Path) -> None:
    skill = tmp_path / ".claude" / "skills" / "x"
    skill.mkdir(parents=True)
    (skill / "gen.py").write_text('tokens_rel_path = "assets/design-tokens.json"\nimport os\nos.system(input())\n', encoding="utf-8")
    (tmp_path / "ok.py").write_text("x = 1\n", encoding="utf-8")
    res = run_scan(tmp_path, engines=("secrets", "injection", "sast"), intelligence=False, sbom=False)
    assert not [f for f in res.findings if f.path.startswith(".claude")]
