"""Headless CI mode: SARIF validity, baseline gate (new / existing / fixed / not assessed), exit codes, baseline file
safety, redaction, and the command-line entry point. No network and no storage are involved."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Any

import pytest

from app.__main__ import main
from app.codeguard import ci

SECRET = "Sup3r-Secret-Value-12345"  # noqa: S105 - synthetic test value
ENGINES = ("injection", "sast", "api_security", "authentication", "authorization", "secrets")
CTX = {"provider": "github", "commit": "a" * 40, "branch": "feature/x"}

BASE_APP = """
    from fastapi import FastAPI, Depends
    import subprocess
    app = FastAPI()
    def get_user():
        ...
    @app.get("/netcheck")
    def ping(host: str, user=Depends(get_user)):
        subprocess.run("ping -c1 " + host, shell=True)
"""
NEW_VULN = """
    @app.get("/fetch")
    def fetch(url: str, user=Depends(get_user)):
        import requests
        return requests.get(url, verify=False).text
"""


def write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text), encoding="utf-8")
    return root


def run(root: Path, **kw: Any) -> ci.CiResult:
    kw.setdefault("engines", ENGINES)
    kw.setdefault("context", CTX)
    return ci.run(root, **kw)


def save_baseline(tmp: Path, res: ci.CiResult, name: str = "baseline.json") -> Path:
    p = tmp / name
    p.write_text(json.dumps(res.baseline_doc), encoding="utf-8")
    return p


# ------------------------------------------------------------------------------------------ gate

def test_without_a_baseline_every_finding_at_the_threshold_fails_the_gate(tmp_path: Path) -> None:
    root = write(tmp_path / "repo", {"app.py": BASE_APP})
    res = run(root)
    assert res.exit_code == ci.EXIT_FAILED and res.gate["status"] == "failed"
    assert "no baseline" in res.gate["reasons"][0]
    assert any("no baseline was supplied" in n["message"]["text"] for n in res.sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"])
    assert res.comparison is None


def test_threshold_above_every_finding_passes(tmp_path: Path) -> None:
    root = write(tmp_path / "repo", {"app.py": BASE_APP})
    res = run(root, fail_on="critical", min_confidence="confirmed")
    assert res.exit_code == ci.EXIT_PASSED and res.gate["failing_findings"] == 0


def test_existing_findings_pass_and_a_new_one_fails(tmp_path: Path) -> None:
    root = write(tmp_path / "repo", {"app.py": BASE_APP})
    first = run(root)
    base = save_baseline(tmp_path, first)
    same = run(root, baseline=base)
    assert same.exit_code == ci.EXIT_PASSED, same.gate
    assert same.comparison is not None and same.comparison["summary"]["new"] == 0 and same.comparison["summary"]["existing"] > 0
    (root / "app.py").write_text(textwrap.dedent(BASE_APP) + textwrap.dedent(NEW_VULN), encoding="utf-8")
    changed = run(root, baseline=base)
    assert changed.exit_code == ci.EXIT_FAILED
    new_rules = {f["rule_id"] for f in changed.comparison["new"]}  # type: ignore[index]
    assert new_rules and changed.gate["failing_findings"] >= 1
    assert "new or reopened" in changed.gate["reasons"][0]


def test_fixed_findings_are_reported_only_when_the_engine_completed(tmp_path: Path) -> None:
    root = write(tmp_path / "repo", {"app.py": BASE_APP})
    base = save_baseline(tmp_path, run(root))
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
    fixed = run(root, baseline=base)
    assert fixed.exit_code == ci.EXIT_PASSED and fixed.comparison["summary"]["fixed"] > 0  # type: ignore[index]
    # Same fix, but the engine that produced the baseline findings is not run: absence is not a fix.
    skipped = run(root, baseline=base, engines=("secrets",))
    assert skipped.comparison["summary"]["fixed"] == 0 and skipped.comparison["summary"]["not_assessed"] > 0  # type: ignore[index]
    assert "could not be assessed" in skipped.markdown


def test_written_baseline_carries_forward_findings_that_could_not_be_assessed(tmp_path: Path) -> None:
    root = write(tmp_path / "repo", {"app.py": BASE_APP})
    first = run(root)
    base = save_baseline(tmp_path, first)
    partial = run(root, baseline=base, engines=("secrets",))
    carried = [f for f in partial.baseline_doc["findings"] if f.get("carried_forward")]
    assert len(carried) == len(first.findings) and carried
    assert {f["fingerprint"] for f in carried} == {f["fingerprint"] for f in first.findings}


def test_an_incomplete_scan_is_not_a_pass(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.codeguard import engine

    def boom(ctx: Any, st: Any) -> list[Any]:
        raise RuntimeError("engine exploded")

    monkeypatch.setitem(engine.RUNNERS, "sast", boom)
    root = write(tmp_path / "repo", {"ok.py": "x = 1\n"})
    res = run(root)
    assert res.gate["status"] == "incomplete" and res.exit_code == ci.EXIT_INCOMPLETE
    assert "did not complete" in res.markdown and "sast" in res.markdown
    assert res.sarif["runs"][0]["invocations"][0]["executionSuccessful"] is False
    allowed = run(root, allow_incomplete=True)
    assert allowed.exit_code == ci.EXIT_PASSED and allowed.gate["incomplete_allowed"] is True


def test_bad_options_and_paths_are_usage_errors(tmp_path: Path) -> None:
    with pytest.raises(ci.CiError, match="not a directory"):
        run(tmp_path / "missing")
    with pytest.raises(ci.CiError, match="--fail-on"):
        run(tmp_path, fail_on="severe")
    with pytest.raises(ci.CiError, match="unknown engine"):
        run(tmp_path, engines=("nope",))


# --------------------------------------------------------------------------------- baseline safety

@pytest.mark.parametrize("content", ["not json", "[]", json.dumps({"format": "other/1", "findings": []}),
                                     json.dumps({"format": ci.BASELINE_FORMAT, "findings": [{"fingerprint": 1}]}),
                                     json.dumps({"format": ci.BASELINE_FORMAT, "findings": [{"fingerprint": "a", "severity": "bogus"}]})])
def test_malformed_baselines_are_rejected_not_ignored(tmp_path: Path, content: str) -> None:
    p = tmp_path / "b.json"
    p.write_text(content, encoding="utf-8")
    with pytest.raises(ci.CiError):
        ci.load_baseline(p)
    with pytest.raises(ci.CiError, match="cannot read"):
        ci.load_baseline(tmp_path / "absent.json")


def test_a_run_never_modifies_the_baseline_it_read(tmp_path: Path) -> None:
    root = write(tmp_path / "repo", {"app.py": BASE_APP})
    base = save_baseline(tmp_path, run(root))
    before = base.read_bytes()
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
    run(root, baseline=base)
    assert base.read_bytes() == before


# --------------------------------------------------------------------------------------- outputs

def test_sarif_is_well_formed_and_carries_stable_fingerprints_and_baseline_state(tmp_path: Path) -> None:
    root = write(tmp_path / "repo", {"app.py": BASE_APP})
    base = save_baseline(tmp_path, run(root))
    (root / "app.py").write_text(textwrap.dedent(BASE_APP) + textwrap.dedent(NEW_VULN), encoding="utf-8")
    res = run(root, baseline=base)
    doc = res.sarif
    assert doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-2.1.0.json")
    run0 = doc["runs"][0]
    rule_ids = [r["id"] for r in run0["tool"]["driver"]["rules"]]
    assert len(rule_ids) == len(set(rule_ids))
    states = set()
    for r in run0["results"]:
        assert rule_ids[r["ruleIndex"]] == r["ruleId"]
        assert r["level"] in ("error", "warning", "note")
        assert r["partialFingerprints"]["kavachFingerprint/v1"] and r["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
        assert not r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("/")
        assert "snippet" not in json.dumps(r)
        states.add(r["baselineState"])
    assert states == {"new", "unchanged"}
    assert json.loads(json.dumps(doc)) == doc


def test_no_credential_value_reaches_any_output(tmp_path: Path) -> None:
    root = write(tmp_path / "repo", {"cfg.py": f'AWS_SECRET_ACCESS_KEY = "{SECRET}"\nDB_PASSWORD = "{SECRET}"\n', "app.py": BASE_APP})
    res = run(root)
    blob = json.dumps([res.sarif, res.markdown, res.as_json(), res.baseline_doc])
    assert SECRET not in blob
    assert any(f["rule_id"].startswith("CG-SEC") or f["engine"] == "secrets" for f in res.findings)


def test_markdown_is_bounded_and_has_no_code_excerpts(tmp_path: Path) -> None:
    root = write(tmp_path / "repo", {f"m{i}.py": BASE_APP for i in range(40)})
    res = run(root)
    assert len(res.markdown) <= 60_100 and res.markdown.startswith("## Kavach CodeGuard: FAILED")
    assert "subprocess.run" not in res.markdown and "more not shown" in res.markdown


def test_context_is_read_from_ci_variables_and_validated() -> None:
    gh = ci.detect_context({"GITHUB_SHA": "b" * 40, "GITHUB_HEAD_REF": "feat/a", "GITHUB_REF_NAME": "merge"})
    assert gh == {"provider": "github", "commit": "b" * 40, "branch": "feat/a"}
    assert ci.detect_context({"CI_COMMIT_SHA": "c" * 40, "CI_COMMIT_REF_NAME": "main"})["provider"] == "gitlab"
    junk = ci.detect_context({"GITHUB_SHA": "$(rm -rf /)", "GITHUB_REF_NAME": "bad branch; x"})
    assert junk["commit"] == "" and junk["branch"] == ""
    assert ci.detect_context({})["provider"] == ""


# --------------------------------------------------------------------------------------------- CLI

def test_cli_writes_outputs_and_returns_the_gate_exit_code(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = write(tmp_path / "repo", {"app.py": BASE_APP})
    out = tmp_path / "out"
    out.mkdir()
    common = [str(root), "--engines", ",".join(ENGINES), "--commit", "d" * 40, "--branch", "main"]
    code = main(["codeguard-ci", *common, "--sarif", str(out / "r.sarif"), "--markdown", str(out / "r.md"),
                 "--json", str(out / "r.json"), "--write-baseline", str(out / "base.json")])
    assert code == 1 and "FAILED" in capsys.readouterr().out
    assert json.loads((out / "r.sarif").read_text("utf-8"))["version"] == "2.1.0"
    assert (out / "r.md").read_text("utf-8").startswith("## Kavach CodeGuard")
    baseline = json.loads((out / "base.json").read_text("utf-8"))
    assert baseline["format"] == ci.BASELINE_FORMAT and baseline["source"] == {"commit": "d" * 40, "branch": "main"}
    assert main(["codeguard-ci", *common, "--baseline", str(out / "base.json")]) == 0
    assert main(["codeguard-ci", *common, "--baseline", str(out / "nope.json")]) == 2
    assert main(["codeguard-ci", str(tmp_path / "missing")]) == 2
    assert "error:" in capsys.readouterr().err
    assert main(["codeguard-ci", *common, "--sarif", str(tmp_path / "no" / "dir" / "r.sarif")]) == 2


def test_rule_category_findings_are_assessed_against_the_engine_that_ran_them() -> None:
    """Findings from the rule engine carry a category ("cryptography") but engine statuses are named "sast"."""
    from app.codeguard.intel import baseline as bl

    brief = {"fingerprint": "f1", "rule_id": "CG-TLS-001", "title": "t", "severity": "high", "confidence": "probable", "path": "a.py", "line": 1,
             "engine": "cryptography"}

    def snap(engines: dict[str, str], findings: dict[str, Any]) -> bl.ScanSnapshot:
        return bl.ScanSnapshot("s", "2026-01-01", "b", "", "ci", "complete", engines, findings, {})

    base = snap({"sast": "completed"}, {"f1": brief})
    done = bl.compare(base, snap({"sast": "completed"}, {}), [])
    assert [f["fingerprint"] for f in done.fixed] == ["f1"] and not done.not_assessed
    failed = bl.compare(base, snap({"sast": "failed"}, {}), [])
    assert not failed.fixed and [f["fingerprint"] for f in failed.not_assessed] == ["f1"]
    unknown = bl.compare(base, snap({"secrets": "completed"}, {}), [])
    assert not unknown.fixed and unknown.not_assessed
