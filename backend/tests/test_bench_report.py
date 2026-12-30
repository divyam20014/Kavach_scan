"""Benchmark harness: scoreboard rendering and the command line."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import bench_cli  # noqa: E402
from bench.loaders import load_gitleaks  # noqa: E402
from bench.report import render_json, render_markdown  # noqa: E402
from bench.runners import RunResult  # noqa: E402
from bench.score import Score  # noqa: E402

DATA = Path(__file__).parent / "bench_data"


def _rows() -> list[Score]:
    return [
        Score("kavach", "secrets", 8, 10, 12, 0.8, 8 / 12, 6.0),
        Score("gitleaks", "secrets", 9, 10, 9, 0.9, 1.0, 4.5),
        Score("semgrep", "secrets", 0, 0, 0, None, None, None),
    ]


def test_markdown_matches_golden_file() -> None:
    out = render_markdown(
        "seeded-secrets", "secrets", _rows(), ["trivy (not installed)"], {"gitleaks": (3, 1)},
        {"kavach": 12.34, "gitleaks": 0.5})
    expected = (DATA / "expected_scoreboard.md").read_text(encoding="utf-8")
    assert out == expected.replace("\r\n", "\n")


def test_none_metrics_render_na() -> None:
    out = render_markdown("d", "sast", [Score("semgrep", "sast", 0, 0, 0, None, None, None)], [], {})
    assert "| semgrep | n/a | n/a | n/a | n/a |" in out


def test_unavailable_tools_are_listed_not_scored() -> None:
    out = render_markdown("d", "sast", _rows()[:1], ["trivy (not installed)", "gitleaks (no rules)"], {})
    assert "Not run: trivy (not installed), gitleaks (no rules)" in out
    assert "| trivy" not in out


def test_json_never_contains_raw_secret() -> None:
    secret = "sk_live_ABCDEFGH12345678"
    found = load_gitleaks(json.dumps([{"RuleID": "k", "File": "a.py", "StartLine": 1, "Secret": secret}]))
    run = RunResult("gitleaks", "ok", found, 0.1, "8.0")
    text = json.dumps(render_json("d", "secrets", 1.0, _rows(), [run], {"gitleaks": (found, [])}),
                      ensure_ascii=False)
    assert secret not in text
    assert "sk_l…" in text


def test_json_has_rows_runs_and_unique_lists() -> None:
    run = RunResult("trivy", "unavailable", detail="not installed")
    doc = render_json("d", "sca", 2.5, _rows()[:1], [run], {})
    assert doc["dataset"] == "d" and doc["area"] == "sca" and doc["kloc"] == 2.5
    assert doc["rows"][0]["tool"] == "kavach"
    assert doc["runs"][0] == {"tool": "trivy", "status": "unavailable", "seconds": 0.0,
                              "version": "", "detail": "not installed", "findings": 0}


def test_cli_runs_end_to_end_on_seeded_dataset(tmp_path: Path) -> None:
    out = tmp_path / "out"
    code = bench_cli.main(["--corpora", str(tmp_path), "--tools", "kavach", "--areas", "secrets",
                           "--seed-secrets", "--out", str(out), "--baseline", str(tmp_path / "b.json")])
    assert code == 0
    md = (out / "scoreboard.md").read_text(encoding="utf-8")
    assert "Recall" in md and "seeded-secrets" in md
    doc = json.loads((out / "scoreboard.json").read_text(encoding="utf-8"))
    assert doc["datasets"][0]["rows"][0]["tool"] == "kavach"
    assert not (tmp_path / "b.json").exists()


def test_update_baseline_writes_kavach_rows_only(tmp_path: Path) -> None:
    base = tmp_path / "baseline.json"
    code = bench_cli.main(["--corpora", str(tmp_path), "--tools", "kavach", "--areas", "secrets",
                           "--seed-secrets", "--out", str(tmp_path / "o"), "--baseline", str(base),
                           "--update-baseline"])
    assert code == 0
    data = json.loads(base.read_text(encoding="utf-8"))
    assert set(data["datasets"]) == {"seeded-secrets"}
    row = data["datasets"]["seeded-secrets"]
    assert row["area"] == "secrets" and 0 <= row["recall"] <= 1


def test_cli_rejects_unknown_tool(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert bench_cli.main(["--corpora", str(tmp_path), "--tools", "nope"]) == 2
    assert "nope" in capsys.readouterr().err


def test_cli_requires_corpora_unless_seeding(capsys: pytest.CaptureFixture[str]) -> None:
    assert bench_cli.main(["--tools", "kavach"]) == 2


def test_notes_render_as_warnings() -> None:
    out = render_markdown("d", "sast", _rows()[:1], [], {}, None, ["kavach: failed engines: injection"])
    assert "Warning: kavach: failed engines: injection" in out


def _kavach_stub(detail: str = "", status: str = "ok"):  # type: ignore[no-untyped-def]
    def fake(tool, area, root, *a, **kw):  # type: ignore[no-untyped-def]
        if tool == "kavach":
            return RunResult("kavach", status, [], 0.1, "", detail)  # type: ignore[arg-type]
        return RunResult(tool, "unavailable", detail=f"{tool} is not installed")
    return fake


def test_update_baseline_merges_instead_of_replacing(tmp_path: Path) -> None:
    base = tmp_path / "baseline.json"
    base.write_text(json.dumps({"datasets": {"other": {"area": "sast", "recall": 0.5}}}), encoding="utf-8")
    code = bench_cli.main(["--corpora", str(tmp_path), "--tools", "kavach", "--areas", "secrets",
                           "--seed-secrets", "--out", str(tmp_path / "o"), "--baseline", str(base),
                           "--update-baseline"])
    assert code == 0
    assert set(json.loads(base.read_text(encoding="utf-8"))["datasets"]) == {"other", "seeded-secrets"}


def test_update_baseline_refuses_when_there_is_no_kavach_result(tmp_path: Path) -> None:
    base = tmp_path / "baseline.json"
    original = json.dumps({"datasets": {"seeded-secrets": {"area": "secrets", "recall": 0.8}}})
    base.write_text(original, encoding="utf-8")
    code = bench_cli.main(["--corpora", str(tmp_path), "--tools", "gitleaks", "--areas", "secrets",
                           "--seed-secrets", "--out", str(tmp_path / "o"), "--baseline", str(base),
                           "--update-baseline"])
    assert code == 2
    assert base.read_text(encoding="utf-8") == original


def test_partial_kavach_run_is_flagged_and_never_recorded(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(bench_cli, "run_tool", _kavach_stub("failed engines: injection"))
    base = tmp_path / "baseline.json"
    out = tmp_path / "o"
    code = bench_cli.main(["--corpora", str(tmp_path), "--tools", "kavach", "--areas", "secrets",
                           "--seed-secrets", "--out", str(out), "--baseline", str(base),
                           "--update-baseline"])
    assert code == 2
    assert not base.exists()
    assert "Warning: kavach: failed engines: injection" in (out / "scoreboard.md").read_text(encoding="utf-8")
