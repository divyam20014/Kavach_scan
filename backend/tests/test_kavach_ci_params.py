"""`ci.run` extensions used by the kavach command: `only_paths` and `dependency_hint`."""

from __future__ import annotations

import textwrap
from pathlib import Path

from app.codeguard import ci

BUG = """
    import os
    from flask import request
    def a():
        os.system("ls " + request.args["x"])
"""


def repo(root: Path) -> Path:
    for rel in ("app/a.py", "app/b.py"):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(BUG), encoding="utf-8")
    return root


def run(root: Path, **kw: object) -> ci.CiResult:
    return ci.run(root, engines=("injection",), context={}, **kw)  # type: ignore[arg-type]


def test_only_paths_limits_findings_and_says_so(tmp_path: Path) -> None:
    root = repo(tmp_path)
    assert {f["path"] for f in run(root).findings} == {"app/a.py", "app/b.py"}
    res = run(root, only_paths=frozenset({"app/a.py"}))
    assert {f["path"] for f in res.findings} == {"app/a.py"}
    assert "limited to 1 changed file" in res.markdown


def test_only_paths_leaves_completeness_alone(tmp_path: Path) -> None:
    root = repo(tmp_path)
    assert (
        run(root, only_paths=frozenset()).baseline_doc["completeness"]
        == run(root).baseline_doc["completeness"]
    )


def test_default_behaviour_is_unchanged(tmp_path: Path) -> None:
    root = repo(tmp_path)
    a, b = run(root), run(root, advisories=None, only_paths=None, dependency_hint="")
    assert [f["fingerprint"] for f in a.findings] == [f["fingerprint"] for f in b.findings]
    assert a.exit_code == b.exit_code


def test_dependency_hint_is_appended_only_when_the_engine_is_skipped(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    plain = ci.run(tmp_path, engines=("dependencies",), context={})
    hinted = ci.run(tmp_path, engines=("dependencies",), context={}, dependency_hint="USE-THE-FLAG")
    assert "USE-THE-FLAG" not in plain.markdown
    assert "USE-THE-FLAG" in hinted.markdown
