"""Ignore files and inline allow markers: narrow by construction."""

from __future__ import annotations

from pathlib import Path

from app.secretscan.ignore import IgnoreSet, inline_allowed


def _load(tmp_path: Path, gitleaks: str = "", kavach: str = "") -> IgnoreSet:
    if gitleaks:
        (tmp_path / ".gitleaksignore").write_text(gitleaks, encoding="utf-8")
    if kavach:
        (tmp_path / ".kavachignore").write_text(kavach, encoding="utf-8")
    return IgnoreSet.load(tmp_path)


def test_an_entry_silences_only_its_path_rule_and_line(tmp_path: Path) -> None:
    ig = _load(tmp_path, "# a comment\n\nsrc/app.py:github-pat:12\n")
    assert ig.problems == []
    assert ig.suppresses("src/app.py", "github-pat", 12)
    assert not ig.suppresses("src/app.py", "github-pat", 13)
    assert not ig.suppresses("src/app.py", "aws-access-key-id", 12)
    assert not ig.suppresses("src/other.py", "github-pat", 12)


def test_legacy_rule_ids_and_path_spelling_are_normalised(tmp_path: Path) -> None:
    ig = _load(tmp_path, ".\\src\\app.py:CG-SEC-003:12\n./cfg/.env:aws-access-key-id:3\n")
    assert ig.suppresses("src/app.py", "github-pat", 12, legacy_id="CG-SEC-003")
    assert ig.suppresses("cfg/.env", "aws-access-key-id", 3)


def test_commit_scoped_entries_do_not_silence_the_same_text_at_head(tmp_path: Path) -> None:
    ig = _load(tmp_path, "abc1234def:src/app.py:github-pat:12\n")
    assert ig.suppresses("src/app.py", "github-pat", 12, commit="abc1234def5678")
    assert not ig.suppresses("src/app.py", "github-pat", 12)
    assert not ig.suppresses("src/app.py", "github-pat", 12, commit="9999999aaaa")


def test_line_entries_without_a_commit_apply_to_the_working_tree_only(tmp_path: Path) -> None:
    ig = _load(tmp_path, "src/app.py:github-pat:12\n")
    assert not ig.suppresses("src/app.py", "github-pat", 12, commit="abc1234def")


def test_kavachignore_adds_whole_file_and_glob_forms(tmp_path: Path) -> None:
    ig = _load(tmp_path, kavach="docs/sample.env:aws-access-key-id\nvendor/**\n")
    assert ig.problems == []
    assert ig.suppresses("docs/sample.env", "aws-access-key-id", 99)
    assert not ig.suppresses("docs/sample.env", "github-pat", 1)
    assert ig.suppresses("vendor/lib/deep/x.py", "anything", 5)
    assert not ig.suppresses("src/vendor.py", "anything", 5)


def test_malformed_lines_are_reported_and_never_mean_ignore_everything(tmp_path: Path) -> None:
    bad = [
        "*",
        "**",
        "src/app.py::12",
        "src/app.py:*:12",
        "src/app.py:github-pat:zero",
        "src/app.py:github-pat:0",
        "justonetoken",
        "a:b:c:d:e",
        "nothex!:src/a.py:r:1",
    ]
    ig = _load(tmp_path, "\n".join(bad) + "\n", kavach="**\n*\n")
    assert len(ig.problems) >= len(bad)
    assert all(".gitleaksignore:" in p or ".kavachignore:" in p for p in ig.problems)
    assert not ig.suppresses("src/app.py", "github-pat", 12)
    assert not ig.suppresses("anything/at/all.py", "aws-access-key-id", 1)


def test_missing_and_oversized_files_are_safe(tmp_path: Path) -> None:
    assert IgnoreSet.load(tmp_path).problems == []
    (tmp_path / ".gitleaksignore").write_bytes(b"x" * 2_000_000)
    ig = IgnoreSet.load(tmp_path)
    assert any("too large" in p for p in ig.problems)


def test_inline_allow_marks_only_its_own_line() -> None:
    assert inline_allowed('key = "AKIA..."  # kavach:allow')
    assert inline_allowed("key = 1 // gitleaks:allow")
    assert not inline_allowed('key = "AKIA..."  # allow')
    lines = ['a = "secret1"  # kavach:allow', 'b = "secret2"']
    assert [inline_allowed(x) for x in lines] == [True, False]
