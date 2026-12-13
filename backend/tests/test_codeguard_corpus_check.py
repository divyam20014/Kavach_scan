"""The corpus regression check: its comparison logic always, the real corpora only when they are present."""

from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

_SPEC = importlib.util.spec_from_file_location(
    "codeguard_corpus_check", Path(__file__).resolve().parents[1] / "scripts" / "codeguard_corpus_check.py")
assert _SPEC and _SPEC.loader
corpuscheck = importlib.util.module_from_spec(_SPEC)
sys.modules["codeguard_corpus_check"] = corpuscheck
_SPEC.loader.exec_module(corpuscheck)
CorpusResult = corpuscheck.CorpusResult
diff_metrics = corpuscheck.diff_metrics
missing_must_find = corpuscheck.missing_must_find


def _result(**kw):  # type: ignore[no-untyped-def]
    base = {"name": "x", "total": 3, "by_rule": {"CG-A": 2, "CG-B": 1}, "entry_points": 4, "attack_paths": 1}
    base.update(kw)
    return CorpusResult(**base)


def test_identical_results_have_no_difference() -> None:
    r = _result()
    assert diff_metrics(r.metrics(), _result().metrics()) == []


def test_changed_counts_are_listed_per_rule_and_in_total() -> None:
    old = _result().metrics()
    new = _result(total=4, by_rule={"CG-A": 1, "CG-B": 1, "CG-C": 2}, attack_paths=0).metrics()
    diffs = diff_metrics(old, new)
    assert "total: 3 -> 4" in diffs and "attack_paths: 1 -> 0" in diffs
    assert "CG-A: 2 -> 1" in diffs and "CG-C: 0 -> 2" in diffs
    assert not any(d.startswith("CG-B") for d in diffs)


def test_a_corpus_missing_from_the_baseline_is_reported() -> None:
    assert diff_metrics(None, _result().metrics()) == ["not in the baseline"]


def test_must_find_matches_rule_path_fragment_and_line_tolerance() -> None:
    r = _result(found=[("CG-LX-XSS", "app/views/memos.html", 31), ("CG-A", "a.py", 10)])
    assert missing_must_find(r, [{"rule": "CG-LX-XSS", "path": "views/memos.html"}]) == []
    assert missing_must_find(r, [{"rule": "CG-A", "path": "a.py", "line": 12}]) == []
    gone = missing_must_find(r, [{"rule": "CG-A", "path": "a.py", "line": 40}, {"rule": "CG-X", "path": "a.py"}])
    assert len(gone) == 2


def test_manifest_pins_every_corpus_to_a_full_commit_and_the_baseline_covers_it() -> None:
    manifest = json.loads(corpuscheck.MANIFEST.read_text(encoding="utf-8"))["corpora"]
    assert manifest and all(len(c["commit"]) == 40 and c["url"].startswith("https://") for c in manifest.values())
    if corpuscheck.BASELINE.exists():
        assert set(json.loads(corpuscheck.BASELINE.read_text(encoding="utf-8"))) <= set(manifest)


@pytest.mark.skipif(not os.environ.get("CODEGUARD_CORPORA"), reason="set CODEGUARD_CORPORA to a folder of pinned corpora")
def test_pinned_corpora_still_match_the_recorded_baseline() -> None:
    report = corpuscheck.run(Path(os.environ["CODEGUARD_CORPORA"]), log=lambda *_: None)
    assert report.scanned, "no corpus found in CODEGUARD_CORPORA"
    assert not report.broken, report.broken
    assert not report.changed, report.changed
