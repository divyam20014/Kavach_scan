"""`triage_keep` entries and the richer suppression records."""

from __future__ import annotations

import json
from pathlib import Path

from app.codeguard import suppressions, triage
from app.codeguard.model import EngineFinding


def mk(path: str = "tests/x.py", rule: str = "CG-X-1", code: str = "a") -> EngineFinding:
    return EngineFinding(
        rule_id=rule, engine="sast", title="t", message="m", severity="high",
        confidence="probable", path=path, line=2, code=code,
    )  # fmt: skip


def write(tmp_path: Path, doc: object) -> suppressions.Loaded:
    (tmp_path / suppressions.FILE_NAME).write_text(json.dumps(doc), encoding="utf-8")
    return suppressions.load(tmp_path)


def test_triage_keep_by_fingerprint_and_by_rule_paths(tmp_path: Path) -> None:
    f = mk()
    loaded = write(
        tmp_path,
        {
            "triage_keep": [
                {"fingerprint": f.fingerprint[:16]},
                {"rule_id": "CG-Y-2", "paths": ["a/*.py"]},
            ]
        },
    )
    assert not loaded.warnings and len(loaded.keep) == 2
    keeper = suppressions.keeper(loaded)
    assert keeper(f) and keeper(mk("a/b.py", "CG-Y-2")) and not keeper(mk("c/b.py", "CG-Y-2"))


def test_blanket_triage_keep_is_refused(tmp_path: Path) -> None:
    loaded = write(
        tmp_path,
        {"triage_keep": [{"rule_id": "X", "paths": ["*"]}, {"fingerprint": "abc"}, "nope"]},
    )
    assert loaded.keep == [] and len(loaded.warnings) == 3


def test_old_files_load_unchanged(tmp_path: Path) -> None:
    loaded = write(tmp_path, {"suppressions": [{"fingerprint": "a" * 16, "reason": "r"}]})
    assert len(loaded.entries) == 1 and loaded.keep == [] and loaded.warnings == []
    assert write(tmp_path, {"triage_keep": []}).entries == []


def test_unused_keep_entry_is_reported_stale(tmp_path: Path) -> None:
    loaded = write(tmp_path, {"triage_keep": [{"fingerprint": "f" * 16, "reason": "why"}]})
    keeper = suppressions.keeper(loaded)
    keeper(mk())
    assert any(
        "triage_keep" in w and "matched no finding" in w for w in suppressions.stale_keep(loaded)
    )


def test_triage_records_carry_source_rule_and_fingerprint() -> None:
    f = mk()
    s = triage.apply([f]).suppressed[0]
    assert (s.source, s.rule, s.fingerprint) == ("triage", "TRI-01", f.fingerprint)
    assert {"rule_id", "path", "line", "reason"} <= set(s.__dict__)


def test_keep_entry_keeps_a_rule_hidden_finding_visible(tmp_path: Path) -> None:
    f = mk()
    loaded = write(tmp_path, {"triage_keep": [{"fingerprint": f.fingerprint[:20]}]})
    res = triage.apply([f], keep=suppressions.keeper(loaded))
    assert res.findings == [f] and not res.suppressed
    assert "TRI-K1" in f.extra["triage_rules"] and f.extra["triage"] in ("review", "act_now")
    assert suppressions.stale_keep(loaded) == []
