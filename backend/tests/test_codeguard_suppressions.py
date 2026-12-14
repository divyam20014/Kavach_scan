"""The repository suppression file: reasons required, no blanket entries, expiry honoured, stale entries reported."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

from app.codeguard import suppressions as sp
from app.codeguard.engine import run_scan
from app.codeguard.model import EngineFinding
from tests.test_codeguard_job import AWS


def _f(rule: str = "CG-AUTHZ-002", path: str = "backend/app/api/a.py", line: int = 3) -> EngineFinding:
    return EngineFinding(rule_id=rule, engine="authorization", title="t", message="m", severity="high", confidence="potential",
                         path=path, line=line, code="x", anchor=f"{rule}|{path}")


def _write(root: Path, entries: list[dict[str, object]]) -> None:
    (root / sp.FILE_NAME).write_text(json.dumps({"suppressions": entries}), encoding="utf-8")


def test_fingerprint_and_rule_path_entries_suppress_with_reason_and_owner(tmp_path: Path) -> None:
    a, b, c = _f(), _f(path="backend/app/api/b.py"), _f(rule="CG-SQLI", path="backend/app/x.py")
    _write(tmp_path, [{"fingerprint": a.fingerprint[:16], "reason": "scoped by RLS", "owner": "abhay"},
                      {"rule_id": "CG-AUTHZ-002", "paths": ["backend/app/api/b.py"], "reason": "guarded"}])
    kept, supp, stale = sp.apply([a, b, c], sp.load(tmp_path))
    assert kept == [c] and stale == []
    assert {s.path for s in supp} == {a.path, b.path}
    assert any("scoped by RLS (owner: abhay)" in s.reason for s in supp)


def test_unsafe_or_incomplete_entries_are_refused(tmp_path: Path) -> None:
    _write(tmp_path, [{"fingerprint": "abcdef123456"},                                   # no reason
                      {"rule_id": "CG-AUTHZ-002", "paths": ["*"], "reason": "all"},        # blanket
                      {"reason": "everything"},                                           # no selector
                      {"fingerprint": "abc", "reason": "too short"},
                      {"fingerprint": "abcdef123456", "reason": "r", "expires": "soon"}])
    loaded = sp.load(tmp_path)
    assert loaded.entries == [] and len(loaded.warnings) == 5
    kept, supp, _ = sp.apply([_f()], loaded)
    assert len(kept) == 1 and supp == []


def test_expired_entry_is_not_honoured_and_stale_entry_is_reported(tmp_path: Path) -> None:
    _write(tmp_path, [{"fingerprint": "aaaaaaaaaaaa", "reason": "old", "expires": "2020-01-01"},
                      {"fingerprint": "bbbbbbbbbbbb", "reason": "matches nothing"}])
    loaded = sp.load(tmp_path, today=date(2026, 12, 14))
    assert len(loaded.entries) == 1 and "expired" in loaded.warnings[0]
    _, _, stale = sp.apply([_f()], loaded)
    assert len(stale) == 1 and "matched no finding" in stale[0]


def test_bad_json_applies_nothing(tmp_path: Path) -> None:
    (tmp_path / sp.FILE_NAME).write_text("{not json", encoding="utf-8")
    loaded = sp.load(tmp_path)
    assert loaded.entries == [] and loaded.warnings


def test_scan_honours_the_file_end_to_end(tmp_path: Path) -> None:
    (tmp_path / "conf.py").write_text(f'aws_access_key_id = "{AWS}"\n', encoding="utf-8")
    first = run_scan(tmp_path, engines=("secrets",), intelligence=False, sbom=False)
    assert first.findings
    fp = first.findings[0].fingerprint
    _write(tmp_path, [{"fingerprint": fp[:16], "reason": "accepted for the test", "owner": "me"}])
    second = run_scan(tmp_path, engines=("secrets",), intelligence=False, sbom=False)
    assert fp not in {f.fingerprint for f in second.findings}
    assert any("accepted for the test" in s.reason for s in second.suppressed)
