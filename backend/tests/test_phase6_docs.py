"""The triage documentation names every rule and the decisions are recorded."""

from __future__ import annotations

from pathlib import Path

from app.codeguard import triage

ROOT = Path(__file__).resolve().parents[2]


def test_triage_doc_names_every_rule() -> None:
    text = (ROOT / "docs" / "TRIAGE.md").read_text(encoding="utf-8")
    assert [r.id for r in triage.RULES if f"`{r.id}`" not in text] == []


def test_triage_decisions_are_recorded() -> None:
    text = (ROOT / "TBD_DECISIONS.md").read_text(encoding="utf-8")
    assert all(f"| TBD-{n} |" in text for n in (143, 144, 145))
