"""The Phase 5 documents name what the code defines."""

from pathlib import Path

from app.codeguard import correlate
from app.codeguard.intel import depuse
from app.ruleengine import summary

ROOT = Path(__file__).resolve().parents[2]


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_reachability_doc_names_every_state_and_merge_constant() -> None:
    doc = read("docs/REACHABILITY.md")
    for state in depuse.STATES:
        assert f"`{state}`" in doc, state
    for name in dir(correlate):
        if name.startswith("MERGE_"):
            assert name in doc
            assert f"({getattr(correlate, name)})" in doc
    assert "PYTHON_ALIASES" in doc and "depuse.py" in doc


def test_rule_engine_doc_covers_cross_function() -> None:
    doc = read("docs/RULE_ENGINE.md")
    assert "cross_function" in doc and "MAX_CALL_DEPTH" in doc
    assert summary.MAX_CALL_DEPTH == 4 and "(4)" in doc


def test_decisions_and_status_are_recorded() -> None:
    tbd = read("TBD_DECISIONS.md")
    for n in (140, 141, 142):
        assert f"| TBD-{n} |" in tbd
    assert "Overlaps with `CG-*` findings are merged by correlation" in tbd
    assert "Roadmap Phase 5" in read("docs/IMPLEMENTATION_STATUS.md")
    assert "Phase 5" in read("docs/LIMITATIONS.md")
