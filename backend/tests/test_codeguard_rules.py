"""Rule catalog integrity + the Rule Testing Lab: every rule passes its own fixtures."""

from __future__ import annotations

import pytest

from app.codeguard.rules import RULES, run_lab, validate_rule


def test_rule_ids_unique_and_versioned() -> None:
    ids = [r.id for r in RULES]
    assert len(ids) == len(set(ids))
    assert all(r.version >= 1 and r.author and r.modified for r in RULES)


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_rule_definition_valid(rule) -> None:
    assert validate_rule(rule) == []


@pytest.mark.parametrize("result", run_lab(), ids=lambda r: r.rule_id)
def test_rule_passes_its_fixtures(result) -> None:
    assert result.passed, result.failures
