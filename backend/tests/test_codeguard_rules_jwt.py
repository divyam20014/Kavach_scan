"""JWT rules: every rule passes its own positive and negative fixtures through the real engine."""

from __future__ import annotations

import pytest

from app.codeguard.rules import run_lab
from app.codeguard.rules_jwt import JWT_RULES


def test_jwt_catalogue_is_complete() -> None:
    assert len({r.id for r in JWT_RULES}) == len(JWT_RULES) >= 5
    assert all(any(f.expect for f in r.fixtures) and any(not f.expect for f in r.fixtures) for r in JWT_RULES)


@pytest.mark.parametrize("result", run_lab(JWT_RULES), ids=lambda r: r.rule_id)
def test_rule_passes_its_fixtures(result) -> None:  # type: ignore[no-untyped-def]
    assert result.passed, result.failures
