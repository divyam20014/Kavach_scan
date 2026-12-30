"""CVSS v3 base scores and the severity an advisory reports."""

from __future__ import annotations

import pytest

from app.advisory.cvss import advisory_severity, base_score, severity_for_score
from tests.advisory_helpers import advisory, pkg


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5),
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ("CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:N", 3.7),
        ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
    ],
)
def test_base_scores(vector: str, score: float) -> None:
    assert base_score(vector) == score


@pytest.mark.parametrize(
    "vector",
    [
        "",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "AV:N/AC:L/Au:N/C:P/I:P/A:P",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",  # truncated
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:X",  # unknown value
        "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # duplicate metric
    ],
)
def test_unusable_vectors_have_no_score(vector: str) -> None:
    assert base_score(vector) is None


def test_temporal_metrics_after_the_base_group_are_ignored() -> None:
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F/RL:O") == 9.8


@pytest.mark.parametrize(
    ("score", "label"),
    [
        (10.0, "critical"),
        (9.0, "critical"),
        (8.9, "high"),
        (7.0, "high"),
        (6.9, "medium"),
        (4.0, "medium"),
        (3.9, "low"),
        (0.1, "low"),
        (0.0, "none"),
    ],
)
def test_severity_bands(score: float, label: str) -> None:
    assert severity_for_score(score) == label


def _adv(cvss: str, severity: str):  # type: ignore[no-untyped-def]
    import dataclasses

    return dataclasses.replace(advisory("X", pkg("PyPI", "a")), cvss=cvss, severity=severity)


def test_vector_wins_over_a_conflicting_label() -> None:
    assert (
        advisory_severity(_adv("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "low")) == "critical"
    )


def test_v4_vector_falls_back_to_the_label() -> None:
    v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    assert advisory_severity(_adv(v4, "high")) == "high"


def test_moderate_label_is_medium_and_unknown_is_empty() -> None:
    assert advisory_severity(_adv("", "moderate")) == "medium"
    assert advisory_severity(_adv("", "")) == ""
    assert advisory_severity(_adv("", "weird")) == ""


def test_zero_score_is_not_a_severity() -> None:
    assert advisory_severity(_adv("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "high")) == "high"
