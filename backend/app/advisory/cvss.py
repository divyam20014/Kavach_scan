"""Severity of an advisory: CVSS v3.0/3.1 base score from its vector, else its own label.

Nothing is guessed: a vector that is not v3 (v2, v4), is incomplete or has an unknown value
has no score, and an advisory with neither a score nor a known label has no severity ("").
"""

from __future__ import annotations

import math

from app.advisory.model import Advisory

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_BASE_KEYS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_LABELS = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "moderate": "medium",
    "low": "low",
}


def _roundup(value: float) -> float:
    """CVSS 3.1 Roundup: the smallest one-decimal number at or above `value`."""
    scaled = round(value * 100_000)
    if scaled % 10_000 == 0:
        return scaled / 100_000
    return (math.floor(scaled / 10_000) + 1) / 10.0


def base_score(vector: str) -> float | None:
    """The CVSS v3.0/3.1 base score, or `None` when the vector is not a complete v3 vector."""
    parts = vector.strip().split("/")
    if not parts or parts[0] not in ("CVSS:3.0", "CVSS:3.1"):
        return None
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        key, sep, value = part.partition(":")
        if not sep:
            return None
        if key in _BASE_KEYS:
            if key in metrics:
                return None
            metrics[key] = value
        # temporal and environmental metrics (E, RL, RC, ...) do not change the base score
    if set(metrics) != set(_BASE_KEYS):
        return None
    try:
        changed = {"U": False, "C": True}[metrics["S"]]
        pr = (_PR_CHANGED if changed else _PR_UNCHANGED)[metrics["PR"]]
        exploitability = 8.22 * _AV[metrics["AV"]] * _AC[metrics["AC"]] * pr * _UI[metrics["UI"]]
        iss = 1 - (1 - _CIA[metrics["C"]]) * (1 - _CIA[metrics["I"]]) * (1 - _CIA[metrics["A"]])
    except KeyError:
        return None
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    total = impact + exploitability
    return _roundup(min((1.08 if changed else 1.0) * total, 10.0))


def severity_for_score(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score >= 0.1:
        return "low"
    return "none"


def advisory_severity(adv: Advisory) -> str:
    """`critical|high|medium|low`, or "" when the advisory gives no usable severity."""
    score = base_score(adv.cvss) if adv.cvss else None
    if score:  # a computed 0.0 says nothing useful; use the label instead
        return severity_for_score(score)
    return _LABELS.get(adv.severity.strip().lower(), "")
