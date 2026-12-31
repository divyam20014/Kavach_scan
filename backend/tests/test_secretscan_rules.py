"""The secret rule model, its strict loader, and the per-rule vector and ReDoS gates."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from app.secretscan.rules import RULES, Rule, RuleFileError, load_rules, parse_rules

VECTOR_DIR = Path(__file__).parent / "secretscan_vectors"

GOOD = """
[[rules]]
id = "demo-token"
description = "Demo token"
regex = '''\\b(demo_[a-z0-9]{12})\\b'''
keywords = ["demo_"]
reference = "https://example.invalid/docs"
"""


def _decode(text: str) -> str:
    """Vectors are stored as `rev:<reversed text>` so the repository holds no literal secret
    shapes (push protection and secret scanners would flag them, even when base64-encoded)."""
    return text[4:][::-1] if text.startswith("rev:") else text


def _vectors() -> list[dict]:
    out: list[dict] = []
    for f in sorted(VECTOR_DIR.glob("*.json")):
        for vec in json.loads(f.read_text(encoding="utf-8")):
            out.append(
                {
                    **vec,
                    "positive": [_decode(s) for s in vec["positive"]],
                    "negative": [_decode(s) for s in vec["negative"]],
                }
            )
    return out


def test_packaged_rules_load() -> None:
    assert RULES and all(isinstance(r, Rule) for r in RULES)
    assert load_rules() == RULES


def test_minimal_rule_gets_defaults() -> None:
    (rule,) = parse_rules(GOOD)
    assert (rule.secret_group, rule.severity, rule.confidence, rule.entropy) == (
        1,
        "high",
        "probable",
        0.0,
    )
    assert rule.matches("x = demo_abcdefgh1234") == ["demo_abcdefgh1234"]


@pytest.mark.parametrize(
    ("mutation", "needle"),
    [
        (lambda s: s.replace('keywords = ["demo_"]\n', ""), "keywords"),
        (lambda s: s.replace('keywords = ["demo_"]', "keywords = []"), "keywords"),
        (lambda s: s.replace('["demo_"]', '["Demo_"]'), "lowercase"),
        (lambda s: s.replace('reference = "https://example.invalid/docs"\n', ""), "reference"),
        (lambda s: s + "bogus = 1\n", "bogus"),
        (lambda s: s.replace("[a-z0-9]", "[a-z0-9"), "regex"),
        (lambda s: s + "secret_group = 3\n", "secret_group"),
        (lambda s: s + 'severity = "urgent"\n', "severity"),
        (lambda s: s + 'confidence = "sure"\n', "confidence"),
        (lambda s: s + 'validator = "nonesuch"\n', "validator"),
        (lambda s: s.replace('id = "demo-token"', 'id = "Demo Token"'), "id"),
        (lambda s: s + GOOD, "duplicate"),
    ],
)
def test_malformed_rule_files_are_hard_errors_naming_rule_and_field(mutation, needle) -> None:
    with pytest.raises(RuleFileError) as err:
        parse_rules(mutation(GOOD))
    message = str(err.value)
    assert needle in message
    assert "demo-token" in message or needle in ("id", "regex")


def test_invalid_toml_and_empty_files_are_errors() -> None:
    for text in ("[[rules]\n", ""):
        with pytest.raises(RuleFileError):
            parse_rules(text)


def test_entropy_stop_words_and_allow_gate_the_secret_group() -> None:
    text = GOOD + 'entropy = 3.0\nstop_words = ["example"]\nallow = ["^demo_000"]\n'
    (rule,) = parse_rules(text)
    assert rule.matches("demo_aaaaaaaaaaaa") == []  # entropy
    assert rule.matches("demo_abcdexample") == []  # stop word (and wrong length)
    assert rule.matches("demo_0001234567ab") == []  # allow-listed
    assert rule.matches("demo_q7zk2xw9lm4p") == ["demo_q7zk2xw9lm4p"]


def test_every_rule_has_vectors_that_hold() -> None:
    vectors = {v["rule"]: v for v in _vectors()}
    assert set(vectors) <= {r.id for r in RULES}, "vector for an unknown rule"
    for rule in RULES:
        v = vectors.get(rule.id)
        assert v is not None, f"{rule.id}: no vectors"
        assert len(v["positive"]) >= 1 and len(v["negative"]) >= 2, (
            f"{rule.id}: needs 1 positive and 2 negative vectors"
        )
        for line in v["positive"]:
            assert rule.matches(line), f"{rule.id}: positive vector not matched: {line!r}"
        for line in v["negative"]:
            assert not rule.matches(line), f"{rule.id}: negative vector matched: {line!r}"


def test_rule_ids_are_unique() -> None:
    ids = [r.id for r in RULES]
    assert len(ids) == len(set(ids))


def _hostile(rule: Rule, n: int = 100_000) -> list[str]:
    positives = {v["rule"]: v["positive"] for v in _vectors()}.get(rule.id, [])
    first = rule.keywords[0]
    out = [
        "a" * n,
        "=" * n,
        " " * n,
        "-" * n,
        "A1" * (n // 2),
        (first + " ") * (n // len(first + " ")),
        ("=" + first) * (n // (len(first) + 1)),
    ]
    out += [(p + " ") * max(1, n // (len(p) + 1)) for p in positives]
    out += [p[: len(p) // 2] * max(1, n // max(1, len(p) // 2)) for p in positives]
    return out


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_rule_is_not_redos_prone(rule: Rule) -> None:
    for line in _hostile(rule):
        start = time.perf_counter()
        rule.regex.search(line)
        elapsed = time.perf_counter() - start
        assert elapsed < 0.5, f"{rule.id}: {elapsed:.2f}s on a {len(line)}-char hostile line"


def test_rule_catalog_is_big_enough_and_unique() -> None:
    assert len(RULES) >= 80
    assert len({r.description for r in RULES}) >= len(RULES) - 15  # generic rules share a family text
    assert all(r.reference.startswith("https://") for r in RULES)
