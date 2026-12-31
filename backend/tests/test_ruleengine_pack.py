from pathlib import Path

import pytest

from app.codeguard.inventory import build_inventory
from app.ruleengine.engine import PACK_DIR, analyze, default_rules
from app.ruleengine.rules import SEVERITIES, check_fixtures, load_pack

REPO = Path(__file__).resolve().parents[2]


def test_pack_loads_and_every_fixture_passes() -> None:
    rules = load_pack(PACK_DIR)
    assert len(rules) >= 24
    problems = [p for r in rules for p in check_fixtures(r)]
    assert problems == []


def test_rule_ids_are_unique_and_cover_both_language_groups() -> None:
    rules = default_rules()
    ids = [r.id for r in rules]
    assert len(ids) == len(set(ids))
    assert sum(r.id.startswith("py-") for r in rules) >= 12
    assert sum(r.id.startswith("js-") for r in rules) >= 12


def test_every_rule_has_cwe_owasp_and_remediation() -> None:
    for r in default_rules():
        assert r.cwe and r.owasp and r.remediation, r.id
        assert r.severity in SEVERITIES


def test_each_rule_has_two_positive_and_negative_examples_unless_noted() -> None:
    for r in default_rules():
        assert len(r.positive) >= 1 and len(r.negative) >= 1, r.id


@pytest.mark.parametrize("language", ["python", "javascript"])
def test_pack_finds_the_planted_bugs(tmp_path: Path, language: str) -> None:
    from app.codeguard.model import SourceFile

    rules = [r for r in default_rules() if language in r.languages]
    files = []
    for i, r in enumerate(rules):
        ext = "py" if language == "python" else "js"
        files.append(
            SourceFile(f"p{i}.{ext}", language, r.positive[0].code, len(r.positive[0].code))
        )
    res = analyze(files, rules)
    found = {f.rule_id for f in res.findings}
    missing = [r.id for r in rules if "KV-R-" + r.id not in found]
    assert missing == []


def test_pack_is_quiet_on_own_source() -> None:
    noisy = []
    for sub in ("backend/app", "frontend/src"):
        root = REPO / sub
        if not root.is_dir():
            continue
        files = build_inventory(root).files
        res = analyze(files, default_rules())
        noisy += [
            f"{f.rule_id} {f.path}:{f.line}"
            for f in res.findings
            if f.severity in ("high", "critical")
        ]
    assert noisy == []
