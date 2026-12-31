from pathlib import Path

from app.codeguard import engine
from app.ruleengine import rules
from app.ruleengine.engine import default_rules

DOC = Path(__file__).resolve().parents[2] / "docs" / "RULE_ENGINE.md"


def doc() -> str:
    return DOC.read_text(encoding="utf-8")


def test_every_accepted_key_is_documented() -> None:
    text = doc()
    keys = rules.RULE_KEYS | rules.CLAUSE_KEYS | rules.METADATA_KEYS | rules.PATH_KEYS
    missing = sorted(k for k in keys if f"`{k}`" not in text)
    assert missing == []


def test_every_shipped_rule_is_listed() -> None:
    text = doc()
    missing = sorted(r.id for r in default_rules() if f"`{r.id}`" not in text)
    assert missing == []


def test_engine_is_described_in_the_product_and_the_doc() -> None:
    assert "rules" in engine.ALL_ENGINES and engine.ENGINE_DESCRIPTIONS["rules"]
    assert "KV-R-" in doc() and "no network" in doc().lower()
