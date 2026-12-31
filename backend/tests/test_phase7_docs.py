"""The CLI documentation names every subcommand and flag, and the decisions are recorded."""

from __future__ import annotations

import argparse
from pathlib import Path

from app.kavach_cli import build_parser

ROOT = Path(__file__).resolve().parents[2]


def _subparsers(p: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    for action in p._actions:  # noqa: SLF001
        if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
            return dict(action.choices)
    return {}


def test_cli_doc_names_every_subcommand_and_flag() -> None:
    text = (ROOT / "docs" / "CLI.md").read_text(encoding="utf-8")
    missing: list[str] = []
    for name, sub in _subparsers(build_parser()).items():
        if f"kavach {name}" not in text:
            missing.append(name)
        for action in sub._actions:  # noqa: SLF001
            missing += [
                o for o in action.option_strings if o.startswith("--") and o != "--help" and f"`{o}" not in text
            ]
    assert missing == []


def test_decisions_are_recorded_and_readme_mentions_the_command() -> None:
    tbd = (ROOT / "TBD_DECISIONS.md").read_text(encoding="utf-8")
    assert all(f"| TBD-{n} |" in tbd for n in (146, 147, 148))
    assert "kavach scan" in (ROOT / "README.md").read_text(encoding="utf-8")
