"""`.kavach.json`: loading, validation, path containment and the gate-weakening notices."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from app.kavach import config


def write(root: Path, doc: Any, name: str = config.FILE_NAME) -> Path:
    p = root / name
    p.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")
    return p


def test_missing_file_gives_empty_config(tmp_path: Path) -> None:
    assert config.load(tmp_path) == {}


def test_valid_config_loads(tmp_path: Path) -> None:
    doc = {
        "fail_on": "critical", "min_confidence": "probable", "engines": ["sast"],
        "exclude": ["vendor/"], "allow_incomplete": True, "triage": False,
        "baseline": "base.json", "advisory_data_dir": str(tmp_path.parent / "abs-data"), "sarif": "out.sarif",
        "markdown": "out.md", "json": "out.json",
    }  # fmt: skip
    write(tmp_path, doc)
    assert config.load(tmp_path) == doc


def test_unknown_key_is_an_error(tmp_path: Path) -> None:
    write(tmp_path, {"fail_open": True})
    with pytest.raises(config.ConfigError, match="fail_open"):
        config.load(tmp_path)


@pytest.mark.parametrize(
    "doc",
    [{"fail_on": 3}, {"engines": "sast"}, {"triage": "no"}, {"exclude": [1]}, {"baseline": 5}],
)
def test_wrong_type_is_an_error(tmp_path: Path, doc: dict[str, Any]) -> None:
    write(tmp_path, doc)
    with pytest.raises(config.ConfigError):
        config.load(tmp_path)


def test_unknown_level_is_an_error(tmp_path: Path) -> None:
    for doc in ({"fail_on": "urgent"}, {"min_confidence": "sure"}):
        write(tmp_path, doc)
        with pytest.raises(config.ConfigError):
            config.load(tmp_path)


def test_oversize_and_malformed_and_non_object_are_errors(tmp_path: Path) -> None:
    for text in ("x" * (config.MAX_BYTES + 1), "{not json", "[1, 2]"):
        write(tmp_path, text)
        with pytest.raises(config.ConfigError):
            config.load(tmp_path)


def test_relative_path_escaping_the_root_is_refused(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    write(root, {"baseline": "../b.json"})
    with pytest.raises(config.ConfigError, match="baseline"):
        config.load(root)
    outside = tmp_path / "outside"
    outside.mkdir()
    try:
        os.symlink(outside, root / "link", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available")
    write(root, {"markdown": "link/out.md"})
    with pytest.raises(config.ConfigError, match="markdown"):
        config.load(root)


def test_absolute_paths_are_accepted(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    target = str(tmp_path / "elsewhere" / "b.json")
    write(root, {"baseline": target})
    assert config.load(root)["baseline"] == target


def test_explicit_config_file_is_used(tmp_path: Path) -> None:
    custom = write(tmp_path, {"fail_on": "critical"}, "other.json")
    assert config.load(tmp_path, custom) == {"fail_on": "critical"}
    with pytest.raises(config.ConfigError, match="not found"):
        config.load(tmp_path, tmp_path / "missing.json")


def test_weakening_notices() -> None:
    assert config.weakening({}) == []
    assert config.weakening({"min_confidence": "needs_review", "triage": False}) == []
    assert config.weakening({"fail_on": "high", "allow_incomplete": False, "exclude": []}) == []
    notes = config.weakening(
        {
            "fail_on": "critical",
            "engines": ["sast"],
            "allow_incomplete": True,
            "exclude": ["a/", "b/"],
        }
    )
    assert len(notes) == 4
    assert any("2 path prefix" in n for n in notes) and any("critical" in n for n in notes)
