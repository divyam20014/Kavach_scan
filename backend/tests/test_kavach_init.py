"""`kavach init`: the starter config and the CI / pre-commit templates."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml

from app.kavach import config, templates
from app.kavach_cli import main


def test_init_writes_a_config_that_loads(tmp_path: Path) -> None:
    assert main(["init", str(tmp_path)]) == 0
    assert config.load(tmp_path) == templates.CONFIG
    assert json.loads((tmp_path / config.FILE_NAME).read_text(encoding="utf-8")) == templates.CONFIG


def test_init_refuses_to_overwrite(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["init", str(tmp_path)]) == 0
    target = tmp_path / config.FILE_NAME
    target.write_text('{"fail_on": "critical"}', encoding="utf-8")
    assert main(["init", str(tmp_path)]) == 2
    assert "already exists" in capsys.readouterr().err
    assert target.read_text(encoding="utf-8") == '{"fail_on": "critical"}'
    assert main(["init", str(tmp_path), "--force"]) == 0
    assert config.load(tmp_path) == templates.CONFIG


def test_a_refused_overwrite_writes_nothing_else(tmp_path: Path) -> None:
    (tmp_path / config.FILE_NAME).write_text("{}", encoding="utf-8")
    assert main(["init", str(tmp_path), "--with", "ci-github"]) == 2
    assert not (tmp_path / ".github").exists()


def test_init_with_templates_writes_each_file(tmp_path: Path) -> None:
    code = main(
        [
            "init",
            str(tmp_path),
            "--with",
            "ci-github",
            "--with",
            "ci-gitlab",
            "--with",
            "pre-commit",
        ]
    )
    assert code == 0
    for rel, _text in templates.FILES.values():
        assert (tmp_path / rel).is_file(), rel


def test_templates_use_only_kavach_and_hold_no_secrets() -> None:
    for name, (_rel, text) in templates.FILES.items():
        assert not re.search(r"AKIA|password|BEGIN .*KEY|ghp_", text, re.I), name
        assert "kavach scan" in text, name
        assert not re.search(r"\b(?:semgrep|trivy|gitleaks)\b", text, re.I), name


def test_pre_commit_template_is_valid_yaml_and_has_the_hook() -> None:
    doc = yaml.safe_load(templates.FILES["pre-commit"][1])
    hook = doc["repos"][0]["hooks"][0]
    assert "kavach scan --staged" in hook["entry"] and hook["language"] == "system"
    assert hook["pass_filenames"] is False


def test_ci_templates_are_valid_yaml() -> None:
    assert yaml.safe_load(templates.FILES["ci-github"][1])["jobs"]
    assert yaml.safe_load(templates.FILES["ci-gitlab"][1])


def test_init_unknown_template_name_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["init", str(tmp_path), "--with", "nope"]) == 2
    assert "nope" in capsys.readouterr().err
    assert not (tmp_path / config.FILE_NAME).exists()
