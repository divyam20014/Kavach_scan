"""Starter config and CI / pre-commit templates written by `kavach init`.

The templates call only `kavach scan`. Where the package comes from is the operator's choice, so the
install line is a marked placeholder. They are written, not executed in a real pipeline."""

from __future__ import annotations

from typing import Any

CONFIG: dict[str, Any] = {
    "fail_on": "high",
    "min_confidence": "potential",
    "exclude": [],
    "allow_incomplete": False,
    "triage": True,
}

_GITHUB = """name: kavach
on: [pull_request, push]
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      # REPLACE: install kavach from your own package source (wheel, internal index, bundle).
      - run: pip install ./dist/vapt_workbench-*.whl
      - run: kavach scan . --sarif kavach.sarif --markdown kavach.md
      - if: always()
        run: cat kavach.md >> "$GITHUB_STEP_SUMMARY"
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: kavach.sarif
"""

_GITLAB = """kavach:
  image: python:3.12
  script:
    # REPLACE: install kavach from your own package source (wheel, internal index, bundle).
    - pip install ./dist/vapt_workbench-*.whl
    - kavach scan . --sarif kavach.sarif --markdown kavach.md --json kavach.json
  artifacts:
    when: always
    paths:
      - kavach.sarif
      - kavach.md
      - kavach.json
"""

_PRE_COMMIT = """repos:
  - repo: local
    hooks:
      - id: kavach
        name: kavach scan
        entry: kavach scan --staged --quiet
        language: system
        pass_filenames: false
"""

FILES: dict[str, tuple[str, str]] = {
    "ci-github": (".github/workflows/kavach.yml", _GITHUB),
    "ci-gitlab": (".gitlab-ci.kavach.yml", _GITLAB),
    "pre-commit": (".kavach/pre-commit-config.yaml", _PRE_COMMIT),
}
