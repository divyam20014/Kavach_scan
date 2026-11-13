"""Repository scan profile: which custom engines run, with which bounded options, derived
from the start request's parameters. Mirrors `app/scanners/webapp/profile.py`'s own
parameter-parsing shape.

Three built-in engines, no external tool/binary dependency at all:
- `secrets`: regex-based secret scanner (`secrets_scanner.py`), replaces Gitleaks.
- `sast`: AST/regex-based static-analysis + infrastructure-as-code misconfiguration rules
  (`sast_scanner.py`), replaces Semgrep and Trivy's misconfiguration scanner.
- `dependencies`: manifest parsing + the local CVE catalog (`dependency_scanner.py`),
  replaces Trivy's dependency-vulnerability scanner and its package-inventory step.

No subprocess is ever run by any of these three engines; nothing here depends on an
operator-installed tool, a downloaded vulnerability database, or Docker.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field

from app.models.common import StrictModel
from app.models.project import ScanPolicy

PROFILE_VERSION = 2
Engine = Literal["secrets", "sast", "dependencies"]
ENGINES: tuple[Engine, ...] = ("secrets", "sast", "dependencies")
DEFAULT_ENGINES: list[Engine] = ["secrets", "sast", "dependencies"]

MIN_TIMEOUT_MINUTES = 1
MAX_TIMEOUT_MINUTES = 60

# parameter name -> (type, default, description). Unknown names are rejected at submit.
PARAMETERS: dict[str, tuple[type, Any, str]] = {
    "engines": (list, DEFAULT_ENGINES, "Which engines to run: secrets, sast, dependencies"),
    "secrets_timeout_minutes": (int, 5, "Bounded secret-scan duration, minutes"),
    "sast_timeout_minutes": (int, 5, "Bounded static-analysis scan duration, minutes"),
    "dependencies_timeout_minutes": (int, 5, "Bounded dependency-scan duration, minutes"),
    "iac_checks": (
        bool,
        False,
        "Also run infrastructure-as-code misconfiguration checks (Dockerfile, Kubernetes "
        "YAML, a small set of Terraform patterns) -- requires 'sast' to be selected",
    ),
    "generate_sbom": (
        bool,
        False,
        "Also generate a software bill of materials (package inventory) -- requires "
        "'dependencies' to be selected",
    ),
}

LIMITATIONS = [
    "Static analysis only: secret-pattern and code-pattern matches are never confirmed as "
    "exploitable or live; confidence is never reported higher than 'probable'.",
    "The matched secret text itself is never stored or displayed by this application, "
    "even in redacted form -- only the rule, file and line are recorded.",
    "Infrastructure-as-code checks (when enabled) are a small, curated rule set for "
    "common Dockerfile/Kubernetes/Terraform misconfigurations, not a comprehensive policy "
    "engine; a failed check proves the declared configuration does not meet that specific "
    "rule, not that it was ever deployed or exploited.",
    "Dependency CVE matches are based on package name/version against the locally "
    "imported CVE catalog (Settings -> CVE catalog); a match proves a vulnerable version "
    "is present, not that the vulnerable code path is reachable or was ever exploited. "
    "Coverage is limited to whatever catalog has been imported -- there is no bundled or "
    "automatically downloaded vulnerability database.",
    "Only a package pinned to an exact version in a lockfile (poetry.lock, Pipfile.lock, "
    "a pinned requirements.txt, package-lock.json, go.mod) is checked against the CVE "
    "catalog; a declared range with no resolved lockfile entry has no single installed "
    "version to check and is skipped, never guessed.",
    "The software bill of materials (when enabled) lists packages this application's own "
    "manifest parsers detect; declared license fields are included only when the "
    "manifest itself states one -- there is no license-text classifier, so an "
    "unclassified package is never reported with a guessed license.",
    "OS-level packages (apt/apk/rpm) are not covered -- only application-level dependency "
    "manifests are scanned, whether in a cloned repository or a container image.",
]


class RepoScanProfile(StrictModel):
    profile_version: int = PROFILE_VERSION
    engines: list[Engine] = Field(default_factory=lambda: list(DEFAULT_ENGINES))
    secrets_timeout_minutes: int = 5
    sast_timeout_minutes: int = 5
    dependencies_timeout_minutes: int = 5
    iac_checks: bool = False
    generate_sbom: bool = False
    limitations: list[str] = Field(default_factory=lambda: list(LIMITATIONS))


def validate_parameters(params: dict[str, Any], policy: ScanPolicy) -> list[str]:
    """Return human-readable problems; empty means the parameters are acceptable."""
    errors: list[str] = []
    for name, value in params.items():
        if name not in PARAMETERS:
            errors.append(f"unknown parameter {name!r} for the repository scanner")
            continue
        kind = PARAMETERS[name][0]
        if value is None:
            continue
        if kind is int and (isinstance(value, bool) or not isinstance(value, int)):
            errors.append(f"{name} must be an integer")
        elif kind is list and not isinstance(value, list):
            errors.append(f"{name} must be a list")
        elif kind is bool and not isinstance(value, bool):
            errors.append(f"{name} must be true or false")
    engines = params.get("engines")
    if isinstance(engines, list):
        if not engines:
            errors.append("engines must select at least one engine")
        if len(engines) > len(ENGINES):
            errors.append(f"engines must list at most {len(ENGINES)} entries")
        for e in engines:
            if e not in ENGINES:
                errors.append(f"engines must be a subset of {ENGINES}, got {e!r}")
        if len(set(engines)) != len(engines):
            errors.append("engines must not repeat an entry")
    for minutes_param in (
        "secrets_timeout_minutes",
        "sast_timeout_minutes",
        "dependencies_timeout_minutes",
    ):
        minutes = params.get(minutes_param)
        if (
            isinstance(minutes, int)
            and not isinstance(minutes, bool)
            and not MIN_TIMEOUT_MINUTES <= minutes <= MAX_TIMEOUT_MINUTES
        ):
            errors.append(
                f"{minutes_param} must be between {MIN_TIMEOUT_MINUTES} and {MAX_TIMEOUT_MINUTES}"
            )
    iac_checks = params.get("iac_checks")
    generate_sbom = params.get("generate_sbom")
    effective_engines = engines if isinstance(engines, list) and engines else DEFAULT_ENGINES
    if iac_checks is True and "sast" not in effective_engines:
        errors.append("iac_checks requires 'sast' to be one of the selected engines")
    if generate_sbom is True and "dependencies" not in effective_engines:
        errors.append("generate_sbom requires 'dependencies' to be one of the selected engines")
    return errors


def build_profile(params: dict[str, Any]) -> RepoScanProfile:
    engines_raw = params.get("engines")
    engines: list[Engine] = (
        [e for e in engines_raw if e in ENGINES]
        if isinstance(engines_raw, list) and engines_raw
        else list(DEFAULT_ENGINES)
    )
    if not engines:
        engines = list(DEFAULT_ENGINES)
    secrets_timeout = params.get("secrets_timeout_minutes")
    sast_timeout = params.get("sast_timeout_minutes")
    dependencies_timeout = params.get("dependencies_timeout_minutes")
    return RepoScanProfile(
        engines=engines,
        secrets_timeout_minutes=(
            int(secrets_timeout) if isinstance(secrets_timeout, int) else 5
        ),
        sast_timeout_minutes=(int(sast_timeout) if isinstance(sast_timeout, int) else 5),
        dependencies_timeout_minutes=(
            int(dependencies_timeout) if isinstance(dependencies_timeout, int) else 5
        ),
        iac_checks=params.get("iac_checks") is True and "sast" in engines,
        generate_sbom=params.get("generate_sbom") is True and "dependencies" in engines,
    )
