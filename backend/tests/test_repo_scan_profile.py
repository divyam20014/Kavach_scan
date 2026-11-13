"""Repository scan profile parameter validation/building: three custom engines (secrets,
sast, dependencies), no external tool/Docker-mode concept at all."""

from __future__ import annotations

from app.models.project import ScanPolicy
from app.scanners.repo_scan.profile import build_profile, validate_parameters

POLICY = ScanPolicy()


def test_default_profile_runs_all_three_engines() -> None:
    profile = build_profile({})
    assert profile.engines == ["secrets", "sast", "dependencies"]
    assert profile.secrets_timeout_minutes == 5
    assert profile.sast_timeout_minutes == 5
    assert profile.dependencies_timeout_minutes == 5


def test_build_profile_accepts_an_explicit_engine_list() -> None:
    profile = build_profile({"engines": ["secrets"]})
    assert profile.engines == ["secrets"]


def test_build_profile_ignores_unknown_engine_names_falling_back_to_default() -> None:
    profile = build_profile({"engines": ["not-a-real-engine"]})
    assert profile.engines == ["secrets", "sast", "dependencies"]


def test_validate_parameters_rejects_an_empty_engines_list() -> None:
    errors = validate_parameters({"engines": []}, POLICY)
    assert any("at least one engine" in e for e in errors)


def test_validate_parameters_rejects_an_engine_outside_the_allowed_set() -> None:
    errors = validate_parameters({"engines": ["nuclei"]}, POLICY)
    assert any("subset of" in e for e in errors)


def test_validate_parameters_rejects_a_repeated_engine() -> None:
    errors = validate_parameters({"engines": ["secrets", "secrets"]}, POLICY)
    assert any("not repeat" in e for e in errors)


def test_validate_parameters_rejects_an_out_of_range_timeout() -> None:
    errors = validate_parameters({"dependencies_timeout_minutes": 0}, POLICY)
    assert any("dependencies_timeout_minutes" in e for e in errors)
    errors = validate_parameters({"dependencies_timeout_minutes": 999}, POLICY)
    assert any("dependencies_timeout_minutes" in e for e in errors)


def test_validate_parameters_rejects_an_unknown_parameter_name() -> None:
    errors = validate_parameters({"not_a_real_parameter": 1}, POLICY)
    assert any("unknown parameter" in e for e in errors)


def test_validate_parameters_accepts_a_full_valid_set() -> None:
    errors = validate_parameters(
        {
            "engines": ["secrets", "sast", "dependencies"],
            "secrets_timeout_minutes": 10,
            "sast_timeout_minutes": 10,
            "dependencies_timeout_minutes": 10,
            "iac_checks": True,
            "generate_sbom": True,
        },
        POLICY,
    )
    assert errors == []


# ---------------------------------------------------------------- infrastructure-as-code


def test_default_profile_has_iac_checks_disabled() -> None:
    assert build_profile({}).iac_checks is False


def test_build_profile_enables_iac_checks_when_sast_is_selected() -> None:
    profile = build_profile({"engines": ["sast"], "iac_checks": True})
    assert profile.iac_checks is True


def test_build_profile_never_enables_iac_checks_without_sast_selected() -> None:
    """`build_profile` is a defensive second check, not the only one -- `validate_parameters`
    rejects this combination at submit time (see the test below), but a caller that bypasses
    validation must still never silently enable IaC scanning for an engine list that excludes
    sast."""
    profile = build_profile({"engines": ["secrets"], "iac_checks": True})
    assert profile.iac_checks is False


def test_validate_parameters_rejects_a_non_bool_iac_checks() -> None:
    errors = validate_parameters({"iac_checks": "yes"}, POLICY)
    assert any("iac_checks must be true or false" in e for e in errors)


def test_validate_parameters_rejects_iac_checks_without_sast_selected() -> None:
    errors = validate_parameters({"engines": ["secrets"], "iac_checks": True}, POLICY)
    assert any("iac_checks requires" in e for e in errors)


def test_validate_parameters_accepts_iac_checks_with_sast_selected() -> None:
    errors = validate_parameters({"engines": ["sast"], "iac_checks": True}, POLICY)
    assert errors == []


# ---------------------------------------------------------------- software bill of materials


def test_default_profile_has_generate_sbom_disabled() -> None:
    assert build_profile({}).generate_sbom is False


def test_build_profile_enables_generate_sbom_when_dependencies_is_selected() -> None:
    profile = build_profile({"engines": ["dependencies"], "generate_sbom": True})
    assert profile.generate_sbom is True


def test_build_profile_never_enables_generate_sbom_without_dependencies_selected() -> None:
    profile = build_profile({"engines": ["secrets"], "generate_sbom": True})
    assert profile.generate_sbom is False


def test_validate_parameters_rejects_generate_sbom_without_dependencies_selected() -> None:
    errors = validate_parameters({"engines": ["secrets"], "generate_sbom": True}, POLICY)
    assert any("generate_sbom requires" in e for e in errors)


def test_validate_parameters_accepts_generate_sbom_and_iac_checks_together() -> None:
    errors = validate_parameters(
        {"engines": ["sast", "dependencies"], "iac_checks": True, "generate_sbom": True},
        POLICY,
    )
    assert errors == []
