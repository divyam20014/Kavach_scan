"""Benchmark harness: tool-output loaders and the normalised finding model."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from bench.loaders import load_gitleaks, load_kavach, load_semgrep, load_trivy  # noqa: E402
from bench.model import BenchInputError, normalize_path, redact  # noqa: E402

DATA = Path(__file__).parent / "bench_data"


def _read(name: str) -> str:
    return (DATA / name).read_text(encoding="utf-8")


def test_semgrep_maps_path_line_rule_and_cwe() -> None:
    found = load_semgrep(_read("semgrep.json"))
    first = found[0]
    assert (first.tool, first.area) == ("semgrep", "sast")
    assert first.path == "app/db.py"
    assert first.line == 12
    assert first.vuln_class == "cwe-89"
    assert first.rule.endswith("sql-injection")


def test_semgrep_accepts_cwe_as_string_and_strips_dot_slash() -> None:
    second = load_semgrep(_read("semgrep.json"))[1]
    assert second.path == "web/server.js"
    assert second.vuln_class == "cwe-79"


def test_semgrep_rule_without_cwe_falls_back_to_rule_family() -> None:
    third = load_semgrep(_read("semgrep.json"))[2]
    assert third.vuln_class == "generic"


def test_trivy_maps_package_version_and_advisory() -> None:
    found = load_trivy(_read("trivy.json"))
    assert len(found) == 2
    assert (found[0].area, found[0].path) == ("sca", "package-lock.json")
    assert (found[0].package, found[0].version) == ("lodash", "4.17.20")
    assert found[0].advisory == "CVE-2021-23337"


def test_gitleaks_redacts_secret() -> None:
    found = load_gitleaks(_read("gitleaks.json"))
    assert found[0].secret_preview == "AKIA…"
    assert len(found[0].secret_preview) == 5
    assert found[0].path == "config/.env"
    for f in found:
        assert "AKIAIOSFODNN7EXAMPLE" not in repr(f)
        assert "sk_live_ABCDEFGH12345678" not in repr(f)


def test_kavach_loader_redacts_and_keeps_package_fields() -> None:
    found = load_kavach(_read("kavach.json"))
    by_area = {f.area: f for f in found}
    assert by_area["secrets"].secret_preview == "AKIA…"
    assert "AKIAIOSFODNN7EXAMPLE" not in repr(by_area["secrets"])
    assert by_area["sca"].package == "lodash"
    assert by_area["sast"].vuln_class == "cwe-89"


@pytest.mark.parametrize("loader", [load_semgrep, load_trivy, load_gitleaks, load_kavach])
@pytest.mark.parametrize("text", ["", "[]", "{}", '{"results": []}', '{"Results": []}', '{"findings": []}'])
def test_empty_outputs_load_as_no_findings(loader, text: str) -> None:  # type: ignore[no-untyped-def]
    assert loader(text) == []


@pytest.mark.parametrize(("loader", "name"), [
    (load_semgrep, "semgrep"), (load_trivy, "trivy"), (load_gitleaks, "gitleaks"), (load_kavach, "kavach")])
def test_malformed_json_raises_named_error(loader, name: str) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(BenchInputError, match=name):
        loader('{"results": [')


def test_wrong_top_level_type_raises_named_error() -> None:
    with pytest.raises(BenchInputError, match="gitleaks"):
        load_gitleaks('{"not": "a list"}')


def test_normalize_path_handles_windows_and_root() -> None:
    assert normalize_path("C:\\r\\src\\a.py", "C:\\r") == "src/a.py"
    assert normalize_path("./src/a.py") == "src/a.py"
    assert normalize_path("/scan/root/src/a.py", "/scan/root") == "src/a.py"


def test_redact_keeps_four_chars() -> None:
    assert redact("sk_live_ABCDEFGH") == "sk_l…"
    assert redact("") == ""


@pytest.mark.parametrize(("loader", "text"), [
    (load_semgrep, '{"results": ["x"]}'),
    (load_trivy, '{"Results": ["x"]}'),
    (load_trivy, '{"Results": [{"Target": "a", "Vulnerabilities": ["x"]}]}'),
    (load_gitleaks, '["x"]'),
    (load_kavach, '{"findings": ["x"]}'),
    (load_semgrep, '{"results": "nope"}'),
])
def test_unexpected_inner_shapes_raise_named_error(loader, text: str) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(BenchInputError):
        loader(text)


@pytest.mark.parametrize(("loader", "text"), [
    (load_semgrep, '{"results": null}'),
    (load_kavach, '{"findings": null}'),
    (load_trivy, '{"Results": null}'),
])
def test_null_result_lists_are_empty(loader, text: str) -> None:  # type: ignore[no-untyped-def]
    assert loader(text) == []
