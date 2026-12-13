"""iOS rules: every rule passes its own positive and negative fixtures through the real engine."""

from __future__ import annotations

import pytest

from app.codeguard.rules import run_lab
from app.codeguard.rules_ios import IOS_RULES


def test_ios_catalogue_is_complete_and_unique() -> None:
    ids = [r.id for r in IOS_RULES]
    assert len(ids) == len(set(ids)) >= 12 and all(r.fixtures for r in IOS_RULES)
    assert all(any(f.expect for f in r.fixtures) and any(not f.expect for f in r.fixtures) for r in IOS_RULES)


@pytest.mark.parametrize("result", run_lab(IOS_RULES), ids=lambda r: r.rule_id)
def test_rule_passes_its_fixtures(result) -> None:  # type: ignore[no-untyped-def]
    assert result.passed, result.failures


def test_swift_url_handler_data_reaches_a_web_view(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from app.codeguard.inventory import build_inventory
    from app.codeguard.taint_lexical import analyze

    code = ("class AppDelegate {\n  func application(_ app: UIApplication, open url: URL, options: [UIApplication.OpenURLOptionsKey: Any] = [:]) -> Bool {\n"
            "    let page = url.absoluteString\n    webView.loadHTMLString(page, baseURL: nil)\n    UIApplication.shared.open(url)\n    return true\n  }\n}\n")
    (tmp_path / "A.swift").write_text(code, encoding="utf-8")
    got = {(f.extra["vuln_class"], f.line) for f in analyze(build_inventory(tmp_path).files)}
    assert ("xss", 4) in got and ("open_redirect", 5) in got
