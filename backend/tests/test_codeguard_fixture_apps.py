"""The Kotlin and Swift fixture applications: every PLANT is found, no SAFE twin is reported."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from app.codeguard import engine

ROOT = Path(__file__).resolve().parent / "codeguard_fixtures"
APPS = sorted(p.name for p in ROOT.iterdir() if p.is_dir())

# marker class -> predicate on a finding
CLASSES = {
    "sqli": lambda f: f.extra.get("vuln_class") == "sql_injection",
    "cmdi": lambda f: f.extra.get("vuln_class") == "command_injection",
    "path": lambda f: f.extra.get("vuln_class") == "path_traversal",
    "ssrf": lambda f: f.extra.get("vuln_class") == "ssrf",
    "redirect": lambda f: f.extra.get("vuln_class") == "open_redirect",
    "xss": lambda f: f.extra.get("vuln_class") == "xss",
    "deser": lambda f: f.extra.get("vuln_class") == "deserialization",
    "xxe": lambda f: f.extra.get("vuln_class") == "xxe",
    "rce": lambda f: f.extra.get("vuln_class") == "code_injection",
    "mass": lambda f: f.rule_id in ("CG-LX-MASS", "CG-MASS-001") or f.extra.get("vuln_class") == "mass_assignment",
    "idor": lambda f: f.rule_id == "CG-AUTHZ-002",
    "noauth": lambda f: f.rule_id == "CG-AUTHN-001",
    "secret": lambda f: f.rule_id.startswith(("CG-SEC-", "CG-CRYPTO-010")),
    "cors": lambda f: f.rule_id in ("CG-API-002", "CG-API-001"),
    "csrf": lambda f: f.rule_id.startswith(("CG-CSRF", "CG-API-004", "CG-CFG-")) or "csrf" in f.title.lower(),
}
MARK = re.compile(r"(PLANT|SAFE):\s*(\w+)")


def _markers(app: str) -> list[tuple[str, str, int, str]]:
    out = []
    for path in sorted((ROOT / app).rglob("*")):
        if path.suffix not in (".kt", ".swift"):
            continue
        for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for kind, cls in MARK.findall(line):
                out.append((kind, cls, i, path.relative_to(ROOT / app).as_posix()))
    return out


@pytest.fixture(scope="module", params=APPS)
def scanned(request):  # type: ignore[no-untyped-def]
    res = engine.run_scan(ROOT / request.param, ["injection", "sast", "authentication", "authorization", "api_security",
                                                 "secrets", "configuration"], sbom=False, git_log=lambda: None)
    return request.param, res.findings


def test_every_planted_bug_is_found_and_no_safe_twin_is_reported(scanned) -> None:  # type: ignore[no-untyped-def]
    app, findings = scanned
    missed, false_alarms = [], []
    for kind, cls, line, rel in _markers(app):
        near = [f for f in findings if f.path == rel and CLASSES[cls](f)]
        if kind == "PLANT" and not any(abs(f.line - line) <= 4 for f in near):
            missed.append(f"{rel}:{line} {cls}")
        if kind == "SAFE" and any(abs(f.line - line) <= 1 for f in near):
            false_alarms.append(f"{rel}:{line} {cls}")
    assert not missed, f"missed {missed}"
    assert not false_alarms, f"false alarms {false_alarms}"
