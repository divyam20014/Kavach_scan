import time
from pathlib import Path

from app.codeguard import engine as cg
from app.codeguard.model import SourceFile
from app.ruleengine.engine import analyze, default_rules
from app.ruleengine.rules import load_rules

PACK = """rules:
  - id: demo-call
    message: Demo call found. It is risky.
    severity: high
    confidence: probable
    languages: [python]
    pattern: danger($X)
    metadata:
      cwe: [78]
      owasp: [A03]
      category: injection
      remediation: Do not call danger.
    fixtures:
      positive: ["danger(a)"]
      negative: ["safe(a)"]
  - id: demo-js
    message: JS sink.
    severity: medium
    languages: [javascript]
    pattern: $E.innerHTML = $V
    paths:
      exclude: ["**/vendor/**"]
    fixtures:
      positive: ["e.innerHTML = v"]
      negative: ["e.textContent = v"]
  - id: demo-taint
    message: Tainted.
    severity: high
    languages: [python]
    mode: taint
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: sink($X)
    fixtures:
      positive: ["sink(src())"]
      negative: ["sink(1)"]
"""


def sf(path: str, text: str) -> SourceFile:
    lang = "python" if path.endswith(".py") else "javascript"
    return SourceFile(path=path, language=lang, text=text, size=len(text))


def run(files: list[SourceFile]):
    return analyze(files, load_rules(PACK))


def test_findings_carry_rule_metadata() -> None:
    res = run([sf("a.py", "x = 1\ndanger(x)\n")])
    (f,) = [f for f in res.findings if f.rule_id == "KV-R-demo-call"]
    assert (f.engine, f.line, f.path, f.severity, f.confidence) == (
        "rules",
        2,
        "a.py",
        "high",
        "probable",
    )
    assert f.cwe == [78] and f.owasp == ["A03"] and f.category == "injection"
    assert f.title == "Demo call found" and f.remediation == "Do not call danger."
    assert f.code == "danger(x)"


def test_fingerprint_is_stable_across_line_shifts() -> None:
    a = run([sf("a.py", "danger(x)\n")]).findings[0]
    b = run([sf("a.py", "\n\n\ndanger(x)\n")]).findings[0]
    assert a.fingerprint == b.fingerprint and a.line != b.line


def test_taint_findings_have_a_trace() -> None:
    res = run([sf("a.py", "def f():\n    v = src()\n    sink(v)\n")])
    (f,) = [f for f in res.findings if f.rule_id == "KV-R-demo-taint"]
    assert f.line == 3 and f.extra["flow"] == "taint"
    assert [s.kind for s in f.trace][0] == "source" and f.trace[-1].kind == "sink"


def test_language_and_path_filters() -> None:
    res = run(
        [
            sf("a.py", "e.innerHTML = v\n"),
            sf("vendor/x.js", "e.innerHTML = v\n"),
            sf("b.js", "e.innerHTML = v\n"),
        ]
    )
    assert [f.path for f in res.findings] == ["b.js"]


def test_credentials_on_the_matched_line_are_masked_everywhere() -> None:
    token = "ghp_" + "Zk29xQpL7vR3mN8tB5wC1yD6fH0jA4sE2gUi"
    res = run(
        [sf("a.py", f"def f():\n    v = src()\n    sink(v, '{token}')\n    danger('{token}')\n")]
    )
    assert res.findings
    for f in res.findings:
        blob = " ".join([f.code, f.anchor, *(s.description + s.code for s in f.trace)])
        assert token not in blob and "Zk29xQpL7v" not in blob


def test_over_budget_file_is_skipped_and_others_still_scan() -> None:
    hostile = "danger(" * 1 + "(" * 5000 + "1" + ")" * 5000 + ")\n"
    big = "x = [" + ",".join(["1"] * 600_000) + "]\n"
    t0 = time.monotonic()
    res = run([sf("big.py", big), sf("hostile.py", hostile), sf("ok.py", "danger(1)\n")])
    assert time.monotonic() - t0 < 20
    assert any(f.path == "ok.py" for f in res.findings)
    assert any("big.py" in s for s in res.skipped)
    assert res.warnings


def test_syntax_error_file_is_still_matched() -> None:
    res = run([sf("bad.py", "def (:\n    pass\ndanger(x)\n")])
    assert any(f.line == 3 for f in res.findings)


def test_crlf_and_bom_lines() -> None:
    res = run([sf("a.py", "\ufeffa = 1\r\nb = 2\r\ndanger(x)\r\n")])
    assert [f.line for f in res.findings] == [3]


def test_default_pack_loads_and_is_valid() -> None:
    assert isinstance(default_rules(), list)


def test_run_scan_wires_the_engine(tmp_path: Path, monkeypatch) -> None:
    from app.ruleengine import engine as re_engine

    monkeypatch.setattr(re_engine, "default_rules", lambda: load_rules(PACK))
    (tmp_path / "app.py").write_text("danger(x)\n", encoding="utf-8")
    res = cg.run_scan(tmp_path, ["rules"], intelligence=False, sbom=False)
    assert [s.name for s in res.statuses] == ["rules"] and res.statuses[0].status == "completed"
    assert any(f.rule_id == "KV-R-demo-call" for f in res.findings)
    assert "rules" in cg.ALL_ENGINES and "rules" in cg.ENGINE_DESCRIPTIONS
