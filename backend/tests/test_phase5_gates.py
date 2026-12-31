"""Exit gates for Phase 5: cross-function taint, dependency use, merged duplicates, speed."""

from __future__ import annotations

import json
import random
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from bench import runners, score  # noqa: E402
from bench.datasets import (  # noqa: E402
    CROSSFN_PLANTED,
    seed_crossfn_repo,
    seed_dependency_use_repo,
)

from app.advisory.store import AdvisoryStore  # noqa: E402
from app.codeguard import engine as codeguard  # noqa: E402
from app.codeguard.model import SourceFile  # noqa: E402
from app.ruleengine.engine import analyze, default_rules  # noqa: E402
from tests.advisory_helpers import advisory, make_snapshot, pkg, trust, zip_dir  # noqa: E402

BASELINE = Path(__file__).resolve().parent / "bench_baseline.json"
TAINT_IDS = {r.id for r in default_rules() if r.mode == "taint"}


@pytest.mark.parametrize("seed", [1, 2])
def test_cross_function_recall_and_precision(tmp_path: Path, seed: int) -> None:
    key, decoys = seed_crossfn_repo(tmp_path, seed=seed)
    assert len(key) == CROSSFN_PLANTED == 20 and decoys == 12
    run = runners.run_rule_engine(tmp_path)
    assert run.status == "ok", run.detail
    flows = [
        f for f in run.findings if f.rule in TAINT_IDS or f.rule.removeprefix("KV-R-") in TAINT_IDS
    ]
    s = score.score("kavach", "sast", flows, key, 1.0)
    missed = [(k.path, k.line) for k in key if not any(score.matches(f, k) for f in flows)]
    extra = [(f.path, f.line, f.rule) for f in flows if not any(score.matches(f, k) for k in key)]
    assert s.recall is not None and s.recall >= 0.95, f"missed: {missed}"
    assert s.precision is not None and s.precision >= 0.95, f"false positives: {extra}"


def _snapshot_store(tmp_path: Path, cases) -> AdvisoryStore:  # type: ignore[no-untyped-def]
    advs = [
        advisory(f"GHSA-{i:04d}", pkg(eco, name, "0", "999.0.0"))
        for i, (eco, name, _v, _s) in enumerate(cases)
    ]
    snap, public = make_snapshot(tmp_path / "snap", advs)
    keys = trust(tmp_path / "data" / "advisory" / "trusted_keys.txt", public)
    store = AdvisoryStore(tmp_path / "data")
    store.install(zip_dir(snap, tmp_path / "snap.zip"), keys)
    return store


def test_dependency_use_classification(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cases = seed_dependency_use_repo(repo)
    store = _snapshot_store(tmp_path, cases)
    res = codeguard.run_scan(repo, ["dependencies"], advisories=store, triage=False)
    got = {
        f.extra["package"].lower(): f.extra["dep_use"]
        for f in res.findings
        if f.engine == "dependencies"
    }
    wrong = {
        n: (want, got.get(n.lower())) for _e, n, _v, want in cases if got.get(n.lower()) != want
    }
    assert not wrong, wrong
    assert all(
        want != "not_imported_in_scope" or got[n.lower()] == "not_imported_in_scope"
        for _e, n, _v, want in cases
    )
    # annotation only: every finding keeps the severity the advisory gave it
    assert {f.severity for f in res.findings if f.engine == "dependencies"} == {"high"}


FLASK = """import os
from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host")
    os.system("ping -c 1 " + host)
    return "ok"


@app.route("/tools")
def tools():
    a = request.args.get("a")
    os.system("echo " + a)
    x = 1
    x = 2
    x = 3
    x = 4
    x = 5
    x = 6
    x = 7
    x = 8
    b = request.args.get("b")
    os.system("echo " + b)
    return "ok"
"""


def test_merge_removes_duplicates_without_losing_findings(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(FLASK, encoding="utf-8")
    res = codeguard.run_scan(
        tmp_path, ["injection", "sast", "rules"], sbom=False, git_log=lambda: None
    )
    cwe78 = [f for f in res.findings if 78 in f.cwe and f.path == "app.py"]
    lines = sorted(f.line for f in cwe78)
    # three distinct flaws, each reported once; the two on lines 18 and 28 are 10 lines apart
    assert len(lines) == 3, [(f.rule_id, f.line) for f in cwe78]
    assert [abs(a - b) <= 1 for a, b in zip(lines, [10, 18, 28], strict=True)] == [True] * 3
    merged = [f for f in cwe78 if f.extra.get("merged_engines")]
    assert merged and res.duplicates_merged >= len(merged)
    assert all(len(f.extra["merged_engines"].split(",")) >= 2 for f in merged)


def test_existing_benchmark_rows_are_untouched() -> None:
    base = json.loads(BASELINE.read_text(encoding="utf-8"))["datasets"]
    secrets, rules = base["seeded-secrets"], base["seeded-rules"]
    assert (secrets["answer_total"], secrets["recall"], secrets["reported"]) == (41, 1.0, 43)
    assert (rules["answer_total"], rules["recall"], rules["precision"], rules["reported"]) == (
        49,
        1.0,
        0.89,
        100,
    )


def test_seeded_rules_findings_are_identical_with_cross_function_on(tmp_path: Path) -> None:
    from bench.datasets import seed_rules_repo

    seed_rules_repo(tmp_path, seed=1)
    files = [
        SourceFile(p.relative_to(tmp_path).as_posix(), "python" if p.suffix == ".py" else "javascript",
                   p.read_text(encoding="utf-8"), p.stat().st_size)
        for p in sorted(tmp_path.rglob("*")) if p.suffix in (".py", ".js", ".ts")
    ]  # fmt: skip
    on = analyze(files, default_rules())
    off = analyze(files, default_rules(), cross_function=False)
    assert sorted(f.fingerprint for f in on.findings) == sorted(f.fingerprint for f in off.findings)
    assert len(on.findings) >= 40


@pytest.mark.slow
def test_cross_function_speed() -> None:
    """About 20 MB in 4,000 files that call each other across files: under three minutes."""
    rng = random.Random(5)  # noqa: S311
    body_py = "".join(
        f"def f{i}(a, b):\n    x = a + {i}\n    y = [v for v in b if v]\n    return helper(x, y)\n\n"
        for i in range(52)
    )
    body_js = "".join(
        f"function g{i}(a, b) {{\n  const x = a + {i};\n  return b.map(v => v * x);\n}}\n"
        for i in range(60)
    )
    files: list[SourceFile] = []
    total = 0
    last_py = last_js = -1
    n = 0
    while total < 20 * 1024 * 1024 or len(files) < 4000:
        if rng.random() < 0.5:
            imp = f"from m{last_py} import f0 as prev\n" if last_py >= 0 else ""
            text = imp + body_py
            if n % 20 == 0:  # one file in twenty has a source and a sink, as in a real project
                text = (
                    "import os\n"
                    + text
                    + (
                        "\ndef sink(c):\n    os.system(c)\n\ndef entry(request):\n"
                        "    sink(request.args.get('q'))\n    return f1(request.args.get('q'), [])\n"
                    )
                )
            if last_py >= 0:
                text += "\ndef call_prev(x):\n    return prev(x, [])\n"
            files.append(SourceFile(f"m{n}.py", "python", text, len(text)))
            last_py = n
        else:
            imp = f"const {{ g0: prev }} = require('./m{last_js}');\n" if last_js >= 0 else ""
            text = imp + body_js + "\nmodule.exports = { g0 };\n"
            files.append(SourceFile(f"m{n}.js", "javascript", text, len(text)))
            last_js = n
        total += len(text)
        n += 1
    t0 = time.monotonic()
    res = analyze(files, default_rules())
    elapsed = time.monotonic() - t0
    print(
        f"cross-function: {total / 1e6:.1f} MB in {len(files)} files in {elapsed:.1f} s; {res.summaries} summaries"
    )
    assert elapsed < 180 and not res.skipped, res.skipped[:5]
    assert res.summaries > 0
