"""Exit gates for the rule engine: seeded recall and precision, hostile input, speed, no network."""

from __future__ import annotations

import json
import random
import socket
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from bench import runners, score  # noqa: E402
from bench.datasets import seed_rules_repo  # noqa: E402

from app.codeguard.model import SourceFile  # noqa: E402
from app.ruleengine.engine import analyze, default_rules  # noqa: E402


@pytest.mark.parametrize("seed", [1, 2])
def test_seeded_rule_recall_and_precision_gate(tmp_path: Path, seed: int) -> None:
    key = seed_rules_repo(tmp_path, seed=seed)
    assert len(key) >= 45
    run = runners.run_rule_engine(tmp_path)
    assert run.status == "ok", run.detail
    s = score.score("kavach", "sast", run.findings, key, 1.0)
    missed = [
        (k.path, k.vuln_class) for k in key if not any(score.matches(f, k) for f in run.findings)
    ]
    extra = [
        (f.path, f.line, f.rule) for f in run.findings if not any(score.matches(f, k) for k in key)
    ]
    assert s.recall is not None and s.recall >= 0.95, f"missed: {missed}"
    assert s.precision is not None and s.precision >= 0.95, f"false positives: {extra}"


def test_hostile_inputs_finish_and_are_reported() -> None:
    deep = "a(" * 30000 + "1" + ")" * 30000 + "\n"
    wide = "f(" + ",".join(["1"] * 60000) + ")\n"
    minified = "var a=[" + ",".join(["1"] * 700000) + "];\n"  # larger than 1 MiB
    files = [
        SourceFile("deep.py", "python", deep, len(deep)),
        SourceFile("wide.py", "python", wide, len(wide)),
        SourceFile("min.js", "javascript", minified, len(minified)),
        SourceFile("ok.py", "python", "eval(x)\n", 8),
    ]
    t0 = time.monotonic()
    res = analyze(files, default_rules())
    assert time.monotonic() - t0 < 30
    assert any(f.path == "ok.py" for f in res.findings)
    assert any("min.js" in s for s in res.skipped)


def test_no_network_during_a_run(monkeypatch: pytest.MonkeyPatch) -> None:
    def deny(*a: object, **k: object) -> None:
        raise AssertionError("network used")

    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(socket, "getaddrinfo", deny)
    files = [SourceFile("a.py", "python", "eval(x)\nhashlib.md5(y)\n", 24)]
    assert len(analyze(files, default_rules()).findings) == 2


def test_existing_baseline_rows_are_untouched() -> None:
    base = json.loads(
        (Path(__file__).resolve().parent / "bench_baseline.json").read_text(encoding="utf-8")
    )
    row = base["datasets"]["seeded-secrets"]
    assert row["answer_total"] == 41 and row["recall"] == 1.0 and row["reported"] == 43


@pytest.mark.slow
def test_rule_engine_speed() -> None:
    """About 20 MB of ordinary Python and JavaScript, in memory: the engine in under two minutes."""
    rng = random.Random(11)  # noqa: S311
    py = "".join(
        f"def f{i}(a, b):\n    x = a + {i}\n    y = [v for v in b if v]\n    return helper(x, y)\n\n"
        for i in range(60)
    )
    js = "".join(
        f"function g{i}(a, b) {{\n  const x = a + {i};\n  return b.map(v => v * x);\n}}\n"
        for i in range(60)
    )
    files = []
    total = 0
    n = 0
    while total < 20 * 1024 * 1024:
        text, name, lang = (
            (py, f"m{n}.py", "python") if rng.random() < 0.5 else (js, f"m{n}.js", "javascript")
        )
        files.append(SourceFile(name, lang, text, len(text)))
        total += len(text)
        n += 1
    t0 = time.monotonic()
    res = analyze(files, default_rules())
    elapsed = time.monotonic() - t0
    print(f"rule engine: {total / 1e6:.1f} MB in {len(files)} files in {elapsed:.1f} s")
    assert elapsed < 120 and not res.skipped
