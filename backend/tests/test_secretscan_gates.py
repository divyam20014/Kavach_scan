"""Exit gates for the secrets scanner: seeded recall and precision, own-source cleanliness, speed."""

from __future__ import annotations

import random
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from bench import runners, score  # noqa: E402
from bench.datasets import seed_secrets_repo  # noqa: E402

from app.codeguard import engine  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("seed", [1, 2])
def test_seeded_secrets_recall_and_precision_gate(tmp_path: Path, seed: int) -> None:
    key = seed_secrets_repo(tmp_path, seed=seed)
    assert len(key) >= 38
    run = runners.run_tool("kavach", "secrets", tmp_path)
    assert run.status == "ok"
    s = score.score("kavach", "secrets", run.findings, key, 1.0)
    missed = [k.path for k in key if not any(score.matches(f, k) for f in run.findings)]
    extra = [f.path for f in run.findings if not any(score.matches(f, k) for k in key)]
    assert s.recall is not None and s.recall >= 0.95, f"missed: {missed}"
    assert s.precision is not None and s.precision >= 0.95, f"false positives: {extra}"


def test_own_source_scans_clean() -> None:
    roots = [p for p in (ROOT / "backend" / "app", ROOT / "frontend" / "src") if p.is_dir()]
    assert roots
    for root in roots:
        res = engine.run_scan(root, ["secrets"], intelligence=False, sbom=False)
        loud = [
            (f.path, f.line, f.rule_id)
            for f in res.findings
            if f.confidence != "needs_review" and f.severity != "low"
        ]
        assert loud == [], f"{root.name}: {loud[:10]}"


@pytest.mark.slow
def test_secret_scan_speed(tmp_path: Path) -> None:
    """About 100 MB across 50,000 files of ordinary code, scanned in under two minutes."""
    rng = random.Random(7)  # noqa: S311
    words = ["alpha", "request", "value", "config", "handler", "total", "index", "result", "token_count"]
    line_pool = [
        "    " + " ".join(rng.choice(words) for _ in range(rng.randint(4, 12))) + "\n" for _ in range(400)
    ]
    for d in range(50):
        sub = tmp_path / f"pkg{d}"
        sub.mkdir()
        for i in range(1000):
            body = "".join(rng.choice(line_pool) for _ in range(35))  # ~2 KB per file
            (sub / f"m{i}.py").write_text(body, encoding="utf-8")
    start = time.perf_counter()
    res = engine.run_scan(tmp_path, ["secrets"], intelligence=False, sbom=False)
    elapsed = time.perf_counter() - start
    print(f"\nsecret scan: 50,000 files in {elapsed:.1f}s")
    assert res.statuses[0].status == "ok"
    assert elapsed < 120
