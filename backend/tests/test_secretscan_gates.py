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

from app.codeguard import engine, secrets  # noqa: E402
from app.codeguard.model import SourceFile  # noqa: E402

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
def test_secret_scan_speed() -> None:
    """About 100 MB across 50,000 files of ordinary code: the secrets engine in under two minutes.

    The files are built in memory. The shared inventory walk that precedes every CodeGuard scan costs
    roughly 15 ms per file on a developer laptop and is not part of this engine; see
    docs/SECRET_SCANNING.md.
    """
    rng = random.Random(7)  # noqa: S311
    words = ["alpha", "request", "value", "config", "handler", "total", "index", "result", "token_count"]
    pool = [
        "    " + " ".join(rng.choice(words) for _ in range(rng.randint(4, 12))) + "\n" for _ in range(400)
    ]
    files = []
    for i in range(50_000):
        text = "".join(rng.choice(pool) for _ in range(35))  # about 2 KB
        files.append(SourceFile(f"pkg{i % 50}/m{i}.py", "python", text, len(text)))
    start = time.perf_counter()
    findings, _ = secrets.analyze(files)
    elapsed = time.perf_counter() - start
    mb = sum(f.size for f in files) / 1e6
    print(f"\nsecret scan: {len(files)} files, {mb:.0f} MB in {elapsed:.1f}s")
    assert findings == []
    assert elapsed < 120
