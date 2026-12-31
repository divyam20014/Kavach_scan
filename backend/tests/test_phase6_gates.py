"""Exit gates for Phase 6: triage hides noise, never a real finding, and is deterministic."""

from __future__ import annotations

import json
import random
import socket
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from bench.datasets import (  # noqa: E402
    DEPENDENCY_USE_CASES,
    TRIAGE_ACT_NOW,
    TRIAGE_NOISE,
    TRIAGE_TRUE,
    seed_dependency_use_repo,
    seed_rules_repo,
    seed_triage_repo,
)

from app.advisory.store import AdvisoryStore  # noqa: E402
from app.codeguard import engine, triage  # noqa: E402
from tests.advisory_helpers import advisory, make_snapshot, pkg, trust, zip_dir  # noqa: E402

ENGINES = ["injection", "secrets", "sast"]
BASELINE = Path(__file__).resolve().parent / "bench_baseline.json"


def scan(root: Path, **kw: Any) -> engine.ScanResult:
    return engine.run_scan(
        root, kw.pop("engines", ENGINES), intelligence=False, sbom=False, git_log=lambda: None, **kw
    )


def hit(items: list[Any], key: tuple[str, int]) -> bool:
    return any(i.path == key[0] and abs(i.line - key[1]) <= 2 for i in items)


@pytest.mark.parametrize("seed", [1, 2])
def test_no_true_finding_is_hidden(tmp_path: Path, seed: int) -> None:
    true, noise, _act = seed_triage_repo(tmp_path, seed=seed)
    assert len(true) == TRIAGE_TRUE and len(noise) == TRIAGE_NOISE
    res = scan(tmp_path)
    missing = [k for k in true if not hit(res.findings, k)]
    assert not missing, f"hidden or missed: {missing}"


@pytest.mark.parametrize("seed", [1, 2])
def test_most_noise_is_hidden(tmp_path: Path, seed: int) -> None:
    _true, noise, _act = seed_triage_repo(tmp_path, seed=seed)
    res = scan(tmp_path)
    hidden = [k for k in noise if hit(res.suppressed, k) and not hit(res.findings, k)]
    assert len(hidden) / len(noise) >= 0.9, (
        f"still visible: {[k for k in noise if k not in hidden]}"
    )


def test_act_now_precision_and_recall(tmp_path: Path) -> None:
    _true, _noise, act = seed_triage_repo(tmp_path, seed=1)
    assert len(act) == TRIAGE_ACT_NOW
    res = scan(tmp_path)
    top = [f for f in res.findings if f.extra["triage"] == "act_now"]
    recall = sum(1 for k in act if hit(top, k)) / len(act)
    precision = sum(1 for f in top if any(hit([f], k) for k in act)) / max(len(top), 1)
    assert recall >= 0.9 and precision >= 0.9, (recall, precision)


def test_severity_is_untouched_by_triage(tmp_path: Path) -> None:
    seed_triage_repo(tmp_path, seed=1)
    on, off = scan(tmp_path), scan(tmp_path, triage=False)
    sev = {f.fingerprint: f.severity for f in off.findings}
    assert all(sev[f.fingerprint] == f.severity for f in on.findings)


def test_verdicts_are_the_same_for_shuffled_input(tmp_path: Path) -> None:
    seed_triage_repo(tmp_path, seed=1)
    findings = scan(tmp_path, triage=False).findings
    a = triage.apply(list(findings))
    shuffled = list(findings)
    random.Random(3).shuffle(shuffled)  # noqa: S311
    b = triage.apply(shuffled)

    def snap(r: triage.TriageResult) -> dict[str, tuple[str, str]]:
        return {f.fingerprint: (f.extra["triage"], f.extra["triage_rules"]) for f in r.findings}

    assert snap(a) == snap(b) and a.counts == b.counts


def test_triage_off_is_the_pre_triage_result(tmp_path: Path) -> None:
    for name, seeder in (("t", seed_triage_repo), ("r", seed_rules_repo)):
        root = tmp_path / name
        root.mkdir()
        seeder(root)
        on, off = scan(root), scan(root, triage=False)
        hidden = {s.fingerprint for s in on.suppressed if s.source == "triage"}
        assert {f.fingerprint for f in off.findings} == {
            f.fingerprint for f in on.findings
        } | hidden
        assert off.triage_counts == {}


def _store(tmp_path: Path) -> AdvisoryStore:
    advs = [
        advisory(f"GHSA-{i:04d}", pkg(eco, name, "0", "999.0.0"))
        for i, (eco, name, _v, _s) in enumerate(DEPENDENCY_USE_CASES)
    ]
    snap, public = make_snapshot(tmp_path / "snap", advs)
    keys = trust(tmp_path / "data" / "advisory" / "trusted_keys.txt", public)
    store = AdvisoryStore(tmp_path / "data")
    store.install(zip_dir(snap, tmp_path / "snap.zip"), keys)
    return store


def test_dependency_findings_follow_their_use_state(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cases = seed_dependency_use_repo(repo)
    res = engine.run_scan(repo, ["dependencies"], advisories=_store(tmp_path), triage=True)
    shown = {
        f.extra["package"].lower(): f.extra["triage"]
        for f in res.findings
        if f.engine == "dependencies"
    }
    gone = {s.path for s in res.suppressed if s.rule == "TRI-02"}
    for _eco, name, _ver, state in cases:
        if state == "not_imported_in_scope":
            assert name.lower() not in shown, name
        elif state in ("dev_only", "transitive"):
            assert shown.get(name.lower()) == "low_priority", name
        else:
            assert name.lower() in shown, name
    assert gone  # the hidden ones are listed with their rule


def test_no_network_during_a_triage_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seed_triage_repo(tmp_path, seed=1)

    def deny(*_a: object, **_k: object) -> None:
        raise AssertionError("network used")

    monkeypatch.setattr(socket.socket, "connect", deny)
    assert scan(tmp_path).triage_counts["suppressed"] >= TRIAGE_NOISE * 0.9


def test_recorded_baseline_rows_are_untouched() -> None:
    rows = json.loads(BASELINE.read_text(encoding="utf-8"))
    text = json.dumps(rows)
    for name in ("seeded-rules", "seeded-crossfn", "seeded-deps"):
        assert name in text
    assert "triage" not in text  # no row is recorded for this phase: the gates above assert it
