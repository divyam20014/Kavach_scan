"""Dependency scanning scored in the benchmark harness against an installed advisory snapshot."""

from __future__ import annotations

import dataclasses
import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import bench_cli  # noqa: E402
from bench import runners  # noqa: E402
from bench.datasets import load_key  # noqa: E402
from bench.score import score  # noqa: E402

from app.advisory.store import AdvisoryStore  # noqa: E402
from tests.advisory_helpers import advisory, make_snapshot, pkg, trust, zip_dir  # noqa: E402

DATA = Path(__file__).parent / "bench_data"

VULNERABLE = [
    ("CVE-2023-0001", "PyPI", "django", "3.2", "3.2.20"),
    ("CVE-2023-0002", "npm", "lodash", "0", "4.17.21"),
    ("CVE-2023-0003", "crates.io", "time", "0", "0.2.23"),
]
ALREADY_FIXED = [
    ("CVE-2023-0004", "PyPI", "flask", "0", "2.2.5"),
    ("CVE-2023-0005", "npm", "express", "0", "4.17.3"),
    ("CVE-2023-0006", "crates.io", "regex", "0", "1.5.5"),
]


def _data_dir(tmp_path: Path) -> Path:
    advisories = [
        dataclasses.replace(advisory(f"GHSA-{cve[-4:]}", pkg(eco, name, lo, hi)), aliases=(cve,))
        for cve, eco, name, lo, hi in [*VULNERABLE, *ALREADY_FIXED]
    ]
    snap, public = make_snapshot(tmp_path / "snap", advisories)
    data = tmp_path / "data"
    keys = trust(data / "advisory" / "trusted_keys.txt", public)
    AdvisoryStore(data).install(zip_dir(snap, tmp_path / "snap.zip"), keys)
    return data


def test_kavach_sca_scores_perfectly_on_the_snapshot_fixture(tmp_path: Path) -> None:
    result = runners.run_tool(
        "kavach", "sca", DATA / "sca_repo", advisory_data_dir=_data_dir(tmp_path)
    )
    assert result.status == "ok", result.detail
    key = load_key(DATA / "sca_expected.json", "sca")
    row = score("kavach", "sca", result.findings, key, 1.0)
    assert (row.recall, row.precision) == (1.0, 1.0)  # fixed pins are not reported
    assert row.reported == 3


def test_kavach_sca_without_snapshot_or_catalog_stays_unavailable(tmp_path: Path) -> None:
    result = runners.run_tool(
        "kavach", "sca", DATA / "sca_repo", advisory_data_dir=tmp_path / "empty"
    )
    assert result.status == "unavailable"
    assert "snapshot" in result.detail and "catalog" in result.detail


def test_cli_flag_runs_the_sca_dataset_end_to_end(tmp_path: Path, capsys) -> None:  # type: ignore[no-untyped-def]
    corpora = tmp_path / "corpora"
    shutil.copytree(DATA / "sca_repo", corpora / "sca-fixture")
    manifest = tmp_path / "datasets.json"
    shutil.copy(DATA / "sca_expected.json", tmp_path / "sca_expected.json")
    manifest.write_text(
        json.dumps(
            {
                "datasets": [
                    {
                        "name": "sca-fixture",
                        "area": "sca",
                        "path": "sca-fixture",
                        "key": "sca_expected.json",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    code = bench_cli.main(
        [
            "--corpora",
            str(corpora),
            "--manifest",
            str(manifest),
            "--areas",
            "sca",
            "--tools",
            "kavach",
            "--advisory-data-dir",
            str(_data_dir(tmp_path)),
            "--out",
            str(tmp_path / "out"),
            "--baseline",
            str(tmp_path / "no-baseline.json"),
        ]
    )
    assert code == 0
    assert "100" in capsys.readouterr().out
