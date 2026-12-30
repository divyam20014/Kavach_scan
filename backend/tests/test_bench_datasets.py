"""Benchmark harness: dataset manifest, answer keys, KLOC counting and the seeded secrets repo."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from bench.datasets import count_kloc, load_datasets, seed_secrets_repo  # noqa: E402

DATA = Path(__file__).parent / "bench_data"


def _corpora(tmp_path: Path) -> Path:
    (tmp_path / "mini-sast").mkdir()
    (tmp_path / "mini-sast" / "a.py").write_text("x = 1\n" * 50, encoding="utf-8")
    (tmp_path / "mini-secrets").mkdir()
    return tmp_path


def test_missing_dataset_path_is_skipped_and_named(tmp_path: Path) -> None:
    datasets, skipped = load_datasets(DATA / "datasets.json", _corpora(tmp_path))
    assert [d.name for d in datasets] == ["mini-sast", "mini-secrets"]
    assert skipped == ["absent-sca"]


def test_key_file_loads_only_the_datasets_own_area(tmp_path: Path) -> None:
    datasets, _ = load_datasets(DATA / "datasets.json", _corpora(tmp_path))
    sast = datasets[0]
    assert [(k.area, k.path, k.line, k.vuln_class) for k in sast.key] == [
        ("sast", "app/db.py", 12, "cwe-89")]
    assert datasets[1].key[0].area == "secrets"


def test_sca_key_keeps_package_and_advisory(tmp_path: Path) -> None:
    corp = _corpora(tmp_path)
    (corp / "not-there").mkdir()
    datasets, skipped = load_datasets(DATA / "datasets.json", corp)
    assert skipped == []
    sca = datasets[2]
    assert (sca.key[0].package, sca.key[0].advisory) == ("lodash", "CVE-2021-23337")


def test_count_kloc_skips_vendored_dirs(tmp_path: Path) -> None:
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("a;\n" * 1000, encoding="utf-8")
    (tmp_path / "a.py").write_text("x = 1\n" * 100 + "\n\n", encoding="utf-8")
    assert count_kloc(tmp_path) == 0.1


def test_seeded_repo_is_deterministic(tmp_path: Path) -> None:
    key1 = seed_secrets_repo(tmp_path / "one", seed=1)
    key2 = seed_secrets_repo(tmp_path / "two", seed=1)
    key3 = seed_secrets_repo(tmp_path / "three", seed=2)
    assert key1 == key2
    files = sorted(p.relative_to(tmp_path / "one") for p in (tmp_path / "one").rglob("*") if p.is_file())
    for rel in files:
        assert (tmp_path / "one" / rel).read_bytes() == (tmp_path / "two" / rel).read_bytes()
    assert (tmp_path / "one" / key1[0].path).read_bytes() != (tmp_path / "three" / key3[0].path).read_bytes()


def test_seeded_repo_has_planted_and_decoys(tmp_path: Path) -> None:
    key = seed_secrets_repo(tmp_path, seed=1)
    assert len(key) >= 10
    for item in key:
        assert item.area == "secrets" and item.vuln_class == "secret"
        lines = (tmp_path / item.path).read_text(encoding="utf-8").splitlines()
        assert 1 <= item.line <= len(lines)
        assert lines[item.line - 1].strip()
    decoys = (tmp_path / "decoys.env").read_text(encoding="utf-8").splitlines()
    assert len([ln for ln in decoys if ln.strip()]) >= 5
    assert all(item.path != "decoys.env" for item in key)


def test_seeded_repo_secrets_are_not_the_example_strings(tmp_path: Path) -> None:
    key = seed_secrets_repo(tmp_path, seed=1)
    text = "".join((tmp_path / k.path).read_text(encoding="utf-8") for k in key)
    assert "AKIAIOSFODNN7EXAMPLE" not in text


def test_shipped_manifest_and_juice_shop_key_load() -> None:
    manifest = Path(__file__).parent / "codeguard_corpus" / "bench_datasets.json"
    corpora = Path(__file__).parent / "_nowhere"
    datasets, skipped = load_datasets(manifest, corpora)
    assert datasets == [] and skipped == ["juice-shop"]
    from bench.datasets import load_key

    key = load_key(Path(__file__).parent / "codeguard_corpus" / "bench_keys" / "juice-shop.json", "sast")
    assert len(key) == 15


def test_key_vuln_class_is_lowercased_on_load(tmp_path: Path) -> None:
    from bench.datasets import load_key

    key_file = tmp_path / "k.json"
    key_file.write_text('{"items": [{"area": "sast", "path": "a.py", "line": 1, "vuln_class": "CWE-89"}]}',
                        encoding="utf-8")
    assert load_key(key_file, "sast")[0].vuln_class == "cwe-89"


def test_env_files_count_toward_kloc(tmp_path: Path) -> None:
    (tmp_path / "aws").mkdir()
    (tmp_path / "aws" / ".env").write_text("A=1\n" * 1000, encoding="utf-8")
    assert count_kloc(tmp_path) == 1.0
