"""EPSS and KEV enrichment."""

from __future__ import annotations

import gzip
from dataclasses import replace
from pathlib import Path

import pytest

from app.advisory.enrich import EnrichmentError, apply_enrichment, load_epss, load_kev
from app.advisory.osv import parse_osv

FIX = Path(__file__).parent / "advisory_fixtures"


def test_epss_with_comment_header() -> None:
    scores = load_epss(FIX / "epss.csv")
    assert scores["CVE-2099-0001"] == 0.42
    assert scores["CVE-2099-0003"] == 0.01
    assert scores["CVE-2099-0009"] == 0.5  # ids are upper-cased


def test_epss_gz_is_read_like_plain_csv(tmp_path: Path) -> None:
    gz = tmp_path / "epss.csv.gz"
    gz.write_bytes(gzip.compress((FIX / "epss.csv").read_bytes()))
    assert load_epss(gz) == load_epss(FIX / "epss.csv")


def test_epss_skips_invalid_rows() -> None:
    scores = load_epss(FIX / "epss.csv")
    assert "CVE-2099-0004" not in scores  # not a number
    assert "CVE-2099-0005" not in scores  # outside 0..1
    assert "NOT-A-CVE" not in scores and "not-a-cve" not in scores


def test_epss_missing_file_is_a_clear_error(tmp_path: Path) -> None:
    with pytest.raises(EnrichmentError, match="epss"):
        load_epss(tmp_path / "nope.csv")


def test_kev_loads_cve_ids_upper_cased_and_skips_bad_entries() -> None:
    assert load_kev(FIX / "kev.json") == {"CVE-2099-0003", "CVE-2099-0009"}


def test_kev_invalid_json_is_a_clear_error(tmp_path: Path) -> None:
    bad = tmp_path / "kev.json"
    bad.write_text("{", encoding="utf-8")
    with pytest.raises(EnrichmentError, match="kev"):
        load_kev(bad)


def test_enrichment_uses_highest_alias_score_and_kev_flag() -> None:
    adv = parse_osv((FIX / "osv_pypi.json").read_text(encoding="utf-8"))
    assert adv is not None
    multi = replace(adv, aliases=("CVE-2099-0001", "CVE-2099-0003"))
    got = apply_enrichment(multi, load_epss(FIX / "epss.csv"), load_kev(FIX / "kev.json"))
    assert got.epss == 0.42  # highest of 0.42 and 0.01
    assert got.kev is True  # one alias is listed


def test_enrichment_leaves_unlisted_advisories_unscored() -> None:
    adv = parse_osv((FIX / "osv_npm.json").read_text(encoding="utf-8"))
    assert adv is not None
    got = apply_enrichment(adv, {"CVE-2099-0001": 0.9}, {"CVE-2099-0003"})
    assert (got.epss, got.kev) == (None, False)


def test_enrichment_matches_a_cve_used_as_the_advisory_id() -> None:
    adv = parse_osv(
        '{"id": "CVE-2099-0003", "affected": [{"package": {"ecosystem": "npm", "name": "x"},'
        ' "versions": ["1.0.0"]}]}'
    )
    assert adv is not None
    got = apply_enrichment(adv, {"CVE-2099-0003": 0.3}, {"CVE-2099-0003"})
    assert (got.epss, got.kev) == (0.3, True)
