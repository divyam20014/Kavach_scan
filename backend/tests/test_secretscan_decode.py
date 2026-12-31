"""Bounded decoding of base64, hex and percent-encoded values."""

from __future__ import annotations

import base64
import time
import urllib.parse

from app.secretscan.decode import Budget, segments
from app.secretscan.detect import scan_text

GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


def _b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def test_kubernetes_secret_value_is_found_at_the_encoded_line() -> None:
    manifest = f"apiVersion: v1\nkind: Secret\ndata:\n  token: {_b64(GH)}\n"
    (h,) = scan_text("deploy/secret.yaml", manifest).hits
    assert (h.rule_id, h.line, h.via) == ("github-pat", 4, "base64")
    assert h.value == GH and GH not in repr(h)


def test_hex_percent_and_nested_encodings() -> None:
    assert [h.via for h in scan_text("a.txt", f"t={GH.encode().hex()}\n").hits] == ["hex"]
    quoted = urllib.parse.quote('password="Xy7qL2mN9pR4aB"', safe="")
    assert [(h.rule_id, h.via) for h in scan_text("a.txt", f"?creds={quoted}\n").hits] == [
        ("generic-password", "url")
    ]
    twice = _b64(_b64(GH))
    assert [h.via for h in scan_text("a.txt", f"x: {twice}\n").hits] == ["base64>base64"]
    thrice = _b64(_b64(_b64(GH)))
    assert scan_text("a.txt", f"x: {thrice}\n").hits == []


def test_binary_looking_and_identifier_like_runs_are_ignored_cheaply() -> None:
    blob = base64.b64encode(bytes(range(256)) * 400).decode()
    assert list(segments(f"img: {blob}\n", Budget())) == []
    assert list(segments("name = compute_total_items_for_the_order_fast\n", Budget())) == []
    start = time.perf_counter()
    scan_text("a.txt", "data:image/png;base64," + blob * 3 + "\n")
    assert time.perf_counter() - start < 1


def test_decoding_is_bounded_per_file_and_reports_it() -> None:
    line = f"  k: {_b64('plain text value number one that is long enough to count here')}\n"
    out = scan_text("big.yaml", line * 3000)
    assert out.decode_budget_exhausted is True


def test_a_large_binary_blob_does_not_starve_later_secrets() -> None:
    blob = base64.b64encode(bytes(range(256)) * 2000).decode()
    text = f"img: {blob}\n  token: {_b64(GH)}\n"
    assert [h.rule_id for h in scan_text("m.yaml", text).hits] == ["github-pat"]
