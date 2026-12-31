"""Offline structural validators: a failed check demotes a finding and never drops it."""

from __future__ import annotations

import base64
import json
import zlib

from app.secretscan.detect import scan_text
from app.secretscan.validators import check

_B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_BODY = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5"  # 30 characters


def _b62(n: int) -> str:
    out = ""
    while n:
        n, r = divmod(n, 62)
        out = _B62[r] + out
    return out.rjust(6, "0")


def _token(prefix: str, body: str = _BODY) -> str:
    """Built as documented: 30 random characters plus a 6-character base62 CRC32 of them."""
    return prefix + body + _b62(zlib.crc32(body.encode()))


def _b64u(obj: object) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def test_github_and_npm_checksums() -> None:
    good = _token("ghp_")
    assert check("github-checksum", good) == "valid"
    flipped = good[:6] + ("A" if good[6] != "A" else "B") + good[7:]
    assert check("github-checksum", flipped) == "invalid"
    assert check("npm-checksum", _token("npm_")) == "valid"
    assert check("npm-checksum", "npm_" + "x" * 36) == "invalid"
    assert check("github-checksum", "github_pat_" + "x" * 70) == "unknown"
    assert check("github-checksum", "ghp_short") == "unknown"


def test_jwt_structure() -> None:
    ok = f"{_b64u({'alg': 'HS256', 'typ': 'JWT'})}.{_b64u({'sub': '1'})}.c2ln"
    assert check("jwt-structure", ok) == "valid"
    assert check("jwt-structure", "eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJl") == "invalid"
    assert check("jwt-structure", f"{_b64u({'typ': 'JWT'})}.{_b64u({'a': 1})}.c2ln") == "invalid"


def test_aws_key_id_shape_and_unknown_validator() -> None:
    assert check("aws-key-id-shape", "AKIAJ7QZ3XW5NBHD2KLM") == "valid"
    assert (
        check("aws-key-id-shape", "AKIAJ0Q1XW8NBHD9KLMZ") == "invalid"
    )  # 0, 1, 8, 9 are not base32
    assert check("", "anything") == "unknown"


def test_an_invalid_checksum_demotes_the_hit_but_never_drops_it() -> None:
    bad = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    (h,) = scan_text("src/app.py", f"t = {bad}\n").hits
    assert h.rule_id == "github-pat" and h.confidence == "needs_review" and h.validated == "invalid"
    (g,) = scan_text("src/app.py", f"t = {_token('ghp_')}\n").hits
    assert g.confidence == "probable" and g.validated == "valid"
