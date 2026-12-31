"""Offline structural checks on a matched value.

A verdict never drops a finding: `invalid` demotes it for review, `valid` raises confidence, and
`unknown` (including a validator that does not apply to this value's shape) changes nothing. The
checks use only the value itself, never the network, so they cannot say a credential is *live*.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import zlib

_B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_GITHUB = re.compile(r"gh[pousr]_([A-Za-z0-9]{30})([A-Za-z0-9]{6})")
_NPM = re.compile(r"npm_([A-Za-z0-9]{30})([A-Za-z0-9]{6})")
_AWS_ID = re.compile(r"[A-Z]{4}[A-Z2-7]{16}")


def _base62(number: int) -> str:
    out = ""
    while number:
        number, rem = divmod(number, 62)
        out = _B62[rem] + out
    return out.rjust(6, "0")


def _crc_token(pattern: re.Pattern[str], value: str) -> str:
    """Tokens end in a 6-character base62 CRC32 of the 30 characters before it."""
    m = pattern.fullmatch(value)
    if not m:
        return "unknown"
    return "valid" if _base62(zlib.crc32(m.group(1).encode())) == m.group(2) else "invalid"


def _segment(part: str) -> object | None:
    try:
        raw = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
        return json.loads(raw)
    except (binascii.Error, ValueError):
        return None


def _jwt(value: str) -> str:
    parts = value.split(".")
    if len(parts) != 3:
        return "invalid"
    header, payload = _segment(parts[0]), _segment(parts[1])
    ok = isinstance(header, dict) and "alg" in header and isinstance(payload, dict)
    return "valid" if ok else "invalid"


def check(name: str, value: str) -> str:
    """`valid`, `invalid` or `unknown` for the named validator."""
    if name == "github-checksum":
        return _crc_token(_GITHUB, value)
    if name == "npm-checksum":
        return _crc_token(_NPM, value)
    if name == "jwt-structure":
        return _jwt(value)
    if name == "aws-key-id-shape":
        return "valid" if _AWS_ID.fullmatch(value) else "invalid"
    return "unknown"
