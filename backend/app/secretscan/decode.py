"""Bounded decoding of base64, hex and percent-encoded runs so encoded secrets are still found.

Every limit is explicit: segment sizes, a decoded-byte budget per file and a cap on candidates. A
run that does not decode to mostly printable UTF-8 is rejected after a 64-character sample, before
it is charged to the budget, so large binary blobs neither slow a scan nor starve later secrets.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Iterator
from dataclasses import dataclass

MAX_SEGMENT = 65_536
FILE_BUDGET = 64 * 1024
MAX_SEGMENTS = 5_000
_SAMPLE = 64
_B64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,65536}={0,2}(?![A-Za-z0-9+/_-])")
_HEX = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}){20,2048}(?![0-9A-Za-z])")
_PCT = re.compile(r"%[0-9A-Fa-f]{2}")
_PCT_BREAK = frozenset(" \t\r\n\"'<>")
_PCT_WINDOW = 2048


@dataclass
class Budget:
    remaining: int = FILE_BUDGET
    exhausted: bool = False
    segments: int = 0

    def charge(self, size: int) -> bool:
        self.segments += 1
        if size > self.remaining or self.segments > MAX_SEGMENTS:
            self.exhausted = True
            return False
        self.remaining -= size
        return True


def _texty(raw: bytes) -> bool:
    if not raw:
        return False
    printable = sum(1 for b in raw if 32 <= b < 127 or b in (9, 10, 13))
    return printable * 10 >= len(raw) * 9


def _classes(seg: str) -> int:
    return (
        any(c.islower() for c in seg)
        + any(c.isupper() for c in seg)
        + any(c.isdigit() for c in seg)
    )


def _b64_bytes(seg: str) -> bytes | None:
    body = seg.rstrip("=").replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(body + "=" * (-len(body) % 4))
    except (binascii.Error, ValueError):
        return None


def _decode_utf8(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if _texty(raw) else None


def _from_base64(seg: str, budget: Budget) -> str | None:
    if _classes(seg) < 2:
        return None
    head = seg[:_SAMPLE]
    sample = _b64_bytes(head[: len(head) - len(head) % 4] or head)
    if sample is None or not _texty(sample):
        return None
    if not budget.charge(len(seg)):
        return None
    raw = _b64_bytes(seg)
    return _decode_utf8(raw) if raw else None


def _from_hex(seg: str, budget: Budget) -> str | None:
    try:
        sample = bytes.fromhex(seg[: _SAMPLE * 2])
    except ValueError:
        return None
    if not _texty(sample) or not budget.charge(len(seg)):
        return None
    try:
        return _decode_utf8(bytes.fromhex(seg))
    except ValueError:
        return None


def _percent_segments(text: str) -> Iterator[tuple[int, str]]:
    pos = 0
    for m in _PCT.finditer(text):
        if m.start() < pos:
            continue
        lo, hi = m.start(), m.end()
        while lo > 0 and m.start() - lo < _PCT_WINDOW and text[lo - 1] not in _PCT_BREAK:
            lo -= 1
        while hi < len(text) and hi - m.end() < _PCT_WINDOW and text[hi] not in _PCT_BREAK:
            hi += 1
        pos = hi
        yield lo, text[lo:hi]


def _unquote(seg: str) -> str | None:
    out = bytearray()
    i = 0
    while i < len(seg):
        if seg[i] == "%" and i + 2 < len(seg) and _PCT.fullmatch(seg, i, i + 3):
            out.append(int(seg[i + 1 : i + 3], 16))
            i += 3
        else:
            out.extend(seg[i].encode("utf-8"))
            i += 1
    try:
        return bytes(out).decode("utf-8")
    except UnicodeDecodeError:
        return None


def segments(text: str, budget: Budget) -> Iterator[tuple[int, str, str]]:
    """Yield `(offset, via, decoded_text)` for each encoded run in `text` that decodes to text."""
    for m in _B64.finditer(text):
        decoded = _from_base64(m.group(0), budget)
        if decoded is not None:
            yield m.start(), "base64", decoded
    for m in _HEX.finditer(text):
        decoded = _from_hex(m.group(0), budget)
        if decoded is not None:
            yield m.start(), "hex", decoded
    for start, seg in _percent_segments(text):
        decoded = _unquote(seg)
        if decoded is not None and decoded != seg and budget.charge(len(seg)):
            yield start, "url", decoded
