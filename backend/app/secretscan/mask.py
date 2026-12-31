"""Mask secret text in a source line before it is shown anywhere."""

from __future__ import annotations

import re
from collections.abc import Iterable

from app.secretscan.detect import Hit, scan_text

MASK = "[REDACTED]"
#: an encoded run (base64, hex, percent-encoding) starting at a decoded hit's column
_RUN = re.compile(r"[A-Za-z0-9+/=_%.~-]+")
#: token characters after a masked value: a rule bounded its capture but the token went on
_TAIL = re.compile(r"\[REDACTED\][A-Za-z0-9+/=_~.-]+")


def mask_line(line: str, hits: Iterable[Hit], limit: int | None = 200) -> str:
    """`line` with every hit's value replaced, and the rest of any token it was part of."""
    out = line
    hits = list(hits)
    if any("\n" in h.value for h in hits):
        return MASK  # a multi-line value (a key block): the header line says nothing worth showing
    for h in sorted(hits, key=lambda h: -len(h.value)):
        if h.via:
            m = _RUN.match(line, h.column - 1)
            if m:
                out = out.replace(m.group(0), MASK)
        elif h.value:
            out = out.replace(h.value, MASK)
    out = _TAIL.sub(MASK, out).strip()
    return out if limit is None else out[:limit]


def mask_secrets(text: str, limit: int | None = 200) -> str:
    """Mask every secret the detector finds in a short snippet (another engine's evidence)."""
    if not text:
        return text
    if len(text) >= 8000:
        return text
    hits = scan_text("snippet", text).all_hits
    return mask_line(text, hits, limit) if hits else text
