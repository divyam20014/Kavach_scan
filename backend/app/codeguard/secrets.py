"""Secret and credential detection for CodeGuard: an adapter over the shared `app.secretscan` core.

A finding records the credential *class*, location, length, and a short salted fingerprint used only
for de-duplication (including across git history). The secret text itself is never placed in any
output field, log or report.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass

from app.codeguard.model import EngineFinding, SourceFile
from app.secretscan.detect import Hit
from app.secretscan.detect import scan_text as core_scan
from app.secretscan.ignore import IgnoreSet, inline_allowed
from app.secretscan.mask import mask_line
from app.secretscan.placeholders import ENV_READ, PLACEHOLDER, TEST_PATH
from app.secretscan.rules import shannon

__all__ = [
    "COMMENT", "ENV_READ", "FP_SALT", "PLACEHOLDER", "TEST_PATH", "SecretPattern", "analyze",
    "fingerprint", "kind_of", "report_id", "scan_text", "shannon",
]  # fmt: skip

FP_SALT = b"kavach-codeguard-secret-fp-v1"
COMMENT = re.compile(r"^\s*(#|//|\*|/\*|--|<!--)")
#: the credential class names CodeGuard reports for rules that carry a CG-SEC id
_KIND = {
    "CG-SEC-001": "AWS access key id", "CG-SEC-002": "AWS secret access key",
    "CG-SEC-003": "GitHub token", "CG-SEC-004": "Slack token", "CG-SEC-005": "Stripe live key",
    "CG-SEC-006": "Google API key", "CG-SEC-007": "Private key block",
    "CG-SEC-008": "JSON Web Token", "CG-SEC-009": "Database connection string with credentials",
    "CG-SEC-010": "Azure storage / service bus key", "CG-SEC-011": "SendGrid API key",
    "CG-SEC-012": "Twilio / Mailgun / generic provider key",
    "CG-SEC-013": "Hardcoded JWT / signing secret", "CG-SEC-014": "Hardcoded password",
    "CG-SEC-015": "Hardcoded API key / token / client secret",
    "CG-SEC-016": "SMTP / mail credential", "CG-SEC-017": "Credentials in URL",
    "CG-SEC-018": "Hardcoded credential passed to a client API",
}  # fmt: skip
#: one credential per line: these lower-precision families yield to a more specific hit
_GENERIC = frozenset({"CG-SEC-013", "CG-SEC-014", "CG-SEC-015", "CG-SEC-016", "CG-SEC-017", "CG-SEC-018"})


@dataclass(frozen=True)
class SecretPattern:
    """What callers need to know about the rule behind a finding (kept for existing consumers)."""

    id: str
    kind: str
    severity: str
    confidence: str


def report_id(hit: Hit) -> str:
    return hit.legacy_id or f"KV-{hit.rule_id}"


def kind_of(hit: Hit) -> str:
    return _KIND.get(hit.legacy_id, hit.description)


def fingerprint(value: str) -> str:
    return hashlib.sha256(FP_SALT + value.encode("utf-8", errors="replace")).hexdigest()[:16]


def _priority(hit: Hit) -> int:
    return int(hit.legacy_id[-3:]) if hit.legacy_id and hit.legacy_id in _GENERIC else 0


def _hits(
    sf: SourceFile, ignore: IgnoreSet | None, stats: dict[str, int] | None
) -> list[tuple[Hit, str]]:
    """Core hits for one file as (hit, masked source line).

    One credential per line: a lower-precision family yields to a more specific hit, and that is
    decided before ignore rules apply, so ignoring the specific rule does not surface a generic one.
    """
    outcome = core_scan(sf.path, sf.text)
    lines = sf.text.lstrip("\ufeff").split("\n")
    if stats is not None:
        for key, n in (("long_lines", outcome.skipped_long_lines),
                       ("decode_budget", int(outcome.decode_budget_exhausted)),
                       ("decode_skipped", outcome.decode_skipped)):
            stats[key] = stats.get(key, 0) + n
    by_line: dict[int, list[Hit]] = {}
    for hit in outcome.all_hits:
        by_line.setdefault(hit.line, []).append(hit)
    reported: set[int] = set()
    kept: list[tuple[Hit, str]] = []
    for hit in sorted(outcome.hits, key=lambda h: (h.line, _priority(h), h.column)):
        if hit.legacy_id in _GENERIC and hit.line in reported:
            continue
        reported.add(hit.line)
        line = lines[hit.line - 1].rstrip("\r") if hit.line <= len(lines) else ""
        if inline_allowed(line) or (
            ignore is not None
            and ignore.suppresses(
                sf.path, hit.rule_id, hit.line, legacy_id=hit.legacy_id, aliases=(report_id(hit),)
            )
        ):
            if stats is not None:
                stats["ignored"] = stats.get("ignored", 0) + 1
            continue
        kept.append((hit, mask_line(line, by_line[hit.line])))
    return kept


def scan_text(sf: SourceFile) -> list[tuple[SecretPattern, int, str, str, str, str]]:
    """Raw matches: (pattern, line_no, value, severity, confidence, masked_line); values stay in memory."""
    return [
        (SecretPattern(report_id(h), kind_of(h), h.severity, h.confidence), h.line, h.value,
         h.severity, h.confidence, code)
        for h, code in _hits(sf, None, None)
    ]  # fmt: skip


def analyze(
    files: list[SourceFile],
    checkpoint: Callable[[], None] = lambda: None,
    ignore: IgnoreSet | None = None,
    stats: dict[str, int] | None = None,
) -> tuple[list[EngineFinding], dict[str, list[str]]]:
    """Scan every text file. Returns (findings, {fingerprint: [rel paths]}) -- the map holds no values."""
    findings: list[EngineFinding] = []
    seen_fp: dict[str, list[str]] = {}
    for sf in files:
        if sf.language == "template":
            continue  # server-side views are read only by the stored-taint pass
        checkpoint()
        for hit, code in _hits(sf, ignore, stats):
            rid, kind = report_id(hit), kind_of(hit)
            fp = fingerprint(hit.value)
            seen_fp.setdefault(fp, []).append(f"{sf.path}:{hit.line}")
            findings.append(EngineFinding(
                rule_id=rid, engine="secrets", title=f"Hardcoded credential: {kind}",
                message=f"A {kind} appears to be committed in source ({hit.length} characters, value withheld).",
                severity=hit.severity, confidence=hit.confidence, path=sf.path, line=hit.line,
                cwe=[798, 259] if "assword" in kind else [798],
                owasp=["A07:2021-Identification and Authentication Failures"], category="secrets",
                code=code,
                remediation="Revoke and rotate the credential, remove it from the repository (and history), and load it from a secrets manager or environment variable.",
                secure_example='value = os.environ["SERVICE_API_KEY"]',
                impact="Anyone with read access to the repository can use the credential until it is rotated.",
                explanation=f"Matched the {kind} pattern; entropy/placeholder/context checks passed. The value is not stored.",
                extra={"secret_kind": kind, "length": str(hit.length), "value_fingerprint": fp,
                       "secret_rule": hit.rule_id, **({"decoded_via": hit.via} if hit.via else {}),
                       **({"validator": hit.validated} if hit.validated else {})},
                anchor=f"{rid}|{fp}"))
    # duplicate detection: same credential in several places -> annotate (one credential, many locations)
    for f in findings:
        locs = seen_fp.get(f.extra["value_fingerprint"], [])
        if len(locs) > 1:
            f.extra["duplicate_locations"] = str(len(locs))
    return findings, seen_fp
