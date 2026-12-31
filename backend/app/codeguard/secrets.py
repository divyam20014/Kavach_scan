"""Secret and credential detection: provider patterns + entropy + context, never storing values.

A finding records the credential *class*, location, length, and a short salted fingerprint used only
for de-duplication (including across git history). The secret text itself is never placed in any
output field, log or report.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Callable
from dataclasses import dataclass

from app.codeguard.model import EngineFinding, SourceFile

FP_SALT = b"kavach-codeguard-secret-fp-v1"


@dataclass(frozen=True)
class SecretPattern:
    id: str
    kind: str
    rx: re.Pattern[str]
    severity: str
    confidence: str
    group: int = 0
    min_entropy: float = 0.0
    #: when set, the pattern runs only on paths this matches (unquoted assignments are config-file syntax)
    path_rx: re.Pattern[str] | None = None


def _p(i: str, kind: str, rx: str, sev: str = "high", conf: str = "probable", group: int = 0, ent: float = 0.0,
       path: str | None = None) -> SecretPattern:
    return SecretPattern(i, kind, re.compile(rx), sev, conf, group, ent, re.compile(path) if path else None)


PATTERNS: tuple[SecretPattern, ...] = (
    _p("CG-SEC-001", "AWS access key id", r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{16})\b", "high", "probable", 1),
    _p("CG-SEC-002", "AWS secret access key", r"(?i)aws.{0,20}(?:secret|sk).{0,20}['\"=:\s]([A-Za-z0-9/+=]{40})\b", "critical", "probable", 1, 4.0),
    _p("CG-SEC-003", "GitHub token", r"\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255})\b", "high", "probable", 1),
    _p("CG-SEC-004", "Slack token", r"\b(xox[abprs]-[A-Za-z0-9-]{10,})\b", "high", "probable", 1),
    _p("CG-SEC-005", "Stripe live key", r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b", "critical", "probable", 1),
    _p("CG-SEC-006", "Google API key", r"\b(AIza[0-9A-Za-z_\-]{35})\b", "medium", "probable", 1),
    _p("CG-SEC-007", "Private key block", r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)", "critical", "probable", 1),
    _p("CG-SEC-008", "JSON Web Token", r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b", "medium", "potential", 1),
    _p("CG-SEC-009", "Database connection string with credentials",
       r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqps?|mssql|sqlserver)://[^\s:/@'\"]+:([^\s@'\"]{3,})@[^\s'\"/]+", "high", "probable", 1),
    _p("CG-SEC-010", "Azure storage / service bus key", r"(?i)(?:AccountKey|SharedAccessKey)\s*=\s*([A-Za-z0-9+/=]{30,})", "high", "probable", 1),
    _p("CG-SEC-011", "SendGrid API key", r"\b(SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})\b", "high", "probable", 1),
    _p("CG-SEC-012", "Twilio / Mailgun / generic provider key", r"\b((?:SK|AC)[0-9a-f]{32}|key-[0-9a-f]{32})\b", "medium", "potential", 1),
    _p("CG-SEC-013", "Hardcoded JWT / signing secret",
       r"(?i)\b(?:jwt|token|signing|secret)[_-]?(?:secret|key)?\w*\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]", "high", "potential", 1, 2.8),
    _p("CG-SEC-014", "Hardcoded password",
       r"(?i)\b(?:password|passwd|pwd|db_pass(?:word)?)\w*\s*[:=]\s*['\"]([^'\"\s]{4,})['\"]", "medium", "potential", 1, 1.8),
    # `KEY=value` with no quotes: dotenv / properties / ini / yaml / toml syntax, config files only
    _p("CG-SEC-014", "Hardcoded password",
       r"(?i)^\s*(?:export\s+)?[\w.-]*(?:password|passwd|pwd)\w*\s*[:=]\s*([^\s'\"]{6,})(?:\s+#.*)?\s*$", "medium", "potential", 1, 3.0,
       path=r"(?i)(?:^|/)\.env[\w.-]*$|\.(?:env|properties|ini|conf|cfg|ya?ml|toml|tf)$"),
    _p("CG-SEC-015", "Hardcoded API key / token / client secret",
       r"(?i)\b(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?key|encryption[_-]?key)\w*\s*[:=]\s*['\"]([^'\"\s]{12,})['\"]",
       "high", "potential", 1, 3.0),
    _p("CG-SEC-016", "SMTP / mail credential",
       r"(?i)\b(?:smtp|mail)[_-]?(?:pass(?:word)?|pwd)\w*\s*[:=]\s*['\"]?([^'\"\s]{4,})['\"]?", "medium", "potential", 1, 1.8),
    _p("CG-SEC-017", "Credentials in URL", r"\bhttps?://[^\s:/@'\"]{2,}:([^\s@'\"/]{4,})@[^\s'\"/]+", "high", "potential", 1, 2.0),
    # a literal handed straight to an API that authenticates with it (HTTP client, JDBC properties, builders)
    _p("CG-SEC-018", "Hardcoded credential passed to a client API",
       r"""\.(?:setBearerAuth|bearerAuth)\s*\(\s*["']([^"'\s]{6,})["']""", "high", "potential", 1, 2.0),
    _p("CG-SEC-018", "Hardcoded credential passed to a client API",
       r"""\.(?:setBasicAuth|basicAuth)\s*\(\s*["'][^"']*["']\s*,\s*["']([^"'\s]{4,})["']""", "high", "potential", 1, 1.8),
    _p("CG-SEC-018", "Hardcoded credential passed to a client API",
       r"""(?i)\.(?:with|set|use)(?:api|auth|access|secret|client|bearer|service)?_?(?:key|token|secret|password|passwd)\s*\(\s*["']([^"'\s]{6,})["']""",
       "high", "potential", 1, 2.0),
    _p("CG-SEC-018", "Hardcoded credential passed to a client API",
       r"""(?i)\.(?:setProperty|put|setString|set|add|header|addHeader|setHeader|putString|setAttribute)\s*\(\s*["'][\w.-]*"""
       r"""(?:password|passwd|pwd|secret|api[_-]?key|apikey|token|authorization)[\w.-]*["']\s*,\s*["']([^"'\s]{4,})["']""", "high", "potential", 1, 1.8),
    _p("CG-SEC-018", "Hardcoded credential passed to a client API",
       r"""(?i)(?:password|passwd|pwd|secret|PasswordAuthentication)[^;\n]*["']([^"'\s]{4,})["']\s*\.toCharArray\s*\(""", "medium", "potential", 1, 1.8),
    _p("CG-SEC-018", "Hardcoded credential passed to a client API",
       r"""["'](?:Bearer|Basic|Token)\s+([A-Za-z0-9._~+/-]{12,}={0,2})["']""", "high", "potential", 1, 2.5),
    _p("CG-SEC-018", "Hardcoded credential passed to a client API",
       r"""(?i)\bchar\s*\[\]\s*\w*(?:pass|pwd|secret)\w*\s*=\s*(?:new\s+char\s*\[\s*\]\s*)?\{\s*((?:'[^']'\s*,\s*){3,}'[^']')\s*\}""",
       "medium", "potential", 1, 1.8),
)

#: `private String legacyToken() { return "literal"; }` / `def get_token(): return "literal"`: a helper that is nothing but a credential
_HELPER_CREDENTIAL = re.compile(
    r"""(?is)(?:\b(?:String|CharSequence|char\s*\[\]|string)\s+|\bfun\s+|\bdef\s+)\w*(?:token|password|passwd|secret|api_?key|credential|passphrase)\w*\s*"""
    r"""\(\s*\)\s*(?::\s*String\s*)?(?:->\s*\w+\s*)?(?:throws[^{;]*)?[{:]\s*return\s+["']([^"'\s]{6,})["']\s*;?""")

PLACEHOLDER = re.compile(
    r"(?i)^(?:x{3,}|\*{3,}|\.{3,}|<.*>|\$\{.*\}|\{\{.*\}\}|%\(.*\)s|%s|changeme|change[_-]?me|your[_-].*|example.*|dummy.*|"
    r"sample.*|placeholder.*|test(?:ing)?|password|secret|token|none|null|undefined|todo|fixme|replace[_-]?me|"
    r"insert[_-].*|\*+|redacted|foo|bar|abc123|123456|admin|root|default|env\.\w+|process\.env.*|os\.environ.*|"
    r"getenv.*|config\[.*|settings\..*)$")
ENV_READ = re.compile(r"(?i)(os\.environ|getenv|process\.env|System\.getenv|Environment\.GetEnvironmentVariable|\benv\(|(?<!new\s)\bconfig\(|\$_ENV|\$_SERVER)")
TEST_PATH = re.compile(r"(?i)(^|/)(tests?|spec|__tests__|fixtures?|examples?|samples?|mocks?|docs?)(/|$)|\.(test|spec)\.|\.(example|sample|template)$|(^|/)\.env\.(example|sample|template)$")
COMMENT = re.compile(r"^\s*(#|//|\*|/\*|--|<!--)")


def shannon(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in (s.count(ch) for ch in set(s)))


def is_fill(value: str) -> bool:
    """A value dominated by one repeated character (`AKIAXXXXXXXXXXXXXXXX`, `sk_live_0000000000000000`)."""
    run = best = 0
    prev = ""
    for ch in value:
        run = run + 1 if ch == prev else 1
        prev = ch
        best = max(best, run)
    return best >= 8 and best * 2 >= len(value)


def fingerprint(value: str) -> str:
    return hashlib.sha256(FP_SALT + value.encode("utf-8", errors="replace")).hexdigest()[:16]


def _mask_line(line: str, value: str) -> str:
    """The flagged source line with the secret replaced by a fixed token (never partially shown)."""
    return line.replace(value, "[REDACTED]").strip()[:200]


def classify(value: str, pat: SecretPattern, path: str, line: str) -> tuple[str, str] | None:
    """Return (severity, confidence) or None when the match is judged not to be a real secret."""
    v = value.strip()
    if PLACEHOLDER.fullmatch(v) or is_fill(v):
        return None
    if pat.min_entropy and shannon(v) < pat.min_entropy:
        return None
    if re.fullmatch(r"[0-9]+", v) and len(v) < 10:
        return None
    if ENV_READ.search(v) or (pat.id in {"CG-SEC-013", "CG-SEC-014", "CG-SEC-015", "CG-SEC-016", "CG-SEC-018"} and ENV_READ.search(line.split(v)[0][-40:] if v in line else "")):
        return None
    sev, conf = pat.severity, pat.confidence
    if TEST_PATH.search(path):
        return ("low" if sev in ("low", "medium") else "medium", "needs_review")
    if re.search(r"(?i)\.env", path) and pat.id in {"CG-SEC-014", "CG-SEC-015", "CG-SEC-013"}:
        conf = "probable"
    return sev, conf


def scan_text(sf: SourceFile) -> list[tuple[SecretPattern, int, str, str, str, str]]:
    """Return raw matches: (pattern, line_no, value, severity, confidence, masked_line). Values stay in-memory only."""
    out: list[tuple[SecretPattern, int, str, str, str, str]] = []
    for i, line in enumerate(sf.text.splitlines(), start=1):
        if len(line) > 1500:
            continue
        # a commented-out credential is still a leak; only skip pure documentation comments with placeholders
        for pat in PATTERNS:
            if pat.path_rx is not None and not pat.path_rx.search(sf.path):
                continue
            for m in pat.rx.finditer(line):
                value = m.group(pat.group) if pat.group else m.group(0)
                res = classify(value, pat, sf.path, line)
                if res is None:
                    continue
                out.append((pat, i, value, res[0], res[1], _mask_line(line, value)))
    helper = next(p for p in PATTERNS if p.id == "CG-SEC-018")
    lines = sf.text.splitlines()
    for m in _HELPER_CREDENTIAL.finditer(sf.text):
        value = m.group(1)
        number = sf.text.count("\n", 0, m.start(1)) + 1
        res = classify(value, helper, sf.path, lines[number - 1] if number <= len(lines) else "")
        if res is not None and not any(o[1] == number for o in out):
            out.append((helper, number, value, res[0], res[1], _mask_line(lines[number - 1], value) if number <= len(lines) else ""))
    return out


def analyze(files: list[SourceFile], checkpoint: Callable[[], None] = lambda: None) -> tuple[list[EngineFinding], dict[str, list[str]]]:
    """Scan every text file. Returns (findings, {fingerprint: [rel paths]}) -- the map holds no values."""
    findings: list[EngineFinding] = []
    seen_fp: dict[str, list[str]] = {}
    for sf in files:
        if sf.language == "template":
            continue  # server-side views are read only by the stored-taint pass
        checkpoint()
        reported: set[tuple[int, str]] = set()
        for pat, line, value, sev, conf, masked in scan_text(sf):
            # one credential per line: prefer the more specific (earlier, higher-severity) pattern
            if any(ln == line for ln, _ in reported) and pat.id in {"CG-SEC-013", "CG-SEC-014", "CG-SEC-015", "CG-SEC-016", "CG-SEC-017", "CG-SEC-018"}:
                continue
            reported.add((line, pat.id))
            fp = fingerprint(value)
            seen_fp.setdefault(fp, []).append(f"{sf.path}:{line}")
            findings.append(EngineFinding(
                rule_id=pat.id, engine="secrets", title=f"Hardcoded credential: {pat.kind}",
                message=f"A {pat.kind} appears to be committed in source ({len(value)} characters, value withheld).",
                severity=sev, confidence=conf, path=sf.path, line=line, cwe=[798, 259] if "assword" in pat.kind else [798],
                owasp=["A07:2021-Identification and Authentication Failures"], category="secrets", code=masked,
                remediation="Revoke and rotate the credential, remove it from the repository (and history), and load it from a secrets manager or environment variable.",
                secure_example='value = os.environ["SERVICE_API_KEY"]',
                impact="Anyone with read access to the repository can use the credential until it is rotated.",
                explanation=f"Matched the {pat.kind} pattern; entropy/placeholder/context checks passed. The value is not stored.",
                extra={"secret_kind": pat.kind, "length": str(len(value)), "value_fingerprint": fp},
                anchor=f"{pat.id}|{fp}"))
    # duplicate detection: same credential in several places -> annotate (one credential, many locations)
    for f in findings:
        locs = seen_fp.get(f.extra["value_fingerprint"], [])
        if len(locs) > 1:
            f.extra["duplicate_locations"] = str(len(locs))
    return findings, seen_fp
