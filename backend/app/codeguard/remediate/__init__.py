"""Remediation suggestions with validation. Suggestions only: nothing is written to the scanned source.

For a stored finding whose rule has a fixer, the current file is read, the flagged line is located (and refused when the
file changed since the scan), a single-token patch is built, and the patched file is validated by re-running the
built-in rules on it in memory. A patch is offered only when the original reproduces the finding, the patch removes it,
and the patched file introduces no finding of any rule that the original did not have, and (for Python and YAML) still
parses. Validation covers that one file; callers, tests and behaviour are not checked, and findings from engines other
than the rule engine (taint, secrets, IaC, ...) are not re-run.
"""

from __future__ import annotations

import ast
import difflib
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

import yaml

from app.codeguard.remediate import fixers
from app.codeguard.remediate.fixers import FIXERS, Unavailable
from app.codeguard.rules import scan_snippet
from app.core.redaction import redact_text

__all__ = ["FIXERS", "Suggestion", "Unavailable", "suggest"]

SCOPE = ("Validated by re-running the built-in rule set on this one file in memory. Tests, other files, other engines and run-time behaviour "
         "were not checked: review the diff and run your tests and a CodeGuard scan after applying it.")


@dataclass
class Suggestion:
    finding: dict[str, Any]
    fix: fixers.Fix
    diff: str
    diff_redacted: bool
    validation: dict[str, Any]
    caveats: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        f = self.finding
        return {"fingerprint": f["fingerprint"], "rule_id": f["rule_id"], "title": f["title"], "severity": f["severity"], "confidence": f["confidence"],
                "path": f["path"], "line": f["line"], "summary": self.fix.summary, "behaviour_change": self.fix.behaviour,
                "edits": [{"line": e.line, "old": e.old, "new": e.new} for e in self.fix.edits], "diff": self.diff,
                "diff_redacted": self.diff_redacted, "validation": self.validation, "caveats": self.caveats}


def _syntax(path: str, original: str, patched: str) -> str:
    low = path.lower()
    try:
        if low.endswith(".py"):
            ast.parse(patched)
            return "ok"
        if low.endswith((".yml", ".yaml")):
            list(yaml.safe_load_all(patched))
            return "ok"
    except (SyntaxError, ValueError, RecursionError, yaml.YAMLError):
        try:  # the original did not parse either (templated YAML, for example): not a regression, but not verified
            if low.endswith(".py"):
                ast.parse(original)
            else:
                list(yaml.safe_load_all(original))
        except (SyntaxError, ValueError, RecursionError, yaml.YAMLError):
            return "not_checked"
        return "failed"
    return "not_checked"


def _locate(lines: list[str], finding: dict[str, Any]) -> int:
    """The flagged line number, following the code excerpt if the line moved; refuses when it cannot be found uniquely."""
    line, code = int(finding.get("line") or 0), str(finding.get("code") or "").strip()
    if not 1 <= line <= len(lines):
        raise Unavailable("the flagged line no longer exists in the file")
    if not code or lines[line - 1].strip()[:200] == code[:200]:
        return line
    moved = [i + 1 for i, ln in enumerate(lines) if ln.strip()[:200] == code[:200]]
    if len(moved) == 1:
        return moved[0]
    raise Unavailable("the file changed since the scan and the flagged line cannot be located; rescan first")


def suggest(finding: dict[str, Any], text: str) -> Suggestion:
    """Raises `Unavailable` with a user-facing reason whenever a safe, validated patch cannot be offered."""
    fixer = FIXERS.get(str(finding["rule_id"]))
    if fixer is None:
        raise Unavailable("no automatic fix exists for this rule")
    lines = fixers.split_lines(text)
    line = _locate(lines, finding)
    fix = fixer(text, lines, line)
    patched = fixers.apply(lines, fix.edits)
    path, rule = str(finding["path"]), str(finding["rule_id"])
    before, after = scan_snippet(path, text), scan_snippet(path, patched)
    b, a = Counter(f.rule_id for f in before), Counter(f.rule_id for f in after)
    if b[rule] == 0:
        raise Unavailable("the finding could not be reproduced on this file with the built-in rules, so a fix cannot be validated")
    resolved = a[rule] < b[rule] and not any(f.rule_id == rule and f.line == line for f in after)
    introduced = sorted(r for r in a if a[r] > b[r])
    syntax = _syntax(path, text, patched)
    if not resolved:
        raise Unavailable("the patch did not make the finding go away when validated, so it is not offered")
    if introduced:
        raise Unavailable(f"the patch would introduce new finding(s) ({', '.join(introduced)}), so it is not offered")
    if syntax == "failed":
        raise Unavailable("the patched file no longer parses, so it is not offered")
    diff = "".join(difflib.unified_diff(lines, fixers.split_lines(patched), fromfile=f"a/{path}", tofile=f"b/{path}", n=3))
    safe = redact_text(diff, max_chars=50_000)
    validation = {"syntax": syntax, "target_finding_resolved": True, "new_findings_introduced": [], "rule_reproduced_before": b[rule], "scope": SCOPE}
    caveats = ["The diff contains text that looked like a credential and was redacted: use the structured edits, not the diff, to apply it."] if safe != diff else []
    return Suggestion(finding, fix, safe, safe != diff, validation, caveats)
