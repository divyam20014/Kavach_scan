"""Markdown summary for a pull request or pipeline run. Written to a file; nothing is posted anywhere.

No code excerpts are included (a finding's excerpt can sit next to a credential), only rule, severity, confidence and
location. The output is capped below the 65,536-character limit common to Git-host comments.
"""

from __future__ import annotations

from typing import Any

MAX_CHARS = 60_000
MAX_ROWS = 25


def _row(f: dict[str, Any]) -> str:
    loc = f"{f.get('path', '')}:{f.get('line', 0) or 1}"
    return f"| {f['severity']} | {f['confidence']} | `{f['rule_id']}` | {str(f.get('title', ''))[:90].replace('|', '/')} | `{loc}` |"


def _table(title: str, rows: list[dict[str, Any]]) -> list[str]:
    if not rows:
        return []
    out = [f"### {title} ({len(rows)})", "", "| Severity | Confidence | Rule | Finding | Location |", "|---|---|---|---|---|"]
    out += [_row(f) for f in rows[:MAX_ROWS]]
    if len(rows) > MAX_ROWS:
        out.append(f"\n_{len(rows) - MAX_ROWS} more not shown; see the SARIF or JSON output._")
    return [*out, ""]


def build(gate: dict[str, Any], comparison: dict[str, Any] | None, head_findings: list[dict[str, Any]],
          engines: list[dict[str, Any]], caveats: list[str]) -> str:
    verdict = {"passed": "PASSED", "failed": "FAILED", "incomplete": "INCOMPLETE"}[gate["status"]]
    lines = [f"## Kavach CodeGuard: {verdict}", ""]
    lines.append(f"Gate: new findings at or above **{gate['threshold']}** with confidence **{gate['min_confidence']}** or higher, plus authentication "
                 "regressions" + ("." if comparison else " (no baseline: every finding counts as new)."))
    lines.append("")
    for r in gate["reasons"]:
        lines.append(f"- {r}")
    if gate["reasons"]:
        lines.append("")
    if comparison:
        s = comparison["summary"]
        lines += ["| New | Reopened | Existing | Fixed | Not assessed | Auth regressions | New unauthenticated routes |", "|---|---|---|---|---|---|---|",
                  f"| {s['new']} | {s['reopened']} | {s['existing']} | {s['fixed']} | {s['not_assessed']} | {s['control_regressions']} | {s['new_unauthenticated_routes']} |", ""]
        lines += _table("New findings", comparison["new"])
        lines += _table("Reopened findings", comparison["reopened"])
        reg = comparison["regression"]
        if reg["control_regressions"]:
            lines += ["### Authentication / authorization regressions", ""]
            lines += [f"- `{c['route']}` lost {c['control']} (`{c.get('file')}:{c.get('line')}`)" for c in reg["control_regressions"][:MAX_ROWS]] + [""]
        if reg["new_unauthenticated_routes"]:
            lines += ["### New routes with no authentication detected", ""]
            lines += [f"- `{e['route']}` (`{e.get('file')}:{e.get('line')}`)" for e in reg["new_unauthenticated_routes"][:MAX_ROWS]] + [""]
        if comparison["not_assessed"]:
            lines += [f"**{len(comparison['not_assessed'])} baseline finding(s) could not be assessed** because the engine that produced them did not complete; "
                      "they are not counted as fixed and are kept in a written baseline.", ""]
    else:
        lines += _table("Findings", head_findings)
    bad = [e for e in engines if e["status"] != "completed"]
    if bad:
        lines += ["### Engines that did not complete", ""] + [f"- `{e['name']}`: {e['status']}" + (f" ({e['error']})" if e.get("error") else "") for e in bad] + [""]
    if caveats:
        lines += ["### Caveats", ""] + [f"- {c}" for c in caveats] + [""]
    lines.append("_Static analysis: findings are leads with evidence, not proof of exploitability._")
    text = "\n".join(lines)
    return text if len(text) <= MAX_CHARS else text[:MAX_CHARS] + "\n\n_Output truncated._"
