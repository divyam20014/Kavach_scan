"""Git history analysis over the text of `git log -p` (the runner obtains it through the sanctioned
process adapter with hooks, pagers, textconv and external diff drivers disabled).

Finds credentials added in past commits (including ones deleted later but still recoverable), and
commits that removed an authentication/authorization control. Secret values are never stored: only
the class, commit, path, line-in-diff and the salted fingerprint used to link with HEAD findings.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.codeguard.model import EngineFinding, TraceStep
from app.codeguard.secrets import PATTERNS, TEST_PATH, classify, fingerprint

LOG_FORMAT = "@@@CG-COMMIT %H%x1f%aI%x1f%an%x1f%s"
LOG_ARGS = ["log", "--all", "-p", "-U0", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames",
            "--diff-filter=AMD", f"--format={LOG_FORMAT}"]
MAX_COMMITS = 5000
MAX_FINDINGS = 500

AUTH_REMOVED = re.compile(
    r"^-\s*(@login_required|@jwt_required|@permission_required|@roles_required|@PreAuthorize|@Secured|@RolesAllowed|"
    r"\[Authorize|@UseGuards|.*Depends\(\s*get_current_user|.*Depends\(\s*require_|.*->middleware\(\s*['\"]auth|"
    r".*\bauthenticate\b\s*,|.*requireAuth|.*verify_token\()")
AUTH_ADDED_BACK = re.compile(r"^\+\s*(@login_required|@jwt_required|@PreAuthorize|\[Authorize|@UseGuards|.*Depends\(\s*get_current_user)")


@dataclass
class Commit:
    sha: str
    date: str
    author: str
    subject: str


@dataclass
class HistoryResult:
    findings: list[EngineFinding] = field(default_factory=list)
    commits_scanned: int = 0
    truncated: bool = False
    warnings: list[str] = field(default_factory=list)


def analyze(log_text: str, head_fingerprints: set[str] | None = None,
            max_commits: int = MAX_COMMITS) -> HistoryResult:
    head = head_fingerprints or set()
    res = HistoryResult()
    commit: Commit | None = None
    path = ""
    seen: dict[str, EngineFinding] = {}
    removed_fp: dict[str, Commit] = {}
    auth_removed_seen: set[tuple[str, str]] = set()
    added_auth: set[tuple[str, str]] = set()
    added: list[tuple[Commit, str, str, int]] = []  # commit, path, line text, line no in diff
    removed: list[tuple[Commit, str, str]] = []
    pending_auth: list[tuple[Commit, str, str]] = []
    for raw in log_text.splitlines():
        if raw.startswith("@@@CG-COMMIT "):
            parts = raw[len("@@@CG-COMMIT "):].split("\x1f")
            if len(parts) >= 4:
                commit = Commit(parts[0], parts[1], parts[2], parts[3])
                res.commits_scanned += 1
                if res.commits_scanned > max_commits:
                    res.commits_scanned = max_commits  # the extra commit only proves that older ones were left out
                    res.truncated = True
                    res.warnings.append(
                        f"history truncated: only the {max_commits} most recent commits were analysed; "
                        "credentials or removed access controls in older commits were not checked")
                    break
            continue
        if commit is None:
            continue
        if raw.startswith("+++ "):
            path = raw[6:] if raw.startswith("+++ b/") else path
            continue
        if raw.startswith("--- "):
            if raw.startswith("--- a/"):
                path = raw[6:]
            continue
        if raw.startswith("diff --git"):
            m = re.match(r"diff --git a/(.*) b/(.*)", raw)
            path = m.group(2) if m else path
            continue
        if raw.startswith("@@"):
            continue
        if raw.startswith("+") and len(raw) < 1500:
            added.append((commit, path, raw[1:], 0))
            if AUTH_ADDED_BACK.match(raw):
                added_auth.add((commit.sha, path))
        elif raw.startswith("-") and len(raw) < 1500:
            removed.append((commit, path, raw[1:]))
            if AUTH_REMOVED.match(raw):
                pending_auth.append((commit, path, raw[1:].strip()))
    # log lists newest first; iterate oldest first so the *introducing* commit is reported
    for commit, p, line, _ in reversed(added):
        for pat in PATTERNS:
            for m in pat.rx.finditer(line):
                value = m.group(pat.group) if pat.group else m.group(0)
                verdict = classify(value, pat, p, line)
                if verdict is None:
                    continue
                fp = fingerprint(value)
                if fp in seen:
                    continue
                sev, conf = verdict
                in_head = fp in head
                f = EngineFinding(
                    rule_id="CG-GIT-001", engine="git_history",
                    title=f"Credential in git history: {pat.kind}",
                    message=(f"A {pat.kind} was committed in {commit.sha[:10]} ({p})"
                             + ("; the same value is still present in the working tree." if in_head
                                else "; it was later removed but remains recoverable from history.")),
                    severity=sev, confidence=conf, path=p, line=0, cwe=[798, 200],
                    owasp=["A07:2021-Identification and Authentication Failures"], category="git_history",
                    code="[REDACTED]",
                    remediation="Treat the credential as compromised: revoke and rotate it. Removing it from history (git filter-repo) "
                                "does not undo exposure of clones and forks.",
                    impact="Anyone with access to the repository history can recover the credential.",
                    explanation="Detected in the added lines of a historical commit using the same detectors and false-positive "
                                "filters as the working-tree secret scan. The value is not stored.",
                    trace=[TraceStep(p, 0, "source", f"commit {commit.sha[:10]} on {commit.date[:10]} added the credential",
                                     commit.subject[:120])],
                    extra={"commit": commit.sha, "commit_date": commit.date, "secret_kind": pat.kind,
                           "value_fingerprint": fp, "still_in_head": str(in_head).lower(), "author": commit.author},
                    anchor=f"CG-GIT-001|{fp}")
                seen[fp] = f
                if TEST_PATH.search(p):
                    f.confidence = "needs_review"
    for commit, p, line in removed:
        for pat in PATTERNS:
            for m in pat.rx.finditer(line):
                value = m.group(pat.group) if pat.group else m.group(0)
                if classify(value, pat, p, line) is None:
                    continue
                fp = fingerprint(value)
                removed_fp.setdefault(fp, commit)
    for fp, f in seen.items():
        rem = removed_fp.get(fp)
        if rem is not None and f.extra["still_in_head"] == "false":
            f.extra["removed_in_commit"] = rem.sha
            f.trace.append(TraceStep(f.path, 0, "note", f"removed again in commit {rem.sha[:10]} but still in history", rem.subject[:120]))
    res.findings.extend(list(seen.values())[:MAX_FINDINGS])
    for commit, p, line in pending_auth:
        key = (commit.sha, p)
        if key in auth_removed_seen or key in added_auth or TEST_PATH.search(p):
            continue
        auth_removed_seen.add(key)
        res.findings.append(EngineFinding(
            rule_id="CG-GIT-002", engine="git_history", title="Authentication/authorization control removed in a past commit",
            message=f"Commit {commit.sha[:10]} removed an access-control line from {p}; confirm the protection was not dropped unintentionally.",
            severity="medium", confidence="needs_review", path=p, line=0, cwe=[862, 306],
            owasp=["A01:2021-Broken Access Control"], category="git_history", code=line[:200],
            remediation="Review the commit; if the control was removed by mistake restore it and add a regression test.",
            impact="A removed guard can silently expose a previously protected operation.",
            explanation="History shows a deleted decorator/guard/dependency/middleware that typically enforces access control. "
                        "It may have been replaced by an equivalent mechanism; this is a review lead, not a verdict.",
            trace=[TraceStep(p, 0, "note", f"commit {commit.sha[:10]} on {commit.date[:10]}", commit.subject[:120])],
            extra={"commit": commit.sha, "commit_date": commit.date, "author": commit.author},
            anchor=f"CG-GIT-002|{p}|{line.strip()[:80]}"))
        if len(res.findings) >= MAX_FINDINGS:
            res.truncated = True
            break
    return res
