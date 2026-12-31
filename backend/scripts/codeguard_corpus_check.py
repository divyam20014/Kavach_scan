"""Corpus regression check: scan pinned vulnerable and clean repositories and compare with a recorded baseline.

The unit tests cover rules on small fixtures; they cannot notice that a change to a taint spec removed a finding on a real
application, or added forty on a clean one. This module scans a set of pinned repositories (the manifest names each by URL and
commit) with the full CodeGuard engine and compares the result with `baseline.json`:

  * per corpus: the number of findings, findings per rule, entry points, attack paths, failed engines;
  * `must_find`: findings that are known true positives (rule + path fragment) and must never disappear;
  * the Juice Shop injection answer key (14 of 15 documented server-side bugs).

Any difference is reported. A deliberate improvement is accepted with `--update`, which rewrites the baseline; it refuses to
do so while a `must_find` item is missing. Corpora are scanned, never executed. Nothing here touches the network except the
optional `fetch`, which does a shallow clone at the pinned commit.

Run the CodeGuard corpus regression check.

Compare with the baseline:
    python -I scripts/codeguard_corpus_check.py --corpora D:/corpora
Clone missing corpora at the pinned commits first:
    python -I scripts/codeguard_corpus_check.py --corpora D:/corpora --fetch
Only some corpora:
    python -I scripts/codeguard_corpus_check.py --corpora D:/corpora --only nodegoat,webgoat
Accept the current results as the baseline:
    python -I scripts/codeguard_corpus_check.py --corpora D:/corpora --update

`--corpora` may be replaced by the CODEGUARD_CORPORA environment variable.
Exit status: 0 when every scanned corpus matches the baseline and every known true
positive is still found, 1 otherwise, 2 for a usage error.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.codeguard import engine, taint_lexical  # noqa: E402
from app.codeguard.inventory import build_inventory  # noqa: E402

BACKEND = Path(__file__).resolve().parents[1]
HERE = BACKEND / "tests" / "codeguard_corpus"
MANIFEST = HERE / "manifest.json"
BASELINE = HERE / "baseline.json"
ENGINES = ["injection", "sast", "authentication", "authorization", "api_security", "secrets", "configuration",
           "sensitive_data", "business_logic"]

# Juice Shop server-side injection-class bugs: (label, files, vulnerability class, line or 0, tolerance 3)
JUICE_KEY: tuple[tuple[str, tuple[str, ...], str, int], ...] = (
    ("search SQLi", ("routes/search.ts",), "sql_injection", 23),
    ("login SQLi", ("routes/login.ts",), "sql_injection", 34),
    ("review update NoSQL", ("routes/updateProductReviews.ts",), "nosql_injection", 18),
    ("show reviews $where", ("routes/showProductReviews.ts",), "nosql_injection", 36),
    ("track order $where", ("routes/trackOrder.ts",), "nosql_injection", 18),
    ("b2b vm RCE", ("routes/b2bOrder.ts",), "code_injection", 23),
    ("zip slip", ("routes/fileUpload.ts",), "path_traversal", 34),
    ("XXE", ("lib/xml.ts", "routes/fileUpload.ts"), "xxe", 0),
    ("open redirect", ("routes/redirect.ts",), "open_redirect", 18),
    ("key server traversal", ("routes/keyServer.ts",), "path_traversal", 14),
    ("ftp server traversal", ("routes/fileServer.ts",), "path_traversal", 32),
    ("log server traversal", ("routes/logfileServer.ts",), "path_traversal", 14),
    ("quarantine traversal", ("routes/quarantineServer.ts",), "path_traversal", 14),
    ("profile image SSRF", ("routes/profileImageUrlUpload.ts",), "ssrf", 24),
    ("data erasure LFI (render layout)", ("routes/dataErasure.ts",), "path_traversal", 0),
)
JUICE_KEY_MIN = 14


@dataclass
class CorpusResult:
    name: str
    total: int = 0
    by_rule: dict[str, int] = field(default_factory=dict)
    entry_points: int = 0
    attack_paths: int = 0
    failed_engines: list[str] = field(default_factory=list)
    seconds: float = 0.0
    found: list[tuple[str, str, int]] = field(default_factory=list)  # (rule, path, line), kept in memory only
    injection_key: int | None = None

    def metrics(self) -> dict[str, Any]:
        out: dict[str, Any] = {"total": self.total, "by_rule": dict(sorted(self.by_rule.items())),
                               "entry_points": self.entry_points, "attack_paths": self.attack_paths,
                               "failed_engines": sorted(self.failed_engines)}
        if self.injection_key is not None:
            out["injection_key"] = self.injection_key
        return out


def juice_key_hits(root: Path) -> int:
    files = [f for f in build_inventory(root).files if f.path.startswith(("routes/", "lib/", "server.ts", "models/"))]
    found = taint_lexical.analyze(files)
    hits = 0
    for _label, paths, vuln, line in JUICE_KEY:
        if any(f.path in paths and f.extra["vuln_class"] == vuln and (not line or abs(f.line - line) <= 3) for f in found):
            hits += 1
    return hits


def scan_corpus(name: str, root: Path) -> CorpusResult:
    t = time.monotonic()
    res = engine.run_scan(root, ENGINES, sbom=False, git_log=lambda: None, triage=False)
    summary = res.intel.summary if res.intel else {}
    out = CorpusResult(
        name, total=len(res.findings), by_rule=dict(Counter(f.rule_id for f in res.findings)),
        entry_points=int(summary.get("call_graph", {}).get("entry_points", 0)),
        attack_paths=int(summary.get("attack_paths", {}).get("total", 0)),
        failed_engines=[s.name for s in res.statuses if s.status == "failed"],
        found=[(f.rule_id, f.path, f.line) for f in res.findings])
    if name == "juice-shop":
        out.injection_key = juice_key_hits(root)
    out.seconds = time.monotonic() - t
    return out


def missing_must_find(result: CorpusResult, must: list[dict[str, Any]]) -> list[str]:
    missing = []
    for m in must:
        ok = any(rule == m["rule"] and m["path"] in path and (not m.get("line") or abs(line - int(m["line"])) <= 3)
                 for rule, path, line in result.found)
        if not ok:
            missing.append(f"{m['rule']} in {m['path']}")
    return missing


def diff_metrics(old: dict[str, Any] | None, new: dict[str, Any]) -> list[str]:
    """Human-readable differences between a recorded and a fresh result (empty when they are the same)."""
    if old is None:
        return ["not in the baseline"]
    out: list[str] = []
    for key in ("total", "entry_points", "attack_paths", "injection_key"):
        if old.get(key) != new.get(key):
            out.append(f"{key}: {old.get(key)} -> {new.get(key)}")
    if old.get("failed_engines") != new.get("failed_engines"):
        out.append(f"failed engines: {old.get('failed_engines')} -> {new.get('failed_engines')}")
    rules = set(old.get("by_rule", {})) | set(new.get("by_rule", {}))
    for r in sorted(rules):
        a, b = old.get("by_rule", {}).get(r, 0), new.get("by_rule", {}).get(r, 0)
        if a != b:
            out.append(f"{r}: {a} -> {b}")
    return out


def fetch(name: str, entry: dict[str, Any], corpora_dir: Path) -> None:
    """Shallow clone at the pinned commit. The corpus is data: it is never built or run."""
    dest = corpora_dir / name
    if dest.exists():
        return
    dest.mkdir(parents=True)
    git = ["git", "-C", str(dest)]
    sparse = [["sparse-checkout", "set", "--cone", entry["subdir"]]] if entry.get("subdir") else []
    for cmd in (["init", "-q"], ["remote", "add", "origin", entry["url"]], *sparse,
                ["fetch", "-q", "--depth", "1", "origin", entry["commit"]], ["checkout", "-q", "FETCH_HEAD"]):
        subprocess.run(  # noqa: S603  (git with arguments from the pinned manifest, no shell)
            [*git, *cmd], check=True, timeout=600, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})


@dataclass
class Report:
    changed: dict[str, list[str]] = field(default_factory=dict)
    broken: dict[str, list[str]] = field(default_factory=dict)  # must_find items that disappeared
    skipped: list[str] = field(default_factory=list)
    scanned: int = 0

    @property
    def ok(self) -> bool:
        return not self.changed and not self.broken


def run(corpora_dir: Path, *, only: list[str] | None = None, update: bool = False, force: bool = False,
        do_fetch: bool = False, log: Any = print) -> Report:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))["corpora"]
    baseline: dict[str, Any] = json.loads(BASELINE.read_text(encoding="utf-8")) if BASELINE.exists() else {}
    report = Report()
    fresh: dict[str, Any] = dict(baseline)
    for name, entry in manifest.items():
        if only and name not in only:
            continue
        if do_fetch:
            fetch(name, entry, corpora_dir)
        root = corpora_dir / name / entry.get("subdir", "")
        if not root.is_dir():
            report.skipped.append(name)
            continue
        result = scan_corpus(name, root)
        report.scanned += 1
        metrics = result.metrics()
        missing = missing_must_find(result, entry.get("must_find", []))
        if name == "juice-shop" and (result.injection_key or 0) < JUICE_KEY_MIN:
            missing.append(f"Juice Shop injection key {result.injection_key}/{len(JUICE_KEY)} (expected at least {JUICE_KEY_MIN})")
        if missing:
            report.broken[name] = missing
        diffs = diff_metrics(baseline.get(name), metrics)
        if diffs:
            report.changed[name] = diffs
        fresh[name] = metrics
        log(f"{'ok     ' if not diffs and not missing else 'CHANGED'} {name:36} {result.total:5} findings  {result.seconds:5.0f}s"
            + (f"  {'; '.join(diffs[:4])}" if diffs else "") + (f"  MISSING {missing}" if missing else ""))
    if update:
        if report.broken and not force:
            log("not updating the baseline: a known true positive disappeared (use --force to accept)")
        else:
            BASELINE.write_text(json.dumps(dict(sorted(fresh.items())), indent=1) + "\n", encoding="utf-8")
            log(f"baseline written for {report.scanned} corpora")
    return report


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--corpora", default=os.environ.get("CODEGUARD_CORPORA", ""),
                    help="folder holding one directory per corpus")
    ap.add_argument("--only", default="", help="comma-separated corpus names")
    ap.add_argument("--fetch", action="store_true",
                    help="shallow-clone missing corpora at the pinned commit")
    ap.add_argument("--update", action="store_true",
                    help="write the current results as the new baseline")
    ap.add_argument("--force", action="store_true",
                    help="with --update: accept even if a known true positive disappeared")
    args = ap.parse_args()
    if not args.corpora:
        print("give --corpora or set CODEGUARD_CORPORA", file=sys.stderr)
        return 2
    only = [n for n in args.only.split(",") if n] or None
    report = run(Path(args.corpora), only=only, update=args.update, force=args.force,
                             do_fetch=args.fetch)
    if report.skipped:
        print(f"skipped (not present): {', '.join(report.skipped)}")
    for name, items in report.broken.items():
        print(f"LOST {name}: {items}")
    print(f"{report.scanned} corpora scanned, {len(report.changed)} changed, "
          f"{len(report.broken)} with a lost true positive")
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
