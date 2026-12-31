"""Run rule packs over source files and produce CodeGuard findings.

One Budget (steps and seconds) is made for every (rule, file) pair and a file as a whole may use at
most FILE_SECONDS of rule time; parsing has its own limit. Anything over budget is reported as
skipped, never silently dropped, and a failure in one rule or file never loses another's findings.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from app.codeguard.model import EngineFinding, SourceFile, TraceStep
from app.ruleengine import grammar, project, summary
from app.ruleengine.match import Budget, BudgetExceeded, Match, TreeIndex, prepare
from app.ruleengine.rules import Rule, RuleFileError, check_fixtures, evaluate, load_pack
from app.secretscan.mask import mask_secrets

PACK_DIR = Path(__file__).parent / "rules"
MAX_FILE_BYTES = 1024 * 1024
FILE_SECONDS = 20.0
PARSE_SECONDS = 5.0
MAX_SUMMARIES = 20_000
MAX_NEST_NOTE = 200
ID_PREFIX = "KV-R-"
LONG_TEXT = 8000  # mask_secrets leaves longer text alone, so such text is never shown
NAMED = {
    "function_definition", "function_declaration", "method_definition", "class_definition",
    "class_declaration", "generator_function_declaration",
}  # fmt: skip
ANONYMOUS = {"arrow_function", "function_expression", "function", "lambda", "generator_function"}


@dataclass
class RuleRunResult:
    findings: list[EngineFinding] = field(default_factory=list)
    files_analyzed: int = 0
    skipped: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    summaries: int = 0


@lru_cache(maxsize=1)
def _pack() -> tuple[Rule, ...]:
    rules = load_pack(PACK_DIR) if PACK_DIR.is_dir() else []
    problems = [p for r in rules for p in check_fixtures(r)]
    if problems:
        raise RuleFileError("shipped rule pack fails its own fixtures: " + "; ".join(problems[:5]))
    return tuple(rules)


def default_rules() -> list[Rule]:
    return list(_pack())


def catalog() -> list[dict[str, Any]]:
    """Every shipped rule-engine rule as plain data, with the id its findings carry."""
    return sorted(
        (
            {"id": ID_PREFIX + r.id, "title": r.message, "severity": r.severity,
             "confidence": r.confidence, "languages": list(r.languages), "source": "rule-engine"}
            for r in _pack()
        ),
        key=lambda d: d["id"],
    )


def _show(text: str, limit: int) -> str:
    """Text that is safe to display: credentials masked first, then cut to `limit`."""
    if len(text) >= LONG_TEXT:
        return "[text too long to display]"
    return mask_secrets(text, limit)


def _scope_name(node: Any) -> str:
    """Enclosing function and class names, e.g. `Shop.checkout`, or `<module>`."""
    names: list[str] = []
    p = node.parent
    while p is not None:
        if p.type in NAMED:
            name = p.child_by_field_name("name")
            names.append(name.text.decode("utf-8", "replace") if name is not None else "?")
        elif p.type in ANONYMOUS:
            owner = p.parent
            name = owner.child_by_field_name("name") if owner is not None else None
            if owner is not None and owner.type == "variable_declarator" and name is not None:
                names.append(name.text.decode("utf-8", "replace"))
            else:
                names.append("<anonymous>")
        p = p.parent
    return ".".join(reversed(names)) or "<module>"


def _finding(
    rule: Rule, path: str, lines: list[str], m: Match, matched: str, scope: str, occurrence: int
) -> EngineFinding:
    line = lines[m.start_line - 1] if 0 < m.start_line <= len(lines) else ""
    shown = (
        _show(matched, 300)
        if len(matched) < LONG_TEXT
        else "sha:" + hashlib.sha256(matched.encode("utf-8", "replace")).hexdigest()[:20]
    )
    anchor = f"{rule.id}|{scope}|{shown}" + (f"|#{occurrence}" if occurrence else "")
    trace = [
        TraceStep(step[3] if len(step) > 3 else path, step[0], step[1], _show(step[2], 160), "")
        for step in m.trace
    ]
    if m.trace and len(m.trace[-1]) > 3:  # the sink itself is in a called function
        anchor += "|via:" + ",".join(f"{s.path}:{s.description}" for s in trace if s.kind == "call")
    extra = {"rule_version": "1", "rule_source": rule.source}
    if m.trace:
        extra["flow"] = "taint"
    return EngineFinding(
        rule_id=ID_PREFIX + rule.id,
        engine="rules",
        title=rule.message.strip().split(". ")[0].rstrip("."),
        message=rule.message.strip(),
        severity=rule.severity,
        confidence=rule.confidence,
        path=path,
        line=m.start_line,
        cwe=list(rule.cwe),
        owasp=list(rule.owasp),
        category=rule.category or "sast",
        code=_show(line.strip(), 200),
        trace=trace,
        remediation=rule.remediation,
        explanation=rule.message.strip(),
        extra=extra,
        anchor=anchor,
    )


def _parse(sf: SourceFile, language: str) -> tuple[Any, bytes, TreeIndex]:
    source = prepare(sf.text)
    tree = grammar.parse(language, source, timeout=PARSE_SECONDS)
    return tree, source, TreeIndex(tree, Budget(max_nodes=3_000_000, max_seconds=PARSE_SECONDS))


@lru_cache(maxsize=4096)
def _literals(language: str, text: str) -> tuple[bytes, ...] | None:
    from app.ruleengine.pattern import compile_pattern

    try:
        return compile_pattern(language, text).literals[:2]
    except Exception:  # noqa: BLE001 - an unusable pattern cannot rule a file out
        return None


def _could_match(q: Any, language: str, src: bytes) -> bool:
    """A cheap, parse-free test: false only when the file cannot contain a match for `q`."""
    from app.ruleengine.rules import All, Either, Pat

    if isinstance(q, Pat):
        lits = _literals(language, q.text)
        return lits is None or all(lit in src for lit in lits)
    if isinstance(q, Either):
        return any(_could_match(i, language, src) for i in q.items)
    if isinstance(q, All):
        first = next((i for i in q.items if isinstance(i, Pat | Either | All)), None)
        return first is None or _could_match(first, language, src)
    return True


@dataclass
class _Info:
    sf: SourceFile
    language: str
    rules: list[Rule]
    imports: dict[str, str]
    sinks: set[str] = field(default_factory=set)
    sources: set[str] = field(default_factory=set)


def _relevant(
    infos: dict[str, _Info], taint_rules: list[Rule]
) -> tuple[dict[str, set[str]], dict[str, project.SummaryTable]]:
    """Per taint rule, the files worth summarising, and empty tables that know every file.

    A rule needs a source and a sink somewhere. Its relevant files are those that could hold a
    source or sink, the files they import (a few levels: helpers), and the files that import them
    (one level: relays). Every other file keeps only its imports, so calls into the relevant ones
    still resolve."""
    tables = {r.id: project.SummaryTable() for r in taint_rules}
    for path, info in infos.items():
        for r in info.rules:
            tables[r.id].add(path, [], info.imports)
    importers: dict[str, set[str]] = {}
    edges: dict[str, set[str]] = {}
    scratch = project.SummaryTable()  # every file, whatever its language: the import graph
    for path, info in infos.items():
        scratch.add(path, [], info.imports)
    out: dict[str, set[str]] = {}
    for r in taint_rules:
        seeds = {p for p, i in infos.items() if r.id in i.sinks or r.id in i.sources}
        if not (
            any(r.id in i.sinks for i in infos.values())
            and any(r.id in i.sources for i in infos.values())
        ):
            continue
        for p in infos:
            if p not in edges:
                edges[p] = scratch.imported_files(p)
                for q in edges[p]:
                    importers.setdefault(q, set()).add(p)
        rel = set(seeds)
        frontier = set(seeds)
        for _ in range(summary.MAX_CALL_DEPTH):
            frontier = {q for p in frontier for q in edges.get(p, ())} - rel
            rel |= frontier
        for p in seeds:
            rel |= importers.get(p, set())
        out[r.id] = {p for p in rel if r in infos[p].rules}
    return out, tables


def _summaries(
    files: list[SourceFile],
    taint_rules: list[Rule],
    res: RuleRunResult,
    checkpoint: Callable[[], None],
) -> dict[str, project.SummaryTable]:
    """Pass 1: what each function does with its arguments, for every taint rule, across files.

    Trees are released after each file. A file that cannot be summarised is still matched in pass
    2, just without help from other files, and is counted here."""
    infos: dict[str, _Info] = {}
    for sf in files:
        language = grammar.language_for(sf.path)
        rules = [
            r
            for r in taint_rules
            if language and r.applies_to(language) and r.applies_to_path(sf.path)
        ]
        if language is None or not rules or len(sf.text) > MAX_FILE_BYTES:
            continue  # pass 2 reports an oversized file
        checkpoint()
        info = _Info(sf, language, rules, project.file_imports(language, sf.text))
        src = prepare(sf.text)
        for r in rules:
            if any(_could_match(q, language, src) for q in r.taint.sinks):
                info.sinks.add(r.id)
            if any(_could_match(q, language, src) for q in r.taint.sources):
                info.sources.add(r.id)
        infos[sf.path] = info
    relevant, tables = _relevant(infos, taint_rules)
    todo: dict[str, tuple[SourceFile, str, list[Rule]]] = {}
    failed: dict[str, int] = {}
    nested: list[str] = []
    total = 0
    capped = False

    def fail(reason: str) -> None:
        failed[reason] = failed.get(reason, 0) + 1

    for path, info in infos.items():
        rules = [r for r in info.rules if path in relevant.get(r.id, ())]
        if not rules:
            continue
        checkpoint()
        sf, language = info.sf, info.language
        try:
            tree, source, index = _parse(sf, language)
        except (grammar.GrammarUnavailable, grammar.ParseTimeout, BudgetExceeded):
            fail("file could not be parsed in time")
            continue
        todo[path] = (sf, language, rules)
        deadline = time.monotonic() + FILE_SECONDS
        for r in rules:
            items: list[summary.Summary] = []
            left = deadline - time.monotonic()
            if total >= MAX_SUMMARIES:
                capped = True
            elif left <= 0:
                fail("file time limit reached")
            else:
                budget = Budget(index=index, max_nodes=3_000_000, max_seconds=left)
                try:
                    items = summary.summarize_file(
                        r.taint, language, tree, source, budget, path, skipped=nested
                    )
                except BudgetExceeded:
                    fail("summarising went over its limits")
                except Exception:  # noqa: BLE001 - one file must not stop the pass
                    fail("summarising failed")
                items = items[: MAX_SUMMARIES - total]
            tables[r.id].add(path, items, info.imports)
            total += len(items)
    refine_failed = _refine(tables, todo, checkpoint)
    if refine_failed:
        failed["cross-file refinement failed or ran out of time"] = refine_failed
    if nested:
        failed[f"functions nested over {MAX_NEST_NOTE} levels were skipped"] = len(set(nested))
    res.summaries = total
    note = (
        f"{total} function summaries; {sum(failed.values())} files not summarised"
        + (f" ({'; '.join(f'{n}: {why}' for why, n in failed.items())})" if failed else "")
        + "; call chains deeper than " + str(summary.MAX_CALL_DEPTH) + " are not followed"
        + ("; stopped at the limit of 20,000 summaries" if capped else "")
    )  # fmt: skip
    res.warnings.append(note)
    return tables


def _refine(
    tables: dict[str, project.SummaryTable],
    todo: dict[str, tuple[SourceFile, str, list[Rule]]],
    checkpoint: Callable[[], None],
) -> int:
    """Let summaries see those of the files they import, a few rounds, until nothing changes.
    Returns how many (file, rule) refinements failed or ran out of time."""
    failures = 0
    spent: dict[str, float] = {}
    changed: dict[str, set[str]] = {rid: set(todo) for rid in tables}
    for _ in range(summary.MAX_CALL_DEPTH - 1):
        nxt: dict[str, set[str]] = {rid: set() for rid in tables}
        for path, (sf, language, rules) in todo.items():
            for r in rules:
                table = tables[r.id]
                outer = {k: v for k, v in table.view(path).items() if v.path != path}
                if not outer or not any(v.path in changed[r.id] for v in outer.values()):
                    continue
                checkpoint()
                new: list[summary.Summary] | None = None
                left = FILE_SECONDS - spent.get(path, 0.0)
                if left <= 0:
                    failures += 1
                    continue
                t0 = time.monotonic()
                try:
                    tree, source, index = _parse(sf, language)
                    budget = Budget(index=index, max_nodes=3_000_000, max_seconds=left)
                    new = summary.summarize_file(
                        r.taint, language, tree, source, budget, path, outer=outer
                    )
                except Exception:  # noqa: BLE001 - keep the previous summaries, and say so
                    failures += 1
                spent[path] = spent.get(path, 0.0) + time.monotonic() - t0
                if new is not None and new != table.items(path):
                    table.add(path, new, table.imports_of(path))
                    nxt[r.id].add(path)
        changed = nxt
        if not any(changed.values()):
            break
    return failures


def analyze(
    files: list[SourceFile],
    rules: list[Rule] | None = None,
    checkpoint: Callable[[], None] = lambda: None,
    cross_function: bool = True,
) -> RuleRunResult:
    pack = default_rules() if rules is None else rules
    res = RuleRunResult()
    reasons: dict[str, int] = {}
    tables: dict[str, project.SummaryTable] = {}
    taint_rules = [r for r in pack if r.mode == "taint" and r.taint is not None]
    if cross_function and taint_rules:
        tables = _summaries(files, taint_rules, res, checkpoint)

    def skip(path: str, reason: str) -> None:
        res.skipped.append(f"{path}: {reason}")
        reasons[reason] = reasons.get(reason, 0) + 1

    seen: set[tuple[str, str, int, str]] = set()
    for sf in files:
        language = grammar.language_for(sf.path)
        if language is None:
            continue
        todo = [r for r in pack if r.applies_to(language) and r.applies_to_path(sf.path)]
        if not todo:
            continue
        checkpoint()
        source = prepare(sf.text)
        if len(source) > MAX_FILE_BYTES:
            skip(sf.path, "file is larger than 1 MiB and was not parsed")
            continue
        try:
            tree = grammar.parse(language, source, timeout=PARSE_SECONDS)
            index = TreeIndex(tree, Budget(max_nodes=3_000_000, max_seconds=PARSE_SECONDS))
        except grammar.GrammarUnavailable as exc:
            skip(sf.path, str(exc))
            continue
        except grammar.ParseTimeout:
            skip(sf.path, f"parsing took longer than {PARSE_SECONDS:g} s")
            continue
        except BudgetExceeded:
            skip(sf.path, "syntax tree is too large to index")
            continue
        res.files_analyzed += 1
        lines = [ln.rstrip("\r") for ln in source.decode("utf-8", "replace").split("\n")]
        deadline = time.monotonic() + FILE_SECONDS
        counts: dict[tuple[str, str], int] = {}
        for rule in todo:
            if time.monotonic() > deadline:
                skip(
                    sf.path,
                    f"file time limit ({FILE_SECONDS:g} s) reached; remaining rules not run",
                )
                break
            try:
                table = tables.get(rule.id)
                view = table.view(sf.path) if table is not None else None
                extra = (view,) if view else ()  # an empty view is the same as none
                matches = evaluate(rule, language, tree, source, Budget(index=index), *extra)
            except BudgetExceeded as exc:
                skip(sf.path, f"rule matching went over its limits ({exc})")
                continue
            except Exception as exc:  # noqa: BLE001 - one rule or file must not lose the others
                skip(sf.path, f"rule {rule.id} failed: {exc.__class__.__name__}")
                continue
            for m in matches:
                scope = _scope_name(m.node) if m.node is not None else "<module>"
                text = " ".join(
                    source[m.start_byte : m.end_byte].decode("utf-8", "replace").split()
                )
                key = (
                    rule.id + "|" + scope,
                    hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(),
                )
                n = counts.get(key, 0)
                counts[key] = n + 1
                f = _finding(rule, sf.path, lines, m, text, scope, n)
                dedupe = (f.rule_id, f.path, f.line, f.anchor)
                if dedupe not in seen:
                    seen.add(dedupe)
                    res.findings.append(f)
    for reason, n in reasons.items():
        res.warnings.append(f"{n} file/rule skip(s): {reason}")
    return res
