"""YAML rule files: strict loading, combinators, evaluation and the fixture gate.

A rule file is data. Anything not listed in the accepted keys is an error that names the file, the
rule and the key, so a typo can never silently turn a rule off.
"""

from __future__ import annotations

import fnmatch
import re
import time
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import yaml

from app.codeguard.rules import REDOS_SHAPE
from app.ruleengine import grammar
from app.ruleengine.match import Budget, Match, find, prepare
from app.ruleengine.pattern import _NAME, Pattern, PatternError, compile_pattern
from app.ruleengine.taint import TaintSpec

MAX_FILE_BYTES = 1024 * 1024
MAX_RULES = 2000
FIXTURE_SECONDS = 1.0

SEVERITIES = ("critical", "high", "medium", "low", "informational")
CONFIDENCES = ("probable", "potential")  # never "confirmed": static analysis only
RULE_LANGUAGES = ("python", "javascript", "typescript")
#: a rule for a language also runs on files of the languages that extend it
APPLIES_TO = {
    "python": ("python",),
    "javascript": ("javascript", "typescript", "tsx"),
    "typescript": ("typescript", "tsx"),
}

RULE_KEYS = frozenset(
    {
        "id", "message", "severity", "confidence", "languages", "pattern", "patterns",
        "pattern-either", "mode", "pattern-sources", "pattern-sinks", "pattern-sanitizers",
        "metadata", "paths", "fixtures",
    }
)  # fmt: skip
CLAUSE_KEYS = frozenset(
    {
        "pattern", "patterns", "pattern-either", "pattern-not", "pattern-inside",
        "pattern-not-inside", "metavariable-regex", "metavariable-comparison",
    }
)  # fmt: skip
METADATA_KEYS = frozenset({"cwe", "owasp", "category", "remediation"})
PATH_KEYS = frozenset({"include", "exclude"})
_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{2,80}$")
_COMPARE = re.compile(r"^\s*\$(" + _NAME + r")\s*(==|!=)\s*([\"'])(.*)\3\s*$")


class _SafeStrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses a mapping with the same key twice (PyYAML keeps the last one)."""

    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in seen:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key!r}", key_node.start_mark
                )
            seen.add(key)
        return super().construct_mapping(node, deep)


class RuleFileError(ValueError):
    """A rule file or rule is invalid; the message says where and why."""


# ---- query tree --------------------------------------------------------------------------


@dataclass(frozen=True)
class Pat:
    text: str


@dataclass(frozen=True)
class Either:
    items: tuple[Any, ...]


@dataclass(frozen=True)
class Not:
    text: str


@dataclass(frozen=True)
class Inside:
    text: str


@dataclass(frozen=True)
class NotInside:
    text: str


@dataclass(frozen=True)
class Regex:
    name: str
    regex: re.Pattern[str]


@dataclass(frozen=True)
class Compare:
    name: str
    op: str
    value: str


@dataclass(frozen=True)
class All:
    items: tuple[Any, ...]


Query = Pat | Either | All


@dataclass(frozen=True)
class Fixture:
    language: str
    code: str


@dataclass(frozen=True)
class Rule:
    id: str
    message: str
    severity: str
    confidence: str
    languages: tuple[str, ...]
    cwe: tuple[int, ...] = ()
    owasp: tuple[str, ...] = ()
    category: str = ""
    remediation: str = ""
    query: Query | None = None
    mode: Literal["search", "taint"] = "search"
    taint: TaintSpec | None = None
    positive: tuple[Fixture, ...] = ()
    negative: tuple[Fixture, ...] = ()
    paths_include: tuple[str, ...] = ()
    paths_exclude: tuple[str, ...] = ()
    source: str = field(default="", compare=False)

    def applies_to(self, language: str) -> bool:
        return any(language in APPLIES_TO[lang] for lang in self.languages)

    def applies_to_path(self, path: str) -> bool:
        def hit(globs: tuple[str, ...]) -> bool:
            # `**/dir/**` should also match a path that starts with `dir/`
            return any(fnmatch.fnmatch(path, g) or fnmatch.fnmatch("/" + path, g) for g in globs)

        if self.paths_include and not hit(self.paths_include):
            return False
        return not hit(self.paths_exclude)


# ---- loading ----------------------------------------------------------------------------


def _bad(src: str, rid: str, msg: str) -> RuleFileError:
    return RuleFileError(f"{src}: rule {rid}: {msg}")


def _check_keys(d: Any, allowed: frozenset[str], src: str, rid: str, where: str) -> None:
    if not isinstance(d, dict):
        raise _bad(src, rid, f"{where} must be a mapping")
    for key in d:
        if key not in allowed:
            raise _bad(src, rid, f"unknown key {key!r} in {where}")


def _text(value: Any, src: str, rid: str, key: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise _bad(src, rid, f"{key} must be a non-empty string")
    return value


def _parse_clause(item: Any, src: str, rid: str, positive_only: bool = False) -> Any:
    _check_keys(item, CLAUSE_KEYS, src, rid, "a pattern clause")
    if len(item) != 1:
        raise _bad(src, rid, "each pattern clause must have exactly one key")
    ((key, value),) = item.items()
    if key == "pattern":
        return Pat(_text(value, src, rid, key))
    if key == "pattern-either":
        if not isinstance(value, list) or not value:
            raise _bad(src, rid, "pattern-either must be a non-empty list")
        return Either(tuple(_parse_clause(v, src, rid, True) for v in value))
    if key == "patterns":
        return _parse_all(value, src, rid)
    if positive_only:
        raise _bad(src, rid, f"{key} is only allowed directly inside patterns")
    if key == "pattern-not":
        return Not(_text(value, src, rid, key))
    if key == "pattern-inside":
        return Inside(_text(value, src, rid, key))
    if key == "pattern-not-inside":
        return NotInside(_text(value, src, rid, key))
    if key == "metavariable-regex":
        _check_keys(value, frozenset({"metavariable", "regex"}), src, rid, key)
        name = _metaname(value.get("metavariable"), src, rid)
        rx = _text(value.get("regex"), src, rid, "regex")
        if REDOS_SHAPE.search(rx):
            raise _bad(src, rid, f"regex {rx!r} has a nested or stacked quantifier")
        try:
            return Regex(name, re.compile(rx))
        except re.error as exc:
            raise _bad(src, rid, f"regex {rx!r} does not compile: {exc}") from exc
    if key == "metavariable-comparison":
        _check_keys(value, frozenset({"metavariable", "comparison"}), src, rid, key)
        name = _metaname(value.get("metavariable"), src, rid)
        m = _COMPARE.match(str(value.get("comparison", "")))
        if not m or m.group(1) != name:
            raise _bad(
                src, rid, 'comparison must look like: $X == "text" (or !=) on the same variable'
            )
        return Compare(name, m.group(2), m.group(4))
    raise _bad(src, rid, f"unsupported clause {key}")  # pragma: no cover


def _metaname(value: Any, src: str, rid: str) -> str:
    m = re.fullmatch(r"\$(" + _NAME + ")", str(value or ""))
    if not m:
        raise _bad(src, rid, f"metavariable must look like $NAME, got {value!r}")
    return m.group(1)


def _parse_all(value: Any, src: str, rid: str) -> All:
    if not isinstance(value, list) or not value:
        raise _bad(src, rid, "patterns must be a non-empty list")
    items = tuple(_parse_clause(v, src, rid) for v in value)
    if not any(isinstance(i, Pat | Either | All) for i in items):
        raise _bad(src, rid, "patterns needs at least one positive pattern")
    return All(items)


def _patterns_of(q: Any) -> list[str]:
    if isinstance(q, Pat):
        return [q.text]
    if isinstance(q, Either | All):
        return [t for i in q.items for t in _patterns_of(i)]
    if isinstance(q, Not | Inside | NotInside):
        return [q.text]
    return []


def _bound_names(q: Any) -> set[str]:
    """Metavariables a positive pattern can bind (used to validate regex/comparison clauses)."""
    if isinstance(q, Pat):
        return set(re.findall(r"\$(" + _NAME + ")", q.text))
    if isinstance(q, Either):
        return set().union(*(_bound_names(i) for i in q.items))
    if isinstance(q, All):
        return set().union(*(_bound_names(i) for i in q.items if isinstance(i, Pat | Either | All)))
    return set()


def _check_names(q: Any, bound: set[str], src: str, rid: str) -> None:
    if isinstance(q, Regex | Compare) and q.name not in bound:
        raise _bad(src, rid, f"metavariable ${q.name} is used but no pattern binds it")
    if isinstance(q, Either | All):
        for i in q.items:
            _check_names(i, bound, src, rid)


def _query(rule: dict[str, Any], src: str, rid: str) -> Query:
    present = [k for k in ("pattern", "patterns", "pattern-either") if k in rule]
    if len(present) != 1:
        raise _bad(src, rid, "give exactly one of pattern, patterns or pattern-either")
    q = _parse_clause({present[0]: rule[present[0]]}, src, rid)
    _check_names(q, _bound_names(q), src, rid)
    return q


def _fixtures(rule: dict[str, Any], languages: tuple[str, ...], src: str, rid: str) -> tuple:
    fx = rule.get("fixtures")
    if not isinstance(fx, dict):
        raise _bad(src, rid, "fixtures (positive and negative) are required")
    _check_keys(fx, frozenset({"positive", "negative"}), src, rid, "fixtures")
    out: list[tuple[Fixture, ...]] = []
    for kind in ("positive", "negative"):
        items = fx.get(kind)
        if not isinstance(items, list) or not items:
            raise _bad(src, rid, f"fixtures.{kind} needs at least one example")
        parsed = []
        for it in items:
            if isinstance(it, str):
                parsed.append(Fixture(languages[0], it))
            elif isinstance(it, dict) and set(it) == {"language", "code"}:
                if it["language"] not in languages:
                    raise _bad(
                        src, rid, f"fixture language {it['language']!r} is not a rule language"
                    )
                parsed.append(Fixture(it["language"], str(it["code"])))
            else:
                raise _bad(src, rid, "a fixture is a string or {language, code}")
        out.append(tuple(parsed))
    return out[0], out[1]


def _str_list(values: Any, src: str, rid: str, what: str) -> list[Any]:
    """A YAML list (or nothing). A bare string is an error, not a list of characters."""
    if values is None:
        return []
    if not isinstance(values, list):
        raise _bad(src, rid, f"{what} must be a list")
    return values


def _cwe(values: Any, src: str, rid: str) -> tuple[int, ...]:
    out = []
    for v in _str_list(values, src, rid, "cwe"):
        m = re.fullmatch(r"(?:CWE-)?(\d+)", str(v))
        if not m:
            raise _bad(src, rid, f"cwe {v!r} must be a number or CWE-<number>")
        out.append(int(m.group(1)))
    return tuple(out)


def _globs(paths: Any, src: str, rid: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    if paths is None:
        return (), ()
    _check_keys(paths, PATH_KEYS, src, rid, "paths")
    inc = _str_list(paths.get("include"), src, rid, "paths.include")
    exc = _str_list(paths.get("exclude"), src, rid, "paths.exclude")
    return tuple(map(str, inc)), tuple(map(str, exc))


def _taint(rule: dict[str, Any], src: str, rid: str) -> TaintSpec:
    def group(key: str, required: bool) -> tuple[Query, ...]:
        raw = rule.get(key)
        if raw is None:
            if required:
                raise _bad(src, rid, f"taint rules need {key}")
            return ()
        if not isinstance(raw, list) or not raw:
            raise _bad(src, rid, f"{key} must be a non-empty list")
        return tuple(_parse_clause(i, src, rid, True) for i in raw)

    spec = TaintSpec(
        group("pattern-sources", True),
        group("pattern-sinks", True),
        group("pattern-sanitizers", False),
    )
    for grp in (spec.sources, spec.sinks, spec.sanitizers):
        for q in grp:
            _check_names(q, _bound_names(q), src, rid)
    return spec


def _build(raw: Any, src: str) -> Rule:
    rid = str(raw.get("id", "?")) if isinstance(raw, dict) else "?"
    _check_keys(raw, RULE_KEYS, src, rid, "the rule")
    if not _ID.match(rid):
        raise _bad(src, rid, "id must be lowercase letters, digits, '.', '_' or '-' (3-81 chars)")
    msg = _text(raw.get("message"), src, rid, "message")
    sev, conf = raw.get("severity"), raw.get("confidence", "probable")
    if sev not in SEVERITIES:
        raise _bad(src, rid, f"severity must be one of {', '.join(SEVERITIES)}")
    if conf not in CONFIDENCES:
        raise _bad(src, rid, f"confidence must be one of {', '.join(CONFIDENCES)}")
    langs = raw.get("languages")
    if not isinstance(langs, list) or not langs or any(x not in RULE_LANGUAGES for x in langs):
        raise _bad(src, rid, f"languages must be a list drawn from {', '.join(RULE_LANGUAGES)}")
    languages = tuple(dict.fromkeys(langs))
    meta = raw.get("metadata") or {}
    _check_keys(meta, METADATA_KEYS, src, rid, "metadata")
    mode = raw.get("mode", "search")
    if mode not in ("search", "taint"):
        raise _bad(src, rid, "mode must be search or taint")
    query: Query | None = None
    taint: TaintSpec | None = None
    if mode == "taint":
        if any(k in raw for k in ("pattern", "patterns", "pattern-either")):
            raise _bad(src, rid, "a taint rule uses pattern-sources/sinks, not pattern(s)")
        taint = _taint(raw, src, rid)
        texts = [
            t
            for grp in (taint.sources, taint.sinks, taint.sanitizers)
            for q in grp
            for t in _patterns_of(q)
        ]
    else:
        for k in ("pattern-sources", "pattern-sinks", "pattern-sanitizers"):
            if k in raw:
                raise _bad(src, rid, f"{k} needs mode: taint")
        query = _query(raw, src, rid)
        texts = _patterns_of(query)
    for lang in languages:
        for t in texts:
            try:
                compile_pattern(lang, t)
            except PatternError as exc:
                raise _bad(src, rid, f"pattern does not parse as {lang}: {exc}") from exc
    pos, neg = _fixtures(raw, languages, src, rid)
    inc, exc_ = _globs(raw.get("paths"), src, rid)
    owasp = tuple(map(str, _str_list(meta.get("owasp"), src, rid, "owasp")))
    category = _text(meta["category"], src, rid, "category") if "category" in meta else ""
    fix = meta.get("remediation")
    remediation = _text(fix, src, rid, "remediation") if "remediation" in meta else ""
    return Rule(
        id=rid, message=msg, severity=sev, confidence=conf, languages=languages,
        cwe=_cwe(meta.get("cwe"), src, rid), owasp=owasp, category=category,
        remediation=remediation, query=query, mode=mode, taint=taint, positive=pos,
        negative=neg, paths_include=inc, paths_exclude=exc_, source=src,
    )  # fmt: skip


def load_rules(text: str, source: str = "<string>") -> list[Rule]:
    if len(text.encode("utf-8", "replace")) > MAX_FILE_BYTES:
        raise RuleFileError(f"{source}: rule file is larger than {MAX_FILE_BYTES} bytes")
    try:
        loader = _SafeStrictLoader(text)  # a SafeLoader subclass
        try:
            doc = loader.get_single_data()
        finally:
            loader.dispose()
    except yaml.YAMLError as exc:
        raise RuleFileError(f"{source}: not valid YAML: {exc}") from exc
    except RecursionError as exc:
        raise RuleFileError(f"{source}: YAML is nested or aliased too deeply") from exc
    if not isinstance(doc, dict) or set(doc) != {"rules"} or not isinstance(doc["rules"], list):
        raise RuleFileError(f"{source}: the file must be a mapping with one key, rules (a list)")
    if len(doc["rules"]) > MAX_RULES:
        raise RuleFileError(f"{source}: more than {MAX_RULES} rules in one file")
    try:
        rules = [_build(r, source) for r in doc["rules"]]
    except RecursionError as exc:
        raise RuleFileError(f"{source}: rules are nested too deeply") from exc
    seen: set[str] = set()
    for r in rules:
        if r.id in seen:
            raise RuleFileError(f"{source}: duplicate rule id {r.id}")
        seen.add(r.id)
    return rules


def load_pack(directory: Path) -> list[Rule]:
    rules: list[Rule] = []
    seen: dict[str, str] = {}
    for f in sorted(directory.glob("*.yaml")):
        for r in load_rules(f.read_text(encoding="utf-8-sig"), f.name):
            if r.id in seen:
                raise RuleFileError(f"{f.name}: duplicate rule id {r.id} (also in {seen[r.id]})")
            seen[r.id] = f.name
            rules.append(r)
    if len(rules) > MAX_RULES:
        raise RuleFileError(f"more than {MAX_RULES} rules in {directory}")
    return rules


# ---- evaluation -------------------------------------------------------------------------


@lru_cache(maxsize=4096)
def _compiled(language: str, text: str) -> Pattern | None:
    try:
        return compile_pattern(language, text)
    except PatternError:
        return None


def _find(language: str, text: str, tree: Any, source: bytes, budget: Budget) -> list[Match]:
    pat = _compiled(language, text)
    return [] if pat is None else find(pat, tree, source, budget)


def _merge(a: dict[str, str], b: dict[str, str]) -> dict[str, str] | None:
    out = dict(a)
    for k, v in b.items():
        if k in out and " ".join(out[k].split()) != " ".join(v.split()):
            return None
        out[k] = v
    return out


def _unquote(s: str) -> str:
    return s[1:-1] if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'" else s


def eval_query(q: Any, language: str, tree: Any, source: bytes, budget: Budget) -> list[Match]:
    if isinstance(q, Pat):
        return _find(language, q.text, tree, source, budget)
    if isinstance(q, Either):
        seen: set[tuple[int, int]] = set()
        out: list[Match] = []
        for item in q.items:
            for m in eval_query(item, language, tree, source, budget):
                if (m.start_byte, m.end_byte) not in seen:
                    seen.add((m.start_byte, m.end_byte))
                    out.append(m)
        return out
    if not isinstance(q, All):
        raise TypeError(f"not a query: {q!r}")
    positives = [i for i in q.items if isinstance(i, Pat | Either | All)]
    cands = eval_query(positives[0], language, tree, source, budget)
    for extra in positives[1:]:
        by_range: dict[tuple[int, int], list[Match]] = {}
        for m in eval_query(extra, language, tree, source, budget):
            by_range.setdefault((m.start_byte, m.end_byte), []).append(m)
        merged: list[Match] = []
        for c in cands:
            for m in by_range.get((c.start_byte, c.end_byte), ()):
                b = _merge(c.bindings, m.bindings)
                if b is not None:
                    c.bindings = b
                    merged.append(c)
                    break
        cands = merged
    for clause in q.items:
        if isinstance(clause, Not):
            ranges = {
                (m.start_byte, m.end_byte)
                for m in _find(language, clause.text, tree, source, budget)
            }
            cands = [c for c in cands if (c.start_byte, c.end_byte) not in ranges]
        elif isinstance(clause, Inside | NotInside):
            spans = [
                (m.start_byte, m.end_byte)
                for m in _find(language, clause.text, tree, source, budget)
            ]
            want = isinstance(clause, Inside)
            cands = [
                c
                for c in cands
                if any(s <= c.start_byte and c.end_byte <= e for s, e in spans) == want
            ]
        elif isinstance(clause, Regex):
            cands = [
                c for c in cands if clause.regex.search(c.bindings.get(clause.name, "")) is not None
            ]
        elif isinstance(clause, Compare):
            eq = clause.op == "=="
            cands = [
                c
                for c in cands
                if clause.name in c.bindings
                and (_unquote(c.bindings[clause.name]) == clause.value) == eq
            ]
    return cands


def evaluate(
    rule: Rule,
    language: str,
    tree: Any,
    source: bytes,
    budget: Budget,
    summaries: dict[str, Any] | None = None,
) -> list[Match]:
    """Matches of `rule` in one parsed file (`language` is the file's grammar name)."""
    if not rule.applies_to(language):
        return []
    if rule.mode == "taint":
        from app.ruleengine import taint

        return taint.run(rule.taint, language, tree, source, budget, summaries)
    return eval_query(rule.query, language, tree, source, budget)


def check_fixtures(rule: Rule) -> list[str]:
    """Problems with a rule's own examples; empty when each positive fires and no negative does."""
    problems: list[str] = []
    t0 = time.monotonic()
    for kind, fixtures, want in (
        ("positive", rule.positive, True),
        ("negative", rule.negative, False),
    ):
        for fx in fixtures:
            src = prepare(fx.code)
            try:
                tree = grammar.parse(fx.language, src)
                n = len(evaluate(rule, fx.language, tree, src, Budget()))
            except Exception as exc:  # noqa: BLE001 - report, do not crash the loader
                problems.append(f"{rule.id}: {kind} fixture failed to run: {exc}")
                continue
            if want and n == 0:
                problems.append(f"{rule.id}: positive fixture does not match: {fx.code[:60]!r}")
            if not want and n:
                problems.append(f"{rule.id}: negative fixture matches: {fx.code[:60]!r}")
    if time.monotonic() - t0 > FIXTURE_SECONDS:
        problems.append(f"{rule.id}: fixtures took longer than {FIXTURE_SECONDS} s")
    return problems
