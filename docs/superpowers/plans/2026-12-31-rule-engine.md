# Rule Engine (Phase 4) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Semgrep-style rule engine: YAML rules written as code patterns with metavariables, run on Python and JavaScript/TypeScript through tree-sitter, with intra-file taint mode, wired into CodeGuard as an engine named `rules`.

**Architecture:** New package `backend/app/ruleengine/` (grammar registry, pattern parser, structural matcher, YAML rule loader with fixture gate, taint pass, runner). `codeguard/engine.py` gets one new runner that feeds it the shared inventory files and converts its matches to `EngineFinding`. Rules ship as data in `ruleengine/rules/*.yaml`.

**Tech Stack:** Python 3.12+, tree-sitter 0.2x with per-language wheels (`tree-sitter-python`, `tree-sitter-javascript`, `tree-sitter-typescript`), PyYAML (already a dependency), pytest, ruff.

**Spec:** `docs/superpowers/specs/2026-12-31-rule-engine-design.md`

## Global Constraints

- Local-first, loopback-only; filesystem storage, no database. Python `>=3.12`.
- "there should be no dependency of third party services": no network at install of a scan, run time or in the benchmark. Grammars come from the per-language wheels. `tree-sitter-language-pack` is forbidden (it can fetch parsers at run time).
- A secret value must never appear in a finding: snippets and anchors pass through `app.secretscan.mask.mask_secrets` (the engine already does this for every non-`secrets` finding; do not bypass it).
- Existing CodeGuard rule ids (`CG-*`), fingerprints and benchmark baselines must not change. New ids are `KV-R-<rule id>`.
- Lint: `poetry run ruff check .` from `backend/` must exit 0; line length 100. Run tests as `poetry run python -I -m pytest <paths> -p no:cacheprovider` from `backend/`.
- Run the full suite (`-m "not slow"`, ~30 min, in the background) once, at the end of the final task, not after each edit.
- Many repo files use CRLF; edit with exact-match tools, never run `ruff format` on directories you do not own.
- Commit per task. Commit trailer: `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`. Never push or merge. Never commit `semgrep-results.json` or `.superpowers/`.

## Review Focus

- A pattern or target file built to make matching explode (deeply nested calls, 50k-argument calls, 5 MB minified JS): the scan must finish inside the budget and report the file as skipped, never hang or crash.
- A file with syntax errors (half-written code, a Python 2 print, JSX in `.js`): partial trees are matched, an unparsable file is reported, the other files are still scanned.
- A rule file with an unknown key, a pattern that does not parse in its language, or a metavariable used in `metavariable-regex` but never bound: refused with a message naming the rule and key, never silently ignored.
- Non-ASCII source (BOM, emoji, CRLF, tabs): reported line numbers and snippets are right.
- A match whose snippet holds a credential: the finding shows `[REDACTED]`, not the value (also in `anchor` and the taint trace).

---

### Task 1: Dependencies and the grammar registry

**Files:**
- Modify: `backend/pyproject.toml` (and `poetry.lock` via poetry)
- Create: `backend/app/ruleengine/__init__.py`, `backend/app/ruleengine/grammar.py`
- Test: `backend/tests/test_ruleengine_grammar.py`

**Interfaces:**
- Produces: `grammar.LANGUAGES: dict[str, str]` mapping extension (`.py`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`) to language name (`python`, `javascript`, `typescript`, `tsx`); `grammar.language_for(path: str) -> str | None`; `grammar.parse(language: str, source: bytes) -> tree_sitter.Tree`; `grammar.available() -> dict[str, str]` (language to "" when loaded, else the reason); `class GrammarUnavailable(Exception)`.

- [ ] **Step 1: Write the failing tests** — `test_python_parses`: `parse("python", b"x = f(1)\n").root_node.type == "module"`. `test_typescript_and_tsx_are_separate_languages`: `language_for("a.tsx") == "tsx"` and `language_for("a.ts") == "typescript"`. `test_syntax_error_still_returns_a_tree`: parsing `b"def (:\n"` returns a tree whose `root_node.has_error` is true. `test_missing_grammar_is_a_warning_not_a_crash`: monkeypatch the loader of `javascript` to raise `ImportError`; `parse` raises `GrammarUnavailable` and `available()["javascript"]` is non-empty while `available()["python"] == ""`. `test_no_network_module_imported`: after importing `app.ruleengine.grammar` and parsing, `"socket"` connections are never opened — patch `socket.socket.connect` to raise and assert the parse still works; also assert `tree_sitter_language_pack` is not in `sys.modules`.
- [ ] **Step 2: Run it to fail** — `pytest tests/test_ruleengine_grammar.py` fails with `ModuleNotFoundError: app.ruleengine`.
- [ ] **Step 3: Add the dependencies** — `poetry add "tree-sitter>=0.23,<1" "tree-sitter-python>=0.23" "tree-sitter-javascript>=0.23" "tree-sitter-typescript>=0.23"` from `backend/`; confirm the lock file changed and the wheels are binary (no build step).
- [ ] **Step 4: Implement `grammar.py`** — lazy per-language `Language` cache (module-level dict guarded by a lock), a parser per call (parsers are not thread-safe), `ImportError`/`OSError` while loading becomes `GrammarUnavailable` with the reason, remembered so it is not retried.
- [ ] **Step 5: Run to pass; ruff; commit** — `git commit -m "Add the tree-sitter grammar registry"`.

### Task 2: Pattern parsing and the structural matcher

**Files:**
- Create: `backend/app/ruleengine/pattern.py`, `backend/app/ruleengine/match.py`
- Test: `backend/tests/test_ruleengine_match.py`

**Interfaces:**
- Consumes: `grammar.parse`, `grammar.language_for`.
- Produces: `pattern.compile_pattern(language: str, text: str) -> Pattern` (raises `PatternError(ValueError)` when the text does not parse cleanly); `match.Match` dataclass `(start_line: int, end_line: int, start_byte: int, end_byte: int, bindings: dict[str, str], node: Any)` (`node` is the matched tree-sitter node, used by Tasks 3–4); `match.Budget(max_nodes: int = 200_000, max_seconds: float = 0.5)`; `match.find(pattern: Pattern, tree, source: bytes, budget: Budget) -> list[Match]` which raises `match.BudgetExceeded` when the budget is hit.

- [ ] **Step 1: Write the failing tests** (each a Python or JS snippet and the expected binding or count):
  - `f($X)` matches `f(1)` binding `X == "1"`, and does not match `g(1)`.
  - `$X = $X` matches `a = a` but not `a = b` (same metavariable must bind equal text).
  - `f(...)` matches `f()`, `f(1)` and `f(1, 2, k=3)`; `f($A, ...)` binds `A` to the first argument only.
  - `$OBJ.query($Q)` matches `db.query("x")` and `self.db.query(q)` (binds `OBJ` to `self.db`).
  - Statement ellipsis: pattern `try:\n    ...\nexcept: pass` style (`with open($F) as $H:\n    ...`) matches a `with` whose body has several statements.
  - Strings: pattern `"..."` style is not needed; a literal pattern `eval("abc")` matches only that literal.
  - Whitespace and formatting insensitive: `f( 1 )` matches pattern `f(1)`; comments between arguments are ignored.
  - JS: `$X.innerHTML = $Y` matches `el.innerHTML = s` and `document.body.innerHTML = s`; TS type annotations do not stop `f($X)` from matching `f(x as string)`.
  - `PatternError` for `f(` in Python.
  - Budget: a 20,000-deep `a(a(a(...)))` and a call with 50,000 arguments with a `Budget(max_nodes=10_000)` raise `BudgetExceeded` within 2 s; they do not recurse past Python's limit (matcher uses an explicit stack).
  - Non-ASCII: a file starting with a BOM and containing `"héllo"` on line 1 reports `start_line` correctly for a match on line 3.
- [ ] **Step 2: Run to fail.**
- [ ] **Step 3: Implement `pattern.py`** — rewrite `$NAME` and `$...NAME` to valid, unique identifiers (`__kv_m_NAME`, `__kv_e_NAME`) before parsing, and bare `...` to the language's ellipsis stand-in (`__kv_ellipsis__()` in expression position; a bare expression statement in statement position); parse with the target grammar; unwrap the single top-level node (expression statement → expression); fail with `PatternError` if the tree has errors.
- [ ] **Step 4: Implement `match.py`** — iterative walk over the target tree trying `_unify(pattern_node, target_node, bindings)` at each node of the same type as the pattern root. `_unify`: metavariable identifier binds the whole target subtree text (consistent re-use must equal text, whitespace-normalised); ellipsis metavariables absorb argument/statement runs (non-greedy with backtracking over the remaining pattern children, bounded by the node budget); otherwise node types equal and children unify pairwise, skipping `comment` nodes; leaf nodes compare text. Count visited nodes and check the clock every 256 nodes. Translate byte offsets to 1-based lines.
- [ ] **Step 5: Run to pass; ruff; commit** — `git commit -m "Add the tree-sitter pattern matcher"`.

### Task 3: Rule files, combinators and the fixture gate

**Files:**
- Create: `backend/app/ruleengine/rules.py`
- Test: `backend/tests/test_ruleengine_rules.py`, `backend/tests/ruleengine_fixtures/` (YAML used by the tests)

**Interfaces:**
- Consumes: `pattern.compile_pattern`, `match.find`, `match.Budget`.
- Produces: `rules.RuleFileError(ValueError)` (message names the file, rule id and key); `rules.Rule` dataclass `(id, message, severity, confidence, languages: tuple[str, ...], cwe: tuple[int, ...], owasp: tuple[str, ...], category, remediation, query: Query, mode: Literal["search","taint"], taint: TaintSpec | None, fixtures: Fixtures, paths_include: tuple[str, ...], paths_exclude: tuple[str, ...])`; `rules.load_rules(text: str, source: str = "<string>") -> list[Rule]`; `rules.load_pack(directory: Path) -> list[Rule]`; `rules.evaluate(rule: Rule, language: str, tree, source: bytes, budget: Budget) -> list[Match]`; `rules.check_fixtures(rule: Rule) -> list[str]` (problem strings; empty when each `fixtures.positive` snippet matches at least once and each `fixtures.negative` snippet matches zero times, all within 1 s total).

YAML shape (decided here; keys not listed are errors): top-level `rules:` list; per rule `id`, `message`, `severity` (`critical|high|medium|low|info`), `confidence` (`certain|probable|potential`), `languages`, one of `pattern` / `patterns` / `pattern-either` (or `mode: taint` with `pattern-sources`, `pattern-sinks`, `pattern-sanitizers`), optional `metadata: {cwe, owasp, category, remediation}`, optional `paths: {include, exclude}` (globs), and `fixtures: {positive: [...], negative: [...]}` (required, at least one of each). Inside `patterns` (all must match the same node range): `pattern`, `pattern-either`, `pattern-not`, `pattern-inside`, `pattern-not-inside`, `metavariable-regex: {metavariable, regex}`, `metavariable-comparison: {metavariable, comparison}` limited to `==`/`!=` against a quoted string.

- [ ] **Step 1: Write the failing tests** — a rule with `pattern-either` of two forms fires on both; `patterns: [pattern: f($X), pattern-not: f("safe")]` fires on `f(a)`, not `f("safe")`; `pattern-inside: "def $F(...):\n    ..."` limits matches to function bodies; `pattern-not-inside` excludes; `metavariable-regex` on `$X` with `^(md5|sha1)$` filters; `metavariable-comparison` equality; unknown key `patern` raises `RuleFileError` naming the key and rule; a pattern that does not parse for a listed language raises naming the language; a `metavariable-regex` for an unbound metavariable raises; a regex with a nested quantifier (reuse `codeguard.rules.REDOS_SHAPE`) raises; missing fixtures raises; `check_fixtures` returns a problem for a rule whose negative fixture matches; duplicate rule ids in one pack raise.
- [ ] **Step 2: Run to fail.**
- [ ] **Step 3: Implement** — strict loader on top of `yaml.safe_load` (reject anchors/aliases tags are already impossible with safe_load; cap file size at 1 MiB and rules per pack at 2,000); `Query` is a small tree of `And/Or/Not/Inside/NotInside/Regex/Compare/Leaf` nodes evaluated by `evaluate`: leaves call `match.find`; `And` intersects by identical byte range, then applies inside/not-inside by testing node containment against `find` results of the inner pattern, then filters by metavariable predicates. Bindings merge across `And` members and must agree.
- [ ] **Step 4: Run to pass; ruff; commit** — `git commit -m "Add the YAML rule loader and fixture gate"`.

### Task 4: Taint mode

**Files:**
- Create: `backend/app/ruleengine/taint.py`
- Modify: `backend/app/ruleengine/rules.py` (`TaintSpec`, evaluate branch)
- Test: `backend/tests/test_ruleengine_taint.py`

**Interfaces:**
- Consumes: `match.find`, `rules.Rule` (mode `taint`).
- Produces: `taint.TaintSpec(sources: tuple[Query, ...], sinks: tuple[Query, ...], sanitizers: tuple[Query, ...])`; `taint.run(spec, language, tree, source, budget) -> list[TaintMatch]` where `TaintMatch` is `(sink: Match, source: Match, steps: list[tuple[int, str]])` (line and short description per step, used as the trace).

Semantics (per function body, per file, no cross-function or cross-file flow): a variable is tainted when assigned from an expression containing a source match or another tainted variable; string concatenation, f-strings/template literals, `%` formatting, `.format`, attribute and subscript access on a tainted value stay tainted; a sanitizer match around an expression clears it; reassigning to an untainted expression clears the variable; branch merges take the union; loops run the body twice; a sink match whose bound arguments contain a tainted expression is a finding. Function parameters are not sources unless a source pattern matches them (e.g. `def $F(..., $P, ...)` is not enough; sources are expression patterns like `request.args.get(...)`).

- [ ] **Step 1: Write the failing tests** — direct `os.system(request.args.get("c"))` fires; `c = request.args.get("c"); os.system(c)` fires with a two-step trace; `c = shlex.quote(request.args.get("c")); os.system(c)` does not (sanitizer); `c = request.args.get("c"); c = "ls"; os.system(c)` does not; concatenation and f-string propagate; taint set in an `if` branch still reaches a sink after the `if`; taint in function A does not reach a sink in function B; JS `el.innerHTML = location.hash.slice(1)` fires; a 3,000-line function with 500 assignments finishes inside the budget.
- [ ] **Step 2: Run to fail; Step 3: Implement** with an explicit statement walk (no recursion over expression depth beyond the tree's own depth guard), reusing `match.find` for source/sink/sanitizer detection restricted to the function node's byte range. **Step 4: Run to pass; ruff; commit** — `git commit -m "Add intra-file taint mode to the rule engine"`.

### Task 5: Runner and CodeGuard wiring

**Files:**
- Create: `backend/app/ruleengine/engine.py`
- Modify: `backend/app/codeguard/engine.py` (add `"rules"` to `ALL_ENGINES`, `ENGINE_DESCRIPTIONS`, `RUNNERS`, `_run_rules`), any test or API/front-end list that enumerates `ALL_ENGINES` (grep `ALL_ENGINES` and `"business_logic"` under `backend/` and `frontend/src/`)
- Test: `backend/tests/test_ruleengine_engine.py`

**Interfaces:**
- Consumes: `rules.load_pack`, `rules.evaluate`, `taint.run`, `codeguard.model.SourceFile`/`EngineFinding`/`TraceStep`, `secretscan.mask.mask_secrets`.
- Produces: `ruleengine.engine.analyze(files: list[SourceFile], rules: list[Rule] | None = None, checkpoint: Callable[[], None] = lambda: None) -> RuleRunResult` with `findings: list[EngineFinding]`, `files_analyzed: int`, `skipped: list[str]` (path and reason), `warnings: list[str]`; `engine.default_rules() -> list[Rule]` (loads the shipped pack once, validates fixtures, raises if the pack is broken).

Mapping: `rule_id = "KV-R-" + rule.id`, `engine = "rules"`, title = first sentence of `message`, `code` = the masked first matched line (max 200 chars), `anchor` = masked matched text with whitespace collapsed (fingerprint is stable across line shifts), taint matches carry `trace` steps (`source`, `propagation`, `sink`) and `extra["flow"] = "taint"`. Per-file budget `Budget(200_000, 0.5)`; on `BudgetExceeded` or `GrammarUnavailable` the file is added to `skipped` and one summarised warning per reason is emitted. Honour `paths.include/exclude`, the engine's `checkpoint` (cancellation), `# kavach:allow` and the existing suppression mechanism the other engines use (follow how `_run_sast` is suppressed in `engine.py`).

- [ ] **Step 1: Write the failing tests** — a tiny pack and two files give findings with the expected ids, lines, severity, CWE and anchor; a file over budget is skipped with a warning and the other file is still scanned; a syntax-error file is matched partially and not reported as skipped unless it yields no tree; a credential on the matched line is `[REDACTED]` in `code`, `anchor` and the trace; a BOM/CRLF file reports the right line; a rule limited to `languages: [python]` does not run on `.js`; `run_scan(root, engines=["rules"])` on a temp project returns the finding through the real engine and `EngineStatus.name == "rules"`; the existing engine-list tests are updated to include `rules`.
- [ ] **Step 2: Run to fail; Step 3: Implement; Step 4: run the new tests plus `tests/test_codeguard_engine*.py` and the API tests that list engines; ruff; commit** — `git commit -m "Wire the rule engine into CodeGuard"`.

### Task 6: Starter rule pack

**Files:**
- Create: `backend/app/ruleengine/rules/python.yaml`, `backend/app/ruleengine/rules/javascript.yaml`
- Test: `backend/tests/test_ruleengine_pack.py`

**Interfaces:**
- Consumes: `rules.load_pack`, `rules.check_fixtures`, `engine.analyze`.

Write at least 12 Python and 12 JS/TS rules, each with CWE/OWASP metadata, remediation and 2+ positive and 2+ negative fixtures: SQL injection (taint: request source to `execute`/`query`), command injection (`os.system`, `subprocess(..., shell=True)`, `child_process.exec`), code injection (`eval`, `exec`, `new Function`), unsafe deserialization (`pickle.loads`, `yaml.load` without SafeLoader, `node-serialize`), weak hashing (`md5`, `sha1`), weak randomness for tokens, TLS verification disabled (`verify=False`, `rejectUnauthorized: false`), SSRF (taint to `requests.get`/`fetch`), path traversal (taint to `open`/`fs.readFile`), XSS sinks (`innerHTML`, `document.write`, `dangerouslySetInnerHTML` with taint), open redirect (taint to `redirect`), Flask/Express debug mode on, hardcoded credential passed to a connect call (use `metavariable-regex` on string length and non-placeholder text; do not duplicate the secrets engine's provider rules).

- [ ] **Step 1: Test** `test_pack_loads_and_every_fixture_passes` (zero problems from `check_fixtures` for every rule), `test_rule_ids_are_unique_and_namespaced`, `test_every_rule_has_cwe_and_remediation`, `test_pack_matches_the_vulnerable_corpus` (run the engine over `backend/tests/` corpora already in the repo for CodeGuard, if any exist under a `vulnerable`/`corpus` directory, and assert at least one finding per language; skip with a clear reason if none exist), `test_pack_is_quiet_on_own_source` (analyze `backend/app` and `frontend/src`: zero findings with severity high or critical, or each such line carries a `kavach:allow` marker added in this task).
- [ ] **Step 2: Run to fail; Step 3: Write the YAML; Step 4: run to pass; ruff; commit** — `git commit -m "Add the starter rule pack"`.

### Task 7: Benchmark dataset and gates

**Files:**
- Modify: `backend/scripts/bench/datasets.py` (seeded rule-engine set: for each pack rule one planted true case and one decoy, deterministic by seed), `backend/scripts/bench/runners.py`, `backend/scripts/bench/score.py` only as needed to score area `sast` for the new engine, `backend/tests/bench_baseline.json` (re-record), `docs/BENCHMARK.md`
- Test: `backend/tests/test_ruleengine_gates.py`

**Interfaces:**
- Consumes: `engine.analyze`, the existing bench model (`BenchFinding`, `AnswerItem`, area `sast`).

- [ ] **Step 1: Write the failing gates** — `test_seeded_rule_recall_and_precision` (≥ 0.95 each, seeds 1 and 2); `test_rule_engine_is_not_slower_than_budget` marked `slow` (≥ 20 MB of generated Python and JS in memory analyzed in ≤ 120 s, mirror `tests/test_secretscan_gates.py`); `test_hostile_inputs_finish` (deeply nested, 50k-argument, 5 MB single-line files each analyzed in ≤ 3 s and reported as skipped, not crashing); `test_no_network` (patch `socket.socket.connect` and `socket.getaddrinfo` to raise during an analyze run).
- [ ] **Step 2: Run to fail; Step 3: Implement the dataset and runner changes; Step 4: pass, re-record the baseline (only the new area changes; the existing rows must be byte-identical, assert this in the test), ruff; commit** — `git commit -m "Add rule-engine benchmark and gates"`.

### Task 8: Documentation and decisions

**Files:**
- Create: `docs/RULE_ENGINE.md`
- Modify: `docs/LIMITATIONS.md`, `docs/IMPLEMENTATION_STATUS.md`, `docs/TBD_DECISIONS.md` (next free TBD numbers), `docs/BENCHMARK.md`, `docs/ARCHITECTURE.md` (engine list)
- Test: `backend/tests/test_ruleengine_docs.py`

- [ ] **Step 1: Test** that every YAML key the loader accepts is documented in `docs/RULE_ENGINE.md` (read the accepted-key constants from `rules.py`), that the doc lists each shipped rule id, and that `ENGINE_DESCRIPTIONS["rules"]` is mentioned in `docs/ARCHITECTURE.md`.
- [ ] **Step 2: Run to fail; Step 3: Write the docs** — rule format with a worked example, the pattern language, taint semantics and limits (no cross-function or cross-file flow, no propagator patterns, no autofix), budgets, how to add a language (grammar wheel + `LANGUAGES` entry + a fixture), the no-network guarantee, and TBD entries for: tree-sitter chosen over `ast`, per-language wheels over the language pack, `KV-R-` ids, rules run beside (not instead of) the existing engines, budget values. **Step 4: pass; ruff; run the full suite once in the background (`-m "not slow"`) plus the slow gates (`pytest -m slow -s tests/test_ruleengine_gates.py`); commit** — `git commit -m "Document the rule engine and record the Phase 4 decisions"`.
