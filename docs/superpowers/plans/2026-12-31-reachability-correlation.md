# Correlation and Reachability (Phase 5) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Merge duplicate findings across engines, say how code uses each vulnerable dependency, and let the rule engine's taint follow values through function calls within and across files.

**Architecture:** `correlate.py` gains a cross-engine merge step. A new `codeguard/intel/depuse.py` indexes imports and classifies each dependency finding; the dependency runner in `codeguard/engine.py` annotates findings with it. `ruleengine/summary.py` computes per-function taint summaries; `ruleengine/taint.py` applies them at call sites; `ruleengine/engine.py` runs a summary pass over all files before matching.

**Tech Stack:** Python 3.12+, tree-sitter (already installed), existing `Symbols`/`EngineFinding` models, pytest, ruff.

**Spec:** `docs/superpowers/specs/2026-12-31-reachability-correlation-design.md`

## Global Constraints

- Local-first, loopback-only; filesystem storage, no database. "there should be no dependency of third party services": no network anywhere, in the product or the benchmark.
- A secret value must never appear in a finding, trace or note: new traces pass through `app.secretscan.mask` (`_show` in `ruleengine/engine.py`; the codeguard engine masks `code`/`anchor` of non-secrets findings).
- Existing rule ids, fingerprints and baselines of single-engine findings must not change; recorded benchmark rows must stay byte-identical (`tests/bench_baseline.json` rows other than new ones).
- Reachability never changes severity in this phase (Phase 6 triage does); it is annotation only.
- `not_imported_in_scope` may only be reported when the import name was derived with certainty; otherwise `unknown`.
- Lint: `poetry run ruff check .` from `backend/` must exit 0 (line length 100). Tests: `poetry run python -I -m pytest <paths> -p no:cacheprovider` from `backend/`. `tests/test_static_guards.py` bans `yaml.load(`, so never add it.
- Run the full suite (`-m "not slow"`, ~15–30 min, in the background) once, at the end of the last task. Slow gates: `pytest -m slow -s tests/test_phase5_gates.py`.
- Many files use CRLF; edit with exact-match tools (the `.superpowers/rw.py` helper does an atomic exact-once replace) and run `ruff format` only on files you create.
- Commit per task with trailer `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`. Never push or merge. Never commit `semgrep-results.json` or `.superpowers/`.

## Review Focus

- Two different flaws in the same file with the same CWE a few lines apart (e.g. two `os.system` calls): they must stay two findings; only the same flaw from two engines merges.
- A package whose import name differs from its distribution name (`PyYAML`/`yaml`, `Pillow`/`PIL`, `@scope/pkg`, `lodash.merge` submodule imports, `require` with a variable): never wrongly `not_imported_in_scope`.
- Recursive and mutually recursive functions, and 5,000 small functions calling each other: summaries terminate, are budgeted, and the engine reports what it skipped.
- A function with the same name defined in two files or twice in one file: no call is resolved to it (ambiguous), never guessed.
- A tainted value that reaches a sink only through a helper that sanitizes it: no finding; a credential inside a cross-function trace is masked.

---

### Task 1: Cross-engine merge in correlation

**Files:**
- Modify: `backend/app/codeguard/correlate.py`
- Test: `backend/tests/test_correlate_merge.py`

**Interfaces:**
- Produces: `correlate.merge_engines(findings: list[EngineFinding]) -> tuple[list[EngineFinding], int]` (merged list, number of findings absorbed), called by `correlate()` right after the fingerprint de-duplication; `Correlated.duplicates_merged` counts both kinds. A winner gets `extra["also_reported_as"]` = comma-separated rule ids of the absorbed findings (sorted, unique) and `extra["merged_engines"]` = comma-separated engine names including its own.

- [ ] **Step 1: Write the failing tests** — build `EngineFinding`s by hand (helper `mk(rule_id, engine, path, line, cwe, severity, confidence, trace_len=0)`): `test_same_flaw_from_two_engines_merges` (`CG-INJ-001`/`injection` and `KV-R-py-sql-injection`/`rules`, same path, CWE `[89]`, lines 10 and 11 → one finding; the winner has the higher (severity, confidence, trace length); `also_reported_as` names the loser's rule id; severity is the maximum of the two). `test_two_flaws_stay_separate` (same path and CWE, lines 10 and 20 → two). `test_different_cwe_stays_separate`. `test_different_file_stays_separate`. `test_same_engine_pairs_are_not_merged_here` (two findings of one engine, same CWE, lines 10 and 11 → two; same-engine duplicates are the fingerprint's job). `test_chains_merge_into_one` (lines 10, 11, 12 from three different engines → one). `test_single_engine_fingerprints_are_unchanged` (a lone finding keeps its fingerprint and fields). `test_inline_ignore_ids_are_case_insensitive` (a `# codeguard: ignore kv-r-py-eval-exec -- reason` comment suppresses `KV-R-py-eval-exec`). `test_merge_keeps_the_longest_trace`.
- [ ] **Step 2: Run to fail** — `pytest tests/test_correlate_merge.py` fails with `AttributeError: merge_engines`.
- [ ] **Step 3: Implement `merge_engines`** — group findings by `(path, primary_cwe)` where `primary_cwe` is `cwe[0]` or the `vuln_class` extra when no CWE (findings with neither are never merged); inside a group sort by line and union findings from *different* engines whose lines differ by at most `MERGE_LINE_TOLERANCE = 2` (union-find on neighbours; two findings of the same engine are never joined directly but may end up in one chain through another engine's finding — keep each engine's findings distinct by only allowing a chain to absorb at most one finding per engine, the rest stay unmerged). Winner = max by `(severity rank, confidence rank, len(trace))`; copy the maximum severity onto the winner and record `extra["severity_basis"] = "highest of merged engines"` when it changed. In `correlate()` compare inline-ignore rule ids with `.upper()` on both sides.
- [ ] **Step 4: Run to pass; ruff; run `tests/test_codeguard_correlate*.py` and `tests/test_codeguard_engine.py`; commit** — `git commit -m "Merge findings of different engines about the same flaw"`.

### Task 2: Import index for dependency usage

**Files:**
- Create: `backend/app/codeguard/intel/depuse.py`
- Test: `backend/tests/test_depuse_index.py`

**Interfaces:**
- Produces: `depuse.Use` frozen dataclass `(path: str, line: int, module: str, dev: bool)`; `depuse.index_imports(files: list[SourceFile]) -> ImportIndex` where `ImportIndex.by_module: dict[str, list[Use]]` maps the *top-level import name* (`yaml`, `lodash`, `@aws-sdk/client-s3`) to its uses and `ImportIndex.dynamic_files: set[str]` lists files with an import whose module name is not a literal (`require(name)`, `__import__(x)`, `importlib.import_module(x)`, `import(x)`); `depuse.PYTHON_ALIASES: dict[str, tuple[str, ...]]` mapping a normalised distribution name to its possible import names (`pyyaml: ("yaml",)`, `pillow: ("PIL",)`, `beautifulsoup4: ("bs4",)`, `scikit-learn: ("sklearn",)`, `python-dateutil: ("dateutil",)`, `opencv-python: ("cv2",)`, `pyjwt: ("jwt",)`, `protobuf: ("google.protobuf",)`, `attrs: ("attr","attrs")`, `msgpack-python`, `pycryptodome: ("Crypto",)`, `psycopg2-binary: ("psycopg2",)`, `mysqlclient: ("MySQLdb",)`, `setuptools: ("setuptools","pkg_resources")`, and about 40 more of the same kind); `depuse.import_names(ecosystem: str, package: str) -> tuple[str, ...] | None` (`None` when the import name cannot be derived with certainty).

- [ ] **Step 1: Write the failing tests** — Python: `import yaml`, `import os.path`, `from yaml import safe_load`, `from . import x` (relative: ignored), `import a, b as c`, conditional and function-level imports are found with the right line; a `try: import ujson except ImportError:` import counts. JS/TS: `import x from 'lodash'`, `import {a} from "lodash/fp"` → `lodash`, `import '@aws-sdk/client-s3'`, `const m = require('express')`, `require("@scope/pkg/sub")` → `@scope/pkg`, `await import('chalk')`, `export * from 'rxjs'`; relative paths (`./x`, `../y`) and node built-ins (`fs`, `node:path`) are ignored; `require(name)` and `import(x)` populate `dynamic_files`. `import_names("pypi", "PyYAML") == ("yaml",)`; `import_names("pypi", "requests") == ("requests",)` (the normalised name with `-` → `_`, used only for packages with no alias entry *and* only when `known_plain` heuristics hold: this default is allowed because most distributions import under their own name; the alias table is what protects the exceptions); `import_names("npm", "@scope/pkg") == ("@scope/pkg",)`; `import_names("maven", "x")` is `None`; `import_names("pypi", "weird-name-with-unknown-mapping")` returns the normalised guess, and the classifier (Task 3) downgrades `not_imported_in_scope` to `unknown` for guessed names — expose the distinction as `import_names(...) -> NameGuess(names: tuple[str, ...], certain: bool)` instead of a bare tuple (alias-table hits and npm names are `certain=True`; the plain Python default is `certain=False`). Dev flag: a use under `tests/`, `test/`, `spec/`, `__tests__/`, `*.test.*`, `*.spec.*`, `conftest.py` or `scripts/` has `dev=True`.
- [ ] **Step 2: Run to fail; Step 3: Implement** — Python via the stdlib `ast` (with the project's tolerant `pyparse` helper if one exists in `codeguard/pyparse.py`; a file that does not parse falls back to a line regex `^\s*(?:from|import)\s+([A-Za-z_][\w.]*)`), JS/TS via two linear regexes over the file text with comments stripped (reuse the lexical helpers in `taint_lexical.py` if they expose a comment stripper, otherwise strip `//` and `/* */` conservatively). Bound per-file work: files over 1 MiB are scanned only for the first 1 MiB. **Step 4: Run to pass; ruff; commit** — `git commit -m "Index imports for dependency usage"`.

### Task 3: Classify dependency findings and wire them into the engine

**Files:**
- Modify: `backend/app/codeguard/intel/depuse.py`, `backend/app/codeguard/engine.py` (`_run_dependencies` and `_snapshot_engine_finding` callers)
- Test: `backend/tests/test_depuse_classify.py`

**Interfaces:**
- Consumes: `depuse.index_imports`, `depuse.import_names`, `EngineFinding.extra["package"]`/`["ecosystem"]`/`path` (the manifest or lockfile the package was found in).
- Produces: `depuse.DepUse` dataclass `(state: str, evidence: tuple[Use, ...], reason: str)` with `state` in `imported | not_imported_in_scope | transitive | dev_only | unknown`; `depuse.classify(package: str, ecosystem: str, source_file: str, index: ImportIndex, manifest_text: dict[str, str]) -> DepUse`; `depuse.annotate(findings: list[EngineFinding], files: list[SourceFile]) -> dict[str, int]` (sets `extra["dep_use"]`, `extra["dep_use_evidence"]` (up to 3 `path:line`), `extra["dep_use_reason"]`, returns state counts). The dependency runner calls `annotate` on its output and adds a warning line `dependency use: N imported, N not imported, N transitive, N dev only, N unknown`.

Rules: a package listed only in a lockfile (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Pipfile.lock`, `go.sum`, `Cargo.lock`, …) and not in any manifest in the same scan is `transitive`; a package in `package.json` `devDependencies` only (or `requirements-dev*.txt`/`dev` groups in `pyproject.toml`) and with no non-dev import is `dev_only`; any non-dev import → `imported`; a direct dependency with a certain name guess and no import and no `dynamic_files` anywhere → `not_imported_in_scope`; a guessed (uncertain) name, a dynamic import in the repo, an unsupported ecosystem (maven, go, cargo, gem, nuget, composer, …) or a bundled-copy finding (`.js` source) → `unknown` with a reason. `imported` evidence prefers non-dev uses.

- [ ] **Step 1: Write the failing tests** — a tmp project per case run through `engine.run_scan(root, ["dependencies"], advisories=<installed snapshot fixture>)` (reuse the snapshot fixture helper used by `tests/test_codeguard_*dependenc*.py`; find it with grep) for: PyYAML in requirements + `import yaml` → `imported` with evidence `app.py:1`; requests in requirements, never imported → `not_imported_in_scope`; a lockfile-only package → `transitive`; `package.json` devDependency used only in `tests/` → `dev_only`; Pillow → `PIL` alias; a repo with `require(name)` → `unknown` instead of `not_imported_in_scope`; a Maven finding → `unknown`; `classify` unit tests for each state without the engine. Severity of every finding is unchanged by the annotation (compare before/after).
- [ ] **Step 2: Run to fail; Step 3: Implement** `classify`, `annotate`, wire into `_run_dependencies`; parse `package.json` with `json` and `requirements*.txt`/`pyproject.toml` with the existing manifest parsers or `tomllib`, tolerating parse errors (→ `unknown`). **Step 4: Run to pass; ruff; run `tests/test_codeguard_engine.py`, `tests/test_repo_scan_*depend*.py`; commit** — `git commit -m "Say how the code uses each vulnerable dependency"`.

### Task 4: Function summaries for taint

**Files:**
- Create: `backend/app/ruleengine/summary.py`
- Modify: `backend/app/ruleengine/taint.py`
- Test: `backend/tests/test_ruleengine_summary.py`

**Interfaces:**
- Consumes: `taint._Flow`, the pattern sources/sinks/sanitizers of a taint rule.
- Produces: `summary.Summary` frozen dataclass `(qual: str, path: str, params: tuple[str, ...], param_sinks: dict[int, tuple[tuple[int, str, str], ...]], returns_source: tuple[...] | None, returns_params: frozenset[int])` — `param_sinks[i]` is the trace (line, kind, description) from parameter *i* to the first sink it reaches inside the function; `returns_source` is the trace when the return value is tainted by a source regardless of the arguments; `returns_params` are the indexes of parameters whose taint flows to the return value; `summary.summarize(spec, language, tree, source, budget, path) -> list[Summary]` computes one summary per function in the file by running the existing flow with each parameter seeded as a distinct synthetic source.

- [ ] **Step 1: Write the failing tests** (Python and JS, small taint rule built in the test): `def run(cmd): os.system(cmd)` → `param_sinks == {0: [...]}`; `def wrap(x): return x.strip()` → `returns_params == {0}`; `def src(): return request.args.get('a')` → `returns_source` set; `def safe(x): return shlex.quote(x)` → empty `returns_params` (sanitizer); `def f(a, b): os.system(b)` → `param_sinks` has only index 1; a function with defaults and keyword-only parameters and `self` (method: `self` is not parameter 0 for call matching — store `params` without `self`/`cls`); JS arrow functions and `function` declarations; recursion `def r(x): return r(x)` terminates with `returns_params == {0}` not an error; a function using more than 200 nested blocks is skipped (no summary, no exception).
- [ ] **Step 2: Run to fail; Step 3: Implement** — extend `_Flow` so an initial `Env` may map parameter names to synthetic origins `((line, "param", name),)`, and record, per function scope, the first sink hit per parameter origin and the origins found in `return`/`return_statement` expressions (add a `returns` collector to `_run` for those two statement types; arrow functions with an expression body return that expression). Synthetic param origins must never become findings by themselves: a sink hit whose origin is a param origin is recorded in the summary only. **Step 4: Run to pass; ruff; the existing taint tests still pass; commit** — `git commit -m "Compute taint summaries per function"`.

### Task 5: Apply summaries at call sites in the same file

**Files:**
- Modify: `backend/app/ruleengine/taint.py`
- Test: `backend/tests/test_ruleengine_calls.py`

**Interfaces:**
- Consumes: `summary.Summary`, `taint.run(spec, language, tree, source, budget, summaries: dict[str, Summary] | None = None)` (new optional parameter; `None` keeps today's behaviour exactly).
- Produces: in the flow, a call `f(a, b)` to a name present in `summaries` (key = bare function name for a module-level function, `Class.method` for `self.method(...)`), applies the summary: for each argument index *i* whose expression is tainted and `i in param_sinks`, report a finding at the call line with trace = argument origin + `(call line, "call", "passes tainted value to f")` + the callee's `param_sinks[i]` steps; the call expression's value is tainted when `returns_source` is set or any tainted argument's index is in `returns_params` (trace extended with a `call` step). Resolution only for names defined exactly once in the summary table (otherwise unresolved, silent); call depth limit 4 (a finding reached through five nested calls is not reported); a recursion stack prevents cycles.

- [ ] **Step 1: Write the failing tests** — `def run(c): os.system(c)` + `def view(request): run(request.args.get('c'))` → one finding on the `run(...)` line, trace has source, call, sink steps; wrapper chain of 3 helpers → found, chain of 6 → not found and no error; `def get(): return request.args.get('a')` + `os.system(get())` → found; `return shlex.quote(x)` helper → no finding; two functions named `run` in one file → call not resolved, no finding; keyword arguments (`run(c=request.args...)`) match by parameter name; method calls `self.run(c)` in a class; JS `function run(c){exec(c)}` + handler; the summary's own definition is not reported when no caller passes taint; credentials in a cross-function trace are masked after the engine (`engine.analyze` test with a token in the source expression).
- [ ] **Step 2: Run to fail; Step 3: Implement** in `_Flow.tainted`/`check`/`effects`: a call node whose callee text resolves in `summaries` is handled before the generic descent; keep every existing code path unchanged when `summaries is None`. **Step 4: Run to pass; ruff; commit** — `git commit -m "Follow taint through calls in one file"`.

### Task 6: Resolve calls across files

**Files:**
- Create: `backend/app/ruleengine/project.py`
- Test: `backend/tests/test_ruleengine_project.py`

**Interfaces:**
- Consumes: `summary.Summary`, `codeguard.intel.symbols.build_symbols_shared` is **not** used (keeps this engine independent); imports are read with `depuse`-style regexes extended to bindings.
- Produces: `project.SummaryTable` with `add(path: str, summaries: list[Summary], imports: dict[str, str])`, `resolve(path: str, call_name: str, receiver: str) -> Summary | None`, and `project.file_imports(language: str, text: str) -> dict[str, str]` (local alias → `module:name`, for Python `from pkg.mod import f as g`, `import pkg.mod as m`; JS `import {f as g} from './x'`, `const {f} = require('./x')`, `import * as m from './x'`). Resolution order for a bare call `f(...)`: a function of that name in the same file (unique), else the file's import binding resolved to a file in the scan by module path (`pkg/mod.py`, `pkg/mod/__init__.py`, `./x` with `.js/.ts/.tsx/.jsx/index.*`), else unresolved. `m.f(...)` resolves through the module alias. A name defined more than once in the target file is ambiguous → `None`. Never resolve by global unique name alone across unrelated files.

- [ ] **Step 1: Write the failing tests** — Python: `from helpers import run` + `run(x)`; `import helpers as h` + `h.run(x)`; `from pkg.sub import run as go`; package `__init__` re-export is not followed (documented; returns `None`); relative imports `from .helpers import run` resolve against the importing file's directory; JS: `import { run } from './helpers'`, `const { run } = require('./helpers.js')`, `import * as h from '../lib/h'` + `h.run()`; extension and `index.js` probing; two files defining `run` with no import → `None`; a call to an imported name whose file is not in the scan → `None`; Windows-style separators in paths normalised.
- [ ] **Step 2: Run to fail; Step 3: Implement; Step 4: pass; ruff; commit** — `git commit -m "Resolve calls across files for taint summaries"`.

### Task 7: Two-pass rule engine with budgets and trace

**Files:**
- Modify: `backend/app/ruleengine/engine.py`, `backend/app/ruleengine/rules.py` (`evaluate(..., summaries=None)` passes through to `taint.run`)
- Test: `backend/tests/test_ruleengine_crossfile.py`

**Interfaces:**
- Consumes: `summary.summarize`, `project.SummaryTable`, `taint.run(..., summaries)`.
- Produces: `analyze(files, rules=None, checkpoint=...)` keeps its signature; internally, when the pack contains taint rules and more than one analysable file exists, pass 1 parses each file with the same limits and stores only summaries (trees are released), pass 2 evaluates rules as today with a per-file summary view from the table (same-file summaries plus resolved imports). New result fields: `RuleRunResult.summaries: int` and a warning `N function summaries; M files not summarised (reason)`. Trace steps from a callee in another file carry that file's path (`TraceStep.path`). Limits: at most 20,000 summaries; summarising a file is part of the file's time budget; a file that fails to summarise is still matched without cross-file help and counted as skipped for summaries only.

- [ ] **Step 1: Write the failing tests** — two-file project: `helpers.py` with `run(cmd)` (sink) and `views.py` with `from helpers import run; run(request.args.get('c'))` → finding in `views.py` whose trace includes a step with `path == "helpers.py"`; reverse direction (a helper in another file returning a source); three-file chain; a project of 5,000 small functions calling each other in a chain finishes within 60 s and reports the skipped/limited work in warnings; mutual recursion across two files terminates; with `summaries` disabled (`analyze(..., cross_function=False)` new keyword, default `True`) behaviour equals the Phase 4 output (use the existing engine tests unchanged as the oracle); a syntax-error file does not break the others; masking test for a token inside the helper file.
- [ ] **Step 2: Run to fail; Step 3: Implement** — `cross_function` is an `analyze` keyword so the benchmark can compare; fingerprint anchors keep `rule|scope|text` (a cross-file finding's anchor additionally includes the callee qualified name so two different callee sinks on one line stay distinct). **Step 4: Run to pass; run all `tests/test_ruleengine_*.py`; ruff; commit** — `git commit -m "Run the rule engine in two passes for cross-function taint"`.

### Task 8: Benchmarks and gates

**Files:**
- Modify: `backend/scripts/bench/datasets.py` (extend `seed_rules_repo` with cross-function cases, add `seed_dependency_use_repo`), `backend/scripts/bench/rule_cases.json`, `backend/scripts/bench_cli.py`, `backend/tests/bench_baseline.json`, `docs/BENCHMARK.md`
- Test: `backend/tests/test_phase5_gates.py`

- [ ] **Step 1: Write the failing gates** — `test_cross_function_recall_and_precision` (≥ 0.95 each, seeds 1–2: 12 planted flows that cross a function in the same file, 8 across files, plus 12 decoys — sanitizing helper, tainted value passed to a helper that never sinks it, ambiguous names, depth-5 chain which must *not* be reported); `test_dependency_use_classification` (a seeded repo with 20 packages: planted `imported`, `not_imported_in_scope`, `transitive`, `dev_only`, `unknown` cases with an installed snapshot fixture; every state classified correctly, zero wrong `not_imported_in_scope`); `test_merge_removes_duplicates_without_losing_findings` (a seeded Flask/Express project where both CodeGuard and the rule engine report the same flaws: the count of distinct flaws is preserved, the number of findings drops by the number of overlaps, and a planted pair of distinct same-CWE flaws 10 lines apart stays two); `test_existing_benchmark_rows_are_untouched` (compare the whole `seeded-secrets` and `seeded-rules` rows' keys other than `seconds` and `per_kloc`, which may change); slow `test_cross_function_speed` (≥ 20 MB of generated Python/JS in 4,000 files, with calls between files, analysed in ≤ 180 s, nothing skipped). Add `--seed-deps` to `bench_cli.py`.
- [ ] **Step 2: Run to fail; Step 3: Implement the dataset generators and the CLI flag; record new baseline rows with `--update-baseline`; document the sets in `docs/BENCHMARK.md` stating what they do and do not prove (seeded, built from the engine's own capabilities plus hand-written cases). Step 4: pass; ruff; commit** — `git commit -m "Add Phase 5 benchmark datasets and gates"`.

### Task 9: Documentation and decisions

**Files:**
- Create: `docs/REACHABILITY.md`
- Modify: `docs/RULE_ENGINE.md` (cross-function section), `docs/LIMITATIONS.md`, `docs/IMPLEMENTATION_STATUS.md`, `TBD_DECISIONS.md` (next free numbers after TBD-139), `docs/codeguard/CODEGUARD_LIMITATIONS.md` (one bullet)
- Test: `backend/tests/test_phase5_docs.py`

- [ ] **Step 1: Test** that `docs/REACHABILITY.md` names every state in `depuse` and every `MERGE_*` constant, that `docs/RULE_ENGINE.md` documents `cross_function` and the call-depth limit, and that every alias-table distribution is *not* required in docs (only the table location is).
- [ ] **Step 2: Run to fail; Step 3: Write the docs** — merge rule and its tolerance, the five dependency states with the examples, what "imported" does and does not prove (no symbol-level claim), the alias table and how to extend it, cross-function taint semantics and limits (unique names, depth 4, no callbacks, no class hierarchies, re-exports not followed), the fixed TBD-138 wording (merge now exists), TBD entries (merge key and tolerance; states and why severity is untouched; summaries approach and limits), and the deferred items. **Step 4: pass; ruff; run the full suite once in the background (`-m "not slow"`) plus `pytest -m slow -s tests/test_phase5_gates.py`; commit** — `git commit -m "Document correlation and reachability and record the Phase 5 decisions"`.
