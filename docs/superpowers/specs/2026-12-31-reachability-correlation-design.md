# Phase 5: correlation and reachability — design

Status: approved in conversation (order: cross-engine merge, then dependency reachability, then
cross-function taint). Branch: `phase5-reachability-correlation`.

## Intent
Fewer, higher-confidence findings, each saying whether an attacker can reach it. CodeGuard already has
a name-based call graph from routes (`intel/reach.py`) and attack paths. Three gaps remain:
the same flaw reported by two engines stays two findings; a vulnerable package is reported whether or
not the code uses it; and the rule engine's taint stops at a function boundary.

## Goals
1. **Cross-engine merge.** Findings of different engines about the same flaw (same file, same primary
   CWE, lines within 2) become one finding that carries every rule id (`extra["also_reported_as"]`),
   the highest severity and confidence, and the longest trace. A merged finding keeps the fingerprint
   of the winner, so existing baselines do not change when only one engine reported it.
2. **Dependency reachability.** For each dependency finding, say how the code uses the package:
   `imported` (with file:line evidence), `not_imported_in_scope`, `transitive` (only a lockfile or
   another package pulls it in), `dev_only`, or `unknown` (the import name cannot be derived or the
   language is not supported). Python and JavaScript/TypeScript first. Severity is not changed here
   (triage is Phase 6); the state is annotation and a filter key.
3. **Cross-function and cross-file taint.** The rule engine's taint mode follows a value through calls:
   a function's summary records which parameters reach a sink and whether its return value carries a
   source or a parameter; a call to a uniquely resolved function applies the summary. Depth limit 4 calls.
4. Benchmarks and gates for each part; docs and TBD entries.

## Non-goals
- No change of severity from reachability (Phase 6). No runtime or dynamic analysis.
- No advisory symbol data: the snapshot does not carry affected functions, so "called" is not claimed,
  only "imported". When symbol data exists later it plugs into the same state field.
- No taint through reflection, dynamic dispatch, callbacks passed as arguments, or class hierarchies
  beyond `self.method` and unique names. No languages beyond Python and JS/TS for goal 3.
- No transitive dependency resolution for goal 2; "transitive" means we cannot see it used directly.

## Anti-goals
- Claiming `not_imported_in_scope` when the import name could not be derived: that is `unknown`.
- Merging findings that are different flaws (same file and CWE but different statements far apart) or
  merging two distinct vulnerabilities of the same engine (that stays the job of the fingerprint).
- Any network access, and any secret value in a trace (existing masking applies to new traces).
- A call-graph explosion: summaries are bounded, cycles are cut, work is budgeted and reported.

## Constraints
Local-first, no third-party services, filesystem only. Existing ids, fingerprints and baselines of
single-engine findings must not change. Python 3.12+. Run lint and tests as in earlier phases.

## Approaches considered
1. **Annotate and merge inside the existing pipeline (chosen).** Correlation gains a merge step; the
   dependency runner gains a usage pass over files already in the inventory; the rule engine gains a
   summary pass. Small surface, reuses `Symbols`, `correlate.py`, `ruleengine`.
2. A new standalone "reachability engine" that re-parses everything. Cleaner boundary, but duplicates
   parsing and the call graph that already exists. Rejected.
3. Only dependency reachability. Smallest, but leaves duplicate noise and the taint gap. Rejected by
   the user's ordering.

## Design
- `codeguard/correlate.py`: step "merge across engines" after the fingerprint de-duplication, keyed by
  `(path, primary CWE, line bucket)`; winner by (severity, confidence, trace length). Inline ignore ids
  are compared case-insensitively.
- `codeguard/intel/depuse.py` (new): `index_imports(files) -> dict[str, list[Use]]` for Python and JS/TS
  (static `import`/`from`/`require`/dynamic `import()` with a string literal), plus a small table of
  import-name aliases for well-known Python distributions (`yaml`→`pyyaml`, `PIL`→`pillow`, …);
  `classify(finding_pkg, ecosystem, manifests, index) -> DepUse`.
- `codeguard/engine.py` dependency runner: annotate `extra["dep_use"]`, `extra["dep_use_evidence"]` and
  append the state to the message; add a `dependency_use` summary note.
- `ruleengine/summary.py` (new): per-function summaries; `ruleengine/taint.py` applies them at call
  sites; `ruleengine/engine.py` runs two passes (summaries for all files, then matching) with budgets.

## Left to the builder
Exact alias table contents, the line-bucket tolerance (start at 2), summary data layout, and gate
thresholds (recall and precision at least 0.95 on the seeded sets, as before).
